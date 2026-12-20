//! PCR bank and measurement log.
//!
//! A [`PcrBank`] is 24 SHA-256 registers with TPM 2.0 semantics: a register
//! only ever changes by `extend` (`pcr = SHA-256(pcr ‖ digest)`), so its
//! value commits to the whole sequence of measurements. The
//! [`MeasurementLog`] records every extend ([`Event`]); a verifier replays
//! the log and must arrive at the quoted register values. What is extended
//! is an IMA-style *template digest* binding the event kind, the measured
//! content's digest and its description (a path, an invariant), so neither
//! can be swapped in the log without changing the registers.
//!
//! Aetherion's registers (`PCR_*`): 8 kernel image, 9 Ring-3 programs (each
//! distinct binary once, on first load), 10 kernel security invariants, 11
//! attestation keys and the machine-key source.

use alloc::string::String;
use alloc::vec::Vec;

use cherub_crypto::sha2::{Sha256, sha256};

/// Registers in a bank.
pub const PCRS: usize = 24;
/// The kernel image (text + rodata as loaded).
pub const PCR_KERNEL: u8 = 8;
/// Ring-3 ELF64 programs.
pub const PCR_PROGRAMS: u8 = 9;
/// Kernel security invariants (IOMMU, W^X, SMEP/SMAP, confidential computing).
pub const PCR_SECURITY: u8 = 10;
/// Attestation key and machine-key provenance.
pub const PCR_KEYS: u8 = 11;
/// The registers a quote covers by default.
pub const DEFAULT_MASK: u32 = (1 << PCR_KERNEL) | (1 << PCR_PROGRAMS) | (1 << PCR_SECURITY) | (1 << PCR_KEYS);
/// Longest event description kept.
pub const MAX_EVENT_DATA: usize = 160;
/// The description of the kernel-image event, the first (and only) event of
/// [`PCR_KERNEL`].
pub const KERNEL_EVENT: &[u8] = b"aetherion-kernel text+rodata";

/// The value [`PCR_KERNEL`] holds after boot in a software bank, or in a
/// TPM whose PCR 8 nothing before Aetherion extended: one extend of the
/// kernel event over zero. `image` is the kernel's text and read-only data
/// (`__text_start..__rodata_end`) as its ELF file holds them, which is what
/// `cargo xtask repro` publishes: a verifier computes the expected value
/// from a release build without booting it. The running kernel measures the
/// same bytes wherever it was loaded ([`LoadedImage`]).
pub fn kernel_pcr(image: &[u8]) -> [u8; 32] {
    let event =
        Event { pcr: PCR_KERNEL, kind: EventKind::Kernel, digest: sha256(&[image]), data: KERNEL_EVENT.to_vec() };
    let mut bank = PcrBank::new();
    bank.extend(PCR_KERNEL, &event.template());
    bank.read(PCR_KERNEL)
}

/// Size of an `Elf64_Rela` entry.
pub const RELA_ENTRY: usize = 24;
/// `R_X86_64_RELATIVE`: the slot holds `addend + slide`.
pub const R_X86_64_RELATIVE: u32 = 8;

/// Why a loaded kernel image cannot be measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocError {
    /// The table is not a whole number of 24-byte entries.
    Table,
    /// Entry `index` is not a symbol-less `R_X86_64_RELATIVE`.
    Type {
        /// Its position in the table.
        index: usize,
    },
    /// Entry `index`'s slot does not lie after the one before it (the table
    /// must be sorted by offset, slots never overlapping).
    Unsorted {
        /// Its position in the table.
        index: usize,
    },
    /// Entry `index`'s slot lies outside the kernel image, or half inside
    /// the measured range.
    Outside {
        /// Its position in the table.
        index: usize,
    },
    /// Entry `index`'s slot does not hold `addend + slide`: the loader
    /// relocated it wrongly (or something patched it).
    Misapplied {
        /// Its position in the table.
        index: usize,
    },
    /// The measured range or the image bounds make no sense.
    Bounds,
}

/// A kernel image loaded at its link address plus a slide (KASLR), with
/// the relocation table the loader applied. All addresses are link-time
/// ones.
///
/// [`digest`](Self::digest) is the SHA-256 of the image **normalized**:
/// every relocation slot inside it is hashed as `loaded value - slide`, its
/// link-time value, which is what the kernel's ELF file holds there (it is
/// linked with `--apply-dynamic-relocs`). So the digest, and PCR 8 with it,
/// is a function of the build alone, whatever the slide; and it still binds
/// exactly the bytes that run: bytes outside a slot are hashed as they
/// are, a slot matches only if it holds `link value + slide`, and the set
/// of slots comes from the table, which lies inside the measured range
/// itself (`docs/design/kaslr-pcr8.md`, option A).
#[derive(Clone, Copy, Debug)]
pub struct LoadedImage<'a> {
    /// The measured bytes as loaded (text + read-only data).
    pub bytes: &'a [u8],
    /// Link-time address of `bytes[0]`.
    pub link_start: u64,
    /// Link-time bounds of the whole image (start, end): every relocation
    /// slot must lie inside them.
    pub link_bounds: (u64, u64),
    /// Loaded address minus link-time address.
    pub slide: u64,
    /// The `Elf64_Rela` table (`.rela.dyn`).
    pub relocations: &'a [u8],
}

impl LoadedImage<'_> {
    /// SHA-256 of the normalized image, or why the image is refused.
    /// Nothing is allocated; the table is walked once.
    pub fn digest(&self) -> Result<[u8; 32], RelocError> {
        let (lo, hi) = self.link_bounds;
        let len = self.bytes.len() as u64;
        let end = self.link_start.checked_add(len).ok_or(RelocError::Bounds)?;
        if lo > self.link_start || end > hi {
            return Err(RelocError::Bounds);
        }
        if !self.relocations.len().is_multiple_of(RELA_ENTRY) {
            return Err(RelocError::Table);
        }
        let word = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8 bytes"));
        let mut sha = Sha256::new();
        // `fed`: bytes of the image hashed so far; `after`: the link address
        // the next slot may start at.
        let (mut fed, mut after) = (0usize, lo);
        for (index, e) in self.relocations.as_chunks::<RELA_ENTRY>().0.iter().enumerate() {
            let (offset, info, addend) = (word(&e[..8]), word(&e[8..16]), word(&e[16..]));
            if info != u64::from(R_X86_64_RELATIVE) {
                return Err(RelocError::Type { index });
            }
            let slot_end = offset.checked_add(8).filter(|&e| offset >= lo && e <= hi);
            let Some(slot_end) = slot_end else { return Err(RelocError::Outside { index }) };
            if offset < after {
                return Err(RelocError::Unsorted { index });
            }
            after = slot_end;
            if slot_end <= self.link_start || offset >= end {
                continue; // writable data: relocated, not measured
            }
            if offset < self.link_start || slot_end > end {
                return Err(RelocError::Outside { index });
            }
            let at = (offset - self.link_start) as usize;
            let link = word(&self.bytes[at..at + 8]).wrapping_sub(self.slide);
            if link != addend {
                return Err(RelocError::Misapplied { index });
            }
            sha.update(&self.bytes[fed..at]).update(&link.to_le_bytes());
            fed = at + 8;
        }
        Ok(sha.update(&self.bytes[fed..]).finalize())
    }

    /// The value [`PCR_KERNEL`] holds after this image was measured (see
    /// [`kernel_pcr`]): the same for every slide.
    pub fn pcr(&self) -> Result<[u8; 32], RelocError> {
        let event =
            Event { pcr: PCR_KERNEL, kind: EventKind::Kernel, digest: self.digest()?, data: KERNEL_EVENT.to_vec() };
        let mut bank = PcrBank::new();
        bank.extend(PCR_KERNEL, &event.template());
        Ok(bank.read(PCR_KERNEL))
    }
}

/// What an event measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum EventKind {
    /// The register's starting value (a hardware TPM's register that other
    /// software already extended): replay *sets* it to `digest`.
    Initial = 0,
    /// The kernel image.
    Kernel = 1,
    /// A Ring-3 program (`data` = its path).
    Program = 2,
    /// A security invariant (`data` = its statement).
    Invariant = 3,
    /// A key (`data` = its role, `digest` = its public fingerprint).
    Key = 4,
    /// Separator / anything else.
    Note = 5,
}

impl EventKind {
    /// From the wire value.
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0 => Self::Initial,
            1 => Self::Kernel,
            2 => Self::Program,
            3 => Self::Invariant,
            4 => Self::Key,
            5 => Self::Note,
            _ => return None,
        })
    }
}

/// One measurement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// The register.
    pub pcr: u8,
    /// What was measured.
    pub kind: EventKind,
    /// SHA-256 of the measured content.
    pub digest: [u8; 32],
    /// Description (≤ [`MAX_EVENT_DATA`] bytes).
    pub data: Vec<u8>,
}

impl Event {
    /// The value extended into the register: SHA-256(kind ‖ digest ‖ len ‖ data).
    pub fn template(&self) -> [u8; 32] {
        sha256(&[&(self.kind as u16).to_le_bytes(), &self.digest, &(self.data.len() as u16).to_le_bytes(), &self.data])
    }

    /// The description as text (lossy).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }
}

/// 24 SHA-256 registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrBank {
    regs: [[u8; 32]; PCRS],
}

impl Default for PcrBank {
    fn default() -> Self {
        Self::new()
    }
}

impl PcrBank {
    /// All registers zero (a TPM after reset, for PCRs 0..=15).
    pub const fn new() -> Self {
        Self { regs: [[0; 32]; PCRS] }
    }

    /// `pcr = SHA-256(pcr ‖ digest)`.
    pub fn extend(&mut self, pcr: u8, digest: &[u8; 32]) {
        let r = &mut self.regs[usize::from(pcr)];
        *r = sha256(&[&r[..], digest]);
    }

    /// Set a register (only for [`EventKind::Initial`]).
    pub fn set(&mut self, pcr: u8, value: [u8; 32]) {
        self.regs[usize::from(pcr)] = value;
    }

    /// A register.
    pub fn read(&self, pcr: u8) -> [u8; 32] {
        self.regs[usize::from(pcr)]
    }

    /// The registers selected by `mask`, in index order.
    pub fn select(&self, mask: u32) -> Vec<[u8; 32]> {
        (0..PCRS).filter(|i| mask & (1 << i) != 0).map(|i| self.regs[i]).collect()
    }
}

/// SHA-256 over the concatenation of `values` (the quoted PCR digest).
pub fn composite(values: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for v in values {
        h.update(v);
    }
    h.finalize()
}

/// Every extend since boot, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeasurementLog {
    events: Vec<Event>,
}

/// Log decoding / replay failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// Truncated or malformed encoding.
    Malformed,
    /// Register index out of range.
    BadPcr,
}

impl MeasurementLog {
    /// Empty.
    pub const fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Append (the caller extends the bank with [`Event::template`]).
    pub fn push(&mut self, e: Event) {
        self.events.push(e);
    }

    /// The events.
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Events recorded.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// No events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Replay the first `n` events into a fresh bank.
    pub fn replay(&self, n: usize) -> Result<PcrBank, LogError> {
        let mut b = PcrBank::new();
        for e in self.events.iter().take(n) {
            if usize::from(e.pcr) >= PCRS {
                return Err(LogError::BadPcr);
            }
            match e.kind {
                EventKind::Initial => b.set(e.pcr, e.digest),
                _ => b.extend(e.pcr, &e.template()),
            }
        }
        Ok(b)
    }

    /// Wire encoding of the first `n` events (what a verifier receives).
    pub fn encode(&self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PCL1");
        out.extend_from_slice(&(n.min(self.events.len()) as u32).to_le_bytes());
        for e in self.events.iter().take(n) {
            out.push(e.pcr);
            out.extend_from_slice(&(e.kind as u16).to_le_bytes());
            out.extend_from_slice(&e.digest);
            out.extend_from_slice(&(e.data.len() as u16).to_le_bytes());
            out.extend_from_slice(&e.data);
        }
        out
    }

    /// SHA-256 of [`encode`](Self::encode)`(n)`.
    pub fn digest(&self, n: usize) -> [u8; 32] {
        sha256(&[&self.encode(n)])
    }

    /// Decode a log.
    pub fn decode(b: &[u8]) -> Result<Self, LogError> {
        let mut r = crate::wire::Reader::new(b);
        if r.bytes(4).ok_or(LogError::Malformed)? != b"PCL1" {
            return Err(LogError::Malformed);
        }
        let n = r.u32().ok_or(LogError::Malformed)? as usize;
        let mut events = Vec::new();
        for _ in 0..n {
            let pcr = r.u8().ok_or(LogError::Malformed)?;
            let kind = EventKind::from_u16(r.u16().ok_or(LogError::Malformed)?).ok_or(LogError::Malformed)?;
            let digest = r.array::<32>().ok_or(LogError::Malformed)?;
            let len = usize::from(r.u16().ok_or(LogError::Malformed)?);
            if len > MAX_EVENT_DATA {
                return Err(LogError::Malformed);
            }
            let data = r.bytes(len).ok_or(LogError::Malformed)?.to_vec();
            if usize::from(pcr) >= PCRS {
                return Err(LogError::BadPcr);
            }
            events.push(Event { pcr, kind, digest, data });
        }
        if !r.is_empty() {
            return Err(LogError::Malformed);
        }
        Ok(Self { events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(pcr: u8, kind: EventKind, what: &[u8]) -> Event {
        Event { pcr, kind, digest: sha256(&[what]), data: what.to_vec() }
    }

    /// A synthetic kernel: 4 KiB of requests (unmeasured), 3 pages of text
    /// and rodata with slots at awkward places, the table inside rodata,
    /// then a data page with one slot.
    struct Fake {
        whole: Vec<u8>,
        rela: (usize, usize),
    }
    const BASE: u64 = 0xffff_ffff_8000_0000;
    const MEASURED: (usize, usize) = (0x1000, 0x4000);
    const SLOTS: [u64; 7] = [0x1000, 0x1ff8, 0x1ffc + 8, 0x2ffd, 0x3008, 0x3ff8, 0x4010];

    impl Fake {
        fn new() -> Self {
            Self::with(&SLOTS)
        }
        fn with(slots: &[u64]) -> Self {
            let mut whole: Vec<u8> = (0..0x5000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
            let rela = (0x3100, 0x3100 + slots.len() * RELA_ENTRY);
            for (i, &off) in slots.iter().enumerate() {
                let addend = BASE + 0x1234 + 0x111 * i as u64;
                whole[off as usize..off as usize + 8].copy_from_slice(&addend.to_le_bytes());
                let e = &mut whole[rela.0 + i * RELA_ENTRY..][..RELA_ENTRY];
                e[..8].copy_from_slice(&(BASE + off).to_le_bytes());
                e[8..16].copy_from_slice(&u64::from(R_X86_64_RELATIVE).to_le_bytes());
                e[16..].copy_from_slice(&addend.to_le_bytes());
            }
            Self { whole, rela }
        }
        /// What a loader does: every slot gets `addend + slide`.
        fn load(&self, slide: u64) -> Vec<u8> {
            let mut m = self.whole.clone();
            for e in self.whole[self.rela.0..self.rela.1].as_chunks::<RELA_ENTRY>().0 {
                let off = (u64::from_le_bytes(e[..8].try_into().unwrap()) - BASE) as usize;
                let addend = u64::from_le_bytes(e[16..].try_into().unwrap());
                m[off..off + 8].copy_from_slice(&addend.wrapping_add(slide).to_le_bytes());
            }
            m
        }
        fn view<'a>(&self, loaded: &'a [u8], slide: u64) -> LoadedImage<'a> {
            LoadedImage {
                bytes: &loaded[MEASURED.0..MEASURED.1],
                link_start: BASE + MEASURED.0 as u64,
                link_bounds: (BASE, BASE + loaded.len() as u64),
                slide,
                relocations: &loaded[self.rela.0..self.rela.1],
            }
        }
        fn file_image(&self) -> &[u8] {
            &self.whole[MEASURED.0..MEASURED.1]
        }
    }

    #[test]
    fn pcr8_is_the_same_for_every_slide_and_equals_the_files() {
        let f = Fake::new();
        let want = kernel_pcr(f.file_image());
        let (mut slide, mut state) = (0u64, 0x9e37_79b9_7f4a_7c15u64);
        let mut seen = alloc::collections::BTreeSet::new();
        for i in 0..2000u64 {
            let loaded = f.load(slide);
            let v = f.view(&loaded, slide);
            assert_eq!(v.digest(), Ok(sha256(&[f.file_image()])), "slide {slide:#x}");
            assert_eq!(v.pcr(), Ok(want), "slide {slide:#x}");
            if slide != 0 {
                assert_ne!(sha256(&[v.bytes]), sha256(&[f.file_image()]), "the raw image does depend on the slide");
            }
            seen.insert(slide);
            // Page-aligned slides as Limine picks them, and a few wild ones.
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            slide = if i % 97 == 0 { state } else { (state >> 20) & 0x3fff_f000 };
        }
        assert!(seen.len() > 1900);
    }

    #[test]
    fn a_wrongly_relocated_or_patched_image_is_refused() {
        let f = Fake::new();
        let slide = 0x1234_5000;
        let good = f.load(slide);
        // The wrong slide for the bytes: every measured slot is off.
        assert_eq!(f.view(&good, slide + 0x1000).digest(), Err(RelocError::Misapplied { index: 0 }));
        // One slot patched after loading.
        let mut bad = good.clone();
        bad[0x3008] ^= 1;
        assert_eq!(f.view(&bad, slide).digest(), Err(RelocError::Misapplied { index: 4 }));
        // A byte outside every slot: measured as it is.
        let mut bad = good.clone();
        bad[0x2000] ^= 1;
        let d = f.view(&bad, slide).digest().unwrap();
        assert_ne!(d, sha256(&[f.file_image()]));
        // A slot in writable data is not measured (it changes at run time).
        let mut data = good.clone();
        data[0x4010] ^= 0xff;
        assert_eq!(f.view(&data, slide).digest(), Ok(sha256(&[f.file_image()])));
        // An entry added to the table to hide a patch changes the digest:
        // the table is measured.
        let mut hidden = good.clone();
        hidden[f.rela.0 + 16] ^= 1; // entry 0's addend
        hidden[0x1000] ^= 1; // and its slot, to match
        let d = f.view(&hidden, slide).digest().unwrap();
        assert_ne!(d, sha256(&[f.file_image()]));
    }

    #[test]
    fn malformed_tables_are_refused() {
        let f = Fake::new();
        let slide = 0x7000;
        let good = f.load(slide);
        let entry = |m: &mut Vec<u8>, i: usize, field: usize, v: u64| {
            m[f.rela.0 + i * RELA_ENTRY + field * 8..][..8].copy_from_slice(&v.to_le_bytes());
        };
        // Not a whole number of entries.
        let mut v = f.view(&good, slide);
        v.relocations = &v.relocations[..v.relocations.len() - 1];
        assert_eq!(v.digest(), Err(RelocError::Table));
        // Not RELATIVE; RELATIVE with a symbol.
        for info in [1u64, 7, u64::from(R_X86_64_RELATIVE) | 1 << 32] {
            let mut m = good.clone();
            entry(&mut m, 2, 1, info);
            assert_eq!(f.view(&m, slide).digest(), Err(RelocError::Type { index: 2 }));
        }
        // Unsorted (two entries swapped), a repeated slot, overlapping slots.
        let mut m = good.clone();
        let (a, b) = (f.rela.0 + RELA_ENTRY, f.rela.0 + 2 * RELA_ENTRY);
        let (x, y) = (m[a..a + RELA_ENTRY].to_vec(), m[b..b + RELA_ENTRY].to_vec());
        m[a..a + RELA_ENTRY].copy_from_slice(&y);
        m[b..b + RELA_ENTRY].copy_from_slice(&x);
        assert_eq!(f.view(&m, slide).digest(), Err(RelocError::Unsorted { index: 2 }));
        let mut m = good.clone();
        entry(&mut m, 1, 0, BASE + SLOTS[0]);
        assert_eq!(f.view(&m, slide).digest(), Err(RelocError::Unsorted { index: 1 }));
        let mut m = good.clone();
        entry(&mut m, 1, 0, BASE + SLOTS[0] + 4);
        assert_eq!(f.view(&m, slide).digest(), Err(RelocError::Unsorted { index: 1 }));
        // Outside the image: below it, past its end, wrapping.
        for off in [BASE - 8, BASE + 0x5000 - 7, u64::MAX - 3, 0] {
            let mut m = good.clone();
            entry(&mut m, 6, 0, off);
            let r = f.view(&m, slide).digest();
            assert!(
                matches!(r, Err(RelocError::Outside { index: 6 } | RelocError::Unsorted { index: 6 })),
                "{off:#x}: {r:?}"
            );
        }
        let mut m = good.clone();
        entry(&mut m, 0, 0, BASE - 8);
        assert_eq!(f.view(&m, slide).digest(), Err(RelocError::Outside { index: 0 }));
        // Half inside the measured range, at either end.
        let low = Fake::with(&[0x0ffc, 0x2000]);
        assert_eq!(low.view(&low.load(slide), slide).digest(), Err(RelocError::Outside { index: 0 }));
        let high = Fake::with(&[0x2000, 0x3ffc]);
        assert_eq!(high.view(&high.load(slide), slide).digest(), Err(RelocError::Outside { index: 1 }));
        // Bounds that do not hold the measured range.
        let mut v = f.view(&good, slide);
        v.link_bounds = (BASE + 0x2000, BASE + 0x5000);
        assert_eq!(v.digest(), Err(RelocError::Bounds));
        let mut v = f.view(&good, slide);
        v.link_start = u64::MAX - 0x100;
        assert_eq!(v.digest(), Err(RelocError::Bounds));
    }

    #[test]
    fn slots_at_page_edges_and_an_empty_table() {
        // Slots straddling 4 KiB boundaries inside the range, first and
        // last bytes of the range, back to back.
        let f = Fake::with(&[0x1000, 0x1008, 0x1ffd, 0x2ff9, 0x3ff8]);
        for slide in [0u64, 0x1000, 0x3fff_f000] {
            let loaded = f.load(slide);
            assert_eq!(f.view(&loaded, slide).digest(), Ok(sha256(&[f.file_image()])));
        }
        // No relocations: the plain hash, but only at slide 0 can a real
        // image have none.
        let e = Fake::with(&[]);
        assert_eq!(e.view(&e.load(0), 0).digest(), Ok(sha256(&[e.file_image()])));
        let none = LoadedImage { bytes: &[], link_start: 0, link_bounds: (0, 0), slide: 0, relocations: &[] };
        assert_eq!(none.digest(), Ok(sha256(&[])));
    }

    #[test]
    fn kernel_pcr_is_one_extend_of_the_kernel_event() {
        let image = b"text and rodata";
        let mut bank = PcrBank::new();
        let event =
            Event { pcr: PCR_KERNEL, kind: EventKind::Kernel, digest: sha256(&[image]), data: KERNEL_EVENT.to_vec() };
        bank.extend(PCR_KERNEL, &event.template());
        assert_eq!(kernel_pcr(image), bank.read(PCR_KERNEL));
        assert_ne!(kernel_pcr(image), kernel_pcr(b"text and rodatA"));
        assert_ne!(kernel_pcr(image), [0; 32]);
    }

    #[test]
    fn extend_is_order_sensitive_and_replayable() {
        let mut bank = PcrBank::new();
        let mut log = MeasurementLog::new();
        for e in [
            ev(PCR_KERNEL, EventKind::Kernel, b"kernel"),
            ev(PCR_PROGRAMS, EventKind::Program, b"/bin/lxtest"),
            ev(PCR_SECURITY, EventKind::Invariant, b"iommu enforcing"),
        ] {
            bank.extend(e.pcr, &e.template());
            log.push(e);
        }
        assert_eq!(log.replay(log.len()).unwrap(), bank);
        assert_ne!(bank.read(PCR_KERNEL), [0; 32]);
        assert_eq!(bank.read(0), [0; 32]);
        // TPM semantics: extend(a) then extend(b) != extend(b) then extend(a).
        let (a, b) = (sha256(&[b"a"]), sha256(&[b"b"]));
        let mut x = PcrBank::new();
        x.extend(1, &a);
        x.extend(1, &b);
        let mut y = PcrBank::new();
        y.extend(1, &b);
        y.extend(1, &a);
        assert_ne!(x.read(1), y.read(1));
        // Known answer: extend of zero register with SHA-256("abc").
        let mut z = PcrBank::new();
        z.extend(0, &sha256(&[b"abc"]));
        assert_eq!(z.read(0), sha256(&[&[0u8; 32], &sha256(&[b"abc"])]));
    }

    #[test]
    fn log_round_trip_and_tamper() {
        let mut log = MeasurementLog::new();
        log.push(Event { pcr: 11, kind: EventKind::Initial, digest: [5; 32], data: b"hw".to_vec() });
        log.push(ev(11, EventKind::Key, b"ak"));
        let enc = log.encode(2);
        assert_eq!(MeasurementLog::decode(&enc).unwrap(), log);
        assert_eq!(log.replay(1).unwrap().read(11), [5; 32]);
        // A swapped description changes the replayed register.
        let mut forged = log.clone();
        forged.events[1].data = b"evil".to_vec();
        assert_ne!(forged.replay(2).unwrap(), log.replay(2).unwrap());
        assert_eq!(MeasurementLog::decode(&enc[..enc.len() - 1]), Err(LogError::Malformed));
        let mut bad = enc.clone();
        bad[8] = 30; // pcr index of event 0
        assert_eq!(MeasurementLog::decode(&bad), Err(LogError::BadPcr));
        assert_eq!(composite(&[[1; 32], [2; 32]]), sha256(&[&[1; 32], &[2; 32]]));
    }
}
