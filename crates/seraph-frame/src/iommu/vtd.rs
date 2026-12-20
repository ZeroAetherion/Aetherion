//! Intel VT-d remapping unit: legacy root/context tables, second-level page
//! tables, primary fault recording.
//!
//! Invalidation is queued (QI, ECAP.QI) whenever the unit offers it: one 4 KiB
//! queue of 256 128-bit descriptors and a status page. Every request is
//! synchronous: its descriptors, then an invalidation wait descriptor (status
//! write + fence) whose sequence number the unit writes into the status page
//! once everything before it completed; nothing returns before that. A unit
//! without QI keeps register-based invalidation (CCMD / IOTLB registers), which
//! is not allowed while QI is on.
//!
//! **Interrupt remapping** (ECAP.IR, firmware's DMAR flag and QI: see
//! [`Unit::enable`]): one table of [`intr::ENTRIES`] entries per unit, all
//! not present, so a remappable-format interrupt request is blocked unless
//! the frame wrote its entry; compatibility-format requests are blocked
//! outright (GCMD.CFI stays clear). An entry belongs to one MSI or MSI-X
//! entry of one device and is valid only for requests carrying that device's
//! source ID (SVT 01, all 16 bits): a device can raise the vectors the frame
//! gave *it*, on the CPUs the frame chose, with fixed delivery, and nothing
//! else. Entry changes are followed by an interrupt-entry-cache invalidation
//! and its wait before the caller programs the device.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::intr;
use super::{Fault, IommuError, IrqSource, alloc_zeroed, flush_lines};
use crate::addr::PageSize;
use crate::mem::PhysFrame;
use crate::mmio::{MmioRegion, Owner};

const VER: u64 = 0x00;
const CAP: u64 = 0x08;
const ECAP: u64 = 0x10;
const GCMD: u64 = 0x18;
const GSTS: u64 = 0x1c;
const RTADDR: u64 = 0x20;
const CCMD: u64 = 0x28;
const FSTS: u64 = 0x34;
const IQH: u64 = 0x80;
const IQT: u64 = 0x88;
const IQA: u64 = 0x90;
const IRTA: u64 = 0xb8;

/// FSTS: invalidation queue error, invalidation completion error,
/// invalidation time-out error (all RW1C).
const IQE: u32 = 1 << 4;
const ICE: u32 = 1 << 5;
const ITE: u32 = 1 << 6;
/// ECAP.QI; CAP.DWD / CAP.DRD (IOTLB invalidation may drain writes / reads).
const ECAP_QI: u64 = 1 << 1;
/// ECAP.IR (interrupt remapping) / ECAP.EIM (32-bit x2APIC destinations).
const ECAP_IR: u64 = 1 << 3;
const ECAP_EIM: u64 = 1 << 4;
const CAP_DWD: u64 = 1 << 54;
const CAP_DRD: u64 = 1 << 55;
/// One page of 16-byte descriptors (IQA.QS = 0, IQA.DW = 0: 128-bit).
const QUEUE_BYTES: u64 = 4096;
const DESC_BYTES: u64 = 16;

const TES: u32 = 1 << 31;
const RTPS: u32 = 1 << 30;
const WBFS: u32 = 1 << 27;
/// GCMD.QIE / GSTS.QIES (same bit).
const QIES: u32 = 1 << 26;
/// GCMD.IRE / GSTS.IRES (same bit).
const IRES: u32 = 1 << 25;
/// GCMD.SIRTP / GSTS.IRTPS (same bit; one-shot like SRTP).
const IRTPS: u32 = 1 << 24;
/// GCMD.CFI / GSTS.CFIS: compatibility-format interrupts pass. Never set.
const CFIS: u32 = 1 << 23;
/// GSTS bits that mirror persistent GCMD enables.
const PERSISTENT: u32 = TES | QIES | IRES | CFIS;

const REG_BYTES: u64 = 0x1000;

/// Poll `f` for a few seconds of TSC time.
pub(super) fn wait(mut f: impl FnMut() -> bool) -> bool {
    let start = crate::cpu::rdtsc();
    loop {
        if f() {
            return true;
        }
        if crate::cpu::rdtsc().wrapping_sub(start) > 20_000_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// A 128-bit invalidation descriptor (low, high quadword).
pub(super) type Desc = [u64; 2];

/// Context-cache invalidation, global granularity (type 1, G = 01).
pub(super) const fn desc_context_global() -> Desc {
    [0x1 | (1 << 4), 0]
}

/// IOTLB invalidation, global granularity (type 2, G = 01), draining writes
/// (DW, bit 6) and reads (DR, bit 7) where the unit can.
pub(super) const fn desc_iotlb_global(drain_writes: bool, drain_reads: bool) -> Desc {
    [0x2 | (1 << 4) | ((drain_writes as u64) << 6) | ((drain_reads as u64) << 7), 0]
}

/// Invalidation wait (type 5): status write (SW, bit 5) of `data` to the
/// dword at `status`, fence (FN, bit 6: nothing after it starts before
/// everything before it completed).
pub(super) const fn desc_wait(status: u64, data: u32) -> Desc {
    [0x5 | (1 << 5) | (1 << 6) | ((data as u64) << 32), status & !3]
}

/// The invalidation queue: descriptors at `ring`, the wait status at offset 0
/// of `status`.
struct Queue {
    ring: PhysFrame,
    status: PhysFrame,
    tail: u64,
    seq: u32,
    waits: u64,
}

/// One live (or retired) entry of the remapping table.
struct IrEntry {
    /// The device (its BDF) the entry belongs to.
    owner: u16,
    source: IrqSource,
    /// Cleared, but its invalidation failed: the unit may still hold a cached
    /// copy, so the index is never handed out again.
    stale: bool,
}

/// The unit's interrupt remapping table.
struct Remap {
    table: PhysFrame,
    /// IRTA.EIME: destinations are 32-bit x2APIC IDs.
    eim: bool,
    /// Entries by index (everything else in the table is zero).
    entries: BTreeMap<u16, IrEntry>,
    invalidations: u64,
}

impl Remap {
    fn index_of(&self, owner: u16, source: IrqSource) -> Option<u16> {
        self.entries.iter().find(|(_, e)| !e.stale && e.owner == owner && e.source == source).map(|(&i, _)| i)
    }

    /// The lowest index nothing holds.
    fn free_index(&self) -> Option<u16> {
        let mut next = 0u16;
        for &i in self.entries.keys() {
            if i != next {
                break;
            }
            next = next.checked_add(1)?;
        }
        Some(next)
    }
}

pub(super) struct Unit {
    regs: MmioRegion,
    version: u32,
    cap: u64,
    ecap: u64,
    root: PhysFrame,
    contexts: BTreeMap<u8, PhysFrame>,
    flush: bool,
    iotlb: u64,
    fro: u64,
    nfr: u64,
    queue: Option<Queue>,
    remap: Option<Remap>,
}

impl Unit {
    /// Bring the unit up in default deny. With `remap_interrupts` (firmware's
    /// DMAR says the platform supports it), a unit that has ECAP.IR and
    /// queued invalidation remaps interrupts too: every request is blocked
    /// until [`set_irte`](Self::set_irte) writes its entry. `x2apic` (the
    /// local APICs run in x2APIC mode) selects 32-bit destinations where the
    /// unit has ECAP.EIM. Without ECAP.IR nothing about interrupts changes
    /// (MSIs pass untranslated, as before).
    pub(super) fn enable(base: u64, remap_interrupts: bool, x2apic: bool) -> Result<Self, IommuError> {
        let regs = MmioRegion::claim(base, REG_BYTES, Owner::Iommu).map_err(IommuError::Mmio)?;
        let version = regs.read32(VER).unwrap_or(0);
        let cap = regs.read64(CAP).unwrap_or(0);
        let ecap = regs.read64(ECAP).unwrap_or(0);
        let fro = ((cap >> 24) & 0x3ff) * 16;
        let nfr = ((cap >> 40) & 0xff) + 1;
        let iro = ((ecap >> 8) & 0x3ff) * 16;
        if version == u32::MAX || fro == 0 || fro + nfr * 16 > REG_BYTES || iro + 16 > REG_BYTES {
            return Err(IommuError::Unsupported("register layout"));
        }
        if (cap >> 8) & 0b110 == 0 {
            return Err(IommuError::Unsupported("no 39/48-bit guest address width"));
        }
        let root = alloc_zeroed(PageSize::Size4K)?;
        let mut unit = Self {
            regs,
            version,
            cap,
            ecap,
            root,
            contexts: BTreeMap::new(),
            flush: ecap & 1 == 0,
            iotlb: iro + 8,
            fro,
            nfr,
            queue: None,
            remap: None,
        };
        // Firmware may have left translation, interrupt remapping or queued
        // invalidation on: turn them off (its tables and queue are not ours;
        // QI goes off last, and only once it is idle).
        if unit.gsts() & QIES != 0
            && !wait(|| {
                let (h, t) = (unit.regs.read64(IQH), unit.regs.read64(IQT));
                (h.is_some() && h == t) || unit.regs.read32(FSTS).unwrap_or(0) & (IQE | ITE) != 0
            })
        {
            return Err(IommuError::Timeout);
        }
        for bit in [TES, IRES, CFIS, QIES] {
            if unit.gsts() & bit != 0 {
                unit.command(0, bit);
                if !wait(|| unit.gsts() & bit == 0) {
                    return Err(IommuError::Timeout);
                }
            }
        }
        unit.regs.write32(FSTS, IQE | ICE | ITE);
        if ecap & ECAP_QI != 0 {
            unit.enable_queue()?;
        }
        if unit.flush {
            flush_lines(&unit.root, 0, 4096);
        }
        unit.regs.write64(RTADDR, unit.root.start());
        unit.command(RTPS, 0);
        if !wait(|| unit.gsts() & RTPS != 0) {
            return Err(IommuError::Timeout);
        }
        unit.invalidate_all()?;
        if remap_interrupts && ecap & ECAP_IR != 0 && unit.queue.is_some() {
            unit.enable_remapping(x2apic && ecap & ECAP_EIM != 0)?;
        }
        let mut stale = Vec::new();
        unit.drain(0, 0, &mut stale);
        unit.command(TES, 0);
        if !wait(|| unit.gsts() & TES != 0) {
            return Err(IommuError::Timeout);
        }
        Ok(unit)
    }

    pub(super) fn version(&self) -> u32 {
        self.version
    }

    pub(super) fn cap(&self) -> u64 {
        self.cap
    }

    pub(super) fn ecap(&self) -> u64 {
        self.ecap
    }

    pub(super) fn coherent(&self) -> bool {
        !self.flush
    }

    /// Invalidation is queued (QI on).
    pub(super) fn queued(&self) -> bool {
        self.queue.is_some()
    }

    /// Invalidation wait descriptors completed so far.
    pub(super) fn queued_waits(&self) -> u64 {
        self.queue.as_ref().map_or(0, |q| q.waits)
    }

    /// Point IQA at a fresh, zeroed queue (tail 0) and set QIE.
    fn enable_queue(&mut self) -> Result<(), IommuError> {
        let ring = alloc_zeroed(PageSize::Size4K)?;
        let status = alloc_zeroed(PageSize::Size4K)?;
        if self.flush {
            flush_lines(&ring, 0, QUEUE_BYTES);
            flush_lines(&status, 0, 64);
        }
        self.regs.write64(IQT, 0);
        // QS = 0 (one page), DW = 0 (128-bit descriptors).
        self.regs.write64(IQA, ring.start());
        self.command(QIES, 0);
        if !wait(|| self.gsts() & QIES != 0) {
            // The unit never took the queue but may still point at it: the
            // frames are not `free`d, so they stay owned (leaked), never
            // released.
            return Err(IommuError::Timeout);
        }
        self.queue = Some(Queue { ring, status, tail: 0, seq: 0, waits: 0 });
        Ok(())
    }

    /// Queue `descs` and a wait descriptor, then wait for its status write.
    /// A descriptor the unit refuses (IQE) is replaced by the wait so the
    /// queue drains, and the request fails; so does a time-out (ITE / ICE,
    /// never expected: no device-TLB invalidations are issued).
    fn submit(&mut self, descs: &[Desc]) -> Result<(), IommuError> {
        let flush = self.flush;
        let Some(q) = self.queue.as_mut() else { return Err(IommuError::Unsupported("queued invalidation")) };
        // Synchronous use keeps the queue empty between requests: never more
        // than a few descriptors in a 256-entry ring.
        if (descs.len() as u64 + 1) * DESC_BYTES >= QUEUE_BYTES {
            return Err(IommuError::Unsupported("invalidation batch"));
        }
        q.seq = q.seq.wrapping_add(1).max(1);
        let seq = q.seq;
        q.status.write_u32(0, 0);
        if flush {
            flush_lines(&q.status, 0, 4);
        }
        let done = desc_wait(q.status.start(), seq);
        for d in descs.iter().chain(core::iter::once(&done)) {
            q.ring.write_u64(q.tail, d[0]);
            q.ring.write_u64(q.tail + 8, d[1]);
            if flush {
                flush_lines(&q.ring, q.tail, DESC_BYTES);
            }
            q.tail = (q.tail + DESC_BYTES) % QUEUE_BYTES;
        }
        self.regs.write64(IQT, q.tail);
        let (regs, q) = (&self.regs, &*q);
        let completed = || {
            if flush {
                flush_lines(&q.status, 0, 4);
            }
            q.status.read_u32(0) == Some(seq)
        };
        let mut errors = 0;
        let ok = wait(|| {
            errors = regs.read32(FSTS).unwrap_or(0) & (IQE | ICE | ITE);
            errors != 0 || completed()
        });
        if errors & IQE != 0 {
            // The head stops at the refused descriptor: overwrite it with this
            // request's wait, clear IQE, and let the queue drain.
            let head = regs.read64(IQH).unwrap_or(0) & (QUEUE_BYTES - DESC_BYTES);
            q.ring.write_u64(head, done[0]);
            q.ring.write_u64(head + 8, done[1]);
            if flush {
                flush_lines(&q.ring, head, DESC_BYTES);
            }
            regs.write32(FSTS, IQE);
            wait(completed);
        } else if errors != 0 {
            regs.write32(FSTS, errors);
        }
        if errors != 0 {
            return Err(IommuError::InvalidationFailed);
        }
        if !ok {
            return Err(IommuError::Timeout);
        }
        if let Some(q) = self.queue.as_mut() {
            q.waits += 1;
        }
        Ok(())
    }

    /// Point IRTA at a fresh table of not-present entries, latch it (SIRTP),
    /// drop whatever the interrupt entry cache holds, and set IRE. On a
    /// failure the unit may hold the table's address: its frame is never
    /// released (dropped, it stays owned).
    fn enable_remapping(&mut self, eim: bool) -> Result<(), IommuError> {
        let table = alloc_zeroed(PageSize::Size2M)?;
        if self.flush {
            flush_lines(&table, 0, u64::from(intr::ENTRIES) * intr::ENTRY_BYTES);
        }
        self.regs.write64(IRTA, intr::irta(table.start(), eim));
        self.command(IRTPS, 0);
        if !wait(|| self.gsts() & IRTPS != 0) {
            return Err(IommuError::Timeout);
        }
        self.submit(&[intr::desc_iec_global()])?;
        self.command(IRES, 0);
        if !wait(|| self.gsts() & IRES != 0) {
            return Err(IommuError::Timeout);
        }
        // Compatibility-format requests stay blocked: CFI was cleared with
        // the firmware's other enables and `command` never sets it.
        if self.gsts() & CFIS != 0 {
            return Err(IommuError::Unsupported("compatibility-format interrupts cannot be blocked"));
        }
        self.remap = Some(Remap { table, eim, entries: BTreeMap::new(), invalidations: 0 });
        Ok(())
    }

    /// Interrupts are remapped (IRE on).
    pub(super) fn remaps_interrupts(&self) -> bool {
        self.remap.is_some()
    }

    /// Remapping destinations are 32-bit x2APIC IDs (IRTA.EIME).
    pub(super) fn remap_x2apic(&self) -> bool {
        self.remap.as_ref().is_some_and(|r| r.eim)
    }

    /// (devices holding live entries, live entries, entry invalidations).
    pub(super) fn ir_counts(&self) -> (usize, usize, u64) {
        let Some(r) = &self.remap else { return (0, 0, 0) };
        let mut owners: Vec<u16> = r.entries.values().filter(|e| !e.stale).map(|e| e.owner).collect();
        let live = owners.len();
        owners.sort_unstable();
        owners.dedup();
        (owners.len(), live, r.invalidations)
    }

    /// Indices of `owner`'s live entries, ascending.
    pub(super) fn ir_indices_of(&self, owner: u16) -> Vec<u16> {
        self.remap.as_ref().map_or(Vec::new(), |r| {
            r.entries.iter().filter(|(_, e)| !e.stale && e.owner == owner).map(|(&i, _)| i).collect()
        })
    }

    /// Write entry `index`: not present first, then the high quadword (the
    /// source ID check), then the low one, so the entry is never present
    /// with another entry's (or no) source validation.
    fn write_irte(&self, index: u16, entry: [u64; 2]) {
        let Some(r) = &self.remap else { return };
        let off = u64::from(index) * intr::ENTRY_BYTES;
        r.table.write_u64(off, 0);
        if self.flush {
            flush_lines(&r.table, off, 8);
        }
        r.table.write_u64(off + 8, entry[1]);
        r.table.write_u64(off, entry[0]);
        if self.flush {
            flush_lines(&r.table, off, intr::ENTRY_BYTES);
        }
    }

    /// Drop the unit's cached copy of entry `index`, completed on return.
    fn invalidate_irte(&mut self, index: u16) -> Result<(), IommuError> {
        self.submit(&[intr::desc_iec_index(index)])?;
        if let Some(r) = self.remap.as_mut() {
            r.invalidations += 1;
        }
        Ok(())
    }

    /// Give `source` of device `owner` an entry delivering `vector` to the
    /// CPU with APIC ID `apic_id`, valid only for requests whose source ID is
    /// `sid`, and return its index. The entry is live and no older copy
    /// cached when this returns. A source that has an entry keeps its index.
    pub(super) fn set_irte(
        &mut self,
        owner: u16,
        sid: u16,
        source: IrqSource,
        apic_id: u32,
        vector: u8,
    ) -> Result<u16, IommuError> {
        let Some(r) = self.remap.as_mut() else { return Err(IommuError::Unsupported("interrupt remapping")) };
        let entry = intr::irte(apic_id, vector, sid, r.eim)
            .ok_or(IommuError::Unsupported("APIC ID above 255 (no ECAP.EIM)"))?;
        let index = match r.index_of(owner, source) {
            Some(i) => i,
            None => {
                let i = r.free_index().ok_or(IommuError::BadIrqIndex)?;
                r.entries.insert(i, IrEntry { owner, source, stale: false });
                i
            }
        };
        self.write_irte(index, entry);
        if let Err(e) = self.invalidate_irte(index) {
            // Not usable, and never handed out again.
            self.retire(index);
            return Err(e);
        }
        Ok(index)
    }

    /// Clear `index` in the table and keep it reserved.
    fn retire(&mut self, index: u16) {
        self.write_irte(index, [0, 0]);
        if let Some(e) = self.remap.as_mut().and_then(|r| r.entries.get_mut(&index)) {
            e.stale = true;
        }
    }

    /// Take `source`'s entry away: not present, invalidated, and only then
    /// free for another source. A failed invalidation keeps the index
    /// reserved for good.
    pub(super) fn clear_irte(&mut self, owner: u16, source: IrqSource) -> Result<(), IommuError> {
        let Some(index) = self.remap.as_ref().and_then(|r| r.index_of(owner, source)) else { return Ok(()) };
        self.retire(index);
        self.invalidate_irte(index)?;
        if let Some(r) = self.remap.as_mut() {
            r.entries.remove(&index);
            if r.entries.is_empty() {
                // An emptied map keeps its root node: give the heap block back.
                r.entries = BTreeMap::new();
            }
        }
        Ok(())
    }

    /// Global context-cache and IOTLB invalidation, completed on return.
    fn invalidate_all(&mut self) -> Result<(), IommuError> {
        self.flush_write_buffer()?;
        if self.queue.is_some() {
            let iotlb = desc_iotlb_global(self.cap & CAP_DWD != 0, self.cap & CAP_DRD != 0);
            return self.submit(&[desc_context_global(), iotlb]);
        }
        self.invalidate_context()?;
        self.invalidate_iotlb()
    }

    fn gsts(&self) -> u32 {
        self.regs.read32(GSTS).unwrap_or(0)
    }

    /// Write GCMD keeping the persistent enables, plus `set`, minus `clear`.
    /// (SRTP/WBF share bit positions with their RTPS/WBFS status bits.)
    fn command(&self, set: u32, clear: u32) {
        let keep = self.gsts() & PERSISTENT & !clear;
        self.regs.write32(GCMD, keep | set);
    }

    fn flush_write_buffer(&self) -> Result<(), IommuError> {
        if self.cap & (1 << 4) == 0 {
            return Ok(());
        }
        self.command(WBFS, 0);
        wait(|| self.gsts() & WBFS == 0).then_some(()).ok_or(IommuError::Timeout)
    }

    /// Register-based (no QI): global context-cache invalidation.
    fn invalidate_context(&self) -> Result<(), IommuError> {
        // ICC | global invalidation request.
        self.regs.write64(CCMD, (1 << 63) | (1 << 61));
        wait(|| self.regs.read64(CCMD).is_some_and(|v| v & (1 << 63) == 0)).then_some(()).ok_or(IommuError::Timeout)
    }

    /// Global IOTLB invalidation (drain reads and writes), synchronous.
    pub(super) fn invalidate_iotlb(&mut self) -> Result<(), IommuError> {
        self.flush_write_buffer()?;
        if self.queue.is_some() {
            let iotlb = desc_iotlb_global(self.cap & CAP_DWD != 0, self.cap & CAP_DRD != 0);
            return self.submit(&[iotlb]);
        }
        self.regs.write64(self.iotlb, (1 << 63) | (1 << 60) | (1 << 49) | (1 << 48));
        wait(|| self.regs.read64(self.iotlb).is_some_and(|v| v & (1 << 63) == 0))
            .then_some(())
            .ok_or(IommuError::Timeout)
    }

    fn write_entry(&self, frame: &PhysFrame, off: u64, lo: u64, hi: u64) {
        // High half first: the present bit (lo bit 0) goes live last.
        frame.write_u64(off + 8, hi);
        frame.write_u64(off, lo);
        if self.flush {
            flush_lines(frame, off, 16);
        }
    }

    pub(super) fn attach(&mut self, bdf: u16, root: u64, levels: u32, id: u16) -> Result<(), IommuError> {
        let (bus, devfn) = ((bdf >> 8) as u8, u64::from(bdf & 0xff));
        if !self.contexts.contains_key(&bus) {
            let table = alloc_zeroed(PageSize::Size4K)?;
            if self.flush {
                flush_lines(&table, 0, 4096);
            }
            self.write_entry(&self.root, u64::from(bus) * 16, table.start() | 1, 0);
            self.contexts.insert(bus, table);
        }
        let aw = if levels == 4 { 2 } else { 1 };
        let ctx = &self.contexts[&bus];
        // TT = 00: untranslated requests walk the second-level tables.
        self.write_entry(ctx, devfn * 16, root | 1, aw | (u64::from(id) << 8));
        self.invalidate_all()
    }

    pub(super) fn detach(&mut self, bdf: u16) -> Result<(), IommuError> {
        let (bus, devfn) = ((bdf >> 8) as u8, u64::from(bdf & 0xff));
        if let Some(ctx) = self.contexts.get(&bus) {
            ctx.write_u64(devfn * 16, 0);
            ctx.write_u64(devfn * 16 + 8, 0);
            if self.flush {
                flush_lines(ctx, devfn * 16, 16);
            }
        }
        self.invalidate_all()
    }

    /// Read and clear every primary fault record.
    pub(super) fn drain(&mut self, unit: usize, segment: u16, out: &mut Vec<Fault>) {
        for i in 0..self.nfr {
            let rec = self.fro + i * 16;
            let Some(hi) = self.regs.read64(rec + 8) else { continue };
            if hi & (1 << 63) == 0 {
                continue;
            }
            let lo = self.regs.read64(rec).unwrap_or(0);
            out.push(Fault {
                unit,
                segment,
                source: hi as u16,
                address: lo & !0xfff,
                write: hi & (1 << 62) == 0,
                reason: (hi >> 32) as u8,
            });
            self.regs.write32(rec + 12, 1 << 31); // F is RW1C
        }
        self.regs.write32(FSTS, 1); // PFO is RW1C
    }
}
