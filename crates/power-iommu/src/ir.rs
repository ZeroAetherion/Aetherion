//! VT-d interrupt remapping as a remapping unit judges it.
//!
//! The frame writes the entries (`seraph_frame::iommu::intr`); this is the
//! other side, written independently from the specification's field layout:
//! how an interrupt request (a write into the MSI window) is decoded, which
//! entry it names, and whether that entry lets it through. It gives the
//! fault log its text, the self-tests their expectations, and the host tests
//! a second opinion on every encoding the frame produces.

/// First address of the interrupt (MSI) window.
pub const MSI_WINDOW: u64 = 0xfee0_0000;
/// One past its last address.
pub const MSI_WINDOW_END: u64 = 0xfef0_0000;

/// Fault reasons of interrupt requests (VT-d fault recording, `0x20..=0x26`).
pub mod reason {
    /// Reserved field set in a remappable-format request.
    pub const REQUEST_RESERVED: u8 = 0x20;
    /// The index is beyond the table.
    pub const INDEX_BEYOND_TABLE: u8 = 0x21;
    /// The entry is not present.
    pub const NOT_PRESENT: u8 = 0x22;
    /// The table (or the entry) cannot be read.
    pub const TABLE_INVALID: u8 = 0x23;
    /// Reserved field set in a present entry.
    pub const ENTRY_RESERVED: u8 = 0x24;
    /// A compatibility-format request while those are blocked.
    pub const COMPATIBILITY_BLOCKED: u8 = 0x25;
    /// The request's source ID fails the entry's validation.
    pub const SOURCE_ID: u8 = 0x26;
}

/// Whether a VT-d fault reason is an interrupt request's (not a DMA fault).
pub fn is_interrupt_reason(reason: u8) -> bool {
    (reason::REQUEST_RESERVED..=reason::SOURCE_ID).contains(&reason)
}

/// The interrupt index a VT-d interrupt fault record names (fault
/// information bits 63:48, which the frame reports as the fault address).
pub fn fault_index(address: u64) -> u16 {
    (address >> 48) as u16
}

/// An interrupt request, decoded from the MSI address and data it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Compatibility format (address bit 4 clear): the request itself names
    /// destination, vector and delivery mode.
    Compatibility {
        /// Destination APIC ID (address bits 19:12).
        apic_id: u8,
        /// Vector (data bits 7:0).
        vector: u8,
        /// Delivery mode (data bits 10:8: 0 fixed, 1 lowest priority, 2 SMI,
        /// 4 NMI, 5 INIT, 7 ExtINT).
        delivery: u8,
    },
    /// Remappable format (address bit 4 set): the request names an entry.
    Remappable {
        /// Handle (address bits 19:5, and bit 2 as bit 15).
        handle: u16,
        /// Subhandle valid (address bit 3): the data's low 16 bits are added
        /// to the handle.
        shv: bool,
        /// The entry named: handle, plus the subhandle with SHV.
        index: u32,
        /// Data bits 31:16 are set with SHV (reserved: the request faults).
        reserved: bool,
    },
}

impl Request {
    /// Decode a write of `data` to `address`; `None` outside the MSI window.
    pub fn decode(address: u64, data: u32) -> Option<Self> {
        if !(MSI_WINDOW..MSI_WINDOW_END).contains(&address) {
            return None;
        }
        if address & (1 << 4) == 0 {
            return Some(Self::Compatibility {
                apic_id: (address >> 12) as u8,
                vector: data as u8,
                delivery: ((data >> 8) & 7) as u8,
            });
        }
        let handle = (((address >> 5) & 0x7fff) | (((address >> 2) & 1) << 15)) as u16;
        let shv = address & (1 << 3) != 0;
        let index = u32::from(handle) + if shv { data & 0xffff } else { 0 };
        Some(Self::Remappable { handle, shv, index, reserved: shv && data >> 16 != 0 })
    }
}

/// How an entry validates a request's source ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validation {
    /// SVT 00: none. Any device may use the entry.
    None,
    /// SVT 01: the source ID must equal `sid` except for the function bits
    /// `sq` leaves out (0: all 16 bits compared).
    SourceId {
        /// The expected requester ID.
        sid: u16,
        /// SQ, 0..=3.
        sq: u8,
    },
    /// SVT 10: the source's bus must lie in `start..=end`.
    Bus {
        /// SID bits 15:8.
        start: u8,
        /// SID bits 7:0.
        end: u8,
    },
    /// SVT 11: reserved. Nothing passes.
    Reserved,
}

impl Validation {
    /// Whether a request from `source` passes.
    pub fn admits(self, source: u16) -> bool {
        match self {
            Self::None => true,
            Self::SourceId { sid, sq } => {
                let mask = [0xffff, 0xfffb, 0xfff9, 0xfff8][usize::from(sq & 3)];
                sid & mask == source & mask
            }
            Self::Bus { start, end } => (start..=end).contains(&((source >> 8) as u8)),
            Self::Reserved => false,
        }
    }
}

/// An interrupt remapping table entry (remapped format), decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Irte {
    /// Present.
    pub present: bool,
    /// Fault processing disabled (blocked requests are not logged).
    pub fault_disable: bool,
    /// Logical destination mode (false: physical).
    pub logical: bool,
    /// Redirection hint.
    pub redirection_hint: bool,
    /// Level triggered (false: edge).
    pub level: bool,
    /// Delivery mode (0 fixed, 1 lowest priority, 2 SMI, 4 NMI, 5 INIT,
    /// 7 ExtINT).
    pub delivery: u8,
    /// Posted format (IM): not a remapped entry.
    pub posted: bool,
    /// Vector.
    pub vector: u8,
    /// Destination field (bits 63:32) as written.
    pub destination: u32,
    /// Source validation.
    pub validation: Validation,
    /// A reserved bit is set.
    pub reserved: bool,
}

impl Irte {
    /// Decode the entry's two quadwords.
    pub fn decode(entry: [u64; 2]) -> Self {
        let [lo, hi] = entry;
        let (sid, sq) = (hi as u16, ((hi >> 16) & 3) as u8);
        Self {
            present: lo & 1 != 0,
            fault_disable: lo & (1 << 1) != 0,
            logical: lo & (1 << 2) != 0,
            redirection_hint: lo & (1 << 3) != 0,
            level: lo & (1 << 4) != 0,
            delivery: ((lo >> 5) & 7) as u8,
            posted: lo & (1 << 15) != 0,
            vector: (lo >> 16) as u8,
            destination: (lo >> 32) as u32,
            validation: match (hi >> 18) & 3 {
                0 => Validation::None,
                1 => Validation::SourceId { sid, sq },
                2 => Validation::Bus { start: (sid >> 8) as u8, end: sid as u8 },
                _ => Validation::Reserved,
            },
            // Low: bits 14:12 and 31:24; high: everything above SVT.
            reserved: lo & 0xff00_7000 != 0 || hi >> 20 != 0,
        }
    }

    /// The destination APIC ID: the whole field with x2APIC destinations
    /// (`eim`), else its bits 15:8.
    pub fn apic_id(&self, eim: bool) -> u32 {
        if eim { self.destination } else { (self.destination >> 8) & 0xff }
    }
}

/// What the unit does with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Delivered as the entry (or, in compatibility format with CFI set, the
    /// request) says.
    Deliver {
        /// Destination APIC ID.
        apic_id: u32,
        /// Vector.
        vector: u8,
        /// Delivery mode.
        delivery: u8,
    },
    /// Blocked with this fault [`reason`].
    Blocked(u8),
}

/// A unit's interrupt remapping set-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    /// Entries in the table.
    pub entries: u32,
    /// Destinations are x2APIC IDs (IRTA.EIME).
    pub eim: bool,
    /// Compatibility-format requests pass (GCMD.CFI). Aetherion never sets
    /// it; with `eim` they are blocked whatever it says.
    pub cfi: bool,
}

impl Unit {
    /// Judge a write of `data` to `address` by the device with requester ID
    /// `source`, reading entries through `table`. `None`: not an interrupt
    /// request (outside the MSI window).
    pub fn judge(&self, table: impl Fn(u32) -> [u64; 2], address: u64, data: u32, source: u16) -> Option<Verdict> {
        Some(match Request::decode(address, data)? {
            Request::Compatibility { apic_id, vector, delivery } if self.cfi && !self.eim => {
                Verdict::Deliver { apic_id: u32::from(apic_id), vector, delivery }
            }
            Request::Compatibility { .. } => Verdict::Blocked(reason::COMPATIBILITY_BLOCKED),
            Request::Remappable { reserved: true, .. } => Verdict::Blocked(reason::REQUEST_RESERVED),
            Request::Remappable { index, .. } if index >= self.entries => Verdict::Blocked(reason::INDEX_BEYOND_TABLE),
            Request::Remappable { index, .. } => {
                let e = Irte::decode(table(index));
                if !e.present {
                    Verdict::Blocked(reason::NOT_PRESENT)
                } else if e.reserved || e.posted {
                    Verdict::Blocked(reason::ENTRY_RESERVED)
                } else if !e.validation.admits(source) {
                    Verdict::Blocked(reason::SOURCE_ID)
                } else {
                    Verdict::Deliver { apic_id: e.apic_id(self.eim), vector: e.vector, delivery: e.delivery }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use seraph_frame::iommu::intr;

    const NIC: u16 = 0x0010; // 00:02.0
    const EDU: u16 = 0x0018; // 00:03.0

    /// A table as the frame leaves it: zero but for the entries written.
    fn table(entries: &[(u16, [u64; 2])]) -> impl Fn(u32) -> [u64; 2] + use<> {
        let map: BTreeMap<u32, [u64; 2]> = entries.iter().map(|&(i, e)| (u32::from(i), e)).collect();
        move |i| map.get(&i).copied().unwrap_or([0, 0])
    }

    fn unit(eim: bool) -> Unit {
        Unit { entries: intr::ENTRIES, eim, cfi: false }
    }

    #[test]
    fn frame_irte_decodes_as_fixed_physical_and_sid_verified() {
        for (apic, eim) in [(3u32, false), (0xfe, false), (3, true), (0x1_0003, true)] {
            let e = Irte::decode(intr::irte(apic, 0x41, EDU, eim).unwrap());
            assert!(e.present && !e.fault_disable && !e.logical && !e.redirection_hint && !e.level);
            assert!(!e.posted && !e.reserved);
            assert_eq!((e.delivery, e.vector, e.apic_id(eim)), (0, 0x41, apic));
            assert_eq!(e.validation, Validation::SourceId { sid: EDU, sq: 0 });
        }
        assert_eq!(intr::irte(0x100, 0x41, EDU, false), None, "no 8-bit name for APIC ID 256");
        assert!(!Irte::decode([0, 0]).present, "a zeroed table is all not present");
    }

    #[test]
    fn frame_message_names_its_entry_in_remappable_format() {
        for index in [0u16, 1, 2, 0x1f, 0x7fff, 0x8000, 0xabcd, 0xffff] {
            let (address, data) = intr::msi_message(index);
            assert_eq!(
                Request::decode(address, data),
                Some(Request::Remappable { handle: index, shv: true, index: u32::from(index), reserved: false })
            );
            assert_eq!(address >> 20, 0xfee);
            assert_eq!(address & 0b11, 0, "bits 1:0 are don't-care: left clear");
        }
        assert_eq!(intr::msi_message(0), (0xfee0_0018, 0));
        assert_eq!(Request::decode(0xfed0_0000, 0), None);
        assert_eq!(Request::decode(0xfef0_0000, 0), None);
        assert_eq!(Request::decode(0x1_fee0_0010, 0), None, "above 4 GiB is memory, not an interrupt");
    }

    #[test]
    fn source_validation() {
        let all = Validation::SourceId { sid: EDU, sq: 0 };
        assert!(all.admits(EDU));
        for other in [NIC, EDU ^ 1, EDU ^ 0x8, EDU ^ 0x100, 0xffff, 0] {
            assert!(!all.admits(other), "{other:#x} passed a full source-ID check");
        }
        // SQ leaves function bits out (never used by the frame).
        assert!(Validation::SourceId { sid: 0x0018, sq: 1 }.admits(0x001c));
        assert!(!Validation::SourceId { sid: 0x0018, sq: 1 }.admits(0x001a));
        assert!(Validation::SourceId { sid: 0x0018, sq: 2 }.admits(0x001e));
        assert!(!Validation::SourceId { sid: 0x0018, sq: 2 }.admits(0x0019));
        assert!(Validation::SourceId { sid: 0x0018, sq: 3 }.admits(0x001f));
        assert!(!Validation::SourceId { sid: 0x0018, sq: 3 }.admits(0x0020));
        let bus = Validation::Bus { start: 2, end: 4 };
        assert!(bus.admits(0x0200) && bus.admits(0x04ff));
        assert!(!bus.admits(0x01ff) && !bus.admits(0x0500));
        assert!(Validation::None.admits(0x1234));
        assert!(!Validation::Reserved.admits(EDU));
        // The SVT / SQ / SID fields of the high quadword.
        assert_eq!(Irte::decode([1, 0x0004_0018]).validation, all);
        assert_eq!(Irte::decode([1, 0x0005_0018]).validation, Validation::SourceId { sid: EDU, sq: 1 });
        assert_eq!(Irte::decode([1, 0x0008_0204]).validation, bus);
        assert_eq!(Irte::decode([1, 0x000c_0018]).validation, Validation::Reserved);
        assert_eq!(Irte::decode([1, 0x0000_0018]).validation, Validation::None);
    }

    #[test]
    fn only_the_owner_reaches_its_entry() {
        // The NIC's MSI-X entry at index 0, edu's MSI at index 1, cpu 2 / 3.
        let t = table(&[(0, intr::irte(2, 0x41, NIC, false).unwrap()), (1, intr::irte(3, 0x42, EDU, false).unwrap())]);
        let u = unit(false);
        let msg = intr::msi_message;
        let judge = |(address, data): (u64, u32), source| u.judge(&t, address, data, source).unwrap();
        assert_eq!(judge(msg(0), NIC), Verdict::Deliver { apic_id: 2, vector: 0x41, delivery: 0 });
        assert_eq!(judge(msg(1), EDU), Verdict::Deliver { apic_id: 3, vector: 0x42, delivery: 0 });
        // A device naming another device's entry: the source-ID check.
        assert_eq!(judge(msg(0), EDU), Verdict::Blocked(reason::SOURCE_ID));
        assert_eq!(judge(msg(1), NIC), Verdict::Blocked(reason::SOURCE_ID));
        // An entry nobody was given, the last one, and one past a short table.
        assert_eq!(judge(msg(2), EDU), Verdict::Blocked(reason::NOT_PRESENT));
        assert_eq!(judge(msg(0xffff), EDU), Verdict::Blocked(reason::NOT_PRESENT));
        let short = Unit { entries: 256, ..u };
        assert_eq!(short.judge(&t, msg(256).0, 0, EDU), Some(Verdict::Blocked(reason::INDEX_BEYOND_TABLE)));
        // The subhandle moves the index, never the source: whatever entry
        // edu reaches for from its own handle is judged against edu.
        let (own, _) = msg(1);
        assert_eq!(u.judge(&t, own, 0xfffe, EDU), Some(Verdict::Blocked(reason::NOT_PRESENT)));
        assert_eq!(u.judge(&t, own, 0xffff, EDU), Some(Verdict::Blocked(reason::INDEX_BEYOND_TABLE)));
        assert_eq!(u.judge(&t, msg(0).0, 1, NIC), Some(Verdict::Blocked(reason::SOURCE_ID)));
        assert_eq!(u.judge(&t, msg(0xffff).0, 2, EDU), Some(Verdict::Blocked(reason::INDEX_BEYOND_TABLE)));
        assert_eq!(u.judge(&t, own, 0x1_0000, EDU), Some(Verdict::Blocked(reason::REQUEST_RESERVED)));
        assert_eq!(u.judge(&t, 0x1000, 0, EDU), None, "ordinary memory");
    }

    /// The five forged requests of the self-test: what a device puts in the
    /// data word (a delivery mode, a vector) decides nothing.
    #[test]
    fn forged_delivery_modes_decide_nothing() {
        let t = table(&[(0, intr::irte(1, 0x41, NIC, false).unwrap())]);
        let forged = [0x41u32, 0x141, 0x400, 0x500, 0x741];
        for u in [unit(false), unit(true)] {
            for data in forged {
                // Compatibility format (what a plain MSI is): blocked, CFI clear.
                let compat = MSI_WINDOW | (3 << 12);
                assert_eq!(u.judge(&t, compat, data, EDU), Some(Verdict::Blocked(reason::COMPATIBILITY_BLOCKED)));
                // Remappable format, SHV: the data is a subhandle to an entry
                // that is not present.
                let (remap, _) = intr::msi_message(0);
                assert_eq!(u.judge(&t, remap, data, EDU), Some(Verdict::Blocked(reason::NOT_PRESENT)));
                // Without SHV the data is ignored: index 0, the NIC's.
                assert_eq!(u.judge(&t, remap & !(1 << 3), data, EDU), Some(Verdict::Blocked(reason::SOURCE_ID)));
            }
        }
        // What the same requests would do with compatibility format passed
        // (CFI set, xAPIC destinations): exactly what remapping is there to stop.
        let open = Unit { cfi: true, ..unit(false) };
        assert_eq!(
            open.judge(&t, MSI_WINDOW | (3 << 12), 0x400, EDU),
            Some(Verdict::Deliver { apic_id: 3, vector: 0, delivery: 4 })
        );
        assert_eq!(
            Unit { cfi: true, ..unit(true) }.judge(&t, MSI_WINDOW, 0x41, EDU),
            Some(Verdict::Blocked(reason::COMPATIBILITY_BLOCKED)),
            "x2APIC destinations block compatibility format whatever CFI says"
        );
    }

    #[test]
    fn malformed_entries_block() {
        let good = intr::irte(1, 0x41, EDU, false).unwrap();
        let u = unit(false);
        let (address, data) = intr::msi_message(0);
        let judge = |e: [u64; 2]| u.judge(table(&[(0, e)]), address, data, EDU).unwrap();
        assert_eq!(judge(good), Verdict::Deliver { apic_id: 1, vector: 0x41, delivery: 0 });
        assert_eq!(judge([good[0] & !1, good[1]]), Verdict::Blocked(reason::NOT_PRESENT));
        assert_eq!(judge([good[0] | (1 << 12), good[1]]), Verdict::Blocked(reason::ENTRY_RESERVED));
        assert_eq!(judge([good[0] | (1 << 24), good[1]]), Verdict::Blocked(reason::ENTRY_RESERVED));
        assert_eq!(judge([good[0] | (1 << 15), good[1]]), Verdict::Blocked(reason::ENTRY_RESERVED));
        assert_eq!(judge([good[0], good[1] | (1 << 20)]), Verdict::Blocked(reason::ENTRY_RESERVED));
        assert_eq!(judge([good[0], good[1] | (0b11 << 18)]), Verdict::Blocked(reason::SOURCE_ID));
        // An NMI entry would deliver an NMI: the frame's encoder cannot make one.
        assert_eq!(judge([good[0] | (4 << 5), good[1]]), Verdict::Deliver { apic_id: 1, vector: 0x41, delivery: 4 });
    }

    #[test]
    fn iec_descriptors_name_one_entry_or_all() {
        // Type 4; granularity at bit 4 (0 global); index mask 31:27; index 47:32.
        let decode = |d: [u64; 2]| (d[0] & 0xf, d[0] >> 4 & 1, d[0] >> 27 & 0x1f, (d[0] >> 32) as u16, d[1]);
        assert_eq!(decode(intr::desc_iec_global()), (4, 0, 0, 0, 0));
        for index in [0u16, 1, 0x1234, 0xffff] {
            let d = intr::desc_iec_index(index);
            assert_eq!(decode(d), (4, 1, 0, index, 0), "one entry: mask 0");
            assert_eq!(d[0] >> 48, 0);
            assert_eq!(d[0] & 0x07ff_ffe0, 0, "reserved bits and the legacy width field");
        }
    }

    #[test]
    fn fault_records() {
        assert!(is_interrupt_reason(reason::NOT_PRESENT) && is_interrupt_reason(reason::SOURCE_ID));
        assert!(!is_interrupt_reason(0x5) && !is_interrupt_reason(0x27) && !is_interrupt_reason(0x1f));
        assert_eq!(fault_index(0x0012_0000_0000_0000), 0x12);
        assert_eq!(fault_index(0xffff_0000_0000_0000), 0xffff);
        // Table set-up: 65 536 entries, 4 KiB-aligned address, EIME at bit 11.
        assert_eq!(intr::irta(0x7fe0_0000, true), 0x7fe0_080f);
        assert_eq!(1u32 << ((intr::irta(0x7fe0_0000, false) & 0xf) + 1), intr::ENTRIES);
    }
}
