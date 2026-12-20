//! VT-d interrupt remapping: the encodings (pure arithmetic, host-tested here
//! and, against an independent model of the unit's checks, in `power-iommu`).
//!
//! One table per unit: [`ENTRIES`] 128-bit entries (IRTEs), all zero (not
//! present) until the frame writes one for a device's MSI or MSI-X entry.
//! A remappable-format interrupt request names an entry by index; the unit
//! delivers what the *entry* says (vector, destination, fixed delivery),
//! never what the request says, and only if the request's source ID passes
//! the entry's source validation.

/// `log2` of the table's entries (IRTA.S = this - 1): 65 536 entries of 16
/// bytes, 1 MiB at the start of a 2 MiB frame. Every 16-bit interrupt index
/// is inside the table.
pub const ENTRIES_LOG2: u32 = 16;
/// Entries of a unit's table.
pub const ENTRIES: u32 = 1 << ENTRIES_LOG2;
/// Bytes of one entry.
pub const ENTRY_BYTES: u64 = 16;

/// IRTE low quadword: present.
pub const IRTE_P: u64 = 1 << 0;
/// IRTE high quadword: source validation type 01 (verify the source ID
/// against SID under SQ), in bits 19:18. SQ (17:16) stays 00: all 16 bits.
pub const IRTE_SVT_VERIFY: u64 = 0b01 << 18;

/// IRTA_REG.EIME: destinations are 32-bit x2APIC IDs.
pub const IRTA_EIME: u64 = 1 << 11;

/// The IRTE for `vector` on the CPU with APIC ID `apic_id`, valid only for
/// requests whose source ID is exactly `sid`: present, fault processing on
/// (FPD = 0), physical destination mode, no redirection hint, edge, **fixed
/// delivery** (DLM 000: no entry the frame writes is NMI, INIT, SMI or
/// ExtINT), remapped (IM = 0), SVT 01 / SQ 00. `eim` picks the destination
/// format: the 32-bit x2APIC ID in bits 63:32 (IRTA.EIME set), else the
/// 8-bit xAPIC ID in bits 47:40. `None` for an APIC ID the format cannot
/// name.
pub const fn irte(apic_id: u32, vector: u8, sid: u16, eim: bool) -> Option<[u64; 2]> {
    let dest = if eim {
        (apic_id as u64) << 32
    } else if apic_id <= 0xff {
        (apic_id as u64) << 40
    } else {
        return None;
    };
    Some([IRTE_P | ((vector as u64) << 16) | dest, (sid as u64) | IRTE_SVT_VERIFY])
}

/// The remappable-format MSI message (address, data) naming entry `index`:
/// address `0xFEE` in 31:20, the index's bits 14:0 in 19:5, interrupt format
/// (bit 4) = remappable, SHV (bit 3) set, index bit 15 in bit 2; data = the
/// subhandle, 0 (the unit adds it to the handle: Linux's layout for MSI).
pub const fn msi_message(index: u16) -> (u64, u32) {
    let i = index as u64;
    (0xfee0_0000 | ((i & 0x7fff) << 5) | (1 << 4) | (1 << 3) | ((i >> 15) << 2), 0)
}

/// IRTA_REG: the table at `table` (4 KiB aligned), [`ENTRIES`] entries,
/// x2APIC destinations with `eim`.
pub const fn irta(table: u64, eim: bool) -> u64 {
    (table & !0xfff) | if eim { IRTA_EIME } else { 0 } | (ENTRIES_LOG2 as u64 - 1)
}

/// Interrupt entry cache invalidation, global (type 4, G = 0).
pub const fn desc_iec_global() -> [u64; 2] {
    [0x4, 0]
}

/// Interrupt entry cache invalidation of entry `index` alone (type 4, G = 1
/// at bit 4, index mask 0 in 31:27, the index in 47:32).
pub const fn desc_iec_index(index: u16) -> [u64; 2] {
    [0x4 | (1 << 4) | ((index as u64) << 32), 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irte_layout() {
        // xAPIC format: P, vector 23:16, destination 47:40; SID + SVT 01.
        assert_eq!(irte(3, 0x41, 0x0018, false), Some([0x0000_0300_0041_0001, 0x0004_0018]));
        assert_eq!(irte(0xff, 0xef, 0xffff, false), Some([0x0000_ff00_00ef_0001, 0x0004_ffff]));
        assert_eq!(irte(0x100, 0x41, 0, false), None, "no 8-bit name for APIC ID 256");
        // x2APIC format: the whole ID in 63:32.
        assert_eq!(irte(0x1_0003, 0x41, 0x0100, true), Some([0x0001_0003_0041_0001, 0x0004_0100]));
        // Nothing the frame writes sets FPD, DM, RH, TM, a delivery mode, IM
        // or a reserved bit.
        for e in [irte(0xfe, 0xff, 0xffff, false), irte(u32::MAX, 0xff, 0xffff, true)] {
            let e = e.unwrap();
            assert_eq!(e[0] & 0xfffe, 0);
            assert_eq!(e[0] & 0xff00_0000, 0);
            assert_eq!(e[1] >> 20, 0);
        }
    }

    #[test]
    fn remappable_message_and_registers() {
        assert_eq!(msi_message(0), (0xfee0_0018, 0));
        assert_eq!(msi_message(1), (0xfee0_0038, 0));
        assert_eq!(msi_message(0x7fff), (0xfeef_fff8, 0));
        assert_eq!(msi_message(0x8000), (0xfee0_001c, 0));
        assert_eq!(msi_message(0xffff), (0xfeef_fffc, 0));
        assert_eq!(irta(0x1234_5000, false), 0x1234_500f);
        assert_eq!(irta(0x1234_5000, true), 0x1234_580f);
        assert_eq!(u64::from(ENTRIES) * ENTRY_BYTES, 1 << 20);
    }

    #[test]
    fn iec_descriptors() {
        // Linux's QI_IEC_TYPE / QI_IEC_SELECTIVE / QI_IEC_IIDX.
        assert_eq!(desc_iec_global(), [0x4, 0]);
        assert_eq!(desc_iec_index(0), [0x14, 0]);
        assert_eq!(desc_iec_index(0x1234), [0x0000_1234_0000_0014, 0]);
        assert_eq!(desc_iec_index(0xffff), [0x0000_ffff_0000_0014, 0]);
        // Reserved bits (QEMU's VTD_INV_DESC_IEC_RSVD) stay clear.
        for d in [desc_iec_global(), desc_iec_index(0xffff)] {
            assert_eq!(d[0] & 0xffff_0000_07ff_f1e0, 0);
        }
    }
}
