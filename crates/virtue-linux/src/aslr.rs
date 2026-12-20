//! Address-space layout randomization for Ring-3 processes.
//!
//! At every `execve` (and every spawn) the loader draws one [`Layout`] from
//! the kernel's DRBG ([`crate::linux::Host::random`]) and places the new
//! image with it, as Linux does for a 47-bit address space:
//!
//! | what | where | randomness |
//! |---|---|---|
//! | `ET_DYN` program (PIE, static-pie) | [`DYN_BASE`] `+ r` | [`DYN_RND_BITS`] bits of pages (1 TiB) |
//! | its interpreter (`PT_INTERP`) | [`INTERP_LOW`] `+ r` | [`DYN_RND_BITS`] bits of pages (1 TiB) |
//! | top of the `mmap` area | below the stack `- r` | [`MMAP_RND_BITS`] bits of pages (1 TiB) |
//! | top of the stack | [`USER_TOP`] `- r` | [`STACK_RND_BITS`] bits of pages (16 GiB) |
//! | initial `rsp` | a further [`STACK_PAD`] bytes down | 16-byte steps |
//! | start of the heap (`brk`) | end of the program `+ r` | pages within [`BRK_RND`] (32 MiB) |
//!
//! The windows are disjoint by construction, whatever is drawn: program <
//! interpreter < `mmap` area < stack <= [`USER_TOP`] (`TASK_SIZE_MAX`: the
//! top user page is never used). An `ET_EXEC` program keeps its link
//! addresses; its stack, `mmap` area and heap start are still randomized.
//! Nothing random ever lands below 4 GiB: that space stays free for 32-bit
//! code (`MAP_32BIT`, `MAP_FIXED`, hints), as Wine's WoW64 needs.
//!
//! `personality(ADDR_NO_RANDOMIZE)` (kept across `fork` and `execve`) turns
//! it off for the next `execve`: the image gets [`Layout::FIXED`], the
//! layout every process had before randomization. Checkpoints carry a
//! process's areas, break and `mmap` top, so a restore puts everything back
//! at the addresses it was captured at, whatever a fresh `execve` would
//! draw.

use crate::elf::{DYN_BASE, INTERP_BASE, MAX_DYN_SPAN, USER_TOP};
use crate::mm::{MMAP_TOP, PAGE, STACK_SIZE, STACK_TOP};

/// Random bits (of pages) in an `ET_DYN` program's or interpreter's base.
pub const DYN_RND_BITS: u32 = 28;
/// Random bits (of pages) in the top of the `mmap` area.
pub const MMAP_RND_BITS: u32 = 28;
/// Random bits (of pages) in the top of the stack (Linux's
/// `STACK_RND_MASK` for 64-bit tasks).
pub const STACK_RND_BITS: u32 = 22;
/// The initial stack pointer moves down by less than this (Linux's
/// `arch_align_stack`), in 16-byte steps.
pub const STACK_PAD: u64 = 8192;
/// The heap starts less than this past the program (Linux's
/// `arch_randomize_brk`), on a page boundary.
pub const BRK_RND: u64 = 32 << 20;
/// Lowest interpreter base when randomized: a window of its own between
/// the program's and the lowest `mmap` top.
pub const INTERP_LOW: u64 = 0x7d00_0000_0000;
/// Unused space kept between the stack area and the `mmap` top.
pub const STACK_GAP: u64 = 1 << 30;
/// `personality` flag: no randomization for images this process execs.
pub const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;
/// Random bytes one layout takes ([`Layout::random`]).
pub const SEED: usize = 48;
/// The largest segment alignment a random base honours (larger ones, and
/// anything that is not a power of two, get page alignment).
pub const MAX_ALIGN: u64 = 1 << 30;

/// Where the pieces of a new image go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Drawn at random ([`Layout::random`]) or [`Layout::FIXED`].
    pub randomized: bool,
    /// Offset of an `ET_DYN` program above [`DYN_BASE`] (page aligned).
    dyn_rnd: u64,
    /// Offset of the interpreter above its lowest base (page aligned).
    interp_rnd: u64,
    /// `mmap` allocates downwards from here (page aligned).
    pub mmap_top: u64,
    /// Top of the main thread's stack area (exclusive, page aligned).
    pub stack_top: u64,
    /// Bytes left unused between `stack_top` and the initial stack image
    /// (a multiple of 16).
    pub stack_pad: u64,
    /// Distance from the end of the program to the start of the heap (page
    /// aligned).
    pub brk_gap: u64,
}

impl Layout {
    /// No randomization: the layout of `ADDR_NO_RANDOMIZE` processes.
    pub const FIXED: Self = Self {
        randomized: false,
        dyn_rnd: 0,
        interp_rnd: 0,
        mmap_top: MMAP_TOP,
        stack_top: STACK_TOP,
        stack_pad: 0,
        brk_gap: 0,
    };

    /// A layout from [`SEED`] random bytes (uniform bytes give uniform,
    /// independent offsets).
    pub fn random(seed: &[u8; SEED]) -> Self {
        let word = |i: usize| u64::from_le_bytes(seed[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        let pages = |i: usize, bits: u32| (word(i) & ((1 << bits) - 1)) * PAGE;
        let stack_top = STACK_TOP - pages(3, STACK_RND_BITS);
        Self {
            randomized: true,
            dyn_rnd: pages(0, DYN_RND_BITS),
            interp_rnd: pages(1, DYN_RND_BITS),
            mmap_top: stack_top - STACK_SIZE - STACK_GAP - pages(2, MMAP_RND_BITS),
            stack_top,
            stack_pad: (word(4) % STACK_PAD) & !15,
            brk_gap: (word(5) % BRK_RND) & !(PAGE - 1),
        }
    }

    fn place(self, fixed: u64, low: u64, rnd: u64, align: u64) -> u64 {
        if !self.randomized {
            return fixed;
        }
        let align = if align.is_power_of_two() && (PAGE..=MAX_ALIGN).contains(&align) { align } else { PAGE };
        // Rounded up: never below the window's start.
        (low + rnd).next_multiple_of(align)
    }

    /// Load bias of an `ET_DYN` program whose largest segment alignment is
    /// `align`.
    pub fn dyn_base(self, align: u64) -> u64 {
        self.place(DYN_BASE, DYN_BASE, self.dyn_rnd, align)
    }

    /// Load bias of a program interpreter whose largest segment alignment
    /// is `align`.
    pub fn interp_base(self, align: u64) -> u64 {
        self.place(INTERP_BASE, INTERP_LOW, self.interp_rnd, align)
    }

    /// The top of the initial stack image (16-byte aligned).
    pub fn stack_image_top(self) -> u64 {
        self.stack_top - self.stack_pad
    }
}

// The windows cannot meet, whatever is drawn: the highest program byte is
// below the lowest interpreter, the highest interpreter byte below the
// lowest `mmap` top (so the `mmap` area starts out empty above both), and
// the `mmap` top below the stack area.
const _: () = {
    let rnd = (1u64 << DYN_RND_BITS) * PAGE;
    assert!(DYN_BASE + rnd + MAX_ALIGN + MAX_DYN_SPAN <= INTERP_LOW);
    let lowest_stack_top = STACK_TOP - (1u64 << STACK_RND_BITS) * PAGE;
    let lowest_mmap_top = lowest_stack_top - STACK_SIZE - STACK_GAP - (1u64 << MMAP_RND_BITS) * PAGE;
    assert!(INTERP_LOW + rnd + MAX_ALIGN + MAX_DYN_SPAN <= lowest_mmap_top);
    assert!(STACK_TOP == USER_TOP && STACK_PAD < STACK_SIZE);
    assert!(DYN_BASE >= 1 << 32);
};

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;

    use super::*;
    use crate::elf::USER_BOTTOM;

    /// SplitMix64: a stand-in for the DRBG.
    fn seeds(n: usize) -> Vec<[u8; SEED]> {
        let mut x = 0x1234_5678_9abc_def0u64;
        (0..n)
            .map(|_| {
                let mut s = [0u8; SEED];
                for c in s.chunks_mut(8) {
                    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = x;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    c.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
                }
                s
            })
            .collect()
    }

    #[test]
    fn fixed_is_the_layout_before_randomization() {
        let f = Layout::FIXED;
        assert_eq!((f.dyn_base(PAGE), f.interp_base(PAGE)), (DYN_BASE, INTERP_BASE));
        assert_eq!((f.dyn_base(2 << 20), f.interp_base(1 << 40)), (DYN_BASE, INTERP_BASE), "alignment changes nothing");
        assert_eq!((f.mmap_top, f.stack_top, f.stack_image_top(), f.brk_gap), (MMAP_TOP, STACK_TOP, STACK_TOP, 0));
    }

    #[test]
    fn every_layout_is_aligned_inside_the_user_half_and_never_overlaps() {
        let extremes = [[0u8; SEED], [0xff; SEED]];
        for seed in seeds(20_000).iter().chain(&extremes) {
            let l = Layout::random(seed);
            for align in [1, PAGE, 1 << 16, 2 << 20, 1 << 30, 1 << 31, 3 * PAGE, 0] {
                let (d, i) = (l.dyn_base(align), l.interp_base(align));
                let a = if align.is_power_of_two() && (PAGE..=MAX_ALIGN).contains(&align) { align } else { PAGE };
                assert!(d.is_multiple_of(a) && i.is_multiple_of(a), "{align:#x}: {d:#x} {i:#x}");
                // program < interpreter < mmap area < stack <= TASK_SIZE_MAX.
                assert!(d >= DYN_BASE && d + MAX_DYN_SPAN <= INTERP_LOW);
                assert!(i >= INTERP_LOW && i + MAX_DYN_SPAN <= l.mmap_top);
            }
            assert!(
                l.mmap_top.is_multiple_of(PAGE) && l.stack_top.is_multiple_of(PAGE) && l.brk_gap.is_multiple_of(PAGE)
            );
            assert!(l.mmap_top + STACK_GAP <= l.stack_top - STACK_SIZE, "the mmap area ends below the stack");
            assert!(l.stack_top <= USER_TOP, "TASK_SIZE_MAX: the top user page is never used");
            assert!(l.stack_image_top().is_multiple_of(16) && l.stack_top - l.stack_image_top() < STACK_PAD);
            assert!(l.brk_gap < BRK_RND);
            // Nothing random below 4 GiB (WoW64's space) or mmap_min_addr.
            assert!(l.dyn_base(PAGE).min(l.mmap_top) >= 1 << 32 && USER_BOTTOM < 1 << 32);
        }
        let (lo, hi) = (Layout::random(&extremes[0]), Layout::random(&extremes[1]));
        assert_eq!((lo.stack_top, lo.dyn_base(PAGE), lo.interp_base(PAGE)), (USER_TOP, DYN_BASE, INTERP_LOW));
        assert_eq!(lo.mmap_top, MMAP_TOP, "no offsets drawn: the fixed mmap top");
        assert_eq!(hi.stack_top, USER_TOP - ((1 << STACK_RND_BITS) - 1) * PAGE);
        assert_eq!(hi.dyn_base(PAGE), DYN_BASE + ((1 << DYN_RND_BITS) - 1) * PAGE);
    }

    #[test]
    fn every_random_bit_of_every_base_moves() {
        let layouts: Vec<Layout> = seeds(4096).iter().map(Layout::random).collect();
        type Field = (&'static str, fn(&Layout) -> u64, u64);
        let fields: [Field; 6] = [
            ("program", |l| l.dyn_base(PAGE) - DYN_BASE, ((1 << DYN_RND_BITS) - 1) * PAGE),
            ("interpreter", |l| l.interp_base(PAGE) - INTERP_LOW, ((1 << DYN_RND_BITS) - 1) * PAGE),
            ("stack", |l| STACK_TOP - l.stack_top, ((1 << STACK_RND_BITS) - 1) * PAGE),
            ("mmap", |l| l.stack_top - STACK_SIZE - STACK_GAP - l.mmap_top, ((1 << MMAP_RND_BITS) - 1) * PAGE),
            ("rsp", |l| l.stack_pad, (STACK_PAD - 1) & !15),
            ("brk", |l| l.brk_gap, (BRK_RND - 1) & !(PAGE - 1)),
        ];
        for (name, get, mask) in fields {
            let values: Vec<u64> = layouts.iter().map(get).collect();
            let (ones, zeros) = values.iter().fold((0, 0), |(o, z), v| (o | v, z | !v));
            assert_eq!(ones, mask, "{name}: a random bit never set, or one outside the mask");
            assert_eq!(zeros & mask, mask, "{name}: a random bit never clear");
            let distinct = values.iter().collect::<BTreeSet<_>>().len();
            // 4096 draws: nearly all distinct for >= 21 bits, most of the
            // 512 / 8192 values for the small ones.
            let want = if mask.count_ones() >= 20 { 4000 } else { 500 };
            assert!(distinct >= want, "{name}: only {distinct} distinct values");
            // Each bit is set about half the time.
            for bit in (0..64).filter(|b| mask >> b & 1 == 1) {
                let set = values.iter().filter(|v| *v >> bit & 1 == 1).count();
                assert!((1700..=2400).contains(&set), "{name}: bit {bit} set {set} times of 4096");
            }
        }
        // The six offsets are independent draws: no two layouts share
        // all of them, and equal programs do not imply equal stacks.
        assert_eq!(layouts.iter().map(|l| (l.dyn_rnd, l.mmap_top, l.stack_top)).collect::<BTreeSet<_>>().len(), 4096);
    }
}
