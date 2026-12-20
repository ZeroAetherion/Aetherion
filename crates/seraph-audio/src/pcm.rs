//! The PCM ring shared between a driver, the kernel and Ring 3.
//!
//! A stream has three pieces of shared memory, all exposed to the kernel
//! as 64-bit atomics only:
//!
//! * the **data** ring: `periods * period_frames` interleaved
//!   little-endian frames. Frame `n` (a free-running count) lives at ring
//!   index `n % ring_frames`, always. The device reads (playback) or
//!   writes (capture) it by DMA; the application writes or reads it
//!   directly.
//! * the **status** page ([`status`]), written by the driver alone, mapped
//!   read-only into the application: a sequence-locked snapshot of the
//!   hardware pointer, its timestamp, the periods completed and the xruns.
//! * the **control** page ([`control`]), written by the application alone:
//!   its own pointer (frames written / read so far), which the driver
//!   only uses to count xruns. Whatever it holds, nothing breaks.
//!
//! Playback frames the device has consumed are zeroed before the new
//! hardware pointer is published: an application that falls behind is
//! played silence, never a stale period, and may refill any frame below
//! `hw_ptr + ring_frames` the moment it sees `hw_ptr`.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::{AudioError, Direction};

/// Bytes per page.
pub const PAGE_BYTES: u64 = 4096;
/// 64-bit words per page.
pub const PAGE_WORDS: usize = 512;
/// First word of a status page: `"AEPCM001"`.
pub const MAGIC: u64 = u64::from_le_bytes(*b"AEPCM001");

/// Fewest frames in a period.
pub const MIN_PERIOD_FRAMES: u32 = 64;
/// Most frames in a period.
pub const MAX_PERIOD_FRAMES: u32 = 65_536;
/// Fewest periods in a ring.
pub const MIN_PERIODS: u32 = 2;
/// Most periods in a ring (an HDA Buffer Descriptor List has 256 entries).
pub const MAX_PERIODS: u32 = 256;
/// Most pages in a data ring (one shared-memory object).
pub const MAX_DATA_PAGES: usize = 512;
/// A period's bytes are a multiple of this (HDA buffers are 128-byte aligned).
pub const PERIOD_ALIGN: u32 = 128;
/// Most channels in a frame.
pub const MAX_CHANNELS: u8 = 8;

/// Word indices of the status page.
pub mod status {
    /// [`MAGIC`](super::MAGIC).
    pub const MAGIC: usize = 0;
    /// Sequence lock: odd while `HW_PTR..=ERRORS` are being written.
    pub const SEQ: usize = 1;
    /// A [`state`](super::state) value.
    pub const STATE: usize = 2;
    /// Frames the device has played / captured since the stream opened.
    pub const HW_PTR: usize = 3;
    /// Monotonic nanoseconds at which `HW_PTR` was read from the device.
    pub const HW_NS: usize = 4;
    /// Periods completed while running.
    pub const PERIODS: usize = 5;
    /// Underruns (playback) / overruns (capture) seen against the
    /// application's pointer.
    pub const XRUNS: usize = 6;
    /// Device FIFO errors and positions the driver had to estimate.
    pub const ERRORS: usize = 7;
    /// Frames per second.
    pub const RATE: usize = 8;
    /// Samples per frame.
    pub const CHANNELS: usize = 9;
    /// Valid bits per sample (16 in 2 bytes; 20, 24, 32 in 4 bytes).
    pub const BITS: usize = 10;
    /// Bytes per frame.
    pub const FRAME_BYTES: usize = 11;
    /// Frames per period.
    pub const PERIOD_FRAMES: usize = 12;
    /// Frames in the ring.
    pub const RING_FRAMES: usize = 13;
    /// 0 playback, 1 capture.
    pub const DIRECTION: usize = 14;
    /// Words the driver writes.
    pub const WORDS: usize = 15;
}

/// Word indices of the control page.
pub mod control {
    /// Frames the application has written (playback) or read (capture).
    pub const APPL_PTR: usize = 0;
}

/// Stream states (the status page's `STATE` word).
pub mod state {
    /// Open, never started (or stopped): the device does not touch the ring.
    pub const STOPPED: u64 = 0;
    /// The device runs through the ring.
    pub const RUNNING: u64 = 1;
    /// The device reported an error the stream does not survive; it was stopped.
    pub const FAILED: u64 = 2;
    /// Closed (its capability was revoked, or the device went away).
    pub const CLOSED: u64 = 3;
}

/// A PCM sample format: linear, signed, little-endian, interleaved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    /// Frames per second.
    pub rate: u32,
    /// Samples per frame.
    pub channels: u8,
    /// Valid bits per sample: 16 (in 2 bytes), 20, 24 or 32 (in 4 bytes,
    /// most-significant-bit justified).
    pub bits: u8,
}

impl Format {
    /// 48 kHz, 16-bit, stereo.
    pub const CD48: Format = Format { rate: 48_000, channels: 2, bits: 16 };
    /// 48 kHz, 32-bit, stereo.
    pub const HD48: Format = Format { rate: 48_000, channels: 2, bits: 32 };

    /// Bytes per sample, `None` for an unknown width.
    pub const fn sample_bytes(&self) -> Option<u32> {
        match self.bits {
            16 => Some(2),
            20 | 24 | 32 => Some(4),
            _ => None,
        }
    }

    /// Bytes per frame, `None` for a format the ring ABI does not carry.
    pub const fn frame_bytes(&self) -> Option<u32> {
        if self.channels == 0 || self.channels > MAX_CHANNELS || self.rate == 0 {
            return None;
        }
        match self.sample_bytes() {
            Some(b) => Some(b * self.channels as u32),
            None => None,
        }
    }
}

/// A ring's shape as the application asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Frames per period (one interrupt per period).
    pub period_frames: u32,
    /// Periods in the ring.
    pub periods: u32,
}

/// A checked ring layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Bytes per frame.
    pub frame_bytes: u32,
    /// Bytes per period.
    pub period_bytes: u32,
    /// Bytes in the ring.
    pub ring_bytes: u32,
    /// Frames in the ring.
    pub ring_frames: u32,
    /// Pages the data ring needs.
    pub data_pages: usize,
}

impl Geometry {
    /// Check the geometry for `format`: [`MIN_PERIOD_FRAMES`]..=
    /// [`MAX_PERIOD_FRAMES`] frames per period, whose bytes are a multiple
    /// of [`PERIOD_ALIGN`]; [`MIN_PERIODS`]..=[`MAX_PERIODS`] periods; at
    /// most [`MAX_DATA_PAGES`] pages.
    pub fn layout(&self, format: Format) -> Result<Layout, AudioError> {
        let frame_bytes = format.frame_bytes().ok_or(AudioError::BadFormat)?;
        if !(MIN_PERIOD_FRAMES..=MAX_PERIOD_FRAMES).contains(&self.period_frames)
            || !(MIN_PERIODS..=MAX_PERIODS).contains(&self.periods)
        {
            return Err(AudioError::BadGeometry);
        }
        let period_bytes = u64::from(self.period_frames) * u64::from(frame_bytes);
        let ring_bytes = period_bytes * u64::from(self.periods);
        if period_bytes % u64::from(PERIOD_ALIGN) != 0 || ring_bytes > MAX_DATA_PAGES as u64 * PAGE_BYTES {
            return Err(AudioError::BadGeometry);
        }
        Ok(Layout {
            frame_bytes,
            period_bytes: period_bytes as u32,
            ring_bytes: ring_bytes as u32,
            ring_frames: self.period_frames * self.periods,
            data_pages: ring_bytes.div_ceil(PAGE_BYTES) as usize,
        })
    }
}

/// Write a fresh status page: the header, the geometry and state
/// [`state::STOPPED`]. `false` if the memory is too small.
pub fn init_status(words: &[AtomicU64], format: Format, geometry: Geometry, layout: Layout, dir: Direction) -> bool {
    if words.len() < status::WORDS {
        return false;
    }
    let set = |i: usize, v: u64| words[i].store(v, Ordering::Release);
    for w in &words[..status::WORDS] {
        w.store(0, Ordering::Release);
    }
    set(status::RATE, u64::from(format.rate));
    set(status::CHANNELS, u64::from(format.channels));
    set(status::BITS, u64::from(format.bits));
    set(status::FRAME_BYTES, u64::from(layout.frame_bytes));
    set(status::PERIOD_FRAMES, u64::from(geometry.period_frames));
    set(status::RING_FRAMES, u64::from(layout.ring_frames));
    set(status::DIRECTION, u64::from(dir == Direction::Capture));
    set(status::STATE, state::STOPPED);
    set(status::MAGIC, MAGIC);
    true
}

/// What a driver publishes after it read the device's position.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Frames played / captured.
    pub hw_ptr: u64,
    /// When that was read.
    pub hw_ns: u64,
    /// Periods completed while running.
    pub periods: u64,
    /// Xruns counted.
    pub xruns: u64,
    /// Device errors counted.
    pub errors: u64,
}

/// Publish `s` under the sequence lock (the driver is the only writer).
pub fn publish(words: &[AtomicU64], s: Snapshot) {
    if words.len() < status::WORDS {
        return;
    }
    let seq = words[status::SEQ].load(Ordering::Relaxed);
    words[status::SEQ].store(seq.wrapping_add(1) | 1, Ordering::SeqCst);
    words[status::HW_PTR].store(s.hw_ptr, Ordering::Release);
    words[status::HW_NS].store(s.hw_ns, Ordering::Release);
    words[status::PERIODS].store(s.periods, Ordering::Release);
    words[status::XRUNS].store(s.xruns, Ordering::Release);
    words[status::ERRORS].store(s.errors, Ordering::Release);
    words[status::SEQ].store((seq.wrapping_add(1) | 1).wrapping_add(1), Ordering::SeqCst);
}

/// Set the status page's state word.
pub fn set_state(words: &[AtomicU64], state: u64) {
    if let Some(w) = words.get(status::STATE) {
        w.store(state, Ordering::Release);
    }
}

/// Read a consistent snapshot (a reader's side of the sequence lock;
/// `None` after 64 attempts raced a writer, or on a short page).
pub fn snapshot(words: &[AtomicU64]) -> Option<Snapshot> {
    if words.len() < status::WORDS {
        return None;
    }
    for _ in 0..64 {
        let a = words[status::SEQ].load(Ordering::SeqCst);
        if a & 1 == 1 {
            core::hint::spin_loop();
            continue;
        }
        let s = Snapshot {
            hw_ptr: words[status::HW_PTR].load(Ordering::Acquire),
            hw_ns: words[status::HW_NS].load(Ordering::Acquire),
            periods: words[status::PERIODS].load(Ordering::Acquire),
            xruns: words[status::XRUNS].load(Ordering::Acquire),
            errors: words[status::ERRORS].load(Ordering::Acquire),
        };
        if words[status::SEQ].load(Ordering::SeqCst) == a {
            return Some(s);
        }
    }
    None
}

/// The status page's state word ([`state::CLOSED`] for a short page).
pub fn state_of(words: &[AtomicU64]) -> u64 {
    words.get(status::STATE).map_or(state::CLOSED, |w| w.load(Ordering::Acquire))
}

/// Periods completed, straight from the status page (one word: no lock needed).
pub fn periods_of(words: &[AtomicU64]) -> u64 {
    words.get(status::PERIODS).map_or(0, |w| w.load(Ordering::Acquire))
}

/// The application's pointer from its control page (0 for a short page).
pub fn appl_ptr(words: &[AtomicU64]) -> u64 {
    words.get(control::APPL_PTR).map_or(0, |w| w.load(Ordering::Acquire))
}

/// A stream's shared memory.
#[derive(Clone, Debug)]
pub struct Buffers<S> {
    /// The PCM ring.
    pub data: S,
    /// The status page (driver-written).
    pub status: S,
    /// The control page (application-written).
    pub control: S,
}

/// A stream's published progress: the hardware pointer, periods and xruns.
#[derive(Clone, Copy, Debug, Default)]
pub struct Progress {
    /// The last snapshot published.
    pub snap: Snapshot,
    in_xrun: bool,
}

impl Progress {
    /// The device has now played / captured `hw_ptr` frames in all (never
    /// less than before). Playback frames consumed since the last call
    /// are zeroed in `data` first; periods and xruns (against the
    /// application's pointer in `control`) are counted; the snapshot is
    /// published in `status`. Returns the periods completed by this step.
    #[allow(clippy::too_many_arguments)]
    pub fn advance(
        &mut self,
        data: &[AtomicU64],
        status: &[AtomicU64],
        control: &[AtomicU64],
        dir: Direction,
        layout: Layout,
        period_frames: u32,
        hw_ptr: u64,
        now_ns: u64,
    ) -> u64 {
        let old = self.snap.hw_ptr;
        let new = hw_ptr.max(old);
        let (fb, ring) = (u64::from(layout.frame_bytes), u64::from(layout.ring_frames));
        if dir == Direction::Playback && new > old && ring != 0 {
            // Consumed frames are silence before anyone learns they are free.
            zero_ring(data, ring * fb, old % ring * fb, (new - old).min(ring) * fb);
        }
        let pf = u64::from(period_frames.max(1));
        let periods = new / pf - old / pf;
        let appl = appl_ptr(control);
        let xrun = match dir {
            Direction::Playback => appl < new,
            Direction::Capture => new.saturating_sub(appl) > ring,
        };
        if xrun && !self.in_xrun {
            self.snap.xruns += 1;
        }
        self.in_xrun = xrun;
        self.snap.hw_ptr = new;
        self.snap.hw_ns = now_ns;
        self.snap.periods += periods;
        publish(status, self.snap);
        periods
    }

    /// Start (again) at `hw_ptr` rounded up to a whole ring, so frame `n`
    /// stays at ring index `n % ring_frames`; published.
    pub fn restart(&mut self, status: &[AtomicU64], ring_frames: u32, now_ns: u64) {
        let ring = u64::from(ring_frames.max(1));
        self.snap.hw_ptr = self.snap.hw_ptr.div_ceil(ring) * ring;
        self.snap.hw_ns = now_ns;
        self.in_xrun = false;
        publish(status, self.snap);
    }

    /// Count a device error; published with the next snapshot.
    pub fn error(&mut self) {
        self.snap.errors += 1;
    }
}

/// Zero the bytes `[start, start + len)` of `words` (clamped to the
/// memory). Whole words are stored; a partial word is cleared with one
/// atomic AND, so a neighbouring frame written at the same moment by
/// another CPU is never lost.
pub fn zero(words: &[AtomicU64], start: u64, len: u64) {
    let total = words.len() as u64 * 8;
    let end = start.saturating_add(len).min(total);
    let mut at = start.min(end);
    while at < end {
        let (word, bit) = ((at / 8) as usize, (at % 8) * 8);
        let n = (8 - at % 8).min(end - at);
        if n == 8 {
            words[word].store(0, Ordering::Release);
        } else {
            let mask = ((1u64 << (n * 8)) - 1) << bit;
            words[word].fetch_and(!mask, Ordering::AcqRel);
        }
        at += n;
    }
}

/// Zero `len` bytes of a ring of `ring_bytes` from byte offset `from`,
/// wrapping (at most the whole ring).
pub fn zero_ring(words: &[AtomicU64], ring_bytes: u64, from: u64, len: u64) {
    if ring_bytes == 0 {
        return;
    }
    let len = len.min(ring_bytes);
    let from = from % ring_bytes;
    let first = len.min(ring_bytes - from);
    zero(words, from, first);
    zero(words, 0, len - first);
}

/// Copy `data` into `words` at byte offset `off` (`false`, nothing
/// written, if it does not fit). For kernel-side producers and tests;
/// byte-granular through one atomic update per touched word.
pub fn write_bytes(words: &[AtomicU64], off: u64, data: &[u8]) -> bool {
    let total = words.len() as u64 * 8;
    if off.checked_add(data.len() as u64).is_none_or(|e| e > total) {
        return false;
    }
    for (i, b) in data.iter().enumerate() {
        let at = off + i as u64;
        let (word, bit) = ((at / 8) as usize, (at % 8) * 8);
        let _ = words[word]
            .try_update(Ordering::AcqRel, Ordering::Acquire, |w| Some((w & !(0xff << bit)) | (u64::from(*b) << bit)));
    }
    true
}

/// Copy out of `words` at byte offset `off` (`false` if out of range).
pub fn read_bytes(words: &[AtomicU64], off: u64, out: &mut [u8]) -> bool {
    let total = words.len() as u64 * 8;
    if off.checked_add(out.len() as u64).is_none_or(|e| e > total) {
        return false;
    }
    for (i, b) in out.iter_mut().enumerate() {
        let at = off + i as u64;
        *b = (words[(at / 8) as usize].load(Ordering::Acquire) >> ((at % 8) * 8)) as u8;
    }
    true
}

/// Folds a device's cyclic byte position into a free-running byte count.
///
/// The device reports where it is inside the ring (`0..ring`); the
/// tracker adds the distance travelled since the last report. Two things
/// real controllers and models do are absorbed here:
///
/// * a position that does **not** start at 0 (a model that keeps its link
///   position across a stream reset): only differences are used;
/// * a position that never wraps at the ring size (the same model, when
///   the stale position lies beyond a smaller new ring): from then on it
///   is treated as a free-running 32-bit counter.
///
/// A service that comes more than a whole ring late cannot be seen in a
/// cyclic position: the count is then short by whole rings (the ring index
/// of every frame stays right). The clock is deliberately not used to
/// guess laps: a device that stalls would be credited frames it never played.
#[derive(Clone, Copy, Debug)]
pub struct Pointer {
    ring: u32,
    last: u32,
    bytes: u64,
}

impl Pointer {
    /// A tracker for a ring of `ring` bytes whose device position is `at` now.
    pub fn new(ring: u32, at: u32) -> Self {
        Pointer { ring, last: at, bytes: 0 }
    }

    /// Bytes travelled so far.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Restart the count at `bytes` with the device at `at`.
    pub fn restart(&mut self, bytes: u64, at: u32) {
        self.bytes = bytes;
        self.last = at;
    }

    /// The device now reports `pos`. Returns the bytes added.
    pub fn advance(&mut self, pos: u32) -> u64 {
        if self.ring == 0 {
            return 0;
        }
        let ring = u64::from(self.ring);
        let delta = if self.last < self.ring && pos < self.ring {
            (u64::from(pos) + ring - u64::from(self.last)) % ring
        } else {
            match pos.wrapping_sub(self.last) {
                // Backwards: the position came back into the ring (it
                // sat exactly on the ring's end, or wrapped there).
                d if d >= 1 << 31 => u64::from(pos) % ring,
                d => u64::from(d),
            }
        };
        self.last = pos;
        self.bytes += delta;
        delta
    }
}

/// The self-tests' PCM signal, 16-bit stereo: the left channel is a
/// 750 Hz triangle at 48 kHz (period 64 frames), inverted for
/// [`Voice::User`]; the right channel is the frame number's low 16 bits.
/// Every frame can be checked on its own, and a recording shows exactly
/// which frames were played, in which order.
pub mod signal {
    /// Who generated the signal.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Voice {
        /// The kernel self-test.
        Kernel,
        /// The Ring-3 test program.
        User,
    }

    /// The triangle's value at frame `n`: 0, 256, .., 4096, .., -4096, .., -256.
    pub const fn triangle(n: u64) -> i16 {
        let p = (n & 63) as i16;
        let t = if p < 16 {
            p
        } else if p < 48 {
            32 - p
        } else {
            p - 64
        };
        t * 256
    }

    /// Frame `n` as (left, right).
    pub const fn frame(n: u64, voice: Voice) -> (i16, i16) {
        let l = triangle(n);
        (
            match voice {
                Voice::Kernel => l,
                Voice::User => -l,
            },
            (n & 0xffff) as u16 as i16,
        )
    }

    /// Frame `n` as its four ring bytes.
    pub const fn bytes(n: u64, voice: Voice) -> [u8; 4] {
        let (l, r) = frame(n, voice);
        let (l, r) = (l.to_le_bytes(), r.to_le_bytes());
        [l[0], l[1], r[0], r[1]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn mem(pages: usize) -> Vec<AtomicU64> {
        (0..pages * PAGE_WORDS).map(|_| AtomicU64::new(0)).collect()
    }

    #[test]
    fn formats_and_frames() {
        assert_eq!(Format::CD48.frame_bytes(), Some(4));
        assert_eq!(Format::HD48.frame_bytes(), Some(8));
        assert_eq!(Format { rate: 96_000, channels: 6, bits: 24 }.frame_bytes(), Some(24));
        for bad in [
            Format { rate: 48_000, channels: 2, bits: 8 },
            Format { rate: 48_000, channels: 0, bits: 16 },
            Format { rate: 48_000, channels: 9, bits: 16 },
            Format { rate: 0, channels: 2, bits: 16 },
            Format { rate: 48_000, channels: 2, bits: 17 },
        ] {
            assert_eq!(bad.frame_bytes(), None, "{bad:?}");
        }
    }

    #[test]
    fn geometry_limits() {
        let ok = Geometry { period_frames: 1024, periods: 4 }.layout(Format::CD48).unwrap();
        assert_eq!(
            ok,
            Layout { frame_bytes: 4, period_bytes: 4096, ring_bytes: 16384, ring_frames: 4096, data_pages: 4 }
        );
        // A ring that is not a whole number of pages rounds up.
        let odd = Geometry { period_frames: 96, periods: 3 }.layout(Format::CD48).unwrap();
        assert_eq!((odd.ring_bytes, odd.data_pages), (1152, 1));
        // 128-byte periods: 32 stereo 16-bit frames, 16 stereo 32-bit frames.
        assert!(Geometry { period_frames: 80, periods: 2 }.layout(Format::CD48).is_err());
        assert!(Geometry { period_frames: 80, periods: 2 }.layout(Format::HD48).is_ok());
        let refused = [
            Geometry { period_frames: 32, periods: 4 },
            Geometry { period_frames: 65_568, periods: 2 },
            Geometry { period_frames: 1024, periods: 1 },
            Geometry { period_frames: 1024, periods: 257 },
            // 2 MiB + one period.
            Geometry { period_frames: 4096, periods: 129 },
        ];
        for g in refused {
            assert_eq!(g.layout(Format::CD48), Err(AudioError::BadGeometry), "{g:?}");
        }
        // Exactly 2 MiB fits.
        assert_eq!(Geometry { period_frames: 4096, periods: 128 }.layout(Format::CD48).unwrap().data_pages, 512);
        assert_eq!(
            Geometry { period_frames: 1024, periods: 4 }.layout(Format { rate: 1, channels: 2, bits: 12 }),
            Err(AudioError::BadFormat)
        );
    }

    #[test]
    fn status_page_round_trip() {
        let m = mem(1);
        let g = Geometry { period_frames: 256, periods: 8 };
        let l = g.layout(Format::HD48).unwrap();
        assert!(init_status(&m, Format::HD48, g, l, Direction::Capture));
        assert_eq!(m[status::MAGIC].load(Ordering::Relaxed), MAGIC);
        assert_eq!(&MAGIC.to_le_bytes(), b"AEPCM001");
        assert_eq!(m[status::RATE].load(Ordering::Relaxed), 48_000);
        assert_eq!(m[status::BITS].load(Ordering::Relaxed), 32);
        assert_eq!(m[status::FRAME_BYTES].load(Ordering::Relaxed), 8);
        assert_eq!(m[status::RING_FRAMES].load(Ordering::Relaxed), 2048);
        assert_eq!(m[status::DIRECTION].load(Ordering::Relaxed), 1);
        assert_eq!(state_of(&m), state::STOPPED);
        assert_eq!(snapshot(&m), Some(Snapshot::default()));
        let s = Snapshot { hw_ptr: 77, hw_ns: 5, periods: 3, xruns: 1, errors: 2 };
        publish(&m, s);
        assert_eq!(snapshot(&m), Some(s));
        assert_eq!(m[status::SEQ].load(Ordering::Relaxed), 2);
        assert_eq!(periods_of(&m), 3);
        // A writer caught in the middle is never read.
        m[status::SEQ].store(3, Ordering::Relaxed);
        assert_eq!(snapshot(&m), None);
        set_state(&m, state::FAILED);
        assert_eq!(state_of(&m), state::FAILED);
        // Short memory: refused, and reads answer "closed".
        assert!(!init_status(&m[..4], Format::HD48, g, l, Direction::Playback));
        assert_eq!(state_of(&m[..2]), state::CLOSED);
        assert_eq!(snapshot(&m[..2]), None);
    }

    #[test]
    fn zero_is_byte_exact() {
        let m = mem(1);
        let fill = |m: &[AtomicU64]| m.iter().for_each(|w| w.store(u64::MAX, Ordering::Relaxed));
        let bytes = |m: &[AtomicU64]| {
            let mut out = alloc::vec![0u8; 64];
            assert!(read_bytes(m, 0, &mut out));
            out
        };
        for (start, len) in [(0u64, 0u64), (0, 4), (4, 4), (3, 7), (1, 30), (8, 16), (60, 4), (5, 1)] {
            fill(&m);
            zero(&m, start, len);
            let b = bytes(&m);
            for (i, v) in b.iter().enumerate() {
                let inside = (i as u64) >= start && (i as u64) < start + len;
                assert_eq!(*v, if inside { 0 } else { 0xff }, "byte {i} of zero({start}, {len})");
            }
        }
        // Clamped at the end of the memory, never a panic.
        fill(&m);
        zero(&m, 4090, 1 << 40);
        zero(&m, 1 << 40, 16);
        zero(&m, u64::MAX, u64::MAX);
        let mut tail = [0u8; 8];
        assert!(read_bytes(&m, 4088, &mut tail));
        assert_eq!(tail, [0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        // A ring wraps.
        fill(&m);
        zero_ring(&m, 48, 44, 12);
        let b = bytes(&m);
        for (i, v) in b.iter().enumerate() {
            assert_eq!(*v == 0, !(8..44).contains(&i) && i < 48, "byte {i}");
        }
        fill(&m);
        zero_ring(&m, 48, 100, 1000);
        assert!(bytes(&m)[..48].iter().all(|v| *v == 0) && bytes(&m)[48] == 0xff);
        zero_ring(&m, 0, 0, 10);
    }

    #[test]
    fn byte_copies_are_bounds_checked() {
        let m = mem(1);
        assert!(write_bytes(&m, 4093, &[1, 2, 3]));
        assert!(!write_bytes(&m, 4094, &[1, 2, 3]));
        assert!(!write_bytes(&m, u64::MAX, &[1]));
        let mut out = [0u8; 3];
        assert!(read_bytes(&m, 4093, &mut out));
        assert_eq!(out, [1, 2, 3]);
        assert!(!read_bytes(&m, 4094, &mut out));
        assert_eq!(m[511].load(Ordering::Relaxed), 0x0302_0100_0000_0000);
    }

    #[test]
    fn pointer_follows_a_wrapping_position() {
        let mut p = Pointer::new(1000, 0);
        assert_eq!(p.advance(300), 300);
        assert_eq!(p.advance(300), 0);
        assert_eq!(p.advance(100), 800);
        assert_eq!(p.bytes(), 1100);
        assert_eq!(p.advance(999), 899);
        assert_eq!(p.advance(0), 1);
        assert_eq!(p.bytes(), 2000);
    }

    #[test]
    fn pointer_takes_a_stale_start_and_a_free_running_position() {
        // A model that kept its link position across a stream reset.
        let mut p = Pointer::new(1000, 700);
        assert_eq!(p.advance(900), 200);
        assert_eq!(p.advance(100), 200);
        assert_eq!(p.bytes(), 400);
        // The stale position lies beyond the new ring: it never wraps there.
        let mut p = Pointer::new(1000, 5000);
        assert_eq!(p.advance(5600), 600);
        assert_eq!(p.advance(7700), 2100);
        // ... until 2^32.
        p.restart(0, u32::MAX - 99);
        assert_eq!(p.advance(400), 500);
        assert_eq!(p.bytes(), 500);
        // A stale position exactly on the ring's end is offset 0.
        let mut p = Pointer::new(1000, 1000);
        assert_eq!(p.advance(250), 250);
        assert_eq!(p.advance(100), 850);
        // A zero ring is inert.
        let mut z = Pointer::new(0, 0);
        assert_eq!(z.advance(5), 0);
    }

    #[test]
    fn signal_frames_identify_themselves() {
        use signal::*;
        assert_eq!(triangle(0), 0);
        assert_eq!(triangle(16), 4096);
        assert_eq!(triangle(32), 0);
        assert_eq!(triangle(48), -4096);
        assert_eq!(triangle(63), -256);
        assert_eq!(triangle(64), 0);
        for n in [0u64, 1, 17, 63, 64, 65_535, 65_536, 1 << 40] {
            let (l, r) = frame(n, Voice::Kernel);
            assert_eq!(r as u16, n as u16);
            assert_eq!(l, triangle(u64::from(r as u16)), "the right channel names the left one's phase");
            assert_eq!(frame(n, Voice::User), (-l, r));
            let b = bytes(n, Voice::Kernel);
            assert_eq!(i16::from_le_bytes([b[0], b[1]]), l);
            assert_eq!(u16::from_le_bytes([b[2], b[3]]), n as u16);
        }
        // Both voices are told apart wherever the triangle is not 0.
        assert_ne!(frame(5, Voice::Kernel), frame(5, Voice::User));
        // The vectors xtask's own copy (its recording check) is tested against.
        assert_eq!(
            [0u64, 1, 15, 16, 17, 32, 47, 48, 49, 63, 64].map(triangle),
            [0, 256, 3840, 4096, 3840, 0, -3840, -4096, -3840, -256, 0]
        );
        assert_eq!(frame(1, Voice::Kernel), (256, 1));
        assert_eq!(frame(1, Voice::User), (-256, 1));
        assert_eq!(frame(0x1_0030, Voice::Kernel), (-4096, 0x30));
        assert_eq!(frame(0xffff, Voice::User), (256, -1));
    }
}
