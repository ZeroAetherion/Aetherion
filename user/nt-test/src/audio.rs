//! `nt-test audio [ro]`: `/dev/aetherion-audio` from Ring 3, as an audio
//! service uses it (the ABI is `docs/abi/aetherion-audio.md`).
//!
//! * The device lists its endpoints (QEMU's `hda-output` line out, then
//!   `hda-duplex`'s line out and line in), 48 kHz 16-bit stereo among their
//!   formats; an index past the last is `ENODEV`.
//! * A playback stream on the first line out: its status page (read-only),
//!   control page and ring are mapped (a writable status page, an
//!   executable ring, a private mapping and an unknown offset are refused);
//!   the test signal's Ring-3 voice (the triangle inverted, see
//!   `seraph_audio::pcm::signal`) is written ahead of the device for three
//!   laps of the ring, each period awaited with a blocking `read`; `hw_ptr`
//!   and the period count never go back and agree; `STOP` leaves silence.
//!   The self-test's host then finds exactly these frames in its recording.
//! * A busy endpoint is `EBUSY`, a format the codec does not take and a
//!   malformed request `EINVAL`, a missing endpoint `ENODEV`.
//! * A capture stream on the line in (this process holds EXECUTE on its
//!   audio capability): its ring maps read-only only, and silence arrives.
//! * A forked child (default child scope: no EXECUTE) is refused the
//!   capture stream (`EACCES`) and opens a playback stream; after
//!   `SET_CHILD_SCOPE(17, 7)` a child captures.
//! * Closing a stream's descriptor leaves its mappings readable and its
//!   status page says `CLOSED`.
//! * `ro` (a process that may only read the volume: READ on the audio
//!   capability): it lists endpoints and is refused both streams.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::sync::atomic::Ordering;

use crate::R;
use crate::sys::{self, Errno, Mapping, RoMapping};

const DEVICE: &str = "/dev/aetherion-audio";

const INFO: u32 = 0x8020_4101;
const ENDPOINT: u32 = 0xc040_4102;
const OPEN: u32 = 0x4020_4103;
const STREAM_INFO: u32 = 0x8040_4104;
const START: u32 = 0x4105;
const STOP: u32 = 0x4106;

const STATUS_OFFSET: u64 = 0;
const CONTROL_OFFSET: u64 = 1 << 32;
const DATA_OFFSET: u64 = 2 << 32;

const EACCES: Errno = 13;
const EBUSY: Errno = 16;
const ENODEV: Errno = 19;

const FLAG_CAPTURE: u32 = 1;
const FLAG_BUSY: u32 = 8;
/// Bit of 48 000 Hz in an endpoint's rate mask, of 16 bits in its size mask.
const RATE_48K: u32 = 1 << 6;
const BITS_16: u32 = 1 << 1;

/// Status page words.
const MAGIC: usize = 0;
const SEQ: usize = 1;
const STATE: usize = 2;
const HW_PTR: usize = 3;
const PERIODS: usize = 5;
const XRUNS: usize = 6;
const RATE: usize = 8;
const RING_FRAMES: usize = 13;
const DIRECTION: usize = 14;

const STOPPED: u64 = 0;
const RUNNING: u64 = 1;
const CLOSED: u64 = 3;

/// Capability kind of the audio service, and its rights bits.
const KIND_AUDIO: u64 = 17;
const SET_CHILD_SCOPE: u64 = 3;

const PERIOD: u32 = 2048;
const PERIODS_IN_RING: u32 = 4;
/// Frames played: three laps of the ring.
const PLAY_FRAMES: u64 = 24_576;
/// Silence declared after the voice (two periods): the device running on
/// until STOP takes effect is no underrun.
const TAIL_FRAMES: u64 = 4096;

/// The self-test signal's Ring-3 voice: frame `n` as its four bytes (left =
/// minus a 64-frame triangle, right = the frame number's low 16 bits).
fn voice(n: u64) -> [u8; 4] {
    let p = (n & 63) as i16;
    let t = if p < 16 {
        p
    } else if p < 48 {
        32 - p
    } else {
        p - 64
    };
    let (l, r) = ((-(t * 256)).to_le_bytes(), ((n & 0xffff) as u16).to_le_bytes());
    [l[0], l[1], r[0], r[1]]
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from(u32_at(b, o)) | u64::from(u32_at(b, o + 4)) << 32
}

/// `struct aetherion_audio_open`.
fn request(endpoint: u32, bits: u8, period_frames: u32, periods: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&endpoint.to_le_bytes());
    b[4..8].copy_from_slice(&48_000u32.to_le_bytes());
    b[8] = 2;
    b[9] = bits;
    b[12..16].copy_from_slice(&period_frames.to_le_bytes());
    b[16..20].copy_from_slice(&periods.to_le_bytes());
    b
}

fn open_stream(dev: &File, mut req: [u8; 32]) -> Result<OwnedFd, Errno> {
    sys::ioctl(dev, OPEN, &mut req).map(sys::adopt)
}

struct Endpoint {
    flags: u32,
    kind: u32,
    rates: u32,
    bits: u32,
    channels: u32,
    name: String,
}

fn endpoint(dev: &File, index: u32) -> Result<Endpoint, Errno> {
    let mut b = [0u8; 64];
    b[0..4].copy_from_slice(&index.to_le_bytes());
    sys::ioctl(dev, ENDPOINT, &mut b)?;
    let name = b[32..].split(|c| *c == 0).next().unwrap_or(&[]);
    Ok(Endpoint {
        flags: u32_at(&b, 4),
        kind: u32_at(&b, 12),
        rates: u32_at(&b, 16),
        bits: u32_at(&b, 20),
        channels: u32_at(&b, 24),
        name: String::from_utf8_lossy(name).into_owned(),
    })
}

/// A stream's read-only status page.
struct Status(RoMapping);

impl Status {
    fn word(&self, i: usize) -> u64 {
        let mut b = [0u8; 8];
        let _ = self.0.read(i * 8, &mut b);
        u64::from_le_bytes(b)
    }

    /// (hw_ptr, periods, xruns) under the sequence lock.
    fn snapshot(&self) -> Option<(u64, u64, u64)> {
        for _ in 0..64 {
            let a = self.word(SEQ);
            if a & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let s = (self.word(HW_PTR), self.word(PERIODS), self.word(XRUNS));
            if self.word(SEQ) == a {
                return Some(s);
            }
        }
        None
    }
}

/// One blocking `read`: the periods completed since the last one.
fn periods(stream: &mut File) -> Result<u64, String> {
    let mut b = [0u8; 8];
    match stream.read(&mut b) {
        Ok(8) => Ok(u64::from_le_bytes(b)),
        r => Err(format!("read of a stream descriptor: {r:?}")),
    }
}

/// The playback and the capture endpoints, after checking the list, and
/// how many there are in all.
fn list(dev: &File) -> Result<(Vec<u32>, Vec<u32>, u32), ()> {
    let mut info = [0u8; 32];
    check!(sys::ioctl(dev, INFO, &mut info).is_ok(), "INFO");
    let (version, devices, count) = (u32_at(&info, 0), u32_at(&info, 4), u32_at(&info, 8));
    check!(version == 1 && devices >= 1 && count >= 3, "INFO: version {version}, {devices} devices, {count} endpoints");
    let (mut outs, mut ins) = (Vec::new(), Vec::new());
    for i in 0..count {
        let Ok(e) = endpoint(dev, i) else {
            println!("nt-test: FAIL ENDPOINT {i}");
            return Err(());
        };
        check!(e.rates & RATE_48K != 0 && e.bits & BITS_16 != 0 && e.channels >= 2, "endpoint {i} formats");
        check!(!e.name.is_empty() && (1..=5).contains(&e.kind), "endpoint {i}: kind {} name {:?}", e.kind, e.name);
        check!(e.flags & FLAG_BUSY == 0, "endpoint {i} busy before anything was opened");
        if e.flags & FLAG_CAPTURE != 0 { ins.push(i) } else { outs.push(i) }
    }
    check!(endpoint(dev, count).err() == Some(ENODEV), "an endpoint past the last");
    check!(outs.len() >= 2 && !ins.is_empty(), "want two playback endpoints and a capture one: {outs:?} {ins:?}");
    Ok((outs, ins, count))
}

pub fn run(ro: bool) -> R {
    let dev = match OpenOptions::new().read(true).write(true).open(DEVICE) {
        Ok(f) => f,
        Err(e) => {
            println!("nt-test: FAIL open {DEVICE}: {e}");
            return Err(());
        }
    };
    let (outs, ins, count) = list(&dev)?;
    // The first line out is the one the self-test's host records.
    let (out, spare, inp) = (outs[0], outs[1], ins[0]);
    if ro {
        let play = open_stream(&dev, request(out, 16, PERIOD, PERIODS_IN_RING));
        check!(play.as_ref().err() == Some(&EACCES), "a reader opened a playback stream: {play:?}");
        let rec = open_stream(&dev, request(inp, 16, PERIOD, PERIODS_IN_RING));
        check!(rec.as_ref().err() == Some(&EACCES), "a reader opened a capture stream: {rec:?}");
        println!("nt-test: audio ro: {count} endpoints listed, playback and capture streams EACCES for a reader");
        return Ok(());
    }

    // ---- Playback ----
    let fd = match open_stream(&dev, request(out, 16, PERIOD, PERIODS_IN_RING)) {
        Ok(fd) => fd,
        Err(e) => {
            println!("nt-test: FAIL OPEN playback: errno {e}");
            return Err(());
        }
    };
    let mut si = [0u8; 64];
    check!(sys::ioctl(&fd, STREAM_INFO, &mut si).is_ok(), "STREAM_INFO");
    let (endpoint_of, direction, rate) = (u32_at(&si, 8), u32_at(&si, 12), u32_at(&si, 16));
    let (frame_bytes, period_frames, ring_frames) = (u32_at(&si, 28), u32_at(&si, 32), u32_at(&si, 36));
    let (data_bytes, status_bytes, control_bytes) = (u64_at(&si, 40), u64_at(&si, 48), u64_at(&si, 56));
    check!(
        (endpoint_of, direction, rate, frame_bytes, period_frames, ring_frames) == (out, 0, 48_000, 4, PERIOD, 8192),
        "STREAM_INFO: {si:?}"
    );
    check!((data_bytes, status_bytes, control_bytes) == (32_768, 4096, 4096), "STREAM_INFO sizes");
    check!(endpoint(&dev, out).is_ok_and(|e| e.flags & FLAG_BUSY != 0), "the endpoint is not busy");
    let again = open_stream(&dev, request(out, 16, PERIOD, PERIODS_IN_RING));
    check!(again.as_ref().err() == Some(&EBUSY), "a busy endpoint: {again:?}");
    let wide = open_stream(&dev, request(spare, 32, PERIOD, PERIODS_IN_RING));
    check!(wide.as_ref().err() == Some(&sys::EINVAL), "32-bit on a 16-bit codec: {wide:?}");
    let none = open_stream(&dev, request(count, 16, PERIOD, PERIODS_IN_RING));
    check!(none.as_ref().err() == Some(&ENODEV), "a missing endpoint: {none:?}");
    let mut bad = request(spare, 16, PERIOD, PERIODS_IN_RING);
    bad[10] = 1;
    check!(open_stream(&dev, bad).err() == Some(sys::EINVAL), "a request with flags");
    check!(open_stream(&dev, request(spare, 16, 100, 4)).err() == Some(sys::EINVAL), "a period of 400 bytes");

    // Mappings: shared only, never executable, the status page read-only.
    let (shared, private) = (1u64, 2u64);
    check!(sys::mmap_probe(&fd, STATUS_OFFSET, 4096, 3, shared) == Err(EACCES), "a writable status page");
    check!(sys::mmap_probe(&fd, DATA_OFFSET, data_bytes, 5, shared) == Err(EACCES), "an executable ring");
    check!(sys::mmap_probe(&fd, CONTROL_OFFSET, 4096, 7, shared) == Err(EACCES), "an rwx control page");
    check!(sys::mmap_probe(&fd, DATA_OFFSET, data_bytes, 3, private) == Err(sys::EINVAL), "a private ring");
    check!(sys::mmap_probe(&fd, 3 << 32, 4096, 1, shared) == Err(sys::EINVAL), "an unknown offset");
    let map = |what: &str, r: Result<Mapping, Errno>| r.map_err(|e| println!("nt-test: FAIL mmap {what}: errno {e}"));
    let status = match RoMapping::new(&fd, STATUS_OFFSET, 4096) {
        Ok(m) => Status(m),
        Err(e) => {
            println!("nt-test: FAIL mmap status: errno {e}");
            return Err(());
        }
    };
    let control = map("control", Mapping::new(&fd, CONTROL_OFFSET, 4096))?;
    let data = map("ring", Mapping::new(&fd, DATA_OFFSET, data_bytes as usize))?;
    check!(status.word(MAGIC) == u64::from_le_bytes(*b"AEPCM001"), "status magic {:#x}", status.word(MAGIC));
    check!(
        (status.word(RATE), status.word(RING_FRAMES), status.word(DIRECTION), status.word(STATE))
            == (48_000, 8192, 0, STOPPED),
        "status page"
    );
    check!(data.words().iter().all(|w| w.load(Ordering::Acquire) == 0), "a fresh ring is not silence");
    let mut stream = File::from(fd);
    check!(sys::readable_now(&stream) == Ok(false), "a stopped stream polls readable");

    let ring = u64::from(ring_frames);
    // Two frames per atomic word; `to` becomes the application pointer.
    let fill = |from: u64, to: u64| {
        let mut n = from;
        while n < to {
            let (a, b) = (voice(n), voice(n + 1));
            let w =
                if n < PLAY_FRAMES { u64::from_le_bytes([a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]) } else { 0 };
            data.words()[(n % ring / 2) as usize].store(w, Ordering::Release);
            n += 2;
        }
        control.words()[0].store(to, Ordering::Release);
    };
    let mut appl = ring.min(PLAY_FRAMES);
    fill(0, appl);
    let t0 = sys::monotonic_ns();
    check!(sys::ioctl(&stream, START, &mut []).is_ok(), "START");
    check!(status.word(STATE) == RUNNING, "state after START");
    let (mut seen, mut last) = (0u64, (0u64, 0u64, 0u64));
    // Half the tail: the device has the whole voice by then.
    while last.0 < PLAY_FRAMES + TAIL_FRAMES / 2 {
        let n = match periods(&mut stream) {
            Ok(n) => n,
            Err(e) => {
                println!("nt-test: FAIL {e}");
                return Err(());
            }
        };
        check!(n >= 1, "read returned no period");
        seen += n;
        let Some(s) = status.snapshot() else {
            println!("nt-test: FAIL the status page never read consistent");
            return Err(());
        };
        check!(s.0 >= last.0 && s.1 >= last.1, "the position went back: {last:?} -> {s:?}");
        check!(s.1 >= seen, "read counted {seen} periods, the status page {}", s.1);
        check!(s.1 == s.0 / u64::from(PERIOD), "periods {} at frame {}", s.1, s.0);
        last = s;
        let limit = (s.0 + ring).min(PLAY_FRAMES + TAIL_FRAMES) & !1;
        let from = appl.max((s.0 + 1) & !1);
        if limit > from {
            fill(from, limit);
            appl = limit;
        }
        check!(sys::monotonic_ns() - t0 < 20_000_000_000, "playback took more than 20 s");
    }
    let ms = (sys::monotonic_ns() - t0) / 1_000_000;
    check!(sys::ioctl(&stream, START, &mut []).is_ok(), "START on a running stream");
    check!(sys::ioctl(&stream, STOP, &mut []).is_ok(), "STOP");
    check!(status.word(STATE) == STOPPED, "state after STOP");
    check!(data.words().iter().all(|w| w.load(Ordering::Acquire) == 0), "a stopped ring is not silence");
    let Some(end) = status.snapshot() else { return Err(()) };
    check!(end.0 >= PLAY_FRAMES && end.1 >= 12, "played {} frames in {} periods", end.0, end.1);
    println!(
        "nt-test: audio playback: {} frames of the Ring-3 voice in {} ms, stopped at frame {}: {} periods ({} by read), {} xrun(s)",
        PLAY_FRAMES, ms, end.0, end.1, seen, end.2
    );

    // ---- Capture (this process holds EXECUTE) ----
    let cfd = match open_stream(&dev, request(inp, 16, 1024, 4)) {
        Ok(fd) => fd,
        Err(e) => {
            println!("nt-test: FAIL OPEN capture: errno {e}");
            return Err(());
        }
    };
    check!(sys::mmap_probe(&cfd, DATA_OFFSET, 16_384, 3, shared) == Err(EACCES), "a writable capture ring");
    let (cstatus, cdata, ccontrol) = match (
        RoMapping::new(&cfd, STATUS_OFFSET, 4096),
        RoMapping::new(&cfd, DATA_OFFSET, 16_384),
        Mapping::new(&cfd, CONTROL_OFFSET, 4096),
    ) {
        (Ok(s), Ok(d), Ok(c)) => (Status(s), d, c),
        _ => {
            println!("nt-test: FAIL mmap of the capture stream");
            return Err(());
        }
    };
    check!(cstatus.word(DIRECTION) == 1, "capture direction");
    let mut capture = File::from(cfd);
    check!(sys::ioctl(&capture, START, &mut []).is_ok(), "START capture");
    let mut got = 0;
    while got < 4096 {
        if let Err(e) = periods(&mut capture) {
            println!("nt-test: FAIL {e}");
            return Err(());
        }
        got = cstatus.snapshot().map_or(0, |s| s.0);
        // Everything captured is read.
        ccontrol.words()[0].store(got, Ordering::Release);
    }
    check!(sys::ioctl(&capture, STOP, &mut []).is_ok(), "STOP capture");
    let mut pcm = vec![0u8; 16_384];
    check!(cdata.read(0, &mut pcm), "read the capture ring");
    check!(pcm.iter().all(|b| *b == 0), "the silent line in captured something");
    println!("nt-test: audio capture: {got} frames of silence from the line in (ring mapped read-only)");

    // ---- Children: the microphone is not inherited by default ----
    // The capture stream is closed first: a child asks for its own.
    drop((capture, cstatus, cdata, ccontrol));
    for (scope, want_capture) in [(None, false), (Some(7), true)] {
        if let Some(mask) = scope {
            check!(sys::caps_op(SET_CHILD_SCOPE, KIND_AUDIO, mask).is_ok(), "SET_CHILD_SCOPE(17, {mask})");
        }
        let Ok(pid) = sys::fork() else {
            println!("nt-test: FAIL fork");
            return Err(());
        };
        if pid == 0 {
            let rec = open_stream(&dev, request(inp, 16, 1024, 4));
            let play = open_stream(&dev, request(spare, 16, 1024, 4));
            let ok = play.is_ok() && if want_capture { rec.is_ok() } else { rec.as_ref().err() == Some(&EACCES) };
            if !ok {
                println!("nt-test: FAIL child (capture wanted: {want_capture}): capture {rec:?}, playback {play:?}");
            }
            sys::exit_now(i32::from(!ok));
        }
        check!(sys::wait_pid(pid) == Ok(0), "the child (capture wanted: {want_capture}) failed");
    }
    println!(
        "nt-test: audio children: capture EACCES by default, granted after SET_CHILD_SCOPE(17, 7); playback either way"
    );

    // ---- Close: the mappings stay, the stream is gone ----
    drop(stream);
    check!(status.word(STATE) == CLOSED, "status after close: {}", status.word(STATE));
    check!(data.words().iter().all(|w| w.load(Ordering::Acquire) == 0), "the ring after close");
    check!(endpoint(&dev, out).is_ok_and(|e| e.flags & FLAG_BUSY == 0), "the endpoint stayed busy");
    println!("nt-test: audio OK ({count} endpoints; a closed stream's pages stay mapped, its status CLOSED)");
    Ok(())
}
