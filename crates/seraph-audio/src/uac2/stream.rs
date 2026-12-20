//! The UAC2 isochronous stream state machine.
//!
//! A [`Stream`] carries one PCM ring ([`crate::pcm`]) over one
//! AudioStreaming interface, through a [`Transport`]: the device's default
//! control pipe and its isochronous endpoints, in `seraph-usb`'s terms
//! (setup packets as [`seraph_usb::spec::usb::setup`] builds them, device
//! speeds from [`seraph_usb::spec::speed`], endpoints as
//! [`IsoEndpoint`] with their xHCI context parameters, failures as
//! [`UsbError`]). The host controller driver behind the transport owns
//! every DMA buffer: packets cross the trait by copy, so the PCM ring
//! itself is never in a USB controller's IOMMU domain.
//!
//! ```text
//!   open      SET_INTERFACE(0), clock: validity, RANGE, CUR (SET CUR
//!             when programmable), through clock selectors
//!   start     SET_INTERFACE(alt), endpoints opened, queue primed
//!   service   completions reaped; playback: packets sized by the
//!             [`Pacer`] (nominal rate, or the device's feedback) and
//!             filled from the ring; capture: packets checked and stored
//!   stop      endpoints closed, SET_INTERFACE(0)
//! ```
//!
//! Playback's hardware pointer counts the frames *taken from the ring*
//! (what the application may overwrite); [`StreamInfo::delay_frames`] are
//! the frames queued but not yet sent. Every loop is bounded, and a device
//! that stops completing packets fails the stream after [`STALL_NS`]
//! instead of hanging it.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use seraph_usb::UsbError;
use seraph_usb::spec::speed;

use super::{AltSetting, AudioFunction, Clock, ClockSource, IsoEndpoint, MAX_DEPTH, Sync, rate_ranges, request};
use crate::pcm::{self, Buffers, Format, Geometry, Layout, Progress, Snapshot};
use crate::{AudioError, Direction, SharedRing};

/// A running stream with no completion for this long has failed.
pub const STALL_NS: u64 = 500_000_000;
/// Most completions handled per endpoint in one [`Stream::service`].
pub const REAP_MAX: usize = 64;

/// A completed isochronous packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Bytes transferred.
    pub len: usize,
    /// `false` for a missed service interval or a transfer error.
    pub ok: bool,
}

/// One USB audio device as the stream machine drives it.
pub trait Transport {
    /// The device's speed ([`seraph_usb::spec::speed`]).
    fn speed(&self) -> u8;
    /// A control transfer with an IN data stage; returns the bytes received.
    fn control_in(&mut self, setup: u64, buf: &mut [u8]) -> Result<usize, UsbError>;
    /// A control transfer with an OUT data stage (or none).
    fn control_out(&mut self, setup: u64, data: &[u8]) -> Result<(), UsbError>;
    /// Add an isochronous endpoint (Configure Endpoint).
    fn open(&mut self, ep: &IsoEndpoint) -> Result<(), UsbError>;
    /// Drop an endpoint; whatever is queued on it is abandoned.
    fn close(&mut self, address: u8);
    /// Queue one OUT packet for the next free service interval.
    /// `Ok(false)`: the endpoint's ring is full.
    fn submit_out(&mut self, address: u8, packet: &[u8]) -> Result<bool, UsbError>;
    /// Queue one IN packet of at most `len` bytes. `Ok(false)`: ring full.
    fn submit_in(&mut self, address: u8, len: usize) -> Result<bool, UsbError>;
    /// The next completed packet of the endpoint, in order (an IN
    /// packet's bytes in `buf`); `Ok(None)` when none has completed.
    fn reap(&mut self, address: u8, buf: &mut [u8]) -> Result<Option<Packet>, UsbError>;
}

/// Frames per service interval: the nominal rate (exact), or what the
/// device's feedback endpoint asks for (16.16 fixed point).
#[derive(Clone, Copy, Debug)]
pub struct Pacer {
    nominal: u32,
    rate: u32,
    /// Frames per interval in units of 1 / [`Pacer::UNIT`]: exact for the
    /// nominal rate and for any 16.16 feedback value.
    step: u64,
    acc: u64,
    max: u32,
    microframes: u32,
    full_speed: bool,
    shift: Option<i8>,
}

impl Pacer {
    /// Accumulator units per frame: 8000 intervals a second, 16.16.
    const UNIT: u64 = 8000 << 16;

    /// A pacer for `rate` Hz on an endpoint serviced every `microframes`
    /// 125 us, carrying at most `max` frames per interval. `None` when the
    /// nominal rate does not fit.
    pub fn new(rate: u32, microframes: u32, max: u32, full_speed: bool) -> Option<Self> {
        let step = (u64::from(rate) * u64::from(microframes)) << 16;
        let nominal = step / 8000;
        if nominal == 0 || step.div_ceil(Self::UNIT) > u64::from(max) || nominal > u64::from(u32::MAX / 2) {
            return None;
        }
        let nominal = nominal as u32;
        Some(Self { nominal, rate: nominal, step, acc: 0, max, microframes, full_speed, shift: None })
    }

    /// Frames for the next packet.
    pub fn next_frames(&mut self) -> u32 {
        self.acc += self.step;
        let n = self.acc / Self::UNIT;
        self.acc %= Self::UNIT;
        (n as u32).min(self.max)
    }

    /// The rate in use, frames per interval (16.16).
    pub const fn rate(&self) -> u32 {
        self.rate
    }

    /// The nominal rate, frames per interval (16.16).
    pub const fn nominal(&self) -> u32 {
        self.nominal
    }

    /// Back to the nominal rate (a restart).
    pub fn reset(&mut self, rate: u32) {
        self.step = (u64::from(rate) * u64::from(self.microframes)) << 16;
        self.rate = self.nominal;
        self.acc = 0;
        self.shift = None;
    }

    /// A feedback packet: 10.14 frames per frame in 3 bytes (full speed)
    /// or 16.16 frames per microframe in 4. Devices disagree about the
    /// unit, so (as Linux does) the first plausible value fixes a
    /// power-of-two correction; after that a value further than 1/8 from
    /// the nominal rate is refused. `true` if the value was taken.
    pub fn feedback(&mut self, raw: &[u8]) -> bool {
        let per_unit: u64 = match raw.len() {
            3 => u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], 0])) << 2,
            n if n >= 4 => u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) & 0x0fff_ffff),
            _ => return false,
        };
        if per_unit == 0 {
            return false;
        }
        // Per service interval, by the specification's units.
        let units = if self.full_speed && raw.len() == 3 { (self.microframes / 8).max(1) } else { self.microframes };
        let value = per_unit * u64::from(units);
        let (low, high) = (u64::from(self.nominal - self.nominal / 8), u64::from(self.nominal + self.nominal / 8));
        let scaled = |s: i8| if s >= 0 { value << s } else { value >> -s };
        let shift = match self.shift {
            Some(s) => s,
            None => {
                let Some(s) =
                    [0i8, 1, -1, 2, -2, 3, -3, 4, -4].into_iter().find(|&s| (low..=high).contains(&scaled(s)))
                else {
                    return false;
                };
                s
            }
        };
        let v = scaled(shift);
        if !(low..=high).contains(&v) {
            return false;
        }
        self.shift = Some(shift);
        self.rate = v as u32;
        self.step = v * 8000;
        true
    }
}

/// How ring samples become wire samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Packing {
    /// The same bytes (16 bits in 2, 20 / 24 / 32 bits in 4).
    Verbatim,
    /// 20 / 24 bits in 3-byte subslots: the ring sample's top three bytes.
    Packed3,
}

fn packing(alt: &AltSetting, format: Format) -> Option<Packing> {
    if !alt.pcm() || alt.channels != format.channels || alt.bits != format.bits {
        return None;
    }
    match (format.bits, alt.subslot) {
        (16, 2) | (20 | 24 | 32, 4) => Some(Packing::Verbatim),
        (20 | 24, 3) => Some(Packing::Packed3),
        _ => None,
    }
}

/// A stream's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Alternate setting 0: no bandwidth, nothing queued.
    Stopped,
    /// Streaming.
    Running,
    /// Given up (the reason is in [`StreamInfo::failure`]); only
    /// [`Stream::close`] remains.
    Failed,
}

/// Counters of one stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Data packets completed.
    pub packets: u64,
    /// Data packets that completed with an error or were missed.
    pub packet_errors: u64,
    /// Capture packets that were not a whole number of frames (the
    /// remainder is dropped).
    pub ragged: u64,
    /// Feedback values taken.
    pub feedback: u64,
    /// Feedback values refused (implausible, or a failed packet).
    pub feedback_refused: u64,
    /// Control requests sent.
    pub requests: u64,
}

/// What is known about a stream.
#[derive(Clone, Copy, Debug)]
pub struct StreamInfo {
    /// The AudioStreaming interface.
    pub interface: u8,
    /// The alternate setting that carries the format.
    pub alt: u8,
    /// The clock source driving it.
    pub clock: u8,
    /// Which way the samples go.
    pub direction: Direction,
    /// The sample format.
    pub format: Format,
    /// The ring's shape.
    pub geometry: Geometry,
    /// The ring's layout.
    pub layout: Layout,
    /// The state.
    pub state: State,
    /// Why it failed.
    pub failure: Option<&'static str>,
    /// The last published snapshot.
    pub snapshot: Snapshot,
    /// Playback frames taken from the ring and not yet sent.
    pub delay_frames: u64,
    /// The pacer's rate, frames per service interval (16.16).
    pub rate: u32,
    /// Counters.
    pub stats: Stats,
}

/// One PCM stream over one AudioStreaming interface.
#[derive(Debug)]
pub struct Stream<S: SharedRing> {
    control: u8,
    interface: u8,
    alt: AltSetting,
    clock: u8,
    direction: Direction,
    format: Format,
    geometry: Geometry,
    layout: Layout,
    bufs: Buffers<S>,
    packing: Packing,
    pacer: Pacer,
    ahead: usize,
    state: State,
    failure: Option<&'static str>,
    progress: Progress,
    /// Playback: frames of each packet in flight. Capture: one entry per
    /// IN request in flight.
    flight: VecDeque<u32>,
    played: u64,
    feedback_pending: bool,
    last_completion: u64,
    ring_buf: Vec<u8>,
    wire_buf: Vec<u8>,
    stats: Stats,
}

fn usb<T>(r: Result<T, UsbError>) -> Result<T, AudioError> {
    r.map_err(AudioError::Usb)
}

/// GET CUR of `len` bytes (at most 4), little endian.
fn get_cur<T: Transport>(t: &mut T, setup: u64, len: usize, stats: &mut Stats) -> Result<u32, AudioError> {
    let mut b = [0u8; 4];
    stats.requests += 1;
    if usb(t.control_in(setup, &mut b[..len]))? < len {
        return Err(AudioError::Usb(UsbError::BadDescriptor("short answer to GET CUR")));
    }
    Ok(u32::from_le_bytes(b))
}

/// Make clock source `s` run at `rate`: valid, in its RANGE, and CUR equal
/// to it (set when the source is programmable, then read back).
fn tune_source<T: Transport>(
    t: &mut T,
    control: u8,
    s: &ClockSource,
    rate: u32,
    stats: &mut Stats,
) -> Result<(), AudioError> {
    if s.validity().readable()
        && get_cur(t, request::get_cur(control, s.id, request::CS_CLOCK_VALID, 0, 1), 1, stats)? == 0
    {
        return Err(AudioError::NotSupported("clock source not valid"));
    }
    if !s.frequency().readable() {
        return Err(AudioError::NotSupported("clock frequency control"));
    }
    let mut range = [0u8; 2 + 12 * request::MAX_RANGES];
    stats.requests += 1;
    let setup = request::get_range(control, s.id, request::CS_SAM_FREQ, 0, range.len() as u16);
    let n = usb(t.control_in(setup, &mut range))?.min(range.len());
    let ranges = usb(rate_ranges(&range[..n]))?;
    if !ranges.is_empty() && !ranges.iter().any(|r| r.contains(rate)) {
        return Err(AudioError::BadFormat);
    }
    let cur = request::get_cur(control, s.id, request::CS_SAM_FREQ, 0, 4);
    if get_cur(t, cur, 4, stats)? == rate {
        return Ok(());
    }
    if !s.frequency().writable() {
        return Err(AudioError::BadFormat);
    }
    stats.requests += 1;
    usb(t.control_out(request::set_cur(control, s.id, request::CS_SAM_FREQ, 0, 4), &rate.to_le_bytes()))?;
    if get_cur(t, cur, 4, stats)? != rate {
        return Err(AudioError::NotSupported("clock source does not take the rate"));
    }
    Ok(())
}

/// Make clock entity `id` deliver `rate`; returns the source that does.
/// A selector's current pin is tried first, the others only when the
/// selector is programmable (and when none of them does, the selector is
/// put back). A multiplier is refused (its factor is the device's
/// business).
fn tune<T: Transport>(
    t: &mut T,
    f: &AudioFunction,
    id: u8,
    rate: u32,
    depth: usize,
    stats: &mut Stats,
) -> Result<u8, AudioError> {
    if depth > MAX_DEPTH {
        return Err(AudioError::Usb(UsbError::BadDescriptor("clock path too deep or looping")));
    }
    match f.clock(id) {
        None => Err(AudioError::Usb(UsbError::BadDescriptor("clock reference names no clock entity"))),
        Some(Clock::Multiplier(_)) => Err(AudioError::NotSupported("clock multiplier")),
        Some(Clock::Source(s)) => tune_source(t, f.control, s, rate, stats).map(|()| s.id),
        Some(Clock::Selector(x)) => {
            let pins = x.sources.len();
            // Without a readable selector control, pin 1 is the device's default.
            let current = if x.selector().readable() {
                let pin = get_cur(t, request::get_cur(f.control, x.id, request::CX_CLOCK_SELECTOR, 0, 1), 1, stats)?;
                if pin == 0 || pin as usize > pins {
                    return Err(AudioError::Usb(UsbError::BadDescriptor("clock selector names no pin")));
                }
                pin as usize
            } else {
                1
            };
            // The current pin's refusal is the one reported.
            let mut first = None;
            let mut moved = false;
            for pin in core::iter::once(current).chain((1..=pins).filter(|&p| p != current)) {
                if pin != current {
                    if !x.selector().writable() {
                        break;
                    }
                    stats.requests += 1;
                    let set = request::set_cur(f.control, x.id, request::CX_CLOCK_SELECTOR, 0, 1);
                    if let Err(e) = t.control_out(set, &[pin as u8]) {
                        first.get_or_insert(AudioError::Usb(e));
                        continue;
                    }
                    moved = true;
                }
                match tune(t, f, x.sources[pin - 1], rate, depth + 1, stats) {
                    Ok(source) => return Ok(source),
                    Err(e) => _ = first.get_or_insert(e),
                }
            }
            // Nothing works: the selector goes back where it was.
            if moved {
                stats.requests += 1;
                let set = request::set_cur(f.control, x.id, request::CX_CLOCK_SELECTOR, 0, 1);
                let _ = t.control_out(set, &[current as u8]);
            }
            Err(first.unwrap_or(AudioError::BadFormat))
        }
    }
}

impl<S: SharedRing> Stream<S> {
    /// Open a stream on AudioStreaming interface `interface` of `f`: the
    /// first alternate setting that carries `format` at the device's
    /// speed, its clock tuned to the rate, the interface left idle
    /// (alternate setting 0). The status page is initialized.
    pub fn open<T: Transport>(
        t: &mut T,
        f: &AudioFunction,
        interface: u8,
        format: Format,
        geometry: Geometry,
        bufs: Buffers<S>,
    ) -> Result<Self, AudioError> {
        let layout = geometry.layout(format)?;
        if bufs.data.pages() < layout.data_pages
            || bufs.data.pages() > pcm::MAX_DATA_PAGES
            || bufs.status.pages() == 0
            || bufs.control.pages() == 0
        {
            return Err(AudioError::BadGeometry);
        }
        let s = f.stream(interface).ok_or(AudioError::NoEndpoint)?;
        let (sp, full) = (t.speed(), t.speed() == speed::FULL);
        if sp == speed::LOW {
            return Err(AudioError::NotSupported("low-speed audio"));
        }
        // An asynchronous sink follows its feedback: one frame of headroom.
        let fit = |a: &AltSetting| {
            let headroom = u32::from(s.direction == Direction::Playback && a.data.sync() == Sync::Asynchronous);
            let max = a.interval_frames().min(u32::from(u16::MAX));
            let pacer = Pacer::new(format.rate, a.data.microframes(sp), max.saturating_sub(headroom), full)?;
            Some((packing(a, format)?, Pacer { max, ..pacer }))
        };
        let (alt, (packing, pacer)) =
            s.alts.iter().find_map(|a| fit(a).map(|p| (*a, p))).ok_or(AudioError::BadFormat)?;
        let mut stats = Stats::default();
        stats.requests += 1;
        usb(t.control_out(request::set_interface(interface, 0), &[]))?;
        let clock = f.terminal_clock(alt.terminal).ok_or(AudioError::NoEndpoint)?;
        let clock = tune(t, f, clock, format.rate, 0, &mut stats)?;
        if !pcm::init_status(bufs.status.words(), format, geometry, layout, s.direction) {
            return Err(AudioError::BadGeometry);
        }
        if s.direction == Direction::Playback {
            pcm::zero(bufs.data.words(), 0, u64::from(layout.ring_bytes));
        }
        let max = pacer.max as usize;
        Ok(Self {
            control: f.control,
            interface,
            alt,
            clock,
            direction: s.direction,
            format,
            geometry,
            layout,
            bufs,
            packing,
            pacer,
            // About 2 ms of packets in flight at high speed, 4 ms at full speed.
            ahead: (32 / alt.data.microframes(sp).max(1)).clamp(2, 16) as usize,
            state: State::Stopped,
            failure: None,
            progress: Progress::default(),
            flight: VecDeque::new(),
            played: 0,
            feedback_pending: false,
            last_completion: 0,
            ring_buf: alloc::vec![0; max * layout.frame_bytes as usize],
            wire_buf: alloc::vec![0; (max * alt.frame_bytes() as usize).max(alt.data.interval_bytes() as usize)],
            stats,
        })
    }

    /// What is known about the stream.
    pub fn info(&self) -> StreamInfo {
        StreamInfo {
            interface: self.interface,
            alt: self.alt.alt,
            clock: self.clock,
            direction: self.direction,
            format: self.format,
            geometry: self.geometry,
            layout: self.layout,
            state: self.state,
            failure: self.failure,
            snapshot: self.progress.snap,
            delay_frames: match self.direction {
                Direction::Playback => self.flight.iter().map(|&n| u64::from(n)).sum(),
                Direction::Capture => 0,
            },
            rate: self.pacer.rate(),
            stats: self.stats,
        }
    }

    /// The stream's state.
    pub fn state(&self) -> State {
        self.state
    }

    /// The stream's memory.
    pub fn buffers(&self) -> &Buffers<S> {
        &self.bufs
    }

    /// The AudioControl interface its requests go to.
    pub fn control_interface(&self) -> u8 {
        self.control
    }

    /// Start: select the alternate setting, open the endpoints, prime the
    /// queue. A playback ring is read from its start (the hardware
    /// pointer is rounded up to a whole ring), so the application fills
    /// it before it starts the stream. On an error nothing is left open.
    pub fn start<T: Transport>(&mut self, t: &mut T, now_ns: u64) -> Result<(), AudioError> {
        match self.state {
            State::Stopped => {}
            State::Running => return Err(AudioError::State("running")),
            State::Failed => return Err(AudioError::State("failed")),
        }
        self.stats.requests += 1;
        usb(t.control_out(request::set_interface(self.interface, self.alt.alt), &[]))?;
        let mut opened = usb(t.open(&self.alt.data));
        if let (Ok(()), Some(fb)) = (&opened, &self.alt.feedback) {
            opened = usb(t.open(fb));
            if opened.is_err() {
                t.close(self.alt.data.address);
            }
        }
        if let Err(e) = opened {
            self.stats.requests += 1;
            let _ = t.control_out(request::set_interface(self.interface, 0), &[]);
            return Err(e);
        }
        self.pacer.reset(self.format.rate);
        self.flight.clear();
        self.feedback_pending = false;
        self.played = 0;
        self.last_completion = now_ns;
        self.progress.restart(self.bufs.status.words(), self.layout.ring_frames, now_ns);
        self.state = State::Running;
        pcm::set_state(self.bufs.status.words(), pcm::state::RUNNING);
        if let Err(why) = self.refill(t, now_ns) {
            self.fail(t, why);
            return Err(AudioError::Broken(why));
        }
        Ok(())
    }

    /// Give the stream up: endpoints closed, interface idle, state failed.
    fn fail<T: Transport>(&mut self, t: &mut T, why: &'static str) {
        self.shut(t);
        self.state = State::Failed;
        self.failure = Some(why);
        pcm::set_state(self.bufs.status.words(), pcm::state::FAILED);
    }

    /// Close the endpoints and go back to alternate setting 0.
    fn shut<T: Transport>(&mut self, t: &mut T) -> bool {
        t.close(self.alt.data.address);
        if let Some(fb) = &self.alt.feedback {
            t.close(fb.address);
        }
        self.flight.clear();
        self.feedback_pending = false;
        if self.direction == Direction::Playback {
            pcm::zero(self.bufs.data.words(), 0, u64::from(self.layout.ring_bytes));
        }
        self.stats.requests += 1;
        t.control_out(request::set_interface(self.interface, 0), &[]).is_ok()
    }

    /// Copy `frames` frames between the ring (at frame `at`, wrapping) and
    /// `ring_buf`.
    fn ring_copy(&mut self, at: u64, frames: u32, out: bool) -> bool {
        let fb = u64::from(self.layout.frame_bytes);
        let ring = u64::from(self.layout.ring_frames);
        let first = u64::from(frames).min(ring - at % ring);
        let (a, b) = self.ring_buf[..(u64::from(frames) * fb) as usize].split_at_mut((first * fb) as usize);
        let words = self.bufs.data.words();
        if out {
            pcm::read_bytes(words, at % ring * fb, a) && pcm::read_bytes(words, 0, b)
        } else {
            pcm::write_bytes(words, at % ring * fb, a) && pcm::write_bytes(words, 0, b)
        }
    }

    /// Keep the endpoints' queues full. Playback packets are sized by the
    /// pacer, filled from the ring and counted into the hardware pointer.
    fn refill<T: Transport>(&mut self, t: &mut T, now_ns: u64) -> Result<bool, &'static str> {
        if let Some(fb) = self.alt.feedback
            && !self.feedback_pending
        {
            self.feedback_pending =
                t.submit_in(fb.address, usize::from(fb.max_packet).min(4)).map_err(|_| "feedback endpoint")?;
        }
        let address = self.alt.data.address;
        if self.direction == Direction::Capture {
            while self.flight.len() < self.ahead {
                if !t.submit_in(address, self.alt.data.interval_bytes() as usize).map_err(|_| "data endpoint")? {
                    break;
                }
                self.flight.push_back(0);
            }
            return Ok(false);
        }
        let mut hw = self.progress.snap.hw_ptr;
        let (ring_fb, wire_fb) = (self.layout.frame_bytes as usize, self.alt.frame_bytes() as usize);
        while self.flight.len() < self.ahead {
            // Peek the size: a full ring must not consume pacer state.
            let mut pacer = self.pacer;
            let n = pacer.next_frames();
            if n > self.layout.ring_frames || !self.ring_copy(hw, n, true) {
                return Err("ring memory");
            }
            let frames = n as usize;
            let wire = match self.packing {
                Packing::Verbatim => &self.ring_buf[..frames * ring_fb],
                Packing::Packed3 => {
                    let (wire, _) = self.wire_buf.as_chunks_mut::<3>();
                    let (ring, _) = self.ring_buf[..frames * ring_fb].as_chunks::<4>();
                    for (w, r) in wire.iter_mut().zip(ring) {
                        w.copy_from_slice(&r[1..]);
                    }
                    &self.wire_buf[..frames * wire_fb]
                }
            };
            if !t.submit_out(address, wire).map_err(|_| "data endpoint")? {
                break;
            }
            self.pacer = pacer;
            self.flight.push_back(n);
            hw += u64::from(n);
        }
        Ok(self.advance(hw, now_ns))
    }

    fn advance(&mut self, hw: u64, now_ns: u64) -> bool {
        let b = &self.bufs;
        self.progress.advance(
            b.data.words(),
            b.status.words(),
            b.control.words(),
            self.direction,
            self.layout,
            self.geometry.period_frames,
            hw,
            now_ns,
        ) != 0
    }

    /// Service the stream (from the host controller's interrupt, or a
    /// poll): reap completions, take feedback, store captured packets,
    /// refill the queues. `true` if a period completed or the stream
    /// failed (the application is to be woken).
    pub fn service<T: Transport>(&mut self, t: &mut T, now_ns: u64) -> bool {
        if self.state != State::Running {
            return false;
        }
        let done = self.reap(t, now_ns).and_then(|captured| Ok(self.refill(t, now_ns)? || captured));
        match done {
            Ok(period) => period,
            Err(why) => {
                self.fail(t, why);
                true
            }
        }
    }

    /// Reap completions: feedback values, sent playback packets, captured
    /// packets (stored in the ring). `true` if a capture period completed.
    fn reap<T: Transport>(&mut self, t: &mut T, now_ns: u64) -> Result<bool, &'static str> {
        if let Some(fb) = self.alt.feedback {
            let mut raw = [0u8; 4];
            for _ in 0..REAP_MAX {
                let Some(p) = t.reap(fb.address, &mut raw).map_err(|_| "feedback endpoint")? else { break };
                self.feedback_pending = false;
                if p.ok && self.pacer.feedback(&raw[..p.len.min(4)]) {
                    self.stats.feedback += 1;
                } else {
                    self.stats.feedback_refused += 1;
                }
            }
        }
        let address = self.alt.data.address;
        let mut hw = self.progress.snap.hw_ptr;
        let mut any = false;
        let mut wire = core::mem::take(&mut self.wire_buf);
        let mut result = Ok(());
        for _ in 0..REAP_MAX {
            if self.flight.is_empty() {
                break;
            }
            let p = match t.reap(address, if self.direction == Direction::Capture { &mut wire } else { &mut [] }) {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(_) => {
                    result = Err("data endpoint");
                    break;
                }
            };
            any = true;
            self.stats.packets += 1;
            let sent = self.flight.pop_front().unwrap_or(0);
            if !p.ok {
                self.stats.packet_errors += 1;
                self.progress.error();
            }
            if self.direction == Direction::Playback {
                self.played += u64::from(sent);
                continue;
            }
            if !p.ok {
                continue;
            }
            let wire_fb = self.alt.frame_bytes() as usize;
            let len = p.len.min(wire.len());
            if len % wire_fb != 0 {
                self.stats.ragged += 1;
            }
            let frames = (len / wire_fb).min(self.ring_buf.len() / self.layout.frame_bytes as usize);
            let ring_bytes = frames * self.layout.frame_bytes as usize;
            match self.packing {
                Packing::Verbatim => self.ring_buf[..ring_bytes].copy_from_slice(&wire[..ring_bytes]),
                Packing::Packed3 => {
                    let (ring, _) = self.ring_buf[..ring_bytes].as_chunks_mut::<4>();
                    for (r, w) in ring.iter_mut().zip(wire.as_chunks::<3>().0) {
                        r[0] = 0;
                        r[1..].copy_from_slice(w);
                    }
                }
            }
            if !self.ring_copy(hw, frames as u32, false) {
                result = Err("ring memory");
                break;
            }
            hw += frames as u64;
        }
        self.wire_buf = wire;
        result?;
        if any {
            self.last_completion = now_ns;
        } else if now_ns.saturating_sub(self.last_completion) > STALL_NS {
            return Err("no isochronous completions");
        }
        Ok(self.direction == Direction::Capture && self.advance(hw, now_ns))
    }

    /// Stop: endpoints closed, the interface back at alternate setting 0,
    /// a playback ring zeroed. A stopped stream stays stopped.
    pub fn stop<T: Transport>(&mut self, t: &mut T, now_ns: u64) -> Result<(), AudioError> {
        match self.state {
            State::Stopped => return Ok(()),
            State::Failed => return Err(AudioError::State("failed")),
            State::Running => {}
        }
        // What completed meanwhile still counts.
        if let Err(why) = self.reap(t, now_ns) {
            self.fail(t, why);
            return Err(AudioError::Broken(why));
        }
        if !self.shut(t) {
            self.state = State::Failed;
            self.failure = Some("SET_INTERFACE(0) refused");
            pcm::set_state(self.bufs.status.words(), pcm::state::FAILED);
            return Err(AudioError::Broken("SET_INTERFACE(0) refused"));
        }
        self.state = State::Stopped;
        pcm::set_state(self.bufs.status.words(), pcm::state::STOPPED);
        Ok(())
    }

    /// Close the stream (stopping it first) and give its memory back.
    pub fn close<T: Transport>(mut self, t: &mut T, now_ns: u64) -> Buffers<S> {
        if self.state == State::Running {
            let _ = self.stop(t, now_ns);
        }
        pcm::set_state(self.bufs.status.words(), pcm::state::CLOSED);
        self.bufs
    }
}
