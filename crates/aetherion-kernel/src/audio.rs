//! Audio: HDA controllers behind the IOMMU (seraph-audio), PCM streams for
//! Ring 3 (`/dev/aetherion-audio`), and the `audio-keeper` thread.
//!
//! [`init`] attaches every High Definition Audio controller (PCI class
//! 04:03, up to [`MAX_CONTROLLERS`], address order) through
//! `seraph_audio::hw::attach`: refused without an enforcing IOMMU, the
//! controller put into reset through its registers first (whatever
//! firmware left running stops), a fresh default-deny domain *before* bus
//! mastering, its interrupt on MSI-X entry 0 or MSI on CPU 0 (a remapped
//! message where the IOMMU remaps interrupts). The driver then resets the
//! controller, sets up CORB / RIRB and the DMA position buffer in one
//! command page, and walks every codec `STATESTS` reports. Without a
//! controller nothing starts and no capability is minted.
//!
//! **Streams.** A stream is a PCM ring in a `SharedMemory` region mapped
//! into the controller's domain (r-- for playback: the device only reads
//! it; rw- for capture), a status page the driver writes and a control page
//! the application writes; neither page is ever in a device domain. The
//! same three regions are mapped into the Ring-3 process by the
//! personality, so no sample is copied by the kernel. A stream is closed
//! in this order: the device stopped and its descriptor reset, the ring
//! unmapped from the domain (IOTLB invalidated), and only then the driver's
//! handles dropped.
//!
//! **Authority.** `init` holds the original `Object::Audio(1)`; the
//! personality gets READ | WRITE | EXECUTE | GRANT (`linux::init`).
//! [`info`] / [`endpoint`] need READ, [`open`] READ | WRITE for a playback
//! endpoint and READ | EXECUTE for a capture one, checked on the *process's*
//! capability; the stream is an `Object::AudioStream` minted in the
//! process's agent as that capability's child, so revoking it (or the
//! personality's, or `init`'s) closes the stream: `audio-keeper` sweeps.
//! Stream memory is charged to the personality's agent (process agents
//! have no budget) and refunded at the close. Every open, refusal and
//! close is audited (`AudioOpened`, `AudioDenied`, `AudioClosed`).
//!
//! **Locking.** `AUDIO` is a sleeping mutex: never taken under a spinlock
//! or from interrupt context, never held together with `LINUX` or another
//! sleeping mutex. The registry is taken under it for short sections.
//! `audio-keeper` services the controllers under it (buffer completions
//! acknowledged, positions published, revoked streams closed), **drops
//! it**, and only then wakes the personality's waiters (`LINUX`, nothing
//! else held). The interrupt handler only counts and wakes the thread.
//! `INIT_CAP` is a leaf spinlock.

#![cfg_attr(not(feature = "selftest-audio"), allow(dead_code))] // inspection API: first user is the audio self-test

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use cherub_cap::{CapId, Rights};
use ophanim_agent::sched::{self, Placement, Process, Tid};
use ophanim_agent::sync::Mutex;
use ophanim_agent::{AgentId, Object, Resource, with_registry};
use seraph_audio::hda::codec::{Jack, Kind};
use seraph_audio::hda::{Config, State, StreamConfig, spec};
use seraph_audio::hw::{self, Binding, HwHda};
use seraph_audio::pcm::{self, Buffers};
use seraph_audio::service::{self, Entry, Table};
use seraph_audio::{AudioError, Direction};
use seraph_frame::pci::PciAddress;
use seraph_frame::shm::SharedMemory;
use seraph_frame::sync::SpinLock;
use virtue_linux::audio::{AudioInfo, AudioSpec, AudioStream, EndpointFacts, endpoint_flags};

use crate::{ipc, kprintln, platform};

/// Controllers attached at most.
pub const MAX_CONTROLLERS: usize = 4;
/// CPU the controllers' interrupts are routed to.
const IRQ_CPU: usize = 0;
/// `audio-keeper`'s period while a stream runs: the watchdog behind the
/// buffer-completion interrupt (a lost one costs at most this).
const ACTIVE_PERIOD_NS: u64 = 20_000_000;
/// Its period otherwise: the revocation sweep.
const IDLE_PERIOD_NS: u64 = 250_000_000;

const EBUSY: i64 = 16;
const ENODEV: i64 = 19;
const EINVAL: i64 = 22;
const EIO: i64 = 5;

/// One attached controller.
pub struct Ctrl {
    /// The driver.
    pub hda: HwHda,
    /// Its domain, interrupt and PCI function.
    pub binding: Binding,
}

/// The audio service's state.
pub struct Audio {
    /// The controllers, in PCI address order.
    pub ctrls: Vec<Ctrl>,
    table: Table,
}

impl Audio {
    /// Endpoints over all controllers.
    pub fn endpoints(&self) -> usize {
        self.ctrls.iter().map(|c| c.hda.endpoints()).sum()
    }

    /// Streams open.
    pub fn streams(&self) -> usize {
        self.table.len()
    }

    /// The controller and its endpoint index for global endpoint `index`.
    pub fn locate(&self, index: u32) -> Option<(usize, usize)> {
        let mut left = index as usize;
        for (i, c) in self.ctrls.iter().enumerate() {
            let n = c.hda.endpoints();
            if left < n {
                return Some((i, left));
            }
            left -= n;
        }
        None
    }

    /// The controller and driver stream of service stream `id`.
    pub fn device_of(&self, id: u64) -> Option<(usize, usize)> {
        self.table.get(id).map(|e| e.device)
    }

    /// Stop stream `id` at the device, take its ring out of the domain and
    /// close its books (`e` was taken out of the table).
    fn close_entry(&mut self, id: u64, e: &Entry) {
        let (c, s) = e.device;
        let periods = match self.ctrls.get_mut(c) {
            Some(ctrl) => {
                let periods = ctrl.hda.stream(s).map_or(0, |i| i.snapshot.periods);
                // A failed close leaves the pages with the domain (kept,
                // never released, by the DMA space).
                let _ = ctrl.hda.close(s);
                periods
            }
            None => 0,
        };
        with_registry(|r| service::finish_close(r, id, e, periods));
    }
}

/// The service (sleeping mutex; see the module docs).
pub static AUDIO: Mutex<Option<Audio>> = Mutex::new(None);
static KEEPER: AtomicU64 = AtomicU64::new(0);
static IRQS: AtomicU64 = AtomicU64::new(0);
static CONTROLLERS: AtomicUsize = AtomicUsize::new(0);
/// A start, stop or close happened: the personality's waiters are told.
static NOTIFY: AtomicBool = AtomicBool::new(false);
/// `init`'s original `Object::Audio` capability (leaf).
static INIT_CAP: SpinLock<Option<CapId>> = SpinLock::new(None);
/// Readings handed out without a calibrated clock (1 us each).
static FALLBACK_NS: AtomicU64 = AtomicU64::new(0);

/// The controllers' MSI-X / MSI handler (interrupt context): wake
/// `audio_keeper`.
fn on_irq(_vector: u8, _cpu: usize) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    kick();
}

/// Wake `audio_keeper`.
pub fn kick() {
    let t = KEEPER.load(Ordering::Acquire);
    if t != 0 {
        sched::wake(Tid(t));
    }
}

/// Interrupts taken.
pub fn irqs() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// Controllers attached.
pub fn controllers() -> usize {
    CONTROLLERS.load(Ordering::Acquire)
}

/// `init`'s original `Object::Audio` capability, once a controller is up.
pub fn init_cap() -> Option<CapId> {
    *INIT_CAP.lock()
}

/// The driver's clock: calibrated TSC time, or (no calibration) a counter
/// that advances 1 us per reading, so every wait stays bounded.
fn clock() -> u64 {
    match platform::now_ns() {
        0 => FALLBACK_NS.fetch_add(1_000, Ordering::Relaxed),
        t => t,
    }
}

fn find() -> Vec<PciAddress> {
    hw::find(platform::devices().iter().map(|d| d.addr), MAX_CONTROLLERS)
}

/// What a pin is, for people.
pub fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::LineOut => "line out",
        Kind::Speaker => "speaker",
        Kind::Headphone => "headphones",
        Kind::LineIn => "line in",
        Kind::Microphone => "microphone",
        Kind::Digital => "digital",
        Kind::Other => "audio",
    }
}

/// `44.1/48/96 kHz` for a rate mask.
fn rates(mask: u32) -> String {
    let mut s = String::new();
    for (i, r) in spec::RATES.iter().enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        if !s.is_empty() {
            s.push('/');
        }
        if r % 1000 == 0 {
            s.push_str(&alloc::format!("{}", r / 1000));
        } else {
            s.push_str(&alloc::format!("{}.{}", r / 1000, r % 1000 / 100));
        }
    }
    s.push_str(" kHz");
    s
}

/// `16/24-bit` for a size mask.
fn sizes(mask: u32) -> String {
    let mut s = String::new();
    for (i, b) in spec::SIZES.iter().enumerate() {
        if mask & (1 << i) != 0 {
            if !s.is_empty() {
                s.push('/');
            }
            s.push_str(&alloc::format!("{}", b));
        }
    }
    s.push_str("-bit");
    s
}

fn attach(addr: PciAddress, log: bool) -> Option<Ctrl> {
    let frames = cherub_mm::frames()?;
    let (hda, binding) = match hw::attach(addr, frames, on_irq, IRQ_CPU, clock, Config::default()) {
        Ok(v) => v,
        Err(e) => {
            if log {
                kprintln!("  audio       {}: HDA controller not attached: \x1b[93m{}\x1b[0m", addr, e);
            }
            return None;
        }
    };
    if log {
        let id = platform::devices().iter().find(|d| d.addr == addr).map_or((0, 0), |d| (d.vendor, d.device));
        let g = hda.gcap();
        let (major, minor) = hda.version();
        let (corb, rirb) = hda.ring_entries();
        kprintln!(
            "  audio       {} HDA {}.{} {:04x}:{:04x}: IOMMU domain {}, {} vector {:#x}, {} out + {} in stream descriptors{}, CORB/RIRB {}/{}, position from {}; {} codec(s), {} endpoint(s)",
            addr,
            major,
            minor,
            id.0,
            id.1,
            binding.domain(),
            binding.mode(),
            hda.vector().unwrap_or(0),
            g.oss,
            g.iss,
            if g.ok64 { ", 64-bit" } else { "" },
            corb,
            rirb,
            if hda.position_buffer() { "the DMA position buffer" } else { "LPIB" },
            hda.codecs().len(),
            hda.endpoints(),
        );
        for c in hda.codecs() {
            let eps: Vec<String> = c
                .endpoints
                .iter()
                .map(|e| {
                    let conv = if e.direction == Direction::Capture { "ADC" } else { "DAC" };
                    alloc::format!(
                        "{} (pin {}, {} {}, {}, {}, {} ch)",
                        kind_name(e.kind),
                        e.pin,
                        conv,
                        e.converter,
                        rates(e.rates),
                        sizes(e.sizes),
                        e.channels
                    )
                })
                .collect();
            kprintln!(
                "  audio       {} codec {} {:04x}:{:04x} ({} widgets): {}",
                addr,
                c.addr,
                c.vendor >> 16,
                c.vendor & 0xffff,
                c.widgets.len(),
                if eps.is_empty() { String::from("no usable endpoint") } else { eps.join(", ") }
            );
        }
        for r in hda.refused() {
            kprintln!("  audio       {} codec {}: \x1b[93mnot used: {}\x1b[0m", addr, r.addr, r.error);
        }
    }
    Some(Ctrl { hda, binding })
}

/// Attach every HDA controller, mint `init`'s capability, start
/// `audio_keeper`.
pub fn init() {
    let found = find();
    if found.is_empty() {
        kprintln!("  audio       no HDA controller");
        return;
    }
    let ctrls: Vec<Ctrl> = found.into_iter().filter_map(|a| attach(a, true)).collect();
    if ctrls.is_empty() {
        return;
    }
    let n = ctrls.len();
    let endpoints: usize = ctrls.iter().map(|c| c.hda.endpoints()).sum();
    CONTROLLERS.store(n, Ordering::Release);
    *AUDIO.lock() = Some(Audio { ctrls, table: Table::default() });
    let init = ipc::init_agent();
    match with_registry(|r| r.grant_original(init, Object::Audio(1), Rights::ALL)) {
        Ok(c) => *INIT_CAP.lock() = Some(c),
        Err(e) => kprintln!("  audio       \x1b[91mno capability minted: {:?}\x1b[0m", e),
    }
    let mut p = Process::kernel("audio");
    match p.spawn_on("audio-keeper", None, Placement::Any, audio_keeper) {
        Ok(t) => KEEPER.store(t.0, Ordering::Release),
        Err(e) => kprintln!("  audio       \x1b[91maudio-keeper not started: {:?}\x1b[0m", e),
    }
    kprintln!(
        "  audio       {} controller(s), {} endpoint(s): PCM rings are the devices' DMA buffers (zero-copy), capability Audio(1) -> init",
        n,
        endpoints
    );
}

/// The driver's refusals as errno values.
fn errno(e: AudioError) -> i64 {
    match e {
        AudioError::Busy | AudioError::NoDescriptor => EBUSY,
        AudioError::BadFormat | AudioError::BadGeometry | AudioError::NotSupported(_) => EINVAL,
        AudioError::NoEndpoint | AudioError::NoStream => ENODEV,
        AudioError::Dma => service::ENOMEM,
        _ => EIO,
    }
}

/// `/dev/aetherion-audio` `INFO` through `client`'s `Object::Audio`
/// capability `cap` (READ).
pub fn info(client: AgentId, cap: CapId) -> Result<AudioInfo, i64> {
    with_registry(|r| service::authorize(r, client, cap, Rights::READ))?;
    let g = AUDIO.lock();
    let a = g.as_ref().ok_or(-ENODEV)?;
    Ok(AudioInfo { devices: a.ctrls.len() as u32, endpoints: a.endpoints() as u32, streams: a.streams() as u32 })
}

/// `ENDPOINT`: global endpoint `index`'s facts (READ); `-ENODEV` past the
/// last. A jack that detects presence is asked now.
pub fn endpoint(client: AgentId, cap: CapId, index: u32) -> Result<EndpointFacts, i64> {
    with_registry(|r| service::authorize(r, client, cap, Rights::READ))?;
    let mut g = AUDIO.lock();
    let a = g.as_mut().ok_or(-ENODEV)?;
    let (c, e) = a.locate(index).ok_or(-ENODEV)?;
    let busy = a.table.iter().any(|(_, t)| t.endpoint == index);
    let hda = &mut a.ctrls[c].hda;
    let plugged = hda.presence(e).ok().flatten();
    let (codec, ep) = hda.endpoint(e).ok_or(-ENODEV)?;
    let mut flags = 0;
    if ep.direction == Direction::Capture {
        flags |= endpoint_flags::CAPTURE;
    }
    if ep.jack == Jack::Detect {
        flags |= endpoint_flags::JACK_DETECT;
        if plugged == Some(true) {
            flags |= endpoint_flags::PLUGGED;
        }
    }
    if busy {
        flags |= endpoint_flags::BUSY;
    }
    Ok(EndpointFacts {
        flags,
        device: c as u32,
        kind: ep.kind as u32,
        rates: ep.rates,
        bits: ep.sizes,
        channels: u32::from(ep.channels),
        vendor: codec.vendor,
        name: alloc::format!("{} (codec {} pin {})", kind_name(ep.kind), codec.addr, ep.pin),
    })
}

/// `OPEN`: a PCM stream on `spec.endpoint` for process agent `client`
/// through its `Object::Audio` capability `cap`. The ring is in the
/// controller's domain when this returns; the stream is stopped.
pub fn open(client: AgentId, cap: CapId, spec: &AudioSpec) -> Result<AudioStream<SharedMemory>, i64> {
    with_registry(|r| service::authorize(r, client, cap, Rights::READ))?;
    // Process agents have no memory budget: the personality that spawned
    // the process pays for its streams (refunded at the close). `LINUX` is
    // taken (and dropped) before `AUDIO`.
    let payer = crate::linux::agent().unwrap_or(client);
    let mut g = AUDIO.lock();
    let a = g.as_mut().ok_or(-ENODEV)?;
    let (c, e) = a.locate(spec.endpoint).ok_or(-ENODEV)?;
    let direction = a.ctrls[c].hda.endpoint(e).map(|(_, ep)| ep.direction).ok_or(-ENODEV)?;
    with_registry(|r| service::authorize(r, client, cap, service::open_rights(direction)))?;
    let format = pcm::Format { rate: spec.rate, channels: spec.channels, bits: spec.bits };
    let geometry = pcm::Geometry { period_frames: spec.period_frames, periods: spec.periods };
    let layout = geometry.layout(format).map_err(|e| -errno(e))?;
    let supported = a.ctrls[c].hda.endpoint(e).is_some_and(|(_, ep)| ep.supports(spec.rate, spec.bits, spec.channels));
    if !supported {
        return Err(-EINVAL);
    }
    if a.table.iter().any(|(_, t)| t.endpoint == spec.endpoint) {
        return Err(-EBUSY);
    }
    let bytes = service::memory_bytes(&layout);
    with_registry(|r| service::charge(r, client, payer, bytes))?;
    let refund = || {
        with_registry(|r| {
            let _ = r.refund(payer, Resource::MemoryBytes, bytes);
        })
    };
    // Fresh frames are zero: a playback ring starts as silence, and no
    // earlier owner's data is ever played or shown to the application.
    let regions = (SharedMemory::new(layout.data_pages), SharedMemory::new(1), SharedMemory::new(1));
    let (Ok(data), Ok(status), Ok(control)) = regions else {
        refund();
        return Err(with_registry(|r| service::denied(r, client, 0, service::ENOMEM)));
    };
    let bufs = Buffers { data, status, control };
    let s = match a.ctrls[c].hda.open(StreamConfig { endpoint: e, format, geometry }, &bufs) {
        Ok(s) => s,
        Err(err) => {
            refund();
            return Err(-errno(err));
        }
    };
    let id = a.table.next_id();
    let stream_cap = match with_registry(|r| service::finish_open(r, client, cap, id, spec.endpoint, direction)) {
        Ok(cap) => cap,
        Err(err) => {
            let _ = a.ctrls[c].hda.close(s);
            refund();
            return Err(err);
        }
    };
    a.table.insert(
        id,
        Entry {
            owner: client,
            cap: stream_cap,
            payer,
            charged: bytes,
            device: (c, s),
            endpoint: spec.endpoint,
            direction,
        },
    );
    Ok(AudioStream {
        stream: id,
        endpoint: spec.endpoint,
        capture: direction == Direction::Capture,
        spec: *spec,
        frame_bytes: layout.frame_bytes,
        ring_frames: layout.ring_frames,
        data: bufs.data,
        status: bufs.status,
        control: bufs.control,
    })
}

/// `START` / `STOP` on stream `stream` of process agent `client`: only its
/// opener, while its stream capability stands.
pub fn ctl(client: AgentId, stream: u64, start: bool) -> Result<(), i64> {
    let r = {
        let mut g = AUDIO.lock();
        let a = g.as_mut().ok_or(-ENODEV)?;
        let e = *a.table.get(stream).ok_or(-ENODEV)?;
        if e.owner != client {
            return Err(with_registry(|r| service::denied(r, client, stream, service::EACCES)));
        }
        with_registry(|r| service::authorize_stream(r, client, e.cap, stream, Rights::READ))?;
        let hda = &mut a.ctrls[e.device.0].hda;
        match (start, hda.stream(e.device.1).map(|i| i.state)) {
            // Starting a running stream changes nothing.
            (true, Some(State::Running)) => Ok(()),
            (true, _) => hda.start(e.device.1),
            (false, _) => hda.stop(e.device.1),
        }
    };
    // The keeper changes its period and tells the stream's waiters.
    NOTIFY.store(true, Ordering::Release);
    kick();
    r.map_err(|e| -errno(e))
}

/// Close stream `stream` (the personality's deferred work; a stream the
/// keeper already swept is gone and this does nothing).
pub fn close(stream: u64) {
    let mut g = AUDIO.lock();
    let Some(a) = g.as_mut() else { return };
    if let Some(e) = a.table.remove(stream) {
        a.close_entry(stream, &e);
    }
}

/// Service the controllers once (`AUDIO` taken and dropped): completions
/// acknowledged, positions published, streams whose capability is gone
/// closed. Whether anything a waiter could see moved, and whether a stream
/// runs.
fn service_once() -> (bool, bool) {
    let mut g = AUDIO.lock();
    let Some(a) = g.as_mut() else { return (false, false) };
    let mut moved = false;
    for c in &mut a.ctrls {
        moved |= c.hda.service() != 0;
    }
    let dead = with_registry(|r| a.table.sweep(r));
    for (id, e) in &dead {
        a.close_entry(*id, e);
        moved = true;
    }
    (moved, a.ctrls.iter().any(|c| c.hda.running()))
}

fn audio_keeper() {
    loop {
        let (moved, running) = service_once();
        // `AUDIO` is dropped: `LINUX` is taken with nothing held.
        if NOTIFY.swap(false, Ordering::AcqRel) || moved {
            crate::linux::audio_wake();
        }
        let period = if running { ACTIVE_PERIOD_NS } else { IDLE_PERIOD_NS };
        sched::block(Some(platform::now_ns() + period));
    }
}

/// Detach every controller (self-test): streams closed first, then the
/// reverse of [`attach_all`]. Returns how many were attached.
pub fn detach_all() -> usize {
    let Some(mut a) = AUDIO.lock().take() else { return 0 };
    let ids: Vec<u64> = a.table.iter().map(|(id, _)| id).collect();
    for id in ids {
        if let Some(e) = a.table.remove(id) {
            a.close_entry(id, &e);
        }
    }
    let n = a.ctrls.len();
    for c in a.ctrls {
        c.binding.detach(c.hda);
    }
    CONTROLLERS.store(0, Ordering::Release);
    n
}

/// Attach every HDA controller again (self-test); returns how many came up.
pub fn attach_all() -> usize {
    let ctrls: Vec<Ctrl> = find().into_iter().filter_map(|a| attach(a, false)).collect();
    let n = ctrls.len();
    CONTROLLERS.store(n, Ordering::Release);
    *AUDIO.lock() = Some(Audio { ctrls, table: Table::default() });
    kick();
    n
}

/// Run `f` on the service (`AUDIO` held).
pub fn with<T>(f: impl FnOnce(&mut Audio) -> T) -> Option<T> {
    AUDIO.lock().as_mut().map(f)
}

/// One controller for the inventory screen.
pub struct Summary {
    /// PCI function.
    pub addr: PciAddress,
    /// Interrupt delivery.
    pub mode: &'static str,
    /// Codec ids (vendor << 16 | device).
    pub codecs: Vec<u32>,
    /// Playback endpoints, by kind.
    pub outputs: Vec<Kind>,
    /// Capture endpoints, by kind.
    pub inputs: Vec<Kind>,
    /// Streams open on it.
    pub streams: usize,
}

/// Every attached controller.
pub fn summaries() -> Vec<Summary> {
    AUDIO.lock().as_ref().map_or_else(Vec::new, |a| {
        a.ctrls
            .iter()
            .map(|c| {
                let eps = || c.hda.codecs().iter().flat_map(|k| k.endpoints.iter());
                Summary {
                    addr: c.binding.addr(),
                    mode: c.binding.mode(),
                    codecs: c.hda.codecs().iter().map(|k| k.vendor).collect(),
                    outputs: eps().filter(|e| e.direction == Direction::Playback).map(|e| e.kind).collect(),
                    inputs: eps().filter(|e| e.direction == Direction::Capture).map(|e| e.kind).collect(),
                    streams: c.hda.open_streams(),
                }
            })
            .collect()
    })
}
