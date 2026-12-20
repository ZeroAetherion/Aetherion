//! `selftest-audio`: QEMU's `intel-hda` with an `hda-output` codec (address
//! 0, recorded by the host into a WAV file) and an `hda-duplex` codec
//! (address 1, on the silent `none` backend), under VT-d or AMD-Vi with
//! interrupt remapping, and the Linux image. Three runs, each from a fresh
//! attach:
//!
//! 1. The controller was reset and its codecs walked: HDA 1.0, both codecs
//!    with QEMU's ids, three endpoints (line out; line out + line in) with
//!    their converters, 16-bit 48 kHz stereo supported and 32-bit refused;
//!    the interrupt has a vector (a remapping entry of its own where the
//!    IOMMU remaps); the domain maps exactly the command page.
//! 2. Playback through the service (agent `player`, READ | WRITE): a
//!    stream on codec 0, its ring mapped read-only in the domain; the
//!    self-test signal is written ahead of the device for three laps of the
//!    ring while buffer-completion interrupts arrive through the IOMMU and
//!    `hw_ptr` and the period count move in step; stop zeroes the ring and
//!    the position stands still; a restart begins on a ring boundary.
//!    (`xtask` then checks the host's recording frame by frame.)
//! 3. Capture on codec 1 (`init`'s own capability: EXECUTE): the device
//!    writes silence over a pattern in the ring.
//! 4. DMA firewall: a playback stream whose descriptor list names a kernel
//!    page, and a capture stream whose list names it too. The IOMMU blocks
//!    both (faults from the controller), the page is unchanged, and the
//!    recording must not contain it.
//! 5. Authority: a READ-only agent queries but opens nothing, READ | WRITE
//!    opens no capture stream, nobody but the opener starts a stream, a
//!    busy endpoint, an unsupported format and a missing endpoint are
//!    refused; deleting the capability closes its running stream
//!    (`audio-keeper`), the ring leaves the domain and the payer is
//!    refunded.
//! 6. Ring 3: `nt-test audio` plays its own voice through
//!    `/dev/aetherion-audio` (and captures, and checks the refusals);
//!    `nt-test audio ro` (a reader) queries and is refused a stream.
//! 7. Detach: streams closed, controller in reset, interrupt freed, bus
//!    mastering off, domain dropped.
//!
//! The third run must leave every count as the second.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cherub_cap::{CapId, Rights};
use ophanim_agent::{AgentId, AuditKind, Budget, Resource, sched, with_registry};
use seraph_audio::hda::codec::Kind;
use seraph_audio::hw::{IOVA_BASE, IOVA_LIMIT};
use seraph_audio::pcm::signal::{self, Voice};
use seraph_audio::pcm::{self, state};
use seraph_audio::{Direction, Dma};
use seraph_frame::addr::PageSize;
use seraph_frame::pci::PciAddress;
use seraph_frame::shm::SharedMemory;
use seraph_frame::{iommu, mem};
use virtue_linux::ExitStatus;
use virtue_linux::audio::{AudioSpec, AudioStream};

use crate::storage::STORAGE;
use crate::{audio, ipc, kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];
const NT: &str = "/bin/nt-test";

/// Codec 0's line out: what the host records.
const RECORDED: u32 = 0;
/// Codec 1's line out (played into nothing).
const QUIET: u32 = 1;
/// Codec 1's line in (silence).
const LINE_IN: u32 = 2;
/// QEMU's `hda-output` and `hda-duplex` codec ids.
const CODECS: [u32; 2] = [0x1af4_0012, 0x1af4_0022];

/// The playback stream: 8192 frames (171 ms) in 4 periods.
const PLAY: AudioSpec =
    AudioSpec { endpoint: RECORDED, rate: 48_000, channels: 2, bits: 16, period_frames: 2048, periods: 4 };
/// Frames played from the kernel in each run: three laps of the ring.
const PLAY_FRAMES: u64 = 24_576;
/// Silence the player declares after its voice (two periods), so the device
/// running on until the stop takes effect is no underrun.
const TAIL_FRAMES: u64 = 4096;
/// The capture stream: 4096 frames in 4 periods.
const CAPTURE: AudioSpec =
    AudioSpec { endpoint: LINE_IN, rate: 48_000, channels: 2, bits: 16, period_frames: 1024, periods: 4 };
/// Streams for the firewall test: a period is one page.
const SMALL: AudioSpec =
    AudioSpec { endpoint: 0, rate: 48_000, channels: 2, bits: 16, period_frames: 1024, periods: 2 };
/// What the victim page holds: as PCM, frames the self-test signal never
/// contains (left 0x5a5a, right 0xa5a5), so the recording shows a leak.
const SENTINEL: u64 = 0xa5a5_5a5a_a5a5_5a5a;
/// What a capture ring holds before the device writes it.
const STALE: u64 = 0x7e7e_7e7e_7e7e_7e7e;

fn wait(timeout_ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = platform::now_ns() + timeout_ms * 1_000_000;
    let mut ok = false;
    sched::wait_until(|| {
        ok = cond();
        ok || platform::now_ns() > deadline
    });
    ok
}

fn sleep(ms: u64) {
    let deadline = platform::now_ns() + ms * 1_000_000;
    sched::wait_until(|| platform::now_ns() > deadline);
}

/// Counts that must not drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    personality_caps: usize,
    threads: usize,
    streams: usize,
    ring3_streams: usize,
    payer_bytes: u64,
    remap_entries: usize,
}

fn payer_bytes() -> u64 {
    let payer = linux::agent();
    with_registry(|r| payer.and_then(|a| r.agent(a)).map_or(0, |a| a.budget().used(Resource::MemoryBytes)))
}

fn usage() -> Usage {
    let mut last = sample();
    for _ in 0..50 {
        sleep(5);
        let now = sample();
        if now == last {
            return now;
        }
        last = now;
    }
    last
}

fn sample() -> Usage {
    {
        let mut st = STORAGE.lock();
        if let Some(vol) = st.volume.as_mut() {
            let fs = vol.fs();
            fs.gc().expect("selftest: gc");
            fs.drop_caches();
        }
    }
    sched::reap();
    if let Some(h) = cherub_mm::heap() {
        h.trim(0);
    }
    let c = mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let personality = linux::agent();
    let (agents, personality_caps) = with_registry(|r| {
        let caps = personality.and_then(|a| r.agent(a).map(|a| r.caps().len(a.caps()))).unwrap_or(0);
        (r.agents().count(), caps)
    });
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        personality_caps,
        threads: sched::live_threads(),
        streams: audio::with(|a| a.streams()).unwrap_or(0),
        ring3_streams: linux::snapshot().expect("personality").audio,
        payer_bytes: payer_bytes(),
        remap_entries: iommu::remap_stats().entries,
    }
}

/// The agents the test drives the service with.
#[derive(Clone, Copy)]
struct Clients {
    init: AgentId,
    init_cap: CapId,
    player: AgentId,
    to_player: CapId,
    rogue: AgentId,
    rogue_cap: CapId,
    rogue_self: CapId,
}

/// The controller's mappings: (pages mapped, pages the driver accounts
/// for, all inside the IOVA window).
fn confinement() -> (usize, usize, bool) {
    audio::with(|a| {
        let hda = &a.ctrls[0].hda;
        let mapped: Vec<u64> = hda.dma().space().domain().mappings().map(|(iova, _, _)| iova).collect();
        assert_eq!(mapped.len(), hda.dma().mapped_pages());
        (mapped.len(), hda.owned_pages(), mapped.iter().all(|a| (IOVA_BASE..IOVA_LIMIT).contains(a)))
    })
    .expect("selftest: audio not attached")
}

/// Whether the ring of service stream `id` is writable by the device, and
/// its IOVA.
fn ring_mapping(id: u64) -> (u64, bool) {
    audio::with(|a| {
        let (c, s) = a.device_of(id).expect("selftest: stream not in the table");
        let hda = &a.ctrls[c].hda;
        let info = hda.stream(s).expect("selftest: no driver stream");
        let writable: Vec<bool> = hda
            .dma()
            .space()
            .domain()
            .mappings()
            .filter(|(iova, _, _)| {
                (info.data_iova..info.data_iova + info.layout.data_pages as u64 * 4096).contains(iova)
            })
            .map(|(_, _, w)| w)
            .collect();
        assert_eq!(writable.len(), info.layout.data_pages, "selftest: the ring is not wholly mapped");
        assert!(writable.iter().all(|w| *w == writable[0]));
        (info.data_iova, writable[0])
    })
    .expect("selftest: audio not attached")
}

/// Write frames `[from, to)` (both even) of the kernel's voice (silence from
/// `PLAY_FRAMES` on), two frames per atomic word, and publish `to` as the
/// application pointer.
fn fill(s: &AudioStream<SharedMemory>, from: u64, to: u64) {
    let ring = u64::from(s.ring_frames);
    let words = s.data.words();
    let mut n = from;
    while n < to {
        let (a, b) = (signal::bytes(n, Voice::Kernel), signal::bytes(n + 1, Voice::Kernel));
        let w = if n < PLAY_FRAMES { u64::from_le_bytes([a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]) } else { 0 };
        words[(n % ring / 2) as usize].store(w, Ordering::Release);
        n += 2;
    }
    s.control.words()[pcm::control::APPL_PTR].store(to, Ordering::Release);
}

fn snapshot(s: &AudioStream<SharedMemory>) -> pcm::Snapshot {
    pcm::snapshot(s.status.words()).expect("selftest: status page never consistent")
}

fn ring_is(s: &AudioStream<SharedMemory>, word: u64) -> bool {
    let n = s.ring_frames as usize * s.frame_bytes as usize / 8;
    s.data.words()[..n].iter().all(|w| w.load(Ordering::Acquire) == word)
}

/// 1. Bring-up and enumeration.
fn bring_up(run: u32) -> PciAddress {
    audio::with(|a| {
        assert_eq!(a.ctrls.len(), 1, "selftest: one HDA controller expected");
        let c = &a.ctrls[0];
        let hda = &c.hda;
        assert!(hda.broken().is_none(), "selftest: controller given up: {:?}", hda.broken());
        assert_eq!(hda.version(), (1, 0), "selftest: HDA version");
        assert!(hda.vector().is_some(), "selftest: no MSI-X / MSI vector");
        let g = hda.gcap();
        assert!(g.oss >= 2 && g.iss >= 1, "selftest: stream descriptors {g:?}");
        assert_eq!(hda.statests() & 3, 3, "selftest: STATESTS {:#x}", hda.statests());
        assert!(hda.refused().is_empty(), "selftest: codecs refused: {:?}", hda.refused());
        let ids: Vec<u32> = hda.codecs().iter().map(|k| k.vendor).collect();
        assert_eq!(ids, CODECS, "selftest: codec ids");
        assert_eq!(hda.endpoints(), 3, "selftest: endpoints");
        let ep = |i: usize| hda.endpoint(i).map(|(k, e)| (k.addr, e.clone())).expect("endpoint");
        let (out0, out1, line_in) = (ep(0), ep(1), ep(2));
        assert_eq!((out0.0, out0.1.direction, out0.1.kind), (0, Direction::Playback, Kind::LineOut));
        assert_eq!((out1.0, out1.1.direction, out1.1.kind), (1, Direction::Playback, Kind::LineOut));
        assert_eq!((line_in.0, line_in.1.direction, line_in.1.kind), (1, Direction::Capture, Kind::LineIn));
        assert_eq!((out1.1.converter, out1.1.pin, line_in.1.converter, line_in.1.pin), (2, 3, 4, 5));
        for e in [&out0.1, &out1.1, &line_in.1] {
            assert!(e.supports(48_000, 16, 2), "selftest: 48 kHz 16-bit stereo not supported: {e:?}");
            assert!(e.supports(44_100, 16, 2));
            assert!(!e.supports(48_000, 32, 2), "selftest: QEMU's codecs are 16-bit");
            assert!(!e.supports(48_000, 16, 3));
        }
        assert_eq!(hda.open_streams(), 0);
        if run == 1 {
            let (corb, rirb) = hda.ring_entries();
            kprintln!(
                "selftest: audio {} HDA 1.0: reset, CORB/RIRB {}/{}, {} out + {} in stream descriptors, IOMMU domain {} ({} vector {:#x}, position from {}); codecs {:08x} ({} widgets) + {:08x} ({} widgets): line out (DAC {} -> pin {}), line out (DAC {} -> pin {}), line in (pin {} -> ADC {}), 48 kHz 16-bit stereo",
                c.binding.addr(),
                corb,
                rirb,
                g.oss,
                g.iss,
                c.binding.domain(),
                c.binding.mode(),
                hda.vector().unwrap_or(0),
                if hda.position_buffer() { "the DMA position buffer" } else { "LPIB" },
                ids[0],
                hda.codecs()[0].widgets.len(),
                ids[1],
                hda.codecs()[1].widgets.len(),
                out0.1.converter,
                out0.1.pin,
                out1.1.converter,
                out1.1.pin,
                line_in.1.pin,
                line_in.1.converter,
            );
        }
        c.binding.addr()
    })
    .expect("selftest: audio not attached")
}

/// 2. Playback of the kernel's voice; returns (periods, interrupts, xruns, ms).
fn playback(c: &Clients, cap: CapId, run: u32) -> (u64, u64, u64, u64) {
    let opened0 = with_registry(|r| r.agent(c.player).map_or(0, |a| a.audit().count(AuditKind::AudioOpened)));
    let paid0 = payer_bytes();
    let s = audio::open(c.player, cap, &PLAY).expect("selftest: open playback");
    assert!(!s.capture);
    assert_eq!((s.frame_bytes, s.ring_frames, s.data.pages()), (4, 8192, 8));
    let ring = u64::from(s.ring_frames);
    assert_eq!(payer_bytes() - paid0, 11 * 4096, "selftest: ring + status + control + BDL not charged");
    let opened1 = with_registry(|r| r.agent(c.player).map_or(0, |a| a.audit().count(AuditKind::AudioOpened)));
    assert_eq!(opened1, opened0 + 1, "selftest: the open was not audited");
    let (mapped, owned, inside) = confinement();
    assert_eq!((mapped, owned), (10, 10), "selftest: the domain maps other pages than the driver's");
    assert!(inside, "selftest: IOVA outside the window");
    let (iova, writable) = ring_mapping(s.stream);
    assert!(!writable, "selftest: a playback ring must be read-only to the device");
    assert_eq!(pcm::state_of(s.status.words()), state::STOPPED);
    assert_eq!(s.status.words()[pcm::status::MAGIC].load(Ordering::Acquire), pcm::MAGIC);
    assert!(ring_is(&s, 0), "selftest: a fresh ring is not silence");

    let mut appl = ring.min(PLAY_FRAMES);
    fill(&s, 0, appl);
    let irq0 = audio::irqs();
    let t0 = platform::now_ns();
    audio::ctl(c.player, s.stream, true).expect("selftest: start");
    let mut last = snapshot(&s);
    let done = wait(15_000, || {
        let snap = snapshot(&s);
        assert!(snap.hw_ptr >= last.hw_ptr && snap.periods >= last.periods, "selftest: the position went back");
        last = snap;
        // Frames below hw_ptr + ring are the application's to write.
        let limit = (snap.hw_ptr + ring).min(PLAY_FRAMES + TAIL_FRAMES) & !1;
        let from = appl.max((snap.hw_ptr + 1) & !1);
        if limit > from {
            fill(&s, from, limit);
            appl = limit;
        }
        // Half the tail: the device has the whole voice (QEMU drops what
        // its codec still buffers when a stream stops).
        snap.hw_ptr >= PLAY_FRAMES + TAIL_FRAMES / 2
    });
    let ms = (platform::now_ns() - t0) / 1_000_000;
    let irqs = audio::irqs() - irq0;
    assert!(done, "selftest: playback stalled at frame {} of {PLAY_FRAMES} ({irqs} interrupts)", last.hw_ptr);
    assert_eq!(pcm::state_of(s.status.words()), state::RUNNING);
    audio::ctl(c.player, s.stream, false).expect("selftest: stop");
    let end = snapshot(&s);
    assert_eq!(pcm::state_of(s.status.words()), state::STOPPED);
    assert!(end.hw_ptr >= PLAY_FRAMES);
    assert_eq!(end.periods, end.hw_ptr / u64::from(PLAY.period_frames), "selftest: periods out of step");
    assert!(end.periods >= 12);
    assert!(irqs >= end.periods / 2, "selftest: {irqs} interrupts for {} periods", end.periods);
    assert!(ring_is(&s, 0), "selftest: a stopped playback ring is not silence");
    sleep(60);
    assert_eq!(snapshot(&s).hw_ptr, end.hw_ptr, "selftest: the position moves after stop");

    // A restart begins on a ring boundary, so frame n stays at n % ring.
    audio::ctl(c.player, s.stream, true).expect("selftest: restart");
    let base = snapshot(&s).hw_ptr;
    assert_eq!(base % ring, 0, "selftest: restart at frame {base}");
    assert!(base >= end.hw_ptr);
    assert!(wait(5_000, || snapshot(&s).hw_ptr >= base + u64::from(PLAY.period_frames)), "selftest: no restart");
    assert_eq!(audio::ctl(c.player, s.stream, true), Ok(()), "selftest: START on a running stream");
    audio::ctl(c.player, s.stream, false).expect("selftest: stop");
    let stats = audio::with(|a| a.ctrls[0].hda.stats()).expect("audio");
    assert_eq!((stats.descriptor_errors, stats.timeouts), (0, 0), "selftest: {stats:?}");

    audio::close(s.stream);
    assert_eq!(pcm::state_of(s.status.words()), state::CLOSED);
    assert_eq!(confinement(), (1, 1, true), "selftest: the ring or its BDL stayed in the domain");
    assert_eq!(payer_bytes(), paid0, "selftest: the stream's memory was not refunded");
    let closed = with_registry(|r| r.agent(c.player).map_or(0, |a| a.audit().count(AuditKind::AudioClosed)));
    assert!(closed >= 1);
    if run == 1 {
        kprintln!(
            "selftest: audio playback: {} frames of the kernel's voice through a read-only ring at IOVA {:#x} (BDL of {} periods, 3 laps) in {} ms, stopped at frame {}: {} periods on {} buffer-completion interrupts, {} xrun(s); stop left silence, restart at frame {}",
            PLAY_FRAMES,
            iova,
            PLAY.periods,
            ms,
            end.hw_ptr,
            end.periods,
            irqs,
            end.xruns,
            base
        );
    }
    (end.periods, irqs, end.xruns, ms)
}

/// 3. Capture: the device writes silence over the ring.
fn capture(c: &Clients, run: u32) {
    let s = audio::open(c.init, c.init_cap, &CAPTURE).expect("selftest: open capture");
    assert!(s.capture);
    let (iova, writable) = ring_mapping(s.stream);
    assert!(writable, "selftest: a capture ring must be writable by the device");
    let words = s.ring_frames as usize * s.frame_bytes as usize / 8;
    for w in &s.data.words()[..words] {
        w.store(STALE, Ordering::Release);
    }
    let irq0 = audio::irqs();
    audio::ctl(c.init, s.stream, true).expect("selftest: start capture");
    let want = 2 * u64::from(s.ring_frames);
    let mut last = snapshot(&s);
    let done = wait(15_000, || {
        let snap = snapshot(&s);
        assert!(snap.hw_ptr >= last.hw_ptr, "selftest: the capture position went back");
        last = snap;
        // The application keeps up: everything captured is "read".
        s.control.words()[pcm::control::APPL_PTR].store(snap.hw_ptr, Ordering::Release);
        snap.hw_ptr >= want
    });
    let irqs = audio::irqs() - irq0;
    assert!(done, "selftest: capture stalled at frame {} of {want}", last.hw_ptr);
    audio::ctl(c.init, s.stream, false).expect("selftest: stop capture");
    assert!(ring_is(&s, 0), "selftest: the device did not write the whole capture ring");
    assert!(irqs >= last.periods / 2, "selftest: {irqs} interrupts for {} capture periods", last.periods);
    audio::close(s.stream);
    assert_eq!(confinement(), (1, 1, true));
    if run == 1 {
        kprintln!(
            "selftest: audio capture: {} frames of silence written by the device over a pattern in a writable ring at IOVA {:#x}, {} periods on {} interrupts",
            last.hw_ptr,
            iova,
            last.periods,
            irqs
        );
    }
}

/// 4. Streams whose descriptor lists name a kernel page.
fn firewall(c: &Clients, addr: PciAddress, run: u32) {
    let frames = cherub_mm::frames().expect("frames");
    // A frame whose physical address is not an IOVA the domain maps.
    let mut spare = Vec::new();
    let victim = loop {
        let f = frames.alloc(PageSize::Size4K).expect("selftest: frame");
        if (IOVA_BASE..IOVA_BASE + (64 << 20)).contains(&f.start()) {
            spare.push(f);
        } else {
            break f;
        }
    };
    for f in spare {
        frames.free(f);
    }
    for i in 0..512 {
        victim.write_u64(i * 8, SENTINEL);
    }
    let at = victim.start();
    let mut seen: Vec<Vec<iommu::Fault>> = Vec::new();
    let mut moved = [0u64; 2];
    for (n, endpoint) in [RECORDED, LINE_IN].into_iter().enumerate() {
        let spec = AudioSpec { endpoint, ..SMALL };
        let s = audio::open(c.init, c.init_cap, &spec).expect("selftest: open for the firewall test");
        let words = s.ring_frames as usize * s.frame_bytes as usize / 8;
        if s.capture {
            for w in &s.data.words()[..words] {
                w.store(STALE, Ordering::Release);
            }
        }
        audio::with(|a| {
            let (ctrl, id) = a.device_of(s.stream).expect("stream");
            a.ctrls[ctrl].hda.redirect(id, at).expect("selftest: redirect");
        })
        .expect("audio");
        let _ = iommu::drain_faults();
        audio::ctl(c.init, s.stream, true).expect("selftest: start the redirected stream");
        let mut mine = Vec::new();
        wait(3_000, || {
            mine.extend(iommu::drain_faults().into_iter().filter(|f| f.source == addr.bdf()));
            !mine.is_empty() && snapshot(&s).hw_ptr >= u64::from(spec.period_frames)
        });
        audio::ctl(c.init, s.stream, false).expect("selftest: stop the redirected stream");
        mine.extend(iommu::drain_faults().into_iter().filter(|f| f.source == addr.bdf()));
        moved[n] = snapshot(&s).hw_ptr;
        if s.capture {
            // The device's writes went nowhere: not to the victim, and
            // (its list no longer names it) not to the ring.
            assert!(ring_is(&s, STALE), "selftest: a redirected capture stream still wrote its ring");
        }
        audio::close(s.stream);
        seen.push(mine);
    }
    let intact = (0..512).all(|i| victim.read_u64(i * 8) == Some(SENTINEL));
    frames.free(victim);
    assert!(intact, "selftest: HDA stream DMA reached kernel RAM at {at:#x}");
    for (f, what) in seen.iter().zip(["playback (read)", "capture (write)"]) {
        assert!(!f.is_empty(), "selftest: no IOMMU fault logged for the rogue {what} stream at {at:#x}");
        assert!(
            f.iter().all(|f| f.address == 0 || f.address >> 12 == at >> 12),
            "selftest: IOMMU faults for {at:#x} name other addresses: {f:?}"
        );
    }
    assert_eq!(confinement(), (1, 1, true));
    let broken = audio::with(|a| a.ctrls[0].hda.broken()).expect("audio");
    assert!(broken.is_none(), "selftest: the controller was given up: {broken:?}");
    if run == 1 {
        let kind = iommu::units().first().map_or(iommu::Kind::IntelVtd, |u| u.kind);
        let first = seen[0][0];
        kprintln!(
            "selftest: audio DMA firewall: a playback and a capture stream whose descriptor lists name kernel page {:#x} blocked by the IOMMU ({} + {} fault(s) from {}, first: {:#x} {}); the streams ran on ({} / {} frames of nothing), page unchanged",
            at,
            seen[0].len(),
            seen[1].len(),
            addr,
            first.address,
            power_iommu::describe(kind, first.reason),
            moved[0],
            moved[1],
        );
    }
}

/// 5. Who may do what, and a deleted capability closing its stream.
fn authority(c: &Clients, cap: CapId, run: u32) {
    let denied = |who: AgentId| with_registry(|r| r.agent(who).map_or(0, |a| a.audit().count(AuditKind::AudioDenied)));
    let (d_rogue, d_player) = (denied(c.rogue), denied(c.player));
    // READ: queries, no stream.
    let info = audio::info(c.rogue, c.rogue_cap).expect("selftest: READ must query");
    assert_eq!((info.devices, info.endpoints, info.streams), (1, 3, 0));
    let line_in = audio::endpoint(c.rogue, c.rogue_cap, LINE_IN).expect("selftest: READ must list endpoints");
    assert_eq!(line_in.flags & virtue_linux::audio::endpoint_flags::CAPTURE, 1);
    assert_eq!((line_in.kind, line_in.vendor, line_in.device), (Kind::LineIn as u32, CODECS[1], 0));
    assert_eq!(audio::endpoint(c.rogue, c.rogue_cap, 3).err(), Some(-19));
    assert_eq!(audio::open(c.rogue, c.rogue_cap, &PLAY).err(), Some(-13), "selftest: READ opened a stream");
    assert_eq!(audio::open(c.rogue, c.rogue_cap, &CAPTURE).err(), Some(-13));
    // A capability that is no Audio.
    assert_eq!(audio::info(c.rogue, c.rogue_self).err(), Some(-13));
    // READ | WRITE: no microphone.
    assert_eq!(audio::open(c.player, cap, &CAPTURE).err(), Some(-13), "selftest: capture without EXECUTE");
    // What no endpoint takes.
    assert_eq!(audio::open(c.player, cap, &AudioSpec { bits: 32, ..PLAY }).err(), Some(-22));
    assert_eq!(audio::open(c.player, cap, &AudioSpec { endpoint: 9, ..PLAY }).err(), Some(-19));
    assert_eq!(audio::open(c.player, cap, &AudioSpec { period_frames: 48, ..PLAY }).err(), Some(-22));

    let paid0 = payer_bytes();
    let spec = AudioSpec { endpoint: QUIET, ..PLAY };
    let s = audio::open(c.player, cap, &spec).expect("selftest: open");
    assert_eq!(audio::open(c.init, c.init_cap, &spec).err(), Some(-16), "selftest: a busy endpoint opened twice");
    let busy = audio::endpoint(c.rogue, c.rogue_cap, QUIET).expect("endpoint");
    assert_ne!(busy.flags & virtue_linux::audio::endpoint_flags::BUSY, 0);
    // Only the opener drives it.
    assert_eq!(audio::ctl(c.rogue, s.stream, true), Err(-13), "selftest: a stranger started the stream");
    assert_eq!(audio::ctl(c.init, s.stream, true), Err(-13));
    assert_eq!(pcm::state_of(s.status.words()), state::STOPPED);
    assert_eq!(denied(c.rogue) - d_rogue, 4);
    assert_eq!(denied(c.player) - d_player, 1);
    audio::ctl(c.player, s.stream, true).expect("selftest: start");
    assert!(wait(5_000, || snapshot(&s).hw_ptr > 0), "selftest: the stream does not run");
    assert_eq!(confinement().0, 10);
    // The capability goes: `audio-keeper` closes what was opened through it.
    let closed0 = with_registry(|r| r.agent(c.player).map_or(0, |a| a.audit().count(AuditKind::AudioClosed)));
    with_registry(|r| r.delete(c.player, cap)).expect("selftest: delete the capability");
    audio::kick();
    assert!(wait(5_000, || audio::with(|a| a.streams()) == Some(0)), "selftest: the stream outlived its capability");
    assert_eq!(pcm::state_of(s.status.words()), state::CLOSED);
    assert_eq!(confinement(), (1, 1, true), "selftest: a revoked stream's ring stayed in the domain");
    assert_eq!(payer_bytes(), paid0, "selftest: a revoked stream was not refunded");
    let closed1 = with_registry(|r| r.agent(c.player).map_or(0, |a| a.audit().count(AuditKind::AudioClosed)));
    assert_eq!(closed1, closed0 + 1, "selftest: the close was not audited");
    let at = snapshot(&s).hw_ptr;
    sleep(60);
    assert_eq!(snapshot(&s).hw_ptr, at, "selftest: a closed stream still moves");
    assert_eq!(audio::ctl(c.player, s.stream, true), Err(-19));
    audio::close(s.stream);
    if run == 1 {
        kprintln!(
            "selftest: audio authority: READ queries and opens nothing (-13), READ|WRITE opens no capture stream (-13), a stranger starts nothing (-13), busy -16, 32-bit -22, no endpoint -19; {} refusals audited; a deleted capability closed its running stream (ring out of the domain, {} bytes refunded)",
            denied(c.rogue) - d_rogue + denied(c.player) - d_player,
            11 * 4096
        );
    }
}

/// Run `nt-test args...` with `rights` to completion; its exit status.
fn nt(args: &[&str], rights: Rights) -> Option<ExitStatus> {
    let mut argv = alloc::vec!["nt-test"];
    argv.extend_from_slice(args);
    let pid = linux::spawn(NT, &argv, ENV, rights).expect("selftest: spawn /bin/nt-test");
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    status
}

/// 6. `/dev/aetherion-audio` from Ring 3.
fn ring3(run: u32) {
    let irq0 = audio::irqs();
    let rw = Rights::READ | Rights::WRITE;
    assert_eq!(nt(&["audio"], rw), Some(ExitStatus::Code(0)), "selftest: nt-test audio run {run}");
    assert_eq!(nt(&["audio", "ro"], Rights::READ), Some(ExitStatus::Code(0)), "selftest: nt-test audio ro run {run}");
    // Closes are deferred work: they ran before the processes were reaped.
    assert!(wait(5_000, || audio::with(|a| a.streams()) == Some(0)), "selftest: a stream outlived nt-test");
    assert_eq!(linux::snapshot().expect("personality").audio, 0, "selftest: a stream descriptor outlived nt-test");
    assert_eq!(confinement(), (1, 1, true), "selftest: a Ring-3 ring stayed in the domain");
    if run == 1 {
        kprintln!(
            "selftest: audio Ring 3: nt-test played its voice and captured through /dev/aetherion-audio ({} interrupts), a reader was refused a stream; no stream, descriptor or mapping left",
            audio::irqs() - irq0
        );
    }
}

fn one_run(c: &Clients, run: u32) -> (u64, u64, u64, u64) {
    let addr = bring_up(run);
    assert_eq!(confinement(), (1, 1, true), "selftest: the domain must map the command page alone");
    let remap = iommu::remap_stats();
    if remap.units > 0 {
        assert_eq!(iommu::remap_entries(addr), 1, "selftest: the controller's interrupt has no remapping entry");
    }
    if run == 1 {
        kprintln!(
            "selftest: audio interrupt: {}",
            if remap.units > 0 {
                "one remapping entry of the controller's own (remapped MSI)"
            } else {
                "MSI, no interrupt remapping on this IOMMU"
            }
        );
    }
    // A fresh READ | WRITE capability for the player in every run (the
    // authority step deletes it).
    let cap = with_registry(|r| r.delegate(c.init, c.init_cap, c.to_player, Rights::READ | Rights::WRITE))
        .expect("selftest: delegate");
    let report = playback(c, cap, run);
    capture(c, run);
    firewall(c, addr, run);
    authority(c, cap, run);
    ring3(run);
    assert_eq!(audio::with(|a| a.streams()), Some(0));
    report
}

pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is an AetherionFS volume attached?)");
    assert_eq!(audio::controllers(), 1, "selftest: want one HDA controller");
    let init = ipc::boot_caps().expect("selftest: boot caps").init;
    let init_cap = audio::init_cap().expect("selftest: no audio capability");
    let c = with_registry(|r| {
        let auth = r.agent(init).expect("init").self_cap();
        let (player, to_player) = r.spawn(init, auth, "player", Budget::ZERO, Rights::READ).expect("spawn");
        let (rogue, to_rogue) = r.spawn(init, auth, "rogue", Budget::ZERO, Rights::READ).expect("spawn");
        let rogue_cap = r.delegate(init, init_cap, to_rogue, Rights::READ).expect("delegate");
        let rogue_self = r.agent(rogue).expect("rogue").self_cap();
        Clients { init, init_cap, player, to_player, rogue, rogue_cap, rogue_self }
    });
    let mut usages = Vec::new();
    for run in 1..=3 {
        if run > 1 {
            assert_eq!(audio::attach_all(), 1, "selftest: the HDA controller did not come back");
        }
        let start = platform::now_ns();
        let (periods, irqs, xruns, ms) = one_run(&c, run);
        assert_eq!(audio::detach_all(), 1);
        assert_eq!(audio::controllers(), 0);
        usages.push(usage());
        kprintln!(
            "selftest: audio run {}: OK in {} ms (kernel playback: {} periods, {} interrupts, {} xrun(s), {} ms)",
            run,
            (platform::now_ns() - start) / 1_000_000,
            periods,
            irqs,
            xruns,
            ms
        );
    }
    let (a, b) = (usages[1], usages[2]);
    kprintln!(
        "selftest: audio teardown (run 2 -> 3): frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, personality caps {} -> {}, threads {} -> {}, streams {} -> {}, Ring-3 streams {} -> {}, payer bytes {} -> {}, remapping entries {} -> {}",
        a.owned_frames,
        b.owned_frames,
        a.page_tables,
        b.page_tables,
        a.heap_blocks,
        b.heap_blocks,
        a.agents,
        b.agents,
        a.personality_caps,
        b.personality_caps,
        a.threads,
        b.threads,
        a.streams,
        b.streams,
        a.ring3_streams,
        b.ring3_streams,
        a.payer_bytes,
        b.payer_bytes,
        a.remap_entries,
        b.remap_entries,
    );
    assert_eq!(b, a, "selftest: audio run 3 leaked: {a:?} -> {b:?}");
    assert_eq!((b.streams, b.ring3_streams), (0, 0), "selftest: audio residue");
    kprintln!("selftest: audio third run left every count as the second: zero leaks");
    // Leave the controller attached for the inventory.
    assert_eq!(audio::attach_all(), 1);
    kprintln!("selftest: audio OK");
}
