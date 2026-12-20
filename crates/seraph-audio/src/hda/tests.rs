//! Host tests of the HDA driver against the simulated controller.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::codec::{self, Jack, Kind, Verbs};
use super::sim::{Node, PCM_QEMU, Sim, SimClock, SimCodec, SimDma, SimMem, SimRegs, capture_byte};
use super::spec::{self, param, pincap, reg, sdbits, verb, verb4, verb12, wcap, widget};
use super::*;
use crate::pcm::signal::{self, Voice};
use crate::pcm::{control, state, status};

type Drv = Hda<SimRegs, SimDma, SimClock>;

fn try_boot(sim: &Sim, cfg: Config) -> Result<Drv, AudioError> {
    let (r, d, c, mut rt) = sim.parts();
    Hda::init(r, d, c, &mut rt, cfg).map_err(|(e, _, _)| e)
}

fn boot(sim: &Sim) -> Drv {
    try_boot(sim, Config::default()).expect("init")
}

/// QEMU's pair: `hda-output` at address 0, `hda-duplex` at address 1.
fn qemu() -> Sim {
    Sim::new([(0, SimCodec::qemu_output()), (1, SimCodec::qemu_duplex())])
}

fn bufs(pages: usize) -> Buffers<SimMem> {
    Buffers { data: SimMem::new(pages), status: SimMem::new(1), control: SimMem::new(1) }
}

fn cd(endpoint: usize, period_frames: u32, periods: u32) -> StreamConfig {
    StreamConfig { endpoint, format: Format::CD48, geometry: Geometry { period_frames, periods } }
}

/// Fill a 16-bit stereo ring with the test signal's frames `from..`.
fn fill(b: &Buffers<SimMem>, from: u64, frames: u64) -> Vec<u8> {
    let mut all = Vec::new();
    for n in from..from + frames {
        all.extend_from_slice(&signal::bytes(n, Voice::Kernel));
    }
    b.data.fill(0, &all);
    all
}

fn snap(b: &Buffers<SimMem>) -> Snapshot {
    pcm::snapshot(&b.status.0).expect("snapshot")
}

fn set_appl(b: &Buffers<SimMem>, v: u64) {
    b.control.0[control::APPL_PTR].store(v, Ordering::Release);
}

// ---------------------------------------------------------------- bring-up

#[test]
fn reset_rings_and_codec_discovery() {
    let sim = qemu();
    let hda = boot(&sim);
    assert_eq!(hda.gcap(), spec::Gcap { iss: 4, oss: 4, bss: 0, ok64: true });
    assert_eq!(hda.version(), (1, 0));
    assert_eq!(hda.statests(), 0b11);
    assert_eq!(hda.ring_entries(), (256, 256));
    assert!(hda.position_buffer());
    assert_eq!(hda.vector(), Some(0x41));
    assert_eq!(hda.codecs().len(), 2);
    assert_eq!((hda.codecs()[0].vendor, hda.codecs()[1].vendor), (0x1af4_0012, 0x1af4_0022));
    assert!(hda.refused().is_empty());
    assert_eq!(hda.endpoints(), 3);
    assert_eq!(hda.stats().timeouts, 0);
    // Only the command page is in the domain.
    assert_eq!((sim.mapped(), hda.owned_pages()), (1, 1));
    // Reset was entered, then left, in that order; nothing ran in between.
    let writes = sim.with(|i| i.writes.clone());
    let gctl: Vec<u32> = writes.iter().filter(|w| w.0 == reg::GCTL).map(|w| w.2).collect();
    assert_eq!(gctl, [0, 1]);
    assert!(sim.with(|i| i.resets) >= 1);
    // Unsolicited responses are never enabled; only the global interrupt bit is set.
    assert!(writes.iter().all(|w| w.0 != reg::GCTL || w.2 & spec::gctl::UNSOL == 0));
    let (regs, _, _, _) = sim.parts();
    assert_eq!(regs.read32(reg::INTCTL), Some(spec::intr::GIE));
    assert_eq!(regs.read16(reg::STATESTS), Some(0), "state changes acknowledged");
    assert_eq!(regs.read8(reg::RIRBCTL), Some(spec::ring::RIRB_DMAEN | spec::ring::RIRB_INTCTL));
    assert_eq!(regs.read16(reg::RINTCNT), Some(1));
    assert!(sim.with(|i| i.faults.is_empty()));
}

#[test]
fn small_rings_wrap() {
    for (corb, rirb, want) in [(0x30u8, 0x10u8, (16u16, 2u16)), (0x10, 0x20, (2, 16)), (0x70, 0x70, (256, 256))] {
        for hardware in [false, true] {
            let codecs = [
                (0, SimCodec::desktop()),
                (3, SimCodec::desktop()),
                (5, SimCodec::desktop()),
                (9, SimCodec::desktop()),
                (14, SimCodec::qemu_duplex()),
            ];
            let sim = if hardware { Sim::hardware(codecs) } else { Sim::new(codecs) };
            sim.with(|i| {
                i.corb_caps = corb;
                i.rirb_caps = rirb;
            });
            let hda = boot(&sim);
            assert_eq!(hda.ring_entries(), want);
            assert_eq!(hda.statests(), 1 | (1 << 3) | (1 << 5) | (1 << 9) | (1 << 14));
            assert_eq!(hda.codecs().len(), 5);
            assert!(hda.stats().commands > 300, "{} commands wrap every ring", hda.stats().commands);
            assert_eq!((hda.stats().timeouts, hda.stats().stray, hda.stats().unsolicited), (0, 0, 0));
            assert_eq!(hda.stats().commands, sim.with(|i| i.verbs));
        }
    }
}

#[test]
fn command_framing() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let before = sim.with(|i| i.verbs);
    assert_eq!(hda.command(1, 3, verb12(verb::GET_CONFIG, 0)), Ok(0x0101_0010));
    assert_eq!(hda.command(1, 5, verb12(verb::GET_CONFIG, 0)), Ok(0x0181_3020));
    assert_eq!(sim.with(|i| i.verbs), before + 2);
    assert_eq!(sim.codec(1, |c| c.log[c.log.len() - 2..].to_vec()), [(3, 0xf1c00), (5, 0xf1c00)]);
    // The verb sits in the CORB entry the write pointer names, as one LE dword.
    let (regs, _, _, _) = sim.parts();
    let wp = u64::from(regs.read16(reg::CORBWP).unwrap());
    let entry = sim.peek(hda.command_page() + CORB_OFFSET + wp * 4, 4).unwrap();
    assert_eq!(u32::from_le_bytes(entry.try_into().unwrap()), 0x105f_1c00);
    // ... and the response in the RIRB entry its write pointer names.
    let wp = u64::from(regs.read16(reg::RIRBWP).unwrap());
    let entry = sim.peek(hda.command_page() + RIRB_OFFSET + wp * 8, 8).unwrap();
    assert_eq!(entry, [0x20, 0x30, 0x81, 0x01, 1, 0, 0, 0]);
    // The response flag is acknowledged after every command.
    assert_eq!(regs.read8(reg::RIRBSTS), Some(0));
    // A codec that is not there: bounded, counted, and the next command works.
    let t0 = sim.with(|i| i.now);
    assert_eq!(hda.command(7, 0, verb12(verb::GET_PARAM, 0)), Err(AudioError::Timeout("codec response")));
    assert!(sim.with(|i| i.now) - t0 < 200_000_000);
    assert_eq!(hda.stats().timeouts, 1);
    assert_eq!(hda.command(0, 0, verb12(verb::GET_PARAM, param::VENDOR_ID)), Ok(0x1af4_0012));
}

#[test]
fn unsolicited_stray_and_late_responses_are_skipped() {
    for hardware in [false, true] {
        let codecs = [(0, SimCodec::qemu_output()), (1, SimCodec::qemu_duplex())];
        let sim = if hardware { Sim::hardware(codecs) } else { Sim::new(codecs) };
        let mut hda = boot(&sim);
        // Written just before the real answer: an unsolicited one and one from codec 5.
        sim.with(|i| i.inject = alloc::vec![(0xdead_0000, 0x10 | 1), (0xbeef_0000, 5)]);
        assert_eq!(hda.command(1, 0, verb12(verb::GET_PARAM, param::VENDOR_ID)), Ok(0x1af4_0022));
        assert_eq!((hda.stats().unsolicited, hda.stats().stray), (1, 1));
        // Arrived between two commands (a response to a command that timed
        // out): it answers nothing, even though it names the right codec.
        sim.with(|i| i.respond(0x1234_5678, 1));
        assert_eq!(hda.command(1, 0, verb12(verb::GET_PARAM, param::VENDOR_ID)), Ok(0x1af4_0022));
        assert_eq!(hda.stats().stray, 2);
        assert_eq!(hda.stats().timeouts, 0);
    }
}

#[test]
fn a_silent_codec_is_refused_and_the_others_work() {
    let mut dead = SimCodec::qemu_duplex();
    dead.silent = true;
    let sim = Sim::new([(0, SimCodec::qemu_output()), (2, dead)]);
    let hda = boot(&sim);
    assert_eq!(hda.statests(), 0b101);
    assert_eq!(hda.codecs().len(), 1);
    assert_eq!(hda.refused(), [Refused { addr: 2, error: AudioError::Timeout("codec response") }]);
    assert_eq!(hda.endpoints(), 1);
    assert!(sim.with(|i| i.now) < 1_000_000_000, "one bounded wait, not one per verb");
    // No codec at all is not an error either.
    let sim = Sim::new([]);
    let hda = boot(&sim);
    assert_eq!((hda.statests(), hda.codecs().len(), hda.endpoints()), (0, 0, 0));
}

#[test]
fn firmware_leftovers_are_stopped_before_anything_else() {
    let sim = qemu();
    let (mut regs, _, clock, _) = sim.parts();
    // Firmware left the controller running: rings pointing at its own
    // memory, a stream running, interrupts on.
    regs.write32(reg::GCTL, 1);
    regs.write32(reg::CORBLBASE, 0x7000_0000);
    regs.write32(reg::RIRBLBASE, 0x7000_1000);
    regs.write16(reg::RINTCNT, 0xff);
    regs.write8(reg::RIRBCTL, 3);
    regs.write8(reg::CORBCTL, 2);
    regs.write32(reg::INTCTL, 0xc000_00ff);
    regs.write32(reg::SD_BASE + 4 * 0x20 + reg::sd::BDPL, 0x7000_2000);
    regs.write16(reg::SD_BASE + 4 * 0x20 + reg::sd::LVI, 1);
    regs.write32(reg::SD_BASE + 4 * 0x20 + reg::sd::CBL, 8192);
    sim.with(|i| i.writes.clear());
    quiesce(&mut regs, &clock).unwrap();
    assert!(sim.in_reset());
    let writes = sim.with(|i| i.writes.clone());
    let at = |off: u64| writes.iter().position(|w| w.0 == off).unwrap();
    assert!(at(reg::INTCTL) < at(reg::GCTL) && at(reg::CORBCTL) < at(reg::GCTL) && at(reg::RIRBCTL) < at(reg::GCTL));
    assert!(at(reg::SD_BASE + 4 * 0x20) < at(reg::GCTL));
    // Not one device access to memory came of it.
    assert!(sim.with(|i| i.faults.is_empty()));
    let hda = boot(&sim);
    assert_eq!(hda.codecs().len(), 2);
    assert!(sim.with(|i| i.faults.is_empty()));
}

#[test]
fn controllers_that_cannot_be_driven_are_refused() {
    type Knob = fn(&mut super::sim::Inner);
    let cases: [(Knob, AudioError); 8] = [
        (|i| i.stuck_in_reset = true, AudioError::Timeout("controller does not leave reset")),
        (|i| i.stuck_out_of_reset = true, AudioError::Timeout("controller does not enter reset")),
        (|i| i.vmaj = 2, AudioError::NotSupported("not HDA 1.x")),
        (|i| i.bar_len = 0x40, AudioError::Mmio),
        (|i| i.bar_len = 0, AudioError::Mmio),
        (|i| i.alloc_budget = Some(0), AudioError::Dma),
        (|i| i.corb_caps = 0, AudioError::NotSupported("CORB size")),
        (|i| i.rirb_caps = 0x80, AudioError::NotSupported("RIRB size")),
    ];
    for (knob, want) in cases {
        let sim = qemu();
        sim.with(knob);
        let t0 = sim.with(|i| i.now);
        assert_eq!(try_boot(&sim, Config::default()).err(), Some(want));
        assert_eq!(sim.mapped(), 0, "{want:?}: nothing stays mapped");
        assert!(sim.with(|i| i.now) - t0 < 1_000_000_000, "{want:?}: bounded");
        assert!(sim.with(|i| !i.routed), "{want:?}: no interrupt routed");
    }
}

#[test]
fn polled_without_an_interrupt() {
    let sim = qemu();
    let (r, d, c, mut rt) = sim.parts();
    rt.1 = false;
    let mut hda = Hda::init(r, d, c, &mut rt, Config::default()).map_err(|e| e.0).unwrap();
    assert_eq!(hda.vector(), None);
    let b = bufs(4);
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    hda.start(id).unwrap();
    assert_eq!(sim.run(id, 4096), 4096);
    assert_eq!(sim.with(|i| i.irqs), 0, "the global enable stays off");
    assert_eq!(hda.service(), 1 << id);
    assert_eq!(snap(&b).periods, 1);
}

// ------------------------------------------------------------- widget graph

struct Direct(SimCodec);

impl Verbs for Direct {
    fn verb(&mut self, nid: u8, verb: u32) -> Result<u32, AudioError> {
        Ok(self.0.verb(nid, verb))
    }
    fn delay_us(&mut self, _us: u32) {}
}

/// (direction, pin, converter, hops as (node, connection index)).
type Route = (Direction, u8, u8, Vec<(u8, u8)>);

fn routes(c: &codec::Codec) -> Vec<Route> {
    c.endpoints
        .iter()
        .map(|e| (e.direction, e.pin, e.converter, e.route.iter().map(|h| (h.nid, h.via)).collect()))
        .collect()
}

#[test]
fn qemu_duplex_graph() {
    let c = codec::enumerate(&mut Direct(SimCodec::qemu_duplex()), 1).unwrap();
    assert_eq!((c.addr, c.vendor, c.afg, c.widgets.len(), c.skipped_lists), (1, 0x1af4_0022, 1, 4, 0));
    assert_eq!((c.count(widget::OUTPUT), c.count(widget::INPUT), c.count(widget::PIN)), (1, 1, 2));
    assert_eq!(
        routes(&c),
        [
            (Direction::Playback, 3, 2, alloc::vec![(3, 0), (2, 0)]),
            (Direction::Capture, 5, 4, alloc::vec![(4, 0), (5, 0)]),
        ]
    );
    let (out, inp) = (&c.endpoints[0], &c.endpoints[1]);
    assert_eq!((out.kind, inp.kind, out.jack, out.channels), (Kind::LineOut, Kind::LineIn, Jack::Unknown, 2));
    // 16-bit, 16 kHz .. 96 kHz.
    assert!(out.supports(48_000, 16, 2) && out.supports(44_100, 16, 1) && out.supports(96_000, 16, 2));
    assert!(!out.supports(48_000, 32, 2) && !out.supports(8_000, 16, 2) && !out.supports(192_000, 16, 2));
    assert!(!out.supports(48_000, 16, 3) && !out.supports(48_000, 16, 0) && !out.supports(47_999, 16, 2));
}

#[test]
fn desktop_codec_graph() {
    let c = codec::enumerate(&mut Direct(SimCodec::desktop()), 0).unwrap();
    assert_eq!((c.widgets.len(), c.skipped_lists), (0x22, 0));
    assert_eq!((c.count(widget::OUTPUT), c.count(widget::INPUT), c.count(widget::PIN)), (3, 2, 7));
    assert_eq!((c.count(widget::MIXER), c.count(widget::SELECTOR), c.count(widget::BEEP)), (4, 1, 1));
    use Direction::{Capture, Playback};
    assert_eq!(
        routes(&c),
        [
            // Line out takes the first DAC through its mixer.
            (Playback, 0x14, 0x02, alloc::vec![(0x14, 0), (0x0c, 0), (0x02, 0)]),
            // The speaker gets the DAC nobody uses yet.
            (Playback, 0x15, 0x03, alloc::vec![(0x15, 1), (0x0d, 0), (0x03, 0)]),
            // The headphone has to share one.
            (Playback, 0x1b, 0x02, alloc::vec![(0x1b, 0), (0x0c, 0), (0x02, 0)]),
            (Playback, 0x1e, 0x06, alloc::vec![(0x1e, 0), (0x06, 0)]),
            // Microphone: ADC 8 through its mixer.
            (Capture, 0x18, 0x08, alloc::vec![(0x08, 0), (0x23, 0), (0x18, 0)]),
            // Line in: the other ADC, selector input 2 of the range 0x18..=0x1a.
            (Capture, 0x1a, 0x09, alloc::vec![(0x09, 0), (0x22, 2), (0x1a, 0)]),
        ]
    );
    let kinds: Vec<(Kind, Jack)> = c.endpoints.iter().map(|e| (e.kind, e.jack)).collect();
    assert_eq!(
        kinds,
        [
            (Kind::LineOut, Jack::Detect),
            (Kind::Speaker, Jack::Fixed),
            (Kind::Headphone, Jack::Detect),
            (Kind::Digital, Jack::Unknown),
            (Kind::Microphone, Jack::Detect),
            // Presence capable, but the configuration says it is not wired.
            (Kind::LineIn, Jack::Unknown),
        ]
    );
    // The range was expanded, the unconnected front microphone left out.
    let sel = c.widgets.iter().find(|w| w.nid == 0x22).unwrap();
    assert_eq!(sel.conns, [0x18, 0x19, 0x1a]);
    assert!(c.endpoints.iter().all(|e| e.pin != 0x19));
    let e = &c.endpoints[0];
    assert!(e.supports(48_000, 32, 2) && e.supports(192_000, 24, 2) && e.supports(44_100, 20, 2));
    assert!(!e.supports(16_000, 16, 2) && !e.supports(48_000, 8, 2));
}

#[test]
fn configuring_a_route_programs_every_hop() {
    let mut d = Direct(SimCodec::desktop());
    let c = codec::enumerate(&mut d, 0).unwrap();
    let amp0 = (false, 0x4a);
    // Speaker: pin 0x15 input 1 -> mixer 0x0d input 0 -> DAC 3.
    codec::configure(&mut d, c.afg, &c.endpoints[1], 0x0011, 5).unwrap();
    assert_eq!(d.0.select.get(&0x15), Some(&1));
    assert_eq!(d.0.select.get(&0x0d), None, "a mixer sums: nothing to select");
    assert_eq!(d.0.amps.get(&(0x0d, false, 0)), Some(&amp0));
    assert_eq!(d.0.amps.get(&(0x15, true, 0)), Some(&amp0));
    assert_eq!(d.0.amps.get(&(0x03, true, 0)), Some(&amp0));
    assert_eq!(d.0.pin_ctl.get(&0x15), Some(&0x40));
    assert_eq!((d.0.format.get(&0x03), d.0.stream.get(&0x03)), (Some(&0x0011), Some(&0x50)));
    assert_eq!(d.0.power.get(&1).map(|p| p.0), Some(0), "function group in D0");
    assert_eq!(d.0.eapd.get(&0x15), None);
    // Line out: EAPD on, DAC 2 has its own power control.
    codec::configure(&mut d, c.afg, &c.endpoints[0], 0x0041, 1).unwrap();
    assert_eq!((d.0.eapd.get(&0x14), d.0.power.get(&0x02).map(|p| p.0)), (Some(&2), Some(0)));
    assert_eq!((d.0.pin_ctl.get(&0x14), d.0.select.get(&0x14)), (Some(&0x40), Some(&0)));
    // Headphone: the headphone amplifier too.
    codec::configure(&mut d, c.afg, &c.endpoints[2], 0x0011, 2).unwrap();
    assert_eq!(d.0.pin_ctl.get(&0x1b), Some(&0xc0));
    // Microphone: ADC 8 input 0 -> mixer 0x23 input 0 -> pin 0x18 with VREF 80% and its boost at 0 dB.
    codec::configure(&mut d, c.afg, &c.endpoints[4], 0x0011, 1).unwrap();
    assert_eq!(d.0.amps.get(&(0x08, false, 0)), Some(&amp0));
    assert_eq!(d.0.amps.get(&(0x23, false, 0)), Some(&amp0));
    assert_eq!(d.0.amps.get(&(0x18, false, 0)), Some(&amp0));
    assert_eq!(d.0.amps.get(&(0x18, true, 0)), None, "a source pin's output amplifier is not on the path");
    assert_eq!(d.0.pin_ctl.get(&0x18), Some(&0x24));
    assert_eq!(d.0.stream.get(&0x08), Some(&0x10));
    // Line in: selector 0x22 set to input 2; no VREF.
    codec::configure(&mut d, c.afg, &c.endpoints[5], 0x0011, 2).unwrap();
    assert_eq!((d.0.select.get(&0x22), d.0.pin_ctl.get(&0x1a)), (Some(&2), Some(&0x20)));
    // The digital pin is listed only.
    assert_eq!(
        codec::configure(&mut d, c.afg, &c.endpoints[3], 0x0011, 3),
        Err(AudioError::NotSupported("digital endpoint"))
    );
    // Release takes the converter off the stream and switches the pin off.
    codec::release(&mut d, &c.endpoints[1]).unwrap();
    assert_eq!((d.0.stream.get(&0x03), d.0.pin_ctl.get(&0x15)), (Some(&0), Some(&0)));
}

#[test]
fn jack_presence() {
    let mut d = Direct(SimCodec::desktop());
    let c = codec::enumerate(&mut d, 0).unwrap();
    assert_eq!(codec::presence(&mut d, &c.endpoints[0]), Ok(Some(true)));
    assert_eq!(codec::presence(&mut d, &c.endpoints[1]), Ok(Some(true)), "fixed");
    assert_eq!(codec::presence(&mut d, &c.endpoints[4]), Ok(Some(false)));
    assert_eq!(codec::presence(&mut d, &c.endpoints[5]), Ok(None));
    // The headphone pin needs a trigger before its sense is valid.
    d.0.nodes.get_mut(&0x1b).unwrap().present = true;
    d.0.log.clear();
    assert_eq!(codec::presence(&mut d, &c.endpoints[2]), Ok(Some(true)));
    assert_eq!(d.0.log, [(0x1b, 0x70900), (0x1b, 0xf0900)]);
    // Through the controller.
    let sim = Sim::new([(0, SimCodec::desktop())]);
    let mut hda = boot(&sim);
    assert_eq!(hda.presence(0), Ok(Some(true)));
    sim.codec(0, |c| c.nodes.get_mut(&0x14).unwrap().present = false);
    assert_eq!(hda.presence(0), Ok(Some(false)));
    assert_eq!(hda.presence(99), Err(AudioError::NoEndpoint));
}

#[test]
fn codecs_that_misbehave_at_configuration() {
    let mut d = Direct(SimCodec::qemu_duplex());
    let c = codec::enumerate(&mut d, 0).unwrap();
    d.0.refuse_format = true;
    assert_eq!(
        codec::configure(&mut d, c.afg, &c.endpoints[0], 0x0011, 1),
        Err(AudioError::Codec("converter refused the format"))
    );
    // A function group that needs a few milliseconds to reach D0 ...
    let mut slow = SimCodec::qemu_duplex();
    slow.power_lag = 3;
    assert!(codec::enumerate(&mut Direct(slow), 0).is_ok());
    // ... and one that never does.
    let mut never = SimCodec::qemu_duplex();
    never.power_lag = 1000;
    assert_eq!(codec::enumerate(&mut Direct(never), 0), Err(AudioError::Codec("function group stays powered down")));
}

#[test]
fn hostile_node_counts_and_lists() {
    // No vendor id.
    for vendor in [0, u32::MAX] {
        let mut c = SimCodec::qemu_duplex();
        c.vendor = vendor;
        assert_eq!(codec::enumerate(&mut Direct(c), 0), Err(AudioError::Codec("no vendor id")));
    }
    // A root that names 255 groups from node 100: clamped, and none is audio.
    let mut c = SimCodec::qemu_duplex();
    c.root = (100, 255);
    assert_eq!(codec::enumerate(&mut Direct(c), 0), Err(AudioError::Codec("no audio function group")));
    // Node ranges that start at 0 or past 127 hold nothing.
    for root in [(0, 4), (200, 4)] {
        let mut c = SimCodec::qemu_duplex();
        c.root = root;
        assert_eq!(codec::enumerate(&mut Direct(c), 0), Err(AudioError::Codec("no audio function group")));
    }
    // A group that claims 255 widgets from node 2: nodes 2..=127 are read, no more.
    let mut c = SimCodec::qemu_duplex();
    c.group = (2, 255);
    let mut d = Direct(c);
    let got = codec::enumerate(&mut d, 0).unwrap();
    assert_eq!(got.widgets.len(), 126);
    assert_eq!(got.widgets.last().unwrap().nid, 127);
    assert_eq!(got.endpoints.len(), 2);
    assert!(d.0.log.iter().all(|(nid, _)| *nid <= 127));
    // Connection lists this driver does not follow: long form, a range
    // without a start, a descending range, a zero entry.
    let bad: [(&[u8], bool); 4] = [(&[2], true), (&[0x82], false), (&[5, 0x83], false), (&[0, 2], false)];
    for (conns, long) in bad {
        let mut c = SimCodec::qemu_duplex();
        let pin = c.nodes.get_mut(&3).unwrap();
        pin.conns = conns.to_vec();
        pin.long_form = long;
        let got = codec::enumerate(&mut Direct(c), 0).unwrap();
        assert_eq!(got.skipped_lists, 1, "{conns:?}");
        assert_eq!(routes(&got).len(), 1, "{conns:?}: only the capture endpoint is left");
    }
    // 40 entries: the first 32 are kept.
    let mut c = SimCodec::qemu_duplex();
    c.nodes.get_mut(&3).unwrap().conns = (0..40).map(|i| 0x40 + i).collect();
    let got = codec::enumerate(&mut Direct(c), 0).unwrap();
    assert_eq!(got.widgets[1].conns.len(), codec::MAX_CONNS);
    // A converter that offers no PCM is no endpoint.
    let mut c = SimCodec::qemu_duplex();
    c.afg_params.insert(param::STREAM_FORMATS, 4);
    c.nodes.get_mut(&2).unwrap().params.insert(param::STREAM_FORMATS, 4);
    assert_eq!(codec::enumerate(&mut Direct(c), 0).unwrap().endpoints.len(), 1);
}

fn widget_of(kind: u8, nid: u8, conns: &[u8]) -> codec::Widget {
    codec::Widget {
        nid,
        caps: (u32::from(kind) << 20) | wcap::STEREO | wcap::CONN_LIST,
        conns: conns.to_vec(),
        pin_caps: if kind == widget::PIN { pincap::OUTPUT } else { 0 },
        config: spec::PinConfig(0x0101_0010),
        amp_in: spec::AmpCaps(0),
        amp_out: spec::AmpCaps(0),
        pcm: if kind == widget::OUTPUT { PCM_QEMU } else { 0 },
        formats: u32::from(kind == widget::OUTPUT),
    }
}

#[test]
fn routes_are_bounded_and_cycles_end() {
    // pin 1 -> selectors 2..=k+1 -> DAC: 8 widgets is the longest route.
    for (selectors, found) in [(0u8, true), (6, true), (7, false), (30, false)] {
        let mut w = alloc::vec![widget_of(widget::PIN, 1, &[2])];
        for i in 0..selectors {
            w.push(widget_of(widget::SELECTOR, 2 + i, &[3 + i]));
        }
        w.push(widget_of(widget::OUTPUT, 2 + selectors, &[]));
        let e = codec::endpoints(&w);
        assert_eq!(e.len(), usize::from(found), "{selectors} selectors");
        if found {
            assert_eq!(e[0].route.len(), usize::from(selectors) + 2);
            assert!(e[0].route.len() <= codec::MAX_DEPTH);
        }
    }
    // A mixer that lists itself, two that list each other, and a pin that lists itself.
    let w = alloc::vec![
        widget_of(widget::PIN, 1, &[1, 2, 3]),
        widget_of(widget::MIXER, 2, &[2, 3, 1]),
        widget_of(widget::MIXER, 3, &[2, 3]),
    ];
    assert!(codec::endpoints(&w).is_empty());
    // The same with a DAC behind the cycle: found.
    let mut w2 = w.clone();
    w2[2].conns.push(4);
    w2.push(widget_of(widget::OUTPUT, 4, &[]));
    assert_eq!(codec::endpoints(&w2)[0].converter, 4);
    // 100 mixers that all list 32 others: one visit each, not one per path.
    let mut mesh = alloc::vec![widget_of(widget::PIN, 1, &[2])];
    for i in 0..100u8 {
        let conns: Vec<u8> = (1..=32).map(|k| 2 + (i + k * 3) % 100).collect();
        mesh.push(widget_of(widget::MIXER, 2 + i, &conns));
    }
    assert!(codec::endpoints(&mesh).is_empty());
    // More pins than endpoints are kept.
    let mut many = alloc::vec![widget_of(widget::OUTPUT, 1, &[])];
    for i in 0..40u8 {
        many.push(widget_of(widget::PIN, 2 + i, &[1]));
    }
    assert_eq!(codec::endpoints(&many).len(), codec::MAX_ENDPOINTS);
    // Connections to nodes that do not exist are ignored.
    let ghost = alloc::vec![widget_of(widget::PIN, 1, &[9, 77, 2]), widget_of(widget::OUTPUT, 2, &[])];
    assert_eq!(codec::endpoints(&ghost)[0].route[0].via, 2);
}

/// A codec that answers every verb with noise.
struct Noise(u64, u64);

impl Verbs for Noise {
    fn verb(&mut self, nid: u8, verb: u32) -> Result<u32, AudioError> {
        self.1 += 1;
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ u64::from(nid) ^ u64::from(verb));
        let r = (self.0 >> 24) as u32;
        // Bias some answers towards the interesting values.
        Ok(match self.0 >> 61 {
            0 => r & 0x00ff_00ff,
            1 => r & 0x000f_0f0f,
            2 => 1,
            _ => r,
        })
    }
    fn delay_us(&mut self, _us: u32) {}
}

#[test]
fn a_codec_answering_noise_never_hangs_or_panics() {
    let mut worst = 0;
    for seed in 0..3000u64 {
        let mut n = Noise(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1, 0);
        if let Ok(c) = codec::enumerate(&mut n, 0) {
            assert!(c.widgets.len() <= codec::MAX_WIDGETS && c.endpoints.len() <= codec::MAX_ENDPOINTS);
            for e in &c.endpoints {
                assert!(e.route.len() >= 2 && e.route.len() <= codec::MAX_DEPTH);
                let _ = codec::configure(&mut n, c.afg, e, 0x0011, 1);
                let _ = codec::presence(&mut n, e);
                let _ = codec::release(&mut n, e);
            }
        }
        worst = worst.max(n.1);
    }
    // 127 widgets, each a handful of verbs plus at most 8 list reads.
    assert!(worst < 4000, "{worst} verbs for one codec");
}

// ------------------------------------------------------------------ streams

#[test]
fn open_programs_the_descriptor_the_bdl_and_the_codec() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    // The first output descriptor comes after the four input ones; tag 1.
    assert_eq!(id, 4);
    let info = hda.stream(id).unwrap();
    assert_eq!((info.tag, info.state, info.direction, info.lpib), (1, State::Stopped, Direction::Playback, false));
    assert_eq!(info.layout.ring_bytes, 16384);
    let (ctl, tag, cbl, lvi, fmt, bdl, _) = sim.stream(id);
    assert_eq!((ctl, tag, cbl, lvi, fmt, bdl), (0, 0x10, 16384, 3, 0x0011, info.bdl_iova));
    assert_eq!(info.bdl_iova % 128, 0);
    // One entry per period: address, length, interrupt on completion.
    let raw = sim.peek(info.bdl_iova, 80).unwrap();
    for i in 0..4u64 {
        let e = &raw[i as usize * 16..][..16];
        assert_eq!(u64::from_le_bytes(e[..8].try_into().unwrap()), info.data_iova + i * 4096);
        assert_eq!(u32::from_le_bytes(e[8..12].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(e[12..].try_into().unwrap()), 1);
    }
    assert_eq!(&raw[64..], [0; 16], "nothing after the last entry");
    // The codec at address 0: DAC 2 on stream 1 with the format, unmuted at 0 dB, pin 3 driving.
    sim.codec(0, |c| {
        assert_eq!((c.stream.get(&2), c.format.get(&2), c.pin_ctl.get(&3)), (Some(&0x10), Some(&0x0011), Some(&0x40)));
        assert_eq!(c.amps.get(&(2, true, 0)), Some(&(false, 0x4a)));
    });
    sim.codec(1, |c| assert!(c.stream.is_empty(), "the other codec was not touched"));
    // Command page + BDL + 4 ring pages; neither status nor control page.
    assert_eq!((sim.mapped(), hda.owned_pages(), hda.dma().mapped_pages()), (6, 6, 6));
    assert_eq!((b.status.handles(), b.control.handles()), (2, 2));
    // The status page is ready before anything runs.
    let st = &b.status.0;
    assert_eq!(st[status::MAGIC].load(Ordering::Relaxed), pcm::MAGIC);
    assert_eq!(st[status::RATE].load(Ordering::Relaxed), 48_000);
    assert_eq!(st[status::RING_FRAMES].load(Ordering::Relaxed), 4096);
    assert_eq!(st[status::PERIOD_FRAMES].load(Ordering::Relaxed), 1024);
    assert_eq!(st[status::DIRECTION].load(Ordering::Relaxed), 0);
    assert_eq!(pcm::state_of(st), state::STOPPED);
    // A capture stream takes input descriptor 0 (its tag space is its own).
    let c = bufs(4);
    let cap = hda.open(cd(2, 1024, 4), &c).unwrap();
    assert_eq!((cap, hda.stream(cap).unwrap().tag), (0, 1));
    assert_eq!(c.status.0[status::DIRECTION].load(Ordering::Relaxed), 1);
    sim.codec(1, |c| assert_eq!((c.stream.get(&4), c.pin_ctl.get(&5)), (Some(&0x10), Some(&0x20))));
    assert_eq!(hda.open_streams(), 2);
    assert!(sim.with(|i| i.faults.is_empty()));
}

#[test]
fn refused_opens_leave_nothing_behind() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    let fmt = |rate, channels, bits| Format { rate, channels, bits };
    let geo = |period_frames, periods| Geometry { period_frames, periods };
    let cases = [
        (StreamConfig { endpoint: 0, format: fmt(48_000, 2, 32), geometry: geo(1024, 2) }, AudioError::BadFormat),
        (StreamConfig { endpoint: 0, format: fmt(8_000, 2, 16), geometry: geo(1024, 2) }, AudioError::BadFormat),
        (StreamConfig { endpoint: 0, format: fmt(48_000, 4, 16), geometry: geo(1024, 2) }, AudioError::BadFormat),
        (StreamConfig { endpoint: 0, format: fmt(48_000, 2, 12), geometry: geo(1024, 2) }, AudioError::BadFormat),
        (StreamConfig { endpoint: 0, format: fmt(384_000, 2, 16), geometry: geo(1024, 2) }, AudioError::BadFormat),
        (cd(0, 100, 4), AudioError::BadGeometry),
        (cd(0, 1024, 1), AudioError::BadGeometry),
        // 5 pages of ring in 4 pages of memory.
        (cd(0, 1024, 5), AudioError::BadGeometry),
        (cd(3, 1024, 4), AudioError::NoEndpoint),
    ];
    for (cfg, want) in cases {
        assert_eq!(hda.open(cfg, &b), Err(want), "{cfg:?}");
        assert_eq!((sim.mapped(), hda.open_streams(), b.data.handles()), (1, 0, 1), "{cfg:?}");
    }
    // One stream per endpoint.
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    assert_eq!(hda.open(cd(0, 1024, 4), &bufs(4)), Err(AudioError::Busy));
    assert_eq!(sim.mapped(), 6);
    hda.close(id).unwrap();
    // No DMA memory: for the BDL page, then for the ring mapping.
    for budget in [0, 1] {
        sim.with(|i| i.alloc_budget = Some(budget));
        assert_eq!(hda.open(cd(0, 1024, 4), &b), Err(AudioError::Dma));
        assert_eq!((sim.mapped(), b.data.handles()), (1, 1));
    }
    sim.with(|i| i.alloc_budget = None);
    // The converter does not take the format: the descriptor is reset and the mapping gone.
    sim.codec(0, |c| c.refuse_format = true);
    assert_eq!(hda.open(cd(0, 1024, 4), &b), Err(AudioError::Codec("converter refused the format")));
    assert_eq!((sim.mapped(), b.data.handles(), hda.open_streams()), (1, 1, 0));
    sim.codec(0, |c| assert_eq!(c.stream.get(&2), Some(&0)));
    sim.codec(0, |c| c.refuse_format = false);
    assert!(hda.open(cd(0, 1024, 4), &b).is_ok());
}

#[test]
fn descriptors_and_converters_run_out() {
    // One output descriptor, two playback endpoints.
    let sim = qemu();
    sim.with(|i| i.oss = 1);
    let mut hda = boot(&sim);
    let a = hda.open(cd(0, 1024, 2), &bufs(2)).unwrap();
    assert_eq!(hda.open(cd(1, 1024, 2), &bufs(2)), Err(AudioError::NoDescriptor));
    assert_eq!(sim.mapped(), 4);
    hda.close(a).unwrap();
    assert_eq!(hda.open(cd(1, 1024, 2), &bufs(2)), Ok(a));
    // Line out and headphone share DAC 2 on the desktop codec.
    let sim = Sim::new([(0, SimCodec::desktop())]);
    let mut hda = boot(&sim);
    let line = hda.open(cd(0, 1024, 2), &bufs(2)).unwrap();
    assert_eq!(hda.open(cd(2, 1024, 2), &bufs(2)), Err(AudioError::Busy));
    let spk = hda.open(cd(1, 1024, 2), &bufs(2)).unwrap();
    assert_eq!((hda.stream(line).unwrap().tag, hda.stream(spk).unwrap().tag), (1, 2));
    assert_eq!(hda.open(cd(3, 1024, 2), &bufs(2)), Err(AudioError::NotSupported("digital endpoint")));
    hda.close(line).unwrap();
    assert_eq!(hda.open(cd(2, 1024, 2), &bufs(2)), Ok(line));
}

#[test]
fn playback_runs_through_the_ring() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    let pcm_bytes = fill(&b, 0, 4096);
    set_appl(&b, 4096);
    hda.start(id).unwrap();
    assert_eq!(hda.start(id), Err(AudioError::State("already running")));
    assert!(hda.running());
    assert_eq!(sim.stream(id).0, sdbits::RUN | sdbits::IOCE | sdbits::FEIE | sdbits::DEIE);
    let (regs, _, _, _) = sim.parts();
    assert_eq!(regs.read32(reg::INTCTL), Some(spec::intr::GIE | (1 << id)));
    assert_eq!(pcm::state_of(&b.status.0), state::RUNNING);

    // One period: one interrupt, and the model holds until it is acknowledged.
    assert_eq!(sim.run(id, 8192), 4096);
    assert_eq!(sim.with(|i| i.irqs), 1);
    assert_eq!(sim.run(id, 4096), 0);
    assert_eq!(regs.read32(reg::INTSTS), Some((1 << 31) | (1 << id)));
    assert_eq!(hda.service(), 1 << id);
    assert_eq!(regs.read8(reg::SD_BASE + id as u64 * 0x20 + reg::sd::STS), Some(0x20), "acknowledged");
    let s = snap(&b);
    assert_eq!((s.hw_ptr, s.periods, s.xruns, s.errors), (1024, 1, 0, 0));
    assert!(s.hw_ns > 0);
    // The device read exactly the first period, which is silence now; the rest is untouched.
    assert_eq!(sim.codec(0, |c| c.played[&2].clone()), pcm_bytes[..4096]);
    assert_eq!(b.data.bytes(0, 4096), alloc::vec![0u8; 4096]);
    assert_eq!(b.data.bytes(4096, 12288), pcm_bytes[4096..]);

    // Part of a period: the pointer moves, no period completes, and
    // exactly the consumed frames are zeroed.
    assert_eq!(sim.run(id, 1000), 1000);
    assert_eq!(hda.service(), 0);
    let s = snap(&b);
    assert_eq!((s.hw_ptr, s.periods), (1274, 1));
    assert_eq!(b.data.bytes(4096, 1000), alloc::vec![0u8; 1000]);
    assert_eq!(b.data.bytes(5096, 8), pcm_bytes[5096..5104]);
    assert_eq!(hda.service(), 0, "nothing moved");
    assert_eq!(snap(&b).hw_ptr, 1274);

    // Around the ring: the application refills behind the pointer.
    let mut played = 4096 + 1000;
    while played < 16384 * 3 {
        let n = sim.run(id, 1536);
        played += n;
        hda.service();
        let hw = snap(&b).hw_ptr;
        assert_eq!(hw, u64::from(played) / 4);
        // Refill everything up to hw + ring with the frames that belong there.
        let appl = pcm::appl_ptr(&b.control.0);
        for n in appl..hw + 4096 {
            b.data.fill((n % 4096) * 4, &signal::bytes(n, Voice::Kernel));
        }
        set_appl(&b, hw + 4096);
    }
    let got = sim.codec(0, |c| c.played[&2].clone());
    let s = snap(&b);
    assert_eq!((s.hw_ptr, s.periods, s.xruns), (u64::from(played) / 4, u64::from(played) / 4096, 0));
    for (n, f) in got.chunks(4).enumerate() {
        assert_eq!(f, signal::bytes(n as u64, Voice::Kernel), "frame {n}");
    }
    assert_eq!(hda.stats().completions, s.periods);
    assert_eq!(sim.with(|i| i.irqs), s.periods);
    assert!(sim.with(|i| i.faults.is_empty()));
}

#[test]
fn an_application_that_falls_behind_is_played_silence() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(2);
    let id = hda.open(cd(0, 1024, 2), &b).unwrap();
    let pcm_bytes = fill(&b, 0, 2048);
    set_appl(&b, 2048);
    hda.start(id).unwrap();
    // Three rings without a refill.
    for _ in 0..6 {
        assert_eq!(sim.run(id, 4096), 4096);
        hda.service();
    }
    let got = sim.codec(0, |c| c.played[&2].clone());
    assert_eq!(got[..8192], pcm_bytes[..]);
    assert!(got[8192..].iter().all(|v| *v == 0), "no stale period is ever replayed");
    // One underrun, counted once while it lasts ...
    assert_eq!(snap(&b).xruns, 1);
    // ... and again after the application caught up and fell behind once more.
    set_appl(&b, snap(&b).hw_ptr + 1024);
    sim.run(id, 2048);
    hda.service();
    assert_eq!(snap(&b).xruns, 1);
    sim.run(id, 4096);
    hda.service();
    sim.run(id, 4096);
    hda.service();
    assert_eq!(snap(&b).xruns, 2);
    // A control page holding nonsense breaks nothing.
    set_appl(&b, u64::MAX);
    sim.run(id, 4096);
    assert_eq!(hda.service(), 1 << id);
}

#[test]
fn capture_fills_the_ring() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(2);
    let id = hda.open(cd(2, 1024, 2), &b).unwrap();
    assert_eq!(hda.stream(id).unwrap().direction, Direction::Capture);
    hda.start(id).unwrap();
    assert_eq!(sim.run(id, 4096), 4096);
    assert_eq!(hda.service(), 1 << id);
    let want: Vec<u8> = (0..4096).map(capture_byte).collect();
    assert_eq!(b.data.bytes(0, 4096), want, "captured data is not zeroed");
    let s = snap(&b);
    assert_eq!((s.hw_ptr, s.periods, s.xruns), (1024, 1, 0));
    // The reader keeps up for a ring, then stops reading: one overrun.
    set_appl(&b, 1024);
    for _ in 0..2 {
        sim.run(id, 4096);
        hda.service();
    }
    assert_eq!(snap(&b).xruns, 0);
    sim.run(id, 4096);
    hda.service();
    assert_eq!((snap(&b).hw_ptr, snap(&b).xruns), (4096, 1));
    // The second lap overwrote the first.
    let lap: Vec<u8> = (8192..12288).map(capture_byte).collect();
    assert_eq!(b.data.bytes(0, 4096), lap);
    hda.stop(id).unwrap();
    assert_eq!(b.data.bytes(0, 4096), lap, "a stopped capture ring keeps its data");
    assert!(sim.with(|i| i.faults.is_empty()));
}

#[test]
fn the_device_cannot_write_a_playback_ring_or_reach_the_other_pages() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let (p, c) = (bufs(1), bufs(1));
    let play = hda.open(cd(0, 512, 2), &p).unwrap();
    let cap = hda.open(cd(2, 512, 2), &c).unwrap();
    let (pi, ci) = (hda.stream(play).unwrap(), hda.stream(cap).unwrap());
    fill(&p, 0, 1024);
    sim.with(|i| {
        // Read-only for the device ...
        assert!(i.dev_read(pi.data_iova, &mut [0u8; 16]));
        assert!(!i.dev_write(pi.data_iova, &[0xff; 16]));
        // ... while a capture ring takes writes.
        assert!(i.dev_write(ci.data_iova, &[0x55; 16]));
        assert_eq!(i.faults, [(pi.data_iova, true)]);
        // One page past either ring is not there.
        assert!(!i.dev_read(pi.data_iova + 4096 * 2, &mut [0u8; 1]) || pi.data_iova + 8192 == ci.data_iova);
    });
    assert_eq!(p.data.bytes(0, 16), fill(&p, 0, 4)[..16]);
    assert_eq!(c.data.bytes(0, 16), [0x55; 16]);
    // Exactly: command page, two BDL pages, one ring page each.
    assert_eq!(sim.mapped(), 5);
}

#[test]
fn position_sources() {
    // The DMA position buffer by default.
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    hda.start(id).unwrap();
    sim.run(id, 256);
    hda.service();
    assert_eq!((snap(&b).hw_ptr, hda.stream(id).unwrap().lpib), (64, false));
    // The buffer page really holds the position, at 8 bytes per descriptor.
    let raw = sim.peek(hda.command_page() + POSBUF_OFFSET + id as u64 * 8, 4).unwrap();
    assert_eq!(u32::from_le_bytes(raw.try_into().unwrap()), 256);

    // A controller that takes the enable bit and never writes the buffer.
    let sim = qemu();
    sim.with(|i| i.posbuf_dead = true);
    let mut hda = boot(&sim);
    assert!(hda.position_buffer());
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    hda.start(id).unwrap();
    sim.run(id, 256);
    hda.service();
    assert_eq!((snap(&b).hw_ptr, hda.stream(id).unwrap().lpib), (0, false), "first doubt");
    sim.run(id, 256);
    hda.service();
    assert_eq!((snap(&b).hw_ptr, hda.stream(id).unwrap().lpib), (128, true), "LPIB from now on, nothing lost");
    assert_eq!(hda.stats().lpib_fallbacks, 1);
    // Up to the period boundary, where the model waits for the acknowledgement.
    assert_eq!(sim.run(id, 4096), 3584);
    hda.service();
    assert_eq!(snap(&b).hw_ptr, 1024);
    // With the buffer forced, the stream simply never moves.
    let sim = qemu();
    sim.with(|i| i.posbuf_dead = true);
    let mut hda = try_boot(&sim, Config { position: Position::PosBuf }).unwrap();
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    hda.start(id).unwrap();
    for _ in 0..3 {
        sim.run(id, 256);
        hda.service();
    }
    assert_eq!((snap(&b).hw_ptr, hda.stats().lpib_fallbacks), (0, 0));

    // A controller without the buffer, and LPIB by configuration.
    for (dead, cfg) in [(true, Config::default()), (false, Config { position: Position::Lpib })] {
        let sim = qemu();
        sim.with(|i| i.posbuf = !dead);
        let mut hda = try_boot(&sim, cfg).unwrap();
        assert_eq!(hda.position_buffer(), !dead);
        let id = hda.open(cd(0, 1024, 4), &b).unwrap();
        assert!(hda.stream(id).unwrap().lpib);
        hda.start(id).unwrap();
        sim.run(id, 2048);
        hda.service();
        assert_eq!(snap(&b).hw_ptr, 512);
    }
}

#[test]
fn a_stale_link_position_does_not_move_the_ring() {
    // QEMU keeps LPIB across a stream reset and clears it only when RUN is
    // set; the device starts reading at the first BDL entry. A baseline
    // read from the stale register credits the stream most of a ring.
    for stale in [700 * 4, 16384, 100_000, u32::MAX - 1000] {
        for lpib in [false, true] {
            let sim = qemu();
            let cfg = Config { position: if lpib { Position::Lpib } else { Position::Auto } };
            let mut hda = try_boot(&sim, cfg).unwrap();
            let b = bufs(4);
            let id = hda.open(cd(0, 1024, 4), &b).unwrap();
            sim.set_lpib(id, stale);
            let want = fill(&b, 0, 4096);
            set_appl(&b, 4096);
            hda.start(id).unwrap();
            let mut total = 0u64;
            for step in [4096u32, 1000, 3096, 4096, 4096, 300] {
                total += u64::from(sim.run(id, step));
                hda.service();
                assert_eq!(snap(&b).hw_ptr, total / 4, "stale {stale}, lpib {lpib}");
            }
            assert_eq!(snap(&b).periods, total / 4096);
            let got = sim.codec(0, |c| c.played[&2].clone());
            assert_eq!(got[..16384], want[..], "stale {stale}: frame 0 is at ring offset 0");
            assert_eq!(hda.stats().lpib_fallbacks, 0);
        }
    }
}

#[test]
fn a_reused_descriptor_starts_at_zero() {
    // What the audio self-test's recording showed: a second stream on a
    // descriptor whose last stream stopped mid-ring.
    for qemu_like in [true, false] {
        for lpib in [false, true] {
            let sim = if qemu_like { qemu() } else { Sim::hardware([(0, SimCodec::qemu_output())]) };
            let cfg = Config { position: if lpib { Position::Lpib } else { Position::Auto } };
            let mut hda = try_boot(&sim, cfg).unwrap();
            let a = bufs(4);
            let id = hda.open(cd(0, 1024, 4), &a).unwrap();
            fill(&a, 0, 4096);
            set_appl(&a, 4096);
            hda.start(id).unwrap();
            for step in [4096u32, 2840] {
                sim.run(id, step);
                hda.service();
            }
            assert_eq!(snap(&a).hw_ptr, 1734);
            hda.close(id).unwrap();
            let before = sim.codec(0, |c| c.played[&2].len());

            let b = bufs(4);
            assert_eq!(hda.open(cd(0, 1024, 4), &b).unwrap(), id, "the same descriptor");
            let want = fill(&b, 0, 4096);
            set_appl(&b, 4096);
            hda.start(id).unwrap();
            hda.service();
            assert_eq!(snap(&b).hw_ptr, 0, "qemu {qemu_like}, lpib {lpib}: nothing played yet");
            let mut total = 0u64;
            for step in [1450u32 * 4, 618 * 4, 4096, 2000] {
                total += u64::from(sim.run(id, step));
                hda.service();
                assert_eq!(snap(&b).hw_ptr, total / 4, "qemu {qemu_like}, lpib {lpib}");
            }
            assert_eq!(snap(&b).xruns, 0);
            let got = sim.codec(0, |c| c.played[&2][before..].to_vec());
            assert_eq!(got[..], want[..got.len()], "frames in order from frame 0");
        }
    }
}

#[test]
fn stop_and_restart() {
    for hardware in [false, true] {
        let codecs = [(0, SimCodec::qemu_output())];
        let sim = if hardware { Sim::hardware(codecs) } else { Sim::new(codecs) };
        let mut hda = boot(&sim);
        let b = bufs(4);
        let id = hda.open(cd(0, 1024, 4), &b).unwrap();
        // Stopping a stream that never ran is nothing.
        hda.stop(id).unwrap();
        fill(&b, 0, 4096);
        hda.start(id).unwrap();
        assert_eq!(sim.run(id, 4096), 4096);
        hda.service();
        // 512 more frames the driver has not seen yet.
        assert_eq!(sim.run(id, 2048), 2048);
        hda.stop(id).unwrap();
        let s = snap(&b);
        assert_eq!((s.hw_ptr, s.periods), (1536, 1), "the last position is read at stop");
        assert_eq!(pcm::state_of(&b.status.0), state::STOPPED);
        assert_eq!(sim.stream(id).0 & sdbits::RUN, 0);
        let (regs, _, _, _) = sim.parts();
        assert_eq!(regs.read32(reg::INTCTL), Some(spec::intr::GIE), "the stream's interrupt is off again");
        assert_eq!(b.data.bytes(0, 16384), alloc::vec![0u8; 16384], "a stopped playback ring is silent");
        assert_eq!(sim.run(id, 4096), 0);
        assert_eq!(hda.service(), 0);
        assert!(!hda.running());

        // Restart: the descriptor is programmed again (a reset clears it on
        // hardware) and the pointer starts on a whole ring.
        let want = fill(&b, 4096, 4096);
        sim.codec(0, |c| c.played.clear());
        hda.start(id).unwrap();
        let (ctl, tag, cbl, lvi, fmt, bdl, _) = sim.stream(id);
        assert_eq!((ctl & sdbits::RUN, tag, cbl, lvi, fmt), (sdbits::RUN, 0x10, 16384, 3, 0x0011));
        assert_eq!(bdl, hda.stream(id).unwrap().bdl_iova);
        assert_eq!((snap(&b).hw_ptr, snap(&b).periods), (4096, 1));
        assert_eq!(sim.run(id, 4096), 4096);
        assert_eq!(hda.service(), 1 << id);
        assert_eq!((snap(&b).hw_ptr, snap(&b).periods), (5120, 2));
        assert_eq!(sim.codec(0, |c| c.played[&2].clone()), want[..4096], "from ring offset 0");
        // A stream stopped exactly on a ring boundary does not skip a ring.
        for _ in 0..3 {
            sim.run(id, 4096);
            hda.service();
        }
        hda.stop(id).unwrap();
        assert_eq!(snap(&b).hw_ptr, 8192);
        hda.start(id).unwrap();
        assert_eq!(snap(&b).hw_ptr, 8192);
        hda.close(id).unwrap();
    }
}

#[test]
fn stream_errors() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    hda.start(id).unwrap();
    // A FIFO error is counted and the stream goes on.
    sim.raise(id, sdbits::FIFOE);
    assert_eq!(hda.service(), 1 << id);
    assert_eq!((snap(&b).errors, hda.stats().fifo_errors), (1, 1));
    assert_eq!(hda.stream(id).unwrap().state, State::Running);
    assert_eq!(sim.run(id, 4096), 4096);
    hda.service();
    // A descriptor error ends it.
    sim.raise(id, sdbits::DESE);
    assert_eq!(hda.service(), 1 << id);
    assert_eq!(hda.stream(id).unwrap().state, State::Failed);
    assert_eq!(pcm::state_of(&b.status.0), state::FAILED);
    assert_eq!((snap(&b).errors, hda.stats().descriptor_errors), (2, 1));
    assert_eq!(sim.stream(id).0 & sdbits::RUN, 0);
    assert_eq!(hda.start(id), Err(AudioError::State("failed")));
    assert_eq!(hda.service(), 0);
    hda.close(id).unwrap();
    assert_eq!(pcm::state_of(&b.status.0), state::CLOSED);
    // Unknown streams.
    for bad in [id, 0, 7, 8, 1000] {
        assert_eq!(hda.start(bad), Err(AudioError::NoStream));
        assert_eq!(hda.stop(bad), Err(AudioError::NoStream));
        assert_eq!(hda.close(bad), Err(AudioError::NoStream));
        assert_eq!(hda.redirect(bad, 0), Err(AudioError::NoStream));
        assert!(hda.stream(bad).is_none());
    }
    // A BDL the controller cannot read is a descriptor error at start.
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    let (mut regs, _, _, _) = sim.parts();
    regs.write32(reg::SD_BASE + id as u64 * 0x20 + reg::sd::BDPL, 0x7000_0000);
    hda.start(id).unwrap();
    assert_eq!(hda.service(), 1 << id);
    assert_eq!(hda.stream(id).unwrap().state, State::Failed);
    assert_eq!(sim.with(|i| i.faults.clone()), [(0x7000_0000, false)]);
}

#[test]
fn close_releases_everything() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    for round in 0..3 {
        let id = hda.open(cd(0, 1024, 4), &b).unwrap();
        assert_eq!(id, 4, "round {round}: the descriptor is free again");
        fill(&b, 0, 4096);
        hda.start(id).unwrap();
        sim.run(id, 4096);
        // Closed while running.
        hda.close(id).unwrap();
        assert_eq!((sim.mapped(), hda.owned_pages(), hda.open_streams()), (1, 1, 0));
        assert_eq!((b.data.handles(), b.status.handles(), b.control.handles()), (1, 1, 1));
        let (ctl, _, _, _, _, bdl, _) = sim.stream(id);
        assert_eq!((ctl, bdl), (0, 0));
        sim.codec(0, |c| assert_eq!((c.stream.get(&2), c.pin_ctl.get(&3)), (Some(&0), Some(&0))));
        assert_eq!(pcm::state_of(&b.status.0), state::CLOSED);
        let (regs, _, _, _) = sim.parts();
        assert_eq!(regs.read32(reg::INTCTL), Some(spec::intr::GIE));
        // Nothing transfers on a closed stream.
        assert_eq!(sim.run(id, 4096), 0);
    }
    // An invalidation that does not complete: reported, and the domain
    // (not the driver) keeps the ring alive.
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    sim.with(|i| i.unmap_fails = true);
    assert_eq!(hda.close(id), Err(AudioError::Dma));
    assert_eq!(hda.open_streams(), 0);
    assert!(b.data.handles() > 1);
    assert_eq!(sim.mapped(), 5, "the ring pages stay mapped; the BDL page is gone");
}

#[test]
fn a_dma_engine_that_ignores_stop_breaks_the_controller() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(4);
    let id = hda.open(cd(0, 1024, 4), &b).unwrap();
    hda.start(id).unwrap();
    sim.with(|i| i.run_sticks = true);
    let t0 = sim.with(|i| i.now);
    assert_eq!(hda.stop(id), Err(AudioError::Broken("stream does not stop")));
    assert!(sim.with(|i| i.now) - t0 < 200_000_000);
    assert_eq!(hda.broken(), Some("stream does not stop"));
    assert_eq!(hda.service(), 0);
    assert_eq!(hda.open(cd(1, 1024, 4), &bufs(4)), Err(AudioError::Broken("stream does not stop")));
    assert_eq!(hda.command(0, 0, 0xf0000), Err(AudioError::Broken("stream does not stop")));
    assert_eq!(hda.start(id), Err(AudioError::Broken("stream does not stop")));
    // Shutdown still puts it into reset and gives everything back.
    sim.with(|i| i.run_sticks = false);
    let _ = hda.shutdown();
    assert!(sim.in_reset());
    assert_eq!((sim.mapped(), b.data.handles()), (0, 1));
}

#[test]
fn a_redirected_bdl_is_stopped_by_the_iommu() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let (p, c) = (bufs(2), bufs(2));
    let play = hda.open(cd(0, 1024, 2), &p).unwrap();
    let cap = hda.open(cd(2, 1024, 2), &c).unwrap();
    fill(&p, 0, 2048);
    // Refused: a period larger than a page, a misaligned address, a running stream.
    let big = hda.open(cd(1, 2048, 2), &bufs(4)).unwrap();
    assert_eq!(hda.redirect(big, 0x5000_0000), Err(AudioError::BadGeometry));
    assert_eq!(hda.redirect(play, 0x5000_0040), Err(AudioError::BadGeometry));
    hda.start(big).unwrap();
    assert_eq!(hda.redirect(big, 0x5000_0000), Err(AudioError::State("not stopped")));
    hda.close(big).unwrap();
    // Playback from an address outside the domain: every read faults, nothing is played.
    hda.redirect(play, 0x5000_0000).unwrap();
    hda.start(play).unwrap();
    assert_eq!(sim.run(play, 512), 512);
    let faults = sim.with(|i| core::mem::take(&mut i.faults));
    assert!(!faults.is_empty() && faults.iter().all(|(a, w)| !*w && (0x5000_0000..0x5000_1000).contains(a)));
    assert!(sim.codec(0, |c| c.played[&2].iter().all(|v| *v == 0)));
    // Capture into the playback ring (mapped, but read-only for the device).
    let target = hda.stream(play).unwrap().data_iova;
    hda.redirect(cap, target).unwrap();
    hda.start(cap).unwrap();
    assert_eq!(sim.run(cap, 512), 512);
    let faults = sim.with(|i| core::mem::take(&mut i.faults));
    assert!(!faults.is_empty() && faults.iter().all(|(a, w)| *w && (target..target + 4096).contains(a)));
    assert_eq!(p.data.bytes(0, 8192), fill(&p, 0, 2048), "the ring the device aimed at is intact");
    assert!(c.data.bytes(0, 8192).iter().all(|v| *v == 0));
}

#[test]
fn several_streams_at_once() {
    let sim = qemu();
    let mut hda = boot(&sim);
    let (a, b, c) = (bufs(2), bufs(2), bufs(2));
    let s0 = hda.open(cd(0, 1024, 2), &a).unwrap();
    let s1 = hda.open(cd(1, 512, 4), &b).unwrap();
    let s2 = hda.open(cd(2, 256, 8), &c).unwrap();
    assert_eq!((s0, s1, s2), (4, 5, 0));
    let tags: Vec<u8> = [s0, s1, s2].iter().map(|s| hda.stream(*s).unwrap().tag).collect();
    assert_eq!(tags, [1, 2, 1]);
    let wa = fill(&a, 0, 2048);
    let mut wb = Vec::new();
    for n in 0..2048u64 {
        wb.extend_from_slice(&signal::bytes(n, Voice::User));
    }
    b.data.fill(0, &wb);
    for s in [s0, s1, s2] {
        hda.start(s).unwrap();
    }
    let (regs, _, _, _) = sim.parts();
    assert_eq!(regs.read32(reg::INTCTL), Some(spec::intr::GIE | 0b11_0001));
    assert_eq!(sim.run(s0, 4096), 4096);
    assert_eq!(sim.run(s1, 2048), 2048);
    assert_eq!(sim.run(s2, 1024), 1024);
    assert_eq!(hda.service(), 0b11_0001);
    assert_eq!((snap(&a).hw_ptr, snap(&b).hw_ptr, snap(&c).hw_ptr), (1024, 512, 256));
    assert_eq!((snap(&a).periods, snap(&b).periods, snap(&c).periods), (1, 1, 1));
    // Each codec played its own ring; the ADC wrote its own.
    assert_eq!(sim.codec(0, |c| c.played[&2].clone()), wa[..4096]);
    assert_eq!(sim.codec(1, |c| c.played[&2].clone()), wb[..2048]);
    assert_eq!(c.data.bytes(0, 1024), (0..1024).map(capture_byte).collect::<Vec<u8>>());
    // Only the stream that moved is reported.
    sim.run(s1, 2048);
    assert_eq!(hda.service(), 1 << s1);
    // Shutdown with everything running.
    let _ = hda.shutdown();
    assert!(sim.in_reset());
    assert_eq!(sim.mapped(), 0);
    for m in [&a, &b, &c] {
        assert_eq!((m.data.handles(), m.status.handles(), m.control.handles()), (1, 1, 1));
        assert_eq!(pcm::state_of(&m.status.0), state::CLOSED);
    }
    assert!(sim.with(|i| i.faults.is_empty()));
}

#[test]
fn ring_shapes_at_the_limits() {
    // 256 periods of 64 frames: a full BDL page.
    let sim = qemu();
    let mut hda = boot(&sim);
    let b = bufs(16);
    let id = hda.open(cd(0, 64, 256), &b).unwrap();
    let info = hda.stream(id).unwrap();
    assert_eq!((info.layout.period_bytes, info.layout.ring_bytes, sim.stream(id).3), (256, 65536, 255));
    let last = sim.peek(info.bdl_iova + 255 * 16, 16).unwrap();
    assert_eq!(u64::from_le_bytes(last[..8].try_into().unwrap()), info.data_iova + 255 * 256);
    hda.start(id).unwrap();
    let mut periods = 0;
    for _ in 0..600 {
        assert_eq!(sim.run(id, 256), 256);
        periods += u64::from(hda.service() != 0);
    }
    assert_eq!((periods, snap(&b).periods, snap(&b).hw_ptr), (600, 600, 600 * 64));
    hda.close(id).unwrap();
    // The largest ring: 2 MiB.
    let big = bufs(512);
    let id = hda.open(cd(0, 4096, 128), &big).unwrap();
    assert_eq!(sim.mapped(), 1 + 1 + 512);
    hda.close(id).unwrap();
    // 32-bit stereo on a codec that has it: 8-byte frames.
    let sim = Sim::new([(0, SimCodec::desktop())]);
    let mut hda = boot(&sim);
    let b = bufs(2);
    let cfg = StreamConfig { endpoint: 0, format: Format::HD48, geometry: Geometry { period_frames: 512, periods: 2 } };
    let id = hda.open(cfg, &b).unwrap();
    assert_eq!((sim.stream(id).4, hda.stream(id).unwrap().layout.frame_bytes), (0x0041, 8));
    assert_eq!(sim.codec(0, |c| c.format[&2]), 0x0041);
    b.data.fill(0, &[0x11; 8192]);
    sim.with(|i| i.bcis_stall = false);
    hda.start(id).unwrap();
    assert_eq!(sim.run(id, 4100), 4100);
    hda.service();
    // 512 whole frames and half of the next one: whole frames only.
    assert_eq!((snap(&b).hw_ptr, snap(&b).periods), (512, 1));
    assert_eq!(b.data.bytes(4092, 8), [0, 0, 0, 0, 0x11, 0x11, 0x11, 0x11]);
    // A stream reset that takes a few reads to show.
    sim.with(|i| i.srst_lag = 5);
    assert!(hda.open(cd(1, 1024, 2), &bufs(2)).is_ok());
}

#[test]
fn shutdown_leaves_the_controller_in_reset() {
    let sim = qemu();
    let hda = boot(&sim);
    assert!(!sim.in_reset());
    let (regs, dma) = hda.shutdown();
    assert!(sim.in_reset());
    assert_eq!((sim.mapped(), dma.mapped_pages()), (0, 0));
    assert_eq!(regs.read32(reg::GCTL), Some(0));
    assert!(sim.with(|i| i.faults.is_empty()));
    // And it comes up again.
    let hda = boot(&sim);
    assert_eq!(hda.endpoints(), 3);
    let _ = BTreeMap::<u8, Node>::new();
    let _ = verb4(0, 0);
}
