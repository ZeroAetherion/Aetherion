//! UAC2 host tests: the descriptor parser against descriptors written
//! from the class specification's layouts (and against thousands of
//! damaged ones), the class requests, and the stream state machine against
//! a mock device: its control requests, clocks, alternate settings and
//! isochronous endpoints, paced by its own clock.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use seraph_usb::UsbError;
use seraph_usb::spec::speed;

use super::stream::{Pacer, Packet, STALL_NS, State, Stream, Transport};
use super::*;
use crate::hda::sim::SimMem;
use crate::pcm::{self, Buffers, Format, Geometry, signal};
use crate::{AudioError, Direction};

// ---------------------------------------------------------------------
// Descriptors.

/// A configuration descriptor under construction.
struct B(Vec<u8>);

impl B {
    fn new() -> Self {
        B(alloc::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50])
    }
    fn raw(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    fn iad(self, first: u8, count: u8) -> Self {
        self.raw(&[8, 0x0b, first, count, 1, 0, 0x20, 0])
    }
    fn iface(self, n: u8, alt: u8, eps: u8, sub: u8) -> Self {
        self.raw(&[9, 4, n, alt, eps, 1, sub, 0x20, 0])
    }
    fn header(self) -> Self {
        self.raw(&[9, 0x24, 1, 0x00, 0x02, 0x01, 0, 0, 0])
    }
    fn clock_source(self, id: u8, attrs: u8, controls: u8) -> Self {
        self.raw(&[8, 0x24, 0x0a, id, attrs, controls, 0, 0])
    }
    fn clock_selector(self, id: u8, pins: &[u8], controls: u8) -> Self {
        let mut d = alloc::vec![7 + pins.len() as u8, 0x24, 0x0b, id, pins.len() as u8];
        d.extend_from_slice(pins);
        d.extend_from_slice(&[controls, 0]);
        self.raw(&d)
    }
    fn clock_multiplier(self, id: u8, source: u8) -> Self {
        self.raw(&[7, 0x24, 0x0c, id, source, 0, 0])
    }
    fn input(self, id: u8, kind: u16, clock: u8, channels: u8) -> Self {
        let k = kind.to_le_bytes();
        self.raw(&[17, 0x24, 2, id, k[0], k[1], 0, clock, channels, 3, 0, 0, 0, 0, 0, 0, 0])
    }
    fn output(self, id: u8, kind: u16, source: u8, clock: u8) -> Self {
        let k = kind.to_le_bytes();
        self.raw(&[12, 0x24, 3, id, k[0], k[1], 0, source, clock, 0, 0, 0])
    }
    fn feature(self, id: u8, source: u8, controls: &[u32]) -> Self {
        let mut d = alloc::vec![6 + 4 * controls.len() as u8, 0x24, 6, id, source];
        for c in controls {
            d.extend_from_slice(&c.to_le_bytes());
        }
        d.push(0);
        self.raw(&d)
    }
    fn general(self, link: u8, channels: u8) -> Self {
        self.raw(&[16, 0x24, 1, link, 0, 1, 1, 0, 0, 0, channels, 3, 0, 0, 0, 0])
    }
    fn format(self, subslot: u8, bits: u8) -> Self {
        self.raw(&[6, 0x24, 2, 1, subslot, bits])
    }
    fn ep(self, addr: u8, attrs: u8, size: u16, interval: u8) -> Self {
        let s = size.to_le_bytes();
        self.raw(&[7, 5, addr, attrs, s[0], s[1], interval])
    }
    fn cs_ep(self) -> Self {
        self.raw(&[8, 0x25, 1, 0, 0, 0, 0, 0])
    }
    /// Patch the configuration's and every AudioControl header's
    /// `wTotalLength`.
    fn build(mut self) -> Vec<u8> {
        let total = (self.0.len() as u16).to_le_bytes();
        self.0[2..4].copy_from_slice(&total);
        let mut at = 9;
        let mut header: Option<(usize, u16)> = None;
        let mut patches = Vec::new();
        while at + 2 <= self.0.len() {
            let (len, kind) = (usize::from(self.0[at]), self.0[at + 1]);
            if len < 2 {
                break;
            }
            if kind == 4 || kind == 0x0b {
                patches.extend(header.take());
            } else if kind == 0x24 {
                if header.is_none() && self.0.get(at + 2) == Some(&1) && len == 9 && self.0[at + 3..at + 5] == [0, 2] {
                    header = Some((at, 0));
                }
                if let Some(h) = &mut header {
                    h.1 += len as u16;
                }
            }
            at += len;
        }
        patches.extend(header);
        for (at, sum) in patches {
            self.0[at + 6..at + 8].copy_from_slice(&sum.to_le_bytes());
        }
        self.0
    }
}

const USB: u16 = code::terminal::USB_STREAMING;
/// Isochronous, asynchronous, data.
const ASYNC: u8 = 0x05;
/// Isochronous, adaptive, data.
const ADAPTIVE: u8 = 0x09;
/// Isochronous, no synchronization, feedback.
const FEEDBACK: u8 = 0x11;

/// A high-speed stereo DAC: a programmable clock, a feature unit, 16-bit
/// and 24-in-32 alternate settings, an asynchronous OUT endpoint with
/// explicit feedback.
fn dac() -> B {
    B::new()
        .iad(0, 2)
        .iface(0, 0, 0, 1)
        .header()
        .clock_source(0x29, 3, 0b0111)
        .input(1, USB, 0x29, 2)
        .feature(2, 1, &[0x0f, 0, 0])
        .output(3, code::terminal::SPEAKER, 2, 0x29)
        .iface(1, 0, 0, 2)
        .iface(1, 1, 2, 2)
        .general(1, 2)
        .format(2, 16)
        .ep(0x01, ASYNC, 104, 1)
        .cs_ep()
        .ep(0x81, FEEDBACK, 4, 4)
        .iface(1, 2, 2, 2)
        .general(1, 2)
        .format(4, 24)
        .ep(0x01, ASYNC, 208, 1)
        .cs_ep()
        .ep(0x81, FEEDBACK, 4, 4)
}

/// A full-speed headset: a fixed 48 kHz clock, adaptive stereo playback,
/// asynchronous mono capture.
fn headset() -> B {
    B::new()
        .iad(0, 3)
        .iface(0, 0, 1, 1)
        .header()
        .clock_source(0x10, 1, 0b01)
        .input(1, USB, 0x10, 2)
        .feature(2, 1, &[0x03, 0x0c, 0x0c])
        .output(3, code::terminal::HEADPHONES, 2, 0x10)
        .input(4, code::terminal::MICROPHONE, 0x10, 1)
        .feature(5, 4, &[0x0f, 0])
        .output(6, USB, 5, 0x10)
        .ep(0x83, 0x03, 6, 8)
        .iface(1, 0, 0, 2)
        .iface(1, 1, 1, 2)
        .general(1, 2)
        .format(2, 16)
        .ep(0x01, ADAPTIVE, 196, 1)
        .cs_ep()
        .iface(2, 0, 0, 2)
        .iface(2, 1, 1, 2)
        .general(6, 1)
        .format(2, 16)
        .ep(0x82, ASYNC, 98, 1)
        .cs_ep()
}

/// A DAC whose terminals are clocked through a selector: pin 1 an
/// external (S/PDIF) clock, pin 2 the internal programmable one.
fn selector_dac(selector_controls: u8) -> B {
    B::new()
        .iad(0, 2)
        .iface(0, 0, 0, 1)
        .header()
        .clock_source(10, 3, 0b0111)
        .clock_source(11, 0, 0b0101)
        .clock_selector(12, &[11, 10], selector_controls)
        .input(1, USB, 12, 2)
        .output(3, code::terminal::SPDIF, 1, 12)
        .iface(1, 0, 0, 2)
        .iface(1, 1, 1, 2)
        .general(1, 2)
        .format(3, 24)
        .ep(0x01, ADAPTIVE, 0x0800 | 512, 1)
        .cs_ep()
}

fn one(config: &[u8]) -> AudioFunction {
    let mut f = parse(config).expect("parses");
    assert_eq!(f.len(), 1);
    f.remove(0)
}

fn reason(config: &[u8]) -> &'static str {
    match parse(config) {
        Err(UsbError::BadDescriptor(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_high_speed_dac() {
    let f = one(&dac().build());
    assert_eq!((f.control, f.interfaces, f.category, f.status_endpoint), (0, 2, 1, None));
    assert_eq!(f.entities(), 4);
    let Some(Clock::Source(c)) = f.clock(0x29) else { panic!("clock") };
    assert_eq!(c.kind(), ClockKind::Programmable);
    assert_eq!((c.frequency(), c.validity(), c.sof_synced()), (Access::ReadWrite, Access::Read, false));
    let it = f.input(1).unwrap();
    assert_eq!((it.kind, it.clock, it.channels, it.channel_config), (USB, 0x29, 2, 3));
    let fu = f.feature(2).unwrap();
    assert_eq!((fu.source, fu.channels()), (1, 2));
    assert_eq!(
        (fu.mute(0), fu.volume(0), fu.mute(1), fu.volume(9)),
        (Access::ReadWrite, Access::ReadWrite, Access::None, Access::None)
    );
    assert_eq!(f.output(3).unwrap().source, 2);
    let s = f.stream(1).unwrap();
    assert_eq!((s.direction, s.alts.len(), s.skipped), (Direction::Playback, 2, 0));
    let a = &s.alts[0];
    assert_eq!((a.alt, a.terminal, a.channels, a.subslot, a.bits), (1, 1, 2, 2, 16));
    assert!(a.pcm() && !a.max_packets_only);
    assert_eq!((a.frame_bytes(), a.interval_frames()), (4, 26));
    assert_eq!((a.data.address, a.data.max_packet, a.data.transactions, a.data.interval), (0x01, 104, 1, 1));
    assert_eq!((a.data.sync(), a.data.is_in(), a.data.is_feedback()), (Sync::Asynchronous, false, false));
    let fb = a.feedback.unwrap();
    assert_eq!((fb.address, fb.max_packet, fb.interval, fb.sync()), (0x81, 4, 4, Sync::None));
    assert!(fb.is_feedback() && fb.is_in());
    assert_eq!((s.alts[1].subslot, s.alts[1].bits, s.alts[1].data.max_packet), (4, 24, 208));
    assert_eq!(f.terminal_clock(1), Some(0x29));
    assert_eq!(f.clock_sources(0x29).unwrap().len(), 1);
    assert_eq!(f.playback_paths(1), [Path { terminal: 3, kind: code::terminal::SPEAKER, features: alloc::vec![2] }]);
    assert!(f.capture_paths(3).is_empty());
    assert_eq!(code::terminal::name(code::terminal::SPEAKER), "speaker");
    assert_eq!(code::terminal::name(0x0307), "output");
}

#[test]
fn a_full_speed_headset() {
    let f = one(&headset().build());
    assert_eq!((f.interfaces, f.status_endpoint, f.streams.len()), (3, Some(0x83), 2));
    let Some(Clock::Source(c)) = f.clock(0x10) else { panic!("clock") };
    assert_eq!((c.kind(), c.frequency(), c.validity()), (ClockKind::Fixed, Access::Read, Access::None));
    let play = f.stream(1).unwrap();
    assert_eq!((play.direction, play.alts[0].data.sync()), (Direction::Playback, Sync::Adaptive));
    assert_eq!(play.alts[0].data.microframes(speed::FULL), 8);
    let cap = f.stream(2).unwrap();
    assert_eq!((cap.direction, cap.alts[0].terminal, cap.alts[0].channels), (Direction::Capture, 6, 1));
    assert!(cap.alts[0].data.is_in() && cap.alts[0].feedback.is_none());
    assert_eq!(f.playback_paths(1), [Path { terminal: 3, kind: code::terminal::HEADPHONES, features: alloc::vec![2] }]);
    assert_eq!(f.capture_paths(6), [Path { terminal: 4, kind: code::terminal::MICROPHONE, features: alloc::vec![5] }]);
    // The feature unit's per-channel volume, no master volume.
    let fu = f.feature(2).unwrap();
    assert_eq!(
        (fu.mute(0), fu.volume(0), fu.volume(1), fu.volume(2)),
        (Access::ReadWrite, Access::None, Access::ReadWrite, Access::ReadWrite)
    );
}

#[test]
fn clocks_through_a_selector() {
    let f = one(&selector_dac(0b11).build());
    let Some(Clock::Selector(x)) = f.clock(12) else { panic!("selector") };
    assert_eq!((x.sources.as_slice(), x.selector()), (&[11u8, 10][..], Access::ReadWrite));
    let ids: Vec<u8> = f.clock_sources(12).unwrap().iter().map(|c| c.id).collect();
    assert_eq!(ids, [11, 10]);
    let Some(Clock::Source(ext)) = f.clock(11) else { panic!("source") };
    assert_eq!((ext.kind(), ext.frequency(), ext.validity()), (ClockKind::External, Access::Read, Access::Read));
    // High bandwidth: two transactions of 512 bytes per microframe.
    let a = &f.stream(1).unwrap().alts[0];
    assert_eq!((a.data.transactions, a.data.interval_bytes(), a.subslot, a.interval_frames()), (2, 1024, 3, 170));
    // A multiplier on the way is followed to its source.
    let m = B::new()
        .iad(0, 1)
        .iface(0, 0, 0, 1)
        .header()
        .clock_source(1, 1, 1)
        .clock_multiplier(2, 1)
        .clock_selector(3, &[2, 1], 0)
        .input(4, USB, 3, 2)
        .build();
    let f = one(&m);
    assert_eq!(f.clock_sources(3).unwrap().len(), 1);
    assert!(matches!(f.clock(2), Some(Clock::Multiplier(m)) if m.source == 1));
}

#[test]
fn what_is_not_driven_is_skipped_and_counted() {
    let config = B::new()
        // A HID interface and a UAC1 function: not ours.
        .raw(&[9, 4, 7, 0, 0, 3, 1, 1, 0])
        .raw(&[8, 0x0b, 8, 1, 1, 0, 0x00, 0])
        .raw(&[9, 4, 8, 0, 0, 1, 1, 0x00, 0])
        .iad(0, 3)
        .iface(0, 0, 0, 1)
        .header()
        .clock_source(9, 1, 1)
        .input(1, USB, 9, 2)
        .output(2, code::terminal::LINE, 1, 9)
        // Every other unit, for the topology; and a subtype nobody knows.
        .raw(&[8, 0x24, 0x0d, 20, 1, 9, 9, 0])
        .raw(&[8, 0x24, 0x05, 21, 1, 20, 0, 0])
        .raw(&[14, 0x24, 0x04, 22, 1, 21, 2, 3, 0, 0, 0, 0, 0, 0])
        .raw(&[12, 0x24, 0x07, 23, 1, 0, 22, 0, 0, 0, 0, 0])
        .raw(&[18, 0x24, 0x08, 24, 1, 0, 1, 23, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0])
        .raw(&[17, 0x24, 0x09, 25, 1, 0, 1, 24, 2, 3, 0, 0, 0, 0, 0, 0, 0])
        .raw(&[5, 0x24, 0x7e, 1, 2])
        .iface(1, 0, 0, 2)
        // Type III (IEC 61937) and a setting without endpoints: skipped.
        .iface(1, 1, 1, 2)
        .raw(&[16, 0x24, 1, 1, 0, 3, 1, 0, 0, 0, 2, 3, 0, 0, 0, 0])
        .raw(&[6, 0x24, 2, 3, 2, 16])
        .ep(0x01, ADAPTIVE, 200, 1)
        .cs_ep()
        .iface(1, 2, 0, 2)
        .general(1, 2)
        .format(2, 16)
        // A real one, with an encoder descriptor and a SuperSpeed companion.
        .iface(1, 3, 1, 2)
        .general(1, 2)
        .format(2, 16)
        .raw(&[21, 0x24, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .ep(0x01, ADAPTIVE, 200, 1)
        .raw(&[6, 0x30, 0, 0, 96, 0])
        .cs_ep()
        // MIDI streaming.
        .iface(2, 0, 0, 3)
        .build();
    let f = one(&config);
    assert_eq!((f.midi, f.unknown, f.units.len()), (1, 1, 6));
    let kinds: Vec<u8> = f.units.iter().map(|u| u.kind).collect();
    assert_eq!(kinds, [0x0d, 0x05, 0x04, 0x07, 0x08, 0x09]);
    assert_eq!(f.units[4].sources, [23]);
    let s = f.stream(1).unwrap();
    assert_eq!((s.alts.len(), s.skipped, s.alts[0].alt), (1, 2, 3));
    assert_eq!((s.alts[0].data.bytes_per_interval, s.alts[0].data.interval_bytes()), (Some(96), 96));
    // No audio at all: an empty list.
    assert_eq!(parse(&B::new().raw(&[9, 4, 0, 0, 0, 3, 1, 1, 0]).build()), Ok(Vec::new()));
}

/// The DAC's descriptor with one thing changed.
#[derive(Clone)]
struct Dac {
    iad: Option<(u8, u8)>,
    bcd: [u8; 2],
    clock: u8,
    terminal_clock: u8,
    output_source: u8,
    feature: Vec<u8>,
    alt0_endpoints: u8,
    link: u8,
    format: Vec<u8>,
    data: (u8, u8, u16, u8),
    cs_ep: bool,
    feedback: Option<(u8, u8, u16)>,
    endpoints: u8,
    extra_ac: Vec<u8>,
    extra_alt: Vec<u8>,
    total: i16,
}

impl Default for Dac {
    fn default() -> Self {
        Dac {
            iad: Some((0, 2)),
            bcd: [0, 2],
            clock: 0x29,
            terminal_clock: 0x29,
            output_source: 2,
            feature: alloc::vec![18, 0x24, 6, 2, 1, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            alt0_endpoints: 0,
            link: 1,
            format: alloc::vec![6, 0x24, 2, 1, 2, 16],
            data: (0x01, ASYNC, 104, 1),
            cs_ep: true,
            feedback: Some((0x81, FEEDBACK, 4)),
            endpoints: 2,
            extra_ac: Vec::new(),
            extra_alt: Vec::new(),
            total: 0,
        }
    }
}

impl Dac {
    fn build(&self) -> Vec<u8> {
        let mut b = B::new();
        if let Some((first, count)) = self.iad {
            b = b.iad(first, count);
        }
        b = b
            .iface(0, 0, 0, 1)
            .raw(&[9, 0x24, 1, self.bcd[0], self.bcd[1], 1, 0, 0, 0])
            .clock_source(self.clock, 3, 0b0111)
            .input(1, USB, self.terminal_clock, 2)
            .raw(&self.feature)
            .output(3, code::terminal::SPEAKER, self.output_source, 0x29)
            .raw(&self.extra_ac)
            .iface(1, 0, self.alt0_endpoints, 2)
            .iface(1, 1, self.endpoints, 2)
            .general(self.link, 2)
            .raw(&self.format)
            .ep(self.data.0, self.data.1, self.data.2, self.data.3);
        if self.cs_ep {
            b = b.cs_ep();
        }
        if let Some((addr, attrs, size)) = self.feedback {
            b = b.ep(addr, attrs, size, 4);
        }
        let mut v = b.raw(&self.extra_alt).build();
        if self.total != 0 {
            // The AudioControl header's wTotalLength, off by `total`.
            let at = v.windows(3).position(|w| w == [9, 0x24, 1]).unwrap() + 6;
            let t = (i32::from(u16::from_le_bytes([v[at], v[at + 1]])) + i32::from(self.total)) as u16;
            v[at..at + 2].copy_from_slice(&t.to_le_bytes());
        }
        v
    }
}

#[test]
fn refusals() {
    let d = Dac::default;
    assert_eq!(one(&d().build()).streams[0].alts.len(), 1);
    let cases: Vec<(Dac, &str)> = alloc::vec![
        (Dac { iad: None, ..d() }, "UAC2 interface without an interface association"),
        (Dac { iad: Some((0, 0)), ..d() }, "interface association range"),
        (Dac { iad: Some((0, 3)), ..d() }, "association names a missing interface"),
        (Dac { iad: Some((1, 1)), ..d() }, "AudioControl interface has alternate settings"),
        (Dac { iad: Some((5, 1)), ..d() }, "association names no interface"),
        (Dac { bcd: [0, 1], ..d() }, "bcdADC is not 2.00"),
        (Dac { total: 1, ..d() }, "AudioControl wTotalLength"),
        (Dac { total: -8, ..d() }, "AudioControl wTotalLength"),
        (Dac { clock: 0, terminal_clock: 0, ..d() }, "entity ID 0"),
        (Dac { clock: 1, ..d() }, "duplicate entity ID"),
        (Dac { terminal_clock: 0x30, ..d() }, "clock reference names no clock entity"),
        (Dac { terminal_clock: 2, ..d() }, "clock reference names no clock entity"),
        (Dac { output_source: 9, ..d() }, "source names no unit or input terminal"),
        (Dac { output_source: 3, ..d() }, "source names no unit or input terminal"),
        (Dac { output_source: 0x29, ..d() }, "source names no unit or input terminal"),
        (Dac { feature: alloc::vec![6, 0x24, 6, 2, 1, 0], ..d() }, "feature unit length"),
        (Dac { feature: alloc::vec![12, 0x24, 6, 2, 1, 0, 0, 0, 0, 0, 0, 0], ..d() }, "feature unit length"),
        (Dac { feature: alloc::vec![3, 0x24, 6], ..d() }, "class-specific descriptor length"),
        (Dac { extra_ac: alloc::vec![9, 0x24, 1, 0, 2, 1, 9, 0, 0], ..d() }, "second AudioControl header"),
        (Dac { extra_ac: alloc::vec![9, 0x24, 0x0a, 50, 3, 7, 0, 0, 0], ..d() }, "clock source length"),
        (Dac { extra_ac: alloc::vec![8, 0x24, 0x0b, 50, 2, 0x29, 0, 0], ..d() }, "clock selector length"),
        (Dac { extra_ac: alloc::vec![7, 0x24, 0x0b, 50, 0, 0, 0], ..d() }, "input pin count"),
        (Dac { extra_ac: alloc::vec![8, 0x24, 0x0b, 50, 1, 0x77, 0, 0], ..d() }, "clock selector pin names no clock"),
        (Dac { extra_ac: alloc::vec![7, 0x24, 0x0c, 50, 1, 0, 0], ..d() }, "clock multiplier names no clock"),
        (
            Dac { extra_ac: alloc::vec![16, 0x24, 2, 50, 1, 1, 0, 0x29, 2, 3, 0, 0, 0, 0, 0, 0], ..d() },
            "input terminal length"
        ),
        (Dac { extra_ac: alloc::vec![13, 0x24, 3, 50, 1, 3, 0, 1, 0x29, 0, 0, 0, 0], ..d() }, "output terminal length"),
        (Dac { extra_ac: alloc::vec![9, 0x24, 0x0d, 50, 1, 0x29, 0x29, 0, 0], ..d() }, "sample rate converter length"),
        (Dac { extra_ac: alloc::vec![8, 0x24, 0x05, 50, 2, 1, 0, 0], ..d() }, "mixer / selector unit length"),
        (Dac { extra_ac: alloc::vec![7, 5, 0x83, 2, 8, 0, 1], ..d() }, "AudioControl endpoint"),
        (Dac { extra_ac: alloc::vec![7, 5, 0x03, 3, 8, 0, 1], ..d() }, "AudioControl endpoint"),
        (Dac { extra_ac: alloc::vec![7, 5, 0x83, 3, 8, 0, 1], ..d() }, "AudioControl endpoint count"),
        (Dac { alt0_endpoints: 1, ..d() }, "alternate setting 0 has endpoints"),
        (Dac { link: 3, ..d() }, "bTerminalLink names no USB streaming terminal of that direction"),
        (Dac { link: 0x29, ..d() }, "bTerminalLink names no USB streaming terminal of that direction"),
        (Dac { format: Vec::new(), ..d() }, "streaming setting without general / format"),
        (Dac { format: alloc::vec![6, 0x24, 2, 3, 2, 16], ..d() }, "format type disagrees with the general descriptor"),
        (Dac { format: alloc::vec![7, 0x24, 2, 1, 2, 16, 0], ..d() }, "Format Type I length"),
        (Dac { format: alloc::vec![6, 0x24, 2, 1, 0, 16], ..d() }, "Format Type I channels / subslot / resolution"),
        (Dac { format: alloc::vec![6, 0x24, 2, 1, 5, 32], ..d() }, "Format Type I channels / subslot / resolution"),
        (Dac { format: alloc::vec![6, 0x24, 2, 1, 2, 17], ..d() }, "Format Type I channels / subslot / resolution"),
        (Dac { format: alloc::vec![6, 0x24, 2, 1, 2, 0], ..d() }, "Format Type I channels / subslot / resolution"),
        (Dac { format: alloc::vec![6, 0x24, 2, 1, 2, 16, 6, 0x24, 2, 1, 2, 16], ..d() }, "format type descriptor"),
        (
            Dac { extra_alt: alloc::vec![16, 0x24, 1, 1, 0, 1, 1, 0, 0, 0, 2, 3, 0, 0, 0, 0], ..d() },
            "AS general descriptor"
        ),
        (Dac { data: (0x01, 0x02, 104, 1), ..d() }, "streaming endpoint is not isochronous"),
        (Dac { data: (0x01, 0x01, 104, 1), ..d() }, "data endpoint without a synchronization type"),
        (Dac { data: (0x01, 0x35, 104, 1), ..d() }, "endpoint usage type"),
        (Dac { data: (0x00, ASYNC, 104, 1), ..d() }, "endpoint address"),
        (Dac { data: (0x41, ASYNC, 104, 1), ..d() }, "endpoint address"),
        (Dac { data: (0x01, ASYNC, 0, 1), ..d() }, "wMaxPacketSize"),
        (Dac { data: (0x01, ASYNC, 1025, 1), ..d() }, "wMaxPacketSize"),
        (Dac { data: (0x01, ASYNC, 0x1800 | 104, 1), ..d() }, "wMaxPacketSize"),
        (Dac { data: (0x01, ASYNC, 104, 0), ..d() }, "isochronous bInterval"),
        (Dac { data: (0x01, ASYNC, 104, 17), ..d() }, "isochronous bInterval"),
        (Dac { data: (0x01, ASYNC, 3, 1), ..d() }, "data endpoint smaller than one frame"),
        (Dac { cs_ep: false, ..d() }, "data endpoint without its class-specific descriptor"),
        (Dac { feedback: Some((0x01, FEEDBACK, 4)), ..d() }, "feedback endpoint"),
        (Dac { feedback: Some((0x81, FEEDBACK, 2)), ..d() }, "feedback endpoint"),
        (Dac { feedback: Some((0x02, ASYNC, 104)), ..d() }, "two data endpoints"),
        (Dac { extra_alt: alloc::vec![7, 5, 0x82, FEEDBACK, 4, 0, 4], endpoints: 3, ..d() }, "two feedback endpoints"),
        (Dac { endpoints: 1, ..d() }, "bNumEndpoints disagrees with the endpoints"),
        (Dac { feedback: None, endpoints: 1, extra_alt: alloc::vec![6, 0x30, 0, 0, 96], ..d() }, "descriptor length"),
        (Dac { extra_alt: alloc::vec![5, 0x30, 0, 0, 96], ..d() }, "SuperSpeed companion length"),
        (
            Dac { extra_alt: alloc::vec![8, 0x25, 1, 0, 0, 0, 0, 0, 8, 0x25, 1, 0, 0, 0, 0, 0], ..d() },
            "class-specific endpoint descriptor"
        ),
        (Dac { extra_alt: alloc::vec![9, 4, 1, 1, 0, 1, 2, 0x20, 0], ..d() }, "duplicate alternate setting"),
        (
            Dac { extra_alt: alloc::vec![9, 4, 1, 2, 0, 1, 2, 0x00, 0], ..d() },
            "alternate setting changes the interface class"
        ),
        (
            Dac { extra_alt: alloc::vec![9, 4, 0, 1, 0, 1, 1, 0x20, 0], ..d() },
            "AudioControl interface has alternate settings"
        ),
        (Dac { extra_alt: alloc::vec![10, 4, 1, 2, 0, 1, 2, 0x20, 0, 0], ..d() }, "interface descriptor length"),
        (Dac { extra_alt: alloc::vec![9, 0x0b, 4, 1, 1, 0, 0x20, 0, 0], ..d() }, "interface association length"),
        (Dac { extra_alt: alloc::vec![8, 0x0b, 1, 1, 1, 0, 0x20, 0], ..d() }, "interface in two associations"),
        (Dac { extra_alt: alloc::vec![0, 0], ..d() }, "descriptor length"),
        (Dac { extra_alt: alloc::vec![1], ..d() }, "descriptor length"),
    ];
    for (i, (case, why)) in cases.iter().enumerate() {
        assert_eq!(reason(&case.build()), *why, "case {i}");
    }
}

#[test]
fn refusals_of_whole_functions() {
    // Both directions in one interface.
    let both = dac().iface(1, 3, 1, 2).general(1, 2).format(2, 16).ep(0x82, ASYNC, 100, 1).cs_ep().build();
    assert_eq!(reason(&both), "bTerminalLink names no USB streaming terminal of that direction");
    let both = headset().iface(2, 2, 1, 2).general(1, 2).format(2, 16).ep(0x02, ADAPTIVE, 100, 1).cs_ep().build();
    assert_eq!(reason(&both), "alternate settings of both directions");
    // No zero-bandwidth setting.
    let none = B::new().iad(0, 2).iface(0, 0, 0, 1).header().clock_source(9, 1, 1).input(1, USB, 9, 2);
    let none = none.iface(1, 1, 1, 2).general(1, 2).format(2, 16).ep(1, ADAPTIVE, 100, 1).cs_ep().build();
    assert_eq!(reason(&none), "no zero-bandwidth alternate setting");
    // A second AudioControl interface, a foreign interface, no header.
    let head = || B::new().iad(0, 2).iface(0, 0, 0, 1).header().clock_source(9, 1, 1);
    assert_eq!(reason(&head().iface(1, 0, 0, 1).build()), "second AudioControl interface");
    assert_eq!(
        reason(&head().raw(&[9, 4, 1, 0, 0, 3, 0, 0x20, 0]).build()),
        "non-audio interface in an audio function"
    );
    assert_eq!(reason(&B::new().iad(0, 1).iface(0, 0, 0, 1).build()), "no AudioControl header");
    assert_eq!(reason(&B::new().iad(0, 1).iface(0, 0, 0, 2).build()), "first interface is not AudioControl 2.0");
    assert_eq!(reason(&B::new().iad(0, 1).iface(0, 0, 0, 1).clock_source(9, 1, 1).build()), "AudioControl header");
    // Clock loops: a selector feeding itself, two feeding each other.
    let own = head().clock_selector(12, &[12], 0).input(1, USB, 12, 2).iface(1, 0, 0, 2).build();
    assert_eq!(reason(&own), "clock path too deep or looping");
    let pair = head().clock_selector(12, &[13, 9], 0).clock_selector(13, &[9, 12], 0).input(1, USB, 12, 2);
    assert_eq!(reason(&pair.iface(1, 0, 0, 2).build()), "clock path too deep or looping");
    // Limits.
    let mut many = head();
    for id in 0..MAX_ENTITIES as u8 {
        many = many.clock_source(100 + id, 1, 1);
    }
    assert_eq!(reason(&many.iface(1, 0, 0, 2).build()), "too many entities");
    let mut alts = dac();
    for alt in 3..=MAX_ALTS as u8 + 1 {
        alts = alts.iface(1, alt, 1, 2).general(1, 2).format(2, 16).ep(1, ADAPTIVE, 100, 1).cs_ep();
    }
    assert_eq!(reason(&alts.build()), "too many alternate settings");
    let mut functions = B::new();
    for n in 0..=MAX_FUNCTIONS as u8 {
        functions = functions.iad(n, 1).iface(n, 0, 0, 1).header().clock_source(9, 1, 1);
    }
    assert_eq!(reason(&functions.build()), "too many audio functions");
    // Not a configuration at all.
    assert_eq!(reason(&[]), "not a configuration descriptor");
    assert_eq!(reason(&[9, 4, 9, 0, 0, 0, 0, 0, 0]), "not a configuration descriptor");
    assert_eq!(reason(&[9, 2, 8, 0, 0, 0, 0, 0, 0]), "configuration wTotalLength");
    assert_eq!(reason(&[9, 2, 10, 0, 0, 0, 0, 0, 0]), "configuration wTotalLength");
}

#[test]
fn signal_graphs_that_loop_or_run_deep_end() {
    // A feature unit and a mixer feeding each other, beside the real path.
    let ring = B::new()
        .iad(0, 1)
        .iface(0, 0, 0, 1)
        .header()
        .clock_source(9, 1, 1)
        .input(1, USB, 9, 2)
        .feature(2, 7, &[3, 0, 0])
        .raw(&[15, 0x24, 0x04, 7, 2, 2, 1, 2, 3, 0, 0, 0, 0, 0, 0])
        .output(3, code::terminal::SPEAKER, 2, 9)
        .build();
    let f = one(&ring);
    assert_eq!(f.playback_paths(1), [Path { terminal: 3, kind: code::terminal::SPEAKER, features: alloc::vec![2] }]);
    assert!(f.playback_paths(99).is_empty() && f.capture_paths(99).is_empty());
    // Twenty feature units in a row: further than a path is followed.
    let mut deep = B::new().iad(0, 1).iface(0, 0, 0, 1).header().clock_source(99, 1, 1).input(1, USB, 99, 2);
    for id in 2..22 {
        deep = deep.feature(id, id - 1, &[3]);
    }
    let f = one(&deep.output(40, code::terminal::SPEAKER, 21, 99).build());
    assert!(f.playback_paths(1).is_empty());
    // Eight are followed.
    let mut near = B::new().iad(0, 1).iface(0, 0, 0, 1).header().clock_source(99, 1, 1).input(1, USB, 99, 2);
    for id in 2..10 {
        near = near.feature(id, id - 1, &[3]);
    }
    let f = one(&near.output(40, code::terminal::SPEAKER, 9, 99).build());
    assert_eq!(f.playback_paths(1)[0].features, [2, 3, 4, 5, 6, 7, 8, 9]);
}

/// What every accepted function guarantees.
fn invariants(f: &AudioFunction) {
    assert!(f.entities() <= MAX_ENTITIES && f.streams.len() <= MAX_STREAMS);
    for t in f.inputs.iter().map(|t| t.clock).chain(f.outputs.iter().map(|t| t.clock)) {
        assert!(!f.clock_sources(t).unwrap().is_empty());
    }
    for s in &f.streams {
        assert!(s.alts.len() <= MAX_ALTS);
        for a in &s.alts {
            assert!(a.alt != 0 && a.channels != 0 && (1..=4).contains(&a.subslot) && a.bits <= a.subslot * 8);
            assert!(a.interval_frames() >= 1 && (1..=16).contains(&a.data.interval));
            assert!((1..=3).contains(&a.data.transactions) && a.data.max_packet <= 1024);
            assert_eq!(a.data.is_in(), s.direction == Direction::Capture);
            let kind = match s.direction {
                Direction::Playback => f.input(a.terminal).map(|t| t.kind),
                Direction::Capture => f.output(a.terminal).map(|t| t.kind),
            };
            assert_eq!(kind, Some(USB));
            assert!(f.terminal_clock(a.terminal).is_some());
            let _ = (f.playback_paths(a.terminal), f.capture_paths(a.terminal));
        }
    }
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn every_truncation_is_refused_or_clean() {
    for config in [dac().build(), headset().build(), selector_dac(3).build()] {
        for len in 0..config.len() {
            // Cut short with the old wTotalLength: always refused.
            assert!(parse(&config[..len]).is_err(), "prefix {len}");
            // Cut short with a matching wTotalLength: refused, or a
            // function that holds together.
            if len >= 9 {
                let mut cut = config[..len].to_vec();
                cut[2..4].copy_from_slice(&(len as u16).to_le_bytes());
                if let Ok(fs) = parse(&cut) {
                    fs.iter().for_each(invariants);
                }
            }
        }
    }
}

#[test]
fn damaged_descriptors_never_panic() {
    let seeds = [dac().build(), headset().build(), selector_dac(3).build()];
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let (mut accepted, mut refused) = (0u32, 0u32);
    for round in 0..30_000 {
        let mut v = seeds[round % seeds.len()].clone();
        match xorshift(&mut rng) % 4 {
            // Overwrite a few bytes.
            0 | 1 => {
                for _ in 0..1 + xorshift(&mut rng) % 4 {
                    let at = (xorshift(&mut rng) % v.len() as u64) as usize;
                    v[at] = xorshift(&mut rng) as u8;
                }
            }
            // Flip one bit.
            2 => {
                let at = (xorshift(&mut rng) % v.len() as u64) as usize;
                v[at] ^= 1 << (xorshift(&mut rng) % 8);
            }
            // Splice a piece of the descriptor over another.
            _ => {
                let (a, b) =
                    ((xorshift(&mut rng) % v.len() as u64) as usize, (xorshift(&mut rng) % v.len() as u64) as usize);
                let n = (xorshift(&mut rng) % 24) as usize;
                let piece: Vec<u8> = v[a..(a + n).min(v.len())].to_vec();
                let end = (b + piece.len()).min(v.len());
                v[b..end].copy_from_slice(&piece[..end - b]);
            }
        }
        match parse(&v) {
            Ok(fs) => {
                accepted += 1;
                assert!(fs.len() <= MAX_FUNCTIONS);
                fs.iter().for_each(invariants);
            }
            Err(UsbError::BadDescriptor(_)) => refused += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    // Most damage is caught; what is accepted still holds together.
    assert!(refused > 15_000 && accepted > 500, "{accepted} accepted, {refused} refused");
    // Pure noise behind a valid configuration header.
    for _ in 0..5_000 {
        let len = 9 + (xorshift(&mut rng) % 200) as usize;
        let mut v: Vec<u8> = (0..len).map(|_| xorshift(&mut rng) as u8).collect();
        v[..2].copy_from_slice(&[9, 2]);
        v[2..4].copy_from_slice(&(len as u16).to_le_bytes());
        if let Ok(fs) = parse(&v) {
            fs.iter().for_each(invariants);
        }
    }
}

#[test]
fn class_requests_on_the_wire() {
    let bytes = |setup: u64| setup.to_le_bytes();
    // GET CUR sampling frequency of clock 0x29 on interface 0, 4 bytes.
    assert_eq!(
        bytes(request::get_cur(0, 0x29, request::CS_SAM_FREQ, 0, 4)),
        [0xa1, 0x01, 0x00, 0x01, 0x00, 0x29, 4, 0]
    );
    assert_eq!(
        bytes(request::set_cur(0, 0x29, request::CS_SAM_FREQ, 0, 4)),
        [0x21, 0x01, 0x00, 0x01, 0x00, 0x29, 4, 0]
    );
    assert_eq!(
        bytes(request::get_range(2, 0x29, request::CS_SAM_FREQ, 0, 386)),
        [0xa1, 0x02, 0x00, 0x01, 0x02, 0x29, 0x82, 0x01]
    );
    assert_eq!(
        bytes(request::get_cur(0, 0x29, request::CS_CLOCK_VALID, 0, 1)),
        [0xa1, 0x01, 0x00, 0x02, 0x00, 0x29, 1, 0]
    );
    assert_eq!(
        bytes(request::set_cur(0, 12, request::CX_CLOCK_SELECTOR, 0, 1)),
        [0x21, 0x01, 0x00, 0x01, 0x00, 12, 1, 0]
    );
    // Volume of channel 2 of feature unit 5 on interface 3.
    assert_eq!(bytes(request::set_cur(3, 5, request::FU_VOLUME, 2, 2)), [0x21, 0x01, 0x02, 0x02, 0x03, 0x05, 2, 0]);
    assert_eq!(bytes(request::get_cur(3, 5, request::FU_MUTE, 0, 1)), [0xa1, 0x01, 0x00, 0x01, 0x03, 0x05, 1, 0]);
    assert_eq!(bytes(request::set_interface(1, 2)), [0x01, 0x0b, 2, 0, 1, 0, 0, 0]);
}

#[test]
fn range_answers() {
    let mut b = alloc::vec![3, 0];
    for (min, max, res) in [(44_100u32, 44_100u32, 0u32), (48_000, 48_000, 0), (88_200, 192_000, 100)] {
        b.extend_from_slice(&min.to_le_bytes());
        b.extend_from_slice(&max.to_le_bytes());
        b.extend_from_slice(&res.to_le_bytes());
    }
    let r = rate_ranges(&b).unwrap();
    assert_eq!(r.len(), 3);
    assert!(r[0].contains(44_100) && !r[0].contains(44_101) && r[2].contains(96_000) && !r[2].contains(96_050));
    assert!(!r.iter().any(|r| r.contains(32_000)));
    // A short answer gives the whole subranges that arrived; a count
    // beyond the data is cut; an inverted subrange is refused.
    assert_eq!(rate_ranges(&b[..2 + 12 + 5]).unwrap().len(), 1);
    assert_eq!(rate_ranges(&[0xff, 0xff]).unwrap().len(), 0);
    assert!(rate_ranges(&[1]).is_err());
    let mut inverted = b.clone();
    inverted[2..6].copy_from_slice(&50_000u32.to_le_bytes());
    assert!(rate_ranges(&inverted).is_err());
    let many: Vec<u8> = [200u8, 0].into_iter().chain((0..200 * 12).map(|_| 0)).collect();
    assert_eq!(rate_ranges(&many).unwrap().len(), request::MAX_RANGES);
    // Volume: -60 dB .. 0 dB in 1 dB steps (1/256 dB units).
    let v = volume_ranges(&[1, 0, 0x00, 0xc4, 0x00, 0x00, 0x00, 0x01]).unwrap();
    assert_eq!(v, [VolumeRange { min: -15_360, max: 0, res: 256 }]);
    assert!(volume_ranges(&[1, 0, 1, 0, 0, 0, 0, 0]).is_err());
    assert!(volume_ranges(&[]).is_err());
}

#[test]
fn endpoints_in_xhci_terms() {
    let f = one(&dac().build());
    let a = &f.streams[0].alts[0];
    assert_eq!((a.data.xhci_type(), a.data.dci(), a.data.xhci_interval(speed::HIGH)), (1, 2, 0));
    let fb = a.feedback.unwrap();
    assert_eq!((fb.xhci_type(), fb.dci(), fb.xhci_interval(speed::HIGH), fb.microframes(speed::HIGH)), (5, 3, 3, 8));
    let h = one(&headset().build());
    let cap = h.streams[1].alts[0].data;
    assert_eq!(
        (cap.xhci_type(), cap.dci(), cap.xhci_interval(speed::FULL), cap.microframes(speed::FULL)),
        (5, 5, 3, 8)
    );
    // The endpoint context seraph-usb builds from them is periodic.
    let ctx =
        seraph_usb::spec::ctx::endpoint(cap.xhci_type(), cap.max_packet, 0, cap.xhci_interval(speed::FULL), 0x1000, 98);
    assert_eq!((ctx[0] >> 16) & 0xff, 3);
    assert_eq!(((ctx[1] >> 3) & 7, ctx[1] >> 16, ctx[4] >> 16), (5, 98, 98));
}

// ---------------------------------------------------------------------
// The pacer.

#[test]
fn pacer_sizes_packets_exactly() {
    // 48 kHz every 125 us: always 6 frames.
    let mut p = Pacer::new(48_000, 1, 26, false).unwrap();
    assert!((0..100).all(|_| p.next_frames() == 6));
    // 44.1 kHz every 125 us: 5 or 6, exactly 44100 a second.
    let mut p = Pacer::new(44_100, 1, 26, false).unwrap();
    let sizes: Vec<u32> = (0..8000).map(|_| p.next_frames()).collect();
    assert!(sizes.iter().all(|&n| n == 5 || n == 6));
    assert_eq!(sizes.iter().sum::<u32>(), 44_100);
    // Full speed, 1 ms: nine packets of 44, then 45.
    let mut p = Pacer::new(44_100, 8, 49, true).unwrap();
    let sizes: Vec<u32> = (0..1000).map(|_| p.next_frames()).collect();
    assert_eq!(&sizes[..10], [44, 44, 44, 44, 44, 44, 44, 44, 44, 45]);
    assert_eq!(sizes.iter().sum::<u32>(), 44_100);
    // What does not fit is refused: 48 frames a millisecond need 48.
    assert!(Pacer::new(48_000, 8, 47, true).is_none());
    assert!(Pacer::new(48_000, 8, 48, true).is_some());
    assert!(Pacer::new(44_100, 8, 44, true).is_none());
    assert!(Pacer::new(0, 8, 48, true).is_none());
}

#[test]
fn pacer_feedback() {
    // High speed: 16.16 frames per microframe. 48.048 kHz = 6.006.
    let mut p = Pacer::new(48_000, 1, 26, false).unwrap();
    let v = (48_048u64 * 65_536 / 8000) as u32;
    assert!(p.feedback(&v.to_le_bytes()));
    assert_eq!(p.rate(), v);
    assert_eq!((0..8000).map(|_| p.next_frames()).sum::<u32>(), 48_047);
    // Zero, short, and far-off values are refused; the rate stays.
    assert!(!p.feedback(&[0, 0, 0, 0]) && !p.feedback(&[1, 2]) && !p.feedback(&(v * 2).to_le_bytes()));
    assert_eq!(p.rate(), v);
    // Full speed: 10.14 frames per frame in 3 bytes. 47.9 kHz.
    let mut p = Pacer::new(48_000, 8, 49, true).unwrap();
    let v = 47_900u32 * 16_384 / 1000;
    assert!(p.feedback(&v.to_le_bytes()[..3]));
    assert_eq!((0..1000).map(|_| p.next_frames()).sum::<u32>(), 47_899);
    // A high-speed device that reports frames per millisecond (a common
    // deviation): the first value fixes the unit, 1/8 of what it says.
    let mut p = Pacer::new(48_000, 1, 26, false).unwrap();
    let per_ms = 48u32 << 16;
    assert!(p.feedback(&per_ms.to_le_bytes()));
    assert_eq!(p.rate(), p.nominal());
    // After that the unit is fixed: the specification's value is now off.
    assert!(!p.feedback(&(6u32 << 16).to_le_bytes()));
    p.reset(48_000);
    assert!(p.feedback(&(6u32 << 16).to_le_bytes()));
    // An endpoint serviced every 4 microframes at 16.16 per microframe.
    let mut p = Pacer::new(96_000, 4, 60, false).unwrap();
    assert!(p.feedback(&(12u32 << 16).to_le_bytes()));
    assert_eq!(p.next_frames(), 48);
}

// ---------------------------------------------------------------------
// The mock device.

struct MockClock {
    rate: u32,
    ranges: Vec<(u32, u32, u32)>,
    valid: bool,
    /// Accepts SET CUR but keeps its rate.
    sticky: bool,
}

#[derive(Default)]
struct MockEp {
    out: VecDeque<Vec<u8>>,
    requests: VecDeque<usize>,
    done: VecDeque<(Vec<u8>, Packet)>,
}

/// A UAC2 device behind the [`Transport`] trait.
struct Mock {
    speed: u8,
    clocks: BTreeMap<u8, MockClock>,
    selectors: BTreeMap<u8, (u8, bool)>,
    alts: BTreeMap<u8, u8>,
    eps: BTreeMap<u8, MockEp>,
    /// Bytes per captured frame, and the device's own rate.
    capture_frame: usize,
    device_rate: u32,
    acc: u64,
    captured: u64,
    played: Vec<u8>,
    packets: Vec<usize>,
    setups: Vec<u64>,
    /// Knobs.
    queue: usize,
    stalled: bool,
    refuse_alt: Option<u8>,
    refuse_open: Option<u8>,
    fail_submit: bool,
    fail_reap: bool,
    error_every: u64,
    ragged: bool,
    feedback: Option<Vec<u8>>,
    ticks: u64,
}

impl Mock {
    fn new(speed: u8) -> Self {
        Mock {
            speed,
            clocks: BTreeMap::new(),
            selectors: BTreeMap::new(),
            alts: BTreeMap::new(),
            eps: BTreeMap::new(),
            capture_frame: 2,
            device_rate: 48_000,
            acc: 0,
            captured: 0,
            played: Vec::new(),
            packets: Vec::new(),
            setups: Vec::new(),
            queue: 64,
            stalled: false,
            refuse_alt: None,
            refuse_open: None,
            fail_submit: false,
            fail_reap: false,
            error_every: 0,
            ragged: false,
            feedback: None,
            ticks: 0,
        }
    }

    fn clock(mut self, id: u8, rate: u32, ranges: &[(u32, u32, u32)]) -> Self {
        self.clocks.insert(id, MockClock { rate, ranges: ranges.to_vec(), valid: true, sticky: false });
        self
    }

    /// The DAC of [`dac`]: one programmable clock, 44.1 to 96 kHz.
    fn dac() -> Self {
        Mock::new(speed::HIGH).clock(0x29, 44_100, &[(44_100, 44_100, 0), (48_000, 96_000, 48_000)])
    }

    /// The headset of [`headset`]: a fixed 48 kHz clock.
    fn headset() -> Self {
        Mock::new(speed::FULL).clock(0x10, 48_000, &[(48_000, 48_000, 0)])
    }

    /// The byte the device captures for byte `i` of frame `k`.
    fn capture_byte(k: u64, i: usize) -> u8 {
        (k.wrapping_mul(31) + i as u64 * 7 + 1) as u8
    }

    /// One service interval of every open endpoint (`microframes` long).
    fn tick(&mut self, microframes: u32) {
        self.ticks += 1;
        if self.stalled {
            return;
        }
        let ok = self.error_every == 0 || !self.ticks.is_multiple_of(self.error_every);
        // The device's own clock decides how many frames this interval is.
        self.acc += u64::from(self.device_rate) * u64::from(microframes);
        let frames = self.acc / 8000;
        self.acc %= 8000;
        let per_unit = if self.speed == speed::FULL {
            (u64::from(self.device_rate) * 16_384 / 1000).to_le_bytes()[..3].to_vec()
        } else {
            (u64::from(self.device_rate) * 65_536 / 8000).to_le_bytes()[..4].to_vec()
        };
        for (&addr, ep) in &mut self.eps {
            if addr & 0x80 == 0 {
                if let Some(p) = ep.out.pop_front() {
                    if ok {
                        self.played.extend_from_slice(&p);
                    }
                    self.packets.push(p.len());
                    ep.done.push_back((Vec::new(), Packet { len: p.len(), ok }));
                }
                continue;
            }
            let Some(len) = ep.requests.pop_front() else { continue };
            // The feedback endpoint asks for 3 or 4 bytes; data for more.
            let data = if len <= 4 {
                self.feedback.clone().unwrap_or_else(|| per_unit.clone())
            } else {
                let mut d = Vec::new();
                for _ in 0..frames {
                    d.extend((0..self.capture_frame).map(|i| Self::capture_byte(self.captured, i)));
                    self.captured += 1;
                }
                if self.ragged {
                    d.push(0xee);
                }
                d
            };
            let n = data.len().min(len);
            ep.done.push_back((data[..n].to_vec(), Packet { len: n, ok }));
        }
    }

    fn requests(&self) -> Vec<(u8, u8, u16, u16)> {
        self.setups.iter().map(|&s| (s as u8, (s >> 8) as u8, (s >> 16) as u16, (s >> 32) as u16)).collect()
    }
}

const STALL: UsbError = UsbError::Transfer(6);

impl Transport for Mock {
    fn speed(&self) -> u8 {
        self.speed
    }

    fn control_in(&mut self, setup: u64, buf: &mut [u8]) -> Result<usize, UsbError> {
        self.setups.push(setup);
        let (kind, req, value, index) = (setup as u8, (setup >> 8) as u8, (setup >> 16) as u16, (setup >> 32) as u16);
        let (selector, id) = ((value >> 8) as u8, (index >> 8) as u8);
        let mut answer = Vec::new();
        if kind != request::GET {
            return Err(STALL);
        }
        if let Some(c) = self.clocks.get(&id) {
            match (req, selector) {
                (request::CUR, request::CS_SAM_FREQ) => answer.extend_from_slice(&c.rate.to_le_bytes()),
                (request::CUR, request::CS_CLOCK_VALID) => answer.push(u8::from(c.valid)),
                (request::RANGE, request::CS_SAM_FREQ) => {
                    answer.extend_from_slice(&(c.ranges.len() as u16).to_le_bytes());
                    for (min, max, res) in &c.ranges {
                        for v in [min, max, res] {
                            answer.extend_from_slice(&v.to_le_bytes());
                        }
                    }
                }
                _ => return Err(STALL),
            }
        } else if let Some(&(pin, _)) = self.selectors.get(&id) {
            answer.push(pin);
        } else {
            return Err(STALL);
        }
        let n = answer.len().min(buf.len());
        buf[..n].copy_from_slice(&answer[..n]);
        Ok(n)
    }

    fn control_out(&mut self, setup: u64, data: &[u8]) -> Result<(), UsbError> {
        self.setups.push(setup);
        let (kind, req, value, index) = (setup as u8, (setup >> 8) as u8, (setup >> 16) as u16, (setup >> 32) as u16);
        if kind == 0x01 && req == 11 {
            if self.refuse_alt == Some(value as u8) {
                return Err(STALL);
            }
            self.alts.insert(index as u8, value as u8);
            return Ok(());
        }
        let id = (index >> 8) as u8;
        if kind != request::SET || req != request::CUR {
            return Err(STALL);
        }
        if let Some(c) = self.clocks.get_mut(&id) {
            let rate = u32::from_le_bytes(data.try_into().map_err(|_| STALL)?);
            if !c.ranges.iter().any(|&(min, max, res)| RateRange { min, max, res }.contains(rate)) {
                return Err(STALL);
            }
            if !c.sticky {
                c.rate = rate;
            }
            return Ok(());
        }
        match self.selectors.get_mut(&id) {
            Some((pin, true)) => {
                *pin = data[0];
                Ok(())
            }
            _ => Err(STALL),
        }
    }

    fn open(&mut self, ep: &IsoEndpoint) -> Result<(), UsbError> {
        if self.refuse_open == Some(ep.address) {
            return Err(UsbError::Command(17));
        }
        assert!(self.eps.insert(ep.address, MockEp::default()).is_none(), "endpoint opened twice");
        Ok(())
    }

    fn close(&mut self, address: u8) {
        self.eps.remove(&address);
    }

    fn submit_out(&mut self, address: u8, packet: &[u8]) -> Result<bool, UsbError> {
        if self.fail_submit {
            return Err(UsbError::HostError);
        }
        let ep = self.eps.get_mut(&address).ok_or(UsbError::NoDevice)?;
        if ep.out.len() >= self.queue {
            return Ok(false);
        }
        ep.out.push_back(packet.to_vec());
        Ok(true)
    }

    fn submit_in(&mut self, address: u8, len: usize) -> Result<bool, UsbError> {
        if self.fail_submit {
            return Err(UsbError::HostError);
        }
        let ep = self.eps.get_mut(&address).ok_or(UsbError::NoDevice)?;
        if ep.requests.len() >= self.queue {
            return Ok(false);
        }
        ep.requests.push_back(len);
        Ok(true)
    }

    fn reap(&mut self, address: u8, buf: &mut [u8]) -> Result<Option<Packet>, UsbError> {
        if self.fail_reap {
            return Err(UsbError::HostError);
        }
        let ep = self.eps.get_mut(&address).ok_or(UsbError::NoDevice)?;
        let Some((data, p)) = ep.done.pop_front() else { return Ok(None) };
        buf[..data.len()].copy_from_slice(&data);
        Ok(Some(p))
    }
}

fn buffers(data_pages: usize) -> Buffers<SimMem> {
    Buffers { data: SimMem::new(data_pages), status: SimMem::new(1), control: SimMem::new(1) }
}

const GEOMETRY: Geometry = Geometry { period_frames: 256, periods: 4 };

fn appl(bufs: &Buffers<SimMem>, frames: u64) {
    bufs.control.0[pcm::control::APPL_PTR].store(frames, core::sync::atomic::Ordering::Release);
}

/// Fill the whole ring with the test signal, frame `n` at index `n % ring`.
fn fill_signal(bufs: &Buffers<SimMem>, from: u64, frames: u64, ring: u64) {
    for n in from..from + frames {
        bufs.data.fill(n % ring * 4, &signal::bytes(n, signal::Voice::User));
    }
}

/// Run `intervals` service intervals: the device, then the driver.
fn run(m: &mut Mock, s: &mut Stream<SimMem>, intervals: u32, microframes: u32, now: &mut u64) -> u32 {
    let mut wakes = 0;
    for _ in 0..intervals {
        m.tick(microframes);
        *now += u64::from(microframes) * 125_000;
        wakes += u32::from(s.service(m, *now));
    }
    wakes
}

#[test]
fn playback_from_open_to_close() {
    let f = one(&dac().build());
    let mut m = Mock::dac();
    let bufs = buffers(1);
    let mut s = Stream::open(&mut m, &f, 1, Format::CD48, GEOMETRY, bufs.clone()).unwrap();
    // Idle interface, clock validity, RANGE, CUR (44.1 kHz), SET CUR, CUR.
    assert_eq!(
        m.requests(),
        [
            (0x01, 11, 0, 1),
            (0xa1, 1, 0x0200, 0x2900),
            (0xa1, 2, 0x0100, 0x2900),
            (0xa1, 1, 0x0100, 0x2900),
            (0x21, 1, 0x0100, 0x2900),
            (0xa1, 1, 0x0100, 0x2900),
        ]
    );
    assert_eq!(m.clocks[&0x29].rate, 48_000);
    let info = s.info();
    assert_eq!((info.interface, info.alt, info.clock, info.state), (1, 1, 0x29, State::Stopped));
    assert_eq!((info.stats.requests, s.control_interface()), (6, 0));
    assert_eq!(pcm::state_of(&bufs.status.0), pcm::state::STOPPED);
    assert!(m.eps.is_empty());
    assert!(!s.service(&mut m, 0));

    // The application fills the ring, then starts.
    fill_signal(&bufs, 0, 1024, 1024);
    appl(&bufs, 1024);
    let mut now = 1_000_000;
    s.start(&mut m, now).unwrap();
    assert_eq!(m.alts[&1], 1);
    assert_eq!(m.eps.keys().copied().collect::<Vec<u8>>(), [0x01, 0x81]);
    assert_eq!(s.start(&mut m, now), Err(AudioError::State("running")));
    // 16 packets of 6 frames primed; one feedback request waits.
    assert_eq!((m.eps[&0x01].out.len(), m.eps[&0x81].requests.len()), (16, 1));
    assert_eq!((s.info().snapshot.hw_ptr, s.info().delay_frames), (96, 96));
    assert_eq!(pcm::state_of(&bufs.status.0), pcm::state::RUNNING);

    // 100 ms: 800 microframes of 6 frames.
    let wakes = run(&mut m, &mut s, 800, 1, &mut now);
    let info = s.info();
    assert_eq!(m.played.len(), 800 * 24);
    assert!(m.packets.iter().all(|&len| len == 24));
    assert_eq!(info.snapshot.hw_ptr, 96 + 4800);
    assert_eq!((info.snapshot.periods, wakes), (4896 / 256, 4896 / 256));
    assert_eq!((info.stats.packets, info.stats.packet_errors, info.stats.feedback), (800, 0, 800));
    // What the device played is the signal, frame for frame, while the
    // application was ahead; then silence (an underrun, counted once).
    for (n, frame) in m.played.as_chunks::<4>().0.iter().enumerate() {
        let want = if n < 1024 { signal::bytes(n as u64, signal::Voice::User) } else { [0; 4] };
        assert_eq!(*frame, want, "frame {n}");
    }
    assert_eq!(info.snapshot.xruns, 1);
    // Consumed frames are silence in the ring before the pointer moves on.
    assert!(bufs.data.bytes(0, 4096).iter().all(|&b| b == 0));
    let snap = pcm::snapshot(&bufs.status.0).unwrap();
    assert_eq!((snap.hw_ptr, snap.hw_ns), (info.snapshot.hw_ptr, now));

    // The application catches up and keeps ahead: no further xrun.
    let hw = info.snapshot.hw_ptr;
    fill_signal(&bufs, hw + 64, 512, 1024);
    appl(&bufs, hw + 64 + 512);
    let before = m.played.len() / 4;
    run(&mut m, &mut s, 60, 1, &mut now);
    assert_eq!(s.info().snapshot.xruns, 1);
    // Frame hw + 64 left the ring 64 frames after frame hw.
    assert_eq!(before as u64 + 96, hw);
    let first = (hw + 64) as usize;
    assert_eq!(m.played[first * 4..first * 4 + 4], signal::bytes(hw + 64, signal::Voice::User));

    // Stop: endpoints gone, alternate setting 0, the ring silent.
    s.stop(&mut m, now).unwrap();
    assert!(m.eps.is_empty());
    assert_eq!((m.alts[&1], s.state()), (0, State::Stopped));
    assert_eq!(pcm::state_of(&bufs.status.0), pcm::state::STOPPED);
    assert!(bufs.data.bytes(0, 4096).iter().all(|&b| b == 0));
    assert_eq!(s.stop(&mut m, now), Ok(()));
    assert_eq!(s.info().delay_frames, 0);

    // Start again: the pointer begins a new ring, so the ring is read
    // from its first frame again.
    let hw = s.info().snapshot.hw_ptr;
    fill_signal(&bufs, 0, 1024, 1024);
    let base = hw.div_ceil(1024) * 1024;
    appl(&bufs, base + 1024);
    m.played.clear();
    s.start(&mut m, now).unwrap();
    assert_eq!(s.info().snapshot.hw_ptr, base + 96);
    run(&mut m, &mut s, 100, 1, &mut now);
    assert_eq!(m.played[..4], signal::bytes(0, signal::Voice::User));
    assert_eq!(m.played[599 * 4..600 * 4], signal::bytes(599, signal::Voice::User));

    let back = s.close(&mut m, now);
    assert!(m.eps.is_empty() && m.alts[&1] == 0);
    assert_eq!(pcm::state_of(&back.status.0), pcm::state::CLOSED);
    drop(back);
    assert_eq!(bufs.data.handles(), 1);
}

#[test]
fn feedback_steers_the_rate() {
    let f = one(&dac().build());
    // The device's crystal runs 0.1 % fast.
    let mut m = Mock::dac();
    m.device_rate = 48_048;
    let bufs = buffers(1);
    let mut s = Stream::open(&mut m, &f, 1, Format::CD48, GEOMETRY, bufs.clone()).unwrap();
    appl(&bufs, u64::MAX / 2);
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    run(&mut m, &mut s, 8000, 1, &mut now);
    let sent: usize = m.packets.iter().sum::<usize>() / 4;
    assert!((48_040..=48_050).contains(&sent), "{sent}");
    assert!(m.packets.iter().all(|&len| len == 24 || len == 28));
    let info = s.info();
    assert_eq!((info.stats.feedback, info.stats.feedback_refused), (8000, 0));
    assert_eq!(info.rate, (48_048u64 * 65_536 / 8000) as u32);

    // Nonsense on the feedback endpoint: refused, the rate stays.
    m.feedback = Some(alloc::vec![0xff, 0xff, 0xff, 0x0f]);
    run(&mut m, &mut s, 100, 1, &mut now);
    m.feedback = Some(alloc::vec![0, 0, 0, 0]);
    run(&mut m, &mut s, 100, 1, &mut now);
    m.feedback = Some(alloc::vec![7]);
    run(&mut m, &mut s, 100, 1, &mut now);
    let info = s.info();
    assert_eq!((info.stats.feedback, info.stats.feedback_refused), (8000, 300));
    assert_eq!(info.rate, (48_048u64 * 65_536 / 8000) as u32);
    assert_eq!(s.state(), State::Running);

    // A restart forgets the device's rate until it reports again.
    s.stop(&mut m, now).unwrap();
    m.feedback = None;
    s.start(&mut m, now).unwrap();
    assert_eq!(s.info().rate, 6 << 16);
}

#[test]
fn capture_into_the_ring() {
    let f = one(&headset().build());
    let mut m = Mock::headset();
    let bufs = buffers(1);
    let format = Format { rate: 48_000, channels: 1, bits: 16 };
    let geometry = Geometry { period_frames: 512, periods: 2 };
    let mut s = Stream::open(&mut m, &f, 2, format, geometry, bufs.clone()).unwrap();
    // A fixed clock already at the rate: nothing is set.
    assert_eq!(m.requests(), [(0x01, 11, 0, 2), (0xa1, 2, 0x0100, 0x1000), (0xa1, 1, 0x0100, 0x1000)]);
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    // Four IN requests of the endpoint's size wait at full speed.
    assert_eq!(m.eps[&0x82].requests.iter().copied().collect::<Vec<usize>>(), [98; 4]);
    let wakes = run(&mut m, &mut s, 20, 8, &mut now);
    let info = s.info();
    assert_eq!((info.snapshot.hw_ptr, info.snapshot.periods, wakes), (960, 1, 1));
    assert_eq!((info.stats.packets, info.stats.ragged, info.snapshot.xruns), (20, 0, 0));
    let ring = bufs.data.bytes(0, 960 * 2);
    for (k, frame) in ring.as_chunks::<2>().0.iter().enumerate() {
        assert_eq!(*frame, [Mock::capture_byte(k as u64, 0), Mock::capture_byte(k as u64, 1)], "frame {k}");
    }
    // Around the ring: frame 1024 + k lands on index k.
    appl(&bufs, 960);
    run(&mut m, &mut s, 10, 8, &mut now);
    assert_eq!(s.info().snapshot.hw_ptr, 1440);
    assert_eq!(bufs.data.bytes(0, 2), [Mock::capture_byte(1024, 0), Mock::capture_byte(1024, 1)]);
    assert_eq!(bufs.data.bytes(415 * 2, 2), [Mock::capture_byte(1439, 0), Mock::capture_byte(1439, 1)]);

    // A packet that is not whole frames loses its tail; a failed packet
    // is counted and stores nothing.
    m.ragged = true;
    run(&mut m, &mut s, 4, 8, &mut now);
    m.ragged = false;
    assert_eq!((s.info().stats.ragged, s.info().snapshot.hw_ptr), (4, 1440 + 192));
    m.error_every = 2;
    let ticks = m.ticks;
    run(&mut m, &mut s, 10, 8, &mut now);
    let errors = (ticks + 1..=ticks + 10).filter(|t| t % 2 == 0).count() as u64;
    let info = s.info();
    assert_eq!((info.stats.packet_errors, info.snapshot.errors), (errors, errors));
    assert_eq!(info.snapshot.hw_ptr, 1632 + (10 - errors) * 48);
    assert_eq!(info.snapshot.xruns, 0);
    // A device clock slightly slow delivers fewer frames; nothing is invented.
    m.error_every = 0;
    m.device_rate = 47_000;
    let hw = info.snapshot.hw_ptr;
    appl(&bufs, hw);
    run(&mut m, &mut s, 1000, 8, &mut now);
    assert_eq!(s.info().snapshot.hw_ptr - hw, 47_000);
    // The application did not read for a second: the ring overran, once.
    assert_eq!(s.info().snapshot.xruns, 1);
    s.stop(&mut m, now).unwrap();
    // A capture ring keeps what was recorded.
    assert!(bufs.data.bytes(0, 2048).iter().any(|&b| b != 0));
    let _ = s.close(&mut m, now);
}

#[test]
fn playback_on_the_full_speed_headset() {
    let f = one(&headset().build());
    let mut m = Mock::headset();
    let bufs = buffers(2);
    let geometry = Geometry { period_frames: 512, periods: 4 };
    let mut s = Stream::open(&mut m, &f, 1, Format::CD48, geometry, bufs.clone()).unwrap();
    fill_signal(&bufs, 0, 2048, 2048);
    appl(&bufs, 1 << 40);
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    // No feedback endpoint: only the data endpoint, four packets ahead.
    assert_eq!(m.eps.keys().copied().collect::<Vec<u8>>(), [0x01]);
    assert_eq!(m.eps[&0x01].out.len(), 4);
    run(&mut m, &mut s, 40, 8, &mut now);
    assert!(m.packets.iter().all(|&len| len == 192));
    for (n, frame) in m.played.as_chunks::<4>().0.iter().enumerate() {
        assert_eq!(*frame, signal::bytes(n as u64, signal::Voice::User), "frame {n}");
    }
    assert_eq!(s.info().snapshot.xruns, 0);
}

#[test]
fn twenty_four_bits_in_three_bytes() {
    let f = one(&selector_dac(0b11).build());
    let mut m =
        Mock::new(speed::HIGH).clock(10, 96_000, &[(44_100, 192_000, 0)]).clock(11, 96_000, &[(96_000, 96_000, 0)]);
    m.selectors.insert(12, (2, true));
    let bufs = buffers(2);
    let format = Format { rate: 96_000, channels: 2, bits: 24 };
    let mut s = Stream::open(&mut m, &f, 1, format, GEOMETRY, bufs.clone()).unwrap();
    // Ring samples are 32-bit words, left justified.
    let ring: Vec<u8> = (0..1024u32 * 2).flat_map(|n| (n.wrapping_mul(0x0101_0300) | 0xff).to_le_bytes()).collect();
    bufs.data.fill(0, &ring);
    appl(&bufs, 1 << 40);
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    run(&mut m, &mut s, 50, 1, &mut now);
    // 12 frames of 6 bytes each microframe: each sample's top three bytes.
    assert!(m.packets.iter().all(|&len| len == 72));
    for (n, sample) in m.played.as_chunks::<3>().0.iter().enumerate() {
        assert_eq!(sample, &ring[n * 4 + 1..n * 4 + 4], "sample {n}");
    }
    // 16-bit and 32-bit formats have no setting on this device.
    for bits in [16, 32, 20] {
        let format = Format { rate: 96_000, channels: 2, bits };
        assert_eq!(Stream::open(&mut m, &f, 1, format, GEOMETRY, buffers(2)).err(), Some(AudioError::BadFormat));
    }
}

#[test]
fn twenty_four_bit_capture_is_unpacked() {
    let config = B::new()
        .iad(0, 2)
        .iface(0, 0, 0, 1)
        .header()
        .clock_source(9, 1, 1)
        .input(1, code::terminal::LINE, 9, 2)
        .output(2, USB, 1, 9)
        .iface(1, 0, 0, 2)
        .iface(1, 1, 1, 2)
        .general(2, 2)
        .format(3, 24)
        .ep(0x81, ASYNC, 512, 4)
        .cs_ep()
        .build();
    let f = one(&config);
    let mut m = Mock::new(speed::HIGH).clock(9, 48_000, &[(48_000, 48_000, 0)]);
    m.capture_frame = 6;
    let bufs = buffers(2);
    let format = Format { rate: 48_000, channels: 2, bits: 24 };
    let mut s = Stream::open(&mut m, &f, 1, format, GEOMETRY, bufs.clone()).unwrap();
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    // Serviced every millisecond (bInterval 4): 48 frames a packet.
    run(&mut m, &mut s, 10, 8, &mut now);
    assert_eq!(s.info().snapshot.hw_ptr, 480);
    let ring = bufs.data.bytes(0, 480 * 8);
    for (n, sample) in ring.as_chunks::<4>().0.iter().enumerate() {
        let (k, c) = ((n / 2) as u64, n % 2);
        let wire = [Mock::capture_byte(k, c * 3), Mock::capture_byte(k, c * 3 + 1), Mock::capture_byte(k, c * 3 + 2)];
        assert_eq!(*sample, [0, wire[0], wire[1], wire[2]], "sample {n}");
    }
}

#[test]
fn clocks_are_chosen_and_checked() {
    let open = |m: &mut Mock, f: &AudioFunction, rate: u32| {
        let format = Format { rate, channels: 2, bits: 24 };
        Stream::open(m, f, 1, format, GEOMETRY, buffers(2)).map(|s| s.info().clock)
    };
    let device =
        || Mock::new(speed::HIGH).clock(10, 48_000, &[(44_100, 192_000, 0)]).clock(11, 96_000, &[(96_000, 96_000, 0)]);
    let f = one(&selector_dac(0b11).build());

    // The selected external clock is valid and runs at the rate: kept.
    let mut m = device();
    m.selectors.insert(12, (1, true));
    assert_eq!(open(&mut m, &f, 96_000), Ok(11));
    assert_eq!(m.selectors[&12].0, 1);
    // Another rate: the external clock cannot, the selector is moved to
    // the internal one, which is programmed.
    assert_eq!(open(&mut m, &f, 44_100), Ok(10));
    assert_eq!((m.selectors[&12].0, m.clocks[&10].rate), (2, 44_100));
    // No S/PDIF signal: the external clock is not valid.
    let mut m = device();
    m.selectors.insert(12, (1, true));
    m.clocks.get_mut(&11).unwrap().valid = false;
    assert_eq!(open(&mut m, &f, 96_000), Ok(10));
    assert_eq!(m.selectors[&12].0, 2);

    // A read-only selector stays where it is.
    let ro = one(&selector_dac(0b01).build());
    let mut m = device();
    m.selectors.insert(12, (1, false));
    assert_eq!(open(&mut m, &ro, 96_000), Ok(11));
    assert_eq!(open(&mut m, &ro, 48_000), Err(AudioError::BadFormat));
    m.clocks.get_mut(&11).unwrap().valid = false;
    assert_eq!(open(&mut m, &ro, 96_000), Err(AudioError::NotSupported("clock source not valid")));
    // A selector that names a pin it does not have.
    m.selectors.insert(12, (3, false));
    assert!(matches!(open(&mut m, &ro, 96_000), Err(AudioError::Usb(UsbError::BadDescriptor(_)))));
    // No selector control at all: pin 1 it is.
    let none = one(&selector_dac(0).build());
    let mut m = device();
    assert_eq!(open(&mut m, &none, 96_000), Ok(11));
    assert!(!m.requests().iter().any(|r| r.3 == 0x0c00));

    // A rate outside the clock's ranges; a clock that takes SET CUR and
    // keeps its rate; a device that stalls the RANGE request.
    let mut m = device();
    m.selectors.insert(12, (2, true));
    m.clocks.get_mut(&11).unwrap().valid = false;
    assert_eq!(open(&mut m, &f, 8000), Err(AudioError::BadFormat));
    // Every pin was tried; the selector is back where it was.
    assert_eq!(m.selectors[&12].0, 2);
    assert_eq!(m.requests().iter().filter(|r| r.0 == 0x21 && r.3 == 0x0c00).count(), 2);
    m.clocks.get_mut(&10).unwrap().sticky = true;
    assert_eq!(open(&mut m, &f, 96_000), Err(AudioError::NotSupported("clock source does not take the rate")));
    m.clocks.remove(&10);
    assert_eq!(open(&mut m, &f, 96_000), Err(AudioError::Usb(STALL)));

    // A fixed clock at another rate, and one that cannot be read.
    let hs = one(&headset().build());
    let mut m = Mock::new(speed::FULL).clock(0x10, 44_100, &[(44_100, 44_100, 0)]);
    assert_eq!(
        Stream::open(&mut m, &hs, 1, Format::CD48, Geometry { period_frames: 512, periods: 4 }, buffers(2)).err(),
        Some(AudioError::BadFormat)
    );
    // An empty RANGE answer: CUR decides.
    let mut m = Mock::new(speed::FULL).clock(0x10, 48_000, &[]);
    assert!(
        Stream::open(&mut m, &hs, 1, Format::CD48, Geometry { period_frames: 512, periods: 4 }, buffers(2)).is_ok()
    );
    let blind = B::new().iad(0, 2).iface(0, 0, 0, 1).header().clock_source(9, 1, 0).input(1, USB, 9, 2);
    let blind = blind.iface(1, 0, 0, 2).iface(1, 1, 1, 2).general(1, 2).format(2, 16).ep(1, ADAPTIVE, 200, 1).cs_ep();
    let mut m = Mock::new(speed::HIGH).clock(9, 48_000, &[]);
    let r = Stream::open(&mut m, &one(&blind.build()), 1, Format::CD48, GEOMETRY, buffers(1));
    assert_eq!(r.err(), Some(AudioError::NotSupported("clock frequency control")));
    // A multiplier between terminal and source.
    let mult = B::new().iad(0, 2).iface(0, 0, 0, 1).header().clock_source(9, 1, 1).clock_multiplier(8, 9);
    let mult = mult.input(1, USB, 8, 2).iface(1, 0, 0, 2).iface(1, 1, 1, 2).general(1, 2).format(2, 16);
    let mult = one(&mult.ep(1, ADAPTIVE, 200, 1).cs_ep().build());
    let mut m = Mock::new(speed::HIGH).clock(9, 48_000, &[]);
    let r = Stream::open(&mut m, &mult, 1, Format::CD48, GEOMETRY, buffers(1));
    assert_eq!(r.err(), Some(AudioError::NotSupported("clock multiplier")));
}

#[test]
fn refused_opens_and_starts_leave_nothing_behind() {
    let f = one(&dac().build());
    let open = |m: &mut Mock, interface: u8, format: Format, geometry: Geometry, bufs: Buffers<SimMem>| {
        Stream::open(m, &f, interface, format, geometry, bufs).err()
    };
    let mut m = Mock::dac();
    assert_eq!(open(&mut m, 9, Format::CD48, GEOMETRY, buffers(1)), Some(AudioError::NoEndpoint));
    assert_eq!(
        open(&mut m, 1, Format { rate: 48_000, channels: 1, bits: 16 }, GEOMETRY, buffers(1)),
        Some(AudioError::BadFormat)
    );
    assert_eq!(open(&mut m, 1, Format::HD48, GEOMETRY, buffers(2)), Some(AudioError::BadFormat));
    // 208 kHz needs 26 frames a microframe and one more to follow the
    // feedback: the 16-bit setting carries 26.
    assert_eq!(
        open(&mut m, 1, Format { rate: 208_000, channels: 2, bits: 16 }, GEOMETRY, buffers(1)),
        Some(AudioError::BadFormat)
    );
    assert_eq!(
        open(&mut m, 1, Format { rate: 5_000_000, channels: 2, bits: 16 }, GEOMETRY, buffers(1)),
        Some(AudioError::BadFormat)
    );
    assert_eq!(
        open(&mut m, 1, Format::CD48, Geometry { period_frames: 4096, periods: 4 }, buffers(1)),
        Some(AudioError::BadGeometry)
    );
    assert_eq!(
        open(&mut m, 1, Format::CD48, Geometry { period_frames: 100, periods: 4 }, buffers(1)),
        Some(AudioError::BadGeometry)
    );
    // Nothing was asked of the device for any of those.
    assert!(m.setups.is_empty());
    m.speed = speed::LOW;
    assert_eq!(open(&mut m, 1, Format::CD48, GEOMETRY, buffers(1)), Some(AudioError::NotSupported("low-speed audio")));
    // At full speed the 16-bit setting (104 bytes a millisecond) is too small.
    m.speed = speed::FULL;
    assert_eq!(open(&mut m, 1, Format::CD48, GEOMETRY, buffers(1)), Some(AudioError::BadFormat));
    // A device that refuses alternate setting 0.
    let mut m = Mock::dac();
    m.refuse_alt = Some(0);
    assert_eq!(open(&mut m, 1, Format::CD48, GEOMETRY, buffers(1)), Some(AudioError::Usb(STALL)));

    // Start: the alternate setting refused; an endpoint refused.
    let bufs = buffers(1);
    let mut m = Mock::dac();
    let mut s = Stream::open(&mut m, &f, 1, Format::CD48, GEOMETRY, bufs.clone()).unwrap();
    m.refuse_alt = Some(1);
    assert_eq!(s.start(&mut m, 0), Err(AudioError::Usb(STALL)));
    assert!(m.eps.is_empty() && s.state() == State::Stopped);
    m.refuse_alt = None;
    for refused in [0x01, 0x81] {
        m.refuse_open = Some(refused);
        assert_eq!(s.start(&mut m, 0), Err(AudioError::Usb(UsbError::Command(17))));
        assert!(m.eps.is_empty(), "endpoint left open");
        assert_eq!((m.alts[&1], s.state()), (0, State::Stopped));
        assert_eq!(pcm::state_of(&bufs.status.0), pcm::state::STOPPED);
    }
    // And then it starts.
    m.refuse_open = None;
    s.start(&mut m, 0).unwrap();
    assert_eq!(s.state(), State::Running);
}

#[test]
fn a_device_that_stops_answering_fails_the_stream() {
    let f = one(&dac().build());
    let mut m = Mock::dac();
    let bufs = buffers(1);
    let mut s = Stream::open(&mut m, &f, 1, Format::CD48, GEOMETRY, bufs.clone()).unwrap();
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    run(&mut m, &mut s, 100, 1, &mut now);
    let hw = s.info().snapshot.hw_ptr;
    // The device goes quiet: the queue fills, nothing is invented.
    m.stalled = true;
    let wakes = run(&mut m, &mut s, 3999, 1, &mut now);
    assert_eq!((wakes, s.state(), s.info().snapshot.hw_ptr), (0, State::Running, hw));
    // Half a second without a completion: failed, the application woken.
    assert_eq!(run(&mut m, &mut s, 2, 1, &mut now), 1);
    let info = s.info();
    assert_eq!((info.state, info.failure), (State::Failed, Some("no isochronous completions")));
    assert!(now - 100 * 125_000 > STALL_NS);
    assert!(m.eps.is_empty() && m.alts[&1] == 0);
    assert_eq!(pcm::state_of(&bufs.status.0), pcm::state::FAILED);
    assert!(!s.service(&mut m, now));
    assert_eq!(s.start(&mut m, now), Err(AudioError::State("failed")));
    assert_eq!(s.stop(&mut m, now), Err(AudioError::State("failed")));
    let back = s.close(&mut m, now);
    assert_eq!(pcm::state_of(&back.status.0), pcm::state::CLOSED);
}

#[test]
fn transport_errors_fail_the_stream() {
    let f = one(&dac().build());
    for knob in 0..4 {
        let mut m = Mock::dac();
        let bufs = buffers(1);
        let mut s = Stream::open(&mut m, &f, 1, Format::CD48, GEOMETRY, bufs.clone()).unwrap();
        let mut now = 0;
        if knob == 0 {
            // The first packet cannot be queued.
            m.fail_submit = true;
            assert_eq!(s.start(&mut m, now), Err(AudioError::Broken("feedback endpoint")));
        } else {
            s.start(&mut m, now).unwrap();
            run(&mut m, &mut s, 10, 1, &mut now);
            match knob {
                1 => m.fail_submit = true,
                2 => m.fail_reap = true,
                _ => m.refuse_alt = Some(0),
            }
            if knob == 3 {
                // The device refuses to go idle at stop.
                assert_eq!(s.stop(&mut m, now), Err(AudioError::Broken("SET_INTERFACE(0) refused")));
            } else {
                assert_eq!(run(&mut m, &mut s, 1, 1, &mut now), 1);
            }
        }
        assert_eq!(s.state(), State::Failed, "knob {knob}");
        assert!(m.eps.is_empty(), "knob {knob}");
        assert_eq!(pcm::state_of(&bufs.status.0), pcm::state::FAILED);
        assert!(bufs.data.bytes(0, 4096).iter().all(|&b| b == 0));
    }
}

#[test]
fn a_full_endpoint_ring_loses_nothing() {
    let f = one(&dac().build());
    let mut m = Mock::dac();
    // The host controller's ring holds three packets; the device runs at 44.1 kHz.
    m.queue = 3;
    let bufs = buffers(1);
    let format = Format { rate: 44_100, channels: 2, bits: 16 };
    let mut s = Stream::open(&mut m, &f, 1, format, GEOMETRY, bufs.clone()).unwrap();
    m.device_rate = 44_100;
    appl(&bufs, 1 << 40);
    let mut now = 0;
    s.start(&mut m, now).unwrap();
    assert_eq!(m.eps[&0x01].out.len(), 3);
    run(&mut m, &mut s, 8000, 1, &mut now);
    // A refused packet did not consume its size: 44100 a second (the
    // device's 16.16 feedback value is a hair under it).
    let sent = m.packets.iter().sum::<usize>() as u64 / 4;
    assert!((44_099..=44_100).contains(&sent), "{sent}");
    assert_eq!(s.info().snapshot.hw_ptr, sent + s.info().delay_frames);
    assert_eq!(s.info().stats.packet_errors, 0);
    // Missed service intervals are counted, and the stream goes on.
    m.error_every = 10;
    run(&mut m, &mut s, 100, 1, &mut now);
    assert_eq!((s.info().stats.packet_errors, s.info().snapshot.errors, s.state()), (10, 10, State::Running));
}
