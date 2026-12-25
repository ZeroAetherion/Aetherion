// The transfer, command and response model of this test-only simulator (`xfer`, `corb_run`,
// `respond`) is derived from the QEMU file hw/audio/intel-hda.c (GPL version 2, or at your option
// version 3; used here under version 2), whose notice is:
//
//   Copyright (C) 2010 Red Hat, Inc.
//
//   written by Gerd Hoffmann <kraxel@redhat.com>
//
// Rewritten in Rust and changed by the Aetherion project, December 2026.
// See "Third-party material" in LICENSING.md.
// Aetherion's own work in this file is GPL-2.0-only with the exception set out in LICENSING.md, as in
// the other files of the kernel crates.

//! A simulated HDA controller with codecs behind an IOMMU model.
//!
//! The controller follows the specification and, where the knobs say so,
//! QEMU's `intel-hda`: the CORB is held back once `RINTCNT` responses
//! were flagged until `RIRBSTS` is acknowledged, a stream transfers
//! nothing while its buffer-completion status is unacknowledged, and the
//! link position survives a stream reset (and never wraps when it lies
//! beyond a smaller new buffer). Every device access to memory goes
//! through the page map the driver built: an unmapped address, or a write
//! to a read-only mapping, is a recorded fault and transfers nothing.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::AtomicU64;

use super::spec::{self, device, param, pincap, verb, wcap, widget};
use crate::{Dma, InterruptRouter, Platform, Regs, SharedRing, pcm};

/// Shared memory: atomics behind an `Arc`.
#[derive(Clone, Debug)]
pub struct SimMem(pub Arc<Vec<AtomicU64>>);

impl SimMem {
    pub fn new(pages: usize) -> Self {
        SimMem(Arc::new((0..pages * pcm::PAGE_WORDS).map(|_| AtomicU64::new(0)).collect()))
    }
    pub fn bytes(&self, off: u64, len: usize) -> Vec<u8> {
        let mut out = alloc::vec![0u8; len];
        assert!(pcm::read_bytes(&self.0, off, &mut out));
        out
    }
    pub fn fill(&self, off: u64, data: &[u8]) {
        assert!(pcm::write_bytes(&self.0, off, data));
    }
    pub fn handles(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}

impl SharedRing for SimMem {
    fn pages(&self) -> usize {
        self.0.len() / pcm::PAGE_WORDS
    }
    fn words(&self) -> &[AtomicU64] {
        &self.0
    }
}

enum Page {
    Own(Vec<u8>),
    Shared { mem: SimMem, index: usize, writable: bool },
}

/// One node of a simulated codec.
#[derive(Clone, Debug, Default)]
pub struct Node {
    pub caps: u32,
    pub params: BTreeMap<u8, u32>,
    /// Raw connection list entries (bit 7 = range).
    pub conns: Vec<u8>,
    pub long_form: bool,
    pub config: u32,
    pub present: bool,
}

/// A simulated codec.
#[derive(Clone, Debug)]
pub struct SimCodec {
    pub vendor: u32,
    pub revision: u32,
    pub afg: u8,
    /// What the root node's count parameter says (first, count).
    pub root: (u8, u8),
    /// What the function group's count parameter says.
    pub group: (u8, u8),
    pub afg_params: BTreeMap<u8, u32>,
    pub nodes: BTreeMap<u8, Node>,
    /// The codec never answers.
    pub silent: bool,
    /// `GET_POWER` reports D3 this many times after a `SET_POWER` D0.
    pub power_lag: u32,
    /// The converter stores 0 instead of the format.
    pub refuse_format: bool,
    // State.
    pub power: BTreeMap<u8, (u8, u32)>,
    pub stream: BTreeMap<u8, u8>,
    pub format: BTreeMap<u8, u16>,
    pub pin_ctl: BTreeMap<u8, u8>,
    pub select: BTreeMap<u8, u8>,
    /// (node, output?, index) -> (mute, gain).
    pub amps: BTreeMap<(u8, bool, u8), (bool, u8)>,
    pub eapd: BTreeMap<u8, u8>,
    pub sensed: BTreeMap<u8, bool>,
    /// Every verb received: (node, verb).
    pub log: Vec<(u8, u32)>,
    /// Bytes each DAC played.
    pub played: BTreeMap<u8, Vec<u8>>,
    /// Bytes each ADC produced so far.
    pub captured: BTreeMap<u8, u64>,
}

pub const PCM_QEMU: u32 = (1 << 17) | 0x1fc;
const AMP_QEMU: u32 = 0x8000_0000 | (3 << 16) | (0x4a << 8) | 0x4a;

fn node(kind: u8, caps: u32) -> Node {
    Node { caps: (u32::from(kind) << 20) | caps, ..Node::default() }
}

impl SimCodec {
    fn empty(vendor: u32, first: u8, count: u8) -> Self {
        let mut afg_params = BTreeMap::new();
        afg_params.insert(param::FG_TYPE, 1);
        afg_params.insert(param::PCM, PCM_QEMU);
        afg_params.insert(param::STREAM_FORMATS, 1);
        afg_params.insert(param::AMP_OUT, AMP_QEMU);
        afg_params.insert(param::AMP_IN, AMP_QEMU);
        SimCodec {
            vendor,
            revision: 0x0010_0101,
            afg: 1,
            root: (1, 1),
            group: (first, count),
            afg_params,
            nodes: BTreeMap::new(),
            silent: false,
            power_lag: 0,
            refuse_format: false,
            power: BTreeMap::new(),
            stream: BTreeMap::new(),
            format: BTreeMap::new(),
            pin_ctl: BTreeMap::new(),
            select: BTreeMap::new(),
            amps: BTreeMap::new(),
            eapd: BTreeMap::new(),
            sensed: BTreeMap::new(),
            log: Vec::new(),
            played: BTreeMap::new(),
            captured: BTreeMap::new(),
        }
    }

    fn dac(&mut self, nid: u8, pcm: u32, extra: u32) {
        let mut n =
            node(widget::OUTPUT, wcap::STEREO | wcap::OUT_AMP | wcap::AMP_OVERRIDE | wcap::FORMAT_OVERRIDE | extra);
        n.params.insert(param::PCM, pcm);
        n.params.insert(param::STREAM_FORMATS, 1);
        n.params.insert(param::AMP_OUT, AMP_QEMU);
        self.nodes.insert(nid, n);
    }

    fn adc(&mut self, nid: u8, pcm: u32, conns: &[u8]) {
        let caps = wcap::STEREO | wcap::IN_AMP | wcap::AMP_OVERRIDE | wcap::FORMAT_OVERRIDE | wcap::CONN_LIST;
        let mut n = node(widget::INPUT, caps);
        n.params.insert(param::PCM, pcm);
        n.params.insert(param::STREAM_FORMATS, 1);
        n.params.insert(param::AMP_IN, AMP_QEMU);
        n.conns = conns.to_vec();
        self.nodes.insert(nid, n);
    }

    fn pin(&mut self, nid: u8, pin_caps: u32, config: u32, conns: &[u8], extra: u32) {
        let caps = wcap::STEREO | if conns.is_empty() { 0 } else { wcap::CONN_LIST } | extra;
        let mut n = node(widget::PIN, caps);
        n.params.insert(param::PIN_CAPS, pin_caps);
        n.config = config;
        n.conns = conns.to_vec();
        self.nodes.insert(nid, n);
    }

    fn mix(&mut self, nid: u8, kind: u8, conns: &[u8]) {
        let mut n = node(kind, wcap::STEREO | wcap::IN_AMP | wcap::CONN_LIST);
        n.conns = conns.to_vec();
        self.nodes.insert(nid, n);
    }

    /// QEMU's `hda-duplex`: DAC 2 -> line-out pin 3, line-in pin 5 -> ADC 4.
    pub fn qemu_duplex() -> Self {
        let mut c = Self::empty(0x1af4_0022, 2, 4);
        c.dac(2, PCM_QEMU, 0);
        c.pin(3, pincap::OUTPUT, 0x0101_0010, &[2], 0);
        c.adc(4, PCM_QEMU, &[5]);
        c.pin(5, pincap::INPUT, 0x0181_3020, &[], 0);
        c
    }

    /// QEMU's `hda-output`: DAC 2 -> line-out pin 3.
    pub fn qemu_output() -> Self {
        let mut c = Self::empty(0x1af4_0012, 2, 2);
        c.dac(2, PCM_QEMU, 0);
        c.pin(3, pincap::OUTPUT, 0x0101_0010, &[2], 0);
        c
    }

    /// A desktop codec: two analog DACs behind mixers, an S/PDIF DAC, two
    /// ADCs (one behind a mixer, one behind a selector whose list is a
    /// range), line out with presence detect and EAPD, a fixed speaker, a
    /// headphone jack that needs a sense trigger, microphone with VREF,
    /// line in, an unconnected front microphone, a vendor widget, a beep
    /// generator and a hole in the node range.
    pub fn desktop() -> Self {
        // 44.1 / 48 / 96 / 192 kHz, 16 / 20 / 24 / 32 bits.
        let pcm = (0b11110 << 16) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10);
        let mut c = Self::empty(0x10ec_0892, 0x02, 0x22);
        c.afg_params.insert(param::PCM, pcm);
        c.dac(0x02, pcm, wcap::POWER);
        c.dac(0x03, pcm, 0);
        c.dac(0x06, pcm, wcap::DIGITAL);
        c.adc(0x08, pcm, &[0x23]);
        c.adc(0x09, pcm, &[0x22]);
        c.mix(0x0b, widget::MIXER, &[0x18, 0x1a, 0x0c]);
        c.mix(0x0c, widget::MIXER, &[0x02, 0x0b]);
        c.mix(0x0d, widget::MIXER, &[0x03, 0x0b]);
        let out = pincap::OUTPUT | pincap::PRESENCE;
        // Line out, rear jack, green.
        c.pin(0x14, out | pincap::EAPD, 0x0101_4010, &[0x0c, 0x0d], wcap::OUT_AMP);
        // Internal speaker (fixed).
        c.pin(0x15, pincap::OUTPUT, 0x9017_0110, &[0x0c, 0x0d], wcap::OUT_AMP);
        // Front headphone: presence needs a trigger.
        c.pin(0x1b, out | pincap::HEADPHONE | pincap::TRIGGER, 0x0221_4020, &[0x0c, 0x0d], wcap::OUT_AMP);
        // Rear microphone with VREF and a boost amplifier.
        c.pin(
            0x18,
            pincap::INPUT | pincap::PRESENCE | pincap::VREF_80 | pincap::VREF_50,
            0x01a1_9030,
            &[],
            wcap::IN_AMP,
        );
        // Front microphone: nothing connected.
        c.pin(0x19, pincap::INPUT, 0x4000_0000 | (u32::from(device::MIC_IN) << 20), &[], 0);
        // Line in: presence detection not wired.
        c.pin(0x1a, pincap::INPUT | pincap::PRESENCE, 0x0181_3140, &[], 0);
        // S/PDIF out.
        c.pin(0x1e, pincap::OUTPUT, 0x0145_1130, &[0x06], wcap::DIGITAL);
        c.nodes.insert(0x20, node(widget::VENDOR, 0));
        c.nodes.insert(0x21, node(widget::BEEP, wcap::OUT_AMP));
        // 0x18, 0x19, 0x1a as a range.
        c.mix(0x22, widget::SELECTOR, &[0x18, 0x80 | 0x1a]);
        c.mix(0x23, widget::MIXER, &[0x18, 0x1a, 0x0b]);
        c.nodes.get_mut(&0x14).unwrap().present = true;
        c
    }

    fn widget_param(&self, nid: u8, id: u8) -> u32 {
        if nid == 0 {
            return match id {
                param::VENDOR_ID => self.vendor,
                param::REVISION => self.revision,
                param::NODE_COUNT => (u32::from(self.root.0) << 16) | u32::from(self.root.1),
                _ => 0,
            };
        }
        if nid == self.afg {
            return match id {
                param::NODE_COUNT => (u32::from(self.group.0) << 16) | u32::from(self.group.1),
                _ => self.afg_params.get(&id).copied().unwrap_or(0),
            };
        }
        let Some(n) = self.nodes.get(&nid) else {
            // A hole in the range answers like a vendor widget.
            return if id == param::WIDGET_CAPS { u32::from(widget::VENDOR) << 20 } else { 0 };
        };
        match id {
            param::WIDGET_CAPS => n.caps,
            param::CONN_LEN => n.conns.len() as u32 | if n.long_form { 0x80 } else { 0 },
            _ => n.params.get(&id).copied().unwrap_or(0),
        }
    }

    /// Execute one verb.
    pub fn verb(&mut self, nid: u8, v: u32) -> u32 {
        self.log.push((nid, v));
        let (id12, pay8) = ((v >> 8) as u16 & 0xfff, v as u8);
        let (id4, pay16) = ((v >> 16) as u8 & 0xf, v as u16);
        match id4 {
            verb::SET_FORMAT => {
                self.format.insert(nid, if self.refuse_format { 0 } else { pay16 });
                return 0;
            }
            verb::GET_FORMAT => return u32::from(self.format.get(&nid).copied().unwrap_or(0)),
            verb::SET_AMP => {
                let (out, inp) = (pay16 & 0x8000 != 0, pay16 & 0x4000 != 0);
                let (index, mute, gain) = ((pay16 >> 8) as u8 & 0xf, pay16 & 0x80 != 0, pay16 as u8 & 0x7f);
                if out {
                    self.amps.insert((nid, true, 0), (mute, gain));
                }
                if inp {
                    self.amps.insert((nid, false, index), (mute, gain));
                }
                return 0;
            }
            _ => {}
        }
        match id12 {
            verb::GET_PARAM => self.widget_param(nid, pay8),
            verb::GET_CONN_LIST => {
                let conns = self.nodes.get(&nid).map(|n| n.conns.clone()).unwrap_or_default();
                (0..4).fold(0u32, |acc, k| {
                    acc | (u32::from(conns.get(usize::from(pay8) + k).copied().unwrap_or(0)) << (8 * k))
                })
            }
            verb::GET_CONFIG => self.nodes.get(&nid).map_or(0, |n| n.config),
            verb::SET_POWER => {
                self.power.insert(nid, (pay8 & 0xf, if pay8 & 0xf == 0 { self.power_lag } else { 0 }));
                0
            }
            verb::GET_POWER => {
                let e = self.power.entry(nid).or_insert((3, 0));
                if e.1 > 0 {
                    e.1 -= 1;
                    return 0x30 | u32::from(e.0);
                }
                (u32::from(e.0) << 4) | u32::from(e.0)
            }
            verb::SET_STREAM => {
                self.stream.insert(nid, pay8);
                0
            }
            verb::GET_STREAM => u32::from(self.stream.get(&nid).copied().unwrap_or(0)),
            verb::SET_PIN_CTL => {
                self.pin_ctl.insert(nid, pay8);
                0
            }
            verb::GET_PIN_CTL => u32::from(self.pin_ctl.get(&nid).copied().unwrap_or(0)),
            verb::SET_CONN_SELECT => {
                self.select.insert(nid, pay8);
                0
            }
            verb::GET_CONN_SELECT => u32::from(self.select.get(&nid).copied().unwrap_or(0)),
            verb::SET_EAPD => {
                self.eapd.insert(nid, pay8);
                0
            }
            verb::SET_PIN_SENSE => {
                self.sensed.insert(nid, true);
                0
            }
            verb::GET_PIN_SENSE => {
                let Some(n) = self.nodes.get(&nid) else { return 0 };
                let caps = n.params.get(&param::PIN_CAPS).copied().unwrap_or(0);
                let triggered = caps & pincap::TRIGGER == 0 || self.sensed.get(&nid).copied().unwrap_or(false);
                if n.present && triggered { 1 << 31 } else { 0 }
            }
            _ => 0,
        }
    }

    /// (converter node, is output) for every converter on stream `tag`.
    fn converters(&self, tag: u8, output: bool) -> Vec<u8> {
        let kind = if output { widget::OUTPUT } else { widget::INPUT };
        self.nodes
            .iter()
            .filter(|(nid, n)| {
                ((n.caps >> 20) & 0xf) as u8 == kind && self.stream.get(nid).copied().unwrap_or(0) >> 4 == tag
            })
            .map(|(nid, _)| *nid)
            .collect()
    }
}

/// The byte a simulated ADC produces at stream offset `n`.
pub fn capture_byte(n: u64) -> u8 {
    (n.wrapping_mul(7).wrapping_add(n >> 8) as u8) | 1
}

#[derive(Clone, Default)]
struct SimStream {
    ctl: u8,
    tag: u8,
    sts: u8,
    lpib: u32,
    cbl: u32,
    lvi: u16,
    fmt: u16,
    bdpl: u32,
    bdpu: u32,
    bdl: Vec<(u64, u32, u32)>,
    be: usize,
    bp: u32,
    srst_lag: u32,
}

/// Knobs and state of the simulated controller.
pub struct Inner {
    // Knobs.
    pub iss: u8,
    pub oss: u8,
    pub ok64: bool,
    pub vmaj: u8,
    pub corb_caps: u8,
    pub rirb_caps: u8,
    pub bar_len: u64,
    /// QEMU: hold the CORB once `RINTCNT` responses are unacknowledged.
    pub rirb_stall: bool,
    /// QEMU: no transfer while buffer completion is unacknowledged.
    pub bcis_stall: bool,
    /// QEMU: the link position survives a stream reset (and a stop); it is
    /// cleared when RUN is set (`intel_hda_parse_bdl`).
    pub lpib_survives_reset: bool,
    /// The stream registers survive a stream reset (QEMU) or are cleared (hardware).
    pub regs_survive_reset: bool,
    /// `DPLBASE` bit 0 sticks.
    pub posbuf: bool,
    /// ... but the controller never writes the buffer.
    pub posbuf_dead: bool,
    /// `CORBRP` bit 15 reads back until 0 is written.
    pub corbrp_handshake: bool,
    /// `GCTL.CRST` never reads 1.
    pub stuck_in_reset: bool,
    /// `GCTL.CRST` never reads 0.
    pub stuck_out_of_reset: bool,
    /// A stream's RUN bit never reads 0 again.
    pub run_sticks: bool,
    /// Reads of a stream's SRST lag this many reads behind writes.
    pub srst_lag: u32,
    /// `alloc_page` / `map_shared` fail after this many more successes.
    pub alloc_budget: Option<u32>,
    pub unmap_fails: bool,
    /// Unsolicited / stray responses written before the next solicited one: (value, extended word).
    pub inject: Vec<(u32, u32)>,
    /// Bytes per transfer call.
    pub chunk: u32,
    pub codecs: BTreeMap<u8, SimCodec>,
    // Registers.
    gctl: u32,
    wakeen: u16,
    statests: u16,
    intctl: u32,
    corb_base: u64,
    corb_wp: u16,
    corb_rp: u16,
    corb_ctl: u8,
    corb_size: u8,
    rirb_base: u64,
    rirb_wp: u16,
    rirb_cnt: u16,
    rirb_ctl: u8,
    rirb_sts: u8,
    rirb_size: u8,
    rirb_count: u32,
    dp_base: u64,
    dp_on: bool,
    streams: Vec<SimStream>,
    // Memory.
    pages: BTreeMap<u64, Page>,
    next_iova: u64,
    // Observed.
    pub now: u64,
    pub irqs: u64,
    pub routed: bool,
    pub released: bool,
    /// Device accesses the IOMMU refused: (address, write).
    pub faults: Vec<(u64, bool)>,
    /// Register writes: (offset, width, value).
    pub writes: Vec<(u64, u8, u32)>,
    pub resets: u32,
    pub verbs: u64,
}

impl Inner {
    fn new() -> Self {
        Inner {
            iss: 4,
            oss: 4,
            ok64: true,
            vmaj: 1,
            corb_caps: 0x40,
            rirb_caps: 0x40,
            bar_len: 0x4000,
            rirb_stall: true,
            bcis_stall: true,
            lpib_survives_reset: true,
            regs_survive_reset: true,
            posbuf: true,
            posbuf_dead: false,
            corbrp_handshake: true,
            stuck_in_reset: false,
            stuck_out_of_reset: false,
            run_sticks: false,
            srst_lag: 0,
            alloc_budget: None,
            unmap_fails: false,
            inject: Vec::new(),
            chunk: 256,
            codecs: BTreeMap::new(),
            gctl: 0,
            wakeen: 0,
            statests: 0,
            intctl: 0,
            corb_base: 0,
            corb_wp: 0,
            corb_rp: 0,
            corb_ctl: 0,
            corb_size: 0x42,
            rirb_base: 0,
            rirb_wp: 0,
            rirb_cnt: 0,
            rirb_ctl: 0,
            rirb_sts: 0,
            rirb_size: 0x42,
            rirb_count: 0,
            dp_base: 0,
            dp_on: false,
            streams: Vec::new(),
            pages: BTreeMap::new(),
            next_iova: 0x1000_0000,
            now: 0,
            irqs: 0,
            routed: false,
            released: false,
            faults: Vec::new(),
            writes: Vec::new(),
            resets: 0,
            verbs: 0,
        }
    }

    fn entries(size: u8) -> u16 {
        match size & 3 {
            0 => 2,
            1 => 16,
            _ => 256,
        }
    }

    pub fn dev_read(&mut self, addr: u64, out: &mut [u8]) -> bool {
        for (i, b) in out.iter_mut().enumerate() {
            let a = addr.wrapping_add(i as u64);
            let (page, off) = (a & !0xfff, a & 0xfff);
            match self.pages.get(&page) {
                Some(Page::Own(p)) => *b = p[off as usize],
                Some(Page::Shared { mem, index, .. }) => {
                    let mut one = [0u8];
                    pcm::read_bytes(&mem.0, *index as u64 * 4096 + off, &mut one);
                    *b = one[0];
                }
                None => {
                    self.faults.push((a, false));
                    return false;
                }
            }
        }
        true
    }

    pub fn dev_write(&mut self, addr: u64, data: &[u8]) -> bool {
        for (i, b) in data.iter().enumerate() {
            let a = addr.wrapping_add(i as u64);
            let (page, off) = (a & !0xfff, a & 0xfff);
            match self.pages.get_mut(&page) {
                Some(Page::Own(p)) => p[off as usize] = *b,
                Some(Page::Shared { mem, index, writable: true }) => {
                    pcm::write_bytes(&mem.0, *index as u64 * 4096 + off, &[*b]);
                }
                _ => {
                    self.faults.push((a, true));
                    return false;
                }
            }
        }
        true
    }

    fn controller_reset(&mut self) {
        self.resets += 1;
        let n = usize::from(self.iss) + usize::from(self.oss);
        self.streams = (0..n).map(|_| SimStream::default()).collect();
        self.wakeen = 0;
        self.statests = 0;
        self.intctl = 0;
        self.corb_base = 0;
        self.corb_wp = 0;
        self.corb_rp = 0;
        self.corb_ctl = 0;
        self.corb_size = (self.corb_caps & 0xf0) | 2;
        self.rirb_base = 0;
        self.rirb_wp = 0;
        self.rirb_cnt = 0;
        self.rirb_ctl = 0;
        self.rirb_sts = 0;
        self.rirb_size = (self.rirb_caps & 0xf0) | 2;
        self.dp_base = 0;
        self.dp_on = false;
        for c in self.codecs.values_mut() {
            c.stream.clear();
            c.format.clear();
            c.pin_ctl.clear();
            c.power.clear();
        }
    }

    fn corb_run(&mut self) {
        loop {
            if self.corb_ctl & spec::ring::CORB_RUN == 0 || self.gctl & 1 == 0 {
                return;
            }
            if (self.corb_rp & 0xff) == self.corb_wp {
                return;
            }
            if self.rirb_stall && self.rirb_count == u32::from(self.rirb_cnt) {
                return;
            }
            let rp = ((self.corb_rp & 0xff) + 1) % Self::entries(self.corb_size);
            let mut w = [0u8; 4];
            if !self.dev_read(self.corb_base + u64::from(rp) * 4, &mut w) {
                return;
            }
            self.corb_rp = rp;
            let word = u32::from_le_bytes(w);
            self.verbs += 1;
            let (cad, nid, v) = ((word >> 28) as u8, ((word >> 20) & 0x7f) as u8, word & 0xf_ffff);
            for (value, ex) in core::mem::take(&mut self.inject) {
                self.respond(value, ex);
            }
            let answer = match self.codecs.get_mut(&cad) {
                Some(c) if !c.silent => Some(c.verb(nid, v)),
                _ => None,
            };
            if let Some(value) = answer {
                self.respond(value, u32::from(cad));
            }
        }
    }

    /// Write one response to the RIRB (also: a response nobody asked for).
    pub fn respond(&mut self, value: u32, ex: u32) {
        if self.rirb_ctl & spec::ring::RIRB_DMAEN == 0 {
            return;
        }
        let wp = (self.rirb_wp + 1) % Self::entries(self.rirb_size);
        let mut e = [0u8; 8];
        e[..4].copy_from_slice(&value.to_le_bytes());
        e[4..].copy_from_slice(&ex.to_le_bytes());
        if !self.dev_write(self.rirb_base + u64::from(wp) * 8, &e) {
            return;
        }
        self.rirb_wp = wp;
        self.rirb_count += 1;
        if self.rirb_ctl & spec::ring::RIRB_INTCTL != 0
            && (!self.rirb_stall || self.rirb_count == u32::from(self.rirb_cnt))
        {
            self.rirb_sts |= spec::ring::RIRB_INTFL;
        }
    }

    fn stream_ctl(&mut self, i: usize, v: u8) {
        let output = i >= usize::from(self.iss);
        let old = self.streams[i].ctl;
        let st = &mut self.streams[i];
        if v & 1 != 0 {
            // Reset.
            let lpib = st.lpib;
            let keep = st.clone();
            *st = SimStream { ctl: 1, ..SimStream::default() };
            if self.lpib_survives_reset {
                st.lpib = lpib;
            }
            if self.regs_survive_reset {
                st.tag = keep.tag;
                st.cbl = keep.cbl;
                st.lvi = keep.lvi;
                st.fmt = keep.fmt;
                st.bdpl = keep.bdpl;
                st.bdpu = keep.bdpu;
            }
            return;
        }
        if old & 1 != 0 {
            st.srst_lag = self.srst_lag;
        }
        let run_was = old & 2 != 0;
        let mut new = v & 0x1e;
        if self.run_sticks && run_was {
            new |= 2;
        }
        st.ctl = new;
        if new & 2 != 0 && !run_was {
            // Latch the BDL.
            let base = (u64::from(st.bdpu) << 32) | u64::from(st.bdpl);
            let n = usize::from(st.lvi) + 1;
            let mut bdl = Vec::new();
            let mut bad = false;
            for k in 0..n {
                let mut e = [0u8; 16];
                if !self.dev_read(base + k as u64 * 16, &mut e) {
                    bad = true;
                    break;
                }
                bdl.push((
                    u64::from_le_bytes(e[..8].try_into().unwrap()),
                    u32::from_le_bytes(e[8..12].try_into().unwrap()),
                    u32::from_le_bytes(e[12..].try_into().unwrap()),
                ));
            }
            let st = &mut self.streams[i];
            st.bdl = bdl;
            st.be = 0;
            st.bp = 0;
            if self.lpib_survives_reset {
                st.lpib = 0;
            }
            if bad {
                st.sts |= spec::sdbits::DESE;
                st.bdl.clear();
            }
        }
        let _ = output;
    }

    /// One transfer of at most `len` bytes on stream `i` (QEMU's `intel_hda_xfer`).
    fn xfer(&mut self, i: usize, len: u32) -> u32 {
        let output = i >= usize::from(self.iss);
        let st = self.streams[i].clone();
        if st.ctl & 2 == 0 || st.bdl.is_empty() || (self.bcis_stall && st.sts & spec::sdbits::BCIS != 0) {
            return 0;
        }
        // The codecs whose converters listen on this stream.
        let mut sinks: Vec<(u8, u8)> = Vec::new();
        for (cad, c) in &self.codecs {
            for nid in c.converters(st.tag >> 4, output) {
                sinks.push((*cad, nid));
            }
        }
        if sinks.is_empty() {
            return 0;
        }
        let (mut lpib, mut be, mut bp) = (st.lpib, st.be, st.bp);
        let (mut left, mut irq, mut done) = (len, false, 0u32);
        let mut guard = st.bdl.len();
        while left > 0 && guard > 0 {
            guard -= 1;
            let mut copy = left;
            if copy > st.cbl.wrapping_sub(lpib) {
                copy = st.cbl.wrapping_sub(lpib);
            }
            let (addr, blen, flags) = st.bdl[be];
            if copy > blen - bp {
                copy = blen - bp;
            }
            let mut buf = alloc::vec![0u8; copy as usize];
            if output {
                self.dev_read(addr + u64::from(bp), &mut buf);
                for (cad, nid) in &sinks {
                    self.codecs.get_mut(cad).unwrap().played.entry(*nid).or_default().extend_from_slice(&buf);
                }
            } else {
                let (cad, nid) = sinks[0];
                let at = self.codecs.get_mut(&cad).unwrap().captured.entry(nid).or_insert(0);
                for b in buf.iter_mut() {
                    *b = capture_byte(*at);
                    *at += 1;
                }
                self.dev_write(addr + u64::from(bp), &buf);
            }
            lpib = lpib.wrapping_add(copy);
            bp += copy;
            left -= copy;
            done += copy;
            if bp == blen {
                if flags & 1 != 0 {
                    irq = true;
                }
                bp = 0;
                be = (be + 1) % st.bdl.len();
            }
            if lpib == st.cbl {
                lpib = 0;
            }
        }
        if self.dp_on && !self.posbuf_dead {
            let at = self.dp_base + i as u64 * 8;
            self.dev_write(at, &lpib.to_le_bytes());
        }
        let s = &mut self.streams[i];
        s.lpib = lpib;
        s.be = be;
        s.bp = bp;
        if irq {
            s.sts |= spec::sdbits::BCIS;
            if s.ctl & spec::sdbits::IOCE != 0 && self.intctl & (1 << 31) != 0 && self.intctl & (1 << i) != 0 {
                self.irqs += 1;
            }
        }
        done
    }

    fn read(&mut self, off: u64, width: u8) -> Option<u32> {
        if off + u64::from(width) > self.bar_len {
            return None;
        }
        use spec::reg;
        Some(match off {
            reg::GCAP => (u32::from(self.oss) << 12) | (u32::from(self.iss) << 8) | u32::from(self.ok64),
            reg::VMIN => 0,
            reg::VMAJ => u32::from(self.vmaj),
            reg::GCTL => {
                if self.stuck_out_of_reset {
                    1
                } else {
                    self.gctl
                }
            }
            reg::WAKEEN => u32::from(self.wakeen),
            reg::STATESTS => u32::from(self.statests),
            reg::INTCTL => self.intctl,
            reg::INTSTS => {
                let mut v = 0u32;
                for (i, s) in self.streams.iter().enumerate() {
                    if s.sts & spec::sdbits::STS_ALL != 0 {
                        v |= 1 << i;
                    }
                }
                if v & self.intctl != 0 {
                    v |= 1 << 31;
                }
                v
            }
            reg::CORBLBASE => self.corb_base as u32,
            reg::CORBUBASE => (self.corb_base >> 32) as u32,
            reg::CORBWP => u32::from(self.corb_wp),
            reg::CORBRP => u32::from(self.corb_rp),
            reg::CORBCTL => u32::from(self.corb_ctl),
            reg::CORBSIZE => u32::from(self.corb_size),
            reg::RIRBLBASE => self.rirb_base as u32,
            reg::RIRBUBASE => (self.rirb_base >> 32) as u32,
            reg::RIRBWP => u32::from(self.rirb_wp),
            reg::RINTCNT => u32::from(self.rirb_cnt),
            reg::RIRBCTL => u32::from(self.rirb_ctl),
            reg::RIRBSTS => u32::from(self.rirb_sts),
            reg::RIRBSIZE => u32::from(self.rirb_size),
            reg::DPLBASE => self.dp_base as u32 | u32::from(self.dp_on),
            reg::DPUBASE => (self.dp_base >> 32) as u32,
            o if o >= reg::SD_BASE => {
                let (i, rel) = (((o - reg::SD_BASE) / reg::SD_SIZE) as usize, (o - reg::SD_BASE) % reg::SD_SIZE);
                if i >= self.streams.len() {
                    return Some(0);
                }
                let st = &mut self.streams[i];
                match rel {
                    reg::sd::CTL => {
                        if st.srst_lag > 0 {
                            st.srst_lag -= 1;
                            u32::from(st.ctl | 1)
                        } else {
                            u32::from(st.ctl)
                        }
                    }
                    reg::sd::TAG => u32::from(st.tag),
                    reg::sd::STS => u32::from(st.sts | 0x20),
                    reg::sd::LPIB => st.lpib,
                    reg::sd::CBL => st.cbl,
                    reg::sd::LVI => u32::from(st.lvi),
                    reg::sd::FIFOS => 0x100,
                    reg::sd::FMT => u32::from(st.fmt),
                    reg::sd::BDPL => st.bdpl,
                    reg::sd::BDPU => st.bdpu,
                    _ => 0,
                }
            }
            _ => 0,
        })
    }

    fn write(&mut self, off: u64, width: u8, v: u32) -> bool {
        if off + u64::from(width) > self.bar_len {
            return false;
        }
        self.writes.push((off, width, v));
        use spec::reg;
        if self.gctl & 1 == 0 && off != reg::GCTL {
            // In reset, nothing but GCTL takes a write.
            return true;
        }
        match off {
            reg::GCTL => {
                if v & 1 == 0 {
                    if !self.stuck_out_of_reset {
                        self.gctl = 0;
                        self.controller_reset();
                    }
                } else if !self.stuck_in_reset {
                    if self.gctl & 1 == 0 {
                        self.statests = self.codecs.keys().fold(0, |a, k| a | (1 << k));
                    }
                    self.gctl = v & 0x101;
                }
            }
            reg::WAKEEN => self.wakeen = v as u16,
            reg::STATESTS => self.statests &= !(v as u16),
            reg::INTCTL => self.intctl = v,
            reg::CORBLBASE => self.corb_base = (self.corb_base & !0xffff_ffff) | u64::from(v),
            reg::CORBUBASE => self.corb_base = (self.corb_base & 0xffff_ffff) | (u64::from(v) << 32),
            reg::CORBWP => {
                self.corb_wp = v as u16 & 0xff;
                self.corb_run();
            }
            reg::CORBRP => {
                if v & 0x8000 != 0 {
                    self.corb_rp = if self.corbrp_handshake { 0x8000 } else { 0 };
                } else {
                    self.corb_rp &= 0xff;
                }
            }
            reg::CORBCTL => {
                self.corb_ctl = v as u8 & 3;
                self.corb_run();
            }
            reg::CORBSIZE => self.corb_size = (self.corb_size & 0xf0) | (v as u8 & 3),
            reg::RIRBLBASE => self.rirb_base = (self.rirb_base & !0xffff_ffff) | u64::from(v),
            reg::RIRBUBASE => self.rirb_base = (self.rirb_base & 0xffff_ffff) | (u64::from(v) << 32),
            reg::RIRBWP => {
                if v & 0x8000 != 0 {
                    self.rirb_wp = 0;
                }
            }
            reg::RINTCNT => self.rirb_cnt = v as u16 & 0xff,
            reg::RIRBCTL => self.rirb_ctl = v as u8 & 7,
            reg::RIRBSTS => {
                let old = self.rirb_sts;
                self.rirb_sts &= !(v as u8 & 5);
                if old & 1 != 0 && self.rirb_sts & 1 == 0 {
                    self.rirb_count = 0;
                    self.corb_run();
                }
            }
            reg::RIRBSIZE => self.rirb_size = (self.rirb_size & 0xf0) | (v as u8 & 3),
            reg::DPLBASE => {
                self.dp_base = (self.dp_base & !0xffff_ffff) | u64::from(v & !0x7f);
                self.dp_on = self.posbuf && v & 1 != 0;
            }
            reg::DPUBASE => self.dp_base = (self.dp_base & 0xffff_ffff) | (u64::from(v) << 32),
            o if o >= reg::SD_BASE => {
                let (i, rel) = (((o - reg::SD_BASE) / reg::SD_SIZE) as usize, (o - reg::SD_BASE) % reg::SD_SIZE);
                if i >= self.streams.len() {
                    return true;
                }
                match rel {
                    reg::sd::CTL => self.stream_ctl(i, v as u8),
                    reg::sd::TAG => self.streams[i].tag = v as u8,
                    reg::sd::STS => self.streams[i].sts &= !(v as u8 & spec::sdbits::STS_ALL),
                    reg::sd::CBL => self.streams[i].cbl = v,
                    reg::sd::LVI => self.streams[i].lvi = v as u16 & 0xff,
                    reg::sd::FMT => self.streams[i].fmt = v as u16,
                    reg::sd::BDPL => self.streams[i].bdpl = v & !0x7f,
                    reg::sd::BDPU => self.streams[i].bdpu = v,
                    _ => {}
                }
            }
            _ => {}
        }
        true
    }
}

/// Handles on one simulated controller.
#[derive(Clone)]
pub struct Sim(pub Rc<RefCell<Inner>>);

pub struct SimRegs(Rc<RefCell<Inner>>);
pub struct SimDma(Rc<RefCell<Inner>>);
pub struct SimClock(Rc<RefCell<Inner>>);
pub struct SimRouter(Rc<RefCell<Inner>>, pub bool);

impl Sim {
    /// A controller like QEMU's with these codecs at these addresses.
    pub fn new(codecs: impl IntoIterator<Item = (u8, SimCodec)>) -> Self {
        let mut inner = Inner::new();
        inner.codecs = codecs.into_iter().collect();
        inner.streams = (0..8).map(|_| SimStream::default()).collect();
        Sim(Rc::new(RefCell::new(inner)))
    }

    /// A controller that behaves as the specification says hardware does.
    pub fn hardware(codecs: impl IntoIterator<Item = (u8, SimCodec)>) -> Self {
        let s = Self::new(codecs);
        {
            let mut i = s.0.borrow_mut();
            i.rirb_stall = false;
            i.bcis_stall = false;
            i.lpib_survives_reset = false;
            i.regs_survive_reset = false;
            i.corbrp_handshake = false;
        }
        s
    }

    pub fn parts(&self) -> (SimRegs, SimDma, SimClock, SimRouter) {
        (SimRegs(self.0.clone()), SimDma(self.0.clone()), SimClock(self.0.clone()), SimRouter(self.0.clone(), true))
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        f(&mut self.0.borrow_mut())
    }

    pub fn codec<T>(&self, cad: u8, f: impl FnOnce(&mut SimCodec) -> T) -> T {
        f(self.0.borrow_mut().codecs.get_mut(&cad).expect("codec"))
    }

    /// Let stream `i` transfer up to `bytes` in the model's chunks; the bytes moved.
    pub fn run(&self, i: usize, bytes: u32) -> u32 {
        let mut inner = self.0.borrow_mut();
        let (mut left, mut total) = (bytes, 0);
        while left > 0 {
            let want = left.min(inner.chunk);
            let n = inner.xfer(i, want);
            total += n;
            left -= want;
            if n == 0 {
                break;
            }
        }
        total
    }

    /// Raise status bits on stream `i` (FIFO error, descriptor error).
    pub fn raise(&self, i: usize, bits: u8) {
        self.0.borrow_mut().streams[i].sts |= bits;
    }

    /// (ctl, tag, cbl, lvi, fmt, BDL address, lpib) of stream `i`.
    pub fn stream(&self, i: usize) -> (u8, u8, u32, u16, u16, u64, u32) {
        let inner = self.0.borrow();
        let s = &inner.streams[i];
        (s.ctl, s.tag, s.cbl, s.lvi, s.fmt, (u64::from(s.bdpu) << 32) | u64::from(s.bdpl), s.lpib)
    }

    /// Force stream `i`'s link position (a stale value from an earlier use).
    pub fn set_lpib(&self, i: usize, v: u32) {
        self.0.borrow_mut().streams[i].lpib = v;
    }

    pub fn mapped(&self) -> usize {
        self.0.borrow().pages.len()
    }

    /// Read device-visible memory as the device would (faults recorded).
    pub fn peek(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = alloc::vec![0u8; len];
        self.0.borrow_mut().dev_read(addr, &mut out).then_some(out)
    }

    pub fn in_reset(&self) -> bool {
        self.0.borrow().gctl & 1 == 0
    }
}

impl Regs for SimRegs {
    fn read8(&self, off: u64) -> Option<u8> {
        self.0.borrow_mut().read(off, 1).map(|v| v as u8)
    }
    fn read16(&self, off: u64) -> Option<u16> {
        self.0.borrow_mut().read(off, 2).map(|v| v as u16)
    }
    fn read32(&self, off: u64) -> Option<u32> {
        self.0.borrow_mut().read(off, 4)
    }
    fn write8(&mut self, off: u64, v: u8) -> bool {
        self.0.borrow_mut().write(off, 1, u32::from(v))
    }
    fn write16(&mut self, off: u64, v: u16) -> bool {
        self.0.borrow_mut().write(off, 2, u32::from(v))
    }
    fn write32(&mut self, off: u64, v: u32) -> bool {
        self.0.borrow_mut().write(off, 4, v)
    }
}

impl Dma for SimDma {
    type Shared = SimMem;

    fn alloc_page(&mut self) -> Option<u64> {
        let mut i = self.0.borrow_mut();
        if let Some(b) = i.alloc_budget.as_mut() {
            if *b == 0 {
                return None;
            }
            *b -= 1;
        }
        let iova = i.next_iova;
        i.next_iova += 4096;
        i.pages.insert(iova, Page::Own(alloc::vec![0u8; 4096]));
        Some(iova)
    }
    fn free_page(&mut self, iova: u64) {
        let mut i = self.0.borrow_mut();
        assert!(matches!(i.pages.remove(&iova), Some(Page::Own(_))), "free of a page that is not an own page");
    }
    fn read_u32(&self, iova: u64, off: u64) -> Option<u32> {
        let i = self.0.borrow();
        let Page::Own(p) = i.pages.get(&iova)? else { return None };
        if off % 4 != 0 || off + 4 > 4096 {
            return None;
        }
        Some(u32::from_le_bytes(p[off as usize..off as usize + 4].try_into().unwrap()))
    }
    fn write_u32(&mut self, iova: u64, off: u64, v: u32) -> bool {
        let mut i = self.0.borrow_mut();
        let Some(Page::Own(p)) = i.pages.get_mut(&iova) else { return false };
        if off % 4 != 0 || off + 4 > 4096 {
            return false;
        }
        p[off as usize..off as usize + 4].copy_from_slice(&v.to_le_bytes());
        true
    }
    fn write_u64(&mut self, iova: u64, off: u64, v: u64) -> bool {
        let mut i = self.0.borrow_mut();
        let Some(Page::Own(p)) = i.pages.get_mut(&iova) else { return false };
        if off % 8 != 0 || off + 8 > 4096 {
            return false;
        }
        p[off as usize..off as usize + 8].copy_from_slice(&v.to_le_bytes());
        true
    }
    fn map_shared(&mut self, mem: &SimMem, writable: bool) -> Option<u64> {
        let mut i = self.0.borrow_mut();
        if let Some(b) = i.alloc_budget.as_mut() {
            if *b == 0 {
                return None;
            }
            *b -= 1;
        }
        let iova = i.next_iova;
        for index in 0..mem.pages() {
            i.pages.insert(iova + index as u64 * 4096, Page::Shared { mem: mem.clone(), index, writable });
        }
        i.next_iova += mem.pages() as u64 * 4096;
        Some(iova)
    }
    fn unmap_shared(&mut self, iova: u64, pages: usize) -> bool {
        let mut i = self.0.borrow_mut();
        if i.unmap_fails {
            return false;
        }
        for index in 0..pages {
            let gone = i.pages.remove(&(iova + index as u64 * 4096));
            assert!(matches!(gone, Some(Page::Shared { .. })), "unmap of a page that is not a shared page");
        }
        true
    }
    fn mapped_pages(&self) -> usize {
        self.0.borrow().pages.len()
    }
}

impl Platform for SimClock {
    fn now_ns(&self) -> u64 {
        let mut i = self.0.borrow_mut();
        i.now += 1000;
        i.now
    }
}

impl InterruptRouter for SimRouter {
    fn route(&mut self, entry: u16) -> Option<u8> {
        if entry != 0 || !self.1 {
            return None;
        }
        self.0.borrow_mut().routed = true;
        Some(0x41)
    }
    fn release(&mut self) {
        let mut i = self.0.borrow_mut();
        i.routed = false;
        i.released = true;
    }
}
