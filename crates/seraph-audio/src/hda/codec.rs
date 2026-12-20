//! A codec's audio function group: the widget graph and the paths through
//! it.
//!
//! [`enumerate`] reads one codec through [`Verbs`] (root node, the first
//! audio function group, every widget's capabilities, connection list,
//! pin configuration, amplifiers and PCM parameters) and turns the graph
//! into **endpoints**: one per connected pin that has a route to a
//! converter of its direction.
//!
//! * A playback endpoint is an output-capable pin whose connection lists
//!   lead (through mixers and selectors) to an audio output converter.
//! * A capture endpoint is an input-capable pin that an audio input
//!   converter's connection lists lead to.
//!
//! Everything a codec says is bounded: at most [`MAX_WIDGETS`] widgets,
//! [`MAX_CONNS`] connections each, routes of at most [`MAX_DEPTH`] hops,
//! cycles never followed. A codec that lies about its node counts is
//! clamped, never trusted. Digital pins (S/PDIF, HDMI) are listed and
//! cannot be opened.

use alloc::vec::Vec;

use super::spec::{self, AmpCaps, PinConfig, device, param, pincap, pinctl, verb, verb4, verb12, wcap, widget};
use crate::{AudioError, Direction};

/// Most widgets read from one function group.
pub const MAX_WIDGETS: usize = 127;
/// Most connections kept per widget (ranges expanded).
pub const MAX_CONNS: usize = 32;
/// Most widgets on a route, pin and converter included.
pub const MAX_DEPTH: usize = 8;
/// Function groups examined under the root node.
pub const MAX_GROUPS: u8 = 8;
/// Most endpoints kept per codec.
pub const MAX_ENDPOINTS: usize = 16;

/// Commands to one codec.
pub trait Verbs {
    /// Send `verb` (20 bits) to node `nid`; the 32-bit response.
    fn verb(&mut self, nid: u8, verb: u32) -> Result<u32, AudioError>;
    /// Let the codec settle for `us` microseconds.
    fn delay_us(&mut self, us: u32);
}

/// One widget of the audio function group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Widget {
    /// Node id.
    pub nid: u8,
    /// Audio widget capabilities.
    pub caps: u32,
    /// Connection list (node ids), ranges expanded.
    pub conns: Vec<u8>,
    /// Pin capabilities (pins only).
    pub pin_caps: u32,
    /// Configuration default (pins only).
    pub config: PinConfig,
    /// Input amplifier capabilities (0 without one).
    pub amp_in: AmpCaps,
    /// Output amplifier capabilities (0 without one).
    pub amp_out: AmpCaps,
    /// Supported PCM sizes and rates (converters only).
    pub pcm: u32,
    /// Supported stream formats (converters only).
    pub formats: u32,
}

impl Widget {
    /// Widget type (a [`widget`] value).
    pub const fn kind(&self) -> u8 {
        ((self.caps >> 20) & 0xf) as u8
    }
    /// Channels the widget carries.
    pub const fn channels(&self) -> u8 {
        ((((self.caps >> 13) & 7) << 1) | (self.caps & 1)) as u8 + 1
    }
    /// Digital (S/PDIF, HDMI, DisplayPort).
    pub const fn digital(&self) -> bool {
        self.caps & wcap::DIGITAL != 0
    }
}

/// One widget on a route, with what configuring it needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    /// Node id.
    pub nid: u8,
    /// Index, in this widget's connection list, of the next hop.
    pub via: u8,
    /// Entries in this widget's connection list.
    pub conns: u8,
    /// Widget type.
    pub kind: u8,
    /// Audio widget capabilities.
    pub caps: u32,
    /// Input amplifier.
    pub amp_in: AmpCaps,
    /// Output amplifier.
    pub amp_out: AmpCaps,
}

/// What an endpoint's pin is, from its configuration default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Anything else.
    Other = 0,
    /// Line out.
    LineOut = 1,
    /// Built-in speaker.
    Speaker = 2,
    /// Headphone jack.
    Headphone = 3,
    /// Line in.
    LineIn = 4,
    /// Microphone.
    Microphone = 5,
    /// S/PDIF, HDMI or another digital link (listed only).
    Digital = 6,
}

/// Whether something is plugged into an endpoint's pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Jack {
    /// The pin cannot tell.
    Unknown = 0,
    /// A fixed device (internal speaker, internal microphone).
    Fixed = 1,
    /// The pin detects presence: ask with [`presence`].
    Detect = 2,
}

/// A pin with a route to a converter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Playback or capture.
    pub direction: Direction,
    /// What the pin is.
    pub kind: Kind,
    /// The pin complex.
    pub pin: u8,
    /// The converter (DAC or ADC).
    pub converter: u8,
    /// The route, sink first: pin .. DAC for playback, ADC .. pin for capture.
    pub route: Vec<Hop>,
    /// Supported rates: bit `i` = [`spec::RATES`]`[i]`.
    pub rates: u32,
    /// Supported sample sizes: bit `i` = [`spec::SIZES`]`[i]`.
    pub sizes: u32,
    /// Most channels.
    pub channels: u8,
    /// Presence detection.
    pub jack: Jack,
    /// Pin capabilities.
    pub pin_caps: u32,
    /// The pin's configuration default.
    pub config: PinConfig,
}

impl Endpoint {
    /// Whether the converter takes `rate` at `bits` per sample.
    pub fn supports(&self, rate: u32, bits: u8, channels: u8) -> bool {
        let rate_ok = spec::RATES.iter().position(|r| *r == rate).is_some_and(|i| self.rates & (1 << i) != 0);
        let size_ok = spec::SIZES.iter().position(|b| *b == bits).is_some_and(|i| self.sizes & (1 << i) != 0);
        rate_ok && size_ok && channels >= 1 && channels <= self.channels
    }
}

/// One codec's audio function group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Codec {
    /// Codec address on the link.
    pub addr: u8,
    /// Vendor (31:16) and device (15:0) id.
    pub vendor: u32,
    /// Revision id.
    pub revision: u32,
    /// The audio function group's node.
    pub afg: u8,
    /// Its widgets, in node order.
    pub widgets: Vec<Widget>,
    /// Playback endpoints, then capture endpoints, each in pin order.
    pub endpoints: Vec<Endpoint>,
    /// Widgets whose connection list was long-form or malformed (ignored).
    pub skipped_lists: u32,
}

impl Codec {
    /// Widgets of type `kind`.
    pub fn count(&self, kind: u8) -> usize {
        self.widgets.iter().filter(|w| w.kind() == kind).count()
    }
}

fn get(v: &mut impl Verbs, nid: u8, id: u8) -> Result<u32, AudioError> {
    v.verb(nid, verb12(verb::GET_PARAM, id))
}

/// First node and node count under `nid`, clamped to node ids 1..=127.
fn nodes(v: &mut impl Verbs, nid: u8) -> Result<(u8, u8), AudioError> {
    let r = get(v, nid, param::NODE_COUNT)?;
    let (start, count) = ((r >> 16) & 0xff, r & 0xff);
    if start == 0 || start > 127 {
        return Ok((0, 0));
    }
    Ok((start as u8, count.min(128 - start) as u8))
}

/// The connection list of `nid` (`None`: long form or inconsistent).
fn connections(v: &mut impl Verbs, nid: u8) -> Result<Option<Vec<u8>>, AudioError> {
    let len = get(v, nid, param::CONN_LEN)?;
    if len & 0x80 != 0 {
        return Ok(None);
    }
    let n = (len & 0x7f) as usize;
    let mut out: Vec<u8> = Vec::new();
    let mut prev: Option<u8> = None;
    let mut i = 0;
    while i < n && out.len() < MAX_CONNS {
        let r = v.verb(nid, verb12(verb::GET_CONN_LIST, i as u8))?;
        for k in 0..4 {
            if i + k >= n {
                break;
            }
            let e = (r >> (8 * k)) as u8;
            let (range, id) = (e & 0x80 != 0, e & 0x7f);
            if id == 0 {
                return Ok(None);
            }
            match (range, prev) {
                // A range needs a start below its end.
                (true, Some(p)) if p < id => {
                    for x in p + 1..=id {
                        if out.len() < MAX_CONNS {
                            out.push(x);
                        }
                    }
                }
                (true, _) => return Ok(None),
                (false, _) => {
                    if out.len() < MAX_CONNS {
                        out.push(id);
                    }
                }
            }
            prev = Some(id);
        }
        i += 4;
    }
    Ok(Some(out))
}

fn find(widgets: &[Widget], nid: u8) -> Option<&Widget> {
    widgets.iter().find(|w| w.nid == nid)
}

fn hop(w: &Widget, via: u8) -> Hop {
    Hop {
        nid: w.nid,
        via,
        conns: w.conns.len() as u8,
        kind: w.kind(),
        caps: w.caps,
        amp_in: w.amp_in,
        amp_out: w.amp_out,
    }
}

/// Depth-first search along connection lists from `from` to a widget
/// `accept` takes, through mixers and selectors only. `dead` remembers
/// the nodes already searched without success, so a hostile graph costs
/// one visit per widget, not one per path.
fn route(
    widgets: &[Widget],
    from: &Widget,
    accept: &dyn Fn(&Widget) -> bool,
    path: &mut Vec<Hop>,
    dead: &mut u128,
) -> bool {
    if path.len() + 1 >= MAX_DEPTH {
        return false;
    }
    for (i, next) in from.conns.iter().enumerate() {
        let Some(w) = find(widgets, *next) else { continue };
        if path.iter().any(|h| h.nid == w.nid) || w.nid == from.nid || *dead & (1 << w.nid) != 0 {
            continue;
        }
        path.push(hop(from, i as u8));
        if accept(w) {
            path.push(hop(w, 0));
            return true;
        }
        if matches!(w.kind(), widget::MIXER | widget::SELECTOR) {
            if route(widgets, w, accept, path, dead) {
                return true;
            }
            *dead |= 1 << w.nid;
        }
        path.pop();
    }
    false
}

fn kind_of(config: PinConfig, digital: bool, output: bool) -> Kind {
    if digital {
        return Kind::Digital;
    }
    match (config.device(), output) {
        (device::LINE_OUT, true) => Kind::LineOut,
        (device::SPEAKER, true) => Kind::Speaker,
        (device::HP_OUT, true) => Kind::Headphone,
        (device::SPDIF_OUT | device::DIGITAL_OUT, true) => Kind::Digital,
        (device::LINE_IN, false) => Kind::LineIn,
        (device::MIC_IN, false) => Kind::Microphone,
        (device::SPDIF_IN | device::DIGITAL_IN, false) => Kind::Digital,
        _ => Kind::Other,
    }
}

fn jack_of(w: &Widget) -> Jack {
    if w.config.connectivity() == 2 {
        Jack::Fixed
    } else if w.pin_caps & pincap::PRESENCE != 0 && !w.config.no_presence() {
        Jack::Detect
    } else {
        Jack::Unknown
    }
}

fn endpoint(direction: Direction, pin: &Widget, conv: &Widget, route: Vec<Hop>) -> Endpoint {
    let output = direction == Direction::Playback;
    Endpoint {
        direction,
        kind: kind_of(pin.config, pin.digital() || conv.digital(), output),
        pin: pin.nid,
        converter: conv.nid,
        route,
        rates: conv.pcm & 0xfff,
        sizes: (conv.pcm >> 16) & 0x1f,
        channels: conv.channels(),
        jack: jack_of(pin),
        pin_caps: pin.pin_caps,
        config: pin.config,
    }
}

/// Build the endpoints of a widget graph.
pub fn endpoints(widgets: &[Widget]) -> Vec<Endpoint> {
    let mut out: Vec<Endpoint> = Vec::new();
    let pcm = |w: &Widget| w.formats & 1 != 0 && w.pcm & 0xfff != 0 && w.pcm & (0x1f << 16) != 0;
    let pins = |cap: u32| {
        widgets.iter().filter(move |w| w.kind() == widget::PIN && w.pin_caps & cap != 0 && !w.config.unconnected())
    };
    // Playback: from each output pin towards a DAC, an unused one first.
    for pin in pins(pincap::OUTPUT) {
        if out.len() >= MAX_ENDPOINTS {
            break;
        }
        // An input device on a pin that could also drive is a capture pin.
        if pin.pin_caps & pincap::INPUT != 0 && pin.config.device() >= device::LINE_IN {
            continue;
        }
        for fresh in [true, false] {
            let mut path = Vec::new();
            let used = |nid: u8| out.iter().any(|e| e.direction == Direction::Playback && e.converter == nid);
            let accept = |w: &Widget| w.kind() == widget::OUTPUT && pcm(w) && (!fresh || !used(w.nid));
            if route(widgets, pin, &accept, &mut path, &mut 0) {
                let conv = path.last().and_then(|h| find(widgets, h.nid)).cloned();
                if let Some(conv) = conv {
                    out.push(endpoint(Direction::Playback, pin, &conv, path));
                }
                break;
            }
        }
    }
    // Capture: from each ADC towards the pin, an unused ADC first.
    for pin in pins(pincap::INPUT) {
        if out.len() >= MAX_ENDPOINTS {
            break;
        }
        if pin.pin_caps & pincap::OUTPUT != 0 && pin.config.device() < device::LINE_IN {
            continue;
        }
        'pin: for fresh in [true, false] {
            for adc in widgets.iter().filter(|w| w.kind() == widget::INPUT && pcm(w)) {
                if fresh && out.iter().any(|e| e.direction == Direction::Capture && e.converter == adc.nid) {
                    continue;
                }
                let mut path = Vec::new();
                let accept = |w: &Widget| w.nid == pin.nid;
                if route(widgets, adc, &accept, &mut path, &mut 0) {
                    out.push(endpoint(Direction::Capture, pin, adc, path));
                    break 'pin;
                }
            }
        }
    }
    out
}

/// Read the codec at address `addr`.
pub fn enumerate(v: &mut impl Verbs, addr: u8) -> Result<Codec, AudioError> {
    let vendor = get(v, 0, param::VENDOR_ID)?;
    if vendor == 0 || vendor == u32::MAX {
        return Err(AudioError::Codec("no vendor id"));
    }
    let revision = get(v, 0, param::REVISION)?;
    let (start, count) = nodes(v, 0)?;
    let mut afg = None;
    for nid in start..start.saturating_add(count.min(MAX_GROUPS)) {
        if get(v, nid, param::FG_TYPE)? & 0xff == 1 {
            afg = Some(nid);
            break;
        }
    }
    let afg = afg.ok_or(AudioError::Codec("no audio function group"))?;
    power_up(v, afg)?;
    let fg_pcm = get(v, afg, param::PCM)?;
    let fg_formats = get(v, afg, param::STREAM_FORMATS)?;
    let fg_in = get(v, afg, param::AMP_IN)?;
    let fg_out = get(v, afg, param::AMP_OUT)?;
    let (start, count) = nodes(v, afg)?;
    let mut widgets: Vec<Widget> = Vec::new();
    let mut skipped_lists = 0;
    for nid in (start..start.saturating_add(count)).take(MAX_WIDGETS) {
        let caps = get(v, nid, param::WIDGET_CAPS)?;
        let kind = ((caps >> 20) & 0xf) as u8;
        let mut w = Widget {
            nid,
            caps,
            conns: Vec::new(),
            pin_caps: 0,
            config: PinConfig(0),
            amp_in: AmpCaps(0),
            amp_out: AmpCaps(0),
            pcm: 0,
            formats: 0,
        };
        if caps & wcap::CONN_LIST != 0 {
            match connections(v, nid)? {
                Some(c) => w.conns = c,
                None => skipped_lists += 1,
            }
        }
        if kind == widget::PIN {
            w.pin_caps = get(v, nid, param::PIN_CAPS)?;
            w.config = PinConfig(v.verb(nid, verb12(verb::GET_CONFIG, 0))?);
        }
        let over = caps & wcap::AMP_OVERRIDE != 0;
        if caps & wcap::IN_AMP != 0 {
            w.amp_in = AmpCaps(if over { get(v, nid, param::AMP_IN)? } else { fg_in });
        }
        if caps & wcap::OUT_AMP != 0 {
            w.amp_out = AmpCaps(if over { get(v, nid, param::AMP_OUT)? } else { fg_out });
        }
        if matches!(kind, widget::OUTPUT | widget::INPUT) {
            let (mut pcm, mut formats) = (fg_pcm, fg_formats);
            if caps & wcap::FORMAT_OVERRIDE != 0 {
                let (p, f) = (get(v, nid, param::PCM)?, get(v, nid, param::STREAM_FORMATS)?);
                if p != 0 {
                    pcm = p;
                }
                if f != 0 {
                    formats = f;
                }
            }
            w.pcm = pcm;
            w.formats = formats;
        }
        widgets.push(w);
    }
    let endpoints = endpoints(&widgets);
    Ok(Codec { addr, vendor, revision, afg, widgets, endpoints, skipped_lists })
}

/// Put node `nid` in D0 and wait (at most 10 ms) until it says so.
fn power_up(v: &mut impl Verbs, nid: u8) -> Result<(), AudioError> {
    v.verb(nid, verb12(verb::SET_POWER, 0))?;
    for _ in 0..10 {
        // Bits 7:4 = the actual state.
        if (v.verb(nid, verb12(verb::GET_POWER, 0))? >> 4) & 0xf == 0 {
            return Ok(());
        }
        v.delay_us(1000);
    }
    Err(AudioError::Codec("function group stays powered down"))
}

/// Program `ep`'s route for a stream: power, selectors, amplifiers at
/// 0 dB and unmuted, the pin's direction, and the converter's format and
/// stream tag (channel 0). The converter must read the format back.
pub fn configure(v: &mut impl Verbs, afg: u8, ep: &Endpoint, format: u16, tag: u8) -> Result<(), AudioError> {
    if ep.kind == Kind::Digital {
        return Err(AudioError::NotSupported("digital endpoint"));
    }
    power_up(v, afg)?;
    let playback = ep.direction == Direction::Playback;
    let last = ep.route.len().saturating_sub(1);
    for (i, h) in ep.route.iter().enumerate() {
        if h.caps & wcap::POWER != 0 {
            v.verb(h.nid, verb12(verb::SET_POWER, 0))?;
        }
        let is_pin = h.kind == widget::PIN;
        if i < last {
            // Choose the input that leads on (a mixer sums all of its inputs).
            if h.conns > 1 && h.kind != widget::MIXER {
                v.verb(h.nid, verb12(verb::SET_CONN_SELECT, h.via))?;
            }
            if h.caps & wcap::IN_AMP != 0 && !is_pin {
                let pay = spec::amp_payload(false, true, h.via, false, h.amp_in.offset());
                v.verb(h.nid, verb4(verb::SET_AMP, pay))?;
            }
        }
        // A capture pin is a source: its own amplifier is the input one.
        if is_pin && !playback {
            if h.caps & wcap::IN_AMP != 0 {
                let pay = spec::amp_payload(false, true, 0, false, h.amp_in.offset());
                v.verb(h.nid, verb4(verb::SET_AMP, pay))?;
            }
        } else if h.caps & wcap::OUT_AMP != 0 {
            let pay = spec::amp_payload(true, false, 0, false, h.amp_out.offset());
            v.verb(h.nid, verb4(verb::SET_AMP, pay))?;
        }
    }
    let ctl = if playback {
        let hp = ep.kind == Kind::Headphone && ep.pin_caps & pincap::HEADPHONE != 0;
        pinctl::OUT_EN | if hp { pinctl::HP_EN } else { 0 }
    } else {
        let vref = match ep.kind {
            Kind::Microphone if ep.pin_caps & pincap::VREF_80 != 0 => pinctl::VREF_80,
            Kind::Microphone if ep.pin_caps & pincap::VREF_50 != 0 => pinctl::VREF_50,
            _ => 0,
        };
        pinctl::IN_EN | vref
    };
    v.verb(ep.pin, verb12(verb::SET_PIN_CTL, ctl))?;
    if playback && ep.pin_caps & pincap::EAPD != 0 {
        v.verb(ep.pin, verb12(verb::SET_EAPD, 0x02))?;
    }
    v.verb(ep.converter, verb4(verb::SET_FORMAT, format))?;
    if v.verb(ep.converter, verb4(verb::GET_FORMAT, 0))? & 0xffff != u32::from(format) {
        return Err(AudioError::Codec("converter refused the format"));
    }
    v.verb(ep.converter, verb12(verb::SET_STREAM, (tag & 0xf) << 4))?;
    Ok(())
}

/// Take `ep`'s converter off its stream and switch the pin off.
pub fn release(v: &mut impl Verbs, ep: &Endpoint) -> Result<(), AudioError> {
    v.verb(ep.converter, verb12(verb::SET_STREAM, 0))?;
    v.verb(ep.pin, verb12(verb::SET_PIN_CTL, 0))?;
    Ok(())
}

/// Whether something is plugged into `ep`'s pin (`None` if it cannot tell).
pub fn presence(v: &mut impl Verbs, ep: &Endpoint) -> Result<Option<bool>, AudioError> {
    match ep.jack {
        Jack::Fixed => Ok(Some(true)),
        Jack::Unknown => Ok(None),
        Jack::Detect => {
            if ep.pin_caps & pincap::TRIGGER != 0 {
                v.verb(ep.pin, verb12(verb::SET_PIN_SENSE, 0))?;
            }
            Ok(Some(v.verb(ep.pin, verb12(verb::GET_PIN_SENSE, 0))? >> 31 != 0))
        }
    }
}
