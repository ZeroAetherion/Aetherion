//! USB Audio Class 2.0: the descriptors, the class requests and (in
//! [`stream`]) the isochronous stream state machine.
//!
//! [`parse`] reads a configuration descriptor and returns every UAC2 audio
//! function in it: the interface association, the AudioControl interface's
//! clock entities (sources, selectors, multipliers), terminals, feature
//! units and the other units (kept for the topology only), and every
//! AudioStreaming interface's alternate settings (the class-specific
//! general descriptor, Format Type I, the isochronous data endpoint with
//! its class-specific descriptor and an optional feedback endpoint).
//!
//! The parser is **strict**: every `bLength` is checked against the layout
//! of its descriptor, entity IDs are non-zero and unique, every reference
//! (a source, a clock, a terminal link) names an entity of the right kind,
//! a clock path that loops is refused, and counts are bounded. Anything
//! else is `UsbError::BadDescriptor` with the reason; nothing panics and
//! nothing is guessed. What the class allows but this driver does not use
//! (MIDI streaming interfaces, Type II / III / IV formats, encoder and
//! decoder descriptors, unknown class-specific subtypes) is skipped and
//! counted.
//!
//! Like Linux, a UAC2 function without an interface association is
//! refused: the association is what ties the streaming interfaces to their
//! control interface.

pub mod stream;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use seraph_usb::UsbError;
use seraph_usb::spec::{ep_type, speed, usb};

/// Class, subclass, protocol and descriptor codes.
pub mod code {
    /// Interface association descriptor type.
    pub const IAD: u8 = 0x0b;
    /// The audio class.
    pub const CLASS_AUDIO: u8 = 0x01;
    /// AudioControl subclass.
    pub const SUB_CONTROL: u8 = 0x01;
    /// AudioStreaming subclass.
    pub const SUB_STREAMING: u8 = 0x02;
    /// MIDIStreaming subclass.
    pub const SUB_MIDI: u8 = 0x03;
    /// `IP_VERSION_02_00` / `AF_VERSION_02_00`.
    pub const PROTOCOL_V2: u8 = 0x20;
    /// Class-specific interface descriptor type.
    pub const CS_INTERFACE: u8 = 0x24;
    /// Class-specific endpoint descriptor type.
    pub const CS_ENDPOINT: u8 = 0x25;
    /// `bcdADC` of UAC 2.0.
    pub const ADC_2_0: u16 = 0x0200;

    /// AudioControl descriptor subtypes.
    pub mod ac {
        /// HEADER.
        pub const HEADER: u8 = 0x01;
        /// INPUT_TERMINAL.
        pub const INPUT_TERMINAL: u8 = 0x02;
        /// OUTPUT_TERMINAL.
        pub const OUTPUT_TERMINAL: u8 = 0x03;
        /// MIXER_UNIT.
        pub const MIXER_UNIT: u8 = 0x04;
        /// SELECTOR_UNIT.
        pub const SELECTOR_UNIT: u8 = 0x05;
        /// FEATURE_UNIT.
        pub const FEATURE_UNIT: u8 = 0x06;
        /// EFFECT_UNIT.
        pub const EFFECT_UNIT: u8 = 0x07;
        /// PROCESSING_UNIT.
        pub const PROCESSING_UNIT: u8 = 0x08;
        /// EXTENSION_UNIT.
        pub const EXTENSION_UNIT: u8 = 0x09;
        /// CLOCK_SOURCE.
        pub const CLOCK_SOURCE: u8 = 0x0a;
        /// CLOCK_SELECTOR.
        pub const CLOCK_SELECTOR: u8 = 0x0b;
        /// CLOCK_MULTIPLIER.
        pub const CLOCK_MULTIPLIER: u8 = 0x0c;
        /// SAMPLE_RATE_CONVERTER.
        pub const SAMPLE_RATE_CONVERTER: u8 = 0x0d;
    }

    /// AudioStreaming descriptor subtypes.
    pub mod as_ {
        /// AS_GENERAL.
        pub const GENERAL: u8 = 0x01;
        /// FORMAT_TYPE.
        pub const FORMAT_TYPE: u8 = 0x02;
        /// ENCODER.
        pub const ENCODER: u8 = 0x03;
        /// DECODER.
        pub const DECODER: u8 = 0x04;
        /// Class-specific endpoint subtype EP_GENERAL.
        pub const EP_GENERAL: u8 = 0x01;
        /// `FORMAT_TYPE_I`.
        pub const FORMAT_TYPE_I: u8 = 0x01;
        /// `bmFormats` bit 0: PCM.
        pub const FORMAT_PCM: u32 = 1;
    }

    /// Terminal types.
    pub mod terminal {
        /// USB streaming: the terminal an AudioStreaming interface links to.
        pub const USB_STREAMING: u16 = 0x0101;
        /// Generic speaker.
        pub const SPEAKER: u16 = 0x0301;
        /// Headphones.
        pub const HEADPHONES: u16 = 0x0302;
        /// Generic microphone.
        pub const MICROPHONE: u16 = 0x0201;
        /// Headset (bidirectional).
        pub const HEADSET: u16 = 0x0402;
        /// Analog line connector.
        pub const LINE: u16 = 0x0603;
        /// S/PDIF.
        pub const SPDIF: u16 = 0x0605;

        /// A name for the terminal type's family.
        pub const fn name(kind: u16) -> &'static str {
            match kind {
                USB_STREAMING => "USB streaming",
                SPEAKER => "speaker",
                HEADPHONES => "headphones",
                MICROPHONE => "microphone",
                HEADSET => "headset",
                LINE => "line",
                SPDIF => "S/PDIF",
                _ => match kind >> 8 {
                    0x01 => "USB",
                    0x02 => "input",
                    0x03 => "output",
                    0x04 => "bidirectional",
                    0x05 => "telephony",
                    0x06 => "external",
                    0x07 => "embedded",
                    _ => "terminal",
                },
            }
        }
    }
}

/// Most audio functions kept per configuration.
pub const MAX_FUNCTIONS: usize = 4;
/// Most entities (clocks, terminals, units) per function.
pub const MAX_ENTITIES: usize = 64;
/// Most streaming interfaces per function.
pub const MAX_STREAMS: usize = 16;
/// Most alternate settings kept per streaming interface.
pub const MAX_ALTS: usize = 32;
/// How far a clock path or a signal path is followed.
pub const MAX_DEPTH: usize = 8;

const fn bad<T>(why: &'static str) -> Result<T, UsbError> {
    Err(UsbError::BadDescriptor(why))
}

/// How the host may use a control (two bits of a `bmControls` field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Not present (0b00; the reserved 0b10 reads as this).
    None,
    /// Readable only (0b01).
    Read,
    /// Host programmable (0b11).
    ReadWrite,
}

impl Access {
    /// Control number `index` (0-based) of `controls`.
    pub const fn of(controls: u32, index: u32) -> Access {
        match (controls >> (index * 2)) & 3 {
            1 => Access::Read,
            3 => Access::ReadWrite,
            _ => Access::None,
        }
    }

    /// Whether the control can be read.
    pub const fn readable(self) -> bool {
        !matches!(self, Access::None)
    }

    /// Whether the control can be set.
    pub const fn writable(self) -> bool {
        matches!(self, Access::ReadWrite)
    }
}

/// What kind of clock a source is (`bmAttributes` bits 1:0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockKind {
    /// An external clock (S/PDIF, word clock).
    External,
    /// Internal, one fixed frequency.
    Fixed,
    /// Internal, variable.
    Variable,
    /// Internal, programmable.
    Programmable,
}

/// A clock source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSource {
    /// Entity ID.
    pub id: u8,
    /// `bmAttributes`.
    pub attributes: u8,
    /// `bmControls`: frequency (bits 1:0), validity (bits 3:2).
    pub controls: u8,
    /// The terminal the clock belongs to (0: none).
    pub terminal: u8,
}

impl ClockSource {
    /// The clock's kind.
    pub const fn kind(&self) -> ClockKind {
        match self.attributes & 3 {
            0 => ClockKind::External,
            1 => ClockKind::Fixed,
            2 => ClockKind::Variable,
            _ => ClockKind::Programmable,
        }
    }

    /// Whether the clock is synchronized to the start of frame.
    pub const fn sof_synced(&self) -> bool {
        self.attributes & 4 != 0
    }

    /// The sampling-frequency control.
    pub const fn frequency(&self) -> Access {
        Access::of(self.controls as u32, 0)
    }

    /// The clock-validity control.
    pub const fn validity(&self) -> Access {
        Access::of(self.controls as u32, 1)
    }
}

/// A clock selector: one of `sources` drives its output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockSelector {
    /// Entity ID.
    pub id: u8,
    /// The clock entities on its input pins (pin 1 first).
    pub sources: Vec<u8>,
    /// `bmControls`: the selector control (bits 1:0).
    pub controls: u8,
}

impl ClockSelector {
    /// The selector control.
    pub const fn selector(&self) -> Access {
        Access::of(self.controls as u32, 0)
    }
}

/// A clock multiplier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockMultiplier {
    /// Entity ID.
    pub id: u8,
    /// The clock entity it multiplies.
    pub source: u8,
    /// `bmControls`: numerator (bits 1:0), denominator (bits 3:2).
    pub controls: u8,
}

/// A clock entity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clock {
    /// A source.
    Source(ClockSource),
    /// A selector.
    Selector(ClockSelector),
    /// A multiplier.
    Multiplier(ClockMultiplier),
}

impl Clock {
    /// The entity ID.
    pub fn id(&self) -> u8 {
        match self {
            Clock::Source(c) => c.id,
            Clock::Selector(c) => c.id,
            Clock::Multiplier(c) => c.id,
        }
    }
}

/// An input terminal: where audio enters the function (a microphone, or
/// the USB OUT stream).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputTerminal {
    /// Entity ID.
    pub id: u8,
    /// `wTerminalType`.
    pub kind: u16,
    /// The output terminal it forms a pair with (0: none).
    pub assoc: u8,
    /// Its clock entity.
    pub clock: u8,
    /// Channels in its output cluster.
    pub channels: u8,
    /// `bmChannelConfig`.
    pub channel_config: u32,
    /// `bmControls`.
    pub controls: u16,
}

/// An output terminal: where audio leaves the function (a speaker, or the
/// USB IN stream).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputTerminal {
    /// Entity ID.
    pub id: u8,
    /// `wTerminalType`.
    pub kind: u16,
    /// The input terminal it forms a pair with (0: none).
    pub assoc: u8,
    /// The unit or terminal feeding it.
    pub source: u8,
    /// Its clock entity.
    pub clock: u8,
    /// `bmControls`.
    pub controls: u16,
}

/// A feature unit: mute, volume and the like, per channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeatureUnit {
    /// Entity ID.
    pub id: u8,
    /// The unit or terminal feeding it.
    pub source: u8,
    /// `bmaControls`: entry 0 is the master channel, entry n channel n.
    pub controls: Vec<u32>,
}

impl FeatureUnit {
    /// The mute control of `channel` (0: master).
    pub fn mute(&self, channel: u8) -> Access {
        self.controls.get(usize::from(channel)).map_or(Access::None, |&c| Access::of(c, 0))
    }

    /// The volume control of `channel` (0: master).
    pub fn volume(&self, channel: u8) -> Access {
        self.controls.get(usize::from(channel)).map_or(Access::None, |&c| Access::of(c, 1))
    }

    /// Logical channels (not counting the master).
    pub fn channels(&self) -> u8 {
        (self.controls.len() - 1) as u8
    }
}

/// Any other unit (mixer, selector, effect, processing, extension, sample
/// rate converter): kept for the topology only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// Entity ID.
    pub id: u8,
    /// Its descriptor subtype ([`code::ac`]).
    pub kind: u8,
    /// The units or terminals feeding it.
    pub sources: Vec<u8>,
}

/// How an isochronous data endpoint is clocked (`bmAttributes` bits 3:2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sync {
    /// No synchronization (feedback endpoints).
    None,
    /// The device's own clock: the host follows it (feedback for playback).
    Asynchronous,
    /// The device follows the host's data rate.
    Adaptive,
    /// Locked to the start of frame.
    Synchronous,
}

/// An isochronous endpoint of a streaming alternate setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoEndpoint {
    /// `bEndpointAddress` (bit 7: IN).
    pub address: u8,
    /// `bmAttributes`.
    pub attributes: u8,
    /// Bytes per transaction (`wMaxPacketSize` bits 10:0).
    pub max_packet: u16,
    /// Transactions per microframe, 1..=3 (high-speed high bandwidth).
    pub transactions: u8,
    /// `bInterval`, 1..=16: the service interval is `2^(bInterval - 1)`
    /// frames (full speed) or microframes.
    pub interval: u8,
    /// The SuperSpeed companion's `wBytesPerInterval`, when it has one.
    pub bytes_per_interval: Option<u16>,
}

impl IsoEndpoint {
    /// Whether the device sends on it.
    pub const fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }

    /// Its synchronization type.
    pub const fn sync(&self) -> Sync {
        match (self.attributes >> 2) & 3 {
            0 => Sync::None,
            1 => Sync::Asynchronous,
            2 => Sync::Adaptive,
            _ => Sync::Synchronous,
        }
    }

    /// Whether it is an explicit feedback endpoint.
    pub const fn is_feedback(&self) -> bool {
        (self.attributes >> 4) & 3 == 1
    }

    /// Whether it is a data endpoint that doubles as implicit feedback.
    pub const fn implicit_feedback(&self) -> bool {
        (self.attributes >> 4) & 3 == 2
    }

    /// Most bytes one service interval carries.
    pub const fn interval_bytes(&self) -> u32 {
        match self.bytes_per_interval {
            Some(b) => b as u32,
            None => self.max_packet as u32 * self.transactions as u32,
        }
    }

    /// The service interval in 125 us microframes at device speed `s`.
    pub const fn microframes(&self, s: u8) -> u32 {
        let exp = (self.interval - 1) as u32;
        if s == speed::FULL || s == speed::LOW { 8 << exp } else { 1 << exp }
    }

    /// The xHCI endpoint type for its endpoint context.
    pub const fn xhci_type(&self) -> u32 {
        if self.is_in() { ep_type::ISOCH_IN } else { ep_type::ISOCH_OUT }
    }

    /// The xHCI interval exponent (125 us * 2^n) at device speed `s`.
    pub const fn xhci_interval(&self, s: u8) -> u8 {
        let exp = self.interval - 1;
        if s == speed::FULL || s == speed::LOW { exp + 3 } else { exp }
    }

    /// Its device context index.
    pub const fn dci(&self) -> u8 {
        seraph_usb::spec::ctx::dci(self.address)
    }
}

/// One usable alternate setting of a streaming interface: Type I PCM (or
/// another Type I format) on one isochronous data endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltSetting {
    /// `bAlternateSetting` (never 0).
    pub alt: u8,
    /// The USB streaming terminal it carries (`bTerminalLink`).
    pub terminal: u8,
    /// The AS general descriptor's `bmControls`.
    pub controls: u8,
    /// `bmFormats` (bit 0: PCM).
    pub formats: u32,
    /// Channels.
    pub channels: u8,
    /// `bmChannelConfig`.
    pub channel_config: u32,
    /// Bytes per sample on the wire, 1..=4.
    pub subslot: u8,
    /// Valid bits per sample, at most `subslot * 8`.
    pub bits: u8,
    /// The data endpoint.
    pub data: IsoEndpoint,
    /// The class-specific endpoint's MaxPacketsOnly attribute.
    pub max_packets_only: bool,
    /// The class-specific endpoint's `bmControls`.
    pub endpoint_controls: u8,
    /// `bLockDelayUnits` (1: milliseconds, 2: decoded PCM samples).
    pub lock_delay_units: u8,
    /// `wLockDelay`.
    pub lock_delay: u16,
    /// The explicit feedback endpoint, when the setting has one.
    pub feedback: Option<IsoEndpoint>,
}

impl AltSetting {
    /// Whether the setting carries PCM.
    pub const fn pcm(&self) -> bool {
        self.formats & code::as_::FORMAT_PCM != 0
    }

    /// Bytes per frame on the wire.
    pub const fn frame_bytes(&self) -> u32 {
        self.subslot as u32 * self.channels as u32
    }

    /// Most whole frames one service interval carries.
    pub const fn interval_frames(&self) -> u32 {
        self.data.interval_bytes() / self.frame_bytes()
    }
}

/// An AudioStreaming interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamInterface {
    /// `bInterfaceNumber`.
    pub interface: u8,
    /// Which way its samples go.
    pub direction: crate::Direction,
    /// Its usable alternate settings, in descriptor order.
    pub alts: Vec<AltSetting>,
    /// Alternate settings left out: not Format Type I, or without an
    /// endpoint.
    pub skipped: u8,
}

/// One UAC2 audio function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioFunction {
    /// The association's first interface: the AudioControl interface.
    pub control: u8,
    /// Interfaces in the association.
    pub interfaces: u8,
    /// `bCategory` of the AudioControl header.
    pub category: u8,
    /// The AudioControl interface's interrupt IN endpoint, if any.
    pub status_endpoint: Option<u8>,
    /// Clock entities.
    pub clocks: Vec<Clock>,
    /// Input terminals.
    pub inputs: Vec<InputTerminal>,
    /// Output terminals.
    pub outputs: Vec<OutputTerminal>,
    /// Feature units.
    pub features: Vec<FeatureUnit>,
    /// Every other unit.
    pub units: Vec<Unit>,
    /// AudioStreaming interfaces.
    pub streams: Vec<StreamInterface>,
    /// MIDIStreaming interfaces in the association (not driven).
    pub midi: u8,
    /// Class-specific descriptors of unknown subtypes (skipped).
    pub unknown: u8,
}

/// One end of a signal path, away from USB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// The terminal at the far end (a speaker's output terminal, a
    /// microphone's input terminal).
    pub terminal: u8,
    /// Its terminal type.
    pub kind: u16,
    /// The feature units on the way, from the USB side outwards.
    pub features: Vec<u8>,
}

impl AudioFunction {
    /// The clock entity `id`.
    pub fn clock(&self, id: u8) -> Option<&Clock> {
        self.clocks.iter().find(|c| c.id() == id)
    }

    /// The input terminal `id`.
    pub fn input(&self, id: u8) -> Option<&InputTerminal> {
        self.inputs.iter().find(|t| t.id == id)
    }

    /// The output terminal `id`.
    pub fn output(&self, id: u8) -> Option<&OutputTerminal> {
        self.outputs.iter().find(|t| t.id == id)
    }

    /// The feature unit `id`.
    pub fn feature(&self, id: u8) -> Option<&FeatureUnit> {
        self.features.iter().find(|u| u.id == id)
    }

    /// The streaming interface numbered `interface`.
    pub fn stream(&self, interface: u8) -> Option<&StreamInterface> {
        self.streams.iter().find(|s| s.interface == interface)
    }

    /// Entities in all.
    pub fn entities(&self) -> usize {
        self.clocks.len() + self.inputs.len() + self.outputs.len() + self.features.len() + self.units.len()
    }

    /// The clock entity of the USB streaming terminal `terminal`.
    pub fn terminal_clock(&self, terminal: u8) -> Option<u8> {
        self.input(terminal).map(|t| t.clock).or_else(|| self.output(terminal).map(|t| t.clock))
    }

    /// Every clock source that can drive clock entity `clock`, through
    /// selectors (any pin) and multipliers, in pin order. A path longer
    /// than [`MAX_DEPTH`] or one that loops is refused.
    pub fn clock_sources(&self, clock: u8) -> Result<Vec<ClockSource>, UsbError> {
        let mut out = Vec::new();
        self.clock_walk(clock, 0, &mut out)?;
        Ok(out)
    }

    fn clock_walk(&self, id: u8, depth: usize, out: &mut Vec<ClockSource>) -> Result<(), UsbError> {
        if depth > MAX_DEPTH {
            return bad("clock path too deep or looping");
        }
        match self.clock(id) {
            None => bad("clock reference names no clock entity"),
            Some(Clock::Source(s)) => {
                if !out.iter().any(|o| o.id == s.id) {
                    out.push(*s);
                }
                Ok(())
            }
            Some(Clock::Selector(s)) => s.sources.iter().try_for_each(|&p| self.clock_walk(p, depth + 1, out)),
            Some(Clock::Multiplier(m)) => self.clock_walk(m.source, depth + 1, out),
        }
    }

    /// The units and terminals feeding entity `id` (nothing for an input
    /// terminal or an unknown ID).
    fn sources_of(&self, id: u8) -> &[u8] {
        if let Some(t) = self.output(id) {
            return core::slice::from_ref(&t.source);
        }
        if let Some(u) = self.feature(id) {
            return core::slice::from_ref(&u.source);
        }
        self.units.iter().find(|u| u.id == id).map_or(&[], |u| &u.sources)
    }

    /// Walk upstream from `from` until `to`; the feature units crossed are
    /// pushed nearest-`from` first. Bounded by [`MAX_DEPTH`] and a visited
    /// set, so a looping graph ends.
    fn route(&self, from: u8, to: u8, depth: usize, seen: &mut [u64; 4], features: &mut Vec<u8>) -> bool {
        if from == to {
            return true;
        }
        let (word, bit) = (usize::from(from >> 6), 1u64 << (from & 63));
        if depth > MAX_DEPTH || seen[word] & bit != 0 {
            return false;
        }
        seen[word] |= bit;
        let is_feature = self.feature(from).is_some();
        if is_feature {
            features.push(from);
        }
        for &s in self.sources_of(from) {
            if self.route(s, to, depth + 1, seen, features) {
                return true;
            }
        }
        if is_feature {
            features.pop();
        }
        false
    }

    /// Where the samples of the USB streaming *input* terminal `terminal`
    /// (a playback stream) come out: every non-USB output terminal fed by
    /// it, with the feature units on the way.
    pub fn playback_paths(&self, terminal: u8) -> Vec<Path> {
        let mut paths = Vec::new();
        for ot in self.outputs.iter().filter(|t| t.kind != code::terminal::USB_STREAMING) {
            let mut features = Vec::new();
            if self.route(ot.source, terminal, 0, &mut [0; 4], &mut features) {
                features.reverse();
                paths.push(Path { terminal: ot.id, kind: ot.kind, features });
            }
        }
        paths
    }

    /// Where the samples of the USB streaming *output* terminal `terminal`
    /// (a capture stream) come from: every non-USB input terminal feeding
    /// it, with the feature units on the way.
    pub fn capture_paths(&self, terminal: u8) -> Vec<Path> {
        let mut paths = Vec::new();
        let Some(ot) = self.output(terminal) else { return paths };
        for it in self.inputs.iter().filter(|t| t.kind != code::terminal::USB_STREAMING) {
            let mut features = Vec::new();
            if self.route(ot.source, it.id, 0, &mut [0; 4], &mut features) {
                paths.push(Path { terminal: it.id, kind: it.kind, features });
            }
        }
        paths
    }
}

/// One descriptor of a configuration.
#[derive(Clone, Copy)]
struct Item<'a> {
    kind: u8,
    b: &'a [u8],
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Cut a configuration into descriptors: each at least two bytes and
/// wholly inside it.
fn items(config: &[u8]) -> Result<Vec<Item<'_>>, UsbError> {
    if config.len() < 9 || config[0] != 9 || config[1] != usb::CONFIGURATION {
        return bad("not a configuration descriptor");
    }
    let total = usize::from(le16(config, 2));
    if total < 9 || total > config.len() {
        return bad("configuration wTotalLength");
    }
    let mut out = Vec::new();
    let mut at = 9;
    while at < total {
        let len = usize::from(config[at]);
        if len < 2 || at + len > total {
            return bad("descriptor length");
        }
        out.push(Item { kind: config[at + 1], b: &config[at..at + len] });
        at += len;
    }
    Ok(out)
}

/// An interface descriptor and the descriptors that follow it.
struct Iface<'a> {
    number: u8,
    alt: u8,
    endpoints: u8,
    class: u8,
    subclass: u8,
    protocol: u8,
    body: &'a [Item<'a>],
}

/// Every UAC2 audio function of configuration descriptor `config` (the
/// whole descriptor, as GET_DESCRIPTOR(CONFIGURATION) returns it). An
/// empty list when it has none; an error when it has one this parser
/// refuses.
pub fn parse(config: &[u8]) -> Result<Vec<AudioFunction>, UsbError> {
    let items = items(config)?;
    // Interfaces with their bodies, and the associations.
    let mut ifaces: Vec<Iface<'_>> = Vec::new();
    let mut assocs: Vec<(u8, u8, u8, u8)> = Vec::new();
    let mut i = 0;
    while i < items.len() {
        let it = items[i];
        i += 1;
        match it.kind {
            code::IAD => {
                if it.b.len() != 8 {
                    return bad("interface association length");
                }
                assocs.push((it.b[2], it.b[3], it.b[4], it.b[6]));
            }
            usb::INTERFACE => {
                if it.b.len() != 9 {
                    return bad("interface descriptor length");
                }
                let start = i;
                while i < items.len() && items[i].kind != usb::INTERFACE && items[i].kind != code::IAD {
                    i += 1;
                }
                ifaces.push(Iface {
                    number: it.b[2],
                    alt: it.b[3],
                    endpoints: it.b[4],
                    class: it.b[5],
                    subclass: it.b[6],
                    protocol: it.b[7],
                    body: &items[start..i],
                });
            }
            _ => {}
        }
    }
    let audio2 = |f: &Iface<'_>| f.class == code::CLASS_AUDIO && f.protocol == code::PROTOCOL_V2;
    let mut functions = Vec::new();
    let mut covered = [0u64; 4];
    for &(first, count, class, protocol) in &assocs {
        if class != code::CLASS_AUDIO || protocol != code::PROTOCOL_V2 {
            continue;
        }
        if count == 0 || u16::from(first) + u16::from(count) > 256 {
            return bad("interface association range");
        }
        if functions.len() == MAX_FUNCTIONS {
            return bad("too many audio functions");
        }
        for n in first..=first + (count - 1) {
            let (word, bit) = (usize::from(n >> 6), 1u64 << (n & 63));
            if covered[word] & bit != 0 {
                return bad("interface in two associations");
            }
            covered[word] |= bit;
        }
        functions.push(function(&ifaces, first, count)?);
    }
    // As Linux: a UAC2 interface needs its association.
    if ifaces.iter().any(|f| audio2(f) && covered[usize::from(f.number >> 6)] & (1 << (f.number & 63)) == 0) {
        return bad("UAC2 interface without an interface association");
    }
    Ok(functions)
}

fn function(ifaces: &[Iface<'_>], first: u8, count: u8) -> Result<AudioFunction, UsbError> {
    let mut control = ifaces.iter().filter(|f| f.number == first);
    let Some(ac) = control.next() else { return bad("association names no interface") };
    if control.next().is_some() || ac.alt != 0 {
        return bad("AudioControl interface has alternate settings");
    }
    if ac.class != code::CLASS_AUDIO || ac.subclass != code::SUB_CONTROL || ac.protocol != code::PROTOCOL_V2 {
        return bad("first interface is not AudioControl 2.0");
    }
    let mut f = AudioFunction {
        control: first,
        interfaces: count,
        category: 0,
        status_endpoint: None,
        clocks: Vec::new(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        features: Vec::new(),
        units: Vec::new(),
        streams: Vec::new(),
        midi: 0,
        unknown: 0,
    };
    control_interface(ac, &mut f)?;
    check_references(&f)?;
    // The streaming interfaces, in interface order.
    let mut number = first;
    for _ in 1..count {
        number += 1;
        let mut alts = ifaces.iter().filter(|i| i.number == number).peekable();
        let Some(head) = alts.peek() else { return bad("association names a missing interface") };
        if head.class != code::CLASS_AUDIO {
            return bad("non-audio interface in an audio function");
        }
        match head.subclass {
            code::SUB_STREAMING => {
                if f.streams.len() == MAX_STREAMS {
                    return bad("too many streaming interfaces");
                }
                let s = stream_interface(number, alts, &f)?;
                f.streams.push(s);
            }
            code::SUB_MIDI => f.midi = f.midi.saturating_add(1),
            code::SUB_CONTROL => return bad("second AudioControl interface"),
            _ => f.unknown = f.unknown.saturating_add(1),
        }
    }
    Ok(f)
}

/// A list of `p` source IDs at `b[at..]`, each non-zero.
fn pins(b: &[u8], at: usize, p: usize) -> Result<Vec<u8>, UsbError> {
    if p == 0 || b.len() < at + p {
        return bad("input pin count");
    }
    Ok(b[at..at + p].to_vec())
}

fn control_interface(ac: &Iface<'_>, f: &mut AudioFunction) -> Result<(), UsbError> {
    let mut cs = ac.body.iter().filter(|i| i.kind == code::CS_INTERFACE);
    let Some(head) = cs.next() else { return bad("no AudioControl header") };
    let h = head.b;
    if h.len() != 9 || h[2] != code::ac::HEADER {
        return bad("AudioControl header");
    }
    if le16(h, 3) != code::ADC_2_0 {
        return bad("bcdADC is not 2.00");
    }
    f.category = h[5];
    let run: usize = ac.body.iter().filter(|i| i.kind == code::CS_INTERFACE).map(|i| i.b.len()).sum();
    if usize::from(le16(h, 6)) != run {
        return bad("AudioControl wTotalLength");
    }
    for it in ac.body.iter().filter(|i| i.kind == usb::ENDPOINT) {
        // At most one endpoint: interrupt IN (status).
        if it.b.len() < 7 || it.b[3] & 3 != 3 || it.b[2] & 0x80 == 0 || f.status_endpoint.is_some() {
            return bad("AudioControl endpoint");
        }
        f.status_endpoint = Some(it.b[2]);
    }
    if usize::from(ac.endpoints) != usize::from(f.status_endpoint.is_some()) {
        return bad("AudioControl endpoint count");
    }
    let mut ids = [0u64; 4];
    for it in cs {
        let b = it.b;
        if b.len() < 4 {
            return bad("class-specific descriptor length");
        }
        let (subtype, id, len) = (b[2], b[3], b.len());
        let known = matches!(subtype, code::ac::INPUT_TERMINAL..=code::ac::SAMPLE_RATE_CONVERTER);
        if !known {
            if subtype == code::ac::HEADER {
                return bad("second AudioControl header");
            }
            f.unknown = f.unknown.saturating_add(1);
            continue;
        }
        if id == 0 {
            return bad("entity ID 0");
        }
        let (word, bit) = (usize::from(id >> 6), 1u64 << (id & 63));
        if ids[word] & bit != 0 {
            return bad("duplicate entity ID");
        }
        ids[word] |= bit;
        if f.entities() == MAX_ENTITIES {
            return bad("too many entities");
        }
        match subtype {
            code::ac::CLOCK_SOURCE => {
                if len != 8 {
                    return bad("clock source length");
                }
                f.clocks.push(Clock::Source(ClockSource { id, attributes: b[4], controls: b[5], terminal: b[6] }));
            }
            code::ac::CLOCK_SELECTOR => {
                let p = usize::from(b.get(4).copied().unwrap_or(0));
                if len != 7 + p {
                    return bad("clock selector length");
                }
                f.clocks.push(Clock::Selector(ClockSelector { id, sources: pins(b, 5, p)?, controls: b[5 + p] }));
            }
            code::ac::CLOCK_MULTIPLIER => {
                if len != 7 {
                    return bad("clock multiplier length");
                }
                f.clocks.push(Clock::Multiplier(ClockMultiplier { id, source: b[4], controls: b[5] }));
            }
            code::ac::INPUT_TERMINAL => {
                if len != 17 {
                    return bad("input terminal length");
                }
                f.inputs.push(InputTerminal {
                    id,
                    kind: le16(b, 4),
                    assoc: b[6],
                    clock: b[7],
                    channels: b[8],
                    channel_config: le32(b, 9),
                    controls: le16(b, 14),
                });
            }
            code::ac::OUTPUT_TERMINAL => {
                if len != 12 {
                    return bad("output terminal length");
                }
                f.outputs.push(OutputTerminal {
                    id,
                    kind: le16(b, 4),
                    assoc: b[6],
                    source: b[7],
                    clock: b[8],
                    controls: le16(b, 9),
                });
            }
            code::ac::FEATURE_UNIT => {
                // 5 bytes, bmaControls(0..=ch) of 4 bytes each, iFeature.
                if len < 10 || (len - 6) % 4 != 0 {
                    return bad("feature unit length");
                }
                let controls = (0..(len - 6) / 4).map(|c| le32(b, 5 + c * 4)).collect();
                f.features.push(FeatureUnit { id, source: b[4], controls });
            }
            code::ac::MIXER_UNIT | code::ac::SELECTOR_UNIT => {
                let p = usize::from(b.get(4).copied().unwrap_or(0));
                let least = if subtype == code::ac::MIXER_UNIT { 13 + p } else { 7 + p };
                if len < least || (subtype == code::ac::SELECTOR_UNIT && len != least) {
                    return bad("mixer / selector unit length");
                }
                f.units.push(Unit { id, kind: subtype, sources: pins(b, 5, p)? });
            }
            code::ac::EFFECT_UNIT => {
                // wEffectType, bSourceID, bmaControls(0..), iEffects.
                if len < 12 || (len - 8) % 4 != 0 {
                    return bad("effect unit length");
                }
                f.units.push(Unit { id, kind: subtype, sources: alloc::vec![b[6]] });
            }
            code::ac::PROCESSING_UNIT | code::ac::EXTENSION_UNIT => {
                let p = usize::from(b.get(6).copied().unwrap_or(0));
                let least = if subtype == code::ac::PROCESSING_UNIT { 17 + p } else { 16 + p };
                if len < least {
                    return bad("processing / extension unit length");
                }
                f.units.push(Unit { id, kind: subtype, sources: pins(b, 7, p)? });
            }
            _ => {
                // SAMPLE_RATE_CONVERTER: bSourceID, two clocks, iSRC.
                if len != 8 {
                    return bad("sample rate converter length");
                }
                f.units.push(Unit { id, kind: subtype, sources: alloc::vec![b[4]] });
            }
        }
    }
    Ok(())
}

/// Every reference inside the AudioControl interface names an entity of
/// the right kind, and every terminal's clock path ends at sources.
fn check_references(f: &AudioFunction) -> Result<(), UsbError> {
    let signal = |id: u8| {
        f.input(id).is_some() || f.output(id).is_some() || f.feature(id).is_some() || f.units.iter().any(|u| u.id == id)
    };
    for c in &f.clocks {
        match c {
            Clock::Source(_) => {}
            Clock::Selector(s) => {
                if s.sources.iter().any(|&p| f.clock(p).is_none()) {
                    return bad("clock selector pin names no clock");
                }
            }
            Clock::Multiplier(m) => {
                if f.clock(m.source).is_none() {
                    return bad("clock multiplier names no clock");
                }
            }
        }
    }
    for clock in f.inputs.iter().map(|t| t.clock).chain(f.outputs.iter().map(|t| t.clock)) {
        if f.clock_sources(clock)?.is_empty() {
            return bad("terminal clock has no source");
        }
    }
    let sources = f
        .outputs
        .iter()
        .map(|t| t.source)
        .chain(f.features.iter().map(|u| u.source))
        .chain(f.units.iter().flat_map(|u| u.sources.iter().copied()));
    for s in sources {
        if !signal(s) || f.output(s).is_some() {
            return bad("source names no unit or input terminal");
        }
    }
    Ok(())
}

fn endpoint(b: &[u8]) -> Result<IsoEndpoint, UsbError> {
    if b.len() < 7 {
        return bad("endpoint descriptor length");
    }
    let (address, attributes, size, interval) = (b[2], b[3], le16(b, 4), b[6]);
    if address & 0x0f == 0 || address & 0x70 != 0 {
        return bad("endpoint address");
    }
    if attributes & 3 != 1 {
        return bad("streaming endpoint is not isochronous");
    }
    if (attributes >> 4) & 3 == 3 {
        return bad("endpoint usage type");
    }
    let (max_packet, extra) = (size & 0x7ff, ((size >> 11) & 3) as u8);
    if max_packet == 0 || max_packet > 1024 || extra == 3 {
        return bad("wMaxPacketSize");
    }
    if !(1..=16).contains(&interval) {
        return bad("isochronous bInterval");
    }
    Ok(IsoEndpoint { address, attributes, max_packet, transactions: extra + 1, interval, bytes_per_interval: None })
}

fn stream_interface<'a>(
    number: u8,
    alts: impl Iterator<Item = &'a Iface<'a>>,
    f: &AudioFunction,
) -> Result<StreamInterface, UsbError> {
    let mut out =
        StreamInterface { interface: number, direction: crate::Direction::Playback, alts: Vec::new(), skipped: 0 };
    let mut direction = None;
    let mut seen = [0u64; 4];
    let mut zero = false;
    for a in alts {
        if a.class != code::CLASS_AUDIO || a.subclass != code::SUB_STREAMING || a.protocol != code::PROTOCOL_V2 {
            return bad("alternate setting changes the interface class");
        }
        let (word, bit) = (usize::from(a.alt >> 6), 1u64 << (a.alt & 63));
        if seen[word] & bit != 0 {
            return bad("duplicate alternate setting");
        }
        seen[word] |= bit;
        if a.alt == 0 {
            // The zero-bandwidth setting: what an idle stream selects.
            if a.endpoints != 0 || a.body.iter().any(|i| i.kind == usb::ENDPOINT) {
                return bad("alternate setting 0 has endpoints");
            }
            zero = true;
            continue;
        }
        match alt_setting(a, f)? {
            Some((alt, dir)) => {
                if *direction.get_or_insert(dir) != dir {
                    return bad("alternate settings of both directions");
                }
                if out.alts.len() == MAX_ALTS {
                    return bad("too many alternate settings");
                }
                out.alts.push(alt);
            }
            None => out.skipped = out.skipped.saturating_add(1),
        }
    }
    if !zero {
        return bad("no zero-bandwidth alternate setting");
    }
    out.direction = direction.unwrap_or(crate::Direction::Playback);
    Ok(out)
}

/// One non-zero alternate setting: `None` when it is one this driver does
/// not use (no endpoint, or not Format Type I).
fn alt_setting(a: &Iface<'_>, f: &AudioFunction) -> Result<Option<(AltSetting, crate::Direction)>, UsbError> {
    let mut general = None;
    let mut format = None;
    for it in a.body.iter().filter(|i| i.kind == code::CS_INTERFACE) {
        let b = it.b;
        match b.get(2).copied() {
            Some(code::as_::GENERAL) => {
                if b.len() != 16 || general.replace(b).is_some() {
                    return bad("AS general descriptor");
                }
            }
            Some(code::as_::FORMAT_TYPE) => {
                if b.len() < 4 || format.replace(b).is_some() {
                    return bad("format type descriptor");
                }
            }
            Some(code::as_::ENCODER | code::as_::DECODER) => {}
            Some(_) => {}
            None => return bad("class-specific descriptor length"),
        }
    }
    let (Some(g), Some(t)) = (general, format) else { return bad("streaming setting without general / format") };
    if g[5] != t[3] {
        return bad("format type disagrees with the general descriptor");
    }
    // Endpoints, each followed by its companions.
    let mut data: Option<(IsoEndpoint, Option<&[u8]>)> = None;
    let mut feedback: Option<IsoEndpoint> = None;
    let mut count = 0usize;
    let mut i = 0;
    while i < a.body.len() {
        let it = a.body[i];
        i += 1;
        if it.kind != usb::ENDPOINT {
            continue;
        }
        count += 1;
        let mut ep = endpoint(it.b)?;
        let mut class = None;
        while i < a.body.len() && a.body[i].kind != usb::ENDPOINT {
            let c = a.body[i];
            i += 1;
            match c.kind {
                usb::SS_COMPANION => {
                    if c.b.len() != 6 {
                        return bad("SuperSpeed companion length");
                    }
                    ep.bytes_per_interval = Some(le16(c.b, 4));
                }
                code::CS_ENDPOINT => {
                    if c.b.len() != 8 || c.b[2] != code::as_::EP_GENERAL || class.replace(c.b).is_some() {
                        return bad("class-specific endpoint descriptor");
                    }
                }
                _ => {}
            }
        }
        if ep.is_feedback() {
            if feedback.replace(ep).is_some() {
                return bad("two feedback endpoints");
            }
        } else if data.replace((ep, class)).is_some() {
            return bad("two data endpoints");
        }
    }
    if count != usize::from(a.endpoints) {
        return bad("bNumEndpoints disagrees with the endpoints");
    }
    if count == 0 || g[5] != code::as_::FORMAT_TYPE_I {
        return Ok(None);
    }
    let Some((data, class)) = data else { return bad("streaming setting without a data endpoint") };
    let Some(class) = class else { return bad("data endpoint without its class-specific descriptor") };
    if data.sync() == Sync::None {
        return bad("data endpoint without a synchronization type");
    }
    if let Some(fb) = &feedback {
        // 10.14 in 3 bytes at full speed, 16.16 in 4 bytes otherwise.
        if fb.is_in() == data.is_in() || fb.max_packet < 3 {
            return bad("feedback endpoint");
        }
    }
    if t.len() != 6 {
        return bad("Format Type I length");
    }
    let (channels, subslot, bits) = (g[10], t[4], t[5]);
    if channels == 0 || !(1..=4).contains(&subslot) || bits == 0 || bits > subslot * 8 {
        return bad("Format Type I channels / subslot / resolution");
    }
    let terminal = g[3];
    let direction = if data.is_in() { crate::Direction::Capture } else { crate::Direction::Playback };
    let linked = match direction {
        crate::Direction::Playback => f.input(terminal).map(|t| t.kind),
        crate::Direction::Capture => f.output(terminal).map(|t| t.kind),
    };
    if linked != Some(code::terminal::USB_STREAMING) {
        return bad("bTerminalLink names no USB streaming terminal of that direction");
    }
    let alt = AltSetting {
        alt: a.alt,
        terminal,
        controls: g[4],
        formats: le32(g, 6),
        channels,
        channel_config: le32(g, 11),
        subslot,
        bits,
        data,
        max_packets_only: class[3] & 0x80 != 0,
        endpoint_controls: class[4],
        lock_delay_units: class[5],
        lock_delay: le16(class, 6),
        feedback,
    };
    if alt.interval_frames() == 0 {
        return bad("data endpoint smaller than one frame");
    }
    Ok(Some((alt, direction)))
}

/// The class requests (UAC2 section 5.2), as setup packets in
/// `seraph-usb`'s form ([`usb::setup`]).
pub mod request {
    use super::usb;

    /// `CUR`: the current setting.
    pub const CUR: u8 = 0x01;
    /// `RANGE`: the settings a control supports.
    pub const RANGE: u8 = 0x02;
    /// Class request, host to device, to an interface (entity).
    pub const SET: u8 = 0x21;
    /// Class request, device to host, from an interface (entity).
    pub const GET: u8 = 0xa1;

    /// Clock source control selector: sampling frequency.
    pub const CS_SAM_FREQ: u8 = 0x01;
    /// Clock source control selector: clock validity.
    pub const CS_CLOCK_VALID: u8 = 0x02;
    /// Clock selector control selector.
    pub const CX_CLOCK_SELECTOR: u8 = 0x01;
    /// Feature unit control selector: mute.
    pub const FU_MUTE: u8 = 0x01;
    /// Feature unit control selector: volume.
    pub const FU_VOLUME: u8 = 0x02;

    /// Most subranges of a RANGE answer this driver reads.
    pub const MAX_RANGES: usize = 32;

    const fn entity(interface: u8, id: u8) -> u16 {
        ((id as u16) << 8) | interface as u16
    }

    const fn control(selector: u8, channel: u8) -> u16 {
        ((selector as u16) << 8) | channel as u16
    }

    /// GET CUR of control `selector` (channel `channel`) of entity `id` on
    /// the AudioControl interface `interface`.
    pub const fn get_cur(interface: u8, id: u8, selector: u8, channel: u8, len: u16) -> u64 {
        usb::setup(GET, CUR, control(selector, channel), entity(interface, id), len)
    }

    /// SET CUR.
    pub const fn set_cur(interface: u8, id: u8, selector: u8, channel: u8, len: u16) -> u64 {
        usb::setup(SET, CUR, control(selector, channel), entity(interface, id), len)
    }

    /// GET RANGE.
    pub const fn get_range(interface: u8, id: u8, selector: u8, channel: u8, len: u16) -> u64 {
        usb::setup(GET, RANGE, control(selector, channel), entity(interface, id), len)
    }

    /// The standard SET_INTERFACE: alternate setting `alt` of `interface`.
    pub const fn set_interface(interface: u8, alt: u8) -> u64 {
        usb::setup(0x01, usb::SET_INTERFACE, alt as u16, interface as u16, 0)
    }
}

/// One subrange of a sampling-frequency RANGE answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateRange {
    /// Lowest rate, Hz.
    pub min: u32,
    /// Highest rate, Hz.
    pub max: u32,
    /// Step, Hz (0: `min` and `max` only, or continuous).
    pub res: u32,
}

impl RateRange {
    /// Whether the range offers `rate`.
    pub const fn contains(&self, rate: u32) -> bool {
        rate >= self.min && rate <= self.max && (self.res == 0 || (rate - self.min).is_multiple_of(self.res))
    }
}

/// A sampling-frequency RANGE answer (layout 3 parameter block:
/// `wNumSubRanges`, then 12 bytes each). A short answer gives the
/// subranges that arrived whole; an inverted subrange is refused.
pub fn rate_ranges(b: &[u8]) -> Result<Vec<RateRange>, UsbError> {
    if b.len() < 2 {
        return bad("RANGE answer shorter than its count");
    }
    let n = usize::from(le16(b, 0)).min((b.len() - 2) / 12).min(request::MAX_RANGES);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let at = 2 + i * 12;
        let r = RateRange { min: le32(b, at), max: le32(b, at + 4), res: le32(b, at + 8) };
        if r.min > r.max {
            return bad("RANGE subrange inverted");
        }
        out.push(r);
    }
    Ok(out)
}

/// One subrange of a volume RANGE answer, in 1/256 dB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeRange {
    /// Lowest setting.
    pub min: i16,
    /// Highest setting.
    pub max: i16,
    /// Step.
    pub res: u16,
}

/// A volume RANGE answer (layout 2 parameter block: 6 bytes each).
pub fn volume_ranges(b: &[u8]) -> Result<Vec<VolumeRange>, UsbError> {
    if b.len() < 2 {
        return bad("RANGE answer shorter than its count");
    }
    let n = usize::from(le16(b, 0)).min((b.len() - 2) / 6).min(request::MAX_RANGES);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let at = 2 + i * 6;
        let r = VolumeRange { min: le16(b, at) as i16, max: le16(b, at + 2) as i16, res: le16(b, at + 4) };
        if r.min > r.max {
            return bad("RANGE subrange inverted");
        }
        out.push(r);
    }
    Ok(out)
}
