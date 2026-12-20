//! High Definition Audio register offsets, verbs, parameters and the
//! in-memory structures the controller reads and writes (Intel HDA
//! specification 1.0a).

use crate::pcm::Format;

/// Controller registers (byte offsets in BAR 0).
pub mod reg {
    /// Global capabilities (16 bits).
    pub const GCAP: u64 = 0x00;
    /// Minor version (8 bits).
    pub const VMIN: u64 = 0x02;
    /// Major version (8 bits).
    pub const VMAJ: u64 = 0x03;
    /// Global control (32 bits).
    pub const GCTL: u64 = 0x08;
    /// Wake enable (16 bits).
    pub const WAKEEN: u64 = 0x0c;
    /// State change status (16 bits, write 1 to clear): one bit per codec address.
    pub const STATESTS: u64 = 0x0e;
    /// Interrupt control (32 bits).
    pub const INTCTL: u64 = 0x20;
    /// Interrupt status (32 bits, read-only).
    pub const INTSTS: u64 = 0x24;
    /// CORB base, low and high (32 bits each).
    pub const CORBLBASE: u64 = 0x40;
    /// See [`CORBLBASE`].
    pub const CORBUBASE: u64 = 0x44;
    /// CORB write pointer (16 bits).
    pub const CORBWP: u64 = 0x48;
    /// CORB read pointer (16 bits; bit 15 resets it).
    pub const CORBRP: u64 = 0x4a;
    /// CORB control (8 bits).
    pub const CORBCTL: u64 = 0x4c;
    /// CORB status (8 bits).
    pub const CORBSTS: u64 = 0x4d;
    /// CORB size (8 bits).
    pub const CORBSIZE: u64 = 0x4e;
    /// RIRB base, low and high.
    pub const RIRBLBASE: u64 = 0x50;
    /// See [`RIRBLBASE`].
    pub const RIRBUBASE: u64 = 0x54;
    /// RIRB write pointer (16 bits; writing bit 15 resets it).
    pub const RIRBWP: u64 = 0x58;
    /// Response interrupt count (16 bits).
    pub const RINTCNT: u64 = 0x5a;
    /// RIRB control (8 bits).
    pub const RIRBCTL: u64 = 0x5c;
    /// RIRB status (8 bits, write 1 to clear).
    pub const RIRBSTS: u64 = 0x5d;
    /// RIRB size (8 bits).
    pub const RIRBSIZE: u64 = 0x5e;
    /// DMA position buffer base, low (bit 0 enables it) and high.
    pub const DPLBASE: u64 = 0x70;
    /// See [`DPLBASE`].
    pub const DPUBASE: u64 = 0x74;
    /// First stream descriptor.
    pub const SD_BASE: u64 = 0x80;
    /// Bytes per stream descriptor.
    pub const SD_SIZE: u64 = 0x20;

    /// Stream descriptor registers (offsets inside one descriptor).
    pub mod sd {
        /// Control, low byte (reset, run, interrupt enables). The stream
        /// tag lives in the byte at [`TAG`]; the status byte at [`STS`] is
        /// write-1-to-clear, so the three are always accessed as bytes.
        pub const CTL: u64 = 0x00;
        /// Control bits 23:16: stream number in the high nibble.
        pub const TAG: u64 = 0x02;
        /// Status (8 bits, write 1 to clear).
        pub const STS: u64 = 0x03;
        /// Link position in buffer (32 bits, read-only).
        pub const LPIB: u64 = 0x04;
        /// Cyclic buffer length in bytes (32 bits).
        pub const CBL: u64 = 0x08;
        /// Last valid index of the BDL (16 bits).
        pub const LVI: u64 = 0x0c;
        /// FIFO size (16 bits).
        pub const FIFOS: u64 = 0x10;
        /// Stream format (16 bits).
        pub const FMT: u64 = 0x12;
        /// BDL address, low and high.
        pub const BDPL: u64 = 0x18;
        /// See [`BDPL`].
        pub const BDPU: u64 = 0x1c;
    }
}

/// `GCTL` bits.
pub mod gctl {
    /// Controller reset: 0 = in reset.
    pub const CRST: u32 = 1 << 0;
    /// Accept unsolicited responses.
    pub const UNSOL: u32 = 1 << 8;
}

/// `INTCTL` / `INTSTS` bits (bits 29:0 are one per stream descriptor).
pub mod intr {
    /// Global interrupt enable / status.
    pub const GIE: u32 = 1 << 31;
    /// Controller interrupt enable / status.
    pub const CIE: u32 = 1 << 30;
}

/// `CORBCTL`, `RIRBCTL`, `RIRBSTS` bits and the ring pointers' reset bit.
pub mod ring {
    /// `CORBCTL`: the CORB DMA engine runs.
    pub const CORB_RUN: u8 = 1 << 1;
    /// `RIRBCTL`: flag (and interrupt on) every `RINTCNT` responses.
    pub const RIRB_INTCTL: u8 = 1 << 0;
    /// `RIRBCTL`: the RIRB DMA engine runs.
    pub const RIRB_DMAEN: u8 = 1 << 1;
    /// `RIRBSTS`: response flag.
    pub const RIRB_INTFL: u8 = 1 << 0;
    /// `RIRBSTS`: overrun.
    pub const RIRB_OIS: u8 = 1 << 2;
    /// `CORBRP` / `RIRBWP` bit 15: reset the pointer.
    pub const PTR_RESET: u16 = 1 << 15;
}

/// Stream descriptor control (low byte) and status bits.
pub mod sdbits {
    /// Stream reset.
    pub const SRST: u8 = 1 << 0;
    /// Stream run.
    pub const RUN: u8 = 1 << 1;
    /// Interrupt on completion enable.
    pub const IOCE: u8 = 1 << 2;
    /// FIFO error interrupt enable.
    pub const FEIE: u8 = 1 << 3;
    /// Descriptor error interrupt enable.
    pub const DEIE: u8 = 1 << 4;
    /// Status: buffer completion.
    pub const BCIS: u8 = 1 << 2;
    /// Status: FIFO error.
    pub const FIFOE: u8 = 1 << 3;
    /// Status: descriptor error.
    pub const DESE: u8 = 1 << 4;
    /// Every write-1-to-clear status bit.
    pub const STS_ALL: u8 = BCIS | FIFOE | DESE;
}

/// What `GCAP` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gcap {
    /// Input stream descriptors (they come first).
    pub iss: u8,
    /// Output stream descriptors.
    pub oss: u8,
    /// Bidirectional stream descriptors (not used by this driver).
    pub bss: u8,
    /// 64-bit addresses.
    pub ok64: bool,
}

impl Gcap {
    /// Decode the register.
    pub const fn parse(v: u16) -> Self {
        Gcap {
            oss: ((v >> 12) & 0xf) as u8,
            iss: ((v >> 8) & 0xf) as u8,
            bss: ((v >> 3) & 0x1f) as u8,
            ok64: v & 1 != 0,
        }
    }
}

/// Entries of the largest ring a `CORBSIZE` / `RIRBSIZE` capability
/// nibble (bits 7:4) offers, with the size code to write (bits 1:0).
pub const fn ring_size(reg: u8) -> Option<(u16, u8)> {
    let cap = reg >> 4;
    if cap & 0b100 != 0 {
        Some((256, 2))
    } else if cap & 0b010 != 0 {
        Some((16, 1))
    } else if cap & 0b001 != 0 {
        Some((2, 0))
    } else {
        None
    }
}

/// The 32-bit command word: codec address, node, 20-bit verb.
pub const fn command(cad: u8, nid: u8, verb: u32) -> u32 {
    ((cad as u32 & 0xf) << 28) | ((nid as u32 & 0x7f) << 20) | (verb & 0xf_ffff)
}

/// A verb with a 12-bit id and an 8-bit payload.
pub const fn verb12(id: u16, payload: u8) -> u32 {
    ((id as u32 & 0xfff) << 8) | payload as u32
}

/// A verb with a 4-bit id and a 16-bit payload.
pub const fn verb4(id: u8, payload: u16) -> u32 {
    ((id as u32 & 0xf) << 16) | payload as u32
}

/// Verb ids.
pub mod verb {
    /// Get parameter (12-bit).
    pub const GET_PARAM: u16 = 0xf00;
    /// Get connection select.
    pub const GET_CONN_SELECT: u16 = 0xf01;
    /// Set connection select.
    pub const SET_CONN_SELECT: u16 = 0x701;
    /// Get connection list entries (payload: first index).
    pub const GET_CONN_LIST: u16 = 0xf02;
    /// Set power state.
    pub const SET_POWER: u16 = 0x705;
    /// Get power state.
    pub const GET_POWER: u16 = 0xf05;
    /// Set converter stream (high nibble) and channel (low nibble).
    pub const SET_STREAM: u16 = 0x706;
    /// Get converter stream and channel.
    pub const GET_STREAM: u16 = 0xf06;
    /// Set pin widget control.
    pub const SET_PIN_CTL: u16 = 0x707;
    /// Get pin widget control.
    pub const GET_PIN_CTL: u16 = 0xf07;
    /// Execute pin sense (payload 0).
    pub const SET_PIN_SENSE: u16 = 0x709;
    /// Get pin sense: bit 31 = presence.
    pub const GET_PIN_SENSE: u16 = 0xf09;
    /// Set EAPD / BTL enable.
    pub const SET_EAPD: u16 = 0x70c;
    /// Get configuration default.
    pub const GET_CONFIG: u16 = 0xf1c;
    /// Function group reset.
    pub const FG_RESET: u16 = 0x7ff;
    /// Set converter format (4-bit id, 16-bit payload).
    pub const SET_FORMAT: u8 = 0x2;
    /// Get converter format (4-bit id).
    pub const GET_FORMAT: u8 = 0xa;
    /// Set amplifier gain / mute (4-bit id, 16-bit payload).
    pub const SET_AMP: u8 = 0x3;
    /// Get amplifier gain / mute (4-bit id).
    pub const GET_AMP: u8 = 0xb;
}

/// Parameter ids (`GET_PARAM` payloads).
pub mod param {
    /// Vendor (31:16) and device (15:0) id.
    pub const VENDOR_ID: u8 = 0x00;
    /// Revision id.
    pub const REVISION: u8 = 0x02;
    /// Subordinate node count: first node (23:16), count (7:0).
    pub const NODE_COUNT: u8 = 0x04;
    /// Function group type (7:0): 1 = audio.
    pub const FG_TYPE: u8 = 0x05;
    /// Audio function group capabilities.
    pub const AFG_CAPS: u8 = 0x08;
    /// Audio widget capabilities.
    pub const WIDGET_CAPS: u8 = 0x09;
    /// Supported PCM sizes and rates.
    pub const PCM: u8 = 0x0a;
    /// Supported stream formats (bit 0 = PCM).
    pub const STREAM_FORMATS: u8 = 0x0b;
    /// Pin capabilities.
    pub const PIN_CAPS: u8 = 0x0c;
    /// Input amplifier capabilities.
    pub const AMP_IN: u8 = 0x0d;
    /// Connection list length (6:0; bit 7 = long form).
    pub const CONN_LEN: u8 = 0x0e;
    /// Supported power states.
    pub const POWER: u8 = 0x0f;
    /// Output amplifier capabilities.
    pub const AMP_OUT: u8 = 0x12;
}

/// Widget types (widget capabilities bits 23:20).
pub mod widget {
    /// Audio output converter (DAC).
    pub const OUTPUT: u8 = 0x0;
    /// Audio input converter (ADC).
    pub const INPUT: u8 = 0x1;
    /// Mixer: every input is summed.
    pub const MIXER: u8 = 0x2;
    /// Selector: one input is chosen.
    pub const SELECTOR: u8 = 0x3;
    /// Pin complex.
    pub const PIN: u8 = 0x4;
    /// Power widget.
    pub const POWER: u8 = 0x5;
    /// Volume knob.
    pub const KNOB: u8 = 0x6;
    /// Beep generator.
    pub const BEEP: u8 = 0x7;
    /// Vendor defined.
    pub const VENDOR: u8 = 0xf;
}

/// Widget capability bits.
pub mod wcap {
    /// Stereo (bit 0 of the channel count).
    pub const STEREO: u32 = 1 << 0;
    /// Has an input amplifier.
    pub const IN_AMP: u32 = 1 << 1;
    /// Has an output amplifier.
    pub const OUT_AMP: u32 = 1 << 2;
    /// Amplifier parameters override the function group's.
    pub const AMP_OVERRIDE: u32 = 1 << 3;
    /// Format parameters override the function group's.
    pub const FORMAT_OVERRIDE: u32 = 1 << 4;
    /// Digital (S/PDIF, HDMI).
    pub const DIGITAL: u32 = 1 << 9;
    /// Has a connection list.
    pub const CONN_LIST: u32 = 1 << 8;
    /// Has power control.
    pub const POWER: u32 = 1 << 10;
}

/// Pin capability bits.
pub mod pincap {
    /// Needs a trigger before presence can be read.
    pub const TRIGGER: u32 = 1 << 1;
    /// Presence detect capable.
    pub const PRESENCE: u32 = 1 << 2;
    /// Headphone drive capable.
    pub const HEADPHONE: u32 = 1 << 3;
    /// Output capable.
    pub const OUTPUT: u32 = 1 << 4;
    /// Input capable.
    pub const INPUT: u32 = 1 << 5;
    /// VREF 50% supported (bit 0 of the VREF field at 15:8).
    pub const VREF_50: u32 = 1 << 9;
    /// VREF 80% supported.
    pub const VREF_80: u32 = 1 << 12;
    /// EAPD capable.
    pub const EAPD: u32 = 1 << 16;
}

/// Pin widget control bits.
pub mod pinctl {
    /// Headphone amplifier enable.
    pub const HP_EN: u8 = 1 << 7;
    /// Output enable.
    pub const OUT_EN: u8 = 1 << 6;
    /// Input enable.
    pub const IN_EN: u8 = 1 << 5;
    /// VREF 50%.
    pub const VREF_50: u8 = 1;
    /// VREF 80%.
    pub const VREF_80: u8 = 4;
}

/// A pin's configuration default register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinConfig(pub u32);

impl PinConfig {
    /// Port connectivity (31:30): 0 jack, 1 none, 2 fixed, 3 both.
    pub const fn connectivity(&self) -> u8 {
        (self.0 >> 30) as u8
    }
    /// Default device (23:20).
    pub const fn device(&self) -> u8 {
        ((self.0 >> 20) & 0xf) as u8
    }
    /// Jack detect override (misc bit 0): presence detection is not wired.
    pub const fn no_presence(&self) -> bool {
        (self.0 >> 8) & 1 != 0
    }
    /// Nothing is connected to the pin.
    pub const fn unconnected(&self) -> bool {
        self.connectivity() == 1
    }
}

/// Default devices of a pin's configuration default.
pub mod device {
    /// Line out.
    pub const LINE_OUT: u8 = 0x0;
    /// Speaker.
    pub const SPEAKER: u8 = 0x1;
    /// Headphone out.
    pub const HP_OUT: u8 = 0x2;
    /// CD.
    pub const CD: u8 = 0x3;
    /// S/PDIF out.
    pub const SPDIF_OUT: u8 = 0x4;
    /// Other digital out.
    pub const DIGITAL_OUT: u8 = 0x5;
    /// Line in.
    pub const LINE_IN: u8 = 0x8;
    /// Aux.
    pub const AUX: u8 = 0x9;
    /// Microphone in.
    pub const MIC_IN: u8 = 0xa;
    /// S/PDIF in.
    pub const SPDIF_IN: u8 = 0xc;
    /// Other digital in.
    pub const DIGITAL_IN: u8 = 0xd;
}

/// Amplifier capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmpCaps(pub u32);

impl AmpCaps {
    /// The step that is 0 dB.
    pub const fn offset(&self) -> u8 {
        (self.0 & 0x7f) as u8
    }
    /// Number of steps - 1.
    pub const fn steps(&self) -> u8 {
        ((self.0 >> 8) & 0x7f) as u8
    }
    /// Mute capable.
    pub const fn mute(&self) -> bool {
        self.0 >> 31 != 0
    }
}

/// `SET_AMP` payload: set the output and/or input amplifier (index
/// `index` for inputs), both channels, to `gain`, muted or not.
pub const fn amp_payload(output: bool, input: bool, index: u8, mute: bool, gain: u8) -> u16 {
    ((output as u16) << 15)
        | ((input as u16) << 14)
        | (1 << 13)
        | (1 << 12)
        | ((index as u16 & 0xf) << 8)
        | ((mute as u16) << 7)
        | (gain as u16 & 0x7f)
}

/// The sample rates the PCM parameter's bits 0..=11 stand for.
pub const RATES: [u32; 12] =
    [8_000, 11_025, 16_000, 22_050, 32_000, 44_100, 48_000, 88_200, 96_000, 176_400, 192_000, 384_000];

/// The sample sizes the PCM parameter's bits 16..=20 stand for.
pub const SIZES: [u8; 5] = [8, 16, 20, 24, 32];

/// The PCM parameter's bit for `rate`.
pub fn rate_bit(rate: u32) -> Option<u32> {
    RATES.iter().position(|r| *r == rate).map(|i| 1 << i)
}

/// The PCM parameter's bit for `bits` per sample.
pub fn size_bit(bits: u8) -> Option<u32> {
    SIZES.iter().position(|b| *b == bits).map(|i| 1 << (16 + i))
}

/// The 16-bit stream format (the `SDnFMT` register and the converter
/// format verb): base rate (bit 14: 44.1 kHz), multiplier (13:11),
/// divisor (10:8), bits per sample (6:4), channels - 1 (3:0).
pub fn format_word(f: Format) -> Option<u16> {
    // (base is 44.1 kHz, multiplier - 1, divisor - 1)
    let (base, mult, div): (u16, u16, u16) = match f.rate {
        8_000 => (0, 0, 5),
        11_025 => (1, 0, 3),
        16_000 => (0, 0, 2),
        22_050 => (1, 0, 1),
        32_000 => (0, 1, 2),
        44_100 => (1, 0, 0),
        48_000 => (0, 0, 0),
        88_200 => (1, 1, 0),
        96_000 => (0, 1, 0),
        176_400 => (1, 3, 0),
        192_000 => (0, 3, 0),
        _ => return None,
    };
    let bits: u16 = match f.bits {
        16 => 1,
        20 => 2,
        24 => 3,
        32 => 4,
        _ => return None,
    };
    if f.channels == 0 || f.channels > 16 {
        return None;
    }
    Some((base << 14) | (mult << 11) | (div << 8) | (bits << 4) | u16::from(f.channels - 1))
}

/// Decode a stream format word (`None` for non-PCM or reserved encodings).
pub fn parse_format(w: u16) -> Option<Format> {
    if w & 0x8000 != 0 {
        return None;
    }
    let base: u32 = if w & (1 << 14) != 0 { 44_100 } else { 48_000 };
    let mult = u32::from((w >> 11) & 7) + 1;
    let div = u32::from((w >> 8) & 7) + 1;
    if mult > 4 {
        return None;
    }
    let bits = match (w >> 4) & 7 {
        0 => 8,
        1 => 16,
        2 => 20,
        3 => 24,
        4 => 32,
        _ => return None,
    };
    let rate = base * mult / div;
    if !(base * mult).is_multiple_of(div) {
        return None;
    }
    Some(Format { rate, channels: (w & 0xf) as u8 + 1, bits })
}

/// One response in the RIRB: the response and the codec that sent it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    /// The 32-bit response.
    pub value: u32,
    /// Codec address (bits 3:0 of the extended word).
    pub codec: u8,
    /// Unsolicited (bit 4 of the extended word).
    pub unsolicited: bool,
}

impl Response {
    /// Decode the two RIRB words.
    pub const fn parse(value: u32, ex: u32) -> Self {
        Response { value, codec: (ex & 0xf) as u8, unsolicited: ex & (1 << 4) != 0 }
    }
}

/// Bytes per CORB entry.
pub const CORB_ENTRY: u64 = 4;
/// Bytes per RIRB entry.
pub const RIRB_ENTRY: u64 = 8;
/// Bytes per BDL entry: address (64), length (32), flags (32, bit 0 = IOC).
pub const BDL_ENTRY: u64 = 16;
/// Entries a BDL may have.
pub const BDL_MAX: u32 = 256;
/// BDL flag: interrupt when this buffer completes.
pub const BDL_IOC: u32 = 1;
/// Bytes per stream in the DMA position buffer (position, reserved).
pub const POSBUF_ENTRY: u64 = 8;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcap_and_ring_sizes() {
        // QEMU's intel-hda: 4 input, 4 output streams, 64-bit.
        assert_eq!(Gcap::parse(0x4401), Gcap { iss: 4, oss: 4, bss: 0, ok64: true });
        assert_eq!(Gcap::parse(0x9f08 | (3 << 3)), Gcap { iss: 15, oss: 9, bss: 3, ok64: false });
        assert_eq!(ring_size(0x40), Some((256, 2)));
        assert_eq!(ring_size(0x70), Some((256, 2)));
        assert_eq!(ring_size(0x30), Some((16, 1)));
        assert_eq!(ring_size(0x10), Some((2, 0)));
        assert_eq!(ring_size(0x02), None);
    }

    #[test]
    fn command_words() {
        // Codec 2, node 0x14, get parameter 9.
        assert_eq!(command(2, 0x14, verb12(verb::GET_PARAM, param::WIDGET_CAPS)), 0x214f_0009);
        // Codec 0, node 2, set format 0x0011 (48 kHz, 16-bit, stereo).
        assert_eq!(command(0, 2, verb4(verb::SET_FORMAT, 0x0011)), 0x0022_0011);
        // Out-of-range fields are masked, never spilled into a neighbour.
        assert_eq!(command(0x1f, 0xff, 0xfff_ffff), 0xf7ff_ffff);
        assert_eq!(verb12(0xffff, 0xff), 0xf_ffff);
        // Unmute the output amplifier at 0 dB step 0x4a, both channels.
        assert_eq!(amp_payload(true, false, 0, false, 0x4a), 0xb04a);
        // Mute input 3.
        assert_eq!(amp_payload(false, true, 3, true, 0), 0x7380);
    }

    #[test]
    fn format_words_both_ways() {
        let table: [(u32, u8, u8, u16); 8] = [
            (48_000, 2, 16, 0x0011),
            (48_000, 2, 32, 0x0041),
            (44_100, 2, 16, 0x4011),
            (96_000, 2, 24, 0x0831),
            (192_000, 8, 24, 0x1837),
            (16_000, 1, 16, 0x0210),
            (22_050, 2, 20, 0x4121),
            (8_000, 2, 16, 0x0511),
        ];
        for (rate, channels, bits, word) in table {
            let f = Format { rate, channels, bits };
            assert_eq!(format_word(f), Some(word), "{f:?}");
            assert_eq!(parse_format(word), Some(f), "{word:#06x}");
        }
        for rate in RATES.iter().take(11) {
            let f = Format { rate: *rate, channels: 2, bits: 16 };
            assert_eq!(parse_format(format_word(f).unwrap()), Some(f));
        }
        assert_eq!(format_word(Format { rate: 384_000, channels: 2, bits: 16 }), None);
        assert_eq!(format_word(Format { rate: 48_000, channels: 2, bits: 8 }), None);
        assert_eq!(format_word(Format { rate: 48_000, channels: 0, bits: 16 }), None);
        assert_eq!(format_word(Format { rate: 48_000, channels: 17, bits: 16 }), None);
        // Non-PCM, a reserved sample size, a reserved multiplier.
        assert_eq!(parse_format(0x8011), None);
        assert_eq!(parse_format(0x0051), None);
        assert_eq!(parse_format(0x2011), None);
        assert_eq!(rate_bit(48_000), Some(1 << 6));
        assert_eq!(rate_bit(12_345), None);
        assert_eq!(size_bit(16), Some(1 << 17));
        assert_eq!(size_bit(32), Some(1 << 20));
        assert_eq!(size_bit(12), None);
    }

    #[test]
    fn pin_config_and_amp_caps() {
        // QEMU's line-out pin: jack, line out, green, rear.
        let c = PinConfig(0x0101_0010);
        assert_eq!(
            (c.connectivity(), c.device(), c.unconnected(), c.no_presence()),
            (0, device::LINE_OUT, false, false)
        );
        let none = PinConfig(0x4000_0000 | (0xa << 20) | (1 << 8));
        assert!(none.unconnected() && none.no_presence() && none.device() == device::MIC_IN);
        let a = AmpCaps(0x8000_0000 | (0x4a << 8) | 0x4a);
        assert_eq!((a.offset(), a.steps(), a.mute()), (0x4a, 0x4a, true));
        let r = Response::parse(0x1234_5678, 0x13);
        assert_eq!((r.value, r.codec, r.unsolicited), (0x1234_5678, 3, true));
    }
}
