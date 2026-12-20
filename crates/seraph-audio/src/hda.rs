//! The High Definition Audio controller driver.
//!
//! Bring-up ([`Hda::init`]): the controller is put into reset
//! (`GCTL.CRST` = 0), taken out again, and after the codecs' 521 µs
//! `STATESTS` tells which codec addresses answered. One DMA page holds
//! the command rings and the position buffer: the CORB at offset 0 (up to
//! 256 32-bit commands), the DMA position buffer at 1024 (8 bytes per
//! stream descriptor) and the RIRB at 2048 (up to 256 64-bit responses).
//! Each codec's audio function group is then read ([`codec::enumerate`])
//! and its endpoints listed.
//!
//! **Commands are synchronous**: one verb is written to the CORB, the
//! RIRB write pointer is polled until the response is there (bounded by
//! the clock), and `RIRBSTS` is cleared. The RIRB runs with a response
//! count of 1 and its flag enabled, but the controller interrupt
//! (`INTCTL.CIE`) stays off: a controller that holds the CORB back until
//! the response flag is acknowledged (QEMU's does) never stalls, and no
//! interrupt is spent on commands. Unsolicited responses are off
//! (`GCTL.UNSOL` = 0) and any that arrive are skipped.
//!
//! **Streams** ([`Hda::open`] .. [`Hda::close`]): a stream owns one
//! stream descriptor of its direction (stream tag = 1 + its index among
//! them), one BDL page and a mapping of its PCM ring in the controller's
//! domain: read-only for playback, writable for capture. The BDL has one
//! entry per period, each with IOC, so the controller interrupts once per
//! period. [`Hda::service`] acknowledges the stream status
//! (write-1-to-clear, as bytes: the control register's low byte, tag byte
//! and status byte are never written together), reads the position (the
//! DMA position buffer, or `LPIB` when the controller never writes the
//! buffer), folds it into the free-running hardware pointer, zeroes the
//! playback frames just consumed and publishes the status page.
//!
//! A stream descriptor is reset and programmed again before every start
//! (a stream reset clears its registers), so a start always begins at ring
//! offset 0 with the device position at 0: [`Hda::start`] rounds the
//! hardware pointer up to a whole ring, takes 0 as the position baseline
//! (never `LPIB`, which QEMU keeps across the reset until RUN is set) and
//! [`Hda::stop`] leaves a playback ring silent.

pub mod codec;
#[cfg(test)]
pub(crate) mod sim;
pub mod spec;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use self::codec::{Codec, Endpoint, Verbs};
use self::spec::{Gcap, Response, gctl, intr, reg, ring, sdbits};
pub use crate::pcm::Buffers;
use crate::pcm::{self, Format, Geometry, Layout, Pointer, Progress, Snapshot};
use crate::{AudioError, Direction, Dma, InterruptRouter, PAGE, Platform, Regs, SharedRing};

/// Byte offset of the CORB in the command page.
pub const CORB_OFFSET: u64 = 0;
/// Byte offset of the DMA position buffer in the command page.
pub const POSBUF_OFFSET: u64 = 1024;
/// Byte offset of the RIRB in the command page.
pub const RIRB_OFFSET: u64 = 2048;
/// Codec addresses on a link.
pub const MAX_CODECS: u8 = 15;
/// Stream descriptors of one direction this driver uses (stream tags 1..=15).
pub const MAX_STREAMS_PER_DIRECTION: u8 = 15;

const RESET_NS: u64 = 100_000_000;
const COMMAND_NS: u64 = 100_000_000;
const STREAM_NS: u64 = 20_000_000;

/// Where a stream's position is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Position {
    /// The DMA position buffer, falling back to `LPIB` for a stream
    /// whose buffer entry never moves while `LPIB` does.
    #[default]
    Auto,
    /// Always the `LPIB` register.
    Lpib,
    /// Always the DMA position buffer.
    PosBuf,
}

/// Driver options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Position source.
    pub position: Position,
}

/// What an application asks of [`Hda::open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamConfig {
    /// Endpoint index ([`Hda::endpoints`]).
    pub endpoint: usize,
    /// Sample format.
    pub format: Format,
    /// Ring shape.
    pub geometry: Geometry,
}

/// A stream's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Open; the device does not touch the ring.
    Stopped,
    /// The device runs through the ring.
    Running,
    /// A descriptor error ended it; it can only be closed.
    Failed,
}

/// What the kernel may ask about an open stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    /// Endpoint index.
    pub endpoint: usize,
    /// Direction.
    pub direction: Direction,
    /// Format.
    pub format: Format,
    /// Ring shape.
    pub geometry: Geometry,
    /// Checked layout.
    pub layout: Layout,
    /// State.
    pub state: State,
    /// Stream tag on the link.
    pub tag: u8,
    /// IOVA of the ring in the controller's domain.
    pub data_iova: u64,
    /// IOVA of the BDL page.
    pub bdl_iova: u64,
    /// The last snapshot published.
    pub snapshot: Snapshot,
    /// Positions come from `LPIB` (else the DMA position buffer).
    pub lpib: bool,
}

struct Stream<S> {
    endpoint: usize,
    direction: Direction,
    format: Format,
    geometry: Geometry,
    layout: Layout,
    bufs: Buffers<S>,
    data_iova: u64,
    bdl: u64,
    tag: u8,
    state: State,
    /// Registers must be programmed again before the next start.
    dirty: bool,
    ptr: Pointer,
    /// Hardware pointer (frames) when the stream last started.
    base: u64,
    use_lpib: bool,
    idle: u8,
    progress: Progress,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Commands answered.
    pub commands: u64,
    /// Commands that got no response in time.
    pub timeouts: u64,
    /// Unsolicited responses skipped.
    pub unsolicited: u64,
    /// Responses from a codec that was not asked (skipped).
    pub stray: u64,
    /// Calls of [`Hda::service`].
    pub services: u64,
    /// Buffer completions acknowledged.
    pub completions: u64,
    /// FIFO errors acknowledged.
    pub fifo_errors: u64,
    /// Descriptor errors (each fails its stream).
    pub descriptor_errors: u64,
    /// Streams whose position source fell back to `LPIB`.
    pub lpib_fallbacks: u64,
}

/// A codec that `STATESTS` reported but that could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// Codec address.
    pub addr: u8,
    /// Why.
    pub error: AudioError,
}

/// An HDA controller.
pub struct Hda<R: Regs, D: Dma, P: Platform> {
    regs: R,
    dma: D,
    clock: P,
    cfg: Config,
    gcap: Gcap,
    version: (u8, u8),
    statests: u16,
    cmd: u64,
    corb_entries: u16,
    rirb_entries: u16,
    corb_wp: u16,
    rirb_rp: u16,
    codecs: Vec<Codec>,
    refused: Vec<Refused>,
    /// (codec index, endpoint) in codec order.
    endpoints: Vec<(usize, Endpoint)>,
    /// One slot per stream descriptor (inputs first).
    streams: Vec<Option<Stream<D::Shared>>>,
    vector: Option<u8>,
    posbuf: bool,
    broken: Option<&'static str>,
    stats: Stats,
}

impl<R: Regs, D: Dma, P: Platform> core::fmt::Debug for Hda<R, D, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Hda(v{}.{}, {} in / {} out, {} codec(s), {} endpoint(s))",
            self.version.0,
            self.version.1,
            self.gcap.iss,
            self.gcap.oss,
            self.codecs.len(),
            self.endpoints.len()
        )
    }
}

/// Commands to one codec through the controller's rings.
struct Link<'a, R: Regs, D: Dma, P: Platform> {
    hda: &'a mut Hda<R, D, P>,
    cad: u8,
}

impl<R: Regs, D: Dma, P: Platform> Verbs for Link<'_, R, D, P> {
    fn verb(&mut self, nid: u8, verb: u32) -> Result<u32, AudioError> {
        self.hda.command(self.cad, nid, verb)
    }
    fn delay_us(&mut self, us: u32) {
        delay(&self.hda.clock, u64::from(us) * 1000);
    }
}

fn delay(clock: &impl Platform, ns: u64) {
    let end = clock.now_ns().saturating_add(ns);
    while clock.now_ns() < end {
        core::hint::spin_loop();
    }
}

/// Poll `done` until it holds or `ns` passed.
fn wait(clock: &impl Platform, ns: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = clock.now_ns().saturating_add(ns);
    loop {
        if done() {
            return true;
        }
        if clock.now_ns() >= end {
            return done();
        }
        core::hint::spin_loop();
    }
}

fn sd(index: usize) -> u64 {
    reg::SD_BASE + index as u64 * reg::SD_SIZE
}

/// Stop everything a controller may have been left doing and put it into
/// reset, without any DMA of our own: stream DMA engines, the command
/// rings and every interrupt off, then `GCTL.CRST` = 0. The frame binding
/// calls this *before* it lets the function master the bus, so a
/// controller that firmware left running never issues a DMA request
/// through the fresh (empty) domain.
pub fn quiesce(regs: &mut impl Regs, clock: &impl Platform) -> Result<(), AudioError> {
    let gcap = Gcap::parse(regs.read16(reg::GCAP).ok_or(AudioError::Mmio)?);
    let n = usize::from(gcap.iss) + usize::from(gcap.oss) + usize::from(gcap.bss);
    let _ = regs.write32(reg::INTCTL, 0);
    let _ = regs.write16(reg::WAKEEN, 0);
    for i in 0..n {
        let _ = regs.write8(sd(i) + reg::sd::CTL, 0);
    }
    let _ = regs.write8(reg::CORBCTL, 0);
    let _ = regs.write8(reg::RIRBCTL, 0);
    let _ = regs.write32(reg::DPLBASE, 0);
    if !regs.write32(reg::GCTL, 0) {
        return Err(AudioError::Mmio);
    }
    if !wait(clock, RESET_NS, || regs.read32(reg::GCTL).is_some_and(|v| v & gctl::CRST == 0)) {
        return Err(AudioError::Timeout("controller does not enter reset"));
    }
    Ok(())
}

impl<R: Regs, D: Dma, P: Platform> Hda<R, D, P> {
    /// Reset the controller, start its command rings, discover the codecs
    /// and route its interrupt. On failure the controller is left in
    /// reset and the register and DMA handles come back.
    pub fn init(
        mut regs: R,
        mut dma: D,
        clock: P,
        router: &mut impl InterruptRouter,
        cfg: Config,
    ) -> Result<Self, (AudioError, R, D)> {
        let cmd = match Self::bring_up(&mut regs, &mut dma, &clock) {
            Ok(v) => v,
            Err(e) => {
                let _ = quiesce(&mut regs, &clock);
                return Err((e, regs, dma));
            }
        };
        let (gcap, version, statests, cmd, corb_entries, rirb_entries, posbuf) = cmd;
        let n = usize::from(gcap.iss) + usize::from(gcap.oss);
        let mut hda = Hda {
            regs,
            dma,
            clock,
            cfg,
            gcap,
            version,
            statests,
            cmd,
            corb_entries,
            rirb_entries,
            corb_wp: 0,
            rirb_rp: 0,
            codecs: Vec::new(),
            refused: Vec::new(),
            endpoints: Vec::new(),
            streams: (0..n).map(|_| None).collect(),
            vector: None,
            posbuf,
            broken: None,
            stats: Stats::default(),
        };
        for addr in 0..MAX_CODECS {
            if statests & (1 << addr) == 0 {
                continue;
            }
            match codec::enumerate(&mut Link { hda: &mut hda, cad: addr }, addr) {
                Ok(c) => {
                    let index = hda.codecs.len();
                    hda.endpoints.extend(c.endpoints.iter().cloned().map(|e| (index, e)));
                    hda.codecs.push(c);
                }
                Err(error) => hda.refused.push(Refused { addr, error }),
            }
        }
        hda.vector = router.route(0);
        // Stream interrupts are enabled one by one at start; the
        // controller interrupt (RIRB, state changes) never is.
        if !hda.regs.write32(reg::INTCTL, if hda.vector.is_some() { intr::GIE } else { 0 }) {
            let (regs, dma) = hda.shutdown();
            return Err((AudioError::Mmio, regs, dma));
        }
        Ok(hda)
    }

    #[allow(clippy::type_complexity)]
    fn bring_up(
        regs: &mut R,
        dma: &mut D,
        clock: &P,
    ) -> Result<(Gcap, (u8, u8), u16, u64, u16, u16, bool), AudioError> {
        let gcap = Gcap::parse(regs.read16(reg::GCAP).ok_or(AudioError::Mmio)?);
        let version = (regs.read8(reg::VMAJ).ok_or(AudioError::Mmio)?, regs.read8(reg::VMIN).ok_or(AudioError::Mmio)?);
        if version.0 != 1 {
            return Err(AudioError::NotSupported("not HDA 1.x"));
        }
        if gcap.iss > MAX_STREAMS_PER_DIRECTION || gcap.oss > MAX_STREAMS_PER_DIRECTION {
            return Err(AudioError::NotSupported("stream descriptor count"));
        }
        quiesce(regs, clock)?;
        // Hold reset for the link (at least 100 us), then leave it.
        delay(clock, 200_000);
        if !regs.write32(reg::GCTL, gctl::CRST) {
            return Err(AudioError::Mmio);
        }
        if !wait(clock, RESET_NS, || regs.read32(reg::GCTL).is_some_and(|v| v & gctl::CRST != 0)) {
            return Err(AudioError::Timeout("controller does not leave reset"));
        }
        // Codecs request enumeration within 521 us of the link coming up.
        delay(clock, 1_000_000);
        let _ = regs.write16(reg::WAKEEN, 0);
        let _ = regs.write32(reg::INTCTL, 0);
        let statests = regs.read16(reg::STATESTS).ok_or(AudioError::Mmio)? & 0x7fff;
        let _ = regs.write16(reg::STATESTS, statests);

        let cmd = dma.alloc_page().ok_or(AudioError::Dma)?;
        let rings = Self::start_rings(regs, clock, cmd);
        let (corb_entries, rirb_entries) = match rings {
            Ok(v) => v,
            Err(e) => {
                let _ = quiesce(regs, clock);
                dma.free_page(cmd);
                return Err(e);
            }
        };
        // The position buffer: enabled if the bit sticks.
        let _ = regs.write32(reg::DPUBASE, (cmd >> 32) as u32);
        let _ = regs.write32(reg::DPLBASE, (cmd + POSBUF_OFFSET) as u32 | 1);
        let posbuf = regs.read32(reg::DPLBASE).is_some_and(|v| v & 1 != 0);
        Ok((gcap, version, statests, cmd, corb_entries, rirb_entries, posbuf))
    }

    fn start_rings(regs: &mut R, clock: &P, cmd: u64) -> Result<(u16, u16), AudioError> {
        let rd8 = |regs: &R, off: u64| regs.read8(off).ok_or(AudioError::Mmio);
        // CORB.
        if !regs.write8(reg::CORBCTL, 0) {
            return Err(AudioError::Mmio);
        }
        if !wait(clock, STREAM_NS, || regs.read8(reg::CORBCTL).is_some_and(|v| v & ring::CORB_RUN == 0)) {
            return Err(AudioError::Timeout("CORB does not stop"));
        }
        let size = rd8(regs, reg::CORBSIZE)?;
        let (corb_entries, code) = spec::ring_size(size).ok_or(AudioError::NotSupported("CORB size"))?;
        let _ = regs.write8(reg::CORBSIZE, (size & !3) | code);
        let ok = regs.write32(reg::CORBLBASE, (cmd + CORB_OFFSET) as u32)
            && regs.write32(reg::CORBUBASE, (cmd >> 32) as u32)
            && regs.write16(reg::CORBWP, 0)
            && regs.write16(reg::CORBRP, ring::PTR_RESET);
        if !ok {
            return Err(AudioError::Mmio);
        }
        // The reset bit reads back on controllers that implement it as a
        // handshake; others clear it at once. Neither is an error.
        let _ = wait(clock, 1_000_000, || regs.read16(reg::CORBRP).is_some_and(|v| v & ring::PTR_RESET != 0));
        let _ = regs.write16(reg::CORBRP, 0);
        if !wait(clock, STREAM_NS, || regs.read16(reg::CORBRP).is_some_and(|v| v & ring::PTR_RESET == 0)) {
            return Err(AudioError::Timeout("CORB read pointer stays in reset"));
        }
        // RIRB: flag every response; the flag is acknowledged per command.
        let _ = regs.write8(reg::RIRBCTL, 0);
        if !wait(clock, STREAM_NS, || regs.read8(reg::RIRBCTL).is_some_and(|v| v & ring::RIRB_DMAEN == 0)) {
            return Err(AudioError::Timeout("RIRB does not stop"));
        }
        let size = rd8(regs, reg::RIRBSIZE)?;
        let (rirb_entries, code) = spec::ring_size(size).ok_or(AudioError::NotSupported("RIRB size"))?;
        let _ = regs.write8(reg::RIRBSIZE, (size & !3) | code);
        let ok = regs.write32(reg::RIRBLBASE, (cmd + RIRB_OFFSET) as u32)
            && regs.write32(reg::RIRBUBASE, (cmd >> 32) as u32)
            && regs.write16(reg::RIRBWP, ring::PTR_RESET)
            && regs.write16(reg::RINTCNT, 1)
            && regs.write8(reg::RIRBSTS, ring::RIRB_INTFL | ring::RIRB_OIS)
            && regs.write8(reg::RIRBCTL, ring::RIRB_DMAEN | ring::RIRB_INTCTL)
            && regs.write8(reg::CORBCTL, ring::CORB_RUN);
        if !ok {
            return Err(AudioError::Mmio);
        }
        if !wait(clock, STREAM_NS, || regs.read8(reg::CORBCTL).is_some_and(|v| v & ring::CORB_RUN != 0)) {
            return Err(AudioError::Timeout("CORB does not start"));
        }
        Ok((corb_entries, rirb_entries))
    }

    /// Send one verb to node `nid` of codec `cad` and wait for its response.
    pub fn command(&mut self, cad: u8, nid: u8, verb: u32) -> Result<u32, AudioError> {
        if let Some(why) = self.broken {
            return Err(AudioError::Broken(why));
        }
        // Whatever arrived since the last command answers nothing.
        let _ = self.take_response(None)?;
        let _ = self.regs.write8(reg::RIRBSTS, ring::RIRB_INTFL | ring::RIRB_OIS);
        let wp = (self.corb_wp + 1) % self.corb_entries;
        let word = spec::command(cad, nid, verb);
        if !self.dma.write_u32(self.cmd, CORB_OFFSET + u64::from(wp) * spec::CORB_ENTRY, word) {
            return Err(AudioError::Dma);
        }
        if !self.regs.write16(reg::CORBWP, wp) {
            return Err(AudioError::Mmio);
        }
        self.corb_wp = wp;
        let end = self.clock.now_ns().saturating_add(COMMAND_NS);
        loop {
            let before = self.rirb_rp;
            let got = self.take_response(Some(cad))?;
            if let Some(value) = got {
                let _ = self.regs.write8(reg::RIRBSTS, ring::RIRB_INTFL | ring::RIRB_OIS);
                self.stats.commands += 1;
                return Ok(value);
            }
            if self.rirb_rp != before {
                // Responses that were not ours: acknowledge them, or a
                // controller that waits for the flag never sends ours.
                let _ = self.regs.write8(reg::RIRBSTS, ring::RIRB_INTFL | ring::RIRB_OIS);
            }
            if self.clock.now_ns() >= end {
                let _ = self.regs.write8(reg::RIRBSTS, ring::RIRB_INTFL | ring::RIRB_OIS);
                self.stats.timeouts += 1;
                return Err(AudioError::Timeout("codec response"));
            }
            core::hint::spin_loop();
        }
    }

    /// Consume RIRB entries up to the controller's write pointer; the
    /// first solicited response of `from`, if one is wanted.
    fn take_response(&mut self, from: Option<u8>) -> Result<Option<u32>, AudioError> {
        let wp = self.regs.read16(reg::RIRBWP).ok_or(AudioError::Mmio)? & 0xff;
        if wp >= self.rirb_entries {
            return Err(AudioError::Mmio);
        }
        while self.rirb_rp != wp {
            self.rirb_rp = (self.rirb_rp + 1) % self.rirb_entries;
            let at = RIRB_OFFSET + u64::from(self.rirb_rp) * spec::RIRB_ENTRY;
            let value = self.dma.read_u32(self.cmd, at).ok_or(AudioError::Dma)?;
            let ex = self.dma.read_u32(self.cmd, at + 4).ok_or(AudioError::Dma)?;
            let r = Response::parse(value, ex);
            if r.unsolicited {
                self.stats.unsolicited += 1;
            } else if from == Some(r.codec) {
                return Ok(Some(r.value));
            } else {
                self.stats.stray += 1;
            }
        }
        Ok(None)
    }

    /// `GCAP`.
    pub fn gcap(&self) -> Gcap {
        self.gcap
    }

    /// (major, minor) version.
    pub fn version(&self) -> (u8, u8) {
        self.version
    }

    /// The codec addresses `STATESTS` reported after reset (bit per address).
    pub fn statests(&self) -> u16 {
        self.statests
    }

    /// (CORB entries, RIRB entries).
    pub fn ring_entries(&self) -> (u16, u16) {
        (self.corb_entries, self.rirb_entries)
    }

    /// The codecs in use.
    pub fn codecs(&self) -> &[Codec] {
        &self.codecs
    }

    /// Codecs that answered `STATESTS` but could not be read.
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }

    /// Number of endpoints.
    pub fn endpoints(&self) -> usize {
        self.endpoints.len()
    }

    /// Endpoint `index` and the codec it belongs to.
    pub fn endpoint(&self, index: usize) -> Option<(&Codec, &Endpoint)> {
        let (c, e) = self.endpoints.get(index)?;
        Some((self.codecs.get(*c)?, e))
    }

    /// The interrupt vector (`None`: polled).
    pub fn vector(&self) -> Option<u8> {
        self.vector
    }

    /// Whether the controller took the DMA position buffer.
    pub fn position_buffer(&self) -> bool {
        self.posbuf
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Why the controller was given up, if it was.
    pub fn broken(&self) -> Option<&'static str> {
        self.broken
    }

    /// The DMA memory.
    pub fn dma(&self) -> &D {
        &self.dma
    }

    /// The clock.
    pub fn clock(&self) -> &P {
        &self.clock
    }

    /// IOVA of the command page.
    pub fn command_page(&self) -> u64 {
        self.cmd
    }

    /// Pages the driver has in the controller's domain: the command page
    /// and, per open stream, its BDL page and its ring.
    pub fn owned_pages(&self) -> usize {
        1 + self.streams.iter().flatten().map(|s| 1 + s.bufs.data.pages()).sum::<usize>()
    }

    /// Open streams.
    pub fn open_streams(&self) -> usize {
        self.streams.iter().flatten().count()
    }

    /// Whether any stream runs.
    pub fn running(&self) -> bool {
        self.streams.iter().flatten().any(|s| s.state == State::Running)
    }

    /// What is known about stream `id`.
    pub fn stream(&self, id: usize) -> Option<StreamInfo> {
        let s = self.streams.get(id)?.as_ref()?;
        Some(StreamInfo {
            endpoint: s.endpoint,
            direction: s.direction,
            format: s.format,
            geometry: s.geometry,
            layout: s.layout,
            state: s.state,
            tag: s.tag,
            data_iova: s.data_iova,
            bdl_iova: s.bdl,
            snapshot: s.progress.snap,
            lpib: s.use_lpib,
        })
    }

    /// Whether something is plugged into endpoint `index`'s jack.
    pub fn presence(&mut self, index: usize) -> Result<Option<bool>, AudioError> {
        let (c, ep) = self.endpoints.get(index).ok_or(AudioError::NoEndpoint)?.clone();
        let cad = self.codecs[c].addr;
        codec::presence(&mut Link { hda: self, cad }, &ep)
    }

    /// Open a stream on an endpoint. `bufs.data` must hold the ring
    /// (`geometry.layout(format).data_pages` pages at least) and is mapped
    /// into the controller's domain, writable only for capture; the status
    /// page is initialized. Returns the stream id (its descriptor's index).
    pub fn open(&mut self, cfg: StreamConfig, bufs: &Buffers<D::Shared>) -> Result<usize, AudioError> {
        if let Some(why) = self.broken {
            return Err(AudioError::Broken(why));
        }
        let (c, ep) = self.endpoints.get(cfg.endpoint).ok_or(AudioError::NoEndpoint)?.clone();
        if ep.kind == codec::Kind::Digital {
            return Err(AudioError::NotSupported("digital endpoint"));
        }
        let layout = cfg.geometry.layout(cfg.format)?;
        let word = spec::format_word(cfg.format).ok_or(AudioError::BadFormat)?;
        if !ep.supports(cfg.format.rate, cfg.format.bits, cfg.format.channels) {
            return Err(AudioError::BadFormat);
        }
        if bufs.data.pages() < layout.data_pages
            || bufs.data.pages() > pcm::MAX_DATA_PAGES
            || bufs.status.pages() == 0
            || bufs.control.pages() == 0
        {
            return Err(AudioError::BadGeometry);
        }
        // One stream per endpoint, and per converter.
        let busy = self.streams.iter().flatten().any(|s| {
            let (oc, other) = &self.endpoints[s.endpoint];
            s.endpoint == cfg.endpoint
                || (*oc == c && other.direction == ep.direction && other.converter == ep.converter)
        });
        if busy {
            return Err(AudioError::Busy);
        }
        let (first, count) = match ep.direction {
            Direction::Capture => (0, usize::from(self.gcap.iss)),
            Direction::Playback => (usize::from(self.gcap.iss), usize::from(self.gcap.oss)),
        };
        let index = (first..first + count).find(|i| self.streams[*i].is_none()).ok_or(AudioError::NoDescriptor)?;
        let tag = (index - first) as u8 + 1;

        let bdl = self.dma.alloc_page().ok_or(AudioError::Dma)?;
        let Some(data_iova) = self.dma.map_shared(&bufs.data, ep.direction == Direction::Capture) else {
            self.dma.free_page(bdl);
            return Err(AudioError::Dma);
        };
        let mut stream = Stream {
            endpoint: cfg.endpoint,
            direction: ep.direction,
            format: cfg.format,
            geometry: cfg.geometry,
            layout,
            bufs: bufs.clone(),
            data_iova,
            bdl,
            tag,
            state: State::Stopped,
            dirty: false,
            ptr: Pointer::new(layout.ring_bytes, 0),
            base: 0,
            use_lpib: self.cfg.position == Position::Lpib || !self.posbuf,
            idle: 0,
            progress: Progress::default(),
        };
        let cad = self.codecs[c].addr;
        let afg = self.codecs[c].afg;
        let done = self
            .write_bdl(&stream, None)
            .and_then(|()| self.arm(index, &stream, word))
            .and_then(|()| codec::configure(&mut Link { hda: self, cad }, afg, &ep, word, tag));
        if let Err(e) = done {
            let _ = self.reset_descriptor(index);
            let _ = codec::release(&mut Link { hda: self, cad }, &ep);
            let _ = self.dma.unmap_shared(data_iova, bufs.data.pages());
            self.dma.free_page(bdl);
            return Err(e);
        }
        if !pcm::init_status(bufs.status.words(), cfg.format, cfg.geometry, layout, ep.direction) {
            // Cannot happen (a page holds the header); treat as geometry.
            let _ = self.reset_descriptor(index);
            let _ = codec::release(&mut Link { hda: self, cad }, &ep);
            let _ = self.dma.unmap_shared(data_iova, bufs.data.pages());
            self.dma.free_page(bdl);
            return Err(AudioError::BadGeometry);
        }
        if stream.direction == Direction::Playback {
            pcm::zero(bufs.data.words(), 0, u64::from(layout.ring_bytes));
        }
        stream.dirty = false;
        self.streams[index] = Some(stream);
        Ok(index)
    }

    /// One BDL entry per period, each interrupting on completion; with
    /// `at`, every entry names that address instead of the ring.
    fn write_bdl(&mut self, s: &Stream<D::Shared>, at: Option<u64>) -> Result<(), AudioError> {
        for i in 0..u64::from(s.geometry.periods) {
            let addr = at.unwrap_or(s.data_iova + i * u64::from(s.layout.period_bytes));
            let off = i * spec::BDL_ENTRY;
            let ok = self.dma.write_u64(s.bdl, off, addr)
                && self.dma.write_u32(s.bdl, off + 8, s.layout.period_bytes)
                && self.dma.write_u32(s.bdl, off + 12, spec::BDL_IOC);
            if !ok {
                return Err(AudioError::Dma);
            }
        }
        Ok(())
    }

    /// Stream reset: assert, wait for it to read back, deassert, wait.
    fn reset_descriptor(&mut self, index: usize) -> Result<(), AudioError> {
        let ctl = sd(index) + reg::sd::CTL;
        let (regs, clock) = (&mut self.regs, &self.clock);
        let _ = regs.write8(ctl, 0);
        if !wait(clock, STREAM_NS, || regs.read8(ctl).is_some_and(|v| v & sdbits::RUN == 0)) {
            return Err(AudioError::Timeout("stream does not stop"));
        }
        if !regs.write8(ctl, sdbits::SRST) {
            return Err(AudioError::Mmio);
        }
        if !wait(clock, STREAM_NS, || regs.read8(ctl).is_some_and(|v| v & sdbits::SRST != 0)) {
            return Err(AudioError::Timeout("stream does not enter reset"));
        }
        let _ = regs.write8(ctl, 0);
        if !wait(clock, STREAM_NS, || regs.read8(ctl).is_some_and(|v| v & sdbits::SRST == 0)) {
            return Err(AudioError::Timeout("stream does not leave reset"));
        }
        let _ = regs.write8(sd(index) + reg::sd::STS, sdbits::STS_ALL);
        Ok(())
    }

    /// Reset descriptor `index` and program it for `s`.
    fn arm(&mut self, index: usize, s: &Stream<D::Shared>, format: u16) -> Result<(), AudioError> {
        self.reset_descriptor(index)?;
        let base = sd(index);
        let ok = self.regs.write8(base + reg::sd::TAG, s.tag << 4)
            && self.regs.write32(base + reg::sd::CBL, s.layout.ring_bytes)
            && self.regs.write16(base + reg::sd::LVI, (s.geometry.periods - 1) as u16)
            && self.regs.write16(base + reg::sd::FMT, format)
            && self.regs.write32(base + reg::sd::BDPL, s.bdl as u32)
            && self.regs.write32(base + reg::sd::BDPU, (s.bdl >> 32) as u32);
        if ok { Ok(()) } else { Err(AudioError::Mmio) }
    }

    /// Start stream `id` at ring offset 0. The hardware pointer is rounded
    /// up to a whole ring first, so frame `n` stays at ring index
    /// `n % ring_frames`.
    pub fn start(&mut self, id: usize) -> Result<(), AudioError> {
        if let Some(why) = self.broken {
            return Err(AudioError::Broken(why));
        }
        let mut s = self.streams.get_mut(id).ok_or(AudioError::NoStream)?.take().ok_or(AudioError::NoStream)?;
        let r = self.start_taken(id, &mut s);
        self.streams[id] = Some(s);
        r
    }

    fn start_taken(&mut self, id: usize, s: &mut Stream<D::Shared>) -> Result<(), AudioError> {
        match s.state {
            State::Stopped => {}
            State::Running => return Err(AudioError::State("already running")),
            State::Failed => return Err(AudioError::State("failed")),
        }
        if s.dirty {
            let word = spec::format_word(s.format).ok_or(AudioError::BadFormat)?;
            self.arm(id, s, word)?;
            s.dirty = false;
        }
        let base = sd(id);
        // Every start follows a stream reset (`arm`), so the device begins
        // at the first BDL entry with its position at 0. The LPIB register
        // is not read for the baseline: QEMU keeps the last run's value
        // across the reset and clears it only when RUN is set, and a stale
        // baseline credits the stream most of a ring it never played. The
        // position buffer entry (stale too: the controller writes it only
        // when it moves data) is cleared for the same reason.
        if !self.dma.write_u32(self.cmd, POSBUF_OFFSET + id as u64 * spec::POSBUF_ENTRY, 0) {
            return Err(AudioError::Dma);
        }
        s.ptr = Pointer::new(s.layout.ring_bytes, 0);
        s.idle = 0;
        s.progress.restart(s.bufs.status.words(), s.layout.ring_frames, self.clock.now_ns());
        s.base = s.progress.snap.hw_ptr;
        let intctl = self.regs.read32(reg::INTCTL).ok_or(AudioError::Mmio)?;
        let ok = self.regs.write8(base + reg::sd::STS, sdbits::STS_ALL)
            && self.regs.write32(reg::INTCTL, intctl | (1 << id))
            && self.regs.write8(base + reg::sd::CTL, sdbits::RUN | sdbits::IOCE | sdbits::FEIE | sdbits::DEIE);
        if !ok {
            return Err(AudioError::Mmio);
        }
        s.dirty = true;
        s.state = State::Running;
        pcm::set_state(s.bufs.status.words(), pcm::state::RUNNING);
        Ok(())
    }

    /// Stop stream `id`: the DMA engine is stopped, the position read one
    /// last time and a playback ring zeroed.
    pub fn stop(&mut self, id: usize) -> Result<(), AudioError> {
        let mut s = self.streams.get_mut(id).ok_or(AudioError::NoStream)?.take().ok_or(AudioError::NoStream)?;
        let r = if s.state == State::Running { self.halt(id, &mut s, pcm::state::STOPPED) } else { Ok(()) };
        self.streams[id] = Some(s);
        r
    }

    fn halt(&mut self, id: usize, s: &mut Stream<D::Shared>, state: u64) -> Result<(), AudioError> {
        let base = sd(id);
        let _ = self.regs.write8(base + reg::sd::CTL, 0);
        let (regs, clock) = (&self.regs, &self.clock);
        let stopped = wait(clock, STREAM_NS, || regs.read8(base + reg::sd::CTL).is_some_and(|v| v & sdbits::RUN == 0));
        if let Some(v) = self.regs.read32(reg::INTCTL) {
            let _ = self.regs.write32(reg::INTCTL, v & !(1 << id));
        }
        if state == pcm::state::STOPPED {
            self.update(id, s);
        }
        let _ = self.regs.write8(base + reg::sd::STS, sdbits::STS_ALL);
        s.state = if state == pcm::state::FAILED { State::Failed } else { State::Stopped };
        if s.direction == Direction::Playback {
            pcm::zero(s.bufs.data.words(), 0, u64::from(s.layout.ring_bytes));
        }
        pcm::set_state(s.bufs.status.words(), state);
        if stopped {
            Ok(())
        } else {
            // A DMA engine that ignores RUN = 0: nothing more is sent.
            self.broken = Some("stream does not stop");
            Err(AudioError::Broken("stream does not stop"))
        }
    }

    /// Read the stream's position and publish it. `true` if a period completed.
    fn update(&mut self, id: usize, s: &mut Stream<D::Shared>) -> bool {
        let Some(lpib) = self.regs.read32(sd(id) + reg::sd::LPIB) else { return false };
        let pos = if s.use_lpib {
            lpib
        } else {
            let Some(buf) = self.dma.read_u32(self.cmd, POSBUF_OFFSET + id as u64 * spec::POSBUF_ENTRY) else {
                return false;
            };
            if self.cfg.position == Position::Auto && buf == 0 && lpib != 0 && s.ptr.bytes() == 0 {
                // The controller moves LPIB but never writes the buffer.
                s.idle += 1;
                if s.idle >= 2 {
                    s.use_lpib = true;
                    self.stats.lpib_fallbacks += 1;
                }
            } else {
                s.idle = 0;
            }
            if s.use_lpib { lpib } else { buf }
        };
        s.ptr.advance(pos);
        let hw = s.base + s.ptr.bytes() / u64::from(s.layout.frame_bytes);
        let b = &s.bufs;
        let periods = s.progress.advance(
            b.data.words(),
            b.status.words(),
            b.control.words(),
            s.direction,
            s.layout,
            s.geometry.period_frames,
            hw,
            self.clock.now_ns(),
        );
        periods != 0
    }

    /// Service the controller (from its interrupt, or a poll): every
    /// running stream's status is acknowledged and its position
    /// published. Returns a bit per stream id whose period count moved or
    /// that failed.
    pub fn service(&mut self) -> u32 {
        self.stats.services += 1;
        if self.broken.is_some() {
            return 0;
        }
        let mut woke = 0;
        for id in 0..self.streams.len() {
            let Some(mut s) = self.streams[id].take() else { continue };
            if s.state == State::Running {
                let at = sd(id) + reg::sd::STS;
                let sts = self.regs.read8(at).unwrap_or(0) & sdbits::STS_ALL;
                if sts != 0 {
                    let _ = self.regs.write8(at, sts);
                }
                if sts & sdbits::BCIS != 0 {
                    self.stats.completions += 1;
                }
                if sts & sdbits::FIFOE != 0 {
                    self.stats.fifo_errors += 1;
                    s.progress.error();
                }
                if sts & sdbits::DESE != 0 {
                    self.stats.descriptor_errors += 1;
                    s.progress.error();
                    pcm::publish(s.bufs.status.words(), s.progress.snap);
                    let _ = self.halt(id, &mut s, pcm::state::FAILED);
                    woke |= 1 << id;
                } else if self.update(id, &mut s) || sts & sdbits::FIFOE != 0 {
                    woke |= 1 << id;
                }
            }
            self.streams[id] = Some(s);
        }
        woke
    }

    /// Close stream `id`: stopped, its descriptor reset, the converter
    /// taken off the stream, the ring unmapped from the domain (after
    /// which the device can no longer reach it) and the BDL page freed.
    pub fn close(&mut self, id: usize) -> Result<(), AudioError> {
        let mut s = self.streams.get_mut(id).ok_or(AudioError::NoStream)?.take().ok_or(AudioError::NoStream)?;
        if s.state == State::Running {
            let _ = self.halt(id, &mut s, pcm::state::STOPPED);
        }
        let _ = self.reset_descriptor(id);
        let _ = self.regs.write32(sd(id) + reg::sd::BDPL, 0);
        let _ = self.regs.write32(sd(id) + reg::sd::BDPU, 0);
        if let Some((c, ep)) = self.endpoints.get(s.endpoint).cloned() {
            let cad = self.codecs[c].addr;
            let _ = codec::release(&mut Link { hda: self, cad }, &ep);
        }
        pcm::set_state(s.bufs.status.words(), pcm::state::CLOSED);
        // On a failed invalidation the domain keeps the ring alive itself.
        let unmapped = self.dma.unmap_shared(s.data_iova, s.bufs.data.pages());
        self.dma.free_page(s.bdl);
        if unmapped { Ok(()) } else { Err(AudioError::Dma) }
    }

    /// Self-tests only: make every BDL entry of the stopped stream `id`
    /// name `iova` instead of its ring (a period must fit one page), to
    /// prove that the IOMMU, not the driver, confines the controller.
    pub fn redirect(&mut self, id: usize, iova: u64) -> Result<(), AudioError> {
        let s = self.streams.get_mut(id).ok_or(AudioError::NoStream)?.take().ok_or(AudioError::NoStream)?;
        let r = if s.state != State::Stopped {
            Err(AudioError::State("not stopped"))
        } else if u64::from(s.layout.period_bytes) > PAGE || iova % 128 != 0 {
            Err(AudioError::BadGeometry)
        } else {
            self.write_bdl(&s, Some(iova))
        };
        self.streams[id] = Some(s);
        r
    }

    /// Close every stream, stop the rings and leave the controller in
    /// reset; the register and DMA handles come back with nothing mapped
    /// (unless an invalidation failed).
    pub fn shutdown(mut self) -> (R, D) {
        for id in 0..self.streams.len() {
            if self.streams[id].is_some() {
                let _ = self.close(id);
            }
        }
        let _ = quiesce(&mut self.regs, &self.clock);
        self.dma.free_page(self.cmd);
        (self.regs, self.dma)
    }
}
