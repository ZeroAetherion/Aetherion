//! `/dev/aetherion-audio`: PCM streams of the kernel's audio devices
//! (seraph-audio) for a Ring-3 audio service.
//!
//! A process opens `/dev/aetherion-audio` (misc 10:246), lists the
//! endpoints (a codec's line out, headphone jack, microphone...) with the
//! formats they take, and opens a stream on one. The stream comes back as a
//! **stream descriptor** whose three shared areas it maps with
//! `mmap(MAP_SHARED)`:
//!
//! | offset              | area                                     | prot                         |
//! |---------------------|------------------------------------------|------------------------------|
//! | [`STATUS_OFFSET`]   | the status page (kernel-written)         | r-- only                     |
//! | [`CONTROL_OFFSET`]  | the control page (the application's)     | rw-                          |
//! | [`DATA_OFFSET`]     | the PCM ring                             | rw- playback, r-- capture    |
//!
//! never executable. The ring is the device's DMA buffer: the controller
//! reads a playback ring (and writes a capture ring) through its IOMMU
//! domain, so no sample is copied by the kernel. Frame `n` of the stream
//! lives at ring index `n % ring_frames`; the status page's `hw_ptr` counts
//! the frames the device has played or captured, the control page's
//! `appl_ptr` the frames the application has written or read
//! ([`seraph_audio::pcm`] is the layout). The registers, the interrupts and
//! every DMA mapping stay in the kernel.
//!
//! `read` of a stream descriptor returns one `u64`: the periods completed
//! since the last `read` (it blocks while there are none, `EAGAIN` with
//! `O_NONBLOCK`); `poll` / `epoll` report `IN` while such periods are
//! pending, `ERR` once the device failed the stream and `HUP` once the
//! kernel closed it (its capability was revoked, or the process that opened
//! it is gone).
//!
//! **Authority**: the process's `Object::Audio` capability (capability kind
//! 17). READ opens the device and queries it; READ | WRITE opens playback
//! streams; READ | EXECUTE opens capture streams (a microphone listens:
//! forked children get EXECUTE only when their parent names kind 17 in its
//! child scope). A stream is minted in the *process's* agent as a child of
//! that capability, so revoking it closes every stream opened through it;
//! every open, denial and close is audited by the audio service. Closing the
//! stream's last descriptor stops the device, takes the ring out of its
//! IOMMU domain and only then frees the memory; mappings that outlive the
//! descriptor keep their pages, which no device reaches any more.
//!
//! Streams are device state: a process holding the device or a stream is
//! not checkpointable (`EOPNOTSUPP`), and whatever replaces a process's
//! descriptors (a restore, `execve`'s close-on-exec, exit) closes its
//! streams like any `close`.
//!
//! The complete Ring-3 ABI is `docs/abi/aetherion-audio.md`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use seraph_audio::pcm;
use seraph_gpu::Memory;

use crate::errno::*;
use crate::files::{ev, o};
use crate::jobs::{HostJob, HostVal};
use crate::linux::{Host, Id, Linux, Obj, Ret, SysResult};
use crate::mm::{Prot, UserSpace};
use crate::waitq::{Edge, Waitq};

/// `mmap` offset of the status page (read-only).
pub const STATUS_OFFSET: u64 = 0;
/// `mmap` offset of the control page.
pub const CONTROL_OFFSET: u64 = 1 << 32;
/// `mmap` offset of the PCM ring.
pub const DATA_OFFSET: u64 = 2 << 32;
/// Streams one process may hold.
pub const MAX_STREAMS: usize = 8;
/// The ABI version [`ioc::INFO`] reports.
pub const VERSION: u32 = 1;
/// Bytes of an endpoint's name, NUL padded (at most 31 are used).
pub const NAME_BYTES: usize = 32;

/// Ioctls.
pub mod ioc {
    const fn io(dir: u32, ty: u8, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((ty as u32) << 8) | nr
    }
    /// `sizeof(struct aetherion_audio_info)`.
    pub const INFO_SIZE: u32 = 32;
    /// `sizeof(struct aetherion_audio_endpoint)`.
    pub const ENDPOINT_SIZE: u32 = 64;
    /// `sizeof(struct aetherion_audio_open)`.
    pub const OPEN_SIZE: u32 = 32;
    /// `sizeof(struct aetherion_audio_stream_info)`.
    pub const STREAM_INFO_SIZE: u32 = 64;
    /// `/dev/aetherion-audio`: the service's counts
    /// (`_IOR('A', 1, aetherion_audio_info)`).
    pub const INFO: u32 = io(2, b'A', 0x01, INFO_SIZE);
    /// `/dev/aetherion-audio`: one endpoint
    /// (`_IOWR('A', 2, aetherion_audio_endpoint)`; `ENODEV` past the last).
    pub const ENDPOINT: u32 = io(3, b'A', 0x02, ENDPOINT_SIZE);
    /// `/dev/aetherion-audio`: open a stream
    /// (`_IOW('A', 3, aetherion_audio_open)`); returns the stream
    /// descriptor (`O_CLOEXEC`).
    pub const OPEN: u32 = io(1, b'A', 0x03, OPEN_SIZE);
    /// Stream: its layout (`_IOR('A', 4, aetherion_audio_stream_info)`).
    pub const STREAM_INFO: u32 = io(2, b'A', 0x04, STREAM_INFO_SIZE);
    /// Stream: start the device (`_IO('A', 5)`).
    pub const START: u32 = io(0, b'A', 0x05, 0);
    /// Stream: stop the device (`_IO('A', 6)`).
    pub const STOP: u32 = io(0, b'A', 0x06, 0);
}

/// `aetherion_audio_endpoint.flags` bits.
pub mod endpoint_flags {
    /// A capture endpoint (else playback).
    pub const CAPTURE: u32 = 1;
    /// The jack reports whether something is plugged in.
    pub const JACK_DETECT: u32 = 2;
    /// Something is plugged in (only with [`JACK_DETECT`]).
    pub const PLUGGED: u32 = 4;
    /// A stream is open on it.
    pub const BUSY: u32 = 8;
}

/// The service's counts (`struct aetherion_audio_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioInfo {
    /// Controllers attached.
    pub devices: u32,
    /// Endpoints over all of them.
    pub endpoints: u32,
    /// Streams open (every process's).
    pub streams: u32,
}

impl AudioInfo {
    /// `u32 version; u32 devices; u32 endpoints; u32 streams; u64 reserved[2]`.
    pub fn encode(&self) -> [u8; ioc::INFO_SIZE as usize] {
        let mut b = [0u8; ioc::INFO_SIZE as usize];
        b[0..4].copy_from_slice(&VERSION.to_le_bytes());
        b[4..8].copy_from_slice(&self.devices.to_le_bytes());
        b[8..12].copy_from_slice(&self.endpoints.to_le_bytes());
        b[12..16].copy_from_slice(&self.streams.to_le_bytes());
        b
    }
}

/// An endpoint's facts (`struct aetherion_audio_endpoint`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointFacts {
    /// [`endpoint_flags`].
    pub flags: u32,
    /// The controller it belongs to.
    pub device: u32,
    /// 0 other, 1 line out, 2 speaker, 3 headphone, 4 line in,
    /// 5 microphone, 6 digital.
    pub kind: u32,
    /// Sample rates: bit `i` = the `i`-th of 8000, 11025, 16000, 22050,
    /// 32000, 44100, 48000, 88200, 96000, 176400, 192000, 384000 Hz.
    pub rates: u32,
    /// Sample sizes: bit `i` = the `i`-th of 8, 16, 20, 24, 32 bits.
    pub bits: u32,
    /// Most channels.
    pub channels: u32,
    /// The codec's vendor and device id.
    pub vendor: u32,
    /// A name for people (at most 31 bytes are reported).
    pub name: String,
}

impl EndpointFacts {
    /// `u32 index; u32 flags; u32 device; u32 kind; u32 rates; u32 bits;
    /// u32 channels; u32 vendor; char name[32]`.
    pub fn encode(&self, index: u32) -> [u8; ioc::ENDPOINT_SIZE as usize] {
        let mut b = [0u8; ioc::ENDPOINT_SIZE as usize];
        let words = [index, self.flags, self.device, self.kind, self.rates, self.bits, self.channels, self.vendor];
        for (i, w) in words.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        let name = self.name.as_bytes();
        let n = name.len().min(NAME_BYTES - 1);
        b[32..32 + n].copy_from_slice(&name[..n]);
        b
    }
}

/// A stream request (`struct aetherion_audio_open`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioSpec {
    /// Endpoint index (its direction is the stream's).
    pub endpoint: u32,
    /// Sample rate in Hz.
    pub rate: u32,
    /// Channels.
    pub channels: u8,
    /// Bits per sample (16 in 2 bytes; 20, 24 and 32 in 4).
    pub bits: u8,
    /// Frames per period (a period completion is a wake-up).
    pub period_frames: u32,
    /// Periods in the ring.
    pub periods: u32,
}

impl AudioSpec {
    /// Decode an `aetherion_audio_open`: `u32 endpoint; u32 rate; u8
    /// channels; u8 bits; u8 flags; u8 pad; u32 period_frames; u32 periods;
    /// u32 reserved[3]` (flags, pad and reserved zero). The geometry limits
    /// are the kernel's ([`seraph_audio::pcm::Geometry::layout`]); here only
    /// what no device could take is `EINVAL`.
    pub fn decode(b: &[u8]) -> Result<Self, Errno> {
        if b.len() != ioc::OPEN_SIZE as usize || b[10] != 0 || b[11] != 0 || b[20..].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let s = Self {
            endpoint: u32_at(0),
            rate: u32_at(4),
            channels: b[8],
            bits: b[9],
            period_frames: u32_at(12),
            periods: u32_at(16),
        };
        let format = pcm::Format { rate: s.rate, channels: s.channels, bits: s.bits };
        let geometry = pcm::Geometry { period_frames: s.period_frames, periods: s.periods };
        if s.rate == 0 || geometry.layout(format).is_err() {
            return Err(EINVAL);
        }
        Ok(s)
    }

    /// The 32-byte request.
    pub fn encode(&self) -> [u8; ioc::OPEN_SIZE as usize] {
        let mut b = [0u8; ioc::OPEN_SIZE as usize];
        b[0..4].copy_from_slice(&self.endpoint.to_le_bytes());
        b[4..8].copy_from_slice(&self.rate.to_le_bytes());
        b[8] = self.channels;
        b[9] = self.bits;
        b[12..16].copy_from_slice(&self.period_frames.to_le_bytes());
        b[16..20].copy_from_slice(&self.periods.to_le_bytes());
        b
    }
}

/// A stream as the host opened it.
#[derive(Clone, Debug)]
pub struct AudioStream<M> {
    /// The host's handle for [`Host::audio_ctl`] and [`Host::audio_close`]
    /// (the audio service's stream id).
    pub stream: u64,
    /// The endpoint it plays to or captures from.
    pub endpoint: u32,
    /// A capture stream.
    pub capture: bool,
    /// What the device was set to.
    pub spec: AudioSpec,
    /// Bytes per frame.
    pub frame_bytes: u32,
    /// Frames in the ring.
    pub ring_frames: u32,
    /// The PCM ring (in the device's IOMMU domain until the close).
    pub data: M,
    /// The status page (the kernel writes it).
    pub status: M,
    /// The control page (the application writes it).
    pub control: M,
}

#[derive(Debug)]
pub(crate) struct Open<M> {
    /// The agent the stream was minted in (the opening process's).
    agent: ophanim_agent::AgentId,
    owner: Id,
    s: AudioStream<M>,
    /// Periods `read` has reported.
    seen: u64,
    /// (periods, state) at the last wake-up: an edge is a change.
    noted: (u64, u64),
    wq: Waitq,
}

/// Open streams by id.
#[derive(Debug)]
pub struct AudioStreams<M> {
    streams: BTreeMap<u64, Open<M>>,
}

impl<M> Default for AudioStreams<M> {
    fn default() -> Self {
        Self { streams: BTreeMap::new() }
    }
}

/// `(periods completed, state)` from a stream's status page.
fn progress<M: Memory>(s: &AudioStream<M>) -> (u64, u64) {
    let w = s.status.words();
    (pcm::periods_of(w), pcm::state_of(w))
}

impl<S: UserSpace> Linux<S> {
    /// `open("/dev/aetherion-audio")`: needs READ on the process's audio
    /// capability (`ENODEV` without one: no audio device, or none given).
    pub(crate) fn open_audio_dev<H: Host<Space = S>>(&mut self, host: &mut H, pid: Id) -> Result<Obj, Errno> {
        self.authorize_audio(host, pid, cherub_cap::Rights::READ)?;
        Ok(Obj::AudioDev)
    }

    fn authorize_audio<H: Host<Space = S>>(
        &self,
        host: &mut H,
        pid: Id,
        needed: cherub_cap::Rights,
    ) -> Result<(ophanim_agent::AgentId, cherub_cap::CapId), Errno> {
        let p = self.procs.get(&pid).ok_or(ESRCH)?;
        let (agent, cap) = (p.agent, p.audio.ok_or(ENODEV)?);
        match host.registry(|r| r.lookup(agent, cap, needed)) {
            Ok(ophanim_agent::Object::Audio(_)) => Ok((agent, cap)),
            _ => Err(EACCES),
        }
    }

    /// Ioctls of `/dev/aetherion-audio`.
    pub(crate) fn audiodev_ioctl<H: Host<Space = S>>(
        &mut self,
        host: &mut H,
        tid: Id,
        pid: Id,
        req: u32,
        arg: u64,
    ) -> SysResult {
        use cherub_cap::Rights;
        match req {
            ioc::INFO => {
                let (agent, cap) = self.authorize_audio(host, pid, Rights::READ)?;
                let HostVal::AudioInfo(i) = self.host_job(HostJob::AudioInfo { agent, cap })? else { return Err(EIO) };
                self.mm(tid)?.copy_out(arg, &i.encode())?;
                Ok(Ret::Val(0))
            }
            ioc::ENDPOINT => {
                let mut b = [0u8; ioc::ENDPOINT_SIZE as usize];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let index = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let (agent, cap) = self.authorize_audio(host, pid, Rights::READ)?;
                let HostVal::AudioEndpoint(f) = self.host_job(HostJob::AudioEndpoint { agent, cap, index })? else {
                    return Err(EIO);
                };
                self.mm(tid)?.copy_out(arg, &f.encode(index))?;
                Ok(Ret::Val(0))
            }
            ioc::OPEN => {
                let mut b = [0u8; ioc::OPEN_SIZE as usize];
                self.mm(tid)?.copy_in(arg, &mut b)?;
                let spec = AudioSpec::decode(&b)?;
                // READ here; the service asks for WRITE (playback) or
                // EXECUTE (capture) once it knows the endpoint's direction.
                let (agent, cap) = self.authorize_audio(host, pid, Rights::READ)?;
                if self.audio.streams.values().filter(|l| l.owner == pid).count() >= MAX_STREAMS {
                    return Err(EMFILE);
                }
                let HostVal::AudioStream(s) = self.host_job(HostJob::AudioOpen { agent, cap, spec })? else {
                    return Err(EIO);
                };
                // After the last job: commit.
                let id = self.alloc_obj();
                let noted = progress(&s);
                self.audio
                    .streams
                    .insert(id, Open { agent, owner: pid, seen: noted.0, noted, s, wq: Waitq::default() });
                let f = self.new_file(Obj::AudioStream(id), o::RDWR);
                match self.install(pid, f, true, 0) {
                    Ok(fd) => Ok(Ret::Val(i64::from(fd))),
                    Err(e) => {
                        self.put_file(host, f);
                        Err(e)
                    }
                }
            }
            _ => Err(ENOTTY),
        }
    }

    /// Ioctls of a stream descriptor.
    pub(crate) fn audiostream_ioctl(&mut self, tid: Id, id: u64, req: u32, arg: u64) -> SysResult {
        let l = self.audio.streams.get(&id).ok_or(EBADF)?;
        match req {
            ioc::STREAM_INFO => {
                // struct aetherion_audio_stream_info { u64 stream; u32
                // endpoint, direction, rate, channels, bits, frame_bytes,
                // period_frames, ring_frames; u64 data_bytes, status_bytes,
                // control_bytes }.
                let (s, page) = (&l.s, crate::mm::PAGE);
                let mut b = [0u8; ioc::STREAM_INFO_SIZE as usize];
                b[0..8].copy_from_slice(&s.stream.to_le_bytes());
                let words = [
                    s.endpoint,
                    u32::from(s.capture),
                    s.spec.rate,
                    u32::from(s.spec.channels),
                    u32::from(s.spec.bits),
                    s.frame_bytes,
                    s.spec.period_frames,
                    s.ring_frames,
                ];
                for (i, w) in words.iter().enumerate() {
                    b[8 + 4 * i..12 + 4 * i].copy_from_slice(&w.to_le_bytes());
                }
                for (i, m) in [&s.data, &s.status, &s.control].into_iter().enumerate() {
                    b[40 + 8 * i..48 + 8 * i].copy_from_slice(&(m.pages() as u64 * page).to_le_bytes());
                }
                self.mm(tid)?.copy_out(arg, &b)?;
                Ok(Ret::Val(0))
            }
            ioc::START | ioc::STOP => {
                // The descriptor is the authority; the service still checks
                // the stream capability in the opener's agent (revoked:
                // `EACCES`, and the stream is on its way out).
                let (agent, stream) = (l.agent, l.s.stream);
                self.host_job(HostJob::AudioCtl { agent, stream, start: req == ioc::START })?;
                Ok(Ret::Val(0))
            }
            _ => Err(ENOTTY),
        }
    }

    /// `mmap` of a stream descriptor.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audiostream_mmap(
        &mut self,
        tid: Id,
        id: u64,
        addr: u64,
        len: u64,
        prot: Prot,
        shared: bool,
        fixed: bool,
        off: u64,
    ) -> SysResult {
        if !shared {
            return Err(EINVAL);
        }
        if prot.contains(Prot::EXEC) {
            return Err(EACCES);
        }
        let s = &self.audio.streams.get(&id).ok_or(EBADF)?.s;
        let (mem, read_only) = match off {
            // The kernel writes it; Ring 3 only reads.
            STATUS_OFFSET => (s.status.clone(), true),
            CONTROL_OFFSET => (s.control.clone(), false),
            // The device writes a capture ring; Ring 3 only reads.
            DATA_OFFSET => (s.data.clone(), s.capture),
            _ => return Err(EINVAL),
        };
        if read_only && prot.contains(Prot::WRITE) {
            return Err(EACCES);
        }
        let start = self.mm(tid)?.map_device(addr, len, prot, &[mem], fixed)?;
        Ok(Ret::Val(start as i64))
    }

    /// `read` of a stream descriptor: the periods completed since the last
    /// one, as a `u64`. Pending periods come first; then a failed stream is
    /// `EIO` and one the kernel closed `ENODEV`.
    pub(crate) fn audiostream_read(
        &mut self,
        tid: Id,
        id: u64,
        iov: &[(u64, usize)],
        nonblock: bool,
    ) -> Result<Option<usize>, Errno> {
        let room = iov.iter().fold(0usize, |a, v| a.saturating_add(v.1));
        if room < 8 {
            return Err(EINVAL);
        }
        let l = self.audio.streams.get_mut(&id).ok_or(EBADF)?;
        let (periods, state) = progress(&l.s);
        let done = periods.wrapping_sub(l.seen);
        if done == 0 {
            return match state {
                pcm::state::FAILED => Err(EIO),
                pcm::state::CLOSED => Err(ENODEV),
                _ if nonblock => Err(EAGAIN),
                _ => {
                    l.wq.wait(tid);
                    Ok(None)
                }
            };
        }
        // Copy out first: a bad buffer takes nothing.
        let n = self.scatter(tid, iov, &done.to_le_bytes())?;
        if let Some(l) = self.audio.streams.get_mut(&id) {
            l.seen = periods;
        }
        Ok(Some(n))
    }

    /// The stream's last descriptor closed: close it at the device
    /// (deferred: the device is stopped and the ring leaves its IOMMU
    /// domain before the memory can go).
    pub(crate) fn close_audiostream(&mut self, id: u64) {
        if let Some(l) = self.audio.streams.remove(&id) {
            self.deferred.close.push(crate::jobs::Close::Audio { agent: l.agent, stream: l.s.stream });
            let w = l.wq.into_waiters();
            self.wake_all(w);
        }
    }

    pub(crate) fn audiostream_readiness(&self, id: u64) -> u32 {
        let Some(l) = self.audio.streams.get(&id) else { return ev::NVAL };
        let (periods, state) = progress(&l.s);
        (if periods != l.seen { ev::IN } else { 0 })
            | (if state == pcm::state::FAILED { ev::ERR } else { 0 })
            | (if state == pcm::state::CLOSED { ev::HUP } else { 0 })
    }

    pub(crate) fn audiostream_edges(&self, id: u64) -> (u64, u64) {
        self.audio.streams.get(&id).map_or((0, 0), |l| l.wq.seq())
    }

    pub(crate) fn audiostream_wait(&mut self, tid: Id, id: u64) {
        if let Some(l) = self.audio.streams.get_mut(&id) {
            l.wq.wait(tid);
        }
    }

    /// The audio service made progress: wake the threads waiting on every
    /// stream whose period count or state moved (the kernel calls this from
    /// `audio-keeper`, after dropping the audio lock). Cheap when nothing
    /// moved: two loads per stream.
    pub fn audio_wake(&mut self) {
        let mut w = Vec::new();
        for l in self.audio.streams.values_mut() {
            let now = progress(&l.s);
            if now != l.noted {
                l.noted = now;
                w.extend(l.wq.wake(Edge::Read));
            }
        }
        self.wake_all(w);
    }

    /// Whether any stream is open (the kernel skips [`audio_wake`]
    /// otherwise).
    ///
    /// [`audio_wake`]: Self::audio_wake
    pub fn audio_residue(&self) -> usize {
        self.audio.streams.len()
    }
}
