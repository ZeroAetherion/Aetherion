//! `/dev/aetherion-audio`: the capability, the query and stream ioctls,
//! the three mappings, period wake-ups through `read` / `poll` / `epoll`,
//! what a child inherits, revocation, and streams that never outlive their
//! descriptor (close, exit, a checkpoint restore).
//!
//! The host's device is [`SoftAudio`]: two endpoints over the audio
//! service's real books (`seraph_audio::service`) and the real shared ring
//! (`seraph_audio::pcm`), its "hardware pointer" moved by the test.

use seraph_audio::Direction;
use seraph_audio::pcm;
use seraph_audio::service::{self, Entry, Table};

use super::*;
use crate::audio::{
    AudioInfo, AudioSpec, AudioStream, CONTROL_OFFSET, DATA_OFFSET, EndpointFacts, MAX_STREAMS, STATUS_OFFSET,
    endpoint_flags, ioc,
};
use crate::caps::{self, kind};

const O_NONBLOCK: u64 = 0o4000;
const PROT_READ: u64 = 1;
const PROT_RW: u64 = 3;
const POLLIN: u16 = 1;
const POLLERR: u16 = 8;
const POLLHUP: u16 = 16;

/// Endpoint 0: a line out. Endpoint 1: a microphone.
const LINE_OUT: u32 = 0;
const MIC: u32 = 1;

pub(super) struct SoftPcm {
    pub s: AudioStream<SoftMemory>,
    layout: pcm::Layout,
    progress: pcm::Progress,
    running: bool,
}

/// The test host's audio service.
pub(super) struct SoftAudio {
    payer: AgentId,
    table: Table,
    pub streams: BTreeMap<u64, SoftPcm>,
    /// Streams closed so far: (id, periods completed).
    pub closed: Vec<(u64, u64)>,
    /// Bytes charged to the payer and not refunded yet.
    pub charged: u64,
    /// Start / stop requests that reached the device.
    pub ctls: u32,
    /// More line outs, at endpoints `2..2 + extra`.
    pub extra: u32,
}

impl SoftAudio {
    pub(super) fn new(payer: AgentId) -> Self {
        Self {
            payer,
            table: Table::default(),
            streams: BTreeMap::new(),
            closed: Vec::new(),
            charged: 0,
            ctls: 0,
            extra: 0,
        }
    }

    pub(super) fn info(&mut self, reg: &mut Registry, agent: AgentId, cap: CapId) -> Result<AudioInfo, Errno> {
        service::authorize(reg, agent, cap, Rights::READ).map_err(|e| -e)?;
        Ok(AudioInfo { devices: 1, endpoints: 2 + self.extra, streams: self.table.len() as u32 })
    }

    fn busy(&self, endpoint: u32) -> bool {
        self.table.iter().any(|(_, e)| e.endpoint == endpoint)
    }

    pub(super) fn endpoint(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        index: u32,
    ) -> Result<EndpointFacts, Errno> {
        service::authorize(reg, agent, cap, Rights::READ).map_err(|e| -e)?;
        let busy = if self.busy(index) { endpoint_flags::BUSY } else { 0 };
        match index {
            n if n == LINE_OUT || (2..2 + self.extra).contains(&n) => Ok(EndpointFacts {
                flags: busy,
                device: 0,
                kind: 1,
                rates: (1 << 5) | (1 << 6),
                bits: (1 << 1) | (1 << 4),
                channels: 2,
                vendor: 0x1af4_0022,
                name: "soft line out".into(),
            }),
            MIC => Ok(EndpointFacts {
                flags: busy | endpoint_flags::CAPTURE | endpoint_flags::JACK_DETECT | endpoint_flags::PLUGGED,
                device: 0,
                kind: 5,
                rates: 1 << 6,
                bits: 1 << 1,
                channels: 2,
                vendor: 0x1af4_0022,
                name: "soft microphone with a name longer than the field".into(),
            }),
            _ => Err(ENODEV),
        }
    }

    pub(super) fn open(
        &mut self,
        reg: &mut Registry,
        agent: AgentId,
        cap: CapId,
        spec: &AudioSpec,
    ) -> Result<AudioStream<SoftMemory>, Errno> {
        let dir = match spec.endpoint {
            MIC => Direction::Capture,
            n if n == LINE_OUT || (2..2 + self.extra).contains(&n) => Direction::Playback,
            _ => {
                service::authorize(reg, agent, cap, Rights::READ).map_err(|e| -e)?;
                return Err(ENODEV);
            }
        };
        service::authorize(reg, agent, cap, service::open_rights(dir)).map_err(|e| -e)?;
        if self.busy(spec.endpoint) {
            return Err(EBUSY);
        }
        let format = pcm::Format { rate: spec.rate, channels: spec.channels, bits: spec.bits };
        let geometry = pcm::Geometry { period_frames: spec.period_frames, periods: spec.periods };
        let ok = [44_100, 48_000].contains(&spec.rate) && [16, 32].contains(&spec.bits) && spec.channels == 2;
        let layout = geometry.layout(format).map_err(|_| EINVAL)?;
        if !ok || (dir == Direction::Capture && (spec.rate, spec.bits) != (48_000, 16)) {
            return Err(EINVAL);
        }
        let bytes = service::memory_bytes(&layout);
        service::charge(reg, agent, self.payer, bytes).map_err(|e| -e)?;
        let id = self.table.next_id();
        let s = AudioStream {
            stream: id,
            endpoint: spec.endpoint,
            capture: dir == Direction::Capture,
            spec: *spec,
            frame_bytes: layout.frame_bytes,
            ring_frames: layout.ring_frames,
            data: SoftMemory::new(layout.data_pages),
            status: SoftMemory::new(1),
            control: SoftMemory::new(1),
        };
        assert!(pcm::init_status(s.status.words(), format, geometry, layout, dir));
        let stream_cap = match service::finish_open(reg, agent, cap, id, spec.endpoint, dir) {
            Ok(c) => c,
            Err(e) => {
                let _ = reg.refund(self.payer, ophanim_agent::Resource::MemoryBytes, bytes);
                return Err(-e);
            }
        };
        self.charged += bytes;
        let e = Entry {
            owner: agent,
            cap: stream_cap,
            payer: self.payer,
            charged: bytes,
            device: (0, id as usize),
            endpoint: spec.endpoint,
            direction: dir,
        };
        self.table.insert(id, e);
        self.streams.insert(id, SoftPcm { s: s.clone(), layout, progress: pcm::Progress::default(), running: false });
        Ok(s)
    }

    pub(super) fn ctl(&mut self, reg: &mut Registry, agent: AgentId, stream: u64, start: bool) -> Result<(), Errno> {
        let e = *self.table.get(stream).ok_or(ENODEV)?;
        if e.owner != agent {
            return Err(-service::denied(reg, agent, stream, service::EACCES));
        }
        service::authorize_stream(reg, agent, e.cap, stream, Rights::READ).map_err(|e| -e)?;
        let p = self.streams.get_mut(&stream).expect("in the table");
        self.ctls += 1;
        let status = p.s.status.words();
        if start && !p.running {
            p.progress.restart(status, p.layout.ring_frames, 0);
            pcm::set_state(status, pcm::state::RUNNING);
        } else if !start && p.running {
            pcm::set_state(status, pcm::state::STOPPED);
            if !p.s.capture {
                pcm::zero_ring(p.s.data.words(), u64::from(p.layout.ring_bytes), 0, u64::from(p.layout.ring_bytes));
            }
        }
        p.running = start;
        Ok(())
    }

    fn retire(&mut self, reg: &mut Registry, id: u64, e: &Entry) {
        let p = self.streams.remove(&id).expect("in the table");
        pcm::set_state(p.s.status.words(), pcm::state::CLOSED);
        service::finish_close(reg, id, e, p.progress.snap.periods);
        self.charged -= e.charged;
        self.closed.push((id, p.progress.snap.periods));
    }

    /// A close from the personality: nothing to do if a sweep was first.
    pub(super) fn close(&mut self, reg: &mut Registry, stream: u64) {
        if let Some(e) = self.table.remove(stream) {
            self.retire(reg, stream, &e);
        }
    }

    /// What `audio-keeper` does: close streams whose capability is gone.
    fn sweep(&mut self, reg: &mut Registry) -> usize {
        let dead = self.table.sweep(reg);
        for (id, e) in &dead {
            self.retire(reg, *id, e);
        }
        dead.len()
    }

    /// The device played / captured `frames` more on a running stream.
    fn tick(&mut self, stream: u64, frames: u64) -> u64 {
        let p = self.streams.get_mut(&stream).expect("open");
        assert!(p.running, "the device moves only while the stream runs");
        let hw = p.progress.snap.hw_ptr + frames;
        let dir = if p.s.capture { Direction::Capture } else { Direction::Playback };
        p.progress.advance(
            p.s.data.words(),
            p.s.status.words(),
            p.s.control.words(),
            dir,
            p.layout,
            p.s.spec.period_frames,
            hw,
            hw * 20_833,
        )
    }

    /// The device failed the stream.
    fn fail(&mut self, stream: u64) {
        let p = self.streams.get_mut(&stream).expect("open");
        p.running = false;
        pcm::set_state(p.s.status.words(), pcm::state::FAILED);
    }
}

const SPEC: AudioSpec =
    AudioSpec { endpoint: LINE_OUT, rate: 48_000, channels: 2, bits: 16, period_frames: 256, periods: 4 };

impl World {
    fn audio_dev(&mut self, pid: Id) -> u64 {
        let fd = self.open(pid, "/dev/aetherion-audio", O_RDWR);
        assert!(fd >= 0, "open /dev/aetherion-audio: {fd}");
        fd as u64
    }

    /// `OPEN`: the stream descriptor, or the negative errno.
    fn audio_open(&mut self, pid: Id, dev: u64, spec: &AudioSpec) -> i64 {
        let b = self.scratch(pid, 4096);
        self.poke(pid, b, &spec.encode());
        let r = self.call(pid, nr::IOCTL, &[dev, u64::from(ioc::OPEN), b]);
        self.call(pid, nr::MUNMAP, &[b, 4096]);
        r
    }

    /// The host's id of the stream behind `fd` (`STREAM_INFO`).
    fn audio_id(&mut self, pid: Id, fd: u64) -> u64 {
        let (r, info) = self.ioctl_raw(pid, fd as i64, ioc::STREAM_INFO, &[0; 64]);
        assert_eq!(r, 0, "STREAM_INFO");
        g64(&info, 0)
    }

    /// `read` of a stream descriptor: the period count, or the errno.
    fn audio_read(&mut self, pid: Id, fd: u64) -> Result<u64, i64> {
        let b = self.scratch(pid, 4096);
        let r = self.call(pid, nr::READ, &[fd, b, 8]);
        let v = self.u64_at(pid, b);
        self.call(pid, nr::MUNMAP, &[b, 4096]);
        if r == 8 { Ok(v) } else { Err(r) }
    }

    fn audio_poll(&mut self, pid: Id, fd: u64) -> u16 {
        let p = self.scratch(pid, 4096);
        let mut b = (fd as i32).to_le_bytes().to_vec();
        b.extend_from_slice(&POLLIN.to_le_bytes());
        b.extend_from_slice(&[0, 0]);
        self.poke(pid, p, &b);
        assert!(self.call(pid, nr::POLL, &[p, 1, 0]) >= 0);
        let r = u16::from_le_bytes(self.peek(pid, p + 6, 2).try_into().unwrap());
        self.call(pid, nr::MUNMAP, &[p, 4096]);
        r
    }

    /// The device moved: what `audio-keeper` does after servicing it.
    fn audio_tick(&mut self, stream: u64, frames: u64) -> u64 {
        let n = self.h.audio.tick(stream, frames);
        self.l.audio_wake();
        self.pump();
        n
    }

    fn audio_cap(&mut self, pid: Id) -> Option<u32> {
        let b = self.scratch(pid, 4096);
        let n = self.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::LIST, b, 64]);
        assert!(n >= 0, "LIST: {n}");
        let raw = self.peek(pid, b, n as usize * caps::ENTRY);
        self.call(pid, nr::MUNMAP, &[b, 4096]);
        raw.chunks(caps::ENTRY).find(|e| g32(e, 0) == kind::AUDIO).map(|e| g32(e, 4))
    }

    fn fork(&mut self, pid: Id) -> Id {
        let child = self.call(pid, nr::FORK, &[]) as Id;
        assert!(child > 0, "fork: {child}");
        child
    }

    fn exit_thread(&mut self, tid: Id) {
        assert_eq!(self.sys(tid, nr::EXIT, &[0]), Out::Exit);
    }

    fn end(&mut self, pid: Id) {
        self.exit(pid, 0);
        self.pump();
        self.l.reap(pid);
    }
}

#[test]
fn the_abi_constants_are_the_documented_ones() {
    // _IOR('A', 1, 32), _IOWR('A', 2, 64), _IOW('A', 3, 32), _IOR('A', 4, 64),
    // _IO('A', 5), _IO('A', 6).
    assert_eq!(ioc::INFO, 0x8020_4101);
    assert_eq!(ioc::ENDPOINT, 0xc040_4102);
    assert_eq!(ioc::OPEN, 0x4020_4103);
    assert_eq!(ioc::STREAM_INFO, 0x8040_4104);
    assert_eq!(ioc::START, 0x0000_4105);
    assert_eq!(ioc::STOP, 0x0000_4106);
    assert_eq!((STATUS_OFFSET, CONTROL_OFFSET, DATA_OFFSET), (0, 1 << 32, 2 << 32));
    assert_eq!(kind::AUDIO, 17);
    // The rate and size masks are the HDA parameter's bit order.
    assert_eq!(seraph_audio::hda::spec::RATES[5..7], [44_100, 48_000]);
    assert_eq!(seraph_audio::hda::spec::SIZES, [8, 16, 20, 24, 32]);
    // The request round-trips; reserved bytes must be zero; a geometry no
    // device could take is refused before any job.
    let b = SPEC.encode();
    assert_eq!(AudioSpec::decode(&b), Ok(SPEC));
    for i in [10, 11, 20, 31] {
        let mut bad = b;
        bad[i] = 1;
        assert_eq!(AudioSpec::decode(&bad), Err(EINVAL), "byte {i}");
    }
    assert_eq!(AudioSpec::decode(&b[..31]), Err(EINVAL));
    for bad in [
        AudioSpec { rate: 0, ..SPEC },
        AudioSpec { channels: 0, ..SPEC },
        AudioSpec { channels: 9, ..SPEC },
        AudioSpec { bits: 12, ..SPEC },
        AudioSpec { period_frames: 100, ..SPEC },
        AudioSpec { period_frames: 32, ..SPEC },
        AudioSpec { periods: 1, ..SPEC },
        AudioSpec { periods: 257, ..SPEC },
        AudioSpec { period_frames: 65_536, periods: 256, ..SPEC },
    ] {
        assert_eq!(AudioSpec::decode(&bad.encode()), Err(EINVAL), "{bad:?}");
    }
}

#[test]
fn the_device_lists_endpoints_and_opens_a_mapped_stream() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["angel"], rw());
    let dev = w.audio_dev(pid);
    // fstat: the misc device 10:246; reads and writes of it are refused.
    let st = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::FSTAT, &[dev, st]), 0);
    let stat = w.peek(pid, st, 144);
    assert_eq!(g32(&stat, 24) & 0o170000, 0o020000, "a character device");
    assert_eq!(g64(&stat, 40), (10 << 8) | 246, "st_rdev");
    assert_eq!(w.call(pid, nr::READ, &[dev, st, 8]), -EINVAL);
    assert_eq!(w.call(pid, nr::WRITE, &[dev, st, 8]), -EINVAL);

    let (r, info) = w.ioctl_raw(pid, dev as i64, ioc::INFO, &[0xff; 32]);
    assert_eq!(r, 0);
    assert_eq!((g32(&info, 0), g32(&info, 4), g32(&info, 8), g32(&info, 12)), (1, 1, 2, 0));
    assert!(info[16..].iter().all(|&b| b == 0), "reserved bytes are written as zero");

    let mut q = [0u8; 64];
    let (r, e) = w.ioctl_raw(pid, dev as i64, ioc::ENDPOINT, &q);
    assert_eq!(r, 0);
    assert_eq!((g32(&e, 0), g32(&e, 4), g32(&e, 8), g32(&e, 12)), (0, 0, 0, 1), "index, flags, device, line out");
    assert_eq!((g32(&e, 16), g32(&e, 20), g32(&e, 24), g32(&e, 28)), (0x60, 0x12, 2, 0x1af4_0022));
    assert_eq!(&e[32..45], b"soft line out");
    assert!(e[45..].iter().all(|&b| b == 0));
    q[0] = 1;
    let (r, e) = w.ioctl_raw(pid, dev as i64, ioc::ENDPOINT, &q);
    assert_eq!(r, 0);
    assert_eq!((g32(&e, 0), g32(&e, 4), g32(&e, 12)), (1, 7, 5), "capture | jack detect | plugged; microphone");
    assert_eq!(&e[32..63], &b"soft microphone with a name longer than the field"[..31], "cut to 31 bytes");
    assert_eq!(e[63], 0, "always NUL terminated");
    q[0] = 2;
    assert_eq!(w.ioctl_raw(pid, dev as i64, ioc::ENDPOINT, &q).0, -ENODEV, "past the last endpoint");
    assert_eq!(w.ioctl_raw(pid, dev as i64, 0x4199, &[]).0, -ENOTTY);
    assert_eq!(w.ioctl_raw(pid, dev as i64, ioc::START, &[]).0, -ENOTTY, "a stream ioctl on the device");

    // A stream: close-on-exec, an anonymous inode, its layout.
    let fd = w.audio_open(pid, dev, &SPEC);
    assert!(fd > 0, "OPEN: {fd}");
    let fd = fd as u64;
    assert_eq!(w.call(pid, nr::FCNTL, &[fd, 1]), 1, "FD_CLOEXEC");
    let link = w.cstr(pid, &format!("/proc/self/fd/{fd}"));
    let n = w.call(pid, nr::READLINK, &[link, st, 256]);
    assert_eq!(w.peek(pid, st, n as usize), b"anon_inode:aetherion-audio-stream");
    let (r, si) = w.ioctl_raw(pid, fd as i64, ioc::STREAM_INFO, &[0; 64]);
    assert_eq!(r, 0);
    let id = g64(&si, 0);
    let words: Vec<u32> = (0..8).map(|i| g32(&si, 8 + 4 * i)).collect();
    assert_eq!(words, [0, 0, 48_000, 2, 16, 4, 256, 1024], "endpoint, playback, format, frame, period, ring");
    assert_eq!((g64(&si, 40), g64(&si, 48), g64(&si, 56)), (4096, 4096, 4096), "data, status, control bytes");
    assert_eq!(w.ioctl_raw(pid, fd as i64, ioc::INFO, &[0; 32]).0, -ENOTTY, "a device ioctl on the stream");
    let (_, info) = w.ioctl_raw(pid, dev as i64, ioc::INFO, &[0; 32]);
    assert_eq!(g32(&info, 12), 1, "one stream open");
    let (_, e) = w.ioctl_raw(pid, dev as i64, ioc::ENDPOINT, &[0; 64]);
    assert_eq!(g32(&e, 4), endpoint_flags::BUSY);
    assert_eq!(w.audio_open(pid, dev, &SPEC), -EBUSY, "one stream per endpoint");

    // Mappings: status r-- only, control rw-, a playback ring rw-; shared
    // only, never executable, nothing at other offsets.
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, STATUS_OFFSET]), -EACCES);
    let status = w.call(pid, nr::MMAP, &[0, 4096, PROT_READ, MAP_SHARED, fd, STATUS_OFFSET]) as u64;
    let control = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, CONTROL_OFFSET]) as u64;
    let data = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, DATA_OFFSET]) as u64;
    assert!((status as i64) > 0 && (control as i64) > 0 && (data as i64) > 0);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 5, MAP_SHARED, fd, DATA_OFFSET]), -EACCES, "never executable");
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, 7, MAP_SHARED, fd, CONTROL_OFFSET]), -EACCES);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_PRIVATE, fd, DATA_OFFSET]), -EINVAL);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, 3 << 32]), -EINVAL);
    assert_eq!(w.call(pid, nr::MMAP, &[0, 8192, PROT_RW, MAP_SHARED, fd, DATA_OFFSET]), -EINVAL, "past the ring");
    assert_eq!(w.call(pid, nr::MPROTECT, &[status, 4096, PROT_RW]), -EINVAL, "a device mapping keeps its protection");
    // The mappings are the host's memory: the status page as the kernel
    // wrote it, and what the application writes is what the device reads.
    let s = &w.h.audio.streams[&id].s;
    let (ring_id, status_id) = (seraph_gpu::Memory::id(&s.data), seraph_gpu::Memory::id(&s.status));
    assert_eq!(seraph_gpu::Memory::id(&w.device_memory(data)[0].0), ring_id);
    assert_eq!(seraph_gpu::Memory::id(&w.device_memory(status)[0].0), status_id);
    assert!(!w.device_memory(status)[0].1, "mapped read-only");
    assert!(w.device_memory(data)[0].1 && w.device_memory(control)[0].1, "mapped writable");
    let words = w.device_memory(status)[0].0.clone();
    let word = |i: usize| words.words()[i].load(core::sync::atomic::Ordering::Acquire);
    assert_eq!(word(pcm::status::MAGIC), pcm::MAGIC);
    assert_eq!((word(pcm::status::STATE), word(pcm::status::RATE)), (pcm::state::STOPPED, 48_000));
    assert_eq!((word(pcm::status::PERIOD_FRAMES), word(pcm::status::RING_FRAMES)), (256, 1024));

    // Closing the descriptor closes the stream at the device; the mappings
    // keep their memory until they are unmapped.
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.h.audio.closed, [(id, 0)]);
    assert_eq!(word(pcm::status::STATE), pcm::state::CLOSED, "a mapping that outlives it reads CLOSED");
    assert_eq!(w.h.audio.charged, 0, "the stream's memory refunded");
    assert_eq!(w.audits(w.l.procs[&pid].agent, AuditKind::AudioOpened), 1);
    assert_eq!(w.audits(w.l.procs[&pid].agent, AuditKind::AudioClosed), 1);
    assert_eq!(w.h.reg.agent(w.me).unwrap().budget().used(ophanim_agent::Resource::MemoryBytes), 0);
    w.end(pid);
    w.assert_no_leaks();
}

#[test]
fn periods_wake_readers_and_pollers() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["angel"], rw());
    let dev = w.audio_dev(pid);
    let fd = w.audio_open(pid, dev, &SPEC) as u64;
    let id = w.audio_id(pid, fd);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::READ, &[fd, buf, 7]), -EINVAL, "a count is 8 bytes");
    assert_eq!(w.call(pid, nr::PREAD64, &[fd, buf, 8, 0]), -ESPIPE);
    assert_eq!(w.call(pid, nr::WRITE, &[fd, buf, 8]), -EINVAL);

    // Stopped, or running with no period done: a read blocks, poll is quiet.
    // (A second thread reads, so the first can go on making calls.)
    let stack = w.scratch(pid, 8 * 4096);
    let t = w.call(pid, nr::CLONE, &[THREAD_FLAGS & !0x200000, stack + 8 * 4096, stack + 8, 0, 0]) as Id;
    assert_eq!(w.audio_poll(pid, fd), 0);
    assert_eq!(w.sys(t, nr::READ, &[fd, buf, 8]), Out::Blocked(None));
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), 0);
    assert_eq!(w.h.audio.ctls, 1);
    // START is a state change: the reader is woken, finds nothing, waits on.
    w.l.audio_wake();
    w.pump();
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Blocked(None));
    // Less than a period: nobody is woken.
    assert_eq!(w.audio_tick(id, 200), 0);
    assert!(!w.take_woken(t), "no period completed");
    // The period completes: the blocked read returns 1.
    assert_eq!(w.audio_tick(id, 56), 1);
    assert!(w.take_woken(t));
    assert_eq!(w.resume(t), Out::Val(8));
    assert_eq!(w.u64_at(pid, buf), 1);
    w.exit_thread(t);
    // Periods accumulate until they are read; poll is level-triggered.
    assert_eq!(w.audio_tick(id, 3 * 256), 3);
    assert_eq!(w.audio_poll(pid, fd), POLLIN);
    assert_eq!(w.audio_poll(pid, fd), POLLIN);
    assert_eq!(w.audio_read(pid, fd), Ok(3));
    assert_eq!(w.audio_poll(pid, fd), 0);
    // O_NONBLOCK: EAGAIN instead of a wait.
    assert_eq!(w.call(pid, nr::FCNTL, &[fd, 4, O_NONBLOCK]), 0);
    assert_eq!(w.audio_read(pid, fd), Err(-EAGAIN));
    // A bad buffer takes nothing: the count is still there.
    assert_eq!(w.audio_tick(id, 256), 1);
    assert_eq!(w.call(pid, nr::READ, &[fd, 0x1000, 8]), -EFAULT);
    assert_eq!(w.audio_read(pid, fd), Ok(1));

    // A blocking poll sleeps until a period; a dup shares the description
    // (and so the count).
    let dup = w.call(pid, nr::DUP, &[fd]) as u64;
    let pfd = w.scratch(pid, 4096);
    w.poke(pid, pfd, &[(dup as i32).to_le_bytes(), [1, 0, 0, 0]].concat());
    assert_eq!(w.sys(pid, nr::POLL, &[pfd, 1, u64::MAX]), Out::Blocked(None));
    assert_eq!(w.audio_tick(id, 256), 1);
    assert!(w.take_woken(pid));
    assert_eq!(w.resume(pid), Out::Val(1));
    assert_eq!(w.peek(pid, pfd + 6, 2), [1, 0], "POLLIN");
    assert_eq!(w.audio_read(pid, dup), Ok(1));
    assert_eq!(w.audio_read(pid, fd), Err(-EAGAIN), "one count for the description");
    assert_eq!(w.call(pid, nr::CLOSE, &[dup]), 0);
    assert_eq!(w.h.audio.streams.len(), 1, "the stream lives while a descriptor does");

    // epoll, edge-triggered: one report per period edge, none without.
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let evb = w.scratch(pid, 4096);
    let et = 1u32 | (1 << 31);
    w.poke(pid, evb, &[et.to_le_bytes().to_vec(), 77u64.to_le_bytes().to_vec()].concat());
    assert_eq!(w.call(pid, nr::EPOLL_CTL, &[ep, 1, fd, evb]), 0);
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, evb, 4, 0]), 0);
    assert_eq!(w.audio_tick(id, 256), 1);
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, evb, 4, 0]), 1);
    assert_eq!(g32(&w.peek(pid, evb, 12), 0) & 1, 1, "EPOLLIN");
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, evb, 4, 0]), 0, "no new edge: not reported again");
    assert_eq!(w.audio_tick(id, 100), 0);
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, evb, 4, 0]), 0, "the pointer moved, no period completed");
    assert_eq!(w.audio_tick(id, 156), 1);
    assert_eq!(w.call(pid, nr::EPOLL_WAIT, &[ep, evb, 4, 0]), 1);
    assert_eq!(w.audio_read(pid, fd), Ok(2));

    // STOP: pending periods are still read; then reads wait again.
    assert_eq!(w.audio_tick(id, 256), 1);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::STOP), 0]), 0);
    assert_eq!(w.audio_read(pid, fd), Ok(1));
    assert_eq!(w.audio_read(pid, fd), Err(-EAGAIN));
    // The device fails the stream: pending periods first, then EIO; POLLERR.
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), 0);
    assert_eq!(w.audio_tick(id, 256), 1);
    w.h.audio.fail(id);
    w.l.audio_wake();
    w.pump();
    assert_eq!(w.audio_poll(pid, fd), POLLIN | POLLERR);
    assert_eq!(w.audio_read(pid, fd), Ok(1));
    assert_eq!(w.audio_read(pid, fd), Err(-EIO));
    assert_eq!(w.audio_poll(pid, fd), POLLERR);
    assert_eq!(w.call(pid, nr::CLOSE, &[ep]), 0);
    w.end(pid);
    assert_eq!(w.h.audio.closed.len(), 1, "exit closed the stream");
    w.assert_no_leaks();
}

#[test]
fn playback_frames_reach_the_device_and_consumed_ones_are_silence() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["angel"], rw());
    let dev = w.audio_dev(pid);
    let fd = w.audio_open(pid, dev, &SPEC) as u64;
    let id = w.audio_id(pid, fd);
    let control = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, CONTROL_OFFSET]) as u64;
    let data = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, DATA_OFFSET]) as u64;
    let (ring, _) = w.device_memory(data)[0].clone();
    let (ctl, _) = w.device_memory(control)[0].clone();
    // The application writes two periods of the test signal and says so.
    let mut pcm_bytes = Vec::new();
    for n in 0..512u64 {
        pcm_bytes.extend_from_slice(&pcm::signal::bytes(n, pcm::signal::Voice::User));
    }
    assert!(ring.write_bytes(0, &pcm_bytes));
    ctl.words()[pcm::control::APPL_PTR].store(512, core::sync::atomic::Ordering::Release);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), 0);
    // What the device reads is what was written.
    let mut seen = vec![0u8; 2048];
    assert!(w.h.audio.streams[&id].s.data.read_bytes(0, &mut seen));
    assert_eq!(seen, pcm_bytes);
    // One period played: its frames are zero before the pointer says so;
    // the second period is untouched; no underrun yet.
    assert_eq!(w.audio_tick(id, 256), 1);
    assert!(ring.read_bytes(0, &mut seen));
    assert!(seen[..1024].iter().all(|&b| b == 0), "consumed frames are silence");
    assert_eq!(seen[1024..], pcm_bytes[1024..]);
    let st = w.h.audio.streams[&id].s.status.clone();
    let snap = pcm::snapshot(st.words()).unwrap();
    assert_eq!((snap.hw_ptr, snap.periods, snap.xruns), (256, 1, 0));
    // The device runs past what the application wrote: one underrun.
    assert_eq!(w.audio_tick(id, 512), 2);
    assert_eq!(pcm::snapshot(st.words()).unwrap().xruns, 1);
    assert_eq!(w.audio_read(pid, fd), Ok(3));
    w.end(pid);
    w.assert_no_leaks();
}

#[test]
fn the_capability_decides_and_capture_is_passed_on_only_by_name() {
    let mut w = world();
    let rights = Rights::READ | Rights::WRITE | Rights::EXECUTE;
    // A kernel-started writer: READ | WRITE | EXECUTE; it captures.
    let pid = w.start("/bin/prog", &["angel"], rw());
    assert_eq!(w.audio_cap(pid), Some(u32::from(rights.bits())));
    let dev = w.audio_dev(pid);
    let mic = AudioSpec { endpoint: MIC, ..SPEC };
    let cap_fd = w.audio_open(pid, dev, &mic);
    assert!(cap_fd > 0, "capture: {cap_fd}");
    // A capture ring is read-only to Ring 3; status and control as ever.
    let cap_fd = cap_fd as u64;
    assert_eq!(w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, cap_fd, DATA_OFFSET]), -EACCES);
    assert!(w.call(pid, nr::MMAP, &[0, 4096, PROT_READ, MAP_SHARED, cap_fd, DATA_OFFSET]) > 0);
    assert!(w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, cap_fd, CONTROL_OFFSET]) > 0);
    let (_, si) = w.ioctl_raw(pid, cap_fd as i64, ioc::STREAM_INFO, &[0; 64]);
    assert_eq!((g32(&si, 8), g32(&si, 12)), (MIC, 1), "endpoint, capture");
    assert_eq!(w.call(pid, nr::CLOSE, &[cap_fd]), 0);
    // What the device does not take is EINVAL; an unknown endpoint ENODEV.
    assert_eq!(w.audio_open(pid, dev, &AudioSpec { rate: 96_000, ..SPEC }), -EINVAL);
    assert_eq!(w.audio_open(pid, dev, &AudioSpec { bits: 32, ..mic }), -EINVAL);
    assert_eq!(w.audio_open(pid, dev, &AudioSpec { endpoint: 9, ..SPEC }), -ENODEV);

    // A forked child keeps READ | WRITE: it plays, but does not capture.
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::GET_CHILD_SCOPE, 17]), 3);
    let child = w.fork(pid);
    assert_eq!(w.audio_cap(child), Some(3));
    let cdev = w.audio_dev(child);
    let denied = w.audits(w.l.procs[&child].agent, AuditKind::AudioDenied);
    assert_eq!(w.audio_open(child, cdev, &mic), -EACCES, "no EXECUTE: no microphone");
    assert_eq!(w.audits(w.l.procs[&child].agent, AuditKind::AudioDenied), denied + 1, "audited");
    let play = w.audio_open(child, cdev, &SPEC);
    assert!(play > 0, "playback: {play}");
    w.end(child);
    assert_eq!(w.h.audio.streams.len(), 0, "the child's stream went with it");

    // SET_CHILD_SCOPE(0, ...) never hands capture on; naming kind 17 does.
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, 0, 7]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::GET_CHILD_SCOPE, 17]), 3);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, 17, 7]), 0);
    let listener = w.fork(pid);
    assert_eq!(w.audio_cap(listener), Some(7));
    let ldev = w.audio_dev(listener);
    assert!(w.audio_open(listener, ldev, &mic) > 0, "capture passed on by name");
    // Once named, a blanket mask keeps the capture bit as it is ...
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, 0, 1]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::GET_CHILD_SCOPE, 17]), 5);
    // ... and a child scope of none leaves a child without the device.
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::SET_CHILD_SCOPE, 17, 0]), 0);
    let deaf = w.fork(pid);
    assert_eq!(w.audio_cap(deaf), None);
    assert_eq!(w.open(deaf, "/dev/aetherion-audio", O_RDWR), -ENODEV);
    w.end(deaf);
    w.end(listener);

    // A reader (kernel-started with READ): queries, opens nothing.
    let ro = w.start("/bin/prog", &["ro"], Rights::READ);
    assert_eq!(w.audio_cap(ro), Some(1));
    let rdev = w.audio_dev(ro);
    assert_eq!(w.ioctl_raw(ro, rdev as i64, ioc::INFO, &[0; 32]).0, 0);
    assert_eq!(w.ioctl_raw(ro, rdev as i64, ioc::ENDPOINT, &[0; 64]).0, 0);
    assert_eq!(w.audio_open(ro, rdev, &SPEC), -EACCES);
    assert_eq!(w.audio_open(ro, rdev, &mic), -EACCES);
    w.end(ro);

    // RESTRICT: irreversible; refused while a stream is derived from it.
    let fd = w.audio_open(pid, dev, &SPEC) as u64;
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::RESTRICT, 17, 1]), -EBUSY);
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::RESTRICT, 17, 1]), 0);
    assert_eq!(w.audio_cap(pid), Some(1));
    assert_eq!(w.audio_open(pid, dev, &SPEC), -EACCES, "rights are checked at every open");
    assert_eq!(w.call(pid, nr::PRCTL, &[caps::PR_AETHERION_CAPS, caps::op::RESTRICT, 17, 0]), 0);
    assert_eq!(w.ioctl_raw(pid, dev as i64, ioc::INFO, &[0; 32]).0, -ENODEV, "the capability is gone");
    assert_eq!(w.open(pid, "/dev/aetherion-audio", O_RDWR), -ENODEV);
    w.end(pid);
    assert_eq!(w.h.audio.charged, 0);
    w.assert_no_leaks();
}

#[test]
fn a_process_holds_at_most_eight_streams_and_a_full_table_keeps_none() {
    let mut w = world();
    w.h.audio.extra = 9;
    let pid = w.start("/bin/prog", &["angel"], rw());
    let dev = w.audio_dev(pid);
    let fds: Vec<i64> =
        (0..MAX_STREAMS as u32).map(|i| w.audio_open(pid, dev, &AudioSpec { endpoint: 2 + i, ..SPEC })).collect();
    assert!(fds.iter().all(|&fd| fd > 0), "{fds:?}");
    assert_eq!(w.l.audio_residue(), MAX_STREAMS);
    // The ninth is refused before the device is asked.
    assert_eq!(w.audio_open(pid, dev, &AudioSpec { endpoint: 10, ..SPEC }), -EMFILE);
    assert_eq!(w.h.audio.streams.len(), MAX_STREAMS);
    // The limit is per process.
    let other = w.start("/bin/prog", &["other"], rw());
    let odev = w.audio_dev(other);
    assert!(w.audio_open(other, odev, &AudioSpec { endpoint: 10, ..SPEC }) > 0);
    w.end(other);
    for fd in fds {
        assert_eq!(w.call(pid, nr::CLOSE, &[fd as u64]), 0);
    }
    assert_eq!(w.h.audio.closed.len(), MAX_STREAMS + 1);
    assert_eq!(w.l.audio_residue(), 0);

    // A descriptor table with no room (RLIMIT_NOFILE at the device's
    // number + 1): the stream the host opened is closed again at once.
    let lim = w.scratch(pid, 4096);
    w.poke(pid, lim, &[(dev + 1).to_le_bytes(), 4096u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::PRLIMIT64, &[0, 7, lim, 0]), 0);
    assert_eq!(w.call(pid, nr::DUP, &[dev]), -EMFILE, "the table is full");
    assert_eq!(w.audio_open(pid, dev, &SPEC), -EMFILE);
    assert_eq!(w.h.audio.closed.len(), MAX_STREAMS + 2, "opened by the host, closed again");
    assert_eq!(w.h.audio.streams.len(), 0);
    assert_eq!((w.l.audio_residue(), w.h.audio.charged), (0, 0));
    w.end(pid);
    w.assert_no_leaks();
}

#[test]
fn a_revoked_capability_closes_streams_under_their_descriptors() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["angel"], rw());
    let dev = w.audio_dev(pid);
    let fd = w.audio_open(pid, dev, &SPEC) as u64;
    let id = w.audio_id(pid, fd);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), 0);
    assert_eq!(w.audio_tick(id, 256), 1);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.audio_read(pid, fd), Ok(1));
    assert_eq!(w.sys(pid, nr::READ, &[fd, buf, 8]), Out::Blocked(None));
    // The personality's capability is deleted (what a revocation above it
    // does): the process's copy and the stream capability go with it.
    let (agent, cap) = (w.me, w.l.cfg.audio.unwrap());
    w.h.reg.delete(agent, cap).unwrap();
    // `audio-keeper` sweeps: device closed, memory refunded, CLOSED.
    assert_eq!(w.h.audio.sweep(&mut w.h.reg), 1);
    w.l.audio_wake();
    w.pump();
    assert_eq!(w.h.audio.charged, 0);
    assert!(w.take_woken(pid), "the blocked reader learns of it");
    assert_eq!(w.resume(pid), Out::Val(-ENODEV));
    assert_eq!(w.audio_poll(pid, fd), POLLHUP);
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), -ENODEV);
    assert_eq!(w.ioctl_raw(pid, fd as i64, ioc::STREAM_INFO, &[0; 64]).0, 0, "the layout is still told");
    assert_eq!(w.audio_open(pid, dev, &SPEC), -EACCES, "nothing opens through a dead capability");
    // The descriptor's own close finds nothing left to close.
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.h.audio.closed.len(), 1);
    assert_eq!(w.l.audio_residue(), 0);
    w.end(pid);
    // The personality's own capability is gone for good in this world.
    w.caps0 -= 1;
    w.assert_no_leaks();
}

#[test]
fn a_stream_follows_its_descriptor_across_fork_and_dies_with_its_opener() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["angel"], rw());
    let dev = w.audio_dev(pid);
    let opener = w.fork(pid);
    let odev = w.audio_dev(opener);
    let fd = w.audio_open(opener, odev, &SPEC) as u64;
    let id = w.audio_id(opener, fd);
    // A forked child shares the description: it may start the stream and
    // read its periods (the descriptor is the authority).
    let heir = w.fork(opener);
    assert_eq!(w.call(heir, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), 0);
    assert_eq!(w.audio_tick(id, 512), 2);
    assert_eq!(w.audio_read(heir, fd), Ok(2));
    assert_eq!(w.call(opener, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.h.audio.streams.len(), 1, "the heir's descriptor keeps it open");
    // The opener exits: its agent, and with it the stream capability, are
    // gone; the service closes the stream and the heir reads HUP.
    w.end(opener);
    assert_eq!(w.h.audio.sweep(&mut w.h.reg), 1);
    w.l.audio_wake();
    w.pump();
    assert_eq!(w.audio_poll(heir, fd), POLLHUP);
    assert_eq!(w.audio_read(heir, fd), Err(-ENODEV));
    w.end(heir);
    assert_eq!(w.h.audio.closed.len(), 1, "closed once");
    let _ = dev;
    w.end(pid);
    w.assert_no_leaks();
}

#[test]
fn execve_closes_streams_and_a_checkpoint_refuses_then_a_restore_closes_them() {
    use super::checkpoints::{checkpoint, park_all, rebuild};
    let mut w = world();
    w.l.prefill = false;
    let pid = w.start("/bin/prog", &["angel"], rw());
    // A checkpoint of the process before it touches audio.
    let mut store = ophanim_snap::VecStore::default();
    park_all(&mut w, pid, &[]);
    let cp = checkpoint(&mut w, pid, 1, &mut store);
    w.l.thaw(pid);
    w.pump();
    let mut c = w.ctx[&pid].clone();
    assert_eq!(w.l.resume_parked(&mut w.h, pid), Some(Step::Resume));
    assert_eq!(w.l.preempted(&mut w.h, pid, &mut c), Step::Resume);

    // With the device open, or a stream: not checkpointable.
    let dev = w.audio_dev(pid);
    park_all(&mut w, pid, &[]);
    assert_eq!(w.l.capture(pid, 2).unwrap_err(), EOPNOTSUPP, "the device descriptor");
    w.l.thaw(pid);
    let fd = w.audio_open(pid, dev, &SPEC) as u64;
    let id = w.audio_id(pid, fd);
    assert_eq!(w.call(pid, nr::CLOSE, &[dev]), 0);
    park_all(&mut w, pid, &[]);
    assert_eq!(w.l.capture(pid, 2).unwrap_err(), EOPNOTSUPP, "a stream descriptor");
    w.l.thaw(pid);
    // Its mappings alone refuse too (device memory is not the process's).
    let data = w.call(pid, nr::MMAP, &[0, 4096, PROT_RW, MAP_SHARED, fd, DATA_OFFSET]) as u64;
    assert_eq!(w.call(pid, nr::IOCTL, &[fd, u64::from(ioc::START), 0]), 0);
    assert_eq!(w.audio_tick(id, 256), 1);

    // Rewind to the checkpoint: the running stream is closed at the device
    // (stopped, unmapped, refunded), its mapping gone with the old space.
    park_all(&mut w, pid, &[]);
    let mm = rebuild(&mut w, &cp, &store);
    w.l.restore(&mut w.h, pid, 1, &cp.threads, &cp.handles, &cp.process, mm).unwrap();
    w.pump();
    assert_eq!(w.h.audio.closed, [(id, 1)], "the restore closed the stream");
    assert_eq!(w.h.audio.charged, 0, "no DMA buffer left charged");
    assert_eq!(w.l.audio_residue(), 0);
    assert!(w.device_memory(data).is_empty(), "the ring is mapped nowhere");
    assert_eq!(w.call(pid, nr::FCNTL, &[fd, 1]), -EBADF, "the descriptor is gone");
    // The restored process can open audio again.
    let dev = w.audio_dev(pid);
    let fd = w.audio_open(pid, dev, &SPEC);
    assert!(fd > 0);
    // execve: the stream descriptor is close-on-exec.
    let path = w.cstr(pid, "/bin/prog");
    let argv = w.scratch(pid, 4096);
    w.poke(pid, argv, &[path.to_le_bytes(), 0u64.to_le_bytes()].concat());
    assert_eq!(w.sys(pid, nr::EXECVE, &[path, argv, argv + 8]), Out::Val(0));
    assert_eq!(w.h.audio.closed.len(), 2, "execve closed the stream");
    assert_eq!(w.l.audio_residue(), 0);
    w.l.release_checkpoint(&mut w.h, 1);
    cp.release(&mut store);
    w.end(pid);
    w.assert_no_leaks();
}
