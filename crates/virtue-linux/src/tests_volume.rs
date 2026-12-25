//! What the tests of changes that fail share ([`super::vanish`],
//! [`super::cut`], [`super::limits`]): files on the volume, a volume without
//! room, a damaged block, and mappings read as their program reads them.

use super::*;
use crate::mm::Access;

pub(super) const PROT_READ: u64 = 1;
pub(super) const PROT_RW: u64 = 3;
pub(super) const PROT_RX: u64 = 5;
pub(super) const PAGE: u64 = 4096;
/// A committed file every world here has.
pub(super) const PATH: &str = "/tmp/lib.so";
/// The largest single write used to run into the end of the volume.
const PIECE: u64 = 256 * PAGE;
const MS_SYNC: u64 = 4;

/// `pages` pages of bytes, no two pages alike and none of them zero.
pub(super) fn content(pages: u64) -> Vec<u8> {
    (0..pages * PAGE).map(|i| ((i * 7 + (i / PAGE) * 13) % 251) as u8 + 1).collect()
}

/// A world with [`PATH`] on the volume holding `content(pages)`.
pub(super) fn world_with_file(pages: u64) -> World {
    let mut w = world();
    let (me, root) = (w.me, w.l.cfg.vol.unwrap());
    let h = &mut w.h;
    put_file(h.vol.as_mut().unwrap(), &mut h.reg, me, root, PATH, &content(pages));
    h.vol.as_mut().unwrap().sync(&mut h.reg, me, root).unwrap();
    w
}

/// The file as it is on the volume (not through the personality).
pub(super) fn on_volume(w: &mut World, path: &str) -> Vec<u8> {
    w.h.vol.as_mut().unwrap().fs().read_file(path).unwrap()
}

/// `path` as a power loss now would leave it (`None`: no such file).
pub(super) fn on_medium(w: &mut World, path: &str) -> Option<Vec<u8>> {
    let disk = w.h.vol.as_mut().unwrap().fs().device().power_loss(|_| false);
    let mut fs = AetherionFs::mount(disk, [7; 32]).unwrap();
    match fs.read_file(path) {
        Ok(b) => Some(b),
        Err(cherub_fs::FsError::NotFound) => None,
        Err(e) => panic!("{path} on the medium: {e:?}"),
    }
}

/// A process that may write the volume.
pub(super) fn user(w: &mut World) -> Id {
    w.start("/bin/prog", &["prog"], rw())
}

/// `path` opened for reading and writing, made if missing.
pub(super) fn made(w: &mut World, tid: Id, path: &str) -> u64 {
    let fd = w.open(tid, path, O_RDWR | O_CREAT);
    assert!(fd >= 0, "open({path}, O_CREAT): {fd}");
    fd as u64
}

/// `pread` of at most a page at 0: the bytes, or the errno it answers.
pub(super) fn read(w: &mut World, tid: Id, fd: u64) -> Result<Vec<u8>, Errno> {
    let b = w.scratch(tid, PAGE);
    let n = w.call(tid, nr::PREAD64, &[fd, b, PAGE, 0]);
    let r = if n < 0 { Err(-n) } else { Ok(w.peek(tid, b, n as usize)) };
    assert_eq!(w.call(tid, nr::MUNMAP, &[b, PAGE]), 0);
    r
}

/// `pwrite` of `data` at `at`: the answer.
pub(super) fn write(w: &mut World, tid: Id, fd: u64, at: u64, data: &[u8]) -> i64 {
    let b = w.scratch(tid, PAGE);
    w.poke(tid, b, data);
    let n = w.call(tid, nr::PWRITE64, &[fd, b, data.len() as u64, at]);
    assert_eq!(w.call(tid, nr::MUNMAP, &[b, PAGE]), 0);
    n
}

/// `fstat`'s answer.
pub(super) fn fstat(w: &mut World, tid: Id, fd: u64) -> i64 {
    let st = w.scratch(tid, PAGE);
    w.call(tid, nr::FSTAT, &[fd, st])
}

/// `len` bytes of the file mapped at a place the kernel chooses.
pub(super) fn map(w: &mut World, tid: Id, fd: u64, len: u64, (prot, flags): (u64, u64)) -> u64 {
    let m = w.call(tid, nr::MMAP, &[0, len, prot, flags, fd, 0]);
    assert!(m > 0, "mmap(prot {prot}, flags {flags}): {m}");
    m as u64
}

pub(super) fn msync(w: &mut World, tid: Id, at: u64, len: u64) -> i64 {
    w.call(tid, nr::MSYNC, &[at, len, MS_SYNC])
}

/// What a fault of kind `access` at `at` ends with (`EIO`: `SIGBUS`).
pub(super) fn touch(w: &mut World, tid: Id, at: u64, access: Access) -> Result<(), Errno> {
    loop {
        match w.l.mm(tid).unwrap().fault(at, access) {
            Err(crate::mm::EFILL) if w.run_fill() => {}
            r => return r,
        }
    }
}

/// Bytes for a message.
pub(super) fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.len().min(24)]).into_owned()
}

/// Confine `tid` to directory `dir` (`PR_AETHERION_CAPS` `RESTRICT_DIRS`,
/// READ and WRITE).
pub(super) fn confine(w: &mut World, tid: Id, dir: &str) {
    let fd = w.open(tid, dir, 0o200000);
    let ent = w.scratch(tid, PAGE);
    w.poke(tid, ent, &[(fd as i32).to_le_bytes(), 3u32.to_le_bytes()].concat());
    let args = [crate::caps::PR_AETHERION_CAPS, crate::caps::op::RESTRICT_DIRS, ent, 1];
    assert_eq!(w.call(tid, nr::PRCTL, &args), 0);
    assert_eq!(w.call(tid, nr::CLOSE, &[fd as u64]), 0);
}

pub(super) fn mkdir(w: &mut World, tid: Id, path: &str) {
    let p = w.cstr(tid, path);
    assert_eq!(w.call(tid, nr::MKDIR, &[p, 0o755]), 0, "mkdir({path})");
}

/// Everyone exits: nothing is left.
pub(super) fn done(mut w: World, pids: &[Id]) {
    for &p in pids {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.pump();
    w.assert_no_leaks();
}

/// A program with a file that takes the volume's room, one piece of bytes
/// that never repeat (so nothing is stored once for two) after another.
pub(super) struct Filler {
    pub tid: Id,
    pub fd: u64,
    buf: u64,
    at: u64,
    x: u64,
}

impl Filler {
    /// Write until a whole [`PIECE`] finds no room any more; every piece
    /// before that is committed.
    pub fn new(w: &mut World, tid: Id, path: &str) -> Self {
        let fd = made(w, tid, path);
        let buf = w.scratch(tid, PIECE);
        let mut f = Self { tid, fd, buf, at: 0, x: 0x9e37_79b9_7f4a_7c15 };
        while f.put(w, PIECE) == PIECE as i64 {
            assert_eq!(w.call(tid, nr::FSYNC, &[fd]), 0);
        }
        f
    }

    /// A program that takes nothing.
    pub fn idle(tid: Id, fd: u64) -> Self {
        Self { tid, fd, buf: 0, at: 0, x: 1 }
    }

    /// One more write of `len` new bytes: the answer.
    pub fn put(&mut self, w: &mut World, len: u64) -> i64 {
        let bytes: Vec<u8> = (0..len / 8)
            .flat_map(|_| {
                self.x ^= self.x << 13;
                self.x ^= self.x >> 7;
                self.x ^= self.x << 17;
                self.x.to_le_bytes()
            })
            .collect();
        w.poke(self.tid, self.buf, &bytes);
        let n = w.call(self.tid, nr::PWRITE64, &[self.fd, self.buf, len, self.at]);
        if n == len as i64 {
            self.at = (self.at + len).next_multiple_of(1 << 16);
        }
        n
    }

    /// Take the last block too.
    pub fn take_everything(&mut self, w: &mut World) {
        loop {
            let fs = w.h.vol.as_mut().unwrap().fs();
            fs.gc().unwrap();
            let i = fs.info();
            let free = i.total_blocks - i.used_blocks;
            if free == 0 {
                return;
            }
            let len = if free > 400 { 16 * PAGE } else { PAGE };
            let n = self.put(w, len);
            assert!(n == len as i64 || n == -ENOSPC, "{n} with {free} blocks free");
            if n != len as i64 {
                return;
            }
        }
    }

    /// Give the room back.
    pub fn give_back(&mut self, w: &mut World) {
        assert_eq!(w.call(self.tid, nr::FTRUNCATE, &[self.fd, 0]), 0);
        assert_eq!(w.call(self.tid, nr::FSYNC, &[self.fd]), 0);
        self.at = 0;
    }
}

/// Flip one bit of the first block of `path` (again: put it back).
pub(super) fn flip(w: &mut World, path: &str) {
    let fs = w.h.vol.as_mut().unwrap().fs();
    let obj = fs.lookup(path).unwrap();
    let (block, _) = fs.locate(obj, 0).unwrap().unwrap();
    fs.device_mut().corrupt(block, 11, 0x80);
}

/// How a change of the volume fails in its middle (and with it everything
/// not committed yet goes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fails {
    /// It does not.
    Not,
    /// A write finds no room.
    Full,
    /// A write into a part of a block that reads wrong.
    Damaged,
}

/// Let a write of the filler's program fail that way; `damaged` is a
/// committed file of its own. The volume is as good as before afterwards.
pub(super) fn fail(w: &mut World, how: Fails, f: &mut Filler, damaged: &str) {
    match how {
        Fails::Not => {}
        Fails::Full => assert_eq!(f.put(w, PIECE), -ENOSPC, "the write without room"),
        Fails::Damaged => {
            let fd = w.open(f.tid, damaged, O_RDWR);
            assert!(fd >= 0, "open({damaged}): {fd}");
            flip(w, damaged);
            assert_eq!(write(w, f.tid, fd as u64, 100, b"patch"), -EBADMSG, "the write into the damaged block");
            flip(w, damaged);
            // (Nothing was written: this close commits nothing.)
            assert_eq!(w.call(f.tid, nr::CLOSE, &[fd as u64]), 0);
        }
    }
}
