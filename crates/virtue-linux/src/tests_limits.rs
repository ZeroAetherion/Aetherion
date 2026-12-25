//! Known limits of this release with mapped files, by the names the
//! engineering record gives them. **No requirement:** these tests say what
//! the kernel does, so that a change of it is noticed, and are meant to be
//! replaced by requirements when the limits are corrected.
//!
//! * MM-1: changes of a mapped file that cannot be written back when its
//!   last user lets go are lost, and nobody is told.
//! * MM-2: `sync` and `syncfs` answer 0 without writing a mapped file's
//!   changes (`fsync` and `msync` of the file write them and report errors).
//! * MM-3: `fsync` answers 0 for a file that vanished and is not mapped.
//!
//! Every case prints one line; what is asserted on every kernel is that no
//! *other* program's file is touched.

use super::volume::{PROT_RW, *};
use super::*;

const MINE: &str = "/tmp/mine";
const THEIRS: &str = "/tmp/theirs";
const NEW: &[u8] = b"A's new";
const C_OWN: &[u8] = b"C's own";

/// What is wrong when A's changes should be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disk {
    Healthy,
    /// No block is free.
    Full,
    /// The changed block of the file reads wrong.
    Damaged,
    /// The file vanished with a change that failed.
    Vanished,
    /// The same, and C has made a file since.
    VanishedThenTheirs,
}

struct Case {
    w: World,
    disk: Disk,
    a: Id,
    c: Id,
    b: Filler,
    path: &'static str,
    fd: u64,
    m: Option<u64>,
    theirs: Option<u64>,
    /// What C's file held, if not what C wrote.
    foreign: Vec<String>,
}

impl Case {
    /// A has changed a file: through a shared mapping of it, or with `write`.
    fn new(disk: Disk, mapped: bool) -> Self {
        let mut w = world_with_file(3);
        let (a, b, c) = (user(&mut w), user(&mut w), user(&mut w));
        let vanishes = matches!(disk, Disk::Vanished | Disk::VanishedThenTheirs);
        let path = if vanishes { MINE } else { PATH };
        let mut b = if disk == Disk::Full || vanishes {
            Filler::new(&mut w, b, "/tmp/big")
        } else {
            let fd = made(&mut w, b, "/tmp/big");
            Filler::idle(b, fd)
        };
        let fd = made(&mut w, a, path);
        if vanishes {
            assert_eq!(w.call(a, nr::FTRUNCATE, &[fd, PAGE]), 0);
        }
        let m = mapped.then(|| map(&mut w, a, fd, PAGE, (PROT_RW, MAP_SHARED)));
        if disk == Disk::Full {
            b.take_everything(&mut w);
        }
        match m {
            Some(m) => w.poke(a, m, NEW),
            None => assert_eq!(write(&mut w, a, fd, 0, NEW), 7),
        }
        let mut theirs = None;
        match disk {
            Disk::Healthy | Disk::Full => {}
            Disk::Damaged => flip(&mut w, path),
            Disk::Vanished | Disk::VanishedThenTheirs => {
                fail(&mut w, Fails::Full, &mut b, PATH);
                assert!(w.h.vol.as_mut().unwrap().fs().stat(MINE).is_err(), "{MINE} vanished");
                if disk == Disk::VanishedThenTheirs {
                    let fd = made(&mut w, c, THEIRS);
                    assert_eq!(write(&mut w, c, fd, 0, C_OWN), 7);
                    theirs = Some(fd);
                }
            }
        }
        Self { w, disk, a, c, b, path, fd, m, theirs, foreign: Vec::new() }
    }

    /// Nothing is wrong with the volume any more.
    fn repair(&mut self) {
        match self.disk {
            Disk::Healthy => {}
            Disk::Damaged => flip(&mut self.w, self.path),
            Disk::Full | Disk::Vanished | Disk::VanishedThenTheirs => self.b.give_back(&mut self.w),
        }
    }

    /// Whether a restart would find A's change in the file.
    fn on_the_medium(&mut self) -> &'static str {
        match on_medium(&mut self.w, self.path) {
            None => "no file",
            Some(b) if b.starts_with(NEW) => "A's change",
            Some(b) if b == content(3) => "the file as before",
            Some(_) => "something else",
        }
    }

    /// C looks at its file.
    fn look(&mut self, when: &str) {
        if let Some(fd) = self.theirs {
            let got = read(&mut self.w, self.c, fd);
            if got.as_deref() != Ok(C_OWN) {
                self.foreign.push(format!("{when}: {:?}", got.map(|b| (b.len(), text(&b)))));
            }
        }
    }

    /// A ends; the case's line, then whether C's file was left alone.
    fn over(mut self, limit: &str, line: String) {
        self.look("while A lives");
        self.w.exit(self.a, 0);
        self.w.l.reap(self.a);
        self.w.pump();
        self.look("after A's end");
        let of = if self.theirs.is_none() {
            String::new()
        } else if self.foreign.is_empty() {
            "; C's file untouched".into()
        } else {
            format!("; C's FILE CHANGED {:?}", self.foreign)
        };
        std::println!("LIMIT {limit}, {:?}: {line}{of}", self.disk);
        assert!(self.foreign.is_empty(), "another program's file was changed: {:?}", self.foreign);
        done(self.w, &[self.b.tid, self.c]);
    }
}

// ---- MM-1 -------------------------------------------------------------------

/// A lets go of its changed mapping without asking: by its end, or alive.
fn mm1(disk: Disk, lives: bool) {
    let mut s = Case::new(disk, true);
    let (a, m) = (s.a, s.m.unwrap());
    let mut answers = Vec::new();
    if lives {
        answers = vec![s.w.call(a, nr::MUNMAP, &[m, PAGE]), s.w.call(a, nr::CLOSE, &[s.fd])];
    } else {
        s.w.exit(a, 0);
        s.w.l.reap(a);
    }
    s.w.pump();
    s.look("A let go");
    s.repair();
    let there = s.on_the_medium();
    if !lives {
        // (Another program in A's place, for the common end.)
        s.a = user(&mut s.w);
    }
    let how = if lives { format!("munmap and close {answers:?}") } else { "exit".into() };
    let want = match disk {
        Disk::Healthy => "A's change",
        Disk::Full | Disk::Damaged => "the file as before",
        Disk::Vanished | Disk::VanishedThenTheirs => "no file",
    };
    s.over("MM-1", format!("{how}, the volume repaired: on the medium {there}"));
    assert!(answers.iter().all(|&r| r == 0), "{answers:?}");
    assert_eq!(there, want);
}

#[test]
fn mm1_control_a_healthy_volume_keeps_the_changes() {
    mm1(Disk::Healthy, false);
    mm1(Disk::Healthy, true);
}

#[test]
fn mm1_a_full_volume() {
    mm1(Disk::Full, false);
    mm1(Disk::Full, true);
}

#[test]
fn mm1_a_damaged_block() {
    mm1(Disk::Damaged, false);
    mm1(Disk::Damaged, true);
}

#[test]
fn mm1_a_vanished_file() {
    mm1(Disk::Vanished, false);
    mm1(Disk::Vanished, true);
}

#[test]
fn mm1_a_vanished_file_and_anothers_by_exit() {
    mm1(Disk::VanishedThenTheirs, false);
}

#[test]
fn mm1_a_vanished_file_and_anothers_by_munmap_and_close() {
    mm1(Disk::VanishedThenTheirs, true);
}

// ---- MM-2 -------------------------------------------------------------------

/// `sync` or `syncfs` with a changed mapping of a file.
fn mm2(disk: Disk, by_fd: bool) {
    let mut s = Case::new(disk, true);
    let (a, fd) = (s.a, s.fd);
    let r = if by_fd { s.w.call(a, nr::SYNCFS, &[fd]) } else { s.w.call(a, nr::SYNC, &[]) };
    s.repair();
    let there = s.on_the_medium();
    s.over("MM-2", format!("{} {r}: on the medium {there}", if by_fd { "syncfs" } else { "sync" }));
    assert_eq!(r, 0);
    assert_eq!(
        there,
        match disk {
            Disk::Healthy | Disk::Full | Disk::Damaged => "the file as before",
            Disk::Vanished | Disk::VanishedThenTheirs => "no file",
        }
    );
}

#[test]
fn mm2_a_healthy_volume() {
    mm2(Disk::Healthy, false);
    mm2(Disk::Healthy, true);
}

#[test]
fn mm2_a_damaged_block() {
    mm2(Disk::Damaged, false);
    mm2(Disk::Damaged, true);
}

#[test]
fn mm2_a_vanished_file() {
    mm2(Disk::Vanished, false);
    mm2(Disk::Vanished, true);
}

#[test]
fn mm2_a_vanished_file_and_anothers_by_sync() {
    mm2(Disk::VanishedThenTheirs, false);
}

#[test]
fn mm2_a_vanished_file_and_anothers_by_syncfs() {
    mm2(Disk::VanishedThenTheirs, true);
}

/// Bytes written with `write` while the file has a page cache, which another
/// program's private mapping of it is enough to make: `sync` answers 0 and
/// they are not on the medium; `fsync` puts them there.
#[test]
fn mm2_a_plain_write_to_a_file_somebody_maps() {
    for mapped in [false, true] {
        for by_fd in [false, true] {
            let mut w = world_with_file(3);
            let (a, c) = (user(&mut w), user(&mut w));
            let own = made(&mut w, c, PATH);
            if mapped {
                map(&mut w, c, own, PAGE, (PROT_READ, MAP_PRIVATE));
            }
            let fd = made(&mut w, a, PATH);
            assert_eq!(write(&mut w, a, fd, 0, NEW), 7);
            let r = if by_fd { w.call(a, nr::SYNCFS, &[fd]) } else { w.call(a, nr::SYNC, &[]) };
            let there = on_medium(&mut w, PATH).unwrap().starts_with(NEW);
            let f = w.call(a, nr::FSYNC, &[fd]);
            let then = on_medium(&mut w, PATH).unwrap().starts_with(NEW);
            let call = if by_fd { "syncfs" } else { "sync" };
            std::println!(
                "LIMIT MM-2, a plain write, mapped by another {mapped}: {call} {r}, on the medium {there}; then fsync {f}, on the medium {then}"
            );
            assert_eq!((r, there, f, then), (0, !mapped, 0, true));
            done(w, &[a, c]);
        }
    }
}

// ---- MM-3 -------------------------------------------------------------------

/// `fsync` of a file that vanished and is not mapped.
fn mm3(disk: Disk) {
    let mut s = Case::new(disk, false);
    let (a, fd) = (s.a, s.fd);
    let r = s.w.call(a, nr::FSYNC, &[fd]);
    s.repair();
    let there = s.on_the_medium();
    s.over("MM-3", format!("fsync {r}: on the medium {there}"));
    assert_eq!((r, there), (0, if disk == Disk::Healthy { "A's change" } else { "no file" }));
}

#[test]
fn mm3_control_a_healthy_volume() {
    mm3(Disk::Healthy);
}

#[test]
fn mm3_a_vanished_file() {
    mm3(Disk::Vanished);
}

#[test]
fn mm3_a_vanished_file_and_anothers() {
    mm3(Disk::VanishedThenTheirs);
}
