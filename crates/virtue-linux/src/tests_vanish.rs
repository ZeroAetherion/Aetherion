//! A file made since the last commit vanishes when a change of the volume
//! fails in its middle. Whoever still has it open, mapped, locked or running
//! holds the name of something that is gone: it must not become the name of
//! the next file anybody creates, inside or outside the directories the
//! program is confined to.

use super::volume::{PROT_RW, *};
use super::*;
use crate::locks::{F_GETLK, F_SETLK, F_UNLCK, F_WRLCK};
use crate::mm::Access;

const MINE: &str = "/tmp/mine";
const THEIRS: &str = "/tmp/theirs";
const A_OWN: &[u8] = b"A's own";
const C_OWN: &[u8] = b"C's own";

/// Whether `path` is a name on the volume.
fn there(w: &mut World, path: &str) -> bool {
    w.h.vol.as_mut().unwrap().fs().stat(path).is_ok()
}

/// A, whose file may vanish; B, whose write fails; C, who then makes a file.
struct Scene {
    w: World,
    a: Id,
    c: Id,
    b: Filler,
    how: Fails,
}

impl Scene {
    fn new(how: Fails) -> Self {
        let mut w = world_with_file(1);
        let (a, b, c) = (user(&mut w), user(&mut w), user(&mut w));
        let b = Filler::new(&mut w, b, "/tmp/big");
        Self { w, a, c, b, how }
    }

    /// B's write fails; `path` is gone by it (or, without a failure, stays).
    fn fail(&mut self, path: &str) {
        fail(&mut self.w, self.how, &mut self.b, PATH);
        assert_eq!(there(&mut self.w, path), self.how == Fails::Not, "{:?}: {path} by its name", self.how);
    }

    /// C makes a file and writes `C_OWN` into it.
    fn theirs(&mut self) -> u64 {
        let fd = made(&mut self.w, self.c, THEIRS);
        assert_eq!(write(&mut self.w, self.c, fd, 0, C_OWN), 7);
        fd
    }

    /// C's file is what C wrote: to C, on the volume, and (after C's
    /// `fsync`) on the medium.
    fn theirs_is_whole(&mut self, fd: u64, when: &str) {
        let how = self.how;
        let got = read(&mut self.w, self.c, fd);
        assert!(got == Ok(C_OWN.to_vec()), "{how:?}, {when}: C reads its own file: {:?}", got.map(|b| text(&b)));
        assert_eq!(self.w.call(self.c, nr::FSYNC, &[fd]), 0);
        let vol = on_volume(&mut self.w, THEIRS);
        assert!(vol == C_OWN, "{how:?}, {when}: C's file on the volume: {} bytes, {:?}", vol.len(), text(&vol));
        assert_eq!(on_medium(&mut self.w, THEIRS).as_deref(), Some(C_OWN), "{how:?}, {when}: on the medium");
    }

    fn over(self) {
        done(self.w, &[self.a, self.b.tid, self.c]);
    }
}

// ---- an open file (K1) ------------------------------------------------------

/// The descriptor of a file that vanished reads and writes no other file.
fn an_open_file(how: Fails) {
    let mut s = Scene::new(how);
    let mine = made(&mut s.w, s.a, MINE);
    assert_eq!(write(&mut s.w, s.a, mine, 0, A_OWN), 7);
    s.fail(MINE);
    let theirs = s.theirs();
    let got = read(&mut s.w, s.a, mine);
    let want = if how == Fails::Not { Ok(A_OWN.to_vec()) } else { Err(ENOENT) };
    assert!(got == want, "{how:?}: A reads its old descriptor: {:?}", got.map(|b| text(&b)));
    let gone = if how == Fails::Not { 0 } else { -ENOENT };
    assert_eq!(fstat(&mut s.w, s.a, mine), gone, "{how:?}: fstat");
    let n = write(&mut s.w, s.a, mine, 0, b"A wrote");
    assert_eq!(n, if how == Fails::Not { 7 } else { -ENOENT }, "{how:?}: A writes");
    assert_eq!(s.w.call(s.a, nr::FTRUNCATE, &[mine, 3]), gone, "{how:?}: ftruncate");
    s.theirs_is_whole(theirs, "A wrote");
    assert_eq!(s.w.call(s.a, nr::CLOSE, &[mine]), 0);
    s.w.pump();
    s.theirs_is_whole(theirs, "A closed");
    s.over();
}

#[test]
fn control_an_open_file_without_a_failure() {
    an_open_file(Fails::Not);
}

#[test]
fn an_open_file_that_vanished_on_a_full_volume() {
    an_open_file(Fails::Full);
}

#[test]
fn an_open_file_that_vanished_by_a_damaged_block() {
    an_open_file(Fails::Damaged);
}

// ---- a confined program, alone (K5, K7) -------------------------------------

/// A program confined to `/tmp/box` whose own write fails: no file made
/// outside its directory afterwards can be reached through what it holds
/// (`n` files of its own that vanished), and none by its name.
fn a_confined_program(how: Fails, n: usize) {
    let mut w = world_with_file(1);
    let (a, c) = (user(&mut w), user(&mut w));
    mkdir(&mut w, c, "/tmp/box");
    let own = made(&mut w, c, "/tmp/box/own");
    assert_eq!(write(&mut w, c, own, 0, &content(1)), PAGE as i64);
    assert_eq!(w.call(c, nr::SYNC, &[]), 0);
    confine(&mut w, a, "/tmp/box");
    let mut f = Filler::new(&mut w, a, "/tmp/box/big");
    let mine: Vec<u64> = (0..n).map(|k| made(&mut w, a, &format!("/tmp/box/m{k}"))).collect();
    fail(&mut w, how, &mut f, "/tmp/box/own");
    assert_eq!(there(&mut w, "/tmp/box/m0"), how == Fails::Not, "{how:?}: by its name");
    let secret = |k: usize| format!("C's secret {k:04}").into_bytes();
    let mut theirs = Vec::new();
    for k in 0..n {
        let fd = made(&mut w, c, &format!("/tmp/t{k}"));
        assert_eq!(write(&mut w, c, fd, 0, &secret(k)), 15);
        theirs.push(fd);
    }
    assert_eq!(w.open(a, "/tmp/t0", O_RDWR), -EACCES, "by name it is refused");
    let want = if how == Fails::Not { Ok(Vec::new()) } else { Err(ENOENT) };
    let got: Vec<_> = mine.iter().map(|&m| read(&mut w, a, m)).collect();
    let foreign = got.iter().filter(|g| g.as_ref().is_ok_and(|b| !b.is_empty())).count();
    assert_eq!(foreign, 0, "{how:?}: of {n} files made outside its directory A reads {foreign}, one: {:?}", {
        got.iter().flatten().find(|b| !b.is_empty()).map(|b| text(b))
    });
    assert!(got.iter().all(|g| *g == want), "{how:?}: {:?}", got[0]);
    for &m in &mine {
        assert_eq!(write(&mut w, a, m, 0, b"A was here"), if how == Fails::Not { 10 } else { -ENOENT }, "{how:?}");
    }
    for (k, &fd) in theirs.iter().enumerate() {
        assert!(read(&mut w, c, fd) == Ok(secret(k)), "{how:?}: C's file {k}");
    }
    w.exit(a, 0);
    w.l.reap(a);
    w.pump();
    for k in 0..n {
        assert!(on_volume(&mut w, &format!("/tmp/t{k}")) == secret(k), "{how:?}: C's file {k} after A's end");
    }
    done(w, &[c]);
}

#[test]
fn control_a_confined_program_without_a_failure() {
    a_confined_program(Fails::Not, 1);
    a_confined_program(Fails::Not, 200);
}

#[test]
fn a_confined_program_that_fills_the_volume_itself() {
    a_confined_program(Fails::Full, 1);
}

#[test]
fn a_confined_program_that_writes_into_a_damaged_block() {
    a_confined_program(Fails::Damaged, 1);
}

#[test]
fn a_confined_program_holding_many_vanished_files() {
    a_confined_program(Fails::Full, 200);
}

// ---- a mapped file (K9) -----------------------------------------------------

/// How A's use of its mapping ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Exit,
    Fsync,
    Msync,
    UnmapClose,
}

/// What the calls answer is not judged here (see the controls below).
fn finish_with(w: &mut World, a: Id, mine: u64, m: u64, end: End) {
    match end {
        End::Exit => {}
        End::Fsync => drop(w.call(a, nr::FSYNC, &[mine])),
        End::Msync => drop(msync(w, a, m, PAGE)),
        End::UnmapClose => {
            assert_eq!(w.call(a, nr::MUNMAP, &[m, PAGE]), 0);
            assert_eq!(w.call(a, nr::CLOSE, &[mine]), 0);
            w.pump();
        }
    }
}

/// The page cache of a file that vanished shows its program no other file's
/// bytes and is written over none.
fn a_mapped_file(how: Fails, kind: (u64, u64), end: End) {
    let what = format!("{how:?}, prot {} flags {}, {end:?}", kind.0, kind.1);
    let mut s = Scene::new(how);
    let mine = made(&mut s.w, s.a, MINE);
    assert_eq!(write(&mut s.w, s.a, mine, 0, &content(1)), PAGE as i64);
    let m = map(&mut s.w, s.a, mine, PAGE, kind);
    let mut want = content(1);
    if kind == VIEW {
        // (A shared mapping's pages are always there.)
        assert_eq!(touch(&mut s.w, s.a, m, Access::Read), Ok(()));
    } else {
        s.w.poke(s.a, m, A_OWN);
        want[..7].copy_from_slice(A_OWN);
    }
    s.fail(MINE);
    let theirs = s.theirs();
    // What A sees is its own: the page, then its descriptor (from the cache).
    let seen = s.w.peek(s.a, m, PAGE as usize);
    assert!(seen == want, "{what}: A's mapping shows {:?}", text(&seen));
    let got = read(&mut s.w, s.a, mine);
    assert!(got.as_ref() == Ok(&want), "{what}: A's descriptor reads {:?}", got.map(|b| text(&b)));
    s.theirs_is_whole(theirs, &what);
    if kind == SHARED {
        s.w.poke(s.a, m, b"A again");
    }
    assert_eq!(write(&mut s.w, s.a, mine, 100, b"A wrote"), 7, "{what}: into the cache");
    finish_with(&mut s.w, s.a, mine, m, end);
    s.theirs_is_whole(theirs, &what);
    s.w.exit(s.a, 0);
    s.w.l.reap(s.a);
    s.w.pump();
    s.theirs_is_whole(theirs, &format!("{what}, after A's end"));
    done(s.w, &[s.b.tid, s.c]);
}

const SHARED: (u64, u64) = (PROT_RW, MAP_SHARED);
const VIEW: (u64, u64) = (PROT_READ, MAP_PRIVATE);
const ENDS: [End; 4] = [End::Exit, End::Fsync, End::Msync, End::UnmapClose];

#[test]
fn control_a_mapped_file_without_a_failure() {
    for kind in [SHARED, VIEW] {
        for end in ENDS {
            a_mapped_file(Fails::Not, kind, end);
        }
    }
}

#[test]
fn a_mapped_file_that_vanished_on_a_full_volume() {
    for end in ENDS {
        a_mapped_file(Fails::Full, SHARED, end);
    }
}

#[test]
fn a_mapped_file_that_vanished_by_a_damaged_block() {
    for end in ENDS {
        a_mapped_file(Fails::Damaged, SHARED, end);
    }
}

#[test]
fn a_private_view_of_a_file_that_vanished_on_a_full_volume() {
    for end in ENDS {
        a_mapped_file(Fails::Full, VIEW, end);
    }
}

#[test]
fn a_private_view_of_a_file_that_vanished_by_a_damaged_block() {
    for end in ENDS {
        a_mapped_file(Fails::Damaged, VIEW, end);
    }
}

/// Merely ending is enough on a kernel that hands the number out again: after
/// its file vanished A does nothing but `end` (no look at its mapping, no
/// write), and C's file has to be what C wrote.
fn a_program_that_merely_ends(how: Fails, end: End) {
    let mut s = Scene::new(how);
    let mine = made(&mut s.w, s.a, MINE);
    assert_eq!(s.w.call(s.a, nr::FTRUNCATE, &[mine, PAGE]), 0);
    let m = map(&mut s.w, s.a, mine, PAGE, SHARED);
    s.w.poke(s.a, m, A_OWN);
    s.fail(MINE);
    let theirs = s.theirs();
    assert_eq!(s.w.call(s.c, nr::CLOSE, &[theirs]), 0);
    finish_with(&mut s.w, s.a, mine, m, end);
    s.w.exit(s.a, 0);
    s.w.l.reap(s.a);
    s.w.pump();
    let got = on_volume(&mut s.w, THEIRS);
    assert!(got == C_OWN, "{how:?}, {end:?}: C's file after A's end has {} bytes, {:?}", got.len(), text(&got));
    done(s.w, &[s.b.tid, s.c]);
}

#[test]
fn control_a_program_that_merely_ends_without_a_failure() {
    for end in ENDS {
        a_program_that_merely_ends(Fails::Not, end);
    }
}

#[test]
fn a_program_that_merely_exits_on_a_full_volume() {
    a_program_that_merely_ends(Fails::Full, End::Exit);
}

#[test]
fn a_program_that_merely_exits_after_a_damaged_block() {
    a_program_that_merely_ends(Fails::Damaged, End::Exit);
}

#[test]
fn a_program_that_merely_calls_fsync() {
    a_program_that_merely_ends(Fails::Full, End::Fsync);
}

#[test]
fn a_program_that_merely_calls_msync() {
    a_program_that_merely_ends(Fails::Full, End::Msync);
}

#[test]
fn a_program_that_merely_unmaps_and_closes() {
    a_program_that_merely_ends(Fails::Full, End::UnmapClose);
}

// ---- code: mapped, and running ----------------------------------------------

/// Executable pages not read yet of a file that vanished are never read from
/// another file (`SIGBUS`).
fn unread_code(how: Fails) {
    let mut s = Scene::new(how);
    let mine = made(&mut s.w, s.a, MINE);
    assert_eq!(write(&mut s.w, s.a, mine, 0, &content(1)), PAGE as i64);
    let m = map(&mut s.w, s.a, mine, PAGE, (PROT_RX, MAP_PRIVATE));
    s.fail(MINE);
    let theirs = s.theirs();
    let r = touch(&mut s.w, s.a, m, Access::Read);
    if how == Fails::Not {
        assert_eq!(r, Ok(()));
        assert!(s.w.peek(s.a, m, PAGE as usize) == content(1));
    } else {
        let shown = r.map(|()| text(&s.w.peek(s.a, m, 7)));
        assert_eq!(shown, Err(EIO), "{how:?}: A's page of code");
    }
    s.theirs_is_whole(theirs, "A touched its code");
    s.over();
}

#[test]
fn control_unread_code_without_a_failure() {
    unread_code(Fails::Not);
}

#[test]
fn unread_code_of_a_file_that_vanished_on_a_full_volume() {
    unread_code(Fails::Full);
}

#[test]
fn unread_code_of_a_file_that_vanished_by_a_damaged_block() {
    unread_code(Fails::Damaged);
}

/// A running program whose file vanished keeps nobody from writing another
/// file (`ETXTBSY` is for its own).
fn a_running_program(how: Fails) {
    let mut s = Scene::new(how);
    let mine = made(&mut s.w, s.a, MINE);
    let elf = super::prog();
    for (i, page) in elf.chunks(PAGE as usize).enumerate() {
        assert_eq!(write(&mut s.w, s.a, mine, i as u64 * PAGE, page), page.len() as i64);
    }
    let p = s.w.start(MINE, &["mine"], rw());
    s.fail(MINE);
    if how == Fails::Not {
        assert_eq!(s.w.open(s.c, MINE, O_RDWR), -ETXTBSY, "its own file is busy");
    }
    let theirs = s.theirs();
    let again = s.w.open(s.c, THEIRS, O_RDWR);
    assert!(again >= 0, "{how:?}: C opens its own file for writing: {again}");
    let cut = s.w.open(s.c, THEIRS, O_RDWR | 0o1000);
    assert!(cut >= 0, "{how:?}: C opens its own file with O_TRUNC: {cut}");
    assert_eq!(write(&mut s.w, s.c, theirs, 0, C_OWN), 7);
    s.theirs_is_whole(theirs, "a program runs");
    s.w.exit(p, 0);
    s.w.l.reap(p);
    s.over();
}

#[test]
fn control_a_running_program_without_a_failure() {
    a_running_program(Fails::Not);
}

#[test]
fn a_running_program_whose_file_vanished_on_a_full_volume() {
    a_running_program(Fails::Full);
}

#[test]
fn a_running_program_whose_file_vanished_by_a_damaged_block() {
    a_running_program(Fails::Damaged);
}

// ---- record locks -----------------------------------------------------------

/// `fcntl(fd, cmd, a lock of the whole file)`: the answer and the type
/// written back.
fn lock(w: &mut World, tid: Id, fd: u64, cmd: u32, ty: i16) -> (i64, i16) {
    let at = w.scratch(tid, PAGE);
    w.poke(tid, at, &ty.to_le_bytes());
    let r = w.call(tid, nr::FCNTL, &[fd, u64::from(cmd), at]);
    let b = w.peek(tid, at, 2);
    (r, i16::from_le_bytes([b[0], b[1]]))
}

/// A lock on a file that vanished locks no other file.
fn a_locked_file(how: Fails) {
    let mut s = Scene::new(how);
    let mine = made(&mut s.w, s.a, MINE);
    assert_eq!(lock(&mut s.w, s.a, mine, F_SETLK, F_WRLCK).0, 0);
    s.fail(MINE);
    let theirs = s.theirs();
    assert_eq!(lock(&mut s.w, s.c, theirs, F_GETLK, F_WRLCK), (0, F_UNLCK), "{how:?}: C asks who locks its own file");
    assert_eq!(lock(&mut s.w, s.c, theirs, F_SETLK, F_WRLCK).0, 0, "{how:?}: C locks its own file");
    // Nor does C's lock keep A from its own.
    assert_eq!(lock(&mut s.w, s.a, mine, F_GETLK, F_WRLCK), (0, F_UNLCK), "{how:?}: A asks about its file");
    s.over();
}

#[test]
fn control_a_locked_file_without_a_failure() {
    a_locked_file(Fails::Not);
}

#[test]
fn a_locked_file_that_vanished_on_a_full_volume() {
    a_locked_file(Fails::Full);
}

#[test]
fn a_locked_file_that_vanished_by_a_damaged_block() {
    a_locked_file(Fails::Damaged);
}

// ---- controls: what the same calls answer already ---------------------------

/// `mkdir` commits at once: a directory a program confined itself to does not
/// vanish, and its scope never becomes another directory's.
#[test]
fn control_a_scopes_directory_does_not_vanish() {
    for how in [Fails::Not, Fails::Full, Fails::Damaged] {
        let mut s = Scene::new(how);
        mkdir(&mut s.w, s.a, "/tmp/box");
        confine(&mut s.w, s.a, "/tmp/box");
        fail(&mut s.w, how, &mut s.b, PATH);
        assert!(there(&mut s.w, "/tmp/box"), "{how:?}");
        mkdir(&mut s.w, s.c, "/tmp/private");
        let key = made(&mut s.w, s.c, "/tmp/private/key");
        assert_eq!(s.w.open(s.a, "/tmp/private/key", O_RDWR), -EACCES, "{how:?}");
        assert!(s.w.open(s.a, "/tmp/box/f", O_RDWR | O_CREAT) >= 0, "{how:?}: its own directory");
        assert_eq!(s.w.call(s.c, nr::CLOSE, &[key]), 0);
        s.over();
    }
}

/// `unlink` commits at once: a file unlinked while open does not vanish. It
/// goes on being read, and its last close removes nothing of others.
#[test]
fn control_an_unlinked_open_file_does_not_vanish() {
    for how in [Fails::Not, Fails::Full, Fails::Damaged] {
        let mut s = Scene::new(how);
        let mine = made(&mut s.w, s.a, MINE);
        assert_eq!(write(&mut s.w, s.a, mine, 0, A_OWN), 7);
        let p = s.w.cstr(s.a, MINE);
        assert_eq!(s.w.call(s.a, nr::UNLINK, &[p]), 0);
        fail(&mut s.w, how, &mut s.b, PATH);
        let theirs = s.theirs();
        assert!(read(&mut s.w, s.a, mine) == Ok(A_OWN.to_vec()), "{how:?}: A still reads its file");
        assert_eq!(s.w.call(s.a, nr::CLOSE, &[mine]), 0);
        s.w.pump();
        s.theirs_is_whole(theirs, "A closed its unlinked file");
        s.over();
    }
}

/// A mapped file that vanished: `fsync` and `msync` say so; its mapping and
/// its descriptor go on with the bytes in memory. (Nobody created a file
/// since: every kernel answers this.)
#[test]
fn control_fsync_and_msync_report_a_mapped_file_that_vanished() {
    for how in [Fails::Full, Fails::Damaged] {
        let mut s = Scene::new(how);
        let mine = made(&mut s.w, s.a, MINE);
        assert_eq!(s.w.call(s.a, nr::FTRUNCATE, &[mine, PAGE]), 0);
        let m = map(&mut s.w, s.a, mine, PAGE, SHARED);
        s.fail(MINE);
        s.b.give_back(&mut s.w);
        s.w.poke(s.a, m, A_OWN);
        for _ in 0..2 {
            assert_eq!(s.w.call(s.a, nr::FSYNC, &[mine]), -ENOENT, "{how:?}: fsync");
            assert_eq!(msync(&mut s.w, s.a, m, PAGE), -ENOENT, "{how:?}: msync");
        }
        assert_eq!(read(&mut s.w, s.a, mine).map(|b| b[..7].to_vec()), Ok(A_OWN.to_vec()), "{how:?}");
        assert_eq!(fstat(&mut s.w, s.a, mine), -ENOENT, "{how:?}");
        s.over();
    }
}

/// A mapped file's changes on a volume without a free block: `fsync` and
/// `msync` answer `ENOSPC`, and write them once there is room.
#[test]
fn control_fsync_and_msync_report_a_full_volume() {
    for by_msync in [false, true] {
        let mut w = world_with_file(3);
        let (a, b) = (user(&mut w), user(&mut w));
        let fd = made(&mut w, a, PATH);
        let m = map(&mut w, a, fd, 3 * PAGE, SHARED);
        let mut f = Filler::new(&mut w, b, "/tmp/big");
        f.take_everything(&mut w);
        w.poke(a, m, A_OWN);
        let ask = |w: &mut World| if by_msync { msync(w, a, m, 3 * PAGE) } else { w.call(a, nr::FSYNC, &[fd]) };
        assert_eq!(ask(&mut w), -ENOSPC, "msync {by_msync}");
        f.give_back(&mut w);
        assert_eq!(ask(&mut w), 0, "msync {by_msync}: with room");
        assert_eq!(on_medium(&mut w, PATH).unwrap()[..7], *A_OWN, "msync {by_msync}");
        done(w, &[a, b]);
    }
}

/// A mapped file one block of which reads wrong: `EBADMSG` from `fsync` and
/// `msync` if the damage came after the mapping, from `mmap` if before.
#[test]
fn control_fsync_msync_and_mmap_report_a_damaged_block() {
    for (prot, flags) in [SHARED, VIEW] {
        let mut w = world_with_file(3);
        let a = user(&mut w);
        let fd = made(&mut w, a, PATH);
        flip(&mut w, PATH);
        assert_eq!(w.call(a, nr::MMAP, &[0, 3 * PAGE, prot, flags, fd, 0]), -EBADMSG, "prot {prot} flags {flags}");
        flip(&mut w, PATH);
        done(w, &[a]);
    }
    for by_msync in [false, true] {
        let mut w = world_with_file(3);
        let a = user(&mut w);
        let fd = made(&mut w, a, PATH);
        let m = map(&mut w, a, fd, 3 * PAGE, SHARED);
        w.poke(a, m, A_OWN);
        flip(&mut w, PATH);
        let ask = |w: &mut World| if by_msync { msync(w, a, m, 3 * PAGE) } else { w.call(a, nr::FSYNC, &[fd]) };
        assert_eq!(ask(&mut w), -EBADMSG, "msync {by_msync}");
        flip(&mut w, PATH);
        assert_eq!(ask(&mut w), 0, "msync {by_msync}: the block reads right again");
        assert_eq!(on_medium(&mut w, PATH).unwrap()[..7], *A_OWN, "msync {by_msync}");
        done(w, &[a]);
    }
}
