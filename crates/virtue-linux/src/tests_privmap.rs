//! Private file mappings share the file's pages until they write one
//! (PUI-50): Wine 11 maps `__wine_session` read-only and `MAP_PRIVATE` in
//! every client before `wineserver` fills it through its `MAP_SHARED`
//! mapping, and finds each new object in that view. These are `privprobe`'s
//! six cases (a named or unlinked file, a `PROT_READ` or `PROT_READ |
//! PROT_WRITE` private view, changed by another process's shared mapping or
//! by `pwrite`), then what Linux's copy on write does around them.

use super::*;
use crate::mm::{Access, Prot};

const PROT_READ: u64 = 1;
const PROT_RW: u64 = 3;
const PROT_RX: u64 = 5;
/// Where `privprobe` writes its marker: inside the second page.
const MARK_AT: u64 = 4112;
const MARK: &[u8] = b"wineserver wrote this";
const SIZE: u64 = 3 * 4096;

fn orphans(w: &mut World) -> usize {
    w.h.vol.as_mut().unwrap().fs().orphans().len()
}

fn unlink(w: &mut World, pid: Id, path: &str) {
    let p = w.cstr(pid, path);
    assert_eq!(w.call(pid, nr::UNLINK, &[p]), 0, "unlink {path}");
}

/// A user-mode page fault on `tid` at `addr` (`write`: a store): the step
/// the personality answers.
fn user_fault(w: &mut World, tid: Id, addr: u64, write: bool) -> Step {
    let mut c = w.ctx.get(&tid).expect("thread").clone();
    w.fault_on(tid, &mut c, 14, if write { 0x6 } else { 0x4 }, addr)
}

/// How the probe changes the file after the private view was made.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// A store through the other process's `MAP_SHARED` mapping.
    Shared,
    /// `pwrite` through the other process's descriptor.
    Pwrite,
}

/// One `privprobe` case: whether the private view sees the change.
fn probe(unlinked: bool, prot: u64, change: Change) -> bool {
    let mut w = world();
    let server = w.start("/bin/prog", &["prog"], rw());
    let path = "/tmp/session";
    let fd = w.open(server, path, O_RDWR | O_CREAT) as u64;
    assert_eq!(w.call(server, nr::FTRUNCATE, &[fd, SIZE]), 0);
    if unlinked {
        unlink(&mut w, server, path);
    }
    let shared = w.call(server, nr::MMAP, &[0, SIZE, PROT_RW, MAP_SHARED, fd, 0]);
    assert!(shared > 0, "mmap(MAP_SHARED): {shared}");
    // The client: a forked process (it inherits the descriptor).
    let client = w.call(server, nr::FORK, &[]) as Id;
    let view = w.call(client, nr::MMAP, &[0, SIZE, prot, MAP_PRIVATE, fd, 0]);
    assert!(view > 0, "mmap(MAP_PRIVATE): {view}");
    let view = view as u64;
    // Wine reads the view before the object exists (and so maps it).
    assert_eq!(user_fault(&mut w, client, view + MARK_AT, false), Step::Resume);
    assert_eq!(w.peek(client, view + MARK_AT, MARK.len()), vec![0; MARK.len()]);
    match change {
        Change::Shared => w.poke(server, shared as u64 + MARK_AT, MARK),
        Change::Pwrite => {
            let b = w.scratch(server, 4096);
            w.poke(server, b, MARK);
            assert_eq!(w.call(server, nr::PWRITE64, &[fd, b, MARK.len() as u64, MARK_AT]), MARK.len() as i64);
        }
    }
    let seen = w.peek(client, view + MARK_AT, MARK.len()) == MARK;
    // Every page shown is the file's own, never a copy (nothing written).
    assert_eq!(w.l.mm(client).unwrap().cow_copies, 0);
    assert_eq!(w.l.mm(client).unwrap().cow_pages(), 3);
    w.exit(client, 0);
    w.l.reap(client);
    w.exit(server, 0);
    w.l.reap(server);
    w.pump();
    assert_eq!(orphans(&mut w), 0, "the unlinked file went with its last user");
    w.assert_no_leaks();
    seen
}

#[test]
fn privprobe_unlinked_rw_view_sees_the_shared_mapping() {
    assert!(probe(true, PROT_RW, Change::Shared));
}

#[test]
fn privprobe_unlinked_read_view_sees_the_shared_mapping() {
    assert!(probe(true, PROT_READ, Change::Shared));
}

#[test]
fn privprobe_unlinked_read_view_sees_pwrite() {
    assert!(probe(true, PROT_READ, Change::Pwrite));
}

#[test]
fn privprobe_named_rw_view_sees_the_shared_mapping() {
    assert!(probe(false, PROT_RW, Change::Shared));
}

#[test]
fn privprobe_named_read_view_sees_the_shared_mapping() {
    assert!(probe(false, PROT_READ, Change::Shared));
}

#[test]
fn privprobe_named_read_view_sees_pwrite() {
    assert!(probe(false, PROT_READ, Change::Pwrite));
}

#[test]
fn a_view_passed_over_a_unix_socket_follows_the_server() {
    const SOCK_STREAM: u64 = 1;
    let mut w = world();
    // wineserver's way: an unlinked section, mapped shared, sent to a client
    // that maps it read-only and private.
    let server = w.start("/bin/prog", &["wineserver"], rw());
    let (s, c) = w.socketpair(server, SOCK_STREAM);
    let client = w.call(server, nr::FORK, &[]) as Id;
    let fd = w.open(server, "/tmp/.wine-session", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.call(server, nr::FTRUNCATE, &[fd, SIZE]), 0);
    unlink(&mut w, server, "/tmp/.wine-session");
    let mine = w.call(server, nr::MMAP, &[0, SIZE, PROT_RW, MAP_SHARED, fd, 0]) as u64;
    assert_eq!(w.send_fds(server, s, &[fd]), 1);
    assert_eq!(w.call(server, nr::CLOSE, &[fd]), 0);
    let got = w.recv_fd(client, c);
    let view = w.call(client, nr::MMAP, &[0, SIZE, PROT_READ, MAP_PRIVATE, got, 0]) as u64;
    assert_eq!(w.call(client, nr::CLOSE, &[got]), 0, "the view keeps the file");
    // Objects appear one after the other: each is found by offset.
    for (i, at) in [0u64, 4096, 8192 + 100].into_iter().enumerate() {
        let obj = [b'A' + i as u8; 16];
        w.poke(server, mine + at, &obj);
        assert_eq!(w.peek(client, view + at, 16), obj, "object {i}");
    }
    assert_eq!(orphans(&mut w), 1);
    w.exit(client, 0);
    w.exit(server, 0);
    w.l.reap(client);
    w.l.reap(server);
    w.pump();
    assert_eq!(orphans(&mut w), 0);
    w.assert_no_leaks();
}

/// A process with `/tmp/data` (`SIZE` bytes of `f`) open read-write and
/// mapped shared and private (`prot`): (pid, fd, shared, view).
fn setup(w: &mut World, prot: u64) -> (Id, u64, u64, u64) {
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/data", O_RDWR | O_CREAT) as u64;
    for _ in 0..SIZE / 4096 {
        assert_eq!(w.write_str(pid, fd as i64, &[b'f'; 4096]), 4096);
    }
    let shared = w.call(pid, nr::MMAP, &[0, SIZE, PROT_RW, MAP_SHARED, fd, 0]);
    let view = w.call(pid, nr::MMAP, &[0, SIZE, prot, MAP_PRIVATE, fd, 0]);
    assert!(shared > 0 && view > 0, "mmap: {shared} {view}");
    let (shared, view) = (shared as u64, view as u64);
    assert_eq!(w.l.mm(pid).unwrap().cow_pages(), 3, "every page shows the file");
    (pid, fd, shared, view)
}

fn pread(w: &mut World, pid: Id, fd: u64, at: u64, len: usize) -> Vec<u8> {
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PREAD64, &[fd, b, len as u64, at]), len as i64);
    w.peek(pid, b, len)
}

fn done(mut w: World, pids: &[Id]) {
    for &p in pids {
        w.exit(p, 0);
        w.l.reap(p);
    }
    w.pump();
    assert_eq!(orphans(&mut w), 0);
    w.assert_no_leaks();
}

#[test]
fn a_rw_view_sees_changes_until_it_writes_then_keeps_its_copy() {
    let mut w = world();
    let (pid, fd, shared, view) = setup(&mut w, PROT_RW);
    // Changes before the first write show.
    w.poke(pid, shared, b"shared store");
    assert_eq!(w.peek(pid, view, 12), b"shared store");
    let b = w.scratch(pid, 4096);
    w.poke(pid, b, b"pwrite");
    assert_eq!(w.call(pid, nr::PWRITE64, &[fd, b, 6, 4096]), 6);
    assert_eq!(w.peek(pid, view + 4096, 6), b"pwrite");
    // A read fault maps the file's page r--; a store to it copies it.
    assert_eq!(user_fault(&mut w, pid, view, false), Step::Resume);
    assert_eq!(w.l.mm(pid).unwrap().space().shared_at(view).map(|s| s.1), Some(false), "mapped read-only");
    assert_eq!(user_fault(&mut w, pid, view, true), Step::Resume);
    let m = w.l.mm(pid).unwrap();
    assert!(m.space().shared_at(view).is_none(), "the file's page is unmapped");
    assert_eq!(m.page_prot(view), Some(Prot::RW), "a private page now");
    assert_eq!((m.cow_pages(), m.cow_copies), (2, 1));
    w.poke(pid, view, b"MINE");
    // Neither the file nor the shared mapping sees it.
    assert_eq!(w.peek(pid, shared, 12), b"shared store");
    assert_eq!(pread(&mut w, pid, fd, 0, 12), b"shared store");
    // Later changes to that page no longer show in it; the others still do.
    w.poke(pid, shared + 8, b"LATE");
    assert_eq!(w.peek(pid, view, 12), b"MINEed store");
    w.poke(pid, shared + 2 * 4096, b"third page");
    assert_eq!(w.peek(pid, view + 2 * 4096, 10), b"third page");
    // A kernel copy into the view (pread into it) copies the page too.
    assert_eq!(w.call(pid, nr::PREAD64, &[fd, view + 2 * 4096, 5, 0]), 5);
    assert_eq!(w.peek(pid, view + 2 * 4096, 10), b"share page");
    assert_eq!(w.peek(pid, shared + 2 * 4096, 10), b"third page", "the file is untouched");
    assert_eq!(w.l.mm(pid).unwrap().cow_pages(), 1);
    // Nothing the view wrote reaches the volume either (the shared
    // mapping's stores do).
    assert_eq!(w.call(pid, nr::FSYNC, &[fd]), 0);
    assert_eq!(&w.slurp(pid, "/tmp/data")[..12], b"shared sLATE");
    done(w, &[pid]);
}

#[test]
fn mprotect_to_writable_still_copies_on_write() {
    let mut w = world();
    let (pid, _fd, shared, view) = setup(&mut w, PROT_READ);
    assert_eq!(user_fault(&mut w, pid, view, false), Step::Resume);
    assert_eq!(w.l.mm(pid).unwrap().fault(view, Access::Write), Err(EFAULT), "r--: a store is SIGSEGV");
    assert_eq!(w.call(pid, nr::MPROTECT, &[view, SIZE, PROT_RW]), 0);
    // Still the file's page, still r-- in the space: never written through.
    let m = w.l.mm(pid).unwrap();
    assert_eq!(m.cow_pages(), 3);
    assert_eq!(m.space().shared_at(view).map(|s| s.1), Some(false));
    w.poke(pid, shared + 4096, b"before");
    assert_eq!(w.peek(pid, view + 4096, 6), b"before", "still following the file");
    assert_eq!(user_fault(&mut w, pid, view + 4096, true), Step::Resume);
    w.poke(pid, view + 4096, b"copied");
    assert_eq!(w.peek(pid, shared + 4096, 6), b"before", "the shared view never sees it");
    // PROT_NONE and back: the shown pages show again; the copy is kept.
    assert_eq!(w.call(pid, nr::MPROTECT, &[view, SIZE, 0]), 0);
    assert!(w.l.mm(pid).unwrap().space().shared_at(view).is_none(), "unmapped");
    w.poke(pid, shared, b"while none");
    assert_eq!(w.call(pid, nr::MPROTECT, &[view, SIZE, PROT_READ]), 0);
    assert_eq!(w.peek(pid, view, 10), b"while none");
    assert_eq!(w.peek(pid, view + 4096, 6), b"copied");
    // Executable: shared memory never is, so every page is copied now.
    assert_eq!(w.call(pid, nr::MPROTECT, &[view, SIZE, PROT_RX]), 0);
    let m = w.l.mm(pid).unwrap();
    assert_eq!(m.cow_pages(), 0);
    assert_eq!(m.page_prot(view), Some(Prot::from_bits(5)));
    w.poke(pid, shared, b"too late!!");
    assert_eq!(w.peek(pid, view, 10), b"while none");
    done(w, &[pid]);
}

#[test]
fn ftruncate_grows_and_shrinks_what_a_view_shows() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/grow", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.write_str(pid, fd as i64, b"one page"), 8);
    let view = w.call(pid, nr::MMAP, &[0, SIZE, PROT_READ, MAP_PRIVATE, fd, 0]) as u64;
    assert_eq!(w.peek(pid, view, 8), b"one page");
    assert_eq!(w.peek(pid, view + 4000, 8), [0; 8], "the rest of the last page reads zeros");
    // Past the end of the file: SIGBUS, as on Linux (EFAULT to a call).
    assert_eq!(w.l.mm(pid).unwrap().fault(view + 4096, Access::Read), Err(EIO));
    assert_eq!(w.call(pid, nr::WRITE, &[1, view + 4096, 4]), -EFAULT);
    // The file grows (ftruncate, then a write past the end): it shows.
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd, 2 * 4096]), 0);
    assert_eq!(w.peek(pid, view + 4096, 8), [0; 8]);
    let b = w.scratch(pid, 4096);
    w.poke(pid, b, b"page three");
    assert_eq!(w.call(pid, nr::PWRITE64, &[fd, b, 10, 2 * 4096]), 10);
    assert_eq!(w.peek(pid, view + 2 * 4096, 10), b"page three");
    // And shrinks: the pages past the end go (SIGBUS again).
    assert_eq!(user_fault(&mut w, pid, view + 2 * 4096, false), Step::Resume);
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd, 100]), 0);
    let m = w.l.mm(pid).unwrap();
    assert!(m.space().shared_at(view + 2 * 4096).is_none(), "unmapped before it went");
    assert_eq!(m.fault(view + 4096, Access::Read), Err(EIO));
    assert_eq!(m.cow_pages(), 1);
    assert_eq!(w.peek(pid, view, 8), b"one page");
    assert_eq!(w.peek(pid, view + 100, 8), [0; 8], "cut at the new end");
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    done(w, &[pid]);
}

#[test]
fn fork_children_share_what_is_not_written_and_keep_what_is() {
    let mut w = world();
    let (pid, _fd, shared, view) = setup(&mut w, PROT_RW);
    w.poke(pid, view, b"parent's copy");
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.peek(child, view, 13), b"parent's copy", "the copy is inherited");
    assert_eq!(w.l.mm(child).unwrap().cow_pages(), 2, "the rest shows the file in the child too");
    w.poke(pid, shared + 4096, b"seen by both");
    assert_eq!(w.peek(child, view + 4096, 12), b"seen by both");
    assert_eq!(w.peek(pid, view + 4096, 12), b"seen by both");
    // The child's write is its own.
    w.poke(child, view + 4096, b"child's own!");
    assert_eq!(w.peek(pid, view + 4096, 12), b"seen by both");
    assert_eq!(w.peek(child, shared + 4096, 12), b"seen by both");
    w.poke(pid, shared + 2 * 4096, b"later");
    assert_eq!(w.peek(child, view + 2 * 4096, 5), b"later");
    done(w, &[child, pid]);
}

#[test]
fn mremap_and_madv_dontneed_keep_a_view_on_the_file() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let fd = w.open(pid, "/tmp/data", O_RDWR | O_CREAT) as u64;
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd, 4 * 4096]), 0);
    let shared = w.call(pid, nr::MMAP, &[0, 4 * 4096, PROT_RW, MAP_SHARED, fd, 0]) as u64;
    let view = w.call(pid, nr::MMAP, &[0, 2 * 4096, PROT_RW, MAP_PRIVATE, fd, 0]) as u64;
    w.poke(pid, view, b"written");
    // Moved and grown: the pages move, the new ones show the file.
    let to = w.call(pid, nr::MREMAP, &[view, 2 * 4096, 4 * 4096, 1, 0]);
    assert!(to > 0, "mremap: {to}");
    let to = to as u64;
    assert_eq!(w.peek(pid, to, 7), b"written");
    w.poke(pid, shared + 4096, b"one");
    w.poke(pid, shared + 3 * 4096, b"three");
    assert_eq!(w.peek(pid, to + 4096, 3), b"one");
    assert_eq!(w.peek(pid, to + 3 * 4096, 5), b"three");
    // MADV_DONTNEED drops the copy: the page shows the file again.
    assert_eq!(w.call(pid, nr::MADVISE, &[to, 4096, 4]), 0);
    assert_eq!(w.peek(pid, to, 7), [0; 7]);
    w.poke(pid, shared, b"file again");
    assert_eq!(w.peek(pid, to, 10), b"file again");
    assert_eq!(w.l.mm(pid).unwrap().cow_pages(), 4);
    done(w, &[pid]);
}

#[test]
fn memfd_views_follow_the_memfd() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let name = w.cstr(pid, "section");
    let fd = w.call(pid, nr::MEMFD_CREATE, &[name, 0]) as u64;
    assert_eq!(w.call(pid, nr::FTRUNCATE, &[fd, 4096]), 0);
    let view = w.call(pid, nr::MMAP, &[0, 4096, PROT_READ, MAP_PRIVATE, fd, 0]) as u64;
    assert_eq!(w.write_str(pid, fd as i64, b"memfd bytes"), 11);
    assert_eq!(w.peek(pid, view, 11), b"memfd bytes");
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.peek(pid, view, 11), b"memfd bytes", "the view keeps it");
    done(w, &[pid]);
}

#[test]
fn executable_private_mappings_are_copies() {
    let mut w = world();
    let (pid, fd, shared, _view) = setup(&mut w, PROT_READ);
    // The cache holds bytes the volume does not have yet: copied from it.
    w.poke(pid, shared, b"code");
    let x = w.call(pid, nr::MMAP, &[0, 4096, PROT_RX, MAP_PRIVATE, fd, 0]);
    assert!(x > 0, "mmap(PROT_EXEC): {x}");
    let x = x as u64;
    assert_eq!(w.peek(pid, x, 4), b"code");
    assert_eq!(w.l.mm(pid).unwrap().page_prot(x), Some(Prot::from_bits(5)));
    w.poke(pid, shared, b"next");
    assert_eq!(w.peek(pid, x, 4), b"code", "a copy");
    done(w, &[pid]);
}

#[test]
fn unmapping_and_closing_release_every_view() {
    let mut w = world();
    let (pid, fd, shared, view) = setup(&mut w, PROT_RW);
    w.poke(pid, view + 4096, b"x");
    unlink(&mut w, pid, "/tmp/data");
    assert_eq!(w.call(pid, nr::CLOSE, &[fd]), 0);
    assert_eq!(w.call(pid, nr::MUNMAP, &[shared, SIZE]), 0);
    w.l.shm_note();
    w.l.shm_sweep();
    w.pump();
    assert_eq!(orphans(&mut w), 1, "the private view keeps the unlinked file");
    assert_eq!(w.l.shm_residue().0, 1);
    assert_eq!(w.call(pid, nr::MUNMAP, &[view, SIZE]), 0);
    w.l.shm_note();
    w.l.shm_sweep();
    w.pump();
    assert_eq!(orphans(&mut w), 0, "gone with the view");
    assert_eq!(w.l.shm_residue(), (0, 0));
    done(w, &[pid]);
}
