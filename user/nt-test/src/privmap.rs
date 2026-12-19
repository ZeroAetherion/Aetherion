//! `nt-test privmap` (PUI-50): a private file mapping shares the file's
//! pages until the process writes one, as Linux's page cache does. Wine 11
//! maps `__wine_session` read-only and `MAP_PRIVATE` in every client before
//! `wineserver` fills it through its `MAP_SHARED` mapping, and finds each new
//! object in that view.
//!
//! * `privprobe`'s six cases: a named or unlinked file; a `PROT_READ` or
//!   `PROT_READ | PROT_WRITE` private view in another process (forked after
//!   the open, or forked first and handed the descriptor over `SCM_RIGHTS`,
//!   wineserver's way), read before the change; the file changed through the
//!   first process's `MAP_SHARED` mapping or by `pwrite`: the view sees it;
//! * copy on write: a read-write view sees changes until it writes a page,
//!   then keeps its own copy of that page (the shared mapping, `pread` and
//!   the file on the volume never see it) while its other pages still follow
//!   the file; `MADV_DONTNEED` gives the page back to the file;
//! * `PROT_READ` -> `PROT_READ | PROT_WRITE` with `mprotect`: still the
//!   file's page until a store, which copies it;
//! * growth: pages past the end of the file show once `ftruncate` and
//!   `pwrite` grow it;
//! * `fork`: the child keeps the parent's copy and shares the pages not
//!   written; its own store is its own.
//!
//! The same program passes on Linux. The kernel's self-test checks that
//! nothing (shared memory, the unlinked files) is left after a run.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use crate::R;
use crate::sys::{self, Mapping};

const PATH: &str = "/tmp/nt-privmap";
const PAGE: usize = 4096;
const SIZE: usize = 3 * PAGE;
/// Where `privprobe` writes its marker: inside the second page.
const MARK_AT: usize = 4112;
const MARK: &[u8; 24] = b"wineserver wrote this!!\0";
/// A client's exit code when it did not see the change.
const NOT_SEEN: i32 = 3;

type F<T> = Result<T, String>;

pub fn run() -> R {
    match all() {
        Ok(()) => {
            println!(
                "nt-test: privmap: privprobe 6/6 seen (named and unlinked files; PROT_READ and PROT_READ|PROT_WRITE MAP_PRIVATE views in another process, by fork or SCM_RIGHTS; changed through MAP_SHARED and by pwrite); a written page is the process's own (MAP_SHARED, pread and the volume unchanged) while the rest follows the file, MADV_DONTNEED gives it back; PROT_READ -> PROT_READ|PROT_WRITE still copies on write; ftruncate growth shows; a fork child keeps the parent's copy and shares the rest"
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL privmap: {e}");
            Err(())
        }
    }
}

fn all() -> F<()> {
    for unlinked in [true, false] {
        for (writable, change) in [(true, Change::Shared), (false, Change::Shared), (false, Change::Pwrite)] {
            probe(unlinked, writable, change).map_err(|e| {
                format!("privprobe ({}, {}, {change:?}): {e}", file_kind(unlinked), view_kind(writable))
            })?;
        }
    }
    copy_on_write()?;
    mprotect_to_writable()?;
    growth()?;
    forked()?;
    let _ = fs::remove_file(PATH);
    Ok(())
}

/// How a probe changes the file after the view was made.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// A store through the first process's `MAP_SHARED` mapping.
    Shared,
    /// `pwrite` through its descriptor.
    Pwrite,
}

fn file_kind(unlinked: bool) -> &'static str {
    if unlinked { "unlinked" } else { "named" }
}

fn view_kind(writable: bool) -> &'static str {
    if writable { "PROT_READ|PROT_WRITE" } else { "PROT_READ" }
}

fn rw_create(path: &str) -> F<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))
}

fn bytes(m: &Mapping, off: usize, n: usize) -> F<Vec<u8>> {
    let mut b = vec![0u8; n];
    if !m.read(off, &mut b) {
        return Err(format!("read {n} bytes at {off:#x} outside the mapping"));
    }
    Ok(b)
}

fn expect(what: &str, got: &[u8], want: &[u8]) -> F<()> {
    if got != want {
        return Err(format!(
            "{what}: {:?}, expected {:?}",
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(want)
        ));
    }
    Ok(())
}

fn store(m: &Mapping, off: usize, data: &[u8]) -> F<()> {
    if !m.write(off, data) {
        return Err(format!("store of {} bytes at {off:#x}", data.len()));
    }
    Ok(())
}

fn pread(f: &File, off: usize, n: usize) -> F<Vec<u8>> {
    let mut b = vec![0u8; n];
    f.read_exact_at(&mut b, off as u64).map_err(|e| format!("pread at {off:#x}: {e}"))?;
    Ok(b)
}

fn pwrite(f: &File, off: usize, data: &[u8]) -> F<()> {
    f.write_all_at(data, off as u64).map_err(|e| format!("pwrite at {off:#x}: {e}"))
}

/// Fork a child running `f`: exit 0 on `Ok(true)`, [`NOT_SEEN`] on
/// `Ok(false)`, 1 (after printing why) on an error.
fn spawn(what: &str, f: impl FnOnce() -> F<bool>) -> F<u32> {
    match sys::fork().map_err(|e| format!("fork: errno {e}"))? {
        0 => sys::exit_now(match f() {
            Ok(true) => 0,
            Ok(false) => NOT_SEEN,
            Err(e) => {
                println!("nt-test: FAIL privmap ({what} child): {e}");
                1
            }
        }),
        pid => Ok(pid),
    }
}

/// Wait for `pid`: its exit code.
fn reap(pid: u32) -> F<i32> {
    let status = sys::wait_pid(pid).map_err(|e| format!("wait4: errno {e}"))?;
    if status & 0x7f != 0 {
        return Err(format!("child killed by signal {}", status & 0x7f));
    }
    Ok((status >> 8) & 0xff)
}

fn signal(sock: &mut UnixStream, b: u8) -> F<()> {
    sock.write_all(&[b]).map_err(|e| format!("socket write: {e}"))
}

fn await_byte(sock: &mut UnixStream, want: u8) -> F<()> {
    let mut b = [0u8; 1];
    sock.read_exact(&mut b).map_err(|e| format!("socket read: {e}"))?;
    if b[0] != want {
        return Err(format!("socket: {:?}, expected {:?}", b[0] as char, want as char));
    }
    Ok(())
}

/// The client of a probe: map `fd` private, read the marker's place
/// (nothing there yet), tell the server, wait for its change, read again.
fn client(fd: &impl AsRawFd, sock: &mut UnixStream, writable: bool) -> F<bool> {
    let view = Mapping::private(fd, 0, SIZE, writable).map_err(|e| format!("mmap(MAP_PRIVATE): errno {e}"))?;
    expect("the view before the change", &bytes(&view, MARK_AT, MARK.len())?, &[0; 24])?;
    signal(sock, b'r')?;
    await_byte(sock, b'g')?;
    Ok(bytes(&view, MARK_AT, MARK.len())? == MARK)
}

/// One `privprobe` case.
fn probe(unlinked: bool, writable: bool, change: Change) -> F<()> {
    let _ = fs::remove_file(PATH);
    let (mut a, mut c) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let (f, pid) = if unlinked {
        // wineserver's way: the client exists first and gets the
        // descriptor over the socket after the file lost its name.
        let pid = spawn("probe", move || {
            let fd = sys::recv_fd(&c).map_err(|e| format!("recvmsg(SCM_RIGHTS): errno {e}"))?;
            client(&fd, &mut c, writable)
        })?;
        let f = rw_create(PATH)?;
        f.set_len(SIZE as u64).map_err(|e| format!("ftruncate: {e}"))?;
        fs::remove_file(PATH).map_err(|e| format!("unlink: {e}"))?;
        sys::send_fd(&a, &f).map_err(|e| format!("sendmsg(SCM_RIGHTS): errno {e}"))?;
        (f, pid)
    } else {
        // Forked after the open: the client inherits the descriptor.
        let f = rw_create(PATH)?;
        f.set_len(SIZE as u64).map_err(|e| format!("ftruncate: {e}"))?;
        let inherited = f.try_clone().map_err(|e| format!("dup: {e}"))?;
        let pid = spawn("probe", move || client(&inherited, &mut c, writable))?;
        (f, pid)
    };
    let shared = Mapping::new(&f, 0, SIZE).map_err(|e| format!("mmap(MAP_SHARED): errno {e}"));
    let r = shared.and_then(|shared| {
        await_byte(&mut a, b'r')?;
        match change {
            Change::Shared => store(&shared, MARK_AT, MARK)?,
            Change::Pwrite => pwrite(&f, MARK_AT, MARK)?,
        }
        signal(&mut a, b'g')
    });
    // Whatever happened, the client must not be left waiting.
    drop(a);
    let code = reap(pid)?;
    r?;
    if !unlinked {
        fs::remove_file(PATH).map_err(|e| format!("unlink: {e}"))?;
    }
    match code {
        0 => Ok(()),
        NOT_SEEN => Err("not seen".into()),
        c => Err(format!("client exit {c}")),
    }
}

/// `/tmp/nt-privmap`: `SIZE` bytes of `f`, mapped shared and private.
fn setup(writable: bool) -> F<(File, Mapping, Mapping)> {
    let f = rw_create(PATH)?;
    pwrite(&f, 0, &[b'f'; SIZE])?;
    let shared = Mapping::new(&f, 0, SIZE).map_err(|e| format!("mmap(MAP_SHARED): errno {e}"))?;
    let view = Mapping::private(&f, 0, SIZE, writable).map_err(|e| format!("mmap(MAP_PRIVATE): errno {e}"))?;
    Ok((f, shared, view))
}

fn copy_on_write() -> F<()> {
    let (f, shared, view) = setup(true)?;
    // Changes before the first write show.
    store(&shared, 0, b"SHARED01")?;
    expect("rw view after a shared store", &bytes(&view, 0, 8)?, b"SHARED01")?;
    pwrite(&f, PAGE, b"pwritten")?;
    expect("rw view after pwrite", &bytes(&view, PAGE, 8)?, b"pwritten")?;
    // The first store copies the page: nobody else sees it.
    store(&view, 0, b"MINEMINE")?;
    expect("the shared mapping after the view's store", &bytes(&shared, 0, 8)?, b"SHARED01")?;
    expect("pread after the view's store", &pread(&f, 0, 8)?, b"SHARED01")?;
    // Later changes to that page no longer show in it; the others still do.
    store(&shared, 8, b"LATELATE")?;
    expect("the written page", &bytes(&view, 0, 16)?, b"MINEMINEffffffff")?;
    store(&shared, 2 * PAGE, b"thirdpg!")?;
    expect("a page not written", &bytes(&view, 2 * PAGE, 8)?, b"thirdpg!")?;
    // MADV_DONTNEED drops the copy: the file's page shows again.
    view.dont_need(0, PAGE).map_err(|e| format!("madvise(MADV_DONTNEED): errno {e}"))?;
    expect("after MADV_DONTNEED", &bytes(&view, 0, 16)?, b"SHARED01LATELATE")?;
    store(&view, 0, b"MINEMINE")?;
    // The volume holds the shared mapping's bytes, never the view's.
    f.sync_all().map_err(|e| format!("fsync: {e}"))?;
    drop((shared, view, f));
    let on_disk = fs::read(PATH).map_err(|e| format!("read back: {e}"))?;
    expect("the file on the volume", &on_disk[..16], b"SHARED01LATELATE")?;
    Ok(())
}

fn mprotect_to_writable() -> F<()> {
    let (_f, shared, mut view) = setup(false)?;
    expect("r-- view", &bytes(&view, PAGE, 8)?, b"ffffffff")?;
    view.protect(3).map_err(|e| format!("mprotect(PROT_READ|PROT_WRITE): errno {e}"))?;
    store(&shared, PAGE, b"before!!")?;
    expect("after mprotect, before a store", &bytes(&view, PAGE, 8)?, b"before!!")?;
    store(&view, PAGE, b"copied!!")?;
    expect("the shared mapping after the store", &bytes(&shared, PAGE, 8)?, b"before!!")?;
    store(&shared, 2 * PAGE, b"follows!")?;
    expect("a page not written", &bytes(&view, 2 * PAGE, 8)?, b"follows!")?;
    Ok(())
}

fn growth() -> F<()> {
    let f = rw_create(PATH)?;
    pwrite(&f, 0, b"one page")?;
    let view = Mapping::private(&f, 0, SIZE, false).map_err(|e| format!("mmap(MAP_PRIVATE): errno {e}"))?;
    expect("one page", &bytes(&view, 0, 8)?, b"one page")?;
    // (Past the end the view would fault with SIGBUS: not touched.)
    f.set_len(SIZE as u64).map_err(|e| format!("ftruncate: {e}"))?;
    expect("grown by ftruncate", &bytes(&view, PAGE, 8)?, &[0; 8])?;
    pwrite(&f, 2 * PAGE, b"page three")?;
    expect("written after growth", &bytes(&view, 2 * PAGE, 10)?, b"page three")?;
    Ok(())
}

fn forked() -> F<()> {
    let (_f, shared, view) = setup(true)?;
    store(&view, 0, b"parent's copy\0\0\0")?;
    let (mut a, mut c) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let (v, s) = (&view, &shared);
    let pid = spawn("fork", move || {
        expect("the parent's copy in the child", &bytes(v, 0, 13)?, b"parent's copy")?;
        signal(&mut c, b'r')?;
        await_byte(&mut c, b'g')?;
        expect("a shared page in the child", &bytes(v, PAGE, 8)?, b"for both")?;
        store(v, PAGE, b"child's!")?;
        expect("the shared mapping after the child's store", &bytes(s, PAGE, 8)?, b"for both")?;
        signal(&mut c, b'd')?;
        Ok(true)
    })?;
    let r = (|| {
        await_byte(&mut a, b'r')?;
        store(&shared, PAGE, b"for both")?;
        signal(&mut a, b'g')?;
        await_byte(&mut a, b'd')?;
        expect("the parent's view after the child's store", &bytes(&view, PAGE, 8)?, b"for both")?;
        expect("the parent's copy", &bytes(&view, 0, 13)?, b"parent's copy")
    })();
    drop(a);
    let code = reap(pid)?;
    r?;
    if code != 0 {
        return Err(format!("fork child exit {code}"));
    }
    Ok(())
}
