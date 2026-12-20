//! `nt-test nofile` (PUI-51): `RLIMIT_NOFILE` and a descriptor table past
//! 1024, as wineserver with NT sync needs them, checked the same way on
//! Linux and on Aetherion:
//!
//! 1. `getrlimit` / `setrlimit` / `prlimit64`: soft above hard `EINVAL`,
//!    the soft limit raised to 4096 (and back), the hard limit lowered and
//!    raised again (uid 0 may), `prlimit64` answering the old value; a
//!    forked child and an `execve`d one (`/proc/self/exe nofile-child`)
//!    inherit the limits.
//! 2. With the soft limit at 4096, 2048 more descriptors open past 1024,
//!    `dup3` onto 3000 and `SCM_RIGHTS` land there too.
//! 3. `EMFILE` exactly at the soft limit: Linux's 1024 (lowered to it) and
//!    a custom 1500; `SCM_RIGHTS` into the full table is dropped with
//!    `MSG_CTRUNC`.
//! 4. Every `/proc/self/fd/N` resolves for `readlink` and for `stat` (the
//!    description itself: its inode and type are `fstat`'s), regular
//!    files, pipes, sockets, memfds and, where there is a `/dev/ntsync`,
//!    the device and its objects, below and past 1024.
//!
//! Everything opened is closed again: the table ends as it started.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;

use crate::sys;

type R = Result<(), String>;

const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const S_IFMT: u32 = 0o170000;

fn check(ok: bool, what: &str) -> R {
    if ok { Ok(()) } else { Err(what.into()) }
}

fn err<T>(what: &str) -> impl FnOnce(T) -> String + '_
where
    T: core::fmt::Debug,
{
    move |e| format!("{what}: {e:?}")
}

/// Numbers in `/proc/self/fd` (the directory's own descriptor left out).
fn open_fds() -> Result<Vec<i32>, String> {
    let dir = std::fs::read_dir("/proc/self/fd").map_err(err("read_dir /proc/self/fd"))?;
    let mut v: Vec<i32> =
        dir.filter_map(|e| e.ok()).filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok())).collect();
    v.sort_unstable();
    // read_dir holds one descriptor of its own while it lists: the one that
    // is no longer open afterwards.
    v.retain(|&fd| sys::fcntl_open(fd));
    Ok(v)
}

/// Clone `fd` until the table is full: the clones and the error that
/// stopped them.
fn fill(fd: &File) -> (Vec<File>, i32) {
    let mut v = Vec::new();
    loop {
        match fd.try_clone() {
            Ok(c) => v.push(c),
            Err(e) => return (v, e.raw_os_error().unwrap_or(0)),
        }
    }
}

pub fn run() -> Result<(), ()> {
    match all() {
        Ok(line) => {
            println!("nt-test: nofile: {line}");
            println!("nt-test: nofile OK");
            Ok(())
        }
        Err(e) => {
            println!("nt-test: nofile: FAIL {e}");
            Err(())
        }
    }
}

/// `nt-test nofile-child` (run through `execve`): print the limits.
pub fn child() -> Result<(), ()> {
    match sys::getrlimit_nofile() {
        Ok((soft, hard)) => {
            println!("{soft} {hard}");
            Ok(())
        }
        Err(e) => {
            println!("getrlimit {e}");
            Err(())
        }
    }
}

fn all() -> Result<String, String> {
    let before = open_fds()?;
    let start = sys::getrlimit_nofile().map_err(err("getrlimit"))?;
    let limits = limits(start)?;
    let high = past_1024()?;
    let emfile = emfile()?;
    let links = proc_links()?;
    sys::setrlimit_nofile(start.0, start.1).map_err(err("setrlimit back"))?;
    let after = open_fds()?;
    check(after == before, &format!("descriptors left: {before:?} -> {after:?}"))?;
    Ok(format!("{limits}; {high}; {emfile}; {links}; every descriptor closed again"))
}

/// Part 1: the calls, and inheritance.
fn limits(start: (u64, u64)) -> Result<String, String> {
    let (soft, hard) = start;
    check(soft <= hard && hard >= 4096, &format!("limits {soft} / {hard}"))?;
    check(sys::setrlimit_nofile(hard, soft.min(hard - 1)) == Err(EINVAL), "soft above hard is EINVAL")?;
    check(sys::getrlimit_nofile() == Ok(start), "a refused setrlimit changes nothing")?;
    sys::setrlimit_nofile(4096, hard).map_err(err("raise the soft limit"))?;
    check(sys::getrlimit_nofile() == Ok((4096, hard)), "the soft limit raised")?;
    // Lower the hard limit, then raise it again: only uid 0 may
    // (CAP_SYS_RESOURCE; every Aetherion process), so elsewhere only
    // prlimit64's read is checked.
    let me = std::process::id();
    let root = std::fs::read_to_string("/proc/self/status")
        .is_ok_and(|s| s.lines().any(|l| l.split_whitespace().eq(["Uid:", "0", "0", "0", "0"])));
    if root {
        let old = sys::prlimit_nofile(0, Some((4096, 8192))).map_err(err("prlimit64"))?;
        check(old == (4096, hard), "prlimit64 answers the old limits")?;
        check(sys::prlimit_nofile(0, None) == Ok((4096, 8192)), "prlimit64 set them")?;
        sys::prlimit_nofile(me, Some((4096, hard))).map_err(err("prlimit64 by pid, hard raised"))?;
    }
    check(sys::prlimit_nofile(me, None) == Ok((4096, hard)), "prlimit64 by pid")?;
    check(sys::getrlimit_nofile() == Ok((4096, hard)), "the hard limit raised again")?;
    // A forked child inherits them; an execve'd one keeps them.
    sys::setrlimit_nofile(3000, hard).map_err(err("setrlimit 3000"))?;
    let pid = sys::fork().map_err(err("fork"))?;
    if pid == 0 {
        sys::exit_now(if sys::getrlimit_nofile() == Ok((3000, hard)) { 0 } else { 1 });
    }
    check(sys::wait_pid(pid) == Ok(0), "a forked child inherits RLIMIT_NOFILE")?;
    let out = std::process::Command::new("/proc/self/exe")
        .arg("nofile-child")
        .output()
        .map_err(err("execve /proc/self/exe nofile-child"))?;
    let shown = String::from_utf8_lossy(&out.stdout);
    check(out.status.success() && shown.trim() == format!("3000 {hard}"), &format!("execve'd child: {shown}"))?;
    sys::setrlimit_nofile(4096, hard).map_err(err("setrlimit 4096"))?;
    let hard_moved = if root { ", the hard limit lowered and raised" } else { "" };
    Ok(format!("RLIMIT_NOFILE {soft} / {hard}, set to 4096{hard_moved} and inherited by fork and execve"))
}

/// Part 2: past 1024.
fn past_1024() -> Result<String, String> {
    let file = File::open("/proc/self/exe").map_err(err("open /proc/self/exe"))?;
    let mut opened = Vec::new();
    for i in 0..2048 {
        opened.push(File::open("/proc/self/exe").map_err(err(&format!("open #{i}")))?);
    }
    let top = opened.iter().map(|f| f.as_raw_fd()).max().unwrap_or(0);
    check(top >= 2048, &format!("2048 opens reach {top}"))?;
    let at = sys::dup_to(&file, 3000).map_err(err("dup3 onto 3000"))?;
    check(at.as_raw_fd() == 3000, "dup3 onto 3000")?;
    let mut magic = [0u8; 4];
    File::from(at).read_exact(&mut magic).map_err(err("read through 3000"))?;
    check(&magic == b"\x7fELF", "fd 3000 reads the file")?;
    // SCM_RIGHTS into a table whose lowest free number is past 1024.
    let (a, b) = UnixStream::pair().map_err(err("socketpair"))?;
    sys::send_fd(&a, &file).map_err(err("send_fd"))?;
    let got = sys::recv_fd(&b).map_err(err("recv_fd"))?;
    let n = got.as_raw_fd();
    check(n > 2048, &format!("received at {n}"))?;
    drop((got, a, b));
    drop(opened);
    Ok(format!("2048 opened up to {top}, dup3 onto 3000, SCM_RIGHTS received at {n}"))
}

/// Part 3: EMFILE at the soft limit, and a full table's SCM_RIGHTS.
fn emfile() -> Result<String, String> {
    let (_, hard) = sys::getrlimit_nofile().map_err(err("getrlimit"))?;
    let file = File::open("/proc/self/exe").map_err(err("open"))?;
    let (a, b) = UnixStream::pair().map_err(err("socketpair"))?;
    let mut seen = Vec::new();
    for soft in [1024u64, 1500] {
        sys::setrlimit_nofile(soft, hard).map_err(err("setrlimit"))?;
        let (clones, e) = fill(&file);
        let top = clones.iter().map(|f| f.as_raw_fd()).max().unwrap_or(0);
        check(e == EMFILE, &format!("soft {soft}: stopped by {e}, not EMFILE"))?;
        check(top as u64 == soft - 1, &format!("soft {soft}: the last descriptor is {top}"))?;
        check(File::open("/proc/self/exe").err().and_then(|e| e.raw_os_error()) == Some(EMFILE), "open: EMFILE")?;
        check(sys::dup_to(&file, soft as i32).err() == Some(9), "dup3 at the soft limit: EBADF")?;
        // A descriptor sent into the full table is dropped: MSG_CTRUNC.
        sys::send_fd(&a, &file).map_err(err("send_fd"))?;
        let (fd, truncated) = sys::recv_fd_or_truncated(&b).map_err(err("recvmsg"))?;
        check(fd.is_none() && truncated, "SCM_RIGHTS into a full table: dropped, MSG_CTRUNC")?;
        seen.push(top);
        drop(clones);
    }
    sys::setrlimit_nofile(4096, hard).map_err(err("setrlimit back"))?;
    Ok(format!("EMFILE at 1024 and 1500 (last {} and {}), MSG_CTRUNC into a full table", seen[0], seen[1]))
}

/// Part 4: every descriptor kind under /proc/self/fd, below and past 1024.
fn proc_links() -> Result<String, String> {
    let mut held: Vec<(OwnedFd, &'static str)> = Vec::new();
    held.push((File::open("/proc/self/exe").map_err(err("open"))?.into(), "/"));
    let (r, mut w) = std::io::pipe().map_err(err("pipe"))?;
    w.write_all(b"x").map_err(err("pipe write"))?;
    held.push((r.into(), "pipe:["));
    held.push((w.into(), "pipe:["));
    let (a, b) = UnixStream::pair().map_err(err("socketpair"))?;
    held.push((a.into(), "socket:["));
    held.push((b.into(), "socket:["));
    held.push((sys::memfd_create(c"nofile").map_err(err("memfd_create"))?, "/memfd:nofile"));
    let mut nt = 0;
    if let Ok(dev) = File::options().read(true).write(true).open("/dev/ntsync") {
        let dev: OwnedFd = dev.into();
        let sem = crate::create(&dev, crate::nt::CREATE_SEM, 0, 2).map_err(err("CREATE_SEM"))?;
        let event = crate::create(&dev, crate::nt::CREATE_EVENT, 1, 0).map_err(err("CREATE_EVENT"))?;
        held.push((dev, "/dev/ntsync"));
        held.push((sem, "anon_inode:"));
        held.push((event, "anon_inode:"));
        nt = 3;
    }
    let mut high = Vec::new();
    for (i, (fd, _)) in held.iter().enumerate() {
        high.push(sys::dup_to(fd, 3100 + i as i32).map_err(err("dup3 past 1024"))?);
    }
    let mut checked = 0;
    for (fd, prefix) in
        held.iter().map(|(f, p)| (f.as_fd(), *p)).chain(high.iter().zip(&held).map(|(h, (_, p))| (h.as_fd(), *p)))
    {
        let n = fd.as_raw_fd();
        let path = format!("/proc/self/fd/{n}");
        let link = std::fs::read_link(&path).map_err(err(&format!("readlink {path}")))?;
        let link = link.to_string_lossy();
        check(link.starts_with(prefix), &format!("{path} -> {link}"))?;
        let st = std::fs::metadata(&path).map_err(err(&format!("stat {path}")))?;
        let own = File::from(fd.try_clone_to_owned().map_err(err("dup"))?).metadata().map_err(err("fstat"))?;
        check(
            st.ino() == own.ino() && st.mode() & S_IFMT == own.mode() & S_IFMT,
            &format!("stat {path} is not its description ({:o} vs {:o})", st.mode(), own.mode()),
        )?;
        let l = std::fs::symlink_metadata(&path).map_err(err(&format!("lstat {path}")))?;
        check(l.file_type().is_symlink(), &format!("lstat {path} is a link"))?;
        checked += 1;
    }
    let what = if nt > 0 {
        "files, pipes, sockets, a memfd and /dev/ntsync with 2 objects"
    } else {
        "files, pipes, sockets and a memfd (no /dev/ntsync)"
    };
    Ok(format!("{checked} /proc/self/fd links resolve for readlink and stat ({what}, below and past 1024)"))
}
