//! `RLIMIT_NOFILE` and a growable descriptor table (PUI-51): Linux's
//! default soft limit, a hard limit a program may raise its soft one to
//! (wineserver does at start), `EMFILE` / `EBADF` / `EINVAL` at the soft
//! limit, inheritance across `fork` and `execve`, `SCM_RIGHTS` past 1024
//! and into a full table, and `/proc/<pid>/fd` naming every kind of
//! descriptor for `readlink`, `stat` (the description) and `lstat` (the
//! link).

use super::*;

const NOFILE: u64 = 7;
const RLIM_INFINITY: u64 = u64::MAX;
const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;
const S_IFIFO: u32 = 0o010000;
const S_IFSOCK: u32 = 0o140000;
const S_IFCHR: u32 = 0o020000;
const S_IFREG: u32 = 0o100000;
const MSG_CTRUNC: u32 = 0x8;
const NR_OPEN: u64 = 1 << 20;
const SOCK_STREAM: u64 = 1;

impl World {
    fn getrlimit(&mut self, pid: Id) -> (u64, u64) {
        let b = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::GETRLIMIT, &[NOFILE, b]), 0);
        let v = self.peek(pid, b, 16);
        (g64(&v, 0), g64(&v, 8))
    }

    fn setrlimit(&mut self, pid: Id, soft: u64, hard: u64) -> i64 {
        let b = self.scratch(pid, 4096);
        self.poke(pid, b, &[soft.to_le_bytes(), hard.to_le_bytes()].concat());
        self.call(pid, nr::SETRLIMIT, &[NOFILE, b])
    }

    /// `prlimit64(who, RLIMIT_NOFILE, new, old)`: (result, old limits).
    fn prlimit(&mut self, pid: Id, who: u64, new: Option<(u64, u64)>) -> (i64, (u64, u64)) {
        let b = self.scratch(pid, 4096);
        let newp = match new {
            Some((s, h)) => {
                self.poke(pid, b, &[s.to_le_bytes(), h.to_le_bytes()].concat());
                b
            }
            None => 0,
        };
        let r = self.call(pid, nr::PRLIMIT64, &[who, NOFILE, newp, b + 64]);
        let v = self.peek(pid, b + 64, 16);
        (r, (g64(&v, 0), g64(&v, 8)))
    }

    /// `st_mode`'s type bits by `stat` (`follow`) or `lstat`.
    fn nofile_mode(&mut self, pid: Id, path: &str, follow: bool) -> Result<u32, i64> {
        let (p, st) = (self.cstr(pid, path), self.scratch(pid, 4096));
        match self.call(pid, if follow { nr::STAT } else { nr::LSTAT }, &[p, st]) {
            0 => Ok(g32(&self.peek(pid, st, 32), 24) & S_IFMT),
            e => Err(e),
        }
    }

    fn fstat_ino(&mut self, pid: Id, fd: u64) -> (u32, u64) {
        let st = self.scratch(pid, 4096);
        assert_eq!(self.call(pid, nr::FSTAT, &[fd, st]), 0);
        let b = self.peek(pid, st, 32);
        (g32(&b, 24) & S_IFMT, g64(&b, 8))
    }

    /// `dup` until `EMFILE`: how many it made.
    fn fill_table(&mut self, pid: Id, fd: u64) -> usize {
        let mut n = 0;
        loop {
            match self.call(pid, nr::DUP, &[fd]) {
                r if r >= 0 => n += 1,
                e => {
                    assert_eq!(e, -EMFILE);
                    return n;
                }
            }
        }
    }
}

#[test]
fn rlimit_nofile_reads_raises_lowers_and_refuses_as_linux() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.getrlimit(pid), (1024, 524_288), "Linux's soft limit, systemd's hard one");
    assert_eq!(w.setrlimit(pid, 2048, 1024), -EINVAL, "soft above hard");
    assert_eq!(w.setrlimit(pid, 1024, NR_OPEN + 1), -EPERM, "past fs.nr_open");
    assert_eq!(w.setrlimit(pid, RLIM_INFINITY, RLIM_INFINITY), -EPERM);
    assert_eq!(w.getrlimit(pid), (1024, 524_288), "a refusal changes nothing");
    let b = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::SETRLIMIT, &[NOFILE, 8]), -EFAULT);
    assert_eq!(w.call(pid, nr::GETRLIMIT, &[16, b]), -EINVAL, "no such resource");
    // wineserver's start: soft up to the hard limit.
    assert_eq!(w.setrlimit(pid, 524_288, 524_288), 0);
    assert_eq!(w.getrlimit(pid), (524_288, 524_288));
    assert_eq!(w.setrlimit(pid, 65_536, NR_OPEN), 0, "uid 0 raises the hard limit to nr_open");
    assert_eq!(w.prlimit(pid, 0, None), (0, (65_536, NR_OPEN)));
    // prlimit64 answers the old value and sets the new one at once.
    assert_eq!(w.prlimit(pid, pid as u64, Some((4096, 8192))), (0, (65_536, NR_OPEN)));
    assert_eq!(w.getrlimit(pid), (4096, 8192));
    assert_eq!(w.prlimit(pid, 9999, None).0, -ESRCH);
    assert_eq!(w.prlimit(pid, u64::MAX, None).0, -ESRCH, "a negative pid");
    // Other resources: checked, unchanged.
    w.poke(pid, b, &[2u64.to_le_bytes(), 1u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::SETRLIMIT, &[3, b]), -EINVAL);
    w.poke(pid, b, &[1u64.to_le_bytes(), 2u64.to_le_bytes()].concat());
    assert_eq!(w.call(pid, nr::SETRLIMIT, &[3, b]), 0);
    // /proc/<pid>/limits shows it in Linux's layout.
    let limits = String::from_utf8(w.slurp(pid, &format!("/proc/{pid}/limits"))).unwrap();
    let line = limits.lines().find(|l| l.starts_with("Max open files")).expect("open files line");
    assert_eq!(line.split_whitespace().collect::<Vec<_>>(), ["Max", "open", "files", "4096", "8192", "files"]);
    assert!(limits.starts_with("Limit                     Soft Limit           Hard Limit           Units"));
    // A fork inherits, execve keeps, and prlimit reaches another process.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.getrlimit(child), (4096, 8192));
    let path = w.cstr(child, "/bin/prog");
    assert_eq!(w.sys(child, nr::EXECVE, &[path, 0, 0]), Out::Val(0));
    assert_eq!(w.getrlimit(child), (4096, 8192), "execve keeps the limits");
    assert_eq!(w.prlimit(pid, child as u64, Some((100, 200))), (0, (4096, 8192)));
    assert_eq!(w.getrlimit(child), (100, 200));
    assert_eq!(w.getrlimit(pid), (4096, 8192), "the parent's are its own");
    w.exit(child, 0);
    w.call(pid, nr::WAIT4, &[u64::MAX, 0, 0, 0]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn a_raised_limit_reaches_65535_and_the_soft_limit_bounds_every_call() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    // The default: 1021 more after stdin, stdout and stderr, then EMFILE.
    let f = w.open(pid, "/etc/motd", 0) as u64;
    assert_eq!(f, 3);
    assert_eq!(w.fill_table(pid, f), 1020);
    assert_eq!(w.open(pid, "/etc/motd", 0), -EMFILE);
    let pfds = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[pfds, 0]), -EMFILE);
    assert_eq!(w.call(pid, nr::DUP3, &[f, 1024, 0]), -EBADF, "dup3 at the soft limit");
    assert_eq!(w.call(pid, nr::FCNTL, &[f, 0, 1024]), -EINVAL, "F_DUPFD at the soft limit");
    // Raise it: the issue's acceptance, open reaches 65535.
    assert_eq!(w.setrlimit(pid, 65_536, 524_288), 0);
    assert_eq!(w.fill_table(pid, f), 65_536 - 1024);
    assert_eq!(w.call(pid, nr::CLOSE, &[65_534]), 0);
    assert_eq!(w.open(pid, "/etc/motd", 0), 65_534, "the lowest free number");
    assert_eq!(w.call(pid, nr::CLOSE, &[65_535]), 0);
    assert_eq!(w.open(pid, "/etc/motd", 0), 65_535, "open reaches 65535");
    assert_eq!(w.open(pid, "/etc/motd", 0), -EMFILE);
    // close_range past 1024 empties the top; dup2 and F_DUPFD go there.
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[2000, u64::from(u32::MAX), 0]), 0);
    assert_eq!(w.l.procs[&pid].fds.len(), 2000);
    assert_eq!(w.call(pid, nr::DUP2, &[f, 40_000]), 40_000);
    assert_eq!(w.call(pid, nr::FCNTL, &[f, 1030, 30_000]), 30_000, "F_DUPFD_CLOEXEC");
    assert_eq!(w.call(pid, nr::FCNTL, &[30_000, 1]), 1);
    assert_eq!(w.call(pid, nr::DUP, &[f]), 2000);
    // Lowering the soft limit closes nothing: what is open stays usable.
    assert_eq!(w.setrlimit(pid, 1500, 524_288), 0);
    let buf = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PREAD64, &[40_000, buf, 4, 0]), 4, "a descriptor above the new limit");
    assert_eq!(w.open(pid, "/etc/motd", 0), -EMFILE);
    assert_eq!(w.call(pid, nr::DUP2, &[f, 1500]), -EBADF);
    assert_eq!(w.call(pid, nr::DUP2, &[f, 1499]), 1499, "below it, replacing what is there");
    assert_eq!(w.call(pid, nr::CLOSE_RANGE, &[1000, u64::from(u32::MAX), 0]), 0);
    assert_eq!(w.open(pid, "/etc/motd", 0), 1000);
    // poll is bounded by the soft limit, not by 1024.
    let fds = w.scratch(pid, 16 * 4096);
    assert_eq!(w.call(pid, nr::POLL, &[fds, 1501, 0]), -EINVAL);
    let entries: Vec<u8> = (0..1200i32).flat_map(|i| [i.to_le_bytes(), 1u32.to_le_bytes()].concat()).collect();
    w.poke(pid, fds, &entries);
    // Every entry reports (Linux counts POLLNVAL too): 1000 is open, 1100 not.
    assert_eq!(w.call(pid, nr::POLL, &[fds, 1200, 0]), 1200);
    let revents = |w: &mut World, i: u64| u16::from_le_bytes(w.peek(pid, fds + 8 * i + 6, 2).try_into().unwrap());
    assert_eq!(revents(&mut w, 1000) & 0x20, 0, "open");
    assert_eq!(revents(&mut w, 1100), 0x20, "POLLNVAL");
    w.exit(pid, 0);
    w.l.reap(pid);
    assert!(w.l.procs.is_empty());
    w.assert_no_leaks();
}

#[test]
fn scm_rights_lands_past_1024_and_a_full_table_drops_with_msg_ctrunc() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    let (a, b) = w.socketpair(pid, SOCK_STREAM);
    let child = w.call(pid, nr::FORK, &[]) as Id;
    assert_eq!(w.call(pid, nr::CLOSE, &[b]), 0);
    assert_eq!(w.call(child, nr::CLOSE, &[a]), 0);
    // The server (child) raises its limit and fills past 1024.
    assert_eq!(w.setrlimit(child, 2048, 524_288), 0);
    assert_eq!(w.call(child, nr::DUP2, &[b, 1500]), 1500);
    // 0, 1, 2, b and 1500 are taken.
    assert_eq!(w.fill_table(child, b), 2048 - 5);
    assert_eq!(w.call(child, nr::CLOSE_RANGE, &[1100, 1100, 0]), 0);
    let f = w.open(pid, "/etc/motd", 0) as u64;
    assert_eq!(w.send_fds(pid, a, &[f]), 1);
    assert_eq!(w.recv_fd(child, b), 1100, "a received descriptor past 1024");
    let buf = w.scratch(child, 4096);
    assert_eq!(w.call(child, nr::PREAD64, &[1100, buf, 4, 0]), 4);
    // Full: the descriptor is dropped and MSG_CTRUNC set, as on Linux.
    assert_eq!(w.send_fds(pid, a, &[f]), 1);
    let (msg, _) = w.msghdr(child, buf, 1, &[], 24);
    assert_eq!(w.call(child, nr::RECVMSG, &[b, msg, 0]), 1);
    assert_eq!(g32(&w.peek(child, msg + 48, 4), 0) & MSG_CTRUNC, MSG_CTRUNC);
    assert_eq!(g64(&w.peek(child, msg + 40, 8), 0), 0, "no control message");
    w.exit(child, 0);
    w.call(pid, nr::WAIT4, &[u64::MAX, 0, 0, 0]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}

#[test]
fn proc_fd_links_name_every_kind_and_stat_reaches_the_description() {
    let mut w = world();
    let pid = w.start("/bin/prog", &["prog"], rw());
    assert_eq!(w.setrlimit(pid, 4096, 524_288), 0);
    let dev = w.open(pid, "/dev/ntsync", O_RDWR | O_CLOEXEC) as u64;
    let sem = w.nt_create(pid, dev as i64, nt::CREATE_SEM, 0, 2) as u64;
    let event = w.nt_create(pid, dev as i64, nt::CREATE_EVENT, 1, 0) as u64;
    let p = w.scratch(pid, 4096);
    assert_eq!(w.call(pid, nr::PIPE2, &[p, 0]), 0);
    let pipe = u64::from(g32(&w.peek(pid, p, 4), 0));
    let (sock, _) = w.socketpair(pid, SOCK_STREAM);
    let name = w.cstr(pid, "section");
    let memfd = w.call(pid, nr::MEMFD_CREATE, &[name, 0]) as u64;
    let efd = w.call(pid, nr::EVENTFD2, &[0, 0]) as u64;
    let ep = w.call(pid, nr::EPOLL_CREATE1, &[0]) as u64;
    let file = w.open(pid, "/etc/motd", 0) as u64;
    let kinds = [
        (dev, "/dev/ntsync", Some(S_IFCHR)),
        (sem, "anon_inode:ntsync", None),
        (event, "anon_inode:ntsync", None),
        (pipe, "pipe:", Some(S_IFIFO)),
        (sock, "socket:[", Some(S_IFSOCK)),
        (memfd, "/memfd:section (deleted)", Some(S_IFREG)),
        (efd, "anon_inode:[eventfd]", None),
        (ep, "anon_inode:[eventpoll]", None),
        (file, "/etc/motd", Some(S_IFREG)),
    ];
    // Each kind below 1024 and again past it (a dup2'd copy).
    let me = pid.to_string();
    for (i, &(fd, link, ty)) in kinds.iter().enumerate() {
        let high = 3000 + i as u64;
        assert_eq!(w.call(pid, nr::DUP2, &[fd, high]), high as i64);
        for n in [fd, high] {
            for base in ["/proc/self", &format!("/proc/{me}")] {
                let path = format!("{base}/fd/{n}");
                let got = w.proc_readlink(pid, &path).unwrap_or_else(|e| panic!("readlink {path}: {e}"));
                assert!(got.starts_with(link), "{path}: {got}");
                assert_eq!(w.nofile_mode(pid, &path, false), Ok(S_IFLNK), "lstat {path}");
                let (fty, fino) = w.fstat_ino(pid, n);
                let st = w.nofile_mode(pid, &path, true).unwrap_or_else(|e| panic!("stat {path}: {e}"));
                assert_eq!(st, fty, "stat {path} is fstat of the description");
                if let Some(t) = ty {
                    assert_eq!(st, t, "{path}");
                }
                let (pp, sb) = (w.cstr(pid, &path), w.scratch(pid, 4096));
                assert_eq!(w.call(pid, nr::STAT, &[pp, sb]), 0);
                assert_eq!(g64(&w.peek(pid, sb, 16), 8), fino, "{path}: the description's inode");
            }
        }
    }
    // Another process sees the same, and a closed descriptor is gone.
    let child = w.call(pid, nr::FORK, &[]) as Id;
    let path = format!("/proc/{pid}/fd/3002");
    assert!(w.proc_readlink(child, &path).unwrap().starts_with("anon_inode:ntsync"));
    assert_eq!(w.call(pid, nr::CLOSE, &[3002]), 0);
    assert_eq!(w.proc_readlink(child, &path), Err(-ENOENT));
    assert_eq!(w.nofile_mode(child, &path, true), Err(-ENOENT));
    assert_eq!(w.nofile_mode(child, &path, false), Err(-ENOENT));
    let listed = w.proc_dir_kinds(child, &format!("/proc/{pid}/fd"));
    let numbers: Vec<&String> = listed.iter().map(|(n, _)| n).filter(|n| n.parse::<i32>().is_ok()).collect();
    assert!(numbers.iter().all(|n| *n != "3002"));
    assert_eq!(numbers.len(), w.l.procs[&pid].fds.len(), "one entry per descriptor");
    w.exit(child, 0);
    w.call(pid, nr::WAIT4, &[u64::MAX, 0, 0, 0]);
    w.exit(pid, 0);
    w.l.reap(pid);
    w.assert_no_leaks();
}
