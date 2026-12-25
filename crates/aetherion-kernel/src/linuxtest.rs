//! Self-test: the Linux personality runs an unmodified static musl binary
//! from AetherionFS (`cargo xtask disk`: `/sbin/init` -> `/bin/sh /etc/rc` ->
//! the suite and a shell pipeline), twice, and must give everything back.
//!
//! What the user side proves is printed by the programs themselves (the
//! suite's lines); this side checks how they ended, that bad executables
//! and missing authority are refused, and that the second run leaves the
//! machine exactly as the first did: same frames owned, same page tables,
//! same agents and capabilities, no personality residue.
//!
//! [`ramroot`] runs the same userland from a RAM root: the Linux image
//! loaded by Limine as a boot module, no NVMe at all.

use alloc::vec;
use alloc::vec::Vec;

use cherub_cap::Rights;
use ophanim_agent::{sched, with_registry};
use seraph_frame::mem;
use virtue_linux::{ExitStatus, errno};

use crate::storage::{self, STORAGE};
use crate::{kprintln, linux, platform};

const ENV: &[&str] = &["HOME=/", "PATH=/bin:/sbin", "TERM=linux"];

/// Resource counts that must not drift from one run to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    owned_frames: u64,
    page_tables: u64,
    heap_blocks: u64,
    agents: usize,
    personality_caps: usize,
    sched_threads: usize,
}

fn usage() -> Usage {
    // Bring AetherionFS's own memory to a canonical state first: the dedup
    // index rebuilt from live extents only, no cached tree nodes.
    with_fs(|fs| {
        fs.gc().expect("selftest: gc");
        fs.drop_caches();
    });
    // And the heap's: free pages it keeps mapped (small runs and slab pages
    // are retired only on trim) would leave page tables whose number
    // depends on where transient buffers (program streams, page fills) fell.
    if let Some(h) = cherub_mm::heap() {
        h.trim(0);
    }
    let c = mem::census();
    let h = cherub_mm::heap().map(|h| h.stats()).unwrap_or_default();
    let cfg_agent = linux::agent().expect("personality");
    let (agents, personality_caps) = with_registry(|r| {
        let a = r.agent(cfg_agent).expect("linux agent");
        (r.agents().count(), r.caps().len(a.caps()))
    });
    Usage {
        owned_frames: c.owned,
        page_tables: c.page_tables,
        heap_blocks: h.allocs - h.frees,
        agents,
        personality_caps,
        sched_threads: sched::live_threads(),
    }
}

/// What [`usage`] does not say about the frames and the heap, wherever the
/// heap's blocks lie: by its live page tables, the frame's own bitmap and
/// counters, and the heap's books.
#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
struct Held {
    /// Claimed 16-byte granules on the heap's mapped pages.
    granules: u64,
    /// Claimed granules the frame counts beyond those (none).
    unmapped_granules: i64,
    /// Mapped pages without a claimed granule (none after [`usage`]'s trim).
    idle_pages: u64,
    /// Pages the heap's books hold in use beyond those with a claimed
    /// granule: heap space lost for good (none).
    stranded_pages: i64,
    /// Pages the heap's books hold as backed beyond the mapped ones (none).
    unbacked_pages: i64,
    /// Kernel frames beyond the heap's mapped pages: thread stacks.
    other_kernel_frames: i64,
    /// Frames nobody can ever claim.
    reserved_frames: u64,
}

#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
impl Held {
    /// Whether everything that must be none is none.
    fn whole(&self) -> bool {
        (self.unmapped_granules, self.idle_pages, self.stranded_pages, self.unbacked_pages) == (0, 0, 0, 0)
    }
}

/// [`Held`], and how many last-level page tables the heap's mapped pages
/// need: one for each 2 MiB stretch that has one.
#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
fn held() -> (Held, u64) {
    let heap = cherub_mm::heap().expect("heap");
    let (arena, st, c) = (heap.arena(), heap.stats(), mem::census());
    // One second-level table covers the whole heap: only the number of
    // last-level ones depends on where its pages lie.
    assert!(arena.base().is_multiple_of(1 << 30) && arena.pages() <= 512 * 512, "selftest: a heap beyond 1 GiB");
    let (mut granules, mut mapped, mut busy, mut tables) = (0, 0, 0, 0);
    for first in (0..arena.pages()).step_by(512) {
        let before = mapped;
        for p in first..(first + 512).min(arena.pages()) {
            if seraph_frame::paging::translate(arena.base() + p * 4096).is_none() {
                continue;
            }
            let claimed = arena.page_bits(p).map_or(0, |bits| bits.iter().map(|w| u64::from(w.count_ones())).sum());
            granules += claimed;
            mapped += 1;
            busy += u64::from(claimed != 0);
        }
        tables += u64::from(mapped != before);
    }
    let held = Held {
        granules,
        unmapped_granules: (st.claimed_bytes / 16) as i64 - granules as i64,
        idle_pages: mapped - busy,
        stranded_pages: st.used_pages as i64 - busy as i64,
        unbacked_pages: st.provided_pages as i64 - mapped as i64,
        other_kernel_frames: c.kernel as i64 - mapped as i64,
        reserved_frames: c.reserved,
    };
    (held, tables)
}

/// A minimal ELF64 executable whose only segment is writable and
/// executable.
fn wx_elf() -> Vec<u8> {
    let mut f = vec![0u8; 0x1010];
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4..7].copy_from_slice(&[2, 1, 1]);
    f[16..18].copy_from_slice(&2u16.to_le_bytes());
    f[18..20].copy_from_slice(&62u16.to_le_bytes());
    f[20..24].copy_from_slice(&1u32.to_le_bytes());
    f[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    f[32..40].copy_from_slice(&64u64.to_le_bytes());
    f[52..54].copy_from_slice(&64u16.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = &mut f[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&7u32.to_le_bytes()); // R | W | X
    ph[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    ph[16..24].copy_from_slice(&0x40_1000u64.to_le_bytes());
    ph[32..40].copy_from_slice(&16u64.to_le_bytes());
    ph[40..48].copy_from_slice(&16u64.to_le_bytes());
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
    f
}

fn with_fs<R>(f: impl FnOnce(&mut cherub_fs::AetherionFs<crate::storage::RootDisk>) -> R) -> R {
    let mut st = STORAGE.lock();
    f(st.volume.as_mut().expect("selftest: volume").fs())
}

#[cfg_attr(not(feature = "selftest-linux"), allow(dead_code))]
fn refusals() {
    let rw = Rights::READ | Rights::WRITE;
    let spawn = |path: &str, rights| linux::spawn(path, &["x"], ENV, rights).expect_err("selftest: must be refused");
    let motd = spawn("/etc/motd", rw);
    with_fs(|fs| {
        fs.write_file("/tmp/wx", &wx_elf()).expect("write /tmp/wx");
        fs.commit().expect("commit");
    });
    let wx = spawn("/tmp/wx", rw);
    with_fs(|fs| {
        fs.unlink("/tmp/wx").expect("unlink /tmp/wx");
        fs.commit().expect("commit");
    });
    let none = spawn("/bin/none", rw);
    let norights = spawn("/bin/lxtest", Rights::NONE);
    assert_eq!((motd, wx, none, norights), (errno::ENOEXEC, errno::EACCES, errno::ENOENT, errno::EACCES));
    kprintln!(
        "selftest: linux refused: /etc/motd -> ENOEXEC ({}), W+X segment -> EACCES ({}), /bin/none -> ENOENT ({}), no volume rights -> EACCES ({})",
        -motd,
        -wx,
        -none,
        -norights
    );
}

/// Run `/sbin/init` to completion; wait until its threads are gone too.
fn run_init(run: u32) {
    let before = linux::snapshot().expect("personality");
    let sched0 = sched::stats();
    let start = platform::now_ns();
    let pid =
        linux::spawn("/sbin/init", &["init"], ENV, Rights::READ | Rights::WRITE).expect("selftest: spawn /sbin/init");
    let status = linux::wait(pid);
    // The process is a zombie before its last kernel thread has unwound.
    crate::selftest::wait_threads_gone();
    let ms = (platform::now_ns() - start) / 1_000_000;
    let after = linux::snapshot().expect("personality");
    let sched1 = sched::stats();
    let d = |f: fn(&virtue_linux::Stats) -> u64| f(&after.stats) - f(&before.stats);
    assert_eq!(status, Some(ExitStatus::Code(0)), "selftest: /sbin/init run {run} failed");
    kprintln!(
        "selftest: linux run {}: /sbin/init exit code 0 in {} ms; {} syscalls, {} processes, {} threads, {} execs, {} demand faults, {} blocking waits, {} kills",
        run,
        ms,
        d(|s| s.syscalls),
        d(|s| s.processes),
        d(|s| s.threads),
        d(|s| s.execs),
        d(|s| s.page_faults),
        d(|s| s.blocks),
        d(|s| s.kills),
    );
    // Small programs (`/sbin/init`, `/bin/sh`, ...) are read once: their
    // read-only pages come from the bytes execve measured, not fill jobs.
    let (prefilled, fills, errors) = (d(|s| s.prefilled_pages), d(|s| s.file_fills), d(|s| s.fill_errors));
    assert!(prefilled > 0, "selftest: linux run {run}: no program page prefilled at exec");
    assert_eq!(errors, 0, "selftest: linux run {run}: {errors} fills failed");
    kprintln!(
        "selftest: linux run {}: {} read-only program pages prefilled at exec, {} page fills, none failed",
        run,
        prefilled,
        fills
    );
    kprintln!(
        "selftest: linux scheduler: {} wake-ups, {} steals by idle CPUs",
        sched1.wakeups - sched0.wakeups,
        sched1.steals - sched0.steals
    );
    if !after.stats.unknown.is_empty() {
        kprintln!("selftest: linux unimplemented system calls seen: {:?}", after.stats.unknown);
    }
}

/// CPU-time accounting seen from Ring 3: `lxtest cputime` spins on an
/// otherwise quiet machine and checks its own times and `/proc/stat`.
#[cfg_attr(not(feature = "selftest-linux"), allow(dead_code))]
fn cputime() {
    let pid =
        linux::spawn("/bin/lxtest", &["lxtest", "cputime"], ENV, Rights::READ).expect("selftest: spawn lxtest cputime");
    assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest cputime failed");
    crate::selftest::wait_threads_gone();
    let snap = linux::snapshot().expect("personality");
    assert_eq!((snap.processes, snap.threads), (0, 0), "selftest: lxtest cputime left processes behind");
}

/// Ring-3 snapshots, capability scopes and the bus: `nt-test scope` three
/// times (it snapshots `/tmp/scope`, changes and deletes files inside and
/// outside it, rolls back and checks the scope's digest and the outside;
/// forks children under a read-only scope and a self-restriction; calls
/// kernel intents and serves a PUBLIC `app.*` intent to a child). Every
/// run must leave no Ring-3 snapshot and no bus state, and run 3 every count
/// as run 2 did. (The counts are kept in plain variables: a `Vec` of them
/// first allocated between two samples was itself the extra heap block.)
fn scope() {
    let user_snaps = || {
        with_fs(|fs| fs.snapshots().expect("selftest: snapshots").iter().filter(|s| s.name.starts_with("u-")).count())
    };
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let start = platform::now_ns();
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "scope"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test scope");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test scope run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.residue, snap.bus), (0, (0, 0, 0), (0, 0, 0)), "selftest: scope residue");
        assert_eq!(user_snaps(), 0, "selftest: a Ring-3 snapshot was left on the volume");
        kprintln!(
            "selftest: scope run {}: nt-test scope (directory snapshot + rollback, capability scopes, bus) exit 0 in {} ms; no snapshot, bus descriptor, served intent or call left",
            run,
            (platform::now_ns() - start) / 1_000_000
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    let (second, third) = (second.expect("run 2"), third.expect("run 3"));
    kprintln!(
        "selftest: scope counts: frames {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps {} -> {}, threads {} -> {}",
        second.owned_frames,
        third.owned_frames,
        second.page_tables,
        third.page_tables,
        second.heap_blocks,
        third.heap_blocks,
        second.agents,
        third.agents,
        second.personality_caps,
        third.personality_caps,
        second.sched_threads,
        third.sched_threads,
    );
    assert_eq!(second, third, "selftest: scope resources leaked between runs");
    kprintln!("selftest: scope third run left every count as the second: zero leaks");
}

/// Synchronous fault signals: `nt-test faults` three times (a PROT_NONE
/// read, an unmapped address, a read-only store, `ud2` and `int3`, each
/// caught by its handler, which moves RIP past it; then a child whose
/// handler faults again, killed by SIGSEGV; the reserved top user page
/// refused to `mmap`, and a child whose handler `rt_sigreturn`s to `2^47`,
/// never entered and killed by SIGSEGV). Run 3 must leave every count as
/// run 2 did.
fn faults() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let before = linux::snapshot().expect("personality").stats;
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "faults"], ENV, Rights::READ)
            .expect("selftest: spawn nt-test faults");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test faults run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: faults residue");
        let delivered = snap.stats.fault_signals - before.fault_signals;
        // 5 probes + 3 repeats in the parent, 1 in each child before it dies.
        assert_eq!(delivered, 10, "selftest: fault signals delivered in run {run}");
        // The nested fault and the return to 2^47.
        let kills = snap.stats.kills - before.kills;
        assert_eq!(kills, 2, "selftest: faults run {run}: {kills} kills");
        kprintln!(
            "selftest: faults run {run}: nt-test faults exit 0, {delivered} fault signals delivered to handlers, {kills} children killed by SIGSEGV"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: faults resources leaked between runs");
    kprintln!("selftest: faults third run left every count as the second: zero leaks");
}

/// The v4.2.0 system calls from Ring 3: `nt-test abi` three times
/// (`madvise`/`msync`/`mincore` over holes and the null page,
/// `mmap_min_addr`, `preadv2`/`pwritev2`, `utimensat` mtimes, `membarrier`
/// barriers on every CPU, `close_range`, `epoll_pwait2`,
/// `sendmmsg`/`recvmmsg`, MDWE), told the memory map's usable RAM, which
/// `/proc/meminfo`'s `MemTotal` must equal. Run 3 must leave every count as
/// run 2 did.
fn abi() {
    let usable = seraph_frame::boot::info().map_or(0, |b| cherub_mm::MemoryStats::from_map(b.memory_map()).ram_total());
    let kib = alloc::format!("{}", usable / 1024);
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let barriers = seraph_frame::smp::barriers_issued();
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "abi", &kib], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test abi");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test abi run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: abi residue");
        assert_eq!(snap.epolls, 0, "selftest: abi left an epoll watch");
        let barriers = seraph_frame::smp::barriers_issued() - barriers;
        assert!(barriers >= 65, "selftest: abi run {run}: {barriers} membarrier barriers across CPUs");
        kprintln!(
            "selftest: abi run {run}: nt-test abi exit 0, MemTotal {kib} kB = usable RAM, {barriers} membarrier barriers acknowledged by every CPU"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: abi resources leaked between runs");
    kprintln!("selftest: abi third run left every count as the second: zero leaks");
}

/// `AF_INET` loopback from Ring 3 three times (`nt-test inet`): a TCP echo
/// with a child process on an ephemeral port woken through epoll, a
/// non-blocking connect, UDP with `sendmmsg`/`recvmmsg`, `localhost` from
/// `/etc/hosts`, and `ENETUNREACH` with no network provider. No socket,
/// name or port may be left; run 3 must leave every count as run 2 did.
fn inet() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "inet"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test inet");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test inet run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: inet residue");
        assert_eq!((snap.sockets, snap.epolls), ((0, 0), 0), "selftest: inet left a socket, port or epoll watch");
        kprintln!("selftest: inet run {run}: nt-test inet exit 0, no socket, port or epoll watch left");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: inet resources leaked between runs");
    kprintln!("selftest: inet third run left every count as the second: zero leaks");
}

/// Landlock ABI 3 and directory-scoped volume capabilities from Ring 3:
/// `nt-test landlock` three times (a forked child restricts itself to two
/// directories and `/bin`, is refused outside, `EXDEV` across scopes, runs
/// a restricted program, stacks a second layer and `RESTRICT_DIRS`). Run 3
/// must leave every count as run 2 did.
fn landlock() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "landlock"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test landlock");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test landlock run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: landlock residue");
        kprintln!("selftest: landlock run {run}: nt-test landlock exit 0");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: landlock resources leaked between runs");
    kprintln!("selftest: landlock third run left every count as the second: zero leaks");
}

/// AetherionFS symbolic and hard links from Ring 3: `nt-test links` three
/// times (a versioned install run and moved through its link, physical
/// `..`, `ELOOP`, musl's `libc.musl-x86_64.so.1` alias running
/// `/bin/musl-dyn`; `link` / `linkat` names counted by `st_nlink`, a
/// program run through its second name).
/// Run 3 must leave every count as run 2 did.
fn links() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "links"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test links");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test links run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: links residue");
        kprintln!("selftest: links run {run}: nt-test links exit 0");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: links resources leaked between runs");
    kprintln!("selftest: links third run left every count as the second: zero leaks");
}

/// POSIX record locks (issue #38): `nt-test locks` three times (SQLite's
/// WAL-index probe answered `F_UNLCK`, a child refused and then woken by
/// the parent's close, OFD locks). No lock or waiter may remain; run 3 must
/// leave every count as run 2 did.
fn locks() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "locks"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test locks");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test locks run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: locks residue");
        assert_eq!(snap.locks, (0, 0), "selftest: a record lock or F_SETLKW waiter was left");
        kprintln!("selftest: locks run {run}: nt-test locks exit 0, no record lock or waiter left");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: locks resources leaked between runs");
    kprintln!("selftest: locks third run left every count as the second: zero leaks");
}

/// Asynchronous signals (issue #31), three times: `nt-test signals`
/// (pty SIGWINCH + ^C, kill to itself, SIGCHLD, EINTR and SA_RESTART on a
/// pipe read, rt_sigsuspend, rt_sigpending + rt_sigtimedwait, tgkill to a
/// thread). Every handler runs through the kernel's delivery on return to
/// Ring 3, the ones from other CPUs after a wake IPI. Run 3 must leave every
/// count as run 2 did.
fn signals() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let before = linux::snapshot().expect("personality").stats;
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "signals"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test signals");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test signals run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: signals residue");
        assert_eq!(snap.ptys, 0, "selftest: signals left a pty pair");
        let s = &snap.stats;
        let delivered = s.signals_delivered - before.signals_delivered;
        let (eintr, restarted) = (s.interrupted - before.interrupted, s.restarted - before.restarted);
        assert!(delivered >= 8, "selftest: signals: only {delivered} handlers entered");
        assert!(eintr >= 2 && restarted >= 1, "selftest: signals: {eintr} EINTR, {restarted} restarts");
        kprintln!(
            "selftest: signals run {run}: nt-test signals exit 0, {delivered} handlers, {eintr} EINTR, {restarted} restarted"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: signals resources leaked between runs");
    kprintln!("selftest: signals third run left every count as the second: zero leaks");
}

/// `mremap` from Ring 3: `nt-test mremap` three times (in place, `ENOMEM`
/// without `MREMAP_MAYMOVE`, moves that carry the pages, `MREMAP_FIXED`
/// onto a mapping, refusals, musl's `realloc` of a growing `Vec`). Each run
/// moves at least two mappings; run 3 must leave every count as run 2 did.
fn mremap() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let before = linux::snapshot().expect("personality").stats.mremap_moves;
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "mremap"], ENV, Rights::READ)
            .expect("selftest: spawn nt-test mremap");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test mremap run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: mremap residue");
        let moves = snap.stats.mremap_moves - before;
        assert!(moves >= 2, "selftest: mremap run {run}: only {moves} mappings moved");
        kprintln!("selftest: mremap run {run}: nt-test mremap exit 0, {moves} mappings moved with their pages");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: mremap resources leaked between runs");
    kprintln!("selftest: mremap third run left every count as the second: zero leaks");
}

/// Shared futexes from Ring 3: `nt-test shfutex` three times. A forked
/// child sleeps on a word of `MAP_SHARED | MAP_ANONYMOUS` memory that never
/// changes and only the parent's wake ends it, then the other way round; a
/// memfd the child maps again at another address is woken through the
/// parent's view; private waits in shared memory are reached by no wake
/// from the other process. Each run queues at least three shared waits and
/// leaves no queue; run 3 must leave every count as run 2 did.
fn shared_futexes() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let before = linux::snapshot().expect("personality").stats.shared_futex_waits;
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "shfutex"], ENV, Rights::READ)
            .expect("selftest: spawn nt-test shfutex");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test shfutex run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: shfutex residue");
        assert_eq!((snap.futexes, snap.shm), (0, (0, 0)), "selftest: shfutex left a futex queue or shared memory");
        let waits = snap.stats.shared_futex_waits - before;
        assert!(waits >= 3, "selftest: shfutex run {run}: only {waits} shared futex waits");
        kprintln!(
            "selftest: shfutex run {run}: nt-test shfutex exit 0, {waits} waits on shared memory woken across processes"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: shfutex resources leaked between runs");
    kprintln!("selftest: shfutex third run left every count as the second: zero leaks");
}

/// Open, unlinked files from Ring 3 (PUI-48): `nt-test unlinked` three
/// times. wineserver's pattern: a file opened, unlinked, sized and mapped
/// `MAP_SHARED` (also `MAP_FIXED` at `0x7ffe0000` over nothing, anonymous
/// rw- and `PROT_NONE`), a file created at its old path kept apart, and the
/// descriptor passed over `SCM_RIGHTS` to a forked client that maps the
/// same pages. Each run leaves no orphan on the volume, no shared memory or
/// socket; run 3 must leave every count as run 2 did.
fn unlinked_files() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "unlinked"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test unlinked");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test unlinked run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: unlinked residue");
        assert_eq!((snap.shm, snap.sockets, snap.backings), ((0, 0), (0, 0), 0), "selftest: unlinked left memory");
        let orphans = crate::storage::orphans();
        assert_eq!(orphans, 0, "selftest: unlinked run {run}: {orphans} unlinked files still on the volume");
        kprintln!(
            "selftest: unlinked run {run}: nt-test unlinked exit 0, both unlinked files released (0 orphans on the volume)"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: unlinked resources leaked between runs");
    kprintln!("selftest: unlinked third run left every count as the second: zero leaks");
}

/// `waitid` from Ring 3 (issue PUI-40): `nt-test wait` three times (a
/// spawned command collected with `P_PID` after a `WNOWAIT` look, `WNOHANG`,
/// a blocking wait, `CLD_KILLED`, `P_PGID` 0 and `P_ALL` over forked
/// children, the refusals). No process may be left; run 3 must leave every
/// count as run 2 did.
fn waitid() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "wait"], ENV, Rights::READ)
            .expect("selftest: spawn nt-test wait");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test wait run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: wait residue");
        kprintln!("selftest: wait run {run}: nt-test wait exit 0, every child reaped by waitid");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: wait resources leaked between runs");
    kprintln!("selftest: wait third run left every count as the second: zero leaks");
}

/// A real musl dynamic program: `/bin/musl-dyn` (a std program linked
/// against musl's `libc.so`) three times. The kernel maps it and its
/// `PT_INTERP`, the real ld-musl (`/lib/ld-musl-x86_64.so.1`), which
/// relocates both; the program checks where it was loaded, TLS in nine
/// threads, a caught panic (libunwind through ld-musl's `dl_iterate_phdr`),
/// files, a dynamic child, and ld-musl run as the program, mapping
/// `/bin/musl-dyn` itself the way it maps every shared library. Run 3 must
/// leave every count as run 2 did.
fn musl_dynamic() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/musl-dyn", &["musl-dyn"], ENV, Rights::READ | Rights::WRITE).expect(
            "selftest: spawn /bin/musl-dyn (xtask ships it only with musl's libc.so on the host: musl-dev or MUSL_LIB)",
        );
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: musl-dyn run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: musl-dyn residue");
        assert_eq!(snap.backings, 0, "selftest: musl-dyn left a file backing open");
        kprintln!("selftest: musl-dyn run {run}: /bin/musl-dyn through /lib/ld-musl-x86_64.so.1 exit 0");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: musl-dyn resources leaked between runs");
    kprintln!("selftest: musl-dyn third run left every count as the second: zero leaks");
}

/// Demand-paged programs (#21): `/bin/ntbig big` three times. A 128 MiB
/// static program (twice the old load limit) is measured whole at execve,
/// then filled page by page: Ring-3 loads at its end, a `write(2)` from
/// pages it never touched, a resident set far below its size, a forked
/// child that fills its own pages, `ETXTBSY` on its own binary and an exec
/// of itself. Every run reads only a small part of the program, no fill
/// fails, nothing is left (no backing, file, address space), and run 3
/// leaves every count as run 2 did.
fn big() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let start = platform::now_ns();
        let before = linux::snapshot().expect("personality").stats;
        let pid = linux::spawn("/bin/ntbig", &["ntbig", "big"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn ntbig big");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: ntbig big run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: ntbig residue");
        assert_eq!(snap.backings, 0, "selftest: ntbig left a file backing open");
        let fills = snap.stats.file_fills - before.file_fills;
        let errors = snap.stats.fill_errors - before.fill_errors;
        assert_eq!(errors, 0, "selftest: ntbig fills failed in run {run}");
        let prefilled = snap.stats.prefilled_pages - before.prefilled_pages;
        assert_eq!(prefilled, 0, "selftest: ntbig run {run}: a 128 MiB program was prefilled");
        // Two images of 2048 windows each: a run reads a small part.
        assert!(fills > 0 && fills < 512, "selftest: ntbig run {run}: {fills} fills");
        // Fills run mostly one after another: most take a pooled buffer set
        // instead of allocating two 64 KiB runs (freed with a shootdown).
        let reused = snap.stats.fill_buffers_reused - before.fill_buffers_reused;
        assert!(reused * 2 >= fills, "selftest: ntbig run {run}: {reused} of {fills} fills reused a buffer set");
        kprintln!(
            "selftest: big run {}: ntbig big (128 MiB program) exit 0 in {} ms; {} page fills of 64 KiB, none failed, nothing prefilled, no backing left; {} on pooled fill buffers",
            run,
            (platform::now_ns() - start) / 1_000_000,
            fills,
            reused
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    let (second, third) = (second.expect("run 2"), third.expect("run 3"));
    kprintln!(
        "selftest: big counts: frames {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps {} -> {}, threads {} -> {}",
        second.owned_frames,
        third.owned_frames,
        second.page_tables,
        third.page_tables,
        second.heap_blocks,
        third.heap_blocks,
        second.agents,
        third.agents,
        second.personality_caps,
        third.personality_caps,
        second.sched_threads,
        third.sched_threads,
    );
    assert_eq!(second, third, "selftest: big resources leaked between runs");
    kprintln!("selftest: big third run left every count as the second: zero leaks");
}

/// Boot-time self-test entry.
#[cfg_attr(not(feature = "selftest-linux"), allow(dead_code))]
pub fn run() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is an AetherionFS volume attached?)");
    refusals();
    run_init(1);
    let first = usage();
    run_init(2);
    let second = usage();
    let snap = linux::snapshot().expect("personality");
    assert_eq!(
        (snap.processes, snap.threads, snap.residue, snap.epolls),
        (0, 0, (0, 0, 0), 0),
        "selftest: personality residue"
    );
    kprintln!(
        "selftest: linux teardown: 0 processes, 0 threads, 0 open files, 0 pipes, 0 address spaces, 0 epoll watches; frames owned {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, personality caps {} -> {}, kernel threads {} -> {}",
        first.owned_frames,
        second.owned_frames,
        first.page_tables,
        second.page_tables,
        first.heap_blocks,
        second.heap_blocks,
        first.agents,
        second.agents,
        first.personality_caps,
        second.personality_caps,
        first.sched_threads,
        second.sched_threads,
    );
    assert_eq!(first, second, "selftest: resources leaked between runs");
    kprintln!("selftest: linux second run left every count unchanged: zero leaks");
    cputime();
    scope();
    faults();
    abi();
    inet();
    links();
    landlock();
    locks();
    signals();
    mremap();
    shared_futexes();
    unlinked_files();
    waitid();
    musl_dynamic();
    big();
    kprintln!("selftest: linux OK");
}

/// Run `nt-test ARGS` three times (rights `rights`): each must exit 0 and
/// leave no process, thread or personality residue; run 3 must leave
/// every count as run 2 did.
#[cfg_attr(not(feature = "selftest-compat"), allow(dead_code))]
fn three_runs(what: &str, args: &[&str], rights: Rights) {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", args, ENV, rights).expect("selftest: spawn nt-test");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test {what} run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!(
            (snap.processes, snap.threads, snap.residue, snap.epolls),
            (0, 0, (0, 0, 0), 0),
            "selftest: {what} residue"
        );
        kprintln!("selftest: {what} run {run}: nt-test {what} exit 0");
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: {what} resources leaked between runs");
    kprintln!("selftest: {what} third run left every count as the second: zero leaks");
}

/// Private file mappings from Ring 3 (PUI-50): `nt-test privmap` three
/// times. `privprobe`'s six cases (a named or unlinked file, a `PROT_READ`
/// or `PROT_READ | PROT_WRITE` `MAP_PRIVATE` view in a forked or
/// `SCM_RIGHTS`-fed client, changed through `MAP_SHARED` or by `pwrite`),
/// copy on write, `mprotect` to writable, growth and `fork`. Each run makes
/// at least 9 private views over a shared object and leaves no shared
/// memory, socket, backing or orphan behind; run 3 must leave every count
/// as run 2 did.
#[cfg_attr(not(feature = "selftest-compat"), allow(dead_code))]
fn private_mappings() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let before = linux::snapshot().expect("personality").stats.cow_maps;
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "privmap"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test privmap");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test privmap run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: privmap residue");
        assert_eq!((snap.shm, snap.sockets, snap.backings), ((0, 0), (0, 0), 0), "selftest: privmap left memory");
        let orphans = crate::storage::orphans();
        assert_eq!(orphans, 0, "selftest: privmap run {run}: {orphans} unlinked files still on the volume");
        let views = snap.stats.cow_maps - before;
        assert!(views >= 9, "selftest: privmap run {run}: {views} private views over shared pages");
        kprintln!(
            "selftest: privmap run {run}: nt-test privmap exit 0, {views} private views over shared pages, no shared memory or unlinked file left"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: privmap resources leaked between runs");
    kprintln!("selftest: privmap third run left every count as the second: zero leaks");
}

/// `nt-test nofile` 3 times (PUI-51): `RLIMIT_NOFILE` raised past 1024,
/// thousands of descriptors and `EMFILE` at the soft limit, every
/// `/proc/self/fd` link (NT sync objects included) resolving; nothing left.
fn descriptor_limits() {
    let mut second = None;
    let mut third = None;
    for run in 1..=3u32 {
        let pid = linux::spawn("/bin/nt-test", &["nt-test", "nofile"], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn nt-test nofile");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test nofile run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: nofile residue");
        assert_eq!((snap.shm, snap.sockets, snap.ntsync), ((0, 0), (0, 0), (0, 0)), "selftest: nofile left objects");
        let peak = snap.stats.fds_peak;
        assert!(peak > 2048, "selftest: nofile run {run}: at most {peak} descriptors in one process");
        kprintln!(
            "selftest: nofile run {run}: nt-test nofile exit 0, up to {peak} descriptors in one process, no description, socket or NT sync object left"
        );
        match run {
            2 => second = Some(usage()),
            3 => third = Some(usage()),
            _ => {}
        }
    }
    assert_eq!(second, third, "selftest: nofile resources leaked between runs");
    kprintln!("selftest: nofile third run left every count as the second: zero leaks");
}

/// The `compat` self-test (PUI-41..43): what Wine's pure WoW64 needs.
#[cfg_attr(not(feature = "selftest-compat"), allow(dead_code))]
pub fn compat() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is an AetherionFS volume attached?)");
    three_runs("wow64", &["nt-test", "wow64"], Rights::READ);
    // PUI-42: the W^X opt-in (a writer holds kind 15). Ring-0 W^X is
    // untouched: the kernel half still has no W+X and no USER leaf.
    three_runs("wx", &["nt-test", "wx"], Rights::READ | Rights::WRITE);
    let wx = seraph_frame::paging::audit_kernel_wx().expect("selftest: kernel W^X audit");
    assert_eq!((wx.writable_executable, wx.user), (0, 0), "selftest: kernel W^X violated");
    let enabled = linux::snapshot().expect("personality").stats.wx_enabled;
    assert!(enabled >= 6, "selftest: wx opt-ins {enabled}");
    kprintln!("selftest: wx kernel half {} leaves, 0 W+X, 0 USER after {enabled} Ring-3 opt-ins", wx.leaves);
    // PUI-43: past the old 2 GiB per-process limit, and an OOM kill at the
    // kernel's frame reserve that leaves the kernel (and every count) intact.
    three_runs("bigmem", &["nt-test", "bigmem"], Rights::READ);
    let (_, refused0) = linux::user_reserve_stats();
    let mut first = None;
    for run in 1..=2u32 {
        let args = ["nt-test", "bigmem", "oom"];
        let pid = linux::spawn("/bin/nt-test", &args, ENV, Rights::READ).expect("selftest: spawn");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: nt-test bigmem oom run {run} failed");
        crate::selftest::wait_threads_gone();
        let snap = linux::snapshot().expect("personality");
        assert_eq!((snap.processes, snap.threads, snap.residue), (0, 0, (0, 0, 0)), "selftest: bigmem oom residue");
        match first {
            None => first = Some(usage()),
            Some(u) => assert_eq!(usage(), u, "selftest: an OOM kill leaked"),
        }
    }
    kprintln!("selftest: bigmem oom: the second OOM kill left every count as the first: zero leaks");
    let (reserve, refused) = linux::user_reserve_stats();
    let kills = linux::snapshot().expect("personality").stats.oom_kills;
    assert!(refused > refused0 && kills >= 2, "selftest: bigmem: {refused} refusals, {kills} OOM kills");
    let free = cherub_mm::frames().map_or(0, |a| a.bitmap().free_frames());
    assert!(free > reserve, "selftest: bigmem: {free} frames free, reserve {reserve}");
    kprintln!(
        "selftest: bigmem frame reserve {} MiB held: {} user pages refused, {kills} OOM kills, {} MiB free after",
        (reserve * 4096) >> 20,
        refused - refused0,
        (free * 4096) >> 20
    );
    // PUI-47: statfs reports the volume's blocks (Wine prefixes are placed
    // by free space).
    three_runs("statfs", &["nt-test", "statfs"], Rights::READ | Rights::WRITE);
    // PUI-49: /proc/self, exe and cwd are links; realpath(/proc/self/exe)
    // is the program, also for a bare-name PATH launch (Wine's).
    three_runs("procself", &["nt-test", "procself"], Rights::READ);
    // User ASLR: every execve of a PIE gets another layout (PIE, mmap,
    // stack, brk); ADDR_NO_RANDOMIZE gives one; nothing left behind.
    three_runs("aslr", &["nt-test", "aslr"], Rights::READ);
    // PUI-50: private file mappings follow the file until they write a page
    // (Wine's __wine_session view).
    private_mappings();
    descriptor_limits();
    kprintln!("selftest: compat OK");
}

/// The `cutmap` self-test: a program cuts a file it has mapped and touches
/// the page (`nt-test cutmap`), three times.
#[cfg_attr(not(feature = "selftest-cutmap"), allow(dead_code))]
pub fn cutmap() {
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is an AetherionFS volume attached?)");
    three_runs("cutmap", &["nt-test", "cutmap"], Rights::READ | Rights::WRITE);
    kprintln!("selftest: cutmap OK");
}

/// How `nt-test vanish ARG` ended, once its threads are gone too (and with
/// them everything their end left to be written).
#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
fn vanish_step(arg: &str) -> Option<ExitStatus> {
    let pid = linux::spawn("/bin/nt-test", &["nt-test", "vanish", arg], ENV, Rights::READ | Rights::WRITE)
        .expect("selftest: spawn nt-test vanish");
    let status = linux::wait(pid);
    crate::selftest::wait_threads_gone();
    status
}

/// Flip one byte of the first block of `path` on the disk: the block, its
/// bytes before, and the whole file before.
#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
fn damage(path: &str) -> (u64, Vec<u8>, Vec<u8>) {
    use cherub_fs::BlockDevice;
    with_fs(|fs| {
        let whole = fs.read_file(path).expect("selftest: read the prepared file");
        let obj = fs.lookup(path).expect("selftest: the prepared file");
        let (block, _) = fs.locate(obj, 0).expect("selftest: locate").expect("selftest: an extent");
        let mut b = vec![0u8; cherub_fs::BLOCK_SIZE];
        fs.device_mut().read_blocks(block, &mut b).expect("selftest: raw read");
        let saved = b.clone();
        b[11] ^= 0x80;
        fs.device_mut().write_blocks(block, &b).expect("selftest: raw write");
        fs.device_mut().flush().expect("selftest: flush");
        fs.drop_caches();
        assert_eq!(fs.read_file(path), Err(cherub_fs::FsError::Corrupt { block }), "selftest: a damaged block read");
        (block, saved, whole)
    })
}

/// Put the byte back; the whole file has to read as before.
#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
fn repair(path: &str, (block, saved, whole): (u64, Vec<u8>, Vec<u8>)) {
    use cherub_fs::BlockDevice;
    with_fs(|fs| {
        fs.device_mut().write_blocks(block, &saved).expect("selftest: raw write back");
        fs.device_mut().flush().expect("selftest: flush");
        fs.drop_caches();
        assert!(fs.read_file(path) == Ok(whole), "selftest: the prepared file did not read back once repaired");
    });
}

/// The `vanish` self-test: a file whose creation a failed change of the
/// volume undid stays gone. Whoever still has it open or mapped reaches no
/// file made afterwards, inside or outside its directory scope (`nt-test
/// vanish`: three processes, five variants, three runs each). Every variant
/// runs even when an earlier one showed that a file was taken over; the
/// verdict comes last.
#[cfg_attr(not(feature = "selftest-vanish"), allow(dead_code))]
pub fn vanish() {
    const PREPARED: &str = "/tmp/vanish/box/prepared";
    const OK: Option<ExitStatus> = Some(ExitStatus::Code(0));
    /// What `nt-test vanish` answers when A reached B's file.
    const TAKEN_OVER: Option<ExitStatus> = Some(ExitStatus::Code(3));
    assert!(linux::agent().is_some(), "selftest: no Linux personality (is an AetherionFS volume attached?)");
    let (mut taken, mut leaked) = (0u32, 0u32);
    for variant in ["control", "dirs", "landlock", "damaged", "cache"] {
        // A count after every run, each from a settled volume and heap, and
        // all three must be equal to the last unit. How many 2 MiB stretches
        // the heap's pages lie in differs now and then with nothing lost
        // (seen: the same blocks in one stretch, then in two), and each
        // needs one last-level page table. So those tables are counted by
        // walking the heap's mapping and taken off the page tables; what is
        // left must be equal. A lost table is still a page table and backs
        // no stretch: it stays in the difference.
        let mut counts = [const { None }; 3];
        let mut heap_tables = [0; 3];
        let settled = || {
            usage();
            let mut u = usage();
            let (h, tables) = held();
            u.page_tables -= tables;
            ((u, h), tables)
        };
        for run in 1..=3u32 {
            assert_eq!(vanish_step("clean"), OK, "selftest: vanish {variant} run {run}: not emptied before");
            let damaged = (variant == "damaged").then(|| {
                assert_eq!(vanish_step("prepare"), OK, "selftest: vanish {variant} run {run}: not prepared");
                damage(PREPARED)
            });
            let status = vanish_step(variant);
            if let Some(d) = damaged {
                repair(PREPARED, d);
            }
            assert!(
                status == OK || status == TAKEN_OVER,
                "selftest: vanish {variant} run {run}: {status:?}: neither right nor taken over"
            );
            if variant == "cache" {
                // B's file once A's end is written back: the same verdict.
                assert_eq!(vanish_step("after"), status, "selftest: vanish cache run {run}: neither, A's end differs");
            }
            taken += u32::from(status == TAKEN_OVER);
            assert_eq!(vanish_step("clean"), OK, "selftest: vanish {variant} run {run}: not emptied after");
            let snap = linux::snapshot().expect("personality");
            assert_eq!(
                (snap.processes, snap.threads, snap.residue, snap.epolls),
                (0, 0, (0, 0, 0), 0),
                "selftest: vanish residue"
            );
            assert_eq!((snap.shm, snap.sockets, snap.backings), ((0, 0), (0, 0), 0), "selftest: vanish left memory");
            assert_eq!(crate::storage::orphans(), 0, "selftest: vanish left unlinked files on the volume");
            kprintln!(
                "selftest: vanish {variant} run {run}: {}",
                if status == OK { "every file stayed its owner's" } else { "TAKEN OVER" }
            );
            let (count, tables) = settled();
            counts[run as usize - 1] = Some(count);
            heap_tables[run as usize - 1] = tables;
        }
        let [first, second, third] = &counts;
        if first == second && second == third && third.as_ref().is_some_and(|(_, h)| h.whole()) {
            kprintln!("selftest: vanish {variant} third run left every count as the second: zero leaks");
        } else {
            leaked += 1;
            kprintln!("selftest: vanish {variant} LEAKED: {counts:?}, heap page tables {heap_tables:?} left out");
        }
    }
    assert_eq!(
        (taken, leaked),
        (0, 0),
        "selftest: vanish: a vanished file became another program's file in {taken} of 12 runs; {leaked} variants leaked"
    );
    kprintln!("selftest: vanish OK");
}

/// BLAKE3 of the root image module's bytes, read where Limine left them.
#[cfg_attr(not(feature = "selftest-ramroot"), allow(dead_code))]
fn module_digest(module: &seraph_frame::boot::Module) -> cherub_fs::Digest {
    let mut h = cherub_fs::blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = 0;
    while at < module.len() {
        let n = (module.len() - at).min(buf.len() as u64) as usize;
        assert!(module.read(at, &mut buf[..n]), "selftest: module read at {at}");
        h.update(&buf[..n]);
        at += n as u64;
    }
    h.finalize()
}

/// The `ramroot` self-test: no NVMe controller, the root volume is the
/// Linux image Limine loaded as `/boot/rootfs.img`, copied into RAM.
/// `/sbin/init` runs from it three times (its boot counter starts at 1 again
/// on every boot: nothing persists), `lxtest ramroot` writes and reads back a
/// file under `/tmp`, the third run must leave every count as the second,
/// and after the commit a reboot would make, the module's bytes must hash as
/// they did at boot (xtask compares that digest with the image file's).
#[cfg_attr(not(feature = "selftest-ramroot"), allow(dead_code))]
pub fn ramroot() {
    assert!(storage::find_nvme().is_none(), "selftest: ramroot must run without NVMe");
    let boot = seraph_frame::boot::info().expect("boot info");
    let module = *boot.modules().iter().find(|m| storage::is_root_image(m.path())).expect("selftest: no root module");
    let src = storage::root_source().expect("selftest: no root volume");
    assert!(src.starts_with("module "), "selftest: root is {src}, not the boot module");
    assert!(linux::agent().is_some(), "selftest: no Linux personality on the RAM root");
    let before = module_digest(&module);
    let absent = with_fs(|fs| fs.lookup("/tmp/ramroot-marker").is_err());
    assert!(absent, "selftest: /tmp/ramroot-marker survived a boot");
    kprintln!("selftest: ramroot root = {}; module at {:#x}; /tmp/ramroot-marker absent at boot", src, module.phys());
    let ramroot_run = |run: u32| {
        let n = alloc::format!("{run}");
        let pid = linux::spawn("/bin/lxtest", &["lxtest", "ramroot", &n], ENV, Rights::READ | Rights::WRITE)
            .expect("selftest: spawn lxtest ramroot");
        assert_eq!(linux::wait(pid), Some(ExitStatus::Code(0)), "selftest: lxtest ramroot run {run} failed");
        crate::selftest::wait_threads_gone();
    };
    run_init(1);
    ramroot_run(1);
    run_init(2);
    ramroot_run(2);
    let second = usage();
    run_init(3);
    ramroot_run(3);
    let third = usage();
    let snap = linux::snapshot().expect("personality");
    assert_eq!(
        (snap.processes, snap.threads, snap.residue, snap.epolls),
        (0, 0, (0, 0, 0), 0),
        "selftest: personality residue"
    );
    kprintln!(
        "selftest: ramroot counts: frames {} -> {}, page tables {} -> {}, heap blocks {} -> {}, agents {} -> {}, caps {} -> {}, threads {} -> {}",
        second.owned_frames,
        third.owned_frames,
        second.page_tables,
        third.page_tables,
        second.heap_blocks,
        third.heap_blocks,
        second.agents,
        third.agents,
        second.personality_caps,
        third.personality_caps,
        second.sched_threads,
        third.sched_threads,
    );
    assert_eq!(second, third, "selftest: ramroot resources leaked between runs");
    kprintln!("selftest: ramroot third run left every count as the second: zero leaks");
    scope();
    // What reboot / poweroff do first: commit. It must reach only the copy.
    with_fs(|fs| fs.commit().expect("selftest: commit"));
    let after = module_digest(&module);
    assert_eq!(before, after, "selftest: the boot module changed");
    kprintln!(
        "selftest: ramroot module {} BLAKE3 {} unchanged after writes and a commit",
        module.path(),
        after.short(32)
    );
    kprintln!("selftest: ramroot OK");
}
