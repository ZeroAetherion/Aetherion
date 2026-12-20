//! `nt-test aslr`: address-space layout randomization as Ring 3 sees it.
//! This program is a static PIE. Four `execve`s of it must each see another
//! PIE base, `mmap` base and stack, with the heap start (`brk`) at a varying
//! distance from the image, every address page aligned (the stack pointer
//! 16-byte aligned by the ABI) and below Linux's `TASK_SIZE_MAX`
//! (2^47 - 4096). `MAP_32BIT` stays below 2 GiB whatever the layout. After
//! `personality(ADDR_NO_RANDOMIZE)` (inherited by `fork`, kept by `execve`)
//! two more `execve`s must see one and the same layout, the PIE at
//! `DYN_BASE`; `/proc/sys/kernel/randomize_va_space` reads 2.

use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use crate::{R, sys};

type F<T> = Result<T, String>;

/// `virtue-linux`'s PIE window: `DYN_BASE` plus 28 bits of pages.
const DYN_BASE: u64 = 0x5555_5555_0000;
const DYN_WINDOW: u64 = 1 << 40;
/// Linux's `TASK_SIZE_MAX` with 4-level paging.
const TASK_SIZE_MAX: u64 = (1 << 47) - 4096;
/// The stack top moves by at most 22 bits of pages (16 GiB); the stack
/// itself is far smaller than the 1 GiB allowed for here.
const STACK_WINDOW: u64 = (1 << 34) + (1 << 30);
const PER_LINUX: u64 = 0;
const ADDR_NO_RANDOMIZE: u64 = 0x0004_0000;
const QUERY: u64 = 0xffff_ffff;
const MAP_32BIT: u64 = 0x40;
const RANDOM_RUNS: usize = 4;

/// What one process sees of its layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    pie: u64,
    stack: u64,
    mmap: u64,
    brk: u64,
    low: u64,
}

fn seen() -> F<Seen> {
    let maps = fs::read_to_string("/proc/self/maps").map_err(|e| format!("/proc/self/maps: {e}"))?;
    let pie = maps
        .lines()
        .filter_map(|l| u64::from_str_radix(l.split('-').next()?, 16).ok())
        .filter(|s| (DYN_BASE..DYN_BASE + DYN_WINDOW + (64 << 20)).contains(s))
        .min()
        .ok_or_else(|| format!("no mapping in the PIE window:\n{maps}"))?;
    let local = 0u64;
    let stack = &raw const local as u64;
    let mmap = sys::mmap_anon_at(0, 0).map_err(|e| format!("mmap: errno {e}"))?;
    let low = sys::mmap_anon_at(0, MAP_32BIT).map_err(|e| format!("mmap(MAP_32BIT): errno {e}"))?;
    Ok(Seen { pie, stack, mmap, brk: sys::brk_now(), low })
}

/// `nt-test aslr child`: one line with this process's layout.
fn child() -> R {
    match seen() {
        Ok(s) => {
            println!("aslr-child: {:#x} {:#x} {:#x} {:#x} {:#x}", s.pie, s.stack, s.mmap, s.brk, s.low);
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL aslr child: {e}");
            Err(())
        }
    }
}

/// `execve` this program as `aslr child` and read its layout back.
fn exec_child() -> F<Seen> {
    let exe = fs::read_link("/proc/self/exe").map_err(|e| format!("readlink /proc/self/exe: {e}"))?;
    let out = Command::new(&exe)
        .args(["aslr", "child"])
        .env_clear()
        .output()
        .map_err(|e| format!("spawn {} aslr child: {e}", exe.display()))?;
    let said = String::from_utf8_lossy(&out.stdout);
    let bad = || format!("child: {}, said {:?}", out.status, said.trim());
    if !out.status.success() {
        return Err(bad());
    }
    let mut w = said.split_whitespace();
    if w.next() != Some("aslr-child:") {
        return Err(bad());
    }
    let mut next = || w.next().and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()).ok_or_else(bad);
    Ok(Seen { pie: next()?, stack: next()?, mmap: next()?, brk: next()?, low: next()? })
}

/// One layout's own rules.
fn sane(s: &Seen) -> F<()> {
    let e = |what: &str| Err(format!("{what}: {s:x?}"));
    if s.pie % 4096 != 0 || !(DYN_BASE..DYN_BASE + DYN_WINDOW).contains(&s.pie) {
        return e("PIE base outside its window or unaligned");
    }
    if s.mmap % 4096 != 0 || s.mmap >= TASK_SIZE_MAX || s.mmap <= s.brk {
        return e("mmap base unaligned, above TASK_SIZE_MAX or below the heap");
    }
    if !(TASK_SIZE_MAX - STACK_WINDOW..TASK_SIZE_MAX).contains(&s.stack) || s.stack <= s.mmap {
        return e("stack outside its window or below the mmap base");
    }
    if s.brk % 4096 != 0 || s.brk <= s.pie || s.brk - s.pie > (64 << 20) + (32 << 20) {
        return e("brk unaligned or not within 32 MiB after the image");
    }
    if s.low % 4096 != 0 || !((1 << 30)..(2 << 30)).contains(&s.low) {
        return e("MAP_32BIT outside [1 GiB, 2 GiB)");
    }
    Ok(())
}

fn probe() -> F<(usize, u64)> {
    let knob = fs::read_to_string("/proc/sys/kernel/randomize_va_space")
        .map_err(|e| format!("/proc/sys/kernel/randomize_va_space: {e}"))?;
    if knob.trim() != "2" {
        return Err(format!("randomize_va_space reads {:?}, not 2", knob.trim()));
    }
    let persona = sys::personality(QUERY).map_err(|e| format!("personality(query): errno {e}"))?;
    if persona != PER_LINUX {
        return Err(format!("personality starts as {persona:#x}, not PER_LINUX"));
    }
    // Randomized: this process and RANDOM_RUNS fresh images.
    let own = seen()?;
    sane(&own)?;
    let mut runs = vec![own];
    for _ in 0..RANDOM_RUNS {
        let s = exec_child()?;
        sane(&s)?;
        runs.push(s);
    }
    let distinct = |f: fn(&Seen) -> u64| runs.iter().map(f).collect::<BTreeSet<u64>>().len();
    let (pies, stacks, mmaps) = (distinct(|s| s.pie), distinct(|s| s.stack), distinct(|s| s.mmap));
    let gaps = distinct(|s| s.brk - s.pie);
    if pies != runs.len() || stacks != runs.len() || mmaps != runs.len() || gaps < 2 {
        return Err(format!(
            "{} images: {pies} PIE bases, {stacks} stacks, {mmaps} mmap bases, {gaps} heap gaps: {runs:x?}",
            runs.len()
        ));
    }
    // A persona the kernel does not have is refused and changes nothing.
    match sys::personality(0x0008) {
        Err(sys::EINVAL) => {}
        r => return Err(format!("personality(PER_LINUX32): {r:?}, not EINVAL")),
    }
    // ADDR_NO_RANDOMIZE: the call returns the old persona; children inherit.
    let old = sys::personality(ADDR_NO_RANDOMIZE).map_err(|e| format!("personality(ADDR_NO_RANDOMIZE): errno {e}"))?;
    let now = sys::personality(QUERY).map_err(|e| format!("personality(query): errno {e}"))?;
    if (old, now) != (PER_LINUX, ADDR_NO_RANDOMIZE) {
        return Err(format!("personality: old {old:#x}, now {now:#x}"));
    }
    let (a, b) = (exec_child()?, exec_child()?);
    if a != b || a.pie != DYN_BASE {
        return Err(format!("ADDR_NO_RANDOMIZE: {a:x?} then {b:x?} (PIE expected at {DYN_BASE:#x})"));
    }
    sys::personality(PER_LINUX).map_err(|e| format!("personality(PER_LINUX): errno {e}"))?;
    let again = exec_child()?;
    sane(&again)?;
    if again.pie == a.pie && again.stack == a.stack && again.mmap == a.mmap {
        return Err(format!("randomization did not come back: {again:x?}"));
    }
    Ok((runs.len(), a.pie))
}

pub fn run(args: &[String]) -> R {
    if args.first().map(String::as_str) == Some("child") {
        return child();
    }
    match probe() {
        Ok((n, fixed)) => {
            println!(
                "nt-test: aslr: {n} images of this static PIE (itself + {} execve) saw {n} PIE bases, {n} mmap bases and {n} stacks, the heap at a varying distance, all aligned and below 2^47 - 4096; MAP_32BIT in [1 GiB, 2 GiB); personality(ADDR_NO_RANDOMIZE): two execve with one layout, the PIE at {fixed:#x}; an unknown persona EINVAL; PER_LINUX randomizes again",
                n - 1
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL aslr: {e}");
            Err(())
        }
    }
}
