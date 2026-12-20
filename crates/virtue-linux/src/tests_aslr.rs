//! User address-space layout randomization (`crate::aslr`): every `execve`
//! draws a new layout inside the windows, `personality(ADDR_NO_RANDOMIZE)`
//! turns it off, 32-bit space stays free, and a checkpoint puts a randomized
//! process back exactly where it was.

use std::collections::BTreeSet;

use super::*;
use crate::aslr::{ADDR_NO_RANDOMIZE, BRK_RND, DYN_RND_BITS, INTERP_LOW, STACK_GAP, STACK_PAD, STACK_RND_BITS};
use crate::elf::{DYN_BASE, INTERP_BASE, MAX_DYN_SPAN, USER_BOTTOM, USER_TOP, build, build_dynamic};
use crate::mm::{MMAP_TOP, PAGE, STACK_SIZE, STACK_TOP};

const PERSONALITY: u64 = 135;
const QUERY: u64 = 0xffff_ffff;
const ANON: u64 = 0x22;
const MAP_32BIT: u64 = 0x40;

/// A world with a dynamic PIE (`/bin/pie`, entry 0x1000, three pages) and
/// its interpreter (`/lib/ld-test.so.1`, entry 0x100).
fn pie_world() -> World {
    let mut w = world();
    let ld = build(3, 0x100, &[(1, 5, 0, 0, 0x400, 0x400), (1, 6, 0x1000, 0x1000, 0x10, 0x2000)]);
    w.install("/lib/ld-test.so.1", &ld);
    let pie = build_dynamic(
        3,
        0x1000,
        &[(1, 4, 0, 0, 0x300, 0x300), (1, 5, 0x1000, 0x1000, 0x200, 0x200), (1, 6, 0x2000, 0x2000, 0x10, 0x1000)],
        "/lib/ld-test.so.1",
        0x200,
    );
    w.install("/bin/pie", &pie);
    w
}

/// What a process can see of its own layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Seen {
    /// Load bias of the program (`AT_PHDR` - 64) and of its interpreter
    /// (`AT_BASE`; 0 without one).
    prog: u64,
    interp: u64,
    /// The `[stack]` area and the initial stack pointer.
    stack: (u64, u64),
    rsp: u64,
    /// `brk(0)` and the first anonymous `mmap` of 64 KiB.
    brk: u64,
    mmap: u64,
}

/// (start, end, name) of every line of `/proc/self/maps`.
fn maps(w: &mut World, pid: Id) -> Vec<(u64, u64, String)> {
    let text = String::from_utf8(w.slurp(pid, "/proc/self/maps")).unwrap();
    text.lines()
        .map(|l| {
            let (range, rest) = l.split_once(' ').unwrap();
            let (s, e) = range.split_once('-').unwrap();
            let name = rest.split_whitespace().nth(4).unwrap_or("").to_owned();
            (u64::from_str_radix(s, 16).unwrap(), u64::from_str_radix(e, 16).unwrap(), name)
        })
        .collect()
}

fn look(w: &mut World, pid: Id) -> Seen {
    let aux = w.auxv(pid);
    // First of all (reading /proc below maps scratch buffers).
    let mmap = w.call(pid, nr::MMAP, &[0, 16 * PAGE, 3, ANON, u64::MAX, 0]) as u64;
    let brk = w.call(pid, nr::BRK, &[0]) as u64;
    // Areas never overlap and all lie in the user half, below its top page.
    let areas = maps(w, pid);
    let stack = areas.iter().find(|a| a.2 == "[stack]").map(|a| (a.0, a.1)).expect("a stack area");
    for pair in areas.windows(2) {
        assert!(pair[0].1 <= pair[1].0, "overlapping areas: {areas:x?}");
    }
    assert!(areas[0].0 >= USER_BOTTOM && areas.last().unwrap().1 <= USER_TOP, "{areas:x?}");
    Seen { prog: aux[&at::PHDR] - 64, interp: aux[&at::BASE], stack, rsp: w.ctx[&pid].regs.rsp, brk, mmap }
}

fn end(w: &mut World, pid: Id) {
    w.exit(pid, 0);
    w.l.reap(pid);
}

#[test]
fn every_exec_of_a_pie_draws_a_new_layout_inside_the_windows() {
    let mut w = pie_world();
    let mut all = Vec::new();
    for _ in 0..200 {
        let pid = w.start("/bin/pie", &["pie"], rw());
        let s = look(&mut w, pid);
        assert_eq!(w.slurp(pid, "/proc/sys/kernel/randomize_va_space"), b"2\n");
        // Entry: in the interpreter, at its randomized base.
        assert_eq!(w.ctx[&pid].regs.rip, s.interp + 0x100);
        assert_eq!(w.auxv(pid)[&at::ENTRY], s.prog + 0x1000);
        // The windows, in order: program < interpreter < mmap < stack.
        let rnd = (1u64 << DYN_RND_BITS) * PAGE;
        assert!(s.prog.is_multiple_of(PAGE) && (DYN_BASE..DYN_BASE + rnd).contains(&s.prog), "{s:x?}");
        assert!(s.interp.is_multiple_of(PAGE) && (INTERP_LOW..INTERP_LOW + rnd).contains(&s.interp), "{s:x?}");
        assert!(s.prog + MAX_DYN_SPAN <= s.interp && s.interp + MAX_DYN_SPAN <= s.mmap, "{s:x?}");
        let top = w.l.mm(pid).unwrap().mmap_top();
        assert_eq!(s.mmap + 16 * PAGE, top, "the first mapping ends at the mmap top");
        assert!(top <= MMAP_TOP && top + STACK_GAP <= s.stack.0, "{s:x?}");
        // The stack: 8 MiB ending at most 16 GiB below TASK_SIZE_MAX, never
        // in the top user page; rsp 16-byte aligned in its top two pages.
        assert_eq!(s.stack.1 - s.stack.0, STACK_SIZE);
        assert!(s.stack.1.is_multiple_of(PAGE) && s.stack.1 <= USER_TOP, "{s:x?}");
        assert!(STACK_TOP - s.stack.1 < (1 << STACK_RND_BITS) * PAGE);
        assert!(s.rsp.is_multiple_of(16) && s.rsp < s.stack.1 && s.stack.1 - s.rsp < STACK_PAD + 2 * PAGE, "{s:x?}");
        // The heap: on a page, less than 32 MiB past the program's end.
        let image_end = s.prog + 0x3000;
        assert!(s.brk.is_multiple_of(PAGE) && (image_end..image_end + BRK_RND).contains(&s.brk), "{s:x?}");
        // Nothing below 4 GiB.
        assert!(maps(&mut w, pid).iter().all(|a| a.0 >= 1 << 32));
        all.push(s);
        end(&mut w, pid);
    }
    let distinct = |f: fn(&Seen) -> u64| all.iter().map(f).collect::<BTreeSet<_>>().len();
    assert_eq!(distinct(|s| s.prog), 200, "program bases");
    assert_eq!(distinct(|s| s.interp), 200, "interpreter bases");
    assert_eq!(distinct(|s| s.stack.1), 200, "stack tops");
    assert_eq!(distinct(|s| s.mmap), 200, "mmap bases");
    assert!(distinct(|s| s.brk - s.prog) >= 190, "heap offsets: {}", distinct(|s| s.brk - s.prog));
    assert!(distinct(|s| s.stack.1 - s.rsp) >= 150, "rsp offsets: {}", distinct(|s| s.stack.1 - s.rsp));
    // Independent draws: the stack does not follow the program.
    assert_eq!(all.iter().map(|s| s.stack.1.wrapping_sub(s.prog)).collect::<BTreeSet<_>>().len(), 200);
    // Each base uses its whole window: both halves of it show up.
    let rnd = (1u64 << DYN_RND_BITS) * PAGE;
    for (name, f, low) in
        [("program", (|s| s.prog) as fn(&Seen) -> u64, DYN_BASE), ("interpreter", |s| s.interp, INTERP_LOW)]
    {
        let high = all.iter().filter(|s| f(s) - low >= rnd / 2).count();
        assert!((60..=140).contains(&high), "{name}: {high} of 200 in the upper half");
    }
    w.assert_no_leaks();
}

#[test]
fn a_fixed_address_program_keeps_its_addresses_and_gets_a_random_stack_heap_and_mmap() {
    let mut w = world();
    let mut all = Vec::new();
    for _ in 0..64 {
        let pid = w.start("/bin/prog", &["prog"], rw());
        assert_eq!(w.ctx[&pid].regs.rip, ENTRY, "ET_EXEC: where it was linked");
        let aux = w.auxv(pid);
        assert_eq!((aux[&at::PHDR], aux[&at::BASE]), (0x40_0040, 0));
        let areas = maps(&mut w, pid);
        assert_eq!(areas[0].0, 0x40_0000);
        let stack = areas.iter().find(|a| a.2 == "[stack]").unwrap().1;
        let brk = w.call(pid, nr::BRK, &[0]) as u64;
        assert!(brk.is_multiple_of(PAGE) && (0x40_5000..0x40_5000 + BRK_RND).contains(&brk), "{brk:#x}");
        // The heap works where it was put.
        assert_eq!(w.call(pid, nr::BRK, &[brk + 3 * PAGE]) as u64, brk + 3 * PAGE);
        w.poke(pid, brk + PAGE, b"heap");
        assert_eq!(w.peek(pid, brk + PAGE, 4), b"heap");
        let mmap = w.scratch(pid, PAGE);
        all.push((stack, brk, mmap));
        end(&mut w, pid);
    }
    assert_eq!(all.iter().map(|a| a.0).collect::<BTreeSet<_>>().len(), 64);
    assert!(all.iter().map(|a| a.1).collect::<BTreeSet<_>>().len() >= 60);
    assert_eq!(all.iter().map(|a| a.2).collect::<BTreeSet<_>>().len(), 64);
    w.assert_no_leaks();
}

#[test]
fn personality_addr_no_randomize_gives_the_fixed_layout_at_the_next_execve() {
    let mut w = pie_world();
    let pid = w.start("/bin/pie", &["pie"], rw());
    let random = look(&mut w, pid);
    assert_ne!((random.prog, random.interp, random.stack.1), (DYN_BASE, INTERP_BASE, STACK_TOP));
    // Read, set, read; the old value comes back each time.
    assert_eq!(w.call(pid, PERSONALITY, &[QUERY]), 0, "PER_LINUX");
    for bad in [8u64, 0x0020_0000, u64::from(ADDR_NO_RANDOMIZE) | 0x0800_0000, 0x1_0000] {
        assert_eq!(w.call(pid, PERSONALITY, &[bad]), -EINVAL, "{bad:#x}: no other execution domain or flag");
    }
    assert_eq!(w.call(pid, PERSONALITY, &[QUERY]), 0, "a refused value changes nothing");
    assert_eq!(w.call(pid, PERSONALITY, &[u64::from(ADDR_NO_RANDOMIZE)]), 0);
    assert_eq!(w.call(pid, PERSONALITY, &[QUERY]), i64::from(ADDR_NO_RANDOMIZE));
    // The running image does not move; fork inherits the flag.
    assert_eq!(w.auxv(pid)[&at::BASE], random.interp);
    let mut fixed = Vec::new();
    for _ in 0..3 {
        let child = w.call(pid, nr::FORK, &[]) as Id;
        assert_eq!(w.call(child, PERSONALITY, &[QUERY]), i64::from(ADDR_NO_RANDOMIZE));
        let path = w.cstr(child, "/bin/pie");
        w.sys(child, nr::EXECVE, &[path, 0, 0]);
        let s = look(&mut w, child);
        assert_eq!((s.prog, s.interp), (DYN_BASE, INTERP_BASE));
        assert_eq!(s.stack, (STACK_TOP - STACK_SIZE, STACK_TOP));
        assert_eq!((s.brk, s.mmap), (DYN_BASE + 0x3000, MMAP_TOP - 16 * PAGE));
        assert_eq!(w.call(child, PERSONALITY, &[QUERY]), i64::from(ADDR_NO_RANDOMIZE), "execve keeps it");
        fixed.push(s);
        assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
        let st = w.scratch(pid, PAGE);
        assert_eq!(w.call(pid, nr::WAIT4, &[child as u64, st, 0, 0]), i64::from(child));
    }
    assert!(fixed.iter().all(|s| *s == fixed[0]), "the same layout every time, rsp included: {fixed:x?}");
    // Cleared: the next image is randomized again.
    assert_eq!(w.call(pid, PERSONALITY, &[0]), i64::from(ADDR_NO_RANDOMIZE));
    let path = w.cstr(pid, "/bin/pie");
    w.sys(pid, nr::EXECVE, &[path, 0, 0]);
    let again = look(&mut w, pid);
    assert_ne!((again.prog, again.interp, again.stack.1), (DYN_BASE, INTERP_BASE, STACK_TOP));
    assert_ne!((again.prog, again.interp, again.stack.1), (random.prog, random.interp, random.stack.1));
    end(&mut w, pid);
    // The personality's own switch (off: every image gets the fixed layout).
    w.l.aslr = false;
    let pid = w.start("/bin/pie", &["pie"], rw());
    // (Spawned with an environment: only rsp differs from the exec'd ones.)
    assert_eq!(Seen { rsp: fixed[0].rsp, ..look(&mut w, pid) }, fixed[0]);
    assert_eq!(w.slurp(pid, "/proc/sys/kernel/randomize_va_space"), b"0\n");
    end(&mut w, pid);
    w.assert_no_leaks();
}

#[test]
fn memory_below_4_gib_stays_free_for_32_bit_code() {
    let mut w = pie_world();
    for _ in 0..8 {
        let pid = w.start("/bin/pie", &["pie"], rw());
        // MAP_32BIT: the low 2 GiB from 1 GiB up, lowest first, whatever
        // the randomized mmap top is.
        let a = w.call(pid, nr::MMAP, &[0, 3 * PAGE, 3, ANON | MAP_32BIT, u64::MAX, 0]) as u64;
        let b = w.call(pid, nr::MMAP, &[0, PAGE, 3, ANON | MAP_32BIT, u64::MAX, 0]) as u64;
        assert_eq!((a, b), (0x4000_0000, 0x4000_3000));
        w.poke(pid, a, b"wow64");
        assert_eq!(w.peek(pid, a, 5), b"wow64");
        assert_eq!(w.call(pid, nr::MUNMAP, &[a, 3 * PAGE]), 0);
        let c = w.call(pid, nr::MMAP, &[0, 2 * PAGE, 3, ANON | MAP_32BIT, u64::MAX, 0]) as u64;
        assert_eq!(c, 0x4000_0000, "a freed range is used again");
        let d = w.call(pid, nr::MMAP, &[0, 2 * PAGE, 3, ANON | MAP_32BIT, u64::MAX, 0]) as u64;
        assert_eq!(d, 0x4000_4000, "too large for the hole before the second mapping");
        // With a fixed address the flag is ignored, as on Linux.
        let high = w.scratch(pid, PAGE);
        assert_eq!(w.call(pid, nr::MMAP, &[high, PAGE, 3, ANON | MAP_32BIT | 0x10, u64::MAX, 0]) as u64, high);
        // Fixed mappings and hints anywhere below 4 GiB (wineserver's
        // 0x7ffe0000, a 32-bit image base): nothing random is ever there.
        for at in [0x1_0000u64, 0x40_0000, 0x7ffe_0000, 0xfffe_0000] {
            assert_eq!(w.call(pid, nr::MMAP, &[at, PAGE, 3, ANON | 0x10_0000, u64::MAX, 0]) as u64, at, "NOREPLACE");
            assert_eq!(w.call(pid, nr::MUNMAP, &[at, PAGE]), 0);
            assert_eq!(w.call(pid, nr::MMAP, &[at, PAGE, 3, ANON, u64::MAX, 0]) as u64, at, "a hint");
        }
        // A full low 2 GiB: ENOMEM, never a mapping somewhere else.
        assert_eq!(w.call(pid, nr::MMAP, &[0x4000_0000, 1 << 30, 0, ANON | 0x10, u64::MAX, 0]) as u64, 0x4000_0000);
        assert_eq!(w.call(pid, nr::MMAP, &[0, PAGE, 3, ANON | MAP_32BIT, u64::MAX, 0]), -ENOMEM);
        // TASK_SIZE_MAX holds under every layout.
        assert_eq!(w.call(pid, nr::MMAP, &[USER_TOP, PAGE, 3, ANON | 0x10, u64::MAX, 0]), -ENOMEM);
        end(&mut w, pid);
    }
    w.assert_no_leaks();
}

/// Checkpoints of randomized processes.
mod snap {
    use ophanim_snap::VecStore;

    use super::super::checkpoints::{checkpoint, park_all, rebuild};
    use super::*;

    /// The process's areas as the personality holds them (reading
    /// `/proc/self/maps` would map buffers in the test world).
    fn areas(w: &mut World, pid: Id) -> String {
        w.l.mm(pid).unwrap().maps("exe")
    }

    #[test]
    fn a_randomized_process_is_restored_and_forked_at_exactly_its_addresses() {
        let mut w = pie_world();
        for round in 0..4 {
            let pid = w.start("/bin/pie", &["pie"], rw());
            let seen = look(&mut w, pid);
            assert_ne!((seen.prog, seen.interp, seen.stack.1), (DYN_BASE, INTERP_BASE, STACK_TOP));
            assert_eq!(w.call(pid, nr::BRK, &[seen.brk + 2 * PAGE]) as u64, seen.brk + 2 * PAGE);
            w.poke(pid, seen.brk, b"heap before");
            w.poke(pid, seen.mmap, b"mapping before");
            // Odd rounds: with ADDR_NO_RANDOMIZE set for later images.
            let persona = if round % 2 == 1 { u64::from(ADDR_NO_RANDOMIZE) } else { 0 };
            assert_eq!(w.call(pid, PERSONALITY, &[persona]), 0);
            let before = areas(&mut w, pid);
            let top = w.l.mm(pid).unwrap().mmap_top();
            let rsp = w.ctx[&pid].regs.rsp;

            park_all(&mut w, pid, &[]);
            let mut store = VecStore::default();
            let cp = checkpoint(&mut w, pid, 1, &mut store);
            w.l.thaw(pid);
            w.pump();
            let mut c = w.ctx[&pid].clone();
            assert_eq!(w.l.resume_parked(&mut w.h, pid), Some(Step::Resume));
            assert_eq!(w.l.preempted(&mut w.h, pid, &mut c), Step::Resume);
            // What the process does next, and where it lands.
            let next = w.call(pid, nr::MMAP, &[0, 5 * PAGE, 3, ANON, u64::MAX, 0]) as u64;
            // Change the layout: more mappings, a moved break, another personality.
            w.scratch(pid, 64 * PAGE);
            assert_eq!(w.call(pid, nr::BRK, &[seen.brk + 9 * PAGE]) as u64, seen.brk + 9 * PAGE);
            assert_eq!(w.call(pid, nr::MUNMAP, &[seen.mmap, 16 * PAGE]), 0);
            assert_eq!(w.call(pid, PERSONALITY, &[persona ^ u64::from(ADDR_NO_RANDOMIZE)]), persona as i64);
            assert_ne!(areas(&mut w, pid), before);

            // Rewind: every area back at its address, the same break, the
            // same mmap top, the same personality.
            park_all(&mut w, pid, &[]);
            let mm = rebuild(&mut w, &cp, &store);
            assert_eq!(mm.mmap_top(), top, "the image carries the randomized mmap top");
            w.l.restore(&mut w.h, pid, 1, &cp.threads, &cp.handles, &cp.process, mm).unwrap();
            w.pump();
            assert_eq!(areas(&mut w, pid), before, "restored exactly where it was captured");
            assert_eq!(w.ctx[&pid].regs.rsp, rsp);
            assert_eq!(w.call(pid, nr::BRK, &[0]) as u64, seen.brk + 2 * PAGE);
            assert_eq!(w.peek(pid, seen.brk, 11), b"heap before");
            assert_eq!(w.peek(pid, seen.mmap, 14), b"mapping before");
            assert_eq!(w.call(pid, PERSONALITY, &[QUERY]), persona as i64);
            assert_eq!(w.l.mm(pid).unwrap().mmap_top(), top);
            // It goes on allocating where the captured process did.
            assert_eq!(w.call(pid, nr::MMAP, &[0, 5 * PAGE, 3, ANON, u64::MAX, 0]) as u64, next);

            // A fork from the checkpoint: the same addresses in a new process.
            let mm = rebuild(&mut w, &cp, &store);
            let child = w.l.fork_checkpoint(&mut w.h, 1, pid, &cp.threads, &cp.handles, &cp.process, mm).unwrap();
            w.pump();
            assert_eq!(areas(&mut w, child), before);
            assert_eq!(w.peek(child, seen.mmap, 14), b"mapping before");
            assert_eq!(w.call(child, PERSONALITY, &[QUERY]), persona as i64);
            assert_eq!(w.call(child, nr::MMAP, &[0, 5 * PAGE, 3, ANON, u64::MAX, 0]) as u64, next);
            // Only a new image draws a new layout (or, with
            // ADDR_NO_RANDOMIZE in the checkpoint, the fixed one).
            let path = w.cstr(child, "/bin/pie");
            w.sys(child, nr::EXECVE, &[path, 0, 0]);
            let fresh = look(&mut w, child);
            if persona == 0 {
                assert_ne!((fresh.prog, fresh.interp, fresh.stack.1), (seen.prog, seen.interp, seen.stack.1));
                assert_ne!((fresh.prog, fresh.interp, fresh.stack.1), (DYN_BASE, INTERP_BASE, STACK_TOP));
            } else {
                assert_eq!((fresh.prog, fresh.interp, fresh.stack.1), (DYN_BASE, INTERP_BASE, STACK_TOP));
            }
            assert_eq!(w.sys(child, nr::EXIT_GROUP, &[0]), Out::Exit);
            w.l.reap(child);
            end(&mut w, pid);
            w.l.release_checkpoint(&mut w.h, 1);
        }
        w.assert_no_leaks();
    }

    #[test]
    fn a_checkpoint_with_a_bad_mmap_top_or_personality_is_refused() {
        let mut w = pie_world();
        let pid = w.start("/bin/pie", &["pie"], rw());
        park_all(&mut w, pid, &[]);
        let mut store = VecStore::default();
        let cp = checkpoint(&mut w, pid, 1, &mut store);
        let top = w.l.mm(pid).unwrap().mmap_top();
        // The process section: find the mmap top and the personality after it.
        let at = cp.process.windows(8).position(|b| b == top.to_le_bytes()).expect("the mmap top is in the image");
        for (bad_top, bad_persona) in
            [(top + 1, 0u32), (MMAP_TOP + PAGE, 0), (USER_TOP, 0), (0, 0), (top, 8), (top, ADDR_NO_RANDOMIZE | 1)]
        {
            let mut p = cp.process.clone();
            p[at..at + 8].copy_from_slice(&bad_top.to_le_bytes());
            p[at + 8..at + 12].copy_from_slice(&bad_persona.to_le_bytes());
            let space = w.h.new_space().unwrap();
            assert_eq!(crate::build_mm(space, &cp.regions, &p).err(), Some(EINVAL), "{bad_top:#x} {bad_persona:#x}");
        }
        w.l.thaw(pid);
        w.l.release_checkpoint(&mut w.h, 1);
    }
}
