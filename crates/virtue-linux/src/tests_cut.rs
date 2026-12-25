//! A file cut under a mapping whose pages are read on demand (executable
//! ones, and files too large for a page cache): the mapping ends where the
//! file does, whichever page is touched first, and the kernel goes on.

use super::volume::*;
use super::*;
use crate::mm::Access;

/// A file larger than any page cache.
const BIG_PATH: &str = "/tmp/big.so";
/// Where its bytes begin.
const BIG: u64 = crate::shm::MAX_OBJECT;
/// Bytes of either file from the mapping's offset on: 5 and a half pages.
const FROM: u64 = 5 * PAGE + PAGE / 2;

/// The bytes a mapping at the file's offset shows.
fn window() -> Vec<u8> {
    content(6)[..FROM as usize].to_vec()
}

/// A world with [`PATH`] holding [`window`], and [`BIG_PATH`] holding it from
/// [`BIG`] on.
fn world_with_files() -> World {
    let mut w = world();
    let (me, root) = (w.me, w.l.cfg.vol.unwrap());
    let h = &mut w.h;
    let v = h.vol.as_mut().unwrap();
    put_file(v, &mut h.reg, me, root, PATH, &window());
    let f = v.open(&mut h.reg, me, root, BIG_PATH, open::WRITE | open::CREATE).unwrap();
    v.truncate(&mut h.reg, me, f, BIG).unwrap();
    v.write(&mut h.reg, me, f, BIG, &window()).unwrap();
    v.close(&mut h.reg, me, f).unwrap();
    v.sync(&mut h.reg, me, root).unwrap();
    w
}

/// `SIGBUS` (`EFAULT` for a kernel copy) for the pages the file has no byte
/// of any more, zeros after its end in its last page, its bytes in every
/// other, whichever is touched first.
fn a_cut_file_ends_there((prot, path, off): (u64, &str, u64), by_copy: bool) {
    for cut in [0, 100, PAGE, PAGE + 100, 2 * PAGE] {
        for first in 0..3 {
            let what = format!("{path} cut to {cut}, page {first} first, copy {by_copy}");
            let mut w = world_with_files();
            let (a, c) = (user(&mut w), user(&mut w));
            let fd = w.open(a, path, O_RDWR) as u64;
            let m = w.call(a, nr::MMAP, &[0, 3 * PAGE, prot, MAP_PRIVATE, fd, off]);
            assert!(m > 0, "{what}: {m}");
            let m = m as u64;
            let fc = w.open(c, path, O_RDWR) as u64;
            assert_eq!(w.call(c, nr::FTRUNCATE, &[fc, off + cut]), 0);
            let mut want = window()[..cut as usize].to_vec();
            want.resize(3 * PAGE as usize, 0);
            for page in [first, 0, 1, 2] {
                let at = m + page * PAGE;
                let there = page * PAGE < cut;
                if by_copy {
                    let fds = w.scratch(a, PAGE);
                    assert_eq!(w.call(a, nr::PIPE2, &[fds, 0o4000]), 0);
                    let p = w.peek(a, fds, 8);
                    let end = |i: usize| u64::from(u32::from_le_bytes(p[i..i + 4].try_into().unwrap()));
                    let r = w.call(a, nr::WRITE, &[end(4), at, PAGE]);
                    assert_eq!(r, if there { PAGE as i64 } else { -EFAULT }, "{what}: page {page}");
                    for i in [0, 4] {
                        assert_eq!(w.call(a, nr::CLOSE, &[end(i)]), 0);
                    }
                } else {
                    let r = touch(&mut w, a, at, Access::Read);
                    assert_eq!(r, if there { Ok(()) } else { Err(EIO) }, "{what}: page {page}");
                }
                if there {
                    let lo = (page * PAGE) as usize;
                    assert!(w.peek(a, at, PAGE as usize) == want[lo..][..PAGE as usize], "{what}: page {page}");
                }
            }
            done(w, &[a, c]);
        }
    }
}

const CODE: (u64, &str, u64) = (PROT_RX, PATH, 0);
const LARGE: (u64, &str, u64) = (PROT_READ, BIG_PATH, BIG);

#[test]
fn a_file_cut_under_mapped_code_ends_there() {
    a_cut_file_ends_there(CODE, false);
}

#[test]
fn a_file_cut_under_mapped_code_ends_there_for_a_kernel_copy() {
    a_cut_file_ends_there(CODE, true);
}

#[test]
fn a_large_file_cut_under_a_mapping_ends_there() {
    a_cut_file_ends_there(LARGE, false);
}

#[test]
fn a_large_file_cut_under_a_mapping_ends_there_for_a_kernel_copy() {
    a_cut_file_ends_there(LARGE, true);
}

/// The same memory in a checkpoint, and under an unlink that reads it in:
/// an error, or the pages there are; never zeros for bytes the file does not
/// have.
#[test]
fn a_cut_file_is_never_captured_as_zeros() {
    let mut w = world_with_files();
    let a = user(&mut w);
    let fd = w.open(a, PATH, O_RDWR) as u64;
    let m = map(&mut w, a, fd, 3 * PAGE, (PROT_RX, MAP_PRIVATE));
    assert_eq!(w.call(a, nr::FTRUNCATE, &[fd, PAGE]), 0);
    let mut pages = Vec::new();
    let h = &mut w.h;
    let r = w.l.mm(a).unwrap().for_each_page(
        |req| crate::jobs::run_fill(h, req),
        |va, _, b| {
            pages.push((va, b[0]));
            Ok(())
        },
        |_| EIO,
    );
    assert_eq!(r, Err(EIO), "a page without bytes is not captured");
    assert!(pages.iter().all(|&(va, _)| va < m || va >= m + 3 * PAGE), "nor are its neighbours alone");
    let p = w.cstr(a, PATH);
    assert_eq!(w.call(a, nr::UNLINK, &[p]), 0);
    assert_eq!(touch(&mut w, a, m, Access::Read), Ok(()));
    assert!(w.peek(a, m, PAGE as usize) == content(3)[..PAGE as usize]);
    for page in [1, 2] {
        assert_eq!(touch(&mut w, a, m + page * PAGE, Access::Read), Err(EIO), "page {page}");
    }
    done(w, &[a]);
}

/// A read that found no byte for a later page says nothing about it: the
/// file may have grown again before it is touched.
#[test]
fn a_file_cut_and_grown_again_goes_on() {
    let mut w = world_with_files();
    let a = user(&mut w);
    let fd = w.open(a, PATH, O_RDWR) as u64;
    let m = map(&mut w, a, fd, 3 * PAGE, (PROT_RX, MAP_PRIVATE));
    assert_eq!(w.call(a, nr::FTRUNCATE, &[fd, PAGE]), 0);
    assert_eq!(touch(&mut w, a, m, Access::Read), Ok(()));
    assert_eq!(write(&mut w, a, fd, 2 * PAGE, &[7; PAGE as usize]), PAGE as i64);
    assert_eq!(touch(&mut w, a, m + 2 * PAGE, Access::Read), Ok(()));
    assert!(w.peek(a, m + 2 * PAGE, PAGE as usize) == [7; PAGE as usize]);
    done(w, &[a]);
}

/// *Control.* The same mappings of a file nobody cuts.
#[test]
fn control_an_uncut_file_shows_its_bytes() {
    for (prot, path, off) in [CODE, LARGE] {
        for first in 0..3 {
            let mut w = world_with_files();
            let a = user(&mut w);
            let fd = w.open(a, path, O_RDWR) as u64;
            let m = w.call(a, nr::MMAP, &[0, 3 * PAGE, prot, MAP_PRIVATE, fd, off]) as u64;
            for page in [first, 0, 1, 2] {
                assert_eq!(touch(&mut w, a, m + page * PAGE, Access::Read), Ok(()), "{path}: page {page}");
            }
            assert!(w.peek(a, m, 3 * PAGE as usize) == window()[..3 * PAGE as usize], "{path}");
            done(w, &[a]);
        }
    }
}
