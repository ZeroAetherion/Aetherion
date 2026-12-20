//! A process's descriptor table and its `RLIMIT_NOFILE` (PUI-51).
//!
//! * The table holds only the slots in use (a map, never an array sized to
//!   the limit), so a process pays for the descriptors it has, and it
//!   shrinks with every close: nothing stays allocated once the last
//!   descriptor goes.
//! * The lowest free number (`open`, `dup`, `pipe`, `SCM_RIGHTS`, every
//!   call that picks one) is found from a hint: the lowest number that may
//!   be free. Every number below it is in use, so a run of opens costs
//!   `O(log n)` each, however many descriptors a process holds
//!   (wineserver keeps one per NT sync object).
//! * Limits as Linux's: a soft limit (`EMFILE` at or past it, `dup2` /
//!   `dup3` targets `EBADF`, `F_DUPFD` minimums `EINVAL`) and a hard limit
//!   the soft one may not pass (`EINVAL`). Every process is uid 0 with
//!   `CAP_SYS_RESOURCE`, so either may be raised up to [`NR_OPEN`]
//!   (Linux's `fs.nr_open` default; past it `EPERM`). The defaults are
//!   Linux's soft limit, 1024 (`select`'s `FD_SETSIZE`), and systemd's hard
//!   limit, 524288, so a program that raises its soft limit to the hard one
//!   (wineserver at start) gets room. Lowering a limit closes nothing: the
//!   descriptors above it stay usable, new ones fail. Inherited by `fork`
//!   and `clone`, kept by `execve`, carried by checkpoints.

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::{Iter, Keys, Range, RangeMut, Values};

use crate::linux::Fd;

/// The most descriptors a process may hold, and the highest a limit goes
/// (Linux's `fs.nr_open` default).
pub const NR_OPEN: u64 = 1 << 20;
/// The default soft `RLIMIT_NOFILE` (Linux's).
pub const NOFILE_SOFT: u64 = 1024;
/// The default hard `RLIMIT_NOFILE` (systemd's).
pub const NOFILE_HARD: u64 = 1 << 19;

/// A process's `RLIMIT_NOFILE`: soft, hard (`soft <= hard <= NR_OPEN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoFile {
    /// `rlim_cur`.
    pub soft: u64,
    /// `rlim_max`.
    pub hard: u64,
}

impl Default for NoFile {
    fn default() -> Self {
        Self { soft: NOFILE_SOFT, hard: NOFILE_HARD }
    }
}

impl NoFile {
    /// Checked limits: `EINVAL` when `soft > hard`, `EPERM` past
    /// [`NR_OPEN`] (`RLIM_INFINITY` included), as Linux's `do_prlimit`.
    pub fn new(soft: u64, hard: u64) -> Result<Self, crate::errno::Errno> {
        if soft > hard {
            return Err(crate::errno::EINVAL);
        }
        if hard > NR_OPEN {
            return Err(crate::errno::EPERM);
        }
        Ok(Self { soft, hard })
    }

    /// One past the highest descriptor number a call may pick or name.
    pub fn end(self) -> i32 {
        self.soft.min(NR_OPEN) as i32
    }
}

/// The slots of one process, by number.
#[derive(Clone, Debug, Default)]
pub(crate) struct FdTable {
    map: BTreeMap<i32, Fd>,
    /// No number below this one is free.
    free: i32,
}

impl FdTable {
    pub(crate) fn get(&self, fd: &i32) -> Option<&Fd> {
        self.map.get(fd)
    }

    pub(crate) fn contains_key(&self, fd: &i32) -> bool {
        self.map.contains_key(fd)
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn iter(&self) -> Iter<'_, i32, Fd> {
        self.map.iter()
    }

    pub(crate) fn keys(&self) -> Keys<'_, i32, Fd> {
        self.map.keys()
    }

    pub(crate) fn values(&self) -> Values<'_, i32, Fd> {
        self.map.values()
    }

    pub(crate) fn range(&self, r: core::ops::RangeInclusive<i32>) -> Range<'_, i32, Fd> {
        self.map.range(r)
    }

    /// Slots in `r`, to change their flags (never their numbers).
    pub(crate) fn range_mut(&mut self, r: core::ops::RangeInclusive<i32>) -> RangeMut<'_, i32, Fd> {
        self.map.range_mut(r)
    }

    /// The lowest free number `>= min`.
    pub(crate) fn lowest_free(&self, min: i32) -> i32 {
        let mut fd = min.max(self.free).max(0);
        for &k in self.map.range(fd..).map(|(k, _)| k) {
            if k != fd {
                break;
            }
            fd += 1;
        }
        fd
    }

    /// Put `slot` at `fd` (replacing what was there).
    pub(crate) fn insert(&mut self, fd: i32, slot: Fd) -> Option<Fd> {
        let old = self.map.insert(fd, slot);
        if fd == self.free {
            self.free = self.lowest_free(fd + 1);
        }
        old
    }

    pub(crate) fn remove(&mut self, fd: &i32) -> Option<Fd> {
        let old = self.map.remove(fd);
        if old.is_some() && *fd < self.free {
            self.free = *fd;
        }
        old
    }
}

impl FromIterator<(i32, Fd)> for FdTable {
    fn from_iter<T: IntoIterator<Item = (i32, Fd)>>(it: T) -> Self {
        let map: BTreeMap<i32, Fd> = it.into_iter().collect();
        let mut t = Self { map, free: 0 };
        t.free = t.lowest_free(0);
        t
    }
}

impl<'a> IntoIterator for &'a FdTable {
    type Item = (&'a i32, &'a Fd);
    type IntoIter = Iter<'a, i32, Fd>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(file: u64) -> Fd {
        Fd { file, cloexec: false }
    }

    #[test]
    fn the_lowest_free_number_follows_inserts_and_removes() {
        let mut t = FdTable::default();
        for fd in 0..5 {
            assert_eq!(t.lowest_free(0), fd);
            t.insert(fd, slot(fd as u64));
        }
        assert_eq!(t.lowest_free(0), 5);
        t.remove(&2);
        assert_eq!(t.lowest_free(0), 2);
        assert_eq!(t.lowest_free(3), 5, "a minimum above the hole");
        t.insert(9, slot(9));
        assert_eq!(t.lowest_free(5), 5);
        t.insert(2, slot(2));
        assert_eq!(t.lowest_free(0), 5);
        t.insert(5, slot(5));
        t.insert(6, slot(6));
        t.insert(7, slot(7));
        t.insert(8, slot(8));
        assert_eq!(t.lowest_free(0), 10, "the run past 9 is skipped");
        assert_eq!(t.lowest_free(-3), 10);
        t.remove(&0);
        t.remove(&0);
        assert_eq!(t.lowest_free(0), 0);
        let copy: FdTable = t.iter().map(|(&k, &v)| (k, v)).collect();
        assert_eq!(copy.lowest_free(0), 0);
        assert_eq!(copy.len(), 9);
    }

    #[test]
    fn many_descriptors_stay_cheap() {
        let mut t = FdTable::default();
        for i in 0..200_000 {
            let fd = t.lowest_free(0);
            assert_eq!(fd, i);
            t.insert(fd, slot(0));
        }
        for fd in (0..200_000).step_by(2) {
            t.remove(&fd);
        }
        for i in 0..100_000 {
            let fd = t.lowest_free(0);
            assert_eq!(fd, 2 * i);
            t.insert(fd, slot(0));
        }
        assert_eq!(t.lowest_free(0), 200_000);
    }

    #[test]
    fn limits_as_linux_checks_them() {
        assert_eq!(NoFile::default(), NoFile { soft: 1024, hard: 524_288 });
        assert_eq!(NoFile::new(10, 9), Err(crate::errno::EINVAL));
        assert_eq!(NoFile::new(0, NR_OPEN + 1), Err(crate::errno::EPERM));
        assert_eq!(NoFile::new(u64::MAX, u64::MAX), Err(crate::errno::EPERM));
        assert_eq!(NoFile::new(NR_OPEN, NR_OPEN).map(NoFile::end), Ok(1 << 20));
        assert_eq!(NoFile::new(0, 0).map(NoFile::end), Ok(0));
    }
}
