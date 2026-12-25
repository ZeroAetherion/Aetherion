//! An object number names one object for as long as the volume is mounted.
//!
//! Capabilities (`Object::File`), open descriptions, page caches, record
//! locks and the backings of mapped programs all name an object by its
//! number and outlive a change that failed. So a change that fails in its
//! middle, and a rollback of the whole volume, may take away the objects
//! created since the last commit, but never hand out their numbers again.
//! After a restart nothing that named them is left: a number no commit
//! stored may then come back.

use super::*;
use crate::IoError;
use crate::service::{ServiceError, Volume, open};
use cherub_cap::{CapId, Rights};
use ophanim_agent::{AgentId, Budget, Registry};

/// A RAM disk one chosen request of which fails (every other one succeeds,
/// the next one included).
struct Faulty {
    disk: MemDisk,
    /// Fail the read / write after this many more.
    read: Option<u32>,
    write: Option<u32>,
}

/// What the failing request answers.
const BROKEN: IoError = IoError::Device(7);

fn due(left: &mut Option<u32>) -> Result<(), IoError> {
    match left {
        Some(0) => {
            *left = None;
            Err(BROKEN)
        }
        Some(n) => {
            *n -= 1;
            Ok(())
        }
        None => Ok(()),
    }
}

impl BlockDevice for Faulty {
    fn block_count(&self) -> u64 {
        self.disk.block_count()
    }
    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        due(&mut self.read)?;
        self.disk.read_blocks(start, buf)
    }
    fn write_blocks(&mut self, start: u64, data: &[u8]) -> Result<(), IoError> {
        due(&mut self.write)?;
        self.disk.write_blocks(start, data)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.disk.flush()
    }
}

type Fs = AetherionFs<Faulty>;

/// How the open transaction is thrown away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// A write finds no free block.
    NoSpace,
    /// A write into the middle of an extent one bit of which is wrong.
    Corrupt,
    /// The device refuses to write a block.
    WriteError,
    /// The device refuses to read the extent a write changes a part of.
    ReadError,
    /// The whole volume goes back to a snapshot.
    Rollback,
}

const VICTIM: &str = "/victim";
const VICTIM_LEN: usize = 100_000;

/// A volume with one committed file and a snapshot of it.
fn volume() -> Fs {
    let mut disk = MemDisk::new(1024);
    AetherionFs::format(&mut disk, [9; 16]).unwrap();
    let mut fs = AetherionFs::mount(Faulty { disk, read: None, write: None }, KEY).unwrap();
    fs.write_file(VICTIM, &data(6, VICTIM_LEN)).unwrap();
    fs.commit().unwrap();
    fs.snapshot("s").unwrap();
    fs
}

/// Make the open transaction go away in the way `how` says; the disk is as
/// good as before afterwards.
fn lose(fs: &mut Fs, how: How) {
    let victim = fs.lookup(VICTIM).unwrap();
    let patch = |fs: &mut Fs| fs.write(victim, 70_000, b"patch");
    match how {
        How::NoSpace => {
            // More than the whole volume: what counts as used may be garbage,
            // which such a write collects first.
            let more = (fs.info().total_blocks + 8) as usize * crate::BLOCK_SIZE;
            assert_eq!(fs.write(victim, 1 << 20, &data(77, more)), Err(FsError::NoSpace));
        }
        How::Corrupt => {
            let (block, _) = fs.locate(victim, 70_000).unwrap().unwrap();
            fs.device_mut().disk.corrupt(block + 3, 11, 0x80);
            assert!(matches!(patch(fs), Err(FsError::Corrupt { .. })));
            fs.device_mut().disk.corrupt(block + 3, 11, 0x80);
        }
        How::WriteError => {
            fs.device_mut().write = Some(0);
            assert_eq!(patch(fs), Err(FsError::Io(BROKEN)));
        }
        How::ReadError => {
            fs.device_mut().read = Some(0);
            assert_eq!(patch(fs), Err(FsError::Io(BROKEN)));
        }
        How::Rollback => {
            fs.rollback("s").unwrap();
        }
    }
    assert_eq!((fs.device_mut().read, fs.device_mut().write), (None, None), "the failure happened");
}

/// Objects of every kind made and not committed go with the transaction;
/// their numbers name nothing from then on.
fn numbers_are_not_handed_out_twice(how: How) {
    let mut fs = volume();
    let mine = fs.write_file("/mine", b"mine").unwrap();
    let gone = [mine, fs.mkdir("/dir").unwrap(), fs.create("/dir/f").unwrap(), fs.symlink("/link", "/mine").unwrap()];
    lose(&mut fs, how);
    for p in ["/mine", "/dir", "/link"] {
        assert_eq!(fs.stat(p), Err(FsError::NotFound), "{how:?}: {p} went with the transaction");
    }
    let made = [
        fs.write_file("/theirs", b"theirs").unwrap(),
        fs.mkdir("/their-dir").unwrap(),
        fs.create("/their-dir/f").unwrap(),
        fs.symlink("/their-link", "/theirs").unwrap(),
    ];
    for n in made {
        assert!(
            !gone.contains(&n),
            "{how:?}: object number {n} handed out a second time (before {gone:?}, now {made:?})"
        );
    }
    let mut buf = [0; 16];
    for n in gone {
        assert_eq!(fs.stat_obj(n), Err(FsError::NotFound), "{how:?}");
        assert_eq!(fs.read(n, 0, &mut buf), Err(FsError::NotFound), "{how:?}");
        assert_eq!(fs.write(n, 0, b"old handle"), Err(FsError::NotFound), "{how:?}");
        assert_eq!(fs.truncate(n, 0), Err(FsError::NotFound), "{how:?}");
    }
    assert_eq!(fs.read_file("/theirs").unwrap(), b"theirs");
    assert_eq!(fs.read_file(VICTIM).unwrap(), data(6, VICTIM_LEN), "{how:?}: committed bytes untouched");
    assert_eq!(fs.scrub().unwrap().corrupt, Vec::<u64>::new());
}

#[test]
fn no_number_twice_after_a_write_without_a_free_block() {
    numbers_are_not_handed_out_twice(How::NoSpace);
}

#[test]
fn no_number_twice_after_a_damaged_block() {
    numbers_are_not_handed_out_twice(How::Corrupt);
}

#[test]
fn no_number_twice_after_a_device_write_error() {
    numbers_are_not_handed_out_twice(How::WriteError);
}

#[test]
fn no_number_twice_after_a_device_read_error() {
    numbers_are_not_handed_out_twice(How::ReadError);
}

#[test]
fn no_number_twice_after_a_volume_rollback() {
    numbers_are_not_handed_out_twice(How::Rollback);
}

/// Many failures of every kind, commits between some of them: every number
/// of the whole mount is a new one.
#[test]
fn no_number_twice_over_many_failures() {
    let mut fs = volume();
    let mut seen = BTreeSet::from([ROOT_OBJECT, fs.lookup(VICTIM).unwrap()]);
    let hows = [How::NoSpace, How::Corrupt, How::WriteError, How::ReadError, How::Rollback];
    for round in 0..40u64 {
        for k in 0..=round % 5 {
            let n = fs.create(&format!("/r{round}-{k}")).unwrap();
            assert!(seen.insert(n), "round {round}: object number {n} handed out a second time");
        }
        if round % 3 == 0 {
            fs.commit().unwrap();
        }
        lose(&mut fs, hows[(data(round, 1)[0] % 5) as usize]);
    }
}

/// The commit after a failure stores the counter as it stands, whether or not
/// anything was created in between: the numbers stay used after a remount.
#[test]
fn the_next_commit_stores_the_counter() {
    for how in [How::NoSpace, How::Corrupt, How::WriteError, How::ReadError, How::Rollback] {
        for create in [false, true] {
            let mut fs = volume();
            let gone = fs.create("/mine").unwrap().max(fs.create("/more").unwrap());
            lose(&mut fs, how);
            let theirs = if create { fs.create("/theirs").unwrap() } else { gone };
            let victim = fs.lookup(VICTIM).unwrap();
            fs.write(victim, 0, b"a change to commit").unwrap();
            fs.commit().unwrap();
            let stored = fs.superblock().next_object;
            assert!(stored > gone.max(theirs), "{how:?}, a file made {create}: {stored} stored, {gone} was handed out");
            let mut fs = AetherionFs::mount(fs.unmount().unwrap(), KEY).unwrap();
            let next = fs.create("/after").unwrap();
            assert!(next > gone.max(theirs), "{how:?}, a file made {create}: {next} after the remount, {gone} before");
        }
    }
}

/// *Control.* Power lost after a failure and before the next commit: the
/// volume mounts as it was last committed, whole. Numbers no commit stored may
/// come back then (nothing that named them outlives the machine).
#[test]
fn power_loss_after_a_failure_leaves_the_last_commit() {
    let mut disk = MemDisk::new(1024).with_write_cache();
    AetherionFs::format(&mut disk, [9; 16]).unwrap();
    let mut fs = AetherionFs::mount(Faulty { disk, read: None, write: None }, KEY).unwrap();
    fs.write_file(VICTIM, &data(6, VICTIM_LEN)).unwrap();
    fs.commit().unwrap();
    let committed = tree_state(&mut fs);
    for keep in [0usize, 1, 2] {
        fs.create("/mine").unwrap();
        lose(&mut fs, How::Corrupt);
        fs.write_file("/theirs", &data(3, 9000)).unwrap();
        let disk = fs.device().disk.power_loss(|i| keep == 1 || (keep == 2 && i % 2 == 0));
        let mut after = AetherionFs::mount(disk, KEY).unwrap();
        assert_eq!(tree_state(&mut after), committed, "keep {keep}");
        after.write_file("/new", b"new").unwrap();
        after.commit().unwrap();
        assert_eq!(remount(after).read_file("/new").unwrap(), b"new");
        fs.abort();
    }
}

/// A file unlinked while open and lost with the transaction still counts as
/// held: its last close must not remove whatever was created since.
#[test]
fn the_last_close_of_a_lost_file_removes_nothing_of_others() {
    for how in [How::NoSpace, How::Corrupt, How::WriteError, How::ReadError] {
        let mut fs = volume();
        let mine = fs.create("/mine").unwrap();
        fs.unlink_with("/mine", &|o| o == mine).unwrap();
        lose(&mut fs, how);
        let theirs = fs.write_file("/theirs", b"theirs").unwrap();
        // What the close itself answers is not judged, only what it leaves.
        let closed = fs.release(mine);
        assert_eq!(
            fs.read_file("/theirs"),
            Ok(b"theirs".to_vec()),
            "{how:?}: the close of {mine} answered {closed:?} and took object {theirs}"
        );
        fs.commit().unwrap();
        assert_eq!(fs.read_file("/theirs").unwrap(), b"theirs", "{how:?}");
        assert_eq!(fs.scrub().unwrap().corrupt, Vec::<u64>::new());
    }
}

// ----------------------------------------------------------------------
// Behind capabilities
// ----------------------------------------------------------------------

struct Served {
    reg: Registry,
    init: AgentId,
    app: AgentId,
    vol: Volume<Faulty>,
    root: CapId,
    /// The app's capability for `/box` alone.
    scope: CapId,
}

fn served() -> Served {
    let mut vol = Volume::new(1, volume());
    let mut reg = Registry::new();
    let init = reg.bootstrap("init", Budget::unlimited()).unwrap();
    let auth = reg.agent(init).unwrap().self_cap();
    let (app, _) = reg.spawn(init, auth, "app", Budget::ZERO, Rights::READ).unwrap();
    let root = vol.grant(&mut reg, init, Rights::ALL).unwrap();
    vol.mkdir(&mut reg, init, root, "/box").unwrap();
    vol.sync(&mut reg, init, root).unwrap();
    // `volume`'s snapshot has no `/box`: the one a rollback goes to does.
    vol.fs().delete_snapshot("s").unwrap();
    vol.fs().snapshot("s").unwrap();
    let dir = vol.fs().lookup("/box").unwrap();
    let scope = reg.derive_scope(init, root, app, dir, Rights::READ | Rights::WRITE).unwrap();
    Served { reg, init, app, vol, root, scope }
}

/// A program confined to `/box` holds a file capability for a file that went
/// with a failed change. Another agent then makes a file outside: the old
/// capability answers `NotFound` to everything and reaches nothing.
fn an_old_capability_names_nothing(how: How) {
    let mut w = served();
    let (reg, vol) = (&mut w.reg, &mut w.vol);
    let rw = open::READ | open::WRITE;
    let mine = vol.open(reg, w.app, w.scope, "/box/mine", rw | open::CREATE).unwrap();
    vol.write(reg, w.app, mine, 0, b"mine").unwrap();
    lose(vol.fs(), how);
    assert_eq!(vol.stat(reg, w.app, w.scope, "/box/mine").map(|_| ()), Err(FsError::NotFound.into()));
    let theirs = vol.open(reg, w.init, w.root, "/theirs", rw | open::CREATE).unwrap();
    vol.write(reg, w.init, theirs, 0, b"their secret").unwrap();
    assert_eq!(vol.open(reg, w.app, w.scope, "/theirs", open::READ).map(|_| ()), Err(ServiceError::OutOfScope));
    let mut buf = [0u8; 32];
    let gone = ServiceError::Fs(FsError::NotFound);
    let read = vol.read(reg, w.app, mine, 0, &mut buf);
    assert_eq!(read, Err(gone), "{how:?}: read {:?}", String::from_utf8_lossy(&buf[..read.unwrap_or(0)]));
    assert_eq!(vol.fstat(reg, w.app, mine).map(|s| s.size), Err(gone), "{how:?}");
    assert_eq!(vol.write(reg, w.app, mine, 0, b"overwritten!"), Err(gone), "{how:?}");
    assert_eq!(vol.truncate(reg, w.app, mine, 0), Err(gone), "{how:?}");
    assert_eq!(vol.close(reg, w.app, mine), Ok(()), "{how:?}");
    let n = vol.read(reg, w.init, theirs, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"their secret", "{how:?}");
    vol.sync(reg, w.init, w.root).unwrap();
    assert_eq!(vol.fs().read_file("/theirs").unwrap(), b"their secret", "{how:?}");
    assert_eq!(vol.fs().read_file(VICTIM).unwrap(), data(6, VICTIM_LEN), "{how:?}");
}

#[test]
fn an_old_capability_names_nothing_after_a_write_without_a_free_block() {
    an_old_capability_names_nothing(How::NoSpace);
}

#[test]
fn an_old_capability_names_nothing_after_a_damaged_block() {
    an_old_capability_names_nothing(How::Corrupt);
}

#[test]
fn an_old_capability_names_nothing_after_a_device_error() {
    an_old_capability_names_nothing(How::WriteError);
    an_old_capability_names_nothing(How::ReadError);
}

#[test]
fn an_old_capability_names_nothing_after_a_volume_rollback() {
    an_old_capability_names_nothing(How::Rollback);
}

/// *Control.* The same without a failure: the capability goes on naming its
/// own file, and only that.
#[test]
fn control_a_capability_names_its_own_file() {
    let mut w = served();
    let (reg, vol) = (&mut w.reg, &mut w.vol);
    let rw = open::READ | open::WRITE;
    let mine = vol.open(reg, w.app, w.scope, "/box/mine", rw | open::CREATE).unwrap();
    vol.write(reg, w.app, mine, 0, b"mine").unwrap();
    let theirs = vol.open(reg, w.init, w.root, "/theirs", rw | open::CREATE).unwrap();
    vol.write(reg, w.init, theirs, 0, b"their secret").unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(vol.read(reg, w.app, mine, 0, &mut buf), Ok(4));
    assert_eq!(&buf[..4], b"mine");
    vol.write(reg, w.app, mine, 0, b"MINE").unwrap();
    assert_eq!(vol.fs().read_file("/theirs").unwrap(), b"their secret");
    assert_eq!(vol.fs().read_file("/box/mine").unwrap(), b"MINE");
}

/// *Control.* After the failure and before anybody creates a file the old
/// capability already answers `NotFound`: that is what it goes on answering.
#[test]
fn control_a_lost_file_answers_not_found() {
    for how in [How::NoSpace, How::Corrupt, How::WriteError, How::ReadError, How::Rollback] {
        let mut w = served();
        let (reg, vol) = (&mut w.reg, &mut w.vol);
        let flags = open::READ | open::WRITE | open::CREATE;
        let mine = vol.open(reg, w.app, w.scope, "/box/mine", flags).unwrap();
        lose(vol.fs(), how);
        let gone = ServiceError::Fs(FsError::NotFound);
        assert_eq!(vol.read(reg, w.app, mine, 0, &mut [0; 8]), Err(gone), "{how:?}");
        assert_eq!(vol.fstat(reg, w.app, mine).map(|_| ()), Err(gone), "{how:?}");
        assert_eq!(vol.write(reg, w.app, mine, 0, b"x"), Err(gone), "{how:?}");
        assert_eq!(vol.truncate(reg, w.app, mine, 0), Err(gone), "{how:?}");
        assert_eq!(vol.close(reg, w.app, mine), Ok(()), "{how:?}");
    }
}
