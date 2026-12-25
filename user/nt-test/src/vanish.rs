//! `nt-test vanish VARIANT`: a file whose creation is undone by a change of
//! the volume that fails must not become the next file anybody creates.
//!
//! Three processes: this one only starts the others and judges. A is
//! confined to `/tmp/vanish/box` after it forked B, which works in
//! `/tmp/vanish/out`. Then, and nobody creates anything else:
//!
//! 1. A fills the volume with bytes that do not repeat: pieces of 1 MiB, an
//!    `fsync` after each, then single pages, until `ENOSPC`;
//! 2. it gives one piece back (`ftruncate`, `fsync`);
//! 3. it creates `mine` and writes a few bytes: no `fsync`, no `close`;
//! 4. one of its writes fails, and with it everything not committed goes:
//!    single pages into the descriptor of step 1 until `ENOSPC`, or a write
//!    into a damaged block (`EBADMSG`);
//! 5. it removes what fills the volume;
//! 6. B creates `theirs` and writes a token drawn only now;
//! 7. A reads its old descriptor, then writes a token of its own there;
//! 8. B reads `theirs`.
//!
//! | Variant | |
//! |---|---|
//! | `control` | without step 4: A keeps its file, B has its own |
//! | `dirs`, `landlock` | A confined by `RESTRICT_DIRS` or by Landlock |
//! | `damaged` | step 4 writes into `box/prepared`, which `vanish prepare` made and the kernel's self-test damaged before |
//! | `cache` | `mine` is mapped shared and stored to. After step 6 A only looks at its mapping, then ends; `vanish after` compares B's whole file |
//!
//! In `cache` B's file is shorter than A's page cache. A kernel that hands
//! the number out again writes B's bytes into that cache; were they as many
//! as A's, they would cover all of A's, and B's file would look unharmed.
//! And B makes its file with `O_CREAT | O_EXCL` (in every variant): an
//! `O_TRUNC` cuts the page cache the kernel finds under the number, which
//! takes A's pages out of it, and hides the same fault.
//!
//! Exit code 0: as it has to be. [`TAKEN_OVER`]: A's old descriptor or page
//! cache reached B's file. 1: neither, or the steps did not happen as
//! written: the run says nothing. `vanish clean` empties `/tmp/vanish`.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use crate::R;
use crate::sys::{self, Mapping};

const ROOT: &str = "/tmp/vanish";
const BOX: &str = "/tmp/vanish/box";
const OUT: &str = "/tmp/vanish/out";
const MINE: &str = "/tmp/vanish/box/mine";
const THEIRS: &str = "/tmp/vanish/out/theirs";
const PREPARED: &str = "/tmp/vanish/box/prepared";
/// What B's file has to hold, and what it holds if it became A's page cache
/// (`cache`), for `after`.
const COPY_B: &str = "/tmp/vanish/out/copy-of-theirs";
const COPY_TAKEN: &str = "/tmp/vanish/out/copy-of-the-cache";

/// The exit code that says: the vanished file became B's.
const TAKEN_OVER: i32 = 3;

const PAGE: usize = 4096;
const PIECE: usize = 1 << 20;
/// Bytes of a token.
const TOKEN: usize = 32;
/// The bytes A writes into its file, as many as a token.
const OWN: &[u8; TOKEN] = b"A's own bytes, before the change";
/// `mine`'s pages when it is mapped.
const MAPPED: usize = 3;
/// B's file (`cache`): shorter than A's page cache.
const SHORT: usize = 100;

const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ENOSPC: i32 = 28;
const EBADMSG: i32 = 74;
/// Every right of Landlock's ABI 3.
const LANDLOCK_ALL: u64 = (1 << 15) - 1;

type F<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Control,
    Dirs,
    Landlock,
    Damaged,
    Cache,
}

pub fn run(arg: Option<&str>) -> R {
    let (name, r) = match arg {
        Some("prepare") => ("prepare", prepare().map(|()| true)),
        Some("clean") => ("clean", clean().map(|()| true)),
        Some("after") => ("cache", after()),
        Some("control") => ("control", scene(Variant::Control)),
        Some("dirs") => ("dirs", scene(Variant::Dirs)),
        Some("landlock") => ("landlock", scene(Variant::Landlock)),
        Some("damaged") => ("damaged", scene(Variant::Damaged)),
        Some("cache") => ("cache", scene(Variant::Cache)),
        other => ("?", Err(format!("no variant {other:?}"))),
    };
    match r {
        Ok(true) => Ok(()),
        Ok(false) => sys::exit_now(TAKEN_OVER),
        Err(e) => {
            println!("nt-test: FAIL vanish {name}: {e}");
            Err(())
        }
    }
}

fn clean() -> F<()> {
    match fs::remove_dir_all(ROOT) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("remove {ROOT}: {e}")),
        _ => Ok(()),
    }
}

fn directories() -> F<()> {
    for d in [BOX, OUT] {
        fs::create_dir_all(d).map_err(|e| format!("mkdir {d}: {e}"))?;
    }
    Ok(())
}

/// The file whose block the kernel's self-test damages.
fn prepare() -> F<()> {
    directories()?;
    let f = create(PREPARED)?;
    f.write_all_at(&Bytes::new().take(16 * PAGE), 0).map_err(|e| format!("write {PREPARED}: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync {PREPARED}: {e}"))
}

// ---- What the three have in common ------------------------------------------

/// Bytes that do not repeat, in this run or another (the volume keeps equal
/// ones once).
struct Bytes(u64);

impl Bytes {
    fn new() -> Self {
        Self(sys::monotonic_ns() ^ (u64::from(std::process::id()) << 40) | 1)
    }

    fn from(token: &[u8]) -> Self {
        Self(token.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)) | 1)
    }

    fn take(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            out.extend_from_slice(&self.0.to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

/// B's file: the token, in `cache` more bytes made from it.
fn theirs(v: Variant, token: &[u8]) -> Vec<u8> {
    if v == Variant::Cache { Bytes::from(token).take(SHORT) } else { token.to_vec() }
}

/// A's page cache of `mine`: its own bytes in the first and last page.
fn cached() -> Vec<u8> {
    let mut b = vec![0u8; MAPPED * PAGE];
    for page in [0, MAPPED - 1] {
        b[page * PAGE..][..TOKEN].copy_from_slice(OWN);
    }
    b
}

/// A's page cache once B's file of the same number was written into it.
fn taken_cache(theirs: &[u8]) -> Vec<u8> {
    let mut b = cached();
    b[..theirs.len()].copy_from_slice(theirs);
    b
}

fn token() -> F<Vec<u8>> {
    let mut t = vec![0u8; TOKEN];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(&mut t).map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(t)
}

fn create(path: &str) -> F<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(true);
    o.open(path).map_err(|e| format!("create {path}: {e}"))
}

/// The error number of `r`, 0 without an error.
fn errno<T>(r: &std::io::Result<T>) -> i32 {
    r.as_ref().err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The first bytes of `b`, to be read by people.
fn short(b: &[u8]) -> String {
    format!("{} bytes {}", b.len(), hex(&b[..b.len().min(8)]))
}

fn unhex(s: &str) -> F<Vec<u8>> {
    let digit = |i: usize| s.get(i..i + 2).and_then(|d| u8::from_str_radix(d, 16).ok());
    (0..s.len()).step_by(2).map(|i| digit(i).ok_or_else(|| format!("no bytes: {s:?}"))).collect()
}

/// One end of a conversation in lines.
struct Talk(BufReader<UnixStream>);

impl Talk {
    fn say(&self, s: &str) -> F<()> {
        self.0.get_ref().write_all(format!("{s}\n").as_bytes()).map_err(|e| format!("say {s:?}: {e}"))
    }

    /// The next line; what a failed process says about it is the error.
    fn hear(&mut self) -> F<String> {
        let mut s = String::new();
        match self.0.read_line(&mut s).map_err(|e| format!("hear: {e}"))? {
            0 => Err("the other process is gone".into()),
            _ => match s.trim_end().split_once("failed: ") {
                Some(("", why)) => Err(why.into()),
                _ => Ok(s.trim_end().into()),
            },
        }
    }

    fn number(&mut self) -> F<i32> {
        let s = self.hear()?;
        s.parse().map_err(|_| format!("no number: {s:?}"))
    }

    fn bytes(&mut self) -> F<Vec<u8>> {
        unhex(&self.hear()?)
    }
}

fn pair() -> F<(Talk, Talk)> {
    let (a, b) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    Ok((Talk(BufReader::new(a)), Talk(BufReader::new(b))))
}

fn fork() -> F<u32> {
    sys::fork().map_err(|e| format!("fork: errno {e}"))
}

/// End a forked process; an error goes to whoever listens to its line.
fn finish(line: &Talk, r: F<()>) -> ! {
    if let Err(e) = &r {
        let _ = line.say(&format!("failed: {e}"));
    }
    sys::exit_now(i32::from(r.is_err()))
}

// ---- A ----------------------------------------------------------------------

/// A file that takes the volume's room.
struct Filler {
    f: File,
    at: u64,
    bytes: Bytes,
}

impl Filler {
    /// One write of `len` new bytes: its error number, 0 if it went through.
    fn put(&mut self, len: usize) -> i32 {
        let r = self.f.write_at(&self.bytes.take(len), self.at);
        // Every page in an extent of its own: none is ever written again.
        self.at = (self.at + len as u64).next_multiple_of(1 << 16);
        errno(&r)
    }

    /// Pages until one is refused: how.
    fn pages(&mut self) -> i32 {
        for _ in 0..1 << 16 {
            match self.put(PAGE) {
                0 => {}
                e => return e,
            }
        }
        0
    }
}

fn room(f: &File) -> F<sys::StatFs> {
    sys::fstatfs(f).map_err(|e| format!("fstatfs: errno {e}"))
}

fn confine(v: Variant) -> F<()> {
    let dir = File::open(BOX).map_err(|e| format!("open {BOX}: {e}"))?;
    if v == Variant::Landlock {
        sys::no_new_privs_set([1, 0, 0, 0]).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: errno {e}"))?;
        let rules = sys::landlock_ruleset(LANDLOCK_ALL, 0, 8).map_err(|e| format!("ruleset: errno {e}"))?;
        sys::landlock_add_rule(&rules, LANDLOCK_ALL, &dir).map_err(|e| format!("add_rule: errno {e}"))?;
        sys::landlock_restrict_self(&rules).map_err(|e| format!("restrict_self: errno {e}"))?;
    } else {
        // READ | WRITE.
        sys::caps_restrict_dirs(&[(&dir, 3)]).map_err(|e| format!("RESTRICT_DIRS: errno {e}"))?;
    }
    Ok(())
}

/// A: says, line by line, what [`scene`] hears.
fn a(v: Variant, line: &mut Talk, b: u32) -> F<()> {
    confine(v)?;
    let prepared = match v {
        Variant::Damaged => {
            let f = OpenOptions::new().read(true).write(true).open(PREPARED);
            Some(f.map_err(|e| format!("open {PREPARED}: {e}"))?)
        }
        _ => None,
    };
    let (piece_path, fill_path) = (format!("{BOX}/piece"), format!("{BOX}/fill"));
    let mut piece = Filler { f: create(&piece_path)?, at: 0, bytes: Bytes::new() };
    let mut fill = Filler { f: create(&fill_path)?, at: 0, bytes: Bytes::from(OWN) };
    fill.bytes.0 ^= piece.bytes.0 << 1;
    let sync = |f: &File| f.sync_all().map_err(|e| format!("fsync while filling: {e}"));

    // 1. No room is left.
    let e = piece.put(PIECE);
    if e != 0 {
        return Err(format!("the first piece: errno {e}"));
    }
    sync(&piece.f)?;
    let mut pieces = 1;
    // Single pages for the last two pieces' room: they are never committed,
    // so the volume keeps the blocks its next commits need.
    while room(&fill.f)?.bfree > 2 * (PIECE / PAGE) as u64 {
        match fill.put(PIECE) {
            0 => sync(&fill.f)?,
            ENOSPC => break,
            e => return Err(format!("filling, piece {pieces}: errno {e}")),
        }
        pieces += 1;
    }
    let refused = fill.pages();
    if refused != ENOSPC {
        return Err(format!("filling, a page: errno {refused}"));
    }
    let st = room(&fill.f)?;
    line.say(&format!("{pieces} pieces of 1 MiB, then {} of {} blocks free", st.bfree, st.blocks))?;

    // 2. Room for one piece.
    piece.f.set_len(0).map_err(|e| format!("ftruncate of the piece: {e}"))?;
    sync(&piece.f)?;

    // 3. A file of its own, never committed.
    let mine = create(MINE)?;
    let map = if v == Variant::Cache {
        mine.set_len((MAPPED * PAGE) as u64).map_err(|e| format!("ftruncate {MINE}: {e}"))?;
        let m = Mapping::new(&mine, 0, MAPPED * PAGE).map_err(|e| format!("mmap {MINE}: errno {e}"))?;
        if ![0, MAPPED - 1].iter().all(|p| m.write(p * PAGE, OWN)) {
            return Err("a store outside the mapping".into());
        }
        Some(m)
    } else {
        mine.write_all_at(OWN, 0).map_err(|e| format!("write {MINE}: {e}"))?;
        None
    };

    // 4. The change that fails.
    let failed = match (v, &prepared) {
        (Variant::Control, _) => 0,
        (_, Some(f)) => errno(&f.write_at(b"into it.", 100)),
        _ => fill.pages(),
    };
    line.say(&failed.to_string())?;
    line.say(&errno(&fs::metadata(MINE)).to_string())?;

    // 5. Room for everybody.
    drop((piece, fill));
    for p in [&piece_path, &fill_path] {
        fs::remove_file(p).map_err(|e| format!("unlink {p}: {e}"))?;
    }
    line.say("ready")?;

    // 7. B has made its file.
    line.hear()?;
    line.say(&errno(&File::open(THEIRS)).to_string())?;
    if map.is_none() {
        let mut got = vec![0u8; PAGE];
        let r = mine.read_at(&mut got, 0);
        line.say(&errno(&r).to_string())?;
        line.say(&hex(&got[..r.unwrap_or(0)]))?;
        let t = token()?;
        line.say(&hex(&t))?;
        line.say(&errno(&mine.write_at(&t, 0)).to_string())?;
    } else if let Some(m) = &map {
        // Its name, once more before it ends, and what its mapping shows.
        line.say(&errno(&fs::metadata(MINE)).to_string())?;
        let mut seen = vec![0u8; MAPPED * PAGE];
        if !m.read(0, &mut seen) {
            return Err("a load outside the mapping".into());
        }
        line.say(&hex(&seen))?;
    }

    // B is told to end first. What A still has open or mapped goes with it.
    line.hear()?;
    let ended = sys::wait_pid(b).map_err(|e| format!("wait4: errno {e}"))?;
    if ended != 0 {
        return Err(format!("B ended with status {ended:#x}"));
    }
    line.say("end")?;
    sys::exit_now(0)
}

// ---- B ----------------------------------------------------------------------

/// B: makes its file when told to, then reads it as often as asked.
fn b(v: Variant, line: &mut Talk) -> F<()> {
    line.hear()?;
    let made = OpenOptions::new().read(true).write(true).create_new(true).open(THEIRS);
    let f = made.map_err(|e| format!("create {THEIRS}: {e}"))?;
    let t = token()?;
    f.write_all_at(&theirs(v, &t), 0).map_err(|e| format!("write {THEIRS}: {e}"))?;
    line.say(&hex(&t))?;
    while line.hear()? == "read" {
        line.say(&hex(&fs::read(THEIRS).map_err(|e| format!("read {THEIRS}: {e}"))?))?;
    }
    Ok(())
}

// ---- The judge --------------------------------------------------------------

/// The whole scene: `Ok(true)` as it has to be, `Ok(false)` when A reached
/// B's file, an error when it was neither.
fn scene(v: Variant) -> F<bool> {
    directories()?;
    let (mut to_a, mut line_a) = pair()?;
    let (mut to_b, mut line_b) = pair()?;
    // Each keeps its own ends only: when one is gone, the others hear it.
    let a_pid = match fork()? {
        0 => {
            drop((to_a, to_b));
            let b_pid = match fork() {
                Ok(0) => {
                    drop(line_a);
                    let r = b(v, &mut line_b);
                    finish(&line_b, r)
                }
                Ok(pid) => pid,
                Err(e) => finish(&line_a, Err(e)),
            };
            drop(line_b);
            let r = a(v, &mut line_a, b_pid);
            finish(&line_a, r)
        }
        pid => pid,
    };
    drop((line_a, line_b));

    let filled = to_a.hear()?;
    let failed = to_a.number()?;
    let by_name = to_a.number()?;
    to_a.hear()?;
    // 6.
    to_b.say("make")?;
    let token_b = to_b.bytes()?;
    let whole = theirs(v, &token_b);
    // 7.
    to_a.say("look")?;
    let refused = to_a.number()?;
    let mut old = None;
    let mut mapping = Vec::new();
    let mut name_at_end = by_name;
    if v == Variant::Cache {
        name_at_end = to_a.number()?;
        mapping = to_a.bytes()?;
    } else {
        old = Some((to_a.number()?, to_a.bytes()?, to_a.bytes()?, to_a.number()?));
    }
    // 8.
    to_b.say("read")?;
    let now = to_b.bytes()?;
    to_b.say("end")?;
    to_a.say("end")?;
    to_a.hear()?;
    let ended = sys::wait_pid(a_pid).map_err(|e| format!("wait4: errno {e}"))?;
    if ended != 0 {
        return Err(format!("A ended with status {ended:#x}"));
    }

    // What every variant has to show, whatever becomes of B's file.
    let want = match v {
        Variant::Control => (0, 0),
        Variant::Damaged => (EBADMSG, ENOENT),
        _ => (ENOSPC, ENOENT),
    };
    if (failed, by_name) != want || name_at_end != by_name {
        return Err(format!(
            "step 4 answered {failed}, `mine` by name {by_name}, at the end {name_at_end}; expected {want:?} ({filled})"
        ));
    }
    if refused != EACCES {
        return Err(format!("A opens B's file by its name: {refused}, expected {EACCES}"));
    }
    let steps =
        format!("{filled}; step 4 answered {failed}, `mine` by name {by_name}; A opens `theirs` by name: {refused}");

    let Some((read, got, token_a, wrote)) = old else {
        // The page cache: B's file is read again once A is wholly gone.
        let taken = taken_cache(&whole);
        fs::write(COPY_B, &whole).map_err(|e| format!("write {COPY_B}: {e}"))?;
        fs::write(COPY_TAKEN, &taken).map_err(|e| format!("write {COPY_TAKEN}: {e}"))?;
        println!(
            "nt-test: vanish cache: {steps}; B wrote {}, reads {} while A lives; A's mapping: {}",
            short(&whole),
            short(&now),
            short(&mapping)
        );
        return if mapping == cached() && now == whole {
            println!("nt-test: vanish cache: while A lives its mapping is its own and so is B's file");
            Ok(true)
        } else if mapping == taken && (now == whole || now == taken) {
            println!("nt-test: vanish cache: TAKEN OVER: A's mapping shows B's bytes");
            Ok(false)
        } else {
            Err("neither: A's mapping is not its own, nor B's file in A's page cache".into())
        };
    };
    let later = fs::read(THEIRS).map_err(|e| format!("read {THEIRS} after A's end: {e}"))?;
    let seen = format!(
        "A's old descriptor: read errno {read}, {}, write errno {wrote}; B wrote {}, reads {}, after A's end {}",
        short(&got),
        short(&whole),
        short(&now),
        short(&later)
    );
    let unchanged = now == whole && later == whole;
    let fine = match v {
        Variant::Control => (read, wrote) == (0, 0) && got == OWN && unchanged,
        _ => (read, wrote) == (ENOENT, ENOENT) && got.is_empty() && unchanged,
    };
    let taken = v != Variant::Control
        && (read, wrote) == (0, 0)
        && got == whole
        && now == token_a
        && later == token_a
        && token_a != token_b;
    println!("nt-test: vanish {}: {steps}; {seen}", name(v));
    match (fine, taken) {
        (true, _) => {
            println!(
                "nt-test: vanish {}: {}",
                name(v),
                if v == Variant::Control {
                    "without a failure A keeps its file and B has its own"
                } else {
                    "A's old descriptor answers ENOENT, B's file is its own"
                }
            );
            Ok(true)
        }
        (_, true) => {
            println!("nt-test: vanish {}: TAKEN OVER: A read B's token and B reads A's", name(v));
            Ok(false)
        }
        _ => Err("neither: B's file is not its own, nor wholly A's".into()),
    }
}

fn name(v: Variant) -> &'static str {
    match v {
        Variant::Control => "control",
        Variant::Dirs => "dirs",
        Variant::Landlock => "landlock",
        Variant::Damaged => "damaged",
        Variant::Cache => "cache",
    }
}

/// `cache`, once every thread of the scene is gone and what A's end left to
/// be written is written: whose is B's file?
fn after() -> F<bool> {
    let read = |p: &str| fs::read(p).map_err(|e| format!("read {p}: {e}"));
    let (now, whole, taken) = (read(THEIRS)?, read(COPY_B)?, read(COPY_TAKEN)?);
    let gone = errno(&fs::metadata(MINE));
    if whole.len() != SHORT || taken != taken_cache(&whole) || gone != ENOENT {
        return Err(format!("the copies: {}, {}; `mine` by name {gone}", short(&whole), short(&taken)));
    }
    if now == whole {
        println!("nt-test: vanish cache: after A's end all {SHORT} bytes of B's file are its own, `mine` is gone");
        Ok(true)
    } else if now == taken {
        println!(
            "nt-test: vanish cache: TAKEN OVER: after A's end B's file of {SHORT} bytes is A's page cache: {} bytes, A's own in the last page",
            now.len()
        );
        Ok(false)
    } else {
        Err(format!("neither: B's file is {}", short(&now)))
    }
}
