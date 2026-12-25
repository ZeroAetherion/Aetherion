//! `nt-test cutmap`: a program cuts a file it has mapped `r-x` (pages filled
//! on demand) and touches the mapping: the file's bytes, then zeros, up to
//! the end of its last page, `SIGBUS` past that. The kernel must not trust
//! the size the file had when it was mapped.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use crate::R;
use crate::sys::{self, Mapping};

const PATH: &str = "/tmp/nt-cutmap";
const PAGE: usize = 4096;
const PAGES: usize = 64;
const SIZE: usize = PAGES * PAGE;
/// The file's size once cut, within its second page.
const LEFT: usize = PAGE + 100;

type F<T> = Result<T, String>;

pub fn run() -> R {
    let r = cut();
    let _ = fs::remove_file(PATH);
    match r {
        Ok(()) => {
            println!(
                "nt-test: cutmap: {SIZE} bytes mapped r-x, cut to {LEFT}: its bytes and zeros in 2 pages, SIGBUS past them"
            );
            Ok(())
        }
        Err(e) => {
            println!("nt-test: FAIL cutmap: {e}");
            Err(())
        }
    }
}

fn content() -> Vec<u8> {
    (0..SIZE).map(|i| ((i / PAGE * 31 + i * 7) % 251 + 1) as u8).collect()
}

fn open_rw() -> F<File> {
    OpenOptions::new().read(true).write(true).open(PATH).map_err(|e| format!("open {PATH}: {e}"))
}

/// What a process that reads page `page` of `m` says about it (nothing if it
/// ends first), and its wait status.
fn look(m: &Mapping, page: usize) -> F<(String, i32)> {
    let (mut a, c) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let pid = match sys::fork().map_err(|e| format!("fork: errno {e}"))? {
        0 => {
            use std::io::Write;
            let mut b = vec![0u8; PAGE];
            let inside = m.read(page * PAGE, &mut b);
            let mut want = content();
            want[LEFT..].fill(0);
            let wrong = b.iter().zip(&want[page * PAGE..]).position(|(a, b)| a != b);
            let said = match wrong {
                None if inside => "right".into(),
                other => format!("inside {inside}, first wrong byte {other:?}"),
            };
            sys::exit_now(i32::from((&c).write_all(said.as_bytes()).is_err()))
        }
        pid => pid,
    };
    drop(c);
    let mut said = String::new();
    let heard = a.read_to_string(&mut said);
    let status = sys::wait_pid(pid).map_err(|e| format!("wait4: errno {e}"))?;
    heard.map_err(|e| format!("read: {e}"))?;
    // Without the flag that says a core was dumped (Linux).
    Ok((said, status & !0x80))
}

fn cut() -> F<()> {
    const SIGBUS: i32 = 7;
    // A page of each window the kernel fills at once, last first.
    for page in [PAGES - 1, 20, 2, 1, 0] {
        let _ = fs::remove_file(PATH);
        fs::write(PATH, content()).map_err(|e| format!("write {PATH}: {e}"))?;
        let f = open_rw()?;
        f.sync_all().map_err(|e| format!("fsync {PATH}: {e}"))?;
        let m = Mapping::private_exec(&f, SIZE).map_err(|e| format!("mmap: errno {e}"))?;
        open_rw()?.set_len(LEFT as u64).map_err(|e| format!("ftruncate: {e}"))?;
        let got = look(&m, page)?;
        let want = if page * PAGE < LEFT { ("right".to_string(), 0) } else { (String::new(), SIGBUS) };
        if got != want {
            return Err(format!("page {page}: {got:?}, expected {want:?}"));
        }
    }
    let mut left = vec![0u8; SIZE];
    let n = open_rw()?.read_at(&mut left, 0).map_err(|e| format!("pread: {e}"))?;
    if left[..n] != content()[..LEFT] {
        return Err(format!("the file afterwards: {n} bytes, not its first {LEFT}"));
    }
    Ok(())
}
