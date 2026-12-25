//! The `audio` self-tests' host side: QEMU's HDA devices and the check of
//! what the guest played.
//!
//! QEMU records the first codec's line out into a WAV file (its `wav`
//! audio backend, 48 kHz 16-bit stereo: what the guest's streams use, so
//! QEMU's mixer copies the samples unchanged). The guest plays the
//! self-test signal of `seraph_audio::pcm::signal` there: the left channel
//! is a 64-frame triangle (the kernel's voice) or its inverse (the Ring-3
//! program's), the right channel the frame number's low 16 bits. So every
//! recorded frame can be judged on its own:
//!
//! * a frame that is neither silence nor a frame of the signal did not come
//!   from a ring the guest filled: the recording must hold none (one of the
//!   guest's streams names a kernel page full of a sentinel in its buffer
//!   descriptor list; the IOMMU must have blocked every read of it);
//! * consecutive frames whose counters are one apart were played in order:
//!   each voice must have a run longer than two laps of its ring (the
//!   descriptor list wrapped, twice, without a seam), and enough frames in
//!   all for the three runs of the self-test.
//!
//! The signal is defined a third time here (xtask depends on no kernel
//! driver crate); the vectors in the tests are the ones `seraph-audio`
//! checks its own definition against.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Frames in the guest's playback ring.
pub const RING_FRAMES: u64 = 8192;
/// Frames each voice plays in one run of the self-test.
pub const PLAY_FRAMES: u64 = 24_576;
/// Runs of the self-test.
pub const RUNS: u64 = 3;
/// Frames of a run an underrun may cost (replayed silence, a skipped part
/// of the ring) before the recording counts as too little of the voice.
const TAIL_SLACK: u64 = 6144;
/// What the kernel page of the DMA-firewall step holds, as a frame.
const SENTINEL: (i16, i16) = (0x5a5a, 0xa5a5u16 as i16);

/// The QEMU devices of the audio cases: an HDA controller with an
/// `hda-output` codec at address 0, recorded into `wav`, and an
/// `hda-duplex` codec at address 1 on the silent backend (its line in
/// delivers silence in real time). QEMU traces what [`emulator_drops`]
/// reads into [`trace_path`].
pub fn qemu_args(wav: &Path) -> Vec<OsString> {
    let rec = format!(
        "wav,id=rec,path={},out.frequency=48000,out.channels=2,out.format=s16,out.fixed-settings=on",
        wav.display()
    );
    [
        "-audiodev",
        rec.as_str(),
        "-audiodev",
        "none,id=quiet",
        "-device",
        "intel-hda,id=hda0",
        "-device",
        "hda-output,bus=hda0.0,cad=0,audiodev=rec",
        "-device",
        "hda-duplex,bus=hda0.0,cad=1,audiodev=quiet",
        "-trace",
        "enable=hda_audio_running",
        "-trace",
        "enable=hda_audio_overrun",
        "-D",
    ]
    .iter()
    .map(OsString::from)
    .chain([trace_path(wav).into_os_string()])
    .collect()
}

/// Where QEMU writes its trace of the recording `wav`.
pub fn trace_path(wav: &Path) -> PathBuf {
    wav.with_extension("trace")
}

/// How often QEMU threw away audio the guest had already played, by its own
/// trace. Its codec takes the guest's frames by the clock into a buffer of
/// 2048 frames; when its audio timer runs about 25 ms late, the buffer is
/// full and QEMU drops all of it (`hda_audio_output_cb`). The guest cannot
/// see that, and the recording can then neither convict nor clear it.
///
/// `Err` if the trace shows fewer playbacks than the self-test's two per
/// run: a trace that is not there must not read as "nothing dropped". (One
/// that is only cut short is no way round either: with no drop traced the
/// recording itself is judged, and audio missing from it is a failure.)
pub fn emulator_drops(trace: &str) -> Result<usize, String> {
    let started = trace.lines().filter(|l| l.contains("hda_audio_running st dac, ") && l.ends_with(", run 1")).count();
    if (started as u64) < 2 * RUNS {
        return Err(format!("QEMU's trace shows {started} playback(s) started, at least {} were", 2 * RUNS));
    }
    Ok(trace.lines().filter(|l| l.contains("hda_audio_overrun st dac")).count())
}

/// The triangle's value at frame `n`: 0, 256, .., 4096, .., -4096, .., -256.
pub const fn triangle(n: u64) -> i16 {
    let p = (n & 63) as i16;
    let t = if p < 16 {
        p
    } else if p < 48 {
        32 - p
    } else {
        p - 64
    };
    t * 256
}

/// Who generated a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Voice {
    /// The kernel self-test.
    Kernel,
    /// The Ring-3 test program.
    User,
}

/// Frame `n` of `voice` as (left, right).
pub const fn frame(n: u64, voice: Voice) -> (i16, i16) {
    let l = triangle(n);
    (
        match voice {
            Voice::Kernel => l,
            Voice::User => -l,
        },
        (n & 0xffff) as u16 as i16,
    )
}

/// What one voice left in the recording.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// Frames of this voice.
    pub frames: u64,
    /// Its longest run of frames in counter order.
    pub longest: u64,
    /// Runs.
    pub runs: u64,
}

/// What the recording holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recording {
    /// Frames recorded.
    pub frames: u64,
    /// Frames of silence.
    pub silence: u64,
    /// The kernel's voice.
    pub kernel: Heard,
    /// The Ring-3 program's voice.
    pub user: Heard,
    /// Places where a signal frame follows another out of order (an
    /// underrun replayed or skipped part of the ring).
    pub seams: u64,
}

/// The PCM frames of a WAV file as QEMU writes it: a 44-byte header for
/// 48 kHz 16-bit stereo, then the samples to the end of the file (QEMU
/// fills in the lengths only when it exits cleanly; they are not trusted).
pub fn wav_frames(wav: &[u8]) -> Result<Vec<(i16, i16)>, String> {
    if wav.len() < 44 || &wav[0..4] != b"RIFF" || &wav[8..16] != b"WAVEfmt " || &wav[36..40] != b"data" {
        return Err("not a WAV file as QEMU writes it".into());
    }
    let u16_at = |o: usize| u16::from_le_bytes([wav[o], wav[o + 1]]);
    let rate = u32::from_le_bytes([wav[24], wav[25], wav[26], wav[27]]);
    let (format, channels, bits) = (u16_at(20), u16_at(22), u16_at(34));
    if (format, channels, rate, bits) != (1, 2, 48_000, 16) {
        return Err(format!("the recording is format {format}, {channels} channels, {rate} Hz, {bits} bits"));
    }
    Ok(wav[44..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|f| (i16::from_le_bytes([f[0], f[1]]), i16::from_le_bytes([f[2], f[3]])))
        .collect())
}

/// Judge every frame (see the module docs); `Err` names the first frame
/// that is neither silence nor signal.
pub fn judge(frames: &[(i16, i16)]) -> Result<Recording, String> {
    let mut rec = Recording { frames: frames.len() as u64, ..Recording::default() };
    // The run being followed: its voice once a frame decided it, its
    // length, the last counter.
    let mut run: Option<(Option<Voice>, u64, u16)> = None;
    let close = |rec: &mut Recording, run: Option<(Option<Voice>, u64, u16)>| {
        if let Some((voice, len, _)) = run {
            // A run of frames both voices share (too short to tell) counts
            // for neither.
            let heard = match voice {
                Some(Voice::Kernel) => &mut rec.kernel,
                Some(Voice::User) => &mut rec.user,
                None => return,
            };
            heard.frames += len;
            heard.longest = heard.longest.max(len);
            heard.runs += 1;
        }
    };
    for (i, &(l, r)) in frames.iter().enumerate() {
        if (l, r) == (0, 0) {
            rec.silence += 1;
            close(&mut rec, run.take());
            continue;
        }
        let n = u64::from(r as u16);
        let (kernel, user) = (l == frame(n, Voice::Kernel).0, l == frame(n, Voice::User).0);
        if !kernel && !user {
            let what = if (l, r) == SENTINEL { " (the kernel page's sentinel: the DMA firewall leaked)" } else { "" };
            return Err(format!(
                "frame {i} of the recording is ({:#06x}, {:#06x}): neither silence nor the self-test signal{what}",
                l as u16, r as u16
            ));
        }
        let voice = match (kernel, user) {
            (true, false) => Some(Voice::Kernel),
            (false, true) => Some(Voice::User),
            _ => None,
        };
        run = match run.take() {
            Some((v, len, last))
                if r as u16 == last.wrapping_add(1) && (v.is_none() || voice.is_none() || v == voice) =>
            {
                Some((v.or(voice), len + 1, r as u16))
            }
            old => {
                if old.is_some() {
                    rec.seams += 1;
                }
                close(&mut rec, old);
                Some((voice, 1, r as u16))
            }
        };
    }
    close(&mut rec, run);
    Ok(rec)
}

/// The underruns the self-test's own lines report (`N xrun(s)`: the kernel
/// player's and every `nt-test` run's), `None` if the log has no such line.
pub fn xruns(log: &str) -> Option<u64> {
    let mut total = None;
    for line in log.lines() {
        let mut rest = line;
        while let Some(at) = rest.find(" xrun(s)") {
            let digits = rest[..at].bytes().rev().take_while(u8::is_ascii_digit).count();
            if let Ok(n) = rest[at - digits..at].parse::<u64>() {
                total = Some(total.unwrap_or(0) + n);
            }
            rest = &rest[at + 8..];
        }
    }
    total
}

/// Check the recording of a whole self-test (three runs, both voices).
///
/// `xruns` is what the players reported ([`xruns`]). With none, the device
/// was never short of frames, so the recording must hold every frame of
/// both voices, each run in order: anything less is a position the driver
/// got wrong (frames written over unplayed ones) or audio QEMU dropped.
/// With underruns, parts of a run are replayed or skipped by design; then
/// only the bulk of each voice and one long run in order are required.
pub fn verify(wav: &[u8], xruns: u64) -> Result<String, String> {
    let rec = judge(&wav_frames(wav)?)?;
    // Frame 0 of the signal is silence.
    let whole = PLAY_FRAMES - 1;
    for (who, h) in [("the kernel's voice", rec.kernel), ("the Ring-3 voice", rec.user)] {
        if xruns == 0 {
            if h.frames != RUNS * whole || h.longest != whole || h.runs != RUNS {
                return Err(format!(
                    "{who}: {} frames recorded in {} run(s) (the longest in order {}), but {RUNS} runs of {whole} were played and no underrun was reported ({rec:?})",
                    h.frames, h.runs, h.longest
                ));
            }
            continue;
        }
        let want = RUNS * (PLAY_FRAMES - TAIL_SLACK);
        if h.frames < want {
            return Err(format!("{who}: {} frames recorded, at least {want} were played ({rec:?})", h.frames));
        }
        if h.longest < 2 * RING_FRAMES {
            return Err(format!(
                "{who}: its longest run in order is {} frames, not two laps of the ring ({rec:?})",
                h.longest
            ));
        }
    }
    let how = if xruns == 0 {
        format!("both voices complete and in order, {RUNS} runs of {whole} frames each")
    } else {
        format!(
            "{xruns} underrun(s) reported: the kernel's voice {} frames (longest run in order {}), the Ring-3 voice {} frames (longest {}), {} seam(s)",
            rec.kernel.frames, rec.kernel.longest, rec.user.frames, rec.user.longest, rec.seams
        )
    };
    Ok(format!("recording: {} frames, every one silence or the self-test signal (no foreign data); {how}", rec.frames))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wav(frames: &[(i16, i16)]) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(b"RIFF\0\0\0\0WAVEfmt ");
        w.extend_from_slice(&16u32.to_le_bytes());
        w.extend_from_slice(&1u16.to_le_bytes());
        w.extend_from_slice(&2u16.to_le_bytes());
        w.extend_from_slice(&48_000u32.to_le_bytes());
        w.extend_from_slice(&192_000u32.to_le_bytes());
        w.extend_from_slice(&4u16.to_le_bytes());
        w.extend_from_slice(&16u16.to_le_bytes());
        w.extend_from_slice(b"data\0\0\0\0");
        for (l, r) in frames {
            w.extend_from_slice(&l.to_le_bytes());
            w.extend_from_slice(&r.to_le_bytes());
        }
        w
    }

    fn played(voice: Voice, range: std::ops::Range<u64>) -> Vec<(i16, i16)> {
        range.map(|n| frame(n, voice)).collect()
    }

    /// Three runs, each voice losing `lost` frames at its end.
    fn runs(lost: u64) -> Vec<(i16, i16)> {
        let mut f = Vec::new();
        for _ in 0..RUNS {
            f.extend(vec![(0, 0); 500]);
            f.extend(played(Voice::Kernel, 0..PLAY_FRAMES - 2 * lost));
            f.extend(vec![(0, 0); 9000]);
            f.extend(played(Voice::User, 0..PLAY_FRAMES - lost));
        }
        f
    }

    /// Three runs as the self-test leaves them.
    fn session() -> Vec<(i16, i16)> {
        runs(0)
    }

    #[test]
    fn the_signal_is_the_drivers() {
        // The vectors of `seraph_audio::pcm::signal`'s own test.
        assert_eq!(
            [0u64, 1, 15, 16, 17, 32, 47, 48, 49, 63, 64].map(triangle),
            [0, 256, 3840, 4096, 3840, 0, -3840, -4096, -3840, -256, 0]
        );
        assert_eq!(frame(1, Voice::Kernel), (256, 1));
        assert_eq!(frame(1, Voice::User), (-256, 1));
        assert_eq!(frame(0x1_0030, Voice::Kernel), (-4096, 0x30));
        assert_eq!(frame(0xffff, Voice::User), (256, -1));
        // The firewall's sentinel is no frame of either voice.
        let n = u64::from(SENTINEL.1 as u16);
        assert!(frame(n, Voice::Kernel).0 != SENTINEL.0 && frame(n, Voice::User).0 != SENTINEL.0);
    }

    #[test]
    fn a_clean_session_passes() {
        let rec = judge(&session()).expect("clean");
        // Frame 0 of each voice is (0, 0): heard as silence.
        assert_eq!(rec.kernel, Heard { frames: 3 * (PLAY_FRAMES - 1), longest: PLAY_FRAMES - 1, runs: 3 });
        assert_eq!(rec.user, rec.kernel);
        assert_eq!(rec.seams, 0);
        let note = verify(&wav(&session()), 0).expect("verify");
        assert!(note.contains("no foreign data") && note.contains("complete and in order"), "{note}");
    }

    #[test]
    fn without_an_underrun_every_frame_is_required() {
        // The ends of the runs are missing: fine after an underrun, a
        // failure when the players reported none.
        let short = wav(&runs(1000));
        let e = verify(&short, 0).expect_err("frames missing");
        assert!(e.contains("the kernel's voice") && e.contains("no underrun was reported"), "{e}");
        let note = verify(&short, 2).expect("tolerated");
        assert!(note.contains("2 underrun(s) reported") && note.contains("0 seam(s)"), "{note}");
        // What a position credited one ring too many left: a ring's worth
        // of frames written over unplayed ones, 0 underruns reported.
        let mut f = Vec::new();
        for _ in 0..RUNS {
            f.extend(played(Voice::Kernel, 0..PLAY_FRAMES));
            f.push((0, 0));
            f.extend(played(Voice::User, 0..1486));
            f.extend(played(Voice::User, 1486 + RING_FRAMES..PLAY_FRAMES));
            f.push((0, 0));
        }
        assert!(verify(&wav(&f), 0).expect_err("a skipped ring").contains("the Ring-3 voice"));
    }

    #[test]
    fn underruns_are_read_from_the_log() {
        assert_eq!(xruns("boot\nno such line\n"), None);
        let log = "selftest: audio playback: 24576 frames .. interrupts, 0 xrun(s); stop left silence\n\
                   nt-test: audio playback: 24576 frames of the Ring-3 voice in 536 ms, stopped at frame 26700: 13 periods (13 by read), 2 xrun(s)\n\
                   selftest: audio run 1: OK in 1770 ms (kernel playback: 13 periods, 13 interrupts, 11 xrun(s), 483 ms)\n";
        assert_eq!(xruns(log), Some(13));
        assert_eq!(xruns(" xrun(s) x xrun(s)"), None);
    }

    #[test]
    fn foreign_frames_are_refused() {
        let mut f = session();
        let at = 700;
        f[at] = SENTINEL;
        let e = judge(&f).expect_err("the sentinel");
        assert!(e.contains("frame 700") && e.contains("DMA firewall leaked"), "{e}");
        // One wrong sample in the middle of the signal.
        let mut f = session();
        f[5000].0 ^= 1;
        assert!(judge(&f).expect_err("a flipped bit").contains("frame 5000"));
        // A counter that does not fit its triangle.
        let mut f = session();
        f[6000].1 = f[6000].1.wrapping_add(1);
        assert!(judge(&f).is_err());
        assert!(verify(&wav(&f), 0).is_err());
        assert!(verify(&wav(&f), 1).is_err());
    }

    #[test]
    fn seams_and_short_recordings() {
        // An underrun replays an old lap: valid frames, out of order.
        let mut f = vec![(0, 0); 10];
        f.extend(played(Voice::Kernel, 1..9000));
        f.extend(played(Voice::Kernel, 808..20_000));
        let rec = judge(&f).expect("valid frames");
        assert_eq!((rec.seams, rec.kernel.runs, rec.kernel.longest), (1, 2, 19_192));
        // The voices never join into one run, even at a frame both share.
        let mut f = played(Voice::Kernel, 1..32);
        f.extend(played(Voice::User, 32..100));
        let rec = judge(&f).expect("valid frames");
        assert_eq!((rec.kernel.frames, rec.user.frames), (31 + 1, 67));
        // Too little of a voice, or no long run.
        let mut short = Vec::new();
        for _ in 0..RUNS {
            short.extend(played(Voice::Kernel, 1..PLAY_FRAMES));
            short.push((0, 0));
            short.extend(played(Voice::User, 1..9000));
            short.push((0, 0));
        }
        assert!(verify(&wav(&short), 1).expect_err("short").contains("the Ring-3 voice"));
        let mut choppy = Vec::new();
        for _ in 0..40 {
            choppy.extend(played(Voice::Kernel, 1..4000));
            choppy.extend(played(Voice::User, 1..4000));
        }
        assert!(verify(&wav(&choppy), 1).expect_err("choppy").contains("longest run"));
    }

    #[test]
    fn wav_headers() {
        assert!(wav_frames(b"RIFF").is_err());
        let mut w = wav(&[(1, 2), (3, 4)]);
        assert_eq!(wav_frames(&w), Ok(vec![(1, 2), (3, 4)]));
        // A trailing partial frame is dropped.
        w.push(9);
        assert_eq!(wav_frames(&w).map(|f| f.len()), Ok(2));
        // Another rate would mean QEMU resampled.
        w[24..28].copy_from_slice(&44_100u32.to_le_bytes());
        assert!(wav_frames(&w).expect_err("rate").contains("44100 Hz"));
    }

    #[test]
    fn qemu_devices() {
        let a = qemu_args(Path::new("/tmp/x.wav"));
        let a: Vec<String> = a.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert!(a[1].starts_with("wav,id=rec,path=/tmp/x.wav,out.frequency=48000"));
        assert!(a.contains(&"hda-output,bus=hda0.0,cad=0,audiodev=rec".to_owned()));
        assert!(a.contains(&"hda-duplex,bus=hda0.0,cad=1,audiodev=quiet".to_owned()));
        assert!(a.contains(&"enable=hda_audio_overrun".to_owned()));
        assert_eq!(a[a.len() - 2..], ["-D", "/tmp/x.trace"]);
    }

    #[test]
    fn dropped_audio_is_read_from_the_trace() {
        let run = "hda_audio_running st dac, nr 1, run 1\nhda_audio_running st dac, nr 1, run 0\n";
        assert_eq!(emulator_drops(&run.repeat(6)), Ok(0));
        let dropped = format!("{}hda_audio_overrun st dac\n{run}hda_audio_overrun st dac\n", run.repeat(5));
        assert_eq!(emulator_drops(&dropped), Ok(2));
        // No trace, or one that lacks playbacks, is no evidence.
        for blind in
            [String::new(), "hda_audio_overrun st dac\n".into(), run.repeat(5), run.replace("dac", "adc").repeat(9)]
        {
            assert!(emulator_drops(&blind).is_err(), "{blind}");
        }
    }
}
