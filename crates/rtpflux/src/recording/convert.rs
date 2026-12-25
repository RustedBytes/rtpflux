//! Converting a finished recording: its pcap is read back, the two parties'
//! audio aligned (`recording::mix`) and written in the chosen format
//! (`recording::encode`), next to the pcap with the format's extension, with a
//! JSON file of what was recorded. Conversions run on one background thread,
//! never on the media path.

use super::mix::{Mixer, SideStats};
use super::settings::{Format, Settings};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::thread::JoinHandle;

/// Who and what a recording is of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub call_id: String,
    pub from_tag: String,
    pub to_tag: Option<String>,
    /// The media section, from 1.
    pub section: usize,
    /// The relay port the caller sends to: its packets are the left
    /// channel.
    pub left_port: u16,
    /// The payload types that carry Opus (G.711, G.722 and G.729 ones are
    /// static).
    pub opus_pts: Vec<u8>,
    /// … AMR and AMR-WB.
    #[serde(default)]
    pub amr_pts: Vec<u8>,
    #[serde(default)]
    pub amr_wb_pts: Vec<u8>,
    /// The user's metadata (`[recording.metadata]`, `start recording`'s
    /// `metadata`): in the JSON and the audio file's tags.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub metadata: std::collections::BTreeMap<String, String>,
    /// A conference mixer's recording (its spool, not a pcap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixer_id: Option<u32>,
}

impl Meta {
    /// The dynamic payload types and their codecs.
    #[must_use]
    pub fn dynamic(&self) -> Vec<(rtpflux_core::rtp::Pt, rtpflux_core::sdp::Codec)> {
        use rtpflux_core::sdp::Codec;
        [
            (&self.opus_pts, Codec::Opus),
            (&self.amr_pts, Codec::Amr),
            (&self.amr_wb_pts, Codec::AmrWb),
        ]
        .into_iter()
        .flat_map(|(pts, c)| {
            pts.iter()
                .copied()
                .filter_map(rtpflux_core::rtp::Pt::new)
                .map(move |p| (p, c))
        })
        .collect()
    }
}

/// How to convert one recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    pub settings: Settings,
    pub meta: Meta,
}

/// A recording that ended (`last`: for good, not just because the relay
/// stopped) and is to be converted.
#[derive(Debug)]
pub struct Job {
    pub pcap: PathBuf,
    pub conversion: Conversion,
    pub last: bool,
    /// A mixer recording's sections (then `pcap` is unused).
    pub mix: Option<super::mixrec::MixJob>,
}

/// One party, in the JSON file.
#[derive(Debug, Serialize)]
struct Party {
    packets: u64,
    lost: u64,
    streams: usize,
}

impl From<SideStats> for Party {
    fn from(s: SideStats) -> Self {
        Party {
            packets: s.packets,
            lost: s.lost,
            streams: s.streams,
        }
    }
}

/// The JSON file written next to the audio.
#[derive(Debug, Serialize)]
struct Report<'a> {
    #[serde(flatten)]
    meta: &'a Meta,
    file: String,
    format: Format,
    channels: super::settings::Channels,
    sample_rate: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    bitrate: Option<u32>,
    /// Unix time of the first recorded audio, in milliseconds.
    started_ms: u64,
    duration_ms: u64,
    caller: Party,
    callee: Party,
    /// Each party was denoised (`[recording] denoise`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    denoise: bool,
    /// What AGC did (with `[recording.agc] enabled`): caller, then callee.
    #[serde(skip_serializing_if = "Option::is_none")]
    agc: Option<super::agc::Report>,
}

/// The audio file of the recording at `pcap`.
#[must_use]
pub fn output_path(pcap: &Path, format: Format) -> PathBuf {
    pcap.with_extension(format.extension())
}

/// Convert the recording at `pcap`; returns the audio file's path.
///
/// # Errors
///
/// When the pcap cannot be read, or the audio or JSON file written.
pub fn convert(pcap: &Path, c: &Conversion) -> std::io::Result<PathBuf> {
    let settings = &c.settings;
    let out = output_path(pcap, settings.format);
    if settings.format == Format::Pcap {
        return Ok(out);
    }
    let frames = super::read::frames(pcap)?;
    // A call encrypted end to end (ZRTP) holds ciphertext the relay cannot
    // decode: converting it would only make noise. It fails, so the pcap
    // stays (with the reason in the log).
    if frames.iter().any(super::read::Frame::is_zrtp) {
        return Err(std::io::Error::other(
            "encrypted end to end (ZRTP): not converted, the pcap is kept",
        ));
    }
    let open = |frames, channels| -> std::io::Result<Mixer> {
        Ok(Mixer::new(
            std::fs::File::open(pcap)?,
            frames,
            c.meta.left_port,
            &c.meta.dynamic(),
            channels,
            settings.sample_rate,
        ))
    };
    // AGC: a first pass measures each party apart (stereo), the second
    // levels them before they are mixed.
    let denoise = |m: Mixer| match settings.denoiser() {
        Some(engine) => m.with_denoise(engine, settings.sample_rate),
        None => m,
    };
    let plan = if settings.agc.enabled {
        let mut both = denoise(open(frames.clone(), super::settings::Channels::Stereo)?);
        Some(super::agc::analyse(
            &mut both,
            2,
            settings.sample_rate,
            settings.agc,
        ))
    } else {
        None
    };
    let mut mixer = denoise(open(frames, settings.channels)?);
    if mixer.is_empty() {
        return Err(std::io::Error::other(
            "no audio of a codec the relay decodes (G.711, Opus)",
        ));
    }
    let agc = plan.as_ref().map(|p| p.report.clone());
    if let Some(plan) = plan {
        mixer = mixer.with_gain(plan);
    }
    let part = out.with_extension(format!("{}.part", settings.format.extension()));
    let tags = super::naming::tags(&c.meta, mixer.start_us / 1000);
    let written = super::encode::encode(&mut mixer, settings, &tags, &part);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    let report = Report {
        meta: &c.meta,
        file: out
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
        format: settings.format,
        channels: settings.channels,
        sample_rate: settings.sample_rate,
        bitrate: settings.format.lossy().then_some(settings.bitrate),
        started_ms: mixer.start_us / 1000,
        duration_ms: mixer.position() * 1000 / u64::from(settings.sample_rate),
        caller: mixer.stats[0].into(),
        callee: mixer.stats[1].into(),
        denoise: settings.denoise,
        agc,
    };
    // The report first, then the audio, each appearing whole (written
    // aside, then renamed): whoever sees the audio file finds its report.
    let json = serde_json::to_vec_pretty(&report).map_err(std::io::Error::other)?;
    let json_part = pcap.with_extension("json.part");
    if let Err(e) = std::fs::write(&json_part, json)
        .and_then(|()| std::fs::rename(&json_part, pcap.with_extension("json")))
    {
        let _ = std::fs::remove_file(&json_part);
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    std::fs::rename(&part, &out)?;
    Ok(out)
}

/// What is left to do with a converted recording: storing it, and telling
/// the subscribers.
type Task<'env> = Box<dyn FnOnce() + Send + 'env>;

/// Runs tasks on the upload threads, or at once without any (local
/// storage: there is nothing to wait for).
pub(super) struct Uploads<'env>(Option<Sender<Task<'env>>>);

impl<'env> Uploads<'env> {
    /// `workers` threads of `scope`, which end when the `Uploads` is dropped
    /// and what was handed to them is done.
    fn start<'scope>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        workers: usize,
    ) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<Task<'env>>();
        let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
        for _ in 0..workers.max(1) {
            let rx = std::sync::Arc::clone(&rx);
            std::thread::Builder::new()
                .name("rtpflux-upload".to_owned())
                .spawn_scoped(scope, move || {
                    loop {
                        // Held only while waiting for a task, not while
                        // running it.
                        let task = rx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .recv();
                        let Ok(task) = task else { return };
                        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(task)).is_err() {
                            log::error!("recording: an upload panicked; its files stay local");
                        }
                    }
                })?;
        }
        Ok(Uploads(Some(tx)))
    }

    pub(super) fn run(&self, task: impl FnOnce() + Send + 'env) {
        match &self.0 {
            // The threads outlive the sender: sending cannot fail while it
            // is here, but a task is not lost if it does.
            Some(tx) => {
                if let Err(std::sync::mpsc::SendError(task)) = tx.send(Box::new(task)) {
                    task();
                }
            }
            None => task(),
        }
    }
}

/// Convert each job that arrives until every sender is gone, then hand the
/// finished recording's files to `store`. The pcap is removed after a
/// successful conversion of a recording that ended for good, unless it is
/// to be kept; it always stays when the conversion fails. A recording ended
/// only because the relay stopped stays local with its pcap, to be
/// continued: with `resumable` (a state file, so the call comes back) it is
/// not converted now, which would be redone when it ends and only holds
/// up the shutdown; without, it is converted, as it will not come back.
///
/// Uploads run on threads of their own ([`Store::workers`]), so a slow
/// storage holds up neither converting nor the other uploads; all are done
/// when this returns.
///
/// [`Store::workers`]: super::store::Store::workers
pub fn run(
    jobs: &Receiver<Job>,
    store: &super::store::Store,
    resumable: bool,
    activity: &super::activity::Activity,
    events: Option<&crate::relay::media_events::MediaEvents>,
) {
    std::thread::scope(|scope| {
        let uploads = if store.uploads() {
            Uploads::start(scope, store.workers()).unwrap_or_else(|e| {
                log::error!("recording: upload threads: {e}; uploading between conversions");
                Uploads(None)
            })
        } else {
            Uploads(None)
        };
        convert_all(jobs, store, resumable, activity, events, &uploads);
    });
}

/// [`run`]'s loop.
fn convert_all<'env>(
    jobs: &Receiver<Job>,
    store: &'env super::store::Store,
    resumable: bool,
    activity: &super::activity::Activity,
    events: Option<&'env crate::relay::media_events::MediaEvents>,
    uploads: &Uploads<'env>,
) {
    use crate::relay::media_events::{MediaEventKind, Subject};
    // A finished recording (its last job) is reported to the control
    // thread's subscribers: its file, and whether it was uploaded.
    let report = move |job: &Job, file: Option<String>, uploaded: Option<bool>| {
        if let Some(ev) = events.filter(|_| job.last) {
            let m = &job.conversion.meta;
            ev.emit(
                Subject::Dialog {
                    call_id: m.call_id.clone(),
                    from_tag: m.from_tag.clone(),
                    section: m.section,
                },
                MediaEventKind::RecordingDone {
                    file,
                    uploaded,
                    source: Some(job.pcap.to_string_lossy().into_owned()),
                    tracks: Vec::new(),
                    errors: Vec::new(),
                },
            );
        }
    };
    for job in jobs {
        if let Some(mix) = &job.mix {
            // As below: a panic loses this recording's audio files, not the
            // conversion thread (the spools are kept).
            let run = std::panic::AssertUnwindSafe(|| {
                super::mixrec::run(mix, &job.conversion, store, events, uploads);
            });
            if std::panic::catch_unwind(run).is_err()
                && let Some(ev) = events
            {
                ev.emit(
                    Subject::Recording(mix.recording_id.clone()),
                    MediaEventKind::Failed {
                        what: "recording",
                        reason: "the conversion panicked".to_owned(),
                    },
                );
            }
            continue;
        }
        if !job.last && resumable {
            log::debug!("recording: {} kept, to be continued", job.pcap.display());
            continue;
        }
        let settings = job.conversion.settings;
        if removed_empty(&job, activity) {
            report(&job, None, None);
            continue;
        }
        // A conversion that panics (a codec on odd input) loses this
        // recording's audio file, not the relay: the pcap is kept.
        let converted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            convert(&job.pcap, &job.conversion)
        }))
        .unwrap_or_else(|_| Err(std::io::Error::other("the conversion panicked")));
        match converted {
            Ok(out) => {
                activity
                    .converted
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut files = Vec::new();
                if settings.format == Format::Pcap {
                    files.push(job.pcap.clone());
                } else {
                    log::info!(
                        "recording: {} written ({})",
                        out.display(),
                        job.conversion.meta.call_id
                    );
                    files.push(out);
                    files.push(job.pcap.with_extension("json"));
                    if settings.keep_pcap {
                        files.push(job.pcap.clone());
                    } else if job.last
                        && let Err(e) = std::fs::remove_file(&job.pcap)
                    {
                        log::warn!("recording: removing {}: {e}", job.pcap.display());
                    }
                }
                if job.last {
                    uploads.run(move || {
                        let missing = store.keep(&files, &job.conversion.meta);
                        let uploaded = store.uploads().then_some(missing.is_empty());
                        let file = files.first().map(|f| f.display().to_string());
                        report(&job, file, uploaded);
                    });
                }
            }
            Err(e) => {
                activity
                    .conversions_failed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                log::warn!(
                    "recording: converting {}: {e}; the pcap is kept",
                    job.pcap.display()
                );
                report(&job, None, None);
            }
        }
    }
}

/// Whether the recording at `pcap` holds nothing but its file header.
fn no_packets(pcap: &Path) -> bool {
    let header = super::file_header();
    std::fs::metadata(pcap).is_ok_and(|m| m.len() == header.len() as u64)
        && std::fs::read(pcap).is_ok_and(|b| b == header)
}

/// Remove the recording if it got no packet (a leg of a forked call that
/// only rang): not a failed conversion, and no file worth keeping. False
/// when it did, or when the pcap itself is wanted.
fn removed_empty(job: &Job, activity: &super::activity::Activity) -> bool {
    let settings = job.conversion.settings;
    if settings.format == Format::Pcap || settings.keep_pcap || !no_packets(&job.pcap) {
        return false;
    }
    activity
        .empty
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    log::debug!("recording: {}: no packets, removed", job.pcap.display());
    if let Err(e) = std::fs::remove_file(&job.pcap) {
        log::warn!("recording: removing {}: {e}", job.pcap.display());
    }
    true
}

/// Remove the partly written audio and report files (`*.part`) in `dir`
/// (and its `recording-path` subdirectories) that a conversion cut short
/// by a crash or power loss left; returns how many. Their recordings are
/// converted again when they end.
#[must_use]
pub fn remove_partial(dir: &Path) -> usize {
    super::naming::walk(dir)
        .into_iter()
        .filter(|(_, path, _)| path.extension().is_some_and(|x| x == "part"))
        .filter(|(_, path, _)| std::fs::remove_file(path).is_ok())
        .count()
}

/// Start the conversion thread, keeping finished recordings in `store`;
/// `resumable`: calls are saved across restarts (see [`run`]).
///
/// # Errors
///
/// When the thread cannot be started.
pub fn spawn(
    store: super::store::Store,
    resumable: bool,
    activity: std::sync::Arc<super::activity::Activity>,
    events: Option<crate::relay::media_events::MediaEvents>,
) -> std::io::Result<(Sender<Job>, JoinHandle<()>)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("rtpflux-recording".to_owned())
        .spawn(move || run(&rx, &store, resumable, &activity, events.as_ref()))?;
    Ok((tx, thread))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A recording interrupted by the relay stopping: converted only when
    /// its call will not come back (no state file), its pcap kept anyway.
    #[test]
    fn an_interrupted_recording_is_converted_only_if_not_resumable() {
        let dir = std::env::temp_dir().join(format!("rtpflux-resume-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("call.pcap");
        let mut r = super::super::Recorder::open(&pcap).unwrap();
        for seq in 0..50u8 {
            let mut p = std::vec![0x80, 0, 0, seq, 0, 0, 0, 0, 0, 0, 0, 7];
            p[4..8].copy_from_slice(&(u32::from(seq) * 160).to_be_bytes());
            p.extend_from_slice(&[0xd5; 160]);
            r.packet(
                "192.0.2.1:4000".parse().unwrap(),
                "192.0.2.9:30000".parse().unwrap(),
                &p,
            );
        }
        r.flush();
        drop(r);
        let job = || Job {
            pcap: pcap.clone(),
            conversion: Conversion {
                settings: Settings {
                    format: Format::Wav,
                    ..Settings::default()
                },
                meta: Meta {
                    call_id: "c".to_owned(),
                    from_tag: "f".to_owned(),
                    to_tag: None,
                    section: 1,
                    left_port: 30_000,
                    opus_pts: Vec::new(),
                    amr_pts: Vec::new(),
                    amr_wb_pts: Vec::new(),
                    metadata: std::collections::BTreeMap::new(),
                    mixer_id: None,
                },
            },
            last: false,
            mix: None,
        };
        let wav = output_path(&pcap, Format::Wav);
        for (resumable, converted) in [(true, false), (false, true)] {
            let (tx, rx) = std::sync::mpsc::channel();
            tx.send(job()).unwrap();
            drop(tx);
            run(
                &rx,
                &super::super::store::Store::Local,
                resumable,
                &super::super::activity::Activity::default(),
                None,
            );
            assert_eq!(wav.exists(), converted, "resumable {resumable}");
            assert!(pcap.exists(), "the pcap stays, to be continued");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A task that waits (a hung storage) holds up neither the caller nor
    /// the tasks after it, a panicking one takes no thread with it, and all
    /// are done when the scope ends.
    #[test]
    fn a_slow_upload_does_not_hold_up_the_others() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::mpsc::channel;
        use std::time::Duration;
        let done = AtomicU32::new(0);
        std::thread::scope(|scope| {
            let uploads = Uploads::start(scope, 2).unwrap();
            let (release, hung) = channel::<()>();
            let done = &done;
            uploads.run(move || {
                let _ = hung.recv_timeout(Duration::from_secs(30));
                done.fetch_add(1, Ordering::SeqCst);
            });
            uploads.run(|| panic!("an upload's panic (expected in this test)"));
            let (tx, rx) = channel();
            uploads.run(move || {
                done.fetch_add(1, Ordering::SeqCst);
                tx.send(()).unwrap();
            });
            rx.recv_timeout(Duration::from_secs(20)).unwrap();
            assert_eq!(done.load(Ordering::SeqCst), 1, "the first still waits");
            release.send(()).unwrap();
        });
        assert_eq!(done.load(Ordering::SeqCst), 2);
    }

    /// A call encrypted end to end (ZRTP in the recording) is not
    /// converted, even when it ends for good: its audio is ciphertext.
    /// The pcap stays.
    #[test]
    fn a_zrtp_recording_is_not_converted() {
        let dir = std::env::temp_dir().join(format!("rtpflux-zrtp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("zrtp.pcap");
        let mut r = super::super::Recorder::open(&pcap).unwrap();
        let (from, to) = (
            "192.0.2.1:4000".parse().unwrap(),
            "192.0.2.9:30000".parse().unwrap(),
        );
        // The ZRTP Hello, then SRTP the relay cannot read (as PCMU).
        r.packet(from, to, b"\x10\x00\x00\x01ZRTP\x00\x00\x00\x07\x50\x5a");
        for seq in 0..50u8 {
            let mut p = std::vec![0x80, 0, 0, seq, 0, 0, 0, 0, 0, 0, 0, 7];
            p.extend_from_slice(&[0x5a; 170]);
            r.packet(from, to, &p);
        }
        r.flush();
        drop(r);
        let c = Conversion {
            settings: Settings {
                format: Format::Wav,
                ..Settings::default()
            },
            meta: Meta {
                call_id: "c".to_owned(),
                from_tag: "f".to_owned(),
                to_tag: None,
                section: 1,
                left_port: 30_000,
                opus_pts: Vec::new(),
                amr_pts: Vec::new(),
                amr_wb_pts: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
                mixer_id: None,
            },
        };
        let e = convert(&pcap, &c).unwrap_err();
        assert!(e.to_string().contains("ZRTP"), "{e}");
        assert!(!output_path(&pcap, Format::Wav).exists());
        assert!(pcap.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Nothing but the file header: no failure and no file left, unless
    /// the pcap is wanted.
    #[test]
    fn a_recording_without_packets_leaves_nothing() {
        use std::sync::atomic::Ordering;
        let dir = std::env::temp_dir().join(format!("rtpflux-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("rang.pcap");
        for (format, keep_pcap, removed) in [
            (Format::Wav, false, true),
            (Format::Wav, true, false),
            (Format::Pcap, false, false),
        ] {
            drop(super::super::Recorder::open(&pcap).unwrap());
            let (tx, rx) = std::sync::mpsc::channel();
            tx.send(Job {
                pcap: pcap.clone(),
                conversion: Conversion {
                    settings: Settings {
                        format,
                        keep_pcap,
                        ..Settings::default()
                    },
                    meta: Meta {
                        call_id: "c".to_owned(),
                        from_tag: "f".to_owned(),
                        to_tag: None,
                        section: 1,
                        left_port: 30_000,
                        opus_pts: Vec::new(),
                        amr_pts: Vec::new(),
                        amr_wb_pts: Vec::new(),
                        metadata: std::collections::BTreeMap::new(),
                        mixer_id: None,
                    },
                },
                last: true,
                mix: None,
            })
            .unwrap();
            drop(tx);
            let activity = super::super::activity::Activity::default();
            run(
                &rx,
                &super::super::store::Store::Local,
                false,
                &activity,
                None,
            );
            assert_eq!(!pcap.exists(), removed, "{format:?} {keep_pcap}");
            assert_eq!(
                activity.empty.load(Ordering::Relaxed),
                u64::from(removed),
                "{format:?} {keep_pcap}"
            );
            if removed {
                assert_eq!(activity.conversions_failed.load(Ordering::Relaxed), 0);
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn partial_files_are_removed_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("rtpflux-part-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub.part")).unwrap();
        for f in ["a.wav.part", "b.flac.part", "c.pcap", "d.wav", "e.json"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        assert_eq!(remove_partial(&dir), 2);
        let mut left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["c.pcap", "d.wav", "e.json", "sub.part"]);
        assert_eq!(remove_partial(&dir.join("missing")), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
