//! The state journal: the state file's changes, appended (Ferroswitch R3).
//!
//! The state file used to be written whole on every change, and synced
//! before every durable reply, on the control thread: each operation cost
//! as much as every live endpoint, and a slow disk stopped every request.
//! Now:
//!
//! - **Records.** Each change appends one record: the sessions,
//!   endpoints and recordings it touched (as they now are, or gone), new
//!   tombstones, the rest of the state when it changed, and, for a keyed
//!   operation, its outcome. An operation's state and its outcome are in
//!   the same record, so a crash leaves both or neither: an acknowledged
//!   operation is never lost, and an unacknowledged one never runs twice.
//!   What changed is known exactly ([`super::tracked`]).
//! - **Group commit.** The control thread writes records (to the page
//!   cache) and goes on. A sync thread syncs them, as many as have come at
//!   once, and only then sends the replies that waited for them. Reads
//!   never wait behind a sync.
//! - **Compaction.** Past a size, the whole state is written as a new
//!   snapshot (the state file), and a new journal file begins. The old
//!   one is removed once the snapshot is on the disk.
//! - **Restart.** The snapshot, then every journal file of its generation
//!   and later, in order. A torn last record (a crash in the middle of a
//!   write) is skipped.
//!
//! Files: the state file, and `<state>.journal.<generation>` beside it.

use super::ledger::Entry;
use super::native::Recording;
use crate::state::{Saved, SavedEndpoint, SavedSession, SavedTomb};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::thread::JoinHandle;

/// Journal bytes past which the state is written whole again, at least;
/// and as a multiple of the last snapshot.
const COMPACT_MIN: u64 = 4 * 1024 * 1024;
const COMPACT_FACTOR: u64 = 4;

/// One change of the state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) seq: u64,
    /// Sessions by (call-id, from-tag) as hex: as they are now, or gone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) sessions: Vec<(String, String, Option<SavedSession>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) endpoints: Vec<(String, Option<SavedEndpoint>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) recordings: Vec<(String, Option<Recording>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) tombs: Vec<SavedTomb>,
    /// The parties' labels of each call (call-id as hex) whose labels
    /// changed: (tag, label) as hex, or none left.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) labels: Vec<(String, Option<CallLabels>)>,
    /// `connect`ed parties ((call-id, tag) of each, as hex) added (true)
    /// or gone (false).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) connections: Vec<([(String, String); 2], bool)>,
    /// Under `[ha]`: owned resources (id → tenant, group), or gone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) owned: Vec<(String, Option<(String, String)>)>,
    /// Everything else, when it changed (a state without sessions,
    /// endpoints, recordings or tombstones; and, with `per_entry`,
    /// without labels, connections or owned resources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) globals: Option<Box<Saved>>,
    /// Labels, connections and owned resources come one by one (the
    /// fields above), never in `globals`. Records written before they
    /// did have them in `globals` instead.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) per_entry: bool,
    /// When it was written, in Unix milliseconds (the state's
    /// [`Saved::saved_ms`] once replayed).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(super) at_ms: u64,
    /// Keyed operations' outcomes: (tenant, key, entry).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) ledger: Vec<(String, String, Entry)>,
}

/// A call's labels: (tag, label) as hex.
pub(super) type CallLabels = Vec<(String, String)>;

#[allow(clippy::trivially_copy_pass_by_ref)] // (serde's signature)
fn is_zero(x: &u64) -> bool {
    *x == 0
}

impl Record {
    pub(super) fn is_empty(&self) -> bool {
        self.sessions.is_empty()
            && self.endpoints.is_empty()
            && self.recordings.is_empty()
            && self.tombs.is_empty()
            && self.labels.is_empty()
            && self.connections.is_empty()
            && self.owned.is_empty()
            && self.globals.is_none()
            && self.ledger.is_empty()
    }
}

/// A reply waiting for its record to be on the disk: what to send then,
/// or if the sync failed.
pub(super) struct Release {
    pub(super) reply: SyncSender<Vec<u8>>,
    pub(super) ok: Vec<u8>,
    pub(super) failed: Vec<u8>,
}

/// What the sync thread does, in order.
enum Job {
    /// Sync what was written; then send these replies.
    Sync(Vec<Release>),
    /// The records go to another file from now on (the last one synced
    /// first).
    File(File),
    /// Write `bytes` to `path` in place of it, synced (another durable
    /// file, such as `[ha]`'s claims): the replies after it wait for it,
    /// and a failure fails those of its batch.
    Write { path: PathBuf, bytes: Vec<u8> },
    /// Write the snapshot `bytes` to `path`; then remove `old` journal
    /// files.
    Snapshot {
        path: PathBuf,
        bytes: Vec<u8>,
        old: Vec<PathBuf>,
    },
}

/// The journal file of `generation` beside state file `state`.
pub(super) fn path(state: &Path, generation: u64) -> PathBuf {
    state.with_extension(format!("journal.{generation}"))
}

/// The journal files beside `state` of generation `from` and later,
/// oldest first.
fn files(state: &Path, from: u64) -> Vec<(u64, PathBuf)> {
    let dir = state
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Some(prefix) = path(state, 0)
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix('0'))
        .map(str::to_owned)
    else {
        return Vec::new();
    };
    let mut out: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let generation: u64 = name.strip_prefix(&prefix)?.parse().ok()?;
            (generation >= from).then(|| (generation, e.path()))
        })
        .collect();
    out.sort();
    out
}

/// What the journal files hold on top of snapshot `saved`, applied to it;
/// returns the keyed outcomes they held, and the latest generation seen.
pub(super) fn replay(state: &Path, saved: &mut Saved) -> (Vec<(String, String, Entry)>, u64) {
    let mut sessions: BTreeMap<(String, String), SavedSession> =
        std::mem::take(&mut saved.sessions)
            .into_iter()
            .map(|s| ((s.call_id.clone(), s.from_tag.clone()), s))
            .collect();
    let mut endpoints: BTreeMap<String, SavedEndpoint> = std::mem::take(&mut saved.endpoints)
        .into_iter()
        .map(|e| (e.id.clone(), e))
        .collect();
    let mut recordings: BTreeMap<String, Recording> = std::mem::take(&mut saved.native.recordings)
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
    let mut tombs = std::mem::take(&mut saved.native.tombstones);
    let mut lists = Lists::default();
    lists.take(saved);
    let mut ledger = Vec::new();
    let mut last = saved.journal_gen;
    for (generation, file) in files(state, saved.journal_gen) {
        last = last.max(generation);
        let Ok(f) = File::open(&file) else {
            continue;
        };
        for line in std::io::BufReader::new(f).lines() {
            let Ok(line) = line else {
                break;
            };
            // A record cut short by a crash: the end of what was written.
            let Ok(r) = serde_json::from_str::<Record>(&line) else {
                log::warn!("state: {}: a torn record skipped", file.display());
                break;
            };
            for (call, tag, s) in r.sessions {
                match s {
                    Some(s) => sessions.insert((call, tag), s),
                    None => sessions.remove(&(call, tag)),
                };
            }
            for (id, e) in r.endpoints {
                match e {
                    Some(e) => endpoints.insert(id, e),
                    None => endpoints.remove(&id),
                };
            }
            for (id, rec) in r.recordings {
                match rec {
                    Some(rec) => recordings.insert(id, rec),
                    None => recordings.remove(&id),
                };
            }
            for t in r.tombs {
                tombs.retain(|o| o.id != t.id);
                tombs.push(t);
            }
            if let Some(mut g) = r.globals {
                // An older record's globals hold the whole lists.
                if !r.per_entry {
                    lists = Lists::default();
                    lists.take(&mut g);
                }
                let (journal_gen, saved_ms) = (saved.journal_gen, saved.saved_ms);
                *saved = *g;
                saved.journal_gen = journal_gen;
                saved.saved_ms = saved.saved_ms.max(saved_ms);
            }
            lists.apply(r.labels, r.connections, r.owned);
            saved.saved_ms = saved.saved_ms.max(r.at_ms);
            ledger.extend(r.ledger);
        }
    }
    saved.sessions = sessions.into_values().collect();
    saved.endpoints = endpoints.into_values().collect();
    saved.endpoints.sort_by_key(|e| e.generation);
    saved.native.recordings = recordings.into_values().collect();
    saved.native.tombstones = tombs;
    lists.put(saved);
    (ledger, last)
}

/// The labels, connections and owned resources being replayed (a
/// snapshot's, then the records' changes).
#[derive(Default)]
struct Lists {
    labels: BTreeMap<String, CallLabels>,
    connections: Vec<[(String, String); 2]>,
    owned: BTreeMap<String, (String, String)>,
}

impl Lists {
    /// Those of `saved`, taken out of it.
    fn take(&mut self, saved: &mut Saved) {
        for [call, tag, label] in std::mem::take(&mut saved.labels) {
            self.labels.entry(call).or_default().push((tag, label));
        }
        self.connections = std::mem::take(&mut saved.connections);
        self.owned = std::mem::take(&mut saved.native.owned)
            .into_iter()
            .map(|(id, t, g)| (id, (t, g)))
            .collect();
    }

    /// A record's changes.
    #[allow(clippy::type_complexity)]
    fn apply(
        &mut self,
        labels: Vec<(String, Option<CallLabels>)>,
        connections: Vec<([(String, String); 2], bool)>,
        owned: Vec<(String, Option<(String, String)>)>,
    ) {
        for (call, list) in labels {
            match list {
                Some(list) => self.labels.insert(call, list),
                None => self.labels.remove(&call),
            };
        }
        for (pair, present) in connections {
            self.connections.retain(|c| *c != pair);
            if present {
                self.connections.push(pair);
            }
        }
        for (id, o) in owned {
            match o {
                Some(o) => self.owned.insert(id, o),
                None => self.owned.remove(&id),
            };
        }
    }

    /// Back into `saved`.
    fn put(self, saved: &mut Saved) {
        saved.labels = self
            .labels
            .into_iter()
            .flat_map(|(call, list)| list.into_iter().map(move |(t, l)| [call.clone(), t, l]))
            .collect();
        saved.connections = self.connections;
        saved.native.owned = self
            .owned
            .into_iter()
            .map(|(id, (t, g))| (id, t, g))
            .collect();
    }
}

/// The journal: its current file and its sync thread.
pub(super) struct Journal {
    state: PathBuf,
    generation: u64,
    file: File,
    seq: u64,
    /// Bytes in the current file, and in the last snapshot.
    bytes: u64,
    snapshot: u64,
    /// The last record's other state (to write it only when it changes).
    globals: Vec<u8>,
    /// Records a failed write left out of the file (a full disk): written
    /// before the next one, so that none is lost and their order kept.
    unwritten: Vec<u8>,
    jobs: Sender<Job>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("generation", &self.generation)
            .field("seq", &self.seq)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

fn create(p: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(p)
}

impl Journal {
    /// Begin generation `generation` beside state file `state`, whose
    /// snapshot `snapshot` (encoded, with `journal_gen` = `generation`) is
    /// written first, synced, here; older journal files are removed.
    ///
    /// # Errors
    ///
    /// When the snapshot or the journal file cannot be written.
    pub(super) fn begin(state: &Path, generation: u64, snapshot: &[u8]) -> std::io::Result<Self> {
        let file = create(&path(state, generation))?;
        crate::state::write_bytes(state, snapshot)?;
        for (g, old) in files(state, 0) {
            if g < generation {
                let _ = std::fs::remove_file(old);
            }
        }
        let (jobs, rx) = std::sync::mpsc::channel();
        let sync_file = file.try_clone()?;
        let thread = std::thread::Builder::new()
            .name("rtpflux-journal".to_owned())
            .spawn(move || run(&rx, sync_file))?;
        Ok(Journal {
            state: state.to_owned(),
            generation,
            file,
            seq: 0,
            bytes: 0,
            snapshot: snapshot.len() as u64,
            globals: Vec::new(),
            unwritten: Vec::new(),
            jobs,
            thread: Some(thread),
        })
    }

    /// The generation of the current file.
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether `globals` (the record's other state, encoded) differs from
    /// the last written; it is remembered.
    pub(super) fn globals_changed(&mut self, globals: &[u8]) -> bool {
        if self.globals == globals {
            return false;
        }
        globals.clone_into(&mut self.globals);
        true
    }

    /// Append `r` (written, not synced: [`Self::release`] waits for it).
    ///
    /// What a failed write leaves in the file is cut off again: a later
    /// record after half of one would be unreadable, and with it all that
    /// follow. The record itself is kept, and written with the next.
    ///
    /// # Errors
    ///
    /// When it cannot be encoded or written.
    pub(super) fn append(&mut self, mut r: Record) -> std::io::Result<()> {
        self.seq += 1;
        r.seq = self.seq;
        serde_json::to_writer(&mut self.unwritten, &r).map_err(std::io::Error::other)?;
        self.unwritten.push(b'\n');
        // Whatever an earlier failure left that could not be cut off then.
        if self.file.metadata()?.len() != self.bytes {
            self.file.set_len(self.bytes)?;
        }
        if let Err(e) = self.file.write_all(&self.unwritten) {
            let _ = self.file.set_len(self.bytes);
            return Err(e);
        }
        self.bytes += self.unwritten.len() as u64;
        self.unwritten = Vec::new();
        Ok(())
    }

    /// Send `replies` once everything written so far is on the disk.
    pub(super) fn release(&self, replies: Vec<Release>) {
        if let Err(e) = self.jobs.send(Job::Sync(replies)) {
            // The sync thread is gone: answer now, as failed.
            if let Job::Sync(r) = e.0 {
                for x in r {
                    let _ = x.reply.send(x.failed);
                }
            }
        }
    }

    /// Write `bytes` to `path` (in place of it, synced) on the sync
    /// thread, in order: the replies released after this wait for it.
    pub(super) fn write(&self, path: PathBuf, bytes: Vec<u8>) {
        if let Err(e) = self.jobs.send(Job::Write { path, bytes })
            && let Job::Write { path, .. } = e.0
        {
            log::error!("{}: the sync thread is gone, not written", path.display());
        }
    }

    /// Whether the journal is large enough to be compacted.
    pub(super) fn wants_compacting(&self) -> bool {
        self.bytes + self.unwritten.len() as u64 > COMPACT_MIN.max(COMPACT_FACTOR * self.snapshot)
    }

    /// A new generation: the records go to a new file, and `snapshot`
    /// (taken now, encoded with `journal_gen` = the new generation) is
    /// written on the sync thread, after what is queued; the old files go
    /// once it is on the disk.
    ///
    /// # Errors
    ///
    /// When the new journal file cannot be made.
    pub(super) fn compact(&mut self, snapshot: Vec<u8>) -> std::io::Result<()> {
        let next = self.generation + 1;
        let file = create(&path(&self.state, next))?;
        let sync_file = file.try_clone()?;
        let old: Vec<PathBuf> = files(&self.state, 0)
            .into_iter()
            .filter(|(g, _)| *g < next)
            .map(|(_, p)| p)
            .collect();
        self.file = file;
        self.generation = next;
        self.bytes = 0;
        self.unwritten = Vec::new();
        self.snapshot = snapshot.len() as u64;
        let _ = self.jobs.send(Job::File(sync_file));
        let _ = self.jobs.send(Job::Snapshot {
            path: self.state.clone(),
            bytes: snapshot,
            old,
        });
        Ok(())
    }

    /// Wait for the sync thread to finish what is queued, and stop it.
    pub(super) fn close(&mut self) {
        let (tx, _rx) = std::sync::mpsc::channel();
        let jobs = std::mem::replace(&mut self.jobs, tx);
        drop(jobs);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.close();
    }
}

/// The sync thread: syncs in batches, then releases the replies that
/// waited; switches files; writes snapshots.
fn run(jobs: &Receiver<Job>, mut file: File) {
    let mut failed = false;
    while let Ok(first) = jobs.recv() {
        let mut batch = vec![first];
        batch.extend(jobs.try_iter());
        let mut waiting: Vec<Release> = Vec::new();
        // Everything written before the replies' jobs is synced before
        // they go: a file switch syncs the old file first.
        let sync = |file: &File, failed: &mut bool| {
            if let Err(e) = file.sync_data() {
                log::error!("state: syncing the journal: {e}");
                *failed = true;
            }
        };
        for job in batch {
            match job {
                Job::Sync(r) => waiting.extend(r),
                Job::File(next) => {
                    sync(&file, &mut failed);
                    file = next;
                }
                Job::Write { path, bytes } => {
                    if let Err(e) = crate::state::write_bytes(&path, &bytes) {
                        log::error!("writing {}: {e}", path.display());
                        failed = true;
                    }
                }
                Job::Snapshot { path, bytes, old } => {
                    sync(&file, &mut failed);
                    match crate::state::write_bytes(&path, &bytes) {
                        Ok(()) => {
                            for p in old {
                                let _ = std::fs::remove_file(p);
                            }
                        }
                        Err(e) => log::error!("state: writing {}: {e}", path.display()),
                    }
                }
            }
        }
        if !waiting.is_empty() {
            // Tests: a disk slower than a client waits.
            #[cfg(feature = "fault-injection")]
            if std::env::var("RTPFLUX_FAULT").is_ok_and(|v| v == "slow_sync") {
                std::thread::sleep(std::time::Duration::from_secs(6));
            }
            sync(&file, &mut failed);
            for r in waiting {
                let _ = r.reply.send(if failed { r.failed } else { r.ok });
            }
        }
        // A failed sync fails what waited on it; later ones try again.
        failed = false;
    }
    let _ = file.sync_data();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rtpflux-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn snapshot(generation: u64) -> Vec<u8> {
        let s = Saved {
            journal_gen: generation,
            ..Saved::default()
        };
        s.encode().unwrap()
    }

    fn endpoint(id: &str) -> SavedEndpoint {
        serde_json::from_value(serde_json::json!({
            "id": id, "tenant": "t", "session": "s", "kind": "local_offer",
            "generation": 1, "revision": 1, "ready": false, "created_unix_ms": 0
        }))
        .unwrap()
    }

    /// Records replayed onto the snapshot, through a compaction and a torn
    /// last record; a reply waits for its sync.
    #[test]
    fn records_snapshots_and_replies() {
        let d = dir("all");
        let state = d.join("state.json");
        let mut j = Journal::begin(&state, 1, &snapshot(1)).unwrap();
        let ep = |id: &str| Record {
            endpoints: vec![(id.to_owned(), Some(endpoint(id)))],
            ..Record::default()
        };
        j.append(ep("a")).unwrap();
        j.append(ep("b")).unwrap();
        j.append(Record {
            endpoints: vec![("a".to_owned(), None)],
            ..Record::default()
        })
        .unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        j.release(vec![Release {
            reply: tx,
            ok: b"ok".to_vec(),
            failed: b"failed".to_vec(),
        }]);
        assert_eq!(rx.recv().unwrap(), b"ok", "after its sync");
        let mut saved = crate::state::read(&state).unwrap().unwrap();
        let (_, last) = replay(&state, &mut saved);
        assert_eq!(last, 1);
        let ids: Vec<&str> = saved.endpoints.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["b"]);

        // Compacted: the snapshot has b; the new file has c, and a torn
        // record after it.
        let mut with_b = Saved {
            journal_gen: 2,
            ..Saved::default()
        };
        with_b.endpoints.push(endpoint("b"));
        j.compact(with_b.encode().unwrap()).unwrap();
        j.append(ep("c")).unwrap();
        j.close();
        std::fs::OpenOptions::new()
            .append(true)
            .open(path(&state, 2))
            .unwrap()
            .write_all(br#"{"seq":9,"endp"#)
            .unwrap();
        assert!(!path(&state, 1).exists(), "the old file went");
        let mut saved = crate::state::read(&state).unwrap().unwrap();
        assert_eq!(saved.journal_gen, 2);
        let (_, last) = replay(&state, &mut saved);
        assert_eq!(last, 2);
        let ids: Vec<&str> = saved.endpoints.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["b", "c"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A write that fails halfway (a full disk) leaves no half record for
    /// the next to be glued to, and its own record comes with the next.
    #[test]
    fn a_failed_write_loses_no_record() {
        let d = dir("failed");
        let state = d.join("state.json");
        let mut j = Journal::begin(&state, 1, &snapshot(1)).unwrap();
        let ep = |id: &str| Record {
            endpoints: vec![(id.to_owned(), Some(endpoint(id)))],
            ..Record::default()
        };
        j.append(ep("a")).unwrap();
        // The disk "full": a read-only handle refuses the write. Half a
        // record is left behind, as a short write leaves it.
        let good = std::mem::replace(&mut j.file, File::open(path(&state, 1)).unwrap());
        assert!(j.append(ep("b")).is_err());
        j.file = good;
        j.file.write_all(br#"{"seq":2,"endp"#).unwrap();
        j.append(ep("c")).unwrap();
        j.close();
        let mut saved = crate::state::read(&state).unwrap().unwrap();
        replay(&state, &mut saved);
        let ids: Vec<&str> = saved.endpoints.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn party(call: &str, tag: &str) -> (String, String) {
        (call.to_owned(), tag.to_owned())
    }

    /// Labels, connections and owned resources one by one on top of the
    /// snapshot's, and an older record's whole lists in its globals.
    #[test]
    fn per_entry_lists_and_older_globals() {
        let d = dir("entries");
        let state = d.join("state.json");
        let mut snap = Saved {
            journal_gen: 1,
            saved_ms: 5,
            ..Saved::default()
        };
        snap.labels.push(["c1".into(), "a".into(), "x".into()]);
        snap.connections.push([party("c1", "a"), party("c1", "b")]);
        snap.native
            .owned
            .push(("e1".into(), "t".into(), "g".into()));
        let mut j = Journal::begin(&state, 1, &snap.encode().unwrap()).unwrap();
        // Small globals with the record: they leave the lists alone.
        let small = Saved {
            version: 1,
            ..Saved::default()
        };
        j.append(Record {
            labels: vec![
                ("c2".into(), Some(vec![("b".into(), "y".into())])),
                ("c1".into(), None),
            ],
            connections: vec![
                ([party("c1", "a"), party("c1", "b")], false),
                ([party("c2", "a"), party("c2", "b")], true),
            ],
            owned: vec![
                ("e1".into(), None),
                ("e2".into(), Some(("t".into(), "g2".into()))),
            ],
            globals: Some(Box::new(small)),
            per_entry: true,
            at_ms: 9,
            ..Record::default()
        })
        .unwrap();
        j.close();
        let mut saved = crate::state::read(&state).unwrap().unwrap();
        replay(&state, &mut saved);
        assert_eq!(saved.labels, [["c2", "b", "y"].map(String::from)]);
        assert_eq!(saved.connections, [[party("c2", "a"), party("c2", "b")]]);
        assert_eq!(
            saved.native.owned,
            [("e2".to_owned(), "t".to_owned(), "g2".to_owned())]
        );
        assert_eq!(saved.saved_ms, 9, "the last record's time");

        // A record written before: its globals hold the whole lists.
        let mut snap2 = snap.clone();
        snap2.journal_gen = 2;
        let mut j = Journal::begin(&state, 2, &snap2.encode().unwrap()).unwrap();
        let mut whole = Saved {
            version: 1,
            saved_ms: 7,
            ..Saved::default()
        };
        whole.labels.push(["c3".into(), "a".into(), "z".into()]);
        j.append(Record {
            globals: Some(Box::new(whole)),
            ..Record::default()
        })
        .unwrap();
        j.close();
        let mut saved = crate::state::read(&state).unwrap().unwrap();
        replay(&state, &mut saved);
        assert_eq!(saved.labels, [["c3", "a", "z"].map(String::from)]);
        assert!(saved.connections.is_empty() && saved.native.owned.is_empty());
        assert_eq!(saved.saved_ms, 7);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
