//! Writing the dialogs to the state file and restoring them
//! ([`crate::state`]).

#[allow(clippy::wildcard_imports)]
use super::journal;
use super::*;

/// A snapshot read from `what`, if there is one of this version.
fn usable_state(what: &str, read: std::io::Result<Option<state::Saved>>) -> Option<state::Saved> {
    match read {
        Ok(Some(s)) if s.version == state::VERSION => Some(s),
        Ok(Some(s)) => {
            log::warn!(
                "state: {what} has version {}, not {}; ignored",
                s.version,
                state::VERSION
            );
            None
        }
        Ok(None) => None,
        Err(e) => {
            log::warn!("state: reading {what}: {e}");
            None
        }
    }
}

/// Rename an unusable state file to `<name>.bad` (replacing an older
/// one), so that the relay's next write does not destroy it.
fn set_aside(path: &std::path::Path) {
    let mut bad = path.as_os_str().to_owned();
    bad.push(".bad");
    let bad = std::path::PathBuf::from(bad);
    match std::fs::rename(path, &bad) {
        Ok(()) => log::warn!(
            "state: {} cannot be used; kept as {}",
            path.display(),
            bad.display()
        ),
        Err(e) => log::warn!("state: keeping {} aside: {e}", path.display()),
    }
}

/// A saved session's key and `to-tag`.
fn saved_tags(s: &state::SavedSession) -> Option<(SessionKey, Option<Vec<u8>>)> {
    let key = (state::unhex(&s.call_id)?, state::unhex(&s.from_tag)?);
    let to_tag = match &s.to_tag {
        Some(t) => Some(state::unhex(t)?),
        None => None,
    };
    Some((key, to_tag))
}

/// A connection as saved: (call-id, tag) of each party, as hex.
#[allow(clippy::ptr_arg)]
fn saved_connection((a, b): &(SessionKey, SessionKey)) -> [(String, String); 2] {
    [a, b].map(|p| (state::hex(&p.0), state::hex(&p.1)))
}

/// The parties' SDPs of a saved session.
fn restored_sdps(s: &state::SavedSession) -> Vec<(Vec<u8>, Vec<u8>)> {
    s.sdps
        .iter()
        .filter_map(|(t, d)| Some((state::unhex(t)?, d.clone().into_bytes())))
        .collect()
}

/// A session's `o=` versions, legacy OSRTP patterns and `via-branch`, as
/// saved.
type SavedMeta = (
    Vec<(Option<String>, u64, u64, u64)>,
    Vec<Vec<bool>>,
    Option<String>,
);

fn saved_meta(s: &Session) -> SavedMeta {
    let versions = s
        .versions
        .iter()
        .map(|(o, v, sess, input)| (o.as_deref().map(state::hex), *v, *sess, *input))
        .collect();
    let legacy = if s.legacy.iter().any(|l| !l.is_empty()) {
        s.legacy.to_vec()
    } else {
        Vec::new()
    };
    (versions, legacy, s.via_branch.as_deref().map(state::hex))
}

/// The `o=` versions of a saved session.
fn restored_versions(s: &state::SavedSession) -> sdp_edits::Versions {
    s.versions
        .iter()
        .filter_map(|(o, v, sess, input)| {
            let origin = match o {
                Some(o) => Some(state::unhex(o)?),
                None => None,
            };
            Some((origin, *v, *sess, *input))
        })
        .collect()
}

impl Control {
    /// Dialog `s` (stored under `key`) as saved, with its pending
    /// checkpoint (`track-state`).
    fn saved_session(&mut self, key: &SessionKey, s: &Session, live: bool) -> state::SavedSession {
        let (versions, legacy, via_branch) = saved_meta(s);
        let sdps: Vec<(String, String)> = s
            .sdps
            .iter()
            .map(|(t, d)| (state::hex(t), String::from_utf8_lossy(d).into_owned()))
            .collect();
        let media = s
            .media
            .iter()
            .map(|st| st.as_ref().map(|st| self.saved_media(st, live)))
            .collect();
        let checkpoint = s
            .checkpoint
            .as_ref()
            .map(|c| Box::new(self.saved_session(&c.0, &c.1, false)));
        state::SavedSession {
            call_id: state::hex(&key.0),
            from_tag: state::hex(&key.1),
            to_tag: s.to_tag.as_deref().map(state::hex),
            answered: s.answered,
            created: s.created,
            dir: s.dir.map(InterfaceId::get),
            media,
            sdps,
            versions,
            legacy,
            via_branch,
            checkpoint,
        }
    }

    /// A media section as saved, with the peers the worker learned.
    /// `live`: with the addresses the worker learned (a checkpoint's are
    /// as agreed: the relay call has the re-offer's).
    fn saved_media(&mut self, st: &MediaState, live: bool) -> state::SavedMedia {
        let legs = if live {
            self.relay.query(st.ports.id)
        } else {
            None
        };
        let peer = |i: usize| legs.as_ref().and_then(|l| l[i].peer);
        let (la, lb) = (st.leg(Party::A).rtp_slot(), st.leg(Party::B).rtp_slot());
        // Each endpoint's ICE, for the relay's agents.
        let ice_peer = |party: Party| {
            self.ice
                .get(&(st.ports.id, st.leg(party)))
                .map(|e| state::SavedIcePeer::of(&e.peer))
        };
        state::SavedMedia {
            port_a: st.ports.a.port(),
            port_b: st.ports.b.port(),
            a: state::SavedSide {
                ice_peer: ice_peer(Party::A),
                ..state::SavedSide::of(&st.a_side, (peer(la), peer(la + 1)))
            },
            b: state::SavedSide {
                ice_peer: ice_peer(Party::B),
                ..state::SavedSide::of(&st.b_side, (peer(lb), peer(lb + 1)))
            },
            flipped: st.flipped,
            a_transport: st.a_transport.name().unwrap_or("other").to_owned(),
            b_transport: st.b_transport.name().unwrap_or("other").to_owned(),
            a_tag: st.a_tag,
            a_mux: st.a_mux,
            mux: st.mux,
            mid: st
                .mid
                .as_ref()
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()),
            group: st.group,
            payload_types: st
                .payload_types
                .as_slice()
                .iter()
                .map(|p| p.get())
                .collect(),
            laws: (st.a_law.map(Pt::get), st.b_law.map(Pt::get)),
            audio: st
                .audio
                .map(|a| a.map(|(pt, c)| (pt.get(), c.name().to_owned()))),
            opus: st.opus.map(|p| p.map(Pt::get)),
            amr: st.amr.map(|p| p.map(Pt::get)),
            amr_wb: st.amr_wb.map(|p| p.map(Pt::get)),
            extras: self.saved_extras(st.ports.id),
            pending: st.pending(),
        }
    }

    /// The dialogs as a file record, with the peers the workers learned.
    pub(super) fn snapshot(&mut self) -> state::Saved {
        self.snapshot_with(true)
    }

    /// The state to save; with `live`, each call's learned peers are asked
    /// of its worker.
    pub(super) fn snapshot_with(&mut self, live: bool) -> state::Saved {
        let keys: Vec<(Vec<u8>, Vec<u8>)> = self.sessions.keys().cloned().collect();
        let mut sessions = Vec::with_capacity(keys.len());
        for key in keys {
            let Some(s) = self.sessions.get(&key).cloned() else {
                continue;
            };
            sessions.push(self.saved_session(&key, &s, live));
        }
        let mut saved = self.snapshot_parts(true);
        saved.sessions = sessions;
        saved.endpoints = self.saved_endpoints();
        saved.native = {
            let mut n = self.saved_native();
            self.saved_native_extra(&mut n);
            n
        };
        saved
    }

    /// The state but its sessions, endpoints and native part: what is
    /// kept about them (subscriptions, connections, copies, labels).
    /// Without `whole`, a journal record's globals: no connections or
    /// labels (written one by one) and no time (or every record would
    /// differ from the last).
    fn snapshot_parts(&mut self, whole: bool) -> state::Saved {
        state::Saved {
            version: state::VERSION,
            journal_gen: self
                .journal
                .as_ref()
                .map_or(0, journal::Journal::generation),
            saved_ms: if whole { unix_ms() } else { 0 },
            sessions: Vec::new(),
            subscriptions: self.saved_subscriptions(),
            // Those whose parties are both still there.
            connections: if whole {
                self.connections
                    .iter()
                    .filter(|(a, b)| {
                        self.party_legs(&a.0, &a.1).is_some()
                            && self.party_legs(&b.0, &b.1).is_some()
                    })
                    .map(saved_connection)
                    .collect()
            } else {
                Vec::new()
            },
            copies: self
                .copies
                .iter()
                .filter(|(a, b, _)| {
                    self.party_legs(&a.0, &a.1).is_some() && self.party_legs(&b.0, &b.1).is_some()
                })
                .map(|(a, b, both)| ([a, b].map(|p| (state::hex(&p.0), state::hex(&p.1))), *both))
                .collect(),
            labels: if whole {
                self.labels
                    .iter()
                    .flat_map(|(call, list)| {
                        list.iter()
                            .map(move |(tag, label)| [call, tag, label].map(|x| state::hex(x)))
                    })
                    .collect()
            } else {
                Vec::new()
            },
            endpoints: Vec::new(),
            native: state::SavedNative::default(),
        }
    }

    /// Write the dialogs to the state file and hand them to the Redis
    /// writer, whichever are set (Redis is written in the background).
    /// Write the state file now, synced, and say whether it worked: what
    /// a durable operation waits for before its outcome is recorded. The
    /// peers learned from media are not asked for (the relay learns them
    /// again); the next periodic write has them.
    ///
    /// # Errors
    ///
    /// When there is no state file, or it cannot be written.
    pub(super) fn save_durable(&mut self) -> std::io::Result<()> {
        let Some(path) = self.state_file.clone() else {
            return Err(std::io::Error::other("no state file"));
        };
        // The tombstones first: the state file no longer holds them.
        self.native.tombs_to_disk()?;
        let snapshot = self.snapshot_with(false);
        let bytes = snapshot.encode().map_err(std::io::Error::other)?;
        self.stats.state_writes.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = state::write_bytes(&path, &bytes) {
            self.stats
                .state_write_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        if let Some(w) = &self.state_redis {
            w.put(bytes);
        }
        Ok(())
    }

    pub fn save(&mut self) {
        if self.state_file.is_none() && self.state_redis.is_none() {
            return;
        }
        // With the journal: what changed, appended (Redis still gets the
        // whole state).
        if self.journal.is_some() {
            self.journal_flush();
            if self.state_redis.is_some() {
                let snapshot = self.snapshot();
                if let (Ok(bytes), Some(w)) = (snapshot.encode(), &self.state_redis) {
                    w.put(bytes);
                }
            }
            self.state_dirty = false;
            self.state_written = Instant::now();
            return;
        }
        if let Err(e) = self.native.tombs_to_disk() {
            log::warn!("state: tombstones: {e}");
        }
        let snapshot = self.snapshot();
        match snapshot.encode() {
            Ok(bytes) => {
                if let Some(path) = &self.state_file {
                    self.stats.state_writes.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = state::write_bytes(path, &bytes) {
                        self.stats
                            .state_write_failures
                            .fetch_add(1, Ordering::Relaxed);
                        log::warn!("state: writing {}: {e}", path.display());
                    }
                }
                if let Some(w) = &self.state_redis {
                    w.put(bytes);
                }
            }
            Err(e) => log::warn!("state: encoding: {e}"),
        }
        self.state_dirty = false;
        self.state_written = Instant::now();
    }

    /// The dialogs changed: the state is written soon
    /// ([`Control::flush_state`]).
    pub(super) fn mark_dirty(&mut self) {
        self.state_dirty = self.state_file.is_some() || self.state_redis.is_some();
    }

    /// Write the state file if the dialogs changed and it was last written
    /// at least a second ago: a busy relay writes it once a second, not
    /// after every command (each write asks every call's worker for its
    /// learned peers).
    pub fn flush_state(&mut self) {
        if self.state_dirty && self.state_written.elapsed() >= Duration::from_secs(1) {
            self.save();
        }
    }

    /// Recreate the saved dialogs on their old ports, from the newer of
    /// the state file and Redis; returns how many were restored. Dialogs
    /// that cannot be restored are logged and skipped.
    pub fn restore(&mut self) -> usize {
        let restored = self.restore_state();
        let unused = self.relay.forget_kept();
        if unused > 0 {
            log::info!("dtls: {unused} kept leg(s) of calls not restored");
        }
        restored
    }

    /// Once the ledger is open: the keyed outcomes the journal held go
    /// back in it, and the journal's new generation begins (with a
    /// snapshot of everything restored). Without a state file, nothing.
    pub fn begin_journal(&mut self) {
        for (tenant, key, entry) in std::mem::take(&mut self.replayed_ledger) {
            self.native.ledger.replayed(&tenant, &key, entry);
        }
        self.start_journal();
    }

    /// The last thing written at a stop: the whole state, its learned peers
    /// with it, as a new snapshot (and the journal closed), and the DTLS
    /// calls' keys, which the relay gives up.
    pub fn save_final(&mut self) {
        self.ownership_flush();
        if self.journal.is_some() {
            self.journal_compact(true);
            if let Some(mut j) = self.journal.take() {
                j.close();
            }
        }
        self.save();
        self.keep_dtls();
    }

    /// The very last: the DTLS calls' keys, taken from the relay, for the
    /// next one ([`crate::dtls_file`]).
    fn keep_dtls(&mut self) {
        let Some(path) = self.state_file.as_deref().map(crate::dtls_file::path) else {
            return;
        };
        let Some(kept) = self.relay.take_dtls() else {
            return;
        };
        match crate::dtls_file::write(&path, &kept, unix_ms()) {
            Ok(()) => log::info!("dtls: {} leg(s) kept for the next start", kept.legs.len()),
            Err(e) => log::warn!("dtls: writing {}: {e}", path.display()),
        }
    }

    /// After the restart: the journal's new generation begins with the
    /// whole state, written now.
    fn start_journal(&mut self) {
        let Some(path) = self.state_file.clone() else {
            return;
        };
        let generation = self.journal_last + 1;
        if let Err(e) = self.native.tombs_to_disk() {
            log::warn!("state: tombstones: {e}");
        }
        // The outcomes replayed from the old journal files are on the disk
        // before those files go.
        if let Err(e) = self.native.ledger.sync() {
            log::error!("ledger: syncing before the journal: {e}; the state is written whole");
            return;
        }
        let mut snap = self.snapshot_with(false);
        snap.journal_gen = generation;
        let begun = snap
            .encode()
            .and_then(|bytes| journal::Journal::begin(&path, generation, &bytes));
        match begun {
            Ok(j) => {
                self.journal = Some(j);
                if self.native.ledger.durable() {
                    self.native.ledger.set_lazy();
                }
                // `[ha]`'s claims are written on the journal's sync
                // thread too, in order with the replies.
                if let Some(ha) = self.native.ha.as_mut() {
                    ha.defer_writes();
                }
                self.forget_changes();
                log::info!("state: journal generation {generation}");
            }
            Err(e) => log::error!(
                "state: the journal of {} cannot begin: {e}; the state is written whole",
                path.display()
            ),
        }
    }

    /// `[ha]`'s newest claims, if saved since, handed to the journal's
    /// sync thread (written before any reply released after this).
    /// Whether there were any.
    pub(super) fn ownership_flush(&mut self) -> bool {
        let Some((path, bytes)) = self
            .native
            .ha
            .as_mut()
            .and_then(super::ownership::Ownership::take_unwritten)
        else {
            return false;
        };
        match &self.journal {
            Some(j) => j.write(path, bytes),
            // (Deferred only with a journal; written here otherwise.)
            None => {
                if let Err(e) = state::write_bytes(&path, &bytes) {
                    log::error!("ownership: writing {}: {e}", path.display());
                }
            }
        }
        true
    }

    /// Whether changes go to the state journal.
    pub(super) fn journal_active(&self) -> bool {
        self.journal.is_some()
    }

    /// Everything is written: no change is pending.
    fn forget_changes(&mut self) {
        self.sessions.forget_changes();
        self.extras.forget_changes();
        self.native.endpoints.forget_changes();
        self.native.recordings.forget_changes();
        self.native.tombs_new.clear();
        self.labels.forget_changes();
        self.connections.forget_changes();
        self.native.owned.forget_changes();
    }

    /// The state but its sessions, endpoints, recordings, tombstones,
    /// labels, connections and owned resources (each journal record has
    /// those that changed). Small: what does not grow with the calls.
    fn globals(&mut self) -> state::Saved {
        let mut native = self.saved_native();
        self.saved_native_parts(&mut native, false);
        native.tombstones.clear();
        let mut g = self.snapshot_parts(false);
        g.native = native;
        g
    }

    /// What changed since the last record, as a record (with `ledger`, the
    /// keyed outcomes it makes durable).
    fn journal_record(
        &mut self,
        ledger: Vec<(String, String, super::ledger::Entry)>,
    ) -> journal::Record {
        let changed = self.sessions.take_changes();
        let extras = self.extras.take_changes();
        let endpoints = self.native.endpoints.take_changes();
        let recordings = self.native.recordings.take_changes();
        let mut keys: std::collections::BTreeSet<SessionKey> = changed.into_iter().collect();
        if !extras.is_empty() {
            // A call's extras are saved with the session it belongs to.
            for (k, s) in &self.sessions {
                if s.media
                    .iter()
                    .flatten()
                    .any(|st| extras.contains(&st.ports.id))
                {
                    keys.insert(k.clone());
                }
            }
        }
        let mut sessions = Vec::with_capacity(keys.len());
        for k in keys {
            let saved = self
                .sessions
                .get(&k)
                .cloned()
                .map(|s| self.saved_session(&k, &s, false));
            sessions.push((state::hex(&k.0), state::hex(&k.1), saved));
        }
        let endpoints = endpoints
            .into_iter()
            .map(|id| {
                let e = self
                    .native
                    .endpoints
                    .get(&id)
                    .map(|e| super::native::saved_endpoint(e, self.native.ivr.get(&id)));
                (id, e)
            })
            .collect();
        let recordings = recordings
            .into_iter()
            .map(|id| {
                let r = self
                    .native
                    .recordings
                    .get(&id)
                    .map(|r| self.recording_to_save(r));
                (id, r)
            })
            .collect();
        let labels = self
            .labels
            .take_changes()
            .into_iter()
            .map(|call| {
                let list = self.labels.get(&call).map(|l| {
                    l.iter()
                        .map(|(t, l)| (state::hex(t), state::hex(l)))
                        .collect()
                });
                (state::hex(&call), list)
            })
            .collect();
        let connections = self
            .connections
            .take_changes()
            .into_iter()
            .map(|(c, present)| (saved_connection(&c), present))
            .collect();
        let owned = self
            .native
            .owned
            .take_changes()
            .into_iter()
            .map(|id| {
                let o = self.native.owned.get(&id).cloned();
                (id, o)
            })
            .collect();
        let globals = self.globals();
        let changed_globals = match (serde_json::to_vec(&globals), self.journal.as_mut()) {
            (Ok(bytes), Some(j)) => j.globals_changed(&bytes),
            _ => true,
        };
        journal::Record {
            seq: 0,
            sessions,
            endpoints,
            recordings,
            tombs: std::mem::take(&mut self.native.tombs_new),
            labels,
            connections,
            owned,
            globals: changed_globals.then(|| Box::new(globals)),
            per_entry: true,
            at_ms: unix_ms(),
            ledger,
        }
    }

    /// Append what changed (with `ledger`); then compact if it is time.
    ///
    /// # Errors
    ///
    /// When there is no journal, or the record cannot be written.
    pub(super) fn journal_append(
        &mut self,
        ledger: Vec<(String, String, super::ledger::Entry)>,
    ) -> std::io::Result<()> {
        if self.journal.is_none() {
            return Err(std::io::Error::other("no state journal"));
        }
        let r = self.journal_record(ledger);
        if !r.is_empty() {
            self.stats.state_writes.fetch_add(1, Ordering::Relaxed);
            let appended = self.journal.as_mut().map(|j| j.append(r));
            if let Some(Err(e)) = appended {
                self.stats
                    .state_write_failures
                    .fetch_add(1, Ordering::Relaxed);
                // The records kept for the next write do not grow without
                // end: past the size, a snapshot is tried instead.
                if self
                    .journal
                    .as_ref()
                    .is_some_and(journal::Journal::wants_compacting)
                {
                    self.journal_compact(false);
                }
                return Err(e);
            }
        }
        if self
            .journal
            .as_ref()
            .is_some_and(journal::Journal::wants_compacting)
        {
            self.journal_compact(false);
        }
        Ok(())
    }

    /// What changed, appended (not waited for).
    fn journal_flush(&mut self) {
        if let Err(e) = self.journal_append(Vec::new()) {
            log::warn!("state: the journal: {e}");
        }
    }

    /// The whole state as a new snapshot, and a new journal file (the
    /// ledger and tombstones synced first: the old journal goes).
    fn journal_compact(&mut self, live: bool) {
        if let Err(e) = self.native.tombs_to_disk() {
            log::warn!("state: tombstones: {e}");
        }
        if let Err(e) = self.native.ledger.sync() {
            log::error!("ledger: syncing before a compaction: {e}");
            return;
        }
        let Some(generation) = self.journal.as_ref().map(journal::Journal::generation) else {
            return;
        };
        let mut snap = self.snapshot_with(live);
        snap.journal_gen = generation + 1;
        let compacted = snap.encode().and_then(|bytes| match self.journal.as_mut() {
            Some(j) => j.compact(bytes),
            None => Ok(()),
        });
        match compacted {
            Ok(()) => self.forget_changes(),
            Err(e) => log::error!("state: compacting the journal: {e}"),
        }
    }

    /// Queue the reply to the last native request until its record is on
    /// the disk, if it waits for one; else `None` (send it now).
    pub(super) fn hold_reply(
        &mut self,
        reply: std::sync::mpsc::SyncSender<Vec<u8>>,
        ok: Vec<u8>,
    ) -> Option<(std::sync::mpsc::SyncSender<Vec<u8>>, Vec<u8>)> {
        let Some(failed) = self.native_release.take() else {
            return Some((reply, ok));
        };
        let Some(j) = &self.journal else {
            return Some((reply, ok));
        };
        j.release(vec![journal::Release {
            reply,
            ok,
            failed: serde_json::to_vec(&failed).unwrap_or_default(),
        }]);
        None
    }

    fn restore_state(&mut self) -> usize {
        let file = self.state_file.as_ref().and_then(|path| {
            let what = path.display().to_string();
            let read = state::read(path);
            // A file that is there but cannot be used is kept aside: the
            // next write would replace it, and with it any chance of
            // recovering the calls by hand.
            let unusable = match &read {
                Err(e) => e.kind() == std::io::ErrorKind::InvalidData,
                Ok(Some(s)) => s.version != state::VERSION,
                Ok(None) => false,
            };
            if unusable {
                set_aside(path);
            }
            let snapshot = usable_state(&what, read);
            // The journal's records on top (a crash between snapshots).
            let had = snapshot.is_some();
            let mut saved = snapshot.unwrap_or_else(|| state::Saved {
                version: state::VERSION,
                ..state::Saved::default()
            });
            let (ledger, last) = journal::replay(path, &mut saved);
            let replayed = !ledger.is_empty() || last > saved.journal_gen.saturating_sub(1);
            self.journal_last = last;
            self.replayed_ledger = ledger;
            (had || replayed).then_some(saved)
        });
        let redis = self.state_redis.as_ref().and_then(|w| {
            let t = w.target();
            usable_state(
                &t.describe(),
                t.get()
                    .and_then(|v| v.as_deref().map(state::Saved::decode).transpose()),
            )
        });
        let Some(saved) = state::newer(file, redis) else {
            return 0;
        };
        let mut restored = 0;
        for s in saved.sessions {
            match self.restore_session(&s) {
                Ok(()) => restored += 1,
                Err(e) => log::warn!(
                    "state: call {}: not restored: {e}",
                    String::from_utf8_lossy(&state::unhex(&s.call_id).unwrap_or_default())
                ),
            }
        }
        for [call, tag, label] in &saved.labels {
            if let (Some(c), Some(t), Some(l)) =
                (state::unhex(call), state::unhex(tag), state::unhex(label))
            {
                self.labels.entry(c).or_default().push((t, l));
            }
        }
        // Connections, once both their calls are back.
        for c in &saved.connections {
            let party =
                |(call, tag): &(String, String)| Some((state::unhex(call)?, state::unhex(tag)?));
            let (Some(a), Some(b)) = (party(&c[0]), party(&c[1])) else {
                continue;
            };
            if let Err(e) = self.connect_parties(&a, &b) {
                log::warn!(
                    "state: call {}: connection not restored: {e}",
                    String::from_utf8_lossy(&a.0)
                );
            }
        }
        for (c, both) in &saved.copies {
            let party =
                |(call, tag): &(String, String)| Some((state::unhex(call)?, state::unhex(tag)?));
            let (Some(a), Some(b)) = (party(&c[0]), party(&c[1])) else {
                continue;
            };
            if let Err(e) = self.copy_party(&a, &b, *both) {
                log::warn!(
                    "state: call {}: copies not restored: {e}",
                    String::from_utf8_lossy(&a.0)
                );
            }
        }
        self.restore_endpoints(&saved.endpoints, &saved.native);
        self.restore_native_extra(&saved.native);
        for s in &saved.subscriptions {
            if let Err(e) = self.restore_subscription(s) {
                log::warn!(
                    "state: call {}: subscription not restored: {e}",
                    String::from_utf8_lossy(&state::unhex(&s.call_id).unwrap_or_default())
                );
            }
        }
        self.gauges();
        restored
    }

    pub(super) fn restore_session(&mut self, s: &state::SavedSession) -> Result<(), Error> {
        let (key, mut session) = self.restored_session(s, &[])?;
        // A re-offer's checkpoint: on the dialog's relay calls (the same
        // ports), and those the re-offer removed.
        if let Some(cp) = &s.checkpoint {
            let shared: Vec<MediaState> = session.media.iter().flatten().copied().collect();
            match self.restored_session(cp, &shared) {
                Ok((k, c)) => session.checkpoint = Some(Box::new((k, c))),
                Err(e) => log::warn!(
                    "state: call {}: the re-offer's checkpoint not restored: {e}",
                    String::from_utf8_lossy(&key.0)
                ),
            }
        }
        self.sessions.insert(key.clone(), session);
        self.update_holds(&key);
        Ok(())
    }

    /// The media section saved as `m`: on its relay call in common with
    /// `shared` (the same ports, in this dialog's order), or on one made
    /// again (true).
    fn restored_section(
        &mut self,
        m: &state::SavedMedia,
        shared: &[MediaState],
        [bound_a, bound_b]: [bool; 2],
    ) -> Result<(MediaState, bool), Error> {
        let bad = || Error::State(StateError::UnreadableEntry);
        let (a_side, b_side) = (m.a.side().ok_or_else(bad)?, m.b.side().ok_or_else(bad)?);
        let common = shared.iter().find_map(|sh| {
            let (pa, pb) = (sh.ports.a.port(), sh.ports.b.port());
            if (pa, pb) == (m.port_a, m.port_b) {
                Some(sh.ports)
            } else if (pb, pa) == (m.port_a, m.port_b) {
                Some(CallPorts {
                    a: sh.ports.b,
                    b: sh.ports.a,
                    ..sh.ports
                })
            } else {
                None
            }
        });
        let made_here = common.is_none();
        let ports = match common {
            Some(p) => p,
            // The relay call's legs in its own order.
            None if m.flipped => {
                let p = self
                    .relay
                    .restore_call_bound(b_side, a_side, (m.port_b, m.port_a), [bound_b, bound_a])
                    .map_err(Error::Relay)?;
                CallPorts {
                    a: p.b,
                    b: p.a,
                    ..p
                }
            }
            None => self
                .relay
                .restore_call_bound(a_side, b_side, (m.port_a, m.port_b), [bound_a, bound_b])
                .map_err(Error::Relay)?,
        };
        let mut st = MediaState::restored(ports, m, &a_side, &b_side);
        if let Some(p) = &m.pending {
            st.restore_pending(p);
        }
        Ok((st, made_here))
    }

    /// The dialog saved as `s`, on its relay calls made again, but for
    /// those it has in common with `shared` (a checkpoint's with its
    /// dialog's: the same ports), which are taken as they are.
    fn restored_session(
        &mut self,
        s: &state::SavedSession,
        shared: &[MediaState],
    ) -> Result<(SessionKey, Session), Error> {
        let bad = || Error::State(StateError::UnreadableEntry);
        let (key, to_tag) = saved_tags(s).ok_or_else(bad)?;
        // A created party's hidden side (the offerer's or the answerer's):
        // restored without sockets, as it was made.
        let bound = [
            !super::create::is_creator(&key.1),
            !to_tag.as_deref().is_some_and(super::create::is_creator),
        ];
        if s.dir.iter().any(|&i| i >= self.interfaces.len()) {
            return Err(Error::State(StateError::GoneInterface));
        }
        if s.media
            .iter()
            .flatten()
            .any(|m| m.group.is_some_and(|g| g >= s.media.len()))
        {
            return Err(bad());
        }
        let mut states: Vec<Option<MediaState>> = Vec::with_capacity(s.media.len());
        // Which of `states` this made (the others are `shared`'s).
        let mut fresh: Vec<bool> = Vec::with_capacity(s.media.len());
        let made = |states: &[Option<MediaState>], fresh: &[bool]| -> Vec<Option<MediaState>> {
            states
                .iter()
                .zip(fresh)
                .map(|(st, &f)| st.filter(|_| f))
                .collect()
        };
        for m in &s.media {
            let Some(m) = m else {
                states.push(None);
                fresh.push(false);
                continue;
            };
            match self.restored_section(m, shared, bound) {
                Ok((st, made_here)) => {
                    states.push(Some(st));
                    fresh.push(made_here);
                }
                Err(e) => {
                    let mine = made(&states, &fresh);
                    self.end_session(&Session::bare(s.dir.map(InterfaceId::new), mine));
                    return Err(e);
                }
            }
        }
        // (A checkpoint's group is its dialog's, already set.)
        if let Some(p) = states
            .iter()
            .flatten()
            .find_map(|st| st.group)
            .and_then(|g| states.get(g).copied().flatten())
            .filter(|_| shared.is_empty())
        {
            let group: Vec<(CallId, Vec<Pt>)> = states
                .iter()
                .flatten()
                .filter(|st| st.group.is_some())
                .map(|st| (st.ports.id, st.payload_types.as_slice().to_vec()))
                .collect();
            if let Err(e) = self.relay.bundle(p.ports.id, &group) {
                let mine = made(&states, &fresh);
                self.end_session(&Session::bare(s.dir.map(InterfaceId::new), mine));
                return Err(Error::Relay(e));
            }
        }
        // An offer never answered waits for its answer again.
        let answered = s.answered || to_tag.is_some();
        if !answered {
            for st in made(&states, &fresh).iter().flatten() {
                let id = st.ports.id;
                Self::logged(
                    "waiting for its answer",
                    id,
                    self.relay.awaiting_answer(id, Some(self.offer_timeout)),
                );
            }
        }
        for (i, (m, st)) in s.media.iter().zip(&made(&states, &fresh)).enumerate() {
            if let (Some(m), Some(st)) = (m, st) {
                self.restore_extras(&key, to_tag.as_deref(), i, st, &m.extras);
                self.ice_restored(st, m, to_tag.is_some());
            }
        }
        log::info!(
            "state: call {} restored ({} media section(s))",
            String::from_utf8_lossy(&key.0),
            states.iter().flatten().count()
        );
        let session = Session {
            created: s.created,
            generation: self.new_generation(),
            to_tag,
            answered,
            dir: s.dir.map(InterfaceId::new),
            media: states,
            sdps: restored_sdps(s),
            versions: restored_versions(s),
            legacy: [0, 1].map(|i| s.legacy.get(i).cloned().unwrap_or_default()),
            via_branch: s.via_branch.as_deref().and_then(state::unhex),
            checkpoint: None,
        };
        Ok((key, session))
    }

    /// What to save of relay call `id`: its extras, without an
    /// announcement that is over.
    pub(super) fn saved_extras(&self, id: CallId) -> state::SavedExtras {
        let mut x = self.extras.get(&id).cloned().unwrap_or_default();
        let now = unix_ms();
        for p in &mut x.playing {
            if p.as_ref().is_some_and(|p| p.elapsed(now).is_none()) {
                *p = None;
            }
        }
        x
    }

    /// Block again on relay call `id` what each leg's `blocked` bits say.
    fn restore_blocked(&mut self, id: CallId, blocked: [crate::relay::Blocks; 2]) {
        for (leg, blocks) in blocked.into_iter().enumerate() {
            for what in blocks.kinds() {
                if let Err(e) = self.relay.block(id, CallLeg::of_b(leg == 1), what, true) {
                    log::warn!("state: call {id}: blocking: {e}");
                }
            }
        }
    }

    /// Set `x` again on the restored relay call of `st`.
    pub(super) fn restore_extras(
        &mut self,
        key: &(Vec<u8>, Vec<u8>),
        to_tag: Option<&[u8]>,
        index: usize,
        st: &MediaState,
        x: &state::SavedExtras,
    ) {
        let id = st.ports.id;
        if x.dtmf_security.iter().any(Option::is_some) {
            self.restore_security(st, x.dtmf_security);
        }
        if x.echo != [0, 0] {
            let legs = x.echo.map(crate::relay::Echo::of_code);
            if let Err(e) = self.relay.echo(id, legs) {
                log::warn!("state: call {id}: media echo: {e}");
            }
        }
        self.restore_blocked(id, x.blocked);
        let settings = x.recording_settings.unwrap_or(self.recording_settings);
        if let Some(path) = &x.recording
            && let Err(e) = self.relay.record(
                id,
                Some(super::features::recording_spec(
                    key,
                    to_tag,
                    index,
                    st,
                    path.into(),
                    (settings, x.recording_metadata.clone()),
                )),
            )
        {
            log::warn!("state: call {id}: recording: {e}");
        }
        if x.recording.is_some()
            && x.recording_paused
            && let Err(e) = self.relay.pause_recording(id, true)
        {
            log::warn!("state: call {id}: pausing the recording: {e}");
        }
        let now = unix_ms();
        let mut kept = state::SavedExtras {
            playing: [None, None],
            ..x.clone()
        };
        for (leg, p) in x.playing.iter().enumerate() {
            let Some(p) = p else { continue };
            let Some(elapsed) = p.elapsed(now) else {
                continue;
            };
            // The law the leg receives: logical side B is the relay's B leg
            // unless the dialog's roles were swapped.
            let law = if (leg == 1) == st.flipped {
                st.a_law
            } else {
                st.b_law
            };
            let Some(pt) = law else { continue };
            let media = std::fs::read(&p.file)
                .map_err(Box::<dyn std::error::Error>::from)
                .and_then(|b| crate::media_file::load_media(&b, pt).map_err(Into::into));
            let codes = match media {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("state: call {id}: announcement {}: {e}", p.file);
                    continue;
                }
            };
            // 8 codes a millisecond, in whole 20 ms packets.
            let skip = usize::try_from(elapsed / 20 * 160).unwrap_or(usize::MAX);
            let Some(plan) = crate::relay::play::plan(
                codes.len(),
                p.start_ms,
                p.length_ms,
                p.repeat,
                p.repeat_ms,
            ) else {
                continue;
            };
            let playing = crate::relay::Playing {
                codes: codes[plan.start..plan.start + plan.len].into(),
                pt,
                repeat: plan.repeat,
                skip,
                limit: plan.limit,
            };
            match self.relay.play(id, CallLeg::of_b(leg == 1), Some(playing)) {
                Ok(_) => kept.playing[leg] = Some(p.clone()),
                Err(e) => log::warn!("state: call {id}: announcement: {e}"),
            }
        }
        if !kept.is_empty() {
            self.extras.insert(id, kept);
        }
    }
}
