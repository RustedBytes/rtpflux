//! A video router: one room's tracks and subscriptions, on a thread of its
//! own.
//!
//! - **Tracks.** A published section's packets arrive from its worker
//!   (copied after SRTP). Only its VP8 payload type is forwarded; each
//!   packet is kept in the track's cache, a fixed ring of [`CACHE`]
//!   packets (about a second at 720p), never growing.
//! - **Subscriptions.** A slot (a section of a subscriber's endpoint)
//!   shows one track. Its packets go out under the slot's own SSRC, with
//!   continuous sequence numbers and timestamps
//!   ([`rtpflux_core::video::Rewriter`]); a new source starts on a
//!   keyframe.
//! - **Feedback.** A subscriber's NACK is answered from the cache (as RTX
//!   when the slot has an RTX payload type), never passed on. PLI and FIR
//!   ask the publisher for a keyframe, at most once per track every
//!   [`PLI_GAP`]. So do a subscription starting and a source switch. A
//!   slot still waiting after [`KEYFRAME_RETRY`] asks again, and after
//!   [`KEYFRAME_TIMEOUT`] it is reported.
//! - **Pause.** A track paused by the moderator, or whose publisher has
//!   sent nothing for [`QUIET`], is not forwarded. Its quiet spells are
//!   reported, and it resumes on a keyframe.
//!
//! The thread never waits for a worker: a full queue drops the packet.
//! Packets for one worker are woken for once per batch.

use crate::relay::media_events::{MediaEventKind, MediaEvents, Subject};
use crate::relay::{VideoIn, VideoOut};
use rtpflux_core::rtp::{self, Pt, Ssrc};
use rtpflux_core::video::{self as v, Feedback, Rewriter, Vp8Start};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::time::{Duration, Instant};

/// Packets a track's cache keeps.
pub const CACHE: usize = 512;
/// The largest packet cached (larger ones are forwarded, not cached).
const CACHE_MAX: usize = 1300;
/// Packets queued for a router, at most.
pub const QUEUE: usize = 1024;
/// The least time between two keyframe requests for a track.
pub const PLI_GAP: Duration = Duration::from_millis(300);
/// A slot waiting this long for a keyframe asks again.
pub const KEYFRAME_RETRY: Duration = Duration::from_secs(1);
/// … and this long is reported.
pub const KEYFRAME_TIMEOUT: Duration = Duration::from_secs(3);
/// A track with no packet for this long is quiet (paused).
pub const QUIET: Duration = Duration::from_secs(2);
/// Feedback items read from one RTCP packet, at most.
const FEEDBACK_LIMIT: usize = 64;
/// The key of a nudge (no packet: the asks are to be read).
const NUDGE: u32 = u32::MAX;
/// How long the thread sleeps when nothing arrives (its timers' grain).
const TICK: Duration = Duration::from_millis(50);

/// What the control side asks of a router.
pub enum Ask {
    /// Track `track` is published: its packets come tagged `track`; `out`
    /// sends RTCP (PLI) to its publisher; `pt` its VP8 payload type.
    Publish {
        track: u32,
        out: VideoOut,
        pt: Pt,
    },
    Unpublish(u32),
    /// The moderator pauses (or resumes) a track.
    TrackPaused(u32, bool),
    /// Subscription `sub`: a slot sending through `out`, VP8 as `pt` (and
    /// RTX as `rtx`), under `ssrc` (and `rtx_ssrc`), showing `track`.
    Subscribe(Box<Subscribing>),
    /// The slot shows another track (`None`: nothing), or pauses.
    Set {
        sub: u32,
        track: Option<Option<u32>>,
        paused: Option<bool>,
    },
    Unsubscribe(u32),
    /// The current counters.
    Query(SyncSender<Snapshot>),
}

/// A subscription to start.
pub struct Subscribing {
    pub sub: u32,
    pub out: VideoOut,
    pub pt: Pt,
    pub rtx: Option<Pt>,
    pub ssrc: Ssrc,
    pub rtx_ssrc: Ssrc,
    pub track: Option<u32>,
    pub paused: bool,
}

/// A router's counters.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Snapshot {
    pub tracks: Vec<TrackStats>,
    pub subscriptions: Vec<SubStats>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TrackStats {
    pub track_id: u32,
    pub packets: u64,
    pub octets: u64,
    pub keyframes: u64,
    pub plis_sent: u64,
    pub paused: bool,
    pub quiet: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SubStats {
    pub subscription_id: u32,
    pub track_id: Option<u32>,
    pub packets: u64,
    pub nacks: u64,
    pub retransmitted: u64,
    pub plis: u64,
    pub dropped: u64,
    pub waiting_keyframe: bool,
}

/// One cached packet of a track.
#[derive(Clone, Copy)]
struct Cached {
    seq: u16,
    ts: u32,
    marker: bool,
    len: u16,
    data: [u8; CACHE_MAX],
}

struct Track {
    out: VideoOut,
    pt: Pt,
    /// The publisher's SSRC (learnt from its packets).
    source: Option<Ssrc>,
    cache: Box<[Option<Cached>]>,
    paused: bool,
    last_packet: Option<Instant>,
    quiet: bool,
    last_pli: Option<Instant>,
    /// The subscriptions showing it (kept as they change, so a packet
    /// finds them without a search).
    watchers: Vec<u32>,
    stats: TrackStats,
}

impl Track {
    /// Keep a packet in the cache (one too large is not kept).
    fn keep(&mut self, seq: u16, ts: u32, marker: bool, payload: &[u8]) {
        if payload.len() > CACHE_MAX {
            return;
        }
        let mut c = Cached {
            seq,
            ts,
            marker,
            len: u16::try_from(payload.len()).unwrap_or(0),
            data: [0; CACHE_MAX],
        };
        if let Some(d) = c.data.get_mut(..payload.len()) {
            d.copy_from_slice(payload);
        }
        if let Some(slot) = self.cache.get_mut(usize::from(seq) % CACHE) {
            *slot = Some(c);
        }
    }

    fn cached(&self, seq: u16) -> Option<&Cached> {
        self.cache
            .get(usize::from(seq) % CACHE)
            .and_then(Option::as_ref)
            .filter(|c| c.seq == seq)
    }
}

struct Sub {
    out: VideoOut,
    pt: Pt,
    rtx: Option<Pt>,
    ssrc: Ssrc,
    rtx_ssrc: Ssrc,
    rtx_seq: u16,
    track: Option<u32>,
    paused: bool,
    rewriter: Rewriter,
    /// Since when it waits for a keyframe, when it last asked, and
    /// whether the wait was reported.
    waiting_since: Option<Instant>,
    asked: Option<Instant>,
    reported: bool,
    stats: SubStats,
}

impl Sub {
    /// Whether it shows `track` now.
    fn shows(&self, track: u32) -> bool {
        self.track == Some(track) && !self.paused
    }
}

/// The control side's handle on a router.
#[derive(Debug)]
pub struct RouterHandle {
    pub id: u32,
    asks: Sender<Ask>,
    /// Where workers copy media and feedback.
    input: SyncSender<VideoIn>,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    /// Copies workers could not queue.
    pub dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for Ask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ask")
    }
}

impl RouterHandle {
    /// A tap for a worker: leg `key`'s RTP (`rtp`) and feedback
    /// (`feedback`) to this router.
    #[must_use]
    pub fn tap(&self, key: u32, rtp: bool, feedback: bool) -> crate::relay::VideoTap {
        crate::relay::VideoTap {
            tx: self.input.clone(),
            key,
            rtp,
            feedback,
            dropped: Arc::clone(&self.dropped),
        }
    }

    /// Ask it `ask`; whether its thread took it (false: it stopped). The
    /// thread is nudged, so the ask is taken before any packet that
    /// follows it.
    #[must_use]
    pub fn ask(&self, ask: Ask) -> bool {
        let sent = self.asks.send(ask).is_ok();
        let _ = self.input.try_send(VideoIn::new(NUDGE, false, &[]));
        sent
    }

    /// Its counters, if it answers within `wait`.
    #[must_use]
    pub fn query(&self, wait: Duration) -> Option<Snapshot> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if !self.ask(Ask::Query(tx)) {
            return None;
        }
        rx.recv_timeout(wait).ok()
    }

    /// Whether its thread runs.
    #[must_use]
    pub fn running(&self) -> bool {
        !self.done.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for RouterHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Sets its flag when its thread ends (a panic included).
struct Done(Arc<AtomicBool>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Start router `id`; its events go to `events`.
///
/// # Errors
///
/// When its thread cannot start.
pub fn start(id: u32, events: MediaEvents) -> std::io::Result<RouterHandle> {
    let (asks, asks_rx) = std::sync::mpsc::channel();
    let (input, input_rx) = std::sync::mpsc::sync_channel(QUEUE);
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let (s, d) = (Arc::clone(&stop), Done(Arc::clone(&done)));
    std::thread::Builder::new()
        .name("rtpflux-video".to_owned())
        .spawn(move || {
            let _done = d;
            let mut r = Router::new(id, events);
            r.run(&asks_rx, &input_rx, &s);
        })?;
    Ok(RouterHandle {
        id,
        asks,
        input,
        stop,
        done,
        dropped: Arc::default(),
    })
}

/// Slots given up whose numbering is kept, at most (the latest).
const RETIRED_MAX: usize = 1024;

struct Router {
    id: u32,
    events: MediaEvents,
    /// The SSRC its own RTCP (PLI) goes out under.
    ssrc: Ssrc,
    tracks: HashMap<u32, Track>,
    subs: HashMap<u32, Sub>,
    /// The numbering of slots given up, by SSRC: one taken again goes on
    /// from there (under SRTP, a number used before is refused).
    retired: VecDeque<(Ssrc, Rewriter, u16)>,
    /// Outputs with packets queued since the last wake: (track or
    /// subscription, which).
    woken: Vec<(bool, u32)>,
    /// Reused: an output packet, a payload, feedback items (nothing is
    /// allocated per packet).
    buf: Box<[u8; 1600]>,
    payload: Box<[u8; 1600]>,
    items: Vec<Feedback>,
}

impl Router {
    fn new(id: u32, events: MediaEvents) -> Self {
        Router {
            id,
            events,
            ssrc: Ssrc::new(0x5f00_0000 | (id & 0x00ff_ffff)),
            tracks: HashMap::new(),
            subs: HashMap::new(),
            retired: VecDeque::new(),
            woken: Vec::new(),
            buf: Box::new([0; 1600]),
            payload: Box::new([0; 1600]),
            items: Vec::with_capacity(FEEDBACK_LIMIT),
        }
    }

    /// Track `track`'s watchers again, from the subscriptions.
    fn rewatch(&mut self) {
        for (id, t) in &mut self.tracks {
            t.watchers.clear();
            t.watchers.extend(
                self.subs
                    .iter()
                    .filter(|(_, s)| s.track == Some(*id))
                    .map(|(k, _)| *k),
            );
        }
    }

    /// Take every ask waiting; false when the control side is gone.
    fn asks(&mut self, asks: &Receiver<Ask>) -> bool {
        loop {
            match asks.try_recv() {
                Ok(a) => self.ask(a),
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => return false,
            }
        }
    }

    fn run(&mut self, asks: &Receiver<Ask>, input: &Receiver<VideoIn>, stop: &AtomicBool) {
        let mut next_tick = Instant::now() + TICK;
        while !stop.load(Ordering::Relaxed) {
            if !self.asks(asks) {
                return;
            }
            let wait = next_tick.saturating_duration_since(Instant::now());
            match input.recv_timeout(wait) {
                Ok(first) => {
                    // What was asked before these packets came first.
                    if !self.asks(asks) {
                        return;
                    }
                    self.packet(&first);
                    // The rest of the batch, then one wake per output.
                    for _ in 0..256 {
                        match input.try_recv() {
                            Ok(p) => self.packet(&p),
                            Err(_) => break,
                        }
                    }
                    self.wake();
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let now = Instant::now();
            if now >= next_tick {
                self.timers(now);
                self.wake();
                next_tick = now + TICK;
            }
        }
    }

    fn emit(&self, kind: MediaEventKind) {
        self.events.emit(Subject::Router(self.id), kind);
    }

    fn ask(&mut self, ask: Ask) {
        match ask {
            Ask::Publish { track, out, pt } => self.publish(track, out, pt),
            Ask::Unpublish(track) => {
                self.tracks.remove(&track);
            }
            Ask::TrackPaused(track, paused) => {
                if let Some(t) = self.tracks.get_mut(&track) {
                    t.paused = paused;
                    t.stats.paused = paused;
                }
                // Subscribers start again on a keyframe; paused, they wait
                // for none.
                let showing: Vec<u32> = self
                    .subs
                    .iter()
                    .filter(|(_, s)| s.track == Some(track))
                    .map(|(k, _)| *k)
                    .collect();
                for s in showing {
                    self.restart(s);
                }
            }
            Ask::Subscribe(s) => self.subscribe(*s),
            Ask::Set { sub, track, paused } => {
                let Some(s) = self.subs.get_mut(&sub) else {
                    return;
                };
                let before = (s.track, s.paused);
                if let Some(t) = track {
                    s.track = t;
                    s.stats.track_id = t;
                }
                if let Some(p) = paused {
                    s.paused = p;
                }
                // Nothing changed: the picture goes on.
                if before == (s.track, s.paused) {
                    return;
                }
                self.rewatch();
                self.restart(sub);
            }
            Ask::Unsubscribe(sub) => {
                if let Some(s) = self.subs.remove(&sub) {
                    if self.retired.len() >= RETIRED_MAX {
                        self.retired.pop_front();
                    }
                    self.retired.push_back((s.ssrc, s.rewriter, s.rtx_seq));
                }
                self.rewatch();
            }
            Ask::Query(reply) => {
                let mut snap = Snapshot {
                    tracks: self.tracks.values().map(|t| t.stats.clone()).collect(),
                    subscriptions: self
                        .subs
                        .values()
                        .map(|s| SubStats {
                            waiting_keyframe: s.rewriter.waiting() && s.track.is_some(),
                            ..s.stats.clone()
                        })
                        .collect(),
                };
                snap.tracks.sort_by_key(|t| t.track_id);
                snap.subscriptions.sort_by_key(|s| s.subscription_id);
                let _ = reply.try_send(snap);
            }
        }
    }

    /// Track `track` is published (its subscribers start on its first
    /// keyframe).
    fn publish(&mut self, track: u32, out: VideoOut, pt: Pt) {
        self.tracks.insert(
            track,
            Track {
                out,
                pt,
                source: None,
                cache: vec![None; CACHE].into_boxed_slice(),
                paused: false,
                last_packet: None,
                quiet: false,
                last_pli: None,
                watchers: Vec::new(),
                stats: TrackStats {
                    track_id: track,
                    ..TrackStats::default()
                },
            },
        );
        self.rewatch();
        // Its subscribers start on its first keyframe.
        let waiting: Vec<u32> = self
            .subs
            .iter()
            .filter(|(_, s)| s.track == Some(track))
            .map(|(k, _)| *k)
            .collect();
        for s in waiting {
            self.restart(s);
        }
    }

    /// Subscription `s` starts (on a keyframe of what it shows).
    fn subscribe(&mut self, s: Subscribing) {
        // The same subscription again (its endpoint renegotiated): the slot
        // goes on under the same SSRC, so its numbering goes on too (new
        // numbers from the start would look like old packets to the
        // receiver). Only where it goes and its payload types change.
        if let Some(old) = self.subs.get_mut(&s.sub).filter(|o| o.ssrc == s.ssrc) {
            old.out = s.out;
            old.pt = s.pt;
            old.rtx = s.rtx;
            old.rtx_ssrc = s.rtx_ssrc;
            old.track = s.track;
            old.paused = s.paused;
            old.stats.track_id = s.track;
            self.rewatch();
            self.restart(s.sub);
            return;
        }
        let seed = u64::from(s.ssrc.get()) << 16;
        let before = self.retired.iter().position(|(ssrc, ..)| *ssrc == s.ssrc);
        let (rewriter, rtx_seq) = before.and_then(|i| self.retired.remove(i)).map_or_else(
            || {
                let first = u16::try_from((seed >> 16) & 0x7fff).unwrap_or(1);
                (
                    Rewriter::new(first, s.ssrc.get().rotate_left(7)),
                    u16::try_from(seed & 0x7fff).unwrap_or(0),
                )
            },
            |(_, rewriter, rtx_seq)| (rewriter, rtx_seq),
        );
        let sub = Sub {
            out: s.out,
            pt: s.pt,
            rtx: s.rtx,
            ssrc: s.ssrc,
            rtx_ssrc: s.rtx_ssrc,
            rtx_seq,
            track: s.track,
            paused: s.paused,
            rewriter,
            waiting_since: None,
            asked: None,
            reported: false,
            stats: SubStats {
                subscription_id: s.sub,
                track_id: s.track,
                ..SubStats::default()
            },
        };
        self.subs.insert(s.sub, sub);
        self.rewatch();
        self.restart(s.sub);
    }

    /// Subscription `sub` (re)starts: it waits for a keyframe of what it
    /// shows, which is asked for.
    fn restart(&mut self, sub: u32) {
        let now = Instant::now();
        let Some(s) = self.subs.get_mut(&sub) else {
            return;
        };
        s.rewriter.switch();
        s.reported = false;
        let shown = s
            .track
            .filter(|t| !s.paused && self.tracks.get(t).is_none_or(|t| !t.paused));
        s.waiting_since = shown.map(|_| now);
        s.asked = s.waiting_since;
        if let Some(t) = shown {
            self.keyframe(t, now);
        }
    }

    /// Ask track `track`'s publisher for a keyframe (at most once per
    /// [`PLI_GAP`]).
    fn keyframe(&mut self, track: u32, now: Instant) {
        // (Of a paused track nothing is sent on.)
        let Some(t) = self.tracks.get_mut(&track).filter(|t| !t.paused) else {
            return;
        };
        let (Some(source), false) = (t.source, t.last_pli.is_some_and(|l| now - l < PLI_GAP))
        else {
            return;
        };
        let mut pli = [0u8; 12];
        if v::write_pli(self.ssrc, source, &mut pli).is_some() && t.out.send(&pli, true) {
            t.last_pli = Some(now);
            t.stats.plis_sent += 1;
            if !self.woken.contains(&(true, track)) {
                self.woken.push((true, track));
            }
        }
    }

    fn packet(&mut self, p: &VideoIn) {
        if p.key == NUDGE && !p.rtcp {
            return;
        }
        if p.rtcp {
            self.feedback(p.bytes());
        } else {
            self.media(p.key, p.bytes());
        }
    }

    /// A packet of track `track`.
    fn media(&mut self, track: u32, bytes: &[u8]) {
        let now = Instant::now();
        let Ok(pkt) = rtp::Packet::parse(bytes) else {
            return;
        };
        let Some(t) = self.tracks.get_mut(&track) else {
            return;
        };
        // Its other payload types (its own RTX, padding probes): not
        // forwarded.
        if pkt.payload_type() != t.pt {
            return;
        }
        let first = t.source.is_none();
        t.source = Some(pkt.ssrc());
        t.last_packet = Some(now);
        // Its first packet: subscribers waiting for it get a keyframe asked
        // for now (before, its SSRC was not known to ask with).
        let waiting = first
            && t.watchers.iter().any(|k| {
                self.subs
                    .get(k)
                    .is_some_and(|s| s.shows(track) && s.rewriter.waiting())
            });
        if waiting {
            self.keyframe(track, now);
        }
        let Some(t) = self.tracks.get_mut(&track) else {
            return;
        };
        if t.quiet {
            t.quiet = false;
            t.stats.quiet = false;
            self.events.emit(
                Subject::Router(self.id),
                MediaEventKind::VideoTrack {
                    track,
                    state: "resumed",
                },
            );
        }
        let Some(t) = self.tracks.get_mut(&track) else {
            return;
        };
        let start = v::vp8_frame(pkt.payload());
        let keyframe = start == Some(Vp8Start::Keyframe);
        t.stats.packets += 1;
        t.stats.octets += bytes.len() as u64;
        if keyframe {
            t.stats.keyframes += 1;
        }
        let (seq, ts, marker) = (pkt.sequence(), pkt.timestamp(), pkt.marker());
        let payload = pkt.payload();
        t.keep(seq, ts, marker, payload);
        if t.paused {
            return;
        }
        let n = payload.len().min(self.payload.len());
        if let (Some(d), Some(p)) = (self.payload.get_mut(..n), payload.get(..n)) {
            d.copy_from_slice(p);
        }
        let payload = self.payload.get(..n).unwrap_or(&[]);
        for &k in &t.watchers {
            let Some(s) = self.subs.get_mut(&k).filter(|s| s.shows(track)) else {
                continue;
            };
            let Some((out_seq, out_ts)) = s.rewriter.rewrite(seq, ts, keyframe) else {
                continue;
            };
            if keyframe {
                s.waiting_since = None;
                s.asked = None;
            }
            let header = rtp::Header {
                marker,
                payload_type: s.pt,
                sequence: out_seq,
                timestamp: out_ts,
                ssrc: s.ssrc,
                csrcs: &[],
                extension: None,
            };
            let Ok(n) = rtp::write(&header, payload, 0, &mut self.buf[..]) else {
                continue;
            };
            if s.out.send(self.buf.get(..n).unwrap_or(&[]), false) {
                s.stats.packets += 1;
                if !self.woken.contains(&(false, k)) {
                    self.woken.push((false, k));
                }
            } else {
                s.stats.dropped += 1;
            }
        }
    }

    /// Feedback from a subscriber: each item is matched to the slot whose
    /// SSRC (or RTX SSRC) it names.
    fn feedback(&mut self, bytes: &[u8]) {
        let mut items = std::mem::take(&mut self.items);
        items.clear();
        v::feedback(bytes, FEEDBACK_LIMIT, |f| items.push(f));
        let now = Instant::now();
        for &f in &items {
            let media = f.media();
            let Some(k) = self
                .subs
                .iter()
                .find(|(_, s)| s.ssrc == media || s.rtx_ssrc == media)
                .map(|(k, _)| *k)
            else {
                continue;
            };
            match f {
                Feedback::Pli { .. } | Feedback::Fir { .. } => {
                    let track = self.subs.get_mut(&k).and_then(|s| {
                        s.stats.plis += 1;
                        s.track.filter(|_| !s.paused)
                    });
                    if let Some(t) = track {
                        self.keyframe(t, now);
                    }
                }
                Feedback::Nack { pid, blp, .. } => self.nack(k, pid, blp),
            }
        }
        self.items = items;
    }

    /// Subscription `k` lost the packets `pid` and those `blp` names:
    /// sent again from the cache, as RTX if it has RTX.
    fn nack(&mut self, k: u32, pid: u16, blp: u16) {
        let Some(s) = self.subs.get_mut(&k) else {
            return;
        };
        s.stats.nacks += 1;
        let Some(track) = s.track.and_then(|t| self.tracks.get(&t)) else {
            return;
        };
        for out_seq in v::nacked(pid, blp) {
            let Some(src_seq) = s.rewriter.source_seq(out_seq) else {
                continue;
            };
            let Some(c) = track.cached(src_seq) else {
                continue;
            };
            let Some((_, out_ts)) = s.rewriter.rewrite(c.seq, c.ts, false) else {
                continue;
            };
            let payload = c.data.get(..usize::from(c.len)).unwrap_or(&[]);
            let written = if let Some(rtx) = s.rtx {
                let header = rtp::Header {
                    marker: c.marker,
                    payload_type: rtx,
                    sequence: s.rtx_seq,
                    timestamp: out_ts,
                    ssrc: s.rtx_ssrc,
                    csrcs: &[],
                    extension: None,
                };
                s.rtx_seq = s.rtx_seq.wrapping_add(1);
                v::write_rtx(&header, out_seq, payload, &mut self.buf[..])
            } else {
                let header = rtp::Header {
                    marker: c.marker,
                    payload_type: s.pt,
                    sequence: out_seq,
                    timestamp: out_ts,
                    ssrc: s.ssrc,
                    csrcs: &[],
                    extension: None,
                };
                rtp::write(&header, payload, 0, &mut self.buf[..])
            };
            if let Ok(n) = written
                && s.out.send(self.buf.get(..n).unwrap_or(&[]), false)
            {
                s.stats.retransmitted += 1;
                if !self.woken.contains(&(false, k)) {
                    self.woken.push((false, k));
                }
            }
        }
    }

    /// Quiet tracks, and slots waiting too long for a keyframe.
    fn timers(&mut self, now: Instant) {
        let mut quiet = Vec::new();
        for (id, t) in &mut self.tracks {
            if !t.quiet && t.last_packet.is_some_and(|l| now - l >= QUIET) {
                t.quiet = true;
                t.stats.quiet = true;
                quiet.push(*id);
            }
        }
        for track in quiet {
            self.emit(MediaEventKind::VideoTrack {
                track,
                state: "paused",
            });
        }
        let mut retry = Vec::new();
        let mut timed_out = Vec::new();
        for (k, s) in &mut self.subs {
            let (Some(since), Some(track)) = (s.waiting_since, s.track) else {
                continue;
            };
            if s.asked.is_none_or(|a| now - a >= KEYFRAME_RETRY) {
                s.asked = Some(now);
                retry.push(track);
            }
            if !s.reported && now - since >= KEYFRAME_TIMEOUT {
                s.reported = true;
                timed_out.push((*k, track));
            }
        }
        for track in retry {
            self.keyframe(track, now);
        }
        for (subscription, track) in timed_out {
            self.emit(MediaEventKind::VideoKeyframeTimeout {
                subscription,
                track,
            });
        }
    }

    /// Wake each worker packets were queued for.
    fn wake(&mut self) {
        for (is_track, k) in self.woken.drain(..) {
            let out = if is_track {
                self.tracks.get(&k).map(|t| &t.out)
            } else {
                self.subs.get(&k).map(|s| &s.out)
            };
            if let Some(o) = out {
                o.wake();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A VP8 packet of the publisher (a keyframe's start, or not).
    fn vp8(seq: u16, key: bool) -> Vec<u8> {
        let mut p = vec![0x80, 96];
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&(u32::from(seq) * 3000).to_be_bytes());
        p.extend_from_slice(&7u32.to_be_bytes());
        p.extend_from_slice(&[0x10, u8::from(!key), 0, 0, 0x9d, 0x01, 0x2a, 0, 0, 0, 0]);
        p
    }

    fn slot(sub: u32, out: VideoOut) -> Ask {
        Ask::Subscribe(Box::new(Subscribing {
            sub,
            out,
            pt: Pt::new(97).unwrap(),
            rtx: None,
            ssrc: Ssrc::new(0x1234_5678),
            rtx_ssrc: Ssrc::new(0x1234_5679),
            track: Some(1),
            paused: false,
        }))
    }

    /// A slot given up and taken again under its SSRC goes on in its
    /// numbering; a request that changes nothing changes nothing; a paused
    /// track's publisher is asked for no keyframes.
    #[test]
    fn a_slot_keeps_its_numbering_and_its_picture() {
        let mut r = Router::new(1, crate::relay::media_events::channel().unwrap().0);
        let (publisher, plis) = VideoOut::test(0);
        let pt = Pt::new(96).unwrap();
        r.ask(Ask::Publish {
            track: 1,
            out: publisher,
            pt,
        });
        let seqs = |packets: Vec<Vec<u8>>| -> Vec<u16> {
            packets
                .iter()
                .map(|p| u16::from_be_bytes([p[2], p[3]]))
                .collect()
        };
        let (out, rx) = VideoOut::test(2);
        r.ask(slot(5, out));
        for k in 0..3 {
            r.media(1, &vp8(100 + k, k == 0));
        }
        let first = seqs(rx());
        assert_eq!(first.len(), 3);
        // The same track, not paused: as it is.
        r.ask(Ask::Set {
            sub: 5,
            track: Some(Some(1)),
            paused: Some(false),
        });
        r.media(1, &vp8(103, false));
        assert_eq!(seqs(rx()), [first[2].wrapping_add(1)]);
        r.ask(Ask::Unsubscribe(5));
        let (out, rx) = VideoOut::test(2);
        r.ask(slot(6, out));
        r.media(1, &vp8(104, true));
        assert_eq!(seqs(rx()), [first[2].wrapping_add(2)], "no number again");
        // Paused by the moderator.
        r.ask(Ask::TrackPaused(1, true));
        let _ = plis();
        r.timers(Instant::now() + KEYFRAME_TIMEOUT * 2);
        assert_eq!(plis().len(), 0);
        assert!(!r.subs[&6].reported);
    }
}
