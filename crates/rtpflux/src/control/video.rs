//! Video rooms of the native API: `video.router.*`, `video.publish`,
//! `video.unpublish`, `video.track.set`, `video.subscribe`, `video.set`,
//! `video.unsubscribe` (see `docs/video-sfu.md`).
//!
//! A router belongs to a tenant (and, optionally, to a room's mixer).
//! Tracks and subscriptions are sections of that tenant's endpoints, named
//! by their `mid`. The control side keeps what each one is (its plan,
//! saved and rebuilt after a restart) and which legs tap the router. The
//! router thread ([`crate::video::router`]) does the forwarding.

use super::Control;
use super::native::{Code, NativeError, Request};
use crate::relay::{CallId, CallLeg};
use crate::video::router::{self, Ask, RouterHandle, Subscribing};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use std::collections::HashMap;
use std::time::Duration;

/// Camera tracks a router takes, at most; screens; subscriptions one
/// endpoint has; subscriptions a router has.
pub const MAX_CAMERAS: usize = 16;
pub const MAX_SCREENS: usize = 1;
pub const MAX_SLOTS_PER_ENDPOINT: usize = 10;
pub const MAX_SUBSCRIPTIONS: usize = 500;
/// Routers at once, at most.
pub const MAX_ROUTERS: usize = 256;

/// What a track is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Camera,
    Screen,
}

/// A published track (its plan).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackPlan {
    pub id: u32,
    pub endpoint_id: String,
    pub mid: String,
    pub kind: Kind,
    #[serde(default)]
    pub paused: bool,
}

/// A subscription (its plan).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubPlan {
    pub id: u32,
    pub endpoint_id: String,
    pub mid: String,
    #[serde(default)]
    pub track: Option<u32>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub max_height: Option<u32>,
}

/// A router's plan: what it was made of, saved and rebuilt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterPlan {
    pub id: u32,
    pub tenant: String,
    #[serde(default)]
    pub mixer_id: Option<u32>,
    #[serde(default)]
    pub tracks: Vec<TrackPlan>,
    #[serde(default)]
    pub subscriptions: Vec<SubPlan>,
}

/// A router going on.
#[derive(Debug)]
pub struct Room {
    pub plan: RouterPlan,
    pub handle: RouterHandle,
    /// The taps given to legs: leg → (its track, feedback).
    taps: HashMap<(CallId, CallLeg), (Option<u32>, bool)>,
}

/// `endpoint.create`'s `video`: `"sfu"` for an endpoint of a video room,
/// whose answers keep video to VP8 and declare the slots' SSRCs.
pub(super) fn sfu_option(req: &Request<'_>) -> Result<bool, NativeError> {
    match req.str("video") {
        None => Ok(false),
        Some("sfu") => Ok(true),
        Some(other) => Err(NativeError::invalid(format!("video: {other} (sfu)"))),
    }
}

/// The relay's answer `sdp` to endpoint `id`, made a video room's when
/// `sfu` ([`crate::video::sdp::answer`]).
pub(super) fn sfu_answer(sfu: bool, sdp: String, id: &str) -> String {
    if sfu {
        crate::video::sdp::answer(&sdp, id)
    } else {
        sdp
    }
}

/// A request's `u32` field.
fn id_field(req: &Request<'_>, key: &str) -> Result<u32, NativeError> {
    req.u64(key)?
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| NativeError::invalid(format!("{key}: an id")))
}

impl Control {
    /// A `video.*` operation.
    pub(super) fn native_video(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        match req.op {
            "video.router.create" => self.native_router_create(req),
            "video.router.destroy" => self.native_router_destroy(req),
            "video.router.query" => self.native_router_query(req),
            "video.publish" => self.native_publish(req),
            "video.unpublish" => self.native_unpublish(req),
            "video.track.set" => self.native_track_set(req),
            "video.subscribe" => self.native_subscribe_video(req),
            "video.set" => self.native_video_set(req),
            "video.unsubscribe" => self.native_unsubscribe_video(req),
            other => Err(NativeError::new(
                Code::Unsupported,
                format!("operation {other}"),
            )),
        }
    }

    /// Router `id`, the requester's.
    fn room(&self, req: &Request<'_>, id: u32) -> Result<&Room, NativeError> {
        match self.native.routers.get(&id) {
            Some(r) if r.plan.tenant == req.tenant => Ok(r),
            Some(_) => Err(NativeError::new(
                Code::Unauthorized,
                format!("router {id}: another tenant's"),
            )),
            None => Err(NativeError::new(Code::NotFound, format!("router {id}"))),
        }
    }

    /// The router holding track `track`.
    fn router_of_track(&self, req: &Request<'_>, track: u32) -> Result<u32, NativeError> {
        let id = self
            .native
            .routers
            .iter()
            .find(|(_, r)| r.plan.tracks.iter().any(|t| t.id == track))
            .map(|(k, _)| *k)
            .ok_or_else(|| NativeError::new(Code::NotFound, format!("track {track}")))?;
        self.room(req, id).map(|_| id)
    }

    /// The router holding subscription `sub`.
    fn router_of_sub(&self, req: &Request<'_>, sub: u32) -> Result<u32, NativeError> {
        let id = self
            .native
            .routers
            .iter()
            .find(|(_, r)| r.plan.subscriptions.iter().any(|s| s.id == sub))
            .map(|(k, _)| *k)
            .ok_or_else(|| NativeError::new(Code::NotFound, format!("subscription {sub}")))?;
        self.room(req, id).map(|_| id)
    }

    /// The leg and VP8 formats of section `mid` of endpoint `ep` (of
    /// `tenant`).
    fn video_section(
        &self,
        ep: &str,
        tenant: &str,
        mid: &str,
    ) -> Result<((CallId, CallLeg), crate::video::sdp::Section), NativeError> {
        let e = self.native.get(ep, tenant)?;
        let sdp = e
            .remote_sdp
            .as_deref()
            .map(String::from_utf8_lossy)
            .ok_or_else(|| {
                NativeError::new(
                    Code::Conflict,
                    format!("endpoint {ep}: no remote offer (video needs the browser's)"),
                )
            })?;
        let section = crate::video::sdp::section(&sdp, mid).ok_or_else(|| {
            NativeError::new(
                Code::NotFound,
                format!("endpoint {ep}: no video section `{mid}` with VP8"),
            )
        })?;
        let leg = self
            .party_legs(e.session.as_bytes(), e.id.as_bytes())
            .and_then(|l| l.get(section.index).copied().flatten())
            .map(|(leg, _)| leg)
            .ok_or_else(|| {
                NativeError::new(
                    Code::NotFound,
                    format!("endpoint {ep}: section `{mid}` has no media"),
                )
            })?;
        Ok((leg, section))
    }

    /// Every leg of endpoint `ep`.
    fn legs_of(&self, ep: &str) -> Vec<(CallId, CallLeg)> {
        self.native.endpoints.get(ep).map_or_else(Vec::new, |e| {
            self.party_legs(e.session.as_bytes(), e.id.as_bytes())
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .map(|(leg, _)| leg)
                .collect()
        })
    }

    /// The taps router `id` needs given again where they changed: each
    /// track's leg sends its RTP; every leg of a subscriber sends its
    /// feedback (a browser's feedback may come on any of its sections).
    fn retap(&mut self, id: u32) {
        let Some(room) = self.native.routers.get(&id) else {
            return;
        };
        let mut want: HashMap<(CallId, CallLeg), (Option<u32>, bool)> = HashMap::new();
        for t in &room.plan.tracks {
            if let Ok((leg, _)) = self.video_section(&t.endpoint_id, &room.plan.tenant, &t.mid) {
                want.entry(leg).or_default().0 = Some(t.id);
            }
        }
        let subscribers: Vec<String> = room
            .plan
            .subscriptions
            .iter()
            .map(|s| s.endpoint_id.clone())
            .collect();
        for ep in subscribers {
            for leg in self.legs_of(&ep) {
                want.entry(leg).or_default().1 = true;
            }
        }
        let Some(room) = self.native.routers.get_mut(&id) else {
            return;
        };
        let gone: Vec<(CallId, CallLeg)> = room
            .taps
            .keys()
            .filter(|l| !want.contains_key(l))
            .copied()
            .collect();
        for leg in gone {
            room.taps.remove(&leg);
            if let Err(e) = self.relay.video_tap(leg, None) {
                log::warn!("video: router {id}: untapping: {e}");
            }
        }
        let Some(room) = self.native.routers.get_mut(&id) else {
            return;
        };
        for (leg, (track, feedback)) in want {
            if room.taps.get(&leg) == Some(&(track, feedback)) {
                continue;
            }
            let tap = room
                .handle
                .tap(track.unwrap_or(0), track.is_some(), feedback);
            match self.relay.video_tap(leg, Some(tap)) {
                Ok(true) => {
                    room.taps.insert(leg, (track, feedback));
                }
                Ok(false) => {}
                Err(e) => log::warn!("video: router {id}: tapping: {e}"),
            }
        }
    }

    /// `video.router.create`.
    pub(super) fn native_router_create(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        let mixer_id = req
            .u64("mixer_id")?
            .map(|n| u32::try_from(n).map_err(|_| NativeError::invalid("mixer_id")))
            .transpose()?;
        if let Some(m) = mixer_id {
            match self.native.mixers.get(&m) {
                Some((t, _)) if t == req.tenant => {}
                Some(_) => {
                    return Err(NativeError::new(
                        Code::Unauthorized,
                        format!("mixer {m}: another tenant's"),
                    ));
                }
                None => return Err(NativeError::new(Code::NotFound, format!("mixer {m}"))),
            }
            if self
                .native
                .routers
                .values()
                .any(|r| r.plan.mixer_id == Some(m))
            {
                return Err(NativeError::new(
                    Code::Conflict,
                    format!("mixer {m} has a router"),
                ));
            }
        }
        if self.native.routers.len() >= MAX_ROUTERS {
            return Err(NativeError::new(Code::Exhausted, "too many video routers"));
        }
        self.native.next_router = self.native.next_router.wrapping_add(1).max(1);
        let id = self.native.next_router;
        self.start_router(RouterPlan {
            id,
            tenant: req.tenant.to_owned(),
            mixer_id,
            tracks: Vec::new(),
            subscriptions: Vec::new(),
        })?;
        log::info!("native: video router {id} created");
        Ok(json!({"router_id": id, "mixer_id": mixer_id,
            "max_cameras": MAX_CAMERAS, "max_screens": MAX_SCREENS}))
    }

    /// A router's thread for `plan` (empty: its tracks and subscriptions
    /// are added after).
    fn start_router(&mut self, plan: RouterPlan) -> Result<(), NativeError> {
        let handle = router::start(plan.id, self.relay.media_event_sender())
            .map_err(|e| NativeError::new(Code::Internal, format!("video router: {e}")))?;
        self.native.routers.insert(
            plan.id,
            Room {
                plan: RouterPlan {
                    tracks: Vec::new(),
                    subscriptions: Vec::new(),
                    ..plan
                },
                handle,
                taps: HashMap::new(),
            },
        );
        self.mark_dirty();
        Ok(())
    }

    /// `video.router.destroy`.
    pub(super) fn native_router_destroy(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        let id = id_field(req, "router_id")?;
        self.room(req, id)?;
        self.destroy_router(id, "request");
        Ok(json!({"destroyed": true}))
    }

    /// Router `id` goes: its taps first, its tracks reported removed.
    fn destroy_router(&mut self, id: u32, reason: &str) {
        let Some(room) = self.native.routers.get(&id) else {
            return;
        };
        let tracks = room.plan.tracks.clone();
        for t in &tracks {
            self.video_event_out(
                id,
                "video.track.removed",
                json!({"track_id": t.id,
                "endpoint_id": t.endpoint_id, "kind": t.kind, "reason": reason}),
            );
        }
        if let Some(mut room) = self.native.routers.remove(&id) {
            for (leg, _) in room.taps.drain() {
                if let Err(e) = self.relay.video_tap(leg, None) {
                    log::warn!("video: router {id}: untapping: {e}");
                }
            }
            room.handle.stop();
        }
        self.mark_dirty();
        log::info!("native: video router {id} destroyed ({reason})");
    }

    /// `video.router.query`.
    pub(super) fn native_router_query(&self, req: &Request<'_>) -> Result<Json, NativeError> {
        let id = id_field(req, "router_id")?;
        let room = self.room(req, id)?;
        let stats = room.handle.query(Duration::from_millis(500));
        Ok(json!({
            "router_id": id,
            "mixer_id": room.plan.mixer_id,
            "running": room.handle.running(),
            "tracks": room.plan.tracks,
            "subscriptions": room.plan.subscriptions,
            "dropped": room.handle.dropped.load(std::sync::atomic::Ordering::Relaxed),
            "stats": stats,
        }))
    }

    /// `video.publish`.
    pub(super) fn native_publish(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        let id = id_field(req, "router_id")?;
        let room = self.room(req, id)?;
        let ep = req.need("endpoint_id")?.to_owned();
        let mid = req.need("mid")?.to_owned();
        let kind = match req.str("kind").unwrap_or("camera") {
            "camera" => Kind::Camera,
            "screen" => Kind::Screen,
            other => {
                return Err(NativeError::invalid(format!(
                    "kind: {other} (camera or screen)"
                )));
            }
        };
        if let Some(t) = room
            .plan
            .tracks
            .iter()
            .find(|t| t.endpoint_id == ep && t.mid == mid)
        {
            return Ok(json!({"track_id": t.id, "already": true}));
        }
        let (count, max) = match kind {
            Kind::Camera => (MAX_CAMERAS, "cameras"),
            Kind::Screen => (MAX_SCREENS, "screens"),
        };
        if room.plan.tracks.iter().filter(|t| t.kind == kind).count() >= count {
            return Err(NativeError::new(
                Code::Exhausted,
                format!("the router has its {count} {max}"),
            ));
        }
        self.in_one_router(&ep, id)?;
        let (leg, section) = self.video_section(&ep, req.tenant, &mid)?;
        let out = self
            .relay
            .video_out(leg)
            .map_err(|e| NativeError::new(Code::Internal, e.to_string()))?
            .ok_or_else(|| NativeError::new(Code::NotFound, "the endpoint's media is gone"))?;
        self.native.next_track = self.native.next_track.wrapping_add(1).max(1);
        let track = self.native.next_track;
        let Some(room) = self.native.routers.get_mut(&id) else {
            return Err(NativeError::new(Code::NotFound, format!("router {id}")));
        };
        if !room.handle.ask(Ask::Publish {
            track,
            out,
            pt: section.vp8,
        }) {
            return Err(router_stopped(id));
        }
        room.plan.tracks.push(TrackPlan {
            id: track,
            endpoint_id: ep.clone(),
            mid: mid.clone(),
            kind,
            paused: false,
        });
        self.retap(id);
        self.mark_dirty();
        self.video_event_out(
            id,
            "video.track.added",
            json!({"track_id": track, "endpoint_id": ep, "mid": mid, "kind": kind}),
        );
        Ok(json!({"track_id": track, "router_id": id}))
    }

    /// An endpoint takes part in one router at most.
    fn in_one_router(&self, ep: &str, id: u32) -> Result<(), NativeError> {
        let elsewhere = self.native.routers.iter().any(|(k, r)| {
            *k != id
                && (r.plan.tracks.iter().any(|t| t.endpoint_id == ep)
                    || r.plan.subscriptions.iter().any(|s| s.endpoint_id == ep))
        });
        if elsewhere {
            return Err(NativeError::new(
                Code::Conflict,
                format!("endpoint {ep} is in another video router"),
            ));
        }
        Ok(())
    }

    /// `video.unpublish`.
    pub(super) fn native_unpublish(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        let track = id_field(req, "track_id")?;
        let id = self.router_of_track(req, track)?;
        self.remove_track(id, track, "request");
        Ok(json!({"removed": true}))
    }

    /// Track `track` of router `id` goes; the slots showing it show nothing.
    fn remove_track(&mut self, id: u32, track: u32, reason: &str) {
        let Some(room) = self.native.routers.get_mut(&id) else {
            return;
        };
        let Some(at) = room.plan.tracks.iter().position(|t| t.id == track) else {
            return;
        };
        let t = room.plan.tracks.remove(at);
        let _ = room.handle.ask(Ask::Unpublish(track));
        for s in room
            .plan
            .subscriptions
            .iter_mut()
            .filter(|s| s.track == Some(track))
        {
            s.track = None;
            let _ = room.handle.ask(Ask::Set {
                sub: s.id,
                track: Some(None),
                paused: None,
            });
        }
        self.retap(id);
        self.mark_dirty();
        self.video_event_out(
            id,
            "video.track.removed",
            json!({"track_id": track, "endpoint_id": t.endpoint_id, "kind": t.kind,
                   "reason": reason}),
        );
    }

    /// `video.track.set`: the moderator pauses (or resumes) a track.
    pub(super) fn native_track_set(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        let track = id_field(req, "track_id")?;
        let id = self.router_of_track(req, track)?;
        let paused = req
            .body
            .get("paused")
            .and_then(Json::as_bool)
            .ok_or_else(|| NativeError::invalid("paused: true or false"))?;
        let Some(room) = self.native.routers.get_mut(&id) else {
            return Err(NativeError::new(Code::NotFound, format!("router {id}")));
        };
        let Some(t) = room.plan.tracks.iter_mut().find(|t| t.id == track) else {
            return Err(NativeError::new(Code::NotFound, format!("track {track}")));
        };
        if t.paused == paused {
            return Ok(json!({"paused": paused, "changed": false}));
        }
        if !room.handle.ask(Ask::TrackPaused(track, paused)) {
            return Err(router_stopped(id));
        }
        t.paused = paused;
        let ep = t.endpoint_id.clone();
        self.mark_dirty();
        self.video_event_out(
            id,
            if paused {
                "video.track.paused"
            } else {
                "video.track.resumed"
            },
            json!({"track_id": track, "endpoint_id": ep, "reason": "moderator"}),
        );
        Ok(json!({"paused": paused, "changed": true}))
    }

    /// `video.subscribe`.
    pub(super) fn native_subscribe_video(
        &mut self,
        req: &Request<'_>,
    ) -> Result<Json, NativeError> {
        let id = id_field(req, "router_id")?;
        let room = self.room(req, id)?;
        let ep = req.need("endpoint_id")?.to_owned();
        let mid = req.need("slot_mid")?.to_owned();
        let track = req
            .u64("track_id")?
            .map(|n| u32::try_from(n).map_err(|_| NativeError::invalid("track_id")))
            .transpose()?;
        if let Some(t) = track
            && !room.plan.tracks.iter().any(|x| x.id == t)
        {
            return Err(NativeError::new(
                Code::NotFound,
                format!("track {t} is not in router {id}"),
            ));
        }
        if room
            .plan
            .subscriptions
            .iter()
            .any(|s| s.endpoint_id == ep && s.mid == mid)
        {
            return Err(NativeError::new(
                Code::Conflict,
                format!("slot `{mid}` of {ep} is subscribed already (video.set changes it)"),
            ));
        }
        if room
            .plan
            .tracks
            .iter()
            .any(|t| t.endpoint_id == ep && t.mid == mid)
        {
            return Err(NativeError::new(
                Code::Conflict,
                format!("section `{mid}` of {ep} is a published track"),
            ));
        }
        if room
            .plan
            .subscriptions
            .iter()
            .filter(|s| s.endpoint_id == ep)
            .count()
            >= MAX_SLOTS_PER_ENDPOINT
            || room.plan.subscriptions.len() >= MAX_SUBSCRIPTIONS
        {
            return Err(NativeError::new(Code::Exhausted, "too many subscriptions"));
        }
        let max_height = req.u64("max_height")?.and_then(|n| u32::try_from(n).ok());
        let paused = req.body.get("paused").and_then(Json::as_bool) == Some(true);
        self.in_one_router(&ep, id)?;
        self.native.next_subscription_id = self.native.next_subscription_id.wrapping_add(1).max(1);
        let sub = self.native.next_subscription_id;
        let plan = SubPlan {
            id: sub,
            endpoint_id: ep,
            mid,
            track,
            paused,
            max_height,
        };
        let ssrc = self.start_subscription(id, &plan, req.tenant)?;
        if let Some(room) = self.native.routers.get_mut(&id) {
            room.plan.subscriptions.push(plan);
        }
        self.retap(id);
        self.mark_dirty();
        Ok(json!({"subscription_id": sub, "router_id": id, "ssrc": ssrc}))
    }

    /// Subscription `plan` starts on router `id`'s thread; its slot's SSRC.
    fn start_subscription(
        &mut self,
        id: u32,
        plan: &SubPlan,
        tenant: &str,
    ) -> Result<u32, NativeError> {
        let (leg, section) = self.video_section(&plan.endpoint_id, tenant, &plan.mid)?;
        let out = self
            .relay
            .video_out(leg)
            .map_err(|e| NativeError::new(Code::Internal, e.to_string()))?
            .ok_or_else(|| NativeError::new(Code::NotFound, "the endpoint's media is gone"))?;
        let (ssrc, rtx_ssrc) = crate::video::sdp::slot_ssrcs(&plan.endpoint_id, &plan.mid);
        let Some(room) = self.native.routers.get(&id) else {
            return Err(NativeError::new(Code::NotFound, format!("router {id}")));
        };
        let asked = room.handle.ask(Ask::Subscribe(Box::new(Subscribing {
            sub: plan.id,
            out,
            pt: section.vp8,
            rtx: section.rtx,
            ssrc,
            rtx_ssrc,
            track: plan.track,
            paused: plan.paused,
        })));
        if !asked {
            return Err(router_stopped(id));
        }
        Ok(ssrc.get())
    }

    /// `video.set`: the slot shows another track (`track_id`, `null` for
    /// none), pauses, or changes its `max_height`.
    pub(super) fn native_video_set(&mut self, req: &Request<'_>) -> Result<Json, NativeError> {
        let sub = id_field(req, "subscription_id")?;
        let id = self.router_of_sub(req, sub)?;
        let track = match req.body.get("track_id") {
            None => None,
            Some(Json::Null) => Some(None),
            Some(v) => Some(Some(
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| NativeError::invalid("track_id: an id or null"))?,
            )),
        };
        let paused = req.body.get("paused").and_then(Json::as_bool);
        let max_height = req.u64("max_height")?.and_then(|n| u32::try_from(n).ok());
        let Some(room) = self.native.routers.get_mut(&id) else {
            return Err(NativeError::new(Code::NotFound, format!("router {id}")));
        };
        if let Some(Some(t)) = track
            && !room.plan.tracks.iter().any(|x| x.id == t)
        {
            return Err(NativeError::new(
                Code::NotFound,
                format!("track {t} is not in router {id}"),
            ));
        }
        if !room.handle.ask(Ask::Set { sub, track, paused }) {
            return Err(router_stopped(id));
        }
        let Some(s) = room.plan.subscriptions.iter_mut().find(|s| s.id == sub) else {
            return Err(NativeError::new(
                Code::NotFound,
                format!("subscription {sub}"),
            ));
        };
        if let Some(t) = track {
            s.track = t;
        }
        if let Some(p) = paused {
            s.paused = p;
        }
        if max_height.is_some() {
            s.max_height = max_height;
        }
        let r = json!({"subscription_id": sub, "track_id": s.track, "paused": s.paused});
        self.mark_dirty();
        Ok(r)
    }

    /// `video.unsubscribe`.
    pub(super) fn native_unsubscribe_video(
        &mut self,
        req: &Request<'_>,
    ) -> Result<Json, NativeError> {
        let sub = id_field(req, "subscription_id")?;
        let id = self.router_of_sub(req, sub)?;
        self.remove_subscription(id, sub);
        Ok(json!({"removed": true}))
    }

    fn remove_subscription(&mut self, id: u32, sub: u32) {
        let Some(room) = self.native.routers.get_mut(&id) else {
            return;
        };
        room.plan.subscriptions.retain(|s| s.id != sub);
        let _ = room.handle.ask(Ask::Unsubscribe(sub));
        self.retap(id);
        self.mark_dirty();
    }

    /// Endpoint `ep` is gone (destroyed): its tracks and subscriptions go.
    pub(super) fn video_forget_endpoint(&mut self, ep: &str) {
        let ids: Vec<u32> = self.native.routers.keys().copied().collect();
        for id in ids {
            let Some(room) = self.native.routers.get(&id) else {
                continue;
            };
            let tracks: Vec<u32> = room
                .plan
                .tracks
                .iter()
                .filter(|t| t.endpoint_id == ep)
                .map(|t| t.id)
                .collect();
            let subs: Vec<u32> = room
                .plan
                .subscriptions
                .iter()
                .filter(|s| s.endpoint_id == ep)
                .map(|s| s.id)
                .collect();
            for t in tracks {
                self.remove_track(id, t, "endpoint_destroyed");
            }
            for s in subs {
                self.remove_subscription(id, s);
            }
        }
    }

    /// Endpoint `ep` was renegotiated: its tracks and subscriptions start
    /// again on what its sections are now (same ids, same slot SSRCs).
    pub(super) fn video_refresh_endpoint(&mut self, ep: &str) {
        let ids: Vec<u32> = self.native.routers.keys().copied().collect();
        for id in ids {
            let Some(room) = self.native.routers.get(&id) else {
                continue;
            };
            let tenant = room.plan.tenant.clone();
            let tracks: Vec<TrackPlan> = room
                .plan
                .tracks
                .iter()
                .filter(|t| t.endpoint_id == ep)
                .cloned()
                .collect();
            let subs: Vec<SubPlan> = room
                .plan
                .subscriptions
                .iter()
                .filter(|s| s.endpoint_id == ep)
                .cloned()
                .collect();
            if tracks.is_empty() && subs.is_empty() {
                continue;
            }
            for t in tracks {
                if let Err(e) = self.restart_track(id, &t, &tenant) {
                    log::warn!("video: track {}: {}", t.id, e.message);
                    self.remove_track(id, t.id, "section_gone");
                }
            }
            for s in subs {
                if let Err(e) = self.start_subscription(id, &s, &tenant) {
                    log::warn!("video: subscription {}: {}", s.id, e.message);
                    self.remove_subscription(id, s.id);
                }
            }
            self.retap(id);
        }
    }

    /// Track `t` (re)starts on router `id`'s thread.
    fn restart_track(&mut self, id: u32, t: &TrackPlan, tenant: &str) -> Result<(), NativeError> {
        let (leg, section) = self.video_section(&t.endpoint_id, tenant, &t.mid)?;
        let out = self
            .relay
            .video_out(leg)
            .map_err(|e| NativeError::new(Code::Internal, e.to_string()))?
            .ok_or_else(|| NativeError::new(Code::NotFound, "the endpoint's media is gone"))?;
        let Some(room) = self.native.routers.get(&id) else {
            return Err(NativeError::new(Code::NotFound, format!("router {id}")));
        };
        if !room.handle.ask(Ask::Publish {
            track: t.id,
            out,
            pt: section.vp8,
        }) {
            return Err(router_stopped(id));
        }
        if t.paused {
            let _ = room.handle.ask(Ask::TrackPaused(t.id, true));
        }
        Ok(())
    }

    /// The routers' plans, for the state. After a restart, those not
    /// rebuilt yet too: a snapshot taken meanwhile must not lose them.
    pub(super) fn router_plans(&self) -> Vec<RouterPlan> {
        self.native
            .routers
            .values()
            .map(|r| r.plan.clone())
            .chain(self.native.pending_routers.iter().cloned())
            .collect()
    }

    /// After a restart: each planned router again, with the same ids, its
    /// tracks and subscriptions started again on their restored
    /// endpoints. What cannot come back is reported lost.
    pub(super) fn rebuild_routers(&mut self) {
        let plans = std::mem::take(&mut self.native.pending_routers);
        for plan in plans {
            let id = plan.id;
            self.native.next_router = self.native.next_router.max(id);
            if let Err(e) = self.start_router(plan.clone()) {
                self.native
                    .lost
                    .push(json!({"kind": "video_router", "router_id": id,
                    "tenant": plan.tenant, "reason": e.message}));
                continue;
            }
            for t in &plan.tracks {
                self.native.next_track = self.native.next_track.max(t.id);
                match self.restart_track(id, t, &plan.tenant) {
                    Ok(()) => {
                        if let Some(room) = self.native.routers.get_mut(&id) {
                            room.plan.tracks.push(t.clone());
                        }
                    }
                    Err(e) => self.native.lost.push(json!({"kind": "video_track",
                        "router_id": id, "track_id": t.id, "endpoint_id": t.endpoint_id,
                        "tenant": plan.tenant, "reason": e.message})),
                }
            }
            for s in &plan.subscriptions {
                self.native.next_subscription_id = self.native.next_subscription_id.max(s.id);
                // A subscription whose track did not come back shows
                // nothing.
                let mut s = s.clone();
                let has_track = s.track.is_none_or(|t| {
                    self.native
                        .routers
                        .get(&id)
                        .is_some_and(|r| r.plan.tracks.iter().any(|x| x.id == t))
                });
                if !has_track {
                    s.track = None;
                }
                match self.start_subscription(id, &s, &plan.tenant) {
                    Ok(_) => {
                        if let Some(room) = self.native.routers.get_mut(&id) {
                            room.plan.subscriptions.push(s);
                        }
                    }
                    Err(e) => self.native.lost.push(json!({"kind": "video_subscription",
                        "router_id": id, "subscription_id": s.id, "endpoint_id": s.endpoint_id,
                        "tenant": plan.tenant, "reason": e.message})),
                }
            }
            self.retap(id);
            self.native.restored_routers.push(id);
            log::info!("native: video router {id} restored");
        }
        self.mark_dirty();
    }

    /// A router's own event (no endpoint): to its tenant's subscribers.
    fn video_event_out(&mut self, id: u32, ty: &str, data: Json) {
        let Some(room) = self.native.routers.get(&id) else {
            return;
        };
        let mut data = data;
        if let Some(o) = data.as_object_mut() {
            o.insert("router_id".into(), json!(id));
        }
        let event = json!({"event": ty, "router_id": id, "mixer_id": room.plan.mixer_id,
            "tenant": room.plan.tenant, "data": data});
        self.native.publish(event);
    }

    /// An event of router `id`'s thread.
    pub(super) fn video_event(
        &mut self,
        id: u32,
        kind: &crate::relay::media_events::MediaEventKind,
    ) {
        use crate::relay::media_events::MediaEventKind;
        let Some(room) = self.native.routers.get(&id) else {
            return;
        };
        match kind {
            MediaEventKind::VideoTrack { track, state } => {
                let ep = room
                    .plan
                    .tracks
                    .iter()
                    .find(|t| t.id == *track)
                    .map(|t| t.endpoint_id.clone());
                self.video_event_out(
                    id,
                    &format!("video.track.{state}"),
                    json!({"track_id": track, "endpoint_id": ep, "reason": "quiet"}),
                );
            }
            MediaEventKind::VideoKeyframeTimeout {
                subscription,
                track,
            } => {
                let ep = room
                    .plan
                    .subscriptions
                    .iter()
                    .find(|s| s.id == *subscription)
                    .map(|s| s.endpoint_id.clone());
                self.video_event_out(
                    id,
                    "video.keyframe.timeout",
                    json!({"subscription_id": subscription, "track_id": track,
                           "endpoint_id": ep}),
                );
            }
            _ => {}
        }
    }

    /// Whether resource id `id` (`router_id:N`, `track_id:N`,
    /// `subscription_id:N`) exists.
    pub(super) fn video_resource_exists(&self, id: &str) -> Option<bool> {
        let num = |p: &str| id.strip_prefix(p).and_then(|n| n.parse::<u32>().ok());
        if let Some(n) = num("router_id:") {
            return Some(self.native.routers.contains_key(&n));
        }
        if let Some(n) = num("track_id:") {
            return Some(
                self.native
                    .routers
                    .values()
                    .any(|r| r.plan.tracks.iter().any(|t| t.id == n)),
            );
        }
        if let Some(n) = num("subscription_id:") {
            return Some(
                self.native
                    .routers
                    .values()
                    .any(|r| r.plan.subscriptions.iter().any(|s| s.id == n)),
            );
        }
        None
    }

    /// Under `[ha]`, the group owning a track or a subscription is its
    /// router's: `router_id:N` for `track_id:M` or `subscription_id:M`.
    pub(super) fn video_owner_of(&self, id: &str) -> Option<String> {
        let num = |p: &str| id.strip_prefix(p).and_then(|n| n.parse::<u32>().ok());
        let router = if let Some(n) = num("track_id:") {
            self.native
                .routers
                .iter()
                .find(|(_, r)| r.plan.tracks.iter().any(|t| t.id == n))
        } else if let Some(n) = num("subscription_id:") {
            self.native
                .routers
                .iter()
                .find(|(_, r)| r.plan.subscriptions.iter().any(|s| s.id == n))
        } else {
            None
        };
        router.map(|(k, _)| format!("router_id:{k}"))
    }
}

/// A change asked of a router whose thread stopped.
fn router_stopped(id: u32) -> NativeError {
    NativeError::new(
        Code::Internal,
        format!("video router {id} has stopped: destroy it and create it again"),
    )
}
