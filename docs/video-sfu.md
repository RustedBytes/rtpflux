# Video in conference rooms: selective forwarding (tracking)

Spec: "ТЗ: відео й показ екрана в кімнатах конференцій (rtpflux +
ferroswitch)", version 1, 29.11.2026, from the Хвиля platform. This file
tracks the rtpflux side. The ferroswitch side (channels with video,
`ConferenceService`, re-INVITE, glare) belongs to the ferroswitch team.

## Phase 1 (MVP) in rtpflux

- VP8 only, no simulcast.
- A camera and one screen per participant.
- Up to 16 camera publishers per room, 9 cameras and a screen per
  subscriber.
- NACK served from the relay's own packet cache, retransmitted as RTX
  when the subscriber negotiated it.
- PLI and FIR passed to the publisher, rate-limited.
- A keyframe on every subscription start and every source switch.
- Track pause: by the moderator, and when the publisher goes quiet.
- Recovery after a restart, like the mixer's.
- Tenant isolation.

Out of scope for phase 1, per the spec: simulcast and layer choice,
bandwidth estimation (TWCC/REMB), H.264, VP9 and AV1, video recording,
and SIP video phones.

## Design

### Where media flows

A browser's endpoint is one BUNDLE: an audio section and video sections.
The audio goes to the room's mixer, as today. Each video section is
either:
- a **published track**: the browser sends its camera or screen there;
- a **slot**: the browser receives one other participant's track there.

The **video router** of a room is a thread of its own, like a mixer:
- **Publishers.** The publisher's worker copies each authenticated RTP
  packet of the published section into the router's queue. It does so
  after SRTP decryption and before relaying, so a parked endpoint still
  publishes.
- **Feedback.** The worker also copies the RTCP feedback (PSFB and RTPFB,
  that is PLI, FIR and NACK) arriving on a subscriber's endpoint into the
  same queue.
- **Fan-out.** The router keeps each track's recent packets, rewrites
  them for each subscription, and hands them to the subscriber's worker
  over the existing cross-worker packet channel. That worker
  SRTP-protects them and sends them to the latched address; a bundle
  member uses the shared port's.

### Rewriting per slot

- Each slot sends under its own SSRC (and an RTX SSRC). Both are derived
  from the endpoint and the slot's `mid`, so they never change: not
  across source switches, not across a restart.
- The relay's answer declares them in the slot's section (`a=ssrc`,
  `a=ssrc-group:FID`, `a=msid`). The browser therefore needs no new SDP
  when the slot's source changes.
- Sequence numbers and timestamps are continuous on the slot. A new
  source starts on a keyframe, at the next sequence number, and a frame's
  time after the last.
- The payload type is the subscriber's VP8 payload type.

### Packet loss and keyframes

- **NACK** from a subscriber is answered from the track's packet cache: a
  fixed ring of recent packets, about 1 s at 720p, never growing. The
  answer is RTX when the subscriber negotiated it, otherwise the packet
  again. NACKs never reach the publisher.
- **PLI/FIR** from a subscriber, a subscription starting, and a source
  switch all ask the publisher for a keyframe (PLI), at most one per
  track every 300 ms. A subscriber gets nothing of a new source before
  its keyframe.
- **Timeouts.** With no keyframe within 1 s the relay asks again. After
  3 s it raises `video.keyframe.timeout`.

### Native API

| Operation | Fields | Result |
|---|---|---|
| `video.router.create` | `mixer_id` (optional: the room's) | `router_id` |
| `video.router.destroy` | `router_id` | `destroyed` |
| `video.router.query` | `router_id` | `tracks`, `subscriptions`, counters |
| `video.publish` | `router_id`, `endpoint_id`, `kind` (`camera`, `screen`), `mid` | `track_id` |
| `video.unpublish` | `track_id` | `removed` |
| `video.track.set` | `track_id`, `paused` (moderation) | `paused` |
| `video.subscribe` | `router_id`, `endpoint_id`, `slot_mid`, `track_id` (optional), `max_height` | `subscription_id`, `ssrc` |
| `video.set` | `subscription_id`, `track_id` (switch the source), `paused`, `max_height` | |
| `video.unsubscribe` | `subscription_id` | `removed` |

Events: `video.track.added`, `video.track.removed`, `video.track.paused`,
`video.track.resumed`, `video.keyframe.timeout`.

### SDP

- A video section of a native endpoint keeps only VP8 and its RTX in the
  relay's answer, so the browser sends and expects VP8.
- A section the relay sends on (the browser's `recvonly` or `sendrecv`)
  gets its slot SSRCs declared.

### Choice for ferroswitch (spec §5.1)

rtpflux supports both variants:
- **Fixed slots.** Every slot is an ordinary video section, so a fixed
  number of slots in the first SDP (say 9 + 1) is enough, with
  `video.set` switching what each one shows.
- **Re-INVITE.** A section added later becomes a slot or a track by its
  `mid`.

## Status

| Step | Status | Evidence |
|---|---|---|
| 1. Pure parts (rtpflux-core `video`): VP8 keyframes, RTCP feedback (PLI, FIR, NACK) read and PLI built, RTX, the slot rewriter, slot SSRCs | done | unit tests; fuzzed (`robustness::video_never_panics`) |
| 2. Worker hooks: video taps (RTP of published sections, feedback of subscribers), raw packets out on a leg (`Relay::video_tap`, `Relay::video_out`), a bundle member sending by the shared port's address | done | `worker::video` unit test; end to end |
| 3. The router thread: tracks, cache, subscriptions, NACK/RTX, PLI, keyframe gating, pause, quiet tracks | done | `video::a_room_forwards_video` |
| 4. Native API, events, tenant isolation, `[ha]` fencing | done | `video::tenants_are_kept_apart`; `ha::video_rooms_are_fenced`: a router made under `[ha]` is its group's, its tracks' and subscriptions' operations need that group, across a restart |
| 5. SDP: VP8 and its RTX only, slot SSRCs declared (`video: "sfu"`) | done | `video::sdp` unit tests; the answer checked end to end |
| 6. Recovery after a restart | done | `video::a_room_forwards_video`: the same ids, the same slot SSRC |
| 7. End-to-end tests and a load run | done | below |

### Spec acceptance (§8), rtpflux's part

| # | Status |
|---|---|
| 1 | Two video streams to each browser, and audio as before: not run with real browsers. The video path is tested with plain RTP endpoints standing for them. |
| 2 | Screen sharing (`kind: "screen"`), and the track removed: done (`video.track.removed`). |
| 3 | A new subscriber's keyframe: the PLI is sent at once when the track has sent anything; otherwise on its first packet. Within 1 s of the subscription: checked end to end. |
| 4 | Loss on the subscriber's line: NACK answered with RTX from the cache (checked). Not run under `tc netem` loss. |
| 5 | Phase 2 (simulcast). |
| 6 | Moderation, the moderator's pause with events: done. |
| 7 | A restart of rtpflux: routers back with the same ids and slot SSRCs (checked). DTLS keys go on after a graceful stop; browsers in a room through a restart: not run. |
| 8 | Tenant isolation: done. |
| 9 | Ordinary calls unchanged: `video: "sfu"` is opt-in, and the full test suite passes. |

### Load (spec §4.4)

`video::load` (an ignored test: `cargo test --release -p rtpflux --test
video load -- --ignored --nocapture`) runs one room of 10 browsers. Each
publishes a 720p-like camera (170 packets of 1200 octets a second, about
1.6 Mbit/s) and shows the 9 others. On an i9-9900K, two media workers,
loopback:

| | Router | Media workers | Out | Delivered | Queue drops |
|---|---|---|---|---|---|
| Run 1 | 5.2% of a core | 34.6% | 15 284 packets/s | 99.9% | 0 |
| Run 2 | 5.6% | 36.4% | 15 284 packets/s | 99.9% | 0 |

That is about 40% of one core, against the spec's "≤ 1 core".

### Found on the way

- **The SDP section limit.** Sessions were limited to 8 media sections,
  but a browser in a room with fixed slots needs 13 (audio, a camera, a
  screen, 9 + 1 slots). It is 16 now.
- **The router's own ordering.** It read the control side's requests
  only between batches. Packets that came right after a `video.publish`
  were handled before it, for no track. Now requests are taken before
  every batch, and each request nudges the thread.

### Not done in phase 1

- Header extensions are not forwarded: no MID, video orientation or
  transport-wide sequence on the slots.
- No bandwidth estimation. A publisher that receives no REMB or TWCC
  stays at its start bitrate.
- No RTCP sender reports on the slots.
- `max_height` is kept but not used until simulcast (phase 2).

### Fixed after phase 1: routers under `[ha]`

Ferroswitch found that a router made with a valid ownership proof was
fenced at its next operation ("router_id:1 belongs to no group").
Ownership was recorded, but the periodic pruning of owners of resources
that are gone knew only endpoints, mixers and streams, so it dropped the
router's at once. Two related gaps were fixed with it:
- The state file kept only endpoints' owners, so after a restart a
  restored mixer or router belonged to no group.
- Pruning ran before the mixers and routers of a restart were rebuilt.

Test: `ha::video_rooms_are_fenced` (fails with the old pruning).

### Fixed: a renegotiated subscriber's numbering

When a subscriber's endpoint was renegotiated (a re-INVITE, the slot
kept), its subscription was made again from scratch. The slot went on
under the same SSRC, but its sequence numbers started over, below the
last ones sent. A browser drops packets that look that old, so the slot
froze. A subscription made again now keeps its numbering; only where it
goes and its payload types change. Test:
`video::a_renegotiated_or_destroyed_subscriber`.
