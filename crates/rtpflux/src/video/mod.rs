//! Video in conference rooms: selective forwarding (an SFU), without
//! transcoding. See `docs/video-sfu.md`.
//!
//! A room's [`router`] runs on a thread of its own. Publishers' workers
//! copy it their video, subscribers' workers copy it their feedback, and
//! it sends each subscription's slot the track it shows, rewritten for the
//! slot, through the subscriber's worker.

pub mod router;
pub mod sdp;
