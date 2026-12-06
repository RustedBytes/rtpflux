//! Video taps: what a video router needs from a leg.
//!
//! - **Published media.** The leg of a published section copies each
//!   authenticated RTP packet to the router (after SRTP, before relaying,
//!   so an endpoint that is parked still publishes).
//! - **Feedback.** RTCP that carries feedback (PLI, FIR, NACK; PT 205 and
//!   206) arriving on a subscriber's legs is copied too.
//!
//! A full queue drops the copy and counts it, and never blocks the worker.
//! Packets go back out through the cross-worker channel
//! ([`super::Forwarded`]).

#[allow(clippy::wildcard_imports)]
use super::*;
use std::sync::atomic::AtomicU64;

/// The largest packet copied to a router.
pub const VIDEO_MAX: usize = 1500;

/// A packet a router gets from a leg.
pub struct VideoIn {
    /// Whose it is (the router's key for the leg).
    pub key: u32,
    /// RTCP (feedback), or RTP.
    pub rtcp: bool,
    len: u16,
    data: [u8; VIDEO_MAX],
}

impl VideoIn {
    /// `packet` (cut at [`VIDEO_MAX`]) of leg `key`.
    #[must_use]
    pub fn new(key: u32, rtcp: bool, packet: &[u8]) -> Self {
        let len = packet.len().min(VIDEO_MAX);
        let mut v = VideoIn {
            key,
            rtcp,
            len: u16::try_from(len).unwrap_or(0),
            data: [0; VIDEO_MAX],
        };
        if let (Some(d), Some(p)) = (v.data.get_mut(..len), packet.get(..len)) {
            d.copy_from_slice(p);
        }
        v
    }

    /// The packet.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.data.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

/// A leg's tap into a router.
pub struct VideoTap {
    pub tx: SyncSender<VideoIn>,
    pub key: u32,
    /// Copy its RTP (a published section).
    pub rtp: bool,
    /// Copy the feedback in its RTCP (a subscriber's).
    pub feedback: bool,
    /// Copies the queue had no room for.
    pub dropped: Arc<AtomicU64>,
}

/// Whether the compound RTCP packet `packet` holds feedback (PT 205/206).
fn has_feedback(packet: &[u8]) -> bool {
    rtpflux_core::rtcp::compound(packet).is_some_and(|mut c| {
        c.any(|p| p.pt == rtpflux_core::video::PT_PSFB || p.pt == rtpflux_core::video::PT_RTPFB)
    })
}

impl Worker {
    /// The leg of RTP slot `slot` gets `tap` (or, `None`, loses it).
    pub(super) fn video_tap(&mut self, slot: Slot, tap: Option<Box<VideoTap>>) {
        if self.legs.get(slot).is_none_or(Option::is_none) {
            return;
        }
        if let Some(t) = self.video_taps.get_mut(slot.rtp()) {
            match (&t, &tap) {
                (None, Some(_)) => self.video_slots += 1,
                (Some(_), None) => self.video_slots = self.video_slots.saturating_sub(1),
                _ => {}
            }
            *t = tap;
        }
    }

    /// The packet at `bufs[at..at + len]` arrived on `leg`, authenticated:
    /// copied to its PCM stream and its video router, if it has them.
    pub(super) fn taps_in(&mut self, leg: Slot, packet: (usize, usize)) {
        if !self.pcm_slots.is_empty() {
            self.pcm_in(leg, packet);
        }
        if self.video_slots > 0 {
            self.video_in(leg, packet);
        }
    }

    /// The packet at `bufs[at..at + len]` arrived on `leg`, authenticated:
    /// copied to its router if it taps it.
    pub(super) fn video_in(&mut self, leg: Slot, (at, len): (usize, usize)) {
        let Some(Some(t)) = self.video_taps.get(leg.rtp()) else {
            return;
        };
        let Some(packet) = self.bufs.get(at..at.saturating_add(len)) else {
            return;
        };
        let rtcp = leg.is_rtcp();
        let wanted = if rtcp {
            t.feedback && has_feedback(packet)
        } else {
            t.rtp
        };
        if wanted && t.tx.try_send(VideoIn::new(t.key, rtcp, packet)).is_err() {
            t.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Where a packet passed to slot `slot` from elsewhere goes. A BUNDLE
    /// member uses its group's transport (RFC 8843 §7): the shared port's
    /// latched address first, its own (from its SDP section) only while the
    /// shared port has none. A member that only sends (a video room's slot)
    /// never latches anything itself, and its SDP address may be one ICE
    /// did not choose (a `bundle-only` section's default candidate, often a
    /// private address the relay cannot reach). Muxed RTCP: its RTP's.
    pub(super) fn target_of(&self, slot: Slot) -> Option<SocketAddr> {
        let latched = |s: Slot| {
            self.legs
                .get(s)
                .and_then(Option::as_ref)
                .and_then(|l| l.latch.target())
        };
        let shared = |s: Slot| {
            self.via
                .get(s.rtp())
                .copied()
                .flatten()
                .map(|p| if s.is_rtcp() { p.rtcp() } else { p })
        };
        let rtp = slot.rtp();
        member_target(
            shared(slot).and_then(latched),
            latched(slot),
            slot.is_rtcp()
                .then(|| shared(rtp).and_then(latched))
                .flatten(),
            slot.is_rtcp().then(|| latched(rtp)).flatten(),
        )
    }
}

/// The address for a slot that may be a BUNDLE member: the group's
/// transport, then its own; for RTCP with neither, its RTP's (the group's,
/// then its own).
fn member_target(
    group: Option<SocketAddr>,
    own: Option<SocketAddr>,
    rtp_group: Option<SocketAddr>,
    rtp_own: Option<SocketAddr>,
) -> Option<SocketAddr> {
    group.or(own).or(rtp_group).or(rtp_own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedback_is_told_from_reports() {
        let rr = [0x80, 201, 0, 1, 0, 0, 0, 9];
        let mut pli = [0u8; 12];
        let _ = rtpflux_core::video::write_pli(
            rtpflux_core::rtp::Ssrc::new(1),
            rtpflux_core::rtp::Ssrc::new(2),
            &mut pli,
        );
        assert!(!has_feedback(&rr));
        let both: Vec<u8> = rr.iter().chain(pli.iter()).copied().collect();
        assert!(has_feedback(&both));
        assert!(!has_feedback(&[0xff; 3]));
        let v = VideoIn::new(7, true, &both);
        assert_eq!((v.key, v.rtcp, v.bytes()), (7, true, both.as_slice()));
        assert_eq!(VideoIn::new(1, false, &[0; 2000]).bytes().len(), VIDEO_MAX);
    }

    #[test]
    fn a_bundle_member_sends_where_its_group_latched() {
        let addr = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        // A video-room slot: its SDP names the browser's private default
        // candidate, ICE chose another address on the shared port.
        let (group, own) = (addr("100.68.31.14:56539"), addr("192.168.3.91:63191"));
        assert_eq!(member_target(group, own, None, None), group);
        // Before the shared port latched: the section's own address.
        assert_eq!(member_target(None, own, None, None), own);
        // Muxed RTCP without addresses of its own: the RTP's, group first.
        assert_eq!(member_target(None, None, group, own), group);
        assert_eq!(member_target(None, None, None, own), own);
        assert_eq!(member_target(None, None, None, None), None);
    }
}
