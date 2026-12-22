//! Selective forwarding of video: the parts that are pure.
//!
//! - [`vp8_frame`]: whether a VP8 RTP payload (RFC 7741) starts a frame,
//!   and whether that frame is a keyframe.
//! - [`feedback`]: the RTCP feedback a receiver sends in a compound
//!   packet (RFC 4585, RFC 5104): picture loss (PLI), full intra request
//!   (FIR) and generic NACK. [`write_pli`] builds a PLI.
//! - [`write_rtx`]: a retransmission in the RTX format (RFC 4588).
//! - [`Rewriter`]: one slot's continuous sequence numbers and timestamps
//!   while its source changes.
//!
//! Zero-copy over borrowed packets; nothing is allocated, and hostile
//! input never panics.

#[cfg(test)]
use crate::rtp::Pt;
use crate::rtp::{self, Ssrc};

/// What starts a VP8 payload: a frame, and whether it is a keyframe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vp8Start {
    /// The first packet of a keyframe.
    Keyframe,
    /// The first packet of another frame.
    Frame,
    /// Not the first packet of a frame.
    Continuation,
}

/// What `payload`, an RTP payload of VP8 (RFC 7741 §4.2), starts; `None`
/// when its payload descriptor is cut short.
#[must_use]
pub fn vp8_frame(payload: &[u8]) -> Option<Vp8Start> {
    let first = *payload.first()?;
    let extended = first & 0x80 != 0;
    let start = first & 0x10 != 0;
    let partition = first & 0x07;
    let mut at = 1usize;
    if extended {
        let x = *payload.get(at)?;
        at = at.checked_add(1)?;
        if x & 0x80 != 0 {
            // PictureID: 7 bits, or 15 with the M bit.
            let m = *payload.get(at)? & 0x80 != 0;
            at = at.checked_add(if m { 2 } else { 1 })?;
        }
        if x & 0x40 != 0 {
            // TL0PICIDX.
            at = at.checked_add(1)?;
        }
        if x & 0x30 != 0 {
            // TID / KEYIDX.
            at = at.checked_add(1)?;
        }
    }
    if !start || partition != 0 {
        return Some(Vp8Start::Continuation);
    }
    // The VP8 payload header (RFC 6386 §9.1): P, the inverse keyframe flag.
    let header = *payload.get(at)?;
    Some(if header & 0x01 == 0 {
        Vp8Start::Keyframe
    } else {
        Vp8Start::Frame
    })
}

/// RTCP payload-specific feedback (RFC 4585 §6.3).
pub const PT_PSFB: u8 = 206;
/// RTCP transport-layer feedback (RFC 4585 §6.2).
pub const PT_RTPFB: u8 = 205;

/// One piece of feedback about media source `media`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feedback {
    /// Picture loss: a keyframe is wanted.
    Pli { media: Ssrc },
    /// Full intra request (RFC 5104 §4.3.1): a keyframe is wanted.
    Fir { media: Ssrc },
    /// Generic NACK (RFC 4585 §6.2.1): packet `pid` is lost, and so is
    /// `pid + i + 1` for each bit `i` set in `blp`.
    Nack { media: Ssrc, pid: u16, blp: u16 },
}

impl Feedback {
    /// The media source it is about.
    #[must_use]
    pub fn media(self) -> Ssrc {
        match self {
            Feedback::Pli { media } | Feedback::Fir { media } | Feedback::Nack { media, .. } => {
                media
            }
        }
    }
}

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(i..)?.first_chunk::<4>()?))
}

/// The feedback of the (decrypted) compound RTCP packet `packet`, each
/// handed to `each`. A malformed compound gives nothing; an item cut
/// short ends the walk. At most `limit` items are handed (a hostile
/// packet of many NACKs cannot make it run long).
pub fn feedback(packet: &[u8], limit: usize, mut each: impl FnMut(Feedback)) {
    let Some(compound) = crate::rtcp::compound(packet) else {
        return;
    };
    let mut handed = 0usize;
    let mut hand = |f: Feedback| {
        if handed < limit {
            each(f);
            handed = handed.wrapping_add(1);
            true
        } else {
            false
        }
    };
    for p in compound {
        // Body: sender SSRC (4), media SSRC (4), then the FCI.
        let Some(media) = be32(p.body, 4).map(Ssrc::new) else {
            continue;
        };
        let fci = p.body.get(8..).unwrap_or(&[]);
        match (p.pt, p.count) {
            (PT_PSFB, 1) => {
                if !hand(Feedback::Pli { media }) {
                    return;
                }
            }
            // FIR: the media SSRC field is unused; each FCI entry (8
            // octets) names the source.
            (PT_PSFB, 4) => {
                for entry in fci.as_chunks::<8>().0 {
                    let source =
                        Ssrc::new(u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]));
                    if !hand(Feedback::Fir { media: source }) {
                        return;
                    }
                }
            }
            (PT_RTPFB, 1) => {
                for entry in fci.as_chunks::<4>().0 {
                    let pid = u16::from_be_bytes([entry[0], entry[1]]);
                    let blp = u16::from_be_bytes([entry[2], entry[3]]);
                    if !hand(Feedback::Nack { media, pid, blp }) {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
}

/// The sequence numbers a NACK names: `pid`, then `pid + i + 1` for each
/// bit `i` of `blp`, in order.
pub fn nacked(pid: u16, blp: u16) -> impl Iterator<Item = u16> {
    core::iter::once(pid).chain(
        (0u16..16)
            .filter(move |i| blp & (1 << i) != 0)
            .map(move |i| pid.wrapping_add(i.wrapping_add(1))),
    )
}

/// Write a PLI from `sender` about `media` into `out` (12 octets);
/// returns its length, `None` when `out` is too short.
#[must_use]
pub fn write_pli(sender: Ssrc, media: Ssrc, out: &mut [u8]) -> Option<usize> {
    let out = out.first_chunk_mut::<12>()?;
    let s = sender.get().to_be_bytes();
    let m = media.get().to_be_bytes();
    // V=2, FMT=1; PT=206; length 2 (three words, minus one).
    *out = [
        0x81, PT_PSFB, 0, 2, s[0], s[1], s[2], s[3], m[0], m[1], m[2], m[3],
    ];
    Some(12)
}

/// Write the RTX retransmission (RFC 4588 §4) of a packet whose original
/// sequence number was `original_seq` and payload `payload`, into `out`:
/// payload type `rtx_pt`, SSRC `rtx_ssrc`, sequence `rtx_seq`, the
/// original timestamp and marker; the payload is the original sequence
/// number then the original payload. Returns its length.
///
/// # Errors
///
/// When `out` is too short.
pub fn write_rtx(
    header: &rtp::Header<'_>,
    original_seq: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, rtp::BuildError> {
    let head = rtp::write(header, &[], 0, out)?;
    let osn = out
        .get_mut(head..head.checked_add(2).ok_or(rtp::BuildError::BufferTooSmall)?)
        .ok_or(rtp::BuildError::BufferTooSmall)?;
    osn.copy_from_slice(&original_seq.to_be_bytes());
    let start = head.checked_add(2).ok_or(rtp::BuildError::BufferTooSmall)?;
    let end = start
        .checked_add(payload.len())
        .ok_or(rtp::BuildError::BufferTooSmall)?;
    out.get_mut(start..end)
        .ok_or(rtp::BuildError::BufferTooSmall)?
        .copy_from_slice(payload);
    Ok(end)
}

/// The RTP clock of video, and the gap a slot leaves between the last
/// frame of one source and the first of the next (one frame at 30/s).
pub const VIDEO_CLOCK: u32 = 90_000;
pub const SWITCH_GAP: u32 = VIDEO_CLOCK / 30;

/// One slot's numbering: the packets of whatever source it shows go out
/// with continuous sequence numbers and timestamps. A new source starts on
/// a keyframe, at the next sequence number and a frame after the last
/// timestamp. Within a source, its own gaps and order are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rewriter {
    /// The next sequence number after the highest sent.
    next_seq: u16,
    /// The highest timestamp sent.
    last_ts: u32,
    /// The current source's offsets (out − in), and the first sequence
    /// number sent of it (at most 0x7fff before `next_seq`).
    delta_seq: u16,
    delta_ts: u32,
    epoch_start: u16,
    /// A source is being sent (else waiting for a keyframe of one).
    live: bool,
    /// Nothing sent yet.
    fresh: bool,
}

/// Whether `a` comes after `b`, in 16-bit serial arithmetic.
#[must_use]
pub fn seq_after(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

impl Rewriter {
    /// A slot starting at sequence number `seq` and timestamp `ts`
    /// (random, for a new slot).
    #[must_use]
    pub const fn new(seq: u16, ts: u32) -> Self {
        Rewriter {
            next_seq: seq,
            last_ts: ts,
            delta_seq: 0,
            delta_ts: 0,
            epoch_start: seq,
            live: false,
            fresh: true,
        }
    }

    /// The source changes (or the slot pauses): nothing goes out until a
    /// keyframe of the next one.
    pub fn switch(&mut self) {
        self.live = false;
    }

    /// Whether it is waiting for a keyframe.
    #[must_use]
    pub const fn waiting(&self) -> bool {
        !self.live
    }

    /// The outgoing sequence number and timestamp of the current source's
    /// packet `(seq, ts)`; `keyframe`: it starts a keyframe. `None`: not
    /// sent (waiting for a keyframe, or older than the source's start).
    pub fn rewrite(&mut self, seq: u16, ts: u32, keyframe: bool) -> Option<(u16, u32)> {
        if !self.live {
            if !keyframe {
                return None;
            }
            self.live = true;
            self.delta_seq = self.next_seq.wrapping_sub(seq);
            let first_ts = if self.fresh {
                self.last_ts
            } else {
                self.last_ts.wrapping_add(SWITCH_GAP)
            };
            self.delta_ts = first_ts.wrapping_sub(ts);
            self.epoch_start = self.next_seq;
            self.fresh = false;
        }
        let out_seq = seq.wrapping_add(self.delta_seq);
        // Older than this source's first packet: it belongs to no one now.
        if seq_after(self.epoch_start, out_seq) {
            return None;
        }
        let out_ts = ts.wrapping_add(self.delta_ts);
        if !seq_after(self.next_seq, out_seq) {
            self.next_seq = out_seq.wrapping_add(1);
            self.last_ts = out_ts;
            // The start stays within half the sequence space of the newest:
            // further back, it would count as after what is sent now.
            if self.next_seq.wrapping_sub(self.epoch_start) >= 0x8000 {
                self.epoch_start = self.next_seq.wrapping_sub(0x7fff);
            }
        }
        Some((out_seq, out_ts))
    }

    /// The source's sequence number of outgoing `out_seq` (for a NACK),
    /// `None` when it was not of the current source.
    #[must_use]
    pub fn source_seq(&self, out_seq: u16) -> Option<u16> {
        if !self.live || seq_after(self.epoch_start, out_seq) || !seq_after(self.next_seq, out_seq)
        {
            return None;
        }
        Some(out_seq.wrapping_sub(self.delta_seq))
    }
}

/// A slot's SSRC and its RTX SSRC, from a seed (a hash of the endpoint
/// and the slot's `mid`): stable, so the SDP that declared them stays
/// right across source switches and restarts. Never zero, never equal.
#[must_use]
pub fn slot_ssrcs(seed: u64) -> (Ssrc, Ssrc) {
    // Two halves, each kept away from zero; the second differs.
    let a = u32::try_from(seed >> 32).unwrap_or(1) | 1;
    let mut b = u32::try_from(seed & 0xffff_ffff).unwrap_or(2) | 2;
    if b == a {
        b ^= 0x8000_0000;
    }
    (Ssrc::new(a), Ssrc::new(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One source for longer than the sequence space: every packet goes
    /// out, and a NACK of a recent one still finds it.
    #[test]
    fn a_long_source_is_never_cut_off() {
        let mut w = Rewriter::new(1000, 0);
        for i in 0..200_000u32 {
            let seq = u16::try_from(i % 65_536).unwrap();
            let (out, _) = w.rewrite(seq, i * 3000, i == 0).unwrap();
            assert_eq!(out, seq.wrapping_add(1000), "packet {i}");
            assert_eq!(w.source_seq(out), Some(seq));
        }
    }

    #[test]
    fn vp8_starts() {
        // S=1, PID 0, no extension; P=0: a keyframe.
        assert_eq!(vp8_frame(&[0x10, 0x00]), Some(Vp8Start::Keyframe));
        assert_eq!(vp8_frame(&[0x10, 0x01]), Some(Vp8Start::Frame));
        assert_eq!(vp8_frame(&[0x00, 0x00]), Some(Vp8Start::Continuation));
        // X with I (15-bit PictureID), L and T: 1 + 1 + 2 + 1 + 1 octets.
        let p = [0x90, 0xe0, 0x80, 0x01, 0x05, 0x20, 0x00];
        assert_eq!(vp8_frame(&p), Some(Vp8Start::Keyframe));
        // Cut short at each place.
        for n in 0..p.len() {
            assert_eq!(vp8_frame(&p[..n]), None, "{n}");
        }
        // A later partition: not a frame start.
        assert_eq!(vp8_frame(&[0x11, 0x00]), Some(Vp8Start::Continuation));
    }

    fn compound(parts: &[&[u8]]) -> std::vec::Vec<u8> {
        let mut v = std::vec::Vec::new();
        for p in parts {
            v.extend_from_slice(p);
        }
        v
    }

    extern crate std;

    #[test]
    fn feedback_is_read() {
        let rr = [0x80, 201, 0, 1, 0, 0, 0, 9];
        let mut pli = [0u8; 12];
        assert_eq!(write_pli(Ssrc::new(9), Ssrc::new(77), &mut pli), Some(12));
        // A NACK for 100 and 102, 104.
        let nack = [
            0x81,
            205,
            0,
            3,
            0,
            0,
            0,
            9,
            0,
            0,
            0,
            78,
            0,
            100,
            0b0000_0000,
            0b0000_1010,
        ];
        // A FIR naming 79.
        let fir = [
            0x84, 206, 0, 4, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 79, 1, 0, 0, 0,
        ];
        let c = compound(&[&rr, &pli, &nack, &fir]);
        let mut got = std::vec::Vec::new();
        feedback(&c, 16, |f| got.push(f));
        assert_eq!(
            got,
            [
                Feedback::Pli {
                    media: Ssrc::new(77)
                },
                Feedback::Nack {
                    media: Ssrc::new(78),
                    pid: 100,
                    blp: 0b1010
                },
                Feedback::Fir {
                    media: Ssrc::new(79)
                },
            ]
        );
        let lost: std::vec::Vec<u16> = nacked(100, 0b1010).collect();
        assert_eq!(lost, [100, 102, 104]);
        let wrap: std::vec::Vec<u16> = nacked(65_535, 1).collect();
        assert_eq!(wrap, [65_535, 0]);
        // The limit holds.
        let mut n = 0;
        feedback(&c, 2, |_| n += 1);
        assert_eq!(n, 2);
        // Hostile: cut short, garbage, empty.
        for k in 0..c.len() {
            feedback(&c[..k], 16, |_| {});
        }
        feedback(&[0xff; 40], 16, |_| {});
        feedback(&[], 16, |_| {});
    }

    #[test]
    fn rtx_carries_the_original() {
        let h = rtp::Header {
            marker: true,
            payload_type: Pt::new(97).unwrap(),
            sequence: 5,
            timestamp: 9000,
            ssrc: Ssrc::new(42),
            csrcs: &[],
            extension: None,
        };
        let mut out = [0u8; 64];
        let n = write_rtx(&h, 0x1234, &[1, 2, 3], &mut out).unwrap();
        let p = rtp::Packet::parse(&out[..n]).unwrap();
        assert_eq!(p.payload(), &[0x12, 0x34, 1, 2, 3]);
        assert_eq!((p.sequence(), p.timestamp(), p.marker()), (5, 9000, true));
        assert!(write_rtx(&h, 1, &[0; 60], &mut out).is_err());
    }

    #[test]
    fn a_slot_is_continuous_across_sources() {
        let mut r = Rewriter::new(1000, 50_000);
        // Waiting for a keyframe.
        assert_eq!(r.rewrite(7, 900, false), None);
        assert_eq!(r.rewrite(8, 900, true), Some((1000, 50_000)));
        assert_eq!(r.rewrite(9, 900, false), Some((1001, 50_000)));
        assert_eq!(
            r.rewrite(11, 3900, false),
            Some((1003, 53_000)),
            "a gap kept"
        );
        assert_eq!(
            r.rewrite(10, 3900, false),
            Some((1002, 53_000)),
            "late, in place"
        );
        assert_eq!(r.source_seq(1002), Some(10));
        assert_eq!(r.source_seq(1004), None, "not sent yet");
        // Another source: from its keyframe, next number, a frame later.
        r.switch();
        assert!(r.waiting());
        assert_eq!(r.rewrite(60_000, 7, false), None);
        assert_eq!(
            r.rewrite(60_001, 7, true),
            Some((1004, 53_000 + SWITCH_GAP))
        );
        assert_eq!(r.source_seq(1003), None, "the previous source's");
        // Older than the new source's start: dropped.
        assert_eq!(r.rewrite(59_990, 1, false), None);
        // Wrapping.
        let mut w = Rewriter::new(65_535, u32::MAX);
        assert_eq!(w.rewrite(1, 10, true), Some((65_535, u32::MAX)));
        assert_eq!(w.rewrite(2, 3010, false), Some((0, 2999)));
    }

    #[test]
    fn slot_ssrcs_are_stable_and_distinct() {
        for seed in [0, 1, u64::MAX, 0x0000_0003_0000_0003, 0xdead_beef_dead_beef] {
            let (a, b) = slot_ssrcs(seed);
            assert_ne!(a.get(), 0);
            assert_ne!(b.get(), 0);
            assert_ne!(a, b, "{seed:#x}");
            assert_eq!(slot_ssrcs(seed), (a, b));
        }
    }
}
