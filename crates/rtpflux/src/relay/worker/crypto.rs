//! SRTP and SRTCP of one leg: decrypting what its peer sends and
//! encrypting what the relay sends to it.

#[allow(clippy::wildcard_imports)]
use super::*;
use crate::relay::kept::KeptLeg;
use rtpflux_core::rtp::Ssrc;
use rtpflux_srtp::{MAX_SOURCES, SourceState};

/// SRTP contexts of one leg.
pub(super) struct LegCrypto {
    pub(super) config: Srtp,
    /// RTCP leg: SRTCP framing.
    pub(super) rtcp: bool,
    /// Waiting for DTLS keys: outbound packets are dropped.
    pub(super) hold: bool,
    pub(super) inbound: Option<Unprotect>,
    pub(super) outbound: Option<Protect>,
    /// After a restart: streams the relay makes start their numbers over.
    renumber: Option<Box<Renumber>>,
}

impl LegCrypto {
    /// Contexts for `config`, or `None` for plain RTP both ways. `hold`:
    /// keys will come from DTLS; until then nothing leaves for this leg.
    pub(super) fn new(config: Srtp, rtcp: bool, hold: bool) -> Option<Box<Self>> {
        if config.is_plain() && !hold {
            return None;
        }
        Some(Box::new(LegCrypto {
            config,
            rtcp,
            hold,
            inbound: match config.inbound {
                Inbound::Key(k) => Some(Unprotect::from_key(&k)),
                Inbound::Plain | Inbound::Pending => None,
            },
            outbound: config.outbound.as_ref().map(Protect::from_key),
            renumber: None,
        }))
    }

    /// The keys and state of a leg keyed by DTLS with `side`, leaving it
    /// held; `None` for one without keys.
    pub(super) fn take_kept(&mut self, side: DtlsSide) -> Option<KeptLeg> {
        let (Inbound::Key(inbound), Some(outbound)) = (self.config.inbound, self.config.outbound)
        else {
            return None;
        };
        let (rx, tx) = (self.inbound.take()?, self.outbound.take()?);
        self.hold = true;
        Some(KeptLeg {
            side,
            inbound,
            outbound,
            received: rx.sources().collect(),
            sent: tx.sources().collect(),
        })
    }

    /// The contexts of `kept`, going on where they stopped.
    pub(super) fn resume(kept: &KeptLeg, rtcp: bool) -> Option<Box<Self>> {
        let received = kept.received.iter().copied();
        let sent = kept.sent.iter().copied();
        Some(Box::new(LegCrypto {
            config: Srtp {
                inbound: Inbound::Key(kept.inbound),
                outbound: Some(kept.outbound),
            },
            rtcp,
            hold: false,
            inbound: Some(Unprotect::resume(&kept.inbound, received)?),
            outbound: Some(Protect::resume(&kept.outbound, sent)?),
            renumber: (!rtcp).then(|| Box::new(Renumber::of(&kept.sent))),
        }))
    }

    /// Change `leg`'s keys to `config` (`hold`: keys will come from DTLS).
    /// Each direction is rebuilt only when its key changes: an unchanged
    /// outbound key keeps its context, whose packet indices must never
    /// repeat under that key (a re-INVITE often brings the peer a new key
    /// while the relay's own stays). An unchanged inbound key keeps its
    /// replay state.
    pub(super) fn update(leg: &mut Option<Box<Self>>, config: Srtp, rtcp: bool, hold: bool) {
        let Some(cur) = leg.as_mut() else {
            *leg = Self::new(config, rtcp, hold);
            return;
        };
        if config.is_plain() && !hold {
            *leg = None;
            return;
        }
        if cur.config.inbound != config.inbound {
            cur.inbound = match config.inbound {
                Inbound::Key(k) => Some(Unprotect::from_key(&k)),
                Inbound::Plain | Inbound::Pending => None,
            };
        }
        if cur.config.outbound != config.outbound {
            cur.outbound = config.outbound.as_ref().map(Protect::from_key);
            cur.renumber = None;
        }
        cur.config = config;
        cur.rtcp = rtcp;
        cur.hold = hold;
    }

    /// Authenticate and decrypt an arriving packet in place.
    pub(super) fn unprotect(&mut self, buf: &mut [u8], len: usize) -> Option<usize> {
        match (self.config.inbound, &mut self.inbound) {
            (Inbound::Plain, _) => Some(len),
            (Inbound::Key(_), Some(ctx)) => if self.rtcp {
                ctx.rtcp(buf, len)
            } else {
                ctx.rtp(buf, len)
            }
            .ok(),
            _ => None,
        }
    }

    /// Encrypt a departing packet in place.
    pub(super) fn protect(&mut self, buf: &mut [u8], len: usize) -> Option<usize> {
        match &mut self.outbound {
            None if self.hold => None,
            None => Some(len),
            Some(ctx) => if self.rtcp {
                ctx.rtcp(buf, len)
            } else {
                if let Some(r) = &mut self.renumber {
                    r.apply(buf);
                }
                ctx.rtp(buf, len)
            }
            .ok(),
        }
    }
}

/// How far behind the last packet sent before the restart a late one of
/// the same stream may be.
const LATE: u16 = 64;

/// The sequence numbers of the streams that were being sent before the
/// restart. An endpoint's stream goes on by itself. One the relay makes (a
/// mixer's or a video router's slot, a repacketised one) starts over,
/// under the same SSRC: behind the numbers used, its packets would be
/// refused, by [`Protect`] here and by the peer as replays. Such a stream
/// is moved on to follow what was sent.
struct Renumber([Option<Renumbered>; MAX_SOURCES]);

struct Renumbered {
    ssrc: Ssrc,
    /// The highest sent before the restart.
    last: u16,
    /// What is added, once the stream is seen again.
    add: Option<u16>,
}

impl Renumber {
    fn of(sent: &[SourceState]) -> Self {
        let mut streams = sent.iter().filter_map(|s| {
            Some(Renumbered {
                ssrc: s.ssrc,
                last: s.seq?.1,
                add: None,
            })
        });
        Renumber(std::array::from_fn(|_| streams.next()))
    }

    /// Renumber the RTP packet at the start of `buf`.
    fn apply(&mut self, buf: &mut [u8]) {
        let Some(&[_, _, s0, s1, _, _, _, _, c0, c1, c2, c3]) = buf.first_chunk::<12>() else {
            return;
        };
        let seq = u16::from_be_bytes([s0, s1]);
        let ssrc = Ssrc::from_be_bytes([c0, c1, c2, c3]);
        let Some(r) = self.0.iter_mut().flatten().find(|r| r.ssrc == ssrc) else {
            return;
        };
        let behind = r.last.wrapping_sub(seq);
        if r.add.is_none() && behind < LATE {
            return;
        }
        let add = *r.add.get_or_insert(if behind <= 0x8000 {
            behind.wrapping_add(1)
        } else {
            0
        });
        if add != 0
            && let Some(at) = buf.get_mut(2..4)
        {
            at.copy_from_slice(&seq.wrapping_add(add).to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtpflux_srtp::{MasterKey, Suite};

    fn key(fill: u8) -> MasterKey {
        let s = Suite::AesCm128HmacSha1_80;
        MasterKey::new(s, &vec![fill; s.master_len()]).unwrap()
    }

    /// The SRTCP index (E flag cleared) of a protected packet of `len`.
    fn index(buf: &[u8], len: usize) -> u32 {
        let t = len - 10 - 4; // 80-bit tag, then the E|index word before it
        u32::from_be_bytes([buf[t], buf[t + 1], buf[t + 2], buf[t + 3]]) & 0x7fff_ffff
    }

    #[test]
    fn a_new_inbound_key_keeps_the_outbound_context() {
        let rr = [0x80, 201, 0, 1, 0, 0, 0, 7]; // an empty receiver report
        let srtp = |inbound| Srtp {
            inbound: Inbound::Key(key(inbound)),
            outbound: Some(key(9)),
        };
        let mut leg = LegCrypto::new(srtp(1), true, false);
        let mut buf = [0u8; 64];
        let mut send = |leg: &mut Option<Box<LegCrypto>>| {
            buf[..rr.len()].copy_from_slice(&rr);
            let n = leg.as_mut().unwrap().protect(&mut buf, rr.len()).unwrap();
            index(&buf, n)
        };
        assert_eq!(send(&mut leg), 0);
        // A re-INVITE: the peer's key changes, the relay's does not.
        LegCrypto::update(&mut leg, srtp(2), true, false);
        assert_eq!(send(&mut leg), 1, "the index goes on: no reuse under key 9");
        // A new outbound key starts a new context.
        let mut changed = srtp(2);
        changed.outbound = Some(key(10));
        LegCrypto::update(&mut leg, changed, true, false);
        assert_eq!(send(&mut leg), 0);
        // Plain without a DTLS hold: no contexts at all.
        LegCrypto::update(&mut leg, Srtp::default(), true, false);
        assert!(leg.is_none());
    }

    #[test]
    fn a_dtls_leg_turned_plain_relays_again() {
        let mut leg = LegCrypto::new(Srtp::default(), false, true);
        let mut pkt = [0x80u8, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7];
        assert_eq!(leg.as_mut().unwrap().protect(&mut pkt, 12), None, "held");
        LegCrypto::update(&mut leg, Srtp::default(), false, false);
        assert!(leg.is_none(), "plain: passed through unchanged");
    }

    /// An RTP packet of SSRC 7, protected; `None` when it is not sent.
    fn send(leg: &mut LegCrypto, seq: u16) -> Option<Vec<u8>> {
        let mut pkt = vec![0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 1, 2, 3, 4];
        pkt[2..4].copy_from_slice(&seq.to_be_bytes());
        let len = pkt.len();
        pkt.resize(len + 32, 0);
        let n = leg.protect(&mut pkt, len)?;
        pkt.truncate(n);
        Some(pkt)
    }

    /// A stream sent up to 40 002, taken, and gone on with from `first`:
    /// the sequence numbers the peer accepts then.
    fn after_a_restart(first: u16) -> Vec<u16> {
        let srtp = Srtp {
            inbound: Inbound::Key(key(1)),
            outbound: Some(key(2)),
        };
        let side = DtlsSide {
            role: Role::Server,
            remote: [None; 2],
        };
        let mut leg = LegCrypto::new(srtp, false, false).unwrap();
        let mut peer = Unprotect::from_key(&key(2));
        let mut accept = |mut p: Vec<u8>| {
            let n = p.len();
            peer.rtp(&mut p, n).ok()?;
            Some(u16::from_be_bytes([p[2], p[3]]))
        };
        for seq in 40_000..=40_002 {
            assert_eq!(accept(send(&mut leg, seq).unwrap()), Some(seq));
        }
        let kept = leg.take_kept(side).expect("keyed");
        assert_eq!(send(&mut leg, 40_003), None, "given up: nothing leaves");
        assert_eq!(leg.unprotect(&mut [0; 64], 40), None);
        assert!(leg.take_kept(side).is_none());
        let mut leg = LegCrypto::resume(&kept, false).unwrap();
        (0..3)
            .filter_map(|i| accept(send(&mut leg, first.wrapping_add(i))?))
            .collect()
    }

    #[test]
    fn streams_go_on_after_a_restart() {
        assert_eq!(after_a_restart(40_003), [40_003, 40_004, 40_005]);
        assert_eq!(after_a_restart(41_000), [41_000, 41_001, 41_002]);
        // (Past a rollover meanwhile.)
        assert_eq!(after_a_restart(5), [5, 6, 7]);
        // One the relay makes, started over behind.
        for first in [7_234, 20_000, 39_900] {
            assert_eq!(after_a_restart(first), [40_003, 40_004, 40_005], "{first}");
        }
        // A late packet and one already sent do not move the stream.
        assert_eq!(after_a_restart(40_001), [40_003]);
    }
}
