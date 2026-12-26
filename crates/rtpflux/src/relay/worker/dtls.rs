//! DTLS-SRTP handshakes on media ports: starting clients, feeding
//! datagrams, and keying a leg once its handshake completes.

#[allow(clippy::wildcard_imports)]
use super::*;
use crate::relay::kept::{KeptLeg, TakenDtls};

/// How often a DTLS client resends its first flight while unanswered.
pub(super) const DTLS_RETRY_MS: u64 = 1_000;
/// How long the same first flight is resent before a new handshake starts
/// (the engine gives one 40 s in all).
const DTLS_RENEW_MS: u64 = 15_000;

/// The DTLS association of one leg.
pub(super) struct DtlsLeg {
    pub(super) side: DtlsSide,
    pub(super) assoc: Option<Association>,
    pub(super) started_ms: u64,
    /// A client's first flight, resent as it is until the peer answers:
    /// a slow peer's answer is always to the handshake there is.
    hello: Vec<Vec<u8>>,
    /// When it was sent last.
    sent_ms: u64,
    /// Keyed before the restart (`relay::kept`): there is no association,
    /// and the relay starts none; the peer still may.
    pub(super) resumed: bool,
}

impl DtlsLeg {
    pub(super) fn new(side: DtlsSide, now: u64) -> Self {
        DtlsLeg {
            side,
            assoc: None,
            started_ms: now,
            hello: Vec::new(),
            sent_ms: now,
            resumed: false,
        }
    }

    /// Whether what there is with the peer goes on for `side`: the same
    /// role and certificate.
    pub(super) fn serves(&self, side: &DtlsSide) -> bool {
        // (Resumed, it has no certificate to check: only what was signalled.)
        let signalled = || {
            let mut again = side.remote.iter().flatten();
            again.any(|f| self.side.remote.contains(&Some(*f)))
        };
        self.side.role == side.role
            && match &self.assoc {
                Some(a) => a.serves(&side.remote),
                None => !self.resumed || signalled(),
            }
    }
}

/// The worker tables a DTLS datagram touches.
pub(super) struct DtlsTables<'a> {
    pub(super) dtls: &'a mut PerSlot<Option<Box<DtlsLeg>>>,
    pub(super) crypto: &'a mut PerSlot<Option<Box<LegCrypto>>>,
    pub(super) legs: &'a mut PerSlot<Option<Leg>>,
    pub(super) sockets: &'a PerSlot<Option<UdpSocket>>,
    pub(super) muxed: &'a PerSlot<bool>,
    pub(super) identity: &'a Identity,
    pub(super) stats: &'a Stats,
    /// An association that keyed (`true`) or failed, to report once the
    /// tables are let go ([`Worker::report_dtls`]).
    pub(super) done: Option<(Slot, bool)>,
}

impl DtlsTables<'_> {
    /// Send what the association on `slot` produced to `dst`.
    pub(super) fn flush(&mut self, slot: Slot, dst: SocketAddr) {
        let Some(Some(leg)) = self.dtls.get_mut(slot) else {
            return;
        };
        let Some(assoc) = leg.assoc.as_mut() else {
            return;
        };
        let Some(sock) = self.sockets.get(slot).and_then(Option::as_ref) else {
            return;
        };
        for d in assoc.take_output() {
            if let Err(e) = sock.send_to(&d, dst) {
                log::debug!("dtls: send to {dst}: {e}");
            }
        }
    }

    /// Keys arrived for `slot`: SRTP on it (and on its RTCP leg when RTCP
    /// is muxed), and the peer's address is the one that completed the
    /// handshake.
    pub(super) fn install(&mut self, slot: Slot, progress: Progress, src: Option<SocketAddr>) {
        match progress {
            Progress::Keyed { inbound, outbound } => {
                let srtp = Srtp {
                    inbound: Inbound::Key(inbound),
                    outbound: Some(outbound),
                };
                let also_rtcp = !slot.is_rtcp() && self.muxed.get(slot).copied().unwrap_or(false);
                for s in [Some(slot), also_rtcp.then_some(slot.rtcp())]
                    .into_iter()
                    .flatten()
                {
                    if let Some(c) = self.crypto.get_mut(s) {
                        *c = LegCrypto::new(srtp, s.is_rtcp(), false);
                    }
                    if let (Some(src), Some(Some(leg))) = (src, self.legs.get_mut(s)) {
                        leg.latch.confirm(src, false);
                    }
                }
                self.stats.dtls_handshakes.fetch_add(1, Ordering::Relaxed);
                log::debug!("dtls: SRTP keyed on slot {slot}");
                self.done = Some((slot, true));
            }
            Progress::Failed => {
                self.stats.dtls_failures.fetch_add(1, Ordering::Relaxed);
                log::info!("dtls: association on slot {slot} failed");
                self.done = Some((slot, false));
            }
            Progress::Pending => {}
        }
    }

    /// A DTLS datagram arrived on `slot` from `src`.
    pub(super) fn datagram(&mut self, slot: Slot, packet: &[u8], src: SocketAddr, now: u64) {
        let identity = self.identity;
        let Some(Some(leg)) = self.dtls.get_mut(slot) else {
            return;
        };
        // A server answers a ClientHello; a failed association starts
        // over on a new one. Anything else (a retransmitted final flight,
        // a stray or spoofed datagram) goes to the association there is:
        // an established one, still waiting for the answer's fingerprint,
        // is not torn down by it.
        let fresh = leg.side.role == Role::Server
            && is_client_hello(packet)
            && leg.assoc.as_ref().is_none_or(Association::failed);
        if fresh {
            match Association::new(identity, Role::Server, leg.side.remote) {
                Ok(a) => {
                    leg.assoc = Some(a);
                    leg.started_ms = now;
                }
                Err(e) => {
                    log::warn!("dtls: {e}");
                    return;
                }
            }
        }
        // The peer answers: from here on the engine resends what is lost.
        if packet.first() == Some(&22) {
            leg.hello = Vec::new();
        }
        // (One that failed was reported when it did.)
        let Some(assoc) = leg.assoc.as_mut().filter(|a| !a.failed()) else {
            return;
        };
        let progress = assoc.receive(packet);
        log::debug!(
            "dtls: {} octets from {src} on slot {slot}: {assoc:?}",
            packet.len()
        );
        self.flush(slot, src);
        self.install(slot, progress, Some(src));
    }
}

impl Worker {
    /// Start the handshakes in which the relay is the DTLS client, towards
    /// each leg's current peer address, and drive those going on: an
    /// unanswered first flight is sent again, and the engine's timers run.
    pub(super) fn start_dtls_clients(&mut self, now: u64, slots: &[Slot]) {
        for &slot in slots {
            let Some(Some(leg)) = self.dtls.get_mut(slot) else {
                continue;
            };
            if leg.side.role != Role::Client {
                continue;
            }
            let target = self
                .legs
                .get(slot)
                .copied()
                .flatten()
                .and_then(|l| l.latch.target());
            let Some(dst) = target else {
                continue;
            };
            let unanswered = !leg.hello.is_empty();
            match &leg.assoc {
                None if leg.resumed => continue,
                Some(a) if !a.handshaking() => continue,
                Some(_) if !unanswered => {
                    let mut t = self.dtls_tables();
                    t.flush(slot, dst);
                    let over = t
                        .dtls
                        .get_mut(slot)
                        .and_then(Option::as_mut)
                        .filter(|l| l.assoc.as_ref().is_some_and(Association::failed));
                    // It fell silent midway: from the start next time.
                    if let Some(l) = over {
                        l.assoc = None;
                        t.install(slot, Progress::Failed, None);
                    }
                    let done = t.done;
                    self.report_dtls(done);
                    continue;
                }
                Some(_) if now.saturating_sub(leg.started_ms) < DTLS_RENEW_MS => {
                    if now.saturating_sub(leg.sent_ms) >= DTLS_RETRY_MS {
                        leg.sent_ms = now;
                        if let Some(Some(sock)) = self.sockets.get(slot) {
                            for d in &leg.hello {
                                let _ = sock.send_to(d, dst);
                            }
                        }
                    }
                    continue;
                }
                _ => {}
            }
            // A field apart from `self.dtls`: borrowed, not cloned.
            match Association::new(&self.identity, Role::Client, leg.side.remote) {
                Ok(mut a) => {
                    leg.hello = a.take_output();
                    leg.assoc = Some(a);
                    leg.started_ms = now;
                    leg.sent_ms = now;
                }
                Err(e) => {
                    log::warn!("dtls: {e}");
                    continue;
                }
            }
            if let Some(Some(sock)) = self.sockets.get(slot) {
                for d in &leg.hello {
                    if let Err(e) = sock.send_to(d, dst) {
                        log::debug!("dtls: send to {dst}: {e}");
                    }
                }
            }
        }
    }

    /// The peer of `slot` was signalled again, as `side`. Returns whether
    /// what there was with it goes on; `rtp_kept`: whether it did on its
    /// RTP leg, when `slot` is the RTCP one.
    pub(super) fn update_dtls(
        &mut self,
        slot: Slot,
        side: DtlsSide,
        media: &Media,
        rtp_kept: bool,
    ) -> bool {
        // RFC 5763 §6.7.1: the same role and certificate keep the
        // association (and its keys); another certificate's fingerprints
        // (the endpoint was replaced) start a new one.
        let kept = matches!(self.dtls.get(slot), Some(Some(l)) if l.serves(&side));
        if kept {
            let progress = self.dtls[slot].as_mut().and_then(|l| {
                l.side = side;
                l.assoc.as_mut().map(|a| a.set_remote(side.remote))
            });
            if let Some(p) = progress {
                let mut t = self.dtls_tables();
                t.install(slot, p, None);
                let done = t.done;
                self.report_dtls(done);
            }
            return true;
        }
        let muxed = slot.is_rtcp() && media.rtcp_mux;
        if muxed && rtp_kept && matches!(self.dtls.get(slot), Some(None)) {
            // As before: under the RTP leg's keys, which stay.
            return true;
        }
        if let Some(d) = self.dtls.get_mut(slot) {
            *d = (!muxed).then(|| Box::new(DtlsLeg::new(side, 0)));
        }
        if let Some(c) = self.crypto.get_mut(slot) {
            *c = LegCrypto::new(media.srtp, slot.is_rtcp(), true);
        }
        false
    }

    /// Give up the keys and SRTP state of the DTLS legs (`relay::kept`):
    /// from here on they are held, as before their handshake.
    pub(super) fn take_dtls(&mut self) -> TakenDtls {
        let slots: Vec<Slot> = self.calls.values().flat_map(|c| c.slots).collect();
        let mut any = false;
        let mut taken = Vec::new();
        for slot in slots {
            let Some(side) = self.dtls.get(slot).and_then(Option::as_ref).map(|l| l.side) else {
                continue;
            };
            any = true;
            // RTCP muxed with RTP has contexts of its own, under its keys.
            let muxed = !slot.is_rtcp() && self.muxed.get(slot).copied().unwrap_or(false);
            for s in [Some(slot), muxed.then_some(slot.rtcp())]
                .into_iter()
                .flatten()
            {
                let leg = self.crypto.get_mut(s).and_then(Option::as_mut);
                if let Some(leg) = leg.and_then(|c| c.take_kept(side)) {
                    taken.push((s, leg));
                }
            }
        }
        (any, taken)
    }

    /// The leg of `slot` goes on with the keys it had before the restart,
    /// if they are those of the peer it has now (`side`).
    pub(super) fn resume_dtls(&mut self, slot: Slot, side: Option<DtlsSide>, kept: &KeptLeg) {
        if side != Some(kept.side) {
            return;
        }
        let Some(resumed) = LegCrypto::resume(kept, slot.is_rtcp()) else {
            log::warn!("dtls: the kept SRTP state of slot {slot} cannot be used");
            return;
        };
        if let Some(c) = self.crypto.get_mut(slot) {
            *c = Some(resumed);
        }
        if let Some(Some(l)) = self.dtls.get_mut(slot) {
            l.resumed = true;
        }
    }

    pub(super) fn dtls_tables(&mut self) -> DtlsTables<'_> {
        DtlsTables {
            dtls: &mut self.dtls,
            crypto: &mut self.crypto,
            legs: &mut self.legs,
            sockets: &self.sockets,
            muxed: &self.muxed,
            identity: &self.identity,
            stats: &self.stats,
            done: None,
        }
    }

    /// Report an association that keyed or failed.
    pub(super) fn report_dtls(&self, done: Option<(Slot, bool)>) {
        if let Some((slot, keyed)) = done {
            self.emit_media(
                slot,
                if keyed {
                    crate::relay::media_events::MediaEventKind::DtlsReady
                } else {
                    crate::relay::media_events::MediaEventKind::DtlsFailed
                },
            );
        }
    }
}

/// Whether `packet` starts with a DTLS handshake record (content type 22)
/// carrying a `ClientHello` (handshake type 1, RFC 6347 §4.2.2).
fn is_client_hello(packet: &[u8]) -> bool {
    packet.first() == Some(&22) && packet.get(13) == Some(&1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hellos_are_told_apart() {
        let mut hello = [0u8; 25];
        hello[0] = 22; // handshake record
        hello[13] = 1; // ClientHello
        assert!(is_client_hello(&hello));
        hello[13] = 20; // Finished
        assert!(!is_client_hello(&hello));
        hello[0] = 23; // application data
        hello[13] = 1;
        assert!(!is_client_hello(&hello));
        assert!(!is_client_hello(&[22; 5]));
        assert!(!is_client_hello(&[]));
    }
}
