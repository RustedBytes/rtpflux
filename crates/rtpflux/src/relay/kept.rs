//! DTLS-SRTP through a restart: at a stop the workers give up the keys and
//! SRTP state of their DTLS legs ([`Relay::take_dtls`]), a file carries
//! them ([`crate::dtls_file`]), and the next relay goes on with them on the
//! same ports ([`Relay::start_keeping`]). The peers notice nothing: no
//! handshake, the same certificate.
//!
//! Given up, not copied: under one key a packet index must never be used
//! twice, so the state goes on from exactly where it stopped or not at
//! all. After a crash there is nothing to go on from, and a DTLS side has
//! to make a new handshake.

use super::{Command, DtlsSide, MasterKey, Relay, RelayError, sync_channel};
use crate::dtls::Identity;
use rtpflux_core::relay::Slot;
use rtpflux_srtp::SourceState;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// SRTP of one leg whose keys came from DTLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptLeg {
    /// The relay's role, and the peer it was keyed with.
    pub side: DtlsSide,
    pub inbound: MasterKey,
    pub outbound: MasterKey,
    pub received: Vec<SourceState>,
    pub sent: Vec<SourceState>,
}

/// What one relay leaves the next.
#[derive(Debug)]
pub struct Kept {
    /// The certificate the calls' peers know the relay by.
    pub identity: Identity,
    /// By the relay's port of the leg.
    pub legs: HashMap<u16, KeptLeg>,
}

/// A worker's answer to [`Command::TakeDtls`]: whether it had any DTLS
/// leg, and those keyed.
pub(super) type TakenDtls = (bool, Vec<(Slot, KeptLeg)>);

/// How long the workers may take in all to give up their keys.
const TAKE_TIMEOUT: Duration = Duration::from_secs(2);

impl Relay {
    /// Take the DTLS legs' keys and SRTP state out of the workers: nothing
    /// is encrypted for these legs, or accepted from them, afterwards. For
    /// a relay about to stop. `None`: there are no DTLS legs.
    pub fn take_dtls(&mut self) -> Option<Kept> {
        let end = Instant::now() + TAKE_TIMEOUT;
        let mut answers = Vec::with_capacity(self.shards.len());
        for s in &self.shards {
            let (reply, answer) = sync_channel(1);
            if s.commands.try_send(Command::TakeDtls { reply }).is_err() {
                log::warn!("dtls: a media worker is too busy to give up its keys");
                continue;
            }
            let _ = s.wake.write(1);
            answers.push((s.first_port, answer));
        }
        let mut any = false;
        let mut legs = HashMap::new();
        for (first_port, answer) in answers {
            let left = end.saturating_duration_since(Instant::now());
            let Ok((had, taken)) = answer.recv_timeout(left) else {
                log::warn!("dtls: a media worker did not give up its keys");
                continue;
            };
            any |= had;
            legs.extend(taken.into_iter().filter_map(|(slot, leg)| {
                let port = first_port.checked_add(u16::try_from(slot.get()).ok()?)?;
                Some((port, leg))
            }));
        }
        any.then(|| Kept {
            identity: self.identity.clone(),
            legs,
        })
    }

    /// [`Relay::start`], going on with what [`Relay::take_dtls`] gave: the
    /// certificate, and the keys of the calls then restored on their old
    /// ports.
    ///
    /// # Errors
    ///
    /// As [`Relay::start`].
    pub fn start_keeping(
        config: &crate::config::Config,
        kept: Option<Kept>,
    ) -> Result<Self, RelayError> {
        let (identity, legs) = match kept {
            Some(k) => (Some(k.identity), k.legs),
            None => (None, HashMap::new()),
        };
        let mut relay = Self::start_as(config, identity)?;
        relay.kept = legs;
        Ok(relay)
    }

    /// The calls are restored: what is left of the kept keys belongs to
    /// none of them. Returns how many legs that was.
    pub fn forget_kept(&mut self) -> usize {
        std::mem::take(&mut self.kept).len()
    }
}
