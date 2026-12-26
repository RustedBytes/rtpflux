//! What a relay leaves the next one of its DTLS calls
//! ([`crate::relay::kept`]), in a file beside the state file: written once,
//! as the relay stops, and removed before the next one uses it.
//!
//! Not a part of the state ([`crate::state`]), which is written as calls
//! change and may be read more than once: SRTP state that is behind, or
//! used by two relays in turn, would encrypt twice at the same packet
//! indices. The file holds the calls' SRTP keys and the certificate's
//! private key, so only its owner can read it, and it lives as long as the
//! restart takes.
//!
//! The calls are silent from the moment the keys are given up, so neither
//! the writing nor the removal waits for the disk. A power failure could
//! then bring a removed file back: it says which boot of the system it was
//! written in, and is of no use in another.

use crate::dtls::Identity;
use crate::relay::kept::{Kept, KeptLeg};
use crate::relay::{DtlsRole, DtlsSide, MAX_FINGERPRINTS};
use crate::state::{fingerprint_text, hex, key_of, key_text, unhex};
use rtpflux_core::dtls::Fingerprint;
use rtpflux_core::rtp::Ssrc;
use rtpflux_srtp::{SourceState, Window};
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

const VERSION: u32 = 1;
/// How old a file may be: one left by a stop long ago is not of the calls
/// there are now.
const MAX_AGE_MS: u64 = 10 * 60 * 1000;

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    /// Unix milliseconds.
    at_ms: u64,
    /// The boot of the system ([`boot_id`]).
    boot: String,
    /// The relay's certificate and its private key (DER, as hex).
    certificate: String,
    private_key: String,
    legs: Vec<SavedLeg>,
}

#[derive(Serialize, Deserialize)]
struct SavedLeg {
    port: u16,
    /// The relay is the DTLS client.
    client: bool,
    /// The peer's fingerprints, in SDP form.
    remote: Vec<String>,
    inbound: String,
    outbound: String,
    received: Vec<SavedSource>,
    sent: Vec<SavedSource>,
}

/// A source's SRTP state; the windows as (highest index, bits seen).
#[derive(Serialize, Deserialize)]
struct SavedSource {
    ssrc: u32,
    /// Rollover counter and highest sequence number.
    seq: Option<(u32, u16)>,
    rtp: Option<(u64, u64)>,
    rtcp_index: u32,
    rtcp: Option<(u64, u64)>,
}

impl SavedSource {
    fn of(s: &SourceState) -> Self {
        let window = |w: Window| (w.highest, w.seen);
        SavedSource {
            ssrc: s.ssrc.get(),
            seq: s.seq,
            rtp: s.rtp.map(window),
            rtcp_index: s.rtcp_index,
            rtcp: s.rtcp.map(window),
        }
    }

    fn state(&self) -> SourceState {
        let window = |(highest, seen)| Window { highest, seen };
        SourceState {
            ssrc: Ssrc::new(self.ssrc),
            seq: self.seq,
            rtp: self.rtp.map(window),
            rtcp_index: self.rtcp_index,
            rtcp: self.rtcp.map(window),
        }
    }
}

impl SavedLeg {
    fn of(port: u16, leg: &KeptLeg) -> Self {
        SavedLeg {
            port,
            client: leg.side.role == DtlsRole::Client,
            remote: leg
                .side
                .remote
                .iter()
                .flatten()
                .map(fingerprint_text)
                .collect(),
            inbound: key_text(&leg.inbound),
            outbound: key_text(&leg.outbound),
            received: leg.received.iter().map(SavedSource::of).collect(),
            sent: leg.sent.iter().map(SavedSource::of).collect(),
        }
    }

    fn leg(&self) -> Option<KeptLeg> {
        let mut remote = [None; MAX_FINGERPRINTS];
        for (slot, f) in remote.iter_mut().zip(&self.remote) {
            *slot = Some(Fingerprint::parse(f.as_bytes())?);
        }
        Some(KeptLeg {
            side: DtlsSide {
                role: if self.client {
                    DtlsRole::Client
                } else {
                    DtlsRole::Server
                },
                remote,
            },
            inbound: key_of(&self.inbound)?,
            outbound: key_of(&self.outbound)?,
            received: self.received.iter().map(SavedSource::state).collect(),
            sent: self.sent.iter().map(SavedSource::state).collect(),
        })
    }
}

/// The file beside `state_file`: `state.json.dtls` for `state.json`.
#[must_use]
pub fn path(state_file: &Path) -> PathBuf {
    let mut p = state_file.as_os_str().to_owned();
    p.push(".dtls");
    PathBuf::from(p)
}

/// Write `kept` at `now_ms` (Unix milliseconds).
///
/// # Errors
///
/// I/O errors.
pub fn write(path: &Path, kept: &Kept, now_ms: u64) -> std::io::Result<()> {
    let (certificate, private_key) = kept.identity.der();
    let saved = Saved {
        version: VERSION,
        at_ms: now_ms,
        boot: boot_id()?,
        certificate: hex(certificate),
        private_key: hex(private_key),
        legs: kept
            .legs
            .iter()
            .map(|(&port, leg)| SavedLeg::of(port, leg))
            .collect(),
    };
    let text = serde_json::to_vec(&saved).map_err(std::io::Error::other)?;
    remove(path)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&text)
}

/// This boot of the system, the same for every process and container.
fn boot_id() -> std::io::Result<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
}

/// Take what the last relay left, if anything can be used of it. The file
/// is gone before this returns: if it cannot be removed it is not used, as
/// the next start would use it again.
#[must_use]
pub fn take(path: &Path, now_ms: u64) -> Option<Kept> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!("dtls: reading {}: {e}", path.display());
            }
            return None;
        }
    };
    if let Err(e) = remove(path) {
        log::warn!(
            "dtls: {} cannot be removed, so its keys are not used: {e}",
            path.display()
        );
        return None;
    }
    let kept = decode(&bytes, now_ms);
    if let Err(why) = &kept {
        log::warn!(
            "dtls: {} not used ({why}): its calls need a new handshake",
            path.display()
        );
    }
    kept.ok()
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn decode(bytes: &[u8], now_ms: u64) -> Result<Kept, &'static str> {
    // (Not serde's own message: it can quote the input, which is keys.)
    let saved: Saved = serde_json::from_slice(bytes).map_err(|_| "not readable")?;
    if saved.version != VERSION {
        return Err("another version's");
    }
    if boot_id().ok().as_ref() != Some(&saved.boot) {
        return Err("from before the system started");
    }
    if saved.at_ms.abs_diff(now_ms) > MAX_AGE_MS {
        return Err("too old");
    }
    let der = |t: &str| unhex(t).ok_or("not readable");
    let identity = Identity::from_der(der(&saved.certificate)?, der(&saved.private_key)?)
        .map_err(|_| "its certificate is not usable")?;
    let legs = saved
        .legs
        .iter()
        .map(|l| Some((l.port, l.leg()?)))
        .collect::<Option<_>>()
        .ok_or("not readable")?;
    Ok(Kept { identity, legs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtpflux_core::sdp::{MasterKey, Suite};
    use std::os::unix::fs::PermissionsExt as _;

    const NOW: u64 = 1_800_000_000_000;

    fn kept() -> Kept {
        let peer = Identity::generate().unwrap();
        let key = |fill| {
            let s = Suite::AeadAes128Gcm;
            MasterKey::new(s, &vec![fill; s.master_len()]).unwrap()
        };
        let source = |ssrc| SourceState {
            ssrc: Ssrc::new(ssrc),
            seq: Some((3, 65_530)),
            rtp: Some(Window {
                highest: u64::MAX >> 16,
                seen: u64::MAX,
            }),
            rtcp_index: 0x7fff_ffff,
            rtcp: None,
        };
        let leg = KeptLeg {
            side: DtlsSide {
                role: DtlsRole::Server,
                remote: [Fingerprint::parse(peer.fingerprint().as_bytes()), None],
            },
            inbound: key(1),
            outbound: key(2),
            received: vec![source(1), source(2)],
            sent: vec![],
        };
        Kept {
            identity: Identity::generate().unwrap(),
            legs: [(30_000, leg)].into(),
        }
    }

    fn file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rtpflux-dtls-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        path(&dir.join("state.json"))
    }

    #[test]
    fn read_once_and_private() {
        let (kept, path) = (kept(), file("once"));
        write(&path, &kept, NOW).unwrap();
        assert!(path.ends_with("state.json.dtls"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let back = take(&path, NOW + 5_000).expect("what was written");
        assert_eq!(back.legs, kept.legs);
        assert_eq!(back.identity.fingerprint(), kept.identity.fingerprint());
        assert!(!path.exists());
        assert!(take(&path, NOW + 5_000).is_none(), "used once");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_unusable_file_is_removed_too() {
        let path = file("bad");
        write(&path, &kept(), NOW).unwrap();
        assert!(take(&path, NOW + MAX_AGE_MS + 1).is_none(), "too old");
        assert!(!path.exists());
        write(&path, &kept(), NOW).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let boot = boot_id().unwrap();
        let other = text.replace(boot.trim(), "another");
        assert_ne!(text, other);
        std::fs::write(&path, other).unwrap();
        assert!(take(&path, NOW).is_none(), "another boot's");
        for bad in ["", "{}", "null", r#"{"version":2}"#] {
            std::fs::write(&path, bad).unwrap();
            assert!(take(&path, NOW).is_none(), "{bad}");
            assert!(!path.exists());
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
