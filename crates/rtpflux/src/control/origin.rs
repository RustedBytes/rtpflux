//! The relay's own SDP origin for each native endpoint (RFC 3264 §8): one
//! session id for the endpoint's life, and a version that grows by one
//! with every SDP the relay returns for it (offers and answers alike).
//! An answer never carries the offerer's `o=` line, and a re-offer never
//! starts a new session.

use std::fmt::Write as _;

/// A new endpoint's session id: random, below 2^62 (so it stays a positive
/// 64-bit number, as RFC 4566 asks of an NTP-format value).
#[must_use]
pub(super) fn new_session() -> u64 {
    let mut b = [0u8; 8];
    rand::fill(&mut b);
    (u64::from_be_bytes(b) >> 2).max(1)
}

/// `sdp` with its origin line, `o=- <session> <version> IN <family>`
/// then the address: the relay's own (its first `c=` line's).
#[must_use]
pub(super) fn with_origin(sdp: &str, session: u64, version: u64) -> String {
    let nl = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = sdp.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let (family, address) = lines
        .iter()
        .find_map(|l| {
            let mut f = l.strip_prefix("c=IN ")?.split_whitespace();
            let family = f.next()?;
            let address = f.next()?.split('/').next()?;
            Some((family, address))
        })
        .unwrap_or(("IP4", "0.0.0.0"));
    let mut out = String::with_capacity(sdp.len() + 32);
    let mut done = false;
    for (i, l) in lines.iter().enumerate() {
        if i + 1 == lines.len() && l.is_empty() {
            break;
        }
        if !done && l.starts_with("o=") {
            let _ = write!(out, "o=- {session} {version} IN {family} {address}{nl}");
            done = true;
        } else {
            out.push_str(l);
            out.push_str(nl);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_is_the_relays() {
        let peer = "v=0\r\no=peer 53 99 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
        let out = with_origin(peer, 7, 3);
        assert!(out.contains("\r\no=- 7 3 IN IP4 192.0.2.10\r\n"), "{out}");
        assert!(!out.contains("peer 53"));
        assert!(out.ends_with("m=audio 4000 RTP/AVP 0\r\n"));
        assert_eq!(out.matches("o=").count(), 1);
        let v6 = "v=0\no=x 1 1 IN IP6 ::1\ns=-\nc=IN IP6 2001:db8::1\nt=0 0\n";
        assert!(with_origin(v6, 1, 2).contains("\no=- 1 2 IN IP6 2001:db8::1\n"));
        // No c= line: an unspecified address; no o= line: left without.
        assert!(with_origin("v=0\r\no=a 1 1 IN IP4 1.2.3.4\r\n", 1, 1).contains("IN IP4 0.0.0.0"));
        assert_eq!(with_origin("v=0\r\n", 1, 1), "v=0\r\n");
        assert!(new_session() > 0 && new_session() < 1 << 62);
    }
}
