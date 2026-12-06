//! The SDP side of video slots and tracks (native endpoints).
//!
//! - [`section`]: what a video section (by its `mid`) carries: its VP8
//!   payload type and the RTX one for it.
//! - [`slot_ssrcs`]: the SSRCs the relay sends a slot under, derived from
//!   the endpoint and the `mid`: stable, so the SDP that declared them
//!   stays right across source switches and restarts.
//! - [`answer`]: the relay's answer to a browser, its video sections kept
//!   to VP8 and its RTX (the relay forwards without transcoding), and the
//!   slot SSRCs declared where the relay sends.

use rtpflux_core::rtp::{Pt, Ssrc};
use std::fmt::Write as _;

/// A video section's formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// Its index among the m-lines.
    pub index: usize,
    pub vp8: Pt,
    pub rtx: Option<Pt>,
}

/// FNV-1a, 64 bits: a hash that never changes between versions.
fn fnv(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for &b in *p {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The SSRC (and RTX SSRC) slot `mid` of endpoint `endpoint` is sent under.
#[must_use]
pub fn slot_ssrcs(endpoint: &str, mid: &str) -> (Ssrc, Ssrc) {
    rtpflux_core::video::slot_ssrcs(fnv(&[endpoint.as_bytes(), mid.as_bytes()]))
}

/// The SSRC the relay plays audio to endpoint `endpoint` under (a
/// conference mix, a playback, tones), declared in its answer's audio
/// section.
#[must_use]
pub fn audio_ssrc(endpoint: &str) -> Ssrc {
    let h = fnv(&[endpoint.as_bytes(), b"audio"]);
    // Never 0 (some stacks take it for "none").
    Ssrc::new(u32::try_from(h & 0xffff_ffff).unwrap_or(1).max(1))
}

/// The m-sections of `sdp`: each one's lines (the m-line first).
fn sections(sdp: &str) -> Vec<Vec<&str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    for line in sdp.split('\n').map(|l| l.trim_end_matches('\r')) {
        if line.starts_with("m=") {
            out.push(vec![line]);
        } else if let Some(s) = out.last_mut() {
            s.push(line);
        }
    }
    out
}

/// VP8's payload type in a section, and the RTX one for it.
fn formats(lines: &[&str]) -> Option<(Pt, Option<Pt>)> {
    let mut vp8 = None;
    let mut rtx: Vec<u8> = Vec::new();
    for l in lines {
        if let Some(rest) = l.strip_prefix("a=rtpmap:") {
            let (pt, name) = rest.split_once(' ')?;
            let pt: u8 = pt.parse().ok()?;
            let name = name.to_ascii_lowercase();
            if name.starts_with("vp8/90000") && vp8.is_none() {
                vp8 = Some(pt);
            } else if name.starts_with("rtx/90000") {
                rtx.push(pt);
            }
        }
    }
    let vp8 = vp8?;
    // The RTX whose `apt` is VP8's.
    let apt = format!("apt={vp8}");
    let rtx = lines.iter().find_map(|l| {
        let rest = l.strip_prefix("a=fmtp:")?;
        let (pt, params) = rest.split_once(' ')?;
        let pt: u8 = pt.parse().ok()?;
        (rtx.contains(&pt) && params.split(';').any(|p| p.trim() == apt)).then_some(pt)
    });
    Some((Pt::new(vp8)?, rtx.and_then(Pt::new)))
}

/// The `mid` of a section.
fn mid_of<'a>(lines: &[&'a str]) -> Option<&'a str> {
    lines.iter().find_map(|l| l.strip_prefix("a=mid:"))
}

/// The video section of `sdp` whose `mid` is `mid`, with VP8; `None`
/// when there is none (or it has no VP8).
#[must_use]
pub fn section(sdp: &str, mid: &str) -> Option<Section> {
    sections(sdp)
        .iter()
        .enumerate()
        .filter(|(_, s)| s.first().is_some_and(|m| m.starts_with("m=video ")))
        .find(|(_, s)| mid_of(s) == Some(mid))
        .and_then(|(index, s)| {
            let (vp8, rtx) = formats(s)?;
            Some(Section { index, vp8, rtx })
        })
}

/// Whether a section's direction has the relay send.
fn sends(lines: &[&str]) -> bool {
    !lines
        .iter()
        .any(|l| *l == "a=recvonly" || *l == "a=inactive")
}

/// The relay's answer `sdp` to endpoint `endpoint`, its video sections
/// kept to VP8 and its RTX, and the slot SSRCs declared in those the
/// relay sends on; its audio section declares [`audio_ssrc`] (not the
/// endpoint's own SSRC, copied from its offer: a browser in a BUNDLE drops
/// a stream it was not told of, so it would hear no mix). Rejected
/// sections (port 0) and anything else stay as they are.
#[must_use]
pub fn answer(sdp: &str, endpoint: &str) -> String {
    let crlf = sdp.contains("\r\n");
    let nl = if crlf { "\r\n" } else { "\n" };
    let mut out = String::with_capacity(sdp.len() + 256);
    // The session part: everything before the first m-line.
    for line in sdp.split('\n').map(|l| l.trim_end_matches('\r')) {
        if line.starts_with("m=") {
            break;
        }
        if !line.is_empty() {
            out.push_str(line);
            out.push_str(nl);
        }
    }
    for s in sections(sdp) {
        let m = s.first().copied().unwrap_or_default();
        let open = m.split(' ').nth(1) != Some("0");
        if m.starts_with("m=audio ") && open {
            audio_section(&mut out, &s, endpoint, nl);
            continue;
        }
        let video = m.starts_with("m=video ") && open;
        let (Some((vp8, rtx)), true) = (formats(&s), video) else {
            for l in s.iter().filter(|l| !l.is_empty()) {
                out.push_str(l);
                out.push_str(nl);
            }
            continue;
        };
        let keep: Vec<String> = std::iter::once(vp8)
            .chain(rtx)
            .map(|p| p.get().to_string())
            .collect();
        // The m-line with only those formats.
        let fields: Vec<&str> = m.split(' ').collect();
        let head = fields.get(..3).unwrap_or(&[]).join(" ");
        let _ = write!(out, "{head} {}", keep.join(" "));
        out.push_str(nl);
        let other_format = |l: &str| {
            ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"].iter().any(|p| {
                l.strip_prefix(p).is_some_and(|rest| {
                    let pt = rest.split([' ', ':']).next().unwrap_or("");
                    pt != "*" && !keep.iter().any(|k| k == pt)
                })
            })
        };
        // Its own SSRC lines are the relay's to write.
        let relay_ssrc = |l: &str| {
            l.starts_with("a=ssrc:") || l.starts_with("a=ssrc-group:") || l.starts_with("a=msid:")
        };
        for l in s.iter().skip(1) {
            if l.is_empty() || other_format(l) || relay_ssrc(l) {
                continue;
            }
            out.push_str(l);
            out.push_str(nl);
        }
        if sends(&s)
            && let Some(mid) = mid_of(&s)
        {
            let (ssrc, rtx_ssrc) = slot_ssrcs(endpoint, mid);
            let stream = format!("rtpflux-{endpoint}");
            let track = format!("{endpoint}-{mid}");
            let _ = write!(out, "a=msid:{stream} {track}{nl}");
            if rtx.is_some() {
                let _ = write!(
                    out,
                    "a=ssrc-group:FID {} {}{nl}",
                    ssrc.get(),
                    rtx_ssrc.get()
                );
            }
            for s in std::iter::once(ssrc).chain(rtx.map(|_| rtx_ssrc)) {
                let _ = write!(out, "a=ssrc:{} cname:rtpflux{nl}", s.get());
                let _ = write!(out, "a=ssrc:{} msid:{stream} {track}{nl}", s.get());
            }
        }
    }
    out
}

/// An open audio section of the answer, its SSRC lines the relay's own.
fn audio_section(out: &mut String, s: &[&str], endpoint: &str, nl: &str) {
    for l in s.iter().filter(|l| !l.is_empty()) {
        if l.starts_with("a=ssrc:") || l.starts_with("a=ssrc-group:") || l.starts_with("a=msid:") {
            continue;
        }
        out.push_str(l);
        out.push_str(nl);
    }
    if sends(s) {
        let ssrc = audio_ssrc(endpoint).get();
        let (stream, track) = (format!("rtpflux-{endpoint}"), format!("{endpoint}-audio"));
        let _ = write!(out, "a=msid:{stream} {track}{nl}");
        let _ = write!(out, "a=ssrc:{ssrc} cname:rtpflux{nl}");
        let _ = write!(out, "a=ssrc:{ssrc} msid:{stream} {track}{nl}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER_ANSWER: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n\
a=group:BUNDLE 0 1 2\r\n\
m=audio 4000 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\na=rtpmap:111 opus/48000/2\r\na=sendrecv\r\n\
m=video 4000 UDP/TLS/RTP/SAVPF 96 97 102 103\r\na=mid:1\r\na=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\na=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n\
a=rtpmap:102 H264/90000\r\na=fmtp:102 profile-level-id=42e01f\r\na=rtcp-fb:102 nack\r\n\
a=rtpmap:103 rtx/90000\r\na=fmtp:103 apt=102\r\na=recvonly\r\n\
m=video 4000 UDP/TLS/RTP/SAVPF 96 97\r\na=mid:2\r\na=rtpmap:96 VP8/90000\r\n\
a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\na=sendonly\r\n";

    #[test]
    fn sections_and_formats() {
        let s = section(OFFER_ANSWER, "1").unwrap();
        assert_eq!(
            (s.index, s.vp8.get(), s.rtx.map(Pt::get)),
            (1, 96, Some(97))
        );
        assert!(section(OFFER_ANSWER, "0").is_none(), "audio");
        assert!(section(OFFER_ANSWER, "9").is_none());
    }

    #[test]
    fn the_answer_keeps_vp8_and_declares_slots() {
        let a = answer(OFFER_ANSWER, "ep-1");
        // Section 1 (the relay receives): VP8 and its RTX only, no SSRCs.
        let one = a.split("m=video").nth(1).unwrap();
        assert!(
            one.starts_with(" 4000 UDP/TLS/RTP/SAVPF 96 97\r\n"),
            "{one}"
        );
        assert!(!one.contains("H264") && !one.contains("a=fmtp:103"));
        assert!(one.contains("a=rtcp-fb:96 nack pli"));
        assert!(!one.contains("a=ssrc"));
        // Section 2 (the relay sends): its slot SSRCs declared.
        let two = a.split("m=video").nth(2).unwrap();
        let (ssrc, rtx) = slot_ssrcs("ep-1", "2");
        assert!(two.contains(&format!("a=ssrc-group:FID {} {}", ssrc.get(), rtx.get())));
        assert!(two.contains(&format!("a=ssrc:{} cname:rtpflux", ssrc.get())));
        assert!(two.contains("a=msid:rtpflux-ep-1 ep-1-2"));
        // The rest untouched; stable.
        assert!(a.contains("a=group:BUNDLE 0 1 2\r\n"));
        assert!(a.contains("m=audio 4000 UDP/TLS/RTP/SAVPF 111\r\n"));
        assert_eq!(answer(&a, "ep-1"), a, "applying it again changes nothing");
        assert_eq!(slot_ssrcs("ep-1", "2"), slot_ssrcs("ep-1", "2"));
        assert_ne!(slot_ssrcs("ep-1", "2"), slot_ssrcs("ep-1", "3"));
        assert_ne!(slot_ssrcs("ep-1", "2"), slot_ssrcs("ep-2", "2"));
    }

    #[test]
    fn the_audio_section_declares_the_relays_ssrc() {
        // The relay's SDP with the browser's own audio SSRC copied from its offer.
        let sdp = "v=0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n\
m=audio 4000 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\na=sendrecv\r\na=rtpmap:111 opus/48000/2\r\n\
a=msid:browser track\r\na=ssrc:1838267744 cname:browser\r\na=ssrc:1838267744 msid:browser track\r\n\
m=video 4000 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=recvonly\r\na=rtpmap:96 VP8/90000\r\n";
        let a = answer(sdp, "ep-1");
        let audio = a.split("m=video").next().unwrap();
        let ssrc = audio_ssrc("ep-1").get();
        assert!(
            !audio.contains("1838267744") && !audio.contains("msid:browser"),
            "{audio}"
        );
        assert!(
            audio.contains(&format!("a=ssrc:{ssrc} cname:rtpflux\r\n")),
            "{audio}"
        );
        assert!(audio.contains("a=msid:rtpflux-ep-1 ep-1-audio\r\n"));
        assert!(audio.contains("a=rtpmap:111 opus/48000/2\r\n"));
        assert_eq!(answer(&a, "ep-1"), a, "applying it again changes nothing");
        assert_ne!(audio_ssrc("ep-1"), audio_ssrc("ep-2"));
        assert_ne!(audio_ssrc("ep-1").get(), 0);
    }

    #[test]
    fn hostile_sdp_does_not_panic() {
        for s in [
            "",
            "m=",
            "m=video",
            "m=video 0 x 96\r\na=rtpmap:96 VP8/90000",
            "a=rtpmap:x\r\nm=video 1 2 3\r\na=rtpmap:\r\na=fmtp: \r\n",
        ] {
            let _ = answer(s, "e");
            let _ = section(s, "");
        }
    }
}
