//! The sections of the relay's own offers (native `endpoint.create` and
//! `endpoint.prepare`): `medias`, an ordered list of typed sections.
//!
//! - `{"type": "audio", "codecs": [...]}`: audio of the relay's codecs.
//! - `{"type": "video" | "audio", "formats": [{"pt", "rtpmap", "fmtp",
//!   "rtcp_fb": [...]}]}`: written exactly as given. The relay converts no
//!   video, so the caller picks the formats: the other leg's, by payload
//!   type.
//!
//! At most [`MAX_SECTIONS`] sections and [`MAX_FORMATS`] formats each; a
//! payload type static or 96 to 127; an `rtpmap` of
//! `<name>/<clock>[/<channels>]`. Anything else is `invalid`, and nothing
//! is made.
//!
//! An `endpoint.prepare` of the relay's with neither `medias` nor
//! `codecs` offers again the sections the endpoint has: those of the SDP
//! the relay last returned for it, in order, with their formats (and its
//! ports, the dialog's).

use super::create::{MAX_FORMATS, MAX_SECTIONS, pt_ok, rtpmap_ok};
use super::native::NativeError;
use super::reply::B;
use serde_json::Value as Json;

fn bytes(s: &str) -> B {
    B::Bytes(s.as_bytes().to_vec())
}

/// Whether `v` is one printable line (an `fmtp` or `rtcp-fb` value).
fn line_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 512 && v.bytes().all(|c| (0x20..0x7f).contains(&c))
}

/// One format of a request, checked, as the ng dictionary.
fn format(value: &Json, at: &str) -> Result<B, NativeError> {
    let bad = |what: &str| NativeError::invalid(format!("{at}: {what}"));
    let obj = value
        .as_object()
        .ok_or_else(|| bad("a format is an object"))?;
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "pt" | "rtpmap" | "fmtp" | "rtcp_fb"))
    {
        return Err(bad(&format!("unknown field {k}")));
    }
    let pt = obj
        .get("pt")
        .and_then(Json::as_i64)
        .filter(|&p| pt_ok(p))
        .ok_or_else(|| bad("pt: static, or 96 to 127"))?;
    let mut dict = vec![(b"pt".to_vec(), B::Int(pt))];
    match obj.get("rtpmap") {
        Some(Json::String(m)) if rtpmap_ok(m.as_bytes()) => {
            dict.push((b"rtpmap".to_vec(), bytes(m)));
        }
        None if pt < 96 => {}
        _ => return Err(bad(&format!("pt {pt}: rtpmap <name>/<clock>[/<channels>]"))),
    }
    match obj.get("fmtp") {
        Some(Json::String(v)) if line_ok(v) => dict.push((b"fmtp".to_vec(), bytes(v))),
        None => {}
        _ => return Err(bad(&format!("pt {pt}: fmtp, one printable line"))),
    }
    match obj.get("rtcp_fb") {
        Some(Json::Array(l)) => {
            let mut fb = Vec::new();
            for v in l {
                match v.as_str() {
                    Some(v) if line_ok(v) => fb.push(bytes(v)),
                    _ => return Err(bad(&format!("pt {pt}: rtcp_fb, printable lines"))),
                }
            }
            dict.push((b"rtcp-fb".to_vec(), B::List(fb)));
        }
        None => {}
        _ => return Err(bad(&format!("pt {pt}: rtcp_fb, a list"))),
    }
    Ok(B::Dict(dict))
}

/// A direction a request gives: `sendrecv`, `sendonly`, `recvonly` or
/// `inactive`.
pub(super) fn direction(v: &Json) -> Result<&str, NativeError> {
    match v.as_str() {
        Some(d @ ("sendrecv" | "sendonly" | "recvonly" | "inactive")) => Ok(d),
        _ => Err(NativeError::invalid(
            "direction: sendrecv, sendonly, recvonly or inactive",
        )),
    }
}

/// `medias` (an ng list) with every section given direction `dir`, unless
/// a section has its own.
pub(super) fn with_direction(medias: B, dir: &str) -> B {
    let B::List(l) = medias else {
        return medias;
    };
    B::List(
        l.into_iter()
            .map(|m| match m {
                B::Dict(mut d) => {
                    if !d.iter().any(|(k, _)| k == b"direction") {
                        d.push((b"direction".to_vec(), bytes(dir)));
                    }
                    B::Dict(d)
                }
                other => other,
            })
            .collect(),
    )
}

/// The request's `medias`, checked, as the ng `medias` list (`None` when
/// absent).
///
/// # Errors
///
/// `invalid`: the section or format limits, a payload type, an `rtpmap`,
/// an unknown type or field.
pub(super) fn of_request(body: &serde_json::Map<String, Json>) -> Result<Option<B>, NativeError> {
    let Some(medias) = body.get("medias") else {
        return Ok(None);
    };
    let list = medias
        .as_array()
        .ok_or_else(|| NativeError::invalid("medias: a list of sections"))?;
    if list.is_empty() || list.len() > MAX_SECTIONS {
        return Err(NativeError::invalid(format!(
            "medias: 1 to {MAX_SECTIONS} sections"
        )));
    }
    if body.contains_key("codecs") {
        return Err(NativeError::invalid("medias or codecs, not both"));
    }
    let mut out = Vec::new();
    for (i, m) in list.iter().enumerate() {
        let at = format!("medias[{i}]");
        let o = m
            .as_object()
            .ok_or_else(|| NativeError::invalid(format!("{at}: an object")))?;
        if let Some(k) = o
            .keys()
            .find(|k| !matches!(k.as_str(), "type" | "codecs" | "formats" | "direction"))
        {
            return Err(NativeError::invalid(format!("{at}: unknown field {k}")));
        }
        let kind = o.get("type").and_then(Json::as_str).unwrap_or("audio");
        if !matches!(kind, "audio" | "video") {
            return Err(NativeError::invalid(format!("{at}: type audio or video")));
        }
        let mut d = vec![(b"type".to_vec(), bytes(kind))];
        if let Some(dir) = o.get("direction") {
            d.push((b"direction".to_vec(), bytes(direction(dir)?)));
        }
        match (o.get("formats"), o.get("codecs")) {
            (Some(_), Some(_)) => {
                return Err(NativeError::invalid(format!("{at}: formats or codecs")));
            }
            (Some(Json::Array(f)), None) => {
                if f.is_empty() || f.len() > MAX_FORMATS {
                    return Err(NativeError::invalid(format!(
                        "{at}: 1 to {MAX_FORMATS} formats"
                    )));
                }
                let mut pts = Vec::new();
                let mut formats = Vec::new();
                for x in f {
                    let b = format(x, &at)?;
                    if let B::Dict(d) = &b
                        && let Some((_, B::Int(pt))) = d.first()
                    {
                        if pts.contains(pt) {
                            return Err(NativeError::invalid(format!("{at}: pt {pt} twice")));
                        }
                        pts.push(*pt);
                    }
                    formats.push(b);
                }
                d.push((b"formats".to_vec(), B::List(formats)));
            }
            (Some(_), None) => return Err(NativeError::invalid(format!("{at}: formats, a list"))),
            (None, codecs) if kind == "audio" => {
                if let Some(Json::Array(c)) = codecs {
                    let names: Vec<B> = c.iter().filter_map(Json::as_str).map(bytes).collect();
                    d.push((b"codecs".to_vec(), B::List(names)));
                }
            }
            (None, _) => {
                return Err(NativeError::invalid(format!(
                    "{at}: a video section needs its formats"
                )));
            }
        }
        out.push(B::Dict(d));
    }
    Ok(Some(B::List(out)))
}

/// The sections of `sdp` (the relay's last for an endpoint) as an ng
/// `medias` list: each with its type and formats as they are (a rejected
/// one with port 0 again). `None` when it has a section the relay cannot
/// offer (neither audio nor video) or no section at all.
pub(super) fn of_sdp(sdp: &str) -> Option<B> {
    let mut sections: Vec<Vec<&str>> = Vec::new();
    for line in sdp.split('\n').map(|l| l.trim_end_matches('\r')) {
        if line.starts_with("m=") {
            sections.push(vec![line]);
        } else if let Some(s) = sections.last_mut() {
            s.push(line);
        }
    }
    if sections.is_empty() || sections.len() > MAX_SECTIONS {
        return None;
    }
    let mut out = Vec::new();
    for s in sections {
        let m = s.first()?;
        let mut f = m.strip_prefix("m=")?.split(' ');
        let kind = f.next()?;
        if !matches!(kind, "audio" | "video") {
            return None;
        }
        let rejected = f.next()? == "0";
        let _proto = f.next()?;
        let pts: Vec<u8> = f.filter_map(|p| p.parse().ok()).collect();
        if pts.is_empty() || pts.len() > MAX_FORMATS {
            return None;
        }
        let attr = |name: &str, pt: u8| -> Vec<&str> {
            let prefix = format!("a={name}:{pt} ");
            s.iter()
                .filter_map(|l| l.strip_prefix(prefix.as_str()))
                .collect()
        };
        let formats: Vec<B> = pts
            .iter()
            .map(|&pt| {
                let mut d = vec![(b"pt".to_vec(), B::Int(i64::from(pt)))];
                if let Some(m) = attr("rtpmap", pt).first() {
                    d.push((b"rtpmap".to_vec(), bytes(m)));
                }
                if let Some(v) = attr("fmtp", pt).first() {
                    d.push((b"fmtp".to_vec(), bytes(v)));
                }
                let fb: Vec<B> = attr("rtcp-fb", pt).into_iter().map(bytes).collect();
                if !fb.is_empty() {
                    d.push((b"rtcp-fb".to_vec(), B::List(fb)));
                }
                B::Dict(d)
            })
            .collect();
        let mut d = vec![
            (b"type".to_vec(), bytes(kind)),
            (b"formats".to_vec(), B::List(formats)),
        ];
        if rejected {
            d.push((b"rejected".to_vec(), B::Int(1)));
        }
        out.push(B::Dict(d));
    }
    Some(B::List(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body(v: &Json) -> serde_json::Map<String, Json> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn requests_are_checked() {
        let ok = json!({"medias": [
            {"type": "audio", "codecs": ["PCMU", "telephone-event"]},
            {"type": "video", "formats": [
                {"pt": 96, "rtpmap": "H264/90000", "fmtp": "profile-level-id=42e01f;packetization-mode=1",
                 "rtcp_fb": ["nack", "nack pli", "ccm fir"]},
                {"pt": 97, "rtpmap": "VP8/90000"}]}]});
        let Some(B::List(l)) = of_request(&body(&ok)).unwrap() else {
            panic!()
        };
        assert_eq!(l.len(), 2);
        assert!(of_request(&body(&json!({}))).unwrap().is_none());
        let many: Vec<Json> = (96..=112)
            .map(|pt| json!({"pt": pt, "rtpmap": "VP8/90000"}))
            .collect();
        for bad in [
            json!({"medias": [{"type": "video", "formats": many}]}),
            json!({"medias": [{"type": "video", "formats": [{"pt": 96, "rtpmap": "VP8"}]}]}),
            json!({"medias": [{"type": "video", "formats": [{"pt": 96, "rtpmap": "VP8/x"}]}]}),
            json!({"medias": [{"type": "video", "formats": [{"pt": 50, "rtpmap": "VP8/90000"}]}]}),
            json!({"medias": [{"type": "video", "formats": [{"pt": 96}]}]}),
            json!({"medias": [{"type": "video"}]}),
            json!({"medias": [{"type": "text", "codecs": ["PCMU"]}]}),
            json!({"medias": [{}, {}, {}, {}, {}]}),
            json!({"medias": []}),
            json!({"medias": [{"type": "video", "formats": [{"pt": 96, "rtpmap": "VP8/90000", "x": 1}]}]}),
            json!({"medias": [{"type": "video", "formats": [{"pt": 96, "rtpmap": "VP8/90000"}, {"pt": 96, "rtpmap": "VP8/90000"}]}]}),
            json!({"medias": [{"codecs": ["PCMU"]}], "codecs": ["PCMA"]}),
        ] {
            assert!(of_request(&body(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_sdp_gives_its_sections_back() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 0 101\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\n\
m=video 4002 RTP/AVP 96 97\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1\r\n\
a=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\na=rtpmap:97 VP8/90000\r\n\
m=video 0 RTP/AVP 98\r\na=rtpmap:98 VP9/90000\r\n";
        let Some(B::List(l)) = of_sdp(sdp) else {
            panic!()
        };
        assert_eq!(l.len(), 3);
        let B::Dict(video) = &l[1] else { panic!() };
        let Some((_, B::List(f))) = video.iter().find(|(k, _)| k == b"formats") else {
            panic!()
        };
        assert_eq!(f.len(), 2);
        let B::Dict(h264) = &f[0] else { panic!() };
        assert!(
            h264.iter()
                .any(|(k, v)| k == b"rtcp-fb" && matches!(v, B::List(x) if x.len() == 2))
        );
        let B::Dict(rejected) = &l[2] else { panic!() };
        assert!(rejected.iter().any(|(k, _)| k == b"rejected"));
        assert!(of_sdp("v=0\r\nm=application 9 DTLS/SCTP 5000\r\n").is_none());
        assert!(of_sdp("v=0\r\n").is_none());
    }
}
