//! The relay's own offers and SDP origin, for a B2BUA (Ferroswitch's
//! R1, R2, R4):
//! - `medias`: typed sections, video among them, written as given; a
//!   re-offer without them offers the endpoint's sections again (a hold
//!   keeps its video); limits refused as `invalid`;
//! - every SDP returned for an endpoint carries the relay's own origin:
//!   one session id, the version growing by one, kept across a restart; a
//!   keyed retry gets the same version;
//! - `endpoint.query` with `include_local_sdp` gives the SDP the relay
//!   last returned.

#[path = "support/logging.rs"]
mod logging;

use rtpflux::config::Config;
use rtpflux::daemon::Daemon;
use rtpflux_client::Client;
use serde_json::{Value, json};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn temp_dir(name: &str) -> PathBuf {
    logging::init();
    let d = std::env::temp_dir().join(format!("rtpflux-offers-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn relay(dir: &Path, min: u16) -> (Daemon, PathBuf) {
    let sock = dir.join("api.sock");
    let config = Config::from_toml(&format!(
        r#"
        [control]
        listen = ["127.0.0.1:0"]
        native_socket = "{}"
        [[interface]]
        name = "lo"
        address = "127.0.0.1"
        [ports]
        min = {min}
        max = {}
        [sessions]
        max = 16
        state_file = "{}"
        [runtime]
        workers = 2
        "#,
        sock.display(),
        min + 63,
        dir.join("state.json").display(),
    ))
    .unwrap();
    (Daemon::start(&config).unwrap(), sock)
}

/// The sections' (media, port, direction) of `sdp`.
fn sections(sdp: &str) -> Vec<(String, u16, String)> {
    sdp.split("\r\nm=")
        .skip(1)
        .map(|s| {
            let mut f = s.split(' ');
            let media = f.next().unwrap().to_owned();
            let port = f.next().unwrap().parse().unwrap();
            let dir = ["sendrecv", "sendonly", "recvonly", "inactive"]
                .into_iter()
                .find(|d| s.lines().any(|l| l == format!("a={d}")))
                .unwrap_or("")
                .to_owned();
            (media, port, dir)
        })
        .collect()
}

/// `o=`'s session id and version.
fn origin(sdp: &str) -> (u64, u64) {
    let o = sdp.lines().find_map(|l| l.strip_prefix("o=")).unwrap();
    let f: Vec<&str> = o.split(' ').collect();
    (f[1].parse().unwrap(), f[2].parse().unwrap())
}

const VIDEO_FORMATS: &str = r#"[
    {"pt": 96, "rtpmap": "H264/90000", "fmtp": "profile-level-id=42e01f;packetization-mode=1",
     "rtcp_fb": ["nack", "nack pli", "ccm fir"]},
    {"pt": 97, "rtpmap": "VP8/90000"}]"#;

fn medias() -> Value {
    json!([
        {"type": "audio", "codecs": ["PCMU", "PCMA", "telephone-event"]},
        {"type": "video", "formats": serde_json::from_str::<Value>(VIDEO_FORMATS).unwrap()},
    ])
}

/// A peer's SDP with audio (PCMU) and video (H.264 96) on two sockets.
fn peer_sdp(audio: &UdpSocket, video: &UdpSocket, version: u32, dir: &str) -> String {
    format!(
        "v=0\r\no=peer 53 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={dir}\r\n\
         m=video {} RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         a=fmtp:96 profile-level-id=42e01f;packetization-mode=1\r\na={dir}\r\n",
        audio.local_addr().unwrap().port(),
        video.local_addr().unwrap().port(),
    )
}

fn socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    s
}

fn rtp(pt: u8, seq: u16) -> Vec<u8> {
    let mut p = vec![0x80, pt];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 9]);
    p.extend_from_slice(&[0x42; 40]);
    p
}

/// Whether `to` gets RTP of payload type `pt` sent by `from` to `at`.
fn flows(from: &UdpSocket, at: u16, to: &UdpSocket, pt: u8) -> bool {
    let at = SocketAddr::from(([127, 0, 0, 1], at));
    let mut buf = [0u8; 2048];
    while to.recv(&mut buf).is_ok() {}
    for k in 0..10 {
        from.send_to(&rtp(pt, k), at).unwrap();
        if let Ok(n) = to.recv(&mut buf)
            && n > 12
        {
            return buf[1] & 0x7f == pt;
        }
    }
    false
}

fn opts() -> Value {
    json!({"flags": ["trust-address"], "endpoint-learning": "off"})
}

#[test]
#[allow(clippy::too_many_lines)] // One leg's story: offer, bridge, hold, restart.
fn video_offers_origins_and_local_sdp() {
    let dir = temp_dir("all");
    let (daemon, sock) = relay(&dir, 63_900);
    let mut api = Client::connect(&sock).unwrap();

    // R1.4: limits refused, nothing made.
    let many: Vec<Value> = (96..=112)
        .map(|pt| json!({"pt": pt, "rtpmap": "VP8/90000"}))
        .collect();
    for bad in [
        json!([{"type": "video", "formats": many}]),
        json!([{"type": "video", "formats": [{"pt": 96, "rtpmap": "H264"}]}]),
    ] {
        let e = api
            .call("endpoint.create", json!({"medias": bad}))
            .unwrap_err();
        assert_eq!(e.code(), Some("invalid"), "{bad}");
    }
    assert_eq!(
        api.call("endpoint.list", Value::Null).unwrap()["endpoints"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // R1.1: an offer of audio and video, a port each, formats as given.
    let callee = api
        .call(
            "endpoint.create",
            json!({"medias": medias(), "options": opts()}),
        )
        .unwrap();
    let offer = callee["sdp"].as_str().unwrap().to_owned();
    let s = sections(&offer);
    assert_eq!(s.len(), 2, "{offer}");
    assert_eq!((s[0].0.as_str(), s[1].0.as_str()), ("audio", "video"));
    assert!(
        s[0].1 != 0 && s[1].1 != 0 && s[0].1 != s[1].1,
        "a port each: {s:?}"
    );
    assert!(offer.contains("a=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=42e01f;packetization-mode=1\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\na=rtcp-fb:96 ccm fir\r\n"), "{offer}");
    assert!(offer.contains("a=rtpmap:97 VP8/90000\r\n"));
    let callee_id = callee["endpoint_id"].as_str().unwrap().to_owned();
    // R2: the relay's own origin, version 1.
    let (session, v1) = origin(&offer);
    assert_eq!(v1, 1);
    // R4: the SDP last returned, on request only.
    let q = api
        .call("endpoint.query", json!({"endpoint_id": callee_id}))
        .unwrap();
    assert!(q.get("local_sdp").is_none(), "not without the flag");
    let q = api
        .call(
            "endpoint.query",
            json!({"endpoint_id": callee_id, "include_local_sdp": true}),
        )
        .unwrap();
    assert_eq!(
        (q["local_sdp"].as_str(), q["local_sdp_type"].as_str()),
        (Some(offer.as_str()), Some("offer"))
    );

    // The callee answers; a caller offered audio and video.
    let (ca, cv) = (socket(), socket());
    api.call(
        "endpoint.apply_answer",
        json!({"endpoint_id": callee_id, "sdp": peer_sdp(&ca, &cv, 1, "sendrecv"), "options": opts()}),
    )
    .unwrap();
    let (pa, pv) = (socket(), socket());
    let caller = api
        .call(
            "endpoint.create",
            json!({"remote_sdp": peer_sdp(&pa, &pv, 1, "sendrecv"), "options": opts()}),
        )
        .unwrap();
    let answer = caller["sdp"].as_str().unwrap().to_owned();
    // R2.2: the answer's origin is the relay's, not the offerer's.
    assert!(!answer.contains("peer 53"), "{answer}");
    let caller_id = caller["endpoint_id"].as_str().unwrap().to_owned();
    // R1.2: bridged, video flows both ways with its payload type.
    api.call(
        "bridge.attach",
        json!({"endpoint_id": callee_id, "peer_endpoint_id": caller_id}),
    )
    .unwrap();
    let to_caller = sections(&answer);
    let to_callee = sections(&offer);
    assert!(flows(&pv, to_caller[1].1, &cv, 96), "caller → callee video");
    assert!(flows(&cv, to_callee[1].1, &pv, 96), "callee → caller video");
    assert!(flows(&pa, to_caller[0].1, &ca, 0), "and the audio");

    // R1.3: a hold (the relay's re-offer, no medias): both sections, the
    // same ports, sendonly each; the commit applies the answer.
    let prep = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": callee_id, "direction": "sendonly",
                   "idempotency_key": "hold-1"}),
        )
        .unwrap();
    let hold = prep["sdp"].as_str().unwrap().to_owned();
    let h = sections(&hold);
    assert_eq!(h.len(), 2, "{hold}");
    assert_eq!((h[0].1, h[1].1), (s[0].1, s[1].1), "the same ports");
    assert!(h.iter().all(|x| x.2 == "sendonly"), "{h:?}");
    // R2.1 and R2.3: the same session, the next version; a keyed retry
    // gets the recorded SDP.
    assert_eq!(origin(&hold), (session, 2));
    let again = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": callee_id, "direction": "sendonly",
                   "idempotency_key": "hold-1"}),
        )
        .unwrap();
    assert_eq!(again["sdp"], prep["sdp"], "the retry's SDP is the first's");
    api.call(
        "endpoint.commit",
        json!({"endpoint_id": callee_id, "revision": prep["pending_revision"],
               "sdp": peer_sdp(&ca, &cv, 2, "recvonly"), "options": opts()}),
    )
    .unwrap();
    let q = api
        .call(
            "endpoint.query",
            json!({"endpoint_id": callee_id, "include_local_sdp": true}),
        )
        .unwrap();
    assert_eq!(q["local_sdp"], prep["sdp"], "the committed one");
    // Resumed: version 3.
    let resume = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": callee_id, "direction": "sendrecv"}),
        )
        .unwrap();
    let resumed = resume["sdp"].as_str().unwrap().to_owned();
    assert_eq!(origin(&resumed), (session, 3));
    assert_eq!(sections(&resumed).len(), 2);
    api.call(
        "endpoint.commit",
        json!({"endpoint_id": callee_id, "revision": resume["pending_revision"],
               "sdp": peer_sdp(&ca, &cv, 3, "sendrecv"), "options": opts()}),
    )
    .unwrap();

    // R2.4: after a restart, the next SDP's version is one higher.
    drop(api);
    daemon.stop();
    let (daemon, sock) = relay(&dir, 63_900);
    let mut api = Client::connect(&sock).unwrap();
    let next = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": callee_id, "direction": "sendonly"}),
        )
        .unwrap();
    assert_eq!(origin(next["sdp"].as_str().unwrap()), (session, 4));
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Between the relay's offer and its answer, the endpoint has no media:
/// what needs it is refused as a `conflict` that says so (not the media
/// layer's "unknown call", which reads as if the endpoint were gone);
/// stopping a recording it cannot have is not an error. Once the answer
/// is applied, they work.
#[test]
fn an_unanswered_offer_says_so() {
    let dir = temp_dir("unanswered");
    let (daemon, sock) = relay(&dir, 64_100);
    let mut api = Client::connect(&sock).unwrap();
    let a = api
        .call("endpoint.create", json!({"codecs": ["PCMU"]}))
        .unwrap();
    let (id, offer) = (
        a["endpoint_id"].clone(),
        a["sdp"].as_str().unwrap().to_owned(),
    );
    let peer = socket();
    let b = api
        .call(
            "endpoint.create",
            json!({"remote_sdp": format!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                 m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
                peer.local_addr().unwrap().port())}),
        )
        .unwrap()["endpoint_id"]
        .clone();
    for (op, body) in [
        ("recording.start", json!({"endpoint_id": id})),
        (
            "bridge.attach",
            json!({"endpoint_id": id, "peer_endpoint_id": b}),
        ),
        (
            "bridge.attach",
            json!({"endpoint_id": b, "peer_endpoint_id": id}),
        ),
        (
            "playback.start",
            json!({"endpoint_id": id, "file": "/nonexistent.wav"}),
        ),
    ] {
        let e = api.call(op, body).unwrap_err();
        assert_eq!(e.code(), Some("conflict"), "{op}: {e:?}");
        assert!(e.to_string().contains("not answered"), "{op}: {e}");
    }
    let stop = api
        .call("recording.stop", json!({"endpoint_id": id}))
        .unwrap();
    assert_eq!(stop["recording"], false);

    // Answered: they work.
    let answerer = socket();
    let answer = offer.replace(
        &format!("m=audio {} ", sections(&offer)[0].1),
        &format!("m=audio {} ", answerer.local_addr().unwrap().port()),
    );
    api.call(
        "endpoint.apply_answer",
        json!({"endpoint_id": id, "sdp": answer}),
    )
    .unwrap();
    api.call(
        "bridge.attach",
        json!({"endpoint_id": id, "peer_endpoint_id": b}),
    )
    .unwrap();
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A re-offer the peer rejects (`endpoint.abort`): the committed SDP is
/// still the local one, and the next offer's origin version is above the
/// rejected one's (the peer saw it: RFC 3264 §8 wants each new offer
/// higher), across a restart too.
#[test]
fn an_aborted_reoffer_keeps_the_sdp_and_moves_the_version_on() {
    let dir = temp_dir("abort");
    let (daemon, sock) = relay(&dir, 64_200);
    let mut api = Client::connect(&sock).unwrap();
    let a = api
        .call("endpoint.create", json!({"codecs": ["PCMU"]}))
        .unwrap();
    let (id, offer) = (
        a["endpoint_id"].clone(),
        a["sdp"].as_str().unwrap().to_owned(),
    );
    let peer = socket();
    let answer = offer.replace(
        &format!("m=audio {} ", sections(&offer)[0].1),
        &format!("m=audio {} ", peer.local_addr().unwrap().port()),
    );
    api.call(
        "endpoint.apply_answer",
        json!({"endpoint_id": id, "sdp": answer}),
    )
    .unwrap();
    let local = |api: &mut Client| {
        api.call(
            "endpoint.query",
            json!({"endpoint_id": id, "include_local_sdp": true}),
        )
        .unwrap()["local_sdp"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let committed = local(&mut api);
    let reoffer = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": id, "direction": "sendonly"}),
        )
        .unwrap();
    let rejected = origin(reoffer["sdp"].as_str().unwrap());
    assert!(rejected.1 > origin(&committed).1);
    api.call("endpoint.abort", json!({"endpoint_id": id}))
        .unwrap();
    assert_eq!(local(&mut api), committed, "the committed SDP");

    let next = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": id, "direction": "sendonly"}),
        )
        .unwrap();
    let next = origin(next["sdp"].as_str().unwrap());
    assert_eq!(next.0, rejected.0, "the same session");
    assert!(next.1 > rejected.1, "{next:?} after {rejected:?}");
    api.call("endpoint.abort", json!({"endpoint_id": id}))
        .unwrap();

    drop(api);
    daemon.stop();
    let (daemon, sock) = relay(&dir, 64_200);
    let mut api = Client::connect(&sock).unwrap();
    assert_eq!(local(&mut api), committed, "after a restart");
    let after = api
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": id, "direction": "sendonly"}),
        )
        .unwrap();
    let after = origin(after["sdp"].as_str().unwrap());
    assert!(
        after.1 > next.1,
        "{after:?} after {next:?}, across a restart"
    );
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
