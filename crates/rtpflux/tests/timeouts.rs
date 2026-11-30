//! `[sessions] timeout` for endpoints with one side of media: one not
//! bridged to anything, and a video room's (an SFU endpoint, whose media
//! goes to a router, not to a peer). Silent for the timeout, they end
//! (`endpoint.timeout`, `endpoint.destroyed` with reason `timeout`), as a
//! bridged call does; one that keeps sending stays.

use rtpflux::config::Config;
use rtpflux::daemon::Daemon;
use rtpflux_client::Client;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rtpflux-timeouts-{name}-{}", std::process::id()));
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
        timeout = 2
        [runtime]
        workers = 2
        "#,
        sock.display(),
        min + 63,
    ))
    .unwrap();
    (Daemon::start(&config).unwrap(), sock)
}

/// An offer of audio (mid 0) and, for a browser, a camera (mid 1), in a
/// BUNDLE.
fn offer(port: u16, video: bool) -> String {
    let mut s = format!(
        "v=0\r\no=- 7 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n{}\
         m=audio {port} RTP/AVP 0\r\na=mid:0\r\na=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n",
        if video { "a=group:BUNDLE 0 1\r\n" } else { "" }
    );
    if video {
        let _ = write!(
            s,
            "m=video {port} RTP/AVP 96\r\na=mid:1\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\na=sendonly\r\n"
        );
    }
    s
}

/// An endpoint from `sock`'s offer; its id and the relay's port.
fn endpoint(api: &mut Client, sock: &UdpSocket, video: bool) -> (Value, SocketAddr) {
    let mut body = json!({"remote_sdp": offer(sock.local_addr().unwrap().port(), video),
        "options": {"flags": ["trust-address"], "endpoint-learning": "off"}});
    if video {
        body["video"] = json!("sfu");
    }
    let ep = api.call("endpoint.create", body).unwrap();
    let port: u16 = ep["sdp"]
        .as_str()
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("m=audio "))
        .and_then(|l| l.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    (
        ep["endpoint_id"].clone(),
        SocketAddr::from(([127, 0, 0, 1], port)),
    )
}

fn rtp(pt: u8, seq: u16) -> Vec<u8> {
    let mut p = vec![0x80, pt];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    p.extend_from_slice(&0x0101_0101u32.to_be_bytes());
    p.extend_from_slice(&[0xff; 160]);
    p
}

/// How `id` ended within `wait`, if it did: the `endpoint.destroyed`
/// reason.
fn ended(events: &mut Client, id: &Value, wait: Duration) -> Option<String> {
    let end = Instant::now() + wait;
    while Instant::now() < end {
        let left = end.saturating_duration_since(Instant::now());
        let Ok(Some(e)) = events.wait_event("endpoint.destroyed", left) else {
            return None;
        };
        if e["endpoint_id"] == *id || e["data"]["endpoint_id"] == *id {
            return e["data"]["reason"].as_str().map(str::to_owned);
        }
    }
    None
}

#[test]
fn one_sided_endpoints_time_out_and_live_ones_stay() {
    let dir = temp_dir("one-sided");
    let (daemon, sock) = relay(&dir, 64_960);
    let mut api = Client::connect(&sock).unwrap();
    let mut events = Client::connect(&sock).unwrap();
    events
        .call("events.subscribe", json!({"types": ["endpoint.destroyed"]}))
        .unwrap();
    let router = api.call("video.router.create", Value::Null).unwrap()["router_id"].clone();

    // Not bridged, and a room's: a few packets, then nothing.
    let (plain_s, room_s, live_s) = (
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    let (plain, plain_to) = endpoint(&mut api, &plain_s, false);
    let (room, room_to) = endpoint(&mut api, &room_s, true);
    api.call(
        "video.publish",
        json!({"router_id": router, "endpoint_id": room, "mid": "1"}),
    )
    .unwrap();
    // A room endpoint that keeps sending.
    let (live, live_to) = endpoint(&mut api, &live_s, true);
    // A bridged pair where only one side sends (the other listens): the
    // call is alive, neither ends.
    let (talker_s, listener_s) = (
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    let (talker, talker_to) = endpoint(&mut api, &talker_s, false);
    let (listener, _) = endpoint(&mut api, &listener_s, false);
    api.call(
        "bridge.attach",
        json!({"endpoint_id": talker, "peer_endpoint_id": listener}),
    )
    .unwrap();
    for seq in 0..3 {
        plain_s.send_to(&rtp(0, seq), plain_to).unwrap();
        room_s.send_to(&rtp(0, seq), room_to).unwrap();
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let keep = {
        let stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut seq = 0u16;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                live_s.send_to(&rtp(0, seq), live_to).unwrap();
                talker_s.send_to(&rtp(0, seq), talker_to).unwrap();
                seq = seq.wrapping_add(1);
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };

    let mut reasons = std::collections::HashMap::new();
    let end = Instant::now() + Duration::from_secs(8);
    // The whole window: also what must not end.
    while Instant::now() < end {
        let left = end.saturating_duration_since(Instant::now());
        let Ok(Some(e)) = events.wait_event("endpoint.destroyed", left) else {
            break;
        };
        reasons.insert(
            e["endpoint_id"].as_str().unwrap_or_default().to_owned(),
            e["data"]["reason"].as_str().unwrap_or_default().to_owned(),
        );
    }
    let reason = |id: &Value| reasons.get(id.as_str().unwrap()).cloned();
    assert_eq!(
        reason(&plain).as_deref(),
        Some("timeout"),
        "not bridged: {reasons:?}"
    );
    assert_eq!(
        reason(&room).as_deref(),
        Some("timeout"),
        "a room's: {reasons:?}"
    );
    assert_eq!(reason(&live), None, "one that sends stays");
    assert_eq!(reason(&talker), None, "a talker stays");
    assert_eq!(reason(&listener), None, "and so does its listener");
    api.call("endpoint.query", json!({"endpoint_id": live}))
        .unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    keep.join().unwrap();
    let _ = ended;
    drop((api, events));
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
