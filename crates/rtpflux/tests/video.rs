//! Video rooms end to end (`docs/video-sfu.md`): endpoints standing for
//! browsers (plain RTP in a BUNDLE: audio, a published camera, receiving
//! slots) publish VP8 and subscribe to each other's tracks.
//!
//! Checked: a slot's packets go out under the SSRC its answer declared,
//! starting on a keyframe, with continuous numbers across a source switch;
//! a NACK is answered from the relay's cache as RTX; a PLI reaches the
//! publisher; a moderator's pause stops the track; unpublishing empties
//! the slot; events; and a restart brings the router back with the same
//! ids, the slot under the same SSRC.

#[path = "support/logging.rs"]
mod logging;

use rtpflux::config::Config;
use rtpflux::daemon::Daemon;
use rtpflux_client::Client;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn temp_dir(name: &str) -> PathBuf {
    logging::init();
    let d = std::env::temp_dir().join(format!("rtpflux-video-{name}-{}", std::process::id()));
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

/// A browser standing in: one socket for its whole BUNDLE.
struct Browser {
    sock: UdpSocket,
    id: String,
    to: SocketAddr,
    answer: String,
}

/// An offer: audio (mid 0), then video sections `(mid, direction)`.
fn offer(port: u16, videos: &[(&str, &str)]) -> String {
    let mids: Vec<&str> = std::iter::once("0")
        .chain(videos.iter().map(|v| v.0))
        .collect();
    let mut s = format!(
        "v=0\r\no=- 7 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         a=group:BUNDLE {}\r\n\
         m=audio {port} RTP/AVP 0\r\na=mid:0\r\na=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n",
        mids.join(" ")
    );
    for (mid, dir) in videos {
        let _ = write!(
            s,
            "m=video {port} RTP/AVP 96 97 102\r\na=mid:{mid}\r\na=rtcp-mux\r\n\
             a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\n\
             a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\na=rtpmap:102 H264/90000\r\n\
             a={dir}\r\n"
        );
    }
    s
}

fn browser(api: &mut Client, videos: &[(&str, &str)]) -> Browser {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let port = sock.local_addr().unwrap().port();
    let ep = api
        .call(
            "endpoint.create",
            json!({"remote_sdp": offer(port, videos), "video": "sfu",
                   "options": {"flags": ["trust-address"], "endpoint-learning": "off"}}),
        )
        .unwrap();
    let answer = ep["sdp"].as_str().unwrap().to_owned();
    let relay_port: u16 = answer
        .lines()
        .find_map(|l| l.strip_prefix("m=audio "))
        .and_then(|l| l.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    Browser {
        sock,
        id: ep["endpoint_id"].as_str().unwrap().to_owned(),
        to: SocketAddr::from(([127, 0, 0, 1], relay_port)),
        answer,
    }
}

/// A VP8 packet: `key` a keyframe's first packet, else a frame's.
fn vp8(seq: u16, ts: u32, ssrc: u32, key: bool) -> Vec<u8> {
    let mut p = vec![0x80, 0x80 | 0x60]; // marker, PT 96
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ts.to_be_bytes());
    p.extend_from_slice(&ssrc.to_be_bytes());
    p.push(0x10); // S=1, partition 0
    p.push(u8::from(!key)); // P: 0 for a keyframe
    p.extend_from_slice(&[0xab; 100]);
    p
}

/// What `b` received within `ms`: RTP (pt, seq, ts, ssrc, payload) and
/// RTCP packets.
/// An RTP packet received: payload type, sequence, timestamp, SSRC and
/// payload.
type Got = (u8, u16, u32, u32, Vec<u8>);

fn receive(b: &Browser, ms: u64) -> (Vec<Got>, Vec<Vec<u8>>) {
    let end = Instant::now() + Duration::from_millis(ms);
    let (mut rtp, mut rtcp) = (Vec::new(), Vec::new());
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        if let Ok(n) = b.sock.recv(&mut buf) {
            let p = &buf[..n];
            if n >= 12 && (192..=223).contains(&p[1]) {
                rtcp.push(p.to_vec());
            } else if n >= 12 {
                rtp.push((
                    p[1] & 0x7f,
                    u16::from_be_bytes([p[2], p[3]]),
                    u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
                    u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
                    p[12..].to_vec(),
                ));
            }
        }
    }
    (rtp, rtcp)
}

/// A NACK from `sender` about `media` for `pid`.
fn nack(sender: u32, media: u32, pid: u16) -> Vec<u8> {
    let mut p = vec![0x81, 205, 0, 3];
    p.extend_from_slice(&sender.to_be_bytes());
    p.extend_from_slice(&media.to_be_bytes());
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p
}

fn pli(sender: u32, media: u32) -> Vec<u8> {
    let mut p = vec![0x81, 206, 0, 2];
    p.extend_from_slice(&sender.to_be_bytes());
    p.extend_from_slice(&media.to_be_bytes());
    p
}

/// Whether `packets` hold a PLI about `media`.
fn has_pli(packets: &[Vec<u8>], media: u32) -> bool {
    packets.iter().any(|p| {
        p.len() >= 12 && p[1] == 206 && p[0] & 0x1f == 1 && p[8..12] == media.to_be_bytes()
    })
}

fn ssrc_in(answer: &str, mid: &str) -> Option<u32> {
    let section = answer
        .split("m=")
        .find(|s| s.contains(&format!("a=mid:{mid}\r\n")))?;
    section
        .lines()
        .find_map(|l| l.strip_prefix("a=ssrc:"))
        .and_then(|l| l.split(' ').next())
        .and_then(|s| s.parse().ok())
}

#[test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // One room's story.
fn a_room_forwards_video() {
    let dir = temp_dir("room");
    let (daemon, sock) = relay(&dir, 63_700);
    let mut api = Client::connect(&sock).unwrap();
    api.call(
        "events.subscribe",
        json!({"types": ["video.track.added", "video.track.removed",
                         "video.track.paused", "video.track.resumed"]}),
    )
    .unwrap();
    let mut ctl = Client::connect(&sock).unwrap();
    let router = ctl.call("video.router.create", Value::Null).unwrap()["router_id"]
        .as_u64()
        .unwrap();
    // a and c publish cameras (mid 1); b receives in slot 2.
    let a = browser(&mut ctl, &[("1", "sendonly")]);
    let c = browser(&mut ctl, &[("1", "sendonly")]);
    let b = browser(&mut ctl, &[("1", "sendonly"), ("2", "recvonly")]);
    // The answer keeps VP8 and its RTX, and declares b's slot.
    assert!(!b.answer.contains("H264"), "{}", b.answer);
    let slot_ssrc = ssrc_in(&b.answer, "2").expect("slot 2's SSRC declared");
    assert!(ssrc_in(&b.answer, "1").is_none(), "b only sends on 1");

    let ta = ctl
        .call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": a.id, "mid": "1", "kind": "camera"}),
        )
        .unwrap()["track_id"]
        .as_u64()
        .unwrap();
    let added = api.wait_event("video.track.added", WAIT).unwrap().unwrap();
    assert_eq!(added["data"]["track_id"], ta);
    let sub = ctl
        .call(
            "video.subscribe",
            json!({"router_id": router, "endpoint_id": b.id, "slot_mid": "2", "track_id": ta}),
        )
        .unwrap();
    assert_eq!(sub["ssrc"], slot_ssrc, "the SSRC the answer declared");
    let sub = sub["subscription_id"].as_u64().unwrap();
    // Refused: a published section as a slot, an unknown mid.
    let e = ctl
        .call(
            "video.subscribe",
            json!({"router_id": router, "endpoint_id": a.id, "slot_mid": "1", "track_id": ta}),
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("conflict"));
    let e = ctl
        .call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": c.id, "mid": "9"}),
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("not_found"));

    // a sends frames: nothing reaches b before a keyframe, and a is asked
    // for one.
    let src = 0x0000_a0a0;
    for k in 0..5u16 {
        a.sock
            .send_to(&vp8(100 + k, 9000 * u32::from(k), src, false), a.to)
            .unwrap();
    }
    let (got, _) = receive(&b, 300);
    assert!(got.is_empty(), "before a keyframe: {got:?}");
    let (_, to_a) = receive(&a, 300);
    assert!(has_pli(&to_a, src), "a is asked for a keyframe");
    for k in 5..15u16 {
        a.sock
            .send_to(&vp8(100 + k, 9000 * u32::from(k), src, k == 5), a.to)
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let (got, _) = receive(&b, 400);
    assert_eq!(got.len(), 10, "from the keyframe on: {got:?}");
    assert!(got.iter().all(|p| p.0 == 96 && p.3 == slot_ssrc));
    for w in got.windows(2) {
        assert_eq!(w[1].1, w[0].1.wrapping_add(1), "continuous");
        assert_eq!(w[1].2.wrapping_sub(w[0].2), 9000, "the source's spacing");
    }
    assert_eq!(got[0].4[1], 0x00, "a keyframe first");
    let (first_seq, last) = (got[0].1, got.last().unwrap().clone());

    // b lost one: answered as RTX from the relay's cache.
    let lost = first_seq.wrapping_add(3);
    b.sock
        .send_to(&nack(0xb0b0, slot_ssrc, lost), b.to)
        .unwrap();
    let (got, _) = receive(&b, 300);
    let rtx = got.iter().find(|p| p.0 == 97).expect("an RTX");
    assert_ne!(rtx.3, slot_ssrc, "under the RTX SSRC");
    assert_eq!(
        u16::from_be_bytes([rtx.4[0], rtx.4[1]]),
        lost,
        "the original number"
    );
    assert_eq!(
        &rtx.4[2..],
        &vp8(108, 0, 0, false)[12..],
        "the original payload"
    );
    // b's PLI reaches a (after the gap between two).
    std::thread::sleep(Duration::from_millis(350));
    receive(&a, 50);
    b.sock.send_to(&pli(0xb0b0, slot_ssrc), b.to).unwrap();
    let (_, to_a) = receive(&a, 300);
    assert!(has_pli(&to_a, src), "b's PLI passed on");

    // The slot switches to c: from c's keyframe, numbers continuing.
    let tc = ctl
        .call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": c.id, "mid": "1"}),
        )
        .unwrap()["track_id"]
        .as_u64()
        .unwrap();
    ctl.call("video.set", json!({"subscription_id": sub, "track_id": tc}))
        .unwrap();
    let csrc = 0x0000_c0c0;
    c.sock.send_to(&vp8(7, 50, csrc, false), c.to).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    c.sock.send_to(&vp8(8, 50, csrc, true), c.to).unwrap();
    c.sock.send_to(&vp8(9, 3050, csrc, false), c.to).unwrap();
    let (got, _) = receive(&b, 300);
    let from_c: Vec<_> = got.iter().filter(|p| p.4[1] == 0x00 || p.1 != 0).collect();
    assert_eq!(from_c.len(), 2, "from c's keyframe: {got:?}");
    assert_eq!(from_c[0].1, last.1.wrapping_add(1), "the next number");
    assert_eq!(from_c[0].3, slot_ssrc, "the same SSRC");
    assert!(from_c[0].2.wrapping_sub(last.2) > 0 && from_c[0].2.wrapping_sub(last.2) < 10_000);

    // The moderator pauses c: nothing goes on; resumed, it starts on a
    // keyframe again.
    ctl.call("video.track.set", json!({"track_id": tc, "paused": true}))
        .unwrap();
    // (a's track may have gone quiet meanwhile: its own event.)
    let paused = loop {
        let e = api.wait_event("video.track.paused", WAIT).unwrap().unwrap();
        if e["data"]["track_id"] == tc {
            break e;
        }
        assert_eq!(e["data"]["reason"], "quiet", "{e}");
    };
    assert_eq!(paused["data"]["reason"], "moderator");
    c.sock.send_to(&vp8(10, 6050, csrc, true), c.to).unwrap();
    assert!(receive(&b, 200).0.is_empty(), "paused");
    ctl.call("video.track.set", json!({"track_id": tc, "paused": false}))
        .unwrap();
    c.sock.send_to(&vp8(11, 9050, csrc, true), c.to).unwrap();
    assert_eq!(receive(&b, 200).0.len(), 1, "resumed on a keyframe");
    let q = ctl
        .call("video.router.query", json!({"router_id": router}))
        .unwrap();
    assert_eq!(q["tracks"].as_array().unwrap().len(), 2, "{q}");
    assert!(
        q["stats"]["subscriptions"][0]["retransmitted"].as_u64() >= Some(1),
        "{q}"
    );

    // A restart: the router back with its ids, the slot under its SSRC.
    drop((api, ctl));
    daemon.stop();
    let (daemon, sock) = relay(&dir, 63_700);
    let mut ctl = Client::connect(&sock).unwrap();
    let report = ctl.call("recovery.report", Value::Null).unwrap();
    assert!(
        report["restored_routers"]
            .as_array()
            .unwrap()
            .contains(&json!(router)),
        "{report}"
    );
    std::thread::sleep(Duration::from_millis(100));
    c.sock.send_to(&vp8(20, 20_000, csrc, true), c.to).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    c.sock.send_to(&vp8(21, 23_000, csrc, false), c.to).unwrap();
    let (got, _) = receive(&b, 400);
    assert!(!got.is_empty(), "c's video after the restart");
    assert!(got.iter().all(|p| p.3 == slot_ssrc), "the same slot SSRC");

    // Unpublished: the slot shows nothing.
    ctl.call(
        "events.subscribe",
        json!({"types": ["video.track.removed"]}),
    )
    .unwrap();
    ctl.call("video.unpublish", json!({"track_id": tc}))
        .unwrap();
    let removed = ctl
        .wait_event("video.track.removed", WAIT)
        .unwrap()
        .unwrap();
    assert_eq!(removed["data"]["track_id"], tc);
    c.sock.send_to(&vp8(22, 26_000, csrc, true), c.to).unwrap();
    assert!(receive(&b, 200).0.is_empty(), "nothing after unpublishing");
    drop(ctl);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Tenants are kept apart: another tenant can neither see a router, nor
/// publish or subscribe into it, nor change its subscriptions; and a track
/// of one router cannot be shown in another's slot.
#[test]
fn tenants_are_kept_apart() {
    let dir = temp_dir("tenants");
    let sock = dir.join("api.sock");
    let config = Config::from_toml(&format!(
        r#"
        [control]
        listen = ["127.0.0.1:0"]
        native_socket = "{}"
        native_listen = ["127.0.0.1:0"]
        native_tokens = {{ a = "token-of-tenant-a-0", b = "token-of-tenant-b-0" }}
        [[interface]]
        name = "lo"
        address = "127.0.0.1"
        [ports]
        min = 63800
        max = 63863
        [sessions]
        max = 16
        [runtime]
        workers = 1
        "#,
        sock.display(),
    ))
    .unwrap();
    let daemon = Daemon::start(&config).unwrap();
    let addr = daemon.native_addrs()[0];
    let mut a = Client::connect_tcp(addr, "token-of-tenant-a-0").unwrap();
    let mut b = Client::connect_tcp(addr, "token-of-tenant-b-0").unwrap();
    let ra = a.call("video.router.create", Value::Null).unwrap()["router_id"].clone();
    let rb = b.call("video.router.create", Value::Null).unwrap()["router_id"].clone();
    let pa = browser(&mut a, &[("1", "sendonly"), ("2", "recvonly")]);
    let pb = browser(&mut b, &[("1", "sendonly"), ("2", "recvonly")]);
    let ta = a
        .call(
            "video.publish",
            json!({"router_id": ra, "endpoint_id": pa.id, "mid": "1"}),
        )
        .unwrap()["track_id"]
        .clone();
    let sa = a
        .call(
            "video.subscribe",
            json!({"router_id": ra, "endpoint_id": pa.id, "slot_mid": "2"}),
        )
        .unwrap()["subscription_id"]
        .clone();
    let code =
        |r: Result<Value, rtpflux_client::ClientError>| r.unwrap_err().code().map(str::to_owned);
    let unauthorized = Some("unauthorized".to_owned());
    assert_eq!(
        code(b.call("video.router.query", json!({"router_id": ra}))),
        unauthorized
    );
    assert_eq!(
        code(b.call(
            "video.publish",
            json!({"router_id": ra, "endpoint_id": pb.id, "mid": "1"})
        )),
        unauthorized
    );
    assert_eq!(
        code(b.call(
            "video.subscribe",
            json!({"router_id": ra, "endpoint_id": pb.id, "slot_mid": "2", "track_id": ta})
        )),
        unauthorized
    );
    assert_eq!(
        code(b.call("video.set", json!({"subscription_id": sa, "paused": true}))),
        unauthorized
    );
    assert_eq!(
        code(b.call("video.track.set", json!({"track_id": ta, "paused": true}))),
        unauthorized
    );
    assert_eq!(
        code(b.call("video.router.destroy", json!({"router_id": ra}))),
        unauthorized
    );
    // Its own router cannot show a's track, nor take a's endpoint.
    assert_eq!(
        code(b.call(
            "video.subscribe",
            json!({"router_id": rb, "endpoint_id": pb.id, "slot_mid": "2", "track_id": ta})
        )),
        Some("not_found".to_owned())
    );
    assert_eq!(
        code(b.call(
            "video.publish",
            json!({"router_id": rb, "endpoint_id": pa.id, "mid": "1"})
        )),
        unauthorized,
        "another tenant's endpoint"
    );
    assert!(
        a.call("video.router.query", json!({"router_id": ra}))
            .is_ok()
    );
    drop((a, b));
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// CPU time (clock ticks) of this process's threads named `prefix…`.
fn cpu_of(prefix: &str) -> u64 {
    let mut ticks = 0;
    for t in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let comm = std::fs::read_to_string(t.path().join("comm")).unwrap_or_default();
        if !comm.starts_with(prefix) {
            continue;
        }
        let stat = std::fs::read_to_string(t.path().join("stat")).unwrap_or_default();
        let rest = stat.rsplit_once(')').map_or("", |(_, r)| r);
        let f: Vec<&str> = rest.split_whitespace().collect();
        ticks += f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
            + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    }
    ticks
}

/// A load run (by hand: `cargo test --release -p rtpflux --test video
/// load -- --ignored --nocapture`): one room of 10 browsers, each
/// publishing a 720p-like camera (170 packets of 1200 octets a second,
/// about 1.6 Mbit/s) and showing the 9 others, for 5 s. Prints the
/// router's and the media workers' CPU, and what reached the subscribers.
#[test]
#[ignore = "a measurement"]
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn load() {
    const BROWSERS: usize = 10;
    const PPS: u64 = 170;
    const SECONDS: u64 = 5;
    let dir = temp_dir("load");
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
        min = 42000
        max = 42999
        [sessions]
        max = 200
        [runtime]
        workers = 2
        "#,
        sock.display(),
    ))
    .unwrap();
    let daemon = Daemon::start(&config).unwrap();
    let mut api = Client::connect(&sock).unwrap();
    let router = api.call("video.router.create", Value::Null).unwrap()["router_id"].clone();
    let slots: Vec<String> = (2..=BROWSERS).map(|m| m.to_string()).collect();
    let mut sections = vec![("1", "sendonly")];
    sections.extend(slots.iter().map(|m| (m.as_str(), "recvonly")));
    let browsers: Vec<Browser> = (0..BROWSERS)
        .map(|_| {
            let b = browser(&mut api, &sections);
            b.sock.set_nonblocking(true).unwrap();
            b
        })
        .collect();
    let tracks: Vec<Value> = browsers
        .iter()
        .map(|b| {
            api.call(
                "video.publish",
                json!({"router_id": router, "endpoint_id": b.id, "mid": "1"}),
            )
            .unwrap()["track_id"]
                .clone()
        })
        .collect();
    for (i, b) in browsers.iter().enumerate() {
        let others = tracks
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, t)| t);
        for (slot, t) in slots.iter().zip(others) {
            api.call(
                "video.subscribe",
                json!({"router_id": router, "endpoint_id": b.id, "slot_mid": slot, "track_id": t}),
            )
            .unwrap();
        }
    }
    let (r0, m0) = (cpu_of("rtpflux-video"), cpu_of("rtpflux-media"));
    let started = Instant::now();
    let mut got = 0u64;
    let mut buf = [0u8; 2048];
    let periods = PPS * SECONDS;
    for k in 0..periods {
        let seq = u16::try_from(k % 65_536).unwrap();
        for (i, b) in browsers.iter().enumerate() {
            let mut p = vp8(
                seq,
                u32::try_from(k * 529).unwrap(),
                0x1000 + u32::try_from(i).unwrap(),
                k % 300 == 0,
            );
            p.resize(1200, 0x5a);
            let _ = b.sock.send_to(&p, b.to);
            while b.sock.recv(&mut buf).is_ok() {
                got += 1;
            }
        }
        let due = Duration::from_micros(1_000_000 * (k + 1) / PPS);
        std::thread::sleep(due.saturating_sub(started.elapsed()));
    }
    let secs = started.elapsed().as_secs_f64();
    let pct = |t: u64| t as f64 / 100.0 / secs * 100.0;
    let expected = (BROWSERS * (BROWSERS - 1)) as f64 * PPS as f64 * secs;
    eprintln!(
        "VIDEO LOAD: {BROWSERS} publishers x {} subscriptions each, {PPS} pkt/s of 1200 B: \
         router {:.1}% CPU, media workers {:.1}% CPU; {:.0} packets/s out, {:.1}% of the expected",
        BROWSERS - 1,
        pct(cpu_of("rtpflux-video") - r0),
        pct(cpu_of("rtpflux-media") - m0),
        got as f64 / secs,
        got as f64 / expected * 100.0,
    );
    let q = api
        .call("video.router.query", json!({"router_id": router}))
        .unwrap();
    eprintln!("VIDEO LOAD: queue drops {}", q["dropped"]);
    drop((api, browsers));
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A subscriber renegotiated (a re-INVITE, its slot kept): the slot goes
/// on under the same SSRC with its sequence numbers continuing, never
/// starting over (a browser would take the repeated numbers for old
/// packets). Its endpoint destroyed: its subscription goes, the room goes
/// on.
#[test]
fn a_renegotiated_or_destroyed_subscriber() {
    let dir = temp_dir("reneg");
    let (daemon, sock) = relay(&dir, 64_400);
    let mut ctl = Client::connect(&sock).unwrap();
    let router = ctl.call("video.router.create", Value::Null).unwrap()["router_id"]
        .as_u64()
        .unwrap();
    let a = browser(&mut ctl, &[("1", "sendonly")]);
    let b = browser(&mut ctl, &[("1", "sendonly"), ("2", "recvonly")]);
    let ta = ctl
        .call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": a.id, "mid": "1"}),
        )
        .unwrap()["track_id"]
        .as_u64()
        .unwrap();
    let sub = ctl
        .call(
            "video.subscribe",
            json!({"router_id": router, "endpoint_id": b.id, "slot_mid": "2", "track_id": ta}),
        )
        .unwrap();
    let ssrc = sub["ssrc"].as_u64().unwrap();
    let src = 0x0a0a_0a0a;
    for k in 0..5u16 {
        a.sock
            .send_to(&vp8(k, 3000 * u32::from(k), src, k == 0), a.to)
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let (before, _) = receive(&b, 300);
    assert_eq!(before.len(), 5, "{before:?}");
    let last = before.last().unwrap().1;

    // b's re-INVITE (the same sections), committed.
    let port = b.sock.local_addr().unwrap().port();
    let mut reoffer = offer(port, &[("1", "sendonly"), ("2", "recvonly")]);
    reoffer = reoffer.replace("o=- 7 1 ", "o=- 7 2 ");
    let prep = ctl
        .call(
            "endpoint.prepare",
            json!({"endpoint_id": b.id, "remote_sdp": reoffer,
                   "options": {"flags": ["trust-address"], "endpoint-learning": "off"}}),
        )
        .unwrap();
    ctl.call(
        "endpoint.commit",
        json!({"endpoint_id": b.id, "revision": prep["pending_revision"]}),
    )
    .unwrap();
    for k in 5..10u16 {
        a.sock
            .send_to(&vp8(k, 3000 * u32::from(k), src, k == 5), a.to)
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let (after, _) = receive(&b, 300);
    assert!(!after.is_empty(), "video after the re-INVITE");
    assert!(
        after.iter().all(|p| u64::from(p.3) == ssrc),
        "the same SSRC"
    );
    let first = after[0].1;
    assert!(
        first.wrapping_sub(last) > 0 && first.wrapping_sub(last) < 1000,
        "the numbers go on: {last} then {first}"
    );

    // b destroyed: its subscription goes; a still publishes, the router
    // runs.
    ctl.call("endpoint.destroy", json!({"endpoint_id": b.id}))
        .unwrap();
    a.sock.send_to(&vp8(20, 60_000, src, true), a.to).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let q = ctl
        .call("video.router.query", json!({"router_id": router}))
        .unwrap();
    assert_eq!(q["running"], true);
    assert_eq!(q["subscriptions"].as_array().unwrap().len(), 0, "{q}");
    assert_eq!(q["tracks"].as_array().unwrap().len(), 1);
    drop(ctl);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What a router refuses, and a router destroyed with a published track
/// and a subscription: their removal is told, and the publisher's section
/// is free again (published on another router, it reaches a subscriber
/// there).
#[test]
#[allow(clippy::too_many_lines)] // Each refusal, then a destroy and a reuse.
fn refusals_and_a_router_destroyed_while_in_use() {
    let dir = temp_dir("edges");
    let (daemon, sock) = relay(&dir, 64_900);
    let mut ctl = Client::connect(&sock).unwrap();
    let code = |r: Result<Value, rtpflux_client::ClientError>| {
        r.unwrap_err().code().unwrap_or("none").to_owned()
    };
    // Routers and mixers.
    assert_eq!(
        code(ctl.call("video.router.create", json!({"mixer_id": 999}))),
        "not_found"
    );
    let mixer = ctl.call("mixer.create", json!({})).unwrap()["mixer_id"].clone();
    let router = ctl
        .call("video.router.create", json!({"mixer_id": mixer}))
        .unwrap()["router_id"]
        .as_u64()
        .unwrap();
    assert_eq!(
        code(ctl.call("video.router.create", json!({"mixer_id": mixer}))),
        "conflict",
        "one router per mixer"
    );
    // Publishing: not from the relay's own offer, not a missing section.
    let local = ctl
        .call("endpoint.create", json!({"codecs": ["PCMU"]}))
        .unwrap()["endpoint_id"]
        .clone();
    let refused = code(ctl.call(
        "video.publish",
        json!({"router_id": router, "endpoint_id": local, "mid": "1"}),
    ));
    assert!(
        matches!(refused.as_str(), "conflict" | "invalid"),
        "{refused}"
    );
    let a = browser(&mut ctl, &[("1", "sendonly")]);
    assert_eq!(
        code(ctl.call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": a.id, "mid": "7"}),
        )),
        "not_found",
        "no section 7"
    );
    let track = ctl
        .call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": a.id, "mid": "1"}),
        )
        .unwrap()["track_id"]
        .as_u64()
        .unwrap();
    let b = browser(&mut ctl, &[("2", "recvonly")]);
    let sub = ctl
        .call(
            "video.subscribe",
            json!({"router_id": router, "endpoint_id": b.id, "slot_mid": "2", "track_id": track}),
        )
        .unwrap()["subscription_id"]
        .as_u64()
        .unwrap();
    // video.set: an unknown subscription, a track of another router.
    assert_eq!(
        code(ctl.call(
            "video.set",
            json!({"subscription_id": 999, "track_id": track})
        )),
        "not_found"
    );
    let other = ctl.call("video.router.create", Value::Null).unwrap()["router_id"]
        .as_u64()
        .unwrap();
    let c = browser(&mut ctl, &[("1", "sendonly")]);
    let other_track = ctl
        .call(
            "video.publish",
            json!({"router_id": other, "endpoint_id": c.id, "mid": "1"}),
        )
        .unwrap()["track_id"]
        .as_u64()
        .unwrap();
    assert_eq!(
        code(ctl.call(
            "video.set",
            json!({"subscription_id": sub, "track_id": other_track}),
        )),
        "not_found",
        "a track of another router"
    );
    ctl.call("video.set", json!({"subscription_id": sub, "paused": true}))
        .unwrap();

    // The router destroyed while in use: its track and subscription go,
    // and say so.
    let mut watch = Client::connect(&sock).unwrap();
    watch
        .call(
            "events.subscribe",
            json!({"types": ["video.track.removed"]}),
        )
        .unwrap();
    ctl.call("video.router.destroy", json!({"router_id": router}))
        .unwrap();
    let removed = watch
        .wait_event("video.track.removed", Duration::from_secs(2))
        .unwrap()
        .expect("video.track.removed");
    assert_eq!(removed["data"]["track_id"], track, "{removed}");
    assert_eq!(
        code(ctl.call("video.router.query", json!({"router_id": router}))),
        "not_found"
    );
    // a's camera is free: published on the other router, it reaches a
    // subscriber there.
    let again = ctl
        .call(
            "video.publish",
            json!({"router_id": other, "endpoint_id": a.id, "mid": "1"}),
        )
        .unwrap()["track_id"]
        .clone();
    ctl.call(
        "video.subscribe",
        json!({"router_id": other, "endpoint_id": b.id, "slot_mid": "2", "track_id": again}),
    )
    .unwrap();
    for k in 0..5u16 {
        a.sock
            .send_to(&vp8(k, 3000 * u32::from(k), 0x0b0b_0b0b, k == 0), a.to)
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let (got, _) = receive(&b, 400);
    assert!(
        !got.is_empty(),
        "the camera reaches the new router's subscriber"
    );
    drop((ctl, watch));
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
