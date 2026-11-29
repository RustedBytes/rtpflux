//! `bridge.attach` between endpoints whose sections differ: sections are
//! connected by media type (audio with audio, video with video, in order),
//! never by position into another type's section; endpoints with no media
//! type in common are refused before anything changes (their bridges stay
//! as they were); sections that are rejected connect nothing, and the
//! reply says so.

use rtpflux::config::Config;
use rtpflux::daemon::Daemon;
use rtpflux_client::Client;
use serde_json::{Value, json};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rtpflux-bridges-{name}-{}", std::process::id()));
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
        [runtime]
        workers = 2
        "#,
        sock.display(),
        min + 63,
    ))
    .unwrap();
    (Daemon::start(&config).unwrap(), sock)
}

fn socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    s
}

fn port(s: &UdpSocket) -> u16 {
    s.local_addr().unwrap().port()
}

/// An endpoint from a remote offer of `sections` (`m=` lines after the
/// session header); its id and the relay's ports, section by section.
fn endpoint(api: &mut Client, sections: &[String]) -> (Value, Vec<u16>) {
    let sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n{}",
        sections.concat()
    );
    let ep = api
        .call(
            "endpoint.create",
            json!({"remote_sdp": sdp,
                   "options": {"flags": ["trust-address"], "endpoint-learning": "off"}}),
        )
        .unwrap();
    let ports = ep["sdp"]
        .as_str()
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("m="))
        .map(|l| l.split(' ').nth(1).unwrap().parse().unwrap())
        .collect();
    (ep["endpoint_id"].clone(), ports)
}

fn audio(port: u16) -> String {
    format!("m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
}

fn video(port: u16) -> String {
    format!("m=video {port} RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\na=sendrecv\r\n")
}

fn rtp(pt: u8, seq: u16) -> Vec<u8> {
    let mut p = vec![0x80, pt];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&u32::from(seq).wrapping_mul(160).to_be_bytes());
    p.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    p.extend_from_slice(&[0xff; 160]);
    p
}

/// How many of a few packets `from` sends to the relay's `at` arrive at
/// `to`.
fn arrive(from: &UdpSocket, at: u16, to: &UdpSocket, pt: u8) -> usize {
    let mut got = 0;
    let mut buf = [0u8; 2048];
    for seq in 0..5u16 {
        from.send_to(&rtp(pt, seq), SocketAddr::from(([127, 0, 0, 1], at)))
            .unwrap();
        if to.recv(&mut buf).is_ok() {
            got += 1;
        }
    }
    got
}

#[test]
#[allow(clippy::many_single_char_names)] // Endpoints a, b, c, v, z.
fn sections_are_bridged_by_media_type() {
    let dir = temp_dir("types");
    let (daemon, sock) = relay(&dir, 64_700);
    let mut api = Client::connect(&sock).unwrap();
    let (a_audio, c_audio) = (socket(), socket());
    let (a, a_ports) = endpoint(&mut api, &[audio(port(&a_audio))]);
    let (c, _) = endpoint(&mut api, &[audio(port(&c_audio))]);
    api.call(
        "bridge.attach",
        json!({"endpoint_id": a, "peer_endpoint_id": c}),
    )
    .unwrap();

    // Video only: refused, and a's bridge to c is untouched.
    let (v, _) = endpoint(&mut api, &[video(port(&socket()))]);
    let e = api
        .call(
            "bridge.attach",
            json!({"endpoint_id": a, "peer_endpoint_id": v}),
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("unsupported"), "{e:?}");
    assert!(e.to_string().contains("no media of the same type"), "{e}");
    let q = api
        .call("endpoint.query", json!({"endpoint_id": a}))
        .unwrap();
    assert_eq!(q["bridged_to"], c, "the bridge it had is kept");
    assert!(
        arrive(&a_audio, a_ports[0], &c_audio, 0) > 0,
        "a still reaches c"
    );

    // Video first, then audio: a's audio reaches b's audio, never b's
    // video.
    let (b_video, b_audio) = (socket(), socket());
    let (b, b_ports) = endpoint(&mut api, &[video(port(&b_video)), audio(port(&b_audio))]);
    let r = api
        .call(
            "bridge.attach",
            json!({"endpoint_id": a, "peer_endpoint_id": b}),
        )
        .unwrap();
    assert!(
        r["warnings"][0]
            .as_str()
            .is_some_and(|w| w.contains("1 of the same type connected")),
        "{r}"
    );
    assert!(
        arrive(&a_audio, a_ports[0], &b_audio, 0) > 0,
        "audio to audio"
    );
    let mut buf = [0u8; 2048];
    assert!(
        b_video.recv(&mut buf).is_err(),
        "no audio into the video section"
    );
    assert!(arrive(&b_audio, b_ports[1], &a_audio, 0) > 0, "and back");

    // A rejected section (port 0): nothing connected, and said.
    let (z, _) = endpoint(&mut api, &[audio(0)]);
    let r = api
        .call(
            "bridge.attach",
            json!({"endpoint_id": a, "peer_endpoint_id": z}),
        )
        .unwrap();
    assert!(
        r["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().is_some_and(|w| w.contains("no media connected"))),
        "{r}"
    );
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
