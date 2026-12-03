//! Durable keyed operations under load (Ferroswitch R3): with
//! `[sessions] ledger` every keyed operation is on the disk before its
//! reply. Measured by hand (an ignored test):
//!
//!     cargo test --release -p rtpflux --test durable -- --ignored --nocapture
//!
//! 16 connections at once make and destroy endpoints (each operation with
//! its own key), first with 10 live endpoints, then with 1000, then with
//! 1000 more bridged in pairs (a B2BUA's calls: labelled parties and
//! connections). Printed: operations per second, and each operation's p50
//! and p99 latency.

use rtpflux::config::Config;
use rtpflux::daemon::Daemon;
use rtpflux_client::Client;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rtpflux-durable-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn relay(dir: &Path) -> (Daemon, PathBuf) {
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
        min = 20000
        max = 39999
        [sessions]
        max = 4000
        state_file = "{}"
        ledger = "{}"
        [runtime]
        workers = 2
        "#,
        sock.display(),
        dir.join("state.json").display(),
        dir.join("ledger.jsonl").display(),
    ))
    .unwrap();
    (Daemon::start(&config).unwrap(), sock)
}

/// `n` keyed create+destroy pairs on each of `conns` connections; the
/// operations per second and every operation's latency.
fn run(sock: &Path, conns: usize, n: usize, tag: &str) -> (f64, Vec<Duration>) {
    let started = Instant::now();
    let threads: Vec<_> = (0..conns)
        .map(|c| {
            let sock = sock.to_owned();
            let tag = tag.to_owned();
            std::thread::spawn(move || {
                let mut api = Client::connect(&sock).unwrap();
                let mut lat = Vec::with_capacity(2 * n);
                for i in 0..n {
                    let t = Instant::now();
                    let ep = api
                        .call(
                            "endpoint.create",
                            json!({"codecs": ["PCMU"], "idempotency_key": format!("{tag}-c{c}-{i}")}),
                        )
                        .unwrap();
                    lat.push(t.elapsed());
                    let t = Instant::now();
                    api.call(
                        "endpoint.destroy",
                        json!({"endpoint_id": ep["endpoint_id"],
                               "idempotency_key": format!("{tag}-d{c}-{i}")}),
                    )
                    .unwrap();
                    lat.push(t.elapsed());
                }
                lat
            })
        })
        .collect();
    let mut all: Vec<Duration> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    #[allow(clippy::cast_precision_loss)]
    let rate = all.len() as f64 / started.elapsed().as_secs_f64();
    all.sort();
    (rate, all)
}

fn pct(v: &[Duration], p: usize) -> f64 {
    v[(v.len() * p / 100).min(v.len() - 1)].as_secs_f64() * 1000.0
}

#[test]
#[ignore = "a measurement"]
fn load() {
    const CONNS: usize = 16;
    const PAIRS: usize = 50;
    let dir = temp_dir("load");
    let (daemon, sock) = relay(&dir);
    let mut api = Client::connect(&sock).unwrap();
    // 10 live endpoints.
    for i in 0..10 {
        api.call(
            "endpoint.create",
            json!({"codecs": ["PCMU"], "idempotency_key": format!("live-{i}")}),
        )
        .unwrap();
    }
    let (rate, lat) = run(&sock, CONNS, PAIRS, "a");
    eprintln!(
        "DURABLE: 10 live endpoints: {rate:.0} keyed operations/s, p50 {:.1} ms, p99 {:.1} ms",
        pct(&lat, 50),
        pct(&lat, 99)
    );
    // 1000 live endpoints.
    for i in 10..1000 {
        api.call(
            "endpoint.create",
            json!({"codecs": ["PCMU"], "idempotency_key": format!("live-{i}")}),
        )
        .unwrap();
    }
    let (rate, lat) = run(&sock, CONNS, PAIRS, "b");
    eprintln!(
        "DURABLE: 1000 live endpoints: {rate:.0} keyed operations/s, p50 {:.1} ms, p99 {:.1} ms",
        pct(&lat, 50),
        pct(&lat, 99)
    );
    // 500 bridged calls more (2000 live endpoints).
    let opts = json!({"flags": ["trust-address"], "endpoint-learning": "off"});
    for i in 0..500 {
        let ep = |side: &str, port: u16| {
            let sdp = format!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                 m=audio {port} RTP/AVP 0\r\na=sendrecv\r\n"
            );
            json!({"remote_sdp": sdp, "options": opts,
                   "idempotency_key": format!("call-{i}-{side}")})
        };
        let a = api.call("endpoint.create", ep("a", 4000)).unwrap();
        let b = api.call("endpoint.create", ep("b", 4002)).unwrap();
        api.call(
            "bridge.attach",
            json!({"endpoint_id": a["endpoint_id"], "peer_endpoint_id": b["endpoint_id"],
                   "idempotency_key": format!("call-{i}-bridge")}),
        )
        .unwrap();
    }
    let (rate, lat) = run(&sock, CONNS, PAIRS, "c");
    eprintln!(
        "DURABLE: 1000 live endpoints and 500 bridged calls: {rate:.0} keyed operations/s, p50 {:.1} ms, p99 {:.1} ms",
        pct(&lat, 50),
        pct(&lat, 99)
    );
    let size = std::fs::metadata(dir.join("state.json")).map_or(0, |m| m.len());
    eprintln!("DURABLE: state file {size} octets");
    let _ = api.call("hello", Value::Null);
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
