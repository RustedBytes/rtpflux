//! The state journal across a SIGKILL: thousands of keyed operations of
//! every kind (endpoints made and destroyed, renegotiated, a mixer, a
//! video room with a track and a subscription, a recording), enough for
//! the journal to be compacted on the way, then the relay killed. The
//! restart must hold exactly what was acknowledged: the same inventory,
//! every acknowledged outcome replayed on a retry, nothing run twice.

use rtpflux_client::Client;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        // SIGKILL: nothing is saved on the way out.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rtpflux-journal-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The relay on `dir`'s state; its ng control port is `base` (even) and
/// its media ports the 2000 above it.
fn start(dir: &Path, base: u16) -> (Relay, Client) {
    let sock = dir.join("api.sock");
    let config = dir.join("rtpflux.toml");
    std::fs::write(
        &config,
        format!(
            r#"
            [control]
            listen = ["127.0.0.1:{base}"]
            native_socket = "{}"
            [[interface]]
            name = "lo"
            address = "127.0.0.1"
            [ports]
            min = {}
            max = {}
            [sessions]
            max = 400
            state_file = "{}"
            ledger = "{}"
            ledger_retention = 3600
            # Its endpoints get no media; a slow run must not end them.
            timeout = 3600
            [recording]
            dir = "{}"
            [runtime]
            workers = 2
            "#,
            sock.display(),
            base + 2,
            base + 2001,
            dir.join("state.json").display(),
            dir.join("ledger.jsonl").display(),
            dir.join("rec").display(),
        ),
    )
    .unwrap();
    let relay = Relay(
        Command::new(env!("CARGO_BIN_EXE_rtpflux"))
            .arg("-c")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(mut c) = Client::connect(&sock)
            && c.call("hello", Value::Null).is_ok()
        {
            return (relay, c);
        }
        assert!(Instant::now() < end, "the relay did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A browser's offer: audio, and a camera (mid 1) and a slot (mid 2).
fn video_offer(port: u16) -> String {
    format!(
        "v=0\r\no=- 7 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         a=group:BUNDLE 0 1 2\r\n\
         m=audio {port} RTP/AVP 0\r\na=mid:0\r\na=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n\
         m=video {port} RTP/AVP 96\r\na=mid:1\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\na=sendonly\r\n\
         m=video {port} RTP/AVP 96\r\na=mid:2\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\na=recvonly\r\n"
    )
}

const KINDS: [&str; 6] = [
    "endpoints",
    "bridges",
    "streams",
    "mixers",
    "playbacks",
    "recordings",
];

/// What the relay holds, of every kind, in an order that does not depend
/// on maps.
fn inventory(api: &mut Client) -> Value {
    let mut all = serde_json::Map::new();
    for kind in KINDS {
        let mut v = api
            .call("inventory.list", json!({"kind": kind, "limit": 1000}))
            .unwrap();
        assert!(v["next_cursor"].is_null(), "{kind}: one page");
        sort_arrays(&mut v["items"]);
        all.insert(kind.to_owned(), v["items"].take());
    }
    Value::Object(all)
}

fn sort_arrays(v: &mut Value) {
    match v {
        Value::Array(a) => {
            a.iter_mut().for_each(sort_arrays);
            a.sort_by_key(ToString::to_string);
        }
        Value::Object(o) => {
            // Counters and clocks move on their own; event numbering is
            // per run of the relay (a new boot id says so).
            for k in [
                "at_unix_ms",
                "uptime_ms",
                "packets",
                "octets",
                "now_unix_ms",
                "event_seq",
            ] {
                o.remove(k);
            }
            o.values_mut().for_each(sort_arrays);
        }
        _ => {}
    }
}

/// A keyed operation as a client runs it: a `timeout` (the disk slower
/// than the client waits) means unknown, so it is retried with the same
/// key until it is answered: run once, whatever happened.
fn keyed(api: &mut Client, op: &str, body: &Value) -> Value {
    for _ in 0..30 {
        match api.call(op, body.clone()) {
            Ok(r) => return r,
            Err(e) if e.code() == Some("timeout") => {
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => panic!("{op} {body}: {e:?}"),
        }
    }
    panic!("{op} {body}: no answer");
}

/// Eight connections at once, each making and destroying `pairs`
/// endpoints with keys; the keys and replies of the last few, to retry.
fn churn(sock: &Path, pairs: usize) -> Vec<(String, Value, Value)> {
    let threads: Vec<_> = (0..8)
        .map(|c| {
            let sock = sock.to_owned();
            std::thread::spawn(move || {
                let mut api = Client::connect(&sock).unwrap();
                let mut kept = Vec::new();
                for i in 0..pairs {
                    let key = format!("c{c}-{i}");
                    let body = json!({"codecs": ["PCMU", "PCMA"], "external_id": format!("x-{c}-{i}"),
                                      "idempotency_key": key});
                    let ep = keyed(&mut api, "endpoint.create", &body);
                    let dbody = json!({"endpoint_id": ep["endpoint_id"],
                                       "idempotency_key": format!("d{c}-{i}")});
                    let gone = keyed(&mut api, "endpoint.destroy", &dbody);
                    if i + 2 >= pairs {
                        kept.push(("endpoint.create".to_owned(), body, ep));
                        kept.push(("endpoint.destroy".to_owned(), dbody, gone));
                    }
                }
                kept
            })
        })
        .collect();
    threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect()
}

fn generations(dir: &Path) -> Vec<u64> {
    let mut g: Vec<u64> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            e.unwrap()
                .file_name()
                .to_str()?
                .strip_prefix("state.journal.")?
                .parse()
                .ok()
        })
        .collect();
    g.sort_unstable();
    g
}

#[test]
#[allow(clippy::too_many_lines)] // One relay's life, then its restart.
fn a_kill_after_compactions_loses_nothing_acknowledged() {
    let dir = temp_dir("kill");
    let sock = dir.join("api.sock");
    let (relay, mut api) = start(&dir, 47_100);
    let first = *generations(&dir).last().unwrap();

    // What lives: a room (a mixer, a router, a publisher and a
    // subscriber), a recorded call, endpoints found by external id.
    let k = |n: &str| format!("setup-{n}");
    let mixer = api
        .call("mixer.create", json!({"idempotency_key": k("mixer")}))
        .unwrap()["mixer_id"]
        .clone();
    let router = api
        .call(
            "video.router.create",
            json!({"mixer_id": mixer, "idempotency_key": k("router")}),
        )
        .unwrap()["router_id"]
        .clone();
    let socks: Vec<std::net::UdpSocket> = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let browsers: Vec<Value> = socks
        .iter()
        .enumerate()
        .map(|(i, s)| {
            api.call(
                "endpoint.create",
                json!({"remote_sdp": video_offer(s.local_addr().unwrap().port()),
                       "video": "sfu", "external_id": format!("browser-{i}"),
                       "idempotency_key": k(&format!("browser-{i}"))}),
            )
            .unwrap()["endpoint_id"]
                .clone()
        })
        .collect();
    let track = api
        .call(
            "video.publish",
            json!({"router_id": router, "endpoint_id": browsers[0], "mid": "1",
                   "idempotency_key": k("publish")}),
        )
        .unwrap()["track_id"]
        .clone();
    api.call(
        "video.subscribe",
        json!({"router_id": router, "endpoint_id": browsers[1], "slot_mid": "2",
               "track_id": track, "idempotency_key": k("subscribe")}),
    )
    .unwrap();
    let recorded = api
        .call(
            "endpoint.create",
            json!({"remote_sdp": "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\n\
                    t=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
                   "external_id": "recorded", "idempotency_key": k("rec-ep")}),
        )
        .unwrap()["endpoint_id"]
        .clone();
    api.call(
        "recording.start",
        json!({"endpoint_id": recorded, "idempotency_key": k("rec")}),
    )
    .unwrap();
    for i in 0..20 {
        api.call(
            "endpoint.create",
            json!({"codecs": ["PCMU"], "external_id": format!("live-{i}"),
                   "idempotency_key": format!("live-{i}")}),
        )
        .unwrap();
    }

    // Churn enough for the journal to be compacted on the way.
    let mut retries = churn(&sock, 350);
    let after = generations(&dir);
    assert!(
        after.iter().any(|g| *g > first),
        "the journal was compacted: {first} then {after:?}"
    );

    // After the last compaction: more changes, only in the journal.
    for i in 0..5 {
        let id = api
            .call(
                "endpoint.lookup",
                json!({"external_id": format!("live-{i}")}),
            )
            .unwrap()["endpoint_id"]
            .clone();
        api.call(
            "endpoint.destroy",
            json!({"endpoint_id": id, "idempotency_key": format!("tail-{i}")}),
        )
        .unwrap();
    }
    let renegotiated = api
        .call("endpoint.lookup", json!({"external_id": "recorded"}))
        .unwrap()["endpoint_id"]
        .clone();
    let body = json!({"endpoint_id": renegotiated,
                      "remote_sdp": "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\n\
                                     t=0 0\r\nm=audio 4004 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
                      "idempotency_key": "tail-prepare"});
    let prep = api.call("endpoint.prepare", body.clone()).unwrap();
    retries.push(("endpoint.prepare".to_owned(), body, prep.clone()));
    let body = json!({"endpoint_id": renegotiated, "revision": prep["pending_revision"],
                      "idempotency_key": "tail-commit"});
    let commit = api.call("endpoint.commit", body.clone()).unwrap();
    retries.push(("endpoint.commit".to_owned(), body, commit));
    let before = inventory(&mut api);
    let local_sdp = api
        .call(
            "endpoint.query",
            json!({"endpoint_id": renegotiated, "include_local_sdp": true}),
        )
        .unwrap()["local_sdp"]
        .clone();

    // SIGKILL, and a restart.
    drop(api);
    drop(relay);
    let (relay, mut api) = start(&dir, 47_100);
    let restored = inventory(&mut api);
    assert_eq!(
        before, restored,
        "the restart holds what was acknowledged, nothing else"
    );
    assert_eq!(
        api.call(
            "endpoint.query",
            json!({"endpoint_id": renegotiated, "include_local_sdp": true})
        )
        .unwrap()["local_sdp"],
        local_sdp,
        "the committed SDP"
    );
    // Every acknowledged keyed outcome, replayed, nothing run again.
    for (n, (op, body, result)) in retries.iter().enumerate() {
        // The whole reply: `replayed` is on it, not on its result.
        let mut req = body.clone();
        let o = req.as_object_mut().unwrap();
        o.insert("v".into(), json!(rtpflux_client::VERSION));
        o.insert("op".into(), json!(op));
        o.insert("operation_id".into(), json!(format!("retry-{n}")));
        let again = api.raw(&req).unwrap();
        assert_eq!(again["ok"], true, "{op} {body}: {again}");
        assert_eq!(again["replayed"], true, "{op} {body}: not run again");
        assert_eq!(&again["result"], result, "{op} {body}: the first result");
    }
    assert_eq!(inventory(&mut api), restored, "the retries changed nothing");
    // The room still works: the publisher's track is there, the
    // subscription with it.
    let q = api
        .call("video.router.query", json!({"router_id": router}))
        .unwrap();
    assert_eq!(q["tracks"].as_array().unwrap().len(), 1, "{q}");
    assert_eq!(q["subscriptions"].as_array().unwrap().len(), 1, "{q}");
    // A second kill straight after the restart: the same again.
    drop(api);
    drop(relay);
    let (relay, mut api) = start(&dir, 47_100);
    let second = inventory(&mut api);
    assert_eq!(second, restored, "a second restart");
    // The room too (routers are not in the inventory): a snapshot taken
    // before the restart rebuilt it must still hold it.
    let q = api
        .call("video.router.query", json!({"router_id": router}))
        .unwrap();
    assert_eq!(q["tracks"].as_array().unwrap().len(), 1, "{q}");
    assert_eq!(q["subscriptions"].as_array().unwrap().len(), 1, "{q}");
    drop(api);
    drop(relay);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A bencoded string.
fn b(s: &str) -> String {
    format!("{}:{s}", s.len())
}

/// An ng request (a dictionary of strings, keys sorted), and its reply.
fn ng(port: u16, pairs: &[(&str, &str)]) -> String {
    let mut pairs = pairs.to_vec();
    pairs.sort_unstable();
    let body: String = pairs.iter().map(|(k, v)| b(k) + &b(v)).collect();
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.send_to(format!("c1 d{body}e").as_bytes(), ("127.0.0.1", port))
        .unwrap();
    let mut buf = vec![0u8; 65_535];
    let n = s.recv(&mut buf).expect("ng reply");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// The second test's ports.
const UNKEYED: u16 = 49_200;

/// Changes without a key (the native API's, the ng protocol's) reach the
/// journal within a second: a kill after that keeps them, a destroy
/// included.
#[test]
fn a_kill_keeps_what_was_changed_a_second_before() {
    let dir = temp_dir("unkeyed");
    let (relay, mut api) = start(&dir, UNKEYED);
    let ep = api
        .call(
            "endpoint.create",
            json!({"codecs": ["PCMU"], "external_id": "plain"}),
        )
        .unwrap()["endpoint_id"]
        .clone();
    let gone = api
        .call(
            "endpoint.create",
            json!({"codecs": ["PCMU"], "external_id": "gone"}),
        )
        .unwrap()["endpoint_id"]
        .clone();
    let sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
               m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
    let offer = ng(
        UNKEYED,
        &[
            ("command", "offer"),
            ("call-id", "ng-call"),
            ("from-tag", "ng-a"),
            ("label", "ng-caller"),
            ("sdp", sdp),
        ],
    );
    assert!(offer.contains("6:result2:ok"), "{offer}");
    std::thread::sleep(Duration::from_millis(1500));
    drop(api);
    drop(relay);

    let (relay, mut api) = start(&dir, UNKEYED);
    let found = api
        .call("endpoint.lookup", json!({"external_id": "plain"}))
        .unwrap();
    assert_eq!(found["endpoint_id"], ep);
    let q = ng(UNKEYED, &[("command", "query"), ("call-id", "ng-call")]);
    assert!(q.contains("6:result2:ok"), "the ng call: {q}");
    // Its party's label too (journaled one by one).
    let q = ng(
        UNKEYED,
        &[
            ("command", "query"),
            ("call-id", "ng-call"),
            ("label", "ng-caller"),
        ],
    );
    assert!(q.contains("5:label9:ng-caller"), "the label: {q}");
    api.call("endpoint.destroy", json!({"endpoint_id": gone}))
        .unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    drop(api);
    drop(relay);

    let (relay, mut api) = start(&dir, UNKEYED);
    let tomb = api
        .call("endpoint.lookup", json!({"external_id": "gone"}))
        .unwrap();
    assert_eq!(
        tomb["state_of_id"], "destroyed",
        "the destroy is kept: {tomb}"
    );
    api.call("endpoint.lookup", json!({"external_id": "plain"}))
        .unwrap();
    drop(api);
    drop(relay);
    std::fs::remove_dir_all(&dir).unwrap();
}
