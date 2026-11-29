//! Operation keys through the API (the ledger's own rules are unit-tested
//! in `control/ledger.rs`): what each refusal means for the operation, and
//! what a replay carries.

use rtpflux::config::Config;
use rtpflux::daemon::Daemon;
use rtpflux_client::Client;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rtpflux-keys-{name}-{}", std::process::id()));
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
        ledger = "{}"
        ledger_retention = 3600
        ledger_quota = 4
        [runtime]
        workers = 1
        "#,
        sock.display(),
        min + 63,
        dir.join("state.json").display(),
        dir.join("ledger.jsonl").display(),
    ))
    .unwrap();
    (Daemon::start(&config).unwrap(), sock)
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// The whole reply to `op` with `body` (`replayed` is on it).
fn raw(api: &mut Client, op: &str, body: Value, operation_id: Option<&str>) -> Value {
    let mut req = body;
    let o = req.as_object_mut().unwrap();
    o.insert("v".into(), json!(1));
    o.insert("op".into(), json!(op));
    if let Some(id) = operation_id {
        o.insert("operation_id".into(), json!(id));
    }
    api.raw(&req).unwrap()
}

fn create(x: &str, key: &str) -> Value {
    json!({"codecs": ["PCMU"], "external_id": x, "idempotency_key": key})
}

#[test]
fn what_keys_refuse_and_replay() {
    let dir = temp_dir("api");
    let (daemon, sock) = relay(&dir, 64_800);
    let mut api = Client::connect(&sock).unwrap();

    // First attempted longer ago than the ledger keeps: `expired`, and
    // not run.
    let mut old = create("old", "k-old");
    old["first_attempt_unix_ms"] = json!(now_ms() - 2 * 3_600_000);
    let r = raw(&mut api, "endpoint.create", old, Some("o-1"));
    assert_eq!(r["error"]["code"], "expired", "{r}");
    assert_eq!(r["operation_id"], "o-1");
    let e = api
        .call("endpoint.lookup", json!({"external_id": "old"}))
        .unwrap_err();
    assert_eq!(e.code(), Some("not_found"), "an expired key ran nothing");

    // Applied, then replayed: the same result, `replayed`, this attempt's
    // operation_id (none when it sent none).
    let first = raw(&mut api, "endpoint.create", create("a", "k-a"), Some("o-2"));
    assert_eq!(first["ok"], true, "{first}");
    assert!(first.get("replayed").is_none_or(|v| v == false));
    let again = raw(&mut api, "endpoint.create", create("a", "k-a"), Some("o-3"));
    assert_eq!(again["replayed"], true);
    assert_eq!(again["operation_id"], "o-3");
    assert_eq!(again["result"], first["result"]);
    let bare = raw(&mut api, "endpoint.create", create("a", "k-a"), None);
    assert_eq!(bare["replayed"], true);
    assert!(bare.get("operation_id").is_none(), "{bare}");

    // The same key, another intent: `conflict`, nothing run.
    let r = raw(&mut api, "endpoint.create", create("b", "k-a"), Some("o-4"));
    assert_eq!(r["error"]["code"], "conflict", "{r}");
    assert!(
        api.call("endpoint.lookup", json!({"external_id": "b"}))
            .is_err()
    );

    // A failure is an outcome too: replayed, not run again.
    let bad = json!({"remote_sdp": "not sdp", "idempotency_key": "k-bad"});
    let r1 = raw(&mut api, "endpoint.create", bad.clone(), Some("o-5"));
    assert_eq!(r1["ok"], false, "{r1}");
    let r2 = raw(&mut api, "endpoint.create", bad, Some("o-6"));
    assert_eq!(r2["replayed"], true, "{r2}");
    assert_eq!(r2["error"], r1["error"]);

    // operation.query: the outcome and what it made.
    let q = api
        .call("operation.query", json!({"idempotency_key": "k-a"}))
        .unwrap();
    assert_eq!(q["status"], "applied", "{q}");
    assert_eq!(q["durable"], true);
    let id = first["result"]["endpoint_id"].as_str().unwrap();
    assert!(
        q["resources"].to_string().contains(id),
        "the resources name the endpoint: {q}"
    );
    let q = api
        .call("operation.query", json!({"idempotency_key": "k-never"}))
        .unwrap();
    assert_eq!(q["status"], "not_found", "{q}");

    // The quota (4 keys: k-a, k-bad, and the two below): a new key beyond
    // it is `exhausted` and runs nothing; the keys it holds still replay.
    for k in ["k-c", "k-d"] {
        let r = raw(&mut api, "endpoint.create", create(k, k), Some(k));
        assert_eq!(r["ok"], true, "{k}: {r}");
    }
    let r = raw(&mut api, "endpoint.create", create("e", "k-e"), Some("o-7"));
    assert_eq!(r["error"]["code"], "exhausted", "{r}");
    assert!(
        api.call("endpoint.lookup", json!({"external_id": "e"}))
            .is_err()
    );
    let r = raw(&mut api, "endpoint.create", create("a", "k-a"), Some("o-8"));
    assert_eq!(r["replayed"], true, "a held key still replays: {r}");

    // Across a restart: the outcomes are kept.
    drop(api);
    daemon.stop();
    let (daemon, sock) = relay(&dir, 64_800);
    let mut api = Client::connect(&sock).unwrap();
    let r = raw(&mut api, "endpoint.create", create("a", "k-a"), Some("o-9"));
    assert_eq!(r["replayed"], true, "{r}");
    assert_eq!(r["result"], first["result"]);
    let r = raw(
        &mut api,
        "endpoint.create",
        json!({"remote_sdp": "not sdp", "idempotency_key": "k-bad"}),
        Some("o-10"),
    );
    assert_eq!(r["replayed"], true, "a failure too: {r}");
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `external_id`: one live endpoint per id; after a destroy the id names a
/// tombstone, and a new endpoint takes it only by naming the generation it
/// replaces.
#[test]
fn external_ids_live_die_and_are_replaced() {
    let dir = temp_dir("external");
    let (daemon, sock) = relay(&dir, 64_880);
    let mut api = Client::connect(&sock).unwrap();
    let x = json!({"codecs": ["PCMU"], "external_id": "leg-1"});
    let e = api
        .call(
            "endpoint.create",
            json!({"codecs": ["PCMU"], "external_id": "a b/c"}),
        )
        .unwrap_err();
    assert_eq!(e.code(), Some("invalid"), "{e:?}");

    let first = api.call("endpoint.create", x.clone()).unwrap();
    let e = api.call("endpoint.create", x.clone()).unwrap_err();
    assert_eq!(e.code(), Some("conflict"), "a live id: {e:?}");
    let found = api
        .call("endpoint.lookup", json!({"external_id": "leg-1"}))
        .unwrap();
    assert_eq!(found["endpoint_id"], first["endpoint_id"]);

    api.call(
        "endpoint.destroy",
        json!({"endpoint_id": first["endpoint_id"]}),
    )
    .unwrap();
    let tomb = api
        .call("endpoint.lookup", json!({"external_id": "leg-1"}))
        .unwrap();
    assert_eq!(tomb["state_of_id"], "destroyed", "{tomb}");
    let generation = tomb["generation"].as_u64().unwrap();
    assert_eq!(Some(generation), first["generation"].as_u64());

    // Without replaces_generation, or with another: refused.
    let e = api.call("endpoint.create", x.clone()).unwrap_err();
    assert_eq!(e.code(), Some("conflict"), "{e:?}");
    let mut wrong = x.clone();
    wrong["replaces_generation"] = json!(generation + 7);
    assert_eq!(
        api.call("endpoint.create", wrong).unwrap_err().code(),
        Some("conflict")
    );
    let mut right = x.clone();
    right["replaces_generation"] = json!(generation);
    let second = api.call("endpoint.create", right.clone()).unwrap();
    assert_ne!(second["endpoint_id"], first["endpoint_id"]);
    assert!(second["generation"].as_u64().unwrap() > generation);
    // Now live again: the same replacement is refused (a live id).
    assert_eq!(
        api.call("endpoint.create", right).unwrap_err().code(),
        Some("conflict")
    );
    // A restart keeps both: the live one found, the tombstone's id gone
    // from the lookup (the live one has the name).
    drop(api);
    daemon.stop();
    let (daemon, sock) = relay(&dir, 64_880);
    let mut api = Client::connect(&sock).unwrap();
    let found = api
        .call("endpoint.lookup", json!({"external_id": "leg-1"}))
        .unwrap();
    assert_eq!(found["endpoint_id"], second["endpoint_id"], "{found}");
    drop(api);
    daemon.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
