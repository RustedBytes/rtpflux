//! A call moved into the XDP fast path and back out, with the kernel's flow
//! table replaced by one in memory: the workers' offload decisions, the
//! offload thread, and the kernel's counters reaching `query`.

use super::offload::tests::{Net, Table};
use super::*;
use rtpflux_xdp_common::FlowStats;
use std::time::{Duration, Instant};

/// A relay on port block `block` (64 ports from 37 900, a range no other
/// test uses): fixed per test, as test runners may run each test in a
/// process of its own, in parallel.
fn relay(table: &Table, block: u16) -> Relay {
    relay_with(table, 1, block)
}

fn relay_with(table: &Table, workers: usize, block: u16) -> Relay {
    crate::test_logging::init();
    // Blocks from 20 on: 16 900 and up (37 900's would run into others).
    let min = match block.checked_sub(20) {
        Some(b) => 16_900 + 64 * b,
        None => 37_900 + 64 * block,
    };
    let max = min + 63;
    let config = Config::from_toml(&format!(
        r#"
        [[interface]]
        name = "lo"
        address = "127.0.0.1"
        [ports]
        min = {min}
        max = {max}
        [sessions]
        max = 8
        [runtime]
        workers = {workers}
        [xdp]
        devices = ["lo"]
        "#
    ))
    .unwrap();
    Relay::start_with(
        &config,
        Some((Box::new(table.clone()), Box::new(Net))),
        Vec::new(),
        crate::dtls::Identity::generate().unwrap(),
    )
    .unwrap()
}

fn endpoint() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s
}

fn side(rtp: SocketAddr) -> Side {
    Side {
        interface: InterfaceId::new(0),
        rtp: Some(rtp),
        rtcp: None,
        learning: Learning::Off,
        strict_source: false,
        handover: false,
        unidirectional: false,
        srtp: Srtp::default(),
        rtcp_mux: false,
        ice: None,
        dtls: None,
        dtmf: None,
        transcode: None,
        opaque: false,
        dtmf_xcode: None,
        repack: None,
    }
}

/// Wait until `cond` holds (up to 5 s).
fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_settled_call_is_offloaded_counted_and_taken_back() {
    let table = Table::default();
    let mut r = relay(&table, 0);
    let (a, b) = (endpoint(), endpoint());
    let ports = r
        .create_call(side(a.local_addr().unwrap()), side(b.local_addr().unwrap()))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
    for _ in 0..12 {
        a.send_to(&pkt, ports.a).unwrap();
        b.recv(&mut buf).unwrap();
        b.send_to(&pkt, ports.b).unwrap();
        a.recv(&mut buf).unwrap();
    }
    // Both directions are settled and have carried traffic: the next sweep
    // moves them into the (fake) kernel.
    until("the flows", || table.0.lock().unwrap().flows.len() == 2);
    // The kernel relays 100 packets from A; its counters reach query.
    let before = r.query(ports.id).unwrap()[0].packets;
    {
        let mut t = table.0.lock().unwrap();
        let key = *t
            .flows
            .keys()
            .find(|k| k.src_port == a.local_addr().unwrap().port().to_be())
            .unwrap();
        t.stats.insert(
            key,
            FlowStats {
                packets: 100,
                bytes: 100 * (rtpflux_xdp_common::headers_len(&key) as u64 + 4),
                last_ns: 0,
            },
        );
    }
    until("the kernel's packets in query", || {
        r.query(ports.id).unwrap()[0].packets == before + 100
    });
    // Blocking stays in the kernel: A's flow drops, B's still relays.
    let a_port = a.local_addr().unwrap().port().to_be();
    let flags_of = |from: u16| {
        let t = table.0.lock().unwrap();
        t.flows
            .iter()
            .find(|(k, _)| k.src_port == from)
            .map(|(_, a)| a.flags)
    };
    let b_port = b.local_addr().unwrap().port().to_be();
    r.block(ports.id, CallLeg::A, Blocked::Media, true).unwrap();
    until("A's flow dropping", || {
        flags_of(a_port) == Some(rtpflux_xdp_common::flags::DROP)
    });
    assert_eq!(flags_of(b_port), Some(0));
    r.block(ports.id, CallLeg::A, Blocked::Media, false)
        .unwrap();
    until("A's flow relaying again", || flags_of(a_port) == Some(0));
    // An announcement to A holds B's media back: B's flow drops.
    let playing = Playing {
        codes: vec![0xff; 8000].into(),
        pt: Pt::PCMU,
        repeat: 1,
        skip: 0,
        limit: None,
    };
    r.play(ports.id, CallLeg::A, Some(playing)).unwrap();
    until("B's flow dropping", || {
        flags_of(b_port) == Some(rtpflux_xdp_common::flags::DROP)
    });
    assert_eq!(flags_of(a_port), Some(0));
    r.play(ports.id, CallLeg::A, None).unwrap();
    until("B's flow relaying again", || flags_of(b_port) == Some(0));
    r.delete_call(ports.id).unwrap();
    until("the flows removed", || {
        table.0.lock().unwrap().flows.is_empty()
    });
}

#[test]
fn errors_and_credentials_print_safely() {
    let cases: [(RelayError, &str); 7] = [
        (
            RelayError::UnknownInterface(InterfaceId::new(3)),
            "no interface with index 3",
        ),
        (RelayError::PortsExhausted, "no free media ports"),
        (
            RelayError::DescriptorsExhausted,
            "no free file descriptors for media sockets",
        ),
        (RelayError::Busy, "worker queue full"),
        (std::io::Error::other("disk on fire").into(), "disk on fire"),
        (nix::Error::EAGAIN.into(), "EAGAIN: Try again"),
        (
            RelayError::Xdp(rtpflux_xdp::loader::Error::Missing("RTPFLUX_FLOWS")),
            "XDP: ",
        ),
    ];
    for (e, text) in cases {
        assert!(e.to_string().starts_with(text), "{e}");
    }
    let creds = IceCreds {
        ufrag: *b"abcdEFGH",
        pwd: *b"0123456789abcdefghijklmn",
        lite: true,
    };
    let shown = format!("{creds:?}");
    assert_eq!(shown, "IceCreds(abcdEFGH, ..)");
    assert!(!shown.contains("0123"), "never the password");
}

#[test]
fn a_call_with_dtmf_detection_is_offloaded_with_its_events_going_up() {
    let table = Table::default();
    let mut r = relay(&table, 1);
    let (a, b) = (endpoint(), endpoint());
    let with_dtmf = |s: Side| Side {
        dtmf: Some((Pt::new(101).unwrap(), 8000)),
        ..s
    };
    let ports = r
        .create_call(
            with_dtmf(side(a.local_addr().unwrap())),
            side(b.local_addr().unwrap()),
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
    for _ in 0..12 {
        a.send_to(&pkt, ports.a).unwrap();
        b.recv(&mut buf).unwrap();
        b.send_to(&pkt, ports.b).unwrap();
        a.recv(&mut buf).unwrap();
    }
    until("the flows", || table.0.lock().unwrap().flows.len() == 2);
    let a_port = a.local_addr().unwrap().port().to_be();
    let t = table.0.lock().unwrap();
    let (_, from_a) = t.flows.iter().find(|(k, _)| k.src_port == a_port).unwrap();
    assert_eq!(
        (from_a.flags, from_a.event_pt),
        (rtpflux_xdp_common::flags::EVENTS_UP, 101)
    );
    let (_, from_b) = t.flows.iter().find(|(k, _)| k.src_port != a_port).unwrap();
    assert_eq!(from_b.flags, 0, "B has no detection");
    drop(t);
    r.delete_call(ports.id).unwrap();
}

#[test]
fn a_recorded_call_stays_in_the_kernel_and_its_samples_reach_the_pcap() {
    use rtpflux_xdp_common::{flags, record_layout as rl};
    let table = Table::default();
    let mut r = relay(&table, 2);
    let (a, b) = (endpoint(), endpoint());
    let ports = r
        .create_call(side(a.local_addr().unwrap()), side(b.local_addr().unwrap()))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
    for _ in 0..12 {
        a.send_to(&pkt, ports.a).unwrap();
        b.recv(&mut buf).unwrap();
        b.send_to(&pkt, ports.b).unwrap();
        a.recv(&mut buf).unwrap();
    }
    until("the flows", || table.0.lock().unwrap().flows.len() == 2);
    let dir = std::env::temp_dir().join(format!("rtpflux-xdp-rec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("call.pcap");
    r.record(
        ports.id,
        Some(crate::recording::Spec {
            path: path.clone(),
            conversion: None,
        }),
    )
    .unwrap();
    until("both flows recording", || {
        let t = table.0.lock().unwrap();
        t.flows.len() == 2 && t.flows.values().all(|a| a.flags & flags::RECORD != 0)
    });
    // The kernel relays a datagram from A and copies it into the ring.
    let key = {
        let a_port = a.local_addr().unwrap().port().to_be();
        let t = table.0.lock().unwrap();
        *t.flows.keys().find(|k| k.src_port == a_port).unwrap()
    };
    let mut sample = vec![0u8; rl::SIZE];
    sample[..16].copy_from_slice(&key.src_addr);
    sample[16..32].copy_from_slice(&key.dst_addr);
    sample[32..34].copy_from_slice(&key.src_port.to_ne_bytes());
    sample[34..36].copy_from_slice(&key.dst_port.to_ne_bytes());
    sample[rl::LEN..rl::LEN + 2].copy_from_slice(&16u16.to_ne_bytes());
    sample[rl::DATA..rl::DATA + 16].copy_from_slice(&pkt);
    table.0.lock().unwrap().records.push(sample);
    // Stopping writes the recording out; the flows stop copying.
    let pcap_len = |p: &std::path::Path| std::fs::metadata(p).map_or(0, |m| m.len());
    until("the sample recorded", || {
        if table.0.lock().unwrap().records.is_empty() {
            r.record(ports.id, None).unwrap();
        }
        pcap_len(&path) >= 24 + 16 + 28 + 16
    });
    until("the flows no longer recording", || {
        let t = table.0.lock().unwrap();
        t.flows.values().all(|a| a.flags & flags::RECORD == 0)
    });
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.ends_with(&pkt), "the payload is the last record's");
    r.delete_call(ports.id).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datagrams_received_through_af_xdp_are_relayed_like_socket_ones() {
    use super::xsk::tests::FakeSource;
    use rtpflux_xdp::testframe::{Spec, build};
    crate::test_logging::init();
    let config = Config::from_toml(
        r#"
        [[interface]]
        name = "lo"
        address = "127.0.0.1"
        [ports]
        min = 39500
        max = 39563
        [sessions]
        max = 8
        [runtime]
        workers = 2
        "#,
    )
    .unwrap();
    let (source, frames, signal) = FakeSource::new();
    let identity = crate::dtls::Identity::generate().unwrap();
    let mut r = Relay::start_with(&config, None, vec![Box::new(source)], identity).unwrap();
    let (a, b) = (endpoint(), endpoint());
    let mut buf = [0u8; 2048];
    // Two calls, one on each worker.
    for _ in 0..2 {
        let ports = r
            .create_call(side(a.local_addr().unwrap()), side(b.local_addr().unwrap()))
            .unwrap();
        std::thread::sleep(Duration::from_millis(30));
        let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 1, 2, 3, 4];
        let frame = build(&Spec {
            src: a.local_addr().unwrap().ip(),
            dst: ports.a.ip(),
            sport: a.local_addr().unwrap().port(),
            dport: ports.a.port(),
            ttl: 64,
            udp_checksum: true,
            payload: &pkt,
        });
        frames.lock().unwrap().push(frame);
        signal.write(1).unwrap();
        // Relayed to B from the call's B-side port, as from the socket.
        let (n, from) = b.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &pkt);
        assert_eq!(from, ports.b);
        // And B's answer, through the socket, reaches A (A is latched).
        b.send_to(&pkt, ports.b).unwrap();
        let (n, from) = a.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&pkt[..], ports.a));
        r.delete_call(ports.id).unwrap();
    }
}

#[test]
fn an_empty_datagram_is_dropped_and_the_worker_keeps_relaying() {
    let table = Table::default();
    let mut r = relay(&table, 3);
    let (a, b) = (endpoint(), endpoint());
    let ports = r
        .create_call(side(a.local_addr().unwrap()), side(b.local_addr().unwrap()))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    // Legal UDP: zero octets of payload, on both ports of side A.
    a.send_to(&[], ports.a).unwrap();
    a.send_to(&[], SocketAddr::new(ports.a.ip(), ports.a.port() + 1))
        .unwrap();
    let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 1, 2, 3, 4];
    a.send_to(&pkt, ports.a).unwrap();
    let mut buf = [0u8; 2048];
    let n = b.recv(&mut buf).expect("the worker still relays");
    assert_eq!(&buf[..n], &pkt);
    r.delete_call(ports.id).unwrap();
}

#[test]
fn announcements_continue_one_stream() {
    let table = Table::default();
    let mut r = relay(&table, 4);
    let (a, b) = (endpoint(), endpoint());
    let ports = r
        .create_call(side(a.local_addr().unwrap()), side(b.local_addr().unwrap()))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let play = || Playing {
        codes: vec![0xff; 2 * 160].into(),
        pt: Pt::PCMU,
        repeat: 1,
        skip: 0,
        limit: None,
    };
    // (marker, sequence number, SSRC) of the packets of one announcement.
    let heard = |n: usize| -> Vec<(bool, u16, u32)> {
        let mut buf = [0u8; 2048];
        (0..n)
            .map(|_| {
                let len = a.recv(&mut buf).expect("announcement packet");
                assert_eq!(len, 172);
                (
                    buf[1] & 0x80 != 0,
                    u16::from_be_bytes([buf[2], buf[3]]),
                    u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
                )
            })
            .collect()
    };
    r.play(ports.id, CallLeg::A, Some(play())).unwrap();
    let first = heard(2);
    std::thread::sleep(Duration::from_millis(100));
    r.play(ports.id, CallLeg::A, Some(play())).unwrap();
    let second = heard(2);
    let (ssrc, seq) = (first[0].2, first[0].1);
    assert!(first[0].0 && !first[1].0, "{first:?}");
    assert!(second[0].0, "each announcement starts with the marker bit");
    assert!(
        [first[1], second[0], second[1]]
            .iter()
            .zip(1u16..)
            .all(|(p, i)| p.2 == ssrc && p.1 == seq.wrapping_add(i)),
        "one SSRC, sequence numbers going on: {first:?} {second:?}"
    );
    r.delete_call(ports.id).unwrap();
}

#[test]
fn a_deleted_bundle_member_gets_no_more_media() {
    let table = Table::default();
    let mut r = relay(&table, 5);
    let (caller, callee, member_callee) = (endpoint(), endpoint(), endpoint());
    // A primary and a member sharing the primary's side-A port; payload
    // type 8 is the member's.
    let primary = r
        .create_call(
            side(caller.local_addr().unwrap()),
            side(callee.local_addr().unwrap()),
        )
        .unwrap();
    let member = r
        .create_call_near(
            side(caller.local_addr().unwrap()),
            side(member_callee.local_addr().unwrap()),
            Some(primary.id),
        )
        .unwrap();
    assert!(
        r.bundle(
            primary.id,
            &[(primary.id, vec![Pt::PCMU]), (member.id, vec![Pt::PCMA])]
        )
        .unwrap()
    );
    std::thread::sleep(Duration::from_millis(50));
    let pkt = |pt: u8| [0x80, pt, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 1, 2, 3, 4];
    let mut buf = [0u8; 2048];
    caller.send_to(&pkt(8), primary.a).unwrap();
    assert_eq!(
        member_callee.recv(&mut buf).unwrap(),
        16,
        "sorted into the member"
    );
    // The member ends; a new call gets ports (perhaps the member's).
    r.delete_call(member.id).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let newcomer = endpoint();
    let newcall = r
        .create_call(
            side(endpoint().local_addr().unwrap()),
            side(newcomer.local_addr().unwrap()),
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    // Payload type 8 on the shared port is the primary's own again.
    caller.send_to(&pkt(8), primary.a).unwrap();
    assert_eq!(callee.recv(&mut buf).unwrap(), 16, "the primary's own leg");
    newcomer
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(
        newcomer.recv(&mut buf).is_err(),
        "nothing leaks into the new call"
    );
    for id in [primary.id, newcall.id] {
        r.delete_call(id).unwrap();
    }
}

#[test]
fn a_payload_type_no_bundle_member_has_is_dropped() {
    let table = Table::default();
    let mut r = relay(&table, 6);
    let (caller, callee, member_callee) = (endpoint(), endpoint(), endpoint());
    let primary = r
        .create_call(
            side(caller.local_addr().unwrap()),
            side(callee.local_addr().unwrap()),
        )
        .unwrap();
    let member = r
        .create_call_near(
            side(caller.local_addr().unwrap()),
            side(member_callee.local_addr().unwrap()),
            Some(primary.id),
        )
        .unwrap();
    assert!(
        r.bundle(
            primary.id,
            &[(primary.id, vec![Pt::PCMU]), (member.id, vec![Pt::PCMA])]
        )
        .unwrap()
    );
    std::thread::sleep(Duration::from_millis(50));
    let pkt = |pt: u8| [0x80, pt, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 1, 2, 3, 4];
    let mut buf = [0u8; 2048];
    for s in [&callee, &member_callee] {
        s.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
    }
    // Payload type 111: no section of the group negotiated it.
    caller.send_to(&pkt(111), primary.a).unwrap();
    assert!(callee.recv(&mut buf).is_err(), "not handed to the primary");
    assert!(member_callee.recv(&mut buf).is_err(), "nor to the member");
    // The group's own types are sorted as before.
    caller.send_to(&pkt(0), primary.a).unwrap();
    assert_eq!(callee.recv(&mut buf).unwrap(), 16);
    caller.send_to(&pkt(8), primary.a).unwrap();
    assert_eq!(member_callee.recv(&mut buf).unwrap(), 16);
    for id in [primary.id, member.id] {
        r.delete_call(id).unwrap();
    }
}

#[test]
fn a_full_worker_hands_new_calls_to_another() {
    crate::test_logging::init();
    // Two workers of 4 port pairs: two calls each. Every pair is needed,
    // so the ports are outside the ephemeral range (32768-60999), where
    // another test's socket bound to port 0 could take one.
    let config = Config::from_toml(
        r#"
        [[interface]]
        name = "lo"
        address = "127.0.0.1"
        [ports]
        min = 61000
        max = 61015
        [sessions]
        max = 4
        [runtime]
        workers = 2
        "#,
    )
    .unwrap();
    let identity = crate::dtls::Identity::generate().unwrap();
    let mut r = Relay::start_with(&config, None, Vec::new(), identity).unwrap();
    let s = || side(endpoint().local_addr().unwrap());
    let first = r.create_call(s(), s()).unwrap(); // worker 0
    let second = r.create_call(s(), s()).unwrap(); // worker 1
    let third = r.create_call_near(s(), s(), Some(first.id)).unwrap(); // worker 0, now full
    // Worker 0's turn, but it is full: worker 1 takes the call.
    let fourth = r.create_call(s(), s()).unwrap();
    // All four ports pairs in use on both: now nothing is left.
    assert!(matches!(
        r.create_call(s(), s()),
        Err(RelayError::PortsExhausted)
    ));
    for c in [first, second, third, fourth] {
        r.delete_call(c.id).unwrap();
    }
}

/// `unidirectional`: a call whose media flows one way (the silent side's
/// address settled, from its SDP) enters the fast path; without the flag it
/// waits for media both ways.
#[test]
fn one_way_media_is_offloaded_with_unidirectional() {
    for unidirectional in [false, true] {
        let table = Table::default();
        let mut r = relay(&table, if unidirectional { 11 } else { 7 });
        let (a, b) = (endpoint(), endpoint());
        let ports = r
            .create_call(
                Side {
                    unidirectional,
                    ..side(a.local_addr().unwrap())
                },
                side(b.local_addr().unwrap()),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let mut buf = [0u8; 2048];
        let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
        for _ in 0..12 {
            a.send_to(&pkt, ports.a).unwrap();
            b.recv(&mut buf).unwrap();
        }
        if unidirectional {
            until("the flows", || table.0.lock().unwrap().flows.len() == 2);
        } else {
            std::thread::sleep(Duration::from_millis(1500));
            assert!(table.0.lock().unwrap().flows.is_empty(), "both ways needed");
        }
        r.delete_call(ports.id).unwrap();
        drop(r);
    }
}

/// Two calls on one worker, one party of each `connect`ed: once settled,
/// the call pair enters the fast path, the connected parties' flows going
/// to each other and those of the parties left behind dropping.
#[test]
fn connected_calls_are_offloaded() {
    let table = Table::default();
    let mut relay = relay(&table, 8);
    let (alice, bob, carol, dave) = (endpoint(), endpoint(), endpoint(), endpoint());
    let addr = |s: &UdpSocket| s.local_addr().unwrap();
    let one = relay
        .create_call(side(addr(&alice)), side(addr(&bob)))
        .unwrap();
    let two = relay
        .create_call(side(addr(&carol)), side(addr(&dave)))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        relay
            .connect((one.id, CallLeg::A), (two.id, CallLeg::B), [None, None])
            .unwrap()
    );
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
    for _ in 0..12 {
        alice.send_to(&pkt, one.a).unwrap();
        dave.recv(&mut buf).unwrap();
        dave.send_to(&pkt, two.b).unwrap();
        alice.recv(&mut buf).unwrap();
    }
    until("the four flows", || {
        table.0.lock().unwrap().flows.len() == 4
    });
    let flows = table.0.lock().unwrap();
    let drops = flows
        .flows
        .values()
        .filter(|f| f.flags & rtpflux_xdp_common::flags::DROP != 0)
        .count();
    assert_eq!(drops, 2, "B and C are dropped in the kernel");
    drop(flows);
    // The second call ends: the first leaves the kernel (its flow went to
    // a port that is gone), and comes back with both its parties detached:
    // two flows, both dropping.
    relay.delete_call(two.id).unwrap();
    until("only the first call's flows, dropping", || {
        let t = table.0.lock().unwrap();
        t.flows.len() == 2
            && t.flows
                .values()
                .all(|f| f.flags & rtpflux_xdp_common::flags::DROP != 0)
    });
    relay.delete_call(one.id).unwrap();
    until("the flows removed", || {
        table.0.lock().unwrap().flows.is_empty()
    });
}

/// The same with the two calls on two workers: each publishes its
/// connected leg for the other, and both enter the fast path; when one call
/// ends, the other leaves it.
#[test]
fn calls_connected_across_workers_are_offloaded() {
    let table = Table::default();
    let mut relay = relay_with(&table, 2, 10);
    let (alice, bob, carol, dave) = (endpoint(), endpoint(), endpoint(), endpoint());
    let addr = |s: &UdpSocket| s.local_addr().unwrap();
    let one = relay
        .create_call(side(addr(&alice)), side(addr(&bob)))
        .unwrap();
    let two = relay
        .create_call(side(addr(&carol)), side(addr(&dave)))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        relay
            .connect((one.id, CallLeg::A), (two.id, CallLeg::B), [None, None])
            .unwrap()
    );
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    let pkt = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
    for _ in 0..12 {
        alice.send_to(&pkt, one.a).unwrap();
        dave.recv(&mut buf).unwrap();
        dave.send_to(&pkt, two.b).unwrap();
        alice.recv(&mut buf).unwrap();
    }
    until("the four flows", || {
        table.0.lock().unwrap().flows.len() == 4
    });
    // The second call ends: the first leaves the kernel (its flow went to
    // a port that is gone), and comes back with both its parties detached:
    // two flows, both dropping.
    relay.delete_call(two.id).unwrap();
    until("only the first call's flows, dropping", || {
        let t = table.0.lock().unwrap();
        t.flows.len() == 2
            && t.flows
                .values()
                .all(|f| f.flags & rtpflux_xdp_common::flags::DROP != 0)
    });
    relay.delete_call(one.id).unwrap();
    until("the flows removed", || {
        table.0.lock().unwrap().flows.is_empty()
    });
}

#[test]
fn a_side_never_bound_has_ports_but_no_sockets_and_the_budget_holds() {
    let table = Table::default();
    let mut r = relay(&table, 9);
    let peer = endpoint();
    let hidden = Side {
        rtp: None,
        ..side(peer.local_addr().unwrap())
    };
    let one = r
        .create_call_bound(
            side(peer.local_addr().unwrap()),
            hidden,
            None,
            [true, false],
        )
        .unwrap();
    assert_eq!(r.sockets(), (2, None), "two sockets, side A's");
    assert!(UdpSocket::bind(one.a).is_err(), "side A's port is bound");
    assert!(UdpSocket::bind(one.b).is_ok(), "side B's is not");
    // Past the budget: refused, and the ports are not lost.
    r.set_socket_budget(Some(4));
    let both = || side(peer.local_addr().unwrap());
    assert!(matches!(
        r.create_call(both(), both()),
        Err(RelayError::DescriptorsExhausted)
    ));
    let two = r
        .create_call_bound(both(), hidden, None, [true, false])
        .unwrap();
    assert_eq!(r.sockets(), (4, Some(4)));
    assert!(matches!(
        r.create_call_bound(both(), hidden, None, [true, false]),
        Err(RelayError::DescriptorsExhausted)
    ));
    // Ended calls give their sockets back.
    assert!(r.delete_call(one.id).unwrap());
    assert!(r.delete_call(two.id).unwrap());
    until("the sockets given back", || {
        r.take_ended();
        r.sockets().0 == 0
    });
    let again = r.create_call(both(), both()).unwrap();
    assert_eq!(r.sockets(), (4, Some(4)));
    // A restored call binds only what it bound before.
    assert!(r.delete_call(again.id).unwrap());
    until("the sockets given back", || {
        r.take_ended();
        r.sockets().0 == 0
    });
    let restored = r
        .restore_call_bound(
            both(),
            hidden,
            (again.a.port(), again.b.port()),
            [false, true],
        )
        .unwrap();
    assert_eq!(restored.a.port(), again.a.port());
    assert_eq!(r.sockets().0, 2);
    assert!(UdpSocket::bind(restored.a).is_ok(), "side A's is not bound");
}

const PKT: [u8; 16] = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 9, 9, 9, 9];
fn ad(s: &UdpSocket) -> SocketAddr {
    s.local_addr().unwrap()
}

fn connected_flow_follows(workers: usize, block: u16) {
    let table = Table::default();
    let mut relay = relay_with(&table, workers, block);
    let (alice, bob, carol, dave, dave2) =
        (endpoint(), endpoint(), endpoint(), endpoint(), endpoint());
    let one = relay.create_call(side(ad(&alice)), side(ad(&bob))).unwrap();
    let two = relay
        .create_call(side(ad(&carol)), side(ad(&dave)))
        .unwrap();
    relay
        .connect((one.id, CallLeg::A), (two.id, CallLeg::B), [None, None])
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let mut buf = [0u8; 2048];
    for _ in 0..12 {
        alice.send_to(&PKT, one.a).unwrap();
        dave.recv(&mut buf).unwrap();
        dave.send_to(&PKT, two.b).unwrap();
        alice.recv(&mut buf).unwrap();
    }
    until("four flows", || table.0.lock().unwrap().flows.len() == 4);
    relay
        .update_side(two.id, CallLeg::B, &side(ad(&dave2)))
        .unwrap();
    std::thread::sleep(Duration::from_secs(4));
    let t = table.0.lock().unwrap();
    let port = t
        .flows
        .iter()
        .find(|(k, _)| k.src_port == ad(&alice).port().to_be())
        .map(|(_, a)| u16::from_be(a.new_dst_port));
    assert!(
        port.is_none() || port == Some(ad(&dave2).port()),
        "alice's kernel flow still goes to {port:?} (old {}), new is {}",
        ad(&dave).port(),
        ad(&dave2).port()
    );
}
#[test]
fn a_connected_flow_follows_the_peer() {
    connected_flow_follows(1, 20);
}
#[test]
fn a_connected_flow_follows_the_peer_across_workers() {
    connected_flow_follows(2, 21);
}

#[test]
fn an_announcement_holds_back_a_connected_peer() {
    let table = Table::default();
    let mut relay = relay(&table, 22);
    let (alice, bob, carol, dave) = (endpoint(), endpoint(), endpoint(), endpoint());
    let one = relay.create_call(side(ad(&alice)), side(ad(&bob))).unwrap();
    let two = relay
        .create_call(side(ad(&carol)), side(ad(&dave)))
        .unwrap();
    relay
        .connect((one.id, CallLeg::A), (two.id, CallLeg::B), [None, None])
        .unwrap();
    relay
        .play(
            one.id,
            CallLeg::A,
            Some(Playing {
                codes: vec![0xff; 8000].into(),
                pt: Pt::PCMU,
                repeat: 1,
                skip: 0,
                limit: None,
            }),
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    for _ in 0..5 {
        dave.send_to(&PKT, two.b).unwrap();
    }
    std::thread::sleep(Duration::from_millis(200));
    alice
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut buf = [0u8; 2048];
    let (mut live, mut played) = (0, 0);
    let end = Instant::now() + Duration::from_millis(300);
    while Instant::now() < end {
        if let Ok(n) = alice.recv(&mut buf) {
            if n == 16 { live += 1 } else { played += 1 }
        }
    }
    assert_eq!(
        live, 0,
        "live packets mixed with {played} announcement packets"
    );
}

#[test]
fn a_video_tap_ends_with_its_call() {
    let table = Table::default();
    let mut relay = relay(&table, 23);
    let (a, b) = (endpoint(), endpoint());
    let one = relay.create_call(side(ad(&a)), side(ad(&b))).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    relay
        .video_tap(
            (one.id, CallLeg::A),
            Some(VideoTap {
                tx,
                key: 77,
                rtp: true,
                feedback: false,
                dropped: Arc::default(),
            }),
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    relay.delete_call(one.id).unwrap();
    assert!(!relay.video_tap((one.id, CallLeg::A), None).unwrap());
    std::thread::sleep(Duration::from_millis(200));
    let mut got = None;
    for _ in 0..40 {
        let c = relay.create_call(side(ad(&a)), side(ad(&b))).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        if c.a.port() == one.a.port() {
            got = Some(c);
            break;
        }
        relay.delete_call(c.id).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    let c = got.expect("port reused");
    a.send_to(&PKT, c.a).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        rx.try_recv().is_err(),
        "the new call's RTP went to the old call's router tap"
    );
}

#[test]
fn a_failed_flow_update_brings_the_call_back() {
    let table = Table::default();
    let mut r = relay(&table, 24);
    let (a, b) = (endpoint(), endpoint());
    let ports = r.create_call(side(ad(&a)), side(ad(&b))).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    for _ in 0..12 {
        a.send_to(&PKT, ports.a).unwrap();
        b.recv(&mut buf).unwrap();
        b.send_to(&PKT, ports.b).unwrap();
        a.recv(&mut buf).unwrap();
    }
    until("flows", || table.0.lock().unwrap().flows.len() == 2);
    std::thread::sleep(Duration::from_millis(200));
    table.0.lock().unwrap().fail_at = Some(0);
    r.block(ports.id, CallLeg::A, Blocked::Media, true).unwrap();
    until("removed", || table.0.lock().unwrap().flows.is_empty());
    table.0.lock().unwrap().fail_at = None;
    std::thread::sleep(Duration::from_millis(200));
    assert!(!r.query(ports.id).unwrap()[0].in_kernel);
}

#[test]
fn dtmf_silence_ends_when_security_is_removed() {
    use super::dtmf_security::{DtmfSecurity, Mode, Plan};
    let table = Table::default();
    let mut r = relay(&table, 25);
    let (a, b) = (endpoint(), endpoint());
    let mut sa = side(ad(&a));
    sa.dtmf = Some((Pt::new(101).unwrap(), 8000));
    let ports = r.create_call(sa, side(ad(&b))).unwrap();
    let sec = DtmfSecurity {
        plan: Plan {
            mode: Mode::Silence,
            volume: 10,
            tone_hz: 400,
            ..Plan::default()
        },
        listener_audio: Some((Pt::PCMU, Codec::Pcmu)),
        listener_events: None,
        own_audio: None,
    };
    r.secure_dtmf(ports.id, CallLeg::A, Some(sec)).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let ev = |seq: u8, end: bool| {
        [
            0x80,
            101,
            0,
            seq,
            0,
            0,
            0,
            9,
            0,
            0,
            0,
            7,
            5,
            if end { 0x8a } else { 10 },
            0,
            160,
        ]
    };
    a.send_to(&ev(1, false), ports.a).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    r.secure_dtmf(ports.id, CallLeg::A, None).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    for s in 2..5 {
        a.send_to(&ev(s, true), ports.a).unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));
    a.send_to(&PKT, ports.a).unwrap();
    b.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let end = Instant::now() + Duration::from_secs(4);
    let (mut live, mut tone) = (0, 0);
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        if let Ok(n) = b.recv(&mut buf) {
            if n == 16 && buf[1] == 0 {
                live += 1;
                break;
            }
            tone += 1;
        }
    }
    assert_eq!(
        live, 1,
        "A's audio still held back 3 s after the key ended; {tone} silence packets"
    );
}

#[test]
fn a_reinvite_keeps_the_connections_conversion() {
    let table = Table::default();
    let mut relay = relay(&table, 26);
    let (alice, bob, carol, dave) = (endpoint(), endpoint(), endpoint(), endpoint());
    let one = relay.create_call(side(ad(&alice)), side(ad(&bob))).unwrap();
    let two = relay
        .create_call(side(ad(&carol)), side(ad(&dave)))
        .unwrap();
    let (u, l) = ((Pt::PCMU, Codec::Pcmu), (Pt::PCMA, Codec::Pcma));
    let t = |from, to| {
        Some(Transcode {
            from,
            to,
            bitrate: None,
            denoise: false,
        })
    };
    relay
        .connect(
            (one.id, CallLeg::A),
            (two.id, CallLeg::B),
            [t(u, l), t(l, u)],
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut buf = [0u8; 2048];
    alice.send_to(&PKT, one.a).unwrap();
    dave.recv(&mut buf).unwrap();
    assert_eq!(buf[1], 8, "converted");
    relay
        .update_side(one.id, CallLeg::A, &side(ad(&alice)))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    alice.send_to(&PKT, one.a).unwrap();
    dave.recv(&mut buf).unwrap();
    assert_eq!(buf[1], 8, "still converted after a re-INVITE");
}

#[test]
fn a_listener_served_by_the_kernel_stays() {
    let table = Table::default();
    let config = Config::from_toml(
        "[[interface]]\nname=\"lo\"\naddress=\"127.0.0.1\"\n[ports]\nmin=17700\nmax=17763\n[sessions]\nmax=8\ntimeout=4\n[runtime]\nworkers=1\n[xdp]\ndevices=[\"lo\"]\n").unwrap();
    let mut relay = Relay::start_with(
        &config,
        Some((Box::new(table.clone()), Box::new(Net))),
        Vec::new(),
        crate::dtls::Identity::generate().unwrap(),
    )
    .unwrap();
    let (alice, bob, carol, dave) = (endpoint(), endpoint(), endpoint(), endpoint());
    let one = relay.create_call(side(ad(&alice)), side(ad(&bob))).unwrap();
    let two = relay
        .create_call(side(ad(&carol)), side(ad(&dave)))
        .unwrap();
    relay
        .connect((one.id, CallLeg::A), (two.id, CallLeg::B), [None, None])
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let mut buf = [0u8; 2048];
    for _ in 0..12 {
        alice.send_to(&PKT, one.a).unwrap();
        dave.recv(&mut buf).unwrap();
        dave.send_to(&PKT, two.b).unwrap();
        alice.recv(&mut buf).unwrap();
    }
    until("four flows", || table.0.lock().unwrap().flows.len() == 4);
    let mut n = 0;
    for _ in 0..16 {
        n += 25;
        let mut t = table.0.lock().unwrap();
        if let Some(key) = t
            .flows
            .keys()
            .find(|k| k.src_port == ad(&alice).port().to_be())
            .copied()
        {
            t.stats.insert(
                key,
                FlowStats {
                    packets: n,
                    bytes: n * 214,
                    last_ns: 0,
                },
            );
        }
        drop(t);
        std::thread::sleep(Duration::from_millis(500));
    }
    let ended = relay.take_ended();
    assert!(
        ended.is_empty(),
        "ended {ended:?}, one {:?} two {:?}",
        one.id,
        two.id
    );
}

#[test]
fn an_event_whose_end_is_lost_ends() {
    let table = Table::default();
    let mut r = relay(&table, 27);
    let (a, b) = (endpoint(), endpoint());
    let mut sa = side(ad(&a));
    sa.dtmf = Some((Pt::new(101).unwrap(), 8000));
    sa.dtmf_xcode = Some(DtmfXcode {
        to_inband: Some((Pt::PCMU, Codec::Pcmu)),
        to_events: None,
        audio: None,
    });
    let ports = r.create_call(sa, side(ad(&b))).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    a.send_to(
        &[0x80, 101, 0, 1, 0, 0, 0, 9, 0, 0, 0, 7, 5, 10, 0, 160],
        ports.a,
    )
    .unwrap();
    // The ends are lost; audio goes on.
    std::thread::sleep(Duration::from_millis(100));
    b.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let mut buf = [0u8; 2048];
    let (mut live, mut tone) = (0, 0);
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        a.send_to(&PKT, ports.a).unwrap();
        if let Ok(n) = b.recv(&mut buf) {
            if n == 16 { live += 1 } else { tone += 1 }
        }
    }
    assert!(live > 0, "no audio of A in 5 s; {tone} tone packets");
}

fn fps(s: &str) -> [Option<Fingerprint>; MAX_FINGERPRINTS] {
    let mut o = [None; MAX_FINGERPRINTS];
    o[0] = Some(Fingerprint::parse(s.as_bytes()).unwrap());
    o
}

/// The peer's association run against the relay for up to `secs`, each
/// datagram delayed `delay` each way; whether it keyed.
fn drive(
    s: &UdpSocket,
    relay: SocketAddr,
    a: &mut Option<crate::dtls::Association>,
    id: &crate::dtls::Identity,
    remote: [Option<Fingerprint>; MAX_FINGERPRINTS],
    delay: Duration,
    secs: u64,
) -> bool {
    s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut inq, mut outq) = (
        std::collections::VecDeque::new(),
        std::collections::VecDeque::new(),
    );
    let mut buf = [0u8; 4096];
    while Instant::now() < end {
        if let Ok(n) = s.recv(&mut buf) {
            inq.push_back((Instant::now() + delay, buf[..n].to_vec()));
        }
        while inq.front().is_some_and(|(t, _)| *t <= Instant::now()) {
            let (_, p) = inq.pop_front().unwrap();
            // A server like the relay's: a fresh hello after a failure starts over.
            if a.as_ref().is_none_or(crate::dtls::Association::failed) {
                *a = Some(crate::dtls::Association::new(id, DtlsRole::Server, remote).unwrap());
            }
            if let crate::dtls::Progress::Keyed { .. } = a.as_mut().unwrap().receive(&p) {
                return true;
            }
        }
        if let Some(x) = a.as_mut() {
            for d in x.take_output() {
                outq.push_back((Instant::now() + delay, d));
            }
        }
        while outq.front().is_some_and(|(t, _)| *t <= Instant::now()) {
            let (_, p) = outq.pop_front().unwrap();
            s.send_to(&p, relay).unwrap();
        }
    }
    false
}

#[test]
fn a_new_fingerprint_gets_a_new_association() {
    let table = Table::default();
    let mut r = relay(&table, 28);
    let (a, b) = (endpoint(), endpoint());
    let (one, two) = (
        crate::dtls::Identity::generate().unwrap(),
        crate::dtls::Identity::generate().unwrap(),
    );
    let rf = fps(r.dtls_fingerprint());
    let mut sa = side(ad(&a));
    sa.rtcp_mux = true;
    sa.dtls = Some(DtlsSide {
        role: DtlsRole::Server,
        remote: fps(one.fingerprint()),
    });
    let ports = r.create_call(sa, side(ad(&b))).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut c = Some(crate::dtls::Association::new(&one, DtlsRole::Client, rf).unwrap());
    assert!(
        drive(&a, ports.a, &mut c, &one, rf, Duration::ZERO, 5),
        "first handshake"
    );
    sa.dtls = Some(DtlsSide {
        role: DtlsRole::Server,
        remote: fps(two.fingerprint()),
    });
    r.update_side(ports.id, CallLeg::A, &sa).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut c = Some(crate::dtls::Association::new(&two, DtlsRole::Client, rf).unwrap());
    assert!(
        drive(&a, ports.a, &mut c, &two, rf, Duration::ZERO, 8),
        "the new certificate's handshake never completes"
    );
}

fn dtls_client_at(ms: u64, block: u16) {
    let table = Table::default();
    let mut r = relay(&table, block);
    let (a, b) = (endpoint(), endpoint());
    let one = crate::dtls::Identity::generate().unwrap();
    let rf = fps(r.dtls_fingerprint());
    let mut sa = side(ad(&a));
    sa.rtcp_mux = true;
    sa.dtls = Some(DtlsSide {
        role: DtlsRole::Client,
        remote: fps(one.fingerprint()),
    });
    let ports = r.create_call(sa, side(ad(&b))).unwrap();
    let mut c = None;
    assert!(
        drive(&a, ports.a, &mut c, &one, rf, Duration::from_millis(ms), 20),
        "no keys in 20 s at RTT {}",
        2 * ms
    );
}
#[test]
fn a_slow_dtls_server_is_waited_for() {
    dtls_client_at(250, 30);
}
#[test]
fn a_very_slow_dtls_server_is_waited_for() {
    dtls_client_at(700, 31);
}
