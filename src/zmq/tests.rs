use super::pub_socket::{MAX_PEERS, MAX_PREFIX, MAX_QUEUED_BYTES, MAX_SUBSCRIPTIONS, Timeouts};
use super::*;
use crate::{demo::fakes::*, rpc::process_body};
use bitcoin::consensus::serialize;
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use zeromq::{Socket, SocketRecv, SubSocket, ZmqMessage};

async fn fixture() -> (Arc<Node>, [Arc<FakeSource>; 2]) {
    let blocks = build_chain(0, 1);
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let (node, clock) = started_node(&sources, &blocks).await;
    clock.advance(86400);
    (node, sources)
}

#[tokio::test]
async fn zmq_rpc_lists_only_enabled_topics() {
    let addr = "127.0.0.1:23332".parse().unwrap();
    for (block, tx) in [
        (None, None),
        (Some(addr), None),
        (None, Some(addr)),
        (Some(addr), Some(addr)),
    ] {
        let (node, _) = fixture().await;
        let (sender, _rx) = mpsc::channel(1);
        if block.is_some() || tx.is_some() {
            assert!(node.zmq.set(Publisher { block, tx, sender }).is_ok());
        }
        let (_, reply) = process_body(
            &node,
            br#"{"id":1,"method":"getzmqnotifications","params":[]}"#,
        )
        .await;
        let expected: Vec<_> = [("pubrawblock", block), ("pubrawtx", tx)]
            .into_iter()
            .filter_map(|(kind, addr)| {
                addr.map(|a| json!({"type":kind,"address":format!("tcp://{a}"),"hwm":1000}))
            })
            .collect();
        assert_eq!(reply["result"], json!(expected));
    }
}

#[tokio::test]
async fn zmq_full_queue_does_not_stall_chain_or_broadcast() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:23332".parse().unwrap());
    let (sender, mut rx) = mpsc::channel(1);
    assert!(
        node.zmq
            .set(Publisher {
                block: addr,
                tx: addr,
                sender
            })
            .is_ok()
    );
    let chain = build_chain(3, 1);
    for s in &sources {
        s.set_chain(&chain);
    }
    node.tick().await;
    node.broadcast(&tx_hex(&spend(&chain[1].txdata[0], 0, 4000, 7)))
        .await
        .unwrap();
    assert_eq!(node.with_chain(|c| c.tip_height()), 3);
    assert!(matches!(rx.try_recv(),Ok(Event::Block(h)) if h == chain[1].block_hash()));
}

async fn subscriber(socket: &PubSocket, endpoint: &str) -> SubSocket {
    let mut sub = SubSocket::new();
    sub.subscribe("rawblock").await.unwrap();
    sub.subscribe("rawtx").await.unwrap();
    sub.connect(endpoint).await.unwrap();
    until(|| socket.has_subscriptions(&[b"rawblock", b"rawtx"])).await;
    sub
}

async fn next(sub: &mut SubSocket) -> ZmqMessage {
    tokio::time::timeout(DEADLINE, sub.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn expect(sub: &mut SubSocket, topic: &str, bytes: Vec<u8>, seq: u32) {
    let msg = next(sub).await;
    assert_eq!(msg.len(), 3);
    assert_eq!(msg.get(0).unwrap().as_ref(), topic.as_bytes());
    assert_eq!(msg.get(1).unwrap().as_ref(), bytes);
    assert_eq!(msg.get(2).unwrap().as_ref(), seq.to_le_bytes());
}

#[tokio::test]
async fn zmq_wire_follows_connections_reorgs_and_first_acceptance() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:0".parse().unwrap());
    let sockets = Sockets::bind(addr, addr).await.unwrap();
    assert_eq!(sockets.sockets.len(), 1);
    assert_eq!(sockets.sockets[0].topics(), BOTH);
    let endpoint = format!("tcp://{}", sockets.block.unwrap());
    let mut sub = subscriber(&sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();

    let mut chain = build_chain(2, 1);
    let tx = spend(&chain[1].txdata[0], 0, 4000, 7);
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    expect(&mut sub, "rawtx", serialize(&tx), 0).await;
    chain.push(mine(&chain[2].header, 3, vec![tx], 1, REGTEST_BITS));
    let forked = fork(&chain, 1, 3, 2);
    let mut block_seq = 0;
    let mut tx_seq = 1;
    for (blocks, first) in [(&chain, 1), (&forked, 2)] {
        if first == 2 {
            // Store the competing branch at equal work first. The last header
            // then connects the entire winning branch, including stored blocks.
            for s in &sources {
                s.set_chain(&blocks[..4]);
            }
            node.tick().await;
            assert_eq!(node.with_chain(|c| c.tip_hash()), chain[3].block_hash());
        }
        for s in &sources {
            s.set_chain(blocks);
        }
        node.tick().await;
        for b in &blocks[first..] {
            // bitcoind's order: the block's transactions, then the block.
            for tx in &b.txdata {
                expect(&mut sub, "rawtx", serialize(tx), tx_seq).await;
                tx_seq += 1;
            }
            expect(&mut sub, "rawblock", serialize(b), block_seq).await;
            block_seq += 1;
        }
    }
}

#[tokio::test]
async fn zmq_tampered_body_emits_neither_topic() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:0".parse().unwrap());
    let sockets = Sockets::bind(addr, addr).await.unwrap();
    let endpoint = format!("tcp://{}", sockets.tx.unwrap());
    let mut sub = subscriber(&sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();
    let chain = build_chain(1, 1);
    for s in &sources {
        s.set_chain(&chain);
        s.with(|s| s.tamper_blocks = true);
    }
    // A marker on the same queue fences the failed block fetch, even after quarantine.
    node.tick().await;
    let tx = spend(&chain[1].txdata[0], 0, 4000, 8);
    node.zmq.get().unwrap().accepted(&tx_hex(&tx).into());
    expect(&mut sub, "rawtx", serialize(&tx), 0).await;
    assert!(sources.iter().all(|s| s.with(|s| s.raw_block_calls > 0)));
}

#[tokio::test]
async fn zmq_separate_endpoints_work_without_a_subscriber() {
    let (node, sources) = fixture().await;
    let sockets = Sockets::bind(
        Some("127.0.0.1:0".parse().unwrap()),
        Some("[::1]:0".parse().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(sockets.sockets.len(), 2);
    assert_eq!(sockets.sockets[0].topics(), RAWBLOCK);
    assert_eq!(sockets.sockets[1].topics(), RAWTX);
    sockets.start(&node).unwrap();
    let chain = build_chain(2, 1);
    for s in &sources {
        s.set_chain(&chain);
    }
    node.tick().await;
    node.broadcast(&tx_hex(&spend(&chain[1].txdata[0], 0, 4000, 7)))
        .await
        .unwrap();
    assert_eq!(node.with_chain(|c| c.tip_height()), 2);
}

#[tokio::test]
async fn zmq_a_long_catch_up_announces_only_the_newest_blocks_ending_at_the_tip() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:0".parse().unwrap());
    let sockets = Sockets::bind(addr, None).await.unwrap();
    let endpoint = format!("tcp://{}", sockets.block.unwrap());
    let mut sub = subscriber(&sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();
    // 40 new blocks in one poll: only the newest 16 go out, in order, and the
    // last one is the tip (LND fetches the gap over RPC).
    let chain = build_chain(40, 1);
    for s in &sources {
        s.set_chain(&chain);
    }
    node.tick().await;
    let tip = node.with_chain(|c| c.tip_height()) as usize;
    assert_eq!(tip, 40);
    let first = tip + 1 - crate::zmq::MAX_CATCH_UP_BLOCKS as usize;
    for (seq, b) in chain[first..=tip].iter().enumerate() {
        expect(&mut sub, "rawblock", serialize(b), seq as u32).await;
    }
}

const DEADLINE: Duration = Duration::from_secs(5);
const PUB_READY: &[u8] = b"\x05READY\x0bSocket-Type\0\0\0\x03PUB";

async fn until(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(DEADLINE, async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("publisher state did not reach expected checkpoint");
}

async fn read_exact(stream: &mut TcpStream, bytes: &mut [u8]) {
    tokio::time::timeout(DEADLINE, stream.read_exact(bytes))
        .await
        .unwrap()
        .unwrap();
}

async fn socket() -> (PubSocket, SocketAddr) {
    PubSocket::bind("127.0.0.1:0".parse().unwrap(), BOTH)
        .await
        .unwrap()
}

async fn connect(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let mut greeting = [0; 64];
    read_exact(&mut stream, &mut greeting).await;
    assert_eq!(greeting[0], 0xff);
    assert_eq!(&greeting[9..16], b"\x7f\x03\x01NULL");
    assert_eq!(greeting[16..], [0; 48]);
    stream
}

fn greeting(minor: u8) -> [u8; 64] {
    let mut greeting = [0; 64];
    greeting[0] = 0xff;
    greeting[8] = 1; // Legacy length in libzmq's signature padding.
    greeting[9..16].copy_from_slice(b"\x7f\x03\x00NULL");
    greeting[11] = minor;
    greeting
}

async fn write_frame(stream: &mut TcpStream, flags: u8, body: &[u8]) {
    if let Ok(len) = u8::try_from(body.len()) {
        stream.write_all(&[flags, len]).await.unwrap();
    } else {
        stream.write_u8(flags | 2).await.unwrap();
        stream.write_u64(body.len() as u64).await.unwrap();
    }
    stream.write_all(body).await.unwrap();
}

async fn ready(stream: &mut TcpStream, minor: u8, socket_type: &[u8]) {
    stream.write_all(&greeting(minor)).await.unwrap();
    let mut body = b"\x05READY\x0bSocket-Type".to_vec();
    body.extend_from_slice(&(socket_type.len() as u32).to_be_bytes());
    body.extend_from_slice(socket_type);
    write_frame(stream, 4, &body).await;
}

async fn expect_frame(stream: &mut TcpStream, flags: u8, expected: &[u8]) {
    let mut header = vec![flags];
    if let Ok(len) = u8::try_from(expected.len()) {
        header.push(len);
    } else {
        header[0] |= 2;
        header.extend_from_slice(&(expected.len() as u64).to_be_bytes());
    }
    let mut actual = vec![0; header.len()];
    read_exact(stream, &mut actual).await;
    assert_eq!(actual, header);
    actual.resize(expected.len(), 0);
    read_exact(stream, &mut actual).await;
    assert!(actual == expected, "frame body differs");
}

async fn raw_sub(addr: SocketAddr, minor: u8, socket_type: &[u8]) -> TcpStream {
    let mut stream = connect(addr).await;
    ready(&mut stream, minor, socket_type).await;
    expect_frame(&mut stream, 4, PUB_READY).await;
    stream
}

async fn closed(stream: &mut TcpStream) {
    match tokio::time::timeout(DEADLINE, stream.read_u8())
        .await
        .unwrap()
    {
        Err(error) => assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "{error}"
        ),
        Ok(byte) => panic!("expected disconnect, got {byte:#x}"),
    }
}

async fn expect_wire(stream: &mut TcpStream, topic: &[u8], body: &[u8], seq: u32) {
    expect_frame(stream, 1, topic).await;
    expect_frame(stream, 1, body).await;
    expect_frame(stream, 0, &seq.to_le_bytes()).await;
}

async fn check_peer_cap(body_size: usize, accepted: usize) {
    let (socket, addr) = socket().await;
    let mut slow = raw_sub(addr, 0, b"SUB").await;
    let slow_addr = slow.local_addr().unwrap();
    write_frame(&mut slow, 0, b"\x01raw").await;
    until(|| {
        socket
            .peer_snapshot(slow_addr)
            .is_some_and(|peer| peer.prefixes == [b"raw"])
    })
    .await;
    let gate = socket.pause_writer(slow_addr);
    let mut fast = subscriber(&socket, &format!("tcp://{addr}")).await;
    let body = Bytes::from(vec![0x2a; body_size]);
    let mut seq = 0;
    for expected in 0..=accepted as u32 {
        send(&socket, "rawtx", body.clone(), &mut seq);
        let received = next(&mut fast).await;
        assert_eq!(received.len(), 3);
        assert_eq!(received.get(0).unwrap().as_ref(), b"rawtx");
        assert!(received.get(1).unwrap() == &body);
        assert_eq!(received.get(2).unwrap().as_ref(), expected.to_le_bytes());
        if expected == 0 {
            // The writer has taken the first publication but has not written it.
            until(|| {
                let peer = socket.peer_snapshot(slow_addr).unwrap();
                peer.outstanding == 1 && peer.queued == 0
            })
            .await;
        }
    }
    let wire_bytes = 7 + body_size + if body_size <= 255 { 2 } else { 9 } + 6;
    let peer = socket.peer_snapshot(slow_addr).unwrap();
    assert_eq!(peer.outstanding, accepted);
    assert_eq!(peer.queued, accepted - 1);
    assert_eq!(peer.bytes, accepted * wire_bytes);
    assert!(accepted == HWM || (accepted + 1) * wire_bytes > MAX_QUEUED_BYTES);

    gate.add_permits(1);
    for expected in 0..accepted as u32 {
        expect_wire(&mut slow, b"rawtx", &body, expected).await;
    }
    until(|| {
        let peer = socket.peer_snapshot(slow_addr).unwrap();
        peer.outstanding == 0 && peer.bytes == 0
    })
    .await;
    send(&socket, "rawtx", Bytes::from_static(b"after"), &mut seq);
    expect_wire(&mut slow, b"rawtx", b"after", accepted as u32 + 1).await;
    expect(&mut fast, "rawtx", b"after".to_vec(), accepted as u32 + 1).await;
}

#[tokio::test]
async fn zmq_stalled_peer_hits_message_cap_and_recovers_with_a_gap() {
    check_peer_cap(1, HWM).await;
}

#[tokio::test]
async fn zmq_stalled_peer_hits_byte_cap_and_recovers_with_a_gap() {
    // Sixteen ~4 MiB publications exactly fill the byte budget including framing.
    check_peer_cap(MAX_QUEUED_BYTES / 16 - 22, 16).await;
}

#[tokio::test]
async fn zmq_refuses_malformed_greeting_and_wrong_socket_type() {
    let (socket, addr) = socket().await;
    for (offset, value) in [(9, 0), (10, 2), (12, b'P'), (32, 1), (63, 1)] {
        let mut stream = connect(addr).await;
        let mut invalid = greeting(0);
        invalid[offset] = value;
        stream.write_all(&invalid).await.unwrap();
        closed(&mut stream).await;
        assert!(socket.peer_snapshot(stream.local_addr().unwrap()).is_none());
    }
    for socket_type in [b"PUB".as_slice(), b"DEALER", b""] {
        let mut stream = connect(addr).await;
        ready(&mut stream, 0, socket_type).await;
        closed(&mut stream).await;
        assert!(socket.peer_snapshot(stream.local_addr().unwrap()).is_none());
    }
    let mut stream = connect(addr).await;
    stream.write_all(&greeting(1)).await.unwrap();
    write_frame(&mut stream, 4, b"\x05READY\x08Identity\0\0\0\0").await;
    closed(&mut stream).await;
    assert!(socket.peer_snapshot(stream.local_addr().unwrap()).is_none());
}

#[tokio::test]
async fn zmq_refuses_oversized_frames_and_subscription_tables() {
    let (socket, addr) = socket().await;
    for minor in [0, 1] {
        let mut stream = raw_sub(addr, minor, b"SUB").await;
        let mut body = if minor == 0 {
            vec![1]
        } else {
            b"\x09SUBSCRIBE".to_vec()
        };
        body.resize(body.len() + MAX_PREFIX + 1, b'a');
        write_frame(&mut stream, minor * 4, &body).await;
        closed(&mut stream).await;
        assert!(socket.peer_snapshot(stream.local_addr().unwrap()).is_none());
    }

    let mut stream = connect(addr).await;
    stream.write_all(&greeting(1)).await.unwrap();
    stream.write_all(&[6; 9]).await.unwrap(); // Huge READY length, with no body.
    closed(&mut stream).await;
    assert!(socket.peer_snapshot(stream.local_addr().unwrap()).is_none());

    let mut stream = raw_sub(addr, 0, b"SUB").await;
    let peer_addr = stream.local_addr().unwrap();
    for i in 0..MAX_SUBSCRIPTIONS as u8 {
        write_frame(&mut stream, 0, &[1, i]).await;
    }
    until(|| {
        socket
            .peer_snapshot(peer_addr)
            .is_some_and(|p| p.prefixes.len() == MAX_SUBSCRIPTIONS)
    })
    .await;
    write_frame(&mut stream, 0, &[1, MAX_SUBSCRIPTIONS as u8]).await;
    closed(&mut stream).await;
    assert!(socket.peer_snapshot(peer_addr).is_none());
}

#[tokio::test]
async fn zmq_peer_cap_includes_handshakes_and_releases_on_disconnect() {
    let (socket, addr) = socket().await;
    let mut peers = Vec::new();
    for _ in 0..MAX_PEERS - 1 {
        peers.push(raw_sub(addr, 0, b"SUB").await);
    }
    let mut handshaking = connect(addr).await;
    closed(&mut TcpStream::connect(addr).await.unwrap()).await;
    ready(&mut handshaking, 0, b"SUB").await;
    expect_frame(&mut handshaking, 4, PUB_READY).await;

    let mut old_peer = peers.pop().unwrap();
    let old_addr = old_peer.local_addr().unwrap();
    write_frame(&mut old_peer, 0, b"\x01raw").await;
    until(|| {
        socket
            .peer_snapshot(old_addr)
            .is_some_and(|peer| !peer.prefixes.is_empty())
    })
    .await;
    let _gate = socket.pause_writer(old_addr);
    socket.publish(b"rawtx", Bytes::from_static(b"queued"), 0);
    until(|| {
        let peer = socket.peer_snapshot(old_addr).unwrap();
        peer.outstanding == 1 && peer.queued == 0
    })
    .await;
    drop(old_peer);
    until(|| socket.peer_snapshot(old_addr).is_none()).await;

    // The listener may have seen the disconnect just before reaping the task.
    let mut replacement = raw_sub(addr, 1, b"XSUB").await;
    drop(socket);
    closed(&mut replacement).await;
    closed(&mut handshaking).await;
    for mut peer in peers {
        closed(&mut peer).await;
    }
}

#[tokio::test]
async fn zmq_subscription_commands_and_legacy_cancels_match_prefixes() {
    let (socket, addr) = socket().await;
    let mut legacy = raw_sub(addr, 0, b"SUB").await;
    let mut modern = raw_sub(addr, 1, b"XSUB").await;
    let legacy_addr = legacy.local_addr().unwrap();
    let modern_addr = modern.local_addr().unwrap();

    write_frame(&mut legacy, 0, b"\x01rawb").await;
    write_frame(&mut legacy, 0, b"\x01rawt").await;
    write_frame(&mut legacy, 0, b"\x00rawb").await;
    write_frame(&mut modern, 4, b"\x09SUBSCRIBErawb").await;
    write_frame(&mut modern, 4, b"\x09SUBSCRIBErawb").await;
    write_frame(&mut modern, 4, b"\x09SUBSCRIBErawt").await;
    write_frame(&mut modern, 4, b"\x06CANCELrawb").await;
    write_frame(&mut modern, 4, b"\x06CANCELrawt").await;
    // Fence the modern controls. One prefix also matches the initial state
    // after the first SUBSCRIBE while the rest are still in flight.
    write_frame(&mut modern, 4, b"\x04PING\0\0echo").await;
    expect_frame(&mut modern, 4, b"\x04PONGecho").await;
    until(|| {
        socket
            .peer_snapshot(legacy_addr)
            .is_some_and(|p| p.prefixes == [b"rawt"])
            && socket
                .peer_snapshot(modern_addr)
                .is_some_and(|p| p.prefixes == [b"rawb"])
    })
    .await;
    socket.publish(b"rawblock", Bytes::from_static(b"block"), 0);
    socket.publish(b"rawtx", Bytes::from_static(b"tx"), 0);
    expect_wire(&mut legacy, b"rawtx", b"tx", 0).await;
    expect_wire(&mut modern, b"rawblock", b"block", 0).await;

    socket.publish(b"rawblock", Bytes::from_static(b"second"), 1);
    socket.publish(b"rawtx", Bytes::from_static(b"second"), 1);
    expect_wire(&mut legacy, b"rawtx", b"second", 1).await;
    expect_wire(&mut modern, b"rawblock", b"second", 1).await;
}

#[derive(Clone, Default)]
struct LogSink(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogSink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn zmq_full_endpoint_is_logged_once_a_minute() {
    // As in tests/common/log.rs: a callsite can first run on another test
    // thread, so give those threads a subscriber too, or their cached interest
    // could disable our capture.
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ =
            tracing::subscriber::set_global_default(tracing::subscriber::NoSubscriber::default());
    });
    let sink = LogSink::default();
    let writer = sink.clone();
    // The accept loop runs on this test's thread (a current-thread runtime).
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    // The real interval is a minute; two seconds keeps the test short and
    // still leaves a loaded machine plenty of time for the suppressed retry.
    let timeouts = Timeouts {
        full_warning: Duration::from_secs(2),
        ..Timeouts::default()
    };
    let mut peers = Vec::new();
    let mut full = Vec::new();
    for (topics, newcomers) in [(RAWBLOCK, 2), (RAWTX, 1)] {
        let (socket, addr) = PubSocket::bind_with("127.0.0.1:0".parse().unwrap(), timeouts, topics)
            .await
            .unwrap();
        for _ in 0..MAX_PEERS {
            let mut peer = raw_sub(addr, 0, b"SUB").await;
            write_frame(&mut peer, 0, b"\x01raw").await;
            peers.push(peer);
        }
        // Newcomers (LND's client reconnecting) are turned away, loudly but
        // without flooding the log.
        for _ in 0..newcomers {
            closed(&mut TcpStream::connect(addr).await.unwrap()).await;
        }
        full.push((socket, addr));
    }
    let log = || String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let warning = |addr: SocketAddr, missing: &str| {
        format!(
            "ZMQ endpoint {addr} is full ({MAX_PEERS} connections): refusing a new \
             subscriber, so LND may not be getting new {missing}"
        )
    };
    let first = log();
    assert_eq!(first.matches("is full").count(), 2, "{first}");
    for ((_, addr), missing) in full.iter().zip(["blocks", "transactions"]) {
        assert!(first.contains(&warning(*addr, missing)), "{first}");
    }
    assert!(first.contains("WARN"));

    // Still full after the interval: the next refusal is logged again, so an
    // endpoint that stays full keeps saying so instead of going quiet.
    tokio::time::sleep(timeouts.full_warning).await;
    let blocks = full[0].1;
    closed(&mut TcpStream::connect(blocks).await.unwrap()).await;
    let second = log();
    assert_eq!(second.matches("is full").count(), 3, "{second}");
    assert_eq!(
        second.matches(&warning(blocks, "blocks")).count(),
        2,
        "{second}"
    );
}

#[tokio::test]
async fn zmq_peers_that_want_nothing_or_stop_reading_lose_their_slot() {
    let timeouts = Timeouts {
        unsubscribed: Duration::from_secs(2),
        stalled_write: Duration::from_millis(500),
        ..Timeouts::default()
    };
    let (socket, addr) = PubSocket::bind_with("127.0.0.1:0".parse().unwrap(), timeouts, BOTH)
        .await
        .unwrap();
    // Subscribed to nothing, to a topic we never publish, or to one it then cancels.
    let mut idle = raw_sub(addr, 0, b"SUB").await;
    let mut other = raw_sub(addr, 0, b"SUB").await;
    write_frame(&mut other, 0, b"\x01x").await;
    let mut cancelled = raw_sub(addr, 1, b"XSUB").await;
    write_frame(&mut cancelled, 4, b"\x09SUBSCRIBErawblock").await;
    write_frame(&mut cancelled, 4, b"\x06CANCELrawblock").await;
    // An empty prefix (everything) and LND's rawblock both keep their slot.
    let mut everything = raw_sub(addr, 0, b"SUB").await;
    write_frame(&mut everything, 0, b"\x01").await;
    let mut lnd = raw_sub(addr, 0, b"SUB").await;
    write_frame(&mut lnd, 0, b"\x01rawblock").await;
    for stream in [&mut idle, &mut other, &mut cancelled] {
        closed(stream).await;
    }
    socket.publish(b"rawblock", Bytes::from_static(b"block"), 0);
    expect_wire(&mut everything, b"rawblock", b"block", 0).await;
    expect_wire(&mut lnd, b"rawblock", b"block", 0).await;

    // A peer that never reads holds its slot only until a write is stuck.
    let mut stuck = raw_sub(addr, 0, b"SUB").await;
    let stuck_addr = stuck.local_addr().unwrap();
    write_frame(&mut stuck, 0, b"\x01rawtx").await;
    until(|| {
        socket
            .peer_snapshot(stuck_addr)
            .is_some_and(|p| !p.prefixes.is_empty())
    })
    .await;
    let body = Bytes::from(vec![0x2a; MAX_QUEUED_BYTES / 16 - 22]);
    for seq in 0..16 {
        socket.publish(b"rawtx", body.clone(), seq);
    }
    until(|| socket.peer_snapshot(stuck_addr).is_none()).await;
    socket.publish(b"rawblock", Bytes::from_static(b"after"), 1);
    expect_wire(&mut lnd, b"rawblock", b"after", 1).await;
}

#[tokio::test]
async fn zmq_separate_endpoints_keep_only_peers_of_their_own_topic() {
    let timeouts = Timeouts {
        unsubscribed: Duration::from_secs(2),
        stalled_write: Duration::from_millis(500),
        ..Timeouts::default()
    };
    let any = "127.0.0.1:0".parse().unwrap();
    let (blocks, block_addr) = PubSocket::bind_with(any, timeouts, RAWBLOCK).await.unwrap();
    let (txs, tx_addr) = PubSocket::bind_with(any, timeouts, RAWTX).await.unwrap();
    // Subscribed only to the other endpoint's topic: never sent anything here.
    let mut block_wants_tx = raw_sub(block_addr, 0, b"SUB").await;
    write_frame(&mut block_wants_tx, 0, b"\x01rawtx").await;
    let mut tx_wants_block = raw_sub(tx_addr, 1, b"SUB").await;
    write_frame(&mut tx_wants_block, 4, b"\x09SUBSCRIBErawblock").await;
    // A prefix of the endpoint's own topic keeps its slot.
    let mut lnd_blocks = raw_sub(block_addr, 0, b"SUB").await;
    write_frame(&mut lnd_blocks, 0, b"\x01raw").await;
    let mut lnd_txs = raw_sub(tx_addr, 0, b"SUB").await;
    write_frame(&mut lnd_txs, 0, b"\x01rawtx").await;
    closed(&mut block_wants_tx).await;
    closed(&mut tx_wants_block).await;
    blocks.publish(b"rawblock", Bytes::from_static(b"block"), 0);
    txs.publish(b"rawtx", Bytes::from_static(b"tx"), 0);
    expect_wire(&mut lnd_blocks, b"rawblock", b"block", 0).await;
    expect_wire(&mut lnd_txs, b"rawtx", b"tx", 0).await;
}

#[tokio::test]
#[cfg(unix)]
async fn zmq_connections_use_tcp_keepalive() {
    // A subscriber whose host vanishes without a FIN or reset may never make a
    // write block, so only TCP keepalive notices it and frees the slot. This
    // goes through PubSocket::bind, so it checks the socket the publisher
    // really accepted, not just the listener helper.
    let (socket, addr) = PubSocket::bind("127.0.0.1:0".parse().unwrap(), BOTH)
        .await
        .unwrap();
    let sub = raw_sub(addr, 0, b"SUB").await;
    let local = sub.local_addr().unwrap();
    until(|| socket.peer_snapshot(local).is_some()).await;
    assert!(socket.peer_snapshot(local).unwrap().keepalive);
}

#[tokio::test]
async fn zmq_sixteen_max_weight_blocks_fit_a_stalled_peers_queue_with_framing() {
    let chain = max_weight_chain(17);
    let (socket, addr) = socket().await;
    let (mut slow, gate) = stalled_subscriber(&socket, addr).await;
    let peer_addr = slow.local_addr().unwrap();
    let mut seq = 0;
    let mut bytes = 0;
    for block in &chain[1..=16] {
        let body = serialize(block);
        // Short topic frame, long body frame, short sequence frame.
        bytes += (2 + b"rawblock".len()) + (9 + body.len()) + (2 + 4);
        send(&socket, "rawblock", body.into(), &mut seq);
    }
    let extra = serialize(&chain[17]);
    assert!(bytes <= MAX_QUEUED_BYTES);
    assert!(bytes + extra.len() + 25 > MAX_QUEUED_BYTES);
    let peer = socket.peer_snapshot(peer_addr).unwrap();
    assert_eq!((peer.outstanding, peer.bytes), (16, bytes));
    send(&socket, "rawblock", extra.into(), &mut seq);
    let peer = socket.peer_snapshot(peer_addr).unwrap();
    assert_eq!((peer.outstanding, peer.bytes), (16, bytes));

    gate.add_permits(1);
    for (i, block) in chain[1..=16].iter().enumerate() {
        expect_wire(&mut slow, b"rawblock", &serialize(block), i as u32).await;
    }
    until(|| socket.peer_snapshot(peer_addr).unwrap().outstanding == 0).await;
    send(&socket, "rawblock", Bytes::from_static(b"after"), &mut seq);
    expect_wire(&mut slow, b"rawblock", b"after", 17).await;
}

// The worker fetches, checks and publishes one block at a time. On a busy
// machine a debug build can take longer than DEADLINE for one max-weight block.
// Wait until only the last block's work can cut into the per-message deadlines.
// Only the publisher fetches bodies here. The shared endpoint drops messages,
// so queue depth can't tell us how many were published.
async fn wait_for_last_block_fetch(sources: &[Arc<FakeSource>; 2], blocks: usize) {
    let calls = || -> usize { sources.iter().map(|s| s.with(|s| s.raw_block_calls)).sum() };
    tokio::time::timeout(Duration::from_secs(30), async {
        while calls() < blocks {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("publisher did not start fetching the last catch-up block within 30 seconds");
}

#[tokio::test]
async fn zmq_a_sixteen_block_catch_up_of_max_weight_blocks_reaches_a_stalled_subscriber_whole() {
    let (node, sources) = fixture().await;
    let chain = max_weight_chain(16);
    let sockets = Sockets::bind(Some("127.0.0.1:0".parse().unwrap()), None)
        .await
        .unwrap();
    let addr = sockets.block.unwrap();
    let (mut slow, gate) = stalled_subscriber(&sockets.sockets[0], addr).await;
    let mut fast = subscriber(&sockets.sockets[0], &format!("tcp://{addr}")).await;
    sockets.start(&node).unwrap();
    for source in &sources {
        source.set_chain(&chain);
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), chain[16].block_hash());
    wait_for_last_block_fetch(&sources, chain.len() - 1).await;
    for (i, block) in chain[1..].iter().enumerate() {
        expect_payload(&mut fast, b"rawblock", &serialize(block), i as u32).await;
    }
    gate.add_permits(1);
    for (i, block) in chain[1..].iter().enumerate() {
        expect_wire(&mut slow, b"rawblock", &serialize(block), i as u32).await;
    }
}

#[tokio::test]
async fn zmq_rawtx_carries_a_max_weight_unknown_version_broadcast_byte_for_byte() {
    let (node, _) = fixture().await;
    let sockets = Sockets::bind(None, Some("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let endpoint = format!("tcp://{}", sockets.tx.unwrap());
    let mut sub = subscriber(&sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();
    let tx = witness_spend(1, 400_000);
    let txid = tx.compute_txid().to_string();
    let body = serde_json::to_vec(&json!({
        "id": 1, "method": "sendrawtransaction", "params": [tx_hex(&tx)]
    }))
    .unwrap();
    for _ in 0..2 {
        let (status, reply) = process_body(&node, &body).await;
        assert_eq!(status, 200);
        assert!(reply["result"] == txid);
    }
    // The next announcement proves the repeated send was passed on only once to ZMQ.
    let marker = spend(&genesis().txdata[0], 0, 4000, 7);
    node.broadcast(&tx_hex(&marker)).await.unwrap();
    expect_payload(&mut sub, b"rawtx", &serialize(&tx), 0).await;
    expect_payload(&mut sub, b"rawtx", &serialize(&marker), 1).await;
}

#[tokio::test]
async fn zmq_a_shared_endpoint_catch_up_of_big_blocks_gaps_but_never_stalls() {
    // Today's byte cap drops eight blocks and 73 transactions. Even after a big
    // publication is dropped, the next block's small coinbase can still fit.
    check_shared_gaps(max_weight_chain(16), (8, 73)).await;
}

#[tokio::test]
async fn zmq_a_single_block_of_small_transactions_fills_a_shared_peers_message_queue() {
    let mut chain = build_chain(0, 1);
    let txs = (0..1000)
        .map(|vout| spend(&chain[0].txdata[0], vout, 100, 2))
        .collect();
    chain.push(mine(&chain[0].header, 1, txs, 1, REGTEST_BITS));
    // The coinbase also counts. The final transaction and its block are dropped.
    check_shared_gaps(chain, (1, 1)).await;
}

async fn stalled_subscriber(
    socket: &PubSocket,
    addr: SocketAddr,
) -> (TcpStream, Arc<tokio::sync::Semaphore>) {
    let mut slow = raw_sub(addr, 0, b"SUB").await;
    let peer = slow.local_addr().unwrap();
    write_frame(&mut slow, 0, b"\x01raw").await;
    until(|| {
        socket
            .peer_snapshot(peer)
            .is_some_and(|p| p.prefixes == [b"raw"])
    })
    .await;
    (slow, socket.pause_writer(peer))
}

// Like expect, with no transaction or block dump on a mismatch.
async fn expect_payload(sub: &mut SubSocket, topic: &[u8], expected: &[u8], seq: u32) {
    let msg = next(sub).await;
    assert_eq!(msg.len(), 3);
    assert!(msg.get(0).unwrap().as_ref() == topic);
    let body = msg.get(1).unwrap();
    assert_eq!(body.len(), expected.len());
    assert!(body.as_ref() == expected, "body differs at sequence {seq}");
    assert!(msg.get(2).unwrap().as_ref() == seq.to_le_bytes());
}

async fn check_shared_gaps(mut chain: Vec<Block>, expected_missed: (usize, usize)) {
    let (node, sources) = fixture().await;
    let any = Some("127.0.0.1:0".parse().unwrap());
    let sockets = Sockets::bind(any, any).await.unwrap();
    assert_eq!(sockets.sockets.len(), 1);
    let socket = &sockets.sockets[0];
    let addr = sockets.block.unwrap();
    let (mut slow, gate) = stalled_subscriber(socket, addr).await;
    // A block-only reader can see the tip even while the shared queue is full.
    let mut fast = raw_sub(addr, 0, b"SUB").await;
    write_frame(&mut fast, 0, b"\x01rawblock").await;
    until(|| socket.has_subscriptions(&[b"rawblock"])).await;
    sockets.start(&node).unwrap();
    for source in &sources {
        source.set_chain(&chain);
    }
    node.tick().await;
    assert_eq!(
        node.with_chain(|c| c.tip_hash()),
        chain.last().unwrap().block_hash()
    );
    wait_for_last_block_fetch(&sources, chain.len() - 1).await;
    for (seq, block) in chain[1..].iter().enumerate() {
        expect_wire(&mut fast, b"rawblock", &serialize(block), seq as u32).await;
    }

    // The fast reader has seen the final block, so every publication has
    // either joined the stalled peer's queue or been dropped. Account for
    // both caps from the actual serializations, in publication order.
    gate.add_permits(1);
    let mut bytes_left = MAX_QUEUED_BYTES;
    let mut slots_left = HWM;
    let mut fits = |topic: &[u8], len: usize| {
        let bytes = 2 + topic.len() + len + if len <= 255 { 2 } else { 9 } + 6;
        if slots_left == 0 || bytes > bytes_left {
            return false;
        }
        slots_left -= 1;
        bytes_left -= bytes;
        true
    };
    let mut missed = (0, 0);
    let mut tx_seq = 0;
    for (seq, block) in chain[1..].iter().enumerate() {
        for tx in &block.txdata {
            let raw = serialize(tx);
            if fits(b"rawtx", raw.len()) {
                expect_wire(&mut slow, b"rawtx", &raw, tx_seq).await;
            } else {
                missed.1 += 1;
            }
            tx_seq += 1;
        }
        let raw = serialize(block);
        if fits(b"rawblock", raw.len()) {
            expect_wire(&mut slow, b"rawblock", &raw, seq as u32).await;
        } else {
            missed.0 += 1;
        }
    }
    assert_eq!(missed, expected_missed);

    // Once drained, both topics resume at the sequence they would have had
    // without any losses. This also catches an unexpected extra message.
    let block_seq = chain.len() as u32 - 1;
    extend(&mut chain, 1, 1);
    let marker = chain.last().unwrap();
    for source in &sources {
        source.with(|s| {
            s.blocks.push(marker.clone());
            s.visible += 1;
        });
    }
    node.tick().await;
    expect_wire(&mut slow, b"rawtx", &serialize(&marker.txdata[0]), tx_seq).await;
    expect_wire(&mut slow, b"rawblock", &serialize(marker), block_seq).await;
}

fn witness_spend(tag: u8, weight: u64) -> bitcoin::Transaction {
    const UNKNOWN_VERSION: bitcoin::WitnessVersion = bitcoin::WitnessVersion::V2;
    let script = |byte| {
        let program = bitcoin::WitnessProgram::new(UNKNOWN_VERSION, &[byte; 32]).unwrap();
        bitcoin::Address::from_witness_program(program, bitcoin::KnownHrp::Regtest).script_pubkey()
    };
    let mut funding = spend(&coinbase(u32::from(tag), tag), 0, 5000, tag);
    funding.output[0].script_pubkey = script(tag);
    let mut tx = spend(&funding, 0, 4000, tag);
    tx.output[0].script_pubkey = script(tag + 1);
    for len in [320, 2048, 12_345] {
        tx.input[0].witness.push(vec![tag; len]);
    }
    let remaining = weight - tx.weight().to_wu();
    let prefix = serialize(&bitcoin::VarInt(remaining)).len();
    tx.input[0]
        .witness
        .push(vec![tag; remaining as usize - prefix]);
    assert_eq!(tx.weight().to_wu(), weight);
    assert_ne!(tx.base_size(), 64);
    tx
}

fn max_weight_chain(count: u32) -> Vec<Block> {
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, ScriptBuf, TxOut};

    // Reuse the same spends at every height for transport and cache testing.
    // This spends the same coins repeatedly and cannot establish spend validity.
    let mut chain = build_chain(count, 1);
    let mut template = chain[1].clone();
    let reserved = [0; 32];
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    template.txdata[0].input[0].witness.push(reserved);
    template.txdata[0].output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(vec![0; script.len() + reserved.len()]),
    });
    template
        .txdata
        .extend((1..=9).map(|tag| witness_spend(tag, 400_000)));
    let remaining = 4_000_000 - template.weight().to_wu();
    template.txdata.push(witness_spend(10, remaining));
    let commitment =
        Block::compute_witness_commitment(&template.witness_root().unwrap(), &reserved);
    script.extend(commitment.to_byte_array());
    template.txdata[0].output[1].script_pubkey = ScriptBuf::from_bytes(script);
    // The witness tree uses zero for the coinbase, so only the regular
    // merkle root and proof of work must change with each height.
    let mut previous = chain[0].block_hash();
    for block in &mut chain[1..] {
        let sig = block.txdata[0].input[0].script_sig.clone();
        block.txdata.clone_from(&template.txdata);
        block.txdata[0].input[0].script_sig = sig;
        block.header.prev_blockhash = previous;
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        assert_eq!(block.weight().to_wu(), 4_000_000);
        previous = block.block_hash();
    }
    chain
}
