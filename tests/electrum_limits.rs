#![cfg(feature = "server")]

mod common;

use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bitcoin::{Transaction, Witness, script::Builder};
use common::*;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
    ReadBuf,
};
use tokio::time::{Instant, sleep, timeout};
use trust_issues::electrum::serve_connection;
use trust_issues::node::Node;

// Pin the wire limit independently of the server, excluding the newline.
const LINE_LIMIT: usize = 1_048_576;
const DUPLEX_SIZE: usize = 4096;

fn oversized_error() -> Value {
    json!({
        "jsonrpc": "2.0", "id": null,
        "error": {"code": -32600, "message": "request too large (limit 1048576 bytes)"}
    })
}

struct Client(BufReader<DuplexStream>);

impl Client {
    fn connect(node: Arc<Node>) -> Self {
        let (client, server) = tokio::io::duplex(DUPLEX_SIZE);
        tokio::spawn(serve_connection(node, Ipv4Addr::LOCALHOST.into(), server));
        Self(BufReader::new(client))
    }

    async fn line(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(65), self.0.read_line(&mut line))
            .await
            .expect("server response or EOF")
            .unwrap();
        assert!(n == 0 || line.ends_with('\n'), "unterminated reply");
        (n != 0).then(|| serde_json::from_str(&line).unwrap())
    }

    async fn send(&mut self, value: Value) -> Value {
        self.0
            .get_mut()
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
        self.line().await.expect("reply")
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
            .await
    }

    // The server can close while a large or late request is still being written.
    async fn write_or_close(&mut self, bytes: &[u8]) {
        if let Err(e) = self.0.get_mut().write_all(bytes).await {
            assert_eq!(e.kind(), ErrorKind::BrokenPipe);
        }
    }

    async fn expect_oversized_then_eof(&mut self) {
        assert_eq!(
            self.line().await.expect("oversized request error"),
            oversized_error()
        );
        assert!(self.line().await.is_none());
    }
}

async fn setup() -> (Arc<Node>, [Arc<FakeSource>; 2]) {
    let blocks = [genesis()];
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let (node, _) = started_node(&sources, &blocks).await;
    (node, sources)
}

fn large_broadcast() -> (Transaction, String, Vec<u8>) {
    let mut tx = spend(&genesis().txdata[0], 0, 1000, 2);
    tx.output[0].script_pubkey = Builder::new()
        .push_int(2)
        .push_slice([7u8; 32])
        .into_script();
    // Synthetic witness data for transport testing. This is not a valid spend.
    for _ in 0..69 {
        tx.input[0].witness.push([42; 5_777]);
    }
    let weight = tx.weight().to_wu();
    assert!((399_001..=400_000).contains(&weight), "{weight} WU");

    let hex = tx_hex(&tx);
    let mut line = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "blockchain.transaction.broadcast", "params": [hex]
    }))
    .unwrap();
    assert!(line.len() > 512 * 1024);
    assert!(line.len() <= LINE_LIMIT);
    line.push(b'\n');
    (tx, hex, line)
}

async fn broadcast_to_both(
    client: &mut Client,
    sources: &[Arc<FakeSource>],
) -> (Transaction, String) {
    for source in sources {
        source.with(|s| s.forget_broadcasts = true);
    }
    let (tx, hex, line) = large_broadcast();
    client.write_or_close(&line).await;
    let reply = client.line().await.expect("broadcast reply");
    assert!(reply["result"] == tx.compute_txid().to_string());
    for source in sources {
        source.with(|s| {
            assert_eq!(s.received.len(), 1);
            assert!(s.received[0] == hex);
        });
    }
    (tx, hex)
}

#[tokio::test(start_paused = true)]
async fn a_synthetic_witness_v2_output_transaction_near_the_standard_weight_limit_is_broadcast_and_read_back()
 {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    // With honest explorers the whole transaction comes back byte for byte.
    for source in sources {
        source.with(|s| s.mempool.insert(txid, tx.clone()));
    }
    let reply = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert!(reply["result"] == hex);
}

#[tokio::test(start_paused = true)]
async fn an_explorer_can_swap_the_witness_of_an_unconfirmed_read_back() {
    // This records a known limit. The node should check an unconfirmed read-back
    // against the wtxid of our own broadcast. The txid omits the witness.
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (mut tx, _) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    let wtxid = tx.compute_wtxid();
    let mut items = tx.input[0].witness.to_vec();
    items[0][0] ^= 1;
    tx.input[0].witness = Witness::from_slice(&items);
    assert!(tx.compute_txid() == txid);
    assert!(tx.compute_wtxid() != wtxid);
    for source in sources {
        source.with(|s| s.mempool.insert(txid, tx.clone()));
    }
    let reply = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert!(reply["result"] == tx_hex(&tx));
}

fn padded_ping(len: usize) -> Vec<u8> {
    let mut line = br#"{"id":1,"method":"server.ping"}"#.to_vec();
    line.resize(len, b' ');
    line.push(b'\n');
    line
}

fn too_complex() -> Value {
    json!({
        "jsonrpc": "2.0", "id": null,
        "error": {"code": -32600, "message": "request too complex (limit 8192 values)"}
    })
}

#[tokio::test(start_paused = true)]
async fn a_line_of_many_tiny_values_is_refused_before_parsing() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    let mut line = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"server.ping","ignored":["#);
    line.push_str(&r#"{"":0},"#.repeat(149_000));
    line.pop();
    line.push_str("]}");
    assert!(line.len() > 1_000_000 && line.len() <= LINE_LIMIT);
    line.push('\n');
    client.write_or_close(line.as_bytes()).await;
    assert_eq!(client.line().await.unwrap(), too_complex());
    assert_eq!(
        client.call("server.ping", json!([])).await,
        json!({"jsonrpc":"2.0","id":1,"result":null})
    );
}

#[tokio::test(start_paused = true)]
async fn a_line_at_the_value_limit_is_still_answered() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    let pong = json!({"jsonrpc":"2.0","id":1,"result":null});
    // The outer object and three commas cost four. The array costs one per scalar.
    let ping = |n| json!({"jsonrpc":"2.0","id":1,"method":"server.ping","ignored":vec![0; n]});
    assert_eq!(client.send(ping(8192 - 4)).await, pong);
    assert_eq!(client.send(ping(8192 - 3)).await, too_complex());
    assert_eq!(
        client
            .call("server.ping", json!(["[{,".repeat(20_000)]))
            .await,
        pong
    );

    // The batch opener also counts, and a refusal must not renew the idle timer.
    sleep(Duration::from_secs(899)).await;
    assert_eq!(client.send(json!([ping(8192 - 4)])).await, too_complex());
    assert!(client.line().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_raw_value_string_cannot_hide_an_over_limit_array() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    // Even an escaped spelling of the private key makes Value parse the string again.
    let raw = format!(
        r#"{{"\u0024serde_json::private::RawValue":"[{}0]"}}"#,
        "0,".repeat(8192)
    );
    let mut line = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"server.ping","params":[{raw}]}}"#);
    line.push('\n');
    client.write_or_close(line.as_bytes()).await;
    assert_eq!(
        client.line().await.unwrap(),
        json!({
            "jsonrpc": "2.0", "id": null,
            "error": {"code": -32700, "message": "parse error"}
        })
    );
}

#[tokio::test(start_paused = true)]
async fn a_line_exactly_at_the_cap_is_parsed() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    client.write_or_close(&padded_ping(LINE_LIMIT)).await;
    assert_eq!(
        client.line().await.unwrap(),
        json!({"id":1,"result":null,"error":null})
    );
}

#[tokio::test(start_paused = true)]
async fn a_line_one_byte_over_the_cap_gets_one_error_then_the_close() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    let mut lines = padded_ping(LINE_LIMIT + 1);
    lines.extend_from_slice(b"{\"id\":2,\"method\":\"server.ping\"}\n");
    client.write_or_close(&lines).await;
    client.expect_oversized_then_eof().await;
}

struct CountingStream {
    stream: DuplexStream,
    read: Arc<AtomicUsize>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.read
            .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn an_endless_line_is_cut_off_at_the_cap_not_read_to_the_end() {
    let (node, _) = setup().await;
    let (client, stream) = tokio::io::duplex(DUPLEX_SIZE);
    let read = Arc::new(AtomicUsize::new(0));
    let server = CountingStream {
        stream,
        read: read.clone(),
    };
    tokio::spawn(serve_connection(node, Ipv4Addr::LOCALHOST.into(), server));
    let mut client = Client(BufReader::new(client));
    let start = Instant::now();
    let writer = tokio::spawn(async move {
        let chunk = [b'x'; DUPLEX_SIZE];
        let mut sent = 0;
        while sent < 8 * 1024 * 1024 {
            match client.0.get_mut().write(&chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => sent += n,
            }
        }
        (client, sent)
    });
    let (mut client, sent) = writer.await.unwrap();
    client.expect_oversized_then_eof().await;
    assert!(start.elapsed() < Duration::from_secs(30));
    // One fill can read at most the duplex contents. One more buffer can sit unread.
    let read = read.load(Ordering::Relaxed);
    assert!(
        (LINE_LIMIT + 1..=LINE_LIMIT + DUPLEX_SIZE).contains(&read),
        "read {read} bytes"
    );
    assert!(
        (read..=LINE_LIMIT + 2 * DUPLEX_SIZE).contains(&sent),
        "sent {sent} bytes"
    );
}

#[tokio::test(start_paused = true)]
async fn the_cap_is_per_line_not_per_connection() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    let ping = padded_ping(600 * 1024);
    for _ in 0..3 {
        client.write_or_close(&ping).await;
        assert_eq!(
            client.line().await.unwrap(),
            json!({"id":1,"result":null,"error":null})
        );
    }
    client.write_or_close(&padded_ping(LINE_LIMIT + 1)).await;
    client.expect_oversized_then_eof().await;
}

#[tokio::test(start_paused = true)]
async fn an_oversized_batch_gets_the_same_single_error() {
    let (node, _) = setup().await;
    let mut client = Client::connect(node);
    let mut batch = br#"[{"id":1,"method":"server.ping"}"#.to_vec();
    batch.resize(LINE_LIMIT, b' ');
    batch.extend_from_slice(b"]\n");
    client.write_or_close(&batch).await;
    client.expect_oversized_then_eof().await;
}

#[tokio::test(start_paused = true)]
async fn a_slow_upload_is_cut_off_at_30_seconds_with_no_reply() {
    // This records a known limit we want to fix. Even steady progress cannot
    // prevent a drop without reply or relay 30 seconds after the first byte.
    let (node, sources) = setup().await;
    let (tx, _, line) = large_broadcast();
    let mut client = Client::connect(node.clone());
    let mut parts = line.chunks(line.len().div_ceil(4));
    let start = Instant::now();
    client
        .0
        .get_mut()
        .write_all(parts.next().unwrap())
        .await
        .unwrap();
    for part in parts {
        sleep(Duration::from_secs(10)).await;
        client.write_or_close(part).await;
    }
    assert!(client.line().await.is_none());
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    for source in sources {
        assert!(source.with(|s| s.received.is_empty()));
    }

    let mut client = Client::connect(node);
    let (first, rest) = line.split_at(line.len() / 2);
    client.0.get_mut().write_all(first).await.unwrap();
    sleep(Duration::from_secs(29)).await;
    client.write_or_close(rest).await;
    let reply = client.line().await.expect("broadcast reply");
    assert!(reply["result"] == tx.compute_txid().to_string());
}

#[tokio::test(start_paused = true)]
async fn a_client_that_never_reads_cannot_hold_a_connection_open() {
    const TINY_DUPLEX: usize = 64;
    let (node, _) = setup().await;
    // Keep three of the four slots for this peer occupied throughout.
    let pong = json!({"jsonrpc":"2.0","id":1,"result":null});
    let mut peers = Vec::new();
    for _ in 0..3 {
        let mut peer = Client::connect(node.clone());
        assert_eq!(peer.call("server.ping", json!([])).await, pong);
        peers.push(peer);
    }
    let connect = || {
        let (client, server) = tokio::io::duplex(TINY_DUPLEX);
        let task = tokio::spawn(serve_connection(
            node.clone(),
            Ipv4Addr::LOCALHOST.into(),
            server,
        ));
        (client, task)
    };
    let (mut client, server) = connect();
    let start = Instant::now();
    let writer = tokio::spawn(async move {
        let line = padded_ping(LINE_LIMIT + 1);
        // Force the server to read the first byte before the pause. Its error
        // write only has the remaining 20 seconds of the frame deadline.
        client.write_all(&line[..128]).await.unwrap();
        sleep(Duration::from_secs(10)).await;
        let _ = client.write_all(&line[128..]).await;
        client
    });
    let mut unread = writer.await.unwrap();
    timeout(Duration::from_secs(31), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    let mut prefix = Vec::new();
    unread.read_to_end(&mut prefix).await.unwrap();
    let mut expected = serde_json::to_vec(&oversized_error()).unwrap();
    expected.push(b'\n');
    assert_eq!(prefix, &expected[..TINY_DUPLEX]);

    // Ordinary replies propagate a write timeout to serve_connection's caller.
    let (mut client, server) = connect();
    let start = Instant::now();
    client
        .write_all(b"{\"id\":1,\"method\":\"server.features\"}\n")
        .await
        .unwrap();
    let error = timeout(Duration::from_secs(31), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), Duration::from_secs(30));

    let mut fresh = Client::connect(node);
    assert_eq!(fresh.call("server.ping", json!([])).await, pong);
}
