#![cfg(feature = "server")]

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::{Block, TxMerkleNode};
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use trust_issues::electrum::{peer_allowed, serve_connection};
use trust_issues::node::{ManualClock, Node, header_hex};
use trust_issues::proof::verify_merkle_branch;

struct Client(BufReader<DuplexStream>);

impl Client {
    fn connect(node: Arc<Node>) -> Self {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(serve_connection(node, Ipv4Addr::LOCALHOST.into(), server));
        Self(BufReader::new(client))
    }

    async fn line(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(65), self.0.read_line(&mut line))
            .await
            .expect("server response or EOF")
            .unwrap();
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
}

async fn setup(blocks: &[Block]) -> (Arc<Node>, [Arc<FakeSource>; 2], Client) {
    let sources = [
        FakeSource::honest("a", blocks),
        FakeSource::honest("b", blocks),
    ];
    let (node, _) = started_node(&sources, blocks).await;
    let client = Client::connect(node.clone());
    (node, sources, client)
}

#[tokio::test(start_paused = true)]
async fn wallets_negotiate_the_highest_common_version_once() {
    let (node, _, _) = setup(&[genesis()]).await;
    for (offer, version) in [
        (json!(["1.3", "1.4.2"]), "1.4.2"),
        (json!("1.4"), "1.4"),
        (json!(["1.4", "1.6"]), "1.4.2"),
        (json!("1.4.1"), "1.4.1"),
    ] {
        let mut client = Client::connect(node.clone());
        let params = json!(["wallet", offer]);
        let reply = client.call("server.version", params.clone()).await;
        assert_eq!(
            reply["result"],
            json!([concat!("Trust Issues ", env!("CARGO_PKG_VERSION")), version])
        );
        assert!(client.call("server.version", params).await["error"].is_object());
    }
    let mut client = Client::connect(node);
    assert!(
        client
            .call("server.version", json!(["wallet", "1.2"]))
            .await["error"]
            .is_object()
    );
    assert_eq!(client.line().await, None);
}

#[tokio::test(start_paused = true)]
async fn batches_preserve_request_styles_ids_and_notifications() {
    let (_, _, mut client) = setup(&[genesis()]).await;
    let old = json!({"id":"old","method":"server.ping","params":[]});
    let new = json!({"jsonrpc":"2.0","id":7,"method":"server.donation_address"});
    let note = json!({"jsonrpc":"2.0","method":"server.ping"});
    assert_eq!(
        client.send(json!([old, new, note])).await,
        json!([
            {"id":"old","result":null,"error":null},
            {"jsonrpc":"2.0","id":7,"result":""}
        ])
    );
    let full = vec![old.clone(); 100];
    assert_eq!(
        client.send(json!(full)).await.as_array().unwrap().len(),
        100
    );
    assert!(client.send(json!(vec![old; 101])).await["error"].is_object());
    assert_eq!(
        client
            .send(json!({"jsonrpc": "1.0", "id": 8, "method": "unknown"}))
            .await,
        json!({"id": 8, "result": null, "error": {"code": -32601, "message": "unknown method"}})
    );
}

#[tokio::test(start_paused = true)]
async fn line_limit_accepts_512_kib_and_closes_on_the_next_byte() {
    let (_, _, mut client) = setup(&[genesis()]).await;
    let mut line = br#"{"id":1,"method":"server.ping"}"#.to_vec();
    line.resize(512 * 1024, b' ');
    line.push(b'\n');
    client.0.get_mut().write_all(&line).await.unwrap();
    assert!(client.line().await.unwrap()["error"].is_null());
    *line.last_mut().unwrap() = b' ';
    client.0.get_mut().write_all(&line).await.unwrap();
    assert_eq!(client.line().await, None);
}

#[tokio::test(start_paused = true)]
async fn features_banner_and_static_methods_describe_this_node() {
    let blocks = [genesis()];
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let (node, clock) = started_node(&sources, &blocks).await;
    let mut client = Client::connect(node.clone());
    let banner =
        "Trust Issues: chain data from 2 block explorers over Tor, checked where it can be proven.";
    assert!(node.is_synced());
    assert_eq!(
        client.call("server.banner", json!([])).await["result"],
        format!("{banner}\nSynced")
    );
    clock.advance(3600);
    assert_eq!(
        client.call("server.banner", json!([])).await["result"],
        format!("{banner}\nNot synced yet")
    );
    assert_eq!(
        client.call("server.features", json!([])).await["result"],
        json!({
            "genesis_hash":genesis().block_hash().to_string(),"hosts":{},"protocol_min":"1.4","protocol_max":"1.4.2",
            "pruning":null,"server_version":concat!("Trust Issues ",env!("CARGO_PKG_VERSION")),"hash_function":"sha256"
        })
    );
    for (method, expected) in [
        ("blockchain.relayfee", json!(0.00001)),
        ("mempool.get_fee_histogram", json!([])),
        ("server.peers.subscribe", json!([])),
    ] {
        assert_eq!(client.call(method, json!([])).await["result"], expected);
    }
}

#[tokio::test(start_paused = true)]
async fn header_subscriber_receives_the_new_proven_tip_on_an_idle_socket() {
    let mut blocks = build_chain(2, 1);
    let (node, sources, mut client) = setup(&blocks).await;
    let method = "blockchain.headers.subscribe";
    assert_eq!(
        client.call(method, json!([])).await["result"],
        json!({"height":2,"hex":header_hex(&blocks[2].header)})
    );
    // A partial request spanning a notification must survive the timer firing.
    client
        .0
        .get_mut()
        .write_all(br#"{"method":"server."#)
        .await
        .unwrap();
    extend(&mut blocks, 1, 1);
    for source in sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        client.line().await.unwrap(),
        json!({"jsonrpc":"2.0","method":method,"params":[{"height":3,"hex":header_hex(&blocks[3].header)}]})
    );
    client
        .0
        .get_mut()
        .write_all(b"ping\",\"id\":3}\n")
        .await
        .unwrap();
    assert_eq!(
        client.line().await.unwrap(),
        json!({"id":3,"result":null,"error":null})
    );
}

#[tokio::test(start_paused = true)]
async fn single_headers_cross_check_old_heights_and_refuse_checkpoint_proofs() {
    let blocks = build_chain(10, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = Arc::new(Node::new(
        settings(Some((8, blocks[8].block_hash()))),
        vec![a, b.clone()],
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    node.tick().await;
    let mut client = Client::connect(node);
    for h in [0, 3, 9] {
        assert_eq!(
            client.call("blockchain.block.header", json!([h])).await["result"],
            header_hex(&blocks[h].header)
        );
    }
    b.with(|s| s.fail = Some(trust_issues::source::SourceError::NotFound));
    assert!(client.call("blockchain.block.header", json!([2])).await["error"].is_object());
    for (method, params) in [
        ("blockchain.block.header", json!([9, 10])),
        ("blockchain.block.headers", json!([9, 1, 10])),
    ] {
        assert_eq!(
            client.call(method, params).await["error"]["message"],
            "checkpoint proofs are not supported yet"
        );
    }
    assert!(client.call("blockchain.block.headers", json!([3, 1])).await["error"].is_object());
}

#[tokio::test(start_paused = true)]
async fn header_ranges_stop_at_the_tip_and_at_2016() {
    let blocks = build_chain(2017, 1);
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    for source in &sources {
        source.with(|s| {
            s.extra_headers
                .extend(blocks.iter().map(|b| (b.block_hash(), b.header)))
        });
    }
    let (node, _) = started_node(&sources, &blocks).await;
    node.tick().await;
    let mut client = Client::connect(node);
    for (start, count) in [(1, 2016), (2016, 2), (2018, 0)] {
        let reply = client
            .call("blockchain.block.headers", json!([start, 5000]))
            .await;
        let hex: String = blocks
            .iter()
            .skip(start)
            .take(count)
            .map(|b| header_hex(&b.header))
            .collect();
        assert_eq!(reply["result"], json!({"count":count,"hex":hex,"max":2016}));
    }
}

#[tokio::test(start_paused = true)]
async fn fees_use_btc_per_kb_and_signal_missing_estimates() {
    let blocks = [genesis()];
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    for source in &sources {
        source.with(|s| s.fees.clear());
    }
    let (node, _) = started_node(&sources, &blocks).await;
    let mut client = Client::connect(node.clone());
    let fee = "blockchain.estimatefee";
    assert_eq!(client.call(fee, json!([6])).await["result"], -1);
    for source in sources {
        source.with(|s| s.fees.insert(6, 10.0));
    }
    node.refresh_fees().await;
    assert_eq!(client.call(fee, json!([6])).await["result"], 0.0001);
}

#[tokio::test(start_paused = true)]
async fn raw_transactions_and_bluewallet_verbose_fallback() {
    let blocks = build_chain(1, 1);
    let (_, _, mut client) = setup(&blocks).await;
    let tx = &blocks[1].txdata[0];
    let id = tx.compute_txid().to_string();
    let method = "blockchain.transaction.get";
    assert_eq!(client.call(method, json!([id])).await["result"], tx_hex(tx));
    assert_eq!(
        client.call(method, json!([id, true])).await["error"]["message"],
        "verbose transactions are currently unsupported"
    );
    assert!(client.call(method, json!(["00".repeat(32)])).await["error"].is_object());
}

#[tokio::test(start_paused = true)]
async fn merkle_branches_verify_in_display_order_and_bad_sources_are_excluded() {
    let mut blocks = build_chain(1, 1);
    let tx = spend(&blocks[1].txdata[0], 0, 1000, 2);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        1,
        REGTEST_BITS,
    ));
    let (node, sources, mut client) = setup(&blocks).await;
    let id = tx.compute_txid();
    let method = "blockchain.transaction.get_merkle";
    let reply = client.call(method, json!([id.to_string(), 2])).await;
    let sibling = blocks[2].txdata[0].compute_txid();
    assert_eq!(
        reply["result"],
        json!({"block_height":2,"merkle":[sibling.to_string()],"pos":1})
    );
    let hash: TxMerkleNode = reply["result"]["merkle"][0]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    verify_merkle_branch(id, &[hash], 1, &blocks[2].header).unwrap();
    assert!(client.call(method, json!([id.to_string(), 1])).await["error"].is_object());
    assert!(!node.alarms().contains_key("source-bad:a"));
    // Keep the advertised header unchanged, but build a proof using a different sibling.
    sources[0].with(|s| s.blocks[2].txdata[0] = coinbase(2, 99));
    sources[1].with(|s| s.fail = Some(trust_issues::source::SourceError::NotFound));
    assert!(client.call(method, json!([id.to_string(), 2])).await["error"].is_object());
    assert!(node.alarms().contains_key("source-bad:a"));
}

#[tokio::test(start_paused = true)]
async fn a_merkle_proof_requires_a_verified_transaction_leaf() {
    let mut blocks = build_chain(1, 1);
    let mut tx = spend(&blocks[1].txdata[0], 0, 1000, 2);
    tx.output[0].script_pubkey = bitcoin::ScriptBuf::from_bytes(vec![0x51; 4]);
    assert_eq!(tx.base_size(), 64);
    let id = tx.compute_txid().to_string();
    blocks.push(mine(&blocks[1].header, 2, vec![tx], 1, REGTEST_BITS));
    let (_, _, mut client) = setup(&blocks).await;
    assert!(
        client
            .call("blockchain.transaction.get_merkle", json!([id, 2]))
            .await["error"]
            .is_object()
    );
}

#[tokio::test(start_paused = true)]
async fn broadcast_reaches_both_explorers_and_cleans_refusals() {
    let (_, sources, mut client) = setup(&[genesis()]).await;
    let tx = spend(&genesis().txdata[0], 0, 1000, 2);
    let method = "blockchain.transaction.broadcast";
    assert_eq!(
        client.call(method, json!([tx_hex(&tx)])).await["result"],
        tx.compute_txid().to_string()
    );
    for source in sources {
        source.with(|s| {
            assert_eq!(s.received, vec![tx_hex(&tx)]);
            s.reject_body = Some("missing inputs sensitive explorer text".into());
        });
    }
    let reply = client
        .call(method, json!([tx_hex(&spend(&tx, 0, 900, 3))]))
        .await;
    assert_eq!(reply["error"]["message"], "missing inputs");
}

#[tokio::test(start_paused = true)]
async fn address_methods_report_a2_and_unknown_methods_have_a_fixed_error() {
    let (_, _, mut client) = setup(&[genesis()]).await;
    for suffix in [
        "get_history",
        "get_mempool",
        "get_balance",
        "listunspent",
        "subscribe",
        "unsubscribe",
    ] {
        let reply = client
            .call(
                &format!("blockchain.scripthash.{suffix}"),
                json!(["private"]),
            )
            .await;
        assert_eq!(
            reply["error"]["message"],
            "address lookups are coming in the next version"
        );
        assert!(matches!(reply["error"]["code"].as_i64(), Some(1 | -32601)));
    }
    assert_eq!(
        client.call("unknown private text", json!([])).await["error"],
        json!({"code":-32601,"message":"unknown method"})
    );
}

#[test]
fn only_loopback_and_private_network_peers_are_allowed() {
    for ip in [
        "127.0.0.1",
        "::1",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.5",
        "169.254.1.1",
        "fc00::1",
        "fd00::1",
        "fe80::1",
        "febf::1",
        "::ffff:192.168.1.5",
    ] {
        assert!(peer_allowed(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "172.32.0.1",
        "8.8.8.8",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "fec0::1",
        "::",
        "0.0.0.0",
    ] {
        assert!(!peer_allowed(ip.parse().unwrap()), "{ip}");
    }
}

#[tokio::test(start_paused = true)]
async fn abbreviated_versions_default_to_protocol_1_4() {
    let (node, _, _) = setup(&[genesis()]).await;
    for params in [json!([]), json!(["x"]), json!({})] {
        let mut client = Client::connect(node.clone());
        assert_eq!(
            client.call("server.version", params).await["result"][1],
            "1.4"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_malformed_version_leaves_the_handshake_available() {
    let (_, _, mut client) = setup(&[genesis()]).await;
    for bad in [json!([null]), json!(["x", [7]])] {
        assert_eq!(
            client.call("server.version", bad).await["error"]["code"],
            -32602
        );
    }
    assert_eq!(
        client.call("server.version", json!(["x", "1.4.1"])).await["result"][1],
        "1.4.1"
    );
}

#[tokio::test(start_paused = true)]
async fn legacy_header_subscribers_receive_a_null_id() {
    let mut blocks = build_chain(1, 1);
    let (node, sources, mut client) = setup(&blocks).await;
    let method = "blockchain.headers.subscribe";
    assert_eq!(
        client.send(json!({"id":7,"method":method})).await["result"]["height"],
        1
    );
    extend(&mut blocks, 1, 1);
    for s in sources {
        s.set_chain(&blocks);
    }
    node.tick().await;
    assert_eq!(
        client.line().await.unwrap(),
        json!({"id":null,"method":method,
        "params":[{"height":2,"hex":header_hex(&blocks[2].header)}]})
    );
}

#[tokio::test(start_paused = true)]
async fn oversized_batch_is_rejected_before_decoding_nested_values() {
    let (_, _, mut client) = setup(&[genesis()]).await;
    // Legal JSON deeper than Value's recursion limit. Size rejection must win.
    let line = format!(
        "  [ {}0{},{}0]\n",
        "[".repeat(200),
        "]".repeat(200),
        "0,".repeat(99)
    );
    client.0.get_mut().write_all(line.as_bytes()).await.unwrap();
    assert_eq!(client.line().await.unwrap()["error"]["code"], -32600);
}

#[tokio::test(start_paused = true)]
async fn batches_allow_at_most_4032_requested_headers() {
    let (_, _, mut client) = setup(&[genesis()]).await;
    let req = json!({"id":1,"method":"blockchain.block.headers","params":[0,2016]});
    let replies = client.send(json!([req, req, req])).await;
    assert_eq!(replies[0]["result"]["count"], 1);
    assert_eq!(replies[1]["result"]["count"], 1);
    assert!(replies[2]["error"].is_object());
    assert_eq!(client.send(req).await["result"]["count"], 1);
}

#[tokio::test(start_paused = true)]
async fn broadcast_notifications_never_reach_explorers() {
    let (_, sources, mut client) = setup(&[genesis()]).await;
    let hex = tx_hex(&spend(&genesis().txdata[0], 0, 1000, 1));
    let replies = client
        .send(json!([
            {"method":"blockchain.transaction.broadcast","params":[hex]},
            {"id":null,"method":"blockchain.transaction.broadcast","params":[hex]},
            {"id":1,"method":"server.ping"}
        ]))
        .await;
    assert_eq!(replies.as_array().unwrap().len(), 1);
    for s in sources {
        assert!(s.with(|s| s.received.is_empty()));
    }
}

fn connection(
    node: &Arc<Node>,
    peer: &str,
    capacity: usize,
) -> (Client, tokio::task::JoinHandle<std::io::Result<()>>) {
    let (c, s) = tokio::io::duplex(capacity);
    (
        Client(BufReader::new(c)),
        tokio::spawn(serve_connection(node.clone(), peer.parse().unwrap(), s)),
    )
}

#[tokio::test(start_paused = true)]
async fn peer_and_global_connection_limits_release_on_disconnect() {
    let (node, _, initial) = setup(&[genesis()]).await;
    drop(initial);
    let mut live = Vec::new();
    for group in 1..=4 {
        for _ in 0..4 {
            let mut client = connection(&node, &format!("10.0.0.{group}"), 256).0;
            assert_eq!(client.call("server.ping", json!([])).await["id"], 1);
            live.push(client);
        }
        assert_eq!(
            connection(&node, &format!("::ffff:10.0.0.{group}"), 256)
                .0
                .line()
                .await,
            None
        );
    }
    assert_eq!(connection(&node, "10.0.0.5", 256).0.line().await, None);
    live.pop();
    tokio::task::yield_now().await;
    assert_eq!(
        connection(&node, "10.0.0.5", 256)
            .0
            .call("server.ping", json!([]))
            .await["id"],
        1
    );
}

#[path = "common/log.rs"]
mod log;
#[tokio::test(start_paused = true)]
async fn refused_peers_and_full_connections_log_once_per_minute() {
    let (node, _, _) = setup(&[genesis()]).await;
    let sink = log::LogSink::default();
    let _guard = sink.capture();
    let mut live = Vec::new();
    for _ in 0..4 {
        live.push(connection(&node, "10.1.2.3", 256).0);
    }
    for (seconds, expected) in [(0, 2), (59, 2), (1, 4)] {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        for peer in ["8.8.8.8", "8.8.8.8", "10.1.2.3", "10.1.2.3"] {
            let (client, task) = connection(&node, peer, 256);
            tokio::task::yield_now().await;
            drop(client);
            task.await.unwrap().unwrap();
        }
        let logs = sink.text();
        assert_eq!(
            logs.lines().filter(|l| l.contains("WARN")).count(),
            expected,
            "{logs}"
        );
        assert!(!logs.contains("8.8.8.8") && !logs.contains("10.1.2.3"));
    }
}

#[tokio::test(start_paused = true)]
async fn partial_frames_expire_30_seconds_after_the_first_byte() {
    let (node, _, _) = setup(&[genesis()]).await;
    let (mut c, task) = connection(&node, "127.0.0.1", 256);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(300)).await;
    c.0.get_mut().write_all(b"{").await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    c.0.get_mut().write_all(b" ").await.unwrap();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_resets_only_on_a_complete_request() {
    let (node, _, _) = setup(&[genesis()]).await;
    let (mut c, task) = connection(&node, "127.0.0.1", 256);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(899)).await;
    assert_eq!(c.call("server.ping", json!([])).await["id"], 1);
    tokio::time::advance(Duration::from_secs(899)).await;
    c.0.get_mut().write_all(b"{").await.unwrap();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_blocked_writer_releases_its_connection_after_30_seconds() {
    let (node, _, _) = setup(&[genesis()]).await;
    let (mut c, task) = connection(&node, "127.0.0.1", 32);
    c.0.get_mut()
        .write_all(b"{\"id\":1,\"method\":\"server.features\"}\n")
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn confirmed_witness_bytes_come_from_the_verified_block() {
    check_confirmed_witness(None).await;
}

#[tokio::test(start_paused = true)]
async fn a_stale_status_cannot_hide_a_proven_witness() {
    // Exercise both orders regardless of the node's rotating first choice.
    for stale in [0, 1] {
        check_confirmed_witness(Some(stale)).await;
    }
}

async fn check_confirmed_witness(stale: Option<usize>) {
    use bitcoin::hashes::Hash;
    let mut blocks = build_chain(1, 1);
    let mut tx = spend(&blocks[1].txdata[0], 0, 1000, 2);
    tx.input[0].witness.push([1, 2, 3]);
    let mut b = mine(&blocks[1].header, 2, vec![tx.clone()], 1, REGTEST_BITS);
    let reserved = [0; 32];
    b.txdata[0].input[0].witness.push(reserved);
    let commitment = Block::compute_witness_commitment(&b.witness_root().unwrap(), &reserved);
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend(commitment.to_byte_array());
    b.txdata[0].output.push(bitcoin::TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
    });
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    while b.header.validate_pow(b.header.target()).is_err() {
        b.header.nonce += 1;
    }
    assert!(b.check_witness_commitment());
    blocks.push(b);
    let (_, sources, mut client) = setup(&blocks).await;
    let mut altered = tx.clone();
    altered.input[0].witness.push([4]);
    if let Some(i) = stale {
        sources[i].with(|s| {
            s.visible = 1;
            s.mempool.insert(tx.compute_txid(), altered.clone());
        });
    }
    for s in sources {
        s.with(|s| s.raw_tx_override = Some(altered.clone()));
    }
    assert_eq!(
        client
            .call(
                "blockchain.transaction.get",
                json!([tx.compute_txid().to_string()])
            )
            .await["result"],
        tx_hex(&tx)
    );
}

#[tokio::test(start_paused = true)]
async fn electrum_relays_preserve_lnd_pending_witness_and_saved_state() {
    let (node, _, mut client) = setup(&[genesis()]).await;
    let mut tx = spend(&genesis().txdata[0], 0, 1000, 1);
    tx.input[0].witness.push([1]);
    let id = node.broadcast(&tx_hex(&tx)).await.unwrap();
    let before = node.save_state().unwrap();
    tx.input[0].witness.push([2]);
    assert_eq!(
        client
            .call("blockchain.transaction.broadcast", json!([tx_hex(&tx)]))
            .await["result"],
        id.to_string()
    );
    assert_eq!(node.save_state().unwrap(), before);
    assert!(
        client
            .call("blockchain.transaction.broadcast", json!(["00"]))
            .await["error"]
            .is_object()
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_and_recent_relays_post_once_per_source() {
    let (node, sources, mut a) = setup(&[genesis()]).await;
    let mut b = Client::connect(node.clone());
    for s in &sources {
        s.with(|s| s.request_delay = Some(Duration::from_secs(1)));
    }
    let tx = spend(&genesis().txdata[0], 0, 1000, 1);
    let params = json!([tx_hex(&tx)]);
    let method = "blockchain.transaction.broadcast";
    let (one, two) = tokio::join!(
        a.call(method, params.clone()),
        b.call(method, params.clone())
    );
    assert_eq!(one["result"], tx.compute_txid().to_string());
    assert_eq!(two, one);
    tokio::time::advance(Duration::from_secs(28)).await;
    assert_eq!(a.call(method, params.clone()).await, one);
    for s in &sources {
        assert_eq!(s.with(|s| s.received.len()), 1);
    }
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(a.call(method, params).await, one);
    for s in sources {
        assert_eq!(s.with(|s| s.received.len()), 2);
    }
    assert!(
        trust_issues::state::decode(&node.save_state().unwrap())
            .unwrap()
            .pending
            .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn lookup_errors_never_record_echoed_txids_in_status() {
    use trust_issues::source::SourceError;
    let blocks = build_chain(1, 1);
    let id = blocks[1].txdata[0].compute_txid();
    for merkle in [false, true] {
        let (node, sources, mut client) = setup(&blocks).await;
        for s in sources {
            let error = Some(SourceError::Http {
                status: 400,
                body: id.to_string(),
            });
            s.with(|s| {
                if merkle {
                    s.merkle_error = error
                } else {
                    s.fail = error
                }
            });
        }
        if merkle {
            assert!(
                client
                    .call(
                        "blockchain.transaction.get_merkle",
                        json!([id.to_string(), 1])
                    )
                    .await["error"]
                    .is_object()
            );
        } else {
            assert!(node.get_tx(id).await.is_err());
        }
        let status = node.status().to_string();
        assert!(status.contains("HTTP 400"));
        assert!(!status.contains(&id.to_string()), "{status}");
    }
}

async fn tight_node(rate: f64, burst: f64) -> (Arc<Node>, [Arc<FakeSource>; 2]) {
    let blocks = [genesis()];
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let mut cfg = settings(Some((0, genesis().block_hash())));
    cfg.requests_per_sec = rate;
    cfg.burst = burst;
    let node = Arc::new(Node::new(
        cfg,
        vec![sources[0].clone(), sources[1].clone()],
        Arc::new(ManualClock::new(genesis().header.time.into())),
    ));
    node.start().await.unwrap();
    tokio::time::advance(Duration::from_secs(300)).await;
    (node, sources)
}

#[tokio::test(start_paused = true)]
async fn an_electrum_lookup_flood_leaves_the_next_lnd_lookup_on_time() {
    use tokio::time::Instant;
    let id = spend(&genesis().txdata[0], 0, 1000, 1).compute_txid();
    let lnd_tx = spend(&genesis().txdata[0], 0, 999, 2);
    let lnd_id = lnd_tx.compute_txid();
    // Both explorers know the transaction independently of this node.
    let (node, sources) = tight_node(0.5, 4.0).await;
    for source in &sources {
        source.with(|s| {
            s.mempool.insert(lnd_id, lnd_tx.clone());
            s.request_delay = Some(Duration::from_millis(1));
        });
    }
    let mut clients = Vec::new();
    for i in 1..=12 {
        let mut client = connection(&node, &format!("10.1.1.{i}"), 512).0;
        clients.push(tokio::spawn(async move {
            client
                .call("blockchain.transaction.get", json!([id.to_string()]))
                .await
        }));
    }
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(1)).await;
    for s in &sources {
        s.with(|s| s.request_delay = None);
    }
    let calls = || sources.iter().map(|s| s.with(|s| s.calls)).sum::<usize>();
    let before = calls();
    let start = Instant::now();
    assert_eq!(node.get_tx(lnd_id).await.unwrap().0, lnd_tx);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(calls() - before, 2, "raw transaction and status");
    let mut busy = 0;
    for task in clients {
        if task.await.unwrap()["error"]["message"] == "explorers are busy, try again shortly" {
            busy += 1;
        }
    }
    assert!(busy > 0);
}

#[tokio::test(start_paused = true)]
async fn an_ordinary_burst_after_electrum_waits_at_most_one_refill() {
    use futures::future::join_all;
    let (node, _) = tight_node(0.25, 5.0).await;
    let relay = |tag| tx_hex(&spend(&genesis().txdata[0], 0, 1000, tag));
    node.relay_for_electrum(&relay(1)).await.unwrap();
    let hex = relay(2);
    let mut competing = std::pin::pin!(node.relay_for_electrum(&hex));
    assert!(futures::poll!(&mut competing).is_pending());
    tokio::task::yield_now().await;
    let start = tokio::time::Instant::now();
    let answers = join_all((0..5).map(|_| node.refresh_fees())).await;
    assert_eq!(answers, vec![2; 5]);
    assert_eq!(start.elapsed(), Duration::from_secs(4));
}

#[tokio::test(start_paused = true)]
async fn electrum_never_dispatches_while_an_ordinary_caller_is_waiting() {
    let (node, sources) = tight_node(1.0, 2.0).await;
    assert_eq!(node.refresh_fees().await, 2);
    assert_eq!(node.refresh_fees().await, 2);
    let mut booked = std::pin::pin!(node.refresh_fees());
    assert!(futures::poll!(&mut booked).is_pending());
    // Refill to capacity without polling the caller that owns the due slot.
    tokio::time::advance(Duration::from_secs(4)).await;
    // A newer ticket can dispatch while the overdue owner is still asleep.
    assert_eq!(node.refresh_fees().await, 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    let hex = tx_hex(&spend(&genesis().txdata[0], 0, 1000, 1));
    let mut relay = std::pin::pin!(node.relay_for_electrum(&hex));
    assert!(futures::poll!(&mut relay).is_pending());
    tokio::task::yield_now().await;
    for s in &sources {
        assert!(s.with(|s| s.received.is_empty()));
    }
    assert_eq!(booked.await, 2);
    relay.await.unwrap();
    for s in sources {
        assert_eq!(s.with(|s| s.received.len()), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn only_two_electrum_explorer_operations_run_at_once() {
    let (node, sources, _) = setup(&[genesis()]).await;
    // Let the startup requests refill before measuring simultaneous dispatch.
    tokio::time::advance(Duration::from_secs(10)).await;
    for s in &sources {
        s.with(|s| s.request_delay = Some(Duration::from_secs(2)));
    }
    let before: usize = sources.iter().map(|s| s.with(|s| s.calls)).sum();
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut c = Client::connect(node.clone());
        clients.push(tokio::spawn(async move {
            c.call("blockchain.transaction.get", json!(["00".repeat(32)]))
                .await
        }));
    }
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    let after: usize = sources.iter().map(|s| s.with(|s| s.calls)).sum();
    assert_eq!(after - before, 2);
    for c in clients {
        c.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn spare_token_waits_end_at_ten_or_thirty_seconds() {
    let (node, sources) = tight_node(0.249, 5.0).await;
    let mut c = Client::connect(node);
    let tx = spend(&genesis().txdata[0], 0, 1000, 1);
    let id = tx.compute_txid().to_string();
    let calls = sources.each_ref().map(|s| s.with(|s| s.calls));
    for (method, params, seconds) in [
        ("blockchain.transaction.get", json!([id]), 10),
        ("blockchain.transaction.get_merkle", json!([id, 0]), 10),
        ("blockchain.transaction.broadcast", json!([tx_hex(&tx)]), 30),
    ] {
        let start = tokio::time::Instant::now();
        let reply = c.call(method, params).await;
        assert_eq!(
            reply["error"]["message"],
            "explorers are busy, try again shortly"
        );
        assert_eq!(start.elapsed(), Duration::from_secs(seconds));
    }
    assert_eq!(sources.each_ref().map(|s| s.with(|s| s.calls)), calls);
    for s in sources {
        assert!(s.with(|s| s.received.is_empty()));
    }
}

#[tokio::test(start_paused = true)]
async fn old_header_votes_use_only_spare_tokens() {
    let blocks = build_chain(10, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let mut cfg = settings(Some((8, blocks[8].block_hash())));
    cfg.requests_per_sec = 0.01;
    let node = Arc::new(Node::new(
        cfg,
        vec![a.clone(), b.clone()],
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    let before = [&a, &b].map(|s| s.with(|s| s.calls));
    let mut c = Client::connect(node);
    let start = tokio::time::Instant::now();
    assert_eq!(
        c.call("blockchain.block.header", json!([3])).await["error"]["message"],
        "explorers are busy, try again shortly"
    );
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    assert_eq!([&a, &b].map(|s| s.with(|s| s.calls)), before);
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_relay_waiter_keeps_the_same_posts_in_flight() {
    let (node, sources, _) = setup(&[genesis()]).await;
    // Let the startup requests refill before measuring simultaneous dispatch.
    tokio::time::advance(Duration::from_secs(10)).await;
    sources[1].with(|s| s.request_delay = Some(Duration::from_secs(5)));
    let hex = tx_hex(&spend(&genesis().txdata[0], 0, 1000, 1));
    let caller = tokio::spawn({
        let node = node.clone();
        let hex = hex.clone();
        async move { node.relay_for_electrum(&hex).await }
    });
    tokio::task::yield_now().await;
    assert_eq!(sources[0].with(|s| s.received.len()), 1);
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    node.relay_for_electrum(&hex).await.unwrap();
    for s in sources {
        assert_eq!(s.with(|s| s.received.len()), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_reports_the_refusal_when_other_sources_are_unreachable() {
    let blocks = [genesis()];
    let sources = ["a", "b", "c"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    sources[0].with(|s| s.reject_body = Some("missing inputs".into()));
    for s in &sources[1..] {
        s.with(|s| s.fail = Some(trust_issues::source::SourceError::Transport("down".into())));
    }
    let hex = tx_hex(&spend(&genesis().txdata[0], 0, 1000, 1));
    assert_eq!(
        node.relay_for_electrum(&hex).await.unwrap_err().message,
        "missing inputs"
    );
}

#[tokio::test(start_paused = true)]
async fn malformed_lines_do_not_extend_the_idle_deadline() {
    let (node, _, _) = setup(&[genesis()]).await;
    let (mut c, task) = connection(&node, "10.0.0.3", 256);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(899)).await;
    c.0.get_mut().write_all(b"{}\n\n").await.unwrap();
    assert_eq!(c.line().await.unwrap()["error"]["code"], -32600);
    assert_eq!(c.line().await.unwrap()["error"]["code"], -32700);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn merkle_proofs_use_headers_already_walked_below_the_checkpoint() {
    let blocks = build_chain(8, 1);
    let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
    let mut params = bitcoin::params::Params::new(bitcoin::Network::Regtest);
    params.no_pow_retargeting = false;
    let node = Arc::new(
        Node::new(
            settings(Some((8, blocks[8].block_hash()))),
            vec![sources[0].clone(), sources[1].clone()],
            Arc::new(ManualClock::new(blocks[8].header.time.into())),
        )
        .with_chain_params(params),
    );
    node.start().await.unwrap();
    node.tick().await;
    assert!(node.with_chain(|c| c.walked_header(&blocks[3].block_hash()).is_some()));
    let mut c = Client::connect(node);
    assert_eq!(
        c.call(
            "blockchain.transaction.get_merkle",
            json!([blocks[3].txdata[0].compute_txid().to_string(), 3])
        )
        .await["result"],
        json!({"merkle":[],"pos":0,"block_height":3})
    );
}

#[tokio::test(start_paused = true)]
async fn old_header_disagreement_checks_the_remaining_voters() {
    let blocks = build_chain(10, 1);
    let side = build_chain(10, 2);
    let sources = ["a", "b", "c", "d"].map(|n| FakeSource::honest(n, &blocks));
    let node = Arc::new(Node::new(
        settings(Some((8, blocks[8].block_hash()))),
        sources
            .iter()
            .map(|s| s.clone() as Arc<dyn trust_issues::source::Source>)
            .collect(),
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    for i in [1, 3] {
        sources[i].with(|s| {
            s.at_height.insert(3, side[3].block_hash());
            s.extra_headers.insert(side[3].block_hash(), side[3].header);
        });
    }
    let mut c = Client::connect(node);
    assert!(c.call("blockchain.block.header", json!([3])).await["error"].is_object());
}

#[tokio::test(start_paused = true)]
async fn stalled_electrum_old_headers_keep_the_wallet_deadline() {
    let blocks = build_chain(10, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = Arc::new(Node::new(
        settings(Some((8, blocks[8].block_hash()))),
        vec![a.clone(), b.clone()],
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    for s in [a, b] {
        s.with(|s| s.hash_at_delay = Some(Duration::from_secs(120)));
    }
    let mut c = Client::connect(node);
    let start = tokio::time::Instant::now();
    assert!(c.call("blockchain.block.header", json!([3])).await["error"].is_object());
    assert_eq!(start.elapsed(), trust_issues::node::OLD_BLOCK_DEADLINE);
}

#[tokio::test(start_paused = true)]
async fn an_invalid_reply_cannot_hold_a_writer_past_idle_expiry() {
    let (node, _, _) = setup(&[genesis()]).await;
    let (mut c, task) = connection(&node, "10.0.0.3", 16);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(899)).await;
    c.0.get_mut().write_all(b"{}\n").await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn electrum_and_lnd_share_one_block_download() {
    let blocks = build_chain(2, 1);
    let (node, sources, mut client) = setup(&blocks).await;
    let count = || {
        sources
            .iter()
            .map(|s| s.with(|s| s.raw_block_calls))
            .sum::<usize>()
    };
    let before = count();
    for s in &sources {
        s.with(|s| s.raw_block_delay = Some(Duration::from_secs(6)));
    }
    tokio::time::advance(Duration::from_secs(20)).await;
    let block = &blocks[1];
    let tx = &block.txdata[0];
    let (lnd, wallet) = tokio::join!(
        node.get_block(block.block_hash()),
        client.call(
            "blockchain.transaction.get",
            json!([tx.compute_txid().to_string()])
        )
    );
    assert_eq!(*lnd.unwrap(), bitcoin::consensus::serialize(block));
    assert_eq!(wallet["result"], tx_hex(tx));
    assert_eq!(count() - before, 1);
}

async fn batch_node() -> (Arc<Node>, [Arc<FakeSource>; 2]) {
    let blocks = build_chain(10, 1);
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let node = Arc::new(Node::new(
        settings(Some((8, blocks[8].block_hash()))),
        vec![sources[0].clone(), sources[1].clone()],
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    (node, sources)
}

#[tokio::test(start_paused = true)]
async fn a_batch_stops_explorer_work_at_120_seconds() {
    let (node, sources) = batch_node().await;
    let mut client = Client::connect(node);
    let calls = || {
        sources
            .iter()
            .map(|s| s.with(|s| s.hash_at_calls))
            .sum::<usize>()
    };
    let before = calls();
    for s in &sources {
        s.with(|s| s.hash_at_delay = Some(Duration::from_secs(60)));
    }
    let req = |id| json!({"id":id,"method":"blockchain.block.header","params":[3]});
    let start = tokio::time::Instant::now();
    client
        .0
        .get_mut()
        .write_all(format!("{}\n", json!([req(1), req(2), req(3), req(4), req(5)])).as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    client.0.read_line(&mut line).await.unwrap();
    let replies: Vec<Value> = serde_json::from_str(&line).unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(120));
    assert_eq!(replies.len(), 5);
    for (i, reply) in replies.iter().enumerate() {
        assert_eq!(reply["id"], i + 1);
        if i >= 2 {
            assert_eq!(
                reply["error"]["message"],
                "explorers are busy, try again shortly"
            );
        }
    }
    assert_eq!(calls() - before, 3);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(calls() - before, 3);
}

#[tokio::test(start_paused = true)]
async fn idle_time_starts_when_the_last_lookup_finishes() {
    let (node, sources, _) = setup(&[genesis()]).await;
    for s in &sources {
        s.with(|s| s.request_delay = Some(Duration::from_secs(2)));
    }
    let lookup = json!({"id":1,"method":"blockchain.transaction.get","params":["00".repeat(32)]});
    for frame in [lookup.clone(), json!([lookup, lookup])] {
        let (mut client, task) = connection(&node, "10.0.0.1", 512);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(899)).await;
        let reply = client.send(frame).await;
        assert!(reply.get("error").is_some() || reply[1]["error"].is_object());
        let finished = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(899)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        task.await.unwrap().unwrap();
        assert_eq!(finished.elapsed(), Duration::from_secs(900));
    }
}

#[tokio::test(start_paused = true)]
async fn a_header_change_during_a_batch_precedes_the_next_queued_reply() {
    let mut blocks = build_chain(1, 1);
    let (node, sources, mut client) = setup(&blocks).await;
    client.call("blockchain.headers.subscribe", json!([])).await;
    tokio::time::advance(Duration::from_secs(20)).await;
    tokio::task::yield_now().await;
    for s in &sources {
        s.with(|s| s.request_delay = Some(Duration::from_secs(3)));
    }
    client
        .0
        .get_mut()
        .write_all(
            format!(
                "{}\n{}\n",
                json!([{"id":2,"method":"blockchain.transaction.get","params":["00".repeat(32)]}]),
                json!({"id":3,"method":"server.ping"})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    tokio::task::yield_now().await;
    extend(&mut blocks, 1, 1);
    for s in sources {
        s.set_chain(&blocks);
        s.with(|s| s.request_delay = None);
    }
    node.tick().await;
    assert_eq!(client.line().await.unwrap()[0]["id"], 2);
    assert_eq!(client.line().await.unwrap()["params"][0]["height"], 2);
    assert_eq!(client.line().await.unwrap()["id"], 3);
}

#[tokio::test(start_paused = true)]
async fn the_remaining_status_search_uses_the_original_spare_deadline() {
    let tx = spend(&genesis().txdata[0], 0, 1000, 1);
    let txid = tx.compute_txid();
    for slow in [0, 1] {
        let (_, sources, mut client) = setup(&[genesis()]).await;
        tokio::time::advance(Duration::from_secs(20)).await;
        for source in &sources {
            source.with(|s| s.mempool.insert(txid, tx.clone()));
        }
        // In one rotation the same slow source supplies the raw bytes and
        // gets the last status request after a peer has answered unconfirmed.
        sources[slow].with(|s| s.request_delay = Some(Duration::from_secs(7)));
        let start = tokio::time::Instant::now();
        let reply = client
            .call("blockchain.transaction.get", json!([txid.to_string()]))
            .await;
        assert_eq!(reply["result"], tx_hex(&tx));
        assert!(
            start.elapsed() <= Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        assert!(sources.iter().all(|s| s.with(|s| s.status_calls == 1)));
    }
}

#[tokio::test(start_paused = true)]
async fn electrum_waits_for_a_per_source_block_download_turn() {
    let blocks = build_chain(6, 1);
    let (node, sources, mut client) = setup(&blocks).await;
    tokio::time::advance(Duration::from_secs(20)).await;
    let downloads = || sources.each_ref().map(|s| s.with(|s| s.raw_block_calls));
    let before = downloads();
    for source in &sources {
        source.with(|s| s.raw_block_delay = Some(Duration::from_secs(20)));
    }
    let mut ordinary = std::pin::pin!(futures::future::join_all(
        blocks[1..5]
            .iter()
            .map(|block| node.get_block(block.block_hash()))
    ));
    assert!(futures::poll!(&mut ordinary).is_pending());
    assert_eq!(downloads(), before.map(|count| count + 2));
    let reply = client
        .call(
            "blockchain.transaction.get",
            json!([blocks[5].txdata[0].compute_txid().to_string()]),
        )
        .await;
    assert_eq!(
        reply["error"]["message"],
        "explorers are busy, try again shortly"
    );
    assert_eq!(downloads(), before.map(|count| count + 2));
    assert!(ordinary.await.iter().all(Result::is_ok));
}

#[tokio::test(start_paused = true)]
async fn a_batch_relay_cannot_start_another_post_after_its_deadline() {
    use trust_issues::source::SourceError;
    let (node, sources) = batch_node().await;
    sources[0].with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(130),
        })
    });
    assert_eq!(node.refresh_fees().await, 1);
    sources[1].with(|s| {
        s.hash_at_delay = Some(Duration::from_secs(60));
        s.request_delay = Some(Duration::from_secs(12));
    });
    let hex = tx_hex(&spend(&genesis().txdata[0], 0, 1000, 1));
    let header = json!({"id":1,"method":"blockchain.block.header","params":[3]});
    let batch = json!([header, header,
        {"id":3,"method":"blockchain.transaction.get","params":["00".repeat(32)]},
        {"id":4,"method":"blockchain.transaction.broadcast","params":[hex]}
    ]);
    let mut client = Client::connect(node);
    let start = tokio::time::Instant::now();
    client
        .0
        .get_mut()
        .write_all(format!("{batch}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    client.0.read_line(&mut line).await.unwrap();
    let replies: Vec<Value> = serde_json::from_str(&line).unwrap();
    assert_eq!(
        replies[3]["error"]["message"],
        "explorers are busy, try again shortly"
    );
    assert_eq!(start.elapsed(), Duration::from_secs(120));
    assert_eq!(sources[1].with(|s| s.received.len()), 1);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(sources[0].with(|s| s.received.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn electrum_block_downloads_leave_every_source_a_free_turn_for_lnd() {
    // Two Electrum lookups need two different confirmed blocks, each a slow
    // download. They may use at most one turn per source, and only on an idle
    // source, so an ordinary getblock for a third block starts at once.
    let blocks = build_chain(6, 1);
    let (node, sources, _) = setup(&blocks).await;
    tokio::time::advance(Duration::from_secs(20)).await;
    for source in &sources {
        source.with(|s| s.raw_block_delay = Some(Duration::from_secs(20)));
    }
    // Source b withholds blocks 4 and 5 (after a slow 20 s), so without the
    // rule both Electrum downloads could sit in b's two turns.
    sources[1].with(|s| {
        for b in &blocks[4..6] {
            s.withheld_blocks.insert(b.block_hash());
        }
    });
    let downloads = || -> usize { sources.iter().map(|s| s.with(|s| s.raw_block_calls)).sum() };
    let before = downloads();
    let mut wallets = Vec::new();
    for height in [4, 5] {
        let mut c = Client::connect(node.clone());
        let txid = blocks[height].txdata[0].compute_txid().to_string();
        wallets.push(tokio::spawn(async move {
            c.call("blockchain.transaction.get", json!([txid])).await
        }));
    }
    // Give both lookups time to refill a full bucket and reach a download
    // while the first 20 s download is still running.
    for _ in 0..150 {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    let per_source: Vec<usize> = sources
        .iter()
        .map(|s| s.with(|s| s.raw_block_calls))
        .collect();
    assert!(downloads() > before, "no Electrum download started");
    // Electrum never holds more than one of a source's two download turns.
    assert!(per_source.iter().all(|&n| n <= 1), "{per_source:?}");
    let start = tokio::time::Instant::now();
    node.get_block(blocks[3].block_hash()).await.unwrap();
    // One slow download (20 s), never a wait behind two Electrum downloads first.
    assert!(
        start.elapsed() <= Duration::from_secs(21),
        "{:?}",
        start.elapsed()
    );
    for w in wallets {
        w.await.unwrap();
    }
}
