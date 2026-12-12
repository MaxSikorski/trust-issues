#![cfg(feature = "server")]

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::{Block, TxMerkleNode};
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use trust_issues::electrum::{MEMPOOL_POLL, mempool_timer, peer_allowed, serve_connection};
use trust_issues::node::{BAD_FOR_SECS, ManualClock, Node, TIP_CRITICAL_SECS, header_hex};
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
async fn wallets_read_walked_headers_across_the_checkpoint_without_source_requests() {
    let blocks = build_chain(72, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let mut cfg = settings(Some((70, blocks[70].block_hash())));
    cfg.electrum_headers_from = Some(0);
    let node = Arc::new(Node::new(
        cfg,
        vec![a.clone(), b.clone()],
        Arc::new(ManualClock::new(blocks[72].header.time.into())),
    ));
    node.tick().await;
    let rpc = "blockchain.block.headers";
    let mut client = Client::connect(node.clone());
    let calls = || a.with(|s| s.calls) + b.with(|s| s.calls);
    let before = calls();
    assert_eq!(node.status()["headers_proven_from"], 6);
    assert_eq!(node.status()["headers_wanted_from"], 0);
    assert_eq!(
        client.call(rpc, json!([3, 8])).await["error"],
        json!({
            "code": 1, "message": "headers below height 6 are still being checked (3 to go); try again later"
        })
    );
    for (start, count, expected) in [(6, 3, 3), (68, 10, 5), (0, 0, 0)] {
        let hex: String = blocks[start..start + expected]
            .iter()
            .map(|b| header_hex(&b.header))
            .collect();
        assert_eq!(
            client.call(rpc, json!([start, count])).await["result"],
            json!({"count": expected, "hex": hex, "max": 2016})
        );
    }
    assert_eq!(
        client.call("blockchain.block.header", json!([6])).await["result"],
        header_hex(&blocks[6].header)
    );
    assert_eq!(calls(), before);
    node.tick().await;
    assert_eq!(
        client.call(rpc, json!([0, 1])).await["result"]["hex"],
        header_hex(&blocks[0].header)
    );
}

/// Review finding (2026-12-01): the wallet-only part of the walk waits until
/// the node is synced, so it never slows a start, a catch-up or "synced".
#[tokio::test(start_paused = true)]
async fn the_deep_walk_waits_until_the_node_is_synced() {
    let blocks = build_chain(2040, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let mut cfg = settings(Some((2030, blocks[2030].block_hash())));
    cfg.electrum_headers_from = Some(0);
    let tip_time = u64::from(blocks[2040].header.time);
    let clock = Arc::new(ManualClock::new(tip_time + 4 * 60 * 60));
    let node = Arc::new(Node::new(cfg, vec![a, b], clock.clone()));
    node.tick().await;
    assert_eq!(node.status()["synced"], false);
    // These test chains never retarget, so consensus needs no walk: while
    // the tip is stale nothing is walked for wallets either.
    assert_eq!(node.status()["headers_proven_from"], 2030);
    node.tick().await;
    assert_eq!(node.status()["headers_proven_from"], 2030);
    clock.set(tip_time + 60);
    node.tick().await;
    assert_eq!(node.status()["synced"], true);
    assert_eq!(node.status()["headers_proven_from"], 2030 - 64);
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
    for source in &sources {
        source.with(|s| s.fees.insert(6, 10.0));
    }
    node.refresh_fees().await;
    assert_eq!(client.call(fee, json!([6])).await["result"], 0.0001);
    sources[0].with(|s| s.fees.insert(6, 1.0));
    sources[1].with(|s| s.fees.insert(6, 3899.0));
    node.refresh_fees().await;
    assert_eq!(client.call(fee, json!([6])).await["result"], 0.01);
}

#[tokio::test(start_paused = true)]
async fn raw_transactions_and_an_unknown_transaction() {
    let blocks = build_chain(1, 1);
    let (_, _, mut client) = setup(&blocks).await;
    let tx = &blocks[1].txdata[0];
    let id = tx.compute_txid().to_string();
    let method = "blockchain.transaction.get";
    assert_eq!(client.call(method, json!([id])).await["result"], tx_hex(tx));
    assert_eq!(
        client.call(method, json!([id, false])).await["result"],
        tx_hex(tx)
    );
    assert!(client.call(method, json!([id, "yes"])).await["error"].is_object());
    assert!(client.call(method, json!(["00".repeat(32)])).await["error"].is_object());
    assert!(client.call(method, json!(["00".repeat(32), true])).await["error"].is_object());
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
    let (node, _, mut client) = setup(&blocks).await;
    assert!(
        client
            .call("blockchain.transaction.get_merkle", json!([id, 2]))
            .await["error"]
            .is_object()
    );
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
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
async fn address_methods_require_a_scripthash_and_unknown_methods_have_a_fixed_error() {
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
            reply["error"],
            json!({"code":-32602,"message":"invalid parameters"})
        );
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
        assert_eq!(status.contains("HTTP 400"), !merkle);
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

// On a paused clock, sleep lets Tokio advance time only when the runtime
// is idle and no blocking task is working. Hand advances skip that wait.
async fn wait_until(steps: usize, step: Duration, done: impl Fn() -> bool) -> bool {
    for _ in 0..steps {
        if done() {
            return true;
        }
        tokio::time::sleep(step).await;
    }
    done()
}

fn explorer_calls(sources: &[Arc<FakeSource>]) -> usize {
    sources.iter().map(|s| s.with(|st| st.calls)).sum()
}

async fn check_lnd_lookup(node: &Node, sources: &[Arc<FakeSource>; 2], expected: Transaction) {
    let statuses = || sources.each_ref().map(|s| s.with(|st| st.status_calls));
    let raw_calls = || {
        sources
            .iter()
            .map(|s| s.with(|st| st.raw_tx_calls))
            .sum::<usize>()
    };
    let before = explorer_calls(sources);
    let before_statuses = statuses();
    let before_raw = raw_calls();

    let result = node.get_tx(expected.compute_txid()).await.unwrap();
    assert_eq!(result, (expected, None));
    assert_eq!(
        explorer_calls(sources) - before,
        3,
        "raw transaction and both statuses"
    );
    assert_eq!(statuses(), before_statuses.map(|n| n + 1));
    assert_eq!(raw_calls() - before_raw, 1);
}

async fn poll_while_held<T>(lookup: impl Future<Output = T>) -> T {
    use std::task::Poll;

    let mut lookup = std::pin::pin!(lookup);
    // The blocker prevents automatic clock advances and we never advance time
    // here. Being ready within 64 polls proves the lookup needed no timer wait.
    for _ in 0..64 {
        if let Poll::Ready(result) = futures::poll!(&mut lookup) {
            return result;
        }
        tokio::task::yield_now().await;
    }
    panic!("lookup stalled while the decode thread was held");
}

#[test]
fn lnd_stays_on_time_while_wallet_history_waits_for_a_decode_thread() {
    use tokio::time::Instant;

    const BUSY: &str = "explorers are busy, try again shortly";

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (node, sources) = tight_node(0.5, 4.0).await;
        node.tick().await;
        warm_recent_blocks(&node, &[genesis()]).await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let lnd_tx = spend(&genesis().txdata[0], 0, 999, 2);
        let lnd_id = lnd_tx.compute_txid();
        let later_tx = spend(&genesis().txdata[0], 0, 998, 3);
        let later_id = later_tx.compute_txid();
        for source in &sources {
            for tag in 1..=12 {
                mem_list(source, tag, &[spend(&genesis().txdata[0], 0, 500, tag)]);
            }
            source.with(|s| {
                s.mempool.insert(lnd_id, lnd_tx.clone());
                s.mempool.insert(later_id, later_tx.clone());
                s.request_delay = Some(Duration::from_millis(1));
            });
        }
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || wait.recv());
        let mut clients = Vec::new();
        for i in 1..=12 {
            let mut client = connection(&node, &format!("10.1.1.{i}"), 512).0;
            clients.push(tokio::spawn(async move {
                client
                    .call("blockchain.scripthash.get_history", json!([wire_hash(i)]))
                    .await
            }));
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(1)).await;
        for source in &sources {
            source.with(|s| s.request_delay = None);
        }

        let merkle_started = || sources.iter().any(|s| s.with(|st| st.merkle_calls > 0));
        let step = Duration::from_millis(250);
        // A free run reaches its first Merkle request after 6 virtual seconds
        // (measured 2026-12-12 in the sibling flood test). Hold for 16 s.
        for _ in 0..64 {
            tokio::time::advance(step).await;
            tokio::task::yield_now().await;
        }
        assert!(!merkle_started());
        for source in &sources {
            assert_eq!(
                source.with(|s| s.isolated_calls),
                4,
                "mempool and chain lists"
            );
        }
        let admitted: Vec<_> = clients
            .iter()
            .enumerate()
            .filter_map(|(i, task)| (!task.is_finished()).then_some(i))
            .collect();
        assert_eq!(admitted.len(), 2);

        // Both wallets must keep their Electrum slots while waiting for decode.
        let before = explorer_calls(&sources);
        let probe = poll_while_held(node.scripthash_history(script_hash(13))).await;
        assert_eq!(probe.unwrap_err().message, BUSY);
        assert_eq!(explorer_calls(&sources), before);

        poll_while_held(check_lnd_lookup(&node, &sources, lnd_tx)).await;

        release.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        // Another 16 s leaves about 28 s of the 60 s lookup budget for replies.
        assert!(wait_until(64, step, merkle_started).await);
        assert!(admitted.iter().any(|&i| !clients[i].is_finished()));
        let start = Instant::now();
        check_lnd_lookup(&node, &sources, later_tx).await;
        assert_eq!(start.elapsed(), Duration::ZERO);

        for (i, task) in clients.into_iter().enumerate() {
            let reply = task.await.unwrap();
            if admitted.contains(&i) {
                let tag = u8::try_from(i + 1).unwrap();
                let tx = spend(&genesis().txdata[0], 0, 500, tag);
                let rows = reply["result"].as_array().unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["tx_hash"], tx.compute_txid().to_string());
            } else {
                assert_eq!(reply["error"]["message"], BUSY);
            }
        }
    });
}

#[tokio::test(start_paused = true)]
async fn an_electrum_lookup_flood_leaves_the_next_lnd_lookup_on_time() {
    flood_with_lnd(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_history_lookup_flood_leaves_the_next_lnd_lookup_on_time() {
    flood_with_lnd(true).await;
}

async fn flood_with_lnd(history: bool) {
    use tokio::time::Instant;
    let id = spend(&genesis().txdata[0], 0, 1000, 1).compute_txid();
    let lnd_tx = spend(&genesis().txdata[0], 0, 999, 2);
    let lnd_id = lnd_tx.compute_txid();
    // Both explorers know the transaction independently of this node.
    let (node, sources) = tight_node(0.5, 4.0).await;
    // A running node has polled its explorers' tips: only explorers at our
    // tip can call LND's transaction unconfirmed.
    node.tick().await;
    if history {
        warm_recent_blocks(&node, &[genesis()]).await;
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    for source in &sources {
        if history {
            for tag in 1..=12 {
                mem_list(source, tag, &[spend(&genesis().txdata[0], 0, 500, tag)]);
            }
        }
        source.with(|s| {
            s.mempool.insert(lnd_id, lnd_tx.clone());
            s.request_delay = Some(Duration::from_millis(1));
        });
    }
    let mut clients = Vec::new();
    for i in 1..=12 {
        let mut client = connection(&node, &format!("10.1.1.{i}"), 512).0;
        clients.push(tokio::spawn(async move {
            if history {
                client
                    .call("blockchain.scripthash.get_history", json!([wire_hash(i)]))
                    .await
            } else {
                client
                    .call("blockchain.transaction.get", json!([id.to_string()]))
                    .await
            }
        }));
    }
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(1)).await;
    for s in &sources {
        s.with(|s| s.request_delay = None);
    }
    if history {
        // Sample LND while the admitted wallets are verifying real entries.
        let merkle_started = || sources.iter().any(|s| s.with(|st| st.merkle_calls > 0));
        assert!(wait_until(160, Duration::from_millis(250), merkle_started).await);
        assert!(clients.iter().any(|t| !t.is_finished()));
    }
    let start = Instant::now();
    check_lnd_lookup(&node, &sources, lnd_tx).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    let mut busy = 0;
    let mut nonempty = 0;
    for task in clients {
        let reply = task.await.unwrap();
        if reply["result"].as_array().is_some_and(|a| !a.is_empty()) {
            nonempty += 1;
        }
        if reply["error"]["message"] == "explorers are busy, try again shortly" {
            busy += 1;
        }
    }
    assert!(busy > 0);
    if history {
        assert!(nonempty > 0);
    }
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
async fn a_paused_old_header_voter_is_quarantined_when_the_walk_proves_its_vote_wrong() {
    let blocks = build_chain(10, 1);
    let side = build_chain(10, 2);
    let a = FakeSource::honest("alice", &blocks);
    let b = FakeSource::honest("bob", &blocks);
    let c = FakeSource::honest("carol", &blocks);
    let mut cfg = settings(Some((8, blocks[8].block_hash())));
    // Height 3 is below the wallet floor, but walking to 4 proves its hash.
    cfg.electrum_headers_from = Some(4);
    let tip_time = u64::from(blocks[10].header.time);
    let clock = Arc::new(ManualClock::new(tip_time + TIP_CRITICAL_SECS));
    let node = Arc::new(Node::new(
        cfg,
        vec![b.clone(), a.clone(), c.clone()],
        clock.clone(),
    ));
    node.tick().await;
    assert_eq!(node.status()["headers_proven_from"], 8);
    assert_eq!(node.with_chain(|chain| chain.proven_hash_below(3)), None);
    tokio::time::advance(Duration::from_secs(10)).await;
    a.with(|s| {
        s.at_height.insert(3, side[3].block_hash());
        s.hash_at_heights = Some(Vec::new());
    });
    for source in [&b, &c] {
        source.with(|s| {
            s.header_delay = Some(Duration::from_secs(5));
            s.header_hashes = Some(Vec::new());
        });
    }

    let mut client = Client::connect(node.clone());
    let lookup = client.call("blockchain.block.header", json!([3]));
    tokio::pin!(lookup);
    tokio::select! {
        reply = &mut lookup => panic!("header fetch finished early: {reply}"),
        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
    }
    assert!(a.with(|s| s.hash_at_heights.as_deref() == Some(&[3])));
    assert!([&b, &c].iter().any(|source| {
        source.with(|s| s.header_hashes.as_deref() == Some(&[blocks[3].block_hash()]))
    }));

    clock.set(tip_time + 60);
    let request = br#"{"id":1,"method":"pausesource","params":["alice",1]}"#;
    let (_, pause) = trust_issues::rpc::process_body(&node, request).await;
    assert!(pause["error"].is_null());
    for source in [&b, &c] {
        source.with(|s| s.header_delay = None);
    }
    node.tick().await;
    assert_eq!(
        node.with_chain(|chain| chain.proven_hash_below(3)),
        Some(blocks[3].block_hash())
    );
    assert_eq!(lookup.await["result"], header_hex(&blocks[3].header));
    assert_eq!(node.status()["sources"][1]["bad"], true);

    clock.advance(BAD_FOR_SECS - 1);
    assert!(node.status()["sources"][1]["paused_until"].is_null());
    assert_eq!(node.status()["sources"][1]["bad"], true);
    clock.advance(1);
    assert_eq!(node.status()["sources"][1]["bad"], false);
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

use bitcoin::Transaction;
use bitcoin::hashes::{Hash, sha256};
use trust_issues::source::{HistoryItem, SourceError};

const SH_METHOD: &str = "blockchain.scripthash";

fn script_hash(tag: u8) -> [u8; 32] {
    sha256::Hash::hash(p2wpkh_like(tag).as_bytes()).to_byte_array()
}

fn wire_hash(tag: u8) -> String {
    use bitcoin::hex::DisplayHex;
    let mut bytes = script_hash(tag);
    bytes.reverse();
    bytes.to_lower_hex_string()
}

fn mined(blocks: &[Block], h: usize, pos: usize) -> HistoryItem {
    HistoryItem {
        txid: blocks[h].txdata[pos].compute_txid(),
        confirmed: true,
        block_height: Some(h as u32),
        block_hash: Some(blocks[h].block_hash()),
        fee: None,
    }
}

fn chain_list(source: &FakeSource, tag: u8, items: &[HistoryItem]) {
    let mut after = None;
    for page in items.chunks(25) {
        source.with(|s| {
            s.chain_pages
                .insert((script_hash(tag), after), Ok(page.to_vec()))
        });
        after = Some(page.last().unwrap().txid);
    }
}

fn mem_list(source: &FakeSource, tag: u8, txs: &[Transaction]) {
    source.with(|s| {
        let mut items = Vec::new();
        for tx in txs {
            let txid = tx.compute_txid();
            s.mempool.insert(txid, tx.clone());
            items.push(HistoryItem {
                txid,
                confirmed: false,
                block_height: None,
                block_hash: None,
                fee: Some(999),
            });
        }
        s.mempool_lists.insert(script_hash(tag), Ok(items));
    });
}

// Signet downloads and verifies each followed block. Regtest follows headers,
// so history fixtures populate the same verified cache through get_block.
async fn warm_recent_blocks(node: &Node, blocks: &[Block]) {
    for block in blocks.iter().rev().take(6) {
        node.get_block(block.block_hash()).await.unwrap();
    }
}

async fn history_setup(blocks: &[Block]) -> (Arc<Node>, [Arc<FakeSource>; 2], Client) {
    let result = setup(blocks).await;
    warm_recent_blocks(&result.0, blocks).await;
    result
}

#[tokio::test(start_paused = true)]
async fn omission_requires_ten_minutes_and_three_confirmations_and_clears() {
    let mut blocks = build_chain(2, 7);
    let sources = ["a", "b", "lag"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let entry = mined(&blocks, 1, 0);
    chain_list(&sources[1], 7, std::slice::from_ref(&entry));
    let alarm = "history-omission:a";
    node.scripthash_history(script_hash(7)).await.unwrap();
    tokio::time::advance(Duration::from_secs(600)).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    assert!(!node.alarms().contains_key(alarm), "two confirmations");
    extend(&mut blocks, 1, 8);
    for s in &sources[..2] {
        s.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(
        node.alarms()[alarm].message,
        "a omitted a confirmed transaction"
    );
    assert!(!node.alarms().contains_key("history-omission:lag"));
    // A repeated omission renews only this source's warning.
    tokio::time::advance(Duration::from_secs(12 * 3600)).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    let renewed = tokio::time::Instant::now();
    chain_list(&sources[0], 7, &[entry, mined(&blocks, 2, 0)]);
    tokio::time::advance(Duration::from_secs(60)).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    node.scripthash_history(script_hash(9)).await.unwrap();
    assert!(node.alarms().contains_key(alarm));
    tokio::time::advance(Duration::from_secs(86399) - renewed.elapsed()).await;
    assert!(node.alarms().contains_key(alarm));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!node.alarms().contains_key(alarm));
}

#[tokio::test(start_paused = true)]
async fn first_sighting_of_a_deep_omission_is_quiet() {
    let blocks = build_chain(3, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    chain_list(&sources[1], 7, &[mined(&blocks, 1, 0)]);
    node.scripthash_history(script_hash(7)).await.unwrap();
    assert!(!node.alarms().contains_key("history-omission:a"));
}

#[tokio::test(start_paused = true)]
async fn only_foreign_transactions_and_corrupt_bytes_quarantine_the_supplier() {
    let blocks = build_chain(1, 8);
    for fault in ["touch", "proof", "bytes"] {
        let sources = ["a", "b", "liar"].map(|s| FakeSource::honest(s, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        warm_recent_blocks(&node, &blocks).await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut item = mined(&blocks, 1, 0);
        // A made-up txid can only be served by the liar.
        if fault != "touch" {
            item.txid = coinbase(1, 7).compute_txid();
        }
        chain_list(&sources[2], 7, &[item]);
        sources[2].with(|s| match fault {
            "proof" => s.blocks[1].txdata[0] = coinbase(1, 7),
            "bytes" => s.raw_tx_override = Some(coinbase(1, 9)),
            _ => {}
        });
        assert_eq!(
            node.scripthash_history(script_hash(7))
                .await
                .unwrap()
                .history(),
            json!([]),
            "{fault}"
        );
        assert_eq!(
            node.alarms().contains_key("source-bad:liar"),
            fault != "proof",
            "{fault}"
        );
        assert_eq!(
            node.alarms().contains_key("history-bad-proof:liar"),
            fault == "proof"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn three_chain_pages_are_unioned_and_a_failed_second_page_is_incomplete() {
    let blocks = build_chain(60, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    // Catching up sixty blocks just spent ordinary tokens on both explorers.
    tokio::time::advance(Duration::from_secs(120)).await;
    let items: Vec<_> = (1..=60).rev().map(|h| mined(&blocks, h, 0)).collect();
    for s in &sources {
        chain_list(s, 7, &items);
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(h.history().as_array().unwrap().len(), 60);
    assert_eq!(h.history()[59]["height"], 60);
    sources[1].with(|s| {
        s.chain_pages.insert(
            (script_hash(7), Some(items[24].txid)),
            Err(SourceError::NotFound),
        )
    });
    let calls = sources[1].with(|s| s.calls);
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .status(),
        h.status()
    );
    assert_eq!(sources[1].with(|s| s.calls), calls);
    tokio::time::advance(Duration::from_secs(60)).await;
    let err = node.scripthash_history(script_hash(7)).await.unwrap_err();
    assert_eq!(
        (err.code, err.message.as_str()),
        (1, "not enough explorers answered for this address yet")
    );
}

#[tokio::test(start_paused = true)]
async fn two_hundred_full_pages_cannot_vote_for_completeness() {
    let (node, sources, _) = history_setup(&[genesis()]).await;
    let items: Vec<_> = (0..5000)
        .map(|i| HistoryItem {
            txid: coinbase(i, 7).compute_txid(),
            confirmed: true,
            block_height: Some(1),
            block_hash: Some(genesis().block_hash()),
            fee: None,
        })
        .collect();
    chain_list(&sources[1], 7, &items);
    let before = sources[1].with(|s| s.calls);
    let err = node.scripthash_history(script_hash(7)).await.unwrap_err();
    assert_eq!(
        err.message,
        "not enough explorers answered for this address yet"
    );
    assert!(
        sources[1].with(|s| s.calls) - before <= 3,
        "stop paging once the other complete list bounds this source"
    );
}

#[tokio::test(start_paused = true)]
async fn a_mempool_spend_subtracts_confirmed_funds_and_removes_only_its_prevout() {
    let mut blocks = build_chain(1, 1);
    let mut receive = spend(&blocks[1].txdata[0], 0, 900, 7);
    receive.output.push(receive.output[0].clone());
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![receive.clone()],
        1,
        REGTEST_BITS,
    ));
    let pay = spend(&receive, 0, 800, 9);
    let (node, sources, mut client) = history_setup(&blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 2, 1)]);
        mem_list(s, 7, std::slice::from_ref(&pay));
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(h.balance(), json!({"confirmed":1800,"unconfirmed":-900}));
    assert_eq!(
        h.unspent(),
        json!([{"tx_hash":receive.compute_txid().to_string(),"tx_pos":1,"value":900,"height":2}])
    );
    assert_eq!(
        client
            .call(&format!("{SH_METHOD}.get_mempool"), json!([wire_hash(7)]))
            .await["result"],
        json!([{"tx_hash":pay.compute_txid().to_string(),"height":0,"fee":100}])
    );
}

#[tokio::test(start_paused = true)]
async fn a_mempool_payment_notifies_between_blocks() {
    let blocks = build_chain(1, 1);
    let (node, sources, mut client) = history_setup(&blocks).await;
    let method = format!("{SH_METHOD}.subscribe");
    let sh = wire_hash(7);
    assert_eq!(
        client.call(&method, json!([sh])).await.get("result"),
        Some(&Value::Null)
    );
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    for source in &sources {
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    let timer = tokio::spawn(mempool_timer(node.clone()));
    tokio::task::yield_now().await;
    tokio::time::advance(MEMPOOL_POLL).await;
    let status =
        sha256::Hash::hash(format!("{}:0:", payment.compute_txid()).as_bytes()).to_string();
    assert_eq!(
        client.line().await.unwrap(),
        json!({"jsonrpc":"2.0","method":method,"params":[sh,status]})
    );
    timer.abort();
    assert_eq!(
        node.with_chain(|chain| chain.tip_hash()),
        blocks[1].block_hash()
    );
    for source in &sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_round_during_the_first_subscribe_keeps_the_wallet_connected() {
    let blocks = build_chain(1, 1);
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    let method = format!("{SH_METHOD}.subscribe");
    for already_listed in [true, false] {
        let (node, sources, mut client) = history_setup(&blocks).await;
        tokio::time::advance(Duration::from_secs(10)).await;
        for source in &sources {
            if already_listed {
                mem_list(source, 7, std::slice::from_ref(&payment));
            }
            source.with(|s| s.history_delay = Some((true, Duration::from_secs(5))));
        }
        let reply = {
            let mut request = std::pin::pin!(client.call(&method, json!([wire_hash(7)])));
            assert!(
                tokio::time::timeout(Duration::from_secs(1), &mut request)
                    .await
                    .is_err()
            );
            // Both mempool pages are in. In the second case only a later
            // refresh can see the arrival while subscribe is still pending.
            for source in &sources {
                assert_eq!(source.with(|s| s.delayed_lists), 1);
                source.with(|s| s.history_delay = None);
                mem_list(source, 7, std::slice::from_ref(&payment));
            }
            assert_eq!(node.mempool_round().await, [script_hash(7)]);
            request.await
        };
        assert!(reply["error"].is_null(), "{reply}");
        if reply.get("result") == Some(&Value::Null) {
            expect_payment(&mut client, &payment).await;
        } else {
            assert_eq!(reply["result"], payment_status(&payment));
        }
        expect_quiet(&mut client).await;
        for source in &sources {
            source.with(|s| {
                s.mempool.clear();
                s.mempool_lists.clear();
            });
        }
        next_round(&node).await;
        assert_eq!(
            client.line().await.unwrap(),
            json!({"jsonrpc":"2.0","method":method,"params":[wire_hash(7),null]})
        );
    }
}

async fn empty_subscription() -> (Arc<Node>, [Arc<FakeSource>; 2], Client, Transaction) {
    let blocks = build_chain(1, 1);
    let (node, sources, mut client) = history_setup(&blocks).await;
    let reply = client
        .call(&format!("{SH_METHOD}.subscribe"), json!([wire_hash(7)]))
        .await;
    assert_eq!(reply.get("result"), Some(&Value::Null));
    for source in &sources {
        source.with(|s| s.list_order = Some(vec![]));
    }
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    (node, sources, client, payment)
}

async fn next_round(node: &Node) {
    // Let spare tokens refill and refreshes run as paused time advances.
    tokio::time::sleep(MEMPOOL_POLL).await;
    node.mempool_round().await;
}

fn payment_status(payment: &Transaction) -> String {
    sha256::Hash::hash(format!("{}:0:", payment.compute_txid()).as_bytes()).to_string()
}

async fn expect_payment(client: &mut Client, payment: &Transaction) {
    let note = tokio::time::timeout(Duration::from_secs(10), client.line())
        .await
        .expect("payment notification")
        .unwrap();
    assert_eq!(
        note,
        json!({"jsonrpc":"2.0","method":format!("{SH_METHOD}.subscribe"),
               "params":[wire_hash(7),payment_status(payment)]})
    );
}

async fn expect_quiet(client: &mut Client) {
    assert!(
        tokio::time::timeout(Duration::from_secs(2), client.0.fill_buf())
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn a_lagging_script_list_gets_another_look_on_the_same_tip() {
    let (node, sources, mut client, payment) = empty_subscription().await;
    for source in &sources {
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    sources[0].with(|s| s.mempool_lists.clear());
    next_round(&node).await;
    expect_quiet(&mut client).await;
    let initial = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(initial.status(), None);
    for source in &sources {
        source.with(|s| assert_eq!(s.list_order.as_deref(), Some([script_hash(7)].as_slice())));
    }
    // The global lists never change. Only the script index catches up.
    mem_list(&sources[0], 7, std::slice::from_ref(&payment));
    for _ in 0..4 {
        next_round(&node).await;
    }
    expect_payment(&mut client, &payment).await;
    let balance = client
        .call(&format!("{SH_METHOD}.get_balance"), json!([wire_hash(7)]))
        .await;
    assert_eq!(balance["result"]["unconfirmed"], 700);
    for source in &sources {
        source.with(|s| {
            assert_eq!(
                s.list_order.as_deref(),
                Some([script_hash(7); 2].as_slice())
            )
        });
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_removal_cannot_hide_a_returning_payment() {
    let (node, sources, mut client, payment) = empty_subscription().await;
    for source in &sources {
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    next_round(&node).await;
    expect_payment(&mut client, &payment).await;
    for source in &sources {
        source.with(|s| {
            s.mempool.clear();
            s.mempool_lists.clear();
            s.history_delay = Some((true, Duration::from_secs(35)));
        });
    }
    next_round(&node).await;
    expect_quiet(&mut client).await;
    for source in &sources {
        assert_eq!(source.with(|s| s.delayed_lists), 1);
        source.with(|s| s.history_delay = None);
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    // The removal read empty mempool pages. The next poll sees the
    // payment again before either chain page has returned.
    next_round(&node).await;
    let removal = tokio::time::timeout(Duration::from_secs(6), client.line()).await;
    for _ in 0..3 {
        next_round(&node).await;
    }
    if let Ok(note) = removal {
        assert_eq!(note.unwrap()["params"], json!([wire_hash(7), null]));
        expect_payment(&mut client, &payment).await;
    }
    let balance = client
        .call(&format!("{SH_METHOD}.get_balance"), json!([wire_hash(7)]))
        .await;
    assert_eq!(balance["result"]["unconfirmed"], 700);
}

#[tokio::test(start_paused = true)]
async fn an_idle_history_is_invalidated_before_a_new_subscription() {
    let blocks = build_chain(1, 1);
    let (node, sources, mut client) = history_setup(&blocks).await;
    let subscribe = format!("{SH_METHOD}.subscribe");
    let first = client.call(&subscribe, json!([wire_hash(8)])).await;
    assert_eq!(first.get("result"), Some(&Value::Null));
    let empty = client
        .call(&format!("{SH_METHOD}.get_history"), json!([wire_hash(7)]))
        .await;
    assert_eq!(empty["result"], json!([]));
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    for source in &sources {
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    next_round(&node).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let baseline = client.call(&subscribe, json!([wire_hash(7)])).await;
    for _ in 0..3 {
        next_round(&node).await;
    }
    assert_eq!(baseline["result"], payment_status(&payment));
    expect_quiet(&mut client).await;
}

#[tokio::test(start_paused = true)]
async fn another_wallets_history_lookup_notifies_the_subscriber() {
    let (node, sources, mut client, payment) = empty_subscription().await;
    sources[0].with(|s| s.mempool_ids = Some(Err(SourceError::Transport("offline".into()))));
    next_round(&node).await;
    sources[0].with(|s| s.mempool_ids = None);
    // The failed poll did not renew the baseline. A second wallet
    // discovers the payment before the next successful poll.
    tokio::time::advance(MEMPOOL_POLL + Duration::from_secs(1)).await;
    for source in &sources {
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    let mut other = Client::connect(node.clone());
    let history = other
        .call(&format!("{SH_METHOD}.get_history"), json!([wire_hash(7)]))
        .await;
    assert_eq!(
        history["result"][0]["tx_hash"],
        payment.compute_txid().to_string()
    );
    let looked_up = tokio::time::Instant::now();
    expect_payment(&mut client, &payment).await;
    assert!(looked_up.elapsed() <= Duration::from_secs(2));
    for source in &sources {
        source.with(|s| assert_eq!(s.list_order.as_deref(), Some([script_hash(7)].as_slice())));
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_push_recovers_from_another_history_lookup() {
    let (node, sources, mut client, payment) = empty_subscription().await;
    for source in &sources {
        mem_list(source, 7, std::slice::from_ref(&payment));
    }
    sources[0].with(|s| {
        s.mempool_lists.insert(
            script_hash(7),
            Err(SourceError::Transport("offline".into())),
        )
    });
    next_round(&node).await;
    expect_quiet(&mut client).await;
    sources[0].with(|s| assert_eq!(s.list_order.as_deref(), Some([script_hash(7)].as_slice())));
    mem_list(&sources[0], 7, std::slice::from_ref(&payment));
    let direct = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(direct.status(), Some(payment_status(&payment)));
    for _ in 0..4 {
        next_round(&node).await;
    }
    expect_payment(&mut client, &payment).await;
    expect_quiet(&mut client).await;
    for source in &sources {
        source.with(|s| {
            assert_eq!(
                s.list_order.as_deref(),
                Some([script_hash(7); 2].as_slice())
            )
        });
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_refresh_after_another_wallets_lookup_retries_between_blocks() {
    let blocks = build_chain(1, 1);
    let (node, sources, mut other) = history_setup(&blocks).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    let sh = script_hash(7);
    let fail_list = || {
        sources[0].with(|s| {
            s.mempool_lists
                .insert(sh, Err(SourceError::Transport("offline".into())));
        });
    };
    let assert_looks = |expected: &[[u8; 32]]| {
        for source in &sources {
            source.with(|s| assert_eq!(s.list_order.as_deref(), Some(expected)));
        }
    };

    // Drive the subscriber through the first failed push, then pause its
    // connection between ticks so it cannot race the other wallet's reply.
    let (client, server) = tokio::io::duplex(4096);
    let mut client = Client(BufReader::new(client));
    let mut connection = Box::pin(serve_connection(
        node.clone(),
        Ipv4Addr::LOCALHOST.into(),
        server,
    ));
    tokio::select! {
        result = &mut connection => panic!("connection ended: {result:?}"),
        () = async {
            let reply = client
                .call(&format!("{SH_METHOD}.subscribe"), json!([wire_hash(7)]))
                .await;
            assert_eq!(reply.get("result"), Some(&Value::Null));
            for source in &sources {
                source.with(|s| s.list_order = Some(vec![]));
                mem_list(source, 7, std::slice::from_ref(&payment));
            }
            fail_list();
            next_round(&node).await;
            expect_quiet(&mut client).await;
        } => {}
    }
    assert_looks(&[sh]);

    // The direct lookup publishes the payment and clears the round's retry.
    mem_list(&sources[0], 7, std::slice::from_ref(&payment));
    let history = other
        .call(&format!("{SH_METHOD}.get_history"), json!([wire_hash(7)]))
        .await;
    assert_eq!(
        history["result"][0]["tx_hash"],
        payment.compute_txid().to_string()
    );
    assert_looks(&[sh; 2]);

    // Expire that answer before the subscriber consumes the new revision.
    // Only the address list fails. Both global lists keep the same payment.
    fail_list();
    tokio::time::advance(2 * MEMPOOL_POLL + Duration::from_secs(1)).await;
    tokio::spawn(connection);
    expect_quiet(&mut client).await;
    assert_looks(&[sh; 3]);
    mem_list(&sources[0], 7, std::slice::from_ref(&payment));

    for _ in 0..2 {
        next_round(&node).await;
        expect_quiet(&mut client).await;
        assert_looks(&[sh; 3]);
    }
    next_round(&node).await;
    expect_payment(&mut client, &payment).await;
    for _ in 0..3 {
        next_round(&node).await;
    }
    expect_quiet(&mut client).await;
    assert_looks(&[sh; 4]);
}

#[tokio::test(start_paused = true)]
async fn mempool_notifications_arrive_in_order_one_at_a_time() {
    let blocks = build_chain(2, 1);
    let (node, sources, mut client) = history_setup(&blocks).await;
    let method = format!("{SH_METHOD}.subscribe");
    let payments = [
        (7, spend(&blocks[1].txdata[0], 0, 700, 7)),
        (8, spend(&blocks[2].txdata[0], 0, 800, 8)),
    ];
    for (tag, _) in &payments {
        assert_eq!(
            client
                .call(&method, json!([wire_hash(*tag)]))
                .await
                .get("result"),
            Some(&Value::Null)
        );
    }
    // A chain page holds each refresh for this long. Parallel refreshes
    // would deliver both notifications together after just one delay.
    let delay = Duration::from_secs(3);
    for source in &sources {
        for (tag, tx) in &payments {
            mem_list(source, *tag, std::slice::from_ref(tx));
        }
        source.with(|s| s.history_delay = Some((true, delay)));
    }
    let timer = tokio::spawn(mempool_timer(node));
    tokio::task::yield_now().await;
    tokio::time::advance(MEMPOOL_POLL).await;
    let first = client.line().await.unwrap();
    let received = tokio::time::Instant::now();
    let second = client.line().await.unwrap();
    assert!(received.elapsed() >= delay);
    timer.abort();
    for source in &sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    for ((tag, tx), note) in payments.into_iter().zip([first, second]) {
        let sh = wire_hash(tag);
        let reply = client
            .call(&format!("{SH_METHOD}.get_history"), json!([sh]))
            .await;
        let rows = reply["result"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["tx_hash"], tx.compute_txid().to_string());
        assert_eq!(rows[0]["height"], 0);
        let data = format!(
            "{}:{}:",
            rows[0]["tx_hash"].as_str().unwrap(),
            rows[0]["height"]
        );
        let status = sha256::Hash::hash(data.as_bytes()).to_string();
        assert_eq!(
            note,
            json!({"jsonrpc":"2.0","method":method,"params":[sh,status]})
        );
    }
}

#[tokio::test(start_paused = true)]
async fn address_subscriptions_retry_failed_tips_and_unsubscribe_stops_notifications() {
    let mut blocks = vec![genesis()];
    let (node, sources, mut client) = history_setup(&blocks).await;
    let sh = wire_hash(7);
    let method = format!("{SH_METHOD}.subscribe");
    let reply = client
        .send(json!({"id":3,"method":method,"params":[sh]}))
        .await;
    assert_eq!(reply, json!({"id":3,"result":null,"error":null}));
    for height in 1..=3 {
        extend(&mut blocks, 1, 7);
        for s in &sources {
            s.set_chain(&blocks);
            chain_list(
                s,
                7,
                &(1..=height)
                    .rev()
                    .map(|h| mined(&blocks, h, 0))
                    .collect::<Vec<_>>(),
            );
        }
        if height == 1 {
            sources[1].with(|s| {
                s.mempool_lists
                    .insert(script_hash(7), Err(SourceError::NotFound))
            });
        } else {
            sources[1].with(|s| s.mempool_lists.clear());
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        if height == 2 {
            let expected = format!(
                "{}:1:{}:2:",
                blocks[1].txdata[0].compute_txid(),
                blocks[2].txdata[0].compute_txid()
            );
            assert_eq!(
                client.line().await.unwrap(),
                json!({"id":null,"method":method,"params":[sh,sha256::Hash::hash(expected.as_bytes()).to_string()]})
            );
            for expected in [true, false] {
                assert_eq!(
                    client
                        .call(&format!("{SH_METHOD}.unsubscribe"), json!([sh]))
                        .await["result"],
                    expected
                );
            }
        } else {
            assert_eq!(
                client.call("server.ping", json!([])).await,
                json!({"jsonrpc":"2.0","result":null,"id":1})
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bluewallet_batches_and_sparrow_subscriptions_use_the_same_proven_payment() {
    let blocks = build_chain(1, 7);
    let (node, sources, mut blue) = history_setup(&blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 1, 0)]);
    }
    let mut batch = Vec::new();
    for tag in 0..20 {
        for method in ["get_balance", "get_history", "listunspent"] {
            batch.push(json!({"id":batch.len(),"method":format!("{SH_METHOD}.{method}"),"params":[wire_hash(tag)]}));
        }
    }
    let tx = &blocks[1].txdata[0];
    let id = tx.compute_txid().to_string();
    let history = json!([{"tx_hash":id,"height":1}]);
    let replies = blue.send(json!(batch)).await;
    assert_eq!(replies.as_array().unwrap().len(), 60);
    for (i, reply) in replies.as_array().unwrap().iter().enumerate() {
        let pays = i / 3 == 7;
        let expect = match i % 3 {
            0 => json!({"confirmed":if pays {5_000_000_000u64} else {0},"unconfirmed":0}),
            1 if pays => history.clone(),
            2 if pays => json!([{"tx_hash":id,"tx_pos":0,"value":5_000_000_000u64,"height":1}]),
            _ => json!([]),
        };
        assert_eq!(reply, &json!({"id":i,"result":expect,"error":null}));
    }
    let mut sparrow = Client::connect(node);
    assert_eq!(
        sparrow
            .call("server.version", json!(["Sparrow", ["1.3", "1.4.2"]]))
            .await["result"][1],
        "1.4.2"
    );
    assert_eq!(
        sparrow
            .call("blockchain.headers.subscribe", json!([]))
            .await["result"]["height"],
        1
    );
    for tag in 0..10 {
        let reply = sparrow
            .call(&format!("{SH_METHOD}.subscribe"), json!([wire_hash(tag)]))
            .await;
        assert!(reply.get("result").is_some());
        assert_eq!(reply["result"].is_string(), tag == 7);
    }
    assert_eq!(
        sparrow
            .call(&format!("{SH_METHOD}.get_history"), json!([wire_hash(7)]))
            .await["result"],
        history
    );
    assert_eq!(
        sparrow
            .call("blockchain.transaction.get", json!([id]))
            .await["result"],
        tx_hex(tx)
    );
    assert_eq!(
        sparrow
            .call("blockchain.transaction.get_merkle", json!([id, 1]))
            .await["result"],
        json!({"merkle":[],"pos":0,"block_height":1})
    );
}

#[tokio::test(start_paused = true)]
async fn old_history_requires_a_cross_checked_header_for_wallet_followups() {
    let mut blocks = build_chain(2, 7);
    extend(&mut blocks, 8, 8);
    for agree in [false, true] {
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let node = Arc::new(Node::new(
            settings(Some((8, blocks[8].block_hash()))),
            vec![sources[0].clone(), sources[1].clone()],
            Arc::new(ManualClock::new(blocks[10].header.time.into())),
        ));
        node.start().await.unwrap();
        // The six-block scan straddles this checkpoint. Give ordinary getblock
        // the old headers it needs before the explorers withhold height seven.
        for height in 5..8 {
            assert_eq!(
                node.deep_hash_at(height).await.unwrap(),
                blocks[height as usize].block_hash()
            );
        }
        for source in &sources {
            source.with(|s| s.missing_header = Some(blocks[7].block_hash()));
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        for s in &sources {
            chain_list(s, 7, &[mined(&blocks, 2, 0)]);
        }
        if !agree {
            sources[1].with(|s| s.hash_at_error = Some((2, SourceError::NotFound)));
        }
        let h = node.scripthash_history(script_hash(7)).await;
        if !agree {
            assert!(h.is_err());
            continue;
        }
        let tx = &blocks[2].txdata[0];
        let id = tx.compute_txid().to_string();
        assert_eq!(h.unwrap().history(), json!([{"tx_hash":id,"height":2}]));
        let mut client = Client::connect(node);
        let calls = || sources.each_ref().map(|s| s.with(|st| st.calls));
        let before = calls();
        assert_eq!(
            client
                .call("blockchain.transaction.get_merkle", json!([id, 2]))
                .await["result"],
            json!({"block_height":2,"pos":0,"merkle":[]})
        );
        assert_eq!(
            calls(),
            before,
            "the previously authenticated branch is sufficient"
        );
        assert_eq!(
            client.call("blockchain.transaction.get", json!([id])).await["result"],
            tx_hex(tx)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn parent_proofs_set_mempool_heights_and_unknown_parents_are_omitted() {
    let blocks = build_chain(1, 2);
    let parent = spend(&blocks[1].txdata[0], 0, 800, 7);
    let child = spend(&parent, 0, 700, 7);
    let missing = spend(&coinbase(12, 3), 0, 500, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    for s in &sources {
        mem_list(s, 7, &[parent.clone(), child.clone(), missing.clone()]);
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    let rows = h.mempool();
    assert_eq!(
        rows[0],
        json!({"tx_hash":parent.compute_txid().to_string(),"height":0,"fee":5_000_000_000u64-800})
    );
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(
        rows[1],
        json!({"tx_hash":child.compute_txid().to_string(),"height":-1,"fee":100})
    );
    assert_eq!(h.balance(), json!({"confirmed":0,"unconfirmed":700}));
    assert!(
        h.unspent()
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["height"] == 0)
    );
}

#[tokio::test(start_paused = true)]
async fn incomplete_pages_still_contribute_verified_entries_to_the_union() {
    let blocks = build_chain(25, 7);
    let sources = ["a", "b", "partial"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(120)).await;
    let items: Vec<_> = (1..=25).rev().map(|h| mined(&blocks, h, 0)).collect();
    chain_list(&sources[2], 7, &items);
    sources[2].with(|s| {
        s.chain_pages.insert(
            (script_hash(7), Some(items[24].txid)),
            Err(SourceError::NotFound),
        )
    });
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history()
            .as_array()
            .unwrap()
            .len(),
        25
    );
}

#[tokio::test(start_paused = true)]
async fn unresolved_prevouts_silently_omit_the_pending_transaction() {
    let blocks = [genesis()];
    let (node, sources, _) = history_setup(&blocks).await;
    let tx = spend(&coinbase(12, 7), 0, 500, 3);
    for s in &sources {
        mem_list(s, 7, std::slice::from_ref(&tx));
    }
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        json!([])
    );
    assert!(!node.alarms().keys().any(|a| a.starts_with("source-bad:")));
}

#[tokio::test(start_paused = true)]
async fn subscription_caps_allow_renewal_and_release_on_unsubscribe_and_disconnect() {
    let (node, _, initial) = history_setup(&[genesis()]).await;
    drop(initial);
    let mut wallets: Vec<_> = (1..=5)
        .map(|i| connection(&node, &format!("10.0.0.{i}"), 65536))
        .collect();
    let method = format!("{SH_METHOD}.subscribe");
    let subscribe =
        |i| json!({"jsonrpc":"2.0","id":i,"method":method,"params":[format!("{i:064x}")]});
    // Keep all five connections active. They can share verified empty histories.
    for start in (0..1000).step_by(20) {
        let batch = Value::Array((start..start + 20).map(subscribe).collect());
        for (wallet, _) in &mut wallets {
            let results = wallet.send(batch.clone()).await;
            assert_eq!(results.as_array().unwrap().len(), 20);
            assert!(
                results
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r.get("result") == Some(&Value::Null))
            );
        }
    }
    let (mut extra, _) = connection(&node, "10.0.0.6", 1024);
    assert_eq!(
        extra.send(subscribe(1000)).await["error"]["message"],
        "address subscription limit reached"
    );
    assert_eq!(
        wallets[0].0.send(subscribe(0)).await.get("result"),
        Some(&Value::Null)
    );
    let (wallet, task) = wallets.pop().unwrap();
    drop(wallet);
    task.await.unwrap().unwrap();
    assert_eq!(
        extra.send(subscribe(1000)).await.get("result"),
        Some(&Value::Null)
    );
    assert_eq!(
        wallets[0].0.send(subscribe(1000)).await["error"]["message"],
        "address subscription limit reached"
    );
    assert_eq!(
        wallets[0]
            .0
            .call(
                &format!("{SH_METHOD}.unsubscribe"),
                json!(["00".repeat(32)])
            )
            .await["result"],
        true
    );
    assert_eq!(
        wallets[0].0.send(subscribe(1000)).await.get("result"),
        Some(&Value::Null)
    );
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_status_cannot_be_downgraded_by_mempool_lists_and_missing_proofs() {
    let mut blocks = build_chain(1, 3);
    let receive = spend(&blocks[1].txdata[0], 0, 500, 7);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![receive.clone()],
        3,
        REGTEST_BITS,
    ));
    for extra_blocks in [0, 6] {
        extend(&mut blocks, extra_blocks, 3);
        let (node, sources, _) = history_setup(&blocks).await;
        for s in &sources {
            mem_list(s, 7, std::slice::from_ref(&receive));
            s.with(|st| st.merkle_error = Some(SourceError::NotFound));
        }
        let history = node.scripthash_history(script_hash(7)).await;
        if extra_blocks == 0 {
            let h = history.unwrap();
            assert_eq!(
                h.history(),
                json!([{"tx_hash": receive.compute_txid().to_string(), "height":2}])
            );
            assert_eq!(h.mempool(), json!([]));
        } else {
            assert!(history.is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn address_notifications_use_each_subscriptions_own_dialect() {
    let mut blocks = vec![genesis()];
    let (node, sources, mut client) = history_setup(&blocks).await;
    let method = format!("{SH_METHOD}.subscribe");
    let legacy = wire_hash(7);
    let modern = wire_hash(8).to_uppercase();
    assert_eq!(
        client
            .send(json!({"id":1,"method":method,"params":[legacy]}))
            .await
            .get("result"),
        Some(&Value::Null)
    );
    assert_eq!(
        client.call(&method, json!([modern])).await.get("result"),
        Some(&Value::Null)
    );
    let tx = spend(&blocks[0].txdata[0], 0, 700, 8);
    blocks.push(mine(&blocks[0].header, 1, vec![tx], 7, REGTEST_BITS));
    for s in &sources {
        s.set_chain(&blocks);
        chain_list(s, 7, &[mined(&blocks, 1, 0)]);
        chain_list(s, 8, &[mined(&blocks, 1, 1)]);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let notes = [client.line().await.unwrap(), client.line().await.unwrap()];
    for (pos, wire) in [(0, legacy), (1, modern)] {
        let data = format!("{}:1:", blocks[1].txdata[pos].compute_txid());
        let mut note = json!({"method":method,"params":[wire,sha256::Hash::hash(data.as_bytes()).to_string()]});
        if pos == 0 {
            note["id"] = Value::Null;
        } else {
            note["jsonrpc"] = json!("2.0");
        }
        assert!(notes.contains(&note));
    }
}

#[tokio::test(start_paused = true)]
async fn conflicting_mempool_receipts_cannot_credit_the_same_input_twice() {
    let blocks = build_chain(1, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    let txs = [700, 690].map(|amount| spend(&blocks[1].txdata[0], 0, amount, 7));
    for s in &sources {
        mem_list(s, 7, &txs);
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(h.unspent(), json!([]));
    assert_eq!(h.balance(), json!({"confirmed":0,"unconfirmed":0}));
}

#[tokio::test(start_paused = true)]
async fn saturated_mempools_and_echoed_http_errors_cannot_supply_a_second_vote() {
    let (node, sources, _) = history_setup(&[genesis()]).await;
    let marker = "private-address-amount-and-transaction";
    let txs: Vec<_> = (0..50).map(|i| spend(&coinbase(i, 1), 0, 999, 7)).collect();
    mem_list(&sources[1], 7, &txs);
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap_err()
            .code,
        1
    );
    sources[1].with(|s| {
        s.mempool_lists.insert(
            script_hash(7),
            Err(SourceError::Http {
                status: 400,
                body: marker.into(),
            }),
        )
    });
    let err = node.scripthash_history(script_hash(7)).await.unwrap_err();
    assert_eq!(
        err.message,
        "not enough explorers answered for this address yet"
    );
    let status = node.status().to_string();
    assert!(!status.contains("address history request failed"));
    assert!(!status.contains(marker));
}

#[tokio::test(start_paused = true)]
async fn twenty_one_external_confirmed_parents_give_height_zero() {
    let blocks = build_chain(21, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    tokio::time::advance(Duration::from_secs(120)).await;
    let mut tx = spend(&blocks[1].txdata[0], 0, 500, 7);
    for b in &blocks[2..] {
        tx.input
            .push(spend(&b.txdata[0], 0, 500, 7).input.remove(0));
    }
    for s in &sources {
        mem_list(s, 7, std::slice::from_ref(&tx));
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(
        h.mempool(),
        json!([{"tx_hash":tx.compute_txid().to_string(), "height":0,"fee":21*5_000_000_000u64-500}])
    );
}

#[tokio::test(start_paused = true)]
async fn a_spend_revealing_an_unlisted_wallet_coin_fails_closed() {
    let mut blocks = build_chain(1, 3);
    let mut funding = spend(&blocks[1].txdata[0], 0, 900, 7);
    funding.output.push(funding.output[0].clone());
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![funding.clone()],
        8,
        REGTEST_BITS,
    ));
    extend(&mut blocks, 6, 8);
    let (node, sources, _) = history_setup(&blocks).await;
    let pay = spend(&funding, 0, 500, 8);
    for s in &sources {
        mem_list(s, 7, std::slice::from_ref(&pay));
    }
    assert!(node.scripthash_history(script_hash(7)).await.is_err());
    assert!(
        !node
            .alarms()
            .keys()
            .any(|code| code.starts_with("source-bad:"))
    );
    // Both indexes keep vouching after this very spend is mined. It still
    // exposes the missing wallet coin, even if its standalone proof is absent.
    blocks.push(mine(&blocks[8].header, 9, vec![pay], 8, REGTEST_BITS));
    for source in &sources {
        source.set_chain(&blocks);
        source.with(|st| st.merkle_error = Some(SourceError::NotFound));
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let lookup = || node.scripthash_history(script_hash(7));
    for _ in 0..4 {
        assert_eq!(
            lookup().await.unwrap_err().message,
            "not enough explorers answered for this address yet"
        );
    }
    // No explorer nominates the spend now, and neither transaction remains
    // in the scan window. Only the remembered proof can expose the omission.
    extend(&mut blocks, 6, 8);
    for s in &sources {
        s.set_chain(&blocks);
        s.with(|st| st.mempool_lists.clear());
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    assert_eq!(
        lookup().await.unwrap_err().message,
        "not enough explorers answered for this address yet"
    );
}

#[tokio::test(start_paused = true)]
async fn a_complete_index_on_a_side_branch_cannot_supply_a_second_vote() {
    let blocks = build_chain(3, 1);
    let (node, sources, _) = history_setup(&blocks).await;
    let sh = script_hash(7);
    assert_eq!(node.scripthash_history(sh).await.unwrap().status(), None);
    // The best tip stays fixed and the former quorum is still in the cache.
    sources[1].set_chain(&fork(&blocks, 1, 1, 2));
    node.tick().await;
    assert_eq!(
        node.scripthash_history(sh).await.unwrap_err().message,
        "not enough explorers answered for this address yet"
    );
}

#[tokio::test(start_paused = true)]
async fn unknown_status_cannot_vouch_for_a_mempool_credit_or_debit() {
    let blocks = build_chain(1, 7);
    let pay = spend(&blocks[1].txdata[0], 0, 700, 8);
    let receive = spend(&blocks[0].txdata[0], 0, 100, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 1, 0)]);
    }
    mem_list(&sources[0], 7, &[pay.clone(), receive.clone()]);
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(h.mempool(), json!([]));
    assert_eq!(h.unspent().as_array().unwrap().len(), 1);
    use trust_issues::source::Source;
    for tx in [&receive, &pay] {
        assert!(
            !sources[1]
                .tx_status(tx.compute_txid())
                .await
                .unwrap()
                .confirmed
        );
    }
    sources[1].with(|s| s.mempool.insert(receive.compute_txid(), receive));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .balance(),
        json!({"confirmed":5_000_000_000u64,"unconfirmed":0})
    );
}

#[tokio::test(start_paused = true)]
async fn a_cached_or_fresh_vote_from_an_ancestor_tip_is_insufficient() {
    let blocks = build_chain(2, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    sources[1].set_chain(&blocks[..2]);
    node.tick().await;
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap_err()
            .message,
        "not enough explorers answered for this address yet"
    );
}

#[tokio::test(start_paused = true)]
async fn unverifiable_nominations_cost_only_their_listers_a_vote() {
    let blocks = build_chain(1, 7);
    for fault in ["missing", "no proof", "mempool"] {
        let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        warm_recent_blocks(&node, &blocks).await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let real = mined(&blocks, 1, 0);
        for s in &sources {
            chain_list(s, 7, std::slice::from_ref(&real));
        }
        let tx = spend(&blocks[1].txdata[0], 0, 200, 7);
        let mut extra = real.clone();
        extra.txid = tx.compute_txid();
        if fault != "missing" {
            sources[2].with(|s| s.mempool.insert(extra.txid, tx));
        }
        if fault == "no proof" {
            sources[2].with(|s| {
                s.blocks[1].txdata.push(s.mempool[&extra.txid].clone());
                s.merkle_error = Some(SourceError::NotFound);
            });
        }
        chain_list(&sources[2], 7, &[real.clone(), extra]);
        assert_eq!(
            node.scripthash_history(script_hash(7))
                .await
                .unwrap()
                .history(),
            json!([{"tx_hash":real.txid.to_string(),"height":1}])
        );
        let alarms = node.alarms();
        assert!(alarms.contains_key("history-unverifiable:c"));
        assert_eq!(
            alarms
                .keys()
                .filter(|a| a.starts_with("history-unverifiable"))
                .count(),
            1
        );
        sources[1].with(|s| {
            s.chain_pages
                .insert((script_hash(7), None), Err(SourceError::NotFound))
        });
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(node.scripthash_history(script_hash(7)).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn a_proven_foreign_coinbase_costs_no_proof_requests() {
    let blocks = build_chain(1, 8);
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    chain_list(&sources[2], 7, &[mined(&blocks, 1, 0)]);
    node.scripthash_history(script_hash(7)).await.unwrap();
    assert!(node.alarms().contains_key("source-bad:c"));
    assert!(sources.iter().all(|s| s.with(|st| st.merkle_calls == 0)));
}

#[tokio::test(start_paused = true)]
async fn history_deadline_includes_in_flight_list_reads() {
    let (node, sources, _) = history_setup(&[genesis()]).await;
    for s in &sources {
        s.with(|st| st.request_delay = Some(Duration::from_secs(40)));
    }
    let start = tokio::time::Instant::now();
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap_err()
            .message,
        "explorers are busy, try again shortly"
    );
    assert_eq!(start.elapsed(), Duration::from_secs(60));
}

#[tokio::test(start_paused = true)]
async fn excess_unique_entries_cannot_buy_a_complete_vote() {
    let blocks = build_chain(26, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    tokio::time::advance(Duration::from_secs(120)).await;
    let items: Vec<_> = (1..=26).map(|h| mined(&blocks, h, 0)).collect();
    chain_list(&sources[1], 7, &items);
    assert!(node.scripthash_history(script_hash(7)).await.is_err());
    assert!(
        sources
            .iter()
            .map(|s| s.with(|st| st.raw_tx_calls))
            .sum::<usize>()
            <= 25
    );
}

#[tokio::test(start_paused = true)]
async fn a_tip_refresh_refetches_only_lists_and_a_reorg_invalidates_the_position() {
    let mut blocks = build_chain(1, 3);
    let tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        3,
        REGTEST_BITS,
    ));
    let (node, sources, _) = history_setup(&blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 2, 1)]);
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    extend(&mut blocks, 1, 3);
    for s in &sources {
        s.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let calls = || sources.iter().map(|s| s.with(|st| st.calls)).sum::<usize>();
    let before = calls();
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        h.history()
    );
    assert_eq!(calls() - before, 4);
    let mut replacement = fork(&blocks, 1, 2, 4);
    replacement.push(mine(&replacement[3].header, 4, vec![tx], 4, REGTEST_BITS));
    for s in &sources {
        s.set_chain(&replacement);
        chain_list(s, 7, &[mined(&replacement, 4, 1)]);
    }
    node.tick().await;
    warm_recent_blocks(&node, &replacement).await;
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history()[0]["height"],
        4
    );
}

#[tokio::test(start_paused = true)]
async fn a_cooling_third_explorer_does_not_delay_two_current_lists() {
    let blocks = [genesis()];
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    sources[2].with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(120),
        })
    });
    node.refresh_fees().await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let start = tokio::time::Instant::now();
    node.scripthash_history(script_hash(7)).await.unwrap();
    assert!(
        start.elapsed() <= Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn each_address_listing_requests_fresh_source_isolation() {
    let (node, sources, _) = history_setup(&[genesis()]).await;
    for tag in [7, 8] {
        node.scripthash_history(script_hash(tag)).await.unwrap();
    }
    for s in &sources {
        assert_eq!(s.with(|st| st.history_isolations), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn same_block_coins_follow_block_position_then_vout() {
    let mut blocks = build_chain(2, 3);
    let mut txs: Vec<_> = (0..=1)
        .map(|h| {
            let mut tx = spend(&blocks[h].txdata[0], 0, 500, 7);
            tx.output.push(tx.output[0].clone());
            tx
        })
        .collect();
    txs.sort_by_key(|tx| std::cmp::Reverse(tx.compute_txid().to_string()));
    blocks.push(mine(&blocks[2].header, 3, txs.clone(), 3, REGTEST_BITS));
    let mut pending = [2, 3].map(|h| {
        let mut tx = spend(&blocks[h].txdata[0], 0, 700, 7);
        tx.output.push(tx.output[0].clone());
        tx
    });
    let (node, sources, _) = history_setup(&blocks).await;
    for s in &sources {
        mem_list(s, 7, &pending);
        chain_list(s, 7, &[mined(&blocks, 3, 2), mined(&blocks, 3, 1)]);
    }
    pending.sort_by_key(|tx| tx.compute_txid().to_string());
    txs.extend(pending);
    let coins = node
        .scripthash_history(script_hash(7))
        .await
        .unwrap()
        .unspent();
    for (i, c) in coins.as_array().unwrap().iter().enumerate() {
        assert_eq!(
            (c["tx_hash"].clone(), c["tx_pos"].clone()),
            (json!(txs[i / 2].compute_txid().to_string()), json!(i % 2))
        );
    }
    assert_eq!(coins.as_array().unwrap().len(), 8);
}

#[tokio::test(start_paused = true)]
async fn a_branch_from_another_block_is_unusable_without_quarantine() {
    let mut blocks = build_chain(1, 7);
    let tx = spend(&blocks[1].txdata[0], 0, 700, 3);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        7,
        REGTEST_BITS,
    ));
    let (node, sources, _) = setup(&blocks).await;
    // Both have just changed forks. Their perfectly valid branch belongs to the new block.
    let other = mine(&blocks[1].header, 2, vec![tx.clone()], 8, REGTEST_BITS);
    for s in &sources {
        s.with(|st| st.blocks[2] = other.clone());
    }
    assert!(node.get_merkle(tx.compute_txid(), 2).await.is_err());
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
}

#[tokio::test(start_paused = true)]
async fn consecutive_tips_refresh_the_least_recent_subscription_first() {
    let mut blocks = vec![genesis()];
    let (node, sources, mut client) = history_setup(&blocks).await;
    let method = format!("{SH_METHOD}.subscribe");
    for tag in [7, 8, 9] {
        assert_eq!(
            client.call(&method, json!([wire_hash(tag)])).await["result"],
            Value::Null
        );
    }
    let mut seen = Vec::new();
    for height in 1..=3 {
        // All three statuses change every time. Advance the tip after precisely one notification.
        let txs = [8, 9].map(|tag| spend(&blocks[height - 1].txdata[0], 0, 500, tag));
        blocks.push(mine(
            &blocks[height - 1].header,
            height as u32,
            txs.to_vec(),
            7,
            REGTEST_BITS,
        ));
        for s in &sources {
            s.set_chain(&blocks);
            for (pos, tag) in [7, 8, 9].into_iter().enumerate() {
                chain_list(s, tag, &[mined(&blocks, height, pos)]);
            }
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        seen.push(client.line().await.unwrap()["params"][0].clone());
    }
    seen.sort_by_key(Value::to_string);
    seen.dedup();
    assert_eq!(seen.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn two_complete_lists_survive_a_runaway_third_pager() {
    let blocks = [genesis()];
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let items: Vec<_> = (0..5000)
        .map(|i| HistoryItem {
            txid: coinbase(i, 7).compute_txid(),
            ..mined(&blocks, 0, 0)
        })
        .collect();
    chain_list(&sources[2], 7, &items);
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        json!([])
    );
    assert!(node.alarms().contains_key("history-unverifiable:c"));
}

#[tokio::test(start_paused = true)]
async fn an_external_parent_proof_suffices_even_when_status_is_missing() {
    let blocks = build_chain(1, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    let parent = &blocks[1].txdata[0];
    for s in &sources {
        s.with(|st| st.missing_status = Some(parent.compute_txid()));
        mem_list(s, 7, &[spend(parent, 0, 500, 7)]);
    }
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .balance(),
        json!({"confirmed":0,"unconfirmed":500})
    );
}

#[tokio::test(start_paused = true)]
async fn a_supplier_status_on_another_fork_prevents_merkle_blame() {
    let mut blocks = build_chain(1, 3);
    let tx = spend(&blocks[1].txdata[0], 0, 800, 8);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        7,
        REGTEST_BITS,
    ));
    let (node, sources, _) = setup(&blocks).await;
    let other = mine(&blocks[1].header, 2, vec![tx.clone()], 9, REGTEST_BITS);
    for s in &sources {
        s.with(|st| {
            st.at_height.insert(2, blocks[2].block_hash());
            st.blocks[2] = other.clone();
        });
    }
    assert!(node.get_merkle(tx.compute_txid(), 2).await.is_err());
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
}

#[tokio::test(start_paused = true)]
async fn an_unvouched_external_parent_cannot_fund_a_vouched_child() {
    let blocks = build_chain(1, 3);
    let parent = spend(&blocks[1].txdata[0], 0, 800, 4);
    let child = spend(&parent, 0, 700, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    for s in &sources {
        mem_list(s, 7, std::slice::from_ref(&child));
    }
    sources[0].with(|s| s.mempool.insert(parent.compute_txid(), parent.clone()));
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        json!([])
    );
    sources[1].with(|s| s.mempool.insert(parent.compute_txid(), parent));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .mempool(),
        json!([])
    );
}

#[tokio::test(start_paused = true)]
async fn an_unresolved_touch_cannot_trigger_a_proof_request() {
    let blocks = [genesis()];
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let tx = spend(&coinbase(4, 8), 0, 600, 8);
    let item = HistoryItem {
        txid: tx.compute_txid(),
        ..mined(&blocks, 0, 0)
    };
    sources[2].with(|s| s.mempool.insert(item.txid, tx));
    chain_list(&sources[2], 7, &[item]);
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        json!([])
    );
    assert!(sources.iter().all(|s| s.with(|st| st.merkle_calls == 0)));
}

#[tokio::test(start_paused = true)]
async fn quarantining_a_mempool_voucher_invalidates_the_cached_credit() {
    let blocks = build_chain(1, 3);
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    for s in &sources[1..] {
        mem_list(s, 7, std::slice::from_ref(&tx));
    }
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .mempool()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    tokio::time::advance(Duration::from_secs(5)).await;
    chain_list(&sources[2], 8, &[mined(&blocks, 1, 0)]);
    node.scripthash_history(script_hash(8)).await.unwrap();
    assert!(node.alarms().contains_key("source-bad:c"));
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .mempool(),
        json!([])
    );
}

#[tokio::test(start_paused = true)]
async fn the_external_parent_budget_accepts_one_hundred_and_omits_one_hundred_one() {
    let mut blocks = vec![genesis()];
    for tag in 10..14 {
        extend(&mut blocks, 25, tag);
    }
    let (node, sources, _) = history_setup(&blocks).await;
    tokio::time::advance(Duration::from_secs(200)).await;
    for tag in 10..14 {
        let base = usize::from(tag - 10) * 25;
        let entries: Vec<_> = (base + 1..=base + 25)
            .map(|h| mined(&blocks, h, 0))
            .collect();
        for s in &sources {
            chain_list(s, tag, &entries);
        }
        assert_eq!(
            node.scripthash_history(script_hash(tag))
                .await
                .unwrap()
                .history()
                .as_array()
                .unwrap()
                .len(),
            25
        );
    }
    let mut tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    for b in &blocks[2..] {
        tx.input
            .push(spend(&b.txdata[0], 0, 700, 7).input.remove(0));
    }
    for count in [100, 101] {
        for s in &sources {
            mem_list(s, 7, std::slice::from_ref(&tx));
        }
        let h = node.scripthash_history(script_hash(7)).await.unwrap();
        assert_eq!(
            h.mempool().as_array().unwrap().len(),
            usize::from(count == 100)
        );
        tx.input
            .push(spend(&blocks[0].txdata[0], 0, 700, 7).input.remove(0));
        tokio::time::advance(Duration::from_secs(60)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn get_merkle_keeps_the_block_selected_before_a_concurrent_reorg() {
    let mut blocks = build_chain(1, 3);
    let tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        3,
        REGTEST_BITS,
    ));
    let (node, sources, _) = setup(&blocks).await;
    tokio::time::advance(Duration::from_secs(60)).await;
    for s in &sources {
        s.with(|st| st.request_delay = Some(Duration::from_secs(5)));
    }
    let mut proof = std::pin::pin!(node.get_merkle(tx.compute_txid(), 2));
    assert!(futures::poll!(&mut proof).is_pending());
    blocks[2] = mine(&blocks[1].header, 2, vec![tx], 4, REGTEST_BITS);
    extend(&mut blocks, 1, 4);
    for s in &sources {
        s.with(|st| st.request_delay = None);
        s.set_chain(&blocks);
    }
    node.tick().await;
    assert!(proof.await.is_err());
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
}

#[tokio::test(start_paused = true)]
async fn an_unproven_status_from_a_nonlister_cannot_veto_two_mempool_lists() {
    let blocks = build_chain(1, 3);
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let tx = spend(&blocks[1].txdata[0], 0, 500, 7);
    for s in &sources[..2] {
        mem_list(s, 7, std::slice::from_ref(&tx));
    }
    sources[2].with(|st| {
        st.blocks[1].txdata.push(tx);
        st.merkle_error = Some(SourceError::NotFound);
    });
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .balance(),
        json!({"confirmed":0,"unconfirmed":500})
    );
    assert!(
        !node
            .alarms()
            .keys()
            .any(|a| a.starts_with("history-unverifiable"))
    );
}

#[tokio::test(start_paused = true)]
async fn fresh_mempool_lists_renew_a_checked_receipt_without_refetching_its_ancestry() {
    let mut blocks = build_chain(1, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 500, 7);
    for s in &sources {
        mem_list(s, 7, std::slice::from_ref(&tx));
    }
    let first = node.scripthash_history(script_hash(7)).await.unwrap();
    extend(&mut blocks, 1, 3);
    for s in &sources {
        s.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let calls = || sources.iter().map(|s| s.with(|st| st.calls)).sum::<usize>();
    let before = calls();
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .mempool(),
        first.mempool()
    );
    assert_eq!(calls() - before, 4);
    sources[1].with(|s| {
        s.mempool.clear();
        s.mempool_lists.clear();
    });
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .mempool(),
        json!([])
    );
}

#[tokio::test(start_paused = true)]
async fn stale_complete_lists_cannot_hide_a_newest_block_spend_or_credit() {
    let mut blocks = build_chain(1, 7);
    extend(&mut blocks, 6, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    for source in &sources {
        chain_list(source, 7, &[mined(&blocks, 1, 0)]);
    }
    let pay = spend(&blocks[1].txdata[0], 0, 700, 9);
    blocks.push(mine(
        &blocks[7].header,
        8,
        vec![pay.clone()],
        3,
        REGTEST_BITS,
    ));
    for source in &sources {
        source.set_chain(&blocks); // Both see our tip, neither updates its lists.
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let debit = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(
        debit.history()[1],
        json!({"tx_hash":pay.compute_txid().to_string(),"height":8})
    );
    assert_eq!(debit.unspent(), json!([]));
    assert_eq!(debit.balance(), json!({"confirmed":0,"unconfirmed":0}));
    let credit = node.scripthash_history(script_hash(9)).await.unwrap();
    assert_eq!(
        credit.history(),
        json!([{"tx_hash":pay.compute_txid().to_string(),"height":8}])
    );
    assert_eq!(credit.balance(), json!({"confirmed":700,"unconfirmed":0}));
}

#[tokio::test(start_paused = true)]
async fn fork_switch_between_listing_and_proof_only_raises_a_history_alarm() {
    let mut blocks = build_chain(1, 3);
    let tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        3,
        REGTEST_BITS,
    ));
    extend(&mut blocks, 6, 3); // Outside the local scan.
    let (node, sources, _) = history_setup(&blocks).await;
    let other = mine(&blocks[1].header, 2, vec![tx], 8, REGTEST_BITS);
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 2, 1)]);
        s.with(|st| st.blocks[2] = other.clone());
    }
    assert!(node.scripthash_history(script_hash(7)).await.is_err());
    for name in ["a", "b"] {
        assert!(!node.alarms().contains_key(&format!("source-bad:{name}")));
        assert!(
            node.alarms()
                .contains_key(&format!("history-bad-proof:{name}"))
        );
    }
}

async fn check_history_alarm_recovery(alarm: &str, initial_error: Option<SourceError>) {
    let mut blocks = build_chain(1, 7);
    extend(&mut blocks, 1, 8);
    extend(&mut blocks, 6, 3); // Both payments need standalone Merkle proofs.
    let [a, b, c] = ["a", "b", "c"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&[a.clone(), b.clone(), c.clone()], &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let first = mined(&blocks, 1, 0);
    let second = mined(&blocks, 2, 0);
    chain_list(&a, 7, std::slice::from_ref(&first));
    for peer in [&b, &c] {
        peer.with(|s| s.merkle_error = Some(SourceError::NotFound));
    }
    a.with(|s| {
        if initial_error.is_none() {
            // Keep the payment and header, but make the branch disagree with the root.
            s.blocks[1].txdata.push(coinbase(1, 9));
        }
        s.merkle_error = initial_error;
    });
    let lookup = |tag| node.scripthash_history(script_hash(tag));
    assert_eq!(lookup(7).await.unwrap().history(), json!([]));
    assert!(node.alarms().contains_key(alarm), "initial failure");

    assert_eq!(lookup(9).await.unwrap().history(), json!([]));
    assert!(node.alarms().contains_key(alarm), "empty lists");

    a.set_chain(&blocks);
    a.with(|s| s.merkle_error = Some(SourceError::Transport("timeout".into())));
    let before = a.with(|s| s.merkle_calls);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(lookup(7).await.unwrap().history(), json!([]));
    assert!(a.with(|s| s.merkle_calls) > before);
    assert!(node.alarms().contains_key(alarm), "proof request timed out");

    b.with(|s| s.merkle_error = None);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        lookup(7).await.unwrap().history(),
        json!([{"tx_hash":first.txid.to_string(),"height":1}])
    );
    assert!(node.alarms().contains_key(alarm), "only b supplied a proof");

    b.with(|s| s.merkle_error = Some(SourceError::NotFound));
    a.with(|s| s.merkle_error = None);
    chain_list(&a, 8, std::slice::from_ref(&second));
    assert_eq!(
        lookup(8).await.unwrap().history(),
        json!([{"tx_hash":second.txid.to_string(),"height":2}])
    );
    assert!(
        !node.alarms().contains_key(alarm),
        "a supplied a good proof"
    );
}

#[tokio::test(start_paused = true)]
async fn history_bad_proof_alarm_clears_on_the_suppliers_next_good_proof() {
    check_history_alarm_recovery("history-bad-proof:a", None).await;
}

#[tokio::test(start_paused = true)]
async fn history_unverifiable_alarm_clears_on_the_listers_next_good_proof() {
    check_history_alarm_recovery("history-unverifiable:a", Some(SourceError::NotFound)).await;
}

#[tokio::test(start_paused = true)]
async fn a_false_confirmation_costs_only_its_claimant_a_vote() {
    let blocks = build_chain(1, 3);
    let sources = ["liar", "a", "b"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    chain_list(
        &sources[0],
        7,
        &[HistoryItem {
            txid: tx.compute_txid(),
            ..mined(&blocks, 1, 0)
        }],
    );
    for source in &sources[1..] {
        mem_list(source, 7, std::slice::from_ref(&tx));
    }
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(h.balance(), json!({"confirmed":0,"unconfirmed":700}));
    let alarms = node.alarms();
    assert!(alarms.contains_key("history-unverifiable:liar"));
    assert_eq!(
        alarms
            .keys()
            .filter(|a| a.starts_with("history-unverifiable:"))
            .count(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_foreign_mempool_spend_is_rejected_before_status_or_parent_proofs() {
    let blocks = build_chain(1, 3);
    let sources = ["liar", "a", "b"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let tx = spend(&blocks[1].txdata[0], 0, 700, 8);
    mem_list(&sources[0], 7, &[tx]);
    let reads = || {
        sources
            .iter()
            .map(|s| s.with(|st| st.status_calls + st.merkle_calls))
            .sum::<usize>()
    };
    let before = reads();
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        json!([])
    );
    assert!(node.alarms().contains_key("source-bad:liar"));
    assert_eq!(reads(), before);
}

#[tokio::test(start_paused = true)]
async fn two_complete_voters_abandon_an_in_flight_list_or_page() {
    let blocks = build_chain(6, 3);
    for page in [false, true] {
        let sources = ["slow", "a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        warm_recent_blocks(&node, &blocks).await;
        tokio::time::advance(Duration::from_secs(15)).await;
        sources[0].with(|st| st.history_delay = Some((page, Duration::from_secs(120))));
        let start = tokio::time::Instant::now();
        assert_eq!(
            node.scripthash_history(script_hash(7))
                .await
                .unwrap()
                .status(),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(sources[0].with(|s| s.delayed_lists), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn refresh_retries_the_front_subscription_then_yields_after_three_failed_tips() {
    let mut blocks = vec![genesis()];
    let (node, sources, mut client) = history_setup(&blocks).await;
    for tag in [7, 8] {
        assert!(
            client
                .call(&format!("{SH_METHOD}.subscribe"), json!([wire_hash(tag)]))
                .await["error"]
                .is_null()
        );
    }
    sources[0].with(|s| {
        s.mempool_lists
            .insert(script_hash(7), Err(SourceError::NotFound));
        s.list_order = Some(vec![]);
    });
    // The first sample fails for 7 while 8 refreshes locally. The failed
    // script must retry in full, leaving 8 as the only remaining sample.
    for expected in [vec![7], vec![7, 8], vec![7, 8], vec![8, 7]] {
        extend(&mut blocks, 1, 8);
        for source in &sources {
            source.set_chain(&blocks);
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        assert_eq!(client.line().await.unwrap()["params"][0], wire_hash(8));
        for _ in 0..20 {
            tokio::task::yield_now().await;
            if sources[0].with(|s| s.list_order.as_ref().unwrap().len()) == expected.len() {
                break;
            }
            tokio::time::advance(Duration::from_millis(250)).await;
        }
        let order = sources[0].with(|s| std::mem::take(s.list_order.as_mut().unwrap()));
        assert_eq!(
            order,
            expected.into_iter().map(script_hash).collect::<Vec<_>>()
        );
        assert_eq!(sources[0].with(|s| s.mempool_txids_calls), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_over_budget_list_cannot_cancel_the_needed_second_voter() {
    let blocks = build_chain(26, 7);
    let sources = ["empty", "full", "slower"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(120)).await;
    let entries: Vec<_> = (1..=26).map(|h| mined(&blocks, h, 0)).collect();
    for source in &sources[1..] {
        chain_list(source, 7, &entries);
    }
    sources[2].with(|s| s.history_delay = Some((true, Duration::from_secs(3))));
    let h = node.scripthash_history(script_hash(7)).await.unwrap();
    assert_eq!(h.history().as_array().unwrap().len(), 26);
}

#[tokio::test(start_paused = true)]
async fn a_full_block_authenticates_a_64_byte_payment_and_ages_its_omission() {
    let mut blocks = build_chain(1, 3);
    let mut tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    let script = bitcoin::ScriptBuf::from_bytes(vec![0x51; 4]);
    let sh = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    tx.output[0].script_pubkey = script;
    assert_eq!(tx.base_size(), 64);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        3,
        REGTEST_BITS,
    ));
    extend(&mut blocks, 2, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    assert_eq!(
        node.scripthash_history(sh).await.unwrap().balance(),
        json!({"confirmed":700,"unconfirmed":0})
    );
    tokio::time::advance(Duration::from_secs(600)).await;
    node.scripthash_history(sh).await.unwrap();
    assert!(node.alarms().contains_key("history-omission:a"));
    let replacement = fork(&blocks, 1, 4, 9);
    for source in &sources {
        source.set_chain(&replacement);
        source.with(|s| {
            s.chain_pages
                .insert((sh, None), Ok(vec![mined(&blocks, 2, 1)]))
        });
    }
    node.tick().await;
    warm_recent_blocks(&node, &replacement).await;
    assert!(node.scripthash_history(sh).await.is_err());
    assert!(sources.iter().all(|s| s.with(|st| st.merkle_calls == 0)));
}

#[tokio::test(start_paused = true)]
async fn an_omitted_spend_survives_seven_confirmations_then_loses_its_block() {
    let mut blocks = build_chain(1, 7);
    extend(&mut blocks, 6, 3);
    let payment = spend(&blocks[1].txdata[0], 0, 700, 9);
    blocks.push(mine(&blocks[7].header, 8, vec![payment], 3, REGTEST_BITS));
    let (node, sources, _) = history_setup(&blocks).await;
    for source in &sources {
        chain_list(source, 7, &[mined(&blocks, 1, 0)]);
    }
    let lookup = || node.scripthash_history(script_hash(7));
    let first = lookup().await.unwrap();
    assert_eq!(
        first.history(),
        json!([
            {"tx_hash":blocks[1].txdata[0].compute_txid().to_string(),"height":1},
            {"tx_hash":blocks[8].txdata[1].compute_txid().to_string(),"height":8}
        ])
    );
    extend(&mut blocks, 6, 3);
    for source in &sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let deep = lookup().await.unwrap();
    assert_eq!(deep.history(), first.history());
    assert_eq!(deep.balance(), json!({"confirmed":0,"unconfirmed":0}));
    assert_eq!(deep.unspent(), json!([]));

    let replacement = fork(&blocks, 7, 8, 4);
    for source in &sources {
        source.set_chain(&replacement);
        source.with(|st| st.chain_pages.clear());
    }
    node.tick().await;
    warm_recent_blocks(&node, &replacement).await;
    let after_reorg = lookup().await.unwrap();
    assert_eq!(after_reorg.history(), json!([first.history()[0]]));
    assert_eq!(
        after_reorg.unspent()[0]["tx_hash"],
        first.history()[0]["tx_hash"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_recent_external_spend_excludes_a_vouched_receipt_and_its_child() {
    let mut blocks = build_chain(1, 3);
    let receipt = spend(&blocks[1].txdata[0], 0, 700, 7);
    let child = spend(&receipt, 0, 600, 7);
    let (node, sources, _) = history_setup(&blocks).await;
    for source in &sources {
        mem_list(source, 7, &[receipt.clone(), child.clone()]);
    }
    let lookup = || node.scripthash_history(script_hash(7));
    assert_eq!(
        lookup().await.unwrap().mempool().as_array().unwrap().len(),
        2
    );
    let winner = spend(&blocks[1].txdata[0], 0, 650, 8);
    blocks.push(mine(&blocks[1].header, 2, vec![winner], 3, REGTEST_BITS));
    for source in &sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let history = lookup().await.unwrap();
    assert_eq!(history.history(), json!([]));
    assert_eq!(history.unspent(), json!([]));
    assert_eq!(history.balance(), json!({"confirmed":0,"unconfirmed":0}));
}

#[tokio::test(start_paused = true)]
async fn a_lagging_mempool_voucher_loses_its_cached_and_fresh_vote() {
    let blocks = build_chain(2, 3);
    let sources = ["a", "b", "lag"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let receipt = spend(&blocks[1].txdata[0], 0, 700, 7);
    for source in [&sources[0], &sources[2]] {
        mem_list(source, 7, std::slice::from_ref(&receipt));
    }
    let lookup = || node.scripthash_history(script_hash(7));
    assert_eq!(lookup().await.unwrap().balance()["unconfirmed"], 700);
    sources[2].set_chain(&blocks[..2]);
    node.tick().await;
    assert_eq!(lookup().await.unwrap().mempool(), json!([]));
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_eq!(lookup().await.unwrap().balance()["unconfirmed"], 0);
}

#[tokio::test(start_paused = true)]
async fn subscribed_proofs_survive_churn_and_other_scripts_use_a_5000_entry_lru() {
    let mut blocks = build_chain(1, 7);
    extend(&mut blocks, 1, 8);
    extend(&mut blocks, 1, 9);
    let (node, sources, mut client) = history_setup(&blocks).await;
    let subscribe = client
        .call(&format!("{SH_METHOD}.subscribe"), json!([wire_hash(7)]))
        .await;
    assert!(subscribe["result"].is_string());
    for tag in [8, 9] {
        assert!(
            node.scripthash_history(script_hash(tag))
                .await
                .unwrap()
                .status()
                .is_some()
        );
    }
    extend(&mut blocks, 6, 3);
    for source in &sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let probe = |n: u32| {
        let mut sh = [0; 32];
        sh[..4].copy_from_slice(&n.to_le_bytes());
        node.scripthash_history(sh)
    };
    // Two ordinary scripts plus 4,998 empty ones fill the LRU.
    for n in 0..4998 {
        probe(n).await.unwrap();
        if n % 200 == 0 {
            assert!(client.call("server.ping", json!([])).await["error"].is_null());
        }
    }
    assert!(
        node.scripthash_history(script_hash(8))
            .await
            .unwrap()
            .status()
            .is_some()
    );
    probe(4998).await.unwrap();
    for (tag, retained) in [(9, false), (8, true), (7, true)] {
        assert_eq!(
            node.scripthash_history(script_hash(tag))
                .await
                .unwrap()
                .status()
                .is_some(),
            retained
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_remembered_nomination_can_be_mined_outside_the_window_without_a_listing() {
    let mut blocks = build_chain(1, 3);
    let tx = spend(&blocks[1].txdata[0], 0, 700, 7);
    let id = tx.compute_txid().to_string();
    let (node, sources, _) = history_setup(&blocks).await;
    for s in &sources {
        mem_list(s, 7, std::slice::from_ref(&tx));
    }
    let lookup = || node.scripthash_history(script_hash(7));
    assert_eq!(lookup().await.unwrap().mempool()[0]["tx_hash"], id);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![tx.clone()],
        3,
        REGTEST_BITS,
    ));
    extend(&mut blocks, 6, 3);
    for s in &sources {
        s.set_chain(&blocks);
        s.with(|st| st.mempool_lists.clear());
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    // The spending address proves the same transaction independently. The
    // receipt must pick up that proof even if the sources stop serving it.
    for s in &sources {
        chain_list(s, 3, &[mined(&blocks, 1, 0), mined(&blocks, 2, 1)]);
    }
    let spending = node.scripthash_history(script_hash(3)).await.unwrap();
    assert!(
        spending
            .history()
            .as_array()
            .unwrap()
            .contains(&json!({"tx_hash":id,"height":2}))
    );
    for s in &sources {
        s.with(|st| st.merkle_error = Some(SourceError::NotFound));
    }
    assert_eq!(
        lookup().await.unwrap().history(),
        json!([{"tx_hash":id,"height":2}])
    );

    let mut replacement = fork(&blocks, 1, 1, 4);
    replacement.push(mine(&replacement[2].header, 3, vec![tx], 4, REGTEST_BITS));
    extend(&mut replacement, 6, 4);
    for s in &sources {
        s.set_chain(&replacement);
        s.with(|st| st.merkle_error = None);
    }
    node.tick().await;
    warm_recent_blocks(&node, &replacement).await;
    assert_eq!(
        lookup().await.unwrap().history(),
        json!([{"tx_hash":id,"height":3}])
    );
}

#[test]
fn blockchain_info_and_history_hits_finish_during_tip_updates() {
    let (done, finished) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise_concurrent_history_hits());
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(45))
        .expect("RPC readers and the tip writer finish");
    thread.join().unwrap();
}

async fn exercise_concurrent_history_hits() {
    let mut blocks = build_chain(1, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let info = tokio::spawn({
        let node = node.clone();
        let barrier = barrier.clone();
        async move {
            for _ in 0..32 {
                barrier.wait().await;
                for _ in 0..32 {
                    let info = trust_issues::rpc::dispatch(&node, "getblockchaininfo", &json!([]))
                        .await
                        .unwrap();
                    assert!(info["warnings"].is_string());
                }
                barrier.wait().await;
            }
        }
    });
    let hits = tokio::spawn({
        let node = node.clone();
        let barrier = barrier.clone();
        async move {
            for round in 0..32 {
                barrier.wait().await;
                for _ in 0..32 {
                    // The tip can move between scanning and returning the answer.
                    match node.scripthash_history(script_hash(7)).await {
                        Ok(answer) => assert_eq!(answer.balance()["confirmed"], 0),
                        Err(_) if round == 16 => {}
                        Err(e) => panic!("stable tip cache hit failed: {e:?}"),
                    }
                }
                barrier.wait().await;
            }
        }
    });
    for round in 0..32 {
        barrier.wait().await;
        if round == 16 {
            extend(&mut blocks, 1, 3);
            for source in &sources {
                source.set_chain(&blocks);
            }
            node.tick().await;
            warm_recent_blocks(&node, &blocks).await;
        }
        barrier.wait().await;
        assert_eq!(
            node.scripthash_history(script_hash(7))
                .await
                .unwrap()
                .balance()["confirmed"],
            0
        );
    }
    info.await.unwrap();
    hits.await.unwrap();
    assert_eq!(node.with_chain(|c| c.tip_height()), 2);
}

#[tokio::test(start_paused = true)]
async fn correcting_both_indexes_removes_a_below_base_fork_credit() {
    let mut old = build_chain(1, 7);
    extend(&mut old, 14, 3);
    let best = fork(&old, 0, 15, 9);
    let sources = ["a", "b"].map(|n| FakeSource::honest(n, &best));
    let node = Node::new(
        settings(Some((8, best[8].block_hash()))),
        vec![sources[0].clone(), sources[1].clone()],
        Arc::new(ManualClock::new(best[15].header.time.into())),
    );
    node.tick().await;
    warm_recent_blocks(&node, &best).await;
    for s in &sources {
        s.set_chain(&old);
        chain_list(s, 7, &[mined(&old, 1, 0)]);
    }
    let lookup = || node.scripthash_history(script_hash(7));
    assert_eq!(
        lookup().await.unwrap().balance()["confirmed"],
        5_000_000_000u64
    );
    sources[0].with(|st| st.chain_pages.clear());
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(
        lookup().await.unwrap().balance()["confirmed"],
        5_000_000_000u64
    );
    assert!(node.alarms().contains_key("history-omission:a"));
    for s in &sources {
        s.set_chain(&best);
        s.with(|st| st.chain_pages.clear());
    }
    assert_eq!(lookup().await.unwrap().history(), json!([]));
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_eq!(lookup().await.unwrap().balance()["confirmed"], 0);
}

#[tokio::test(start_paused = true)]
async fn five_thousand_remembered_entries_fit_and_the_next_fails_closed() {
    let mut blocks = build_chain(1, 3);
    let mut parent = spend(&blocks[1].txdata[0], 0, 1000, 9);
    parent.output = vec![parent.output[0].clone(); 5001];
    let payment = spend(&parent, 0, 900, 7);
    let pays = (0..4999)
        .map(|vout| {
            let mut tx = payment.clone();
            tx.input[0].previous_output.vout = vout;
            tx
        })
        .collect();
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![parent.clone()],
        3,
        REGTEST_BITS,
    ));
    blocks.push(mine(&blocks[2].header, 3, pays, 3, REGTEST_BITS));
    blocks.push(mine(
        &blocks[3].header,
        4,
        vec![spend(&parent, 4999, 900, 7)],
        3,
        REGTEST_BITS,
    ));
    let (node, sources, _) = history_setup(&blocks).await;
    let lookup = || node.scripthash_history(script_hash(7));
    assert_eq!(
        lookup().await.unwrap().history().as_array().unwrap().len(),
        5000
    );
    // Replace the last receipt. The displaced entry frees its slot even when
    // the next verified block reveals the replacement before accounting runs.
    blocks[4] = mine(
        &blocks[3].header,
        4,
        vec![spend(&parent, 4999, 850, 7)],
        8,
        REGTEST_BITS,
    );
    extend(&mut blocks, 1, 3);
    for s in &sources {
        s.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    assert_eq!(
        lookup().await.unwrap().balance()["confirmed"],
        4999 * 900 + 850
    );
    // All 5,000 prior receipts leave the scan window before the last arrives.
    extend(&mut blocks, 6, 3);
    blocks.push(mine(
        &blocks[11].header,
        12,
        vec![spend(&parent, 5000, 900, 7)],
        3,
        REGTEST_BITS,
    ));
    for s in &sources {
        s.set_chain(&blocks);
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    for _ in 0..2 {
        assert_eq!(
            lookup().await.err().map(|e| e.message),
            Some("address history too long".to_owned())
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_proven_spend_survives_an_unavailable_unrelated_parent() {
    for use_branch in [false, true] {
        let mut blocks = build_chain(1, 7);
        let (node, sources, mut client) = history_setup(&blocks).await;
        let lookup = || node.scripthash_history(script_hash(7));
        assert_eq!(
            lookup().await.unwrap().unspent().as_array().unwrap().len(),
            1
        );
        let foreign = coinbase(100, 9);
        let mut tx = spend(&foreign, 0, 1000, 3);
        tx.input
            .push(spend(&blocks[1].txdata[0], 0, 900, 3).input.remove(0));
        blocks.push(mine(&blocks[1].header, 2, vec![tx], 3, REGTEST_BITS));
        if use_branch {
            extend(&mut blocks, 6, 3);
        }
        for s in &sources {
            s.set_chain(&blocks);
            if use_branch {
                chain_list(s, 7, &[mined(&blocks, 2, 1)]);
            }
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        assert!(lookup().await.is_err());
        if !use_branch {
            extend(&mut blocks, 6, 3);
        }
        for s in &sources {
            s.set_chain(&blocks);
            s.with(|st| st.chain_pages.clear());
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        for method in ["listunspent", "get_balance"] {
            let reply = client
                .call(&format!("{SH_METHOD}.{method}"), json!([wire_hash(7)]))
                .await;
            assert_eq!(
                reply["error"]["message"], "not enough explorers answered for this address yet",
                "{reply}"
            );
        }
        // A complete accounting becomes possible without either list nominating the spend.
        for s in &sources {
            s.with(|st| st.mempool.insert(foreign.compute_txid(), foreign.clone()));
        }
        let recovered = lookup().await.unwrap();
        assert_eq!(recovered.balance(), json!({"confirmed":0,"unconfirmed":0}));
        assert_eq!(recovered.unspent(), json!([]));
    }
}

#[tokio::test(start_paused = true)]
async fn confirmed_accounting_caps_distinct_external_parents_at_one_hundred() {
    for count in [100, 101] {
        let mut blocks = build_chain(count, 3);
        let mut tx = spend(&blocks[1].txdata[0], 0, 900, 7);
        for b in &blocks[2..] {
            tx.input
                .push(spend(&b.txdata[0], 0, 900, 7).input.remove(0));
        }
        blocks.push(mine(
            &blocks.last().unwrap().header,
            count + 1,
            vec![tx],
            3,
            REGTEST_BITS,
        ));
        let (node, sources, _) = history_setup(&blocks).await;
        tokio::time::advance(Duration::from_secs(200)).await;
        let first = node.scripthash_history(script_hash(7)).await;
        if count == 100 {
            assert_eq!(first.unwrap().balance()["confirmed"], 900);
        } else {
            assert_eq!(first.unwrap_err().message, "address history too long");
            assert!(
                sources
                    .iter()
                    .map(|s| s.with(|st| st.raw_tx_calls))
                    .sum::<usize>()
                    <= 100
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn sixty_missing_claims_cost_one_probe_per_lookup_and_expire_per_txid() {
    let blocks = [genesis()];
    let sources = ["a", "b", "liar", "offline"].map(|n| FakeSource::honest(n, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    warm_recent_blocks(&node, &blocks).await;
    let bogus: Vec<_> = (0..60)
        .map(|i| HistoryItem {
            txid: coinbase(i, 7).compute_txid(),
            ..mined(&blocks, 0, 0)
        })
        .collect();
    chain_list(&sources[2], 7, &bogus[35..]);
    sources[2].with(|s| {
        s.mempool_lists.insert(
            script_hash(7),
            Ok(bogus[..35]
                .iter()
                .map(|r| HistoryItem {
                    confirmed: false,
                    ..r.clone()
                })
                .collect()),
        )
    });
    for s in &sources {
        s.with(|st| st.request_delay = Some(Duration::from_secs(1)));
    }
    sources[3].with(|st| st.fail = Some(SourceError::Transport("offline".into())));
    let mut probed = Vec::new();
    for (wait, expected) in [(15, 1), (61, 2), (600, 3)] {
        tokio::time::advance(Duration::from_secs(wait)).await;
        let start = tokio::time::Instant::now();
        assert_eq!(
            node.scripthash_history(script_hash(7))
                .await
                .unwrap()
                .history(),
            json!([])
        );
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(
            sources.each_ref().map(|s| s.with(|st| st.raw_tx_calls)),
            [expected, expected, expected, 0]
        );
        probed.push(sources[0].with(|st| st.last_raw_tx.unwrap()));
    }
    assert_ne!(probed[0], probed[1]);
    assert_eq!(probed[0], probed[2]);
}

#[tokio::test(start_paused = true)]
async fn wallet_transaction_followups_use_history_evidence_or_fresh_sessions() {
    let mut blocks = build_chain(8, 3);
    let tx = spend(&blocks[1].txdata[0], 0, 900, 7);
    blocks.push(mine(
        &blocks[8].header,
        9,
        vec![tx.clone()],
        3,
        REGTEST_BITS,
    ));
    let (node, sources, mut client) = history_setup(&blocks).await;
    node.scripthash_history(script_hash(7)).await.unwrap();
    let counters = || {
        sources
            .each_ref()
            .map(|s| s.with(|st| (st.calls, st.history_isolations, st.isolated_calls)))
    };
    let before = counters();
    let id = tx.compute_txid().to_string();
    assert_eq!(
        client.call("blockchain.transaction.get", json!([id])).await["result"],
        tx_hex(&tx)
    );
    assert_eq!(
        client
            .call("blockchain.transaction.get_merkle", json!([id, 9]))
            .await["result"]["pos"],
        1
    );
    assert_eq!(counters(), before);
    let unknown = coinbase(112, 8).compute_txid().to_string();
    for (method, params) in [
        ("get", json!([unknown])),
        ("get_merkle", json!([unknown, 2])),
    ] {
        let before = counters();
        assert!(
            client
                .call(&format!("blockchain.transaction.{method}"), params)
                .await["error"]
                .is_object()
        );
        for (old, new) in before.into_iter().zip(counters()) {
            assert!(new.0 > old.0);
            assert_eq!(new.1, old.1 + 1);
            assert_eq!(new.0 - old.0, new.2 - old.2);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn single_headers_wait_for_the_walk_down_to_the_configured_floor() {
    let blocks = build_chain(72, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let mut cfg = settings(Some((70, blocks[70].block_hash())));
    cfg.electrum_headers_from = Some(3);
    let node = Arc::new(Node::new(
        cfg,
        vec![a.clone(), b.clone()],
        Arc::new(ManualClock::new(blocks[72].header.time.into())),
    ));
    node.tick().await;
    // Refill both sources so an unguarded old-header vote would succeed.
    tokio::time::advance(Duration::from_secs(60)).await;
    let mut client = Client::connect(node);
    let calls = || a.with(|s| s.calls) + b.with(|s| s.calls);
    let before = calls();
    for height in [6, 3] {
        let one = client
            .call("blockchain.block.header", json!([height]))
            .await;
        let range = client
            .call("blockchain.block.headers", json!([height, 1]))
            .await;
        if height == 6 {
            assert_eq!(one["result"], header_hex(&blocks[6].header));
            assert_eq!(one["result"], range["result"]["hex"]);
        } else {
            assert_eq!(one["error"], range["error"]);
            assert_eq!(
                one["error"]["message"],
                "headers below height 6 are still being checked (3 to go); try again later"
            );
        }
    }
    assert_eq!(calls(), before);
    let votes_before = [a.with(|s| s.hash_at_calls), b.with(|s| s.hash_at_calls)];
    a.with(|s| {
        s.at_height.insert(2, blocks[1].block_hash());
    });
    assert_eq!(
        client.call("blockchain.block.header", json!([2])).await["error"]["message"],
        "old header unavailable"
    );
    assert_eq!(a.with(|s| s.hash_at_calls), votes_before[0] + 1);
    assert_eq!(b.with(|s| s.hash_at_calls), votes_before[1] + 1);
}

#[tokio::test(start_paused = true)]
async fn single_headers_and_ranges_agree_during_the_consensus_walk() {
    // No wallet floor, but consensus still walks back to the period start (0):
    // a single header mid-walk must wait like a range, not go to a vote.
    let blocks = build_chain(72, 1);
    let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
    let mut params = bitcoin::params::Params::new(bitcoin::Network::Regtest);
    params.no_pow_retargeting = false;
    let node = Arc::new(
        Node::new(
            settings(Some((70, blocks[70].block_hash()))),
            vec![sources[0].clone(), sources[1].clone()],
            Arc::new(ManualClock::new(blocks[72].header.time.into())),
        )
        .with_chain_params(params),
    );
    node.start().await.unwrap();
    let lowest = node.with_chain(|c| c.headers_proven_from());
    assert!(lowest > 10, "the walk hasn't finished yet ({lowest})");
    let votes = || {
        sources
            .iter()
            .map(|s| s.with(|st| st.hash_at_calls))
            .sum::<usize>()
    };
    let before = votes();
    let mut client = Client::connect(node);
    let one = client.call("blockchain.block.header", json!([10])).await;
    let range = client
        .call("blockchain.block.headers", json!([10, 1]))
        .await;
    assert_eq!(one["error"], range["error"], "{one} vs {range}");
    assert!(
        one["error"]["message"]
            .as_str()
            .unwrap()
            .contains("still being checked")
    );
    assert_eq!(
        votes(),
        before,
        "no two-explorer vote for a height the walk will prove"
    );
}

#[tokio::test(start_paused = true)]
async fn batches_of_100_are_served_and_101_say_batch_limit_exceeded() {
    let blocks = build_chain(1, 7);
    let (_, sources, mut client) = history_setup(&blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 1, 0)]);
    }
    let balance = |id: usize, tag: u8| json!({"id":id,"method":format!("{SH_METHOD}.get_balance"),"params":[wire_hash(tag)]});
    // The largest batch we serve.
    let batch: Vec<_> = (0..100).map(|i| balance(i, (i % 10) as u8)).collect();
    let replies = client.send(json!(batch)).await;
    let replies = replies.as_array().unwrap();
    assert_eq!(replies.len(), 100);
    for (i, reply) in replies.iter().enumerate() {
        let confirmed = if i % 10 == 7 { 5_000_000_000u64 } else { 0 };
        assert_eq!(
            reply,
            &json!({"id":i,"result":{"confirmed":confirmed,"unconfirmed":0},"error":null})
        );
    }
    // rn-electrum-client only recovers from a null-id reply with this text in it.
    let over: Vec<_> = (0..101).map(|i| balance(i, 7)).collect();
    let reply = client.send(json!(over)).await;
    assert_eq!(reply["id"], Value::Null);
    assert_eq!(reply["error"]["message"], "Batch limit exceeded");
    assert_eq!(
        client.call("server.ping", json!([])).await["result"],
        Value::Null
    );
}

#[tokio::test(start_paused = true)]
async fn verbose_transactions_match_getrawtransaction_alone_and_in_a_batch() {
    let mut blocks = build_chain(1, 1);
    let pay = spend(&blocks[1].txdata[0], 0, 700, 7);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![pay.clone()],
        1,
        REGTEST_BITS,
    ));
    extend(&mut blocks, 2, 1);
    let (node, sources, mut client) = setup(&blocks).await;
    let pending = spend(&pay, 0, 600, 8);
    for s in &sources {
        s.with(|st| st.mempool.insert(pending.compute_txid(), pending.clone()));
    }
    let rpc = |id: bitcoin::Txid| {
        let node = node.clone();
        async move {
            trust_issues::rpc::dispatch(&node, "getrawtransaction", &json!([id.to_string(), true]))
                .await
                .unwrap()
        }
    };
    let method = "blockchain.transaction.get";
    let coinbase_id = blocks[1].txdata[0].compute_txid();
    let pay_id = pay.compute_txid();
    let single = client.call(method, json!([pay_id.to_string(), true])).await;
    let single = &single["result"];
    assert_eq!(single, &rpc(pay_id).await);
    assert_eq!(single["hex"], tx_hex(&pay));
    assert_eq!(single["confirmations"], 3);
    assert_eq!(single["blockhash"], blocks[2].block_hash().to_string());
    assert_eq!(single["blocktime"], blocks[2].header.time);
    assert_eq!(single["vin"][0]["txid"], coinbase_id.to_string());

    let txs = [&blocks[1].txdata[0], &pay, &pending];
    let batch: Vec<_> = txs
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            json!({"jsonrpc":"2.0","id":i,"method":method,"params":[tx.compute_txid().to_string(), true]})
        })
        .collect();
    let replies = client.send(json!(batch)).await;
    let replies = replies.as_array().unwrap();
    assert_eq!(replies.len(), 3);
    for (reply, tx) in replies.iter().zip(txs) {
        let result = &reply["result"];
        assert_eq!(result, &rpc(tx.compute_txid()).await, "{reply}");
        assert_eq!(result["txid"], tx.compute_txid().to_string());
        assert_eq!(result["hex"], tx_hex(tx));
        assert!(result["vin"].is_array() && result["vout"].is_array());
    }
    assert_eq!(replies[0]["result"]["confirmations"], 4);
    let unconfirmed = &replies[2]["result"];
    assert_eq!(unconfirmed["vin"][0]["txid"], pay_id.to_string());
    for field in ["confirmations", "blockhash", "time", "blocktime"] {
        assert!(unconfirmed.get(field).is_none(), "{unconfirmed}");
    }
}

#[tokio::test(start_paused = true)]
async fn bluewallet_gets_no_fee_histogram_so_it_falls_back_to_estimatefee() {
    let (node, _, _) = setup(&[genesis()]).await;
    // BlueWallet uses any histogram that isn't null, and [] floors its fast
    // fee at 2 sat/vB. Electrum and Sparrow require a list.
    for (name, expected) in [
        ("bluewallet", Value::Null),
        ("BlueWallet", Value::Null),
        ("Sparrow", json!([])),
        ("electrum/4.8.4", json!([])),
    ] {
        let mut client = Client::connect(node.clone());
        assert!(client.call("server.version", json!([name, "1.4"])).await["result"].is_array());
        assert_eq!(
            client.call("mempool.get_fee_histogram", json!([])).await,
            json!({"jsonrpc":"2.0","id":1,"result":expected}),
            "{name}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_for_a_script_being_refreshed_waits_for_the_refresh_not_the_timeout() {
    let mut blocks = vec![genesis()];
    let (node, sources, mut client) = history_setup(&blocks).await;
    let sh = wire_hash(7);
    assert_eq!(
        client
            .call(&format!("{SH_METHOD}.subscribe"), json!([sh]))
            .await["result"],
        Value::Null
    );
    extend(&mut blocks, 1, 7);
    for s in &sources {
        s.set_chain(&blocks);
        chain_list(s, 7, &[mined(&blocks, 1, 0)]);
        s.with(|st| st.history_delay = Some((true, Duration::from_secs(5))));
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    // The 1 s timer starts the refresh of tag 7, which parks in the 5 s list.
    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    let started = tokio::time::Instant::now();
    let request = json!({"id":9,"method":format!("{SH_METHOD}.get_history"),"params":[sh]});
    client
        .0
        .get_mut()
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let reply = loop {
        let v = client.line().await.unwrap();
        if v["id"] == 9 {
            break v;
        }
    };
    assert!(reply["result"].is_array(), "{reply}");
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[tokio::test(start_paused = true)]
async fn unsubscribing_or_disconnecting_cancels_a_parked_refresh() {
    for unsubscribe in [true, false] {
        let mut blocks = vec![genesis()];
        let (node, sources, mut client) = history_setup(&blocks).await;
        let sh = wire_hash(7);
        assert_eq!(
            client
                .call(&format!("{SH_METHOD}.subscribe"), json!([sh]))
                .await["result"],
            Value::Null
        );
        extend(&mut blocks, 1, 7);
        for s in &sources {
            s.set_chain(&blocks);
            chain_list(s, 7, &[mined(&blocks, 1, 0)]);
            s.with(|st| st.history_delay = Some((true, Duration::from_secs(50))));
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        if unsubscribe {
            let reply = client
                .call(&format!("{SH_METHOD}.unsubscribe"), json!([sh]))
                .await;
            assert_eq!(reply["result"], true);
        } else {
            drop(client);
        }
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        for s in &sources {
            s.with(|st| st.history_delay = None);
        }
        // Only two wallet lookups reach the explorers at once. A refresh that
        // kept running would still hold one of them.
        let (eight, nine) = tokio::join!(
            node.scripthash_history(script_hash(8)),
            node.scripthash_history(script_hash(9))
        );
        assert!(eight.is_ok() && nine.is_ok(), "unsubscribe: {unsubscribe}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_explorer_one_block_ahead_is_not_blamed_for_its_newest_payment() {
    let mut blocks = build_chain(1, 3);
    extend(&mut blocks, 6, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    let tip = blocks.len() - 1;
    let pay = spend(&blocks[1].txdata[0], 0, 700, 7);
    blocks.push(mine(
        &blocks[tip].header,
        tip as u32 + 1,
        vec![pay],
        3,
        REGTEST_BITS,
    ));
    for s in &sources {
        // The explorers have the next block and we haven't polled yet.
        s.set_chain(&blocks);
        chain_list(s, 7, &[mined(&blocks, tip + 1, 1)]);
    }
    assert!(node.scripthash_history(script_hash(7)).await.is_err());
    for name in ["a", "b"] {
        assert!(
            !node
                .alarms()
                .contains_key(&format!("history-bad-proof:{name}"))
        );
        assert!(
            !node
                .alarms()
                .contains_key(&format!("history-unverifiable:{name}"))
        );
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    let pay_id = blocks[tip + 1].txdata[1].compute_txid().to_string();
    assert_eq!(
        node.scripthash_history(script_hash(7))
            .await
            .unwrap()
            .history(),
        json!([{"tx_hash":pay_id,"height":tip + 1}])
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_old_header_vote_blames_no_explorer_for_its_proof() {
    let mut blocks = build_chain(2, 7);
    extend(&mut blocks, 8, 8);
    let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
    let node = Arc::new(Node::new(
        settings(Some((8, blocks[8].block_hash()))),
        vec![sources[0].clone(), sources[1].clone()],
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    // As in old_history_requires_a_cross_checked_header_for_wallet_followups:
    // the scan has its old headers, and the walk can't prove height 2.
    for height in 5..8 {
        node.deep_hash_at(height).await.unwrap();
    }
    for source in &sources {
        source.with(|s| s.missing_header = Some(blocks[7].block_hash()));
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 2, 0)]);
    }
    // b's vote for the old header fails: that says nothing about a's proof.
    // (b serves no proof of its own; failing the vote on its own proof is
    // an_explorer_that_fails_its_own_old_header_vote_is_flagged.)
    sources[1].with(|s| {
        s.hash_at_error = Some((2, SourceError::Transport("timeout".into())));
        s.merkle_error = Some(SourceError::NotFound);
    });
    assert!(node.scripthash_history(script_hash(7)).await.is_err());
    for name in ["a", "b"] {
        assert!(
            !node
                .alarms()
                .contains_key(&format!("history-bad-proof:{name}"))
        );
        assert!(
            !node
                .alarms()
                .contains_key(&format!("history-unverifiable:{name}"))
        );
    }
}

// A made-up confirmed payment on tag 7, listed and proven by `liar` alone
// in a block at `height` of its own chain. Returns the liar's chain.
fn made_up_payment(blocks: &[Block], liar: &FakeSource, height: u32) -> Vec<Block> {
    let mut theirs = blocks.to_vec();
    extend(&mut theirs, height - 1 - (blocks.len() as u32 - 1), 9);
    let pay = spend(&blocks[1].txdata[0], 0, 700, 7);
    let prev = theirs.last().unwrap().header;
    theirs.push(mine(&prev, height, vec![pay], 9, REGTEST_BITS));
    liar.set_chain(&theirs);
    theirs
}

#[tokio::test(start_paused = true)]
async fn an_explorer_listing_past_the_next_block_is_still_flagged() {
    for ahead in [2, 1000] {
        let blocks = build_chain(3, 3);
        let (node, sources, _) = history_setup(&blocks).await;
        let tip = blocks.len() as u32 - 1;
        let theirs = made_up_payment(&blocks, &sources[0], tip + ahead);
        chain_list(&sources[0], 7, &[mined(&theirs, theirs.len() - 1, 1)]);
        assert!(node.scripthash_history(script_hash(7)).await.is_err());
        // Only the block right after our tip may be one we haven't polled yet.
        assert!(
            node.alarms().contains_key("history-bad-proof:a"),
            "{ahead} blocks ahead: {:?}",
            node.alarms().keys().collect::<Vec<_>>()
        );
        assert!(node.alarms().contains_key("history-unverifiable:a"));
        assert!(!node.alarms().contains_key("history-bad-proof:b"));
    }
}

#[tokio::test(start_paused = true)]
async fn an_explorer_that_cannot_back_up_its_own_proof_is_flagged() {
    for error in [
        SourceError::Invalid("not a hash".into()),
        SourceError::Http {
            status: 500,
            body: String::new(),
        },
    ] {
        let blocks = build_chain(3, 3);
        let (node, sources, _) = history_setup(&blocks).await;
        let tip = blocks.len() as u32 - 1;
        // The proof is for the next block, but a lists the payment in a block
        // we have, says it knows no status for it and can't name that block.
        let theirs = made_up_payment(&blocks, &sources[0], tip + 1);
        let pay = theirs[tip as usize + 1].txdata[1].compute_txid();
        let mut row = mined(&theirs, tip as usize + 1, 1);
        row.block_height = Some(1);
        row.block_hash = Some(blocks[1].block_hash());
        chain_list(&sources[0], 7, &[row]);
        sources[0].with(|s| {
            s.missing_status = Some(pay);
            s.hash_at_error = Some((tip + 1, error.clone()));
        });
        assert!(node.scripthash_history(script_hash(7)).await.is_err());
        assert!(
            node.alarms().contains_key("history-bad-proof:a"),
            "{error:?}: {:?}",
            node.alarms().keys().collect::<Vec<_>>()
        );
        assert!(node.alarms().contains_key("history-unverifiable:a"));
    }
}

#[tokio::test(start_paused = true)]
async fn an_explorer_always_one_block_ahead_with_a_made_up_payment_is_flagged() {
    let mut blocks = build_chain(3, 3);
    let (node, sources, _) = history_setup(&blocks).await;
    for _ in 0..3 {
        // a proves a made-up payment in "the next block", which we can't check yet.
        let tip = blocks.len() as u32 - 1;
        let theirs = made_up_payment(&blocks, &sources[0], tip + 1);
        chain_list(&sources[0], 7, &[mined(&theirs, tip as usize + 1, 1)]);
        let _ = node.scripthash_history(script_hash(7)).await;
        // The real next block arrives and we poll; a moves its block up again.
        extend(&mut blocks, 1, 3);
        for s in &sources {
            s.set_chain(&blocks);
        }
        node.tick().await;
        warm_recent_blocks(&node, &blocks).await;
    }
    let alarms = node.alarms();
    assert!(
        alarms.contains_key("history-bad-proof:a"),
        "{:?}",
        alarms.keys().collect::<Vec<_>>()
    );
    assert!(alarms.contains_key("history-unverifiable:a"));
    assert!(!alarms.contains_key("history-bad-proof:b"));
    assert!(!alarms.contains_key("history-unverifiable:b"));
}

#[tokio::test(start_paused = true)]
async fn an_explorer_that_fails_its_own_old_header_vote_is_flagged() {
    let mut blocks = build_chain(2, 7);
    extend(&mut blocks, 8, 8);
    let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
    let node = Arc::new(Node::new(
        settings(Some((8, blocks[8].block_hash()))),
        vec![sources[0].clone(), sources[1].clone()],
        Arc::new(ManualClock::new(blocks[10].header.time.into())),
    ));
    node.start().await.unwrap();
    // As in a_failed_old_header_vote_blames_no_explorer_for_its_proof.
    for height in 5..8 {
        node.deep_hash_at(height).await.unwrap();
    }
    for source in &sources {
        source.with(|s| s.missing_header = Some(blocks[7].block_hash()));
    }
    node.tick().await;
    warm_recent_blocks(&node, &blocks).await;
    // a alone lists a made-up payment in its own block at height 2, names
    // that block in its row and proves the payment against it...
    let mut theirs = blocks[..2].to_vec();
    let pay = spend(&blocks[1].txdata[0], 0, 700, 7);
    theirs.push(mine(&blocks[1].header, 2, vec![pay], 9, REGTEST_BITS));
    extend(&mut theirs, blocks.len() as u32 - 3, 9);
    sources[0].set_chain(&theirs);
    chain_list(&sources[0], 7, &[mined(&theirs, 2, 1)]);
    // ...then fails its own answer when we vote on the block at that height.
    sources[0].with(|s| s.hash_at_error = Some((2, SourceError::Transport("timeout".into()))));
    let _ = node.scripthash_history(script_hash(7)).await;
    let alarms = node.alarms();
    assert!(
        alarms.contains_key("history-bad-proof:a"),
        "{:?}",
        alarms.keys().collect::<Vec<_>>()
    );
    assert!(alarms.contains_key("history-unverifiable:a"));
    assert!(!alarms.contains_key("history-bad-proof:b"));
}

// Send a batch the way BlueWallet v8.0.4 does: after "Batch limit exceeded"
// it turns batching off and sends the same requests one at a time.
async fn bluewallet_batch(client: &mut Client, batch: Vec<Value>) -> Vec<Value> {
    let frame = format!("{}\n", json!(batch));
    client
        .0
        .get_mut()
        .write_all(frame.as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(900), client.0.read_line(&mut line))
        .await
        .expect("batch reply")
        .unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    if reply["error"]["message"] != "Batch limit exceeded" {
        return reply.as_array().expect("batch reply").clone();
    }
    assert_eq!(reply["id"], Value::Null);
    let mut replies = Vec::new();
    for request in batch {
        replies.push(client.send(request).await);
    }
    replies
}

#[tokio::test(start_paused = true)]
async fn a_bluewallet_balance_batch_over_slow_explorers_gets_every_balance() {
    let blocks = build_chain(1, 7);
    let (_, sources, mut client) = history_setup(&blocks).await;
    for s in &sources {
        chain_list(s, 7, &[mined(&blocks, 1, 0)]);
        // A Tor round trip: 200 new addresses need far more than 120 s.
        s.with(|st| st.request_delay = Some(Duration::from_millis(600)));
    }
    let version = client
        .call("server.version", json!(["bluewallet", "1.4"]))
        .await;
    assert!(version["result"].is_array());
    // multiGetBalanceByAddress reads every item's result.confirmed.
    let batch: Vec<_> = (0..200)
        .map(|i| {
            json!({"id":i,"method":format!("{SH_METHOD}.get_balance"),"params":[wire_hash(i as u8)]})
        })
        .collect();
    let replies = bluewallet_batch(&mut client, batch).await;
    assert_eq!(replies.len(), 200);
    for (i, reply) in replies.iter().enumerate() {
        let confirmed = if i == 7 { 5_000_000_000u64 } else { 0 };
        assert_eq!(
            reply["result"],
            json!({"confirmed":confirmed,"unconfirmed":0}),
            "{reply}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_bluewallet_verbose_batch_never_leaves_an_item_without_a_fallback() {
    let mut blocks = build_chain(1, 1);
    let pay = spend(&blocks[1].txdata[0], 0, 700, 7);
    blocks.push(mine(
        &blocks[1].header,
        2,
        vec![pay.clone()],
        1,
        REGTEST_BITS,
    ));
    extend(&mut blocks, 2, 1);
    let (_, sources, mut client) = setup(&blocks).await;
    let version = client
        .call("server.version", json!(["bluewallet", "1.4"]))
        .await;
    assert!(version["result"].is_array());
    let pay_id = pay.compute_txid();
    // No explorer will say where pay is, so its verbose answer is an error.
    for s in &sources {
        s.with(|st| st.missing_status = Some(pay_id));
    }
    let method = "blockchain.transaction.get";
    let txs = [blocks[1].txdata[0].compute_txid(), pay_id];
    let batch: Vec<_> = txs
        .iter()
        .enumerate()
        .map(|(i, id)| json!({"jsonrpc":"2.0","id":i,"method":method,"params":[id.to_string(), true]}))
        .collect();
    let frame = format!("{}\n", json!(batch));
    client
        .0
        .get_mut()
        .write_all(frame.as_bytes())
        .await
        .unwrap();
    let reply = client.line().await.unwrap();
    // Its batched multiGetTransactionByTxid stores each item's result and
    // re-asks only on -32600: any other error leaves an undefined
    // transaction that fetchTransactions reads and throws on.
    if let Some(items) = reply.as_array() {
        for item in items {
            assert!(
                item["result"].is_object() || item["error"]["code"] == -32600,
                "{item}"
            );
        }
    } else {
        assert_eq!(reply["id"], Value::Null);
        assert_eq!(reply["error"]["message"], "Batch limit exceeded");
        // Its unbatched path leaves out a transaction that fails.
        let coinbase = client.send(batch[0].clone()).await;
        assert_eq!(coinbase["result"]["confirmations"], 4, "{coinbase}");
        assert!(client.send(batch[1].clone()).await["error"].is_object());
    }
}
