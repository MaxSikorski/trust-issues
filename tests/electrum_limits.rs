#![cfg(feature = "server")]

mod common;

use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{Transaction, Txid, Witness, script::Builder};
use common::*;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream,
    ReadBuf,
};
use tokio::time::{Instant, sleep, timeout};
use trust_issues::electrum::serve_connection;
use trust_issues::node::{LAG_SECS, Node, RPC_MISC_ERROR, RPC_NOT_FOUND, RPC_VERIFY_REJECTED};
use trust_issues::source::{HistoryItem, SourceError};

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

fn swapped_witness(tx: &Transaction) -> Transaction {
    let mut swapped = tx.clone();
    let mut items = tx.input[0].witness.to_vec();
    items[0][0] ^= 1;
    swapped.input[0].witness = Witness::from_slice(&items);
    assert_eq!(swapped.compute_txid(), tx.compute_txid());
    assert_ne!(swapped.compute_wtxid(), tx.compute_wtxid());
    swapped
}

fn serve_both(sources: &[Arc<FakeSource>], tx: &Transaction) {
    let txid = tx.compute_txid();
    for source in sources {
        source.with(|s| s.mempool.insert(txid, tx.clone()));
    }
}

fn neither_source_is_bad(node: &Node) {
    let status = node.status();
    assert_eq!(status["sources"][0]["bad"], false);
    assert_eq!(status["sources"][1]["bad"], false);
}

async fn expect_plain_bytes(client: &mut Client, txid: Txid, hex: &str) {
    let reply = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert!(reply["result"] == hex);
}

async fn expect_verbose_unconfirmed_bytes(client: &mut Client, txid: Txid, hex: &str) {
    let reply = client
        .call(
            "blockchain.transaction.get",
            json!([txid.to_string(), true]),
        )
        .await;
    let result = &reply["result"];
    assert!(result["hex"] == hex);
    for field in ["confirmations", "blockhash", "time", "blocktime"] {
        assert!(result.get(field).is_none(), "unexpected {field}");
    }
}

fn expect_lookup_failure(reply: &Value) {
    assert_eq!(reply["error"]["code"], RPC_MISC_ERROR);
    assert!(reply["error"]["message"] == "Transaction lookup failed; try again");
    assert!(reply.get("result").is_none());
}

async fn expect_witness_refusal(client: &mut Client, txid: Txid) {
    for params in [json!([txid.to_string()]), json!([txid.to_string(), true])] {
        let reply = client.call("blockchain.transaction.get", params).await;
        expect_lookup_failure(&reply);
    }
}

#[tokio::test(start_paused = true)]
async fn a_swapped_witness_is_never_served_for_our_unconfirmed_read_back() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node.clone());
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    // Both explorers forgot the relay. Genuine misses still give -5.
    let missing = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert_eq!(missing["error"]["code"], RPC_NOT_FOUND);
    serve_both(&sources, &swapped_witness(&tx));
    expect_witness_refusal(&mut client, txid).await;
    neither_source_is_bad(&node);

    serve_both(&sources, &tx);
    expect_plain_bytes(&mut client, txid, &hex).await;
    expect_verbose_unconfirmed_bytes(&mut client, txid, &hex).await;
}

#[tokio::test(start_paused = true)]
async fn our_bytes_are_not_served_without_a_sighting() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, _) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    let missing = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert_eq!(missing["error"]["code"], RPC_NOT_FOUND);
    assert!(missing.get("result").is_none());

    for source in &sources {
        source.with(|s| {
            assert_eq!(s.last_raw_tx, Some(txid));
            s.raw_tx_fail = Some(SourceError::Transport("offline".into()));
        });
    }
    let before = raw_tx_calls(&sources);
    let unavailable = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    expect_lookup_failure(&unavailable);
    assert_eq!(raw_tx_calls(&sources), before + sources.len());
}

struct MinedRelay {
    node: Arc<Node>,
    sources: [Arc<FakeSource>; 2],
    client: Client,
    txid: Txid,
    mined_hex: String,
    hash: bitcoin::BlockHash,
}

async fn relay_then_mine_with_another_witness() -> MinedRelay {
    let mut blocks = vec![genesis()];
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (node, clock) = started_node(&sources, &blocks).await;
    let mut client = Client::connect(node.clone());
    let (tx, _) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    let mined = swapped_witness(&tx);
    let mined_hex = tx_hex(&mined);
    let mut block = mine(&blocks[0].header, 1, vec![mined], 1, REGTEST_BITS);
    // The fake miner commits only to txids. Commit to the mined witness too.
    let reserved = [0; 32];
    block.txdata[0].input[0].witness.push(reserved);
    let commitment =
        bitcoin::Block::compute_witness_commitment(&block.witness_root().unwrap(), &reserved);
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend(commitment.to_byte_array());
    block.txdata[0].output.push(bitcoin::TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
    });
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    assert!(block.check_witness_commitment());
    let hash = block.block_hash();
    blocks.push(block);
    for source in &sources {
        source.set_chain(&blocks);
    }
    clock.advance(600);
    node.poll_round().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), hash);
    MinedRelay {
        node,
        sources,
        client,
        txid,
        mined_hex,
        hash,
    }
}

#[tokio::test(start_paused = true)]
async fn a_relayed_transaction_mined_with_another_witness_is_read_from_the_proven_block() {
    let MinedRelay {
        node,
        mut client,
        txid,
        mined_hex,
        hash,
        ..
    } = relay_then_mine_with_another_witness().await;
    // No wallet history has told the node where to find this transaction.
    let plain = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    let verbose = client
        .call(
            "blockchain.transaction.get",
            json!([txid.to_string(), true]),
        )
        .await;
    neither_source_is_bad(&node);
    assert!(plain["result"] == mined_hex);
    assert!(verbose["result"]["hex"] == mined_hex);
    assert_eq!(verbose["result"]["blockhash"], hash.to_string());
    assert_eq!(verbose["result"]["confirmations"], 1);
}

#[tokio::test(start_paused = true)]
async fn a_relayed_transaction_mined_with_another_witness_is_not_answered_from_our_side_while_status_is_down()
 {
    let mut relay = relay_then_mine_with_another_witness().await;
    for source in &relay.sources {
        source.with(|s| s.missing_status = Some(relay.txid));
    }
    expect_witness_refusal(&mut relay.client, relay.txid).await;
}

#[tokio::test(start_paused = true)]
async fn a_slow_second_explorer_cannot_hold_our_read_back_past_the_lookup_deadline() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, _) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    serve_both(&sources, &swapped_witness(&tx));
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(9)));
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    let start = Instant::now();
    let mut read =
        std::pin::pin!(client.call("blockchain.transaction.get", json!([txid.to_string()])));
    // Each fake takes its delay on entry. Whichever started first keeps
    // its nine seconds when we set the fallback's delay to thirty.
    assert!(timeout(Duration::from_secs(1), &mut read).await.is_err());
    let starts: usize = sources.iter().map(|s| s.with(|s| s.raw_tx_starts)).sum();
    assert_eq!(starts, 1);
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(30)));
    }
    let reply = read.await;
    let elapsed = start.elapsed();
    expect_lookup_failure(&reply);
    assert!(
        elapsed <= Duration::from_secs(10),
        "lookup took {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_first_status_request_also_fits_in_the_lookup_deadline() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    serve_both(&sources, &tx);
    // The raw lookup takes six seconds. Only four remain for status.
    for source in &sources {
        source.with(|s| s.request_delay = Some(Duration::from_secs(6)));
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    let start = Instant::now();
    expect_plain_bytes(&mut client, txid, &hex).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed <= Duration::from_secs(10),
        "lookup took {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_read_without_a_sighting_times_out_within_ten_seconds() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, _) = broadcast_to_both(&mut client, &sources).await;
    serve_both(&sources, &tx);
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(30)));
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    let start = Instant::now();
    let reply = client
        .call(
            "blockchain.transaction.get",
            json!([tx.compute_txid().to_string()]),
        )
        .await;
    let elapsed = start.elapsed();
    expect_lookup_failure(&reply);
    let starts: usize = sources.iter().map(|s| s.with(|s| s.raw_tx_starts)).sum();
    assert_eq!(starts, 1);
    assert_eq!(raw_tx_calls(&sources), 0);
    assert!(
        elapsed <= Duration::from_secs(10),
        "lookup took {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_relayed_transaction_is_not_called_missing_when_no_explorer_could_answer() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, _) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    let stranger = spend(&genesis().txdata[0], 0, 1000, 3).compute_txid();
    for source in &sources {
        source.with(|s| s.raw_tx_fail = Some(SourceError::Transport("offline".into())));
    }
    let unavailable = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    let other = client
        .call("blockchain.transaction.get", json!([stranger.to_string()]))
        .await;
    assert_eq!(other["error"]["code"], RPC_NOT_FOUND);
    assert_eq!(
        other["error"]["message"],
        "No such mempool or blockchain transaction"
    );
    assert!(other.get("result").is_none());

    // Both explorers forgot the broadcast. Now they can report genuine misses.
    for source in &sources {
        source.with(|s| s.raw_tx_fail = None);
    }
    let missing = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert_eq!(missing["error"]["code"], RPC_NOT_FOUND);
    assert!(missing.get("result").is_none());
    for source in &sources {
        assert_eq!(source.with(|s| s.last_raw_tx), Some(txid));
    }

    // A wallet takes -5 to mean our transaction was dropped.
    assert_eq!(unavailable["error"]["code"], RPC_MISC_ERROR);
    let message = unavailable["error"]["message"].as_str().unwrap();
    assert!(message.contains("try again"));
    assert!(unavailable.get("result").is_none());
}

#[tokio::test(start_paused = true)]
async fn one_miss_beside_a_failure_does_not_call_our_relay_missing() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let (tx, _) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    let stranger = spend(&genesis().txdata[0], 0, 1000, 3);
    let stranger_id = stranger.compute_txid();
    assert_ne!(stranger_id, txid);

    // The first explorer misses throughout. Only the second answer changes.
    sources[1].with(|s| s.raw_tx_fail = Some(SourceError::Transport("offline".into())));
    let get = "blockchain.transaction.get";
    let offline = client.call(get, json!([txid.to_string()])).await;
    let other = client.call(get, json!([stranger_id.to_string()])).await;
    assert_eq!(other["error"]["code"], RPC_NOT_FOUND);
    assert!(other.get("result").is_none());

    sources[1].with(|s| {
        assert_eq!(s.last_raw_tx, Some(stranger_id));
        s.raw_tx_fail = None;
        s.raw_tx_lie.insert(txid, stranger);
    });
    let wrong_txid = client.call(get, json!([txid.to_string()])).await;
    assert_eq!(sources[1].with(|s| s.last_raw_tx), Some(txid));
    expect_lookup_failure(&offline);
    expect_lookup_failure(&wrong_txid);
}

fn witnessed_spend() -> Transaction {
    let mut tx = spend(&genesis().txdata[0], 0, 1000, 2);
    tx.input[0].witness.push([1]);
    tx
}

async fn relay_and_expect_txid(client: &mut Client, tx: &Transaction) {
    let reply = client
        .call("blockchain.transaction.broadcast", json!([tx_hex(tx)]))
        .await;
    assert!(reply["result"] == tx.compute_txid().to_string());
}

#[tokio::test(start_paused = true)]
async fn an_explorer_that_already_held_another_witness_makes_our_unconfirmed_read_back_fail() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node.clone());
    let tx = witnessed_spend();
    let txid = tx.compute_txid();
    // Known limit. Core's sendrawtransaction returns the txid without error
    // even if its mempool already holds a different witness for that txid.
    serve_both(&sources, &swapped_witness(&tx));
    for source in &sources {
        source.with(|s| s.forget_broadcasts = true);
    }
    relay_and_expect_txid(&mut client, &tx).await;
    expect_witness_refusal(&mut client, txid).await;
    tokio::time::advance(Duration::from_secs(60)).await;
    expect_witness_refusal(&mut client, txid).await;
    neither_source_is_bad(&node);
}

#[tokio::test(start_paused = true)]
async fn another_clients_relay_of_a_different_witness_is_not_served() {
    let (node, sources) = setup().await;
    let mut first = Client::connect(node.clone());
    let mut second = Client::connect(node.clone());
    let held = witnessed_spend();
    serve_both(&sources, &held);
    for source in &sources {
        source.with(|s| s.forget_broadcasts = true);
    }
    relay_and_expect_txid(&mut second, &swapped_witness(&held)).await;
    expect_witness_refusal(&mut first, held.compute_txid()).await;
    neither_source_is_bad(&node);
}

#[tokio::test(start_paused = true)]
async fn a_relay_one_explorer_refused_is_never_served_from_our_side() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let held = witnessed_spend();
    let txid = held.compute_txid();
    let relayed = swapped_witness(&held);
    sources[0].with(|s| {
        s.mempool.insert(txid, held.clone());
        s.forget_broadcasts = true;
    });
    sources[1].with(|s| s.reject_body = Some("mandatory-script-verify-flag-failed".into()));
    relay_and_expect_txid(&mut client, &relayed).await;
    sources[1].with(|s| {
        assert_eq!(s.received.len(), 1);
        assert!(s.received[0] == tx_hex(&relayed));
        s.reject_body = None;
    });
    serve_both(&sources, &held);
    expect_witness_refusal(&mut client, txid).await;
}

#[tokio::test(start_paused = true)]
async fn an_honest_copy_is_taken_after_a_swapped_one() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node.clone());
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    let swapped = swapped_witness(&tx);
    // Bytes and status each rotate the sources. Swap roles so the bad copy
    // gets the first turn once, whichever source starts.
    for [wrong, honest] in [[0, 1], [1, 0]] {
        sources[wrong].with(|s| {
            s.mempool.remove(&txid);
            s.raw_tx_lie.insert(txid, swapped.clone());
        });
        sources[honest].with(|s| {
            s.raw_tx_lie.remove(&txid);
            s.mempool.insert(txid, tx.clone());
        });
        // Let both buckets refill so spare tokens don't change that order.
        tokio::time::advance(Duration::from_secs(1)).await;
        let reply = client
            .call("blockchain.transaction.get", json!([txid.to_string()]))
            .await;
        assert!(reply["result"] == hex);
    }
    assert_eq!(raw_tx_calls(&sources), 3, "one direct hit and one fallback");
    neither_source_is_bad(&node);
}

fn raw_tx_calls(sources: &[Arc<FakeSource>]) -> usize {
    sources.iter().map(|s| s.with(|s| s.raw_tx_calls)).sum()
}

async fn load_wallet_history(client: &mut Client, sources: &[Arc<FakeSource>], tx: &Transaction) {
    let txid = tx.compute_txid();
    serve_both(sources, tx);
    let mut script = sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array();
    let item = HistoryItem {
        txid,
        confirmed: false,
        block_height: None,
        block_hash: None,
        fee: None,
    };
    for source in sources {
        source.with(|s| s.mempool_lists.insert(script, Ok(vec![item.clone()])));
    }
    script.reverse();
    let before = raw_tx_calls(sources);
    let history = client
        .call(
            "blockchain.scripthash.get_history",
            json!([script.to_lower_hex_string()]),
        )
        .await;
    assert_eq!(history["result"][0]["tx_hash"], txid.to_string());
    assert!(raw_tx_calls(sources) > before, "history fetched the bytes");
}

#[tokio::test(start_paused = true)]
async fn a_cached_wallet_copy_with_a_swapped_witness_is_not_served() {
    let (node, sources) = setup().await;
    node.get_block(genesis().block_hash()).await.unwrap();
    let mut client = Client::connect(node.clone());
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    load_wallet_history(&mut client, &sources, &swapped_witness(&tx)).await;
    expect_witness_refusal(&mut client, txid).await;

    serve_both(&sources, &tx);
    let before = raw_tx_calls(&sources);
    expect_plain_bytes(&mut client, txid, &hex).await;
    assert!(raw_tx_calls(&sources) > before, "bypassed the cached copy");
    neither_source_is_bad(&node);
}

#[tokio::test(start_paused = true)]
async fn a_cached_wallet_copy_with_the_witness_we_relayed_is_served_without_asking_again() {
    let (node, sources) = setup().await;
    node.get_block(genesis().block_hash()).await.unwrap();
    let mut client = Client::connect(node);
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    load_wallet_history(&mut client, &sources, &tx).await;
    for source in &sources {
        source.with(|s| s.mempool.remove(&txid));
    }
    let before = raw_tx_calls(&sources);
    let reply = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert!(reply["result"] == hex);
    assert_eq!(raw_tx_calls(&sources), before);
}

#[tokio::test(start_paused = true)]
async fn either_witness_we_relayed_for_a_txid_is_accepted() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node.clone());
    let (tx, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = tx.compute_txid();
    tokio::time::advance(Duration::from_secs(31)).await;
    let corrected = swapped_witness(&tx);
    let corrected_hex = tx_hex(&corrected);
    let reply = client
        .call("blockchain.transaction.broadcast", json!([corrected_hex]))
        .await;
    assert!(reply["result"] == txid.to_string());
    for source in &sources {
        source.with(|s| {
            assert_eq!(s.received.len(), 2);
            assert!(s.received[1] == corrected_hex);
        });
    }
    for (copy, expected) in [(&tx, &hex), (&corrected, &corrected_hex)] {
        serve_both(&sources, copy);
        expect_plain_bytes(&mut client, txid, expected).await;
    }
    let mut stripped = tx;
    stripped.input[0].witness = Witness::new();
    assert_eq!(stripped.compute_txid(), txid);
    serve_both(&sources, &stripped);
    expect_witness_refusal(&mut client, txid).await;
    neither_source_is_bad(&node);
}

#[tokio::test(start_paused = true)]
async fn a_later_relay_cannot_push_out_the_first_witness() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node.clone());
    let mut other = Client::connect(node);
    let (first, hex) = broadcast_to_both(&mut client, &sources).await;
    let txid = first.compute_txid();
    let mut wtxids = HashSet::from([first.compute_wtxid()]);
    let later = [1u8, 2, 4, 8].map(|mask| {
        let mut tx = first.clone();
        let mut items = first.input[0].witness.to_vec();
        items[0][0] ^= mask;
        tx.input[0].witness = Witness::from_slice(&items);
        tx
    });
    for tx in &later {
        assert_eq!(tx.compute_txid(), txid);
        assert!(wtxids.insert(tx.compute_wtxid()));
        tokio::time::advance(Duration::from_secs(31)).await;
        relay_and_expect_txid(&mut other, tx).await;
    }
    for source in &sources {
        assert_eq!(source.with(|s| s.received.len()), 5);
    }

    serve_both(&sources, &first);
    expect_plain_bytes(&mut client, txid, &hex).await;
    expect_verbose_unconfirmed_bytes(&mut client, txid, &hex).await;

    let [second, _, _, fifth] = &later;
    serve_both(&sources, fifth);
    expect_witness_refusal(&mut client, txid).await;
    serve_both(&sources, second);
    expect_plain_bytes(&mut client, txid, &tx_hex(second)).await;
}

fn expect_busy(reply: &Value) {
    assert_eq!(reply["error"]["code"], RPC_MISC_ERROR);
    assert_eq!(
        reply["error"]["message"],
        "explorers are busy, try again shortly"
    );
    assert!(reply.get("result").is_none());
}

async fn expect_only_our_witness(
    client: &mut Client,
    sources: &[Arc<FakeSource>],
    tx: &Transaction,
) {
    let txid = tx.compute_txid();
    serve_both(sources, &swapped_witness(tx));
    expect_witness_refusal(client, txid).await;
    serve_both(sources, tx);
    expect_plain_bytes(client, txid, &tx_hex(tx)).await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_relay_does_not_make_its_witness_ours() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node.clone());
    let tx = witnessed_spend();
    let other = tx_hex(&swapped_witness(&tx));
    let broadcast = "blockchain.transaction.broadcast";
    let accepted = client.call(broadcast, json!([tx_hex(&tx)])).await;
    assert!(accepted["result"] == tx.compute_txid().to_string());

    // A different witness cannot share the first relay's answer.
    let busy = client.call(broadcast, json!([other])).await;
    expect_busy(&busy);
    for source in &sources {
        assert_eq!(source.with(|s| s.received.len()), 1);
    }
    expect_only_our_witness(&mut client, &sources, &tx).await;

    tokio::time::advance(Duration::from_secs(31)).await;
    for source in &sources {
        source.with(|s| s.reject_body = Some("insufficient fee".into()));
    }
    let refused = client.call(broadcast, json!([other])).await;
    assert_eq!(refused["error"]["code"], RPC_VERIFY_REJECTED);
    for source in &sources {
        source.with(|s| {
            assert_eq!(s.received.len(), 2);
            assert!(s.received[1] == other);
        });
    }
    expect_only_our_witness(&mut client, &sources, &tx).await;

    // Let the refusal expire, then keep both sources cooling past the relay deadline.
    tokio::time::advance(Duration::from_secs(31)).await;
    for source in &sources {
        source.with(|s| {
            s.reject_body = None;
            s.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(35),
            });
        });
    }
    assert_eq!(node.refresh_fees().await, 0);
    let start = Instant::now();
    let expired = client.call(broadcast, json!([other])).await;
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    expect_busy(&expired);
    tokio::time::advance(Duration::from_secs(6)).await;
    for source in &sources {
        assert_eq!(source.with(|s| s.received.len()), 2);
    }
    expect_only_our_witness(&mut client, &sources, &tx).await;
}

#[tokio::test(start_paused = true)]
async fn a_different_witness_from_an_explorer_that_is_behind_still_counts_as_a_sighting() {
    let blocks = build_chain(3, 1);
    let sources = ["a", "b", "behind"].map(|name| FakeSource::honest(name, &blocks));
    sources[2].with(|s| s.visible = 0);
    let (node, clock) = started_node(&sources, &blocks).await;
    clock.advance(LAG_SECS);
    node.poll_round().await;
    assert_eq!(node.status()["sources"][2]["lagging"], true);

    // Only the explorer at genesis has a copy. Before our relay we serve it as is.
    let tx = witnessed_spend();
    let txid = tx.compute_txid();
    let swapped = swapped_witness(&tx);
    sources[2].with(|s| s.mempool.insert(txid, swapped.clone()));
    let mut client = Client::connect(node.clone());
    let stranger = client
        .call("blockchain.transaction.get", json!([txid.to_string()]))
        .await;
    assert!(stranger["result"] == tx_hex(&swapped));

    for source in &sources {
        source.with(|s| s.forget_broadcasts = true);
    }
    relay_and_expect_txid(&mut client, &tx).await;
    let before = sources[2].with(|s| s.raw_tx_calls);
    expect_witness_refusal(&mut client, txid).await;
    assert!(sources[2].with(|s| s.raw_tx_calls) > before);
    let status = node.status();
    for i in 0..sources.len() {
        assert_eq!(status["sources"][i]["bad"], false);
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_accepted_after_its_batch_deadline_is_still_remembered() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let tx = witnessed_spend();
    let txid = tx.compute_txid();
    let hex = tx_hex(&tx);
    let broadcast = "blockchain.transaction.broadcast";
    let batch = json!([{"jsonrpc":"2.0","id":1,"method":broadcast,"params":[hex]}]);
    for source in &sources {
        source.with(|s| s.request_delay = Some(Duration::from_secs(125)));
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    let start = Instant::now();
    client.write_or_close(format!("{batch}\n").as_bytes()).await;
    // The batch deadline is longer than Client::line's 65-second timeout.
    let mut line = String::new();
    client.0.read_line(&mut line).await.unwrap();
    let replies: Vec<Value> = serde_json::from_str(&line).unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(120));
    expect_busy(&replies[0]);
    for source in &sources {
        assert!(source.with(|s| s.received.is_empty()));
    }

    // The explorers did accept these bytes. The wtxid is ours even before
    // a retry inside 30 seconds gets the shared accepted answer.
    sleep(Duration::from_secs(6)).await;
    for source in &sources {
        source.with(|s| {
            s.request_delay = None;
            assert!(s.mempool[&txid] == tx);
        });
    }
    expect_only_our_witness(&mut client, &sources, &tx).await;
    let retry = client.call(broadcast, json!([hex])).await;
    assert!(retry["result"] == txid.to_string());
    for source in &sources {
        assert_eq!(source.with(|s| s.received.len()), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_strangers_unconfirmed_transaction_is_still_served_as_the_explorer_sent_it() {
    let (node, sources) = setup().await;
    let mut client = Client::connect(node);
    let mut tx = spend(&genesis().txdata[0], 0, 1000, 2);
    tx.input[0].witness.push([7; 32]);
    serve_both(&sources, &tx);
    let reply = client
        .call(
            "blockchain.transaction.get",
            json!([tx.compute_txid().to_string()]),
        )
        .await;
    assert!(reply["result"] == tx_hex(&tx));
}

fn rpc_spend() -> Transaction {
    let mut tx = spend(&genesis().txdata[0], 0, 1000, 2);
    tx.input[0].witness.push([42; 32]);
    tx
}

#[tokio::test(start_paused = true)]
async fn an_rpc_broadcast_reads_back_over_electrum_from_our_own_bytes() {
    let (node, sources) = setup().await;
    let tx = rpc_spend();
    let hex = tx_hex(&tx);
    let txid = node.broadcast(&hex).await.unwrap();
    assert_eq!(txid, tx.compute_txid());
    serve_both(&sources, &swapped_witness(&tx));
    let mut client = Client::connect(node);
    let before = raw_tx_calls(&sources);
    expect_plain_bytes(&mut client, txid, &hex).await;
    assert_eq!(raw_tx_calls(&sources), before + 1);
    let before = raw_tx_calls(&sources);
    expect_verbose_unconfirmed_bytes(&mut client, txid, &hex).await;
    assert_eq!(raw_tx_calls(&sources), before + 1);
}

#[tokio::test(start_paused = true)]
async fn an_rpc_broadcast_no_explorer_shows_is_not_answered_from_our_bytes() {
    for unknown_status_404 in [false, true] {
        let (node, sources) = setup().await;
        for source in &sources {
            source.with(|s| {
                s.forget_broadcasts = true;
                s.unknown_status_404 = unknown_status_404;
            });
        }
        let tx = rpc_spend();
        let hex = tx_hex(&tx);
        let txid = node.broadcast(&hex).await.unwrap();
        assert_eq!(txid, tx.compute_txid());
        let mut client = Client::connect(node);
        for params in [json!([txid.to_string()]), json!([txid.to_string(), true])] {
            let missing = client.call("blockchain.transaction.get", params).await;
            assert_eq!(missing["error"]["code"], RPC_NOT_FOUND);
            assert!(missing.get("result").is_none());
        }

        for source in &sources {
            source.with(|s| s.raw_tx_fail = Some(SourceError::Transport("offline".into())));
        }
        expect_witness_refusal(&mut client, txid).await;

        for source in &sources {
            source.with(|s| s.raw_tx_fail = None);
        }
        serve_both(&sources, &tx);
        expect_plain_bytes(&mut client, txid, &hex).await;
        expect_verbose_unconfirmed_bytes(&mut client, txid, &hex).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_electrum_relay_of_a_corrected_witness_is_read_back_beside_an_rpc_broadcast() {
    let (node, sources) = setup().await;
    let original = rpc_spend();
    let txid = node.broadcast(&tx_hex(&original)).await.unwrap();
    assert_eq!(txid, original.compute_txid());
    let corrected = swapped_witness(&original);
    let mut client = Client::connect(node.clone());
    relay_and_expect_txid(&mut client, &corrected).await;
    serve_both(&sources, &corrected);

    let hex = tx_hex(&corrected);
    expect_plain_bytes(&mut client, txid, &hex).await;
    expect_verbose_unconfirmed_bytes(&mut client, txid, &hex).await;
    assert!(node.get_raw_tx(txid).await.unwrap() == original);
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
