#![cfg(feature = "server")]

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::Txid;
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use trust_issues::electrum::serve_connection;
use trust_issues::node::{Node, RPC_MISC_ERROR, RPC_NOT_FOUND};

async fn get_transaction(node: Arc<Node>, txid: Txid) -> Value {
    let (mut client, server) = tokio::io::duplex(4096);
    tokio::spawn(serve_connection(node, Ipv4Addr::LOCALHOST.into(), server));
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "blockchain.transaction.get",
        "params": [txid.to_string(), true]
    });
    client
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    BufReader::new(client).read_line(&mut reply).await.unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[tokio::test(start_paused = true)]
async fn electrum_tries_the_next_source_after_an_unreadable_block() {
    let blocks = build_chain(2, 1);
    let hash = blocks[1].block_hash();
    let txid = blocks[1].txdata[0].compute_txid();
    let mut tried_unreadable = false;
    // The first source rotates independently for bytes, status, proof and block.
    for bad in [0, 1] {
        let sources = [
            FakeSource::honest("a", &blocks),
            FakeSource::honest("b", &blocks),
        ];
        let (node, _) = started_node(&sources, &blocks).await;
        let unreadable = &sources[bad];
        let honest = &sources[1 - bad];
        let before = unreadable.with(|s| {
            s.raw_block_bytes.insert(hash, vec![1, 2, 3]);
            s.raw_block_calls
        });
        let honest_before = honest.with(|s| s.raw_block_calls);
        let reply = get_transaction(node.clone(), txid).await;
        assert_eq!(reply["result"]["txid"], txid.to_string());
        assert_eq!(reply["result"]["blockhash"], hash.to_string());
        assert_eq!(honest.with(|s| s.raw_block_calls), honest_before + 1);
        let alarms = node.alarms();
        assert!(!alarms.contains_key("undecodable-block"));
        assert!(!alarms.contains_key(&format!("source-bad:{}", honest.name)));
        if unreadable.with(|s| s.raw_block_calls) > before {
            tried_unreadable = true;
            let reason = &alarms[&format!("source-bad:{}", unreadable.name)].message;
            assert!(reason.contains(&hash.to_string()));
            assert!(reason.contains("proven"));
        }
    }
    assert!(
        tried_unreadable,
        "one order must ask the unreadable source first"
    );
}

#[tokio::test(start_paused = true)]
async fn electrum_refuses_an_unreadable_transaction_without_blame() {
    let blocks = build_chain(2, 1);
    let txid = spend(&blocks[1].txdata[0], 0, 1000, 2).compute_txid();
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
        FakeSource::honest("c", &blocks),
    ];
    let (node, _) = started_node(&sources, &blocks).await;
    // Only a returns bytes. The other two report no such transaction.
    sources[0].with(|s| {
        s.raw_tx_bytes.insert(txid, vec![1, 2, 3]);
    });
    for _ in 0..2 {
        let reply = get_transaction(node.clone(), txid).await;
        assert_eq!(reply["error"]["code"], RPC_MISC_ERROR);
        let message = reply["error"]["message"].as_str().unwrap();
        assert!(message.contains("cannot decode"));
        assert!(message.contains("try again"));
        assert!(reply["result"].is_null());
        let alarms = node.alarms();
        assert!(!alarms.keys().any(|code| code.starts_with("source-bad:")));
        assert!(alarms["undecodable-tx"].message.contains(&txid.to_string()));
    }
    assert_eq!(sources[0].with(|s| s.raw_tx_calls), 1);

    let missing = spend(&blocks[1].txdata[0], 0, 1000, 3).compute_txid();
    let reply = get_transaction(node, missing).await;
    assert_eq!(reply["error"]["code"], RPC_NOT_FOUND);
    assert_eq!(
        reply["error"]["message"],
        "No such mempool or blockchain transaction"
    );
    assert!(
        sources
            .iter()
            .all(|s| s.with(|s| s.last_raw_tx) == Some(missing))
    );
}

#[tokio::test(start_paused = true)]
async fn electrum_skips_an_unreadable_copy_seen_while_waiting_on_another_source() {
    let blocks = build_chain(2, 1);
    let txid = spend(&blocks[1].txdata[0], 0, 1000, 2).compute_txid();
    let mut saw_b_first = false;
    for reverse in [false, true] {
        let a = FakeSource::honest("a", &blocks);
        let b = FakeSource::honest("b", &blocks);
        let mut sources = [a.clone(), b.clone()];
        if reverse {
            sources.reverse();
        }
        let (node, _) = started_node(&sources, &blocks).await;
        tokio::time::advance(Duration::from_secs(20)).await;
        a.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
        b.with(|s| s.raw_tx_delay = Some(Duration::from_secs(5)));
        let mut first = std::pin::pin!(get_transaction(node.clone(), txid));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut first)
                .await
                .is_err()
        );
        saw_b_first |= a.with(|s| s.raw_tx_calls) == 0;

        // Only the first wallet is still waiting for b's delayed miss.
        b.with(|s| s.raw_tx_delay = None);
        let second = get_transaction(node.clone(), txid).await;
        assert!(second["error"].is_object());
        assert_eq!(a.with(|s| s.raw_tx_calls), 1);
        assert_eq!(b.with(|s| s.raw_tx_calls), 1);
        assert!(node.alarms().contains_key("undecodable-tx"));

        assert!(first.await["error"].is_object());
        assert_eq!(b.with(|s| s.raw_tx_calls), 2);
        assert_eq!(a.with(|s| s.raw_tx_calls), 1);
    }
    assert!(saw_b_first, "one order must ask b before a");
}
