#![cfg(feature = "server")]

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{Block, Transaction, Txid};
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use trust_issues::electrum::{MEMPOOL_POLL, mempool_timer, serve_connection};
use trust_issues::node::{History, ManualClock, Node};
use trust_issues::source::{HistoryItem, Source, SourceError};

type Script = [u8; 32];

fn script_hash(tag: u8) -> Script {
    sha256::Hash::hash(p2wpkh_like(tag).as_bytes()).to_byte_array()
}

fn wire_hash(tag: u8) -> String {
    let mut bytes = script_hash(tag);
    bytes.reverse();
    bytes.to_lower_hex_string()
}

// Put the samples first and keep the regtest miner's scripts out of the wallet.
fn tags<const N: usize>() -> [u8; N] {
    let mut tags = std::array::from_fn(|i| 7 + i as u8);
    tags.sort_unstable_by_key(|&tag| script_hash(tag));
    tags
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
    source.with(|s| {
        s.chain_pages
            .insert((script_hash(tag), None), Ok(items.to_vec()));
    });
}

fn mem_list(source: &FakeSource, tag: u8, tx: &Transaction) {
    source.with(|s| {
        let txid = tx.compute_txid();
        s.mempool.insert(txid, tx.clone());
        s.mempool_lists.insert(
            script_hash(tag),
            Ok(vec![HistoryItem {
                txid,
                confirmed: false,
                block_height: None,
                block_hash: None,
                fee: Some(999),
            }]),
        );
    });
}

fn append(blocks: &mut Vec<Block>, txs: Vec<Transaction>) {
    let prev = blocks.last().unwrap().header;
    blocks.push(mine(&prev, blocks.len() as u32, txs, 1, REGTEST_BITS));
}

async fn warm_recent_blocks(node: &Node, blocks: &[Block]) {
    for block in blocks.iter().rev().take(6) {
        node.get_block(block.block_hash()).await.unwrap();
    }
}

struct Wallet {
    node: Arc<Node>,
    clock: Arc<ManualClock>,
    sources: Vec<Arc<FakeSource>>,
}

async fn history_setup(blocks: &[Block]) -> Wallet {
    Wallet::new(blocks, &["a", "b"]).await
}

impl Wallet {
    async fn new(blocks: &[Block], names: &[&str]) -> Self {
        let sources: Vec<_> = names
            .iter()
            .map(|name| FakeSource::honest(name, blocks))
            .collect();
        let (node, clock) = started_node(&sources, blocks).await;
        warm_recent_blocks(&node, blocks).await;
        Self {
            node,
            clock,
            sources,
        }
    }

    async fn follow(&self, blocks: &[Block]) {
        let tip = blocks.last().unwrap();
        self.clock.set(u64::from(tip.header.time) + 60);
        for source in &self.sources {
            source.set_chain(blocks);
        }
        self.node.tick().await;
        assert_eq!(self.node.with_chain(|c| c.tip_hash()), tip.block_hash());
    }

    async fn refresh(&self, blocks: &[Block]) {
        self.follow(blocks).await;
        warm_recent_blocks(&self.node, blocks).await;
        self.reset_counts();
    }

    // Exclude chain maintenance and populating the verified regtest body cache.
    fn reset_counts(&self) {
        for source in &self.sources {
            source.with(|s| {
                s.calls = 0;
                s.isolated_calls = 0;
                s.raw_tx_starts = 0;
                s.raw_tx_calls = 0;
                s.raw_block_calls = 0;
                s.mempool_txids_calls = 0;
                s.list_order = Some(Vec::new());
            });
        }
    }

    async fn lookup(&self, tag: u8) -> History {
        self.node
            .scripthash_history(script_hash(tag))
            .await
            .unwrap()
    }

    async fn empty(&self, scripts: &[Script]) {
        for &sh in scripts {
            let history = self.node.scripthash_history(sh).await.unwrap();
            assert_eq!(history.history(), json!([]));
            assert_eq!(history.status(), None);
        }
    }

    fn assert_lists(&self, scripts: &[Script]) {
        for source in &self.sources {
            source.with(|s| {
                assert_eq!(s.list_order.as_deref(), Some(scripts), "{}", source.name);
                assert_eq!(s.raw_block_calls, 0);
                assert_eq!(s.isolated_calls, s.calls);
            });
        }
    }

    fn raw_reads(&self) -> usize {
        self.sources
            .iter()
            .map(|s| s.with(|st| st.raw_tx_calls))
            .sum()
    }

    fn raw_starts(&self) -> usize {
        self.sources
            .iter()
            .map(|s| s.with(|st| st.raw_tx_starts))
            .sum()
    }

    fn assert_constant(&self, sample: Script) {
        self.assert_lists(&[sample]);
        for source in &self.sources {
            source.with(|s| {
                assert_eq!(s.mempool_txids_calls, 1);
                assert_eq!(s.raw_tx_calls, 0);
                assert_eq!(s.calls, 3);
            });
        }
    }
}

fn assert_same(local: &History, fresh: &History) {
    assert_eq!(local.history(), fresh.history());
    assert_eq!(local.status(), fresh.status());
    assert_eq!(local.balance(), fresh.balance());
    assert_eq!(local.unspent(), fresh.unspent());
}

async fn quiet_blocks(count: u32, rounds: usize) {
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let scripts = sorted((0..count).map(|n| sha256::Hash::hash(&n.to_le_bytes()).to_byte_array()));
    wallet.empty(&scripts).await;
    for (i, &sample) in scripts.iter().take(rounds).enumerate() {
        extend(&mut blocks, 1, 1);
        wallet.refresh(&blocks).await;
        wallet.empty(&scripts[i..]).await;
        wallet.empty(&scripts[..i]).await;
        wallet.assert_constant(sample);
    }
}

#[tokio::test(start_paused = true)]
async fn forty_scripts_and_five_quiet_blocks_cost_a_constant_per_block() {
    for count in [39, 40, 41] {
        quiet_blocks(count, 5).await;
    }
}

#[tokio::test(start_paused = true)]
async fn one_slow_explorer_cannot_hold_the_shared_pass() {
    let [sample, a, b] = tags::<3>();
    let mut blocks = build_chain(1, 1);
    let wallet = Wallet::new(&blocks, &["slow", "a", "b"]).await;
    wallet.empty(&[sample, a, b].map(script_hash)).await;
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    tokio::time::advance(Duration::from_secs(15)).await;
    wallet.sources[0].with(|s| s.request_delay = Some(Duration::from_secs(120)));
    let start = tokio::time::Instant::now();
    // The first requester takes the full lookup. The second shares its scan.
    let (checked, local) = tokio::join!(biased; wallet.lookup(sample), wallet.lookup(a));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(checked.status(), None);
    assert_eq!(local.status(), None);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    for source in &wallet.sources[1..] {
        source.with(|s| {
            assert_eq!(
                s.list_order.as_deref(),
                Some([script_hash(sample)].as_slice())
            )
        });
    }
}

#[tokio::test(start_paused = true)]
async fn a_lookup_before_the_body_arrives_does_not_use_up_the_pass() {
    for count in [2, 40] {
        let ordered = tags::<40>();
        let sample = ordered[0];
        let a = ordered[1];
        let scripts = ordered.map(script_hash);
        let mut blocks = build_chain(1, 1);
        let wallet = history_setup(&blocks).await;
        wallet.empty(&scripts[..count]).await;
        let payment = spend(&blocks[1].txdata[0], 0, 700, a);
        append(&mut blocks, vec![payment]);
        wallet.follow(&blocks).await;
        let err = wallet
            .node
            .scripthash_history(script_hash(a))
            .await
            .unwrap_err();
        assert_eq!(err.message, "explorers are busy, try again shortly");
        warm_recent_blocks(&wallet.node, &blocks).await;
        wallet.reset_counts();
        for source in &wallet.sources {
            chain_list(source, a, &[mined(&blocks, 2, 1)]);
        }
        assert_eq!(wallet.lookup(sample).await.status(), None);
        assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 700);
        wallet.empty(&scripts[2..count]).await;
        wallet.assert_constant(script_hash(sample));
    }
}

#[tokio::test(start_paused = true)]
async fn without_subscriptions_the_asking_script_is_the_sample() {
    let scripts = tags::<3>().map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts[1..]).await;
    wallet.assert_constant(scripts[1]);
}

#[tokio::test(start_paused = true)]
async fn a_new_wallet_keeps_shallow_reorg_recovery_beside_an_older_idle_one() {
    let [older, sample, a, b] = tags::<4>().map(script_hash);
    let mut blocks = build_chain(2, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[older]).await;
    extend(&mut blocks, 7, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&[sample, a, b]).await;
    let replacement = fork(&blocks, 8, 2, 2);
    wallet.refresh(&replacement).await;
    wallet.empty(&[sample, a, b]).await;
    wallet.assert_constant(sample);
}

#[tokio::test(start_paused = true)]
async fn concurrent_readers_share_the_poll_and_expired_answers_need_new_lists() {
    let [sample, a, b, c] = tags::<4>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[sample, a, b, c].map(script_hash)).await;
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    let answers = tokio::join!(biased; wallet.lookup(sample), wallet.lookup(b), wallet.lookup(c));
    for answer in [answers.0, answers.1, answers.2] {
        assert_eq!(answer.status(), None);
    }
    wallet.empty(&[script_hash(a)]).await;
    wallet.assert_constant(script_hash(sample));
    let receipt = spend(&blocks[1].txdata[0], 0, 700, a);
    for source in &wallet.sources {
        mem_list(source, a, &receipt);
    }
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(wallet.lookup(a).await.balance()["unconfirmed"], 700);
    wallet.assert_lists(&[script_hash(sample), script_hash(a)]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_vouched_spend_of_a_newly_scanned_coin_needs_the_script_lists() {
    let [sample, quiet, a] = tags::<3>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[sample, quiet, a].map(script_hash)).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    let debit = spend(&payment, 0, 600, 2);
    append(&mut blocks, vec![payment]);
    wallet.refresh(&blocks).await;
    for source in &wallet.sources {
        mem_list(source, a, &debit);
        chain_list(source, a, &[mined(&blocks, 2, 1)]);
    }
    wallet
        .empty(&[script_hash(sample), script_hash(quiet)])
        .await;
    let history = wallet.lookup(a).await;
    assert_eq!(
        history.balance(),
        json!({"confirmed":700,"unconfirmed":-700})
    );
    assert_eq!(history.unspent(), json!([]));
    assert_eq!(
        history.mempool(),
        json!([{"tx_hash":debit.compute_txid().to_string(),"height":0,"fee":100}])
    );
    wallet.assert_lists(&[script_hash(sample), script_hash(a)]);
}

#[tokio::test(start_paused = true)]
async fn a_paying_block_changes_the_status_without_asking_and_matches_a_full_lookup() {
    let [sample, a] = tags::<2>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[script_hash(sample), script_hash(a)]).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    append(&mut blocks, vec![payment]);
    wallet.refresh(&blocks).await;
    let fresh = history_setup(&blocks).await;
    for source in wallet.sources.iter().chain(&fresh.sources) {
        chain_list(source, a, &[mined(&blocks, 2, 1)]);
    }
    wallet.empty(&[script_hash(sample)]).await;
    let local = wallet.lookup(a).await;
    assert!(local.status().is_some());
    assert_eq!(local.balance()["confirmed"], 700);
    assert_same(&local, &fresh.lookup(a).await);
    wallet.assert_constant(script_hash(sample));
}

#[tokio::test(start_paused = true)]
async fn a_same_block_spend_is_caught_in_block_order() {
    let [sample, a] = tags::<2>();
    let mut blocks = build_chain(2, 1);
    let older = spend(&blocks[1].txdata[0], 0, 900, a);
    append(&mut blocks, vec![older.clone()]);
    let wallet = history_setup(&blocks).await;
    for source in &wallet.sources {
        chain_list(source, a, &[mined(&blocks, 3, 1)]);
    }
    wallet.empty(&[script_hash(sample)]).await;
    assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 900);
    let payment = spend(&blocks[2].txdata[0], 0, 700, a);
    let child = spend(&payment, 0, 600, 2);
    let debit = spend(&older, 0, 800, 3);
    append(&mut blocks, vec![payment, child, debit]);
    wallet.refresh(&blocks).await;
    let fresh = history_setup(&blocks).await;
    for source in wallet.sources.iter().chain(&fresh.sources) {
        chain_list(
            source,
            a,
            &[
                mined(&blocks, 4, 3),
                mined(&blocks, 4, 2),
                mined(&blocks, 4, 1),
                mined(&blocks, 3, 1),
            ],
        );
    }
    wallet.empty(&[script_hash(sample)]).await;
    let local = wallet.lookup(a).await;
    assert_eq!(local.history().as_array().unwrap().len(), 4);
    assert_eq!(local.balance(), json!({"confirmed":0,"unconfirmed":0}));
    assert_eq!(local.unspent(), json!([]));
    assert_same(&local, &fresh.lookup(a).await);
    wallet.assert_constant(script_hash(sample));
}

#[tokio::test(start_paused = true)]
async fn reorgs_of_one_and_three_blocks_rescan_and_a_deeper_one_falls_back() {
    let ordered = tags::<10>();
    let a = ordered[9];
    let scripts = ordered.map(script_hash);
    for depth in [1, 3, 7] {
        let mut blocks = build_chain(2, 1);
        let wallet = history_setup(&blocks).await;
        wallet.empty(&scripts).await;
        // Fill the ring, including the common ancestor for shallow forks.
        for height in 3..=9 {
            if height == 9 {
                let lost = spend(&blocks[1].txdata[0], 0, 700, a);
                append(&mut blocks, vec![lost]);
            } else {
                extend(&mut blocks, 1, 1);
            }
            wallet.refresh(&blocks).await;
            wallet.empty(&scripts[..9]).await;
            let local = wallet.lookup(a).await;
            if height == 9 {
                assert_eq!(local.balance()["confirmed"], 700);
            }
        }
        let mut replacement = fork(&blocks, 9 - depth, depth, 2);
        let payment = spend(&replacement[1].txdata[0], 0, 600, a);
        let id = payment.compute_txid();
        append(&mut replacement, vec![payment]);
        wallet.refresh(&replacement).await;
        for source in &wallet.sources {
            chain_list(source, a, &[mined(&replacement, 10, 1)]);
        }
        if depth != 7 {
            wallet.empty(&scripts[..9]).await;
        }
        let local = wallet.lookup(a).await;
        assert_eq!(
            local.history(),
            json!([{"tx_hash":id.to_string(),"height":10}])
        );
        assert_eq!(local.balance()["confirmed"], 600);
        assert_eq!(local.unspent()[0]["height"], 10);
        if depth == 7 {
            wallet.assert_lists(&[script_hash(a)]);
        } else {
            wallet.assert_constant(scripts[0]);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_missing_block_body_never_gets_a_wrong_answer() {
    let [sample, a] = tags::<2>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[script_hash(sample), script_hash(a)]).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    append(&mut blocks, vec![payment]);
    extend(&mut blocks, 1, 1);
    wallet.follow(&blocks).await;
    wallet.node.get_block(blocks[3].block_hash()).await.unwrap();
    wallet.reset_counts();
    for source in &wallet.sources {
        chain_list(source, a, &[mined(&blocks, 2, 1)]);
    }
    let error = wallet
        .node
        .scripthash_history(script_hash(a))
        .await
        .unwrap_err();
    assert_eq!(error.message, "explorers are busy, try again shortly");
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.raw_block_calls), 0);
    }
    warm_recent_blocks(&wallet.node, &blocks).await;
    assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 700);
}

#[tokio::test(start_paused = true)]
async fn an_old_gap_only_disqualifies_scripts_that_need_the_missing_block() {
    let [sample, fresh, old] = tags::<3>().map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[old]).await;
    extend(&mut blocks, 8, 1);
    // Block 2 is outside the warmed six. The two newer marks are complete.
    wallet.refresh(&blocks).await;
    wallet.empty(&[sample, fresh]).await;
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&[fresh, sample]).await;
    wallet.assert_constant(fresh);
    wallet.empty(&[old]).await;
    wallet.assert_lists(&[fresh, old]);
}

#[tokio::test(start_paused = true)]
async fn a_locally_scanned_payment_still_obeys_the_external_parent_limit() {
    let [sample, a] = tags::<2>();
    let mut blocks = build_chain(101, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[script_hash(sample), script_hash(a)]).await;
    let mut payment = spend(&blocks[1].txdata[0], 0, 700, a);
    for b in &blocks[2..] {
        payment
            .input
            .push(spend(&b.txdata[0], 0, 700, a).input.remove(0));
    }
    append(&mut blocks, vec![payment]);
    wallet.refresh(&blocks).await;
    wallet.empty(&[script_hash(sample)]).await;
    let err = wallet
        .node
        .scripthash_history(script_hash(a))
        .await
        .unwrap_err();
    assert_eq!(err.message, "address history too long");
    wallet.assert_lists(&[script_hash(sample), script_hash(a)]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.raw_tx_calls), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_hidden_confirmed_payment_still_shows_and_the_sample_alarm_fires() {
    let ordered = tags::<3>();
    let a = ordered[2];
    let scripts = ordered.map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    append(&mut blocks, vec![payment]);
    chain_list(&wallet.sources[1], a, &[mined(&blocks, 2, 1)]);
    for (i, &sample) in scripts.iter().enumerate() {
        if i > 0 {
            extend(&mut blocks, 1, 1);
        }
        wallet.refresh(&blocks).await;
        wallet.node.scripthash_history(sample).await.unwrap();
        wallet.empty(&scripts[..2]).await;
        assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 700);
        wallet.assert_lists(&[sample]);
        assert_eq!(
            wallet.node.alarms().contains_key("history-omission:a"),
            i == 2
        );
        assert!(!wallet.node.alarms().contains_key("history-omission:b"));
        if i == 0 {
            tokio::time::advance(Duration::from_secs(600)).await;
        }
    }
}

const SUBSCRIBE: &str = "blockchain.scripthash.subscribe";

async fn line(client: &mut BufReader<DuplexStream>) -> Value {
    let mut line = String::new();
    let size = tokio::time::timeout(Duration::from_secs(65), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(size, 0);
    serde_json::from_str(&line).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_hundred_scripts_on_ten_connections_share_one_pass() {
    let ordered = tags::<100>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    // An idle gap probe sorts before every live subscription. It must not
    // take the only sample and leave every open wallet unchecked.
    wallet.empty(&[[0; 32]]).await;
    let mut clients = Vec::new();
    let mut payment = spend(&blocks[1].txdata[0], 0, 700, 2);
    payment.output.clear();
    for (i, group) in ordered.as_chunks::<10>().0.iter().enumerate() {
        let (client, server) = tokio::io::duplex(4096);
        let peer = Ipv4Addr::new(127, 0, 0, i as u8 + 1);
        tokio::spawn(serve_connection(wallet.node.clone(), peer.into(), server));
        let mut client = BufReader::new(client);
        for &tag in group {
            let request = json!({"id":1,"method":SUBSCRIBE,"params":[wire_hash(tag)]});
            client
                .get_mut()
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                line(&mut client).await,
                json!({"id":1,"result":null,"error":null})
            );
        }
        // Pay the last script in each connection's queue, so the notifications
        // also prove that all 100 refreshes have finished.
        let paid = group[9];
        payment.output.push(bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(700),
            script_pubkey: p2wpkh_like(paid),
        });
        clients.push((client, paid));
    }
    let status =
        sha256::Hash::hash(format!("{}:2:", payment.compute_txid()).as_bytes()).to_string();
    append(&mut blocks, vec![payment]);
    wallet.refresh(&blocks).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    for (mut client, tag) in clients {
        assert_eq!(
            line(&mut client).await,
            json!({"id":null,"method":SUBSCRIBE,"params":[wire_hash(tag),status]})
        );
    }
    wallet.assert_constant(script_hash(ordered[0]));
}

#[tokio::test(start_paused = true)]
async fn a_thousand_script_wallet_stays_in_budget() {
    quiet_blocks(1_000, 1).await;
}

fn fill_pool(wallet: &Wallet, count: u32) {
    for n in 1..=count {
        let tx = spend(&coinbase(n, 2), 0, 700, 3);
        let id = tx.compute_txid();
        for source in &wallet.sources {
            source.with(|s| s.mempool.insert(id, tx.clone()));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_small_wallet_does_not_pay_for_a_busy_mempool() {
    let scripts = tags::<2>().map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    fill_pool(&wallet, 30);
    for lists in [1, 0] {
        extend(&mut blocks, 1, 1);
        wallet.refresh(&blocks).await;
        wallet.empty(&scripts).await;
        wallet.assert_lists(&scripts);
        assert_eq!(wallet.raw_reads(), 2 * lists);
        for source in &wallet.sources {
            source.with(|s| {
                assert_eq!(s.mempool_txids_calls, lists);
                assert_eq!(s.raw_tx_calls, lists);
                assert_eq!(s.calls, 4 + 2 * lists);
            });
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_mempool_burst_is_worked_off_over_later_blocks() {
    let scripts = tags::<4>().map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    fill_pool(&wallet, 60);
    // Ten reads fit per block, so sixty ids take six blocks to check.
    for (round, reads) in [10, 10, 10, 10, 10, 10, 0].into_iter().enumerate() {
        extend(&mut blocks, 1, 1);
        wallet.refresh(&blocks).await;
        wallet.empty(&scripts).await;
        assert_eq!(wallet.raw_reads(), reads, "round {round}");
        if round == 6 {
            wallet.assert_constant(scripts[0]);
        } else {
            wallet.assert_lists(if round == 5 { &scripts[..1] } else { &scripts });
            for source in &wallet.sources {
                assert_eq!(
                    source.with(|s| s.mempool_txids_calls),
                    usize::from(reads > 0)
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_poll_counts_retries_and_skips_unaffordable_lists() {
    let scripts = tags::<2>().map(script_hash);
    for names in [&["a", "b", "c"][..], &["a", "b", "c", "d"]] {
        let mut blocks = build_chain(1, 1);
        let wallet = Wallet::new(&blocks, names).await;
        wallet.empty(&scripts).await;
        let missing = spend(&blocks[1].txdata[0], 0, 700, 3).compute_txid();
        for source in &wallet.sources {
            source.with(|s| s.mempool_ids = Some(Ok(vec![missing])));
        }
        extend(&mut blocks, 1, 1);
        wallet.refresh(&blocks).await;
        tokio::time::advance(Duration::from_secs(15)).await;
        wallet.empty(&scripts).await;
        for sh in scripts {
            let voters = wallet
                .sources
                .iter()
                .filter(|source| source.with(|s| s.list_order.as_ref().unwrap().contains(&sh)))
                .count();
            assert!(voters >= 2);
        }
        let affordable = usize::from(names.len() == 3);
        assert_eq!(wallet.raw_reads(), affordable);
        for source in &wallet.sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), affordable);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_poll_keeps_the_bytes_already_checked() {
    let scripts = tags::<2>().map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    fill_pool(&wallet, 2);
    for source in &wallet.sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(12)));
    }
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts).await;
    wallet.assert_lists(&scripts);
    assert_eq!(wallet.raw_reads(), 1);
    for source in &wallet.sources {
        source.with(|s| s.raw_tx_delay = None);
    }
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts).await;
    wallet.assert_lists(&scripts[..1]);
    assert_eq!(wallet.raw_reads(), 1);
}

#[tokio::test(start_paused = true)]
async fn checked_bytes_from_a_full_lookup_are_not_fetched_again() {
    let [sample, a, b] = tags::<3>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[sample, a, b].map(script_hash)).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    for source in &wallet.sources {
        mem_list(source, a, &payment);
    }
    tokio::time::advance(Duration::from_secs(60)).await;
    wallet.reset_counts();
    assert_eq!(wallet.lookup(a).await.balance()["unconfirmed"], 700);
    assert_eq!(wallet.raw_reads(), 2, "payment and parent");
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&[sample, b].map(script_hash)).await;
    wallet.assert_constant(script_hash(sample));
    assert_eq!(wallet.lookup(a).await.balance()["unconfirmed"], 700);
    wallet.assert_lists(&[sample, a].map(script_hash));
    assert_eq!(wallet.raw_reads(), 0);
}

async fn wrong_copy_needs_two_remaining_voters() {
    let [sample, quiet, a] = tags::<3>();
    let mut tried_bad_first = false;
    // The byte supplier rotates. Use a third voter so quarantining the liar
    // still leaves enough good explorers to authorize a pending payment.
    for bad in 0..3 {
        let mut blocks = build_chain(1, 1);
        let wallet = Wallet::new(&blocks, &["a", "b", "c"]).await;
        wallet.empty(&[sample, quiet, a].map(script_hash)).await;
        let payment = spend(&blocks[1].txdata[0], 0, 700, a);
        let id = payment.compute_txid();
        for source in &wallet.sources {
            mem_list(source, a, &payment);
        }
        let liar = &wallet.sources[bad];
        liar.with(|s| s.raw_tx_bytes.insert(id, serialize(&coinbase(20, 2))));
        extend(&mut blocks, 1, 1);
        wallet.refresh(&blocks).await;
        // All three must have spare tokens before the history sessions open.
        tokio::time::advance(Duration::from_secs(15)).await;
        wallet.empty(&[script_hash(sample)]).await;
        let local = wallet.lookup(a).await;
        assert_eq!(local.mempool()[0]["tx_hash"], id.to_string());
        let alarms = wallet.node.alarms();
        if alarms.contains_key(&format!("source-bad:{}", liar.name)) {
            tried_bad_first = true;
            assert_eq!(liar.with(|s| s.last_raw_tx), Some(id));
        }
        for (i, source) in wallet.sources.iter().enumerate() {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
            if i != bad {
                assert!(!alarms.contains_key(&format!("source-bad:{}", source.name)));
            }
        }
    }
    assert!(tried_bad_first);
}

#[tokio::test(start_paused = true)]
async fn mempool_ids_need_two_explorers_and_honest_bytes() {
    let ordered = tags::<5>();
    let a = ordered[4];
    let scripts = ordered.map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    mem_list(&wallet.sources[0], a, &payment);
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts).await;
    wallet.assert_constant(scripts[0]);

    mem_list(&wallet.sources[1], a, &payment);
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts[..4]).await;
    let pending = wallet.lookup(a).await;
    assert_eq!(
        pending.mempool(),
        json!([{
            "tx_hash":payment.compute_txid().to_string(),"height":0,"fee":5_000_000_000_u64 - 700
        }])
    );
    assert_eq!(pending.balance(), json!({"confirmed":0,"unconfirmed":700}));
    wallet.assert_lists(&[scripts[0], script_hash(a)]);
    assert_eq!(
        wallet.raw_reads(),
        2,
        "the vouched transaction once and its external parent once"
    );

    for source in &wallet.sources {
        source.with(|s| {
            s.mempool.clear();
            s.mempool_lists.clear();
        });
    }
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts).await;
    wallet.assert_lists(&[scripts[0], script_hash(a)]);

    let unreadable = spend(&blocks[2].txdata[0], 0, 500, a).compute_txid();
    for source in &wallet.sources {
        source.with(|s| {
            s.mempool_ids = Some(Ok(vec![unreadable]));
            s.raw_tx_bytes.insert(unreadable, vec![1, 2, 3]);
        });
    }
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&scripts).await;
    wallet.assert_lists(&scripts);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.raw_tx_calls), 1);
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
        assert!(
            !wallet
                .node
                .alarms()
                .contains_key(&format!("source-bad:{}", source.name))
        );
    }
    wrong_copy_needs_two_remaining_voters().await;
}

#[tokio::test(start_paused = true)]
async fn an_oversized_or_broken_id_list_falls_back_to_the_old_path() {
    let scripts = tags::<4>().map(script_hash);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&scripts).await;
    for (ids, reads) in [
        (Err(SourceError::Invalid("oversized list".into())), 0),
        (
            Ok((0..51).map(|n| coinbase(n, 3).compute_txid()).collect()),
            1,
        ),
    ] {
        for source in &wallet.sources {
            source.with(|s| s.mempool_ids = Some(ids.clone()));
        }
        extend(&mut blocks, 1, 1);
        wallet.refresh(&blocks).await;
        wallet.empty(&scripts).await;
        wallet.assert_lists(&scripts);
        for source in &wallet.sources {
            source.with(|s| {
                assert_eq!(s.mempool_txids_calls, 1);
                assert_eq!(s.raw_tx_calls, reads);
                assert_eq!(s.calls, 1 + reads + 2 * scripts.len());
            });
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_script_baselined_at_an_older_tip_is_rescanned_from_its_own_mark() {
    let [first, second, a, b] = tags::<4>();
    let mut blocks = build_chain(3, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[first, second, a].map(script_hash)).await;

    // A's first credit will be lost if the pass starts at B's newer mark.
    let early_a = spend(&blocks[1].txdata[0], 0, 300, a);
    let early_b = spend(&blocks[2].txdata[0], 0, 700, b);
    append(&mut blocks, vec![early_a, early_b]);
    wallet.refresh(&blocks).await;
    for source in &wallet.sources {
        chain_list(source, b, &[mined(&blocks, 4, 2)]);
    }
    assert_eq!(wallet.lookup(b).await.balance()["confirmed"], 700);

    let mut both = spend(&blocks[3].txdata[0], 0, 600, a);
    both.output.push(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(500),
        script_pubkey: p2wpkh_like(b),
    });
    append(&mut blocks, vec![both]);
    wallet.refresh(&blocks).await;
    let fresh = history_setup(&blocks).await;
    for source in wallet.sources.iter().chain(&fresh.sources) {
        chain_list(source, a, &[mined(&blocks, 5, 1), mined(&blocks, 4, 1)]);
        chain_list(source, b, &[mined(&blocks, 5, 1), mined(&blocks, 4, 2)]);
    }
    wallet.empty(&[script_hash(second)]).await;
    for (tag, expected) in [(a, 900), (b, 1200)] {
        let local = wallet.lookup(tag).await;
        assert_eq!(local.balance()["confirmed"], expected);
        assert_same(&local, &fresh.lookup(tag).await);
    }
    wallet.assert_constant(script_hash(second));
}

#[tokio::test(start_paused = true)]
async fn a_cached_mempool_id_is_rechecked_for_a_new_script_without_refetching_it() {
    let [first, second, b] = tags::<3>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let old = [first, second].map(script_hash);
    wallet.empty(&old).await;
    let parent = &blocks[1].txdata[0];
    let payment = spend(parent, 0, 700, b);
    let parent_id = parent.compute_txid();
    for source in &wallet.sources {
        mem_list(source, b, &payment);
    }
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&old).await;
    wallet.assert_lists(&[old[0]]);
    assert_eq!(
        wallet.raw_reads(),
        1,
        "classify the vouched id before B joins"
    );

    // One nomination cannot give B a pending balance, even though both
    // explorers included the id in the shared poll before B joined.
    wallet.sources[0].with(|s| s.mempool_lists.clear());
    assert_eq!(wallet.lookup(b).await.history(), json!([]));
    assert_eq!(wallet.raw_reads(), 1);
    mem_list(&wallet.sources[0], b, &payment);
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.empty(&old).await;
    let history = wallet.lookup(b).await;
    assert_eq!(
        history.mempool()[0]["tx_hash"],
        payment.compute_txid().to_string()
    );
    assert_eq!(history.balance(), json!({"confirmed":0,"unconfirmed":700}));
    wallet.assert_lists(&[old[0], script_hash(b)]);
    assert_eq!(
        wallet.raw_reads(),
        1,
        "only B's external parent needs a byte fetch"
    );
    for source in &wallet.sources {
        source.with(|s| {
            assert_eq!(s.mempool_txids_calls, 1);
            if s.raw_tx_calls > 0 {
                assert_eq!(s.last_raw_tx, Some(parent_id));
            }
        });
    }
}

async fn wallet_reply(client: &mut BufReader<DuplexStream>, method: &str, params: Value) -> Value {
    let request = json!({"id":1,"method":method,"params":params});
    client
        .get_mut()
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let reply = line(client).await;
    assert_eq!(reply["id"], 1);
    reply
}

async fn wallet_request(
    client: &mut BufReader<DuplexStream>,
    method: &str,
    params: Value,
) -> Value {
    let reply = wallet_reply(client, method, params).await;
    assert!(reply["error"].is_null());
    reply["result"].clone()
}

impl Wallet {
    fn connect(&self, tag: u8) -> BufReader<DuplexStream> {
        let (client, server) = tokio::io::duplex(4096);
        let peer = Ipv4Addr::new(127, 0, 0, tag);
        tokio::spawn(serve_connection(self.node.clone(), peer.into(), server));
        BufReader::new(client)
    }

    async fn subscribe(&self, tag: u8) -> BufReader<DuplexStream> {
        let mut client = self.connect(tag);
        let status = wallet_request(&mut client, SUBSCRIBE, json!([wire_hash(tag)])).await;
        assert!(status.is_null() || status.is_string());
        client
    }

    async fn timer_round(&self) -> Vec<Script> {
        self.clock.advance(MEMPOOL_POLL.as_secs());
        tokio::time::advance(MEMPOOL_POLL).await;
        self.node.mempool_round().await
    }
}

// As in broadcast_and_rpc.rs, the retarget at 160 needs header 144,
// below the checkpoint at 154. The slow blocks keep the target at its limit.
fn retargeting_regtest() -> bitcoin::params::Params {
    let mut p = bitcoin::params::Params::new(bitcoin::Network::Regtest);
    p.no_pow_retargeting = false;
    p.pow_target_timespan = 16 * 600;
    p
}

fn slow_chain(n: u32) -> Vec<Block> {
    let mut blocks = vec![genesis()];
    for h in 1..=n {
        let prev = blocks.last().unwrap().header;
        let mut b = mine(&prev, h, vec![], 1, REGTEST_BITS);
        b.header.time = prev.time + 800;
        b.header.nonce = 0;
        while b.header.validate_pow(b.header.target()).is_err() {
            b.header.nonce += 1;
        }
        blocks.push(b);
    }
    blocks
}

fn retarget_wallet(names: &[&str], tag: u8) -> (Wallet, Vec<Block>) {
    let mut blocks = slow_chain(160);
    let payment = spend(&blocks[155].txdata[0], 0, 700, tag);
    blocks[160] = mine(&blocks[159].header, 160, vec![payment], 1, REGTEST_BITS);
    let sources: Vec<_> = names
        .iter()
        .map(|name| FakeSource::honest(name, &blocks))
        .collect();
    let cfg = settings(Some((154, blocks[154].block_hash())));
    let clock = Arc::new(ManualClock::new(u64::from(blocks[160].header.time) + 60));
    let explorers = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
    let node =
        Arc::new(Node::new(cfg, explorers, clock.clone()).with_chain_params(retargeting_regtest()));
    (
        Wallet {
            node,
            clock,
            sources,
        },
        blocks,
    )
}

impl Wallet {
    fn assert_tip_heights(&self, tip: u32, heights: &[Option<u32>]) {
        let status = self.node.status();
        assert_eq!(status["tip"]["height"], tip);
        assert_eq!(self.sources.len(), heights.len());
        for (i, height) in heights.iter().enumerate() {
            let source = &status["sources"][i];
            assert_eq!(source.get("tip_height"), Some(&json!(height)));
            assert_eq!(source["healthy"], true);
            assert_eq!(source["cooling"], false);
        }
    }

    async fn connect_held_tip(&self, blocks: &[Block]) {
        // All explorers must trace 160 before the first one connects 159.
        for source in &self.sources {
            source.with(|s| s.header_delay = Some(Duration::from_millis(10)));
        }
        self.node.tick().await;
        for source in &self.sources {
            source.with(|s| s.header_delay = None);
        }
        self.assert_tip_heights(159, &vec![None; self.sources.len()]);
        assert!(self.node.alarms().contains_key("retarget-held"));
        assert!(self.node.with_chain(|c| c.walk_back_done()));

        // B misses only the poll that connects 160. It can still serve lists.
        let b = &self.sources[1];
        b.with(|s| s.fail_next.push_back(SourceError::NotFound));
        self.node.tick().await;
        assert!(b.with(|s| s.fail_next.is_empty()));
        assert!(!self.node.alarms().contains_key("retarget-held"));
        assert_eq!(
            self.node.with_chain(|c| c.tip_hash()),
            blocks[160].block_hash()
        );
        warm_recent_blocks(&self.node, blocks).await;
    }
}

const GET_HISTORY: &str = "blockchain.scripthash.get_history";

#[tokio::test(start_paused = true)]
async fn history_waits_for_an_explorer_that_has_not_shown_our_tip_at_its_height() {
    let [tag] = tags::<1>();
    let (wallet, blocks) = retarget_wallet(&["a", "b"], tag);
    wallet.connect_held_tip(&blocks).await;
    let payment = mined(&blocks, 160, 1);
    for source in &wallet.sources {
        chain_list(source, tag, std::slice::from_ref(&payment));
    }
    let b = &wallet.sources[1];
    let sessions = b.with(|s| s.history_isolations);
    let mut client = wallet.connect(tag);
    wallet.assert_tip_heights(160, &[Some(160), None]);
    let reply = wallet_reply(&mut client, GET_HISTORY, json!([wire_hash(tag)])).await;
    assert_eq!(reply["error"]["code"], 1);
    assert_eq!(
        reply["error"]["message"],
        "not enough explorers answered for this address yet"
    );
    assert_eq!(b.with(|s| s.history_isolations), sessions);

    wallet.node.tick().await;
    wallet.assert_tip_heights(160, &[Some(160), Some(160)]);
    assert_eq!(
        wallet_request(&mut client, GET_HISTORY, json!([wire_hash(tag)])).await,
        json!([{"tx_hash":payment.txid.to_string(),"height":160}])
    );
    assert!(b.with(|s| s.history_isolations) > sessions);
}

async fn wallet_with_heightless_b(tag: u8) -> (Wallet, Vec<Block>) {
    let (wallet, blocks) = retarget_wallet(&["a", "b", "c"], tag);
    wallet.connect_held_tip(&blocks).await;
    wallet.assert_tip_heights(160, &[Some(160), None, Some(160)]);
    // Refill all three buckets so even B can open a history session.
    tokio::time::advance(Duration::from_secs(60)).await;
    (wallet, blocks)
}

#[tokio::test(start_paused = true)]
async fn a_third_explorer_without_a_height_neither_blocks_nor_votes() {
    let [tag] = tags::<1>();
    let (wallet, blocks) = wallet_with_heightless_b(tag).await;
    let confirmed = mined(&blocks, 160, 1);
    let pending = spend(&blocks[156].txdata[0], 0, 600, tag);
    for source in [&wallet.sources[0], &wallet.sources[2]] {
        chain_list(source, tag, std::slice::from_ref(&confirmed));
    }
    // Delay A's chain page so B and C finish first. Under the old rule
    // their two lists could decide the pending payment before A replied.
    wallet.sources[0].with(|s| s.history_delay = Some((true, Duration::from_millis(100))));
    for source in &wallet.sources[1..] {
        mem_list(source, tag, &pending);
    }
    wallet.reset_counts();
    assert_eq!(
        wallet.lookup(tag).await.history(),
        json!([{"tx_hash":confirmed.txid.to_string(),"height":160}])
    );
    assert_eq!(wallet.sources[0].with(|s| s.delayed_lists), 1);
    wallet.assert_lists(&[script_hash(tag)]);
}

#[tokio::test(start_paused = true)]
async fn a_heightless_explorers_complete_list_cannot_replace_a_failed_chain_page() {
    let [tag] = tags::<1>();
    let (wallet, blocks) = wallet_with_heightless_b(tag).await;
    let sh = script_hash(tag);
    wallet.sources[0].with(|s| {
        s.chain_pages.insert((sh, None), Err(SourceError::NotFound));
    });
    for source in &wallet.sources[1..] {
        chain_list(source, tag, &[mined(&blocks, 160, 1)]);
    }
    wallet.reset_counts();
    let error = wallet.node.scripthash_history(sh).await.unwrap_err();
    assert_eq!(error.code, 1);
    assert_eq!(
        error.message,
        "not enough explorers answered for this address yet"
    );
    wallet.assert_lists(&[sh]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.calls), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_heightless_explorer_cannot_hold_up_a_confirmed_payment_proof() {
    let [tag] = tags::<1>();
    let (wallet, blocks) = wallet_with_heightless_b(tag).await;
    // The miner's credit at the checkpoint is just outside the local
    // scan of 155 through 160. Its header alone cannot prove the payment.
    let payment = mined(&blocks, 154, 0);
    let a = &wallet.sources[0];
    let b = &wallet.sources[1];
    let c = &wallet.sources[2];
    for source in [a, c] {
        chain_list(source, 1, std::slice::from_ref(&payment));
    }

    // Rotate through C so A gets the byte request and B would be first
    // for the proof. Ordinary byte reads don't seed the history cache.
    wallet.reset_counts();
    let other = blocks[160].txdata[0].compute_txid();
    for _ in 0..3 {
        wallet.node.get_raw_tx(other).await.unwrap();
        if c.with(|s| s.raw_tx_calls) != 0 {
            break;
        }
    }
    assert_eq!(c.with(|s| s.raw_tx_calls), 1);
    // Let A and C refill their spare tokens before the lists finish.
    c.with(|s| s.history_delay = Some((true, Duration::from_secs(1))));
    b.with(|s| s.request_delay = Some(Duration::from_secs(120)));
    let start = tokio::time::Instant::now();
    assert_eq!(
        wallet.lookup(1).await.history()[0],
        json!({"tx_hash":payment.txid.to_string(),"height":154})
    );
    assert!(start.elapsed() < Duration::from_secs(60));
    assert_eq!(a.with(|s| s.last_raw_tx), Some(payment.txid));
    assert_eq!(c.with(|s| s.delayed_lists), 1);
    assert_eq!(b.with(|s| s.merkle_calls), 0);
    assert_eq!(c.with(|s| s.merkle_calls), 1);
}

#[tokio::test(start_paused = true)]
async fn a_proof_waits_for_a_voters_token_before_asking_a_slow_non_voter() {
    let [tag] = tags::<1>();
    let (wallet, blocks) = wallet_with_heightless_b(tag).await;
    let payment = mined(&blocks, 154, 0);
    let a = &wallet.sources[0];
    let b = &wallet.sources[1];
    let c = &wallet.sources[2];
    for source in [a, c] {
        chain_list(source, 1, std::slice::from_ref(&payment));
    }

    // Rotate to A for the bytes. Hold C's mempool reply so its chain
    // request spends its token just as A spends its own on the bytes.
    wallet.reset_counts();
    let other = blocks[160].txdata[0].compute_txid();
    for _ in 0..3 {
        wallet.node.get_raw_tx(other).await.unwrap();
        if c.with(|s| s.raw_tx_calls) != 0 {
            break;
        }
    }
    assert_eq!(c.with(|s| s.raw_tx_calls), 1);
    c.with(|s| s.history_delay = Some((false, Duration::from_secs(2))));
    b.with(|s| s.request_delay = Some(Duration::from_secs(120)));
    let requests = || {
        wallet.node.status()["sources"][1]["requests"]["total"]
            .as_u64()
            .unwrap()
    };
    let before = requests();
    let start = tokio::time::Instant::now();
    assert_eq!(
        wallet.lookup(1).await.history()[0],
        json!({"tx_hash":payment.txid.to_string(),"height":154})
    );
    assert!(start.elapsed() < Duration::from_secs(60));
    assert_eq!(a.with(|s| s.last_raw_tx), Some(payment.txid));
    assert_eq!(requests(), before + 1, "only B's cancelled mempool read");
    assert_eq!(b.with(|s| s.merkle_calls), 0);
    assert_eq!(a.with(|s| s.merkle_calls) + c.with(|s| s.merkle_calls), 1);
}

#[tokio::test(start_paused = true)]
async fn pinned_a_heightless_explorers_not_found_still_feeds_the_negative_claim_cache() {
    let [paid, tag] = tags::<2>();
    let (wallet, blocks) = wallet_with_heightless_b(paid).await;
    // Only A lists the payment. Its byte read fails, leaving a 404
    // from B and one from C. Of those two, only C can vote at our tip.
    let payment = spend(&blocks[156].txdata[0], 0, 600, tag);
    mem_list(&wallet.sources[0], tag, &payment);
    wallet.sources[0].with(|s| s.raw_tx_fail = Some(SourceError::Transport("offline".into())));
    let sh = script_hash(tag);
    // The second count flips to 3 when fetch_raw_tx in electrum.rs
    // requires two unchanged eligible voters for a cached miss.
    for reads in [3, 0] {
        wallet.reset_counts();
        let error = wallet.node.scripthash_history(sh).await.unwrap_err();
        assert_eq!(
            error.message,
            "not enough explorers answered for this address yet"
        );
        wallet.assert_lists(&[sh]);
        assert_eq!(wallet.raw_reads(), reads);
    }
}

#[tokio::test(start_paused = true)]
async fn the_timer_polls_an_explorer_only_once_it_has_a_height_for_our_tip() {
    let [paid, quiet] = tags::<2>();
    let (wallet, _) = wallet_with_heightless_b(paid).await;
    let _client = wallet.subscribe(quiet).await;
    wallet.reset_counts();
    let calls = || {
        wallet
            .sources
            .iter()
            .map(|source| source.with(|s| s.mempool_txids_calls))
            .collect::<Vec<_>>()
    };
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(calls(), [1, 0, 1]);
    wallet.node.tick().await;
    wallet.assert_tip_heights(160, &[Some(160); 3]);
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(calls(), [1, 1, 1]);
    wallet.assert_lists(&[]);
}

#[tokio::test(start_paused = true)]
async fn a_new_block_seen_by_both_explorers_in_one_round_keeps_history_answering() {
    let [tag] = tags::<1>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, tag);
    for source in &wallet.sources {
        mem_list(source, tag, &payment);
    }
    let mut client = wallet.subscribe(tag).await;
    let pending = json!([{
        "tx_hash": payment.compute_txid().to_string(),
        "height": 0,
        "fee": 5_000_000_000_u64 - 700
    }]);
    assert_eq!(
        wallet_request(&mut client, GET_HISTORY, json!([wire_hash(tag)])).await,
        pending
    );

    extend(&mut blocks, 1, 1);
    wallet.follow(&blocks).await;
    warm_recent_blocks(&wallet.node, &blocks).await;
    wallet.assert_tip_heights(2, &[Some(2), Some(2)]);
    assert_eq!(
        wallet_request(&mut client, GET_HISTORY, json!([wire_hash(tag)])).await,
        pending
    );
}

#[tokio::test(start_paused = true)]
async fn a_tip_refresh_that_ends_busy_waits_three_rounds_before_its_retry() {
    let [tag] = tags::<1>();
    let sh = script_hash(tag);
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let mut client = wallet.subscribe(tag).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, tag);
    let id = payment.compute_txid();
    append(&mut blocks, vec![payment]);
    for source in &wallet.sources {
        chain_list(source, tag, &[mined(&blocks, 2, 1)]);
    }
    wallet.refresh(&blocks).await;
    wallet.assert_tip_heights(2, &[Some(2); 2]);

    // B still votes, but the scan times out waiting for admission
    // before it can advance the empty subscription's mark from block 1.
    let b = &wallet.sources[1];
    b.with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(75),
        });
    });
    wallet.node.tick().await;
    assert_eq!(wallet.node.status()["sources"][1]["cooling"], true);
    wallet.reset_counts();
    assert!(
        tokio::time::timeout(Duration::from_secs(62), client.fill_buf())
            .await
            .is_err()
    );
    wallet.assert_lists(&[]);
    for _ in 0..2 {
        assert!(wallet.timer_round().await.is_empty());
    }
    assert_eq!(b.with(|s| s.mempool_txids_calls), 2);
    wallet.assert_lists(&[]);
    assert_eq!(wallet.timer_round().await, [sh]);
    let sessions = b.with(|s| s.history_isolations);
    let confirmed = sha256::Hash::hash(format!("{id}:2:").as_bytes()).to_string();
    assert_eq!(
        line(&mut client).await["params"],
        json!([wire_hash(tag), confirmed])
    );
    // The old mark still needs a scan, followed by the full sample.
    assert_eq!(b.with(|s| s.history_isolations), sessions + 2);
    wallet.assert_lists(&[sh]);
}

// Pay the last script, leaving any earlier script to take the full sample.
async fn refused_tip_refresh(
    scripts: &[u8],
    pending: bool,
) -> (Wallet, BufReader<DuplexStream>, Txid) {
    refused_tip_refresh_with_backlog(scripts, pending, 0).await
}

async fn refused_tip_refresh_with_backlog(
    scripts: &[u8],
    pending: bool,
    ids: u32,
) -> (Wallet, BufReader<DuplexStream>, Txid) {
    let tag = *scripts.last().unwrap();
    let (wallet, blocks) = retarget_wallet(&["a", "b"], tag);
    let payment = &blocks[160].txdata[1];
    let id = payment.compute_txid();

    // Subscribe before the hold. Leave 159 for both explorers to connect
    // and keep the walk one header short of proving the retarget.
    for source in &wallet.sources {
        source.with(|s| {
            s.visible = 158;
            s.missing_header = Some(blocks[144].block_hash());
        });
        if pending {
            mem_list(source, tag, payment);
        }
    }
    wallet.node.tick().await;
    assert_eq!(wallet.node.with_chain(|c| c.headers_proven_from()), 145);
    warm_recent_blocks(&wallet.node, &blocks[..=158]).await;
    tokio::time::advance(trust_issues::limits::BACKOFF_START).await;
    let mut client = wallet.connect(tag);
    wallet.assert_tip_heights(158, &[Some(158), Some(158)]);
    for &script in scripts {
        let status = wallet_request(&mut client, SUBSCRIBE, json!([wire_hash(script)])).await;
        if pending && script == tag {
            assert_eq!(
                status,
                sha256::Hash::hash(format!("{id}:0:").as_bytes()).to_string()
            );
        } else {
            assert!(status.is_null());
        }
    }
    let headers = "blockchain.headers.subscribe";
    assert_eq!(
        wallet_request(&mut client, headers, json!([])).await["height"],
        158
    );

    // Build the timer backlog before there is a refused lookup to wake.
    if ids > 0 {
        fill_pool(&wallet, ids);
        wallet.reset_counts();
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(wallet.raw_reads(), 20);
        wallet.reset_counts();
    }

    for source in &wallet.sources {
        source.with(|s| {
            s.visible = 160;
            s.missing_header = None;
            s.mempool.clear();
            s.mempool_lists.clear();
        });
        chain_list(source, tag, &[mined(&blocks, 160, 1)]);
    }
    wallet.connect_held_tip(&blocks).await;
    wallet.assert_tip_heights(160, &[Some(160), None]);
    // The connection may have ticked while the retarget was held.
    let mut header = line(&mut client).await;
    if header["method"] == headers && header["params"][0]["height"] == 159 {
        header = line(&mut client).await;
    }
    assert_eq!(header["method"], headers);
    assert_eq!(header["params"][0]["height"], 160);
    // Let every queued refresh run while B still lacks a height.
    // The next reply must be the ping, with no intervening script status.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(wallet.node.mempool_round().await.is_empty());
    assert!(
        wallet_request(&mut client, "server.ping", json!([]))
            .await
            .is_null()
    );
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 0);
    }

    wallet.node.tick().await;
    wallet.assert_tip_heights(160, &[Some(160), Some(160)]);
    wallet.reset_counts();
    (wallet, client, id)
}

async fn expect_tip_payment(client: &mut BufReader<DuplexStream>, tag: u8, id: Txid) {
    let confirmed = sha256::Hash::hash(format!("{id}:160:").as_bytes()).to_string();
    assert_eq!(
        line(client).await,
        json!({"id":null,"method":SUBSCRIBE,"params":[wire_hash(tag),confirmed]})
    );
}

#[tokio::test(start_paused = true)]
async fn a_subscriber_hears_of_a_tip_payment_once_the_second_explorer_shows_the_tip() {
    let [tag] = tags::<1>();
    let (wallet, mut client, id) = refused_tip_refresh(&[tag], true).await;
    // The missing pending entry prompts a fresh lookup on the first good poll.
    assert_eq!(wallet.timer_round().await, [script_hash(tag)]);
    expect_tip_payment(&mut client, tag, id).await;
}

#[tokio::test(start_paused = true)]
async fn the_first_poll_after_quorum_returns_wakes_an_empty_subscription() {
    let [tag] = tags::<1>();
    let (wallet, mut client, id) = refused_tip_refresh(&[tag], false).await;
    assert_eq!(wallet.timer_round().await, [script_hash(tag)]);
    expect_tip_payment(&mut client, tag, id).await;
}

#[tokio::test(start_paused = true)]
async fn another_wallets_local_history_hit_notifies_a_refused_subscriber() {
    let [sample, paid] = tags::<2>();
    let (wallet, mut client, id) = refused_tip_refresh(&[sample, paid], false).await;
    let mut other = wallet.connect(sample);
    assert_eq!(
        wallet_request(&mut other, GET_HISTORY, json!([wire_hash(paid)])).await,
        json!([{"tx_hash":id.to_string(),"height":160}])
    );
    // Zero timer rounds. The connection checks revisions every second,
    // so the local hit alone must wake the subscriber on its next tick.
    tokio::time::timeout(
        Duration::from_secs(2),
        expect_tip_payment(&mut client, paid, id),
    )
    .await
    .unwrap();
    wallet.assert_lists(&[]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    // The scan advanced both marks, but the sample still needs its lists.
    assert_eq!(wallet.timer_round().await, [script_hash(sample)]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_mempool_id_poll_still_retries_a_refused_tip_refresh() {
    let [tag] = tags::<1>();
    let (wallet, mut client, id) = refused_tip_refresh(&[tag], false).await;
    wallet.sources[1].with(|s| s.mempool_ids = Some(Err(SourceError::NotFound)));
    assert_eq!(wallet.timer_round().await, [script_hash(tag)]);
    expect_tip_payment(&mut client, tag, id).await;
    for _ in 0..3 {
        assert!(wallet.timer_round().await.is_empty());
    }
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 4);
    }
    wallet.assert_lists(&[script_hash(tag)]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_address_retry_waits_three_rounds_even_when_id_polls_fail() {
    let [tag] = tags::<1>();
    // A pending entry forces the full lookup, which withdrew the scan mark
    // before it found out B had no height.
    let (wallet, mut client, id) = refused_tip_refresh(&[tag], true).await;
    let sh = script_hash(tag);
    let b = &wallet.sources[1];
    b.with(|s| {
        s.mempool_ids = Some(Err(SourceError::NotFound));
        s.mempool_lists.insert(sh, Err(SourceError::NotFound));
    });
    assert_eq!(wallet.timer_round().await, [sh]);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), client.fill_buf())
            .await
            .is_err()
    );
    wallet.assert_lists(&[sh]);
    b.with(|s| s.mempool_lists.clear());
    for _ in 0..2 {
        assert!(wallet.timer_round().await.is_empty());
    }
    assert_eq!(wallet.timer_round().await, [sh]);
    expect_tip_payment(&mut client, tag, id).await;
    wallet.assert_lists(&[sh; 2]);
}

#[tokio::test(start_paused = true)]
async fn a_retry_refused_again_before_any_request_still_waits_three_rounds() {
    use trust_issues::rpc::dispatch;

    let [tag] = tags::<1>();
    let sh = script_hash(tag);
    let (wallet, mut client, id) = refused_tip_refresh(&[tag], true).await;
    wallet.sources[1].with(|s| s.mempool_ids = Some(Err(SourceError::NotFound)));
    assert_eq!(wallet.timer_round().await, [sh]);

    // Pause before the connection sees the revision. Refusal makes
    // retry_at due again, leaving only the second-look interval.
    dispatch(&wallet.node, "pausesource", &json!(["b"]))
        .await
        .unwrap();
    assert!(wallet.node.status()["sources"][1]["paused_until"].is_number());
    assert!(
        tokio::time::timeout(Duration::from_secs(5), client.fill_buf())
            .await
            .is_err()
    );
    wallet.assert_lists(&[]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.calls), 1, "only the first ID poll");
    }
    dispatch(&wallet.node, "resumesource", &json!(["b"]))
        .await
        .unwrap();
    wallet.assert_tip_heights(160, &[Some(160); 2]);

    for round in 2..=3 {
        assert!(wallet.timer_round().await.is_empty());
        for source in &wallet.sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), round);
        }
    }
    wallet.assert_lists(&[]);
    assert_eq!(wallet.timer_round().await, [sh]);
    expect_tip_payment(&mut client, tag, id).await;
    wallet.assert_lists(&[sh]);
}

#[tokio::test(start_paused = true)]
async fn the_timer_backlog_back_off_also_pauses_refused_refresh_retries() {
    let [tag] = tags::<1>();
    let (wallet, mut client, id) = refused_tip_refresh_with_backlog(&[tag], false, 3_000).await;
    // Five halvings bring the 2,980 outstanding IDs down to 93, below 120.
    for _ in 0..5 {
        assert!(wallet.timer_round().await.is_empty());
    }
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 0);
    }
    wallet.assert_lists(&[]);
    assert_eq!(wallet.timer_round().await, [script_hash(tag)]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    expect_tip_payment(&mut client, tag, id).await;
}

#[tokio::test(start_paused = true)]
async fn an_oversized_id_list_does_not_pause_a_refused_refresh_retry() {
    let [tag] = tags::<1>();
    let (wallet, mut client, id) = refused_tip_refresh(&[tag], false).await;
    fill_pool(&wallet, 4_000);
    assert_eq!(wallet.timer_round().await, [script_hash(tag)]);
    assert_eq!(wallet.sources[0].with(|s| s.mempool_txids_calls), 1);
    assert_eq!(wallet.raw_reads(), 0);
    expect_tip_payment(&mut client, tag, id).await;
    wallet.assert_lists(&[script_hash(tag)]);
}

#[tokio::test(start_paused = true)]
async fn a_payment_listed_by_two_explorers_shows_within_one_poll() {
    let [a] = tags::<1>();
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let mut client = wallet.subscribe(a).await;
    assert_eq!(wallet.lookup(a).await.status(), None);
    wallet.reset_counts();
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    let id = payment.compute_txid();
    for source in &wallet.sources {
        mem_list(source, a, &payment);
    }

    assert_eq!(wallet.timer_round().await, [script_hash(a)]);
    assert_eq!(wallet.raw_reads(), 1);
    for source in &wallet.sources {
        source.with(|s| {
            assert_eq!(s.mempool_txids_calls, 1);
            if s.raw_tx_calls == 1 {
                assert_eq!(s.last_raw_tx, Some(id));
            }
        });
    }
    let pending = wallet.lookup(a).await;
    assert_eq!(
        pending.status(),
        Some(sha256::Hash::hash(format!("{id}:0:").as_bytes()).to_string())
    );
    assert_eq!(
        pending.mempool(),
        json!([{"tx_hash":id.to_string(),"height":0,"fee":5_000_000_000_u64 - 700}])
    );
    assert_eq!(
        line(&mut client).await["params"],
        json!([wire_hash(a), pending.status()])
    );
    assert_eq!(
        wallet_request(
            &mut client,
            "blockchain.scripthash.get_mempool",
            json!([wire_hash(a)])
        )
        .await,
        pending.mempool()
    );
    wallet.assert_lists(&[script_hash(a)]);
    assert_eq!(wallet.raw_reads(), 2, "only the parent needed another read");
    // Two id lists and one payment fetch. The proven lookup asks both
    // explorers for script pages, proof and status, then reads the parent,
    // its proof and its status from one explorer each.
    let calls: usize = wallet.sources.iter().map(|s| s.with(|st| st.calls)).sum();
    assert_eq!(calls, 2 + 1 + 2 * 4 + 3);
}

#[tokio::test(start_paused = true)]
async fn a_payment_listed_by_one_explorer_is_not_shown() {
    let [a] = tags::<1>();
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(a).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    wallet.reset_counts();
    mem_list(&wallet.sources[0], a, &payment);
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.lookup(a).await.status(), None);
    wallet.assert_lists(&[]);
    assert_eq!(wallet.raw_reads(), 0);

    mem_list(&wallet.sources[1], a, &payment);
    assert_eq!(wallet.timer_round().await, [script_hash(a)]);
    assert_eq!(
        wallet.lookup(a).await.mempool()[0]["tx_hash"],
        payment.compute_txid().to_string()
    );
    wallet.assert_lists(&[script_hash(a)]);
}

#[tokio::test(start_paused = true)]
async fn a_list_counts_for_two_intervals_and_no_longer() {
    let blocks = build_chain(2, 1);
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    let id = payment.compute_txid();
    let tick = Duration::from_millis(1);
    for (age, counts) in [
        (MEMPOOL_POLL, true),
        (2 * MEMPOOL_POLL, true),
        (2 * MEMPOOL_POLL + tick, false),
        (3 * MEMPOOL_POLL, false),
    ] {
        let wallet = history_setup(&blocks).await;
        let _client = wallet.subscribe(7).await;
        wallet.reset_counts();
        for source in &wallet.sources {
            source.with(|s| {
                s.mempool.insert(id, payment.clone());
                s.mempool_ids = Some(Ok(vec![]));
            });
        }
        wallet.sources[0].with(|s| s.mempool_ids = Some(Ok(vec![id])));
        assert!(wallet.timer_round().await.is_empty());
        wallet.sources[0].with(|s| s.mempool_ids = Some(Ok(vec![])));
        let mut remaining = age;
        while remaining >= 2 * MEMPOOL_POLL {
            assert!(wallet.timer_round().await.is_empty());
            remaining -= MEMPOOL_POLL;
        }
        assert_eq!(wallet.raw_reads(), 0);
        mem_list(&wallet.sources[1], 7, &payment);
        wallet.sources[1].with(|s| s.mempool_ids = None);
        tokio::time::advance(remaining - MEMPOOL_POLL).await;
        let changed = wallet.timer_round().await;
        assert_eq!(changed.contains(&script_hash(7)), counts, "age {age:?}");
        assert_eq!(wallet.raw_reads(), usize::from(counts));
        // The older nomination can buy a lookup. Only B currently lists
        // the payment for this script, so the wallet must still see nothing.
        assert_eq!(wallet.lookup(7).await.mempool(), json!([]));
        wallet.assert_lists(&[script_hash(7)][..usize::from(counts)]);
        mem_list(&wallet.sources[0], 7, &payment);
        wallet.sources[0].with(|s| s.mempool_ids = None);
        assert_eq!(wallet.timer_round().await, [script_hash(7)]);
        assert_eq!(wallet.lookup(7).await.balance()["unconfirmed"], 700);
    }

    for move_tip in [false, true] {
        let mut chain = blocks.clone();
        let wallet = Wallet::new(&chain, &["a", "b", "c"]).await;
        let _client = wallet.subscribe(7).await;
        wallet.sources[0].with(|s| s.mempool_ids = Some(Ok(vec![id])));
        assert!(wallet.timer_round().await.is_empty());
        wallet.sources[0].with(|s| s.mempool_ids = None);
        if move_tip {
            extend(&mut chain, 1, 1);
            wallet.follow(&chain).await;
            warm_recent_blocks(&wallet.node, &chain).await;
            wallet.empty(&[script_hash(7)]).await;
        } else {
            wallet.sources[0].set_chain(&chain[..2]);
            wallet.node.tick().await;
            assert!(wallet.timer_round().await.is_empty());
            // Regaining voter status must not resurrect the earlier list.
            wallet.sources[0].set_chain(&chain);
            wallet.node.tick().await;
        }
        wallet.reset_counts();
        mem_list(&wallet.sources[1], 7, &payment);
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(wallet.raw_reads(), 0);
        assert_eq!(wallet.sources[1].with(|s| s.mempool_txids_calls), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_third_list_can_vouch_after_two_fast_lists_disagree() {
    let blocks = build_chain(1, 1);
    let wallet = Wallet::new(&blocks, &["a", "b", "c"]).await;
    let _client = wallet.subscribe(7).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    for source in &wallet.sources {
        mem_list(source, 7, &payment);
    }
    // Any source may serve the bytes, but only A and C nominate the id.
    wallet.sources[1].with(|s| s.mempool_ids = Some(Ok(vec![])));
    wallet.sources[2].with(|s| s.request_delay = Some(Duration::from_millis(100)));
    wallet.reset_counts();
    assert_eq!(wallet.timer_round().await, [script_hash(7)]);
    assert_eq!(wallet.raw_reads(), 1);
    assert_eq!(wallet.lookup(7).await.balance()["unconfirmed"], 700);
    for _ in 0..2 {
        assert!(wallet.timer_round().await.is_empty());
    }
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn a_missing_voters_nomination_counts_only_with_two_current_lists() {
    let blocks = build_chain(1, 1);
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    for two_lists in [false, true] {
        let wallet = Wallet::new(&blocks, &["a", "b", "c"]).await;
        let _client = wallet.subscribe(7).await;
        for source in &wallet.sources {
            mem_list(source, 7, &payment);
        }
        let a = &wallet.sources[0];
        let b = &wallet.sources[1];
        let c = &wallet.sources[2];
        // C alone nominates. Make sure A and C reply first.
        a.with(|s| s.mempool_ids = Some(Ok(vec![])));
        b.with(|s| {
            s.mempool_ids = Some(Ok(vec![]));
            s.request_delay = Some(Duration::from_millis(100));
        });
        assert!(wallet.timer_round().await.is_empty());
        wallet.reset_counts();
        a.with(|s| s.mempool_ids = None);
        b.with(|s| {
            s.request_delay = None;
            if !two_lists {
                s.mempool_ids = Some(Err(SourceError::Transport("offline".into())));
            }
        });
        c.with(|s| {
            s.mempool_ids = Some(Err(SourceError::Transport("offline".into())));
            s.request_delay = two_lists.then_some(Duration::from_secs(5));
        });
        let changed = wallet.timer_round().await;
        assert_eq!(changed, &[script_hash(7)][..usize::from(two_lists)]);
        assert_eq!(wallet.raw_reads(), usize::from(two_lists));
        if two_lists {
            // C's list was dispatched and cancelled. It may still serve bytes.
            c.with(|s| {
                assert_eq!(s.mempool_txids_calls, 1);
                assert_eq!(s.calls, s.raw_tx_calls);
            });
        }
    }
}

#[tokio::test(start_paused = true)]
async fn leaving_and_regaining_the_tip_between_polls_costs_a_vote() {
    let blocks = build_chain(2, 1);
    let wallet = Wallet::new(&blocks, &["a", "b", "c"]).await;
    let _client = wallet.subscribe(7).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    let a = &wallet.sources[0];
    a.with(|s| s.mempool_ids = Some(Ok(vec![payment.compute_txid()])));
    assert!(wallet.timer_round().await.is_empty());
    a.with(|s| s.mempool_ids = None);
    a.set_chain(&blocks[..2]);
    wallet.node.tick().await;
    a.set_chain(&blocks);
    wallet.node.tick().await;
    wallet.reset_counts();
    mem_list(&wallet.sources[1], 7, &payment);
    let changed = wallet.timer_round().await;
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    assert_eq!(wallet.raw_reads(), 0);
    assert!(changed.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_vote_can_expire_while_the_other_list_is_in_flight() {
    let blocks = build_chain(1, 1);
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    for delayed in [false, true] {
        let wallet = history_setup(&blocks).await;
        let _client = wallet.subscribe(7).await;
        wallet.reset_counts();
        mem_list(&wallet.sources[0], 7, &payment);
        assert!(wallet.timer_round().await.is_empty());
        wallet.sources[0].with(|s| s.mempool_ids = Some(Ok(vec![])));
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(wallet.raw_reads(), 0);
        mem_list(&wallet.sources[1], 7, &payment);
        wallet.sources[1].with(|s| s.request_delay = delayed.then_some(Duration::from_secs(5)));
        // The poll starts at exactly two intervals in both cases.
        let changed = wallet.timer_round().await;
        assert_eq!(wallet.sources[1].with(|s| s.mempool_txids_calls), 3);
        assert_eq!(wallet.raw_reads(), usize::from(!delayed));
        assert_eq!(changed, &[script_hash(7)][..usize::from(!delayed)]);
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_that_do_not_hash_to_the_id_are_rejected_on_the_timer_path() {
    let [a] = tags::<1>();
    let blocks = build_chain(1, 1);
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    let id = payment.compute_txid();
    // Rotate the liar through the three positions. When tried first it
    // loses its vote, leaving two honest lists to authorize the retry.
    let mut retried = false;
    for bad in 0..3 {
        let wallet = Wallet::new(&blocks, &["a", "b", "c"]).await;
        let _client = wallet.subscribe(a).await;
        wallet.reset_counts();
        for source in &wallet.sources {
            mem_list(source, a, &payment);
        }
        let liar = &wallet.sources[bad];
        liar.with(|s| s.raw_tx_lie.insert(id, coinbase(20, 2)));
        assert_eq!(wallet.timer_round().await, [script_hash(a)]);
        if liar.with(|s| s.raw_tx_calls) == 1 {
            assert_eq!(wallet.raw_reads(), 2);
            assert!(
                wallet
                    .node
                    .alarms()
                    .contains_key(&format!("source-bad:{}", liar.name))
            );
            retried = true;
        }
        assert_eq!(
            wallet.lookup(a).await.mempool()[0]["tx_hash"],
            id.to_string()
        );
    }
    assert!(retried);

    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(a).await;
    wallet.reset_counts();
    for source in &wallet.sources {
        mem_list(source, a, &payment);
        source.with(|s| s.raw_tx_lie.insert(id, coinbase(20, 2)));
    }
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.raw_reads(), 1, "no retry after losing quorum");
    assert!(
        wallet
            .node
            .scripthash_history(script_hash(a))
            .await
            .is_err()
    );
    wallet.assert_lists(&[]);
}

#[tokio::test(start_paused = true)]
async fn no_polling_while_nobody_is_subscribed() {
    let wallet = history_setup(&build_chain(1, 1)).await;
    let timer = tokio::spawn(mempool_timer(wallet.node.clone()));
    tokio::task::yield_now().await;
    for _ in 0..20 {
        tokio::time::advance(MEMPOOL_POLL).await;
        tokio::task::yield_now().await;
    }
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 0);
    }
    let mut client = wallet.subscribe(7).await;
    tokio::time::advance(MEMPOOL_POLL).await;
    tokio::task::yield_now().await;
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    assert_eq!(
        wallet_request(
            &mut client,
            "blockchain.scripthash.unsubscribe",
            json!([wire_hash(7)])
        )
        .await,
        true
    );
    tokio::time::advance(MEMPOOL_POLL).await;
    tokio::task::yield_now().await;
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    timer.abort();
}

#[tokio::test(start_paused = true)]
async fn one_poll_per_interval_however_many_wallets() {
    assert_eq!(MEMPOOL_POLL, Duration::from_secs(30));
    for count in [1, 40, 100] {
        let wallet = history_setup(&build_chain(1, 1)).await;
        wallet.reset_counts();
        let mut clients = Vec::new();
        for group in tags::<100>()[..count].chunks(10) {
            let mut client = wallet.subscribe(group[0]).await;
            for &tag in &group[1..] {
                assert!(
                    wallet_request(&mut client, SUBSCRIBE, json!([wire_hash(tag)]))
                        .await
                        .is_null()
                );
            }
            clients.push(client);
        }
        for source in &wallet.sources {
            assert_eq!(source.with(|s| s.calls), 2 * count);
        }
        wallet.reset_counts();
        let timer = tokio::spawn(mempool_timer(wallet.node.clone()));
        tokio::task::yield_now().await;
        for round in 1_usize..=120 {
            wallet.clock.advance(MEMPOOL_POLL.as_secs());
            tokio::time::advance(MEMPOOL_POLL).await;
            tokio::task::yield_now().await;
            // Keep the real connections open past their 15-minute idle timeout.
            if round.is_multiple_of(20) {
                for client in &mut clients {
                    assert!(
                        wallet_request(client, "server.ping", json!([]))
                            .await
                            .is_null()
                    );
                }
            }
            for source in &wallet.sources {
                source.with(|s| {
                    assert_eq!(s.mempool_txids_calls, round);
                    assert_eq!(s.calls, round);
                });
            }
        }
        // Opening 100 scripts at two requests per second takes longer
        // than the answer TTL. Even the earliest baseline stays usable.
        for &tag in &tags::<100>()[..count] {
            assert_eq!(wallet.lookup(tag).await.status(), None);
        }
        wallet.assert_lists(&[]);
        timer.abort();
    }
}

async fn subscribe_empty(wallet: &Wallet, tags: &[u8]) -> BufReader<DuplexStream> {
    let mut client = wallet.subscribe(tags[0]).await;
    for &tag in &tags[1..] {
        assert!(
            wallet_request(&mut client, SUBSCRIBE, json!([wire_hash(tag)]))
                .await
                .is_null()
        );
    }
    client
}

#[tokio::test(start_paused = true)]
async fn a_block_gets_its_own_poll_after_discarding_a_timer_round() {
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let tags = tags::<10>();
    let _client = subscribe_empty(&wallet, &tags).await;
    fill_pool(&wallet, 1);
    for source in &wallet.sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(5)));
    }
    wallet.reset_counts();
    let mut round = std::pin::pin!(wallet.node.mempool_round());
    assert!(
        tokio::time::timeout(Duration::from_secs(2), &mut round)
            .await
            .is_err()
    );
    assert_eq!(wallet.raw_starts(), 1);
    assert_eq!(wallet.raw_reads(), 0);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
        source.with(|s| s.raw_tx_delay = None);
    }
    extend(&mut blocks, 1, 1);
    wallet.follow(&blocks).await;
    warm_recent_blocks(&wallet.node, &blocks).await;
    assert!(round.await.is_empty());
    let scripts = tags.map(script_hash);
    wallet.empty(&scripts).await;
    for source in &wallet.sources {
        source.with(|s| {
            assert_eq!(s.list_order.as_deref(), Some(&scripts[..1]));
            assert_eq!(s.mempool_txids_calls, 2);
        });
    }
}

fn rate_limit_one_byte_supplier(wallet: &Wallet) {
    // Two ids ensure the rotating supplier reaches the first explorer.
    fill_pool(wallet, 2);
    wallet.sources[0].with(|s| {
        s.raw_tx_fail = Some(SourceError::RateLimited {
            retry_after: Some(5),
        });
    });
}

#[tokio::test(start_paused = true)]
async fn a_rate_limited_byte_read_keeps_the_vote_for_the_block_pass() {
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let tags = tags::<10>();
    let _client = subscribe_empty(&wallet, &tags).await;
    rate_limit_one_byte_supplier(&wallet);
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    let scripts = tags.map(script_hash);
    wallet.empty(&scripts).await;
    wallet.assert_lists(&scripts[..1]);
    assert_eq!(wallet.sources[0].with(|s| s.raw_tx_calls), 1);
    assert_eq!(wallet.sources[1].with(|s| s.raw_tx_calls), 2);
}

#[tokio::test(start_paused = true)]
async fn a_rate_limited_byte_read_keeps_the_vote_for_the_timer() {
    let wallet = history_setup(&build_chain(1, 1)).await;
    let tags = tags::<10>();
    let _client = subscribe_empty(&wallet, &tags).await;
    rate_limit_one_byte_supplier(&wallet);
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    // Past the original answers' TTL, only a published round keeps them fresh.
    tokio::time::advance(MEMPOOL_POLL + Duration::from_secs(1)).await;
    wallet.empty(&tags.map(script_hash)).await;
    wallet.assert_lists(&[]);
    assert_eq!(wallet.sources[0].with(|s| s.raw_tx_calls), 1);
    assert_eq!(wallet.sources[1].with(|s| s.raw_tx_calls), 2);
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_payment_does_not_leave_a_reused_pool_twice() {
    let [sample, quiet, a] = tags::<3>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _client = subscribe_empty(&wallet, &[sample, quiet, a]).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    for source in &wallet.sources {
        mem_list(source, a, &payment);
    }
    assert_eq!(wallet.timer_round().await, [script_hash(a)]);
    assert_eq!(wallet.lookup(a).await.balance()["unconfirmed"], 700);
    append(&mut blocks, vec![payment]);
    for source in &wallet.sources {
        chain_list(source, a, &[mined(&blocks, 2, 1)]);
    }
    wallet.refresh(&blocks).await;
    wallet.empty(&[sample, quiet].map(script_hash)).await;
    assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 700);
    for source in &wallet.sources {
        source.with(|s| {
            assert_eq!(s.mempool_txids_calls, 0);
            s.mempool.clear();
            s.mempool_lists.clear();
        });
    }
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 700);
    wallet.assert_lists(&[]);
}

#[tokio::test(start_paused = true)]
async fn a_block_scan_can_confirm_a_match_before_the_script_lists_agree() {
    let [sample, paid] = tags::<2>();
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _client = subscribe_empty(&wallet, &[sample, paid]).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, paid);
    for source in &wallet.sources {
        mem_list(source, paid, &payment);
    }
    wallet.sources[0].with(|s| s.mempool_lists.clear());
    assert_eq!(wallet.timer_round().await, [script_hash(paid)]);
    assert_eq!(wallet.lookup(paid).await.status(), None);
    append(&mut blocks, vec![payment]);
    for source in &wallet.sources {
        chain_list(source, paid, &[mined(&blocks, 2, 1)]);
        source.with(|s| {
            s.mempool.clear();
            s.mempool_lists.clear();
        });
    }
    wallet.refresh(&blocks).await;
    wallet.empty(&[script_hash(sample)]).await;
    assert_eq!(wallet.lookup(paid).await.balance()["confirmed"], 700);
    wallet.assert_lists(&[script_hash(sample)]);
}

#[tokio::test(start_paused = true)]
async fn a_pass_at_the_same_tip_keeps_the_timers_nominations() {
    let mut blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    wallet.empty(&[script_hash(8)]).await;
    // Keep the subscription pinned without letting a connection tick race the pass.
    let (client, server) = tokio::io::duplex(4096);
    let mut client = BufReader::new(client);
    let mut connection = std::pin::pin!(serve_connection(
        wallet.node.clone(),
        Ipv4Addr::LOCALHOST.into(),
        server
    ));
    tokio::select! {
        result = &mut connection => panic!("connection ended: {result:?}"),
        status = wallet_request(&mut client, SUBSCRIBE, json!([wire_hash(7)])) => {
            assert!(status.is_null());
        }
    }
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    let id = payment.compute_txid();
    extend(&mut blocks, 1, 1);
    wallet.refresh(&blocks).await;
    wallet.sources[0].with(|s| s.mempool.insert(id, payment.clone()));
    assert!(wallet.node.mempool_round().await.is_empty());
    tokio::time::advance(Duration::from_secs(5)).await;
    wallet.empty(&[script_hash(7), script_hash(8)]).await;
    wallet.assert_constant(script_hash(7));
    wallet.sources[0].with(|s| s.mempool_ids = Some(Ok(vec![])));
    wallet.sources[1].with(|s| s.mempool.insert(id, payment));
    tokio::time::advance(MEMPOOL_POLL - Duration::from_secs(5)).await;
    assert_eq!(wallet.node.mempool_round().await, [script_hash(7)]);
    assert_eq!(wallet.raw_reads(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_new_block_and_the_timer_share_one_poll() {
    for timer_first in [true, false] {
        let mut blocks = build_chain(1, 1);
        let wallet = history_setup(&blocks).await;
        let _client = wallet.subscribe(7).await;
        wallet.empty(&[script_hash(8)]).await;
        wallet.reset_counts();
        let five = Duration::from_secs(5);
        if timer_first {
            assert!(wallet.timer_round().await.is_empty());
            tokio::time::advance(five).await;
        }
        extend(&mut blocks, 1, 1);
        wallet.follow(&blocks).await;
        warm_recent_blocks(&wallet.node, &blocks).await;
        wallet.empty(&[script_hash(7), script_hash(8)]).await;
        if !timer_first {
            tokio::time::advance(five).await;
            assert!(wallet.node.mempool_round().await.is_empty());
        }
        for source in &wallet.sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
            // Sharing a recent poll must not put the second script back
            // on the full path. The one subscribed script is the sample.
            source.with(|s| assert_eq!(s.list_order.as_deref(), Some([script_hash(7)].as_slice())));
        }
        tokio::time::advance(MEMPOOL_POLL - five).await;
        assert!(wallet.node.mempool_round().await.is_empty());
        for source in &wallet.sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 2);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_spend_of_a_known_coin_shows_unconfirmed() {
    let [a] = tags::<1>();
    let mut blocks = build_chain(1, 1);
    let credit = spend(&blocks[1].txdata[0], 0, 700, a);
    let debit = spend(&credit, 0, 600, 2);
    append(&mut blocks, vec![credit]);
    let wallet = history_setup(&blocks).await;
    for source in &wallet.sources {
        chain_list(source, a, &[mined(&blocks, 2, 1)]);
    }
    let _client = wallet.subscribe(a).await;
    assert_eq!(wallet.lookup(a).await.balance()["confirmed"], 700);
    wallet.reset_counts();
    for source in &wallet.sources {
        mem_list(source, a, &debit);
    }
    assert_eq!(wallet.timer_round().await, [script_hash(a)]);
    let history = wallet.lookup(a).await;
    assert_eq!(
        history.mempool(),
        json!([{"tx_hash":debit.compute_txid().to_string(),"height":0,"fee":100}])
    );
    assert_eq!(
        history.balance(),
        json!({"confirmed":700,"unconfirmed":-700})
    );
    assert_eq!(history.unspent(), json!([]));
    wallet.assert_lists(&[script_hash(a)]);
}

#[tokio::test(start_paused = true)]
async fn a_transaction_irrelevant_to_every_script_is_fetched_once() {
    let [a, b] = tags::<2>();
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _first = wallet.subscribe(a).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, b);
    let id = payment.compute_txid();
    for source in &wallet.sources {
        source.with(|s| s.mempool.insert(id, payment.clone()));
    }
    wallet.reset_counts();
    for _ in 0..10 {
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(wallet.raw_reads(), 1);
    }
    wallet.assert_lists(&[]);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 10);
    }

    // B's baseline omits the transaction. Even with no change to the
    // global id lists the next pass must match its cached bytes to B.
    let _second = wallet.subscribe(b).await;
    assert_eq!(wallet.lookup(b).await.status(), None);
    for source in &wallet.sources {
        mem_list(source, b, &payment);
    }
    assert_eq!(wallet.timer_round().await, [script_hash(b)]);
    assert_eq!(wallet.raw_reads(), 1);
    assert_eq!(
        wallet.lookup(b).await.mempool()[0]["tx_hash"],
        id.to_string()
    );
    assert_eq!(wallet.raw_reads(), 2, "only the external parent is new");
    wallet.assert_lists(&[script_hash(b); 2]);
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_ids_cannot_buy_more_than_the_fetch_cap() {
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let client = wallet.subscribe(7).await;
    fill_pool(&wallet, 3_000);
    wallet.sources[0].with(|s| s.raw_tx_fail = Some(SourceError::Transport("offline".into())));
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.raw_reads(), 20);
    assert!(
        wallet.sources[0].with(|s| s.raw_tx_calls) > 0,
        "retries counted"
    );
    // Even after four halvings the backlog exceeds six rounds of work.
    for _ in 0..5 {
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(wallet.raw_reads(), 20);
    }
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
    wallet.assert_lists(&[]);

    drop(client);
    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(8).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, 8);
    for source in &wallet.sources {
        mem_list(source, 8, &payment);
    }
    fill_pool(&wallet, 4_000);
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.lookup(8).await.status(), None);
    let id = payment.compute_txid();
    for invalid in [
        Ok(vec![id, id]),
        Err(SourceError::Invalid("bad list".into())),
    ] {
        wallet.sources[0].with(|s| s.mempool_ids = Some(invalid));
        wallet.sources[1].with(|s| s.mempool_ids = Some(Ok(vec![id])));
        assert!(wallet.timer_round().await.is_empty());
    }
    assert_eq!(wallet.raw_reads(), 0);
    wallet.assert_lists(&[]);

    // Even if nobody can serve the first id, remember the size of the
    // backlog instead of trying the same two sources every interval.
    let unknown: Vec<_> = (0..3_000).map(|n| coinbase(n, 3).compute_txid()).collect();
    for source in &wallet.sources {
        source.with(|s| s.mempool_ids = Some(Ok(unknown.clone())));
    }
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.raw_reads(), 2);
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.raw_reads(), 2);
    for source in &wallet.sources {
        assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn one_flapping_list_cannot_buy_a_look_every_other_round() {
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(7).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    let id = payment.compute_txid();
    mem_list(&wallet.sources[1], 7, &payment);
    wallet.sources[0].with(|s| s.mempool.insert(id, payment));
    wallet.reset_counts();
    let mut looks = 0;
    for round in 0_usize..10 {
        // The first explorer never lists the payment by address.
        let ids = if round.is_multiple_of(2) {
            vec![id]
        } else {
            vec![]
        };
        wallet.sources[0].with(|s| s.mempool_ids = Some(Ok(ids)));
        let changed = wallet.timer_round().await;
        if round == 0 || !changed.is_empty() {
            assert_eq!(changed, [script_hash(7)]);
            assert_eq!(wallet.lookup(7).await.status(), None);
            looks += 1;
        }
    }
    // One first look, then at most one more every three intervals.
    assert!(looks <= 1 + 10 / 3);
    wallet.assert_lists(&vec![script_hash(7); looks]);
}

#[tokio::test(start_paused = true)]
async fn an_unresolved_match_shares_the_departure_limit_without_renewing_an_empty_answer() {
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(7).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    // The departure spends the second look. The return is a new touch,
    // but one address index still omits the payment.
    for listed in [true, false, true] {
        for source in &wallet.sources {
            if listed {
                mem_list(source, 7, &payment);
            } else {
                source.with(|s| {
                    s.mempool.clear();
                    s.mempool_lists.clear();
                });
            }
        }
        wallet.sources[0].with(|s| s.mempool_lists.clear());
        assert_eq!(wallet.timer_round().await, [script_hash(7)]);
        assert_eq!(wallet.lookup(7).await.status(), None);
    }
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    wallet.assert_lists(&[]);
    // The timer must leave the original expiry in place. A wallet asking
    // after it can now see both script listings without waiting for a poll.
    mem_list(&wallet.sources[0], 7, &payment);
    tokio::time::advance(MEMPOOL_POLL + Duration::from_secs(1)).await;
    assert_eq!(wallet.lookup(7).await.balance()["unconfirmed"], 700);
    wallet.assert_lists(&[script_hash(7)]);
}

#[tokio::test(start_paused = true)]
async fn a_vouched_entry_that_disappears_gets_a_second_look() {
    let [a] = tags::<1>();
    let blocks = build_chain(1, 1);
    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(a).await;
    let payment = spend(&blocks[1].txdata[0], 0, 700, a);
    // Disappearances on rounds 2 and 6 get a second look. Round 4 is
    // too soon and round 5 restores the same visible payment. A persistent
    // disappearance on round 8 gets its turn exactly three rounds after 6.
    for (listed, changed, visible) in [
        (true, true, true),
        (false, true, false),
        (true, true, true),
        (false, false, true),
        (true, false, true),
        (false, true, false),
        (true, true, true),
        (false, false, true),
        (false, true, false),
    ] {
        wallet.reset_counts();
        for source in &wallet.sources {
            if listed {
                mem_list(source, a, &payment);
            } else {
                source.with(|s| {
                    s.mempool.clear();
                    s.mempool_lists.clear();
                });
            }
        }
        let scripts = wallet.timer_round().await;
        let expected = [script_hash(a)];
        let expected = &expected[..usize::from(changed)];
        assert_eq!(scripts, expected);
        let history = wallet.lookup(a).await;
        assert_eq!(history.status().is_some(), visible);
        assert_eq!(
            history.mempool().as_array().unwrap().len(),
            usize::from(visible)
        );
        wallet.assert_lists(expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_round_that_fails_shows_nothing_and_breaks_nothing() {
    let blocks = build_chain(1, 1);
    let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
    for fault in [
        Some(SourceError::Transport("offline".into())),
        Some(SourceError::RateLimited {
            retry_after: Some(60),
        }),
        None,
    ] {
        let wallet = history_setup(&blocks).await;
        let _client = wallet.subscribe(7).await;
        wallet.reset_counts();
        for source in &wallet.sources {
            mem_list(source, 7, &payment);
        }
        let limited = matches!(fault, Some(SourceError::RateLimited { .. }));
        let slow = fault.is_none();
        let source = &wallet.sources[0];
        source.with(|s| {
            s.mempool_ids = fault.map(Err);
            s.request_delay = slow.then_some(Duration::from_secs(120));
        });
        let start = tokio::time::Instant::now();
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(
            start.elapsed(),
            MEMPOOL_POLL + Duration::from_secs(if slow { 20 } else { 0 })
        );
        assert_eq!(wallet.lookup(7).await.status(), None);
        assert_eq!(wallet.raw_reads(), 0);
        wallet.assert_lists(&[]);
        source.with(|s| {
            s.mempool_ids = None;
            s.request_delay = None;
        });
        if limited {
            assert!(wallet.timer_round().await.is_empty());
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
        }
        assert_eq!(wallet.timer_round().await, [script_hash(7)]);
        assert_eq!(source.with(|s| s.mempool_txids_calls), 2);
        assert_eq!(wallet.lookup(7).await.balance()["unconfirmed"], 700);
    }

    // A slow second read must not make us re-download the first one.
    let wallet = history_setup(&blocks).await;
    let _client = wallet.subscribe(7).await;
    fill_pool(&wallet, 2);
    for source in &wallet.sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(12)));
    }
    wallet.reset_counts();
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.raw_starts(), 2);
    assert_eq!(wallet.raw_reads(), 1);
    for source in &wallet.sources {
        source.with(|s| s.raw_tx_delay = None);
    }
    assert!(wallet.timer_round().await.is_empty());
    assert_eq!(wallet.raw_starts(), 3);
    assert_eq!(wallet.raw_reads(), 2);
    wallet.assert_lists(&[]);
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_script_costs_nothing_between_blocks() {
    let wallet = history_setup(&build_chain(1, 1)).await;
    let mut client = wallet.subscribe(7).await;
    wallet.reset_counts();
    for round in 1..=10 {
        fill_pool(&wallet, round * 5);
        assert!(wallet.timer_round().await.is_empty());
        assert_eq!(
            wallet_request(
                &mut client,
                "blockchain.scripthash.get_history",
                json!([wire_hash(7)])
            )
            .await,
            json!([])
        );
    }
    tokio::time::advance(MEMPOOL_POLL / 2).await;
    assert_eq!(wallet.lookup(7).await.history(), json!([]));
    assert_eq!(wallet.raw_reads(), 50);
    wallet.assert_lists(&[]);
    for source in &wallet.sources {
        source.with(|s| {
            assert_eq!(s.mempool_txids_calls, 10);
            assert_eq!(s.calls, 10 + s.raw_tx_calls);
        });
    }
}
