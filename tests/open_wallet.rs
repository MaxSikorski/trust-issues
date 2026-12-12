#![cfg(feature = "server")]

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{Block, Transaction};
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use trust_issues::electrum::serve_connection;
use trust_issues::node::{History, ManualClock, Node};
use trust_issues::source::{HistoryItem, SourceError};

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
