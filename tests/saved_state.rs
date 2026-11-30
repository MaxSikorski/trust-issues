//! Saved state: a restarted node picks up its proven chain and its pending
//! broadcasts, and never half-trusts a file that doesn't check out.

mod common;

use std::sync::Arc;

use bitcoin::Block;
use common::*;
use trust_issues::node::{ManualClock, Node};
use trust_issues::source::Source;
use trust_issues::state;

/// Regtest with retargeting every 16 blocks, so the node walks back below
/// its checkpoint (copied from chain_rules.rs).
fn retargeting_regtest() -> bitcoin::params::Params {
    let mut p = bitcoin::params::Params::new(bitcoin::Network::Regtest);
    p.no_pow_retargeting = false;
    p.pow_target_timespan = 16 * 600;
    p
}

/// A regtest chain of `n` blocks 800 s apart (the bits never change).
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

/// A fake explorer showing `blocks`, serving every header by hash.
fn source(name: &str, blocks: &[Block]) -> Arc<FakeSource> {
    let s = FakeSource::honest(name, blocks);
    s.with(|st| {
        st.extra_headers = blocks.iter().map(|b| (b.block_hash(), b.header)).collect();
    });
    s
}

/// A node over these fakes with this checkpoint, not started.
fn node_over(
    sources: &[Arc<FakeSource>],
    blocks: &[Block],
    checkpoint: u32,
) -> (Arc<Node>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks.last().unwrap().header.time) + 60,
    ));
    let dyns: Vec<Arc<dyn Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
    let node = Arc::new(
        Node::new(
            settings(Some((checkpoint, blocks[checkpoint as usize].block_hash()))),
            dyns,
            clock.clone(),
        )
        .with_chain_params(retargeting_regtest()),
    );
    (node, clock)
}

fn header_calls(sources: &[&Arc<FakeSource>]) -> usize {
    sources.iter().map(|s| s.with(|st| st.header_calls)).sum()
}

/// A node at checkpoint 20 that followed the chain to 30 and walked back.
async fn ran_once(blocks: &[Block], a: &Arc<FakeSource>, b: &Arc<FakeSource>) -> Vec<u8> {
    let (node, _) = node_over(&[a.clone(), b.clone()], blocks, 20);
    node.start().await.expect("start");
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 30);
    node.save_state().expect("ready, so there's state")
}

#[tokio::test]
async fn a_restarted_node_resumes_from_its_saved_state() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let walked = {
        let (n, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
        n.load_state(&saved).expect("loads");
        let before = header_calls(&[&a, &b]);
        n.start().await.expect("start");
        // No checkpoint fetch, no headers: it's all in the saved state.
        assert_eq!(
            header_calls(&[&a, &b]),
            before,
            "no headers fetched to start"
        );
        assert_eq!(
            n.with_chain(|c| c.tip_height()),
            30,
            "resumed at the saved tip"
        );
        assert!(!n.alarms().contains_key("saved-state-discarded"));
        n.with_chain(|c| c.walked_len())
    };
    let (fresh, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    fresh.start().await.expect("start");
    fresh.tick().await;
    assert!(walked > 0, "something was walked");
    assert_eq!(
        walked,
        fresh.with_chain(|c| c.walked_len()),
        "the walk is kept"
    );
}

#[tokio::test]
async fn a_pending_broadcast_survives_a_restart() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let (node, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    node.tick().await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&tx)).await.unwrap();
    let saved = node.save_state().unwrap();

    // A third explorer that never saw it: the restarted node follows up there.
    let c = source("c", &blocks);
    let (again, clock) = node_over(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    again.load_state(&saved).expect("loads");
    again.start().await.expect("start");
    assert_eq!(again.our_mempool(), vec![(txid, tx_hex(&tx).len() / 2)]);
    clock.advance(trust_issues::node::BROADCAST_FIRST_CHECK_SECS);
    again.recheck_broadcasts().await;
    assert_eq!(c.with(|s| s.received.len()), 1, "re-sent after the restart");
}

#[tokio::test]
async fn a_tampered_saved_chain_is_discarded_and_the_node_starts_fresh() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    // Change one header's time, with a valid checksum: the checks on load
    // (its hash no longer links to the next header) must catch it.
    let mut s = state::decode(&saved).expect("decodes");
    s.best[3].time += 1;
    let tampered = state::encode(&s);
    let (n, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    n.load_state(&tampered).expect("decodes; checked at start");
    n.start().await.expect("starts fresh");
    assert!(
        n.alarms().contains_key("saved-state-discarded"),
        "{:?}",
        n.alarms()
    );
    n.tick().await;
    assert_eq!(
        n.with_chain(|c| c.tip_height()),
        30,
        "and follows the chain anyway"
    );
}

#[tokio::test]
async fn a_corrupted_or_cut_off_file_is_refused() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let mut flipped = saved.clone();
    flipped[40] ^= 1;
    let cut = &saved[..saved.len() - 10];
    for bad in [&flipped[..], cut, b"not a state file"] {
        let (n, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
        assert!(n.load_state(bad).is_err());
        assert!(n.alarms().contains_key("saved-state-discarded"));
        n.start().await.expect("starts fresh");
        assert_eq!(n.with_chain(|c| c.base_height()), 20);
    }
}

#[tokio::test]
async fn saved_state_for_another_checkpoint_or_network_is_ignored() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    // Pinned at 22 now: the state saved from checkpoint 20 isn't used.
    let (n, _) = node_over(&[a.clone(), b.clone()], &blocks, 22);
    n.load_state(&saved).expect("decodes");
    n.start().await.expect("starts fresh");
    assert_eq!(n.with_chain(|c| c.base_height()), 22);
    assert!(n.alarms().contains_key("saved-state-discarded"));
    // Saved on another network: refused outright.
    let mut s = state::decode(&saved).unwrap();
    s.network = bitcoin::Network::Signet;
    let (m, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    assert!(m.load_state(&state::encode(&s)).is_err());
}
