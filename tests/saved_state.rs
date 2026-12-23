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
async fn a_resumed_node_is_synced_after_its_first_tick() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let (node, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    node.load_state(&saved).unwrap();

    let before = header_calls(&[&a, &b]);
    node.tick().await;
    assert!(node.is_synced(), "both explorers have the saved tip");
    assert_eq!(header_calls(&[&a, &b]), before, "resumed the proven chain");
}

#[tokio::test]
async fn a_fresh_node_follows_the_tip_on_its_first_tick() {
    let blocks = slow_chain(30);
    let (node, _) = node_over(&[source("a", &blocks), source("b", &blocks)], &blocks, 20);

    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), blocks[30].block_hash());
    assert!(node.is_synced());
}

#[tokio::test(start_paused = true)]
async fn a_stalled_genesis_lookup_is_retried_on_the_next_tick() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let c = source("c", &blocks);
    c.with(|s| {
        s.hash_at_delay = Some(std::time::Duration::from_secs(90));
        s.hash_at_error = Some((0, trust_issues::source::SourceError::NotFound));
        s.hash_at_heights = Some(Vec::new());
    });
    let (node, _) = node_over(&[a, b, c.clone()], &blocks, 20);
    node.load_state(&saved).unwrap();

    node.tick().await;
    assert!(
        node.is_synced(),
        "both healthy explorers confirmed the saved tip"
    );
    c.with(|s| {
        assert_eq!(s.hash_at_heights.as_deref(), Some([0].as_slice()));
        s.hash_at_delay = None;
        s.hash_at_error = None;
    });
    node.tick().await;
    c.with(|s| assert_eq!(s.hash_at_heights.as_deref(), Some([0, 0].as_slice())));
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
async fn a_restart_keeps_headers_proven_below_the_new_floor() {
    let blocks = build_chain(20, 1);
    let sources = [source("a", &blocks), source("b", &blocks)];
    let node = |floor| {
        let mut cfg = settings(Some((20, blocks[20].block_hash())));
        cfg.electrum_headers_from = floor;
        Node::new(
            cfg,
            vec![sources[0].clone(), sources[1].clone()],
            Arc::new(ManualClock::new(blocks[20].header.time.into())),
        )
    };
    let original = node(Some(3));
    original.tick().await;
    let saved = original.save_state().unwrap();
    let decoded = state::decode(&saved).unwrap();
    assert_eq!(decoded.walked.len(), 17);
    for floor in [Some(12), None] {
        let restored = node(floor);
        let before = header_calls(&[&sources[0], &sources[1]]);
        restored.load_state(&saved).unwrap();
        restored.tick().await;
        assert_eq!(header_calls(&[&sources[0], &sources[1]]), before);
        assert_eq!(restored.status()["headers_proven_from"], 3);
        assert_eq!(
            restored.status()["headers_wanted_from"],
            serde_json::json!(floor.map(|_| 3))
        );
        assert_eq!(
            state::decode(&restored.save_state().unwrap())
                .unwrap()
                .walked,
            decoded.walked
        );
    }
    let restored = node(Some(0));
    restored.load_state(&saved).unwrap();
    restored.start().await.unwrap();
    assert_eq!(restored.status()["headers_proven_from"], 3);
    let before = header_calls(&[&sources[0], &sources[1]]);
    restored.tick().await;
    assert_eq!(restored.status()["headers_proven_from"], 0);
    assert_eq!(header_calls(&[&sources[0], &sources[1]]) - before, 2);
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
    c.with(|s| s.unknown_status_404 = true);
    let (again, clock) = node_over(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    again.load_state(&saved).expect("loads");
    again.start().await.expect("start");
    assert_eq!(again.our_mempool(), vec![(txid, tx_hex(&tx).len() / 2)]);
    clock.advance(trust_issues::node::BROADCAST_FIRST_CHECK_SECS);
    again.recheck_broadcasts().await;
    assert_eq!(c.with(|s| s.received.len()), 1, "re-sent after the restart");
}

#[tokio::test]
async fn a_version_one_file_resumes_its_pending_send() {
    use bitcoin::consensus::Encodable;
    use bitcoin::hashes::{Hash, sha256d};
    use trust_issues::node::BROADCAST_FIRST_CHECK_SECS;

    let blocks = slow_chain(3);
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = tx.compute_txid();
    let when = u64::from(blocks[3].header.time) + 60;
    // Write the original layout independently of the current encoder.
    let mut bytes = b"TISTATE1".to_vec();
    bytes.extend(bitcoin::Network::Regtest.magic().to_bytes());
    0u32.consensus_encode(&mut bytes).unwrap();
    blocks[0].header.consensus_encode(&mut bytes).unwrap();
    bytes.extend([0, 0, 1]); // no walked or best headers, one pending send
    txid.consensus_encode(&mut bytes).unwrap();
    bitcoin::consensus::serialize(&tx)
        .consensus_encode(&mut bytes)
        .unwrap();
    when.consensus_encode(&mut bytes).unwrap();
    when.consensus_encode(&mut bytes).unwrap();
    0u32.consensus_encode(&mut bytes).unwrap();
    let sum = sha256d::Hash::hash(&bytes);
    bytes.extend(&sum.as_byte_array()[..4]);

    let a = source("a", &blocks);
    a.with(|s| s.unknown_status_404 = true);
    let (node, clock) = node_over(std::slice::from_ref(&a), &blocks, 0);
    node.load_state(&bytes).unwrap();
    node.start().await.unwrap();
    assert_eq!(node.save_state().unwrap(), bytes);
    assert_eq!(node.our_mempool(), [(txid, tx_hex(&tx).len() / 2)]);
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(a.with(|s| s.received.clone()), [tx_hex(&tx)]);
    let saved = node.save_state().unwrap();
    assert_eq!(&saved[..8], b"TISTATE1");
    assert_eq!(state::decode(&saved).unwrap().pending[0].checks, 1);
}

#[tokio::test]
async fn a_saved_watch_returns_as_pending_and_is_proven_again() {
    let mut blocks = slow_chain(30);
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    blocks.push(mine(
        &blocks[30].header,
        31,
        vec![tx.clone()],
        1,
        REGTEST_BITS,
    ));
    let a = source("a", &blocks);
    let (node, clock) = node_over(std::slice::from_ref(&a), &blocks, 20);
    node.start().await.unwrap();
    node.tick().await;
    let txid = node.broadcast(&tx_hex(&tx)).await.unwrap();
    clock.advance(60);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());
    let saved = node.save_state().unwrap();
    assert_eq!(&saved[..8], b"TISTATE1");
    let mut state = state::decode(&saved).unwrap();
    assert_eq!(state.pending[0].raw, bitcoin::consensus::serialize(&tx));
    // A txid does not commit to the witness. A checksummed file with the
    // same txid must never supply the bytes we report as confirmed.
    let mut edited = tx.clone();
    edited.input[0].witness.push([42]);
    state.pending[0].raw = bitcoin::consensus::serialize(&edited);
    let (again, clock) = node_over(std::slice::from_ref(&a), &blocks, 20);
    again.load_state(&state::encode(&state)).unwrap();
    again.start().await.unwrap();
    assert_eq!(
        again.status()["pending_broadcasts"],
        serde_json::json!([txid.to_string()])
    );
    clock.advance(60);
    let calls = a.with(|s| s.status_calls);
    again.recheck_broadcasts().await;
    assert!(a.with(|s| s.status_calls) > calls);
    assert!(again.our_mempool().is_empty());
    assert_eq!(
        again.get_tx(txid).await.unwrap(),
        (tx.clone(), Some((blocks[31].block_hash(), 31)))
    );
    assert_eq!(a.with(|s| s.received.clone()), [tx_hex(&tx)]);
}

#[tokio::test]
async fn restoring_a_queue_staggers_the_first_checks() {
    let blocks = slow_chain(3);
    let a = source("a", &blocks);
    let make = || node_over(std::slice::from_ref(&a), &blocks, 0);
    let (node, _) = make();
    node.start().await.unwrap();
    for i in 0..40 {
        node.broadcast(&tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, i)))
            .await
            .unwrap();
    }
    let (again, clock) = make();
    clock.advance(3600);
    again.load_state(&node.save_state().unwrap()).unwrap();
    again.start().await.unwrap();
    again.recheck_broadcasts().await;
    let first = a.with(|s| s.status_calls);
    assert!(
        (1..40).contains(&first),
        "expected a partial first scan, got {first}"
    );
    clock.advance(15);
    again.recheck_broadcasts().await;
    assert!((first + 1..40).contains(&a.with(|s| s.status_calls)));
    clock.advance(45);
    again.recheck_broadcasts().await;
    assert_eq!(a.with(|s| s.status_calls), 40);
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

/// A node over these fakes with no pinned checkpoint (it bootstraps), not started.
fn bootstrapping_node(
    sources: &[Arc<FakeSource>],
    blocks: &[Block],
) -> (Arc<Node>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks.last().unwrap().header.time) + 60,
    ));
    let dyns: Vec<Arc<dyn Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
    let node = Arc::new(
        Node::new(settings(None), dyns, clock.clone()).with_chain_params(retargeting_regtest()),
    );
    (node, clock)
}

#[tokio::test]
async fn a_forged_saved_chain_whose_tip_cant_be_proven_is_dropped() {
    // Someone who can write the data folder adds headers with valid links
    // and proof of work that no explorer has a block for (on signet they
    // wouldn't be signed). b4a0aa0 made that the best chain at once.
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let mut s = state::decode(&saved).unwrap();
    let mut forged = blocks.clone();
    for h in 31..=34 {
        let prev = forged.last().unwrap().header;
        let mut blk = mine(&prev, h, vec![], 9, REGTEST_BITS);
        blk.header.time = prev.time + 800;
        blk.header.nonce = 0;
        while blk.header.validate_pow(blk.header.target()).is_err() {
            blk.header.nonce += 1;
        }
        forged.push(blk);
    }
    s.best = forged[21..].iter().map(|b| b.header).collect();
    let (n, _) = node_over(&[a.clone(), b.clone()], &forged, 20);
    n.load_state(&state::encode(&s)).expect("decodes");
    n.start().await.expect("start");
    assert_eq!(
        n.with_chain(|c| c.tip_hash()),
        blocks[20].block_hash(),
        "the forged headers aren't kept, only the checkpoint and the walk"
    );
    n.tick().await;
    assert_eq!(
        n.with_chain(|c| c.tip_hash()),
        blocks[30].block_hash(),
        "then the explorers' chain is followed"
    );
}

#[tokio::test]
async fn without_a_pin_the_saved_checkpoint_is_proven_again() {
    // b4a0aa0 trusted a saved checkpoint as written when none is pinned,
    // which a fresh bootstrap would never accept.
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = {
        let (n, _) = bootstrapping_node(&[a.clone(), b.clone()], &blocks);
        n.start().await.expect("start");
        n.tick().await;
        n.save_state().unwrap()
    };
    // As saved: proven again, and used.
    let (n, _) = bootstrapping_node(&[a.clone(), b.clone()], &blocks);
    n.load_state(&saved).unwrap();
    n.start().await.expect("start");
    assert!(
        !n.alarms().contains_key("saved-state-discarded"),
        "{:?}",
        n.alarms()
    );
    // A real block saved at the wrong height: the sources name another one
    // there, so it's dropped and the node bootstraps afresh.
    let mut s = state::decode(&saved).unwrap();
    let at = s.base_height as usize;
    s.base = blocks[at - 3].header;
    s.walked.clear();
    s.best.clear();
    let (m, _) = bootstrapping_node(&[a.clone(), b.clone()], &blocks);
    m.load_state(&state::encode(&s)).unwrap();
    m.start().await.expect("starts fresh");
    assert!(
        m.alarms().contains_key("saved-state-discarded"),
        "{:?}",
        m.alarms()
    );
    assert_eq!(m.with_chain(|c| c.base_header()), blocks[at].header);
}

#[tokio::test]
async fn a_stale_saved_tip_is_replaced_at_startup() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    // Pinned: the checkpoint and the walk are kept, the old best chain isn't.
    let (n, clock) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    clock.advance(trust_issues::node::SAVED_STALE_SECS + 1);
    n.load_state(&saved).unwrap();
    let before = header_calls(&[&a, &b]);
    n.start().await.expect("start");
    assert!(n.with_chain(|c| c.walked_len()) > 0, "the walk is kept");
    assert_eq!(
        n.with_chain(|c| c.tip_height()),
        20,
        "but not the old best chain"
    );
    n.tick().await;
    assert!(
        header_calls(&[&a, &b]) > before,
        "the chain is followed again from the explorers"
    );
    // No pin: a fresh bootstrap.
    let (m, clock) = bootstrapping_node(&[a.clone(), b.clone()], &blocks);
    clock.advance(trust_issues::node::SAVED_STALE_SECS + 1);
    m.load_state(&saved).unwrap();
    m.start().await.expect("start");
    m.with_chain(|c| {
        assert_eq!(c.base_height(), 24);
        assert_eq!(c.tip_height(), 24);
        assert_eq!(c.headers_proven_from(), 10);
    });
}

#[tokio::test(start_paused = true)]
async fn too_few_answers_keep_the_saved_state_for_the_next_round() {
    // 427a364 threw a saved state away (pending broadcasts and all) when
    // only one source answered to prove its checkpoint.
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let (saved, txid) = {
        let (n, _) = bootstrapping_node(&[a.clone(), b.clone()], &blocks);
        n.start().await.expect("start");
        n.tick().await;
        let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
        let txid = n.broadcast(&tx_hex(&tx)).await.unwrap();
        (n.save_state().unwrap(), txid)
    };
    b.with(|st| st.fail = Some(trust_issues::source::SourceError::Transport("down".into())));
    a.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
    });
    let (n, clock) = bootstrapping_node(&[a.clone(), b.clone()], &blocks);
    let mut state = state::decode(&saved).unwrap();
    state.pending[0].first_sent -= trust_issues::node::BROADCAST_GIVE_UP_SECS;
    n.load_state(&state::encode(&state)).unwrap();
    assert_eq!(
        n.status()["pending_broadcasts"],
        serde_json::json!([txid.to_string()])
    );
    clock.advance(60);
    n.recheck_broadcasts().await;
    assert_eq!(a.with(|s| s.received.len()), 1, "genesis not checked yet");
    assert!(n.start().await.is_err(), "can't prove it yet");
    assert_eq!(n.our_mempool().len(), 1, "the broadcast is back at once");
    assert_eq!(n.our_mempool()[0].0, txid);
    assert!(!n.alarms().contains_key("saved-state-discarded"));
    let before = header_calls(&[&a, &b]);
    n.tick().await;
    assert!(!n.is_ready());
    assert_eq!(
        header_calls(&[&a, &b]),
        before,
        "no tip walk after a failed start"
    );
    assert_eq!(a.with(|s| s.received.len()), 2, "relayed during warm-up");
    assert_eq!(b.with(|s| s.received.len()), 1);
    assert_eq!(
        n.status()["pending_broadcasts"],
        serde_json::json!([txid.to_string()])
    );
    b.with(|st| st.fail = None);
    // (Past the backoff b's failure earned.)
    tokio::time::advance(trust_issues::limits::BACKOFF_CAP * 2).await;
    n.tick().await; // tries again
    assert!(n.is_ready());
    assert!(
        !n.alarms().contains_key("saved-state-discarded"),
        "{:?}",
        n.alarms()
    );
    assert_eq!(n.with_chain(|c| c.tip_height()), 30);
}

#[tokio::test]
async fn a_restored_node_isnt_synced_until_two_tips_connect() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let (n, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    n.load_state(&saved).unwrap();
    n.start().await.expect("start");
    assert!(
        !n.is_synced(),
        "not before the sources' tips are seen on our chain"
    );
    n.tick().await;
    assert!(n.is_synced());
}

#[tokio::test]
async fn the_saved_tip_is_proven_by_another_source_when_one_lies() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    a.with(|st| st.tamper_blocks = true);
    let (n, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    n.load_state(&saved).unwrap();
    n.start().await.expect("start");
    assert_eq!(n.with_chain(|c| c.tip_height()), 30, "b's copy proves it");
}

#[tokio::test(start_paused = true)]
async fn restored_follow_work_fetches_each_recent_body_once_before_wallet_reads() {
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let saved = ran_once(&blocks, &a, &b).await;
    let (node, _) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    let calls = || a.with(|s| s.raw_block_calls) + b.with(|s| s.raw_block_calls);
    let before = calls();
    let worker = tokio::spawn({
        let node = node.clone();
        async move { node.follow_recent_blocks().await }
    });
    node.load_state(&saved).unwrap();
    node.poll_round().await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while calls() - before < 6 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(calls() - before, 6);
    node.poll_round().await;
    assert!(
        node.scripthash_history([0; 32])
            .await
            .unwrap()
            .history()
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(calls() - before, 6);
    worker.abort();
}

#[tokio::test(start_paused = true)]
async fn fresh_follow_work_warms_six_bodies_across_the_checkpoint() {
    use bitcoin::hashes::{Hash, sha256};
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    // Leave the node with only the checkpoint header and its parent's hash.
    for s in [&a, &b] {
        s.with(|st| st.missing_header = Some(blocks[29].block_hash()));
    }
    let (node, _) = node_over(&[a.clone(), b.clone()], &blocks, 30);
    let calls = || a.with(|s| s.raw_block_calls) + b.with(|s| s.raw_block_calls);
    let worker = tokio::spawn({
        let node = node.clone();
        async move { node.follow_recent_blocks().await }
    });
    node.tick().await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while calls() < 6 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let sh = sha256::Hash::hash(p2wpkh_like(1).as_bytes()).to_byte_array();
    let history = node.scripthash_history(sh).await.unwrap();
    assert_eq!(history.balance()["confirmed"], 30_000_000_000u64);
    assert_eq!(calls(), 6);
    worker.abort();
}

#[tokio::test(start_paused = true)]
async fn walked_hash_lookups_match_the_vector_after_push_restore_and_reset() {
    let blocks = slow_chain(30);
    let sources = [source("a", &blocks), source("b", &blocks)];
    let (first, _) = node_over(&sources, &blocks, 20);
    first.tick().await;
    let check = |node: &Node, count| {
        node.with_chain(|c| {
            assert_eq!(c.walked_len(), count);
            for (height, block) in blocks.iter().enumerate() {
                let expected = c
                    .base_height()
                    .checked_sub(height as u32 + 1)
                    .and_then(|i| c.walked_headers().get(i as usize))
                    .map(|header| (height as u32, *header));
                assert_eq!(c.walked_header(&block.block_hash()), expected);
            }
        })
    };
    check(&first, 10);
    let (second, _) = node_over(&sources, &blocks, 20);
    second.load_state(&first.save_state().unwrap()).unwrap();
    second.start().await.unwrap();
    check(&second, 10);
    second.start().await.unwrap();
    check(&second, 0);
}

#[tokio::test(start_paused = true)]
async fn a_fresh_checkpoint_reuses_only_linked_saved_ancestors() {
    let old = build_chain(150, 1);
    for (fork_at, corrupt) in [(150, false), (100, false), (0, false), (150, true)] {
        let a = source("a", &old);
        let b = source("b", &old);
        let clock = Arc::new(ManualClock::new(old[150].header.time.into()));
        let make_node = || {
            let mut cfg = settings(None);
            cfg.electrum_headers_from = Some(1);
            Node::new(cfg, vec![a.clone(), b.clone()], clock.clone())
        };
        let first = make_node();
        first.tick().await;
        first.tick().await;
        let mut saved = state::decode(&first.save_state().unwrap()).unwrap();
        let bottom = saved.base_height as usize - saved.walked.len();
        assert_eq!((bottom, saved.base_height, saved.best.len()), (16, 144, 6));
        if corrupt {
            saved.walked[0].nonce ^= 1;
        }
        let fresh = fork(&old, fork_at, 450 - fork_at, 2);
        clock.set(fresh[450].header.time.into());
        for s in [&a, &b] {
            s.set_chain(&fresh);
            s.with(|st| st.header_hashes = Some(Vec::new()));
        }
        let restarted = make_node();
        restarted.load_state(&state::encode(&saved)).unwrap();
        restarted.start().await.unwrap();
        assert_eq!(restarted.with_chain(|c| c.base_height()), 444);
        for _ in 0..8 {
            restarted.tick().await;
        }
        restarted.with_chain(|c| {
            assert_eq!(c.walked_len(), 443);
            for (height, block) in fresh.iter().enumerate().take(444).skip(1) {
                assert_eq!(c.header_at(height as u32), Some(block.header));
            }
        });
        let requested: Vec<_> = [&a, &b]
            .into_iter()
            .flat_map(|s| s.with(|st| st.header_hashes.take().unwrap()))
            .collect();
        for (h, block) in fresh.iter().enumerate().take(151).skip(1) {
            let should_fetch = corrupt || h < bottom || h > fork_at as usize;
            assert_eq!(
                requested.contains(&block.block_hash()),
                should_fetch,
                "height {h}, fork at {fork_at}, corrupt {corrupt}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_fresh_checkpoints_retarget_waits_for_the_saved_walk_to_link() {
    let blocks = slow_chain(149);
    let old = &blocks[..=140];
    let a = source("a", old);
    let b = source("b", old);
    let clock = Arc::new(ManualClock::new(old[140].header.time.into()));
    let make_node = || {
        let mut cfg = settings(None);
        cfg.electrum_headers_from = Some(1);
        Node::new(cfg, vec![a.clone(), b.clone()], clock.clone())
            .with_chain_params(retargeting_regtest())
    };
    let first = make_node();
    first.tick().await;
    let saved = first.save_state().unwrap();
    assert_eq!(first.with_chain(|c| c.tip_height()), 140);
    clock.advance(trust_issues::node::SAVED_STALE_SECS + 1);
    for s in [&a, &b] {
        s.set_chain(&blocks);
        s.with(|st| st.header_hashes = Some(Vec::new()));
    }
    let fresh = make_node();
    fresh.load_state(&saved).unwrap();
    fresh.start().await.unwrap();
    fresh.with_chain(|c| {
        assert_eq!(c.tip_height(), 143);
        assert!(!c.walk_back_done());
        assert!(c.header_at(140).is_none());
    });
    fresh.tick().await;
    assert!(fresh.alarms().contains_key("retarget-held"));
    fresh.with_chain(|c| {
        assert_eq!(c.tip_height(), 143);
        assert!(c.walk_back_done());
        assert_eq!(
            c.headers_proven_from(),
            first.with_chain(|old| old.headers_proven_from())
        );
    });
    fresh.tick().await;
    assert_eq!(fresh.with_chain(|c| c.tip_hash()), blocks[149].block_hash());
    for s in [&a, &b] {
        assert!(!s.with(|st| {
            st.header_hashes
                .as_ref()
                .unwrap()
                .contains(&blocks[140].block_hash())
        }));
    }
}

#[tokio::test(start_paused = true)]
async fn saved_ancestors_the_walk_will_never_reach_are_released() {
    // No wallet floor and no retarget: the fresh checkpoint needs no walk,
    // so the old headers can never link and mustn't stay in memory.
    let old = build_chain(150, 1);
    let a = source("a", &old);
    let b = source("b", &old);
    let clock = Arc::new(ManualClock::new(old[150].header.time.into()));
    let first = Node::new(settings(None), vec![a.clone(), b.clone()], clock.clone());
    first.tick().await;
    let saved = first.save_state().unwrap();
    let fresh = fork(&old, 150, 300, 2);
    clock.set(fresh[450].header.time.into());
    for s in [&a, &b] {
        s.set_chain(&fresh);
    }
    let restarted = Node::new(settings(None), vec![a.clone(), b.clone()], clock.clone());
    restarted.load_state(&saved).unwrap();
    restarted.start().await.unwrap();
    restarted.tick().await;
    restarted.with_chain(|c| {
        assert!(c.walk_back_done());
        assert_eq!(c.saved_ancestors_len(), 0);
    });
}

#[tokio::test]
async fn a_retired_broadcast_survives_a_restart_and_comes_back_after_a_reorg() {
    use trust_issues::node::BROADCAST_FIRST_CHECK_SECS;
    let blocks = slow_chain(30);
    let (a, b) = (source("a", &blocks), source("b", &blocks));
    let (node, clock) = node_over(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.unwrap();
    node.tick().await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&tx)).await.unwrap();
    // Someone else's spend of the same input is mined at 31.
    let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
    let mut mined = blocks.clone();
    mined.push(mine(
        &blocks[30].header,
        31,
        vec![conflict],
        1,
        REGTEST_BITS,
    ));
    for s in [&a, &b] {
        s.set_chain(&mined);
        s.with(|st| {
            st.mempool.clear();
            st.unknown_status_404 = true;
            st.reject_body = Some(
                r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#
                    .into(),
            );
        });
    }
    node.tick().await;
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty(), "retired");
    let saved = node.save_state().unwrap();

    let (again, clock) = node_over(&[a.clone(), b.clone()], &mined, 20);
    again.load_state(&saved).unwrap();
    again.start().await.unwrap();
    again.tick().await;
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    again.recheck_broadcasts().await;
    assert!(again.our_mempool().is_empty(), "retired again");
    assert!(
        alarm_codes(&again)
            .iter()
            .all(|c| !c.starts_with("broadcast-")),
        "{:?}",
        alarm_codes(&again)
    );
    // A longer branch from 30 without the conflict: ours is valid again.
    let other = fork(&mined, 30, 2, 2);
    for s in [&a, &b] {
        s.set_chain(&other);
        s.with(|st| st.reject_body = None);
    }
    again.tick().await;
    again.recheck_broadcasts().await;
    assert_eq!(again.our_mempool(), vec![(txid, tx_hex(&tx).len() / 2)]);
    assert!(a.with(|st| st.mempool.contains_key(&txid)), "re-sent");
}

/// The real program on regtest, its saved state already written once and then
/// deleted, so that only the save on the way out can bring the file back.
/// Nothing listens on its two sources' ports: from genesis it needs neither.
#[cfg(all(unix, feature = "server"))]
struct Running {
    child: std::process::Child,
    dir: std::path::PathBuf,
}

#[cfg(all(unix, feature = "server"))]
impl Running {
    fn start(name: &str, mut program: std::process::Command) -> Self {
        let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("saved_state_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let child = program
            .env_clear()
            .args(["--network", "regtest", "--rpc-bind", "127.0.0.1:0"])
            .args(["--sources", "a=http://127.0.0.1:1,b=http://127.0.0.1:2"])
            .args(["--checkpoint", &format!("0:{}", genesis().block_hash())])
            .arg("--data-dir")
            .arg(&dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut running = Self { child, dir };
        running.wait_until("the first periodic save", |r| r.state().exists());
        std::fs::remove_file(running.state()).unwrap();
        running
    }

    fn state(&self) -> std::path::PathBuf {
        self.dir.join("state.bin")
    }

    fn signal(&self, name: &str) {
        let pid = self.child.id().to_string();
        let sent = std::process::Command::new("kill")
            .args([name, &pid])
            .status();
        assert!(sent.unwrap().success());
    }

    fn wait_until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let start = std::time::Instant::now();
        while !done(self) {
            assert!(start.elapsed().as_secs() < 60, "gave up waiting for {what}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Wait for the exit: a clean one, with a state file that reads back.
    fn stopped_and_saved(mut self) {
        self.wait_until("the exit", |r| r.child.try_wait().unwrap().is_some());
        let status = self.child.wait().unwrap();
        assert!(status.success(), "{status}");
        let saved = std::fs::read(self.state()).expect("saved on the way out");
        assert_eq!(state::decode(&saved).unwrap().base, genesis().header);
    }
}

#[cfg(all(unix, feature = "server"))]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(all(unix, feature = "server"))]
#[test]
fn closing_the_terminal_window_saves_the_state_before_the_exit() {
    use std::os::unix::process::CommandExt;
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_trust-issues"));
    // These tests may themselves run under nohup, which a child inherits.
    // SAFETY: signal() may be called between fork and exec.
    unsafe {
        program.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut running = Running::start("window", program);
    // The window takes the program's output with it: log lines fail from here.
    drop((running.child.stdout.take(), running.child.stderr.take()));
    running.signal("-HUP");
    running.stopped_and_saved();
}

#[cfg(all(unix, feature = "server"))]
#[test]
fn under_nohup_a_closed_window_changes_nothing() {
    let mut program = std::process::Command::new("/usr/bin/nohup");
    program.arg(env!("CARGO_BIN_EXE_trust-issues"));
    let mut running = Running::start("nohup", program);
    running.signal("-HUP");
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(running.child.try_wait().unwrap().is_none(), "still running");
    assert!(!running.state().exists(), "and not on its way out");
    running.signal("-TERM");
    running.stopped_and_saved();
}
