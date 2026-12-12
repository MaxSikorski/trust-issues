//! Scripted lying, withholding and failing sources, each with a fixed
//! expected outcome: follow the most-work valid chain, mark liars bad,
//! raise alarms, and fail closed when unsure.

mod common;

use std::sync::Arc;

use bitcoin::hashes::Hash;
use bitcoin::{Block, OutPoint, ScriptBuf, WScriptHash};
use common::*;
use serde_json::{Value, json};
use trust_issues::node::{
    FEE_MAX_AGE_SECS, FEE_REFRESH_SECS, LAG_SECS, ManualClock, Node, TIP_CRITICAL_SECS,
    TIP_WARN_SECS, UNKNOWN_SPENDER_STRIKES,
};
use trust_issues::rpc::dispatch;
use trust_issues::source::{Outspend, Source, SourceError};

fn has_alarm(node: &Node, prefix: &str) -> bool {
    alarm_codes(node).iter().any(|c| c.starts_with(prefix))
}

#[tokio::test]
async fn two_honest_sources_mean_synced_at_their_tip() {
    let blocks = build_chain(12, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert!(node.is_synced());
    assert_eq!(node.with_chain(|c| c.tip_hash()), blocks[12].block_hash());
    assert_eq!(alarm_codes(&node), ["fee-two-sources"]);
}

#[tokio::test]
async fn one_reachable_source_is_never_enough_to_be_synced() {
    let blocks = build_chain(5, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    b.with(|s| s.fail = Some(SourceError::Transport("down".into())));
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert_eq!(
        node.with_chain(|c| c.tip_height()),
        5,
        "still follows the chain"
    );
    assert!(!node.is_synced());
    assert!(has_alarm(&node, "too-few-sources"));
}

#[tokio::test]
async fn one_honest_source_beats_a_withholding_one_and_the_withholder_is_flagged() {
    let blocks = build_chain(10, 1);
    let honest = FakeSource::honest("honest", &blocks);
    let hider = FakeSource::honest("hider", &blocks);
    hider.with(|s| s.visible = 5);
    let (node, clock) = started_node(&[honest, hider.clone()], &blocks).await;
    assert_eq!(
        node.with_chain(|c| c.tip_height()),
        10,
        "most work wins, not a vote"
    );
    assert!(!has_alarm(&node, "source-lagging"));
    clock.advance(LAG_SECS);
    node.tick().await;
    assert!(has_alarm(&node, "source-lagging:hider"));
    assert!(
        !node.is_synced(),
        "a lagging source doesn't count towards the two"
    );
    hider.with(|s| s.visible = 10);
    node.tick().await;
    assert!(!has_alarm(&node, "source-lagging"));
}

#[tokio::test]
async fn when_every_source_hides_blocks_the_tip_alarm_fires_and_sync_is_dropped() {
    let blocks = build_chain(4, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a, b], &blocks).await;
    let tip_time = u64::from(blocks[4].header.time);
    clock.set(tip_time + TIP_WARN_SECS);
    node.tick().await;
    assert_eq!(
        node.alarms()["tip-stale"].level,
        trust_issues::node::AlarmLevel::Warning
    );
    assert!(node.is_synced(), "a warning alone doesn't drop sync");
    clock.set(tip_time + TIP_CRITICAL_SECS);
    node.tick().await;
    assert_eq!(
        node.alarms()["tip-stale"].level,
        trust_issues::node::AlarmLevel::Critical
    );
    assert!(!node.is_synced());
}

#[tokio::test]
async fn a_source_serving_a_header_without_proof_of_work_is_marked_bad() {
    let blocks = build_chain(6, 1);
    let honest = FakeSource::honest("honest", &blocks[..=5]);
    let liar = FakeSource::honest("liar", &blocks[..=5]);
    let (node, _) = started_node(&[honest.clone(), liar.clone()], &blocks).await;
    // The liar now claims a new tip whose header fails proof of work.
    let mut bad = mine(&blocks[5].header, 6, vec![], 9, REGTEST_BITS).header;
    while bad.validate_pow(bad.target()).is_ok() {
        bad.nonce = bad.nonce.wrapping_add(1);
    }
    liar.with(|s| {
        s.tip_lie = Some(bad.block_hash());
        s.header_lie = Some(bad);
    });
    node.tick().await;
    assert!(has_alarm(&node, "source-bad:liar"));
    assert_eq!(node.with_chain(|c| c.tip_height()), 5, "chain untouched");
    assert!(!node.is_synced(), "only one usable source left");
    // Honest progress still gets through.
    honest.set_chain(&blocks);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 6);
}

#[tokio::test]
async fn a_header_that_does_not_hash_to_what_was_asked_is_a_lie() {
    let blocks = build_chain(3, 1);
    let honest = FakeSource::honest("honest", &blocks[..=2]);
    let liar = FakeSource::honest("liar", &blocks[..=2]);
    let (node, _) = started_node(&[honest, liar.clone()], &blocks).await;
    liar.set_chain(&blocks);
    liar.with(|s| s.header_lie = Some(blocks[1].header));
    node.tick().await;
    assert!(has_alarm(&node, "source-bad:liar"));
}

#[tokio::test]
async fn a_lower_work_fork_is_ignored_without_blaming_the_source() {
    let main = build_chain(10, 1);
    let short = fork(&main, 6, 2, 2);
    let a = FakeSource::honest("a", &main);
    let b = FakeSource::honest("b", &short);
    let (node, _) = started_node(&[a, b], &main).await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), main[10].block_hash());
    assert!(!has_alarm(&node, "source-bad"));
}

#[tokio::test]
async fn a_tampered_block_is_refused_and_fetched_from_another_source() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.tamper_blocks = true);
    b.with(|s| s.tamper_blocks = true);
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let h = blocks[2].block_hash();
    assert!(
        node.get_block(h).await.is_err(),
        "no verified copy anywhere"
    );
    assert!(has_alarm(&node, "source-bad:a") && has_alarm(&node, "source-bad:b"));

    let c = FakeSource::honest("c", &blocks);
    let d = FakeSource::honest("d", &blocks);
    d.with(|s| s.tamper_blocks = true);
    let (node, _) = started_node(&[d, c], &blocks).await;
    for _ in 0..2 {
        // Whichever source is asked first, the answer is the true block.
        let raw = node.get_block(h).await.unwrap();
        assert_eq!(*raw, bitcoin::consensus::encode::serialize(&blocks[2]));
    }
    assert!(has_alarm(&node, "source-bad:d"));
}

#[tokio::test]
async fn a_source_on_another_network_is_never_used() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let wrong = FakeSource::honest("wrong", &blocks);
    wrong.with(|s| {
        s.genesis_override =
            Some(bitcoin::constants::genesis_block(bitcoin::Network::Signet).block_hash())
    });
    let (node, _) = started_node(&[a, b, wrong.clone()], &blocks).await;
    assert!(has_alarm(&node, "wrong-network:wrong"));
    let calls = wrong.with(|s| s.calls);
    node.tick().await;
    assert_eq!(wrong.with(|s| s.calls), calls, "never asked again");
    assert_eq!(node.healthy_count(), 2);
}

#[tokio::test]
async fn bootstrap_needs_two_sources_agreeing_six_blocks_down() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let clock = Arc::new(ManualClock::new(u64::from(blocks[20].header.time) + 60));
    let node = Node::new(
        settings(None),
        vec![a.clone() as Arc<dyn Source>, b.clone()],
        clock.clone(),
    );
    node.start().await.unwrap();
    assert_eq!(node.with_chain(|c| c.base_height()), 14);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 20);

    // Two sources that disagree about the starting block: refuse to start.
    let other = fork(&blocks, 10, 10, 2);
    let c = FakeSource::honest("c", &blocks);
    let d = FakeSource::honest("d", &other);
    let node = Node::new(settings(None), vec![c as Arc<dyn Source>, d], clock.clone());
    assert!(node.start().await.is_err());
    assert!(!node.is_ready());
    assert!(has_alarm(&node, "starting"));
}

// ---------- gettxout: "spent" is provable, "unspent" is not ----------

/// A chain where block 2 holds a funding tx with a synthetic P2WSH channel output.
fn chain_with_funding() -> (Vec<Block>, bitcoin::Transaction) {
    let mut blocks = build_chain(1, 1);
    let mut funding = spend(&blocks[1].txdata[0], 0, 1_000_000, 4);
    funding.output[0].script_pubkey = ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([4; 32]));
    let b2 = mine(&blocks[1].header, 2, vec![funding.clone()], 1, REGTEST_BITS);
    blocks.push(b2);
    extend(&mut blocks, 3, 1);
    (blocks, funding)
}

#[tokio::test]
async fn unspent_needs_two_agreeing_sources_and_a_proven_confirmation() {
    let (blocks, funding) = chain_with_funding();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b.clone()], &blocks).await;
    let out = node
        .get_txout(funding.compute_txid(), 0)
        .await
        .unwrap()
        .expect("unspent");
    assert_eq!(out["confirmations"], 4);
    assert_eq!(out["value"], 0.01);
    assert!(
        node.get_txout(funding.compute_txid(), 7)
            .await
            .unwrap()
            .is_none(),
        "no such output"
    );

    b.with(|s| s.fail = Some(SourceError::Transport("down".into())));
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none(),
        "one voice isn't enough"
    );
}

#[tokio::test(start_paused = true)]
async fn old_funding_needs_a_walked_header_and_a_spend_wins() {
    let (mut blocks, funding) = chain_with_funding();
    let hash = blocks[2].block_hash();
    let tip = blocks[5].block_hash();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let mut cfg = settings(Some((5, tip)));
    cfg.electrum_headers_from = Some(2);
    let clock = Arc::new(ManualClock::new(blocks[5].header.time.into()));
    let node = Node::new(cfg, vec![a.clone(), b.clone()], clock.clone());
    node.start().await.unwrap();

    let txid = funding.compute_txid();
    let outpoint = json!([txid.to_string(), 0]);
    let height = json!([2]);
    let block = json!([hash.to_string()]);
    let height_reads = || a.with(|s| s.hash_at_calls) + b.with(|s| s.hash_at_calls);
    assert!(node.with_chain(|c| c.proven_hash_below(2).is_none()));
    let reads = height_reads();
    assert!(
        dispatch(&node, "gettxout", &outpoint)
            .await
            .unwrap()
            .is_null()
    );
    assert_eq!(height_reads(), reads, "gettxout does not ask for a vote");
    assert!(dispatch(&node, "getblock", &block).await.is_err());
    assert!(dispatch(&node, "getblockheader", &block).await.is_err());

    assert_eq!(
        dispatch(&node, "getblockhash", &height).await.unwrap(),
        block[0]
    );
    assert_eq!(height_reads(), reads + 2, "getblockhash needs two votes");
    assert!(
        node.deep_header(&hash).is_some(),
        "the voted header is cached"
    );
    assert!(
        dispatch(&node, "gettxout", &outpoint)
            .await
            .unwrap()
            .is_null()
    );

    node.tick().await;
    assert!(node.with_chain(|c| c.deep_walk_done() && c.walked_header(&hash).is_some()));
    let reads = height_reads();
    let out = dispatch(&node, "gettxout", &outpoint).await.unwrap();
    assert_eq!(
        dispatch(&node, "getblockhash", &height).await.unwrap(),
        block[0]
    );
    assert_eq!(height_reads(), reads, "the walk eliminates the height vote");
    let header = dispatch(&node, "getblockheader", &block).await.unwrap();
    assert_eq!(header["height"], 2);
    assert_eq!(
        header["merkleroot"],
        blocks[2].header.merkle_root.to_string()
    );
    let body = dispatch(&node, "getblock", &block).await.unwrap();
    assert_eq!(body["height"], 2);
    assert_eq!(body["tx"][1], txid.to_string());

    assert_eq!(
        out["bestblock"],
        tip.to_string(),
        "walked funding is unspent"
    );
    assert_eq!(out["confirmations"], 4);
    assert_eq!(out["value"], 0.01);
    assert_eq!(out["coinbase"], false);

    let spender = spend(&funding, 0, 900_000, 5);
    let spender_id = spender.compute_txid();
    blocks.push(mine(&blocks[5].header, 6, vec![spender], 1, REGTEST_BITS));
    a.set_chain(&blocks);
    b.set_chain(&blocks);
    clock.set(blocks[6].header.time.into());
    node.tick().await;
    assert_eq!(
        dispatch(&node, "gettxout", &outpoint).await.unwrap(),
        Value::Null
    );
    assert!(
        [&a, &b]
            .iter()
            .any(|s| s.with(|s| s.last_raw_tx == Some(spender_id)))
    );
}

#[tokio::test]
async fn a_proven_spend_beats_any_number_of_unspent_claims() {
    let (mut blocks, funding) = chain_with_funding();
    let spender = spend(&funding, 0, 900_000, 5);
    let tip = blocks.last().unwrap().header;
    blocks.push(mine(&tip, 6, vec![spender], 1, REGTEST_BITS));
    let honest = FakeSource::honest("honest", &blocks);
    let liar1 = FakeSource::honest("liar1", &blocks);
    let liar2 = FakeSource::honest("liar2", &blocks);
    let unspent = Outspend {
        spent: false,
        txid: None,
        vin: None,
    };
    for l in [&liar1, &liar2] {
        l.with(|s| {
            s.outspend_lie
                .insert((funding.compute_txid(), 0), unspent.clone())
        });
    }
    let (node, _) = started_node(&[liar1, liar2, honest], &blocks).await;
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_false_spent_claim_marks_the_liar_bad() {
    let (blocks, funding) = chain_with_funding();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let liar = FakeSource::honest("liar", &blocks);
    // Claims the output was spent by the funding tx itself (which doesn't spend it).
    liar.with(|s| {
        s.outspend_lie.insert(
            (funding.compute_txid(), 0),
            Outspend {
                spent: true,
                txid: Some(funding.compute_txid()),
                vin: Some(0),
            },
        )
    });
    let (node, _) = started_node(&[liar, a, b], &blocks).await;
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_some()
    );
    assert!(has_alarm(&node, "source-bad:liar"));
}

#[tokio::test]
async fn an_unconfirmed_output_is_answered_as_null() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let pending = spend(&blocks[1].txdata[0], 0, 5000, 6);
    for s in [&a, &b] {
        s.with(|st| st.mempool.insert(pending.compute_txid(), pending.clone()));
    }
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert!(
        node.get_txout(pending.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
}

// ---------- transactions we cannot decode ----------

#[tokio::test]
async fn two_sources_serving_the_same_unreadable_transaction_blame_nobody_and_raise_the_alarm() {
    let (mut blocks, funding) = chain_with_funding();
    let txid = funding.compute_txid();
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    for source in &sources {
        source.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
    }
    let (node, clock) = started_node(&sources, &blocks).await;
    assert!(node.get_raw_tx(txid).await.is_err());
    assert!(!has_alarm(&node, "source-bad:"));
    let alarms = node.alarms();
    let alarm = &alarms["undecodable-tx"];
    assert_eq!(alarm.level, trust_issues::node::AlarmLevel::Warning);
    assert!(alarm.message.contains(&txid.to_string()));
    assert!(alarm.message.contains("same bytes"));
    assert!(!alarm.message.contains("not the same bytes"));
    assert!(alarm.message.contains("Trust Issues"));

    extend(&mut blocks, 1, 1);
    for source in &sources {
        source.set_chain(&blocks);
    }
    clock.set(blocks.last().unwrap().header.time.into());
    node.tick().await;
    assert!(!has_alarm(&node, "undecodable-tx"));
    assert!(node.get_raw_tx(txid).await.is_err());
    assert!(has_alarm(&node, "undecodable-tx"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test]
async fn one_source_alone_serving_an_unreadable_transaction_is_not_banned() {
    let (blocks, funding) = chain_with_funding();
    let pending = spend(&funding, 0, 900_000, 5);
    let txid = pending.compute_txid();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
    let (node, _) = started_node(&[a, b.clone()], &blocks).await;
    assert!(node.get_raw_tx(txid).await.is_err());
    assert!(has_alarm(&node, "undecodable-tx"));
    assert!(!has_alarm(&node, "source-bad:"));

    // A proof on a later lookup can clear the warning but cannot blame A.
    b.with(|s| s.mempool.insert(txid, pending));
    assert_eq!(node.get_raw_tx(txid).await.unwrap().compute_txid(), txid);
    assert!(!has_alarm(&node, "undecodable-tx"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_transaction_beside_a_matching_copy_bans_nobody() {
    let (blocks, funding) = chain_with_funding();
    matching_transaction_bans_nobody(&blocks, &funding, &[1, 2, 3]).await;
}

#[tokio::test(start_paused = true)]
async fn a_stripped_transaction_cannot_disprove_an_unreadable_witness() {
    let (blocks, stripped) = chain_with_funding();
    let mut tx = stripped.clone();
    tx.input[0].witness = bitcoin::Witness::from_slice(&[[1; 32]]);
    assert_eq!(tx.compute_txid(), stripped.compute_txid());
    let mut raw = bitcoin::consensus::serialize(&tx);
    raw[5] = 0x02;
    matching_transaction_bans_nobody(&blocks, &stripped, &raw).await;
}

async fn matching_transaction_bans_nobody(
    blocks: &[Block],
    funding: &bitcoin::Transaction,
    unreadable: &[u8],
) {
    let txid = funding.compute_txid();
    let mut asked_a_first = false;
    for reverse in [false, true] {
        let a = FakeSource::honest("a", blocks);
        let b = FakeSource::honest("b", blocks);
        a.with(|s| s.raw_tx_bytes.insert(txid, unreadable.to_vec()));
        let mut sources = [a.clone(), b];
        if reverse {
            sources.reverse();
        }
        let (node, _) = started_node(&sources, blocks).await;
        assert!(node.get_raw_tx(txid).await.unwrap() == *funding);
        assert!(!has_alarm(&node, "undecodable-tx"));
        assert!(!has_alarm(&node, "source-bad:"));
        asked_a_first |= a.with(|s| s.last_raw_tx == Some(txid));
    }
    assert!(asked_a_first, "one of the two orders asks A first");
}

#[tokio::test]
async fn getrawtransaction_fails_closed_while_the_unreadable_alarm_is_up() {
    let (blocks, funding) = chain_with_funding();
    let txid = spend(&funding, 0, 900_000, 5).compute_txid();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    a.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
    let (node, _) = started_node(&[a.clone(), b, c], &blocks).await;
    // Even on a repeat lookup, the two "not found" replies can't settle it.
    for verbose in [false, true] {
        let params = json!([txid.to_string(), verbose]);
        let Err(error) = dispatch(&node, "getrawtransaction", &params).await else {
            panic!("unreadable transaction was accepted");
        };
        assert_eq!(error.code, trust_issues::node::RPC_MISC_ERROR);
        assert!(error.message.contains("try again"));
        assert!(has_alarm(&node, "undecodable-tx"));
        assert!(!has_alarm(&node, "source-bad:"));
    }
    assert_eq!(a.with(|s| s.raw_tx_calls), 1);

    // Pausing A leaves two explicit misses, but doesn't resolve the refusal.
    dispatch(&node, "pausesource", &json!(["a"])).await.unwrap();
    let params = json!([txid.to_string()]);
    let Err(error) = dispatch(&node, "getrawtransaction", &params).await else {
        panic!("unreadable transaction was accepted");
    };
    assert_eq!(error.code, trust_issues::node::RPC_MISC_ERROR);
    assert!(has_alarm(&node, "undecodable-tx"));
}

#[tokio::test]
async fn gettxout_stays_unsure_when_one_source_names_an_unreadable_spender() {
    let (blocks, funding) = chain_with_funding();
    let spender = spend(&funding, 0, 900_000, 5);
    let txid = spender.compute_txid();
    let params = json!([funding.compute_txid().to_string(), 0]);
    for count in [1, 2] {
        let mut sources = vec![
            FakeSource::honest("unspent1", &blocks),
            FakeSource::honest("unspent2", &blocks),
        ];
        for name in ["a", "b"].into_iter().take(count) {
            let source = FakeSource::honest(name, &blocks);
            source.with(|s| {
                s.mempool.insert(txid, spender.clone());
                s.raw_tx_bytes.insert(txid, vec![1, 2, 3]);
            });
            sources.push(source);
        }
        let (node, _) = started_node(&sources, &blocks).await;
        for _ in 0..=UNKNOWN_SPENDER_STRIKES {
            assert!(
                dispatch(&node, "gettxout", &params)
                    .await
                    .unwrap()
                    .is_null()
            );
            assert!(!has_alarm(&node, "source-bad:"));
            assert!(
                node.alarms()["undecodable-tx"]
                    .message
                    .contains(&txid.to_string())
            );
        }
        for source in &sources[2..] {
            assert_eq!(source.with(|s| s.raw_tx_calls), 1);
        }

        // A now names a readable transaction that cannot spend its own output.
        sources[2].with(|s| {
            s.outspend_lie.insert(
                (funding.compute_txid(), 0),
                Outspend {
                    spent: true,
                    txid: Some(funding.compute_txid()),
                    vin: Some(0),
                },
            )
        });
        let answer = dispatch(&node, "gettxout", &params).await.unwrap();
        assert_eq!(answer.is_null(), count == 2, "only B can still veto");
        assert!(has_alarm(&node, "source-bad:a"));
    }
}

// ---------- fees and rate limits ----------

#[tokio::test]
async fn fees_combine_across_sources_and_disagreement_raises_an_alarm() {
    // c inflates its fees tenfold; a and b say 20 (1 block) and 10 (6 blocks).
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    c.with(|s| {
        s.fees.insert(1, 200.0);
        s.fees.insert(6, 90.0);
    });
    let (node, _) = started_node(&[a, b, c], &blocks).await;
    assert_eq!(node.estimate_fee(12), Some(10.0), "median for normal sends");
    assert_eq!(
        node.estimate_fee(2),
        Some(40.0),
        "urgent: the highest, but never more than twice the next source"
    );
    assert!(has_alarm(&node, "fee-disagreement"));
}

#[tokio::test]
async fn two_sources_agreeing_on_a_high_urgent_fee_are_believed() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    for s in [&b, &c] {
        s.with(|s| {
            s.fees.insert(1, 200.0);
        });
    }
    let (node, _) = started_node(&[a, b, c], &blocks).await;
    assert_eq!(node.estimate_fee(2), Some(200.0));
}

#[tokio::test]
async fn stale_fee_quotes_stop_counting() {
    // All three say 20 sat/vB for 1 block. Then a's and b's fee answers go
    // empty (kept from before) while c sees a spike to 100.
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone(), c.clone()], &blocks).await;
    for s in [&a, &b] {
        s.with(|s| s.fees.clear());
    }
    c.with(|s| {
        s.fees.insert(1, 100.0);
    });
    clock.advance(FEE_REFRESH_SECS);
    node.refresh_fees().await;
    assert_eq!(
        node.estimate_fee(2),
        Some(40.0),
        "recent quotes still count"
    );
    clock.advance(FEE_MAX_AGE_SECS);
    node.refresh_fees().await;
    assert_eq!(
        node.estimate_fee(2),
        Some(100.0),
        "old quotes no longer cap a fresh one"
    );
    assert!(
        has_alarm(&node, "fee-single-source"),
        "one fee quote left is worth a warning"
    );
}

#[tokio::test]
async fn fee_quotes_dont_expire_when_nobody_refreshed() {
    // Slow polling (or a quiet spell) ages every quote together; that must not
    // leave LND with no fee at all.
    let blocks = build_chain(2, 1);
    let sources: Vec<_> = ["a", "b", "c"]
        .iter()
        .map(|n| FakeSource::honest(n, &blocks))
        .collect();
    let (node, clock) = started_node(&sources, &blocks).await;
    clock.advance(2 * FEE_MAX_AGE_SECS);
    assert_eq!(node.estimate_fee(2), Some(20.0));
    assert!(!has_alarm(&node, "fee-single-source"));
}

#[tokio::test]
async fn a_fee_disagreement_at_the_justice_target_raises_the_alarm() {
    // They agree at 6 blocks (10) but c says 100 for 1 block, which is what
    // LND's justice transaction (2 blocks) gets.
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    c.with(|s| {
        s.fees.insert(1, 100.0);
    });
    let (node, _) = started_node(&[a, b, c], &blocks).await;
    assert_eq!(node.estimate_fee(6), Some(10.0));
    assert_eq!(node.estimate_fee(2), Some(40.0));
    assert!(has_alarm(&node, "fee-disagreement"));
}

#[tokio::test]
async fn a_quarantined_source_doesnt_bring_back_stale_quotes() {
    // a and b quoted 20 long ago; only c kept quoting (100). When c is caught
    // lying and set aside, a's and b's old quotes must stay expired.
    let blocks = build_chain(5, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone(), c.clone()], &blocks).await;
    for s in [&a, &b] {
        s.with(|s| s.fees.clear());
    }
    c.with(|s| {
        s.fees.insert(1, 100.0);
        s.tamper_blocks = true;
    });
    clock.advance(FEE_MAX_AGE_SECS + FEE_REFRESH_SECS);
    node.refresh_fees().await;
    assert_eq!(node.estimate_fee(2), Some(100.0));
    // Asking starts at a rotating source (and blocks are cached), so asking
    // for four different blocks reaches c first at least once.
    for b in &blocks[1..5] {
        let _ = node.get_block(b.block_hash()).await;
    }
    assert!(has_alarm(&node, "source-bad:c"));
    assert_eq!(
        node.estimate_fee(2),
        None,
        "a's and b's quotes stay expired"
    );
    assert_eq!(
        node.status()["fee_targets"]["2"],
        serde_json::json!({"quotes":0, "low":null, "high":null, "served":null, "proposed":null})
    );
    assert_eq!(
        trust_issues::rpc::dispatch(&node, "estimatesmartfee", &serde_json::json!([2]))
            .await
            .unwrap(),
        serde_json::json!({"errors":["Insufficient data or no feerate found"],"blocks":2})
    );
}

#[tokio::test]
async fn fee_quotes_that_stop_coming_raise_an_alarm() {
    let blocks = build_chain(2, 1);
    let sources: Vec<_> = ["a", "b", "c"]
        .iter()
        .map(|n| FakeSource::honest(n, &blocks))
        .collect();
    let (node, clock) = started_node(&sources, &blocks).await;
    for s in &sources {
        s.with(|s| s.fees.clear());
    }
    clock.advance(FEE_MAX_AGE_SECS + 1);
    node.refresh_fees().await;
    assert!(has_alarm(&node, "fee-stale"));
    assert_eq!(
        node.estimate_fee(2),
        Some(20.0),
        "last figures, with a warning"
    );
    for s in &sources {
        s.with(|s| {
            s.fees.insert(1, 20.0);
        });
    }
    node.refresh_fees().await;
    assert!(!has_alarm(&node, "fee-stale"));
}

#[tokio::test]
async fn a_zero_fee_quote_isnt_a_second_opinion() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    b.with(|s| {
        for v in s.fees.values_mut() {
            *v = 0.0;
        }
    });
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert_eq!(node.estimate_fee(2), Some(20.0));
    assert!(has_alarm(&node, "fee-single-source"));
}

#[tokio::test(start_paused = true)]
async fn a_rate_limited_source_cools_off_while_the_others_carry_on() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, _) = started_node(&[a.clone(), b, c], &blocks).await;
    a.with(|s| {
        s.fail = Some(SourceError::RateLimited {
            retry_after: Some(30),
        })
    });
    node.tick().await;
    let calls = a.with(|s| s.calls);
    node.tick().await;
    assert_eq!(a.with(|s| s.calls), calls, "no requests while cooling");
    assert_eq!(node.status()["sources"][0]["cooling"], true);
    a.with(|s| s.fail = None);
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    node.tick().await;
    assert!(a.with(|s| s.calls) > calls, "back after Retry-After");
    let _ = OutPoint::null();
}

#[test]
fn clean_text_removes_ascii_and_c1_controls() {
    use trust_issues::source::clean_text;
    assert_eq!(clean_text("a\nb\r\tc\u{7}d\u{1b}[31m"), "abcd[31m");
    assert_eq!(
        clean_text("a\u{85}b"),
        "ab",
        "U+0085 is a line break to some viewers"
    );
}

#[test]
fn clean_text_removes_unicode_line_and_paragraph_separators() {
    use trust_issues::source::clean_text;
    assert_eq!(clean_text("a\u{2028}b\u{2029}c"), "abc");
}

#[test]
fn clean_text_removes_bidi_overrides_and_isolates() {
    use trust_issues::source::clean_text;
    for c in ('\u{202a}'..='\u{202e}').chain('\u{2066}'..='\u{2069}') {
        assert_eq!(clean_text(&format!("a{c}b")), "ab", "U+{:04X}", c as u32);
    }
    assert_eq!(clean_text("a\u{200e}b\u{200f}c\u{61c}d"), "abcd");
}

#[test]
fn clean_text_removes_zero_width_and_invisible_format_characters() {
    use trust_issues::source::clean_text;
    assert_eq!(
        clean_text("a\u{200b}b\u{200c}c\u{200d}d\u{2060}e\u{feff}f"),
        "abcdef"
    );
    assert_eq!(
        clean_text("héllo wörld ₿"),
        "héllo wörld ₿",
        "ordinary text survives"
    );
}

// ---------- our clock, and tips that never land on our chain ----------

/// Block 6 looks more than two hours ahead of a clock three hours behind.
fn clock_behind_block(b: &Block) -> u64 {
    u64::from(b.header.time) - trust_issues::chain::MAX_FUTURE_SECS - 3 * 3600
}

#[tokio::test]
async fn a_header_ahead_of_our_clock_waits_without_blaming_anyone() {
    let blocks = build_chain(6, 1);
    let a = FakeSource::honest("a", &blocks[..=5]);
    let b = FakeSource::honest("b", &blocks[..=5]);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks[..=5]).await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 5);
    clock.set(clock_behind_block(&blocks[6]));
    a.set_chain(&blocks);
    b.set_chain(&blocks);
    node.tick().await;
    assert!(!has_alarm(&node, "source-bad"), "{:?}", alarm_codes(&node));
    assert_eq!(node.with_chain(|c| c.tip_height()), 5);
    // Two sources agree on a block from our future: it's our clock.
    assert_eq!(
        node.alarms().get("clock-behind").map(|a| a.level),
        Some(trust_issues::node::AlarmLevel::Warning)
    );
    // NTP fixes the clock: the block is followed at once and the warning goes.
    clock.set(u64::from(blocks[6].header.time) + 60);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 6);
    assert!(node.is_synced());
    assert!(!has_alarm(&node, "clock-behind"));
}

#[tokio::test]
async fn a_run_ending_in_a_header_ahead_of_our_clock_keeps_the_headers_before_it() {
    let blocks = build_chain(8, 1);
    let a = FakeSource::honest("a", &blocks[..=6]);
    let b = FakeSource::honest("b", &blocks[..=6]);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks[..=6]).await;
    // Block 7 is within two hours of our clock, block 8 just past it.
    clock.set(u64::from(blocks[8].header.time) - trust_issues::chain::MAX_FUTURE_SECS - 1);
    a.set_chain(&blocks);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 7, "the part before it");
    assert!(!has_alarm(&node, "source-bad"), "{:?}", alarm_codes(&node));
    // One source alone could be lying about the time: no clock warning.
    assert!(!has_alarm(&node, "clock-behind"));
    clock.advance(60);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 8);
}

#[tokio::test]
async fn a_saved_chain_ahead_of_our_clock_is_kept_until_the_clock_catches_up() {
    let blocks = build_chain(6, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (first, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let saved = first.save_state().expect("ready, so there's state");
    let clock = Arc::new(ManualClock::new(clock_behind_block(&blocks[6])));
    let dyns: Vec<Arc<dyn Source>> = vec![a.clone(), b.clone()];
    let node = Node::new(
        settings(Some((0, genesis().block_hash()))),
        dyns,
        clock.clone(),
    );
    node.load_state(&saved).unwrap();
    assert!(node.start().await.is_err(), "waits for the clock");
    assert!(!has_alarm(&node, "saved-state-discarded"));
    assert!(has_alarm(&node, "clock-behind"));
    clock.set(u64::from(blocks[6].header.time) + 60);
    node.tick().await;
    assert!(node.is_ready());
    assert_eq!(node.with_chain(|c| c.tip_height()), 6, "the saved chain");
    assert!(!has_alarm(&node, "saved-state-discarded"));
    assert!(!has_alarm(&node, "clock-behind"));
}

#[tokio::test]
async fn a_source_whose_tip_never_connects_does_not_count_towards_synced() {
    let blocks = build_chain(12, 1);
    let honest = FakeSource::honest("honest", &blocks);
    let odd = FakeSource::honest("odd", &blocks);
    // A tip it can't serve a header for (like a local Esplora still syncing
    // below our checkpoint).
    let phantom = mine(&genesis().header, 1, vec![], 99, REGTEST_BITS).block_hash();
    odd.with(|s| s.tip_lie = Some(phantom));
    let (node, clock) = started_node(&[honest, odd.clone()], &blocks).await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 12);
    // Not even for the first half hour.
    assert!(!node.is_synced());
    clock.advance(LAG_SECS);
    node.tick().await;
    assert!(
        !node.is_synced(),
        "only one source showed a tip on our chain"
    );
    assert!(has_alarm(&node, "source-lagging:odd"));
    // Once its tip lands on our chain it counts again.
    odd.with(|s| s.tip_lie = None);
    node.tick().await;
    assert!(node.is_synced());
    assert!(!has_alarm(&node, "source-lagging:odd"));
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_longer_than_the_backoff_cap_is_honoured_up_to_an_hour() {
    use std::time::Duration;
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, _) = started_node(&[a.clone(), b, c], &blocks).await;
    for (retry_after, honoured) in [(3600, 3600), (7 * 24 * 3600, 3600)] {
        a.with(|s| {
            s.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(retry_after),
            })
        });
        node.tick().await;
        let calls = a.with(|s| s.calls);
        // Past our own backoff cap (600 s), well before what it asked for.
        tokio::time::advance(Duration::from_secs(601)).await;
        node.tick().await;
        assert_eq!(
            a.with(|s| s.calls),
            calls,
            "asked again before {retry_after} s"
        );
        assert_eq!(node.status()["sources"][0]["cooling"], true);
        tokio::time::advance(Duration::from_secs(honoured - 601)).await;
        node.tick().await;
        assert!(a.with(|s| s.calls) > calls, "back after {honoured} s");
    }
}

#[tokio::test(start_paused = true)]
async fn while_our_clock_looks_behind_a_long_retry_after_is_cut_to_the_backoff_cap() {
    use std::time::Duration;
    let blocks = build_chain(6, 1);
    let a = FakeSource::honest("a", &blocks[..=5]);
    let b = FakeSource::honest("b", &blocks[..=5]);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks[..=5]).await;
    // Our clock is five hours behind.
    clock.set(u64::from(blocks[6].header.time) - 5 * 3600);
    a.set_chain(&blocks);
    b.set_chain(&blocks);
    node.tick().await;
    assert!(has_alarm(&node, "clock-behind"));
    // An HTTP-date Retry-After a minute away, read against our clock.
    a.with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(5 * 3600 + 60),
        })
    });
    node.tick().await;
    let calls = a.with(|s| s.calls);
    tokio::time::advance(Duration::from_secs(11 * 60)).await;
    node.tick().await;
    assert!(a.with(|s| s.calls) > calls, "asked again after 10 minutes");
}

#[tokio::test]
async fn a_saved_chain_ahead_of_our_clock_asks_no_explorer_until_the_clock_catches_up() {
    let blocks = build_chain(6, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (first, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let saved = first.save_state().expect("ready, so there's state");
    let clock = Arc::new(ManualClock::new(clock_behind_block(&blocks[6])));
    let dyns: Vec<Arc<dyn Source>> = vec![a.clone(), b.clone()];
    // No pinned checkpoint: the saved one is proven again with the
    // explorers' help, but only once our own checks pass.
    let node = Node::new(settings(None), dyns, clock.clone());
    node.load_state(&saved).unwrap();
    assert!(node.start().await.is_err(), "waits for the clock");
    assert!(has_alarm(&node, "clock-behind"));
    let asked = |s: &FakeSource| {
        s.with(|st| {
            (
                st.tip_height_calls,
                st.hash_at_calls,
                st.header_calls,
                st.raw_block_calls,
            )
        })
    };
    let before = [asked(&a), asked(&b)];
    for _ in 0..3 {
        node.tick().await;
    }
    assert_eq!(
        [asked(&a), asked(&b)],
        before,
        "nothing asked again while the clock is behind"
    );
    assert!(!node.is_ready());
    clock.set(u64::from(blocks[6].header.time) + 60);
    node.tick().await;
    assert!(node.is_ready());
    assert_eq!(node.with_chain(|c| c.tip_height()), 6, "the saved chain");
    assert!(!has_alarm(&node, "saved-state-discarded"));
    assert!(!has_alarm(&node, "clock-behind"));
}

#[tokio::test]
async fn a_source_that_leaves_our_chain_is_flagged_as_off_it() {
    let blocks = build_chain(12, 1);
    let honest = FakeSource::honest("honest", &blocks);
    let odd = FakeSource::honest("odd", &blocks);
    let (node, clock) = started_node(&[honest, odd.clone()], &blocks).await;
    assert!(node.is_synced());
    // It followed us to 12, then switches to a tip it can't serve a header for.
    let phantom = mine(&genesis().header, 1, vec![], 99, REGTEST_BITS).block_hash();
    odd.with(|s| s.tip_lie = Some(phantom));
    node.tick().await;
    assert!(!node.is_synced());
    clock.advance(LAG_SECS);
    node.tick().await;
    let alarms = node.alarms();
    let lag = alarms
        .get("source-lagging:odd")
        .unwrap_or_else(|| panic!("{alarms:?}"));
    assert!(
        lag.message.contains("hasn't been on our chain"),
        "{}",
        lag.message
    );
}

#[tokio::test]
async fn the_clock_behind_warning_goes_when_the_sources_that_raised_it_stop_answering() {
    let blocks = build_chain(6, 1);
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks[..=5]));
    let (node, clock) = started_node(&sources, &blocks[..=5]).await;
    clock.set(clock_behind_block(&blocks[6]));
    for s in &sources {
        s.set_chain(&blocks);
    }
    node.tick().await;
    assert!(has_alarm(&node, "clock-behind"));
    // NTP fixes our clock just as a and b stop answering (Tor circuits down).
    clock.set(u64::from(blocks[6].header.time) + 60);
    for s in &sources[..2] {
        s.with(|st| {
            st.fail_next
                .push_back(SourceError::Transport("circuit down".into()))
        });
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 6);
    assert!(
        !has_alarm(&node, "clock-behind"),
        "{:?}",
        node.alarms().get("clock-behind")
    );
}

// ---------- gettxout votes only from sources that can see our whole chain ----------

#[tokio::test(start_paused = true)]
async fn sources_behind_the_spend_cannot_vote_unspent() {
    let (mut blocks, funding) = chain_with_funding();
    let spender = spend(&funding, 0, 900_000, 5);
    blocks.push(mine(&blocks[5].header, 6, vec![spender], 1, REGTEST_BITS));
    extend(&mut blocks, 2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    // Stuck indexers: they can't see block 6, where the output was spent.
    a.with(|s| s.visible = 5);
    b.with(|s| s.visible = 5);
    let (node, _) = started_node(&[a, b, c], &blocks).await;
    assert_eq!(node.with_chain(|ch| ch.tip_height()), 8);
    // The one source that sees the spend is paused.
    dispatch(&node, "pausesource", &json!(["c"])).await.unwrap();
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none(),
        "sources whose tip is below the spend must not vote unspent"
    );
}

#[tokio::test(start_paused = true)]
async fn sources_one_block_behind_the_spend_cannot_vote_unspent() {
    let (mut blocks, funding) = chain_with_funding();
    let spender = spend(&funding, 0, 900_000, 5);
    // Mined privately at our tip: never in any explorer's mempool.
    blocks.push(mine(&blocks[5].header, 6, vec![spender], 1, REGTEST_BITS));
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    // A and B haven't polled block 6 yet.
    a.with(|s| s.visible = 5);
    b.with(|s| s.visible = 5);
    let (node, _) = started_node(&[a, b, c], &blocks).await;
    assert_eq!(node.with_chain(|ch| ch.tip_height()), 6);
    dispatch(&node, "pausesource", &json!(["c"])).await.unwrap();
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none(),
        "a source one block behind can't have seen a spend in our tip block"
    );
}

#[tokio::test]
async fn a_spender_that_vanished_from_the_mempool_is_not_a_lie() {
    let (blocks, funding) = chain_with_funding();
    // Replaced by RBF or evicted before we asked for it.
    let replaced = spend(&funding, 0, 900_000, 5);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| {
        s.outspend_lie.insert(
            (funding.compute_txid(), 0),
            Outspend {
                spent: true,
                txid: Some(replaced.compute_txid()),
                vin: Some(0),
            },
        )
    });
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !has_alarm(&node, "source-bad:a"),
        "a spender we can't fetch is no proof of a lie"
    );
}

#[tokio::test]
async fn a_voter_caught_lying_in_the_same_call_does_not_count() {
    let (blocks, funding) = chain_with_funding();
    let other = blocks[1].txdata[0].clone();
    let mut saw_liar_first = false;
    for liar_first in [true, false] {
        let liar = FakeSource::honest("liar", &blocks);
        // Bytes that don't hash to the funding txid.
        liar.with(|s| s.raw_tx_override = Some(other.clone()));
        let h = FakeSource::honest("h", &blocks);
        let sources = if liar_first {
            [liar.clone(), h.clone()]
        } else {
            [h.clone(), liar.clone()]
        };
        let (node, _) = started_node(&sources, &blocks).await;
        let out = node.get_txout(funding.compute_txid(), 0).await.unwrap();
        if has_alarm(&node, "source-bad:liar") {
            saw_liar_first = true;
            assert!(out.is_none(), "only one usable unspent voter is left");
        }
    }
    assert!(saw_liar_first, "one of the two orders asks the liar first");
}

#[tokio::test]
async fn a_current_source_that_fails_its_outspend_makes_gettxout_null() {
    let (blocks, funding) = chain_with_funding();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, _) = started_node(&[a, b, c.clone()], &blocks).await;
    // A Tor hiccup: c might have known of a spend the other two missed.
    c.with(|s| {
        s.fail_next
            .push_back(SourceError::Transport("circuit".into()))
    });
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_source_whose_tip_we_cannot_place_cannot_vote_unspent() {
    let (blocks, funding) = chain_with_funding();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, _) = started_node(&[a, b, c.clone()], &blocks).await;
    dispatch(&node, "pausesource", &json!(["b"])).await.unwrap();
    // C moves to a block whose header it won't serve: a spend could be in it.
    let unknown = fork(&blocks, 5, 1, 9)[6].block_hash();
    c.with(|s| s.tip_lie = Some(unknown));
    node.tick().await;
    assert!(!has_alarm(&node, "source-bad:c"));
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_source_left_on_the_losing_branch_cannot_vote_unspent() {
    let (blocks, funding) = chain_with_funding();
    let losing = fork(&blocks, 5, 1, 9);
    let mut winning = blocks.clone();
    let spender = spend(&funding, 0, 900_000, 5);
    winning.push(mine(&blocks[5].header, 6, vec![spender], 1, REGTEST_BITS));
    extend(&mut winning, 1, 1);
    let a = FakeSource::honest("a", &losing);
    let b = FakeSource::honest("b", &losing);
    let c = FakeSource::honest("c", &losing);
    let (node, _) = started_node(&[a, b, c.clone()], &losing).await;
    // C sees the branch with the spend, and it has more work.
    c.set_chain(&winning);
    node.tick().await;
    assert_eq!(node.with_chain(|ch| ch.tip_hash()), winning[7].block_hash());
    // A and B, one block behind on the losing side, never saw the spend.
    dispatch(&node, "pausesource", &json!(["c"])).await.unwrap();
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_current_source_cooling_off_makes_gettxout_null() {
    let (blocks, funding) = chain_with_funding();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let (node, _) = started_node(&[a, b, c.clone()], &blocks).await;
    c.with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(60),
        })
    });
    node.tick().await;
    assert_eq!(node.status()["sources"][2]["cooling"], true);
    let before = c.with(|s| s.calls);
    // Decided: fail closed. We didn't ask C, and it might know of a spend.
    assert!(
        node.get_txout(funding.compute_txid(), 0)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(c.with(|s| s.calls), before, "Retry-After is honoured");
}

#[tokio::test]
async fn a_source_that_keeps_naming_spenders_it_does_not_have_is_marked_bad() {
    let (blocks, funding) = chain_with_funding();
    let invented = spend(&funding, 0, 900_000, 5);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    a.with(|s| {
        s.outspend_lie.insert(
            (funding.compute_txid(), 0),
            Outspend {
                spent: true,
                txid: Some(invented.compute_txid()),
                vin: Some(0),
            },
        )
    });
    let (node, _) = started_node(&[a.clone(), b, c], &blocks).await;
    let txout = || async { node.get_txout(funding.compute_txid(), 0).await.unwrap() };
    // One strike short, then a spender it does have: the count starts again.
    for _ in 1..UNKNOWN_SPENDER_STRIKES {
        assert!(txout().await.is_none());
    }
    a.with(|s| s.mempool.insert(invented.compute_txid(), invented.clone()));
    assert!(txout().await.is_none());
    a.with(|s| s.mempool.remove(&invented.compute_txid()));
    for round in 1..=UNKNOWN_SPENDER_STRIKES {
        assert!(txout().await.is_none());
        assert_eq!(
            has_alarm(&node, "source-bad:a"),
            round == UNKNOWN_SPENDER_STRIKES,
            "round {round}"
        );
    }
    // Quarantined, A no longer vetoes: B and C agree it's unspent.
    assert!(txout().await.is_some());
}

#[tokio::test(start_paused = true)]
async fn two_sources_serving_the_same_unreadable_block_blame_nobody_and_raise_the_alarm() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    for source in &sources {
        source.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    }
    let (node, _) = started_node(&sources, &blocks).await;
    let Err(err) = node.get_block(hash).await else {
        panic!("unreadable block was accepted");
    };
    assert!(err.message.contains("no source blamed for them"));
    assert!(!has_alarm(&node, "source-bad:"));
    let alarms = node.alarms();
    let alarm = &alarms["undecodable-block"];
    assert_eq!(alarm.level, trust_issues::node::AlarmLevel::Warning);
    assert!(alarm.message.contains(&hash.to_string()));
    assert!(alarm.message.contains("2 sources"));
    assert!(alarm.message.contains("the same bytes"));
    assert!(alarm.message.contains("rules may be newer"));
    assert!(alarm.message.contains("Trust Issues"));
    assert!(node.status()["alarms"].as_array().unwrap().iter().any(|a| {
        a["code"] == "undecodable-block"
            && a["level"] == "warning"
            && a["message"] == alarm.message.as_str()
    }));
    let info = dispatch(&node, "getblockchaininfo", &json!([]))
        .await
        .unwrap();
    assert!(info["warnings"].as_str().unwrap().contains(&alarm.message));
}

#[tokio::test]
async fn one_source_alone_serving_an_unreadable_block_is_not_banned() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    b.with(|s| s.withheld_blocks.insert(hash));
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert!(node.get_block(hash).await.is_err());
    assert!(
        node.alarms()["undecodable-block"]
            .message
            .contains("1 source")
    );
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_copy_is_not_blamed_when_another_block_is_tampered_with() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.raw_block_bytes.insert(hash, vec![1, 2, 3]));
    b.with(|s| s.tamper_blocks = true);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let Err(err) = node.get_block(hash).await else {
        panic!("block was accepted");
    };
    assert!(has_alarm(&node, "source-bad:b"));
    assert!(!has_alarm(&node, "source-bad:a"));
    assert!(
        node.alarms()["undecodable-block"]
            .message
            .contains("for the unreadable copies")
    );
    assert!(
        err.message
            .contains("unreadable copies, no source blamed for them")
    );
}

#[tokio::test]
async fn unreadable_blocks_that_differ_between_sources_blame_nobody() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    b.with(|s| s.raw_block_bytes.insert(hash, vec![1, 2, 3]));
    let (node, _) = started_node(&[a, b], &blocks).await;
    assert!(node.get_block(hash).await.is_err());
    assert!(
        node.alarms()["undecodable-block"]
            .message
            .contains("different bytes")
    );
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test]
async fn an_unreadable_block_beside_a_proven_copy_bans_only_its_source() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let mut saw_a_first = false;
    for reverse in [false, true] {
        let a = FakeSource::honest("a", &blocks);
        let b = FakeSource::honest("b", &blocks);
        a.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
        let mut sources = [a.clone(), b];
        if reverse {
            sources.reverse();
        }
        let (node, _) = started_node(&sources, &blocks).await;
        let raw = node.get_block(hash).await.unwrap();
        assert!(*raw == bitcoin::consensus::serialize(&blocks[3]));
        assert!(!has_alarm(&node, "undecodable-block"));
        assert!(!has_alarm(&node, "source-bad:b"));
        if a.with(|s| s.raw_block_calls) != 0 {
            saw_a_first = true;
            let alarms = node.alarms();
            let reason = &alarms["source-bad:a"].message;
            assert!(reason.contains(&hash.to_string()));
            assert!(reason.contains("proven against our header"));
        } else {
            assert!(!has_alarm(&node, "source-bad:a"));
        }
    }
    assert!(saw_a_first, "one order must ask a before b");
}

#[tokio::test]
async fn a_proven_copy_in_a_later_lookup_blames_nobody_late() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    // In one order the second lookup encounters a's record before b's proof.
    for reverse in [false, true] {
        let a = FakeSource::honest("a", &blocks);
        let b = FakeSource::honest("b", &blocks);
        a.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
        b.with(|s| s.withheld_blocks.insert(hash));
        let mut sources = [a.clone(), b.clone()];
        if reverse {
            sources.reverse();
        }
        let (node, _) = started_node(&sources, &blocks).await;
        assert!(node.get_block(hash).await.is_err());
        assert!(has_alarm(&node, "undecodable-block"));
        assert!(!has_alarm(&node, "source-bad:"));
        b.with(|s| s.withheld_blocks.remove(&hash));
        let raw = node.get_block(hash).await.unwrap();
        assert!(*raw == bitcoin::consensus::serialize(&blocks[3]));
        assert_eq!(a.with(|s| s.raw_block_calls), 1);
        assert!(!has_alarm(&node, "undecodable-block"));
        assert!(!has_alarm(&node, "source-bad:"));
    }
}

#[tokio::test]
async fn an_unreadable_copy_never_lifts_another_ban() {
    let blocks = build_chain(3, 1);
    let tampered = blocks[2].block_hash();
    let hash = blocks[3].block_hash();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    a.with(|s| s.tamper_blocks = true);
    for source in [&b, &c] {
        source.with(|s| s.withheld_blocks.insert(tampered));
    }
    b.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    c.with(|s| s.withheld_blocks.insert(hash));
    let (node, _) = started_node(&[a, b, c.clone()], &blocks).await;
    assert!(node.get_block(tampered).await.is_err());
    let alarm = node.alarms()["source-bad:a"].clone();
    let reason = node.status()["sources"][0]["bad_reason"].clone();
    assert!(reason.as_str().unwrap().contains(&tampered.to_string()));
    let still_banned = || {
        let status = node.status();
        assert_eq!(status["sources"][0]["bad"], true);
        assert_eq!(status["sources"][0]["bad_reason"], reason);
        assert_eq!(node.alarms()["source-bad:a"], alarm);
        assert!(!has_alarm(&node, "source-bad:b"));
        assert!(!has_alarm(&node, "source-bad:c"));
    };
    assert!(node.get_block(hash).await.is_err());
    assert!(has_alarm(&node, "undecodable-block"));
    still_banned();
    c.with(|s| s.withheld_blocks.remove(&hash));
    assert!(node.get_block(hash).await.is_ok());
    assert!(!has_alarm(&node, "undecodable-block"));
    still_banned();
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_best_chain_block_still_warns_on_an_unchanged_tip() {
    let mut blocks = build_chain(5, 1);
    let hash = blocks[3].block_hash();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    for source in &sources {
        source.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    }
    let (node, _) = started_node(&sources, &blocks).await;
    assert!(node.get_block(hash).await.is_err());
    assert!(has_alarm(&node, "undecodable-block"));
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 5);
    assert!(has_alarm(&node, "undecodable-block"));

    extend(&mut blocks, 1, 1);
    for source in &sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 6);
    assert!(!has_alarm(&node, "undecodable-block"));
}

#[tokio::test(start_paused = true)]
async fn the_unreadable_block_alarm_clears_once_a_later_block_is_proven() {
    let mut blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    for source in &sources {
        source.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    }
    let (node, clock) = started_node(&sources, &blocks).await;
    assert!(node.get_block(hash).await.is_err());
    assert!(has_alarm(&node, "undecodable-block"));
    extend(&mut blocks, 1, 1);
    for source in &sources {
        source.set_chain(&blocks);
    }
    clock.advance(599);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), blocks[4].block_hash());
    assert!(!has_alarm(&node, "undecodable-block"));
    let downloads = || sources.each_ref().map(|s| s.with(|st| st.raw_block_calls));
    let before = downloads();
    assert!(node.get_block(hash).await.is_err());
    assert!(has_alarm(&node, "undecodable-block"));
    assert_eq!(downloads(), before);
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn transaction_refusals_cannot_evict_a_block_refusal() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let (node, _) = started_node(std::slice::from_ref(&a), &blocks).await;
    check_block_refusal_survives(&node, &a, &blocks[3], 0..1024).await;
}

#[tokio::test(start_paused = true)]
async fn expired_transaction_refusals_make_room_without_losing_a_fresh_block_refusal() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let (node, clock) = started_node(std::slice::from_ref(&a), &blocks).await;
    refuse_transactions(&node, &a, 0..1023).await;
    clock.advance(600);
    extend(&mut blocks, 1, 1);
    a.set_chain(&blocks);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 4);
    assert!(!has_alarm(&node, "undecodable-tx"));
    // Renew one expired refusal before adding new txids at capacity.
    check_block_refusal_survives(&node, &a, &blocks[4], 1022..1025).await;
    let calls = a.with(|s| s.raw_tx_calls);
    let renewed = bitcoin::Txid::hash(&1022_u32.to_le_bytes());
    assert!(node.get_raw_tx(renewed).await.is_err());
    assert_eq!(a.with(|s| s.raw_tx_calls), calls);
}

async fn refuse_transactions(node: &Node, source: &FakeSource, ids: std::ops::Range<u32>) {
    let expected = source.with(|s| s.raw_tx_calls) + ids.len();
    for n in ids {
        let txid = bitcoin::Txid::hash(&n.to_le_bytes());
        source.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
        assert!(node.get_raw_tx(txid).await.is_err());
    }
    assert_eq!(source.with(|s| s.raw_tx_calls), expected);
    assert!(has_alarm(node, "undecodable-tx"));
}

async fn check_block_refusal_survives(
    node: &Node,
    source: &FakeSource,
    block: &Block,
    ids: std::ops::Range<u32>,
) {
    let hash = block.block_hash();
    source.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(block)));
    assert!(node.get_block(hash).await.is_err());
    let alarm = node.alarms()["undecodable-block"].clone();
    let calls = source.with(|s| s.raw_block_calls);
    refuse_transactions(node, source, ids).await;
    assert_eq!(node.alarms()["undecodable-block"], alarm);
    assert!(node.get_block(hash).await.is_err());
    assert_eq!(source.with(|s| s.raw_block_calls), calls);
}

#[tokio::test]
async fn a_source_is_asked_once_for_a_body_it_already_served_unreadable() {
    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    b.with(|s| s.withheld_blocks.insert(hash));
    let (node, clock) = started_node(&[a.clone(), b], &blocks).await;
    assert!(node.get_block(hash).await.is_err());
    assert_eq!(a.with(|s| s.raw_block_calls), 1);
    clock.advance(599);
    for _ in 0..3 {
        node.tick().await;
        assert!(has_alarm(&node, "undecodable-block"));
        assert!(node.get_block(hash).await.is_err());
        assert_eq!(a.with(|s| s.raw_block_calls), 1);
    }
    a.with(|s| s.raw_block_bytes.remove(&hash));
    clock.advance(2);
    assert!(node.get_block(hash).await.is_ok());
    assert_eq!(a.with(|s| s.raw_block_calls), 2);
    assert!(!has_alarm(&node, "undecodable-block"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn a_late_unreadable_reply_returns_the_block_another_lookup_proved() {
    use std::time::Duration;

    let blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let [b, a] = ["b", "a"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&[b.clone(), a.clone()], &blocks).await;
    b.with(|s| s.withheld_blocks.insert(hash));
    a.with(|s| {
        s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3]));
        s.raw_block_delay = Some(Duration::from_secs(40));
    });
    let start = tokio::time::Instant::now();
    let mut first = std::pin::pin!(node.get_block(hash));
    assert!(futures::poll!(&mut first).is_pending());
    assert_eq!(b.with(|s| s.raw_block_calls), 1);
    assert_eq!(a.with(|s| s.raw_block_calls), 1);

    // Spend A's turn on a transaction so the next block lookup starts at B.
    node.get_raw_tx(blocks[1].txdata[0].compute_txid())
        .await
        .unwrap();
    b.with(|s| s.withheld_blocks.remove(&hash));
    let second = node.get_block(hash).await.unwrap();
    assert_eq!(start.elapsed(), trust_issues::node::IN_FLIGHT_WAIT);
    assert!(*second == bitcoin::consensus::serialize(&blocks[3]));
    assert!(Arc::ptr_eq(&first.await.unwrap(), &second));
    assert_eq!(start.elapsed(), Duration::from_secs(40));
    assert_eq!(b.with(|s| s.raw_block_calls), 2);
    assert_eq!(a.with(|s| s.raw_block_calls), 1);
    assert!(!has_alarm(&node, "undecodable-block"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn a_remembered_refusal_does_not_use_the_old_block_fallback() {
    let blocks = build_chain(5, 1);
    let hash = blocks[4].block_hash();
    // Try each rotation so one lookup starts with the stalled stream and
    // would give its one backup slot to the already unreadable source.
    for rotation in 0..3 {
        let [slow, unreadable, ready] =
            ["slow", "unreadable", "ready"].map(|name| FakeSource::honest(name, &blocks));
        let mut sources: Vec<Arc<dyn Source>> =
            vec![slow.clone(), unreadable.clone(), ready.clone()];
        sources.rotate_left(rotation);
        let node = Node::new(
            settings(Some((5, blocks[5].block_hash()))),
            sources,
            Arc::new(ManualClock::new(blocks[5].header.time.into())),
        );
        node.start().await.unwrap();
        unreadable.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[4])));
        for source in [&slow, &ready] {
            source.with(|s| s.withheld_blocks.insert(hash));
        }
        assert!(node.get_block(hash).await.is_err());
        assert!(has_alarm(&node, "undecodable-block"));
        slow.with(|s| {
            s.withheld_blocks.remove(&hash);
            s.raw_block_body_delay = Some(std::time::Duration::from_secs(600));
        });
        ready.with(|s| s.withheld_blocks.remove(&hash));
        let raw = node.get_block(hash).await.unwrap();
        assert!(*raw == bitcoin::consensus::serialize(&blocks[4]));
        assert_eq!(unreadable.with(|s| s.raw_block_calls), 1);
        assert!(!has_alarm(&node, "undecodable-block"));
        assert!(!has_alarm(&node, "source-bad:"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_remembered_refusal_during_get_tx_leaves_the_old_block_fallback_free() {
    use std::time::Duration;

    let (blocks, funding) = chain_with_funding();
    let hash = blocks[2].block_hash();
    let [a, b, c] = ["a", "b", "c"].map(|name| FakeSource::honest(name, &blocks[..=3]));
    let mut cfg = settings(Some((3, blocks[3].block_hash())));
    cfg.electrum_headers_from = Some(2);
    let node = Node::new(
        cfg,
        vec![a.clone(), b.clone(), c.clone()],
        Arc::new(ManualClock::new(blocks[3].header.time.into())),
    );
    node.start().await.unwrap();
    node.tick().await;
    assert!(node.with_chain(|chain| chain.walked_header(&hash).is_some()));

    // Only B can show where our broadcast was mined.
    let txid = node.broadcast(&tx_hex(&funding)).await.unwrap();
    b.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[2])));
    for source in [&a, &c] {
        source.with(|s| {
            s.withheld_blocks.insert(hash);
            s.missing_status = Some(txid);
        });
    }
    assert!(node.get_block(hash).await.is_err());
    assert!(has_alarm(&node, "undecodable-block"));
    a.with(|s| {
        s.withheld_blocks.remove(&hash);
        s.raw_block_body_delay = Some(Duration::from_secs(600));
    });
    c.with(|s| s.withheld_blocks.remove(&hash));

    // The checkpoint, the walk and the refusal rotated back to A.
    let start = tokio::time::Instant::now();
    let mut old = std::pin::pin!(node.get_block(hash));
    assert!(futures::poll!(&mut old).is_pending());
    let calls = || [&a, &b, &c].map(|source| source.with(|s| s.raw_block_calls));
    assert_eq!(calls(), [2, 1, 1]);
    assert!(node.get_tx(txid).await.is_err());
    assert_eq!(start.elapsed(), trust_issues::node::IN_FLIGHT_WAIT);
    assert_eq!(b.with(|s| s.merkle_calls), 1);
    assert_eq!(calls(), [2, 1, 1]);

    let raw = old.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(calls(), [2, 1, 2]);
    assert!(*raw == bitcoin::consensus::serialize(&blocks[2]));
    assert!(!has_alarm(&node, "undecodable-block"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn getmempoolentry_retries_an_unreadable_transaction_instead_of_reporting_absence() {
    let blocks = build_chain(3, 1);
    let sources = ["a", "b", "c"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = tx.compute_txid();
    sources[0].with(|s| {
        s.mempool.insert(txid, tx);
        s.raw_tx_bytes.insert(txid, vec![1, 2, 3]);
    });
    for _ in 0..2 {
        let error = node.mempool_entry(txid).await.unwrap_err();
        assert_eq!(error.code, trust_issues::node::RPC_MISC_ERROR);
        assert!(error.message.contains("try again"));
        assert!(has_alarm(&node, "undecodable-tx"));
        assert!(!has_alarm(&node, "source-bad:"));
    }
    assert_eq!(sources[0].with(|s| s.raw_tx_calls), 1);

    // The outstanding warning says nothing about a different transaction.
    let unknown = spend(&blocks[1].txdata[0], 0, 3000, 8).compute_txid();
    let error = node.mempool_entry(unknown).await.unwrap_err();
    assert_eq!(error.code, trust_issues::node::RPC_NOT_FOUND);
    assert_eq!(error.message, "Transaction not in mempool");
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_saved_tip_warns_until_its_work_is_exceeded() {
    let mut blocks = build_chain(3, 1);
    let hash = blocks[3].block_hash();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (original, clock) = started_node(&sources, &blocks).await;
    assert_eq!(original.with_chain(|c| c.tip_hash()), hash);
    let saved = original.save_state().unwrap();
    for source in &sources {
        source.set_chain(&blocks[..=1]);
        source.with(|s| s.raw_block_bytes.insert(hash, unreadable_block(&blocks[3])));
    }
    let node = Node::new(
        settings(Some((0, genesis().block_hash()))),
        vec![sources[0].clone(), sources[1].clone()],
        clock,
    );
    node.load_state(&saved).unwrap();
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 1);
    assert!(
        node.alarms()["undecodable-block"]
            .message
            .contains(&hash.to_string())
    );

    // Catching up to the saved headers alone proves no body on regtest.
    for source in &sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), hash);
    assert!(has_alarm(&node, "undecodable-block"));
    extend(&mut blocks, 1, 1);
    for source in &sources {
        source.set_chain(&blocks);
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), blocks[4].block_hash());
    assert!(!has_alarm(&node, "undecodable-block"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn finding_a_transaction_in_a_verified_block_clears_its_refusal() {
    let (blocks, funding) = chain_with_funding();
    let txid = funding.compute_txid();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    for source in &sources {
        source.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
    }
    let (node, clock) = started_node(&sources, &blocks).await;
    assert!(node.get_raw_tx(txid).await.is_err());
    assert!(has_alarm(&node, "undecodable-tx"));

    // The follow-up reads the block without first serving our pending copy.
    node.broadcast(&tx_hex(&funding)).await.unwrap();
    assert!(has_alarm(&node, "undecodable-tx"));
    clock.advance(trust_issues::node::BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(sources.iter().any(|s| s.with(|st| st.raw_block_calls > 0)));
    assert!(node.our_mempool().is_empty());
    assert!(!has_alarm(&node, "undecodable-tx"));
    assert!(!has_alarm(&node, "source-bad:"));
    let (tx, confirmation) = node.get_tx(txid).await.unwrap();
    assert!(tx == funding);
    assert_eq!(confirmation, Some((blocks[2].block_hash(), 2)));
}

#[tokio::test(start_paused = true)]
async fn a_body_confirmation_clears_our_broadcast_refusal_before_the_first_check() {
    let (blocks, funding) = chain_with_funding();
    let txid = funding.compute_txid();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    for source in &sources {
        source.with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
    }
    let (node, _) = started_node(&sources, &blocks).await;
    assert!(node.get_raw_tx(txid).await.is_err());
    assert!(has_alarm(&node, "undecodable-tx"));
    node.broadcast(&tx_hex(&funding)).await.unwrap();
    assert!(has_alarm(&node, "undecodable-tx"));

    // A transaction lookup would clear the refusal itself. Only fetch the block.
    node.get_block(blocks[2].block_hash()).await.unwrap();
    assert!(node.our_mempool().is_empty());
    assert!(!has_alarm(&node, "undecodable-tx"));
    assert!(!has_alarm(&node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn serving_our_pending_broadcast_clears_its_transaction_refusal() {
    let blocks = build_chain(3, 1);
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = tx.compute_txid();
    for verbose in [false, true] {
        let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
        sources[0].with(|s| s.raw_tx_bytes.insert(txid, vec![1, 2, 3]));
        let (node, _) = started_node(&sources, &blocks).await;
        assert!(node.get_raw_tx(txid).await.is_err());
        assert!(has_alarm(&node, "undecodable-tx"));
        node.broadcast(&tx_hex(&tx)).await.unwrap();
        if verbose {
            let (served, confirmation) = node.get_tx(txid).await.unwrap();
            assert!(served == tx);
            assert!(confirmation.is_none());
        } else {
            assert!(node.get_raw_tx(txid).await.unwrap() == tx);
        }
        assert!(!has_alarm(&node, "undecodable-tx"));
        assert!(!has_alarm(&node, "source-bad:"));
    }
}
