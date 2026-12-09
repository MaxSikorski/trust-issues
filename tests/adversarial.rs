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
