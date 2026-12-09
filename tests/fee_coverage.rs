//! Fee coverage and the proposed two-source rule on deterministic local data.
mod common;
#[path = "common/http.rs"]
mod http;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Block, Network, ScriptBuf, TxOut};
use common::*;
use serde_json::json;
use trust_issues::fees::{self, BlockSummary};
use trust_issues::node::{FEE_MAX_AGE_SECS, Node};
use trust_issues::rpc::{Auth, dispatch, router};
use trust_issues::source::SourceError;

#[test]
fn proposed_rule_handles_splits_and_preserves_other_source_counts() {
    for target in [1, 2, 6, 7, 12] {
        for (quotes, p75, expected) in [
            ([1., 3899.], Some(2.), 50.),
            ([3899., 1.], Some(2.), 50.),
            ([f64::EPSILON, 50.], None, 50.),
            ([1., 80.], Some(40.), 80.),
            ([1., 80.], Some(2.), 50.),
            ([40., 80.], None, 80.),
            ([40., 80.0001], None, 50.),
            ([1., 3899.], Some(200.), 100.),
            // Never below the lower quote: a high liar can't drag an honest 60 down.
            ([60., 121.], None, 60.),
            ([70., 3899.], Some(2.), 70.),
        ] {
            assert_eq!(
                fees::decision(&quotes, target, 1000., p75).proposed,
                Some(expected)
            );
            assert_eq!(
                fees::decision(&quotes, target, 12., p75).proposed,
                Some(12.)
            );
        }
        for quotes in [
            &[][..],
            &[0., -3., f64::INFINITY, f64::NAN],
            &[0.2, f64::NAN],
            &[1., 8., 100.],
            &[1., 2., 3., 50.],
        ] {
            assert_eq!(
                fees::decision(quotes, target, 1000., None).proposed,
                fees::aggregate(quotes, target, 1000.)
            );
        }
    }
}

#[test]
fn claimed_fee_observations_use_the_subsidy_and_full_weight() {
    for (network, interval) in [
        (Network::Signet, 210000),
        (Network::Regtest, 150),
        // Never reached through the config (it refuses these), but a status
        // read must not panic if a library caller builds such a node.
        (Network::Bitcoin, 210000),
        (Network::Testnet, 210000),
    ] {
        assert_eq!(fees::subsidy(network, interval - 1), 5_000_000_000);
        assert_eq!(fees::subsidy(network, interval), 2_500_000_000);
        assert_eq!(fees::subsidy(network, 64 * interval), 0);
        assert_eq!(fees::subsidy(network, 63 * interval), 0);
        assert_eq!(fees::subsidy(network, u32::MAX), 0);
        // Summaries built by hand can't overflow or divide by zero.
        let odd = BlockSummary {
            coinbase_sum: u64::MAX,
            weight: 0,
            nonempty: true,
        };
        assert_eq!(odd.observation(network, 1), 0.0);
        let huge = BlockSummary {
            coinbase_sum: u64::MAX,
            weight: 4,
            nonempty: true,
        };
        assert!(huge.observation(network, 1).is_finite());
    }
    let mut block = mine(
        &genesis().header,
        1,
        vec![spend(&genesis().txdata[0], 0, 100, 3)],
        2,
        REGTEST_BITS,
    );
    let reserved = [0; 32];
    block.txdata[0].input[0].witness.push(reserved);
    let mut extra = block.txdata[0].output[0].clone();
    extra.value = Amount::from_sat(10_000);
    block.txdata[0].output.push(extra);
    let commitment = Block::compute_witness_commitment(&block.witness_root().unwrap(), &reserved);
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend(commitment.to_byte_array());
    block.txdata[0].output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(script),
    });
    assert!(block.check_witness_commitment());
    let mut summary = BlockSummary::from_block(&block).unwrap();
    assert!(summary.nonempty);
    assert_eq!(summary.weight, block.weight().to_wu());
    assert_eq!(summary.coinbase_sum, 5_000_010_000);
    summary.weight = 4000;
    assert_eq!(summary.observation(Network::Regtest, 1), 10.);
    summary.coinbase_sum += 1;
    assert_eq!(summary.observation(Network::Regtest, 1), 10.001);
    block.txdata[0].output[0].value = Amount::from_sat(1);
    assert_eq!(
        BlockSummary::from_block(&block)
            .unwrap()
            .observation(Network::Regtest, 1),
        0.
    );
    block.txdata[0].output[0].value = Amount::MAX_MONEY;
    assert!(BlockSummary::from_block(&block).is_none());
    block.txdata[0].output[0].value = Amount::from_sat(u64::MAX);
    assert!(BlockSummary::from_block(&block).is_none());
}

#[test]
fn fee_band_requires_recent_positive_observations() {
    let now = 100_000;
    let sample = |excess: u64, nonempty| {
        Some(Some(BlockSummary {
            coinbase_sum: 5_000_000_000 + excess,
            weight: 4,
            nonempty,
        }))
    };
    let mut rows = vec![(1, now, sample(0, false)); 12];
    let band = |rows: &[_], tip| fees::band(Network::Regtest, now, tip, rows.iter().copied());
    assert_eq!(band(&rows, now).empty, 12);
    assert!(band(&rows, now).p75.is_none());
    for (i, row) in rows.iter_mut().take(6).enumerate() {
        row.2 = sample([1, 2, 3, 4, 5, 100000][i], true);
    }
    rows[6].2 = sample(0, true);
    rows[7].2 = None;
    rows[5].1 = now - 10800;
    let b = band(&rows, now - 5399);
    assert_eq!((b.positive, b.zero, b.empty, b.missing), (6, 1, 4, 1));
    assert_eq!((b.p25, b.p75), (Some(2.), Some(5.)));
    assert!(band(&rows, now - 5400).p75.is_none());
    assert!(band(&rows, now + 1).p75.is_none());
    for time in [now - 10801, now + 1] {
        rows[5].1 = time;
        let b = band(&rows, now);
        assert_eq!(b.positive, 5);
        assert!(b.p75.is_none());
    }
}

#[tokio::test]
async fn two_source_status_shows_the_proposal_while_rpc_serves_the_existing_fee() {
    let blocks = build_chain(2, 1);
    let sources = ["a", "b", "c"].map(|s| FakeSource::honest(s, &blocks));
    sources[0].with(|s| s.fees.insert(1, 1.));
    sources[1].with(|s| s.fees.insert(1, 3899.));
    let (node, clock) = started_node(&sources, &blocks).await;
    sources[2].with(|s| s.fees.clear());
    clock.advance(FEE_MAX_AGE_SECS);
    assert_eq!(node.refresh_fees().await, 2);
    assert!(!node.alarms().contains_key("fee-two-sources"));
    clock.advance(1);
    node.refresh_fees().await;
    let app = router(
        node.clone(),
        Auth {
            cookie_password: "fixture".into(),
            user: None,
            password: None,
        },
    );
    let (code, status) = http::request(
        &app,
        "/status",
        Some(&http::basic(b"__cookie__:fixture")),
        "",
    )
    .await;
    assert_eq!(code.as_u16(), 200);
    assert_eq!(
        status["fee_targets"]["1"],
        json!({"quotes":2,"low":1.,"high":3899.,"served":1000.,"proposed":50.})
    );
    assert_eq!(
        dispatch(&node, "estimatesmartfee", &json!([1]))
            .await
            .unwrap(),
        json!({"blocks":1,"feerate":0.01})
    );
    let warning = |code| {
        status["alarms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["code"] == code)
            .unwrap()["message"]
            .as_str()
            .unwrap()
    };
    assert!(warning("fee-two-sources").contains("1, 2, 3, 4, 5, 6"));
    assert!(
        warning("fee-disagreement")
            .contains("serving 1000 (two-source rule would serve 50, no fee band yet, so the 50 sat/vB policy floor)")
    );
    assert_eq!(status["fee_targets"].as_object().unwrap().len(), 5);
    for t in ["1", "2", "3", "6", "12"] {
        assert_eq!(status["fee_targets"][t]["quotes"], 2);
    }
    assert!(status["fee_band"].is_null());
    assert!(status["fee_band_reason"].is_string());
    // The two-source note is for /status only: LND and CLN read RPC warnings,
    // and a warning that is on most of the time teaches people to ignore them.
    let info = dispatch(&node, "getblockchaininfo", &json!([]))
        .await
        .unwrap();
    let rpc_warnings = info["warnings"].as_str().unwrap();
    assert!(!rpc_warnings.contains("two fee quotes"), "{rpc_warnings}");
    assert!(rpc_warnings.contains("differ by more than 2x"));
    sources[2].with(|s| s.fees.insert(1, 2.));
    node.refresh_fees().await;
    assert!(!node.alarms().contains_key("fee-two-sources"));
}

fn claimed_chain(n: u32, claim: bool) -> Vec<bitcoin::Block> {
    let mut blocks = vec![genesis()];
    for height in 1..=n {
        let prev = blocks.last().unwrap();
        let mut b = mine(
            &prev.header,
            height,
            vec![spend(&prev.txdata[0], 0, 100, 3)],
            1,
            REGTEST_BITS,
        );
        if claim {
            b.txdata[0].output[0].value += Amount::from_sat(10_000);
            b.header.merkle_root = b.compute_merkle_root().unwrap();
            while b.header.validate_pow(b.header.target()).is_err() {
                b.header.nonce += 1;
            }
        }
        blocks.push(b);
    }
    blocks
}

#[tokio::test]
async fn status_keeps_fee_warnings_until_the_next_poll() {
    let blocks = claimed_chain(7, true);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    a.with(|s| s.fees.insert(1, 1.0));
    b.with(|s| s.fees.insert(1, 80.0));
    let (node, clock) = started_node(&[a, b], &blocks).await;
    let warning = || {
        node.status()["alarms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["code"] == "fee-disagreement")
            .unwrap()
            .clone()
    };
    let initial = warning();
    for block in &blocks[1..] {
        node.get_block(block.block_hash()).await.unwrap();
    }
    clock.advance(1);
    assert_eq!(node.status()["fee_targets"]["1"]["proposed"], 80.0);
    assert_eq!(warning(), initial);
    assert!(
        node.alarms()["fee-disagreement"]
            .message
            .contains("no fee band yet")
    );
    node.poll_round().await;
    let updated = warning();
    assert!(
        updated["message"]
            .as_str()
            .unwrap()
            .contains("fee band P75")
    );
    assert_eq!(updated["since"], initial["since"]);
}

#[tokio::test]
async fn a_verified_body_without_a_fee_summary_is_not_missing() {
    let mut blocks = claimed_chain(1, true);
    let block = &mut blocks[1];
    block.txdata[0].output[0].value = Amount::from_sat(u64::MAX);
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    let source = FakeSource::honest("a", &blocks);
    let (node, _) = started_node(&[source], &blocks).await;
    let counts = || node.status()["fee_band_counts"].clone();
    assert_eq!(counts()["missing"], 1);
    node.get_block(blocks[1].block_hash()).await.unwrap();
    assert_eq!(counts()["missing"], 0);
    assert_eq!(counts()["unsummarized"], 1);
    assert_eq!(counts()["positive"], 0);
}

#[tokio::test]
async fn fee_sampling_has_the_same_request_budget_with_and_without_a_band() {
    let mut runs = Vec::new();
    for claim in [false, true] {
        let blocks = claimed_chain(13, claim);
        let sources = ["a", "b"].map(|s| FakeSource::honest(s, &blocks));
        let counts = || sources.each_ref().map(|s| s.with(|st| st.calls));
        let (node, clock) = started_node(&sources, &blocks).await;
        let mut costs = vec![counts()];
        assert_eq!(node.status()["fee_band_counts"]["missing"], 12);
        for block in &blocks[1..] {
            let before = counts().iter().sum::<usize>();
            node.get_block(block.block_hash()).await.unwrap();
            assert_eq!(counts().iter().sum::<usize>(), before + 1);
            node.get_block(block.block_hash()).await.unwrap();
            assert_eq!(counts().iter().sum::<usize>(), before + 1);
        }
        assert_eq!(
            sources
                .iter()
                .map(|s| s.with(|st| st.raw_block_calls))
                .sum::<usize>(),
            13
        );
        costs.push(counts());
        let status = node.status();
        assert_eq!(status["fee_band"].is_object(), claim);
        assert_eq!(
            status["fee_band_counts"][if claim { "positive" } else { "zero" }],
            12
        );
        for _ in 0..3 {
            dispatch(&node, "estimatesmartfee", &json!([2]))
                .await
                .unwrap();
            node.status();
        }
        assert_eq!(counts(), *costs.last().unwrap());
        sources[0].with(|st| {
            st.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(60),
            })
        });
        assert_eq!(node.refresh_fees().await, 1);
        assert_eq!(
            counts().iter().sum::<usize>(),
            costs.last().unwrap().iter().sum::<usize>() + 2
        );
        costs.push(counts());
        let restored = Node::new(
            settings(Some((0, genesis().block_hash()))),
            vec![sources[0].clone(), sources[1].clone()],
            clock,
        );
        restored.load_state(&node.save_state().unwrap()).unwrap();
        restored.tick().await;
        costs.push(counts());
        let status = restored.status();
        assert!(status["fee_band"].is_null());
        assert_eq!(status["fee_band_counts"]["missing"], 11);
        assert_eq!(
            status["fee_band_counts"][if claim { "positive" } else { "zero" }],
            1
        );
        runs.push(costs);
    }
    assert_eq!(runs[0], runs[1]);
    // Same fake-source counters measured at efe6353, before summaries existed.
    assert_eq!(runs[0], [[18, 3], [25, 9], [26, 10], [30, 13]]);
}

#[tokio::test]
async fn only_verified_bodies_on_the_current_best_branch_contribute() {
    let blocks = claimed_chain(7, true);
    let mut side = fork(&blocks, 1, 5, 2);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &side);
    a.with(|s| s.fees.insert(1, 1.0));
    b.with(|s| s.fees.insert(1, 80.0));
    let (node, clock) = started_node(&[a, b.clone()], &blocks).await;
    for block in blocks[1..].iter().chain(&side[2..]) {
        node.get_block(block.block_hash()).await.unwrap();
    }
    node.poll_round().await;
    assert_eq!(node.status()["fee_band_counts"]["positive"], 7);
    let status = node.status();
    assert_eq!(status["fee_targets"]["1"]["proposed"], 80.0);
    assert!(
        node.alarms()["fee-disagreement"]
            .message
            .contains("would serve 80, fee band P75")
    );
    clock.set(u64::from(blocks[7].header.time) + 5400);
    assert_eq!(node.status()["fee_targets"]["1"]["proposed"], 50.0);
    node.poll_round().await;
    assert!(
        node.alarms()["fee-disagreement"]
            .message
            .contains("would serve 50, no fee band")
    );
    extend(&mut side, 2, 2);
    clock.set(u64::from(side[8].header.time) + 60);
    b.set_chain(&side);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), side[8].block_hash());
    let s = node.status();
    assert_eq!(
        s["fee_band_counts"],
        json!({"positive":1,"zero":0,"empty":5,"missing":2,"unsummarized":0})
    );
    assert!(s["fee_band"].is_null());
    assert_eq!(s["fee_targets"]["1"]["proposed"], 50.0);
}

#[tokio::test]
async fn a_split_only_at_long_targets_raises_no_disagreement_alarm() {
    let blocks = build_chain(2, 1);
    let sources = ["a", "b", "c"].map(|s| FakeSource::honest(s, &blocks));
    for (s, slow) in sources.iter().zip([1., 3., 9.]) {
        s.with(|st| {
            st.fees.insert(1, 10.);
            st.fees.insert(144, slow);
        });
    }
    let (node, _) = started_node(&sources, &blocks).await;
    node.refresh_fees().await;
    assert!(!node.alarms().contains_key("fee-disagreement"));
}

#[tokio::test]
async fn quotes_below_the_relay_floor_dont_raise_a_disagreement() {
    let blocks = build_chain(2, 1);
    let sources = ["a", "b", "c"].map(|s| FakeSource::honest(s, &blocks));
    for (s, q) in sources.iter().zip([0.25, 1., 1.]) {
        s.with(|st| st.fees.values_mut().for_each(|v| *v = q));
    }
    let (node, _) = started_node(&sources, &blocks).await;
    node.refresh_fees().await;
    assert_eq!(node.estimate_fee(2), Some(1.0));
    assert!(!node.alarms().contains_key("fee-disagreement"));
}
