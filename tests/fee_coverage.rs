//! Fee coverage, band proposals and warnings on deterministic local data.
mod common;
#[path = "common/http.rs"]
mod http;

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Block, Network, ScriptBuf, TxOut};
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;
use trust_issues::fees::{self, BlockSummary};
use trust_issues::node::{FEE_MAX_AGE_SECS, ManualClock, Node};
use trust_issues::rpc::{Auth, dispatch, router};
use trust_issues::source::SourceError;

#[test]
fn served_fees_never_depend_on_the_band() {
    for quotes in [
        &[][..],
        &[0., -1., f64::NAN, f64::INFINITY],
        &[0.2],
        &[1e300],
        &[1., 3899.],
        &[1., 1000., 1000.],
        &[1., 8., 1e300],
        &[1., 2., 3., 50.],
        &[0., 1e300, f64::NAN, 8., -1., f64::INFINITY, 1.],
    ] {
        for target in [1, 2, 3, 6, 7, 12, 144] {
            let expected = fees::aggregate(quotes, target, 1000.);
            for p75 in [None, Some(0.001), Some(41.), Some(5000.)] {
                assert_eq!(
                    fees::decision(quotes, target, 1000., p75).served,
                    expected,
                    "{quotes:?}, target {target}, P75 {p75:?}"
                );
            }
        }
    }
}

#[test]
fn proposed_caps_every_target_and_source_count() {
    for target in [1, 2, 3, 6, 7, 12, 144] {
        let urgent = target <= 6;
        let decision = |quotes: &[f64], ceiling, p75| {
            let d = fees::decision(quotes, target, ceiling, p75);
            assert!(d.proposed <= d.served, "{d:?}");
            d
        };
        for (p75, expected) in [
            (Some(41.), if urgent { 82. } else { 50. }),
            (Some(200.), if urgent { 400. } else { 200. }),
            (None, 50.),
        ] {
            let d = decision(&[1., 1000., 1000.], 1000., p75);
            assert_eq!(d.served, Some(1000.));
            assert_eq!(d.proposed, Some(expected));
            assert_eq!(decision(&[1., 1000., 1000.], 12., p75).proposed, Some(12.));
        }
        for (quotes, p75, expected) in [
            ([1., 3899.], None, 50.),
            ([1., 3899.], Some(2.), 50.),
            ([3899., 1.], Some(2.), 50.),
            ([f64::EPSILON, 50.], None, 50.),
            ([1., 80.], Some(40.), if urgent { 80. } else { 50. }),
            ([1., 80.], Some(2.), 50.),
            ([40., 80.], None, 50.),
            ([40., 80.0001], None, 50.),
            ([1., 3899.], Some(200.), if urgent { 400. } else { 200. }),
            // Never below the lower quote: a high liar can't drag an honest 60 down.
            ([60., 121.], None, 60.),
            ([70., 3899.], Some(2.), 70.),
        ] {
            assert_eq!(decision(&quotes, 1000., p75).proposed, Some(expected));
            assert_eq!(decision(&quotes, 12., p75).proposed, Some(12.));
        }
        assert_eq!(decision(&[200.; 3], 1000., Some(41.)).proposed, Some(200.));
        assert_eq!(decision(&[0.2], 1000., Some(0.001)).proposed, Some(1.));
        assert_eq!(
            decision(&[1., 200., 300., 400.], 1000., None).proposed,
            Some(50.)
        );
        assert_eq!(decision(&[], 1000., Some(41.)).proposed, None);
        for quotes in [
            &[][..],
            &[0., -3., f64::INFINITY, f64::NAN],
            &[0.2, f64::NAN],
            &[1., 8., 100.],
            &[1., 2., 3., 50.],
        ] {
            assert_eq!(
                decision(quotes, 1000., None).proposed,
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
    assert!(warning("fee-disagreement").contains(
        "serving 1000 (band cap would serve 50, no fee band yet, so the 50 sat/vB policy floor)"
    ));
    assert_eq!(status["fee_targets"].as_object().unwrap().len(), 6);
    for t in ["1", "2", "3", "6", "12", "144"] {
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
    claimed_chain_with(n, if claim { 10_000 } else { 0 })
}

fn claimed_chain_with(n: u32, sats: u64) -> Vec<bitcoin::Block> {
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
        if sats > 0 {
            b.txdata[0].output[0].value += Amount::from_sat(sats);
            b.header.merkle_root = b.compute_merkle_root().unwrap();
            while b.header.validate_pow(b.header.target()).is_err() {
                b.header.nonce += 1;
            }
        }
        blocks.push(b);
    }
    blocks
}

fn set_fee(source: &FakeSource, quote: f64) {
    source.with(|s| s.fees.values_mut().for_each(|v| *v = quote));
}

fn fee_sources(blocks: &[Block], quotes: [f64; 3]) -> [Arc<FakeSource>; 3] {
    let sources = ["a", "b", "c"].map(|name| FakeSource::honest(name, blocks));
    for (source, quote) in sources.iter().zip(quotes) {
        set_fee(source, quote);
    }
    sources
}

async fn started_node_with_ceiling(
    [a, b]: &[Arc<FakeSource>; 2],
    blocks: &[Block],
    ceiling: f64,
) -> Node {
    let mut cfg = settings(Some((0, genesis().block_hash())));
    cfg.fee_ceiling_sat_vb = ceiling;
    let now = u64::from(blocks.last().unwrap().header.time) + 60;
    let clock = Arc::new(ManualClock::new(now));
    let node = Node::new(cfg, vec![a.clone(), b.clone()], clock);
    node.poll_round().await;
    node
}

async fn load_fee_band(node: &Node, blocks: &[Block]) {
    for block in &blocks[1..] {
        node.get_block(block.block_hash()).await.unwrap();
    }
    node.poll_round().await;
    assert!(node.status()["fee_band"]["p75"].is_number());
}

fn fee_warning<'a>(status: &'a Value, code: &str) -> &'a str {
    status["alarms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["code"] == code)
        .unwrap_or_else(|| panic!("missing {code}"))["message"]
        .as_str()
        .unwrap()
}

#[tokio::test]
async fn status_shows_proposals_for_six_targets_while_rpc_serves_the_ceiling() {
    let blocks = claimed_chain(7, true);
    let sources = fee_sources(&blocks, [1., 1999.6, 1999.6]);
    let (node, clock) = started_node(&sources, &blocks).await;
    load_fee_band(&node, &blocks).await;
    let status = node.status();
    let p75 = status["fee_band"]["p75"].as_f64().unwrap();
    assert_eq!(status["fee_targets"].as_object().unwrap().len(), 6);
    for target in [1, 2, 3, 6, 12, 144] {
        let row = &status["fee_targets"][target.to_string()];
        let cap = if target <= 6 { 2. * p75 } else { p75 };
        assert_eq!(row["proposed"], cap.max(50.));
        assert_eq!(row["served"], 1000.);
        assert_eq!(
            dispatch(&node, "estimatesmartfee", &json!([target]))
                .await
                .unwrap(),
            json!({"blocks":target,"feerate":0.01})
        );
    }
    assert_eq!(
        status["fee_estimates_sat_vb"],
        json!({"2":1000.,"6":1000.,"12":1000.,"144":1000.})
    );

    clock.set(u64::from(blocks[7].header.time) + 5400);
    let expired = node.status();
    assert!(expired["fee_band"].is_null());
    for target in ["1", "2", "3", "6", "12", "144"] {
        assert_eq!(expired["fee_targets"][target]["proposed"], 50.);
        assert_eq!(expired["fee_targets"][target]["served"], 1000.);
    }
    assert_eq!(
        fee_warning(&expired, "fee-ceiling"),
        fee_warning(&status, "fee-ceiling")
    );
}

#[tokio::test]
async fn the_ceiling_alarm_needs_two_quotes_at_the_ceiling_and_is_status_only() {
    let blocks = build_chain(2, 1);
    let sources = fee_sources(&blocks, [1., 5., 5.]);
    sources[2].with(|s| {
        s.fees.insert(2, 1999.6);
    });
    let (node, clock) = started_node(&sources, &blocks).await;
    node.refresh_fees().await;
    assert!(!node.alarms().contains_key("fee-ceiling"));
    sources[1].with(|s| s.fees.insert(2, f64::INFINITY));
    node.refresh_fees().await;
    assert_eq!(node.status()["fee_targets"]["2"]["quotes"], 2);
    assert!(!node.alarms().contains_key("fee-ceiling"));

    sources[1].with(|s| s.fees.insert(2, 1000.));
    node.refresh_fees().await;
    let alarms = node.alarms();
    let alarm = &alarms["fee-ceiling"];
    let status = node.status();
    let message = fee_warning(&status, "fee-ceiling");
    assert_eq!(message, alarm.message);
    assert!(message.contains("for 2 blocks"));
    assert!(message.contains("2 of 3 sources"));
    assert!(message.contains("1000 sat/vB ceiling"));
    assert!(message.contains("serving 1000 (band cap would serve 50, no fee band yet"));
    for method in ["getblockchaininfo", "getnetworkinfo", "getmininginfo"] {
        let info = dispatch(&node, method, &json!([])).await.unwrap();
        let warnings = info["warnings"].as_str().unwrap();
        assert!(!warnings.contains(message), "{method}: {warnings}");
        assert!(warnings.contains(fee_warning(&status, "fee-disagreement")));
    }

    clock.advance(60);
    sources[1].with(|s| s.fees.insert(1, 1000.));
    sources[2].with(|s| s.fees.insert(1, 1999.6));
    node.refresh_fees().await;
    let updated = node.alarms();
    assert_eq!(updated["fee-ceiling"].since, alarm.since);
    assert!(updated["fee-ceiling"].message.contains("for 1 blocks"));
    set_fee(&sources[1], 5.);
    node.refresh_fees().await;
    assert!(!node.alarms().contains_key("fee-ceiling"));

    set_fee(&sources[1], 1000.);
    node.refresh_fees().await;
    assert!(node.alarms().contains_key("fee-ceiling"));
    sources[1].with(|s| s.fees.clear());
    clock.advance(FEE_MAX_AGE_SECS + 1);
    node.refresh_fees().await;
    assert_eq!(node.status()["fee_targets"]["1"]["quotes"], 2);
    assert!(!node.alarms().contains_key("fee-ceiling"));

    for source in &sources[1..] {
        source.with(|s| s.fees = [(1, 5.), (144, 1000.)].into());
    }
    node.refresh_fees().await;
    assert_eq!(node.status()["fee_targets"]["144"]["served"], 1000.);
    assert!(!node.alarms().contains_key("fee-ceiling"));
    // With no faster entry, pick also uses the 144-block quote for urgent targets.
    for source in &sources[1..] {
        source.with(|s| s.fees.remove(&1));
    }
    node.refresh_fees().await;
    assert!(node.alarms().contains_key("fee-ceiling"));
}

#[tokio::test]
async fn agreement_at_the_configured_fee_ceiling_is_status_only() {
    let blocks = build_chain(2, 1);
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    for source in &sources {
        set_fee(source, 12.);
    }
    let node = started_node_with_ceiling(&sources, &blocks, 12.).await;
    let status = node.status();
    let message = fee_warning(&status, "fee-ceiling");
    assert!(message.contains("2 of 2 sources"), "{message}");
    assert!(message.contains("12 sat/vB ceiling"), "{message}");
    assert_eq!(status["fee_targets"]["1"]["served"], 12.);
    assert_eq!(status["fee_targets"]["1"]["proposed"], 12.);
    let alarms = node.alarms();
    assert!(alarms.contains_key("fee-two-sources"));
    assert!(!alarms.contains_key("fee-disagreement"));
    for method in ["getblockchaininfo", "getnetworkinfo", "getmininginfo"] {
        let info = dispatch(&node, method, &json!([])).await.unwrap();
        assert_eq!(info["warnings"], "", "{method}");
    }

    set_fee(&sources[1], 11.9);
    node.refresh_fees().await;
    assert!(!node.alarms().contains_key("fee-ceiling"));
}

#[tokio::test]
async fn fee_warning_text_is_rounded_to_one_decimal() {
    // Each block is 250 vB, so P75 is 37.336 and the urgent cap is 74.672.
    let blocks = claimed_chain_with(7, 9_334);
    let sources = fee_sources(&blocks, [1.23456, 3899.05, 3899.05]);
    let (node, _) = started_node(&sources, &blocks).await;
    load_fee_band(&node, &blocks).await;
    for (high, expected) in [
        (3899.05, "highest 3899.1"),
        (999999999999999.5, "highest 999999999999999.5"),
        (1e300, "highest 1e300"),
    ] {
        set_fee(&sources[2], high);
        node.refresh_fees().await;
        let status = node.status();
        let disagreement = fee_warning(&status, "fee-disagreement");
        let ceiling = fee_warning(&status, "fee-ceiling");
        let info = dispatch(&node, "getblockchaininfo", &json!([]))
            .await
            .unwrap();
        let warnings = info["warnings"].as_str().unwrap();
        assert!(warnings.contains(disagreement));
        assert!(!warnings.contains(ceiling));
        for text in [disagreement, ceiling, warnings] {
            assert!(text.len() < 400, "{text}");
            assert!(text.contains("lowest 1.2"), "{text}");
            assert!(text.contains(expected), "{text}");
            assert!(
                text.contains("serving 1000 (band cap would serve 74.7, fee band P75 37.3 sat/vB)"),
                "{text}"
            );
            for suffix in text.split('.').skip(1) {
                let digits = suffix.bytes().take_while(u8::is_ascii_digit).count();
                assert!(digits <= 1 && !suffix.starts_with('0'), "{text}");
            }
        }
    }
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

#[tokio::test]
async fn fee_disagreement_shows_quotes_after_the_relay_floor() {
    let blocks = build_chain(2, 1);
    let sources = fee_sources(&blocks, [0.04, 3., 3.]);
    let (node, _) = started_node(&sources, &blocks).await;
    node.refresh_fees().await;
    let status = node.status();
    let message = fee_warning(&status, "fee-disagreement");
    assert!(message.contains("lowest 1, highest 3 sat/vB"), "{message}");
    assert!(!message.contains("lowest 0,"), "{message}");
    let info = dispatch(&node, "getblockchaininfo", &json!([]))
        .await
        .unwrap();
    assert!(info["warnings"].as_str().unwrap().contains(message));
}
