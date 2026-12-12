//! Regtest transport and proof checks. A fake taking a broadcast shows which
//! bytes were passed on. It says nothing about whether the spend can be mined.

mod common;
#[path = "common/log.rs"]
mod log;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use bitcoin::block::Header;
use bitcoin::consensus::serialize;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{
    Address, Amount, Block, BlockHash, KnownHrp, Network, ScriptBuf, Transaction, TxOut, Txid,
    VarInt, Witness, WitnessProgram, WitnessVersion,
};
use common::*;
use serde_json::{Value, json};
use tower::ServiceExt;
use trust_issues::limits::{DEFAULT_BURST, DEFAULT_REQUESTS_PER_SEC};
use trust_issues::node::{BLOCK_CACHE_BYTES, BROADCAST_FIRST_CHECK_SECS, ManualClock, Node};
use trust_issues::proof::{self, ProofError};
use trust_issues::rpc::{Auth, RPC_IDLE_SECS, router};
use trust_issues::source::{
    FeeMap, HistoryItem, MerkleProof, Outspend, Source, SourceError, TxStatus,
};

const UNKNOWN_VERSION: WitnessVersion = WitnessVersion::V2;
const TX_WEIGHT: u64 = 400_000;
const BLOCK_WEIGHT: u64 = 4_000_000;
const BODY_LIMIT: usize = 2_097_152;

#[test]
fn the_builders_hit_bitcoins_limits_exactly() {
    let (blocks, tx) = funded_spend();
    let funding = &blocks[2].txdata[1];
    assert_eq!(tx.input[0].previous_output.txid, funding.compute_txid());
    for output in [&funding.output[0], &tx.output[0]] {
        let address = Address::from_script(&output.script_pubkey, Network::Regtest).unwrap();
        assert_eq!(
            address.witness_program().unwrap().version(),
            UNKNOWN_VERSION
        );
    }
    assert_ne!(funding.output[0].script_pubkey, tx.output[0].script_pubkey);
    assert_eq!(tx.weight().to_wu(), TX_WEIGHT);
    assert_ne!(tx.base_size(), 64);
    let lengths: Vec<_> = tx.input[0].witness.iter().map(<[u8]>::len).collect();
    assert!(lengths.iter().any(|&n| (200..500).contains(&n)));
    assert!(lengths.iter().any(|&n| (2_000..10_000).contains(&n)));
    assert!(lengths.iter().any(|&n| n > 10_000));

    let block = big_block(&blocks[2].header, 3, 1, tx);
    assert_eq!(block.weight().to_wu(), BLOCK_WEIGHT);
    assert!(serialize(&block).len() < BLOCK_WEIGHT as usize);
    assert!(block.check_witness_commitment());
}

#[tokio::test]
async fn a_max_weight_unknown_version_spend_is_broadcast_byte_for_byte() {
    let (fixture, tx) = fixture_with_spend().await;
    fixture.check_broadcast(&tx).await;
}

#[tokio::test]
async fn testmempoolaccept_passes_a_max_weight_unknown_version_spend() {
    let (fixture, tx) = fixture_with_spend().await;
    let hex = tx_hex(&tx);
    let expected = json!([{
        "allowed": true, "vsize": tx.vsize(), "txid": tx.compute_txid().to_string(),
        "wtxid": tx.compute_wtxid().to_string()
    }]);
    assert_ne!(expected[0]["txid"], expected[0]["wtxid"]);
    for spelling in [hex.to_ascii_uppercase(), hex] {
        let result = fixture.rpc("testmempoolaccept", json!([[spelling]])).await;
        assert!(result == expected);
    }
    assert_eq!(fixture.counts(|s| s.received.len()), [0, 0]);
}

#[tokio::test]
async fn getrawtransaction_returns_the_big_spend_whole() {
    let (mut blocks, tx) = funded_spend();
    let fixture = Fixture::new(&blocks).await;
    let id = tx.compute_txid().to_string();
    for source in &fixture.sources {
        source.with(|s| s.mempool.insert(tx.compute_txid(), tx.clone()));
    }
    check_raw_transaction(&fixture, &tx, None, false).await;
    // A mempool lookup restricted to the current block cannot find it.
    for verbose in [false, true] {
        let params = json!([id, verbose, blocks[2].block_hash().to_string()]);
        assert_eq!(fixture.rpc_error("getrawtransaction", params).await, -5);
    }
    let hash = fixture.mine_spend(&mut blocks, &tx).await;
    for supply_hash in [false, true] {
        check_raw_transaction(&fixture, &tx, Some(hash), supply_hash).await;
    }
}

#[tokio::test]
async fn gettxout_shows_an_unknown_version_output_then_null_once_the_big_spend_is_mined() {
    let mut blocks = build_chain(15, 1);
    let parents: Vec<_> = (2u8..=16)
        .map(|v| {
            funding_tx(
                &blocks[usize::from(v - 1)].txdata[0],
                WitnessVersion::try_from(v).unwrap(),
                v,
            )
        })
        .collect();
    blocks.push(mine(&blocks[15].header, 16, parents, 1, REGTEST_BITS));
    let fixture = Fixture::new(&blocks).await;
    for parent in &blocks[16].txdata[1..] {
        let output = fixture
            .rpc("gettxout", json!([parent.compute_txid().to_string(), 0]))
            .await;
        check_script(&output["scriptPubKey"], &parent.output[0].script_pubkey);
    }

    let parent = blocks[16].txdata[1..]
        .iter()
        .find(|tx| {
            tx.output[0].script_pubkey == unknown_script(UNKNOWN_VERSION, UNKNOWN_VERSION.to_num())
        })
        .unwrap();
    let funding_id = parent.compute_txid().to_string();
    let tx = big_spend(parent);
    let hash = fixture.mine_spend(&mut blocks, &tx).await;
    let proofs = fixture.counts(|s| s.merkle_calls);
    let outspends = fixture.counts(|s| s.outspend_calls);
    let reads = fixture.counts(|s| s.raw_tx_calls);
    assert!(
        fixture
            .rpc("gettxout", json!([funding_id, 0]))
            .await
            .is_null()
    );
    assert_eq!(
        fixture.counts(|s| s.outspend_calls),
        outspends.map(|n| n + 1)
    );
    // gettxout checks the named spender's inputs without proving it mined.
    assert_eq!(fixture.counts(|s| s.raw_tx_calls), [reads[0] + 1, reads[1]]);
    assert_eq!(
        fixture.sources[0].with(|s| s.last_raw_tx),
        Some(tx.compute_txid())
    );
    assert_eq!(fixture.counts(|s| s.merkle_calls), proofs);
    // Ask for the confirmation separately, once from each rotating source.
    for _ in &fixture.sources {
        let mined = fixture
            .rpc(
                "getrawtransaction",
                json!([tx.compute_txid().to_string(), true]),
            )
            .await;
        assert_eq!(mined["blockhash"], hash.to_string());
        check_hex(&mined["hex"], &tx_hex(&tx));
    }
    assert_eq!(fixture.counts(|s| s.merkle_calls), proofs.map(|n| n + 1));
}

#[tokio::test]
async fn gettxout_never_says_unspent_with_missing_or_wrong_proofs() {
    let (mut blocks, tx) = funded_spend();
    let funding_id = blocks[2].txdata[1].compute_txid();
    blocks.push(committed_block(&blocks[2].header, 3, 1, vec![tx], None));
    for wrong in [false, true] {
        for height in [2, 3] {
            let fixture = Fixture::new(&blocks[..=height]).await;
            let id = blocks[height].txdata[1].compute_txid();
            for source in &fixture.sources {
                source.with(|s| {
                    if wrong {
                        s.merkle_lie.insert(
                            id,
                            MerkleProof {
                                block_height: height as u32,
                                merkle: proof::merkle_branch(&blocks[height], 0),
                                pos: 0,
                            },
                        );
                    } else {
                        s.merkle_error = Some(SourceError::NotFound);
                    }
                });
            }
            let output = fixture
                .rpc("gettxout", json!([funding_id.to_string(), 0]))
                .await;
            assert!(output.is_null());
            if height == 3 {
                // Even when neither explorer can prove the spender mined,
                // its inputs are enough to withhold an unspent answer.
                assert_eq!(fixture.counts(|s| s.merkle_calls), [0, 0]);
                assert_eq!(
                    fixture
                        .rpc_error("getrawtransaction", json!([id.to_string(), true]))
                        .await,
                    -1
                );
            }
            assert_eq!(fixture.counts(|s| s.merkle_calls), [1, 1]);
            for source in fixture.node.status()["sources"].as_array().unwrap() {
                assert_eq!(source["bad"], wrong);
            }
        }
    }
}

#[test]
fn the_suites_own_merkle_proof_for_the_big_spend_passes_and_tampered_ones_fail() {
    let (blocks, tx) = funded_spend();
    let id = tx.compute_txid();
    let block = big_block(&blocks[2].header, 3, 1, tx);
    let index = block
        .txdata
        .iter()
        .position(|t| t.compute_txid() == id)
        .unwrap();
    let pos = index as u32;
    let branch = proof::merkle_branch(&block, index);
    let verify = proof::verify_merkle_branch;
    assert_eq!(verify(id, &branch, pos, &block.header), Ok(()));
    let mut changed = branch.clone();
    changed[0] = branch[1];
    let bad = Err(ProofError::BadMerkleProof);
    assert_eq!(verify(id, &changed, pos, &block.header), bad);
    assert_eq!(verify(id, &branch, pos ^ 1, &block.header), bad);
    assert_eq!(
        verify(block.txdata[0].compute_txid(), &branch, pos, &block.header),
        bad
    );
    assert_eq!(verify(id, &branch, pos, &blocks[2].header), bad);
}

#[tokio::test]
async fn validateaddress_accepts_unknown_version_addresses_and_pins_the_128_character_rule() {
    let fixture = Fixture::new(&build_chain(1, 1)).await;
    for v in 2u8..=16 {
        for len in [32, 40] {
            let program = vec![v; len];
            let script = program_script(WitnessVersion::try_from(v).unwrap(), &program);
            let address = Address::from_script(&script, Network::Regtest)
                .unwrap()
                .to_string();
            let answer = fixture.rpc("validateaddress", json!([address])).await;
            assert_eq!(answer["isvalid"], true);
            assert_eq!(answer["address"], address);
            assert_eq!(answer["witness_version"], v);
            assert_eq!(answer["witness_program"], program.to_lower_hex_string());
            assert!(answer.get("isscript").is_none());
        }
    }
    let short = "1".repeat(128);
    let error = short
        .parse::<Address<_>>()
        .and_then(|addr| addr.require_network(Network::Regtest))
        .unwrap_err()
        .to_string();
    let decoded = fixture.rpc("validateaddress", json!([short])).await;
    let refused = fixture
        .rpc("validateaddress", json!(["1".repeat(129)]))
        .await;
    assert_eq!(decoded["isvalid"], false);
    assert_eq!(decoded["error"], error);
    assert_eq!(refused["isvalid"], false);
    assert_eq!(refused["error"], "Invalid address format");
    assert_ne!(decoded["error"], refused["error"]);
}

#[tokio::test]
async fn one_weight_unit_over_the_standard_limit_is_still_passed_to_the_explorers() {
    let (blocks, _) = funded_spend();
    let tx = padded_spend(&blocks[2].txdata[1], TX_WEIGHT + 1);
    Fixture::new(&blocks).await.check_broadcast(&tx).await;
}

#[tokio::test]
async fn a_64_byte_non_witness_part_is_refused_by_preflight_and_proofs_but_still_broadcast() {
    let (fixture, mut tx) = fixture_with_spend().await;
    tx.output[0].script_pubkey = program_script(UNKNOWN_VERSION, &[8, 9]);
    assert_eq!(tx.base_size(), 64);
    let before = fixture.counts(|s| s.calls);
    let checked = proof::verify_tx(&serialize(&tx), tx.compute_txid());
    assert_eq!(checked.err(), Some(ProofError::SuspiciousSize));
    let answer = fixture
        .rpc("testmempoolaccept", json!([[tx_hex(&tx)]]))
        .await;
    assert_eq!(answer[0]["allowed"], false);
    assert_eq!(answer[0]["reject-reason"], "tx-size-small");
    assert_eq!(fixture.counts(|s| s.calls), before);
    // Today's refusal covers Merkle leaves and preflight. A direct send is
    // still passed on to both explorers, even with this base size.
    fixture.check_broadcast(&tx).await;
}

#[tokio::test(start_paused = true)]
async fn a_many_input_spend_stays_inside_the_normal_request_budget() {
    // mempool_entry_fee, confirmed_conflict and history's EXTERNAL_PARENTS.
    const FEE_PARENTS: usize = 4;
    const CONFLICT_LOOKUPS: usize = 8;
    const HISTORY_PARENTS: usize = 100;
    for n in [
        FEE_PARENTS,
        FEE_PARENTS + 1,
        CONFLICT_LOOKUPS + 1,
        HISTORY_PARENTS + 1,
    ] {
        let (blocks, tx) = many_input_tx(n);
        let sources = explorers(&blocks);
        let (node, clock) = within(n as u64 + 12, normal_budget_node(&sources, &blocks)).await;
        let fixture = Fixture::from_node(node, clock, sources);
        let id = tx.compute_txid().to_string();
        let calls = || fixture.counts(|s| s.calls);
        let raw_reads = || {
            fixture
                .counts(|s| s.raw_tx_calls)
                .into_iter()
                .sum::<usize>()
        };
        let outspends = || fixture.counts(|s| s.outspend_calls);
        let before = calls();
        let lookups = outspends();

        // Start with full buckets. Preflight asks both sources one input at a time.
        // Only the later conflict scan has an eight-request cap.
        let start = tokio::time::Instant::now();
        // At the default rate, 101 inputs cost at least 96 virtual seconds.
        // We pin today's high cost. A later lane should cap or batch the lookups in node.rs.
        let wait =
            Duration::from_secs_f64((n as f64 - DEFAULT_BURST).max(0.0) / DEFAULT_REQUESTS_PER_SEC);
        let answer = within(
            wait.as_secs() + 2,
            fixture.rpc("testmempoolaccept", json!([[tx_hex(&tx)]])),
        )
        .await;
        assert!(start.elapsed() >= wait);
        assert_eq!(answer[0]["allowed"], true);
        assert_eq!(calls(), before.map(|c| c + n));
        assert_eq!(outspends(), lookups.map(|c| c + n));

        let before = calls();
        within(2, fixture.check_broadcast(&tx)).await;
        assert_eq!(calls(), before.map(|c| c + 1));
        let before = calls();
        let raw = within(1, fixture.rpc("getrawtransaction", json!([id]))).await;
        check_hex(&raw, &tx_hex(&tx));
        assert_eq!(calls(), before);

        let reads = raw_reads();
        let statuses = fixture.counts(|s| s.status_calls);
        let entry = within(8, fixture.rpc("getmempoolentry", json!([id]))).await;
        let parents = if n <= FEE_PARENTS { n } else { 0 };
        assert_eq!(entry["weight"], tx.weight().to_wu());
        let fee = entry["fees"]["base"].as_f64().unwrap();
        if parents == 0 {
            assert_eq!(fee, 0.0);
        } else {
            assert!(fee > 0.0);
        }
        assert_eq!(fixture.counts(|s| s.status_calls), statuses.map(|c| c + 1));
        assert_eq!(raw_reads() - reads, 1 + parents);
        assert_eq!(
            calls().into_iter().sum::<usize>() - before.into_iter().sum::<usize>(),
            2 + 1 + parents
        );

        if n > CONFLICT_LOOKUPS {
            let expect_listed = n <= HISTORY_PARENTS;
            // Allow for six blocks, four list reads, five child checks and a refill.
            // Each inspected parent adds a raw read, a Merkle proof and a status.
            let parent_calls = if expect_listed { 3 * n as u64 } else { 0 };
            let check = check_history_parent_limit(&fixture, &blocks, &tx, expect_listed);
            within(20 + parent_calls, check).await;
        }

        // Make a follow-up actually search for conflicts. A source that
        // still holds the spend, or takes it back, skips the search.
        for source in &fixture.sources {
            source.with(|s| {
                s.mempool.clear();
                s.unknown_status_404 = true;
                s.reject_body = Some("bad-txns-inputs-missingorspent".into());
            });
        }
        let before = calls();
        let lookups = outspends();
        fixture.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        within(12, fixture.node.tick()).await;
        let scanned = n.min(CONFLICT_LOOKUPS);
        assert_eq!(outspends(), lookups.map(|c| c + scanned));
        // One tip, a missing status and a refused re-send per source.
        assert_eq!(calls(), before.map(|c| c + 3 + scanned));
        assert_eq!(fixture.counts(|s| s.received.len()), [2, 2]);
        let before = calls();
        within(2, fixture.node.tick()).await;
        assert_eq!(calls(), before.map(|c| c + 1));
    }
}

#[test]
fn verify_block_accepts_a_max_weight_block_and_refuses_tampered_copies() {
    let (blocks, tx) = funded_spend();
    let mut block = big_block(&blocks[2].header, 3, 1, tx);
    let hash = block.block_hash();
    let raw = serialize(&block);
    let verified = proof::verify_block(&raw, hash).unwrap();
    same_bytes(&serialize(&verified), &raw);
    let check = |bytes: &[u8]| proof::verify_block(bytes, hash).err();
    flip_witness(&mut block.txdata[1]);
    assert_eq!(
        check(&serialize(&block)),
        Some(ProofError::BadWitnessCommitment)
    );
    strip_witnesses(&mut block);
    assert_eq!(
        check(&serialize(&block)),
        Some(ProofError::BadWitnessCommitment)
    );
    assert_eq!(check(&raw[..CUT_AT]), Some(ProofError::Undecodable));
}

#[test]
fn todays_block_proof_still_checks_the_commitment_one_weight_unit_over() {
    // The proof checker authenticates a body. It doesn't enforce block weight.
    let (blocks, tx) = funded_spend();
    let mut block = big_block(&blocks[2].header, 3, 1, tx);
    let last = block.txdata.last_mut().unwrap();
    // An empty extra item adds exactly its length prefix.
    last.input[0].witness.push([]);
    seal_commitment(&mut block);
    assert_eq!(block.weight().to_wu(), BLOCK_WEIGHT + 1);
    let raw = serialize(&block);
    let verified = proof::verify_block(&raw, block.block_hash()).unwrap();
    same_bytes(&serialize(&verified), &raw);
    flip_witness(&mut block.txdata[1]);
    assert_eq!(
        proof::verify_block(&serialize(&block), block.block_hash()).err(),
        Some(ProofError::BadWitnessCommitment)
    );
}

#[tokio::test]
async fn a_bad_big_block_marks_its_source_and_only_the_honest_copy_is_cached() {
    let (mut blocks, tx) = funded_spend();
    blocks.push(big_block(&blocks[2].header, 3, 1, tx));
    let hash = blocks[3].block_hash();
    let expected = serialize(&blocks[3]);
    for damage in [Damage::Flip, Damage::Strip, Damage::Cut, Damage::Coinbase] {
        let withhold = matches!(damage, Damage::Coinbase);
        let fixture = damaged_source_fixture(&blocks, damage).await;
        // Flip, strip and cut must fall back in the very same call. Also
        // try a changed coinbase with the honest copy unavailable at first.
        if withhold {
            fixture.sources[1].with(|s| s.withheld_blocks.insert(hash));
            assert!(fixture.node.get_block(hash).await.is_err());
            assert_eq!(fixture.counts(|s| s.raw_block_calls), [1, 1]);
            fixture.sources[1].with(|s| s.withheld_blocks.clear());
        }
        for _ in 0..2 {
            let bytes = fixture.node.get_block(hash).await.unwrap();
            same_bytes(&bytes, &expected);
        }
        assert_eq!(fixture.node.status()["sources"][0]["bad"], true);
        assert_eq!(fixture.node.status()["sources"][1]["bad"], false);
        assert_eq!(
            fixture.counts(|s| s.raw_block_calls),
            [1, 1 + usize::from(withhold)]
        );
    }
}

#[tokio::test]
async fn todays_getrawtransaction_can_return_a_swapped_mined_witness_without_a_block_hash() {
    let (mut blocks, tx) = funded_spend();
    let id = tx.compute_txid();
    blocks.push(committed_block(
        &blocks[2].header,
        3,
        1,
        vec![tx.clone()],
        None,
    ));
    let hash = blocks[3].block_hash();
    let fixture = Fixture::new(&blocks).await;
    let mut swapped = tx.clone();
    flip_witness(&mut swapped);
    assert_eq!(swapped.compute_txid(), id);
    assert_ne!(swapped.compute_wtxid(), tx.compute_wtxid());
    assert!(proof::verify_tx(&serialize(&swapped), id).is_ok());
    fixture.sources[0].with(|s| s.raw_tx_lie.insert(id, swapped.clone()));
    // The first source wins even with a real confirmation. Rotation then
    // gives the other source a turn. A block hash selects committed bytes.
    for verbose in [false, true] {
        for copy in [&swapped, &tx] {
            let reply = fixture
                .rpc("getrawtransaction", json!([id.to_string(), verbose]))
                .await;
            if verbose {
                assert_eq!(reply["blockhash"], hash.to_string());
                assert_eq!(reply["hash"], copy.compute_wtxid().to_string());
                check_hex(&reply["hex"], &tx_hex(copy));
            } else {
                check_hex(&reply, &tx_hex(copy));
            }
        }
    }
    assert_eq!(fixture.counts(|s| s.merkle_calls), [1, 1]);
    check_raw_transaction(&fixture, &tx, Some(hash), true).await;
}

#[tokio::test]
async fn one_size_refusal_still_returns_the_txid_without_leaking_the_transaction() {
    let (fixture, tx) = fixture_with_spend().await;
    let hex = tx_hex(&tx);
    assert_eq!(tx.input.len(), 1);
    let prev_txid = serialize(&tx.input[0].previous_output.txid).to_lower_hex_string();
    assert!(hex.get(14..78) == Some(prev_txid.as_str()));
    let sink = log::LogSink::default();
    let _guard = sink.capture();
    fixture.sources[0].with(|s| s.reject_body = Some("tx-size".into()));
    fixture.check_broadcast(&tx).await;
    assert_eq!(fixture.counts(|s| s.mempool.len()), [0, 1]);
    // Exercise an RPC error as well, with both sources refusing the retry.
    fixture.sources[1].with(|s| s.reject_body = Some("tx-size".into()));
    let body = request_body("sendrawtransaction", json!([hex]));
    let (status, bytes) = post(&fixture.app, true, body).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(reply["error"]["code"], -26);
    let logs = sink.text();
    assert!(logs.contains("explorer refused broadcast"));
    for text in [logs.as_str(), std::str::from_utf8(&bytes).unwrap()] {
        assert!(!text.contains(&hex[14..78]));
        assert!(!text.contains(&hex[..40]));
        assert!(!text.contains(&hex[..80]));
        assert!(!text.contains(&hex[hex.len() - 80..]));
    }
}

#[tokio::test]
async fn sixteen_max_weight_blocks_are_fetched_once_and_served_from_the_cache() {
    let (mut blocks, tx) = funded_spend();
    let fixture = Fixture::new(&blocks).await;
    let first = blocks.len();
    blocks.push(big_block(&blocks[2].header, 3, 1, tx));
    // Reusing the spends in all sixteen blocks spends the same coins sixteen
    // times. This tests transport and the cache. It cannot show spend validity.
    // The coinbase counts as zero in the witness tree, so the commitment stays.
    for height in 4..=18 {
        let mut block = blocks.last().unwrap().clone();
        block.header.prev_blockhash = block.block_hash();
        block.header.time += 600;
        block.txdata[0].input[0].script_sig = coinbase(height, 1).input[0].script_sig.clone();
        mine_header(&mut block);
        assert_eq!(block.weight().to_wu(), BLOCK_WEIGHT);
        blocks.push(block);
    }
    let batch = &blocks[first..];
    assert_eq!(batch.len(), 16);
    let lengths: Vec<_> = batch.iter().map(|block| serialize(block).len()).collect();
    assert!(lengths.iter().sum::<usize>() < BLOCK_CACHE_BYTES);
    fixture.follow(&blocks).await;
    let reads = || fixture.counts(|s| s.raw_block_calls);
    let mut expected = Vec::new();
    for (block, length) in batch.iter().zip(lengths) {
        let params = json!([block.block_hash().to_string(), 0]);
        let result = fixture.rpc("getblock", params.clone()).await;
        let hex = serialize(block).to_lower_hex_string();
        assert_eq!(hex.len(), 2 * length);
        check_hex(&result, &hex);
        expected.push((params, hex));
    }
    let fetched = reads();
    assert_eq!(fetched.into_iter().sum::<usize>(), batch.len());
    for (params, hex) in expected {
        check_hex(&fixture.rpc("getblock", params).await, &hex);
    }
    assert_eq!(reads(), fetched);
}

#[tokio::test]
async fn a_max_weight_sendrawtransaction_body_fits_the_rpc_body_limit() {
    let (fixture, tx) = fixture_with_spend().await;
    let hex = tx_hex(&tx);
    assert_eq!(hex.len(), 2 * serialize(&tx).len());
    let body = request_body("sendrawtransaction", json!([hex]));
    assert_eq!(
        body.len(),
        hex.len() + request_body("sendrawtransaction", json!([""])).len()
    );
    let text = std::str::from_utf8(&body).unwrap();
    assert_eq!(text.matches(hex.as_str()).count(), 1);
    assert!(body.len() < BODY_LIMIT);
    let (status, reply) = post(&fixture.app, true, body).await;
    assert_eq!(status, StatusCode::OK);
    let response: Value = serde_json::from_slice(&reply).unwrap();
    assert!(response["result"] == tx.compute_txid().to_string());
    fixture.check_received(&[hex]);
}

#[tokio::test]
async fn the_rpc_body_limit_is_exactly_two_mebibytes() {
    let fixture = Fixture::new(&build_chain(1, 1)).await;
    let before = fixture.counts(|s| s.calls);
    let mut body = request_body("getblockcount", json!([]));
    body.resize(BODY_LIMIT, b' ');
    let (status, bytes) = post(&fixture.app, true, body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(reply["result"], 1);
    body.push(b' ');
    let (status, bytes) = post(&fixture.app, true, body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(bytes.is_empty());
    assert_eq!(fixture.counts(|s| s.calls), before);
}

#[tokio::test]
async fn an_oversized_body_sent_in_chunks_is_still_refused() {
    let fixture = Fixture::new(&build_chain(1, 1)).await;
    let before = fixture.counts(|s| s.calls);
    let chunk = Bytes::from(vec![b' '; 64 * 1024]);
    let count = BODY_LIMIT / chunk.len();
    let mut chunks = vec![Ok::<_, std::convert::Infallible>(chunk); count];
    chunks.push(Ok(Bytes::from_static(b" ")));
    let body = Body::from_stream(futures::stream::iter(chunks));
    let (status, bytes) = post(&fixture.app, true, body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(bytes.is_empty());
    assert_eq!(fixture.counts(|s| s.calls), before);
}

#[tokio::test(start_paused = true)]
async fn a_broken_or_stalled_body_never_dispatches_a_partial_broadcast() {
    use futures::StreamExt;
    let (fixture, tx) = fixture_with_spend().await;
    let before = fixture.counts(|s| s.calls);
    // Even a complete JSON request cannot run before the HTTP body ends.
    let first = Bytes::from(request_body("sendrawtransaction", json!([tx_hex(&tx)])));
    let broken = futures::stream::iter([
        Ok(first.clone()),
        Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
    ]);
    let stalled = futures::stream::once(async move { Ok::<_, std::convert::Infallible>(first) })
        .chain(futures::stream::pending());
    for (body, expected) in [
        (Body::from_stream(broken), StatusCode::BAD_REQUEST),
        (Body::from_stream(stalled), StatusCode::REQUEST_TIMEOUT),
    ] {
        let start = tokio::time::Instant::now();
        let (status, bytes) = within(RPC_IDLE_SECS + 1, post(&fixture.app, true, body)).await;
        assert_eq!(status, expected);
        assert!(bytes.is_empty());
        if expected == StatusCode::REQUEST_TIMEOUT {
            assert!(start.elapsed() >= Duration::from_secs(RPC_IDLE_SECS));
        }
    }
    assert_eq!(fixture.counts(|s| s.calls), before);
}

#[tokio::test]
async fn an_oversized_body_without_a_login_gets_401_not_413() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fixture = Fixture::new(&build_chain(1, 1)).await;
    let polled = Arc::new(AtomicBool::new(false));
    let marker = polled.clone();
    let huge = Bytes::from(vec![b' '; BODY_LIMIT + 1]);
    let body = Body::from_stream(futures::stream::once(async move {
        marker.store(true, Ordering::SeqCst);
        Ok::<_, std::convert::Infallible>(huge)
    }));
    let (status, _) = post(&fixture.app, false, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!polled.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_batch_of_two_big_broadcasts_fits_and_three_do_not() {
    let mut blocks = build_chain(3, 1);
    let parents: Vec<_> = (1u8..=3)
        .map(|n| funding_tx(&blocks[usize::from(n)].txdata[0], UNKNOWN_VERSION, n))
        .collect();
    let spends: Vec<_> = parents.iter().map(big_spend).collect();
    blocks.push(mine(&blocks[3].header, 4, parents, 1, REGTEST_BITS));
    let fixture = Fixture::new(&blocks).await;
    let hex: Vec<_> = spends.iter().map(tx_hex).collect();
    let requests: Vec<_> = hex
        .iter()
        .enumerate()
        .map(|(id, raw)| json!({"id":id, "method":"sendrawtransaction", "params":[raw]}))
        .collect();
    let two = serde_json::to_vec(&requests[..2]).unwrap();
    let three = serde_json::to_vec(&requests).unwrap();
    assert!(two.len() < BODY_LIMIT);
    assert!(three.len() > BODY_LIMIT);
    let before = fixture.counts(|s| s.calls);
    let (status, bytes) = post(&fixture.app, true, three).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(bytes.is_empty());
    assert_eq!(fixture.counts(|s| s.calls), before);
    fixture.check_received(&[]);

    let (status, bytes) = post(&fixture.app, true, two).await;
    assert_eq!(status, StatusCode::OK);
    let replies: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(replies.len(), 2);
    for (id, reply) in replies.iter().enumerate() {
        assert_eq!(reply["id"], id);
        assert!(reply["error"].is_null());
        assert!(reply["result"] == spends[id].compute_txid().to_string());
    }
    fixture.check_received(&hex[..2]);
}

// Compare the full payload. Only lengths and hashes belong in a failure.
fn same_bytes(actual: &[u8], expected: &[u8]) {
    assert_eq!(actual.len(), expected.len());
    assert!(
        actual == expected,
        "got SHA256 {}, expected {}",
        sha256::Hash::hash(actual),
        sha256::Hash::hash(expected)
    );
}

fn check_hex(value: &Value, hex: &str) {
    same_bytes(
        value.as_str().expect("hex string").as_bytes(),
        hex.as_bytes(),
    );
}

fn program_script(version: WitnessVersion, bytes: &[u8]) -> ScriptBuf {
    let program = WitnessProgram::new(version, bytes).unwrap();
    Address::from_witness_program(program, KnownHrp::Regtest).script_pubkey()
}

fn unknown_script(version: WitnessVersion, tag: u8) -> ScriptBuf {
    program_script(version, &[tag; 32])
}

fn funding_tx(parent: &Transaction, version: WitnessVersion, tag: u8) -> Transaction {
    let mut tx = spend(parent, 0, 500_000, tag);
    tx.output[0].script_pubkey = unknown_script(version, tag);
    tx
}

fn padded_spend(funding: &Transaction, target: u64) -> Transaction {
    let mut tx = spend(funding, 0, 400_000, 42);
    tx.output[0].script_pubkey = unknown_script(UNKNOWN_VERSION, 42);
    assert_ne!(tx.base_size(), 64);
    for len in [320, 2048, 12_345] {
        tx.input[0].witness.push(vec![0x5a; len]);
    }
    // The item count stays one byte. The last item's CompactSize prefix
    // and data each cost one weight unit per byte.
    let remaining = target - tx.weight().to_wu();
    let prefix = serialize(&VarInt(remaining)).len();
    tx.input[0]
        .witness
        .push(vec![0x9b; remaining as usize - prefix]);
    assert_eq!(tx.weight().to_wu(), target);
    tx
}

fn big_spend(funding: &Transaction) -> Transaction {
    padded_spend(funding, TX_WEIGHT)
}

fn funded_spend() -> (Vec<Block>, Transaction) {
    let mut blocks = build_chain(1, 1);
    let funding = funding_tx(&blocks[1].txdata[0], UNKNOWN_VERSION, 1);
    let tx = big_spend(&funding);
    blocks.push(mine(&blocks[1].header, 2, vec![funding], 1, REGTEST_BITS));
    (blocks, tx)
}

fn mine_header(block: &mut Block) {
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
}

const COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
const RESERVED: [u8; 32] = [0; 32];

fn seal_commitment(block: &mut Block) {
    let commitment = Block::compute_witness_commitment(&block.witness_root().unwrap(), &RESERVED);
    let mut script = COMMITMENT_PREFIX.to_vec();
    script.extend(commitment.to_byte_array());
    block.txdata[0].output[1].script_pubkey = ScriptBuf::from_bytes(script);
    mine_header(block);
}

fn committed_block(
    prev: &Header,
    height: u32,
    tag: u8,
    txs: Vec<Transaction>,
    pad_from: Option<&Transaction>,
) -> Block {
    let mut block = mine(prev, height, txs, tag, REGTEST_BITS);
    block.txdata[0].input[0].witness.push(RESERVED);
    block.txdata[0].output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(vec![0; COMMITMENT_PREFIX.len() + RESERVED.len()]),
    });
    if let Some(parent) = pad_from {
        // The transaction count still fits in one byte.
        let remaining = BLOCK_WEIGHT - block.weight().to_wu();
        block.txdata.push(padded_spend(parent, remaining));
        assert_eq!(block.weight().to_wu(), BLOCK_WEIGHT);
    }
    seal_commitment(&mut block);
    block
}

fn big_block(prev: &Header, height: u32, tag: u8, first: Transaction) -> Block {
    let parent = |n| funding_tx(&coinbase(1, n), UNKNOWN_VERSION, n);
    let mut txs = vec![first];
    txs.extend((2..=9).map(|n| big_spend(&parent(n))));
    committed_block(prev, height, tag, txs, Some(&parent(10)))
}

fn flip_witness(tx: &mut Transaction) {
    let mut items: Vec<_> = tx.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    items[0][5] ^= 1;
    tx.input[0].witness = Witness::from_slice(&items);
}

fn strip_witnesses(block: &mut Block) {
    for tx in &mut block.txdata {
        for input in &mut tx.input {
            input.witness = Witness::new();
        }
    }
}

fn many_input_tx(n: usize) -> (Vec<Block>, Transaction) {
    let blocks = build_chain(n as u32, 3);
    let mut tx = spend(&blocks[1].txdata[0], 0, 900, 7);
    tx.input = blocks[1..]
        .iter()
        .map(|b| {
            let mut input = spend(&b.txdata[0], 0, 900, 7).input.remove(0);
            input.witness.push(vec![7u8; 3072]);
            input
        })
        .collect();
    assert_eq!(tx.input.len(), n);
    assert!(tx.weight().to_wu() < TX_WEIGHT);
    (blocks, tx)
}

async fn within<T>(seconds: u64, work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(seconds), work)
        .await
        .expect("operation exceeded its paused-clock budget")
}

async fn normal_budget_node(
    sources: &[Arc<FakeSource>; 2],
    blocks: &[Block],
) -> (Arc<Node>, Arc<ManualClock>) {
    let mut limits = settings(Some((0, blocks[0].block_hash())));
    limits.requests_per_sec = DEFAULT_REQUESTS_PER_SEC;
    limits.burst = DEFAULT_BURST;
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks.last().unwrap().header.time) + 60,
    ));
    let node = Arc::new(Node::new(
        limits,
        vec![sources[0].clone(), sources[1].clone()],
        clock.clone(),
    ));
    node.start().await.unwrap();
    node.tick().await;
    assert_eq!(
        node.with_chain(|c| c.tip_hash()),
        blocks.last().unwrap().block_hash()
    );
    // Tokio time refills the buckets. ManualClock controls when a watch is due.
    tokio::time::advance(Duration::from_secs_f64(
        DEFAULT_BURST / DEFAULT_REQUESTS_PER_SEC,
    ))
    .await;
    (node, clock)
}

async fn check_history_parent_limit(
    fixture: &Fixture,
    blocks: &[Block],
    tx: &Transaction,
    expect_listed: bool,
) {
    // The external-parent limit lives in address history, outside the four
    // RPCs above. Regtest follows headers, so first warm its six recent bodies.
    for block in blocks.iter().rev().take(6) {
        fixture.node.get_block(block.block_hash()).await.unwrap();
    }
    let script = sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array();
    let row = HistoryItem {
        txid: tx.compute_txid(),
        confirmed: false,
        block_height: None,
        block_hash: None,
        fee: None,
    };
    for source in &fixture.sources {
        source.with(|s| s.mempool_lists.insert(script, Ok(vec![row.clone()])));
    }
    let reads = || {
        fixture
            .counts(|s| s.raw_tx_calls)
            .into_iter()
            .sum::<usize>()
    };
    let before = reads();
    let history = fixture.node.scripthash_history(script).await.unwrap();
    if expect_listed {
        assert!(history.mempool()[0]["tx_hash"] == row.txid.to_string());
        assert!(reads() - before > 1);
    } else {
        assert!(history.mempool() == json!([]));
        assert_eq!(reads() - before, 1, "only the listed child was fetched");
    }
}

fn request_body(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"id": 1, "method": method, "params": params})).unwrap()
}

// The common HTTP helper stops at 1 MiB. Keep whole verbose transactions
// and hex blocks here, with no Content-Length hint on streamed requests.
async fn post(app: &Router, login: bool, body: impl Into<Body>) -> (StatusCode, Vec<u8>) {
    let mut request = Request::post("/");
    if login {
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"__cookie__:fixture");
        request = request.header(header::AUTHORIZATION, format!("Basic {encoded}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 << 20).await.unwrap();
    (status, bytes.to_vec())
}

fn explorers(blocks: &[Block]) -> [Arc<FakeSource>; 2] {
    ["a", "b"].map(|name| FakeSource::honest(name, blocks))
}

struct Fixture {
    sources: [Arc<FakeSource>; 2],
    node: Arc<Node>,
    clock: Arc<ManualClock>,
    app: Router,
}

impl Fixture {
    async fn new(blocks: &[Block]) -> Self {
        let sources = explorers(blocks);
        let (node, clock) = started_node(&sources, blocks).await;
        Self::from_node(node, clock, sources)
    }

    fn from_node(node: Arc<Node>, clock: Arc<ManualClock>, sources: [Arc<FakeSource>; 2]) -> Self {
        let app = router(
            node.clone(),
            Auth {
                cookie_password: "fixture".into(),
                user: None,
                password: None,
            },
        );
        Self {
            node,
            clock,
            sources,
            app,
        }
    }

    fn counts(&self, counter: fn(&FakeState) -> usize) -> [usize; 2] {
        self.sources
            .each_ref()
            .map(|source| source.with(|s| counter(s)))
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        let (status, bytes) = post(&self.app, true, request_body(method, params)).await;
        assert_eq!(status, StatusCode::OK, "{method}");
        let mut reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(reply["error"].is_null());
        reply["result"].take()
    }

    async fn rpc_error(&self, method: &str, params: Value) -> i64 {
        let (status, bytes) = post(&self.app, true, request_body(method, params)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{method}");
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(reply["result"].is_null());
        reply["error"]["code"].as_i64().unwrap()
    }

    async fn follow(&self, blocks: &[Block]) {
        for source in &self.sources {
            source.set_chain(blocks);
            source.with(|s| s.mempool.clear());
        }
        let tip = blocks.last().unwrap();
        self.clock.set(u64::from(tip.header.time) + 60);
        self.node.tick().await;
        assert_eq!(self.node.with_chain(|c| c.tip_hash()), tip.block_hash());
    }

    async fn mine_spend(&self, blocks: &mut Vec<Block>, tx: &Transaction) -> BlockHash {
        let block = committed_block(
            &blocks.last().unwrap().header,
            blocks.len() as u32,
            1,
            vec![tx.clone()],
            None,
        );
        let hash = block.block_hash();
        blocks.push(block);
        self.follow(blocks).await;
        hash
    }

    async fn check_broadcast(&self, tx: &Transaction) {
        let hex = tx_hex(tx);
        let result = self.rpc("sendrawtransaction", json!([hex])).await;
        assert!(result == tx.compute_txid().to_string());
        self.check_received(&[hex]);
    }

    fn check_received(&self, expected: &[String]) {
        for source in &self.sources {
            source.with(|s| {
                assert_eq!(s.received.len(), expected.len());
                for (actual, sent) in s.received.iter().zip(expected) {
                    same_bytes(actual.as_bytes(), sent.as_bytes());
                }
            });
        }
    }
}

async fn fixture_with_spend() -> (Fixture, Transaction) {
    let (blocks, tx) = funded_spend();
    (Fixture::new(&blocks).await, tx)
}

fn check_script(answer: &Value, script: &ScriptBuf) {
    check_hex(&answer["hex"], &script.as_bytes().to_lower_hex_string());
    let address = Address::from_script(script, Network::Regtest).unwrap();
    assert_eq!(answer["address"], address.to_string());
}

async fn check_raw_transaction(
    fixture: &Fixture,
    tx: &Transaction,
    mined: Option<BlockHash>,
    supply_hash: bool,
) {
    let hex = tx_hex(tx);
    for verbose in [false, true] {
        let mut params = json!([tx.compute_txid().to_string(), verbose]);
        if supply_hash {
            params
                .as_array_mut()
                .unwrap()
                .push(json!(mined.unwrap().to_string()));
        }
        let result = fixture.rpc("getrawtransaction", params).await;
        if !verbose {
            check_hex(&result, &hex);
            continue;
        }
        check_hex(&result["hex"], &hex);
        assert_eq!(result["weight"], TX_WEIGHT);
        assert_eq!(result["size"], serialize(tx).len());
        assert_eq!(result["hash"], tx.compute_wtxid().to_string());
        if let Some(hash) = mined {
            assert_eq!(result["blockhash"], hash.to_string());
        } else {
            assert!(result.get("blockhash").is_none());
        }
        let inputs = result["vin"].as_array().unwrap();
        assert_eq!(inputs.len(), tx.input.len());
        for (input, original) in inputs.iter().zip(&tx.input) {
            let items = input["txinwitness"].as_array().unwrap();
            assert_eq!(items.len(), original.witness.len());
            for (item, bytes) in items.iter().zip(original.witness.iter()) {
                check_hex(item, &bytes.to_lower_hex_string());
            }
        }
        check_script(
            &result["vout"][0]["scriptPubKey"],
            &tx.output[0].script_pubkey,
        );
    }
}

const CUT_AT: usize = 2 * 1024 * 1024;

enum Damage {
    Flip,
    Strip,
    Cut,
    Coinbase,
}

async fn damaged_source_fixture(blocks: &[Block], damage: Damage) -> Fixture {
    let sources = explorers(blocks);
    let bad = &sources[0];
    match damage {
        Damage::Flip => bad.with(|s| flip_witness(&mut s.blocks[3].txdata[1])),
        Damage::Strip => bad.with(|s| strip_witnesses(&mut s.blocks[3])),
        Damage::Coinbase => bad.with(|s| s.tamper_blocks = true),
        Damage::Cut => {
            let clock = Arc::new(ManualClock::new(u64::from(blocks[3].header.time) + 60));
            let node = Arc::new(Node::new(
                settings(Some((0, blocks[0].block_hash()))),
                vec![Arc::new(Truncated(bad.clone())), sources[1].clone()],
                clock.clone(),
            ));
            node.start().await.unwrap();
            node.tick().await;
            return Fixture::from_node(node, clock, sources);
        }
    }
    let (node, clock) = started_node(&sources, blocks).await;
    Fixture::from_node(node, clock, sources)
}

// FakeSource stores decoded blocks. Cut the body after serialization to
// exercise the same source quarantine and retry path for a short response.
struct Truncated(Arc<FakeSource>);

#[async_trait::async_trait]
impl Source for Truncated {
    fn name(&self) -> &str {
        self.0.name()
    }
    async fn tip_hash(&self) -> Result<BlockHash, SourceError> {
        self.0.tip_hash().await
    }
    async fn tip_height(&self) -> Result<u32, SourceError> {
        self.0.tip_height().await
    }
    async fn block_hash_at(&self, height: u32) -> Result<BlockHash, SourceError> {
        self.0.block_hash_at(height).await
    }
    async fn header(&self, hash: BlockHash) -> Result<Header, SourceError> {
        self.0.header(hash).await
    }
    async fn raw_block(&self, hash: BlockHash) -> Result<Vec<u8>, SourceError> {
        let mut bytes = self.0.raw_block(hash).await?;
        bytes.truncate(CUT_AT);
        Ok(bytes)
    }
    async fn raw_tx(&self, id: Txid) -> Result<Vec<u8>, SourceError> {
        self.0.raw_tx(id).await
    }
    async fn tx_status(&self, id: Txid) -> Result<TxStatus, SourceError> {
        self.0.tx_status(id).await
    }
    async fn merkle_proof(&self, id: Txid) -> Result<MerkleProof, SourceError> {
        self.0.merkle_proof(id).await
    }
    async fn outspend(&self, id: Txid, vout: u32) -> Result<Outspend, SourceError> {
        self.0.outspend(id, vout).await
    }
    async fn fee_estimates(&self) -> Result<FeeMap, SourceError> {
        self.0.fee_estimates().await
    }
    async fn broadcast(&self, hex: &str) -> Result<Txid, SourceError> {
        self.0.broadcast(hex).await
    }
}
