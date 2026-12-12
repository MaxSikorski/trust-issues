//! Pure checks: block, transaction and merkle proofs; fee combining; the
//! request budget and backoff schedule.

mod common;

use std::time::Duration;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, TxMerkleNode};
use common::*;
use trust_issues::fees;
use trust_issues::limits::{TokenBucket, backoff};
use trust_issues::proof::{ProofError, verify_block, verify_merkle_branch, verify_tx};
use trust_issues::source::FeeMap;

fn block_with_txs(n: usize) -> bitcoin::Block {
    let g = genesis();
    let funding = coinbase(1, 1);
    let txs = (0..n)
        .map(|i| spend(&funding, 0, 1000 + i as u64, i as u8))
        .collect();
    mine(&g.header, 1, txs, 7, REGTEST_BITS)
}

#[test]
fn verified_block_must_match_hash_and_merkle_root() {
    let b = block_with_txs(3);
    let raw = serialize(&b);
    assert!(verify_block(&raw, b.block_hash()).is_ok());
    assert_eq!(
        verify_block(&raw, genesis().block_hash()).unwrap_err(),
        ProofError::WrongHash
    );
    let mut tampered = b.clone();
    tampered.txdata[1].output[0].value = Amount::from_sat(999_999);
    assert_eq!(
        verify_block(&serialize(&tampered), b.block_hash()).unwrap_err(),
        ProofError::BadMerkleRoot
    );
    assert_eq!(
        verify_block(&[1, 2, 3], b.block_hash()).unwrap_err(),
        ProofError::Undecodable
    );
    let unreadable = unreadable_block(&b);
    assert!(unreadable.starts_with(&serialize(&b.header)));
    // The header is followed by a one-byte count and one transaction.
    let tx = &unreadable[81..];
    assert!(tx[4..6] == [0, 2]);
    assert!(matches!(
        verify_block(&unreadable, b.block_hash()),
        Err(ProofError::Undecodable)
    ));
    assert!(matches!(
        verify_tx(tx, b.txdata[0].compute_txid()),
        Err(ProofError::Undecodable)
    ));
}

#[test]
fn verified_tx_must_match_txid_and_not_be_64_bytes() {
    let tx = spend(&coinbase(1, 1), 0, 5000, 3);
    let raw = serialize(&tx);
    assert_eq!(verify_tx(&raw, tx.compute_txid()).unwrap(), tx);
    let other = spend(&coinbase(2, 1), 0, 5000, 3);
    assert_eq!(
        verify_tx(&raw, other.compute_txid()).unwrap_err(),
        ProofError::WrongHash
    );
    let mut small = tx;
    small.output[0].script_pubkey = bitcoin::ScriptBuf::from_bytes(vec![0x51; 4]);
    assert_eq!(small.base_size(), 64);
    for witness in [
        bitcoin::Witness::new(),
        bitcoin::Witness::from_slice(&[[1; 32]]),
    ] {
        small.input[0].witness = witness;
        assert_eq!(
            verify_tx(&serialize(&small), small.compute_txid()).unwrap_err(),
            ProofError::SuspiciousSize
        );
    }
}

#[test]
fn merkle_branch_checks_every_position_and_rejects_tampering() {
    let b = block_with_txs(4); // 5 transactions: an odd level gets duplicated
    for pos in 0..b.txdata.len() {
        let branch = merkle_branch(&b, pos);
        let txid = b.txdata[pos].compute_txid();
        assert!(
            verify_merkle_branch(txid, &branch, pos as u32, &b.header).is_ok(),
            "pos {pos}"
        );
        let wrong_pos = (pos as u32) ^ 1;
        assert!(
            verify_merkle_branch(txid, &branch, wrong_pos, &b.header).is_err(),
            "pos {pos}"
        );
        let mut bad = branch.clone();
        bad[0] = TxMerkleNode::all_zeros();
        assert!(verify_merkle_branch(txid, &bad, pos as u32, &b.header).is_err());
    }
    // A position too big for the branch is malformed.
    let txid = b.txdata[0].compute_txid();
    assert!(verify_merkle_branch(txid, &merkle_branch(&b, 0), 99, &b.header).is_err());
    // A one-transaction block: empty branch, position 0, txid is the root.
    let single = mine(&genesis().header, 1, vec![], 1, REGTEST_BITS);
    assert!(verify_merkle_branch(single.txdata[0].compute_txid(), &[], 0, &single.header).is_ok());
}

#[test]
fn fee_pick_uses_the_nearest_target_that_is_not_slower() {
    let mut m = FeeMap::new();
    m.insert(1, 30.0);
    m.insert(6, 12.0);
    m.insert(144, 2.0);
    assert_eq!(fees::pick(&m, 1), Some(30.0));
    assert_eq!(fees::pick(&m, 5), Some(30.0));
    assert_eq!(fees::pick(&m, 6), Some(12.0));
    assert_eq!(fees::pick(&m, 100), Some(12.0));
    assert_eq!(fees::pick(&m, 1008), Some(2.0));
    assert_eq!(fees::pick(&FeeMap::new(), 6), None);
}

#[test]
fn fees_use_median_normally_and_highest_when_urgent_and_are_clamped() {
    let v = [5.0, 9.0, 16.0];
    assert_eq!(fees::aggregate(&v, 12, 1000.0), Some(9.0));
    assert_eq!(fees::aggregate(&v, 6, 1000.0), Some(16.0));
    assert_eq!(fees::aggregate(&v, 2, 12.0), Some(12.0), "ceiling");
    assert_eq!(fees::aggregate(&[0.2], 12, 1000.0), Some(1.0), "floor");
    assert_eq!(
        fees::aggregate(&[4.0, 9.0], 12, 1000.0),
        Some(9.0),
        "upper middle"
    );
    assert_eq!(fees::aggregate(&[], 12, 1000.0), None);
    assert_eq!(fees::sat_vb_to_btc_kvb(1.0), 0.00001);
}

#[test]
fn one_source_cannot_set_the_fee_alone() {
    // Seen live on signet, 2026-11-30: one explorer said 1,999 sat/vB while
    // the others said under 1. The old rule answered 1000 (the ceiling).
    let live = [0.1, 0.966, 1999.072];
    assert_eq!(
        fees::aggregate(&live, 2, 1000.0),
        Some(1.932),
        "2x the next"
    );
    assert_eq!(
        fees::aggregate(&live, 12, 1000.0),
        Some(1.0),
        "median, floor"
    );
    // Two sources: no way to tell who's wrong, so pay the higher one (a low
    // liar must not drag a justice transaction down to the floor).
    assert_eq!(fees::aggregate(&[1e-9, 50.0], 2, 1000.0), Some(50.0));
    assert_eq!(fees::aggregate(&[1e-9, 50.0], 12, 1000.0), Some(50.0));
    assert_eq!(fees::aggregate(&[1.0, 1999.0], 2, 1000.0), Some(1000.0));
    // Two liars of three can't drag it below twice their figure.
    assert_eq!(fees::aggregate(&[1e-9, 1e-9, 50.0], 2, 1000.0), Some(1.0));
    // A real spike seen first by one source still raises the answer.
    assert_eq!(
        fees::aggregate(&[50.0, 60.0, 500.0], 2, 1000.0),
        Some(120.0)
    );
    // A low liar doesn't pull an urgent fee down when two others agree.
    assert_eq!(fees::aggregate(&[1.0, 50.0, 52.0], 2, 1000.0), Some(52.0));
    // Two sources that agree on a high fee are believed.
    assert_eq!(fees::aggregate(&[5.0, 90.0, 100.0], 2, 1000.0), Some(100.0));
    // The median isn't touched when it isn't the top value.
    assert_eq!(fees::aggregate(&[1.0, 10.0, 11.0], 12, 1000.0), Some(10.0));
    // Exactly twice is allowed; the cap still respects the ceiling.
    assert_eq!(fees::aggregate(&[5.0, 10.0, 20.0], 2, 1000.0), Some(20.0));
    assert_eq!(
        fees::aggregate(&[5.0, 600.0, 2000.0], 2, 1000.0),
        Some(1000.0)
    );
    // Four sources: the median isn't capped; urgent is capped against the third.
    assert_eq!(
        fees::aggregate(&[1.0, 2.0, 3.0, 50.0], 12, 1000.0),
        Some(3.0)
    );
    assert_eq!(
        fees::aggregate(&[1.0, 2.0, 3.0, 50.0], 2, 1000.0),
        Some(6.0)
    );
}

#[test]
fn fee_disagreement_is_more_than_double() {
    assert!(!fees::disagree(&[10.0, 20.0]));
    assert!(fees::disagree(&[10.0, 20.1]));
    assert!(!fees::disagree(&[7.0]));
}

#[tokio::test(start_paused = true)]
async fn token_bucket_allows_a_burst_then_the_rate() {
    let start = tokio::time::Instant::now();
    let mut b = TokenBucket::new(1.0, 3.0, start);
    for _ in 0..3 {
        assert_eq!(b.take(start), Duration::ZERO);
    }
    assert_eq!(b.take(start), Duration::from_secs(1));
    // Asking for more than the hard ceiling is clamped to 2 per second.
    let mut fast = TokenBucket::new(50.0, 1.0, start);
    assert_eq!(fast.take(start), Duration::ZERO);
    assert_eq!(fast.take(start), Duration::from_millis(500));
}

#[test]
fn refunding_one_token_preserves_the_fraction_already_earned() {
    let start = tokio::time::Instant::now();
    let mut bucket = TokenBucket::new(0.01, 1.0, start);
    assert_eq!(bucket.take(start), Duration::ZERO);
    let later = start + Duration::from_secs(25);
    assert_eq!(bucket.take(later), Duration::from_secs(75));
    bucket.refund(bucket.last_ticket());
    assert_eq!(bucket.take(later), Duration::from_secs(75));
    assert_eq!(bucket.take(later), Duration::from_secs(175));
}

#[test]
fn cancelling_all_queued_slots_restores_the_budget_in_any_order() {
    let start = tokio::time::Instant::now();
    for order in [[0, 2, 1], [1, 0, 2], [2, 1, 0]] {
        let mut bucket = TokenBucket::new(2.0, 1.0, start);
        assert_eq!(bucket.take(start), Duration::ZERO);
        let tickets = [500, 1000, 1500].map(|ms| {
            assert_eq!(bucket.take(start), Duration::from_millis(ms));
            bucket.last_ticket()
        });
        for i in order {
            bucket.refund(tickets[i]);
        }
        assert_eq!(bucket.take(start), Duration::from_millis(500));
        assert_eq!(bucket.take(start), Duration::from_millis(1000));
    }
}

#[test]
fn backoff_doubles_from_five_seconds_to_a_ten_minute_cap() {
    let secs: Vec<u64> = (1..=9).map(|n| backoff(n, 0.0).as_secs()).collect();
    assert_eq!(secs, vec![5, 10, 20, 40, 80, 160, 320, 600, 600]);
    assert_eq!(
        backoff(1, 0.5),
        Duration::from_millis(5500),
        "jitter adds up to 20%"
    );
}

/// BIP34 the way Bitcoin Core checks it (`ContextualCheckBlock`): the
/// coinbase scriptSig must start with `CScript() << nHeight`. Core pushes
/// 0 as OP_0, 1 to 16 as OP_1..OP_16 (one opcode, no data), and anything
/// else as the shortest little-endian number with a sign bit, so 128 needs
/// a 0x00 after 0x80 (0x80 alone would be negative zero).
#[test]
fn the_coinbase_height_matches_cores_bip34_encoding() {
    use trust_issues::proof::coinbase_height_is;
    let with_script_sig = |bytes: &[u8]| {
        let mut b = genesis();
        b.txdata[0].input[0].script_sig = bitcoin::ScriptBuf::from_bytes(bytes.to_vec());
        b
    };
    let cases: &[(u32, &[u8], bool)] = &[
        (0, &[0x00], true),
        (1, &[0x51], true),
        // Core's miner adds OP_0 after small heights; only the start counts.
        (1, &[0x51, 0x00], true),
        (1, &[0x01, 0x01], false),
        (16, &[0x60], true),
        (16, &[0x01, 0x10], false),
        (17, &[0x01, 0x11], true),
        (17, &[0x61], false),
        (17, &[0x02, 0x11, 0x00], false),
        (127, &[0x01, 0x7f], true),
        (128, &[0x02, 0x80, 0x00], true),
        (128, &[0x01, 0x80], false),
        (255, &[0x02, 0xff, 0x00], true),
        (256, &[0x02, 0x00, 0x01], true),
        (32_767, &[0x02, 0xff, 0x7f], true),
        (32_768, &[0x03, 0x00, 0x80, 0x00], true),
        (32_768, &[0x02, 0x00, 0x80], false),
        (8_388_608, &[0x04, 0x00, 0x00, 0x80, 0x00], true),
        (331_314, &[0x03, 0x32, 0x0e, 0x05], true),
        (331_314, &[0x03, 0x32, 0x0e, 0x05, 0xff], true),
        (331_314, &[0x03, 0x33, 0x0e, 0x05], false),
        (331_314, &[], false),
    ];
    for &(height, script, ok) in cases {
        assert_eq!(
            coinbase_height_is(&with_script_sig(script), height),
            ok,
            "height {height}, scriptSig {script:02x?}"
        );
    }
}

#[test]
fn duplicated_merkle_nodes_only_prove_the_left_position() {
    for (n, pos, false_pos) in [(2, 2, 3), (4, 4, 6)] {
        let block = block_with_txs(n);
        let txid = block.txdata[pos].compute_txid();
        let branch = merkle_branch(&block, pos);
        verify_merkle_branch(txid, &branch, pos as u32, &block.header).unwrap();
        for wrong in [false_pos, 1 << branch.len()] {
            assert_eq!(
                verify_merkle_branch(txid, &branch, wrong, &block.header),
                Err(ProofError::BadMerkleProof)
            );
        }
    }
}

#[test]
fn spare_tokens_preserve_the_reserve_and_never_book_future_slots() {
    let now = tokio::time::Instant::now();
    let mut one = TokenBucket::new(0.25, 1.0, now);
    assert!(one.try_take_spare(now));
    assert!(!one.try_take_spare(now + Duration::from_secs(3)));
    assert!(one.try_take_spare(now + Duration::from_secs(4)));
    let mut slow = TokenBucket::new(0.249, 5.0, now);
    assert!(!slow.try_take_spare(now));
    let mut b = TokenBucket::new(0.5, 2.0, now);
    assert!(b.try_take_spare(now));
    for _ in 0..100 {
        assert!(!b.try_take_spare(now));
    }
    assert_eq!(b.take(now), Duration::ZERO);
    assert_eq!(b.take(now), Duration::from_secs(2));
    let ticket = b.last_ticket();
    assert!(!b.try_take_spare(now + Duration::from_secs(1)));
    assert_eq!(b.last_ticket(), ticket);
    b.refund(ticket);
    assert!(!b.try_take_spare(now + Duration::from_secs(3)));
    assert!(b.try_take_spare(now + Duration::from_secs(4)));
    assert_eq!(b.take(now + Duration::from_secs(4)), Duration::ZERO);
}

#[test]
fn quotes_below_the_floor_alone_are_not_a_disagreement() {
    // 0.25 and 1.0 both serve 1 sat/vB, so there is nothing to warn about.
    let d = fees::decision(&[0.25, 1.0, 1.0], 2, 1000.0, None);
    assert_eq!(d.served, Some(1.0));
    assert!(!d.disagreement());
    assert!(!fees::disagree(&[0.25, 1.0]));
    // Two sources: 0.1 and 2.0 are 1 and 2 once floored, exactly twice.
    let d = fees::decision(&[0.1, 2.0], 2, 1000.0, None);
    assert_eq!(d.served, Some(2.0));
    assert!(!d.disagreement());
    // A real split above the floor still counts.
    assert!(fees::decision(&[0.25, 1.0, 3.0], 2, 1000.0, None).disagreement());
    assert!(fees::disagree(&[0.5, 2.5]));
}
