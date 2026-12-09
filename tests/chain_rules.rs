//! The header chain accepts only headers that link, meet their proof of
//! work, follow the difficulty rules, aren't from the far future and are
//! later than the median time of the 11 blocks before them, and it
//! follows the branch with the most work.

mod common;

use bitcoin::{CompactTarget, Network};
use common::*;
use std::time::Duration;
use tokio::time::Instant;
use trust_issues::chain::{ChainError, HeaderChain, MAX_FUTURE_SECS};
use trust_issues::node::{OLD_BLOCK_DEADLINE, RPC_MISC_ERROR, RpcError};
use trust_issues::source::SourceError;

fn headers(blocks: &[bitcoin::Block], from: usize) -> Vec<bitcoin::block::Header> {
    blocks[from..].iter().map(|b| b.header).collect()
}

fn now_after(blocks: &[bitcoin::Block]) -> u64 {
    u64::from(blocks.last().unwrap().header.time) + 60
}

#[test]
fn valid_chain_extends_from_checkpoint() {
    let blocks = build_chain(20, 1);
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    let c = chain
        .connect(&headers(&blocks, 1), now_after(&blocks))
        .unwrap();
    assert!(c.new_best);
    assert_eq!(c.reorg_depth, 0);
    assert_eq!(chain.tip_height(), 20);
    assert_eq!(chain.tip_hash(), blocks[20].block_hash());
    assert_eq!(chain.hash_at(7), Some(blocks[7].block_hash()));
    assert_eq!(chain.confirmations(&blocks[20].block_hash()), Some(1));
    assert_eq!(
        chain.next_on_best(&blocks[3].block_hash()),
        Some(blocks[4].block_hash())
    );
}

#[test]
fn checkpoint_above_genesis_hides_older_heights_except_genesis() {
    let blocks = build_chain(10, 1);
    let mut chain = HeaderChain::new(Network::Regtest, 5, blocks[5].header);
    chain
        .connect(&headers(&blocks, 6), now_after(&blocks))
        .unwrap();
    assert_eq!(chain.tip_height(), 10);
    assert_eq!(chain.hash_at(3), None);
    assert_eq!(chain.hash_at(0), Some(genesis().block_hash()));
    assert_eq!(chain.hash_at(5), Some(blocks[5].block_hash()));
}

#[test]
fn rejects_header_failing_proof_of_work() {
    let blocks = build_chain(3, 1);
    let mut bad = blocks[3].header;
    // Find a nonce whose hash misses the target.
    while bad.validate_pow(bad.target()).is_ok() {
        bad.nonce = bad.nonce.wrapping_add(1);
    }
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    let mut hs = headers(&blocks, 1);
    hs[2] = bad;
    let err = chain.connect(&hs, now_after(&blocks)).unwrap_err();
    assert!(matches!(err, ChainError::BadPow { .. }), "{err:?}");
    // Nothing from the bad batch was added.
    assert_eq!(chain.tip_height(), 0);
}

#[test]
fn rejects_target_easier_than_the_network_allows() {
    let blocks = build_chain(1, 1);
    let easy = mine(&blocks[1].header, 2, vec![], 9, 0x2100_ffff);
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    chain
        .connect(&headers(&blocks, 1), now_after(&blocks))
        .unwrap();
    let err = chain
        .connect(&[easy.header], now_after(&blocks) + 600)
        .unwrap_err();
    assert!(
        matches!(err, ChainError::TargetAboveLimit { .. }),
        "{err:?}"
    );
}

#[test]
fn rejects_difficulty_change_where_none_is_allowed() {
    let blocks = build_chain(1, 1);
    let harder = mine(&blocks[1].header, 2, vec![], 9, 0x207f_fffe);
    assert_ne!(
        harder.header.bits,
        CompactTarget::from_consensus(REGTEST_BITS)
    );
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    chain
        .connect(&headers(&blocks, 1), now_after(&blocks))
        .unwrap();
    let err = chain
        .connect(&[harder.header], now_after(&blocks) + 600)
        .unwrap_err();
    assert!(
        matches!(err, ChainError::BadDifficulty { height: 2, .. }),
        "{err:?}"
    );
}

#[test]
fn rejects_header_more_than_two_hours_in_the_future() {
    let blocks = build_chain(2, 1);
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    let now = u64::from(blocks[2].header.time) - MAX_FUTURE_SECS - 1;
    let err = chain.connect(&headers(&blocks, 1), now).unwrap_err();
    assert!(matches!(err, ChainError::TimeTooNew { .. }), "{err:?}");
}

#[test]
fn rejects_unknown_parent_and_broken_links() {
    let blocks = build_chain(4, 1);
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    let err = chain
        .connect(&headers(&blocks, 2), now_after(&blocks))
        .unwrap_err();
    assert!(matches!(err, ChainError::UnknownParent(_)), "{err:?}");
    let hs = vec![blocks[1].header, blocks[3].header];
    let err = chain.connect(&hs, now_after(&blocks)).unwrap_err();
    assert!(matches!(err, ChainError::BadLink { height: 2 }), "{err:?}");
}

#[test]
fn switches_to_a_fork_with_more_work_and_reports_reorg_depth() {
    let main = build_chain(10, 1);
    let longer = fork(&main, 7, 5, 2); // 8 blocks at heights 8..12
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    chain
        .connect(&headers(&main, 1), now_after(&longer))
        .unwrap();
    let c = chain
        .connect(&headers(&longer, 8), now_after(&longer))
        .unwrap();
    assert!(c.new_best);
    assert_eq!(c.reorg_depth, 3, "heights 8, 9 and 10 were replaced");
    assert_eq!(chain.tip_hash(), longer[12].block_hash());
    assert!(!chain.is_best(&main[10].block_hash()));
    assert_eq!(chain.confirmations(&main[9].block_hash()), None);
}

#[test]
fn ignores_a_fork_with_less_work() {
    let main = build_chain(10, 1);
    let shorter = fork(&main, 5, 3, 2);
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    chain.connect(&headers(&main, 1), now_after(&main)).unwrap();
    let c = chain
        .connect(&headers(&shorter, 6), now_after(&main))
        .unwrap();
    assert!(!c.new_best);
    assert_eq!(chain.tip_hash(), main[10].block_hash());
    assert!(
        chain.contains(&shorter[8].block_hash()),
        "kept as a side branch"
    );
    assert!(!chain.is_best(&shorter[8].block_hash()));
}

/// A regtest block on `prev` at `time` (regtest work is trivial to redo).
fn mine_at(prev: &bitcoin::block::Header, height: u32, time: u32) -> bitcoin::Block {
    let mut b = mine(prev, height, vec![], 7, REGTEST_BITS);
    b.header.time = time;
    b.header.nonce = 0;
    while b.header.validate_pow(b.header.target()).is_err() {
        b.header.nonce += 1;
    }
    b
}

#[test]
fn rejects_header_not_later_than_the_median_of_the_last_eleven() {
    let blocks = build_chain(20, 1);
    let mut chain = HeaderChain::new(Network::Regtest, 0, genesis().header);
    chain
        .connect(&headers(&blocks, 1), now_after(&blocks))
        .unwrap();
    // Times rise by 600 s, so the median of blocks 10..=20 is block 15's.
    let mtp = blocks[15].header.time;
    assert_eq!(chain.median_time_past(&blocks[20].block_hash()), mtp);
    let equal = mine_at(&blocks[20].header, 21, mtp);
    let err = chain
        .connect(&[equal.header], now_after(&blocks))
        .unwrap_err();
    assert!(matches!(err, ChainError::TimeTooOld { .. }), "{err:?}");
    assert!(err.to_string().contains("median time"), "{err}");
    // One second later is fine, even though it's before block 20's time.
    let later = mine_at(&blocks[20].header, 21, mtp + 1);
    chain.connect(&[later.header], now_after(&blocks)).unwrap();
    assert_eq!(chain.tip_height(), 21);

    // Inside one batch too: the times of headers earlier in the batch count,
    // and nothing from a failing batch is kept.
    let mut fresh = HeaderChain::new(Network::Regtest, 0, genesis().header);
    let mut hs = headers(&blocks, 1);
    hs.push(equal.header);
    let err = fresh.connect(&hs, now_after(&blocks)).unwrap_err();
    assert!(matches!(err, ChainError::TimeTooOld { .. }), "{err:?}");
    assert_eq!(fresh.tip_height(), 0);
}

#[test]
fn the_median_time_rule_waits_for_eleven_known_headers_above_a_checkpoint() {
    // Just above a checkpoint we don't know the 11 earlier times, and the
    // median of fewer, more recent ones could wrongly refuse an honest
    // header, so the rule is skipped there.
    let blocks = build_chain(10, 1);
    let mut chain = HeaderChain::new(Network::Regtest, 10, blocks[10].header);
    let early = mine_at(&blocks[10].header, 11, blocks[10].header.time - 1000);
    chain.connect(&[early.header], now_after(&blocks)).unwrap();
    assert_eq!(chain.tip_height(), 11);

    // Once 11 headers are known (heights 10 to 20), it applies.
    let mut chain = HeaderChain::new(Network::Regtest, 10, blocks[10].header);
    let mut more = blocks[..=10].to_vec();
    extend(&mut more, 10, 2);
    chain
        .connect(&headers(&more, 11), now_after(&more))
        .unwrap();
    let mtp = more[15].header.time;
    let old = mine_at(&more[20].header, 21, mtp);
    let err = chain.connect(&[old.header], now_after(&more)).unwrap_err();
    assert!(matches!(err, ChainError::TimeTooOld { .. }), "{err:?}");
}

// ---------- retargeting exactly like Bitcoin Core (review, 2026-11-17) ----------

/// Signet's rules with a 4-block retarget interval and regtest's easy
/// limit, so a test can mine its way to a retarget boundary.
fn short_signet_params() -> bitcoin::params::Params {
    let mut p = bitcoin::params::Params::new(Network::Signet);
    p.pow_target_timespan = 4 * 600;
    p.max_attainable_target =
        bitcoin::Target::from_compact(CompactTarget::from_consensus(REGTEST_BITS));
    p
}

/// A header on `prev` at `time` with `bits`, mined to meet them.
fn mine_bits(prev: &bitcoin::block::Header, time: u32, bits: u32) -> bitcoin::block::Header {
    let mut h = mine(prev, 0, vec![], 7, bits).header;
    h.time = time;
    h.nonce = 0;
    while h.validate_pow(h.target()).is_err() {
        h.nonce += 1;
    }
    h
}

/// A base header (height 0) and three more with `bits`, `step` seconds
/// apart: the first retarget period. Returns the base and the three.
fn first_period(bits: u32, step: u32) -> (bitcoin::block::Header, Vec<bitcoin::block::Header>) {
    let mut base = genesis().header;
    base.bits = CompactTarget::from_consensus(bits);
    // Mined too: it may be given as a period's first header.
    while base.validate_pow(base.target()).is_err() {
        base.nonce += 1;
    }
    let mut hs: Vec<bitcoin::block::Header> = Vec::new();
    let mut prev = base;
    for _ in 0..3 {
        let h = mine_bits(&prev, prev.time + step, bits);
        hs.push(h);
        prev = h;
    }
    (base, hs)
}

#[test]
fn at_a_retarget_the_bits_must_be_exactly_what_core_computes() {
    let p = short_signet_params();
    // The period took 300 s for three blocks spaced 100 s: well under the
    // 2400 s target, so the target shrinks (to a quarter at most).
    let (base, hs) = first_period(0x1f7f_ffff, 400);
    let last = *hs.last().unwrap();
    let now = u64::from(last.time) + 10_000;
    // timespan = 3 * 400 = 1200 of 2400: half the target.
    let expected = 0x1f3f_ffff;
    let mut chain = HeaderChain::with_params(p.clone(), 0, base);
    chain.connect(&hs, now).unwrap();
    for bits in [expected - 1, expected + 1, 0x1f2f_ffff, 0x1f7f_ffff] {
        let h = mine_bits(&last, last.time + 400, bits);
        let err = chain.check(&[h], now).unwrap_err();
        assert!(
            matches!(err, ChainError::BadDifficulty { height: 4, .. }),
            "{bits:x}: {err:?}"
        );
    }
    let h = mine_bits(&last, last.time + 400, expected);
    chain.connect(&[h], now).unwrap();
    assert_eq!(chain.tip_height(), 4);
    // Between boundaries nothing may change.
    let next = mine_bits(&h, h.time + 400, expected + 1);
    assert!(matches!(
        chain.check(&[next], now).unwrap_err(),
        ChainError::BadDifficulty { height: 5, .. }
    ));
}

#[test]
fn an_honest_four_times_harder_retarget_survives_compact_rounding() {
    // A quarter of 0x2014fcee's target is 0x53f3b.8 in the compact form's
    // units, which rounds down to 0x20053f3b: just under a strict quarter.
    // Bitcoin Core computes exactly that, so it must be accepted.
    let p = short_signet_params();
    let (base, hs) = first_period(0x2014_fcee, 1);
    let last = *hs.last().unwrap();
    let now = u64::from(last.time) + 10_000;
    let h = mine_bits(&last, last.time + 1, 0x2005_3f3b);

    // With the whole period known (exact rule).
    let mut chain = HeaderChain::with_params(p.clone(), 0, base);
    chain.connect(&hs, now).unwrap();
    chain.connect(&[h], now).unwrap();
    assert_eq!(chain.tip_height(), 4);

    // Starting from a checkpoint inside the period, with the headers below
    // it walked back by hash (as the node does): the same header is
    // accepted, one unit harder is not.
    let mut chain = HeaderChain::with_params(p, 3, last);
    walk(&mut chain, &[hs[1], hs[0], base]);
    let too_hard = mine_bits(&last, last.time + 1, 0x2005_3f3a);
    assert!(matches!(
        chain.check(&[too_hard], now).unwrap_err(),
        ChainError::BadDifficulty { height: 4, .. }
    ));
    chain.connect(&[h], now).unwrap();
    assert_eq!(chain.tip_height(), 4);
}

#[test]
fn the_retarget_matches_real_signet_and_cores_rounding() {
    use trust_issues::chain::next_work_required;
    let p = bitcoin::params::Params::new(Network::Signet);
    let bits = CompactTarget::from_consensus;
    // Real signet, read from a local node: the period 328608..330623 took
    // 1793327751 to 1794548120 at 0x1d14cd85, and block 330624 carries
    // 0x1d14fcee.
    assert_eq!(
        next_work_required(bits(0x1d14_cd85), 1_793_327_751, 1_794_548_120, &p),
        bits(0x1d14_fcee)
    );
    // Four times harder from the current signet bits rounds to 0x1d053f3b,
    // a hair under a strict quarter (what the old check demanded).
    assert_eq!(
        next_work_required(bits(0x1d14_fcee), 1000, 1000 + 60, &p),
        bits(0x1d05_3f3b)
    );
    assert!(
        bitcoin::Target::from_compact(bits(0x1d05_3f3b))
            < bitcoin::Target::from_compact(bits(0x1d14_fcee)).min_transition_threshold()
    );
    // Time running backwards counts as the fastest period, as in Core.
    assert_eq!(
        next_work_required(bits(0x1d14_fcee), 2000, 1000, &p),
        bits(0x1d05_3f3b)
    );
    // Four times easier is capped at signet's limit.
    assert_eq!(
        next_work_required(bits(0x1e03_77ae), 0, 10 * 1_209_600, &p),
        bits(0x1e03_77ae)
    );
}

// ---------- second review (2026-11-17) ----------

#[test]
fn a_retarget_just_above_a_checkpoint_needs_the_periods_first_header() {
    // A checkpoint at height 3 (inside the first 4-block period): the
    // period's first header (height 0) is below it, so the exact retarget
    // can't be computed from the chain alone.
    let p = short_signet_params();
    let (base, hs) = first_period(0x1f7f_ffff, 400);
    let last = *hs.last().unwrap();
    let now = u64::from(last.time) + 10_000;
    let expected = 0x1f3f_ffff;
    let mut chain = HeaderChain::with_params(p, 3, last);

    // One unit harder than Core computes: inside Core's permitted range,
    // which is all 5f78d99 checked here, so it was accepted.
    let harder = mine_bits(&last, last.time + 400, expected - 1);
    let err = chain.check(&[harder], now).unwrap_err();
    assert_eq!(err, ChainError::NeedPeriodStart { height: 0, at: 4 });
    // So is the exact header: without the first header nothing passes.
    let exact = mine_bits(&last, last.time + 400, expected);
    assert_eq!(
        chain.check(&[exact], now).unwrap_err(),
        ChainError::NeedPeriodStart { height: 0, at: 4 }
    );

    // The walk back takes only the header with the hash it asked for: not
    // one from another height, nor the right one with other bits.
    assert_eq!(chain.walk_back_next(), Some((2, hs[1].block_hash())));
    assert!(chain.add_walked(hs[0]).is_err());
    let mut other_bits = hs[1];
    other_bits.bits = CompactTarget::from_consensus(REGTEST_BITS);
    assert!(chain.add_walked(other_bits).is_err());
    assert_eq!(chain.walked_len(), 0);
    // Part of the way is not enough.
    walk(&mut chain, &[hs[1], hs[0]]);
    assert_eq!(
        chain.check(&[exact], now).unwrap_err(),
        ChainError::NeedPeriodStart { height: 0, at: 4 }
    );

    // With the walk at the first header the retarget is exact, and a
    // wrong one is provably wrong.
    walk(&mut chain, &[base]);
    assert!(chain.walk_back_done());
    assert!(chain.add_walked(base).is_err());
    assert!(matches!(
        chain.check(&[harder], now).unwrap_err(),
        ChainError::BadDifficulty { height: 4, .. }
    ));
    chain.connect(&[exact], now).unwrap();
    assert_eq!(chain.tip_height(), 4);
}

#[test]
fn bits_that_overflow_or_go_negative_are_refused_like_core() {
    use trust_issues::chain::decode_compact;
    let bits = CompactTarget::from_consensus;
    // rust-bitcoin wraps the shift: 0x3f3fffff decodes to 0x1f3fffff's
    // target. Bitcoin Core's SetCompact reports an overflow.
    assert_eq!(
        bitcoin::Target::from_compact(bits(0x3f3f_ffff)),
        bitcoin::Target::from_compact(bits(0x1f3f_ffff))
    );
    for (b, ok) in [
        (0x1d14_fcee, true),
        (0x3d14_fcee, false),
        (0x2200_00ff, true),
        (0x2200_0100, false),
        (0x2100_ffff, true),
        (0x2101_0000, false),
        (0x2300_0001, false),
        (0x0480_0001, false),
        (0x0400_0000, false),
        (0x0000_0000, false),
        (0x0100_3456, false),
        (0x0112_3456, true),
        (0x0180_0000, false),
    ] {
        assert_eq!(decode_compact(bits(b)).is_some(), ok, "{b:08x}");
    }
    assert_eq!(
        decode_compact(bits(0x0112_3456)),
        Some(bitcoin::Target::from_be_bytes({
            let mut t = [0u8; 32];
            t[31] = 0x12;
            t
        }))
    );

    // In the chain: at the retarget above a checkpoint, the overflowing
    // form of the expected bits met its (wrapped) target and fell inside
    // Core's permitted range, so 5f78d99 accepted it.
    let (_, hs) = first_period(0x1f7f_ffff, 400);
    let last = *hs.last().unwrap();
    let now = u64::from(last.time) + 10_000;
    let chain = HeaderChain::with_params(short_signet_params(), 3, last);
    let overflow = mine_bits(&last, last.time + 400, 0x3f3f_ffff);
    assert!(overflow.validate_pow(overflow.target()).is_ok());
    assert!(matches!(
        chain.check(&[overflow], now).unwrap_err(),
        ChainError::BadBits { .. }
    ));
}

fn real_header(hex: &str) -> bitcoin::block::Header {
    use bitcoin::hex::FromHex;
    bitcoin::consensus::encode::deserialize(&Vec::<u8>::from_hex(hex.trim()).unwrap()).unwrap()
}

#[test]
fn the_real_retarget_at_330624_is_exact_from_a_checkpoint_inside_its_period() {
    use bitcoin::hex::FromHex;
    let h623 = real_header(include_str!("fixtures/signet-330623-header.hex"));
    let h608 = real_header(include_str!("fixtures/signet-328608-header.hex"));
    let b624: bitcoin::Block = bitcoin::consensus::encode::deserialize(
        &Vec::<u8>::from_hex(include_str!("fixtures/signet-330624-block.hex").trim()).unwrap(),
    )
    .unwrap();
    let h624 = b624.header;
    assert_eq!(h624.bits, CompactTarget::from_consensus(0x1d14_fcee));
    let now = u64::from(h624.time) + 60;
    let mut chain = HeaderChain::new(Network::Signet, 330_623, h623);
    assert_eq!(
        chain.check(&[h624], now).unwrap_err(),
        ChainError::NeedPeriodStart {
            height: 328_608,
            at: 330_624
        }
    );
    // Walk back from the checkpoint through the real headers, 330622 down
    // to 328608: each proven by its hash, and no more than that kept.
    let period: Vec<bitcoin::block::Header> =
        include_bytes!("fixtures/signet-328608-to-330623-headers.bin")
            .chunks(80)
            .map(|c| bitcoin::consensus::encode::deserialize(c).unwrap())
            .collect();
    assert_eq!(period[0], h608);
    assert_eq!(period[2015], h623);
    let below: Vec<_> = period[..2015].iter().rev().copied().collect();
    walk(&mut chain, &below);
    assert!(chain.walk_back_done());
    assert_eq!(chain.walked_len(), 2015);
    assert_eq!(chain.hash_at(328_608), Some(h608.block_hash()));
    assert_eq!(
        chain.walked_header(&h608.block_hash()),
        Some((328_608, h608))
    );
    assert_eq!(chain.hash_at(328_607), None);
    // One unit harder: Core's permitted range allows it (5f78d99 did), the
    // exact rule doesn't. The bits are checked before the proof of work,
    // so an unmined header shows which rule refuses it.
    let mut harder = h624;
    harder.bits = CompactTarget::from_consensus(0x1d14_fced);
    assert!(matches!(
        chain.check(&[harder], now).unwrap_err(),
        ChainError::BadDifficulty {
            height: 330_624,
            ..
        }
    ));
    let mut overflow = h624;
    overflow.bits = CompactTarget::from_consensus(0x3d14_fcee);
    assert!(matches!(
        chain.check(&[overflow], now).unwrap_err(),
        ChainError::BadBits { .. }
    ));
    chain.connect(&[h624], now).unwrap();
    assert_eq!(chain.tip_hash(), h624.block_hash());
}

// ---------- third review (2026-11-17): walking back from the checkpoint ----------

/// Regtest's rules, but retargeting every 16 blocks, so a node test can
/// reach a retarget on blocks it mines itself.
fn retargeting_regtest() -> bitcoin::params::Params {
    let mut p = bitcoin::params::Params::new(Network::Regtest);
    p.no_pow_retargeting = false;
    p.pow_target_timespan = 16 * 600;
    p
}

/// A regtest chain of `n` blocks 800 s apart: slower than the target, so
/// every retarget stays at regtest's limit and the bits never change.
fn slow_chain(n: u32) -> Vec<bitcoin::Block> {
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

/// A fake explorer showing `blocks`, serving every header by hash quickly.
fn indexed_source(name: &str, blocks: &[bitcoin::Block]) -> std::sync::Arc<FakeSource> {
    let s = FakeSource::honest(name, blocks);
    s.with(|st| {
        st.extra_headers = blocks.iter().map(|b| (b.block_hash(), b.header)).collect();
    });
    s
}

fn retargeting_node(
    sources: &[std::sync::Arc<FakeSource>],
    blocks: &[bitcoin::Block],
    checkpoint: u32,
) -> trust_issues::node::Node {
    use std::sync::Arc;
    let dyns: Vec<Arc<dyn trust_issues::source::Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn trust_issues::source::Source>)
        .collect();
    let clock = Arc::new(trust_issues::node::ManualClock::new(now_after(blocks)));
    trust_issues::node::Node::new(
        settings(Some((checkpoint, blocks[checkpoint as usize].block_hash()))),
        dyns,
        clock,
    )
    .with_chain_params(retargeting_regtest())
}

#[tokio::test]
async fn a_checkpoint_just_below_the_first_retarget_needs_no_vote_on_genesis() {
    let blocks = slow_chain(20);
    let up = indexed_source("up", &blocks);
    let down = indexed_source("down", &blocks);
    down.with(|st| st.fail = Some(trust_issues::source::SourceError::Transport("down".into())));
    // The checkpoint is the last block of the first period, so the
    // retarget at 16 needs the period's first block: genesis, which we
    // know ourselves. d2097ae asked two explorers to vote on it, and one
    // was down: the chain stopped at 15.
    let node = retargeting_node(&[up, down], &blocks, 15);
    node.start().await.expect("start");
    for _ in 0..3 {
        node.tick().await;
    }
    assert_eq!(
        node.with_chain(|c| c.tip_height()),
        20,
        "{:?}",
        node.alarms()
    );
    assert!(!node.alarms().contains_key("retarget-held"));
}

#[tokio::test(start_paused = true)]
async fn a_retarget_proceeds_while_the_deep_walk_is_still_in_progress() {
    use std::sync::Arc;
    use trust_issues::node::{ManualClock, Node};

    let blocks = slow_chain(160);
    let mut cfg = settings(Some((159, blocks[159].block_hash())));
    cfg.electrum_headers_from = Some(0);
    let node = Node::new(
        cfg,
        vec![indexed_source("a", &blocks), indexed_source("b", &blocks)],
        Arc::new(ManualClock::new(now_after(&blocks))),
    )
    .with_chain_params(retargeting_regtest());

    node.tick().await;
    assert!(node.alarms().contains_key("retarget-held"));
    let first = node.with_chain(|chain| {
        assert_eq!(chain.tip_height(), 159);
        assert!(chain.walk_back_done());
        chain.walked_len()
    });
    node.tick().await;
    node.with_chain(|chain| {
        // The retarget is followed although the wallet-only walk goes on.
        assert_eq!(chain.tip_hash(), blocks[160].block_hash());
        assert!(chain.walked_len() > first);
        assert!(!chain.deep_walk_done());
    });
    assert!(!node.alarms().contains_key("retarget-held"));
}

#[tokio::test]
async fn an_honest_source_isnt_called_off_our_chain_while_our_retarget_hold_lasts() {
    use std::sync::Arc;
    use trust_issues::node::{LAG_SECS, ManualClock, Node};

    let blocks = slow_chain(34);
    let a = indexed_source("a", &blocks[..=33]);
    let b = indexed_source("b", &blocks[..=33]);
    // Nobody serves the header just below the checkpoint yet, so the walk
    // back to the period's first header (at 16) stays unfinished.
    for s in [&a, &b] {
        s.with(|st| st.missing_header = Some(blocks[19].block_hash()));
    }
    let clock = Arc::new(ManualClock::new(now_after(&blocks)));
    let node = Node::new(
        settings(Some((20, blocks[20].block_hash()))),
        vec![a.clone(), b.clone()],
        clock.clone(),
    )
    .with_chain_params(retargeting_regtest());
    node.start().await.expect("start");
    node.tick().await;
    assert!(node.alarms().contains_key("retarget-held"));
    assert_eq!(node.with_chain(|c| c.tip_height()), 31);
    // A new block: their tip moves on while we're still held at 31.
    for s in [&a, &b] {
        s.set_chain(&blocks);
    }
    for _ in 0..LAG_SECS / 60 + 2 {
        clock.advance(60);
        node.tick().await;
    }
    let alarms = node.alarms();
    assert!(alarms.contains_key("retarget-held"), "{alarms:?}");
    assert!(
        !alarms.keys().any(|k| k.starts_with("source-lagging:")),
        "the hold is ours, not theirs: {alarms:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn catching_up_more_than_2016_blocks_after_explorers_come_back() {
    let blocks = slow_chain(2100);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 15);
    node.start().await.expect("start");
    // Both explorers go down: nothing can be walked or followed.
    let down = trust_issues::source::SourceError::Transport("down".into());
    for s in [&a, &b] {
        s.with(|st| st.fail = Some(down.clone()));
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 15);
    // They come back 2085 blocks ahead of us: more than one walk from
    // their tip (2016 headers) can cover. d2097ae gave up there for good.
    for s in [&a, &b] {
        s.with(|st| st.fail = None);
    }
    // (Past the backoff their failures earned.)
    tokio::time::advance(trust_issues::limits::BACKOFF_CAP * 2).await;
    for _ in 0..5 {
        node.tick().await;
    }
    assert_eq!(
        node.with_chain(|c| c.tip_height()),
        2100,
        "{:?}",
        node.alarms()
    );
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
    assert!(!node.alarms().contains_key("retarget-held"));
}

/// Give the chain these headers below its checkpoint, newest first, as the
/// node's walk back does.
fn walk(chain: &mut HeaderChain, newest_first: &[bitcoin::block::Header]) {
    for h in newest_first {
        chain.add_walked(*h).unwrap();
    }
}

#[test]
fn a_deeper_floor_keeps_proven_headers_and_the_required_stop() {
    let blocks = slow_chain(31);
    let mut chain = HeaderChain::with_params(retargeting_regtest(), 31, blocks[31].header);
    chain.set_walk_floor(u32::MAX);
    assert_eq!(chain.walk_floor(), 16);
    chain.set_walk_floor(5);
    for h in (16..31).rev() {
        assert!(!chain.walk_back_done());
        assert_eq!(chain.walk_back_next(), chain.walk_back_next_deep());
        chain.add_walked(blocks[h].header).unwrap();
    }
    assert!(chain.walk_back_done());
    assert_eq!(chain.walk_back_next(), None);
    assert_eq!(
        chain.walk_back_next_deep(),
        Some((15, blocks[15].block_hash()))
    );
    assert!(chain.add_walked(blocks[14].header).is_err());
    for h in (5..16).rev() {
        chain.add_walked(blocks[h].header).unwrap();
    }
    assert!(chain.deep_walk_done());
    assert_eq!(chain.walk_back_next_deep(), None);
    assert!(chain.add_walked(blocks[4].header).is_err());
    chain.set_walk_floor(1);
    chain.set_walk_floor(3);
    assert_eq!(chain.walk_floor(), 3);
    chain.set_walk_floor(30);
    assert_eq!(chain.walk_floor(), 5);
    assert!(chain.deep_walk_done());
    assert_eq!(chain.walked_hash_at(5), Some(blocks[5].block_hash()));
    assert_eq!(
        chain.walked_header(&blocks[5].block_hash()),
        Some((5, blocks[5].header))
    );
    assert_eq!(chain.walked_hash_at(4), None);
}

#[test]
fn the_walk_back_is_bounded_by_what_the_rules_need() {
    let period: Vec<bitcoin::block::Header> =
        include_bytes!("fixtures/signet-328608-to-330623-headers.bin")
            .chunks(80)
            .map(|c| bitcoin::consensus::encode::deserialize(c).unwrap())
            .collect();
    let newest_first = |n: usize| period[..n].iter().rev().copied().collect::<Vec<_>>();
    // The last block of a period: 2015 headers back to its first, the
    // most the consensus rules require (80 bytes each).
    let mut last = HeaderChain::new(Network::Signet, 330_623, period[2015]);
    walk(&mut last, &newest_first(2015));
    assert!(last.walk_back_done());
    assert_eq!(last.walked_len(), 2015);
    // Inside a period: back to its first (330613 is 2005 in).
    let mut inside = HeaderChain::new(Network::Signet, 330_613, period[2005]);
    assert_eq!(inside.walk_back_next().map(|(h, _)| h), Some(330_612));
    walk(&mut inside, &newest_first(2005));
    assert!(inside.walk_back_done());
    assert_eq!(inside.walked_len(), 2005);
    // A period's first block needs only the 10 before it, for the
    // median-time-past rule: 330614..330623.
    let b624: bitcoin::Block = bitcoin::consensus::encode::deserialize(
        &<Vec<u8> as bitcoin::hex::FromHex>::from_hex(
            include_str!("fixtures/signet-330624-block.hex").trim(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut first = HeaderChain::new(Network::Signet, 330_624, b624.header);
    walk(
        &mut first,
        &period[2006..].iter().rev().copied().collect::<Vec<_>>(),
    );
    assert!(first.walk_back_done());
    assert_eq!(first.walked_len(), 10);
    // Regtest never retargets: nothing to walk.
    let blocks = build_chain(20, 1);
    let regtest = HeaderChain::new(Network::Regtest, 20, blocks[20].header);
    assert!(regtest.walk_back_done());
}

// ---------- fourth review (2026-11-17) ----------

/// Both explorers switch from our branch to one that runs `ahead` blocks
/// past our tip. Start counting their requests just before the next poll.
async fn explorers_switch_branches(
    tip: u32,
    depth: u32,
    ahead: u32,
    checkpoint: u32,
) -> (
    trust_issues::node::Node,
    [std::sync::Arc<FakeSource>; 2],
    bitcoin::BlockHash,
    std::sync::Arc<trust_issues::node::ManualClock>,
) {
    use std::sync::Arc;
    let honest = build_chain(tip + ahead, 1);
    let ours = if depth == 0 {
        honest[..=tip as usize].to_vec()
    } else {
        fork(&honest, tip - depth, depth, 2)
    };
    let (a, b) = (indexed_source("a", &ours), indexed_source("b", &ours));
    let dyns: Vec<Arc<dyn trust_issues::source::Source>> = [&a, &b]
        .iter()
        .map(|s| (*s).clone() as Arc<dyn trust_issues::source::Source>)
        .collect();
    let clock = Arc::new(trust_issues::node::ManualClock::new(now_after(&honest)));
    let node = trust_issues::node::Node::new(
        settings(Some((checkpoint, ours[checkpoint as usize].block_hash()))),
        dyns,
        clock.clone(),
    );
    node.start().await.expect("start");
    // Allow one round per full walk to set up our original branch.
    for _ in 0..(tip - checkpoint).div_ceil(2016) {
        node.tick().await;
    }
    assert_eq!(
        node.with_chain(|c| c.tip_hash()),
        ours[tip as usize].block_hash()
    );
    for s in [&a, &b] {
        s.set_chain(&honest);
        s.with(|st| {
            st.extra_headers
                .extend(honest.iter().map(|b| (b.block_hash(), b.header)));
            st.header_calls = 0;
            st.hash_at_calls = 0;
            st.tip_height_calls = 0;
        });
    }
    (node, [a, b], honest.last().unwrap().block_hash(), clock)
}

async fn catch_up_across_a_fork(depth: u32, ahead: u32) {
    let (node, _, honest_tip, _) = explorers_switch_branches(1100, depth, ahead, 0).await;
    for _ in 0..3 {
        node.tick().await;
    }
    assert!(
        !node.alarms().keys().any(|k| k.starts_with("source-bad:")),
        "{:?}",
        node.alarms()
    );
    assert_eq!(
        node.with_chain(|c| c.tip_hash()),
        honest_tip,
        "depth {depth}"
    );
}

#[tokio::test]
async fn catching_up_more_than_one_walk_works_across_a_fork_below_our_tip() {
    // c8b7481 stepped from exactly one walk (2016) above our tip, so the
    // walk back from there ended one header short of a fork one block
    // below our tip, and did that again every round, for good.
    for depth in [0, 1, 10] {
        catch_up_across_a_fork(depth, 2017).await;
    }
}

#[tokio::test]
async fn catching_up_across_a_fork_deeper_than_the_first_probe() {
    for depth in [145, 300, 1000] {
        catch_up_across_a_fork(depth, 2017).await;
    }
    // One full walk from the ancestor, plus one header. The old step
    // was 1872 blocks above our tip, past the end of this branch.
    catch_up_across_a_fork(300, 1717).await;
}

#[tokio::test]
async fn a_shallow_fork_costs_one_extra_height_lookup() {
    let (node, [a, b], _, _) = explorers_switch_branches(1100, 10, 2017, 0).await;
    // Only one explorer steps, so we can see where that step landed.
    b.with(|st| st.visible = 0);
    let tip = node.with_chain(|c| c.tip_height());
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), tip - 144 + 2016);
    assert_eq!(a.with(|st| st.hash_at_calls), 2);
    assert_eq!(a.with(|st| st.tip_height_calls), 1);
    assert_eq!(a.with(|st| st.header_calls), 6 + 2016 - 144 + 10);
}

#[tokio::test]
async fn a_fork_below_our_checkpoint_backs_off_across_tip_changes() {
    // Our tip is 1100, the checkpoint is 800 and the branches split at 799.
    for source_tip in [800 + 2016, 800 + 2017, 1100 + 100] {
        let (node, sources, _, _) =
            explorers_switch_branches(1100, 301, source_tip - 1100, 800).await;
        for round in 1..=2 {
            node.tick().await;
            let status = node.status();
            for (i, s) in sources.iter().enumerate() {
                let source = &status["sources"][i];
                let error = source["last_error"].as_str().unwrap_or_default();
                assert!(
                    error.contains("fork") && error.contains("checkpoint") && error.contains("800"),
                    "{error:?}"
                );
                // The first walk reaches its limit or the missing parent of
                // genesis. Only the six-header walk runs during backoff.
                let first_walk = (source_tip as usize + 2).min(2016);
                assert_eq!(s.with(|st| st.header_calls), first_walk + (round - 1) * 6);
                assert_eq!(s.with(|st| st.hash_at_calls), 3); // depths 144, 288, 300
                assert_eq!(s.with(|st| st.tip_height_calls), 0);
                assert_eq!(source["bad"], false);
                s.with(|st| st.visible -= 1);
            }
        }
    }
}

#[tokio::test]
async fn a_stale_checkpoint_hash_still_allows_the_tip_walk_to_connect() {
    let (node, [a, b], tip, _) = explorers_switch_branches(5000, 0, 7, 5000).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| {
        let stale = mine(&st.blocks[4999].header, 5000, vec![], 2, REGTEST_BITS);
        st.at_height.insert(5000, stale.block_hash());
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
    assert_eq!(a.with(|st| (st.header_calls, st.hash_at_calls)), (7, 1));
}

#[tokio::test]
async fn nearby_tips_cost_only_the_missing_headers() {
    for (depth, ahead) in [(0, 1), (0, 2), (1, 0), (1, 1), (0, 6)] {
        let (node, [a, b], hash, _) = explorers_switch_branches(5000, depth, ahead, 0).await;
        b.with(|st| st.visible = 4800);
        node.tick().await;
        assert_eq!(node.with_chain(|c| c.height_of(&hash)), Some(5000 + ahead));
        assert_eq!(
            a.with(|st| (st.header_calls, st.hash_at_calls, st.tip_height_calls)),
            ((depth + ahead) as usize, 0, 0),
            "fork depth {depth}, {ahead} ahead"
        );
    }
}

#[tokio::test]
async fn a_deep_fork_advances_from_the_headers_kept_on_a_side_branch() {
    for ancestor in [2984, 2000] {
        let (node, [a, b], honest_tip, _) =
            explorers_switch_branches(5000, 5000 - ancestor, 2017, 0).await;
        b.with(|st| st.visible = 0);
        node.tick().await;
        let step = a.with(|st| st.blocks[(ancestor + 2016) as usize].block_hash());
        assert!(
            node.with_chain(|c| c.contains(&step) && !c.is_best(&step)),
            "ancestor {ancestor}"
        );
        for _ in 0..3 {
            node.tick().await;
        }
        assert_eq!(
            node.with_chain(|c| c.tip_hash()),
            honest_tip,
            "ancestor {ancestor}"
        );
        assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
    }
}

#[tokio::test]
async fn a_taller_side_branch_can_catch_up_across_a_difficulty_change() {
    let mut params = bitcoin::params::Params::new(Network::Regtest);
    params.no_pow_retargeting = false;
    let side = slow_chain(8000);
    let mut ours = side[..=2016].to_vec();
    for height in 2017..=6000 {
        let prev = ours.last().unwrap().header;
        // Our first period after the split takes half as long. From 4032
        // on, each of our headers carries twice the work of theirs.
        let bits = if height == 4032 {
            trust_issues::chain::next_work_required(
                prev.bits,
                ours[2016].header.time,
                prev.time,
                &params,
            )
        } else {
            prev.bits
        };
        let mut block = mine(&prev, height, vec![], 2, bits.to_consensus());
        block.header.time = prev.time + 300;
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        ours.push(block);
    }
    let a = indexed_source("a", &ours);
    let b = indexed_source("b", &side);
    b.with(|st| st.visible = 2016);
    let node = trust_issues::node::Node::new(
        settings(Some((2016, side[2016].block_hash()))),
        vec![a, b.clone()],
        std::sync::Arc::new(trust_issues::node::ManualClock::new(now_after(&side))),
    )
    .with_chain_params(params);
    node.start().await.unwrap();
    for _ in 0..3 {
        node.tick().await;
    }
    b.with(|st| st.visible = 8000);
    for height in [4032, 6048, 7872] {
        node.tick().await;
        node.with_chain(|c| {
            assert_eq!(c.tip_hash(), ours[6000].block_hash());
            assert!(c.work_of(&side[height].block_hash()).unwrap() < c.tip_work());
        });
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), side[8000].block_hash());
}

#[tokio::test]
async fn a_shorter_branch_with_more_work_wins_after_more_than_one_walk() {
    use trust_issues::node::MAX_WALK;

    const FORK: usize = 16;
    const SHORT_TIP: usize = 2200;
    const LONG_TIP: usize = 4000;
    let params = retargeting_regtest();
    let long = slow_chain(LONG_TIP as u32);
    let mut short = long[..=FORK].to_vec();
    for height in FORK + 1..=SHORT_TIP {
        let prev = short.last().unwrap().header;
        let bits = if height % 16 == 0 {
            trust_issues::chain::next_work_required(
                prev.bits,
                short[height - 16].header.time,
                prev.time,
                &params,
            )
        } else {
            prev.bits
        };
        // One fast period hardens the target. The later periods keep it.
        let time = match height {
            17..32 => prev.time + 150,
            SHORT_TIP => long[LONG_TIP].header.time,
            _ => prev.time + 640,
        };
        let mut block = mine(&prev, height as u32, vec![], 2, bits.to_consensus());
        block.header.time = time;
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        short.push(block);
    }
    let works = |blocks: &[bitcoin::Block]| {
        blocks[1..]
            .iter()
            .fold(blocks[0].header.work(), |work, b| work + b.header.work())
    };
    let long_work = works(&long);
    let short_work = works(&short);
    assert!(short_work > long_work);
    assert!(short.len() < long.len() && short.len() - 1 - FORK > MAX_WALK);

    let sources = [indexed_source("a", &long), indexed_source("b", &long)];
    let node = retargeting_node(&sources, &long, 0);
    node.start().await.unwrap();
    for _ in 0..3 {
        node.tick().await;
    }
    node.with_chain(|c| {
        assert_eq!(c.tip_hash(), long[LONG_TIP].block_hash());
        assert_eq!(c.tip_work(), long_work);
    });
    for source in &sources {
        source.set_chain(&short);
        source.with(|st| {
            st.extra_headers
                .extend(short.iter().map(|b| (b.block_hash(), b.header)));
        });
    }
    for _ in 0..3 {
        node.tick().await;
    }
    node.with_chain(|c| {
        assert_eq!(c.tip_height(), SHORT_TIP as u32);
        assert_eq!(c.tip_hash(), short[SHORT_TIP].block_hash());
        assert_eq!(c.tip_work(), short_work);
        assert_eq!(c.hash_at(FORK as u32), Some(long[FORK].block_hash()));
        assert!(!c.is_best(&long[LONG_TIP].block_hash()));
    });
    assert!(node.is_synced(), "{:?}", node.alarms());
}

#[tokio::test]
async fn rotating_short_tips_cannot_repeat_a_failed_deep_walk_during_backoff() {
    use trust_issues::node::MAX_WALK;

    let (node, [a, b], _, clock) = explorers_switch_branches(4000, 3984, 0, 0).await;
    b.with(|st| st.visible = 0);
    let old_tip = node.with_chain(|c| c.tip_hash());
    a.with(|st| {
        st.visible = 2200;
        st.missing_header = Some(st.blocks[17].block_hash());
    });
    node.tick().await;
    let first_probe_count = a.with(|st| st.hash_at_calls);
    assert_eq!(a.with(|st| st.header_calls), 6 + MAX_WALK);
    assert_eq!(a.with(|st| st.tip_height_calls), 1);

    for seconds in [1, 598] {
        clock.advance(seconds);
        a.with(|st| st.visible -= 1);
        node.tick().await;
    }
    assert_eq!(a.with(|st| st.header_calls), 18 + MAX_WALK);
    assert_eq!(a.with(|st| st.hash_at_calls), first_probe_count);
    assert_eq!(a.with(|st| st.tip_height_calls), 1);
    assert_eq!(node.with_chain(|c| c.tip_hash()), old_tip);

    clock.advance(1);
    a.with(|st| st.missing_header = None);
    node.tick().await;
    let step = a.with(|st| st.blocks[16 + MAX_WALK].block_hash());
    assert!(node.with_chain(|c| c.contains(&step) && !c.is_best(&step)));
}

#[tokio::test]
async fn a_poll_skips_at_most_eight_stored_steps_and_resumes_next_poll() {
    let side = slow_chain(24_000);
    // Retarget every 16 blocks. Five fast periods give this short chain
    // more work than ten full walks on the slow branch.
    let params = retargeting_regtest();
    let mut ours = vec![genesis()];
    for height in 1..=95 {
        let prev = ours.last().unwrap().header;
        let bits = if height % 16 == 0 {
            trust_issues::chain::next_work_required(
                prev.bits,
                ours[height - 16].header.time,
                prev.time,
                &params,
            )
        } else {
            prev.bits
        };
        let mut block = mine(&prev, height as u32, vec![], 2, bits.to_consensus());
        block.header.time = prev.time + 1;
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        ours.push(block);
    }
    let a = indexed_source("a", &ours);
    let b = indexed_source("b", &side);
    b.with(|st| st.visible = 0);
    let node = retargeting_node(&[a, b.clone()], &side, 0);
    node.start().await.unwrap();
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 95);
    b.with(|st| {
        st.visible = 24_000;
        st.hash_at_heights = Some(Vec::new());
    });
    let mut last_match = 0;
    for _ in 0..24 {
        node.tick().await;
        let heights = b.with(|st| std::mem::take(st.hash_at_heights.as_mut().unwrap()));
        // Recheck the last match, then at most the interval added last poll
        // and the next interval. Never go back over an earlier interval.
        assert_eq!(heights.first(), Some(&last_match), "{heights:?}");
        assert!(heights.len() <= 3, "{heights:?}");
        assert!(
            heights.windows(2).all(|pair| pair[0] < pair[1]),
            "{heights:?}"
        );
        if heights.len() == 3 {
            last_match = heights[1];
        }
        if node.with_chain(|c| c.tip_height()) == 24_000 {
            break;
        }
    }
    assert_eq!(node.with_chain(|c| c.tip_hash()), side[24_000].block_hash());
}

#[tokio::test]
async fn a_tip_height_one_block_behind_still_allows_a_full_step() {
    // From the shared block at 956 the advertised hash is 2017 away,
    // but the height endpoint still reports a tip only 2016 away.
    let (node, [a, b], honest_tip, _) = explorers_switch_branches(1100, 144, 1873, 0).await;
    b.with(|st| st.visible = 0);
    a.with(|st| {
        st.tip_lie = Some(honest_tip);
        st.visible -= 1;
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 956 + 2016);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), honest_tip);
}

/// The advertised hash is 2017 past the fork but the height endpoint is
/// seven blocks behind. This sends the first walk one header past its limit.
async fn exhausted_walk() -> (
    trust_issues::node::Node,
    [std::sync::Arc<FakeSource>; 2],
    bitcoin::BlockHash,
    std::sync::Arc<trust_issues::node::ManualClock>,
) {
    let (node, [a, b], honest_tip, clock) = explorers_switch_branches(1100, 144, 1873, 0).await;
    b.with(|st| st.visible = 0);
    a.with(|st| {
        st.tip_lie = Some(honest_tip);
        st.visible -= 7;
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 1100);
    assert_eq!(a.with(|st| st.header_calls), 2016);
    (node, [a, b], honest_tip, clock)
}

#[tokio::test]
async fn an_exhausted_walk_retries_the_same_tip_after_ten_minutes() {
    let (node, [a, _], honest_tip, clock) = exhausted_walk().await;
    a.with(|st| st.visible += 7);
    clock.advance(599);
    node.tick().await;
    assert_eq!(a.with(|st| st.header_calls), 2016 + 6);
    clock.advance(1);
    node.tick().await;
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), honest_tip);
}

#[tokio::test]
async fn another_source_can_supply_the_missing_ancestry_during_backoff() {
    // One header left needs only the short walk. Seven needs the probes
    // to reopen as soon as the other source has advanced our best tip.
    for remaining in [1, 7] {
        let (node, [_, b], honest_tip, _) = exhausted_walk().await;
        b.with(|st| st.visible = 2973 - remaining);
        node.tick().await;
        assert_eq!(node.with_chain(|c| c.tip_height()), 2973 - remaining);
        node.tick().await;
        assert_eq!(node.with_chain(|c| c.tip_hash()), honest_tip);
    }
}

#[tokio::test]
async fn rotating_unreachable_tips_share_one_backoff_per_source() {
    let (node, [a, b], _, clock) = explorers_switch_branches(1100, 144, 1875, 0).await;
    b.with(|st| st.visible = 0);
    let mut headers = 0;
    let mut probes = 0;
    for minute in 0..=190 {
        // Interleave three unreachable tips and an already-known tip.
        let known = minute % 4 == 3;
        a.with(|st| {
            st.visible = 2966;
            st.tip_lie = Some(if known {
                genesis().block_hash()
            } else {
                st.blocks[2973 + minute % 4].block_hash()
            });
        });
        node.tick().await;
        if [0, 10, 30, 70, 130, 190].contains(&minute) {
            headers += 2016;
            probes += 1;
        } else if !known {
            headers += 6;
        }
        assert_eq!(
            a.with(|st| (st.header_calls, st.hash_at_calls, st.tip_height_calls)),
            (headers, probes * 2, probes), // anchor and fallback step on each full attempt
            "minute {minute}"
        );
        clock.advance(60);
    }
}

#[tokio::test]
async fn a_short_walk_that_adds_to_a_side_branch_clears_the_sources_backoff() {
    let (node, [a, _], honest_tip, _) = exhausted_walk().await;
    node.tick().await;
    assert_eq!(a.with(|st| st.header_calls), 2016 + 6);
    a.with(|st| st.tip_lie = Some(st.blocks[957].block_hash()));
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 1100);
    a.with(|st| {
        st.tip_lie = Some(honest_tip);
        st.visible += 7;
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 2972);
}

#[tokio::test(start_paused = true)]
async fn seven_new_headers_connect_even_when_the_height_endpoint_fails() {
    let (node, [a, b], tip, _) = explorers_switch_branches(1100, 0, 7, 0).await;
    b.with(|st| st.visible = 0);
    a.with(|st| {
        st.tip_height_error = Some(trust_issues::source::SourceError::Transport("down".into()))
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
    assert_eq!(
        a.with(|st| (st.header_calls, st.hash_at_calls, st.tip_height_calls)),
        (7, 1, 1)
    );
}

#[tokio::test]
async fn a_missing_height_endpoint_allows_multi_step_catch_up() {
    let (node, [a, b], tip, _) = explorers_switch_branches(0, 0, 2017, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| st.tip_height_error = Some(SourceError::NotFound));
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 1872);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
}

#[tokio::test(start_paused = true)]
async fn a_transient_fallback_error_retries_after_the_source_cooldown() {
    use std::time::Duration;
    for during_walk in [false, true] {
        let (node, [a, b], tip, _) = explorers_switch_branches(0, 0, 2017, 0).await;
        b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
        a.with(|st| st.tip_height_error = Some(SourceError::NotFound));
        if during_walk {
            a.with(|st| st.header_delay = Some(Duration::from_secs(2)));
            tokio::join!(node.tick(), async {
                // The full tip walk and the first fallback header have arrived.
                tokio::time::sleep(Duration::from_secs(2 * 2017 + 1)).await;
                a.with(|st| {
                    st.fail_next.push_back(SourceError::RateLimited {
                        retry_after: Some(60),
                    })
                });
            });
            assert_eq!(a.with(|st| st.header_calls), 2016 + 2);
            a.with(|st| st.header_delay = None);
            tokio::time::advance(Duration::from_secs(60)).await;
        } else {
            a.with(|st| {
                st.hash_at_error = Some((
                    1872,
                    SourceError::Http {
                        status: 503,
                        body: "unavailable".into(),
                    },
                ));
            });
            node.tick().await;
            assert_eq!(a.with(|st| st.header_calls), 2016);
            a.with(|st| st.hash_at_error = None);
            tokio::time::advance(trust_issues::limits::BACKOFF_START).await;
        }
        assert_eq!(node.with_chain(|c| c.tip_height()), 0);
        node.tick().await;
        assert_eq!(node.with_chain(|c| c.tip_height()), 1872);
        node.tick().await;
        assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
    }
}

#[tokio::test]
async fn a_missing_header_can_be_retried_when_the_fallback_step_exists() {
    let (node, [a, b], tip, _) = explorers_switch_branches(0, 0, 2017, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| {
        st.tip_height_error = Some(SourceError::NotFound);
        st.missing_header = Some(st.blocks[1].block_hash());
    });
    node.tick().await;
    assert_eq!(a.with(|st| st.header_calls), 2016 + 1872);
    a.with(|st| st.missing_header = None);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 1872);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
}

#[tokio::test(start_paused = true)]
async fn seven_new_headers_connect_when_the_first_anchor_probe_returns_503() {
    let (node, [a, b], tip, _) = explorers_switch_branches(5000, 0, 7, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| {
        st.hash_at_error = Some((
            4856,
            SourceError::Http {
                status: 503,
                body: "unavailable".into(),
            },
        ))
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
    assert_eq!(
        a.with(|st| (st.header_calls, st.hash_at_calls, st.tip_height_calls)),
        (7, 1, 0)
    );
}

#[tokio::test(start_paused = true)]
async fn a_broken_anchor_probe_still_allows_multi_step_catch_up() {
    let (node, [a, b], tip, _) = explorers_switch_branches(5000, 0, 2017, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| {
        st.hash_at_error = Some((
            4856,
            SourceError::Http {
                status: 503,
                body: "unavailable".into(),
            },
        ));
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 6872);
    assert_eq!(a.with(|st| st.header_calls), 2016 + 1872);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
}

#[tokio::test(start_paused = true)]
async fn a_broken_step_lookup_still_allows_a_walk_from_the_tip() {
    let (node, [a, b], tip, _) = explorers_switch_branches(0, 0, 2011, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| {
        st.hash_at_error = Some((
            2011,
            SourceError::Http {
                status: 503,
                body: "unavailable".into(),
            },
        ));
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
    assert_eq!(a.with(|st| st.header_calls), 2011);
}

#[tokio::test]
async fn a_permanently_stale_height_still_allows_multi_step_catch_up() {
    let (node, [a, b], tip, _) = explorers_switch_branches(0, 0, 2017, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| {
        st.tip_lie = Some(tip);
        st.visible = 2010;
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 1872);
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
}

#[tokio::test]
async fn seven_new_headers_connect_when_the_first_anchor_probe_returns_404() {
    for checkpoint in [0, 5000] {
        let (node, [a, b], tip, _) = explorers_switch_branches(5000, 0, 7, checkpoint).await;
        b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
        a.with(|st| st.hash_at_error = Some((4856.max(checkpoint), SourceError::NotFound)));
        node.tick().await;
        assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
        assert_eq!(a.with(|st| (st.header_calls, st.hash_at_calls)), (7, 1));
    }
}

#[tokio::test(start_paused = true)]
async fn a_long_discovery_cooldown_resumes_without_repeating_the_failed_request() {
    use std::time::Duration;
    for probe_fails in [true, false] {
        let ahead = if probe_fails { 7 } else { 2017 };
        let (node, [a, b], tip, _) = explorers_switch_branches(0, 0, ahead, 0).await;
        b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
        let limit = SourceError::RateLimited {
            retry_after: Some(60),
        };
        a.with(|st| {
            if probe_fails {
                st.hash_at_error = Some((0, limit));
            } else {
                st.tip_height_error = Some(limit);
            }
        });
        let started = tokio::time::Instant::now();
        node.tick().await;
        assert!(started.elapsed() < Duration::from_secs(60));
        assert_eq!(a.with(|st| st.header_calls), 6);
        let calls = a.with(|st| st.calls);
        tokio::time::advance(Duration::from_secs(59)).await;
        node.tick().await;
        assert_eq!(a.with(|st| st.calls), calls);
        tokio::time::advance(Duration::from_secs(1)).await;
        node.tick().await;
        if probe_fails {
            assert_eq!(a.with(|st| st.hash_at_calls), 1);
        } else {
            assert_eq!(node.with_chain(|c| c.tip_height()), 1872);
            assert_eq!(a.with(|st| st.tip_height_calls), 1);
            // The remaining 145 headers need another attempt. Its height
            // request still gets Retry-After, then the tip walk connects.
            node.tick().await;
            assert_eq!(a.with(|st| st.tip_height_calls), 2);
            tokio::time::advance(Duration::from_secs(60)).await;
            node.tick().await;
            assert_eq!(a.with(|st| st.tip_height_calls), 2);
        }
        assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
    }
}

#[tokio::test]
async fn a_missing_header_late_in_a_step_backs_off_the_long_walk() {
    let (node, [a, b], tip, clock) = explorers_switch_branches(0, 0, 2017, 0).await;
    b.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    a.with(|st| st.missing_header = Some(st.blocks[1].block_hash()));
    node.tick().await;
    assert_eq!(a.with(|st| st.header_calls), 6 + 2016);
    clock.advance(599);
    node.tick().await;
    assert_eq!(a.with(|st| st.header_calls), 6 + 2016 + 6);
    a.with(|st| st.missing_header = None);
    clock.advance(1);
    node.tick().await;
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
}

#[tokio::test]
async fn a_restored_node_counts_a_source_only_after_reaching_its_tip() {
    use std::sync::Arc;
    let blocks = build_chain(2017, 1);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks[..1]);
    let new_node = || {
        trust_issues::node::Node::new(
            settings(Some((0, genesis().block_hash()))),
            vec![a.clone(), b.clone()],
            Arc::new(trust_issues::node::ManualClock::new(now_after(&blocks))),
        )
    };
    let first = new_node();
    first.start().await.unwrap();
    let node = new_node();
    node.load_state(&first.save_state().unwrap()).unwrap();
    node.start().await.unwrap();
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 2016);
    assert!(!node.is_synced());
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 2017);
    assert!(node.is_synced());
}

#[tokio::test(start_paused = true)]
async fn reaching_the_advertised_tip_in_one_step_clears_the_branch_warning() {
    for advertised_height in [2036, 2035] {
        check_step_clears_warning(advertised_height).await;
    }
}

async fn check_step_clears_warning(advertised_height: usize) {
    use std::time::Duration;
    let blocks = slow_chain(20 + 2016);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks[..=20]);
    let new_node = || retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    let first = new_node();
    first.start().await.unwrap();
    let node = new_node();
    node.load_state(&first.save_state().unwrap()).unwrap();
    node.start().await.unwrap();

    // The poll can't trace a's tip. While its vote for its own block 15
    // is on the way, the walk below the checkpoint proves a different 15.
    let other = fork(&blocks, 14, 2, 2);
    a.with(|st| {
        st.at_height.insert(15, other[15].block_hash());
        st.tip_lie = Some(other[16].block_hash());
    });
    for s in [&a, &b] {
        s.with(|st| st.hash_at_delay = Some(Duration::from_secs(1)));
    }
    let (answer, ()) = tokio::join!(node.deep_hash_at(15), node.tick());
    assert_eq!(answer, Ok(blocks[15].block_hash()));
    assert!(node.alarms().contains_key("old-block-other-branch:a"));
    assert!(!node.is_synced());

    a.with(|st| {
        st.at_height.clear();
        st.tip_lie = Some(blocks[advertised_height].block_hash());
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), blocks[2036].block_hash());
    assert!(node.is_synced());
    assert!(!node.alarms().contains_key("old-block-other-branch:a"));
}

#[tokio::test(start_paused = true)]
async fn a_transport_error_partway_through_a_step_allows_the_same_tip_to_be_retried() {
    use std::time::Duration;
    let (node, [a, _], _, clock) = exhausted_walk().await;
    // The source settles on a tip one full walk above the fork. Its
    // height endpoint still names the parent. Keep this tip through the retry.
    let tip = a.with(|st| {
        let tip = st.blocks[2972].block_hash();
        st.tip_lie = Some(tip);
        st.visible = 2971;
        tip
    });
    node.tick().await;
    assert_eq!(a.with(|st| st.header_calls), 2016 + 6);
    clock.advance(600);
    a.with(|st| {
        st.header_calls = 0;
        st.hash_at_calls = 0;
        st.header_delay = Some(Duration::from_secs(2));
    });
    tokio::join!(node.tick(), async {
        // Six tip headers, two probes, then the third header from the step.
        tokio::time::sleep(Duration::from_secs(17)).await;
        a.with(|st| {
            st.fail_next
                .push_back(trust_issues::source::SourceError::Transport("down".into()))
        });
    });
    assert_eq!(node.with_chain(|c| c.tip_height()), 1100);
    assert_eq!(a.with(|st| (st.header_calls, st.hash_at_calls)), (9, 2));
    a.with(|st| {
        st.header_delay = None;
        st.visible = 2972;
    });
    tokio::time::advance(trust_issues::limits::BACKOFF_START).await;
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), tip);
}

#[tokio::test]
async fn an_explorer_behind_the_first_probe_can_still_connect_its_tip() {
    let (node, [a, b], _, _) = explorers_switch_branches(1100, 400, 0, 0).await;
    b.with(|st| st.visible = 0);
    let tip = a.with(|st| {
        st.visible = 800;
        st.blocks[800].block_hash()
    });
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.height_of(&tip)), Some(800));
}

#[tokio::test(start_paused = true)]
async fn many_lookups_of_the_checkpoints_parent_fetch_its_header_once() {
    // 95a01d5: a lookup of a proven height skipped the one-at-a-time lock,
    // so 100 calls at once for the checkpoint's parent each fetched its
    // header and booked the sources' request budget far ahead of tip polls.
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&a, &b] {
        // Slow enough (like Tor) that the calls overlap.
        s.with(|st| st.header_delay = Some(std::time::Duration::from_secs(1)));
    }
    let before = a.with(|st| st.header_calls) + b.with(|st| st.header_calls);
    let parent = blocks[19].block_hash();
    let answers = futures::future::join_all((0..100).map(|_| node.deep_hash_at(19))).await;
    assert!(answers.iter().all(|a| *a == Ok(parent)));
    let fetched = a.with(|st| st.header_calls) + b.with(|st| st.header_calls) - before;
    assert_eq!(fetched, 1, "{fetched} header fetches");
}

#[tokio::test(start_paused = true)]
async fn the_walk_finishes_even_when_every_explorer_is_slower_than_a_round() {
    // 95a01d5 cut every request off at the 20 s round limit and asked again
    // next round, so explorers that always take 21 s never got one header
    // through and the walk (and the next retarget) never finished.
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&a, &b] {
        s.with(|st| st.header_delay = Some(std::time::Duration::from_secs(21)));
    }
    for _ in 0..20 {
        let started = tokio::time::Instant::now();
        node.tick().await;
        let took = started.elapsed();
        assert!(
            took <= trust_issues::node::WALK_BACK_ROUND_LIMIT_MAX
                + std::time::Duration::from_secs(1),
            "a round took {took:?}"
        );
        if node.with_chain(|c| c.walk_back_done()) {
            break;
        }
    }
    assert!(node.with_chain(|c| c.walk_back_done()), "the walk finished");
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
}

#[tokio::test(start_paused = true)]
async fn a_slow_explorer_doesnt_hold_up_the_round_and_the_walk_prefers_the_fast_one() {
    let blocks = slow_chain(20);
    let slow = indexed_source("slow", &blocks);
    let fast = indexed_source("fast", &blocks);
    // Checkpoint at the tip, so only the walk back (19 down to 10) asks
    // for headers.
    let node = retargeting_node(&[slow.clone(), fast.clone()], &blocks, 20);
    node.start().await.expect("start");
    slow.with(|st| st.header_delay = Some(std::time::Duration::from_secs(89)));
    // c8b7481 asked the slow one first for about every other header, so a
    // round took minutes and the fee and broadcast rechecks after the
    // walk waited for it.
    for _ in 0..3 {
        let started = tokio::time::Instant::now();
        node.tick().await;
        let took = started.elapsed();
        assert!(
            took <= trust_issues::node::WALK_BACK_ROUND_LIMIT + std::time::Duration::from_secs(1),
            "a round took {took:?}"
        );
    }
    assert!(node.with_chain(|c| c.walk_back_done()));
    // Asked at most once, then the fast one was preferred.
    assert!(
        slow.with(|st| st.header_calls) <= 2,
        "{}",
        slow.with(|st| st.header_calls)
    );
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
}

#[tokio::test(start_paused = true)]
async fn an_explorer_without_the_old_headers_is_asked_for_them_less_and_less() {
    let blocks = slow_chain(20);
    // Both explorers show only block 20 and up: every walk-back header is
    // "not found". That's not a lie, but it shouldn't cost a request
    // per explorer every round forever.
    let make = |name: &str| {
        let s = FakeSource::honest(name, &blocks[20..]);
        s.with(|st| {
            st.height_offset = 20;
            st.genesis_override = Some(genesis().block_hash());
        });
        s
    };
    let (a, b) = (make("a"), make("b"));
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&a, &b] {
        s.with(|st| st.header_calls = 0);
    }
    // 30 rounds a minute apart: c8b7481 asked each one 30 times.
    for _ in 0..30 {
        node.tick().await;
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
    }
    for s in [&a, &b] {
        let asked = s.with(|st| st.header_calls);
        assert!((1..=10).contains(&asked), "{} asked {asked} times", s.name);
    }
    assert_eq!(node.with_chain(|c| c.walked_len()), 0);
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
}

fn node_with_budget(
    sources: Vec<std::sync::Arc<dyn trust_issues::source::Source>>,
    blocks: &[bitcoin::Block],
    rate: f64,
    burst: f64,
) -> trust_issues::node::Node {
    let tip = blocks.len() - 1;
    let mut limits = settings(Some((tip as u32, blocks[tip].block_hash())));
    limits.requests_per_sec = rate;
    limits.burst = burst;
    let clock = std::sync::Arc::new(trust_issues::node::ManualClock::new(now_after(blocks)));
    trust_issues::node::Node::new(limits, sources, clock)
}

#[tokio::test(start_paused = true)]
async fn an_unsent_lookup_leaves_the_next_token_for_the_tip() {
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = node_with_budget(vec![a.clone(), b.clone()], &blocks, 0.01, 2.0);
    node.start().await.unwrap(); // Genesis and the checkpoint exhaust a's burst.
    a.with(|s| s.calls = 0);
    b.with(|s| {
        s.calls = 0;
        s.hash_at_delay = Some(Duration::from_secs(60));
    });
    let start = Instant::now();
    let lookup = node.deep_hash_at(5);
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    // A tip poll is already queued when the lookup gives up its turn.
    let queued = node.tick();
    tokio::pin!(queued);
    assert!(futures::poll!(&mut queued).is_pending());
    assert_old_block_timeout(lookup.await, start);
    assert_eq!(a.with(|s| s.calls), 0);
    assert_eq!(node.status()["sources"][0]["cooling"], false);
    assert_eq!(node.status()["sources"][1]["cooling"], false);

    // A second poll arrives after cancellation. They cannot spend one token twice.
    let round = node.tick();
    tokio::pin!(round);
    assert!(futures::poll!(&mut round).is_pending());
    tokio::time::advance(Duration::from_secs(54)).await;
    assert!(futures::poll!(&mut queued).is_pending());
    assert!(futures::poll!(&mut round).is_pending());
    assert_eq!(a.with(|s| s.calls), 0);
    assert_eq!(
        b.with(|s| s.calls),
        0,
        "b's dispatched lookup stayed charged"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let _ = futures::poll!(&mut round);
    assert_eq!(
        a.with(|s| s.calls),
        0,
        "the later tip poll cannot take the slot"
    );
    let _ = futures::poll!(&mut queued);
    assert_eq!(a.with(|s| s.calls), 1, "the tip gets the 100 s slot");
    assert_eq!(node.status()["sources"][0]["tip_height"], 20);
    tokio::time::advance(Duration::from_secs(99)).await;
    let _ = futures::poll!(&mut queued);
    let _ = futures::poll!(&mut round);
    assert_eq!(a.with(|s| s.calls), 1);
}

#[tokio::test(start_paused = true)]
async fn an_impossible_vote_is_blamed_before_its_peer_times_out() {
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.unwrap();
    a.with(|s| s.at_height.insert(5, genesis().block_hash()));
    b.with(|s| s.hash_at_delay = Some(Duration::from_secs(60)));
    let start = Instant::now();
    let lookup = node.deep_hash_at(5);
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    assert_eq!(node.status()["sources"][0]["bad"], true);
    assert_old_block_timeout(lookup.await, start);
    assert_eq!(node.status()["sources"][1]["bad"], false);
}

#[tokio::test(start_paused = true)]
async fn the_deadline_checks_completed_votes_against_the_walk() {
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.unwrap();
    let other = mine(&blocks[14].header, 15, vec![], 9, REGTEST_BITS);
    a.with(|s| s.at_height.insert(15, other.block_hash()));
    b.with(|s| s.hash_at_delay = Some(Duration::from_secs(60)));
    let start = Instant::now();
    let lookup = node.deep_hash_at(15);
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    node.tick().await;
    assert_eq!(
        node.with_chain(|c| c.walked_hash_at(15)),
        Some(blocks[15].block_hash())
    );
    assert_eq!(lookup.await, Ok(blocks[15].block_hash()));
    assert_eq!(start.elapsed(), OLD_BLOCK_DEADLINE);
    assert_eq!(node.status()["sources"][0]["bad"], true);
    assert_eq!(node.status()["sources"][1]["bad"], false);
}

#[tokio::test(start_paused = true)]
async fn a_slow_old_block_voter_still_serves_tips_and_broadcasts() {
    let blocks = slow_chain(20);
    let sources = ["a", "b", "c"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    sources[2].with(|s| s.hash_at_delay = Some(Duration::from_secs(60)));
    let start = Instant::now();
    assert_old_block_timeout(node.deep_hash_at(5).await, start);
    let status = node.status();
    assert_eq!(status["sources"][2]["cooling"], false);
    assert_eq!(status["sources"][2]["bad"], false);
    for s in &sources {
        s.with(|st| st.hash_at_calls = 0);
    }
    assert_eq!(node.deep_hash_at(6).await, Ok(blocks[6].block_hash()));
    assert_eq!(
        sources.each_ref().map(|s| s.with(|st| st.hash_at_calls)),
        [1, 1, 0]
    );
    assert_eq!(start.elapsed(), OLD_BLOCK_DEADLINE);
    node.tick().await;
    assert_eq!(node.status()["sources"][2]["tip_height"], 20);
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    node.broadcast(&hex).await.unwrap();
    assert_eq!(sources[2].with(|s| s.received.clone()), [hex]);
    assert_eq!(start.elapsed(), OLD_BLOCK_DEADLINE);
}

#[tokio::test(start_paused = true)]
async fn proof_during_the_first_disagreement_spares_the_third_source() {
    let blocks = slow_chain(20);
    let forked = fork(&blocks, 14, 8, 7);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let c = indexed_source("c", &forked);
    let node = retargeting_node(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    node.start().await.unwrap();
    // The checkpoint fetch used a. The first voters are b (on our chain)
    // and c (whose branch split at 14). They give different answers at 15.
    b.with(|s| {
        s.at_height.insert(
            15,
            mine(&blocks[14].header, 15, vec![], 9, REGTEST_BITS).block_hash(),
        )
    });
    c.with(|s| s.hash_at_delay = Some(Duration::from_secs(2)));
    let before = a.with(|s| s.hash_at_calls);
    let lookup = node.deep_hash_at(15);
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    node.tick().await;
    assert_eq!(lookup.await, Ok(blocks[15].block_hash()));
    assert_eq!(a.with(|s| s.hash_at_calls), before);
    let alarms = node.alarms();
    assert!(alarms.contains_key("source-bad:b"));
    assert!(alarms.contains_key("old-block-other-branch:c"));
    assert!(!alarms.contains_key("source-bad:c"));
}

#[tokio::test(start_paused = true)]
async fn a_header_ready_at_the_old_block_deadline_is_accepted() {
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    // b is the first voter even though a answers first.
    sources[1].with(|s| {
        s.hash_at_delay = Some(Duration::from_secs(1));
        s.header_delay = Some(OLD_BLOCK_DEADLINE - Duration::from_secs(1));
    });
    let start = Instant::now();
    assert_eq!(node.deep_hash_at(5).await, Ok(blocks[5].block_hash()));
    assert_eq!(start.elapsed(), OLD_BLOCK_DEADLINE);
    assert_eq!(node.status()["sources"][1]["cooling"], false);
}

#[tokio::test(start_paused = true)]
async fn a_queued_broadcast_keeps_its_turn_during_old_block_lookups() {
    let blocks = slow_chain(20);
    let [a, b] = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = node_with_budget(vec![a.clone(), b], &blocks, 1.0, 1.0);
    node.start().await.unwrap();
    node.deep_hash_at(2).await.unwrap(); // Both buckets empty, a votes first next.
    let start = Instant::now();
    let traffic = async {
        for height in 3..9 {
            node.deep_hash_at(height).await.unwrap();
        }
    };
    tokio::pin!(traffic);
    assert!(futures::poll!(&mut traffic).is_pending());
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    let broadcast = node.broadcast(&hex);
    tokio::pin!(broadcast);
    assert!(futures::poll!(&mut broadcast).is_pending());
    // Give later votes a chance to overtake the waiting broadcast at each refill.
    for second in 1..=2 {
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures::poll!(&mut traffic).is_pending());
        let _ = futures::poll!(&mut broadcast);
        assert_eq!(start.elapsed(), Duration::from_secs(second));
        assert_eq!(a.with(|s| s.received.contains(&hex)), second == 2);
    }
    traffic.await;
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_reservation_cannot_double_book_a_later_slot() {
    let blocks = slow_chain(20);
    let source = indexed_source("a", &blocks);
    let node = node_with_budget(vec![source.clone()], &blocks, 1.0, 1.0);
    node.start().await.unwrap();
    let [first, second, third] =
        [1, 2, 3].map(|tag| tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, tag)));
    let mut cancelled = Box::pin(node.broadcast(&first));
    assert!(futures::poll!(&mut cancelled).is_pending());
    let mut earlier = std::pin::pin!(node.broadcast(&second));
    assert!(futures::poll!(&mut earlier).is_pending());
    drop(cancelled);
    let mut later = std::pin::pin!(node.broadcast(&third));
    assert!(futures::poll!(&mut later).is_pending());
    // The earlier broadcast owns the second slot. Poll the newcomer first.
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(futures::poll!(&mut later).is_pending());
    earlier.await.unwrap();
    assert_eq!(source.with(|s| s.received.clone()), [second.as_str()]);
    let start = Instant::now();
    later.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(
        source.with(|s| s.received.clone()),
        [second.as_str(), third.as_str()]
    );
}

#[tokio::test(start_paused = true)]
async fn a_broadcast_sees_cooling_even_with_tip_polls_queued() {
    use trust_issues::source::SourceError;
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = node_with_budget(
        vec![sources[0].clone(), sources[1].clone()],
        &blocks,
        0.01,
        1.0,
    );
    node.start().await.unwrap();
    tokio::time::advance(Duration::from_secs(100)).await;
    for s in &sources {
        s.with(|st| {
            st.hash_at_delay = Some(Duration::from_secs(1));
            st.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(600),
            });
        });
    }
    let lookup = node.deep_hash_at(5);
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    let poll = node.tick();
    tokio::pin!(poll);
    assert!(futures::poll!(&mut poll).is_pending());
    assert!(lookup.await.is_err());
    let start = Instant::now();
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    let err = futures::FutureExt::now_or_never(node.broadcast(&hex))
        .expect("a cooling source answers without waiting for the queued poll")
        .unwrap_err();
    assert_eq!(err.message, SourceError::Cooling.to_string());
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_vote_at_the_cutoff_cannot_start_a_header_request() {
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    sources[1].with(|s| s.hash_at_delay = Some(OLD_BLOCK_DEADLINE));
    for s in &sources {
        s.with(|st| {
            st.header_calls = 0;
            st.header_delay = Some(Duration::from_secs(1));
        });
    }
    let start = Instant::now();
    assert_old_block_timeout(node.deep_hash_at(5).await, start);
    assert!(sources.iter().all(|s| s.with(|st| st.header_calls == 0)));
}

#[tokio::test(start_paused = true)]
async fn a_conflict_at_cutoff_warns_and_only_a_long_outstanding_vote_backs_off() {
    for (delay, next_votes) in [(25, [0, 1, 1]), (26, [1, 0, 1])] {
        let blocks = slow_chain(20);
        let [a, b, c] = ["a", "b", "c"].map(|name| indexed_source(name, &blocks));
        let node = retargeting_node(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
        node.start().await.unwrap();
        b.with(|s| s.at_height.insert(5, blocks[3].block_hash()));
        c.with(|s| s.hash_at_delay = Some(Duration::from_secs(delay)));
        a.with(|s| s.hash_at_delay = Some(Duration::from_secs(60)));
        let start = Instant::now();
        assert_old_block_timeout(node.deep_hash_at(5).await, start);
        assert!(node.alarms().contains_key("old-block-disagreement"));
        for s in [&a, &b, &c] {
            s.with(|st| {
                st.hash_at_calls = 0;
                st.hash_at_delay = None;
            });
        }
        assert_eq!(node.deep_hash_at(6).await, Ok(blocks[6].block_hash()));
        assert_eq!([a, b, c].map(|s| s.with(|st| st.hash_at_calls)), next_votes);
        assert!(!node.alarms().contains_key("old-block-disagreement"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_proven_header_that_no_source_serves_is_retryable() {
    use serde_json::json;
    use trust_issues::source::SourceError;
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    for s in &sources {
        s.with(|st| {
            st.fail = Some(SourceError::RateLimited {
                retry_after: Some(600),
            })
        });
    }
    let params = json!([blocks[19].block_hash().to_string()]);
    // First the explorers refuse, then both are already cooling.
    for _ in 0..2 {
        let err = trust_issues::rpc::dispatch(&node, "getblockheader", &params)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            RpcError::new(
                RPC_MISC_ERROR,
                "sources didn't serve this old header in time; try again"
            )
        );
    }
}

#[tokio::test(start_paused = true)]
async fn getblockhash_then_getblock_serves_the_proven_parent() {
    use serde_json::json;
    use trust_issues::rpc::dispatch;
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    for s in &sources {
        s.with(|st| st.header_delay = Some(Duration::from_secs(60)));
    }
    let hash = blocks[19].block_hash();
    let reply = dispatch(&node, "getblockhash", &json!([19])).await.unwrap();
    assert_eq!(reply, json!(hash.to_string()));
    assert!(node.deep_header(&hash).is_none());
    sources[0].with(|s| s.tamper_blocks = true);
    let result = dispatch(&node, "getblock", &json!([reply, 0]))
        .await
        .unwrap();
    assert_eq!(
        result,
        bitcoin::consensus::encode::serialize_hex(&blocks[19])
    );
    let verbose = dispatch(&node, "getblock", &json!([reply, 1]))
        .await
        .unwrap();
    assert_eq!(verbose["height"], 19);
    assert_eq!(verbose["hash"], reply);
    assert_eq!(node.deep_header(&hash), Some((19, blocks[19].header)));
    assert!(node.alarms().contains_key("source-bad:a"));
    assert_eq!(sources.map(|s| s.with(|st| st.raw_block_calls)), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_tries_a_second_source_while_the_first_is_silent() {
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    let hash = node.deep_hash_at(5).await.unwrap();
    sources[0].with(|s| s.raw_block_delay = Some(Duration::from_secs(60)));

    let start = Instant::now();
    let raw = node.get_block(hash).await.unwrap();
    assert_eq!(*raw, bitcoin::consensus::serialize(&blocks[5]));
    assert_eq!(start.elapsed(), Duration::from_secs(15));
    assert_eq!(sources.map(|s| s.with(|st| st.raw_block_calls)), [1, 1]);
    assert_eq!(node.in_flight_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_gives_a_sending_source_time_to_finish() {
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    sources[1].with(|s| {
        s.raw_block_delay = Some(Duration::from_secs(10));
        s.raw_block_body_delay = Some(Duration::from_secs(20));
    });
    let start = Instant::now();
    let raw = node.get_block(blocks[19].block_hash()).await.unwrap();
    assert_eq!(*raw, bitcoin::consensus::serialize(&blocks[19]));
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(sources.map(|s| s.with(|st| st.raw_block_calls)), [0, 1]);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_skips_a_third_source_when_either_download_is_sending() {
    let blocks = slow_chain(20);
    // B either stays silent or delivers a bad copy at 22 s, while A streams.
    for backup_delay in [600, 7] {
        let [a, b, c] = ["a", "b", "c"].map(|name| indexed_source(name, &blocks));
        let node = retargeting_node(&[c.clone(), a.clone(), b.clone()], &blocks, 20);
        node.start().await.unwrap();
        a.with(|s| {
            s.raw_block_delay = Some(Duration::from_secs(20));
            s.raw_block_body_delay = Some(Duration::from_secs(15));
        });
        b.with(|s| {
            s.raw_block_delay = Some(Duration::from_secs(backup_delay));
            s.tamper_blocks = true;
        });
        let start = Instant::now();
        let raw = node.get_block(blocks[19].block_hash()).await.unwrap();
        assert_eq!(*raw, bitcoin::consensus::serialize(&blocks[19]));
        assert_eq!(
            [a, b, c].map(|s| s.with(|st| st.raw_block_calls)),
            [1, 1, 0]
        );
        assert_eq!(start.elapsed(), Duration::from_secs(35));
    }
}

#[tokio::test(start_paused = true)]
async fn old_getblock_tries_a_second_source_when_the_body_stalls() {
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    sources[1].with(|s| {
        s.raw_block_delay = Some(Duration::from_secs(1));
        s.raw_block_body_delay = Some(Duration::from_secs(600));
    });
    let start = Instant::now();
    let raw = node.get_block(blocks[19].block_hash()).await.unwrap();
    assert_eq!(*raw, bitcoin::consensus::serialize(&blocks[19]));
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(sources.map(|s| s.with(|st| st.raw_block_calls)), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_waiters_share_progress_and_return_together() {
    let blocks = slow_chain(20);
    let [a, b, c] = ["a", "b", "c"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&[c.clone(), a.clone(), b.clone()], &blocks, 20);
    node.start().await.unwrap();
    a.with(|s| s.raw_block_delay = Some(Duration::from_secs(600)));
    b.with(|s| s.raw_block_body_delay = Some(Duration::from_secs(17)));
    let hash = blocks[19].block_hash();
    let start = Instant::now();
    let lookup = || async { (node.get_block(hash).await.unwrap(), start.elapsed()) };
    let mut first = std::pin::pin!(lookup());
    assert!(futures::poll!(&mut first).is_pending());
    // Only the second RPC is polled while the fallback becomes due. It
    // verifies B's copy and wakes the first RPC, still waiting on A.
    let mut second = std::pin::pin!(lookup());
    assert!(futures::poll!(&mut second).is_pending());
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(futures::poll!(&mut second).is_pending());
    assert_eq!(b.with(|s| s.raw_block_calls), 1);
    let ((one, first_elapsed), (two, second_elapsed)) = tokio::join!(first, second);
    assert_eq!(*one, bitcoin::consensus::serialize(&blocks[19]));
    assert_eq!(one, two);
    assert_eq!(first_elapsed, Duration::from_secs(32));
    assert_eq!(first_elapsed, second_elapsed);
    assert_eq!(
        [a, b, c].map(|s| s.with(|st| st.raw_block_calls)),
        [1, 1, 0]
    );
    assert_eq!(node.in_flight_len(), 0);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_times_out_without_caching_or_blaming_a_source() {
    let blocks = slow_chain(20);
    let sources = ["a", "b", "c"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    let hash = blocks[19].block_hash(); // Proven parent, header still missing.
    for source in &sources {
        source.with(|s| s.raw_block_delay = Some(Duration::from_secs(600)));
    }
    let start = Instant::now();
    assert_old_block_timeout(node.get_block(hash).await, start);
    assert_eq!(node.in_flight_len(), 0);
    assert!(node.deep_header(&hash).is_none());
    for source in &sources {
        assert_eq!(source.with(|s| s.raw_block_calls), 1);
        source.with(|s| s.raw_block_delay = None);
    }
    for source in node.status()["sources"].as_array().unwrap() {
        assert_eq!(source["bad"], false);
        assert_eq!(source["cooling"], false);
    }
    assert_eq!(
        *node.get_block(hash).await.unwrap(),
        bitcoin::consensus::serialize(&blocks[19])
    );
    // B and C had at least 20 seconds in flight. A had only 15 and gets
    // the retry ahead of C, whose turn would normally come next.
    assert_eq!(sources.map(|s| s.with(|st| st.raw_block_calls)), [2, 1, 1]);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_rejects_a_bad_fast_copy_while_the_honest_copy_arrives() {
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    sources[1].with(|s| s.raw_block_delay = Some(Duration::from_secs(35)));
    sources[0].with(|s| s.tamper_blocks = true);
    let hash = blocks[19].block_hash();
    let start = Instant::now();
    let raw = node.get_block(hash).await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(35));
    assert!(node.alarms().contains_key("source-bad:a"));
    assert_eq!(*raw, bitcoin::consensus::serialize(&blocks[19]));
    assert_eq!(node.get_block(hash).await.unwrap(), raw);
    assert_eq!(sources.map(|s| s.with(|st| st.raw_block_calls)), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn old_getblock_includes_waiting_for_a_download_slot_in_its_deadline() {
    let blocks = slow_chain(20);
    let source = indexed_source("a", &blocks);
    let node = retargeting_node(std::slice::from_ref(&source), &blocks, 20);
    node.start().await.unwrap();
    source.with(|s| s.raw_block_delay = Some(Duration::from_secs(90)));
    // Two callers fetching the checkpoint occupy both of this source's turns.
    let hash = blocks[20].block_hash();
    let holders = futures::future::join(node.get_block(hash), node.get_block(hash));
    tokio::pin!(holders);
    assert!(futures::poll!(&mut holders).is_pending());
    tokio::time::sleep(trust_issues::node::IN_FLIGHT_WAIT).await;
    assert!(futures::poll!(&mut holders).is_pending());
    assert_eq!(source.with(|s| s.raw_block_calls), 2);
    let start = Instant::now();
    let result = tokio::select! {
        result = node.get_block(blocks[19].block_hash()) => result,
        _ = holders => panic!("the old block waited for a 90-second download"),
    };
    assert_old_block_timeout(result, start);
    assert_eq!(source.with(|s| s.raw_block_calls), 2);
}

#[tokio::test(start_paused = true)]
async fn a_hung_old_block_vote_stops_at_the_deadline() {
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a, b.clone()], &blocks, 20);
    node.start().await.unwrap();
    b.with(|s| s.hash_at_delay = Some(Duration::from_secs(600)));

    let start = Instant::now();
    assert_old_block_timeout(node.deep_hash_at(5).await, start);
}

fn assert_old_block_timeout(result: Result<impl std::fmt::Debug, RpcError>, start: Instant) {
    assert_eq!(OLD_BLOCK_DEADLINE, Duration::from_secs(45));
    assert_eq!(start.elapsed(), OLD_BLOCK_DEADLINE);
    let error = result.unwrap_err();
    assert_eq!(error.code, RPC_MISC_ERROR);
    assert_eq!(
        error.message,
        "Sources took too long for this old block. Try again."
    );
}

#[tokio::test(start_paused = true)]
async fn a_queued_old_block_lookup_has_its_own_deadline() {
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a, b.clone()], &blocks, 20);
    node.start().await.unwrap();
    b.with(|s| s.hash_at_delay = Some(Duration::from_secs(600)));

    let first = node.deep_hash_at(5);
    tokio::pin!(first);
    assert!(futures::poll!(&mut first).is_pending());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let start = Instant::now();
    let (_, queued) = tokio::join!(first, node.deep_hash_at(6));
    assert_old_block_timeout(queued, start);
}

#[tokio::test(start_paused = true)]
async fn the_old_block_retry_uses_the_time_left_after_the_first_vote() {
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let node = retargeting_node(&[a, b.clone()], &blocks, 20);
    node.start().await.unwrap();
    b.with(|s| {
        s.hash_at_delay = Some(Duration::from_secs(20));
        s.fail_next
            .push_back(trust_issues::source::SourceError::RateLimited {
                retry_after: Some(15),
            });
    });
    let start = Instant::now();
    assert_old_block_timeout(node.deep_hash_at(5).await, start);
}

#[tokio::test(start_paused = true)]
async fn a_cut_off_header_fetch_leaves_the_next_lookup_a_fresh_vote() {
    let blocks = slow_chain(20);
    let sources = [indexed_source("a", &blocks), indexed_source("b", &blocks)];
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    for source in &sources {
        source.with(|s| s.header_delay = Some(Duration::from_secs(600)));
    }
    let start = Instant::now();
    assert_old_block_timeout(node.deep_hash_at(5).await, start);
    let hash = blocks[5].block_hash();
    assert!(node.deep_header(&hash).is_none());
    assert!(!node.alarms().keys().any(|k| k.starts_with("source-bad:")));
    for source in &sources {
        source.with(|s| {
            s.header_delay = None;
            s.calls = 0;
        });
    }
    assert_eq!(node.deep_hash_at(5).await, Ok(hash));
    assert!(sources.iter().all(|source| source.with(|s| s.calls) >= 1));
}

#[tokio::test(start_paused = true)]
async fn a_source_that_served_a_wrong_header_stays_bad_after_the_deadline() {
    let blocks = slow_chain(20);
    let sources = [indexed_source("a", &blocks), indexed_source("b", &blocks)];
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    for source in &sources {
        source.with(|s| {
            s.header_calls = 0;
            s.header_delay = Some(Duration::from_secs(1));
        });
    }

    let start = Instant::now();
    let lookup = node.deep_hash_at(5);
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    // Whichever voter was asked first sends block 4's header for block 5.
    let liar = sources
        .iter()
        .position(|source| source.with(|s| s.header_calls == 1))
        .expect("the lookup asked a voter for its header");
    let slow = 1 - liar;
    sources[liar].with(|s| s.header_lie = Some(blocks[4].header));
    sources[slow].with(|s| s.header_delay = Some(Duration::from_secs(600)));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(&mut lookup).is_pending());
    assert_eq!(sources[slow].with(|s| s.header_calls), 1);
    assert_eq!(node.status()["sources"][liar]["bad"], true);

    assert_old_block_timeout(lookup.await, start);
    let status = node.status();
    assert_eq!(status["sources"][liar]["bad"], true);
    assert_eq!(status["sources"][slow]["bad"], false);
}

#[tokio::test(start_paused = true)]
async fn a_proven_old_hash_answers_even_if_its_header_hangs() {
    use serde_json::json;
    use trust_issues::rpc::dispatch;
    let blocks = slow_chain(20);
    let sources = [indexed_source("a", &blocks), indexed_source("b", &blocks)];
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    for source in &sources {
        source.with(|s| {
            s.calls = 0;
            s.header_calls = 0;
            s.header_delay = Some(Duration::from_secs(600));
        });
    }
    let hash = blocks[19].block_hash();
    let start = Instant::now();
    assert_eq!(
        dispatch(&node, "getblockhash", &json!([19])).await,
        Ok(json!(hash.to_string()))
    );
    assert!(
        start.elapsed() <= OLD_BLOCK_DEADLINE,
        "took {:?}",
        start.elapsed()
    );
    assert!(
        sources.iter().all(|source| source.with(|s| s.calls) == 0),
        "no votes"
    );
    assert!(
        sources
            .iter()
            .any(|source| source.with(|s| s.header_calls) == 1)
    );
    assert!(node.deep_header(&hash).is_none());
    for source in &sources {
        source.with(|s| s.header_delay = Some(Duration::from_secs(30)));
    }
    let params = json!([hash.to_string(), false]);
    let header = || dispatch(&node, "getblockheader", &params);
    let expected = json!(bitcoin::consensus::encode::serialize_hex(
        &blocks[19].header
    ));
    let (first, second) = tokio::join!(header(), header());
    assert_eq!(first, Ok(expected.clone()));
    assert_eq!(second, Ok(expected.clone()));
    assert_eq!(header().await, Ok(expected));
    assert_eq!(
        start.elapsed(),
        OLD_BLOCK_DEADLINE + Duration::from_secs(30)
    );
    assert_eq!(
        sources
            .iter()
            .map(|s| s.with(|st| st.header_calls))
            .sum::<usize>(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn a_proven_header_rpc_has_its_own_deadline() {
    use serde_json::json;
    use trust_issues::rpc::dispatch;
    let blocks = slow_chain(20);
    let sources = ["a", "b"].map(|name| indexed_source(name, &blocks));
    let node = retargeting_node(&sources, &blocks, 20);
    node.start().await.unwrap();
    for source in &sources {
        source.with(|s| {
            s.header_calls = 0;
            s.header_delay = Some(Duration::from_secs(60));
        });
    }
    let start = Instant::now();
    // A hash known only to the explorers cannot trigger this fetch.
    let params = |i: usize| json!([blocks[i].block_hash().to_string()]);
    assert_eq!(
        dispatch(&node, "getblockheader", &params(5))
            .await
            .unwrap_err()
            .code,
        -5
    );
    assert!(sources.iter().all(|s| s.with(|st| st.header_calls) == 0));
    let error = dispatch(&node, "getblockheader", &params(19))
        .await
        .unwrap_err();
    assert_eq!(start.elapsed(), OLD_BLOCK_DEADLINE);
    assert_eq!(error.code, RPC_MISC_ERROR);
    assert_eq!(node.deep_header(&blocks[19].block_hash()), None);
}

#[tokio::test(start_paused = true)]
async fn an_old_block_vote_is_checked_against_headers_walked_while_it_waited() {
    let blocks = slow_chain(20);
    // Another block at 15, with valid proof of work.
    let other = mine(&blocks[14].header, 15, vec![], 9, REGTEST_BITS);
    let (a, b) = (indexed_source("a", &blocks), indexed_source("b", &blocks));
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    // Both explorers name the other block at 15, slowly.
    for s in [&a, &b] {
        s.with(|st| {
            st.at_height.insert(15, other.block_hash());
            st.extra_headers.insert(other.block_hash(), other.header);
            st.hash_at_delay = Some(std::time::Duration::from_secs(30));
        });
    }
    // While the lookup waits for their votes, a round walks back past 15:
    // block 15 is proven by hash. c8b7481 took the vote anyway.
    let (answer, ()) = tokio::join!(node.deep_hash_at(15), node.tick());
    assert_eq!(
        node.with_chain(|c| c.hash_at(15)),
        Some(blocks[15].block_hash())
    );
    assert_eq!(answer, Ok(blocks[15].block_hash()));
    // Naming another block there is a provable lie.
    let bad: Vec<String> = node
        .alarms()
        .keys()
        .filter(|k| k.starts_with("source-bad:"))
        .cloned()
        .collect();
    assert_eq!(bad, vec!["source-bad:a", "source-bad:b"]);
    assert_eq!(node.deep_header(&other.block_hash()), None);
}

#[tokio::test(start_paused = true)]
async fn an_explorer_on_another_branch_isnt_banned_for_naming_its_own_block() {
    // 95a01d5 marked bad any explorer naming a block the walk proved wrong,
    // even one whose chain doesn't include our checkpoint at all: that's
    // another branch, not a lie. Explorers following our chain still are
    // (an_old_block_vote_is_checked_against_headers_walked_while_it_waited).
    let blocks = slow_chain(20);
    let sibling = fork(&blocks, 14, 8, 7); // its own blocks from 15 on
    let (a, b) = (indexed_source("a", &blocks), indexed_source("b", &blocks));
    let c = FakeSource::honest("c", &sibling);
    let node = retargeting_node(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&a, &b, &c] {
        s.with(|st| st.hash_at_delay = Some(std::time::Duration::from_secs(30)));
    }
    let (answer, ()) = tokio::join!(node.deep_hash_at(15), node.tick());
    assert_eq!(answer, Ok(blocks[15].block_hash()));
    let alarms = node.alarms();
    assert!(!alarms.contains_key("source-bad:c"), "{alarms:?}");
    assert!(
        alarms.contains_key("old-block-other-branch:c"),
        "{alarms:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_last_proof_check_sees_every_vote_and_answers_when_voters_cant() {
    // 95a01d5's last check, made while fetching the winner's header, only
    // looked at the winner's voters: a minority vote the walk had just
    // proven wrong went unblamed. And when the winner's voters couldn't
    // serve the header, the call failed although the height was proven.
    let blocks = slow_chain(20);
    let a = indexed_source("a", &blocks);
    let b = indexed_source("b", &blocks);
    let c = indexed_source("c", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    node.start().await.expect("start");
    // Another block at 15, with valid proof of work: a plausible lie, only
    // provably wrong once the walk proves 15. (An impossible one, like
    // genesis there, is now blamed at once.)
    let other = mine(&blocks[14].header, 15, vec![], 9, REGTEST_BITS);
    // c lies about height 15 but serves headers quickly; a and b tell the
    // truth but are slow to serve headers, and then can't.
    c.with(|st| {
        st.at_height.insert(15, other.block_hash());
    });
    for s in [&a, &b] {
        s.with(|st| st.header_delay = Some(std::time::Duration::from_secs(100)));
    }
    let lookup = node.deep_hash_at(15);
    let rounds = async {
        // Once the lookup has its votes, a's and b's header fetches will
        // come back "not found".
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        for s in [&a, &b] {
            s.with(|st| st.fail = Some(trust_issues::source::SourceError::NotFound));
        }
        for _ in 0..4 {
            node.tick().await;
        }
    };
    let (answer, ()) = tokio::join!(lookup, rounds);
    assert!(node.with_chain(|c| c.walk_back_done()));
    assert!(c.with(|st| st.calls) > 0);
    assert_eq!(answer, Ok(blocks[15].block_hash()));
    let alarms = node.alarms();
    assert!(alarms.contains_key("source-bad:c"), "{alarms:?}");
    assert!(!alarms.contains_key("source-bad:a"), "{alarms:?}");
    assert!(!alarms.contains_key("source-bad:b"), "{alarms:?}");
}

#[tokio::test(start_paused = true)]
async fn an_explorer_that_errors_on_walk_headers_backs_off_like_one_that_misses() {
    // 65d91d8: an explorer answering 403 after 50 s got no backoff and was
    // timed faster than an honest one taking 85 s (cut off at the limit),
    // so it stayed first in line and the walk stalled.
    let blocks = slow_chain(20);
    let x = indexed_source("x", &blocks);
    let y = indexed_source("y", &blocks);
    let node = retargeting_node(&[x.clone(), y.clone()], &blocks, 20);
    node.start().await.expect("start");
    x.with(|st| {
        st.header_delay = Some(std::time::Duration::from_secs(50));
        st.fail = Some(trust_issues::source::SourceError::Http {
            status: 403,
            body: "no".into(),
        });
    });
    y.with(|st| st.header_delay = Some(std::time::Duration::from_secs(85)));
    for _ in 0..30 {
        node.tick().await;
        if node.with_chain(|c| c.walk_back_done()) {
            break;
        }
    }
    assert!(node.with_chain(|c| c.walk_back_done()), "the walk finished");
}

#[tokio::test(start_paused = true)]
async fn an_impossible_old_block_vote_is_blamed_whatever_the_explorers_tip() {
    // 65d91d8: an explorer whose tip we never learned counted as "another
    // branch", so naming genesis at height 15 (impossible on every branch)
    // only got a warning.
    let blocks = slow_chain(20);
    let (a, b) = (indexed_source("a", &blocks), indexed_source("b", &blocks));
    let c = indexed_source("c", &blocks);
    let node = retargeting_node(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    node.start().await.expect("start");
    c.with(|st| {
        st.at_height.insert(15, blocks[0].block_hash());
        // A tip nobody has: we never learn where it is.
        st.tip_lie = Some(<bitcoin::BlockHash as bitcoin::hashes::Hash>::from_byte_array([7; 32]));
    });
    for s in [&a, &b, &c] {
        s.with(|st| st.hash_at_delay = Some(std::time::Duration::from_secs(30)));
    }
    let (answer, ()) = tokio::join!(node.deep_hash_at(15), node.tick());
    assert_eq!(answer, Ok(blocks[15].block_hash()));
    let alarms = node.alarms();
    assert!(alarms.contains_key("source-bad:c"), "{alarms:?}");
}

#[tokio::test(start_paused = true)]
async fn a_slow_lookup_for_another_height_doesnt_hold_up_a_proven_answer() {
    // 65d91d8: proven answers shared the one-at-a-time lock with voted
    // lookups, so a 70 s vote for height 5 held up the checkpoint's parent
    // past a wallet's 60 s timeout.
    let blocks = slow_chain(20);
    let (a, b) = (indexed_source("a", &blocks), indexed_source("b", &blocks));
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&a, &b] {
        s.with(|st| st.hash_at_delay = Some(std::time::Duration::from_secs(70)));
    }
    let started = tokio::time::Instant::now();
    let slow = node.deep_hash_at(5);
    let quick = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let r = node.deep_hash_at(19).await;
        (r, started.elapsed())
    };
    let (_, (parent, took)) = tokio::join!(slow, quick);
    assert_eq!(parent, Ok(blocks[19].block_hash()));
    assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_failing_walk_source_stays_behind_even_when_polls_are_far_apart() {
    // a51f0db: with 15 minutes between polls every walk backoff ran out, so
    // an explorer failing with 403 after 35 s was asked first again, and an
    // honest one serving headers in 88 s never fit in the rest of a round.
    let blocks = slow_chain(20);
    let x = indexed_source("x", &blocks);
    let y = indexed_source("y", &blocks);
    let node = retargeting_node(&[x.clone(), y.clone()], &blocks, 20);
    node.start().await.expect("start");
    x.with(|st| {
        st.header_delay = Some(std::time::Duration::from_secs(35));
        st.fail = Some(trust_issues::source::SourceError::Http {
            status: 403,
            body: "no".into(),
        });
    });
    y.with(|st| st.header_delay = Some(std::time::Duration::from_secs(88)));
    for _ in 0..30 {
        node.tick().await;
        if node.with_chain(|c| c.walk_back_done()) {
            break;
        }
        tokio::time::advance(std::time::Duration::from_secs(900)).await;
    }
    assert!(node.with_chain(|c| c.walk_back_done()), "the walk finished");
}

#[tokio::test(start_paused = true)]
async fn impossible_votes_at_an_unproven_height_are_blamed_and_never_win() {
    // a51f0db only judged votes against proof, so at a height the walk
    // never reaches, genesis went unblamed, and two votes for a walked
    // block at the wrong height could win.
    let blocks = slow_chain(20);
    let (a, b, c) = (
        indexed_source("a", &blocks),
        indexed_source("b", &blocks),
        indexed_source("c", &blocks),
    );
    let node = retargeting_node(&[a.clone(), b.clone(), c.clone()], &blocks, 20);
    node.start().await.expect("start");
    node.tick().await; // walks 19 down to 10
    assert!(node.with_chain(|ch| ch.walk_back_done()));
    // Genesis at 5: impossible on any branch.
    c.with(|st| {
        st.at_height.insert(5, blocks[0].block_hash());
    });
    assert_eq!(node.deep_hash_at(5).await, Ok(blocks[5].block_hash()));
    assert!(
        node.alarms().contains_key("source-bad:c"),
        "{:?}",
        node.alarms()
    );

    // Two votes for walked block 12 at height 4.
    let (d, e, f) = (
        indexed_source("d", &blocks),
        indexed_source("e", &blocks),
        indexed_source("f", &blocks),
    );
    let node = retargeting_node(&[d.clone(), e.clone(), f.clone()], &blocks, 20);
    node.start().await.expect("start");
    node.tick().await;
    for s in [&e, &f] {
        s.with(|st| {
            st.at_height.insert(4, blocks[12].block_hash());
        });
    }
    assert_ne!(node.deep_hash_at(4).await, Ok(blocks[12].block_hash()));
    let alarms = node.alarms();
    assert!(
        alarms.contains_key("source-bad:e") && alarms.contains_key("source-bad:f"),
        "{alarms:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_the_walk_later_disproves_is_never_served_again() {
    // 966020f: two explorers named block 12 at height 4 before the walk got
    // there; the answer was cached, and served again after the walk proved
    // 12 sits at 12. The same for the proven parent once the walk is done.
    let blocks = slow_chain(20);
    let (d, e, f) = (
        indexed_source("d", &blocks),
        indexed_source("e", &blocks),
        indexed_source("f", &blocks),
    );
    let node = retargeting_node(&[d.clone(), e.clone(), f.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&e, &f] {
        s.with(|st| {
            st.at_height.insert(4, blocks[12].block_hash());
            st.at_height.insert(3, blocks[9].block_hash());
        });
    }
    // Before the walk nobody can tell: the vote wins (fails closed later).
    assert_eq!(node.deep_hash_at(4).await, Ok(blocks[12].block_hash()));
    node.tick().await; // walks 19 down to 10; 10 names 9 as its parent
    assert!(node.with_chain(|c| c.walk_back_done()));
    assert_ne!(node.deep_hash_at(4).await, Ok(blocks[12].block_hash()));
    // Block 9 is proven (the parent of the lowest walked header): two votes
    // for it at height 3 don't win either.
    assert_ne!(node.deep_hash_at(3).await, Ok(blocks[9].block_hash()));
    let alarms = node.alarms();
    assert!(
        alarms.contains_key("source-bad:e") && alarms.contains_key("source-bad:f"),
        "{alarms:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_queued_lookup_is_answered_as_soon_as_its_height_is_proven() {
    // a51f0db: a lookup queued behind a slow vote for another height kept
    // waiting even after the walk proved its own height.
    let blocks = slow_chain(20);
    let (a, b) = (indexed_source("a", &blocks), indexed_source("b", &blocks));
    let node = retargeting_node(&[a.clone(), b.clone()], &blocks, 20);
    node.start().await.expect("start");
    for s in [&a, &b] {
        s.with(|st| st.hash_at_delay = Some(std::time::Duration::from_secs(70)));
    }
    let started = tokio::time::Instant::now();
    let slow = node.deep_hash_at(5);
    let queued = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let r = node.deep_hash_at(15).await;
        (r, started.elapsed())
    };
    let rounds = async {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        node.tick().await; // walks 19 down to 10
    };
    let (_, (answer, took), ()) = tokio::join!(slow, queued, rounds);
    assert_eq!(answer, Ok(blocks[15].block_hash()));
    assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
}

#[test]
fn the_median_time_rule_uses_the_headers_walked_below_the_checkpoint() {
    let blocks = slow_chain(30);
    let now = now_after(&blocks);
    // Block 21 at exactly the median time of 10..=20 (block 15's time).
    let early = mine_at(&blocks[20].header, 21, blocks[15].header.time);
    let mut chain = HeaderChain::with_params(retargeting_regtest(), 20, blocks[20].header);
    // Only the checkpoint is known: the rule waits.
    chain.check(&[early.header], now).unwrap();
    assert_eq!(
        chain.median_time_past(&blocks[20].block_hash()),
        blocks[20].header.time
    );
    let below: Vec<_> = blocks[10..20].iter().rev().map(|b| b.header).collect();
    walk(&mut chain, &below);
    assert!(chain.walk_back_done());
    // With the ten walked below it, it applies, and the median time we
    // report counts them too.
    assert!(matches!(
        chain.check(&[early.header], now).unwrap_err(),
        ChainError::TimeTooOld { .. }
    ));
    assert_eq!(
        chain.median_time_past(&blocks[20].block_hash()),
        blocks[15].header.time
    );
}

#[test]
fn the_median_time_at_a_real_checkpoint_counts_the_walked_headers() {
    let period: Vec<bitcoin::block::Header> =
        include_bytes!("fixtures/signet-328608-to-330623-headers.bin")
            .chunks(80)
            .map(|c| bitcoin::consensus::encode::deserialize(c).unwrap())
            .collect();
    let h623 = period[2015];
    let mut chain = HeaderChain::new(Network::Signet, 330_623, h623);
    walk(
        &mut chain,
        &period[..2015].iter().rev().copied().collect::<Vec<_>>(),
    );
    // Median of 330613..=330623: getblockheader and getblockchaininfo
    // give this for 330623 (c8b7481 gave 330623's own time).
    assert_eq!(chain.median_time_past(&h623.block_hash()), 1_794_546_305);
}

#[test]
fn a_linked_walk_header_still_needs_valid_pow() {
    let blocks = build_chain(2, 1);
    let mut invalid = blocks[1].header;
    while invalid.validate_pow(invalid.target()).is_ok() {
        invalid.nonce += 1;
    }
    let child = mine(&invalid, 2, vec![], 1, REGTEST_BITS);
    let mut chain = HeaderChain::new(Network::Regtest, 2, child.header);
    chain.set_walk_floor(1);
    assert!(chain.add_walked(invalid).is_err());
    assert_eq!(chain.walked_header(&invalid.block_hash()), None);
    assert_eq!(chain.headers_proven_from(), 2);
}
