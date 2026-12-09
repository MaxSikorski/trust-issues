//! The walk below the checkpoint takes headers in bulk from explorers that
//! list blocks (Esplora's `/blocks/{height}`, 10 a request), proving each
//! one by the hash its child names, and falls back to one header by hash
//! when a list is missing or doesn't link.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bitcoin::block::Header;
use bitcoin::{Block, Network};
use common::*;
use trust_issues::node::{DEEP_WALK_ROUND_LIMIT, ManualClock, Node, WALK_BACK_PER_TICK};
use trust_issues::source::{Source, SourceError};

/// A fake explorer showing `blocks` that lists `page` blocks a request,
/// or has no list at all.
fn source(name: &str, blocks: &[Block], page: Option<usize>) -> Arc<FakeSource> {
    let s = FakeSource::honest(name, blocks);
    s.with(|st| st.bulk_page = page);
    s
}

/// A started node with its checkpoint at `blocks`' tip that walks back for
/// wallets down to `floor`, the request counters reset. A second source
/// that only vouches for the tip makes it synced (the wallet walk waits
/// for that) without taking part in the walk.
async fn node(sources: &[Arc<FakeSource>], blocks: &[Block], floor: u32) -> Node {
    node_with(sources, blocks, Some(floor), None).await
}

async fn node_with(
    sources: &[Arc<FakeSource>],
    blocks: &[Block],
    floor: Option<u32>,
    params: Option<bitcoin::params::Params>,
) -> Node {
    let top = blocks.len() - 1;
    let mut cfg = settings(Some((top as u32, blocks[top].block_hash())));
    cfg.electrum_headers_from = floor;
    let mut dyns: Vec<Arc<dyn Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
    dyns.push(witness(blocks));
    let clock = ManualClock::new(u64::from(blocks[top].header.time) + 60);
    let mut node = Node::new(cfg, dyns, Arc::new(clock));
    if let Some(p) = params {
        node = node.with_chain_params(p);
    }
    node.start().await.expect("start");
    for s in sources {
        s.with(|st| {
            st.header_calls = 0;
            st.bulk_calls = 0;
        });
    }
    node
}

/// Vouches for the tip of `blocks`; never answers a walk request.
fn witness(blocks: &[Block]) -> Arc<dyn Source> {
    let w = FakeSource::honest("witness", blocks);
    w.with(|st| st.tip_only = true);
    w
}

fn walked(node: &Node) -> usize {
    node.with_chain(|c| c.walked_len())
}

/// Every walked header is the real one at its height.
fn assert_walked_are_real(node: &Node, blocks: &[Block]) {
    node.with_chain(|c| {
        let top = blocks.len() - 1;
        for (h, block) in blocks
            .iter()
            .enumerate()
            .take(top)
            .skip(top - c.walked_len())
        {
            assert_eq!(c.walked_hash_at(h as u32), Some(block.block_hash()));
        }
    });
}

fn bad_sources(node: &Node) -> Vec<String> {
    node.alarms()
        .into_keys()
        .filter(|k| k.starts_with("source-bad:"))
        .collect()
}

fn calls(s: &FakeSource) -> (usize, usize) {
    s.with(|st| (st.bulk_calls, st.header_calls))
}

#[tokio::test(start_paused = true)]
async fn a_round_proves_ten_times_the_headers_for_the_same_requests() {
    let blocks = build_chain(1300, 1);
    let single = source("single", &blocks, None);
    let one_at_a_time = node(std::slice::from_ref(&single), &blocks, 0).await;
    one_at_a_time.tick().await;
    assert_eq!(walked(&one_at_a_time), WALK_BACK_PER_TICK);
    // One bulk request found no list; then one header per request.
    assert_eq!(calls(&single), (1, WALK_BACK_PER_TICK));

    let bulk = source("bulk", &blocks, Some(10));
    let ten_at_a_time = node(std::slice::from_ref(&bulk), &blocks, 0).await;
    ten_at_a_time.tick().await;
    assert_eq!(walked(&ten_at_a_time), 10 * WALK_BACK_PER_TICK);
    assert_eq!(calls(&bulk), (WALK_BACK_PER_TICK, 0));
    assert_walked_are_real(&ten_at_a_time, &blocks);
    // The next rounds go on where the last one stopped, down to genesis.
    ten_at_a_time.tick().await;
    assert_eq!(walked(&ten_at_a_time), 20 * WALK_BACK_PER_TICK);
    ten_at_a_time.tick().await;
    assert_eq!(walked(&ten_at_a_time), 1300);
    assert!(ten_at_a_time.with_chain(|c| c.deep_walk_done()));
    assert_walked_are_real(&ten_at_a_time, &blocks);
    assert!(bad_sources(&ten_at_a_time).is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_walk_stops_at_its_floor_partway_through_a_list() {
    let blocks = build_chain(40, 1);
    let s = source("bulk", &blocks, Some(10));
    let n = node(std::slice::from_ref(&s), &blocks, 25).await;
    n.tick().await;
    // 39 down to 25: two lists, the second cut after 5 headers.
    assert_eq!(walked(&n), 15);
    assert_eq!(calls(&s), (2, 0));
    assert!(n.with_chain(|c| c.deep_walk_done()));
    assert_eq!(n.with_chain(|c| c.walked_hash_at(24)), None);
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn the_required_walk_uses_lists_and_stops_where_the_rules_do() {
    // Regtest retargeting every 16 blocks: from a checkpoint at 31 the
    // rules need 30 down to 16.
    let mut params = bitcoin::params::Params::new(Network::Regtest);
    params.no_pow_retargeting = false;
    params.pow_target_timespan = 16 * 600;
    let mut blocks = vec![genesis()];
    for h in 1..=31 {
        let prev = blocks.last().unwrap().header;
        let mut b = mine(&prev, h, vec![], 1, REGTEST_BITS);
        // Slower than the target, so every retarget stays at the limit.
        b.header.time = prev.time + 800;
        while b.header.validate_pow(b.header.target()).is_err() {
            b.header.nonce += 1;
        }
        blocks.push(b);
    }
    let s = source("bulk", &blocks, Some(10));
    let n = node_with(std::slice::from_ref(&s), &blocks, None, Some(params)).await;
    n.tick().await;
    assert!(n.with_chain(|c| c.walk_back_done()));
    assert_eq!(walked(&n), 15);
    assert_eq!(calls(&s), (2, 0));
    assert_walked_are_real(&n, &blocks);
}

/// One source whose every list is changed by `tamper`: the walk keeps the
/// first `kept` headers of the first list, then gets the rest one by one
/// from the same source, which isn't blamed and isn't asked for a list
/// again for an hour.
async fn a_broken_list(tamper: fn(&mut Vec<(u32, Header)>), kept: usize) {
    let blocks = build_chain(200, 1);
    let s = source("bulk", &blocks, Some(10));
    s.with(|st| st.bulk_tamper = Some(tamper));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    // The first answer gives `kept` headers (if none, the same step gets
    // one by hash); the other 63 steps are single headers.
    let first = kept.max(1);
    assert_eq!(walked(&n), first + WALK_BACK_PER_TICK - 1, "kept {kept}");
    assert_eq!(
        calls(&s),
        (1, WALK_BACK_PER_TICK - usize::from(kept > 0)),
        "kept {kept}"
    );
    assert_walked_are_real(&n, &blocks);
    assert!(bad_sources(&n).is_empty(), "{:?}", n.alarms());
    // Still singles a minute later; a list again after the hour.
    tokio::time::advance(Duration::from_secs(60)).await;
    n.tick().await;
    assert_eq!(calls(&s).0, 1);
    tokio::time::advance(Duration::from_secs(60 * 60)).await;
    n.tick().await;
    assert_eq!(calls(&s).0, 2);
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn a_list_with_a_changed_field_is_kept_only_up_to_it() {
    a_broken_list(|l| l[3].1.nonce ^= 1, 3).await;
    a_broken_list(|l| l[6].1.time += 1, 6).await;
}

#[tokio::test(start_paused = true)]
async fn a_list_in_the_wrong_order_is_kept_only_up_to_the_swap() {
    a_broken_list(|l| l.swap(4, 5), 4).await;
    a_broken_list(|l| l.reverse(), 0).await;
}

#[tokio::test(start_paused = true)]
async fn a_list_with_a_gap_is_kept_only_up_to_it() {
    a_broken_list(
        |l| {
            l.remove(5);
        },
        5,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_list_from_another_chain_gives_nothing_and_falls_back() {
    // Its first header doesn't hash to the parent our lowest header names.
    a_broken_list(|l| l[0].1.merkle_root = l[1].1.merkle_root, 0).await;
    // Every header valid and linked, but the run starts a block too low.
    a_broken_list(
        |l| {
            l.remove(0);
            for (h, _) in l.iter_mut() {
                *h += 1;
            }
        },
        0,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_list_with_wrong_heights_is_kept_only_up_to_them() {
    a_broken_list(|l| l[0].0 += 1, 0).await;
    a_broken_list(|l| l[7].0 -= 1, 7).await;
}

#[tokio::test(start_paused = true)]
async fn an_unusable_list_falls_back_without_blame() {
    let blocks = build_chain(200, 1);
    for error in [
        SourceError::Invalid("block list: wrong number of blocks".into()),
        SourceError::Http {
            status: 400,
            body: "bad".into(),
        },
        SourceError::NotFound,
    ] {
        let s = source("bulk", &blocks, Some(10));
        s.with(|st| st.bulk_error = Some(error.clone()));
        let n = node(std::slice::from_ref(&s), &blocks, 0).await;
        n.tick().await;
        assert_eq!(walked(&n), WALK_BACK_PER_TICK, "{error:?}");
        assert_eq!(calls(&s), (1, WALK_BACK_PER_TICK), "{error:?}");
        assert_walked_are_real(&n, &blocks);
        assert!(bad_sources(&n).is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_that_fails_in_transit_means_single_headers_for_an_hour() {
    let blocks = build_chain(200, 1);
    let s = source("bulk", &blocks, Some(10));
    s.with(|st| st.bulk_error = Some(SourceError::Transport("circuit closed".into())));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    // The failure cools its only source down: nothing more this round.
    assert_eq!((walked(&n), calls(&s)), (0, (1, 0)));
    // A minute later, single headers; a list again only after the hour.
    tokio::time::advance(Duration::from_secs(60)).await;
    n.tick().await;
    assert_eq!(walked(&n), WALK_BACK_PER_TICK);
    assert_eq!(calls(&s), (1, WALK_BACK_PER_TICK));
    tokio::time::advance(Duration::from_secs(60 * 60)).await;
    n.tick().await;
    assert_eq!(walked(&n), 200);
    assert_eq!(calls(&s).0, 15);
    assert!(bad_sources(&n).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_source_without_lists_falls_back_and_is_asked_again_after_an_hour() {
    let blocks = build_chain(300, 1);
    let s = source("plain", &blocks, None);
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    assert_eq!(walked(&n), WALK_BACK_PER_TICK);
    assert_eq!(calls(&s), (1, WALK_BACK_PER_TICK));
    tokio::time::advance(Duration::from_secs(59 * 60)).await;
    n.tick().await;
    assert_eq!(calls(&s), (1, 2 * WALK_BACK_PER_TICK));
    // Missed again after the hour: the next wait is two hours.
    tokio::time::advance(Duration::from_secs(2 * 60)).await;
    n.tick().await;
    assert_eq!(calls(&s).0, 2);
    tokio::time::advance(Duration::from_secs(119 * 60)).await;
    n.tick().await;
    assert_eq!(calls(&s).0, 2);
    tokio::time::advance(Duration::from_secs(2 * 60)).await;
    n.tick().await;
    assert_eq!(calls(&s).0, 3);
    assert_walked_are_real(&n, &blocks);
    assert!(bad_sources(&n).is_empty());
}

#[tokio::test(start_paused = true)]
async fn another_source_lists_when_the_first_has_no_list() {
    let blocks = build_chain(1300, 1);
    let plain = source("plain", &blocks, None);
    let bulk = source("bulk", &blocks, Some(10));
    let n = node(&[plain.clone(), bulk.clone()], &blocks, 0).await;
    n.tick().await;
    assert_eq!(walked(&n), 10 * WALK_BACK_PER_TICK);
    // Asked for a list at most once, whichever came first in the rotation.
    assert!(calls(&plain).0 <= 1);
    assert_eq!(calls(&plain).1, 0);
    assert_eq!(calls(&bulk), (WALK_BACK_PER_TICK, 0));
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn a_lie_by_hash_after_a_bad_list_is_still_caught() {
    // The list proves nothing, so the walk asks for the header by hash,
    // where a wrong header is a provable lie.
    let blocks = build_chain(200, 1);
    let other = build_chain(200, 2);
    let liar = source("liar", &blocks, Some(10));
    liar.with(|st| st.bulk_tamper = Some(|l| l[0].1.nonce ^= 1));
    let honest = source("honest", &blocks, None);
    // Slower than the liar, so the liar is asked first once both are timed.
    honest.with(|st| st.header_delay = Some(Duration::from_secs(1)));
    let n = node(&[liar.clone(), honest.clone()], &blocks, 0).await;
    liar.with(|st| st.header_lie = Some(other[150].header));
    n.tick().await;
    assert!(
        n.alarms().contains_key("source-bad:liar"),
        "{:?}",
        n.alarms()
    );
    assert!(walked(&n) > 0);
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn a_linked_header_from_a_list_still_needs_valid_pow() {
    // Block 5 misses its target, and the blocks above it name it: it links
    // by hash, but the walk adds each listed header through the same check
    // as a single one and stops there.
    let mut blocks = build_chain(4, 1);
    let mut weak = mine(&blocks[4].header, 5, vec![], 1, REGTEST_BITS);
    while weak.header.validate_pow(weak.header.target()).is_ok() {
        weak.header.nonce += 1;
    }
    blocks.push(weak);
    extend(&mut blocks, 15, 1);
    let s = source("bulk", &blocks, Some(10));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    assert_eq!(walked(&n), 14);
    assert_eq!(n.with_chain(|c| c.walked_hash_at(5)), None);
    assert_walked_are_real(&n, &blocks);
}

/// One source whose `/blocks` route is broken for good, its single headers
/// fine, polled every 11 minutes for six rounds.
async fn a_broken_list_route(error: SourceError) -> (Node, Arc<FakeSource>) {
    let blocks = build_chain(1300, 1);
    let s = source("bulk", &blocks, Some(10));
    s.with(|st| st.bulk_error_always = Some(error.clone()));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    for _ in 0..6 {
        tokio::time::advance(Duration::from_secs(11 * 60)).await;
        n.tick().await;
    }
    assert_walked_are_real(&n, &blocks);
    assert!(bad_sources(&n).is_empty(), "{error:?}: {:?}", n.alarms());
    (n, s)
}

#[tokio::test(start_paused = true)]
async fn a_list_route_that_keeps_failing_falls_back_to_single_headers() {
    for error in [
        SourceError::Http {
            status: 502,
            body: "bad gateway".into(),
        },
        SourceError::Transport("circuit closed".into()),
        // An explorer can rate-limit `/blocks` alone (a per-route nginx
        // limit) while single headers keep coming.
        SourceError::RateLimited { retry_after: None },
    ] {
        let (n, s) = a_broken_list_route(error.clone()).await;
        // The failed list cools the source down for the first round; then
        // single headers, a full round each, and no list again for an hour.
        assert_eq!(walked(&n), 5 * WALK_BACK_PER_TICK, "{error:?}");
        assert_eq!(calls(&s), (1, 5 * WALK_BACK_PER_TICK), "{error:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_that_never_comes_falls_back_to_single_headers() {
    let blocks = build_chain(1300, 1);
    let s = source("bulk", &blocks, Some(10));
    s.with(|st| st.bulk_delay = Some(DEEP_WALK_ROUND_LIMIT + Duration::from_secs(1)));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    assert_eq!((walked(&n), calls(&s)), (0, (1, 0)));
    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(60)).await;
        n.tick().await;
    }
    assert_eq!(walked(&n), 2 * WALK_BACK_PER_TICK);
    assert_eq!(calls(&s), (1, 2 * WALK_BACK_PER_TICK));
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn a_slow_list_cut_off_by_the_round_isnt_held_against_it() {
    // 1.4 s a list: the round's 30 s run out during the 22nd request.
    let blocks = build_chain(1300, 1);
    let s = source("bulk", &blocks, Some(10));
    s.with(|st| st.bulk_delay = Some(Duration::from_millis(1400)));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    assert_eq!(walked(&n), 210);
    assert_eq!(calls(&s), (22, 0));
    tokio::time::advance(Duration::from_secs(60)).await;
    n.tick().await;
    assert_eq!(walked(&n), 420);
    assert_eq!(calls(&s), (44, 0));
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn failed_lists_come_on_top_of_the_rounds_steps_once_an_hour() {
    let blocks = build_chain(1300, 1);
    let plain = source("plain", &blocks, None);
    let other_chain = source("other", &blocks, Some(10));
    other_chain.with(|st| st.bulk_tamper = Some(|l| l[0].1.merkle_root = l[1].1.merkle_root));
    let n = node(&[plain.clone(), other_chain.clone()], &blocks, 0).await;
    let requests = || {
        let (a, b) = (calls(&plain), calls(&other_chain));
        a.0 + a.1 + b.0 + b.1
    };
    n.tick().await;
    // 64 steps of one header each, plus the two lists that proved nothing.
    assert_eq!(walked(&n), WALK_BACK_PER_TICK);
    assert_eq!(requests(), WALK_BACK_PER_TICK + 2);
    // Neither is asked for a list again within the hour.
    tokio::time::advance(Duration::from_secs(60)).await;
    n.tick().await;
    assert_eq!(walked(&n), 2 * WALK_BACK_PER_TICK);
    assert_eq!(requests(), 2 * WALK_BACK_PER_TICK + 2);
    assert_walked_are_real(&n, &blocks);
}

#[tokio::test(start_paused = true)]
async fn saved_headers_spliced_in_partway_through_a_list_end_it_quietly() {
    // A node bootstraps at 144 on a 150-block chain and walks down to 16
    // one header at a time; it restarts much later at a fresh checkpoint
    // (444), where the lists reach the saved headers partway through one
    // (153 down to 144: they link below 151).
    let old = build_chain(150, 1);
    let a = source("a", &old, None);
    let witness = FakeSource::honest("witness", &old);
    witness.with(|st| st.tip_only = true);
    let clock = Arc::new(ManualClock::new(old[150].header.time.into()));
    let make_node = || {
        let mut cfg = settings(None);
        cfg.electrum_headers_from = Some(1);
        Node::new(cfg, vec![a.clone(), witness.clone()], clock.clone())
    };
    let first = make_node();
    first.tick().await;
    first.tick().await;
    assert_eq!(first.with_chain(|c| c.headers_proven_from()), 16);
    let saved = first.save_state().unwrap();
    let fresh = fork(&old, 150, 300, 2);
    clock.set(fresh[450].header.time.into());
    a.set_chain(&fresh);
    witness.set_chain(&fresh);
    a.with(|st| st.bulk_page = Some(10));
    let restarted = make_node();
    restarted.load_state(&saved).unwrap();
    restarted.start().await.unwrap();
    a.with(|st| {
        st.header_hashes = Some(Vec::new());
        st.bulk_calls = 0;
    });
    assert_eq!(restarted.with_chain(|c| c.base_height()), 444);
    restarted.tick().await;
    // One round: 30 lists down to 151, the saved headers from 150 to 16
    // without a request, then two lists down to the floor.
    restarted.with_chain(|c| {
        assert!(c.deep_walk_done());
        assert_eq!(c.walked_len(), 443);
        for (height, block) in fresh.iter().enumerate().take(444).skip(1) {
            assert_eq!(c.header_at(height as u32), Some(block.header), "{height}");
        }
    });
    assert_eq!(a.with(|st| st.bulk_calls), 32);
    // Headers by hash only to follow the tip (445 to 450), none for the walk.
    let above: Vec<_> = fresh[445..].iter().map(|b| b.block_hash()).collect();
    assert!(
        a.with(|st| st.header_hashes.take().unwrap())
            .iter()
            .all(|h| above.contains(h))
    );

    // The headers walked in bulk come back unchanged from a saved state.
    let again = make_node();
    again.load_state(&restarted.save_state().unwrap()).unwrap();
    again.start().await.unwrap();
    assert_eq!(
        again.with_chain(|c| c.walked_headers().to_vec()),
        restarted.with_chain(|c| c.walked_headers().to_vec())
    );
    assert_eq!(again.with_chain(|c| c.walked_len()), 443);
}
