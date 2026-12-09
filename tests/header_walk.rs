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
use trust_issues::node::{ManualClock, Node, WALK_BACK_PER_TICK};
use trust_issues::source::{Source, SourceError};

/// A fake explorer showing `blocks` that lists `page` blocks a request,
/// or has no list at all.
fn source(name: &str, blocks: &[Block], page: Option<usize>) -> Arc<FakeSource> {
    let s = FakeSource::honest(name, blocks);
    s.with(|st| st.bulk_page = page);
    s
}

/// A started node with its checkpoint at `blocks`' tip that walks back for
/// wallets down to `floor`, the request counters reset.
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
    let dyns: Vec<Arc<dyn Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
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

fn walked(node: &Node) -> usize {
    node.with_chain(|c| c.walked_len())
}

/// Every walked header is the real one at its height.
fn assert_walked_are_real(node: &Node, blocks: &[Block]) {
    node.with_chain(|c| {
        let top = blocks.len() - 1;
        for h in top - c.walked_len()..top {
            assert_eq!(c.walked_hash_at(h as u32), Some(blocks[h].block_hash()));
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
    // one by hash); the other 63 requests are single headers.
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
    a_broken_list(|l| l[0].1.merkle_root = Default::default(), 0).await;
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
async fn a_list_that_fails_in_transit_backs_off_like_a_single_header() {
    let blocks = build_chain(200, 1);
    let s = source("bulk", &blocks, Some(10));
    s.with(|st| st.bulk_error = Some(SourceError::Transport("circuit closed".into())));
    let n = node(std::slice::from_ref(&s), &blocks, 0).await;
    n.tick().await;
    // Its only source is down for walk headers for now: nothing this round.
    assert_eq!((walked(&n), calls(&s)), (0, (1, 0)));
    // Not held back from lists, so after the short backoff it lists again.
    tokio::time::advance(Duration::from_secs(60)).await;
    n.tick().await;
    assert_eq!(walked(&n), 200);
    assert_eq!(calls(&s), (21, 0));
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
