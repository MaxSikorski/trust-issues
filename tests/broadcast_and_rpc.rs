//! Broadcasting to every source, following up, and the bitcoind-compatible
//! JSON-RPC surface LND and Core Lightning talk to.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bitcoin::hex::DisplayHex;
use common::*;
use serde_json::{Value, json};
use trust_issues::node::{
    BROADCAST_ALARM_SECS, BROADCAST_FIRST_CHECK_SECS, BROADCAST_GIVE_UP_SECS,
    BROADCAST_RECHECK_SECS, LAG_BLOCKS, LAG_SECS, MAX_WALK, ManualClock, Node,
    RPC_VERIFY_ALREADY_IN_CHAIN, TIP_WARN_SECS, header_hex,
};
use trust_issues::rpc::{Auth, process_body, router, to_core_json};
use trust_issues::source::{Source, SourceError};

fn has_alarm(node: &Node, prefix: &str) -> bool {
    alarm_codes(node).iter().any(|c| c.starts_with(prefix))
}

async fn rpc(node: &Node, method: &str, params: Value) -> (u16, Value) {
    let body = json!({"jsonrpc": "1.0", "id": 7, "method": method, "params": params}).to_string();
    let (status, v) = process_body(node, body.as_bytes()).await;
    (status.as_u16(), v)
}

struct RelayPair {
    node: Arc<Node>,
    clock: Arc<ManualClock>,
    a: Arc<FakeSource>,
    b: Arc<FakeSource>,
    tx: bitcoin::Transaction,
}

impl RelayPair {
    async fn new() -> Self {
        let blocks = build_chain(3, 1);
        let a = FakeSource::honest("alice", &blocks);
        let b = FakeSource::honest("bob", &blocks);
        let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
        let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
        Self {
            node,
            clock,
            a,
            b,
            tx,
        }
    }

    async fn send(&self) {
        let (_, v) = rpc(&self.node, "sendrawtransaction", json!([tx_hex(&self.tx)])).await;
        assert_eq!(v["result"], self.tx.compute_txid().to_string());
    }

    fn posts(&self) -> [usize; 2] {
        [&self.a, &self.b].map(|s| s.with(|st| st.received.len()))
    }
}

fn counting_sources(blocks: &[bitcoin::Block]) -> [Arc<FakeSource>; 3] {
    ["alice", "bob", "carol"].map(|name| {
        let source = FakeSource::honest(name, blocks);
        // A missing or broken bulk endpoint can return before the fake's
        // guard. Give every request in these tests exactly one guard call.
        source.with(|s| s.bulk_page = Some(10));
        source
    })
}

fn assert_recent_requests(node: &Node, sources: &[Arc<FakeSource>]) {
    let status = node.status();
    for (i, source) in sources.iter().enumerate() {
        let n = calls(source);
        assert_eq!(status["sources"][i]["name"], source.name());
        assert_eq!(
            status["sources"][i]["requests"],
            json!({"total": n, "last_hour": n, "last_24h": n}),
            "{}",
            source.name()
        );
    }
}

fn assert_expired_requests(node: &Node, sources: &[Arc<FakeSource>]) {
    let status = node.status();
    for (i, source) in sources.iter().enumerate() {
        assert_eq!(
            status["sources"][i]["requests"],
            json!({"total": calls(source), "last_hour": 0, "last_24h": 0})
        );
    }
}

#[tokio::test(start_paused = true)]
async fn status_counts_every_request_each_source_was_sent() {
    let blocks = build_chain(5, 1);
    let sources = counting_sources(&blocks);
    let (node, _) = started_node(&sources, &blocks).await;
    assert_recent_requests(&node, &sources);

    // The fake increments calls after its delay. Status must already count
    // the in-flight tip request. Let it finish before comparing totals.
    let alice = &sources[0];
    let before = calls(alice);
    alice.with(|s| s.request_delay = Some(Duration::from_secs(1)));
    let poll = node.tick();
    tokio::pin!(poll);
    assert!(futures::poll!(&mut poll).is_pending());
    assert_eq!(node.status()["sources"][0]["requests"]["total"], before + 1);
    poll.await;
    alice.with(|s| s.request_delay = None);
    assert_recent_requests(&node, &sources);

    node.tick().await;
    node.tick().await;
    node.get_block(blocks[3].block_hash()).await.unwrap();
    let parent = &blocks[2].txdata[0];
    let out = node.get_txout(parent.compute_txid(), 0).await.unwrap();
    assert!(out.is_some());
    node.broadcast(&tx_hex(&spend(parent, 0, 4000, 8)))
        .await
        .unwrap();
    let before = sources.each_ref().map(|s| calls(s));
    assert_recent_requests(&node, &sources);
    assert_recent_requests(&node, &sources);
    assert_eq!(sources.each_ref().map(|s| calls(s)), before);
}

#[tokio::test]
async fn request_counts_roll_off_after_an_hour_and_a_day() {
    let blocks = build_chain(3, 1);
    let sources = counting_sources(&blocks);
    let (node, clock) = started_node(&sources, &blocks).await;
    let initial = sources.each_ref().map(|s| calls(s));
    clock.advance(3601);
    let status = node.status();
    for (i, n) in initial.into_iter().enumerate() {
        assert!(n > 0);
        assert_eq!(
            status["sources"][i]["requests"],
            json!({"total": n, "last_hour": 0, "last_24h": n})
        );
    }
    node.tick().await;
    let status = node.status();
    for (i, source) in sources.iter().enumerate() {
        let n = calls(source);
        assert!(n > initial[i]);
        assert_eq!(
            status["sources"][i]["requests"],
            json!({"total": n, "last_hour": n - initial[i], "last_24h": n})
        );
    }
    clock.advance(86_400);
    assert_expired_requests(&node, &sources);
}

#[tokio::test]
async fn a_paused_source_counts_no_lookups_but_still_counts_broadcasts() {
    let blocks = build_chain(3, 1);
    let sources = counting_sources(&blocks);
    let (node, _) = started_node(&sources, &blocks).await;
    let [alice, bob, _] = &sources;
    let (_, pause) = rpc(&node, "pausesource", json!(["alice"])).await;
    assert!(pause["error"].is_null());
    let before = calls(alice);
    let bob_before = calls(bob);
    assert_recent_requests(&node, &sources);
    node.tick().await;
    node.tick().await;
    let parent = &blocks[1].txdata[0];
    assert!(
        node.get_txout(parent.compute_txid(), 0)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(calls(alice), before);
    assert!(calls(bob) > bob_before);
    assert_recent_requests(&node, &sources);

    node.broadcast(&tx_hex(&spend(parent, 0, 4000, 8)))
        .await
        .unwrap();
    assert_eq!(alice.with(|s| s.received.len()), 1);
    assert_eq!(calls(alice), before + 1);
    assert_recent_requests(&node, &sources);
}

#[tokio::test(start_paused = true)]
async fn a_request_refused_at_dispatch_by_a_pause_is_not_counted() {
    use trust_issues::node::Clock;

    struct StepBack {
        next: ManualClock,
        start: u64,
    }

    impl Clock for StepBack {
        fn now(&self) -> u64 {
            let now = self.next.now();
            self.next.set(self.start);
            now
        }
    }

    let blocks = build_chain(1, 1);
    let sources = [FakeSource::honest("alice", &blocks)];
    let start = u64::from(blocks[1].header.time) + 60;
    let clock = Arc::new(StepBack {
        next: ManualClock::new(start),
        start,
    });
    let mut limits = settings(Some((0, genesis().block_hash())));
    limits.requests_per_sec = 1.0;
    limits.burst = 1.0;
    let node = Node::new(limits, vec![sources[0].clone()], clock.clone());
    node.start().await.unwrap();
    let before = calls(&sources[0]);
    assert_eq!(before, 1); // The genesis check spent the only token.
    assert_recent_requests(&node, &sources);

    let mut lookup = std::pin::pin!(node.refresh_fees());
    assert!(futures::poll!(&mut lookup).is_pending());
    let (_, pause) = rpc(&node, "pausesource", json!(["alice", 1])).await;
    assert_eq!(pause["result"]["paused_until"], start + 60);
    tokio::time::advance(Duration::from_secs(1)).await;
    // Let ReservedToken::dispatch see the pause expire for one clock read.
    // Node::dispatched then sees the pause still in force.
    clock.next.set(start + 60);
    assert_eq!(lookup.await, 0);
    assert_eq!(calls(&sources[0]), before);
    assert_recent_requests(&node, &sources);
}

#[tokio::test(start_paused = true)]
async fn wallet_and_failed_requests_are_counted_too() {
    let (blocks, funding) = chain_with_funding();
    let sources = counting_sources(&blocks);
    let (node, _) = started_node(&sources, &blocks).await;
    let alice = &sources[0];
    let before = calls(alice);
    alice.with(|s| s.fail = Some(SourceError::Transport("down".into())));
    node.tick().await;
    assert_eq!(calls(alice), before + 1);
    assert_recent_requests(&node, &sources);
    alice.with(|s| {
        s.fail = None;
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(30),
        });
    });
    node.tick().await;
    assert_eq!(calls(alice), before + 1);
    assert_recent_requests(&node, &sources);

    // Cooldowns use the runtime timer, independent of the status clock.
    tokio::time::advance(Duration::from_secs(5)).await;
    node.tick().await;
    assert!(alice.with(|s| s.fail_next.is_empty()));
    assert_eq!(calls(alice), before + 2);
    assert_recent_requests(&node, &sources);
    node.tick().await;
    assert_eq!(calls(alice), before + 2);
    assert_recent_requests(&node, &sources);

    tokio::time::advance(Duration::from_secs(30)).await;
    let isolated = || {
        sources
            .iter()
            .map(|s| s.with(|st| st.isolated_calls))
            .sum::<usize>()
    };
    let before = isolated();
    node.get_merkle(funding.compute_txid(), 2).await.unwrap();
    assert!(isolated() > before);
    assert_recent_requests(&node, &sources);
}

#[tokio::test]
async fn request_counters_survive_a_clock_that_jumps() {
    let blocks = build_chain(3, 1);
    let sources = counting_sources(&blocks);
    let (node, clock) = started_node(&sources, &blocks).await;
    let start = node.now();
    clock.set(start - 86_400);
    node.tick().await;
    assert_recent_requests(&node, &sources);
    // The tick moved the newest bucket back a day, keeping all its calls.
    // Returning to start ages even the calls made before the step by a day.
    clock.set(start);
    assert_expired_requests(&node, &sources);
    for now in [start + 10 * 365 * 86_400, u64::MAX] {
        let before = sources.each_ref().map(|s| calls(s));
        clock.set(now);
        node.tick().await;
        let status = node.status();
        for (i, source) in sources.iter().enumerate() {
            let total = calls(source);
            let new = total - before[i];
            assert!(new > 0);
            assert_eq!(
                status["sources"][i]["requests"],
                json!({"total": total, "last_hour": new, "last_24h": new})
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn request_windows_recover_after_the_clock_jumps_ahead_and_back() {
    let blocks = build_chain(3, 1);
    let sources = counting_sources(&blocks);
    let (node, clock) = started_node(&sources, &blocks).await;
    let start = node.now();
    for ahead in [start + 10 * 365 * 86_400, u64::MAX] {
        clock.set(ahead);
        node.tick().await;
        let before = sources.each_ref().map(|s| calls(s));
        clock.set(start);
        node.tick().await;
        let status = node.status();
        for (i, source) in sources.iter().enumerate() {
            let total = calls(source);
            let new = (total - before[i]) as u64;
            assert!(new > 0);
            let requests = &status["sources"][i]["requests"];
            assert_eq!(requests["total"], total);
            assert!(requests["last_hour"].as_u64().unwrap() >= new);
            assert!(requests["last_24h"].as_u64().unwrap() >= new);
        }

        clock.advance(3601);
        let status = node.status();
        for (i, source) in sources.iter().enumerate() {
            let requests = &status["sources"][i]["requests"];
            assert_eq!(requests["total"], calls(source));
            assert_eq!(requests["last_hour"], 0);
            assert!(requests["last_24h"].as_u64().unwrap() > 0);
        }
        clock.advance(86_400);
        assert_expired_requests(&node, &sources);
    }
}

#[tokio::test]
async fn pausing_sources_skips_polls_and_votes_without_weakening_agreement() {
    let blocks = build_chain(10, 1);
    let a = FakeSource::honest("alice", &blocks);
    let b = FakeSource::honest("bob", &blocks);
    let c = FakeSource::honest("carol", &blocks);
    let clock = Arc::new(ManualClock::new(u64::from(blocks[10].header.time) + 60));
    let node = Node::new(
        settings(Some((7, blocks[7].block_hash()))),
        vec![a.clone(), b.clone(), c.clone()],
        clock.clone(),
    );
    for source in [&a, &b, &c] {
        source.with(|s| s.visible = 9);
    }
    node.tick().await;
    assert!(node.is_synced());

    let (_, pause) = rpc(&node, "pausesource", json!(["alice"])).await;
    assert_eq!(
        pause["result"],
        json!({"name": "alice", "paused_until": node.now() + 3600})
    );
    assert_eq!(node.status()["sources"][0]["healthy"], false);
    assert_eq!(node.status()["sources"][0]["bad"], false);
    let a_calls = a.with(|s| s.calls);
    let b_votes = b.with(|s| s.hash_at_calls);
    let c_votes = c.with(|s| s.hash_at_calls);
    b.with(|s| s.visible = 10);
    c.with(|s| s.visible = 10);
    node.tick().await;
    assert_eq!(
        node.with_chain(|chain| chain.tip_hash()),
        blocks[10].block_hash()
    );
    assert!(node.is_synced());
    assert_eq!(node.deep_hash_at(2).await.unwrap(), blocks[2].block_hash());
    assert_eq!(b.with(|s| s.hash_at_calls), b_votes + 1);
    assert_eq!(c.with(|s| s.hash_at_calls), c_votes + 1);
    assert_eq!(a.with(|s| s.calls), a_calls);

    let (_, pause) = rpc(&node, "pausesource", json!(["bob", 1])).await;
    assert!(pause["error"].is_null());
    node.tick().await;
    assert_eq!(node.status()["synced"], false);
    assert_eq!(node.status()["healthy_sources"], 1);
    let (_, info) = rpc(&node, "getblockchaininfo", json!([])).await;
    assert_eq!(info["result"]["initialblockdownload"], true);
    assert_eq!(
        node.deep_hash_at(3).await.unwrap_err().message,
        "fewer than two sources are usable for old blocks right now"
    );
    assert!(!has_alarm(&node, "source-bad:"));

    let (_, resume) = rpc(&node, "resumesource", json!(["alice"])).await;
    assert_eq!(
        resume["result"],
        json!({"name": "alice", "paused_until": null})
    );
    a.with(|s| s.visible = 10);
    node.tick().await;
    assert!(a.with(|s| s.calls) > a_calls);
    assert!(node.is_synced());
    assert_eq!(node.deep_hash_at(3).await.unwrap(), blocks[3].block_hash());
}

#[tokio::test]
async fn a_paused_source_starts_a_fresh_lag_timer_after_resume_or_expiry() {
    let blocks = build_chain(10 + LAG_BLOCKS + 1, 1);
    let a = FakeSource::honest("alice", &blocks);
    let b = FakeSource::honest("bob", &blocks);
    let c = FakeSource::honest("carol", &blocks);
    for source in [&a, &b, &c] {
        source.with(|s| s.visible = 10);
    }
    let (node, clock) = started_node(&[a, b.clone(), c.clone()], &blocks).await;
    assert_eq!(node.status()["sources"][0]["tip_height"], 10);
    let (_, pause) = rpc(&node, "pausesource", json!(["alice"])).await;
    assert!(pause["error"].is_null());
    let tip = blocks.len() as u32 - 1;
    for source in [&b, &c] {
        source.with(|s| s.visible = tip);
    }
    node.tick().await;
    assert_eq!(node.status()["tip"]["height"], tip);

    let assert_lagging = |expected| {
        assert_eq!(node.status()["sources"][0]["lagging"], expected);
        assert_eq!(has_alarm(&node, "source-lagging:alice"), expected);
    };
    clock.advance(LAG_SECS);
    node.tick().await;
    assert_lagging(false);

    let (_, resume) = rpc(&node, "resumesource", json!(["alice"])).await;
    assert!(resume["error"].is_null());
    node.tick().await;
    assert_lagging(false);
    clock.advance(LAG_SECS);
    node.tick().await;
    assert_lagging(true);

    let (_, pause) = rpc(&node, "pausesource", json!(["alice", 1])).await;
    assert!(pause["error"].is_null());
    assert_lagging(false);
    clock.advance(60);
    node.tick().await;
    assert!(node.status()["sources"][0]["paused_until"].is_null());
    assert_lagging(false);
    clock.advance(LAG_SECS);
    node.tick().await;
    assert_lagging(true);
}

#[tokio::test]
async fn a_source_pause_expires_at_the_minute_and_validates_duration() {
    let pair = RelayPair::new().await;
    for duration in [json!(0), json!(1441), json!(-1), json!(1.5), json!("one")] {
        let (_, reply) = rpc(&pair.node, "pausesource", json!(["alice", duration])).await;
        assert_eq!(reply["error"]["code"], -8);
    }
    assert!(pair.node.status()["sources"][0]["paused_until"].is_null());
    let (_, reply) = rpc(
        &pair.node,
        "pausesource",
        json!({"name": "alice", "minutes": 1440}),
    )
    .await;
    assert_eq!(reply["result"]["paused_until"], pair.node.now() + 86400);
    let (_, reply) = rpc(&pair.node, "pausesource", json!(["alice", 1])).await;
    assert_eq!(reply["result"]["paused_until"], pair.node.now() + 60);

    let restarted = Node::new(
        settings(Some((0, genesis().block_hash()))),
        vec![pair.a.clone(), pair.b.clone()],
        pair.clock.clone(),
    );
    restarted
        .load_state(&pair.node.save_state().unwrap())
        .unwrap();
    assert!(restarted.status()["sources"][0]["paused_until"].is_null());

    let calls = pair.a.with(|s| s.calls);
    pair.clock.advance(59);
    pair.node.tick().await;
    assert_eq!(pair.a.with(|s| s.calls), calls);
    assert_eq!(
        pair.node.status()["sources"][0]["paused_until"],
        pair.node.now() + 1
    );
    pair.clock.advance(1);
    assert!(pair.node.status()["sources"][0]["paused_until"].is_null());
    pair.node.tick().await;
    assert!(pair.a.with(|s| s.calls) > calls);
}

#[tokio::test]
async fn pause_rpcs_require_login_and_status_distinguishes_a_pause() {
    let pair = RelayPair::new().await;
    let app = router(
        pair.node.clone(),
        Auth {
            cookie_password: "cookie".into(),
            user: Some("operator".into()),
            password: Some("password".into()),
        },
    );
    let pause = r#"{"id":1,"method":"pausesource","params":["alice"]}"#;
    let resume = r#"{"id":2,"method":"resumesource","params":["alice"]}"#;
    let cookie = http::basic(b"__cookie__:cookie");
    let fixed = http::basic(b"operator:password");
    assert_eq!(http::request(&app, "/", None, pause).await.0.as_u16(), 401);
    assert!(pair.node.status()["sources"][0]["paused_until"].is_null());
    assert_eq!(
        http::request(&app, "/", Some(&cookie), pause)
            .await
            .0
            .as_u16(),
        200
    );
    assert_eq!(http::request(&app, "/", None, resume).await.0.as_u16(), 401);
    let (status, body) = http::request(&app, "/status", Some(&fixed), "").await;
    assert_eq!(status.as_u16(), 200);
    assert_eq!(body["sources"][0]["paused_until"], pair.node.now() + 3600);
    assert_eq!(body["sources"][0]["paused_reason"], "Paused by operator");
    assert_eq!(body["sources"][0]["bad"], false);
    assert!(body["sources"][0]["bad_reason"].is_null());
    assert_eq!(
        http::request(&app, "/", Some(&fixed), resume)
            .await
            .0
            .as_u16(),
        200
    );
    assert!(pair.node.status()["sources"][0]["paused_until"].is_null());
    for method in ["pausesource", "resumesource"] {
        let (_, reply) = rpc(&pair.node, method, json!(["Alice"])).await;
        assert_eq!(reply["error"]["code"], -8);
        assert_eq!(reply["error"]["message"], "Unknown configured source name");
    }
    let ambiguous = Node::new(
        settings(None),
        vec![pair.a.clone(), pair.a.clone()],
        pair.clock.clone(),
    );
    let (_, reply) = rpc(&ambiguous, "pausesource", json!(["alice"])).await;
    assert_eq!(reply["error"]["code"], -8);
    assert_eq!(
        reply["error"]["message"],
        "Configured source name is ambiguous"
    );
    assert!(ambiguous.status()["sources"][0]["paused_until"].is_null());
    let (_, help) = rpc(&pair.node, "help", json!([])).await;
    let help = help["result"].as_str().unwrap();
    assert!(help.contains("pausesource <name> [minutes]"));
    assert!(help.contains("resumesource <name>"));
    assert!(help.contains("broadcast POSTs still go to paused explorers"));
}

#[tokio::test(start_paused = true)]
async fn a_pause_stops_a_poll_already_waiting_for_its_request_slot() {
    let blocks = build_chain(3, 1);
    let source = FakeSource::honest("alice", &blocks);
    let clock = Arc::new(ManualClock::new(u64::from(blocks[3].header.time) + 60));
    let mut limits = settings(Some((3, blocks[3].block_hash())));
    limits.requests_per_sec = 1.0;
    limits.burst = 2.0;
    let node = Node::new(limits, vec![source.clone()], clock);
    node.start().await.unwrap();
    let calls = source.with(|s| s.calls);
    let poll = node.poll_round();
    tokio::pin!(poll);
    assert!(futures::poll!(&mut poll).is_pending());
    let (_, pause) = rpc(&node, "pausesource", json!(["alice"])).await;
    assert!(pause["error"].is_null());
    poll.await;
    assert_eq!(source.with(|s| s.calls), calls);
}

#[tokio::test(start_paused = true)]
async fn paused_sources_get_broadcast_posts_but_no_follow_up_reads() {
    let pair = RelayPair::new().await;
    let (_, pause) = rpc(&pair.node, "pausesource", json!(["alice"])).await;
    assert!(pause["error"].is_null());
    pair.b.with(|s| s.reject_body = Some("refused".into()));
    let a_calls = pair.a.with(|s| s.calls);
    pair.send().await;
    assert_eq!(pair.posts(), [1, 1]);
    assert_eq!(pair.a.with(|s| s.calls), a_calls + 1);
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.a.with(|s| s.calls), a_calls + 1);
    assert_eq!(pair.b.with(|s| s.status_calls), 1);
    let txid = pair
        .node
        .relay_for_electrum(&tx_hex(&pair.tx))
        .await
        .unwrap();
    assert_eq!(txid, pair.tx.compute_txid());
    assert_eq!(pair.a.with(|s| s.calls), a_calls + 2);
}

#[tokio::test]
async fn explicit_retries_post_to_every_usable_explorer_and_renew_the_watch() {
    let pair = RelayPair::new().await;
    pair.send().await;
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS - 1);
    pair.send().await;
    assert_eq!(pair.posts(), [2, 2]);
    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert_eq!(saved.pending[0].first_sent, pair.node.now());
    pair.clock.advance(1);
    pair.node.recheck_broadcasts().await;
    assert_eq!(
        pair.a.with(|s| s.status_calls),
        1,
        "the original check stayed due"
    );
}

#[tokio::test]
async fn a_corrected_witness_goes_to_both_explorers() {
    let mut pair = RelayPair::new().await;
    pair.tx.input[0].witness.push([1]);
    let first = tx_hex(&pair.tx);
    let txid = pair.tx.compute_txid();
    pair.send().await;
    pair.tx.input[0].witness.push([2]);
    assert_eq!(pair.tx.compute_txid(), txid);
    pair.send().await;
    let corrected = tx_hex(&pair.tx);
    for s in [&pair.a, &pair.b] {
        assert!(s.with(|s| s.received == [first.as_str(), corrected.as_str()]));
    }
    assert_eq!(pair.node.get_tx(txid).await.unwrap().0, pair.tx);
}

#[tokio::test(start_paused = true)]
async fn a_status_sighting_never_suppresses_an_explicit_post() {
    let pair = RelayPair::new().await;
    pair.b.with(|s| {
        s.reject_body = Some("refused".into());
        s.mempool.insert(pair.tx.compute_txid(), pair.tx.clone());
    });
    pair.send().await;
    pair.clock.advance(60);
    tokio::time::advance(Duration::from_secs(60)).await;
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.b.with(|s| s.status_calls), 1);
    pair.send().await;
    pair.send().await;
    assert_eq!(pair.posts(), [3, 3]);
}

#[tokio::test(start_paused = true)]
async fn concurrent_identical_sends_share_each_sources_answer() {
    let pair = RelayPair::new().await;
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(5)));
    let mut first = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut first).is_pending());
    assert_eq!(pair.posts(), [1, 0]);
    futures::join!(first, pair.send());
    assert_eq!(pair.posts(), [2, 1]);

    // A finished refusal is immediately retryable, including while B is slow.
    pair.clock.advance(60);
    tokio::time::advance(Duration::from_secs(60)).await;
    pair.a.with(|s| s.reject_body = Some("refused".into()));
    pair.b.with(|s| s.reject_body = Some("refused".into()));
    let hex = tx_hex(&pair.tx);
    let (a, b) = futures::join!(pair.node.broadcast(&hex), pair.node.broadcast(&hex));
    assert_eq!(a.unwrap_err().code, -26);
    assert_eq!(b.unwrap_err().code, -26);
    assert_eq!(pair.posts(), [4, 2]);
}

#[tokio::test(start_paused = true)]
async fn a_retry_starts_fresh_after_a_post_has_hung_for_35_seconds() {
    let pair = RelayPair::new().await;
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(90)));
    let mut hung = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut hung).is_pending());
    tokio::time::advance(Duration::from_secs(35)).await;
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(1)));
    tokio::time::timeout(Duration::from_secs(3), pair.send())
        .await
        .unwrap();
    assert_eq!(pair.posts(), [2, 1]);
    assert!(futures::poll!(&mut hung).is_pending());
    hung.await;
    assert_eq!(pair.posts(), [2, 2]);
}

#[tokio::test(start_paused = true)]
async fn a_late_post_leaves_the_newer_in_flight_post_shareable() {
    let pair = RelayPair::new().await;
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(35)));
    let mut first = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut first).is_pending());
    tokio::time::advance(Duration::from_secs(29)).await;
    let mut shares_first = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut shares_first).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    let mut fresh = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut fresh).is_pending());
    futures::join!(first, shares_first);
    assert_eq!(pair.posts(), [3, 1]);
    assert!(futures::poll!(&mut fresh).is_pending());
    futures::join!(fresh, pair.send());
    assert_eq!(pair.posts(), [4, 2]);
}

#[tokio::test(start_paused = true)]
async fn an_acceptance_stops_counting_if_its_source_is_disqualified() {
    let pair = RelayPair::new().await;
    pair.b.with(|s| {
        s.reject_body = Some("refused".into());
        s.request_delay = Some(Duration::from_secs(5));
    });
    let hex = tx_hex(&pair.tx);
    let mut send = std::pin::pin!(pair.node.broadcast(&hex));
    assert!(futures::poll!(&mut send).is_pending());
    assert_eq!(pair.posts(), [1, 0]);
    pair.b.with(|s| {
        s.request_delay = None;
        s.fail = Some(SourceError::NotFound);
    });
    pair.a.with(|s| s.tamper_blocks = true);
    let hash = pair.node.with_chain(|c| c.tip_hash());
    let _ = pair.node.get_block(hash).await;
    assert!(has_alarm(&pair.node, "source-bad:alice"));
    pair.b.with(|s| s.fail = None);
    assert_eq!(send.await.unwrap_err().code, -26);
    assert_eq!(pair.node.broadcast(&hex).await.unwrap_err().code, -26);
    assert_eq!(pair.posts(), [1, 2]);
}

#[tokio::test(start_paused = true)]
async fn a_late_first_submission_cannot_replace_a_newer_witness() {
    let mut pair = RelayPair::new().await;
    let mut original = pair.tx.clone();
    original.input[0].witness.push([1]);
    pair.tx.input[0].witness.push([2]);
    let first_hex = tx_hex(&original);
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(5)));
    let mut first = std::pin::pin!(pair.node.broadcast(&first_hex));
    assert!(futures::poll!(&mut first).is_pending());
    pair.b.with(|s| s.request_delay = None);
    pair.send().await;
    let txid = first.await.unwrap();
    assert_eq!(pair.node.get_tx(txid).await.unwrap().0, pair.tx);
    assert_eq!(pair.posts(), [2, 2]);
}

#[tokio::test(start_paused = true)]
async fn a_correction_is_saved_even_when_the_original_finishes_first() {
    let mut pair = RelayPair::new().await;
    let first_hex = tx_hex(&pair.tx);
    pair.tx.input[0].witness.push([2]);
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(2)));
    let mut first = std::pin::pin!(pair.node.broadcast(&first_hex));
    assert!(futures::poll!(&mut first).is_pending());
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(5)));
    let mut correction = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut correction).is_pending());
    first.await.unwrap();
    assert!(futures::poll!(&mut correction).is_pending());
    correction.await;
    assert_eq!(pair.posts(), [2, 2]);
    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert_eq!(
        saved.pending[0].raw,
        bitcoin::consensus::serialize(&pair.tx)
    );
}

#[tokio::test]
async fn broadcast_rpc_chooses_each_rejection_code_and_message_locally() {
    let pair = RelayPair::new().await;
    for (message, code, expected) in [
        ("min relay fee not met, 1 < 2", -26, "min relay fee not met"),
        (
            "mempool min fee not met, 1 < 2",
            -26,
            "mempool min fee not met",
        ),
        (
            "insufficient fee, rejecting replacement",
            -26,
            "insufficient fee",
        ),
        ("txn-mempool-conflict", -26, "txn-mempool-conflict"),
        (
            "bad-txns-inputs-missingorspent",
            -25,
            "bad-txns-inputs-missingorspent",
        ),
        ("Missing inputs", -25, "missing inputs"),
        ("missing-inputs", -25, "missing inputs"),
        ("non-standard", -26, "non-standard"),
        (
            "replacement has an insufficient absolute fee",
            -26,
            "insufficient fee",
        ),
        ("already-in-mempool", -26, "rejected by every explorer"),
        (
            "Transaction already in block chain",
            -27,
            "Transaction outputs already in utxo set",
        ),
        (
            "refused despite txn-already-confirmed",
            -26,
            "rejected by every explorer",
        ),
        (
            "refused despite txn-already-known",
            -26,
            "rejected by every explorer",
        ),
    ] {
        for source in [&pair.a, &pair.b] {
            source.with(|s| {
                s.reject_body = Some(json!({"code": -27, "message": message}).to_string())
            });
        }
        let (_, reply) = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(&pair.tx)])).await;
        assert_eq!(
            reply["error"],
            json!({"code": code, "message": expected}),
            "{message}"
        );
    }
}

#[tokio::test]
async fn two_confirmed_rejections_return_core_error_unless_a_peer_accepts() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let core_message = "Transaction outputs already in utxo set";
    a.with(|s| s.reject_body = Some(core_message.into()));
    b.with(|s| s.reject_body = Some("txn-already-confirmed".into()));
    c.with(|s| s.reject_body = Some("min relay fee not met".into()));
    let (node, _) = started_node(&[a, b, c.clone()], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let params = json!([tx_hex(&tx)]);
    let (_, reply) = rpc(&node, "sendrawtransaction", params.clone()).await;
    assert_eq!(
        reply["error"],
        json!({"code": -27, "message": core_message})
    );
    c.with(|s| s.reject_body = None);
    let (_, reply) = rpc(&node, "sendrawtransaction", params).await;
    assert_eq!(reply["result"], tx.compute_txid().to_string());
}

#[tokio::test]
async fn two_paused_confirmed_rejections_return_already_in_chain() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("alice", &blocks);
    let b = FakeSource::honest("bob", &blocks);
    let c = FakeSource::honest("carol", &blocks);
    let (node, _) = started_node(&[a.clone(), b.clone(), c.clone()], &blocks).await;
    let message = "Transaction outputs already in utxo set";
    for source in [&a, &b] {
        source.with(|s| s.reject_body = Some(message.into()));
        let (_, pause) = rpc(&node, "pausesource", json!([source.name()])).await;
        assert!(pause["error"].is_null());
    }
    c.with(|s| s.reject_body = Some("min relay fee not met".into()));

    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let (_, reply) = rpc(&node, "sendrawtransaction", json!([tx_hex(&tx)])).await;
    for source in [&a, &b, &c] {
        assert_eq!(source.with(|s| s.received.len()), 1);
    }
    assert_eq!(
        reply["error"],
        json!({"code": RPC_VERIFY_ALREADY_IN_CHAIN, "message": message})
    );
}

#[tokio::test]
async fn one_confirmed_rejection_returns_missing_inputs() {
    let pair = RelayPair::new().await;
    pair.a
        .with(|s| s.reject_body = Some("already in block chain".into()));
    for (status, body) in [
        (400, r#"{"code":-27,"message":"unrelated refusal"}"#),
        (404, "Transaction outputs already in utxo set"),
        (500, "txn-already-confirmed"),
    ] {
        pair.b.with(|s| {
            s.fail_next.push_back(SourceError::Http {
                status,
                body: body.into(),
            })
        });
        let (_, reply) = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(&pair.tx)])).await;
        assert_eq!(
            reply["error"],
            json!({"code": -25, "message": "missing inputs"}),
            "{status}: {body}"
        );
    }
}

#[tokio::test]
async fn only_http_400_duplicate_replies_count_as_already_known() {
    for status in [400, 404, 500] {
        for body in [
            "already known",
            "already in mempool",
            "txn-already-known",
            "txn-already-in-mempool",
        ] {
            let pair = RelayPair::new().await;
            for source in [&pair.a, &pair.b] {
                source.with(|s| {
                    s.fail_next.push_back(SourceError::Http {
                        status,
                        body: body.into(),
                    })
                });
            }
            let sink = LogSink::default();
            let _guard = sink.capture();
            let (_, reply) = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(&pair.tx)])).await;
            let log = sink.text();
            if status == 400 {
                assert_eq!(reply["result"], pair.tx.compute_txid().to_string());
                assert_eq!(
                    log.lines()
                        .filter(|l| l.contains("INFO") && l.contains("explorer already had it"))
                        .count(),
                    2
                );
                assert!(!log.contains("WARN"));
            } else {
                assert_eq!(reply["error"]["code"], -26);
                assert!(!log.contains("explorer already had it"));
                assert!(pair.node.our_mempool().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn a_status_failure_records_only_a_local_description() {
    let pair = RelayPair::new().await;
    pair.send().await;
    pair.a.with(|s| {
        s.fail_next.push_back(SourceError::Http {
            status: 500,
            body: "secret-explorer-text".into(),
        })
    });
    // A lookup on the polling circuit: a broadcast follow-up's own circuit
    // doesn't touch the source's last error.
    let txid = pair.tx.compute_txid().to_string();
    rpc(&pair.node, "getmempoolentry", json!([txid])).await;
    assert!(pair.a.with(|s| s.fail_next.is_empty()));
    assert_eq!(
        pair.node.status()["sources"][0]["last_error"],
        "HTTP 500: transaction status request failed"
    );
}

#[tokio::test]
async fn header_mismatch_diagnostics_omit_the_unverified_candidate_hash() {
    let pair = RelayPair::new().await;
    let candidate = "ab".repeat(32);
    pair.a.with(|s| {
        s.tip_lie = Some(candidate.parse().unwrap());
        s.header_lie = Some(s.blocks[1].header);
    });
    let sink = LogSink::default();
    let _guard = sink.capture();
    pair.node.poll_round().await;
    assert!(has_alarm(&pair.node, "source-bad:alice"));
    let log = sink.text();
    assert!(
        log.lines()
            .any(|l| l.contains("WARN") && l.contains("alice"))
    );
    assert!(!log.contains(&candidate));
    assert!(!pair.node.status().to_string().contains(&candidate));
}

#[tokio::test]
async fn refusal_diagnostics_only_expose_locally_chosen_reasons() {
    let pair = RelayPair::new().await;
    let hex = tx_hex(&pair.tx);
    let secret = "ab".repeat(32);
    let marker = "private-explorer-text";
    for (s, code, reason) in [
        (&pair.a, -26, "min relay fee not met"),
        (&pair.b, -25, "unknown"),
    ] {
        let message = format!("{reason} {marker} {secret} {hex}");
        s.with(|s| s.reject_body = Some(json!({"code": code, "message": message}).to_string()));
    }
    let sink = LogSink::default();
    let _guard = sink.capture();
    let (_, reply) = rpc(&pair.node, "sendrawtransaction", json!([hex])).await;
    let log = sink.text();
    let warnings: Vec<_> = log.lines().filter(|line| line.contains("WARN")).collect();
    assert_eq!(warnings.len(), 2);
    for (source, code, reason) in [
        ("alice", "-26", "min relay fee not met"),
        ("bob", "-26", "other"),
    ] {
        assert!(warnings.iter().any(|l| l.contains(source)
            && l.contains(code)
            && l.contains(reason)
            && l.contains(&pair.tx.compute_txid().to_string())));
    }
    assert_eq!(reply["error"]["code"], -26);
    assert_eq!(reply["error"]["message"], "rejected by every explorer");
    for text in [log, reply.to_string(), pair.node.status().to_string()] {
        for private in [&hex[..], &secret, marker] {
            assert!(!text.contains(private), "explorer content escaped");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_synced_best_chain_watch_answers_already_in_chain() {
    let branch = build_chain(5, 1);
    let tx = spend(&branch[1].txdata[0], 0, 4000, 99);
    let mut old = branch[..=3].to_vec();
    old.push(mine(&old[3].header, 4, vec![tx.clone()], 2, REGTEST_BITS));
    let a = FakeSource::honest("a", &old);
    let b = FakeSource::honest("b", &old);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &old).await;
    let hex = tx_hex(&tx);
    node.broadcast(&hex).await.unwrap();
    clock.advance(60);
    node.recheck_broadcasts().await;
    assert!(node.is_synced());
    let (_, reply) = rpc(&node, "sendrawtransaction", json!([hex])).await;
    assert_eq!(reply["error"]["code"], -27);
    assert_eq!(
        reply["error"]["message"],
        "Transaction already in block chain"
    );
    assert_eq!(a.with(|s| s.received.len()), 1);
    assert_eq!(b.with(|s| s.received.len()), 1);

    clock.advance(trust_issues::node::TIP_CRITICAL_SECS);
    assert!(!node.is_synced());
    assert_eq!(node.broadcast(&hex).await.unwrap(), tx.compute_txid());
    assert!(!node.is_synced());
    assert_eq!(node.broadcast(&hex).await.unwrap(), tx.compute_txid());
    assert!(node.our_mempool().is_empty());
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.received.len()), 3);
        source.set_chain(&branch);
    }
    clock.set(u64::from(branch[5].header.time) + 60);
    node.poll_round().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), branch[5].block_hash());
    assert!(node.is_synced());
    assert_eq!(node.broadcast(&hex).await.unwrap(), tx.compute_txid());
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.received.len()), 4);
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_rpc_answer_preserves_the_disconnect_resend() {
    let branch = build_chain(5, 1);
    let tx = spend(&branch[1].txdata[0], 0, 4000, 99);
    let mut old = branch[..=3].to_vec();
    old.push(mine(&old[3].header, 4, vec![tx.clone()], 2, REGTEST_BITS));
    let a = FakeSource::honest("a", &old);
    let b = FakeSource::honest("b", &old);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &old).await;
    let hex = tx_hex(&tx);
    node.broadcast(&hex).await.unwrap();
    clock.advance(60);
    tokio::time::advance(Duration::from_secs(60)).await;
    b.with(|s| s.request_delay = Some(Duration::from_secs(20)));
    let mut other_witness = tx.clone();
    other_witness.input[0].witness.push([42]);
    let other_hex = tx_hex(&other_witness);
    let mut renewal = std::pin::pin!(node.broadcast(&other_hex));
    assert!(futures::poll!(&mut renewal).is_pending());
    assert_eq!(a.with(|s| s.received.len()), 2);
    b.with(|s| s.request_delay = None);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());
    for source in [&a, &b] {
        source.set_chain(&branch);
    }
    node.poll_round().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), branch[5].block_hash());
    assert_eq!(renewal.await.unwrap(), tx.compute_txid());
    let saved = trust_issues::state::decode(&node.save_state().unwrap()).unwrap();
    assert_eq!(saved.pending[0].raw, bitcoin::consensus::serialize(&tx));
    // Even a fresh RPC in the new generation must leave the mandatory round due.
    node.broadcast(&hex).await.unwrap();
    let before = [&a, &b].map(|s| s.with(|s| s.received.len()));
    assert_eq!(before, [3, 3], "each explicit call sent to both explorers");
    node.recheck_broadcasts().await;
    for (source, count) in [&a, &b].into_iter().zip(before) {
        assert_eq!(source.with(|s| s.received.len()), count + 1);
    }
}

#[tokio::test]
async fn broadcast_goes_to_every_source_and_succeeds_if_any_accepts() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    b.with(|s| {
        s.reject_body = Some(
            "sendrawtransaction RPC error: {\"code\":-26,\"message\":\"min relay fee not met\"}"
                .into(),
        )
    });
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&tx)).await.unwrap();
    assert_eq!(txid, tx.compute_txid());
    assert_eq!(a.with(|s| s.received.len()), 1);
    assert_eq!(b.with(|s| s.received.len()), 1, "every source was sent it");
    assert_eq!(node.our_mempool().len(), 1);
}

#[tokio::test]
async fn when_every_source_rejects_the_error_is_bitcoinds_own() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    for s in [&a, &b] {
        s.with(|st| st.reject_body = Some("sendrawtransaction RPC error: {\"code\":-25,\"message\":\"bad-txns-inputs-missingorspent\"}".into()));
    }
    let (node, _) = started_node(&[a, b], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let err = node.broadcast(&tx_hex(&tx)).await.unwrap_err();
    assert_eq!(err.code, -25);
    assert_eq!(err.message, "bad-txns-inputs-missingorspent");
    assert!(node.our_mempool().is_empty());
    assert_eq!(node.broadcast("zz").await.unwrap_err().code, -22, "bad hex");
}

#[tokio::test]
async fn a_source_that_forgets_a_broadcast_gets_it_again() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    b.with(|s| {
        s.unknown_status_404 = true;
        s.forget_broadcasts = true;
    });
    let (node, clock) = started_node(&[a, b.clone()], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    b.with(|s| s.forget_broadcasts = false);
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(b.with(|s| s.received.len()), 2, "re-sent once");
    assert!(b.with(|s| s.mempool.contains_key(&tx.compute_txid())));

    clock.advance(BROADCAST_RECHECK_SECS);
    node.recheck_broadcasts().await;
    let (status, raw) = b.with(|s| {
        s.mempool.clear();
        (s.status_calls, s.raw_tx_calls)
    });
    clock.advance(BROADCAST_RECHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(
        b.with(|s| (s.status_calls, s.raw_tx_calls)),
        (status, raw + 1)
    );
    assert_eq!(b.with(|s| s.received.len()), 3, "raw 404 triggers a resend");
}

#[tokio::test(start_paused = true)]
async fn a_long_held_broadcast_survives_one_check_where_explorers_are_busy() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let code = format!("broadcast-not-seen:{}", pair.tx.compute_txid());
    // Held by both for an hour of checks (and renewals).
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    for _ in 0..6 {
        pair.clock.advance(BROADCAST_RECHECK_SECS);
        pair.send().await;
        pair.node.recheck_broadcasts().await;
    }
    assert!(!has_alarm(&pair.node, &code));
    // One check where bob is cooling: alice alone holds it this round.
    pair.b
        .with(|s| s.fail = Some(SourceError::Transport("busy".into())));
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(
        !has_alarm(&pair.node, &code),
        "seen by two minutes ago: one busy round isn't five minutes unseen"
    );
}

#[tokio::test(start_paused = true)]
async fn repeated_already_in_the_chain_claims_dont_hide_a_dropped_broadcast() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    // Both drop it and then claim "already in the block chain" to every
    // re-send, but neither ever shows it to us and it never confirms.
    for s in [&pair.a, &pair.b] {
        s.with(|st| {
            st.mempool.clear();
            st.reject_body = Some("Transaction outputs already in utxo set".into());
        });
    }
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(
        !has_alarm(&pair.node, &format!("broadcast-not-seen:{txid}")),
        "the first claim counts (an index can lag its own node)"
    );
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    for _ in 0..BROADCAST_ALARM_SECS / BROADCAST_FIRST_CHECK_SECS {
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        pair.node.recheck_broadcasts().await;
    }
    assert!(has_alarm(&pair.node, &format!("broadcast-not-seen:{txid}")));
    assert!(has_alarm(
        &pair.node,
        &format!("broadcast-forgotten:{txid}")
    ));
}

#[tokio::test(start_paused = true)]
async fn a_refused_resend_then_an_accepted_one_still_counts_as_seen() {
    let pair = RelayPair::new().await;
    pair.b.with(|s| s.reject_body = Some("refused".into()));
    pair.send().await;
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    // Bob takes it on the next re-send: its first accepted one.
    pair.b.with(|s| s.reject_body = None);
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    let txid = pair.tx.compute_txid();
    assert!(!has_alarm(
        &pair.node,
        &format!("broadcast-forgotten:{txid}")
    ));
    assert!(!has_alarm(
        &pair.node,
        &format!("broadcast-not-seen:{txid}")
    ));
}

#[tokio::test(start_paused = true)]
async fn minute_by_minute_renewals_preserve_the_unseen_alarm() {
    let mut pair = RelayPair::new().await;
    pair.b.with(|s| s.reject_body = Some("refused".into()));
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let code = format!("broadcast-not-seen:{txid}");
    for elapsed in (60..=BROADCAST_ALARM_SECS).step_by(60) {
        pair.clock.advance(60);
        pair.node.recheck_broadcasts().await;
        assert_eq!(
            has_alarm(&pair.node, &code),
            elapsed == BROADCAST_ALARM_SECS,
            "unseen alarm at {elapsed} seconds of renewals"
        );
        pair.send().await;
    }
    assert!(
        has_alarm(&pair.node, &code),
        "the renewal cleared the alarm"
    );
    assert_eq!(
        pair.b.with(|s| s.status_calls) as u64,
        BROADCAST_ALARM_SECS / 60
    );

    let sources: Vec<Arc<dyn Source>> = vec![pair.a.clone(), pair.b.clone()];
    let restored = Node::new(
        settings(Some((0, genesis().block_hash()))),
        sources,
        pair.clock.clone(),
    );
    restored
        .load_state(&pair.node.save_state().unwrap())
        .unwrap();
    restored.start().await.unwrap();
    pair.clock.advance(60);
    restored.recheck_broadcasts().await;
    assert!(
        !has_alarm(&restored, &code),
        "the not-seen clock isn't saved: no alarm before the restore check"
    );
    pair.clock.advance(BROADCAST_ALARM_SECS);
    restored.recheck_broadcasts().await;
    assert!(
        has_alarm(&restored, &code),
        "the restore check still finds only one explorer holding it"
    );

    pair.clock.advance(60);
    pair.node.recheck_broadcasts().await;
    assert!(has_alarm(&pair.node, &code));
    pair.tx.input[0].witness.push([1]);
    assert_eq!(pair.tx.compute_txid(), txid);
    pair.send().await;
    assert!(!has_alarm(&pair.node, &code));
    pair.clock.advance(BROADCAST_ALARM_SECS - 1);
    pair.node.recheck_broadcasts().await;
    assert!(
        !has_alarm(&pair.node, &code),
        "the new witness starts fresh"
    );
    pair.clock.advance(1);
    pair.node.recheck_broadcasts().await;
    assert!(has_alarm(&pair.node, &code));

    pair.b.with(|s| s.reject_body = None);
    pair.send().await;
    assert!(has_alarm(&pair.node, &code), "a POST alone cannot clear it");
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(!has_alarm(&pair.node, &code), "both explorers held the tx");
}

#[tokio::test(start_paused = true)]
async fn an_explorer_that_keeps_dropping_a_broadcast_stops_counting_as_seen() {
    let pair = RelayPair::new().await;
    pair.b.with(|s| s.forget_broadcasts = true);
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let forgotten = format!("broadcast-forgotten:{txid}");
    let unseen = format!("broadcast-not-seen:{txid}");

    pair.clock.advance(BROADCAST_ALARM_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [1, 2]);
    assert!(!has_alarm(&pair.node, &unseen), "the first re-send counts");
    assert!(!has_alarm(&pair.node, &forgotten));

    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [1, 3]);
    let alarms = pair.node.alarms();
    let warning = &alarms[&forgotten];
    assert_eq!(warning.level, trust_issues::node::AlarmLevel::Warning);
    assert_eq!(
        warning.message,
        format!("bob keeps dropping transaction {txid}; re-sent 2 times")
    );
    // The second re-send doesn't count: the not-seen clock starts here and
    // the node looks again every minute; still dropped after five minutes
    // means the alarm.
    assert!(!has_alarm(&pair.node, &unseen));
    for _ in 0..BROADCAST_ALARM_SECS / BROADCAST_FIRST_CHECK_SECS {
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        pair.node.recheck_broadcasts().await;
    }
    assert!(
        has_alarm(&pair.node, &unseen),
        "the repeated re-sends must not count as seen"
    );

    pair.b.with(|s| s.forget_broadcasts = false);
    let posts = pair.posts()[1];
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts()[1], posts + 1);
    assert!(has_alarm(&pair.node, &unseen));
    assert!(
        has_alarm(&pair.node, &forgotten),
        "a POST alone cannot clear it"
    );

    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts()[1], posts + 1, "held now: no re-send");
    assert!(!has_alarm(&pair.node, &forgotten));
    assert!(!has_alarm(&pair.node, &unseen));
    // A held transaction can skip a status read on the next check, unlike
    // a transaction that keeps disappearing.
    let [a, b] = [&pair.a, &pair.b].map(|s| s.with(|st| (st.status_calls, st.raw_tx_calls)));
    assert_eq!(a.1, b.1);
    assert_eq!(a.0, a.1.div_ceil(2));
    assert_eq!(b.0, b.1);
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_status_for_a_missing_broadcast_triggers_a_resend_and_alarm() {
    let pair = RelayPair::new().await;
    pair.b.with(|s| {
        s.unknown_status_404 = false;
        s.reject_body = Some("refused".into());
    });
    pair.send().await;
    assert_eq!(pair.posts(), [1, 1]);

    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [1, 2], "re-send to the missing source only");
    assert!(pair.b.with(|s| s.received[1] == tx_hex(&pair.tx)));
    assert!(!has_alarm(&pair.node, "broadcast-not-seen"));

    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [1, 3]);
    assert!(has_alarm(&pair.node, "broadcast-not-seen"));
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_broadcast_is_seen_after_one_raw_read_per_check() {
    let pair = RelayPair::new().await;
    pair.send().await;
    pair.clock.advance(BROADCAST_ALARM_SECS);
    for check in 1_usize..=3 {
        pair.node.recheck_broadcasts().await;
        for source in [&pair.a, &pair.b] {
            assert_eq!(
                source.with(|s| (s.status_calls, s.raw_tx_calls)),
                (check.div_ceil(2), check)
            );
        }
        assert_eq!(pair.posts(), [1, 1]);
        assert!(!has_alarm(&pair.node, "broadcast-not-seen"));
        pair.clock.advance(BROADCAST_RECHECK_SECS);
    }

    // A new tip requires confirmation checks even after a verified sighting.
    let mut blocks = pair.a.with(|s| s.blocks.clone());
    blocks.push(mine(
        &blocks[3].header,
        4,
        vec![pair.tx.clone()],
        1,
        REGTEST_BITS,
    ));
    for source in [&pair.a, &pair.b] {
        source.set_chain(&blocks);
    }
    pair.node.poll_round().await;
    pair.node.recheck_broadcasts().await;
    assert!(pair.node.our_mempool().is_empty());
    let counts = [&pair.a, &pair.b].map(|s| s.with(|st| (st.status_calls, st.raw_tx_calls)));
    assert!(counts.iter().any(|&(status, _)| status == 3));
    assert!(counts.iter().all(|&(_, raw)| raw == 3));
}

#[tokio::test(start_paused = true)]
async fn an_unproven_confirmed_claim_does_not_count_as_a_broadcast_sighting() {
    use bitcoin::hashes::Hash;
    let pair = RelayPair::new().await;
    // Bob never takes the transaction and claims it confirmed in a block
    // that isn't on our chain: two explorers like him could hide the alarm.
    pair.b.with(|s| {
        s.reject_body = Some("refused".into());
        s.claim_confirmed_in = Some(bitcoin::BlockHash::all_zeros());
    });
    pair.send().await;
    assert_eq!(pair.posts(), [1, 1]);

    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.b.with(|s| s.raw_tx_calls), 1, "check the claim");
    assert_eq!(pair.posts(), [1, 2], "re-send to the explorer that lied");

    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(has_alarm(&pair.node, "broadcast-not-seen"));
}

#[tokio::test(start_paused = true)]
async fn a_failed_raw_read_after_a_status_is_unknown_not_a_refusal() {
    let pair = RelayPair::new().await;
    pair.send().await;
    // A good check first: both explorers have it.
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(!has_alarm(&pair.node, "broadcast-not-seen"));
    // Then every raw read fails with a 5xx after a good status.
    for source in [&pair.a, &pair.b] {
        source.with(|s| {
            s.raw_tx_fail = Some(SourceError::Http {
                status: 500,
                body: "busy".into(),
            });
        });
    }
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    for source in [&pair.a, &pair.b] {
        assert_eq!(source.with(|s| s.raw_tx_calls), 2);
    }
    assert_eq!(pair.posts(), [1, 1], "no re-send on a failed read");
    assert!(
        !has_alarm(&pair.node, "broadcast-not-seen"),
        "explorers that answered the status aren't counted as missing it"
    );
}

#[tokio::test(start_paused = true)]
async fn already_in_the_chain_on_a_resend_counts_as_a_sighting() {
    let pair = RelayPair::new().await;
    // Bob's index lags its own node: unconfirmed status, no bytes, and the
    // re-send says the transaction is already mined.
    pair.b
        .with(|s| s.reject_body = Some("Transaction already in block chain".into()));
    pair.send().await;
    pair.clock.advance(BROADCAST_ALARM_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [1, 2]);
    assert!(!has_alarm(&pair.node, "broadcast-not-seen"));
}

#[tokio::test(start_paused = true)]
async fn a_different_transaction_does_not_count_as_a_broadcast_sighting() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let mut other = pair.tx.clone();
    other.output[0].value = bitcoin::Amount::from_sat(3999);
    pair.b.with(|s| s.raw_tx_override = Some(other));

    pair.clock.advance(BROADCAST_ALARM_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.b.with(|s| s.raw_tx_calls), 1);
    assert_eq!(pair.posts(), [1, 1]);
    assert!(has_alarm(&pair.node, "broadcast-not-seen"));
    assert!(has_alarm(&pair.node, "source-bad:bob"));
    pair.clock.advance(trust_issues::node::BAD_FOR_SECS - 1);
    assert_eq!(pair.node.status()["sources"][1]["bad"], true);
    pair.clock.advance(1);
    assert_eq!(pair.node.status()["sources"][1]["bad"], false);
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_raw_follow_up_is_unknown() {
    let pair = RelayPair::new().await;
    pair.send().await;
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    let saved = || trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    let last_check = saved().pending[0].last_check;
    for source in [&pair.a, &pair.b] {
        source.with(|s| {
            s.raw_tx_delay = Some(Duration::from_secs(90));
            s.raw_tx_fail = Some(SourceError::Transport("request timed out".into()));
        });
    }
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    let start = tokio::time::Instant::now();
    pair.node.recheck_broadcasts().await;
    assert_eq!(start.elapsed(), Duration::from_secs(90));
    for source in [&pair.a, &pair.b] {
        assert_eq!(source.with(|s| (s.status_calls, s.raw_tx_calls)), (1, 2));
    }
    assert_eq!(pair.posts(), [1, 1]);
    assert_eq!(saved().pending[0].last_check, last_check);
    pair.clock.advance(BROADCAST_ALARM_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(!has_alarm(&pair.node, "broadcast-not-seen"));
    assert!(!has_alarm(&pair.node, "source-bad:"));
}

#[tokio::test(start_paused = true)]
async fn a_404_after_35_seconds_still_triggers_a_resend() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    let txid = node.broadcast(&hex).await.unwrap();
    for source in [&a, &b] {
        source.with(|s| {
            s.unknown_status_404 = true;
            s.mempool.clear();
            s.request_delay = Some(Duration::from_secs(35));
        });
    }
    clock.advance(BROADCAST_ALARM_SECS);
    node.recheck_broadcasts().await;
    for source in [&a, &b] {
        source.with(|s| {
            assert_eq!(s.received, [hex.as_str(); 2]);
            assert!(s.mempool.contains_key(&txid));
        });
    }
    assert!(!has_alarm(&node, "broadcast-not-seen"));
}

#[tokio::test]
async fn too_few_sources_seeing_a_broadcast_raises_a_critical_alarm() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a, b.clone()], &blocks).await;
    b.with(|s| s.reject_body = Some("dropped".into()));
    b.with(|s| {
        s.unknown_status_404 = true;
        s.forget_broadcasts = true;
    });
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(!has_alarm(&node, "broadcast-not-seen"));
    clock.advance(BROADCAST_ALARM_SECS - BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(has_alarm(&node, "broadcast-not-seen"));
}

impl RelayPair {
    fn transaction_calls(&self) -> [[usize; 4]; 2] {
        [&self.a, &self.b].map(|source| {
            source.with(|s| {
                [
                    s.status_calls,
                    s.merkle_calls,
                    s.raw_tx_calls,
                    s.received.len(),
                ]
            })
        })
    }

    fn block_calls(&self) -> usize {
        self.a.with(|s| s.raw_block_calls) + self.b.with(|s| s.raw_block_calls)
    }

    async fn poll_chain(&self, blocks: &[bitcoin::Block]) {
        self.a.set_chain(blocks);
        self.b.set_chain(blocks);
        self.node.poll_round().await;
        assert_eq!(
            self.node.with_chain(|c| c.tip_hash()),
            blocks.last().unwrap().block_hash()
        );
    }

    async fn confirm_in_four(&self) -> Vec<bitcoin::Block> {
        self.send().await;
        let blocks = mined_in_four(&self.tx);
        self.poll_chain(&blocks).await;
        self.node.get_block(blocks[4].block_hash()).await.unwrap();
        self.assert_watched_in_four(blocks[4].block_hash()).await;
        blocks
    }

    async fn assert_watched_in_four(&self, hash: bitcoin::BlockHash) {
        let txid = self.tx.compute_txid();
        assert!(self.node.our_mempool().is_empty());
        assert_eq!(self.node.get_tx(txid).await.unwrap().1, Some((hash, 4)));
        let saved = trust_issues::state::decode(&self.node.save_state().unwrap()).unwrap();
        assert_eq!(saved.pending.len(), 1);
        assert_eq!(saved.pending[0].txid, txid);
        assert_eq!(saved.pending[0].checks, 0);
    }
}

fn mined_in_four(tx: &bitcoin::Transaction) -> Vec<bitcoin::Block> {
    let mut blocks = build_chain(3, 1);
    blocks.push(mine(
        &blocks[3].header,
        4,
        vec![tx.clone()],
        1,
        REGTEST_BITS,
    ));
    blocks
}

async fn mempool_views(node: &Node, txid: bitcoin::Txid) -> (bool, bool, bool) {
    let id = json!(txid.to_string());
    let (_, list) = rpc(node, "getrawmempool", json!([])).await;
    let listed = list["result"].as_array().unwrap().contains(&id);
    let (_, entry) = rpc(node, "getmempoolentry", json!([id])).await;
    let present = entry["result"].is_object();
    if !present {
        assert_eq!(entry["error"]["code"], -5);
    }
    let pending = node.status()["pending_broadcasts"]
        .as_array()
        .unwrap()
        .contains(&id);
    assert_eq!(listed, present, "getrawmempool and getmempoolentry");
    assert_eq!(listed, pending, "getrawmempool and status");
    (listed, present, pending)
}

#[tokio::test(start_paused = true)]
async fn a_verified_block_body_confirms_our_broadcast_without_asking_an_explorer() {
    let pair = RelayPair::new().await;
    let sent = pair.node.now();
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    let blocks = mined_in_four(&pair.tx);
    let hash = blocks[4].block_hash();
    pair.poll_chain(&blocks).await;
    assert_eq!(pair.node.our_mempool()[0].0, txid);
    pair.node.get_block(hash).await.unwrap();
    pair.assert_watched_in_four(hash).await;
    assert_eq!(pair.node.now(), sent);
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.block_calls(), bodies + 1);
}

#[tokio::test(start_paused = true)]
async fn the_block_follower_confirms_our_broadcast_in_the_same_poll() {
    let pair = RelayPair::new().await;
    let worker = tokio::spawn({
        let node = pair.node.clone();
        async move { node.follow_recent_blocks().await }
    });
    // On regtest the follower downloads bodies after the headers connect.
    // Let it warm the original chain, including genesis.
    tokio::time::timeout(Duration::from_secs(10), async {
        while pair.block_calls() < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let sent = pair.node.now();
    pair.send().await;
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    let blocks = mined_in_four(&pair.tx);
    pair.poll_chain(&blocks).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !pair.node.our_mempool().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    pair.assert_watched_in_four(blocks[4].block_hash()).await;
    assert_eq!(pair.node.now(), sent);
    assert_eq!(pair.block_calls(), bodies + 1);
    assert_eq!(pair.transaction_calls(), before);
}

#[cfg(feature = "signet-check")]
#[tokio::test(start_paused = true)]
async fn a_signet_block_confirms_our_broadcast_when_its_header_connects() {
    use bitcoin::consensus::deserialize;
    use bitcoin::hex::FromHex;
    use bitcoin::{Block, Network};

    let checkpoint = Block {
        header: deserialize(
            &Vec::<u8>::from_hex(include_str!("fixtures/signet-331313-header.hex").trim()).unwrap(),
        )
        .unwrap(),
        txdata: Vec::new(),
    };
    let block: Block = deserialize(
        &Vec::<u8>::from_hex(include_str!("fixtures/signet-331314-block.hex").trim()).unwrap(),
    )
    .unwrap();
    let signet_source = |name| {
        let source = FakeSource::honest(name, &[checkpoint.clone(), block.clone()]);
        source.with(|s| {
            s.genesis_override =
                Some(bitcoin::constants::genesis_block(Network::Signet).block_hash())
        });
        source
    };
    let a = signet_source("alice");
    let b = signet_source("bob");
    let mut signet_settings = settings(Some((331_313, checkpoint.block_hash())));
    signet_settings.network = Network::Signet;
    let clock = Arc::new(ManualClock::new(u64::from(block.header.time) + 60));
    let node = Arc::new(Node::new(
        signet_settings,
        vec![a.clone(), b.clone()],
        clock.clone(),
    ));
    node.start().await.unwrap();
    let pair = RelayPair {
        node,
        clock,
        a,
        b,
        tx: block.txdata[1].clone(),
    };
    let txid = pair.node.broadcast(&tx_hex(&pair.tx)).await.unwrap();
    assert_eq!(pair.node.our_mempool()[0].0, txid);
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    // signed_prefix caches the body before its header is on the best chain.
    pair.node.poll_round().await;
    assert!(pair.node.our_mempool().is_empty());
    assert_eq!(
        pair.node.get_tx(txid).await.unwrap().1,
        Some((block.block_hash(), 331_314))
    );
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.block_calls(), bodies + 1);
}

#[tokio::test(start_paused = true)]
async fn our_mempool_answers_agree_at_every_step_around_a_block() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    assert_eq!(mempool_views(&pair.node, txid).await, (true, true, true));

    let blocks = mined_in_four(&pair.tx);
    let hash = blocks[4].block_hash();
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.withheld_blocks.insert(hash));
    }
    pair.poll_chain(&blocks).await;
    assert_eq!(mempool_views(&pair.node, txid).await, (true, true, true));
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.withheld_blocks.clear());
    }
    pair.node.get_block(hash).await.unwrap();
    assert_eq!(mempool_views(&pair.node, txid).await, (false, false, false));
}

#[tokio::test(start_paused = true)]
async fn getmempoolentry_that_proves_our_confirmation_records_it() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let blocks = mined_in_four(&pair.tx);
    pair.poll_chain(&blocks).await;
    let txid = pair.tx.compute_txid();
    assert_eq!(pair.node.our_mempool()[0].0, txid);
    let bodies = pair.block_calls();
    let (_, entry) = rpc(&pair.node, "getmempoolentry", json!([txid.to_string()])).await;
    assert_eq!(entry["error"]["code"], -5);
    assert_eq!(
        rpc(&pair.node, "getrawmempool", json!([])).await.1["result"],
        json!([])
    );
    assert_eq!(pair.node.status()["pending_broadcasts"], json!([]));
    assert_eq!(pair.block_calls(), bodies + 1);
    assert_eq!(
        pair.a.with(|s| s.merkle_calls) + pair.b.with(|s| s.merkle_calls),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn getmempoolentry_rechecks_a_watch_removed_during_the_fee_lookup() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let mut blocks = mined_in_four(&pair.tx);
    extend(&mut blocks, 5, 1);
    let hash = blocks[4].block_hash();
    pair.poll_chain(&blocks).await;
    for source in [&pair.a, &pair.b] {
        source.with(|s| {
            s.withheld_blocks.insert(hash);
            s.raw_tx_delay = Some(Duration::from_secs(10));
        });
    }
    let mut entry = std::pin::pin!(rpc(
        &pair.node,
        "getmempoolentry",
        json!([txid.to_string()])
    ));
    assert!(futures::poll!(&mut entry).is_pending());
    // Both proofs and both withheld bodies have answered. Only the parent
    // read sleeps, and the fake counts that read when it returns.
    for source in [&pair.a, &pair.b] {
        source.with(|s| {
            assert_eq!(
                (s.merkle_calls, s.raw_block_calls, s.raw_tx_calls),
                (1, 1, 0)
            );
            s.withheld_blocks.remove(&hash);
        });
    }
    pair.node.get_block(hash).await.unwrap();
    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert!(saved.pending.is_empty(), "six deep drops the watch");
    assert_eq!(entry.await.1["error"]["code"], -5);
    assert_eq!(
        pair.a.with(|s| s.raw_tx_calls) + pair.b.with(|s| s.raw_tx_calls),
        1
    );
    assert_eq!(
        rpc(&pair.node, "getrawmempool", json!([])).await.1["result"],
        json!([])
    );
}

async fn check_slow_mempool_bodies(both_slow: bool) {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    pair.poll_chain(&mined_in_four(&pair.tx)).await;
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.raw_block_delay = Some(Duration::from_secs(80)));
    }
    let started = tokio::time::Instant::now();
    let mut entry = std::pin::pin!(rpc(
        &pair.node,
        "getmempoolentry",
        json!([txid.to_string()])
    ));
    assert!(futures::poll!(&mut entry).is_pending());
    // Source order rotates. Only the first fake has sampled its delay.
    assert_eq!(pair.block_calls(), 1);
    if !both_slow {
        for source in [&pair.a, &pair.b] {
            source.with(|s| {
                if s.raw_block_calls == 0 {
                    s.raw_block_delay = None;
                }
            });
        }
    }
    let (_, entry) = tokio::time::timeout(Duration::from_secs(60), entry)
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(31),
        "one shared 30 s body deadline"
    );
    assert_eq!(pair.block_calls(), 2);
    assert_eq!(pair.node.in_flight_len(), 0);
    if both_slow {
        assert_eq!(
            entry["result"]["wtxid"],
            pair.tx.compute_wtxid().to_string()
        );
        assert_eq!(mempool_views(&pair.node, txid).await, (true, true, true));
    } else {
        assert_eq!(entry["error"]["code"], -5);
        assert_eq!(mempool_views(&pair.node, txid).await, (false, false, false));
    }
}

#[tokio::test(start_paused = true)]
async fn getmempoolentry_tries_a_ready_prover_when_the_first_body_stalls() {
    check_slow_mempool_bodies(false).await;
}

#[tokio::test(start_paused = true)]
async fn getmempoolentry_keeps_the_pending_entry_when_both_bodies_stall() {
    check_slow_mempool_bodies(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_one_block_reorg_returns_a_body_confirmed_broadcast_to_pending() {
    let pair = RelayPair::new().await;
    let blocks = pair.confirm_in_four().await;
    let txid = pair.tx.compute_txid();
    pair.clock.advance(4 * BROADCAST_ALARM_SECS);
    pair.poll_chain(&fork(&blocks, 3, 2, 2)).await;
    assert_eq!(mempool_views(&pair.node, txid).await, (true, true, true));
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [2, 2]);
    let alarm = format!("broadcast-not-seen:{txid}");
    assert!(!has_alarm(&pair.node, &alarm));
    // A lost copy after the disconnect must get a fresh five minutes.
    pair.b.with(|s| {
        s.mempool.clear();
        s.reject_body = Some("dropped".into());
    });
    pair.clock.advance(BROADCAST_ALARM_SECS - 1);
    pair.node.recheck_broadcasts().await;
    assert!(!has_alarm(&pair.node, &alarm));
    pair.clock.advance(1);
    pair.node.recheck_broadcasts().await;
    assert!(has_alarm(&pair.node, &alarm));
}

#[tokio::test(start_paused = true)]
async fn a_reorg_back_onto_a_block_we_hold_confirms_again_without_a_download() {
    let pair = RelayPair::new().await;
    let mut original = pair.confirm_in_four().await;
    let txid = pair.tx.compute_txid();
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    pair.poll_chain(&fork(&original, 3, 2, 2)).await;
    assert_eq!(pair.node.our_mempool()[0].0, txid);
    extend(&mut original, 2, 1);
    pair.poll_chain(&original).await;
    assert!(pair.node.our_mempool().is_empty());
    pair.node.recheck_broadcasts().await;
    assert_eq!(
        pair.node.get_tx(txid).await.unwrap().1,
        Some((original[4].block_hash(), 4))
    );
    assert_eq!(pair.block_calls(), bodies);
    assert_eq!(pair.transaction_calls(), before);
}

#[tokio::test(start_paused = true)]
async fn a_reorg_onto_a_branch_that_also_holds_it_moves_the_confirmation() {
    let pair = RelayPair::new().await;
    let original = pair.confirm_in_four().await;
    let mut branch = fork(&original, 3, 1, 2);
    branch.push(mine(
        &branch[4].header,
        5,
        vec![pair.tx.clone()],
        2,
        REGTEST_BITS,
    ));
    let hash = branch[5].block_hash();
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    pair.poll_chain(&branch).await;
    let txid = pair.tx.compute_txid();
    assert_eq!(pair.node.our_mempool()[0].0, txid);
    pair.node.get_block(hash).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.node.get_tx(txid).await.unwrap().1, Some((hash, 5)));
    assert_eq!(pair.block_calls(), bodies + 1);
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.posts(), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn a_block_without_our_transaction_changes_nothing() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    let blocks = build_chain(4, 1);
    pair.poll_chain(&blocks).await;
    pair.node.get_block(blocks[4].block_hash()).await.unwrap();
    assert_eq!(pair.node.our_mempool()[0].0, pair.tx.compute_txid());
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.block_calls(), bodies + 1);
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS - 1);
    pair.node.tick().await;
    assert_eq!(pair.transaction_calls(), before);
    pair.clock.advance(1);
    pair.node.tick().await;
    for source in [&pair.a, &pair.b] {
        assert_eq!(source.with(|s| s.status_calls), 1);
    }
    assert_eq!(pair.posts(), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn a_body_off_the_best_chain_confirms_nothing_and_sends_nothing() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let best = build_chain(5, 1);
    pair.poll_chain(&best).await;
    let side = mined_in_four(&pair.tx);
    let hash = side[4].block_hash();
    pair.a.set_chain(&side);
    pair.b.set_chain(&side);
    pair.node.poll_round().await;
    assert!(
        pair.node
            .with_chain(|c| c.contains(&hash) && !c.is_best(&hash))
    );
    let before = pair.transaction_calls();
    let bodies = pair.block_calls();
    pair.node.get_block(hash).await.unwrap();
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.node.our_mempool()[0].0, pair.tx.compute_txid());
    assert_eq!(pair.block_calls(), bodies + 1);
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.posts(), [1, 1]);
}

fn mined_with_witness_in_four(tx: &bitcoin::Transaction) -> Vec<bitcoin::Block> {
    use bitcoin::hashes::Hash;

    let mut blocks = mined_in_four(tx);
    let block = &mut blocks[4];
    // The fake miner only sets the txid merkle root. Commit to the mined
    // witness too, then redo the coinbase's merkle root and proof of work.
    let reserved = [0; 32];
    block.txdata[0].input[0].witness.push(reserved);
    let commitment =
        bitcoin::Block::compute_witness_commitment(&block.witness_root().unwrap(), &reserved);
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend(commitment.to_byte_array());
    block.txdata[0].output.push(bitcoin::TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
    });
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    assert!(block.check_witness_commitment());
    blocks
}

async fn check_mined_witness(items: &[[u8; 1]]) {
    let mut pair = RelayPair::new().await;
    pair.tx.input[0].witness.push([1]);
    let mut mined = pair.tx.clone();
    mined.input[0].witness = bitcoin::Witness::from_slice(items);
    let txid = pair.tx.compute_txid();
    assert_eq!(mined.compute_txid(), txid);
    let ours = pair.tx.compute_wtxid();
    let theirs = mined.compute_wtxid();
    let changed = pair.tx != mined;
    assert_eq!(ours != theirs, changed);

    let sink = LogSink::default();
    let _guard = sink.capture();
    pair.send().await;
    let blocks = mined_with_witness_in_four(&mined);
    let hash = blocks[4].block_hash();
    pair.poll_chain(&blocks).await;
    pair.node.get_block(hash).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    assert_eq!(pair.node.get_tx(txid).await.unwrap().1, Some((hash, 4)));
    let (_, raw) = rpc(&pair.node, "getrawtransaction", json!([txid.to_string()])).await;
    let mined_hex = tx_hex(&mined);
    assert!(raw["result"] == mined_hex);
    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert_eq!(saved.pending.len(), 1);
    assert_eq!(saved.pending[0].txid, txid);
    assert!(saved.pending[0].raw == bitcoin::consensus::serialize(&mined));
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [1, 1]);
    assert!(!has_alarm(&pair.node, "broadcast-"));

    let log = sink.text();
    assert!(!log.contains(&tx_hex(&pair.tx)));
    assert!(!log.contains(&mined_hex));
    let mut warnings = log
        .lines()
        .filter(|line| line.contains("different witness"));
    if changed {
        let line = warnings.next().expect("missing witness warning");
        assert!(line.contains("WARN"));
        assert!(line.contains(&txid.to_string()));
        assert!(line.contains(&hash.to_string()));
        assert!(line.contains(&ours.to_string()));
        assert!(line.contains(&theirs.to_string()));
    }
    assert!(warnings.next().is_none());
}

#[tokio::test(start_paused = true)]
async fn the_block_bytes_replace_ours_when_the_witness_differs() {
    check_mined_witness(&[[1], [2]]).await;
}

#[tokio::test(start_paused = true)]
async fn a_mined_copy_with_a_stripped_witness_still_confirms_and_is_logged() {
    check_mined_witness(&[]).await;
}

#[tokio::test(start_paused = true)]
async fn an_exact_mined_copy_logs_no_witness_warning() {
    check_mined_witness(&[[1]]).await;
}

#[tokio::test(start_paused = true)]
async fn after_a_reorg_our_watch_holds_the_copy_that_was_mined() {
    // Pins today's behaviour: after a reorg the watch keeps, re-sends and reads back
    // the copy a block proved, not the bytes first sent. Restoring the first bytes
    // is a follow-up in the watch.
    let mut pair = RelayPair::new().await;
    pair.tx.input[0].witness.push([1]);
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let mut mined = pair.tx.clone();
    mined.input[0].witness = bitcoin::Witness::from_slice(&[[2]]);
    assert_eq!(mined.compute_txid(), txid);
    assert_ne!(mined.compute_wtxid(), pair.tx.compute_wtxid());

    let blocks = mined_with_witness_in_four(&mined);
    let hash = blocks[4].block_hash();
    let sink = LogSink::default();
    let _guard = sink.capture();
    pair.poll_chain(&blocks).await;
    pair.node.get_block(hash).await.unwrap();
    pair.assert_watched_in_four(hash).await;
    assert!(sink.text().contains("different witness"));

    pair.poll_chain(&fork(&blocks, 3, 2, 2)).await;
    // Changing the fake chains leaves the original broadcast in both mempools.
    for source in [&pair.a, &pair.b] {
        source.with(|s| assert!(s.mempool[&txid] == pair.tx));
    }
    let mined_hex = tx_hex(&mined);
    let (_, raw) = rpc(&pair.node, "getrawtransaction", json!([txid.to_string()])).await;
    assert!(raw["result"] == mined_hex);
    let (_, entry) = rpc(&pair.node, "getmempoolentry", json!([txid.to_string()])).await;
    assert_eq!(entry["result"]["wtxid"], mined.compute_wtxid().to_string());
    assert_eq!(pair.posts(), [1, 1]);

    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [2, 2]);
    for source in [&pair.a, &pair.b] {
        source.with(|s| assert!(s.received[1] == mined_hex));
    }
}

#[tokio::test(start_paused = true)]
async fn a_disconnected_proof_keeps_our_witness_for_the_resend() {
    let mut pair = RelayPair::new().await;
    let stripped = pair.tx.clone();
    pair.tx.input[0].witness.push([1]);
    pair.send().await;
    let txid = pair.tx.compute_txid();
    assert_eq!(stripped.compute_txid(), txid);
    assert_ne!(stripped.compute_wtxid(), pair.tx.compute_wtxid());
    let first = mined_in_four(&stripped);
    pair.poll_chain(&first).await;
    let hash = first[4].block_hash();
    for source in [&pair.a, &pair.b] {
        source.with(|s| {
            s.raw_block_delay = Some(Duration::from_secs(5));
            // The fake looks up the bytes after the delay, even after set_chain.
            s.raw_block_bytes
                .insert(hash, bitcoin::consensus::serialize(&first[4]));
        });
    }
    let sink = LogSink::default();
    let _guard = sink.capture();
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    let mut check = std::pin::pin!(pair.node.recheck_broadcasts());
    assert!(futures::poll!(&mut check).is_pending());
    assert_eq!(pair.block_calls(), 1);
    pair.poll_chain(&fork(&first, 3, 2, 2)).await;
    check.await;

    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert_eq!(saved.pending.len(), 1);
    let kept: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&saved.pending[0].raw).unwrap();
    assert_eq!(kept.compute_wtxid(), pair.tx.compute_wtxid());
    assert!(!sink.text().contains("different witness"));
    assert_eq!(pair.node.our_mempool()[0].0, txid);
    assert_eq!(pair.posts(), [1, 1]);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [2, 2]);
}

#[tokio::test(start_paused = true)]
async fn the_not_seen_alarm_is_unaffected_by_block_checks() {
    let pair = RelayPair::new().await;
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.forget_broadcasts = true);
    }
    pair.send().await;
    // The first accepted resend counts as a sighting. Keep the count
    // below two from the start so the five minutes run from submission.
    pair.b.with(|s| s.reject_body = Some("dropped".into()));
    let txid = pair.tx.compute_txid();
    let unseen = format!("broadcast-not-seen:{txid}");
    let forgotten = format!("broadcast-forgotten:{txid}");
    let mut blocks = build_chain(3, 1);
    for _ in 1..BROADCAST_ALARM_SECS / BROADCAST_FIRST_CHECK_SECS {
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        extend(&mut blocks, 1, 1);
        pair.poll_chain(&blocks).await;
        pair.node
            .get_block(blocks.last().unwrap().block_hash())
            .await
            .unwrap();
        pair.node.recheck_broadcasts().await;
        assert!(!has_alarm(&pair.node, &unseen));
    }
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS - 1);
    pair.node.tick().await;
    assert!(!has_alarm(&pair.node, &unseen));
    pair.clock.advance(1);
    pair.node.tick().await;
    assert!(has_alarm(&pair.node, &unseen));
    assert!(has_alarm(&pair.node, &forgotten));

    let block = mine(
        &blocks.last().unwrap().header,
        blocks.len() as u32,
        vec![pair.tx.clone()],
        1,
        REGTEST_BITS,
    );
    let hash = block.block_hash();
    blocks.push(block);
    pair.poll_chain(&blocks).await;
    assert!(has_alarm(&pair.node, &unseen));
    pair.node.get_block(hash).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    assert!(!has_alarm(&pair.node, &unseen));
    assert!(!has_alarm(&pair.node, &forgotten));
}

#[tokio::test(start_paused = true)]
async fn a_body_confirmation_retires_our_replaced_broadcast() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let original = pair.tx.compute_txid();
    let mut replacement = pair.tx.clone();
    replacement.output[0].value = bitcoin::Amount::from_sat(3000);
    let newer = pair.node.broadcast(&tx_hex(&replacement)).await.unwrap();
    assert_eq!(pair.node.our_mempool()[0].0, newer);
    let blocks = mined_in_four(&replacement);
    pair.poll_chain(&blocks).await;
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.mempool.clear());
    }
    let before = pair.transaction_calls();
    pair.node.get_block(blocks[4].block_hash()).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    assert_eq!(pair.node.status()["pending_broadcasts"], json!([]));
    // A merely superseded original would still be checked and re-sent.
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.posts(), [2, 2]);
    assert!(!has_alarm(
        &pair.node,
        &format!("broadcast-not-seen:{original}")
    ));
    assert!(!has_alarm(
        &pair.node,
        &format!("broadcast-forgotten:{original}")
    ));
}

#[tokio::test(start_paused = true)]
async fn a_reorg_that_mines_our_replaced_original_confirms_it_from_the_body() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let original = pair.tx.compute_txid();
    let mut replacement = pair.tx.clone();
    replacement.output[0].value = bitcoin::Amount::from_sat(3000);
    let newer = pair.node.broadcast(&tx_hex(&replacement)).await.unwrap();
    let first = mined_in_four(&replacement);
    pair.poll_chain(&first).await;
    let hash = first[4].block_hash();
    pair.node.get_block(hash).await.unwrap();
    assert_eq!(pair.node.get_tx(newer).await.unwrap().1, Some((hash, 4)));
    assert!(pair.node.our_mempool().is_empty());

    let mut other = mined_in_four(&pair.tx);
    extend(&mut other, 1, 2);
    let hash = other[4].block_hash();
    let before = pair.transaction_calls();
    pair.poll_chain(&other).await;
    pair.node.get_block(hash).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    assert_eq!(pair.node.status()["pending_broadcasts"], json!([]));
    assert_eq!(pair.node.get_tx(original).await.unwrap().1, Some((hash, 4)));
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.transaction_calls(), before);
}

#[tokio::test(start_paused = true)]
async fn a_cached_body_restores_our_only_watch_after_a_conflict_disconnects() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let mut conflict = pair.tx.clone();
    conflict.output[0].value = bitcoin::Amount::from_sat(3000);
    let mut first = mined_in_four(&conflict);
    extend(&mut first, 1, 1);
    pair.poll_chain(&first).await;
    for source in [&pair.a, &pair.b] {
        source.with(|s| {
            s.mempool.clear();
            s.unknown_status_404 = true;
            s.reject_body = Some(MISSING_INPUTS.into());
        });
    }
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(
        pair.node.our_mempool().is_empty(),
        "the conflict retired our only watch"
    );

    let mut other = mined_in_four(&pair.tx);
    let hash = other[4].block_hash();
    for source in [&pair.a, &pair.b] {
        source.set_chain(&other);
        source.with(|s| s.reject_body = None);
    }
    pair.node.poll_round().await;
    assert!(
        pair.node
            .with_chain(|c| c.contains(&hash) && !c.is_best(&hash))
    );
    pair.node.get_block(hash).await.unwrap();
    let bodies = pair.block_calls();
    let before = pair.transaction_calls();
    extend(&mut other, 2, 2);
    pair.poll_chain(&other).await;
    assert!(pair.node.our_mempool().is_empty());
    assert_eq!(pair.node.status()["pending_broadcasts"], json!([]));
    assert_eq!(pair.node.get_tx(txid).await.unwrap().1, Some((hash, 4)));
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.transaction_calls(), before);
    assert_eq!(pair.block_calls(), bodies);
}

#[tokio::test(start_paused = true)]
async fn a_first_check_waiting_for_a_slot_skips_a_body_confirmed_watch() {
    let pair = RelayPair::new().await;
    let mut blocks = build_chain(4, 1);
    let txs: Vec<_> = blocks[1..]
        .iter()
        .map(|b| spend(&b.txdata[0], 0, 4000, 8))
        .collect();
    for tx in &txs {
        pair.node.broadcast(&tx_hex(tx)).await.unwrap();
    }
    blocks.push(mine(&blocks[4].header, 5, txs, 1, REGTEST_BITS));
    pair.poll_chain(&blocks).await;
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.request_delay = Some(Duration::from_secs(5)));
    }
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    let mut check = std::pin::pin!(pair.node.recheck_broadcasts());
    assert!(futures::poll!(&mut check).is_pending());
    // Three checks hold the batch slots. The fourth has only claimed its watch.
    let before = pair.transaction_calls();
    assert_eq!(before, [[3, 0, 0, 4]; 2]);
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.request_delay = None);
    }
    pair.node.get_block(blocks[5].block_hash()).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    check.await;
    assert_eq!(pair.transaction_calls(), before);
}

async fn check_budgeted_resend(final_send: bool, explicit: bool) {
    let tx = spend(&build_chain(1, 1)[1].txdata[0], 0, 4000, 8);
    let hex = tx_hex(&tx);
    let blocks = mined_in_four(&tx);
    let a = FakeSource::honest("alice", &blocks);
    let b = FakeSource::honest("bob", &blocks);
    let mut cfg = settings(Some((0, genesis().block_hash())));
    cfg.burst = 1.0;
    cfg.requests_per_sec = 1.0;
    let clock = Arc::new(ManualClock::new(u64::from(blocks[4].header.time) + 60));
    let node = Arc::new(Node::new(cfg, vec![a.clone(), b.clone()], clock.clone()));
    node.tick().await;
    let txid = node.broadcast(&hex).await.unwrap();
    if final_send {
        // The initial POST just took each source's only token.
        clock.advance(BROADCAST_GIVE_UP_SECS);
    } else {
        // Give each source one token for a stale 404. The resend has to wait.
        for source in [&a, &b] {
            source.with(|s| s.missing_status = Some(txid));
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
    }
    let mut check = std::pin::pin!(node.recheck_broadcasts());
    assert!(futures::poll!(&mut check).is_pending());
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.status_calls), usize::from(!final_send));
        assert_eq!(source.with(|s| s.received.len()), 1);
    }
    if explicit && final_send {
        // Exercise the server's fanout as well as the ordinary send path.
        node.enable_broadcast_drains(tokio::runtime::Handle::current());
    }
    let mut retry = std::pin::pin!(node.broadcast(&hex));
    if explicit {
        assert!(futures::poll!(&mut retry).is_pending());
    }
    // Keep the reserved POSTs unpolled while the body arrives.
    node.get_block(blocks[4].block_hash()).await.unwrap();
    assert!(node.our_mempool().is_empty());
    check.await;
    // The original reservations must serve any explicit waiter, even
    // before we poll that waiter again.
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.received.len()), 1 + usize::from(explicit));
    }
    if explicit {
        assert_eq!(retry.await.unwrap(), txid);
        for source in [&a, &b] {
            assert_eq!(source.with(|s| s.received.len()), 2);
        }
    }
    assert!(node.our_mempool().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_body_cancels_automatic_posts_waiting_for_source_budget() {
    check_budgeted_resend(false, false).await;
    check_budgeted_resend(true, false).await;
}

#[tokio::test(start_paused = true)]
async fn an_explicit_send_sharing_a_queued_resend_still_posts_after_confirmation() {
    check_budgeted_resend(false, true).await;
    check_budgeted_resend(true, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_check_in_flight_when_the_body_lands_does_not_undo_it() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let blocks = mined_in_four(&pair.tx);
    let hash = blocks[4].block_hash();
    pair.poll_chain(&blocks).await;
    let sink = LogSink::default();
    let _guard = sink.capture();
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    // One late confirmation and one stale 404 that would trigger a resend.
    pair.b.with(|s| s.missing_status = Some(txid));
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.request_delay = Some(Duration::from_secs(10)));
    }
    let mut check = std::pin::pin!(pair.node.recheck_broadcasts());
    assert!(futures::poll!(&mut check).is_pending());
    for source in [&pair.a, &pair.b] {
        assert_eq!(source.with(|s| s.status_calls), 1);
        source.with(|s| s.request_delay = None);
    }
    let bodies = pair.block_calls();
    pair.node.get_block(hash).await.unwrap();
    assert!(pair.node.our_mempool().is_empty());
    check.await;
    assert!(pair.node.our_mempool().is_empty());
    assert_eq!(pair.node.get_tx(txid).await.unwrap().1, Some((hash, 4)));
    assert_eq!(pair.block_calls(), bodies + 1);
    assert_eq!(pair.posts(), [1, 1]);
    assert_eq!(sink.text().matches("our broadcast is confirmed").count(), 1);
}

#[tokio::test]
async fn a_proven_broadcast_is_watched_until_six_confirmations() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![tx.clone()], 1, REGTEST_BITS));
    a.set_chain(&blocks);
    b.set_chain(&blocks);
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.tick().await;
    assert!(node.our_mempool().is_empty());
    assert_eq!(a.with(|s| s.status_calls), 1, "reuse the confirmed status");
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.raw_tx_calls), 0);
    }
    for height in 5..=9 {
        let saved = trust_issues::state::decode(&node.save_state().unwrap()).unwrap();
        assert_eq!(saved.pending.len(), 1, "keep bytes below six confirmations");
        blocks.push(mine(
            &blocks.last().unwrap().header,
            height,
            vec![],
            1,
            REGTEST_BITS,
        ));
        a.set_chain(&blocks);
        node.tick().await;
    }
    assert!(
        trust_issues::state::decode(&node.save_state().unwrap())
            .unwrap()
            .pending
            .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn a_lost_broadcast_is_resent_during_a_long_tip_poll() {
    let mut blocks = build_chain(MAX_WALK as u32 + 2, 1);
    let a = FakeSource::honest("a", &blocks[..=1]);
    let b = FakeSource::honest("b", &blocks[..=1]);
    let mut config = settings(Some((1, blocks[1].block_hash())));
    config.requests_per_sec = 1.0;
    config.burst = 1.0;
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks.last().unwrap().header.time) + 600,
    ));
    let node = Node::new(config, vec![a.clone(), b.clone()], clock.clone());
    node.start().await.unwrap();
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let hex = tx_hex(&tx);
    let txid = node.broadcast(&hex).await.unwrap();

    // B lost the transaction. A has it in a block just above B's tip,
    // which the node can't prove until it catches up.
    b.set_chain(&blocks);
    b.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
    });
    blocks.push(mine(
        &blocks.last().unwrap().header,
        blocks.len() as u32,
        vec![tx],
        1,
        REGTEST_BITS,
    ));
    a.set_chain(&blocks);
    for s in [&a, &b] {
        s.with(|st| st.header_delay = Some(Duration::from_secs(1)));
    }
    clock.advance(BROADCAST_ALARM_SECS);
    let headers_before = b.with(|s| s.header_calls);
    let start = tokio::time::Instant::now();
    tokio::select! {
        () = node.tick() => panic!("catch-up finished before the resend was observed"),
        () = async {
            while b.with(|s| s.received.len()) == 1 {
                assert!(start.elapsed() < Duration::from_secs(12), "still waiting for the resend");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        } => {}
    }
    assert!(b.with(|s| s.header_calls) > headers_before);
    assert_eq!(b.with(|s| s.received.clone()), [hex.clone(), hex.clone()]);
    assert_eq!(a.with(|s| s.received.clone()), [hex]);
    assert_eq!(
        node.status()["pending_broadcasts"],
        json!([txid.to_string()])
    );
    assert!(!has_alarm(&node, "broadcast-not-seen"));
}

#[tokio::test(start_paused = true)]
async fn a_stale_tip_is_reported_while_the_round_is_polling() {
    let blocks = build_chain(4, 1);
    let a = FakeSource::honest("a", &blocks[..=3]);
    let b = FakeSource::honest("b", &blocks[..=3]);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks[..=3]).await;
    for s in [a, b] {
        s.set_chain(&blocks);
        s.with(|st| st.header_delay = Some(Duration::from_secs(1)));
    }
    clock.advance(TIP_WARN_SECS);
    assert!(!has_alarm(&node, "tip-stale"));
    let mut round = std::pin::pin!(node.tick());
    assert!(futures::poll!(&mut round).is_pending());
    assert!(
        has_alarm(&node, "tip-stale"),
        "old tip during the header request"
    );
    round.await;
    assert!(
        !has_alarm(&node, "tip-stale"),
        "new tip at the end of the round"
    );
}

#[tokio::test(start_paused = true)]
async fn an_expiring_broadcast_gets_one_last_send_to_every_usable_source() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let mut config = settings(Some((0, genesis().block_hash())));
    config.burst = 1.0;
    let clock = Arc::new(ManualClock::new(u64::from(blocks[3].header.time)));
    let node = Node::new(config, vec![a.clone(), b.clone()], clock.clone());
    node.start().await.unwrap();
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    let txid = node.broadcast(&hex).await.unwrap();
    clock.advance(BROADCAST_GIVE_UP_SECS - 1);
    node.recheck_broadcasts().await;
    assert_eq!(
        node.status()["pending_broadcasts"],
        json!([txid.to_string()])
    );

    // Expiry is due even though the regular ten-minute check isn't.
    b.with(|s| s.reject_body = Some("rejected".into()));
    clock.advance(1);
    let sink = LogSink::default();
    let _guard = sink.capture();
    let mut final_check = std::pin::pin!(node.recheck_broadcasts());
    assert!(futures::poll!(&mut final_check).is_pending());
    assert_eq!(
        node.status()["pending_broadcasts"],
        json!([txid.to_string()])
    );
    futures::join!(final_check, node.recheck_broadcasts());
    assert_eq!(node.status()["pending_broadcasts"], json!([]));
    for s in [a, b] {
        assert_eq!(s.with(|st| st.received.clone()), [hex.clone(), hex.clone()]);
    }
    let log = sink.text();
    assert!(log.lines().any(|line| line.contains("INFO")
        && line.contains(&txid.to_string())
        && line.contains("tried=2")
        && line.contains("accepted=1")));
    assert!(log.contains("giving up"));
    assert!(!log.contains(&hex));
}

async fn resend_due_during_poll(submit_mid_round: bool) {
    let blocks = build_chain(5, 1);
    let a = FakeSource::honest("a", &blocks[..=3]);
    let b = FakeSource::honest("b", &blocks[..=3]);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks[..=3]).await;
    a.set_chain(&blocks);
    a.with(|s| s.header_delay = Some(Duration::from_secs(90)));
    b.with(|s| {
        s.unknown_status_404 = true;
        s.forget_broadcasts = true;
    });
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    if !submit_mid_round {
        node.broadcast(&hex).await.unwrap();
        clock.advance(59);
    }
    let round = node.tick();
    tokio::pin!(round);
    assert!(futures::poll!(&mut round).is_pending());
    if submit_mid_round {
        assert_eq!(
            rpc(&node, "sendrawtransaction", json!([hex])).await.1["error"],
            Value::Null
        );
    }
    for _ in 0..(if submit_mid_round { 85 } else { 30 }) {
        clock.advance(1);
        tokio::select! {
            () = &mut round => panic!("poll finished before resend"),
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if b.with(|s| s.received.len()) == 2 {
            return;
        }
    }
    panic!("first resend missed its deadline during catch-up");
}

#[tokio::test(start_paused = true)]
async fn a_broadcast_aged_59_seconds_is_checked_during_the_poll() {
    resend_due_during_poll(false).await;
}

#[tokio::test(start_paused = true)]
async fn an_rpc_broadcast_during_the_poll_gets_its_first_check() {
    resend_due_during_poll(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_proof_on_the_replaced_branch_resumes_follow_up() {
    let branch = build_chain(5, 1);
    let tx = spend(&branch[1].txdata[0], 0, 4000, 8);
    let mut old = branch[..=3].to_vec();
    old.push(mine(&old[3].header, 4, vec![tx.clone()], 2, REGTEST_BITS));
    let a = FakeSource::honest("a", &old);
    let b = FakeSource::honest("b", &old);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &old).await;
    let hex = tx_hex(&tx);
    let txid = node.broadcast(&hex).await.unwrap();
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    // Both transaction indexes still name the old block, while B serves
    // the heavier branch's tip and headers.
    b.with(|s| {
        s.tip_lie = Some(branch[5].block_hash());
        s.extra_headers
            .extend(branch.iter().map(|b| (b.block_hash(), b.header)));
        s.header_delay = Some(Duration::from_secs(40));
    });
    let mut round = std::pin::pin!(node.tick());
    assert!(futures::poll!(&mut round).is_pending());
    assert_eq!(node.with_chain(|c| c.tip_hash()), old[4].block_hash());
    assert_eq!(
        rpc(&node, "getrawmempool", json!([])).await.1["result"],
        json!([])
    );
    assert_eq!(node.status()["pending_broadcasts"], json!([]));
    assert_eq!(
        node.our_spender_of(branch[1].txdata[0].compute_txid(), 0),
        None
    );
    // Our verified block decides the RPC answer.
    a.with(|s| s.fail = Some(SourceError::NotFound));
    let (_, reported) = node.get_tx(txid).await.unwrap();
    assert_eq!(reported, Some((old[4].block_hash(), 4)));
    a.with(|s| {
        s.fail = None;
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(120),
        });
    });
    round.await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), branch[5].block_hash());
    node.recheck_broadcasts().await;
    assert_eq!(
        b.with(|s| s.received.len()),
        2,
        "resent after the proof disconnected"
    );
    assert_eq!(
        node.status()["pending_broadcasts"],
        json!([txid.to_string()])
    );

    assert_eq!(a.with(|s| s.received.len()), 1, "A is cooling");
    tokio::time::advance(Duration::from_secs(120)).await;
    node.recheck_broadcasts().await;
    assert_eq!(
        a.with(|s| s.received.len()),
        2,
        "A gets its deferred resend"
    );
    assert_eq!(b.with(|s| s.received.len()), 2, "B was already sent it");
}

async fn queue_broadcasts(node: &Node, parent: &bitcoin::Transaction, tags: std::ops::Range<u8>) {
    for tag in tags {
        node.broadcast(&tx_hex(&spend(parent, 0, 4000, tag)))
            .await
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_rpc_broadcast_gets_checked_during_a_slow_backlog() {
    let blocks = build_chain(3, 1);
    let slow = FakeSource::honest("slow", &blocks);
    let fast = FakeSource::honest("fast", &blocks);
    let (node, clock) = started_node(&[slow.clone(), fast.clone()], &blocks).await;
    queue_broadcasts(&node, &blocks[1].txdata[0], 0..20).await;
    clock.advance(15);
    queue_broadcasts(&node, &blocks[1].txdata[0], 20..40).await;
    clock.advance(45);
    slow.with(|s| s.request_delay = Some(Duration::from_secs(89)));
    let mut scans = std::pin::pin!(node.follow_broadcasts_during(std::future::pending()));
    assert!(futures::poll!(&mut scans).is_pending());

    // Let the RPC itself finish promptly. The slow status reads are already in flight.
    slow.with(|s| s.request_delay = None);
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 99);
    let hex = tx_hex(&tx);
    let (_, reply) = rpc(&node, "sendrawtransaction", json!([hex])).await;
    assert_eq!(reply["result"], tx.compute_txid().to_string());
    fast.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.remove(&tx.compute_txid());
    });
    slow.with(|s| s.request_delay = Some(Duration::from_secs(89)));
    for second in 1..=75 {
        clock.advance(1);
        tokio::select! {
            () = &mut scans => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if second == 20 {
            assert_eq!(
                slow.with(|s| s.status_calls),
                3,
                "the two backlogs must leave one first-check slot free"
            );
        }
        if fast.with(|s| s.mempool.contains_key(&tx.compute_txid())) {
            assert!(second >= 60);
            assert_eq!(slow.with(|s| s.status_calls), 4);
            return;
        }
    }
    panic!("the first follow-up missed 75 seconds");
}

#[tokio::test(start_paused = true)]
async fn a_disconnect_resend_skips_a_slow_backlog() {
    let branch = build_chain(5, 1);
    let tx = spend(&branch[1].txdata[0], 0, 4000, 99);
    let mut old = branch[..=3].to_vec();
    old.push(mine(&old[3].header, 4, vec![tx.clone()], 2, REGTEST_BITS));
    let slow = FakeSource::honest("slow", &old);
    let fast = FakeSource::honest("fast", &old);
    let (node, clock) = started_node(&[slow.clone(), fast.clone()], &old).await;
    let hex = tx_hex(&tx);
    node.broadcast(&hex).await.unwrap();
    clock.advance(60);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());

    queue_broadcasts(&node, &branch[1].txdata[0], 0..39).await;
    clock.advance(30);
    queue_broadcasts(&node, &branch[1].txdata[0], 39..40).await;
    clock.advance(60);
    let before = slow.with(|s| s.status_calls);
    slow.with(|s| s.request_delay = Some(Duration::from_secs(89)));
    let mut scans = std::pin::pin!(node.follow_broadcasts_during(std::future::pending()));
    assert!(futures::poll!(&mut scans).is_pending());
    assert_eq!(slow.with(|s| s.status_calls) - before, 4);
    slow.with(|s| s.request_delay = None);
    fast.set_chain(&branch);
    node.poll_round().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), branch[5].block_hash());
    slow.with(|s| s.request_delay = Some(Duration::from_secs(89)));
    tokio::select! {
        () = &mut scans => unreachable!(),
        () = tokio::time::sleep(Duration::from_secs(29)) => {}
    }
    assert_eq!(
        fast.with(|s| s.received.iter().filter(|h| **h == hex).count()),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn an_offline_peer_does_not_hide_eviction_after_a_disconnect() {
    let branch = build_chain(5, 1);
    let tx = spend(&branch[1].txdata[0], 0, 4000, 99);
    let mut old = branch[..=3].to_vec();
    old.push(mine(&old[3].header, 4, vec![tx.clone()], 2, REGTEST_BITS));
    let a = FakeSource::honest("a", &old);
    let b = FakeSource::honest("b", &old);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &old).await;
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    clock.advance(60);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());
    a.set_chain(&branch);
    b.with(|s| s.fail = Some(SourceError::Transport("offline".into())));
    node.tick().await;
    assert_eq!(a.with(|s| s.received.len()), 2, "disconnect resend");
    a.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
    });
    clock.advance(15);
    tokio::time::advance(Duration::from_secs(15)).await;
    node.recheck_broadcasts().await;
    assert_eq!(a.with(|s| s.received.len()), 3, "resend after eviction");
    assert_eq!(b.with(|s| s.received.len()), 1);
}

#[tokio::test(start_paused = true)]
async fn forty_due_transactions_leave_room_for_headers_and_resends() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks[..=1]);
    let mut config = settings(Some((1, blocks[1].block_hash())));
    config.requests_per_sec = 1.0;
    config.burst = 1.0;
    let clock = Arc::new(ManualClock::new(u64::from(blocks[2].header.time)));
    let node = Node::new(config, vec![a.clone()], clock.clone());
    node.start().await.unwrap();
    queue_broadcasts(&node, &blocks[1].txdata[0], 0..40).await;
    a.set_chain(&blocks);
    a.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
    });
    let before = a.with(|s| s.header_calls);
    clock.advance(60);
    let mut round = std::pin::pin!(node.tick());
    tokio::select! {
        () = &mut round => panic!("forty checks should still be running"),
        () = tokio::time::sleep(Duration::from_millis(7500)) => {}
    }
    assert!(
        a.with(|s| s.header_calls) > before,
        "header queued behind status checks"
    );
    assert!(
        a.with(|s| s.received.len()) > 40,
        "404 resend queued behind status checks"
    );
    round.await;
    assert_eq!(a.with(|s| s.received.len()), 80);
}

#[tokio::test(start_paused = true)]
async fn forty_disconnected_watches_reserve_only_four_posts_ahead_of_a_header() {
    let branch = build_chain(43, 1);
    let mut old = branch[..=40].to_vec();
    let txs: Vec<_> = old[1..]
        .iter()
        .map(|b| spend(&b.txdata[0], 0, 4000, 1))
        .collect();
    old.push(mine(&old[40].header, 41, txs.clone(), 2, REGTEST_BITS));
    let a = FakeSource::honest("a", &old);
    let b = FakeSource::honest("b", &old);
    let mut config = settings(Some((40, old[40].block_hash())));
    config.requests_per_sec = 1.0;
    config.burst = 1.0;
    let clock = Arc::new(ManualClock::new(u64::from(branch[43].header.time)));
    let node = Node::new(config, vec![a.clone(), b.clone()], clock.clone());
    node.start().await.unwrap();
    node.poll_round().await;
    for tx in &txs {
        node.broadcast(&tx_hex(tx)).await.unwrap();
    }
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());

    a.set_chain(&branch[..=42]);
    b.with(|s| s.fail = Some(SourceError::Transport("offline".into())));
    node.poll_round().await;
    assert_eq!(node.our_mempool().len(), 40);
    a.set_chain(&branch);
    let headers = a.with(|s| s.header_calls);
    let mut scan = std::pin::pin!(node.recheck_broadcasts());
    assert!(futures::poll!(&mut scan).is_pending());
    // While these four are waiting on the rate limiter, a second scan may
    // inspect the other watches but must leave their POSTs for a later scan.
    assert!(futures::poll!(std::pin::pin!(node.recheck_broadcasts())).is_ready());
    let posts_before_header = async {
        loop {
            if a.with(|s| s.header_calls) > headers {
                return a.with(|s| s.received.len()) - 40;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let ((), (), ahead) = tokio::join!(
        scan,
        node.poll_round(),
        tokio::time::timeout(Duration::from_secs(60), posts_before_header),
    );
    assert_eq!(ahead.expect("tip poll must request the new header"), 4);
    assert_eq!(a.with(|s| s.received.len()), 44);

    // The offline peer keeps the first four rounds open. Give each of the
    // other watches a turn anyway, in batches of four on subsequent scans.
    for batch in 2..=10 {
        clock.advance(15);
        node.recheck_broadcasts().await;
        assert_eq!(a.with(|s| s.received.len()), 40 + 4 * batch);
    }
    a.with(|s| {
        assert_eq!(
            sorted(s.received[..40].to_vec()),
            sorted(s.received[40..].to_vec())
        )
    });
}

#[tokio::test]
async fn a_confirmed_watch_rejects_testmempoolaccept_locally() {
    let mut blocks = build_chain(3, 1);
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    blocks.push(mine(
        &blocks[3].header,
        4,
        vec![tx.clone()],
        2,
        REGTEST_BITS,
    ));
    let a = FakeSource::honest("a", &blocks);
    let (node, clock) = started_node(std::slice::from_ref(&a), &blocks).await;
    let hex = tx_hex(&tx);
    node.broadcast(&hex).await.unwrap();
    clock.advance(60);
    node.recheck_broadcasts().await;
    let before = a.with(|s| s.calls);
    let (_, response) = rpc(&node, "testmempoolaccept", json!([[hex]])).await;
    assert_eq!(response["result"][0]["reject-reason"], "txn-already-known");
    assert_eq!(response["result"][0]["allowed"], false);
    assert_eq!(a.with(|s| s.calls), before);
}

#[tokio::test]
async fn a_witness_cannot_hide_a_64_byte_merkle_leaf() {
    let mut blocks = build_chain(3, 1);
    let mut tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    tx.output[0].script_pubkey = bitcoin::ScriptBuf::from_bytes(vec![0x51; 4]);
    assert_eq!(tx.base_size(), 64);
    blocks.push(mine(
        &blocks[3].header,
        4,
        vec![tx.clone()],
        2,
        REGTEST_BITS,
    ));
    tx.input[0].witness.push([42]);
    let a = FakeSource::honest("a", &blocks);
    let (node, clock) = started_node(&[a], &blocks).await;
    let txid = node.broadcast(&tx_hex(&tx)).await.unwrap();
    clock.advance(60);
    node.recheck_broadcasts().await;
    assert_eq!(
        node.status()["pending_broadcasts"],
        json!([txid.to_string()])
    );
}

#[tokio::test(start_paused = true)]
async fn an_all_cooling_check_stays_due() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let (node, clock) = started_node(std::slice::from_ref(&a), &blocks).await;
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    node.broadcast(&hex).await.unwrap();
    a.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(10),
        });
    });
    node.poll_round().await;
    let saved = || {
        trust_issues::state::decode(&node.save_state().unwrap())
            .unwrap()
            .pending
            .remove(0)
    };
    let before = saved();
    clock.advance(BROADCAST_ALARM_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(saved(), before);
    assert!(has_alarm(&node, "broadcast-not-seen"));
    tokio::time::advance(Duration::from_secs(10)).await;
    node.recheck_broadcasts().await;
    assert_eq!(saved().checks, 1);
    assert_eq!(a.with(|s| s.received.len()), 2);
}

#[tokio::test(start_paused = true)]
async fn final_rejections_count_once_and_rate_limits_wait() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    node.broadcast(&hex).await.unwrap();
    let limit = SourceError::RateLimited {
        retry_after: Some(10),
    };
    b.with(|s| s.fail_next.push_back(limit.clone()));
    node.poll_round().await; // B is cooling before the final send.
    a.with(|s| s.fail_next.push_back(limit));
    clock.advance(BROADCAST_GIVE_UP_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(node.our_mempool().len(), 1, "429 plus cooling");
    tokio::time::advance(Duration::from_secs(10)).await;
    a.with(|s| s.reject_body = Some("rejected".into()));
    b.with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(10),
        })
    });
    node.recheck_broadcasts().await;
    assert_eq!(node.our_mempool().len(), 1, "only one final rejection");
    tokio::time::advance(Duration::from_secs(10)).await;
    b.with(|s| s.reject_body = Some("rejected".into()));
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());
    assert_eq!(a.with(|s| s.received.len()), 2);
    assert_eq!(b.with(|s| s.received.len()), 2);
}

#[tokio::test(start_paused = true)]
async fn a_final_send_retries_502s_without_counting_them_as_rejections() {
    let bad_gateway = SourceError::Http {
        status: 502,
        body: "Bad Gateway".into(),
    };
    let offline = RelayPair::new().await;
    for source in [&offline.a, &offline.b] {
        source.with(|s| s.fail_next.push_back(bad_gateway.clone()));
    }
    let (_, reply) = rpc(
        &offline.node,
        "sendrawtransaction",
        json!([tx_hex(&offline.tx)]),
    )
    .await;
    assert_eq!(
        reply["error"],
        json!({"code": -26, "message": "rejected by every explorer"})
    );
    assert!(offline.node.our_mempool().is_empty());

    let pair = RelayPair::new().await;
    pair.send().await;
    pair.a.with(|s| s.reject_body = Some("refused".into()));
    pair.b.with(|s| {
        s.fail_next.extend([bad_gateway.clone(), bad_gateway]);
        s.reject_body = Some("refused".into());
    });
    pair.clock.advance(BROADCAST_GIVE_UP_SECS);
    for remaining_502s in [1, 0] {
        pair.node.recheck_broadcasts().await;
        assert_eq!(pair.b.with(|s| s.fail_next.len()), remaining_502s);
        assert_eq!(pair.node.our_mempool().len(), 1, "a 502 retired the watch");
        assert!(!has_alarm(&pair.node, "broadcast-gave-up"));
        tokio::time::advance(Duration::from_secs(60)).await;
    }
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), [2, 2], "only retry the unavailable explorer");
    assert!(pair.node.our_mempool().is_empty());
    assert!(has_alarm(&pair.node, "broadcast-gave-up"));
}

#[tokio::test(start_paused = true)]
async fn a_slow_source_cannot_delay_another_sources_resend() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("slow", &blocks);
    let b = FakeSource::honest("lost", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    node.broadcast(&hex).await.unwrap();
    b.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
    });
    a.with(|s| s.request_delay = Some(Duration::from_secs(80)));
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    let mut check = std::pin::pin!(node.recheck_broadcasts());
    tokio::select! {
        () = &mut check => panic!("slow source answered early"),
        () = tokio::time::sleep(Duration::from_secs(2)) => {}
    }
    assert_eq!(b.with(|s| s.received.len()), 2);
    clock.advance(80);
    check.await;
    a.with(|s| s.request_delay = None);
    clock.advance(trust_issues::node::BROADCAST_RECHECK_SECS - 80 - 1);
    node.recheck_broadcasts().await;
    assert_eq!(b.with(|s| s.status_calls), 1);
    clock.advance(1);
    node.recheck_broadcasts().await;
    assert_eq!(
        b.with(|s| s.status_calls),
        2,
        "ten minutes since the check started"
    );
}

#[tokio::test(start_paused = true)]
async fn a_renewal_during_a_status_request_gets_a_fresh_first_check() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    let txid = node.broadcast(&hex).await.unwrap();
    clock.advance(BROADCAST_ALARM_SECS);
    a.with(|s| s.request_delay = Some(Duration::from_secs(80)));
    b.with(|s| {
        s.unknown_status_404 = true;
        s.mempool.clear();
        s.reject_body = Some("dropped".into());
    });
    let mut old = std::pin::pin!(node.recheck_broadcasts());
    assert!(futures::poll!(&mut old).is_pending());
    assert_eq!(a.with(|s| s.status_calls), 1);
    let code = format!("broadcast-not-seen:{txid}");
    let alarm = node.alarms()[&code].message.clone();
    a.with(|s| s.request_delay = None);
    node.broadcast(&hex).await.unwrap();
    old.await;
    assert_eq!(
        node.alarms()[&code].message,
        alarm,
        "the old result changed the alarm"
    );
    let before = b.with(|s| s.received.len());
    clock.advance(BROADCAST_FIRST_CHECK_SECS - 1);
    node.recheck_broadcasts().await;
    assert_eq!(b.with(|s| s.received.len()), before);
    clock.advance(1);
    node.recheck_broadcasts().await;
    assert_eq!(b.with(|s| s.received.len()), before + 1);
}

#[tokio::test(start_paused = true)]
async fn an_accepted_renewal_survives_a_concurrent_final_round() {
    for final_finishes_first in [false, true] {
        let pair = RelayPair::new().await;
        pair.send().await;
        pair.clock.advance(BROADCAST_GIVE_UP_SECS - 1);
        pair.b
            .with(|s| s.request_delay = Some(Duration::from_secs(90)));
        let mut renewal = std::pin::pin!(pair.send());
        assert!(futures::poll!(&mut renewal).is_pending());
        pair.clock.advance(1);
        tokio::time::advance(Duration::from_secs(35)).await;
        let final_delay = if final_finishes_first { 1 } else { 80 };
        pair.b
            .with(|s| s.request_delay = Some(Duration::from_secs(final_delay)));
        let mut final_round = std::pin::pin!(pair.node.recheck_broadcasts());
        assert!(futures::poll!(&mut final_round).is_pending());
        if final_finishes_first {
            final_round.await;
            assert!(futures::poll!(&mut renewal).is_pending());
            renewal.await;
        } else {
            renewal.await;
            assert!(futures::poll!(&mut final_round).is_pending());
            final_round.await;
        }
        assert_eq!(pair.posts(), [3, 3]);
        let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
        assert_eq!(saved.pending.len(), 1);
        assert_eq!(saved.pending[0].first_sent, pair.node.now());
        assert!(!has_alarm(&pair.node, "broadcast-gave-up"));
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_waits_until_a_final_send_can_go_on_the_wire() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let hex = tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8));
    node.broadcast(&hex).await.unwrap();
    for source in [&a, &b] {
        source.with(|s| {
            s.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(120),
            })
        });
    }
    clock.advance(BROADCAST_GIVE_UP_SECS - 1);
    node.recheck_broadcasts().await;
    clock.advance(1);
    node.recheck_broadcasts().await;
    assert_eq!(node.our_mempool().len(), 1, "all sources cooling");
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.received.len()), 1);
    }
    tokio::time::advance(Duration::from_secs(121)).await;
    for source in [&a, &b] {
        source.with(|s| {
            s.fail_next
                .push_back(SourceError::Transport("offline".into()))
        });
    }
    node.recheck_broadcasts().await;
    assert_eq!(node.our_mempool().len(), 1, "still no reachable source");
    tokio::time::advance(Duration::from_secs(20)).await;
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty());
    for source in [&a, &b] {
        assert_eq!(source.with(|s| s.received.len()), 2);
    }
}

#[tokio::test]
async fn expiry_replaces_the_unseen_alarm_only_if_every_final_send_failed() {
    for final_accepted in [true, false] {
        let blocks = build_chain(3, 1);
        let a = FakeSource::honest("a", &blocks);
        let b = FakeSource::honest("b", &blocks);
        let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
        let txid = node
            .broadcast(&tx_hex(&spend(&blocks[1].txdata[0], 0, 4000, 8)))
            .await
            .unwrap();
        b.with(|s| {
            s.unknown_status_404 = true;
            s.mempool.clear();
            s.reject_body = Some("dropped".into());
        });
        clock.advance(BROADCAST_ALARM_SECS);
        node.recheck_broadcasts().await;
        assert!(has_alarm(&node, "broadcast-not-seen"));
        if !final_accepted {
            a.with(|s| s.reject_body = Some("dropped".into()));
        }
        clock.advance(BROADCAST_GIVE_UP_SECS - BROADCAST_ALARM_SECS);
        node.recheck_broadcasts().await;
        assert!(node.our_mempool().is_empty());
        assert!(!has_alarm(&node, "broadcast-not-seen"));
        let alarms = node.alarms();
        let terminal = alarms.get(&format!("broadcast-gave-up:{txid}"));
        assert_eq!(terminal.is_some(), !final_accepted);
        if let Some(a) = terminal {
            assert_eq!(a.level, trust_issues::node::AlarmLevel::Warning);
            assert!(a.message.contains("14 days"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stale_checkpoint_is_catching_up_until_a_live_poll_finishes() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks[2].header.time) + 4 * 3600,
    ));
    let make = || {
        Node::new(
            settings(Some((0, genesis().block_hash()))),
            vec![a.clone()],
            clock.clone(),
        )
    };
    let mut saved: Option<Vec<u8>> = None;
    for _ in 0..2 {
        let node = make();
        if let Some(bytes) = &saved {
            node.load_state(bytes).unwrap();
        }
        node.start().await.unwrap();
        saved = node.save_state();
        a.with(|s| s.tip_lie = Some(build_chain(1, 33)[1].block_hash()));
        node.poll_round().await;
        assert!(
            node.alarms()["tip-stale"].message.contains("catching up"),
            "tip hash without its header"
        );
        a.with(|s| s.tip_lie = None);
        a.with(|s| s.header_delay = Some(Duration::from_secs(60)));
        let mut round = std::pin::pin!(node.tick());
        assert!(futures::poll!(&mut round).is_pending());
        let alarm = node.alarms()["tip-stale"].clone();
        assert!(alarm.message.contains("catching up"), "{}", alarm.message);
        assert!(!alarm.message.contains("hiding"));
        assert_eq!(alarm.level, trust_issues::node::AlarmLevel::Critical);
        assert!(!node.is_synced());
        round.await;
        assert!(node.alarms()["tip-stale"].message.contains("hiding"));
    }
}

#[tokio::test]
async fn test_accept_refuses_a_spent_input_and_allows_a_fresh_one() {
    let mut blocks = build_chain(3, 1);
    let first = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![first], 1, REGTEST_BITS));
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let double = spend(&blocks[1].txdata[0], 0, 3000, 9);
    let v = node.test_accept(&tx_hex(&double)).await.unwrap();
    assert_eq!(v["allowed"], false);
    assert_eq!(v["reject-reason"], "bad-txns-inputs-missingorspent");
    let fresh = spend(&blocks[2].txdata[0], 0, 3000, 9);
    assert_eq!(
        node.test_accept(&tx_hex(&fresh)).await.unwrap()["allowed"],
        true
    );
}

// ---------- JSON-RPC ----------

#[tokio::test]
async fn before_a_checkpoint_chain_calls_answer_warming_up() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = Node::new(
        settings(None),
        vec![a as Arc<dyn Source>, b],
        Arc::new(ManualClock::new(1)),
    );
    let (status, v) = rpc(&node, "getblockcount", json!([])).await;
    assert_eq!(status, 500);
    assert_eq!(v["error"]["code"], -28);
    let (status, v) = rpc(&node, "getnetworkinfo", json!([])).await;
    assert_eq!(status, 200);
    assert!(
        v["result"]["subversion"]
            .as_str()
            .unwrap()
            .contains("trust-issues")
    );
    assert!(
        v["result"]["version"].as_u64().unwrap() >= 250000,
        "LND and CLN version checks"
    );
}

#[tokio::test]
async fn getblockchaininfo_looks_like_a_synced_unpruned_bitcoind() {
    let blocks = build_chain(8, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let (_, v) = rpc(&node, "getblockchaininfo", json!([])).await;
    let r = &v["result"];
    assert_eq!(r["chain"], "regtest");
    assert_eq!(r["blocks"], 8);
    assert_eq!(r["headers"], 8);
    assert_eq!(r["bestblockhash"], blocks[8].block_hash().to_string());
    assert_eq!(r["pruned"], false, "keeps LND's pruned-block fetcher off");
    assert_eq!(r["initialblockdownload"], false);
    assert_eq!(r["verificationprogress"], 1.0);
    assert_eq!(r["chainwork"].as_str().unwrap().len(), 64);
}

#[tokio::test]
async fn blocks_headers_and_hashes_over_rpc() {
    let blocks = build_chain(5, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let h3 = blocks[3].block_hash().to_string();
    assert_eq!(rpc(&node, "getblockhash", json!([3])).await.1["result"], h3);
    assert_eq!(
        rpc(&node, "getblockhash", json!([99])).await.1["error"]["code"],
        -8
    );
    let hex = rpc(&node, "getblockheader", json!([h3, false])).await.1["result"].clone();
    assert_eq!(hex.as_str().unwrap().len(), 160);
    let hdr = rpc(&node, "getblockheader", json!({"blockhash": h3}))
        .await
        .1["result"]
        .clone();
    assert_eq!(hdr["height"], 3);
    assert_eq!(hdr["confirmations"], 3);
    assert_eq!(hdr["nextblockhash"], blocks[4].block_hash().to_string());
    let raw = rpc(&node, "getblock", json!([h3, 0])).await.1["result"].clone();
    assert_eq!(
        raw,
        bitcoin::consensus::encode::serialize(&blocks[3]).to_lower_hex_string()
    );
    let verbose = rpc(&node, "getblock", json!([h3])).await.1["result"].clone();
    assert_eq!(
        verbose["tx"][0],
        blocks[3].txdata[0].compute_txid().to_string()
    );
    assert_eq!(verbose["nTx"], 1);
    let unknown = "00".repeat(32);
    assert_eq!(
        rpc(&node, "getblock", json!([unknown])).await.1["error"]["code"],
        -5
    );
}

#[tokio::test]
async fn batches_unknown_methods_and_fees_over_rpc() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let (status, v) = rpc(&node, "importprivkey", json!(["x"])).await;
    assert_eq!(status, 404);
    assert_eq!(v["error"]["code"], -32601, "no wallet calls at all");
    let batch = json!([
        {"id": 1, "method": "getblockcount"},
        {"id": 2, "method": "estimatesmartfee", "params": [6]},
        {"id": 3, "method": "nope"}
    ]);
    let (status, v) = process_body(&node, batch.to_string().as_bytes()).await;
    assert_eq!(status.as_u16(), 200);
    assert_eq!(v[0]["result"], 2);
    assert_eq!(
        v[1]["result"]["feerate"], 0.0001,
        "10 sat/vB at the 6-block target"
    );
    assert_eq!(v[2]["error"]["code"], -32601);
    let (status, v) = process_body(&node, b"{not json").await;
    assert_eq!(status.as_u16(), 500);
    assert_eq!(v["error"]["code"], -32700);
}

#[tokio::test]
async fn send_then_see_it_in_our_mempool_and_spending_lookup() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = tx.compute_txid().to_string();
    assert_eq!(
        rpc(&node, "sendrawtransaction", json!([tx_hex(&tx)]))
            .await
            .1["result"],
        txid
    );
    assert_eq!(
        rpc(&node, "getrawmempool", json!([])).await.1["result"],
        json!([txid.to_string()])
    );
    let prev = blocks[1].txdata[0].compute_txid().to_string();
    let v = rpc(
        &node,
        "gettxspendingprevout",
        json!([[{"txid": prev, "vout": 0}]]),
    )
    .await
    .1;
    assert_eq!(v["result"][0]["spendingtxid"], txid);
    let v = rpc(&node, "getrawtransaction", json!([txid, true])).await.1;
    assert_eq!(v["result"]["txid"], txid);
    let v = rpc(&node, "testmempoolaccept", json!([[tx_hex(&tx)]]))
        .await
        .1;
    assert_eq!(v["result"][0]["reject-reason"], "txn-already-in-mempool");
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_uses_verified_bytes_and_prevout_values() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let prev = &blocks[1].txdata[0];
    let mut tx = spend(prev, 0, prev.output[0].value.to_sat() - 1234, 8);
    tx.input[0].sequence = bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME;
    tx.input[0].witness.push([42; 32]);
    let txid = tx.compute_txid();
    a.with(|s| s.mempool.insert(txid, tx.clone()));
    let (status, response) = rpc(&node, "getmempoolentry", json!({"txid": txid.to_string()})).await;
    assert_eq!(status, 200);
    assert_eq!(
        response["result"],
        json!({
            "vsize": tx.vsize(), "weight": tx.weight().to_wu(),
            "wtxid": tx.compute_wtxid().to_string(),
            "time": node.now(), "height": 3,
            "ancestorcount": 1, "ancestorsize": tx.vsize(),
            "descendantcount": 1, "descendantsize": tx.vsize(),
            "fees": {"base": 0.00001234, "modified": 0.00001234,
                     "ancestor": 0.00001234, "descendant": 0.00001234},
            "depends": [], "spentby": [], "bip125-replaceable": true, "unbroadcast": false,
        })
    );

    extend(&mut blocks, 1, 9);
    a.set_chain(&blocks);
    b.set_chain(&blocks);
    clock.advance(600);
    node.poll_round().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 4);
    // Neither the clock nor a later lookup replaces a first sighting.
    assert_eq!(
        rpc(&node, "getmempoolentry", json!([txid.to_string()]))
            .await
            .1["result"],
        response["result"]
    );
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_keeps_our_broadcast_time_and_height() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let parent = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let tx = spend(&parent, 0, 3000, 8);
    node.broadcast(&tx_hex(&parent)).await.unwrap();
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    let first_sent = node.now();
    extend(&mut blocks, 1, 9);
    a.set_chain(&blocks);
    b.set_chain(&blocks);
    clock.advance(600);
    node.poll_round().await;
    assert_eq!(node.with_chain(|c| c.tip_height()), 4);

    let txid = tx.compute_txid();
    let params = json!([txid.to_string()]);
    for _ in 0..2 {
        let (_, response) = rpc(&node, "getmempoolentry", params.clone()).await;
        assert_eq!(response["result"]["height"], 3);
        assert_eq!(response["result"]["time"], first_sent);
        assert_eq!(
            response["result"]["depends"],
            json!([parent.compute_txid().to_string()])
        );
        clock.advance(60);
    }
    // First-seen metadata alone cannot keep a dropped transaction present.
    a.with(|s| s.mempool.remove(&txid));
    b.with(|s| s.mempool.remove(&txid));
    assert_eq!(
        rpc(&node, "getmempoolentry", params).await.1["error"]["code"],
        -5
    );
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_for_our_broadcast_uses_our_witness_not_the_explorers() {
    let mut pair = RelayPair::new().await;
    pair.tx.input[0].witness.push([1]);
    pair.send().await;
    let first_sent = pair.node.now();
    pair.clock.advance(600);
    pair.poll_chain(&build_chain(4, 1)).await;

    let txid = pair.tx.compute_txid();
    let mut padded = pair.tx.clone();
    padded.input[0].witness.push([2; 32]);
    assert_eq!(padded.compute_txid(), txid);
    assert_ne!(padded.compute_wtxid(), pair.tx.compute_wtxid());
    assert_ne!(padded.vsize(), pair.tx.vsize());
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.raw_tx_lie.insert(txid, padded.clone()));
    }
    let reads = || pair.a.with(|s| s.raw_tx_calls) + pair.b.with(|s| s.raw_tx_calls);
    let before = reads();
    let (_, response) = rpc(&pair.node, "getmempoolentry", json!([txid.to_string()])).await;
    let entry = &response["result"];
    assert_eq!(entry["wtxid"], pair.tx.compute_wtxid().to_string());
    assert_eq!(entry["weight"], pair.tx.weight().to_wu());
    assert_eq!(entry["vsize"], pair.tx.vsize());
    assert_eq!(entry["ancestorsize"], pair.tx.vsize());
    assert_eq!(entry["descendantsize"], pair.tx.vsize());
    assert_eq!(entry["time"], first_sent);
    assert_eq!(entry["height"], 3);
    assert_eq!(reads(), before + 2, "one sighting and one parent lookup");
    let status = pair.node.status();
    assert_eq!(status["sources"][0]["bad"], false);
    assert_eq!(status["sources"][1]["bad"], false);
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_for_our_broadcast_still_needs_an_explorer_sighting() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let txid = pair.tx.compute_txid();
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.mempool.remove(&txid));
    }
    let (_, response) = rpc(&pair.node, "getmempoolentry", json!([txid.to_string()])).await;
    assert_eq!(response["error"]["code"], -5);
    for source in [&pair.a, &pair.b] {
        assert_eq!(source.with(|s| s.raw_tx_calls), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn getrawtransaction_answers_our_pending_broadcast_from_our_own_bytes() {
    let mut pair = RelayPair::new().await;
    pair.tx.input[0].witness.push([2]);
    pair.send().await;
    let txid = pair.tx.compute_txid();
    let mut swapped = pair.tx.clone();
    swapped.input[0].witness = bitcoin::Witness::from_slice(&[[3]]);
    assert_eq!(swapped.compute_txid(), txid);
    assert_ne!(swapped.compute_wtxid(), pair.tx.compute_wtxid());
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.raw_tx_lie.insert(txid, swapped.clone()));
    }

    let expected = tx_hex(&pair.tx);
    let (_, plain) = rpc(&pair.node, "getrawtransaction", json!([txid.to_string()])).await;
    assert!(plain["result"] == expected);
    for source in [&pair.a, &pair.b] {
        assert_eq!(source.with(|s| s.raw_tx_calls), 0);
    }
    let (_, verbose) = rpc(
        &pair.node,
        "getrawtransaction",
        json!([txid.to_string(), true]),
    )
    .await;
    assert!(verbose["result"]["hex"] == expected);
    assert_eq!(
        verbose["result"]["hash"],
        pair.tx.compute_wtxid().to_string()
    );
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_requires_more_than_an_unconfirmed_status() {
    let pair = RelayPair::new().await;
    pair.a.with(|s| s.unknown_status_404 = true);
    let (status, response) = rpc(
        &pair.node,
        "getmempoolentry",
        json!([pair.tx.compute_txid().to_string()]),
    )
    .await;
    assert_eq!(status, 500);
    assert_eq!(
        response["error"],
        json!({"code": -5, "message": "Transaction not in mempool"})
    );
    assert_eq!(pair.a.with(|s| s.raw_tx_calls), 0);
    assert_eq!(pair.b.with(|s| s.raw_tx_calls), 1);
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_refuses_a_proven_confirmation_despite_a_stale_sighting() {
    let mut blocks = build_chain(3, 1);
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let tip = &blocks[3].header;
    blocks.push(mine(tip, 4, vec![tx.clone()], 2, tip.bits.to_consensus()));
    let a = FakeSource::honest("stale", &blocks);
    let b = FakeSource::honest("current", &blocks);
    // Install the best headers before making the first source stale.
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let txid = tx.compute_txid();
    a.with(|s| {
        s.visible = 3;
        s.mempool.insert(txid, tx);
    });
    let (_, response) = rpc(&node, "getmempoolentry", json!([txid.to_string()])).await;
    assert_eq!(
        response["error"],
        json!({"code": -5, "message": "Transaction not in mempool"})
    );
    assert_eq!(b.with(|s| s.merkle_calls), 1);
    assert_eq!(a.with(|s| s.raw_tx_calls), 0);
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_refuses_mismatched_transaction_bytes() {
    let pair = RelayPair::new().await;
    let txid = pair.tx.compute_txid();
    let mut wrong = pair.tx.clone();
    wrong.output[0].value = bitcoin::Amount::from_sat(1);
    pair.a.with(|s| {
        s.mempool.insert(txid, pair.tx.clone());
        s.raw_tx_override = Some(wrong);
    });
    let (_, response) = rpc(&pair.node, "getmempoolentry", json!([txid.to_string()])).await;
    assert_eq!(response["error"]["code"], -5);
    assert_eq!(pair.a.with(|s| s.raw_tx_calls), 1);
}

#[tokio::test(start_paused = true)]
async fn mempool_entry_bounds_parent_lookups_and_zeros_unknown_fees() {
    let blocks = build_chain(5, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    b.with(|s| s.unknown_status_404 = true);
    let mut tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    tx.input = blocks[1..]
        .iter()
        .map(|block| spend(&block.txdata[0], 0, 4000, 8).input.remove(0))
        .collect();
    for parents in [5, 4] {
        tx.input.truncate(parents);
        let txid = tx.compute_txid();
        a.with(|s| {
            s.raw_tx_calls = 0;
            s.status_calls = 0;
            s.mempool.insert(txid, tx.clone());
        });
        b.with(|s| s.status_calls = 0);
        let (_, response) = rpc(&node, "getmempoolentry", json!([txid.to_string()])).await;
        assert_eq!(response["result"]["bip125-replaceable"], false);
        if parents == 5 {
            assert_eq!(response["result"]["fees"]["base"], 0.0);
            assert_eq!(a.with(|s| s.raw_tx_calls), 1);
        } else {
            assert_eq!(response["result"]["fees"]["base"], 199.99996);
            assert_eq!(a.with(|s| s.raw_tx_calls), 5);
        }
        assert_eq!(a.with(|s| s.status_calls), 1);
        assert_eq!(b.with(|s| s.status_calls), 1);
        assert_eq!(b.with(|s| s.raw_tx_calls), 0);
    }
}

#[tokio::test]
async fn the_http_server_requires_the_cookie_or_rpc_password() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let app = router(
        node,
        Auth {
            cookie_password: "c00k1e".into(),
            user: Some("lnd".into()),
            password: Some("pw".into()),
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/");
    let body = json!({"id": 1, "method": "getblockcount"}).to_string();

    let r = client.post(&url).body(body.clone()).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let r = client
        .post(&url)
        .basic_auth("lnd", Some("wrong"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    for (u, p) in [("__cookie__", "c00k1e"), ("lnd", "pw")] {
        let r = client
            .post(&url)
            .basic_auth(u, Some(p))
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
        assert_eq!(v["result"], 2);
    }
    let r = client
        .get(format!("http://{addr}/status"))
        .basic_auth("lnd", Some("pw"))
        .send()
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["synced"], true);
    assert_eq!(v["healthy_sources"], 2);
    let _ = SourceError::NotFound;
}

#[tokio::test]
async fn deployment_info_says_taproot_like_bitcoin_core() {
    // LND v0.21 refuses a backend unless getdeploymentinfo lists taproot
    // (before Core v31) or a TAPROOT script flag (Core v31 and later).
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a, b], &blocks).await;
    let (status, v) = rpc(&node, "getdeploymentinfo", json!([])).await;
    assert_eq!(status, 200);
    let r = &v["result"];
    assert_eq!(r["deployments"]["taproot"]["active"], true);
    assert_eq!(r["deployments"]["taproot"]["type"], "buried");
    assert_eq!(r["deployments"]["segwit"]["active"], true);
    assert!(
        r["script_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("TAPROOT"))
    );
    assert_eq!(r["height"], 2);
}

/// A node whose checkpoint is block 10 of `blocks`, ticked once.
async fn node_from_block_10(sources: &[Arc<FakeSource>], blocks: &[bitcoin::Block]) -> Arc<Node> {
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks.last().unwrap().header.time) + 60,
    ));
    let dyns: Vec<Arc<dyn Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
    let node = Arc::new(Node::new(
        settings(Some((10, blocks[10].block_hash()))),
        dyns,
        clock,
    ));
    node.start().await.expect("start");
    node.tick().await;
    node
}

#[tokio::test]
async fn old_blocks_below_the_checkpoint_are_answered_when_sources_agree() {
    // LND's wallet searches from block 0 for its birthday, so it asks for
    // heights far below our checkpoint.
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a, b], &blocks).await;
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert_eq!(v["result"], blocks[5].block_hash().to_string());
    let (_, v) = rpc(
        &node,
        "getblockheader",
        json!([blocks[5].block_hash().to_string(), false]),
    )
    .await;
    assert_eq!(v["result"], header_hex(&blocks[5].header));
    let (_, v) = rpc(
        &node,
        "getblockheader",
        json!([blocks[5].block_hash().to_string()]),
    )
    .await;
    assert_eq!(v["result"]["height"], 5);
    assert_eq!(
        v["result"]["confirmations"], 0,
        "cross-checked, not proven: no confirmations claimed"
    );
    // The genesis header is served too.
    let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
    let (_, v) = rpc(
        &node,
        "getblockheader",
        json!([genesis.block_hash().to_string(), false]),
    )
    .await;
    assert_eq!(v["result"], header_hex(&genesis.header));
    // The whole block is served too, proven against that header.
    let hash5 = blocks[5].block_hash().to_string();
    let (_, v) = rpc(&node, "getblock", json!([hash5, 0])).await;
    assert_eq!(
        v["result"],
        bitcoin::consensus::encode::serialize(&blocks[5]).to_lower_hex_string()
    );
    let (_, v) = rpc(&node, "getblock", json!([hash5, 1])).await;
    assert_eq!(v["result"]["height"], 5);
    assert_eq!(v["result"]["nTx"], 1);
    // Above the tip is still out of range.
    let (_, v) = rpc(&node, "getblockhash", json!([21])).await;
    assert_eq!(v["error"]["code"], -8);
}

// Paused time: the missing source is retried after its backoff.
#[tokio::test(start_paused = true)]
async fn old_blocks_fail_closed_when_sources_disagree_or_only_one_answers() {
    let blocks = build_chain(20, 1);
    let other = fork(&blocks, 3, 17, 2);
    let a = FakeSource::honest("a", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let node = node_from_block_10(&[a.clone(), c.clone()], &blocks).await;
    // c now claims a different history below the checkpoint.
    c.with(|s| s.blocks = other.clone());
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert!(v["result"].is_null(), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("disagree"));
    assert!(
        alarm_codes(&node).contains(&"old-block-disagreement".to_string()),
        "the operator is told, not just the log"
    );
    // Back in agreement: answered, and the alarm clears.
    c.with(|s| s.blocks = blocks.clone());
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert_eq!(v["result"], blocks[5].block_hash().to_string());
    assert!(!alarm_codes(&node).contains(&"old-block-disagreement".to_string()));
    // With only one source answering, it won't guess.
    c.with(|s| s.fail = Some(SourceError::Transport("down".into())));
    let (_, v) = rpc(&node, "getblockhash", json!([6])).await;
    assert!(v["result"].is_null(), "{v}");
}

fn calls(s: &FakeSource) -> usize {
    s.with(|st| st.calls)
}

// The live LND rescan on 2026-11-17 stalled for hours because one of the two
// working explorers missed a single old-block lookup and LND never asked
// again. A missed source is now asked once more, after its own backoff.
#[tokio::test(start_paused = true)]
async fn a_missed_old_block_lookup_is_retried_once_after_its_backoff() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    let (a0, b0) = (calls(&a), calls(&b));
    b.with(|s| {
        s.fail_next
            .push_back(SourceError::Transport("circuit closed".into()))
    });
    let started = tokio::time::Instant::now();
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert_eq!(v["result"], blocks[5].block_hash().to_string(), "{v}");
    assert!(
        started.elapsed() >= trust_issues::limits::BACKOFF_START,
        "the retry waited out b's backoff instead of hammering it"
    );
    // b: the miss and the retry. a: its answer and the header.
    assert_eq!(calls(&b) - b0, 2);
    assert_eq!(calls(&a) - a0, 2);
    assert!(!alarm_codes(&node).contains(&"old-block-disagreement".to_string()));
}

#[tokio::test(start_paused = true)]
async fn an_old_block_lookup_is_retried_only_once_then_fails_closed() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    let b0 = calls(&b);
    b.with(|s| {
        for _ in 0..2 {
            s.fail_next
                .push_back(SourceError::Transport("circuit closed".into()));
        }
    });
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert!(v["result"].is_null(), "one answer is never enough: {v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("fewer than two")
    );
    assert_eq!(calls(&b) - b0, 2, "one retry, not a loop");
}

#[tokio::test(start_paused = true)]
async fn a_long_retry_after_is_respected_and_not_waited_out() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    let b0 = calls(&b);
    b.with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(600),
        })
    });
    let started = tokio::time::Instant::now();
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert!(v["result"].is_null(), "{v}");
    assert_eq!(calls(&b) - b0, 1, "no request before its Retry-After");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "a ten-minute wait isn't held inside one RPC call"
    );
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_of_exactly_the_cap_is_waited_out_then_retried() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a, b.clone()], &blocks).await;
    let cap = trust_issues::node::OLD_BLOCK_RETRY_MAX_WAIT;
    b.with(|s| {
        s.fail_next.push_back(SourceError::RateLimited {
            retry_after: Some(cap.as_secs()),
        })
    });
    let started = tokio::time::Instant::now();
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert_eq!(v["result"], blocks[5].block_hash().to_string(), "{v}");
    assert!(started.elapsed() >= cap, "not asked before its Retry-After");
}

#[tokio::test(start_paused = true)]
async fn two_of_four_is_not_a_majority_for_old_blocks() {
    // Two honest sources and two liars on two different histories: a 2-1-1
    // split is a plurality, not a majority, so it's refused.
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let d = FakeSource::honest("d", &blocks);
    let node = node_from_block_10(&[a, b, c.clone(), d.clone()], &blocks).await;
    c.with(|s| s.blocks = fork(&blocks, 3, 17, 2));
    d.with(|s| s.blocks = fork(&blocks, 3, 17, 3));
    // Four lookups start at each of the four rotation points: once with the
    // two honest sources first (they agree; done), three times with a split.
    let mut answered = 0;
    let mut refused = 0;
    for h in 4..8u32 {
        let (_, v) = rpc(&node, "getblockhash", json!([h])).await;
        if v["result"].is_null() {
            assert!(v["error"]["message"].as_str().unwrap().contains("disagree"));
            refused += 1;
        } else {
            assert_eq!(v["result"], blocks[h as usize].block_hash().to_string());
            answered += 1;
        }
    }
    assert_eq!((answered, refused), (1, 3));
}

#[tokio::test(start_paused = true)]
async fn retries_arent_cut_short_while_an_answer_could_still_change_the_outcome() {
    // a and c tell the truth, b and d another history; c and d each miss
    // once. Whatever order the retries come back in, it ends 2-2: refused,
    // never the liars' block on a 2-1 count taken too early.
    let blocks = build_chain(20, 1);
    let other = fork(&blocks, 3, 17, 2);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let d = FakeSource::honest("d", &blocks);
    let node = node_from_block_10(&[a, b.clone(), c.clone(), d.clone()], &blocks).await;
    for s in [&b, &d] {
        s.with(|st| st.blocks = other.clone());
    }
    for h in 4..8u32 {
        for s in [&c, &d] {
            s.with(|st| {
                st.fail_next
                    .push_back(SourceError::Transport("circuit closed".into()))
            });
        }
        let (_, v) = rpc(&node, "getblockhash", json!([h])).await;
        assert!(v["result"].is_null(), "height {h}: {v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("disagree"));
    }
}

#[tokio::test(start_paused = true)]
async fn sources_that_stop_answering_dont_clear_a_disagreement_alarm() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let node = node_from_block_10(&[a.clone(), c.clone()], &blocks).await;
    c.with(|s| s.blocks = fork(&blocks, 3, 17, 2));
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert!(v["result"].is_null(), "{v}");
    assert!(alarm_codes(&node).contains(&"old-block-disagreement".to_string()));
    for s in [&a, &c] {
        s.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    }
    let (_, v) = rpc(&node, "getblockhash", json!([6])).await;
    assert!(v["result"].is_null(), "{v}");
    assert!(
        alarm_codes(&node).contains(&"old-block-disagreement".to_string()),
        "silence isn't agreement"
    );
}

#[tokio::test(start_paused = true)]
async fn not_found_for_an_old_block_is_an_answer_and_not_retried() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    let b0 = calls(&b);
    b.with(|s| s.fail_next.push_back(SourceError::NotFound));
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert!(v["result"].is_null(), "{v}");
    assert_eq!(calls(&b) - b0, 1);
}

#[tokio::test]
async fn old_block_lookups_ask_two_sources_once_even_when_asked_twice_at_once() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone(), c.clone()], &blocks).await;
    let before: usize = [&a, &b, &c].iter().map(|s| s.with(|st| st.calls)).sum();
    let (r1, r2) = tokio::join!(
        rpc(&node, "getblockhash", json!([5])),
        rpc(&node, "getblockhash", json!([5]))
    );
    assert_eq!(r1.1["result"], blocks[5].block_hash().to_string());
    assert_eq!(r2.1["result"], r1.1["result"]);
    let after: usize = [&a, &b, &c].iter().map(|s| s.with(|st| st.calls)).sum();
    // Two hash answers plus one header: the second request waits and reuses it.
    assert_eq!(after - before, 3);
}

#[tokio::test]
async fn a_bad_old_header_marks_its_source_and_the_honest_copy_is_used() {
    let blocks = build_chain(20, 1);
    let liar = FakeSource::honest("liar", &blocks);
    let honest = FakeSource::honest("honest", &blocks);
    let node = node_from_block_10(&[liar.clone(), honest], &blocks).await;
    // The liar agrees on the hash but serves some other header for it.
    liar.with(|s| s.header_lie = Some(blocks[4].header));
    // Sources are asked in rotating order; within a few lookups the liar is
    // the one asked for a header. Every answer is still the true block.
    for h in 5..9u32 {
        let (_, v) = rpc(&node, "getblockhash", json!([h])).await;
        assert_eq!(v["result"], blocks[h as usize].block_hash().to_string());
        if alarm_codes(&node).iter().any(|c| c == "source-bad:liar") {
            return;
        }
    }
    panic!("the liar was never caught serving a bad header");
}

#[tokio::test]
async fn a_lone_dissenter_is_outvoted_for_old_blocks_but_reported() {
    let blocks = build_chain(20, 1);
    let other = fork(&blocks, 3, 17, 2);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    let node = node_from_block_10(&[a, b, c.clone()], &blocks).await;
    c.with(|s| s.blocks = other.clone());
    // Whichever pair is asked first, two honest votes beat one.
    for h in 4..8u32 {
        let (_, v) = rpc(&node, "getblockhash", json!([h])).await;
        assert_eq!(v["result"], blocks[h as usize].block_hash().to_string());
    }
    assert!(alarm_codes(&node).contains(&"old-block-disagreement".to_string()));
}

#[tokio::test]
async fn a_chain_block_offered_as_an_old_one_is_refused() {
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    // Both claim our checkpoint block sits at height 5.
    let mut lie = blocks.clone();
    lie[5] = blocks[10].clone();
    for s in [&a, &b] {
        s.with(|st| st.blocks = lie.clone());
    }
    let (_, v) = rpc(&node, "getblockhash", json!([5])).await;
    assert!(v["result"].is_null(), "{v}");
    // And the real block keeps its real height.
    let (_, v) = rpc(
        &node,
        "getblockheader",
        json!([blocks[10].block_hash().to_string()]),
    )
    .await;
    assert_eq!(v["result"]["height"], 10);
}

#[tokio::test]
async fn the_checkpoints_parent_is_answered_from_the_checkpoint_not_a_vote() {
    // Block 9 is provable: our checkpoint (block 10) names its parent.
    let blocks = build_chain(20, 1);
    let other = fork(&blocks, 8, 12, 2);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    let (_, v) = rpc(&node, "getblockhash", json!([9])).await;
    assert_eq!(v["result"], blocks[9].block_hash().to_string());
    // Its header is fetched by hash for the wallet's next question.
    let (_, v) = rpc(
        &node,
        "getblockheader",
        json!([blocks[9].block_hash().to_string(), false]),
    )
    .await;
    assert_eq!(v["result"], header_hex(&blocks[9].header));
    // Both now agree on a different block 9: not asked, the proven
    // answer stands (c8b7481 voted, then refused the winner).
    let node = node_from_block_10(&[a.clone(), b.clone()], &blocks).await;
    for s in [&a, &b] {
        let mut lie = blocks.clone();
        lie[9] = other[9].clone();
        s.with(|st| st.blocks = lie);
    }
    let (_, v) = rpc(&node, "getblockhash", json!([9])).await;
    assert_eq!(v["result"], blocks[9].block_hash().to_string());
    assert!(
        !alarm_codes(&node)
            .iter()
            .any(|c| c.starts_with("source-bad:") || c == "old-block-disagreement")
    );
}

#[test]
fn amounts_are_written_with_eight_decimals_like_bitcoin_core() {
    // Core Lightning's bcli refuses "0.00001"; Core itself writes "0.00001000".
    let v = json!({
        "mempoolminfee": 0.00001,
        "feerate": 0.0002,
        "size": 3,
        "ratio": 0.5,
        "vout": [{"value": 50, "n": 0}],
        "name": "value",
    });
    assert_eq!(
        to_core_json(&v),
        r#"{"feerate":0.00020000,"mempoolminfee":0.00001000,"name":"value","ratio":0.5,"size":3,"vout":[{"n":0,"value":50.00000000}]}"#
    );
    // And it is still valid JSON that reads back to the same numbers.
    let back: Value = serde_json::from_str(&to_core_json(&v)).unwrap();
    assert_eq!(back["mempoolminfee"], 0.00001);
}

fn unsupported_list(node: &Node) -> Vec<String> {
    node.status()["unsupported_rpc_methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn an_unknown_method_is_listed_once_on_status_and_still_answers_not_found() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    for _ in 0..3 {
        let (status, v) = rpc(&node, "getmempoolinfo_nope", json!([])).await;
        assert_eq!(status, 404);
        assert_eq!(v["error"]["code"], -32601);
    }
    let batch = json!([{"id": 1, "method": "zzz"}, {"id": 2, "method": "aaa"}]);
    process_body(&node, batch.to_string().as_bytes()).await;
    assert_eq!(
        unsupported_list(&node),
        vec!["aaa", "getmempoolinfo_nope", "zzz"],
        "once each, sorted, batches counted per call"
    );
}

#[tokio::test]
async fn known_methods_never_appear_in_the_unsupported_list() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let (status, _) = rpc(&node, "getblockcount", json!([])).await;
    assert_eq!(status, 200);
    assert!(unsupported_list(&node).is_empty());
}

#[tokio::test]
async fn invalid_method_names_share_one_value_free_label_in_status_and_logs() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let sink = LogSink::default();
    let _guard = sink.capture();
    let longest = "a0_b".repeat(8);
    let hex = "0123456789abcdef";
    for method in [
        "",
        "UPPER",
        " leading",
        "trailing ",
        "non_ascii_é",
        "a\nb",
        "user:secret",
        &"x".repeat(33),
        hex,
        &hex.repeat(2),
    ] {
        rpc(&node, method, json!([])).await;
    }
    let short_hex = &hex[..15];
    for method in ["0", short_hex, &longest] {
        rpc(&node, method, json!([])).await;
    }
    assert!(unsupported_list(&node) == ["0", short_hex, "<invalid>", &longest]);
    let text = sink.text();
    assert!(text.contains(&longest) && text.contains("<invalid>"));
    for part in [
        "UPPER",
        "leading",
        "trailing",
        "non_ascii",
        "user:secret",
        &"x".repeat(33),
        hex,
    ] {
        assert!(!text.contains(part));
    }
}

#[tokio::test]
async fn the_unsupported_list_is_capped() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    for i in 0..200 {
        rpc(&node, &format!("nope{i}"), json!([])).await;
    }
    assert_eq!(unsupported_list(&node).len(), 64);
}

#[tokio::test]
async fn params_never_appear_on_status() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    rpc(
        &node,
        "importprivkey",
        json!(["SECRETPARAM123", {"k": "SECRETPARAM456"}]),
    )
    .await;
    let text = node.status().to_string();
    assert!(text.contains("importprivkey"));
    assert!(!text.contains("SECRETPARAM"));
}

// ---------- RPC logging: review fixes ----------

fn big_batch(n: usize, method: &str) -> Vec<u8> {
    let items: Vec<Value> = (0..n)
        .map(|i| json!({"id": i, "method": method, "params": []}))
        .collect();
    Value::Array(items).to_string().into_bytes()
}

#[tokio::test]
async fn an_oversize_batch_gets_one_error_and_nothing_is_processed_or_listed() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let (status, v) = process_body(&node, &big_batch(257, "nope_batch")).await;
    assert_eq!(status, 400);
    assert!(v.is_object(), "one error, not an array of answers: {v}");
    assert_eq!(v["error"]["code"], -32600);
    assert!(unsupported_list(&node).is_empty(), "no item was processed");
    // The largest allowed batch is still answered item by item.
    let (status, v) = process_body(&node, &big_batch(256, "getblockcount")).await;
    assert_eq!(status, 200);
    assert_eq!(v.as_array().unwrap().len(), 256);
}

#[tokio::test]
async fn unsupported_means_not_in_our_list_whatever_the_answer_was() {
    let blocks = build_chain(2, 1);
    // A supported method whose upstream error happens to be -32601 is not "unsupported".
    let a = FakeSource::honest("a", &blocks);
    a.with(|s| {
        s.reject_body = Some(
            "sendrawtransaction RPC error: {\"code\":-32601,\"message\":\"Method not found\"}"
                .into(),
        )
    });
    let (node, _) = started_node(&[a], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let (_, v) = rpc(&node, "sendrawtransaction", json!([tx_hex(&tx)])).await;
    assert_eq!(
        v["error"]["code"], -26,
        "the node chooses the rejection code"
    );
    assert!(unsupported_list(&node).is_empty());

    // An unknown method asked while still warming up (answer -28) is listed.
    let cold = Node::new(
        settings(None),
        vec![FakeSource::honest("a", &blocks) as Arc<dyn Source>],
        Arc::new(ManualClock::new(1)),
    );
    let (_, v) = rpc(&cold, "nope_warmup", json!([])).await;
    assert_eq!(v["error"]["code"], -28);
    assert_eq!(unsupported_list(&cold), vec!["nope_warmup"]);
    // And a supported one asked while warming up is not.
    rpc(&cold, "getblockcount", json!([])).await;
    assert_eq!(unsupported_list(&cold), vec!["nope_warmup"]);
}

#[path = "common/log.rs"]
mod log;
use log::LogSink;

#[tokio::test]
async fn the_log_says_when_an_operator_pauses_or_resumes_a_source() {
    // Call the dispatcher directly to leave out the RPC method debug lines.
    use trust_issues::rpc::dispatch;

    let blocks = build_chain(3, 1);
    let dirty = "ca\n\u{202e}rol";
    let sources = ["alice", dirty, "same", "same"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    let sink = LogSink::default();
    let _guard = sink.capture();
    let pause = dispatch(&node, "pausesource", &json!(["alice", 5]))
        .await
        .unwrap();
    let until = node.now() + 300;
    assert_eq!(pause["paused_until"], until);
    let text = sink.text();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("INFO") && text.contains("source=alice"));
    assert!(text.contains("minutes=5") && text.contains(&format!("paused_until={until}")));

    for was_paused in [true, false] {
        let before = sink.text().len();
        dispatch(&node, "resumesource", &json!(["alice"]))
            .await
            .unwrap();
        let text = sink.text();
        let line = &text[before..];
        assert_eq!(line.lines().count(), 1, "{line}");
        assert!(line.contains("INFO") && line.contains("source=alice"));
        assert!(line.contains(&format!("was_paused={was_paused}")));
    }

    let before = sink.text();
    for params in [
        json!(["NOSUCH-SECRET"]),
        json!(["Alice"]),
        json!(["alice "]),
        json!(["same"]),
        json!(["alice", 1441]),
    ] {
        assert_eq!(
            dispatch(&node, "pausesource", &params)
                .await
                .unwrap_err()
                .code,
            -8
        );
    }
    for name in ["NOSUCH-SECRET", "Alice", "alice ", "same"] {
        assert_eq!(
            dispatch(&node, "resumesource", &json!([name]))
                .await
                .unwrap_err()
                .code,
            -8
        );
    }
    assert_eq!(sink.text(), before);
    assert!(!before.contains("NOSUCH-SECRET"));
    dispatch(&node, "pausesource", &json!([dirty, 1]))
        .await
        .unwrap();
    dispatch(&node, "resumesource", &json!([dirty]))
        .await
        .unwrap();
    let text = sink.text();
    let cleaned = &text[before.len()..];
    assert_eq!(cleaned.lines().count(), 2, "{cleaned}");
    assert!(cleaned.lines().all(|line| line.contains("source=carol")));
    assert!(!cleaned.contains('\u{202e}'));
}

#[tokio::test]
async fn the_log_names_the_method_but_never_the_params() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let sink = LogSink::default();
    let _g = sink.capture();
    rpc(&node, "getblockhash", json!(["SECRETPARAM-1"])).await;
    rpc(&node, "nope_logged", json!({"k": "SECRETPARAM-2"})).await;
    let text = sink.text();
    assert!(
        text.contains("getblockhash"),
        "debug line names the method: {text}"
    );
    assert!(
        text.contains("nope_logged"),
        "warning names the method: {text}"
    );
    assert!(
        !text.contains("SECRETPARAM"),
        "params leaked into the log: {text}"
    );
}

#[tokio::test]
async fn a_full_unsupported_list_warns_once() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let sink = LogSink::default();
    let _g = sink.capture();
    for i in 0..70 {
        rpc(&node, &format!("nope{i}"), json!([])).await;
    }
    assert_eq!(unsupported_list(&node).len(), 64);
    let full = sink
        .text()
        .lines()
        .filter(|l| l.contains("list is full"))
        .count();
    assert_eq!(full, 1, "exactly one warning that the list is full");
}

#[tokio::test]
async fn an_unauthenticated_unknown_method_gets_401_and_is_not_listed() {
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let app = router(
        node.clone(),
        Auth {
            cookie_password: "c00k1e".into(),
            user: Some("lnd".into()),
            password: Some("pw".into()),
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/");
    let body = json!({"id": 1, "method": "nope_unauth"}).to_string();
    let r = client.post(&url).body(body.clone()).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let r = client
        .post(&url)
        .basic_auth("lnd", Some("wrong"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert!(unsupported_list(&node).is_empty());
    // With a login it is listed, so the empty list above means something.
    let r = client
        .post(&url)
        .basic_auth("lnd", Some("pw"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(unsupported_list(&node), vec!["nope_unauth"]);
}

#[test]
fn every_supported_method_is_known_to_the_dispatcher() {
    // One list, used by `help`, by the "unsupported" check and by this test.
    let blocks = build_chain(2, 1);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
        for m in trust_issues::rpc::SUPPORTED {
            let (_, v) = rpc(&node, m, json!([])).await;
            assert_ne!(
                v["error"]["code"], -32601,
                "{m} is listed but not dispatched"
            );
        }
        assert!(unsupported_list(&node).is_empty());
    });
}

#[path = "common/http.rs"]
mod http;

#[tokio::test]
async fn raspiblitz_stop_requires_cookie_and_replies_during_warmup() {
    use axum::body::Body;
    use axum::http::{Request, header};
    use futures::StreamExt;
    use http::{basic, request};
    use tower::ServiceExt;

    let node = Arc::new(Node::new(
        settings(None),
        vec![],
        Arc::new(ManualClock::new(1)),
    ));
    assert!(!node.is_ready());
    let app = router(
        node.clone(),
        Auth {
            cookie_password: "c00k1e".into(),
            user: None,
            password: None,
        },
    );
    let body = r#"{"id":7,"method":"stop"}"#;
    let mut shutdown = std::pin::pin!(node.wait_for_shutdown());
    assert_eq!(request(&app, "/", None, body).await.0.as_u16(), 401);
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert_eq!(
        request(&app, "/", Some(&basic(b"__cookie__:wrong")), body)
            .await
            .0
            .as_u16(),
        401
    );
    assert!(
        futures::poll!(&mut shutdown).is_pending(),
        "a wrong cookie can't stop it"
    );
    // The library entry points refuse stop: only the authenticated server can.
    let (_, refused) = rpc(&node, "stop", json!([])).await;
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("only available")
    );
    assert!(futures::poll!(&mut shutdown).is_pending());
    let request = Request::post("/")
        .header(header::AUTHORIZATION, basic(b"__cookie__:c00k1e"))
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let length: usize = response.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(futures::poll!(&mut shutdown).is_pending());
    let mut stream = response.into_body().into_data_stream();
    let bytes = stream.next().await.unwrap().unwrap();
    assert_eq!(bytes.len(), length, "the stop reply says its length");
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        reply,
        json!({"result": "Bitcoin Core stopping", "error": null, "id": 7})
    );
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(stream.next().await.is_none());
    assert!(futures::poll!(&mut shutdown).is_ready());
    assert!(futures::poll!(std::pin::pin!(node.wait_for_shutdown())).is_ready());
}

#[tokio::test]
async fn raspiblitz_validateaddress_checks_network_checksums_and_scripts() {
    use bitcoin::Network;

    let hash = "0102030405060708090a0b0c0d0e0f1011121314";
    let program = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let signet = [
        "tb1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5r7fxez",
        "tb1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqnfe5xq",
        "tb1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqe7ea7u",
    ];
    let regtest = [
        "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt",
        "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusq7snjn6",
        "bcrt1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusq58nmtx",
    ];
    for (network, addresses, wrong_hrp) in [
        (Network::Signet, signet, regtest[0]),
        (Network::Regtest, regtest, signet[0]),
    ] {
        let node = Node::new(
            trust_issues::node::Settings {
                network,
                ..settings(None)
            },
            vec![],
            Arc::new(ManualClock::new(1)),
        );
        for (address, script, isscript, witness) in [
            (addresses[0], format!("0014{hash}"), false, Some((0, hash))),
            (
                addresses[1],
                format!("0020{program}"),
                true,
                Some((0, program)),
            ),
            (
                addresses[2],
                format!("5120{program}"),
                true,
                Some((1, program)),
            ),
            (
                "mfcHP2WMCVLsVZA8yrovmhMgxNFW9r98xw",
                format!("76a914{hash}88ac"),
                false,
                None,
            ),
            (
                "2MsLZ5FqqYpjM1Q1W4X81zMVZTF9gdbhVwd",
                format!("a914{hash}87"),
                true,
                None,
            ),
        ] {
            let (status, reply) = rpc(&node, "validateaddress", json!([address])).await;
            let mut expected = json!({
                "isvalid": true, "address": address, "scriptPubKey": script,
                "isscript": isscript, "iswitness": witness.is_some(),
            });
            if let Some((version, program)) = witness {
                expected["witness_version"] = json!(version);
                expected["witness_program"] = json!(program);
            }
            assert_eq!(status, 200, "{network} {address}: {reply}");
            assert_eq!(reply["result"], expected, "{network} {address}");
        }
        let wrong_checksum = format!("{}q", &addresses[0][..addresses[0].len() - 1]);
        for address in [
            "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5fcj4z3",
            wrong_hrp,
            "garbage",
            &wrong_checksum,
        ] {
            let (status, reply) = rpc(&node, "validateaddress", json!({"address": address})).await;
            assert_eq!(status, 200, "{network} {address}: {reply}");
            let result = &reply["result"];
            assert_eq!(result["isvalid"], false, "{network} {address}");
            assert!(
                result["error"]
                    .as_str()
                    .is_some_and(|error| !error.is_empty())
            );
            assert_eq!(result["error_locations"], json!([]));
            assert_eq!(result.as_object().unwrap().len(), 3);
        }
        // All-uppercase bech32 is valid and echoed lowercase, like Core.
        let upper = addresses[0].to_uppercase();
        let (_, reply) = rpc(&node, "validateaddress", json!([upper])).await;
        assert_eq!(reply["result"]["isvalid"], true);
        assert_eq!(reply["result"]["address"], addresses[0]);
        // Overlong input is refused without decoding it.
        let long = "1".repeat(1 << 20);
        let (_, reply) = rpc(&node, "validateaddress", json!([long])).await;
        assert_eq!(reply["result"]["isvalid"], false);
        // An unknown witness version: Core gives no isscript field at all.
        let program =
            bitcoin::WitnessProgram::new(bitcoin::WitnessVersion::V2, &[7u8; 32]).unwrap();
        let hrp = if network == Network::Regtest {
            bitcoin::KnownHrp::Regtest
        } else {
            bitcoin::KnownHrp::Testnets
        };
        let v2 = bitcoin::Address::from_witness_program(program, hrp).to_string();
        let (_, reply) = rpc(&node, "validateaddress", json!([v2])).await;
        let result = &reply["result"];
        assert_eq!(result["isvalid"], true, "{result}");
        assert_eq!(result["witness_version"], 2);
        assert!(result.get("isscript").is_none(), "{result}");
    }
}

#[tokio::test]
async fn raspiblitz_getnettotals_has_cores_unlimited_upload_shape() {
    let node = Node::new(
        settings(None),
        vec![],
        Arc::new(ManualClock::new(1_800_000_000)),
    );
    let (status, reply) = rpc(&node, "getnettotals", json!([])).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(
        reply["result"],
        json!({
            "totalbytesrecv": 0,
            "totalbytessent": 0,
            "timemillis": 1_800_000_000_000_u64,
            "uploadtarget": {
                "timeframe": 86400, "target": 0, "target_reached": false,
                "serve_historical_blocks": true, "bytes_left_in_cycle": 0, "time_left_in_cycle": 0,
            },
        })
    );
    let (_, help) = rpc(&node, "help", json!([])).await;
    let help = help["result"].as_str().unwrap();
    for method in ["stop", "validateaddress", "getnettotals"] {
        assert!(help.contains(method), "missing {method} in {help}");
    }
}

#[tokio::test]
async fn basic_auth_matches_only_complete_credential_pairs() {
    use http::{basic, request};
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    for (user, password, enabled) in [
        (Some("client"), Some("p:ass"), true),
        (None, Some("p:ass"), false),
        (Some("client"), None, false),
        (None, None, false),
        (Some("client:p"), Some("ass"), false),
    ] {
        let app = router(
            node.clone(),
            Auth {
                cookie_password: "cookie-fixture".into(),
                user: user.map(str::to_owned),
                password: password.map(str::to_owned),
            },
        );
        for (login, accepted) in [
            ("__cookie__:cookie-fixture", true),
            ("client:p:ass", enabled),
            ("client:p:as", false),
            ("xclient:p:ass", false),
            ("client:cookie-fixture", false),
            ("__cookie__:p:ass", false),
            ("__cookie__:cookie-fixture!", false),
            (":", false),
            ("", false),
        ] {
            let (status, _) = request(&app, "/status", Some(&basic(login.as_bytes())), "").await;
            assert_eq!(status.as_u16(), if accepted { 200 } else { 401 });
        }
    }
}

#[tokio::test(start_paused = true)]
async fn repeated_login_failures_warn_privately_until_a_quiet_minute() {
    use http::{basic, request};
    let blocks = build_chain(2, 1);
    let (node, clock) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    clock.set(0);
    let app = router(
        node,
        Auth {
            cookie_password: "fixture-cookie-private".into(),
            user: None,
            password: None,
        },
    );
    let good = basic(b"__cookie__:fixture-cookie-private");
    let stale = basic(b"fixture-client:fixture-stale-password");
    let other = basic(b"another-client:another-stale-password");
    let body = r#"{"id":1,"method":"getblockcount","params":["fixture-private-body"]}"#;
    let code = "rpc-login-failures";
    let hint = "Repeated RPC login failures. Check for stale client credentials, e.g. restart LND if it was started before Trust Issues changed its cookie.";
    let sink = LogSink::default();
    let _guard = sink.capture();

    for _ in 0..3 {
        for (path, login) in [
            ("/status", Some(stale.as_str())),
            ("/", None),
            ("/", Some("Bearer fixture")),
            ("/", Some("Basic ")),
            ("/", Some("Basic %%%")),
        ] {
            assert_eq!(request(&app, path, login, "").await.0, 401);
        }
    }
    assert!(
        !request(&app, "/status", Some(&good), "")
            .await
            .1
            .to_string()
            .contains(code)
    );
    assert_eq!(request(&app, "/", Some(&stale), body).await.0, 401);
    clock.advance(10);
    assert_eq!(
        request(&app, "/", Some(&other), body).await,
        (axum::http::StatusCode::UNAUTHORIZED, Value::Null)
    );
    assert_eq!(request(&app, "/", Some(&good), body).await.0, 200);
    let (_, before) = request(&app, "/status", Some(&good), "").await;
    assert!(!before.to_string().contains(code));
    clock.advance(10);
    assert_eq!(request(&app, "/", Some(&stale), body).await.0, 401);
    assert_eq!(sink.text().matches(hint).count(), 1);
    clock.advance(3600);
    // More failures from either client during this burst get only one warning.
    assert_eq!(request(&app, "/", Some(&other), body).await.0, 401);
    assert_eq!(request(&app, "/", Some(&good), body).await.0, 200);

    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    // Status polling and anonymous requests cannot extend an active episode.
    assert_eq!(request(&app, "/status", Some(&other), "").await.0, 401);
    assert_eq!(request(&app, "/", None, "").await.0, 401);
    let (status, detail) = request(&app, "/status", Some(&good), "").await;
    assert_eq!(status, 200);
    let alarms: Vec<_> = detail["alarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["code"] == code)
        .collect();
    assert_eq!(alarms.len(), 1);
    assert_eq!(
        alarms[0],
        &json!({"code":code,"level":"warning","message":hint,"since":20})
    );
    let (_, network_info) = request(
        &app,
        "/",
        Some(&good),
        r#"{"id":1,"method":"getnetworkinfo"}"#,
    )
    .await;
    assert!(!network_info.to_string().contains(hint));
    let (status, health) = request(&app, "/health", None, "").await;
    assert_eq!(status, 200);
    assert_eq!(health, json!({"status":"ok","ready":true,"synced":false}));

    clock.set(0);
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let (_, after) = request(&app, "/status", Some(&good), "").await;
    assert!(!after.to_string().contains(code));
    let logs = sink.text();
    assert_eq!(
        logs.lines()
            .filter(|line| line.contains("WARN") && line.contains(hint))
            .count(),
        1
    );
    for secret in [
        "fixture-cookie-private",
        "fixture-client",
        "fixture-stale-password",
        "another-stale-password",
        "fixture-private-body",
        &stale[6..],
        &other[6..],
        &good[6..],
    ] {
        assert!(!logs.contains(secret));
        assert!(!detail.to_string().contains(secret));
    }
    // An old failure outside the rolling window cannot trigger the next alarm.
    assert_eq!(request(&app, "/", Some(&other), "").await.0, 401);
    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    assert_eq!(request(&app, "/", Some(&other), "").await.0, 401);
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    assert_eq!(request(&app, "/", Some(&other), "").await.0, 401);
    let (_, after) = request(&app, "/status", Some(&good), "").await;
    assert!(!after.to_string().contains(code));
    assert_eq!(request(&app, "/", Some(&other), "").await.0, 401);
    let (_, next) = request(&app, "/status", Some(&good), "").await;
    assert!(next.to_string().contains(code));
    assert_eq!(sink.text().matches(hint).count(), 2);
}

impl RelayPair {
    fn delay_posts(&self, accept: u64, refuse: u64) {
        self.a
            .with(|s| s.request_delay = Some(Duration::from_secs(accept)));
        self.b.with(|s| {
            s.request_delay = Some(Duration::from_secs(refuse));
            s.reject_body = Some("min relay fee not met".into());
        });
    }

    async fn hybrid(accept: u64, refuse: u64) -> Self {
        let pair = Self::new().await;
        pair.node
            .enable_broadcast_drains(tokio::runtime::Handle::current());
        pair.delay_posts(accept, refuse);
        pair
    }
}

#[tokio::test(start_paused = true)]
async fn hybrid_watches_at_55_seconds_and_logs_the_late_refusal() {
    let pair = RelayPair::hybrid(1, 90).await;
    let sink = LogSink::default();
    let _guard = sink.capture();
    let start = tokio::time::Instant::now();
    let mut send = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut send).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(&mut send).is_pending());
    assert_eq!(pair.posts(), [1, 0]);
    tokio::time::advance(Duration::from_millis(53_999)).await;
    assert!(futures::poll!(&mut send).is_pending());
    assert!(pair.node.our_mempool().is_empty());
    send.await;
    assert_eq!(start.elapsed(), Duration::from_secs(55));
    assert_eq!(pair.node.our_mempool()[0].0, pair.tx.compute_txid());
    assert_eq!(pair.posts(), [1, 0]);
    // A late answer must leave the newer witness and its first-send time alone.
    let mut correction = pair.tx.clone();
    correction.input[0].witness.push([42]);
    for source in [&pair.a, &pair.b] {
        source.with(|s| s.request_delay = None);
    }
    pair.clock.advance(10);
    pair.node.broadcast(&tx_hex(&correction)).await.unwrap();
    pair.clock.advance(10);
    tokio::time::sleep_until(start + Duration::from_secs(90)).await;
    pair.node.wait_for_broadcast_drains().await;
    assert_eq!(pair.posts(), [2, 2]);
    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert_eq!(saved.pending[0].first_sent, pair.node.now() - 10);
    assert_eq!(
        saved.pending[0].raw,
        bitcoin::consensus::serialize(&correction)
    );
    let log = sink.text();
    assert_eq!(
        log.lines()
            .filter(|l| l.contains("explorer refused broadcast") && l.contains("source=bob"))
            .count(),
        2
    );
    assert!(!log.contains(&tx_hex(&pair.tx)) && !log.contains(&tx_hex(&correction)));
}

#[tokio::test(start_paused = true)]
async fn hybrid_waits_for_fast_sources() {
    let pair = RelayPair::hybrid(1, 4).await;
    let start = tokio::time::Instant::now();
    pair.send().await;
    assert_eq!(start.elapsed(), Duration::from_secs(4));
    assert_eq!(pair.posts(), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn hybrid_a_first_acceptance_at_56_waits_for_every_answer() {
    let pair = RelayPair::hybrid(56, 90).await;
    let start = tokio::time::Instant::now();
    let mut send = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut send).is_pending());
    tokio::time::advance(Duration::from_secs(56)).await;
    assert!(futures::poll!(&mut send).is_pending());
    assert_eq!(pair.posts(), [1, 0]);
    assert!(pair.node.our_mempool().is_empty());
    send.await;
    assert_eq!(start.elapsed(), Duration::from_secs(90));
}

#[tokio::test(start_paused = true)]
async fn hybrid_acceptance_at_the_cutoff_qualifies() {
    let pair = RelayPair::hybrid(55, 90).await;
    let start = tokio::time::Instant::now();
    pair.send().await;
    assert_eq!(start.elapsed(), Duration::from_secs(55));
}

#[tokio::test(start_paused = true)]
async fn hybrid_a_late_waiter_uses_the_shared_completion_time() {
    let pair = RelayPair::hybrid(54, 90).await;
    let mut sender = std::pin::pin!(pair.send());
    let mut waiter = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut sender).is_pending());
    assert!(futures::poll!(&mut waiter).is_pending());
    tokio::time::advance(Duration::from_secs(54)).await;
    assert!(futures::poll!(&mut sender).is_pending());
    assert_eq!(pair.posts(), [1, 0]);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(futures::poll!(&mut waiter).is_ready());
    sender.await;
    tokio::time::advance(Duration::from_secs(34)).await;
    pair.node.wait_for_broadcast_drains().await;
    assert_eq!(pair.posts(), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn hybrid_waiter_sees_the_recorded_acceptance_before_the_first_waiter_runs() {
    let pair = RelayPair::hybrid(54, 90).await;
    let mut sender = std::pin::pin!(pair.send());
    let mut waiter_a = std::pin::pin!(pair.send());
    let mut waiter_b = std::pin::pin!(pair.send());
    assert!(futures::poll!(&mut sender).is_pending());
    assert!(futures::poll!(&mut waiter_a).is_pending());
    assert!(futures::poll!(&mut waiter_b).is_pending());
    tokio::time::advance(Duration::from_secs(54)).await;
    assert!(futures::poll!(&mut sender).is_pending());
    assert_eq!(pair.posts(), [1, 0]);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(futures::poll!(&mut waiter_b).is_ready());
    assert!(futures::poll!(&mut waiter_a).is_ready());
    assert!(futures::poll!(&mut sender).is_ready());
    assert_eq!(pair.posts(), [1, 0]);
    tokio::time::advance(Duration::from_secs(34)).await;
    pair.node.wait_for_broadcast_drains().await;
    assert_eq!(pair.posts(), [1, 1]);
}

#[tokio::test(start_paused = true)]
async fn hybrid_a_disqualified_acceptance_at_the_cutoff_cannot_start_a_watch() {
    let pair = RelayPair::hybrid(1, 90).await;
    let hex = tx_hex(&pair.tx);
    let mut send = std::pin::pin!(pair.node.broadcast(&hex));
    assert!(futures::poll!(&mut send).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(&mut send).is_pending());
    pair.a.with(|s| {
        s.request_delay = None;
        s.tamper_blocks = true;
    });
    pair.b.with(|s| {
        s.request_delay = None;
        s.fail = Some(SourceError::NotFound);
    });
    let _ = pair
        .node
        .get_block(pair.node.with_chain(|c| c.tip_hash()))
        .await;
    assert!(has_alarm(&pair.node, "source-bad:alice"));
    pair.b.with(|s| s.fail = None);
    tokio::time::advance(Duration::from_secs(54)).await;
    assert!(futures::poll!(&mut send).is_pending());
    assert_eq!(send.await.unwrap_err().code, -26);
    assert!(pair.node.our_mempool().is_empty());
}

#[tokio::test(start_paused = true)]
async fn hybrid_64_callers_share_posts_and_only_16_drain() {
    let pair = RelayPair::hybrid(1, 90).await;
    let start = tokio::time::Instant::now();
    let times = futures::future::join_all((0..64).map(|_| async {
        pair.send().await;
        start.elapsed()
    }))
    .await;
    assert_eq!(
        times
            .iter()
            .filter(|&&t| t == Duration::from_secs(55))
            .count(),
        16
    );
    assert_eq!(
        times
            .iter()
            .filter(|&&t| t == Duration::from_secs(90))
            .count(),
        48
    );
    assert_eq!(pair.posts(), [1, 1]);
}

#[test]
fn hybrid_requires_permission_and_the_same_runtime() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    };
    let server = runtime();
    let other = runtime();
    for enabled in [false, true] {
        let pair = server.block_on(RelayPair::new());
        if enabled {
            pair.node.enable_broadcast_drains(server.handle().clone());
        }
        pair.delay_posts(1, 90);
        (if enabled { &other } else { &server }).block_on(async {
            let start = tokio::time::Instant::now();
            pair.send().await;
            assert_eq!(start.elapsed(), Duration::from_secs(90));
        });
        for source in [&pair.a, &pair.b] {
            source.with(|s| s.request_delay = None);
        }
        futures::executor::block_on(pair.send());
        assert_eq!(pair.posts(), [2, 2]);
    }
}

#[tokio::test]
async fn raspiblitz_stop_in_a_batch_answers_everything_before_shutting_down() {
    use axum::body::Body;
    use axum::http::{Request, header};
    use futures::StreamExt;
    use http::basic;
    use tower::ServiceExt;

    let node = Arc::new(Node::new(
        settings(None),
        vec![],
        Arc::new(ManualClock::new(1)),
    ));
    let app = router(
        node.clone(),
        Auth {
            cookie_password: "c00k1e".into(),
            user: None,
            password: None,
        },
    );
    let mut shutdown = std::pin::pin!(node.wait_for_shutdown());
    let request = Request::post("/")
        .header(header::AUTHORIZATION, basic(b"__cookie__:c00k1e"))
        .body(Body::from(
            r#"[{"id":1,"method":"stop"},{"id":2,"method":"uptime"}]"#,
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert!(futures::poll!(&mut shutdown).is_pending());
    let mut stream = response.into_body().into_data_stream();
    let reply: Value = serde_json::from_slice(&stream.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(reply[0]["result"], "Bitcoin Core stopping");
    assert_eq!(reply[1]["id"], 2);
    assert!(
        reply[1]["result"].is_u64(),
        "the sibling call is answered too"
    );
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(stream.next().await.is_none());
    assert!(futures::poll!(&mut shutdown).is_ready());
}

#[tokio::test(start_paused = true)]
async fn a_short_drop_recovers_before_the_alarm_with_minute_checks() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let code = format!("broadcast-not-seen:{}", pair.tx.compute_txid());
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(!has_alarm(&pair.node, &code));
    // Bob loses it and refuses two re-sends, then takes the third: the node
    // must keep looking every minute, so the drop clears before five minutes.
    pair.b.with(|s| {
        s.mempool.clear();
        s.reject_body = Some("refused".into());
    });
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    pair.b.with(|s| s.reject_body = None);
    for _ in 0..5 {
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        pair.node.recheck_broadcasts().await;
        assert!(!has_alarm(&pair.node, &code), "recovered within the window");
    }
}

#[tokio::test(start_paused = true)]
async fn garbled_raw_reads_dont_hide_a_dropped_broadcast_forever() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let code = format!("broadcast-not-seen:{}", pair.tx.compute_txid());
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    for s in [&pair.a, &pair.b] {
        s.with(|st| st.raw_tx_fail = Some(SourceError::Invalid("not hex".into())));
    }
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    for _ in 0..BROADCAST_ALARM_SECS / BROADCAST_FIRST_CHECK_SECS {
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        pair.node.recheck_broadcasts().await;
    }
    assert!(
        has_alarm(&pair.node, &code),
        "garbled bytes aren't our transaction"
    );
}

#[tokio::test(start_paused = true)]
async fn a_refused_raw_read_says_nothing_either_way_like_any_status_below_500() {
    // This pins today's behaviour. A refused status below 500 is treated
    // like a 400. The follow-up is tracked separately.
    let check = async |status| {
        let pair = RelayPair::new().await;
        pair.send().await;
        let code = format!("broadcast-not-seen:{}", pair.tx.compute_txid());
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        pair.node.recheck_broadcasts().await;
        for source in [&pair.a, &pair.b] {
            source.with(|s| {
                s.raw_tx_fail = Some(SourceError::Http {
                    status,
                    body: String::new(),
                });
            });
        }
        pair.clock.advance(BROADCAST_RECHECK_SECS);
        pair.node.recheck_broadcasts().await;
        for _ in 0..BROADCAST_ALARM_SECS / BROADCAST_FIRST_CHECK_SECS {
            pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
            pair.node.recheck_broadcasts().await;
        }
        assert!(!has_alarm(&pair.node, &code), "HTTP {status}");
        let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
        assert_eq!(saved.pending[0].checks, 1, "only the first check counted");
        [&pair.a, &pair.b].map(|source| source.with(|s| s.raw_tx_calls))
    };
    let reads = check(206).await;
    assert_eq!(reads, check(400).await);
    assert!(reads.into_iter().all(|n| n > 1), "both raw reads retried");
}

#[tokio::test(start_paused = true)]
async fn a_status_5xx_round_is_unknown_not_a_drop() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let code = format!("broadcast-not-seen:{}", pair.tx.compute_txid());
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    for s in [&pair.a, &pair.b] {
        s.with(|st| {
            st.fail_next.push_back(SourceError::Http {
                status: 503,
                body: "busy".into(),
            })
        });
    }
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    pair.clock.advance(BROADCAST_ALARM_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(
        !has_alarm(&pair.node, &code),
        "a 5xx says nothing about the tx"
    );
}

#[tokio::test(start_paused = true)]
async fn a_reorg_long_after_confirmation_doesnt_raise_an_instant_alarm() {
    let branch = build_chain(6, 1);
    let tx = spend(&branch[1].txdata[0], 0, 4000, 8);
    let mut old = branch[..=3].to_vec();
    old.push(mine(&old[3].header, 4, vec![tx.clone()], 2, REGTEST_BITS));
    let a = FakeSource::honest("a", &old);
    let b = FakeSource::honest("b", &old);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &old).await;
    let txid = node.broadcast(&tx_hex(&tx)).await.unwrap();
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(
        node.status()["pending_broadcasts"],
        json!([]),
        "proven mined"
    );
    clock.advance(4 * BROADCAST_ALARM_SECS);
    for s in [&a, &b] {
        s.set_chain(&branch);
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), branch[6].block_hash());
    assert!(
        !has_alarm(&node, &format!("broadcast-not-seen:{txid}")),
        "the clock starts again at the reorg"
    );
}

#[tokio::test(start_paused = true)]
async fn a_client_hanging_up_doesnt_stop_the_broadcast_or_its_watch() {
    let pair = RelayPair::new().await;
    pair.node
        .enable_broadcast_drains(tokio::runtime::Handle::current());
    pair.a
        .with(|s| s.request_delay = Some(Duration::from_secs(1)));
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(10)));
    // LDK Node gives a broadcast 5 seconds, and the RPC server drops the call
    // when the client hangs up.
    let call = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(&pair.tx)]));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .is_err()
    );
    assert_eq!(pair.posts(), [1, 0]);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(pair.posts(), [1, 1], "the slow explorer still got it");
    assert_eq!(
        pair.node.our_mempool(),
        vec![(pair.tx.compute_txid(), tx_hex(&pair.tx).len() / 2)],
        "and it's watched"
    );
}

#[tokio::test(start_paused = true)]
async fn a_broadcast_spent_by_a_confirmed_conflict_is_retired_quietly() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let original = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&original)).await.unwrap();
    let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![conflict.clone()], 1, REGTEST_BITS));
    for s in [&a, &b] {
        s.with(|st| {
            st.blocks = blocks.clone();
            st.visible = 4;
            st.mempool.clear();
            st.unknown_status_404 = true;
            st.reject_body = Some(
                r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#
                    .into(),
            );
        });
    }
    node.tick().await;
    let sink = LogSink::default();
    let _guard = sink.capture();
    // Esplora sends each POST on a circuit of its own, but the fake counts
    // POSTs with its polling calls: leave them out.
    let polled = || a.with(|s| s.calls - s.isolated_calls - s.received.len());
    let before = polled();
    for _ in 0..6 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert!(!has_alarm(&node, "broadcast-"), "{:?}", alarm_codes(&node));
    assert!(node.our_mempool().is_empty());
    assert_eq!(
        node.our_spender_of(blocks[1].txdata[0].compute_txid(), 0),
        None
    );
    let posts = a.with(|s| s.received.len());
    assert_eq!(posts, 2, "one refused re-send proves the conflict");
    clock.advance(BROADCAST_RECHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(a.with(|s| s.received.len()), posts);
    assert_eq!(
        polled(),
        before,
        "the conflict lookups stay off the polling circuit"
    );
    let log = sink.text();
    assert!(log.lines().any(|l| l.contains(&txid.to_string())
        && l.contains(&conflict.compute_txid().to_string())
        && l.contains("replaced or double-spent")));
}

#[tokio::test(start_paused = true)]
async fn a_conflict_that_is_only_in_a_mempool_doesnt_retire_a_broadcast() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let original = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&original)).await.unwrap();
    // Someone else's spend of the same output, unconfirmed: it could still
    // lose, so we keep following ours.
    let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
    for s in [&a, &b] {
        s.with(|st| {
            st.mempool.clear();
            st.mempool.insert(conflict.compute_txid(), conflict.clone());
            st.unknown_status_404 = true;
            st.reject_body = Some("txn-mempool-conflict".into());
        });
    }
    for _ in 0..6 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert_eq!(node.our_mempool()[0].0, txid);
    assert!(has_alarm(&node, &format!("broadcast-not-seen:{txid}")));
}

#[tokio::test(start_paused = true)]
async fn our_own_replacement_quiets_the_original_until_it_confirms() {
    let mut blocks = build_chain(3, 1);
    let pair = RelayPair::new().await;
    pair.send().await;
    let original = pair.tx.compute_txid();
    let mut replacement = pair.tx.clone();
    replacement.output[0].value = bitcoin::Amount::from_sat(3000);
    let (_, v) = rpc(
        &pair.node,
        "sendrawtransaction",
        json!([tx_hex(&replacement)]),
    )
    .await;
    assert_eq!(v["result"], replacement.compute_txid().to_string());
    assert_eq!(
        pair.node
            .our_mempool()
            .into_iter()
            .map(|(t, _)| t)
            .collect::<Vec<_>>(),
        vec![replacement.compute_txid()]
    );
    let prev = pair.tx.input[0].previous_output;
    assert_eq!(
        pair.node.our_spender_of(prev.txid, prev.vout),
        Some(replacement.compute_txid())
    );
    // The explorers replaced it too, and refuse the original from now on.
    for s in [&pair.a, &pair.b] {
        s.with(|st| {
            st.mempool.remove(&original);
            st.unknown_status_404 = true;
            st.reject_body = Some("txn-mempool-conflict".into());
        });
    }
    let posts = pair.posts();
    for _ in 0..6 {
        pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
        pair.node.recheck_broadcasts().await;
    }
    // Still offered to explorers that dropped it (one could have refused
    // the replacement), but without the not-seen alarm.
    assert!(pair.posts()[0] > posts[0]);
    assert!(
        !has_alarm(&pair.node, "broadcast-"),
        "{:?}",
        alarm_codes(&pair.node)
    );
    // Once the replacement confirms, the original is let go.
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![replacement.clone()], 1, REGTEST_BITS));
    for s in [&pair.a, &pair.b] {
        s.set_chain(&blocks);
        s.with(|st| st.mempool.clear());
    }
    pair.node.tick().await;
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(pair.node.our_mempool().is_empty());
    let posts = pair.posts();
    pair.clock.advance(BROADCAST_RECHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert_eq!(pair.posts(), posts, "no more re-sends of the replaced one");
    assert!(
        !has_alarm(&pair.node, "broadcast-"),
        "{:?}",
        alarm_codes(&pair.node)
    );
}

#[tokio::test(start_paused = true)]
async fn broadcast_follow_ups_use_isolated_circuits() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let polled = pair.a.with(|s| s.calls - s.isolated_calls);
    let sessions = pair.a.with(|s| s.history_isolations);
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(pair.a.with(|s| s.status_calls) > 0);
    assert!(pair.a.with(|s| s.raw_tx_calls) > 0);
    assert_eq!(pair.a.with(|s| s.history_isolations), sessions + 1);
    assert_eq!(
        pair.a.with(|s| s.calls - s.isolated_calls),
        polled,
        "the follow-up never used the polling circuit"
    );
}

#[tokio::test(start_paused = true)]
async fn a_parent_and_child_sent_one_by_one_are_both_resent_to_a_source_that_dropped_them() {
    // Zeus (LDK Node) and Core Lightning send an anchor CPFP as two
    // sendrawtransaction calls, parent first.
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    // Checks run in txid order. With the child first, explorer a gets the
    // child's re-send before the parent's and refuses it as an orphan.
    let (parent, child) = (0..)
        .map(|k| {
            let parent = spend(&blocks[1].txdata[0], 0, 40_000 - k, 8);
            let child = spend(&parent, 0, 30_000, 9);
            (parent, child)
        })
        .find(|(parent, child)| child.compute_txid() < parent.compute_txid())
        .unwrap();
    node.broadcast(&tx_hex(&parent)).await.unwrap();
    node.broadcast(&tx_hex(&child)).await.unwrap();
    // Explorer a forgets the parent, and the child goes with it.
    for s in [&a, &b] {
        s.with(|st| {
            st.refuse_orphans = true;
            st.unknown_status_404 = true;
        });
    }
    a.with(|st| st.mempool.clear());
    for _ in 0..(BROADCAST_ALARM_SECS / BROADCAST_FIRST_CHECK_SECS) {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    for tx in [&parent, &child] {
        assert!(a.with(|st| st.mempool.contains_key(&tx.compute_txid())));
        assert!(b.with(|st| st.mempool.contains_key(&tx.compute_txid())));
    }
    let child_posts = a.with(|st| st.received.iter().filter(|h| **h == tx_hex(&child)).count());
    assert_eq!(child_posts, 3, "sent, refused as an orphan, then taken");
    assert_eq!(node.our_mempool().len(), 2);
    assert!(!has_alarm(&node, "broadcast-"), "{:?}", alarm_codes(&node));
}

#[tokio::test(start_paused = true)]
async fn a_follow_up_circuit_doesnt_count_toward_the_polling_circuits_health() {
    let pair = RelayPair::new().await;
    pair.send().await;
    let alice = |node: &Node| node.status()["sources"][0].clone();
    let before = alice(&pair.node);
    let ok_secs_ago = before["last_ok_secs_ago"].as_u64().unwrap();
    // The follow-up's own circuit can't be built.
    pair.a.with(|s| {
        s.fail_next
            .push_back(SourceError::Transport("circuit failed".into()))
    });
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(pair.a.with(|s| s.fail_next.is_empty()), "the follow-up ran");
    let after = alice(&pair.node);
    assert_eq!(after["cooling"], false);
    assert_eq!(after["last_error"], before["last_error"]);
    // And one that works says nothing about the polling circuit either.
    let reads = pair.a.with(|s| s.status_calls);
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(pair.a.with(|s| s.status_calls) > reads);
    assert_eq!(
        alice(&pair.node)["last_ok_secs_ago"],
        ok_secs_ago + 2 * BROADCAST_FIRST_CHECK_SECS
    );
}

#[tokio::test(start_paused = true)]
async fn a_newer_send_only_one_explorer_took_doesnt_drop_the_older_one() {
    let pair = RelayPair::new().await;
    let refuse =
        |s: &FakeSource, why: Option<&str>| s.with(|st| st.reject_body = why.map(Into::into));
    // Only bob takes the first version.
    refuse(&pair.a, Some("mempool min fee not met"));
    pair.send().await;
    refuse(&pair.a, None);
    // Bob refuses the bump under his replacement rules; alice, who never
    // saw the first version, takes it.
    let mut bump = pair.tx.clone();
    bump.output[0].value = bitcoin::Amount::from_sat(3990);
    refuse(&pair.b, Some("insufficient fee"));
    let (_, v) = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(&bump)])).await;
    assert_eq!(v["result"], bump.compute_txid().to_string());
    refuse(&pair.b, None);
    // Bob later drops the first version. He still gets it back.
    let first = pair.tx.compute_txid();
    pair.b.with(|st| st.mempool.remove(&first));
    for s in [&pair.a, &pair.b] {
        s.with(|st| st.unknown_status_404 = true);
    }
    pair.clock.advance(BROADCAST_FIRST_CHECK_SECS);
    pair.node.recheck_broadcasts().await;
    assert!(pair.b.with(|st| st.mempool.contains_key(&first)));
}

#[tokio::test(start_paused = true)]
async fn conflict_lookups_need_a_missing_inputs_refusal_and_run_once_per_block() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    // A sweep of twenty outputs, and someone else's unconfirmed spend of one.
    let funding = &blocks[1].txdata[0];
    let mut sweep = spend(funding, 0, 4000, 8);
    let input = sweep.input[0].clone();
    sweep.input = (0..20)
        .map(|vout| {
            let mut input = input.clone();
            input.previous_output.vout = vout;
            input
        })
        .collect();
    let txid = node.broadcast(&tx_hex(&sweep)).await.unwrap();
    let conflict = spend(funding, 0, 3000, 9);
    for s in [&a, &b] {
        s.with(|st| {
            st.mempool.clear();
            st.mempool.insert(conflict.compute_txid(), conflict.clone());
            st.unknown_status_404 = true;
            st.reject_body = Some("txn-mempool-conflict".into());
        });
    }
    let lookups = || a.with(|s| s.outspend_calls);
    for _ in 0..6 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert_eq!(
        lookups(),
        0,
        "a fee or mempool refusal can't mean a mined conflict"
    );
    // "Missing or spent inputs" can: look once, then not again until a new block.
    for s in [&a, &b] {
        s.with(|st| {
            st.reject_body = Some(
                r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#
                    .into(),
            );
        });
    }
    // A few at a time, so the polling keeps its budget.
    clock.advance(BROADCAST_RECHECK_SECS);
    node.recheck_broadcasts().await;
    assert!((1..20).contains(&lookups()), "{}", lookups());
    for _ in 0..3 {
        clock.advance(BROADCAST_RECHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert_eq!(lookups(), 20, "every input once");
    clock.advance(BROADCAST_RECHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(lookups(), 20, "nothing new to find on the same tip");
    assert!(has_alarm(&node, &format!("broadcast-not-seen:{txid}")));
}

#[tokio::test(start_paused = true)]
async fn a_reorg_that_drops_the_conflict_brings_the_broadcast_back() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let original = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&original)).await.unwrap();
    let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![conflict], 1, REGTEST_BITS));
    for s in [&a, &b] {
        s.set_chain(&blocks);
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
    for _ in 0..6 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert!(node.our_mempool().is_empty(), "retired");
    // A longer branch from height 3 without the conflict: ours is valid again.
    let other = fork(&blocks, 3, 2, 2);
    for s in [&a, &b] {
        s.set_chain(&other);
        s.with(|st| st.reject_body = None);
    }
    node.tick().await;
    node.recheck_broadcasts().await;
    assert_eq!(
        node.our_mempool(),
        vec![(txid, tx_hex(&original).len() / 2)]
    );
    assert!(a.with(|st| st.mempool.contains_key(&txid)), "re-sent");
}

#[tokio::test(start_paused = true)]
async fn shutdown_waits_for_a_hung_up_send_past_the_drain_cap() {
    let pair = RelayPair::new().await;
    pair.node
        .enable_broadcast_drains(tokio::runtime::Handle::current());
    let blocks = build_chain(3, 1);
    let txs: Vec<_> = (0..17)
        .map(|k| spend(&blocks[1].txdata[0], 0, 4000 - k, 8))
        .collect();
    let hang_up = |tx: &bitcoin::Transaction| {
        let call = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(tx)]));
        tokio::time::timeout(Duration::from_secs(3), call)
    };
    // Sixteen callers hang up while bob is slow, and fill every drain (16).
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(10)));
    for r in futures::future::join_all(txs[..16].iter().map(hang_up)).await {
        assert!(r.is_err());
    }
    // The seventeenth finds none free, and bob is slower still.
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(20)));
    assert!(hang_up(&txs[16]).await.is_err());
    pair.node.wait_for_broadcast_drains().await;
    let last = txs[16].compute_txid();
    assert!(pair.b.with(|s| s.mempool.contains_key(&last)), "bob got it");
    assert!(
        pair.node.our_mempool().iter().any(|(t, _)| *t == last),
        "and it's watched"
    );
}

const MISSING_INPUTS: &str =
    r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#;

#[tokio::test(start_paused = true)]
async fn conflict_lookups_are_capped_per_check() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    // A 500-input sweep whose parent the explorers evicted: every re-send is
    // refused for missing inputs, and nobody else spent them.
    let funding = &blocks[1].txdata[0];
    let mut sweep = spend(funding, 0, 4000, 8);
    let input = sweep.input[0].clone();
    sweep.input = (0..500)
        .map(|vout| {
            let mut input = input.clone();
            input.previous_output.vout = vout;
            input
        })
        .collect();
    node.broadcast(&tx_hex(&sweep)).await.unwrap();
    for s in [&a, &b] {
        s.with(|st| {
            st.mempool.clear();
            st.unknown_status_404 = true;
            st.reject_body = Some(MISSING_INPUTS.into());
        });
    }
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    let started = tokio::time::Instant::now();
    node.recheck_broadcasts().await;
    let lookups = a.with(|s| s.outspend_calls);
    assert!((1..=8).contains(&lookups), "{lookups} lookups in one check");
    // At 2 requests a second, 500 lookups would hold the source's budget for
    // minutes, and its tip polling with it.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// Explorer a holds our transaction; b has dropped it, refuses it back for
/// missing inputs, and lies about who spent our input (`lie`). Nothing it
/// says may retire the broadcast.
async fn a_liar_cant_retire(lie: impl FnOnce(&FakeSource, &[bitcoin::Block], bitcoin::OutPoint)) {
    let blocks = build_chain(4, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let ours = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let txid = node.broadcast(&tx_hex(&ours)).await.unwrap();
    b.with(|st| {
        st.mempool.remove(&txid);
        st.unknown_status_404 = true;
        st.reject_body = Some(MISSING_INPUTS.into());
    });
    lie(&b, &blocks, ours.input[0].previous_output);
    for _ in 0..6 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert!(b.with(|s| s.outspend_calls) > 0, "the conflict lookup ran");
    assert_eq!(node.our_mempool(), vec![(txid, tx_hex(&ours).len() / 2)]);
    assert!(
        has_alarm(&node, &format!("broadcast-not-seen:{txid}")),
        "{:?}",
        alarm_codes(&node)
    );
}

fn claim_spent_by(liar: &FakeSource, input: bitcoin::OutPoint, spender: bitcoin::Txid) {
    use trust_issues::source::Outspend;
    liar.with(|st| {
        st.outspend_lie.insert(
            (input.txid, input.vout),
            Outspend {
                spent: true,
                txid: Some(spender),
                vin: Some(0),
            },
        )
    });
}

#[tokio::test(start_paused = true)]
async fn a_liar_cant_retire_a_broadcast_with_a_proof_that_doesnt_check_out() {
    use trust_issues::source::{MerkleProof, TxStatus};
    a_liar_cant_retire(|liar, blocks, input| {
        // A real spend of our input, "confirmed" in our tip block, with that
        // block's coinbase proof passed off as its own.
        let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
        assert_eq!(conflict.input[0].previous_output, input);
        let spender = conflict.compute_txid();
        claim_spent_by(liar, input, spender);
        liar.with(|st| {
            st.status_lie.insert(
                spender,
                TxStatus {
                    confirmed: true,
                    block_height: Some(4),
                    block_hash: Some(blocks[4].block_hash()),
                },
            );
            st.raw_tx_lie.insert(spender, conflict);
            st.merkle_lie.insert(
                spender,
                MerkleProof {
                    block_height: 4,
                    merkle: merkle_branch(&blocks[4], 0),
                    pos: 0,
                },
            );
        });
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_liar_cant_retire_a_broadcast_with_a_mined_transaction_that_doesnt_spend_its_input() {
    a_liar_cant_retire(|liar, blocks, input| {
        // Really mined in our tip block, with a valid proof, but it spends
        // nothing of ours.
        claim_spent_by(liar, input, blocks[4].txdata[0].compute_txid());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_liar_cant_retire_a_broadcast_with_a_block_off_our_chain() {
    use trust_issues::source::{MerkleProof, TxStatus};
    a_liar_cant_retire(|liar, blocks, input| {
        // A real spend of our input with a valid proof, but in a block at
        // our tip's height that isn't on our chain.
        let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
        assert_eq!(conflict.input[0].previous_output, input);
        let stale = mine(
            &blocks[3].header,
            4,
            vec![conflict.clone()],
            2,
            REGTEST_BITS,
        );
        let spender = conflict.compute_txid();
        claim_spent_by(liar, input, spender);
        liar.with(|st| {
            st.status_lie.insert(
                spender,
                TxStatus {
                    confirmed: true,
                    block_height: Some(4),
                    block_hash: Some(stale.block_hash()),
                },
            );
            st.raw_tx_lie.insert(spender, conflict);
            st.merkle_lie.insert(
                spender,
                MerkleProof {
                    block_height: 4,
                    merkle: merkle_branch(&stale, 1),
                    pos: 1,
                },
            );
        });
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_hung_up_send_is_watched_as_soon_as_one_explorer_takes_it() {
    let pair = RelayPair::new().await;
    pair.node
        .enable_broadcast_drains(tokio::runtime::Handle::current());
    pair.a
        .with(|s| s.request_delay = Some(Duration::from_secs(1)));
    // Esplora gives a POST 90 seconds.
    pair.b
        .with(|s| s.request_delay = Some(Duration::from_secs(90)));
    let call = rpc(&pair.node, "sendrawtransaction", json!([tx_hex(&pair.tx)]));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(pair.posts(), [1, 0], "bob is still answering");
    let txid = pair.tx.compute_txid();
    assert_eq!(
        pair.node.our_mempool(),
        vec![(txid, tx_hex(&pair.tx).len() / 2)],
        "alice took it, so it's watched already"
    );
    let saved = trust_issues::state::decode(&pair.node.save_state().unwrap()).unwrap();
    assert_eq!(saved.pending[0].txid, txid, "and a shutdown now saves it");
    pair.node.wait_for_broadcast_drains().await;
    assert_eq!(pair.node.our_mempool().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_replaced_parents_child_is_quiet_too() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let parent = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let child = spend(&parent, 0, 3000, 9);
    let mut replacement = parent.clone();
    replacement.output[0].value = bitcoin::Amount::from_sat(3900);
    for tx in [&parent, &child, &replacement] {
        node.broadcast(&tx_hex(tx)).await.unwrap();
    }
    // The explorers replaced the parent, and its child went with it.
    for s in [&a, &b] {
        s.with(|st| {
            st.mempool.remove(&parent.compute_txid());
            st.mempool.remove(&child.compute_txid());
            st.unknown_status_404 = true;
            st.reject_body = Some("txn-mempool-conflict".into());
        });
    }
    for _ in 0..6 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert_eq!(
        node.our_mempool()
            .into_iter()
            .map(|(t, _)| t)
            .collect::<Vec<_>>(),
        vec![replacement.compute_txid()]
    );
    assert_eq!(node.our_spender_of(parent.compute_txid(), 0), None);
    assert!(!has_alarm(&node, "broadcast-"), "{:?}", alarm_codes(&node));
}

#[tokio::test(start_paused = true)]
async fn a_failed_conflict_lookup_is_retried_on_the_same_tip() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let original = spend(&blocks[1].txdata[0], 0, 4000, 8);
    node.broadcast(&tx_hex(&original)).await.unwrap();
    let conflict = spend(&blocks[1].txdata[0], 0, 3000, 9);
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![conflict], 1, REGTEST_BITS));
    for s in [&a, &b] {
        s.set_chain(&blocks);
        s.with(|st| {
            st.mempool.clear();
            st.unknown_status_404 = true;
            st.reject_body = Some(MISSING_INPUTS.into());
        });
    }
    node.tick().await;
    // The first lookup's circuit fails on both explorers.
    for s in [&a, &b] {
        s.with(|st| st.outspend_failures = 1);
    }
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert_eq!(node.our_mempool().len(), 1, "not proven yet");
    // No new block, but the lookup never got an answer: try it again.
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty(), "retired");
    for _ in 0..5 {
        clock.advance(BROADCAST_FIRST_CHECK_SECS);
        node.recheck_broadcasts().await;
    }
    assert!(!has_alarm(&node, "broadcast-"), "{:?}", alarm_codes(&node));
}

#[tokio::test(start_paused = true)]
async fn testmempoolaccept_uses_an_isolated_circuit() {
    let pair = RelayPair::new().await;
    let polled = || pair.a.with(|s| s.calls - s.isolated_calls);
    let (before, sessions) = (polled(), pair.a.with(|s| s.history_isolations));
    let (_, v) = rpc(&pair.node, "testmempoolaccept", json!([[tx_hex(&pair.tx)]])).await;
    assert_eq!(v["result"][0]["allowed"], true);
    assert!(pair.a.with(|s| s.outspend_calls) > 0);
    assert_eq!(pair.a.with(|s| s.history_isolations), sessions + 1);
    assert_eq!(
        polled(),
        before,
        "testmempoolaccept never used the polling circuit"
    );
}

#[tokio::test]
async fn testmempoolaccept_proves_a_mined_spend_off_the_polling_circuit() {
    let mut blocks = build_chain(3, 1);
    let first = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![first], 1, REGTEST_BITS));
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let polled = |s: &FakeSource| s.with(|st| st.calls - st.isolated_calls);
    let before = [polled(&a), polled(&b)];
    let double = spend(&blocks[1].txdata[0], 0, 3000, 9);
    let v = node.test_accept(&tx_hex(&double)).await.unwrap();
    assert_eq!(v["reject-reason"], "bad-txns-inputs-missingorspent", "{v}");
    assert_eq!(
        [polled(&a), polled(&b)],
        before,
        "the spender's status, proof and bytes all come over the lookup's own circuit"
    );
}

#[tokio::test(start_paused = true)]
async fn a_follow_up_fetches_the_confirming_block_off_the_polling_circuit() {
    let mut blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    let tip = blocks[3].header;
    blocks.push(mine(&tip, 4, vec![tx.clone()], 1, REGTEST_BITS));
    let mined = blocks[4].block_hash();
    for s in [&a, &b] {
        s.set_chain(&blocks);
        s.with(|st| {
            st.mempool.clear();
            // Polling can't fetch the new block's body, so it isn't cached.
            st.withheld_blocks.insert(mined);
        });
    }
    node.tick().await;
    assert_eq!(node.with_chain(|c| c.tip_hash()), mined);
    for s in [&a, &b] {
        s.with(|st| st.withheld_blocks.clear());
    }
    let polled = |s: &FakeSource| s.with(|st| st.calls - st.isolated_calls);
    let before = [polled(&a), polled(&b)];
    let bodies = [&a, &b].map(|s| s.with(|st| st.raw_block_calls));
    clock.advance(BROADCAST_FIRST_CHECK_SECS);
    node.recheck_broadcasts().await;
    assert!(node.our_mempool().is_empty(), "proven mined");
    assert_ne!(
        [&a, &b].map(|s| s.with(|st| st.raw_block_calls)),
        bodies,
        "the follow-up fetched the block"
    );
    assert_eq!([polled(&a), polled(&b)], before, "on its own circuit");
}

#[tokio::test]
async fn an_empty_fixed_password_is_no_login_at_all() {
    // Library callers bypass the config check, so the server refuses an empty
    // password too: only the cookie works then, like bitcoind.
    use http::{basic, request};
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let count = r#"{"id":1,"method":"getblockcount"}"#;
    for (user, login) in [("fixture-lnd", &b"fixture-lnd:"[..]), ("", b":")] {
        let app = router(
            node.clone(),
            Auth {
                cookie_password: "c00k1e".into(),
                user: Some(user.into()),
                password: Some(String::new()),
            },
        );
        assert_eq!(request(&app, "/", Some(&basic(login)), count).await.0, 401);
        let (status, v) = request(&app, "/", Some(&basic(b"__cookie__:c00k1e")), count).await;
        assert_eq!((status.as_u16(), &v["result"]), (200, &json!(2)));
    }
}

#[tokio::test]
async fn pausesource_takes_minutes_as_text_the_way_bitcoin_cli_sends_them() {
    // bitcoin-cli doesn't know our method, so it sends every argument as text.
    let pair = RelayPair::new().await;
    for bad in [
        "0",
        "1441",
        "-1",
        "1.5",
        "",
        " 5",
        "five",
        "18446744073709551616",
    ] {
        let (_, reply) = rpc(&pair.node, "pausesource", json!(["alice", bad])).await;
        assert_eq!(reply["error"]["code"], -8, "{bad:?}");
    }
    assert!(pair.node.status()["sources"][0]["paused_until"].is_null());
    let (_, reply) = rpc(&pair.node, "pausesource", json!(["alice", "1440"])).await;
    assert_eq!(reply["result"]["paused_until"], pair.node.now() + 86400);
    let (_, reply) = rpc(
        &pair.node,
        "pausesource",
        json!({"name": "alice", "minutes": "2"}),
    )
    .await;
    assert_eq!(reply["result"]["paused_until"], pair.node.now() + 120);
}

#[tokio::test]
async fn lnds_getinfo_probe_gets_method_not_found_without_a_warning() {
    // LND asks for getinfo (removed from Bitcoin Core in 0.16) at every start
    // to tell btcd from bitcoind; -32601 is the answer it wants.
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let sink = LogSink::default();
    let _g = sink.capture();
    let (status, v) = rpc(&node, "getinfo", json!([])).await;
    assert_eq!((status, &v["error"]["code"]), (404, &json!(-32601)));
    assert!(!sink.text().contains("WARN"), "{}", sink.text());
    assert!(unsupported_list(&node).is_empty());
    rpc(&node, "nope_after_getinfo", json!([])).await;
    assert!(
        sink.text().contains("WARN"),
        "other unknown methods still warn"
    );
    assert_eq!(unsupported_list(&node), vec!["nope_after_getinfo"]);
}

#[tokio::test]
async fn getpeerinfo_has_every_field_bitcoin_cores_readers_expect() {
    // NBitcoin (NBXplorer, BTCPay) reads each of these without a fallback.
    use trust_issues::rpc::router_with_peer_networks;
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("alice", &blocks);
    let b = FakeSource::honest("bob", &blocks);
    let (node, clock) = started_node(&[a, b], &blocks).await;
    let polled_at = node.now();
    clock.advance(10);
    let (_, v) = rpc(&node, "getpeerinfo", json!([])).await;
    let peers = v["result"].as_array().unwrap();
    assert_eq!(peers.len(), 2);
    for (i, p) in peers.iter().enumerate() {
        assert_eq!(p["id"], i);
        assert_eq!(p["addr"], ["alice", "bob"][i]);
        assert_eq!(p["subver"], "esplora");
        assert_eq!(p["inbound"], false);
        assert_eq!(p["synced_headers"], 2);
        assert_eq!(p["synced_blocks"], 2);
        assert_eq!(p["connection_type"], "outbound-full-relay");
        assert_eq!(p["services"], "0000000000000000");
        assert_eq!(p["servicesnames"], json!([]));
        assert_eq!(p["lastsend"], polled_at);
        assert_eq!(p["lastrecv"], polled_at);
        assert_eq!(p["conntime"], node.now() - node.uptime());
        for zero in ["bytessent", "bytesrecv", "timeoffset", "version"] {
            assert_eq!(p[zero], 0, "{zero}");
        }
        assert_eq!(p["inflight"], json!([]));
        assert_eq!(p["permissions"], json!([]));
        assert!(p.get("network").is_none(), "unknown without the config");
    }
    // The real server knows each source's route from the config.
    let app = router_with_peer_networks(
        node.clone(),
        Auth {
            cookie_password: "c00k1e".into(),
            user: None,
            password: None,
        },
        vec!["onion", "not_publicly_routable"],
    );
    let (_, v) = http::request(
        &app,
        "/",
        Some(&http::basic(b"__cookie__:c00k1e")),
        r#"{"id":1,"method":"getpeerinfo"}"#,
    )
    .await;
    assert_eq!(v["result"][0]["network"], "onion");
    assert_eq!(v["result"][1]["network"], "not_publicly_routable");
}

// ---------- the HTTP server's own limits ----------

#[tokio::test(start_paused = true)]
async fn a_missing_login_is_refused_before_the_body_is_read() {
    use axum::body::{Body, Bytes};
    use axum::http::{Request, header};
    use futures::StreamExt;
    use tower::ServiceExt;
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let app = router(
        node,
        Auth {
            cookie_password: "c00k1e".into(),
            user: None,
            password: None,
        },
    );
    let first = futures::stream::once(async {
        Ok::<_, std::convert::Infallible>(Bytes::from(vec![b' '; 1 << 20]))
    });
    let body = Body::from_stream(first.chain(futures::stream::pending()));
    let req = Request::post("/")
        .header(header::CONTENT_LENGTH, 2_000_000)
        .body(body)
        .unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), app.oneshot(req))
        .await
        .expect("401 without waiting for the body")
        .unwrap();
    assert_eq!(res.status().as_u16(), 401);
}

/// A listener for `rpc::serve` whose connections are in-memory pipes, so the
/// server's timers can run on tokio's paused clock.
struct PipeListener(tokio::sync::mpsc::UnboundedReceiver<tokio::io::DuplexStream>);

impl axum::serve::Listener for PipeListener {
    type Io = tokio::io::DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, ()) {
        match self.0.recv().await {
            Some(io) => (io, ()),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<()> {
        Ok(())
    }
}

struct PipeServer(tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>);

impl PipeServer {
    fn start(node: Arc<Node>) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let app = router(
            node,
            Auth {
                cookie_password: "c00k1e".into(),
                user: None,
                password: None,
            },
        );
        tokio::spawn(trust_issues::rpc::serve(
            PipeListener(rx),
            app,
            std::future::pending(),
        ));
        Self(tx)
    }

    fn connect(&self) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(1 << 16);
        self.0.send(server).unwrap();
        client
    }
}

fn http_post(body: &str, length: usize) -> String {
    format!(
        "POST / HTTP/1.1\r\nHost: t\r\nAuthorization: {}\r\nContent-Length: {length}\r\n\r\n{body}",
        http::basic(b"__cookie__:c00k1e")
    )
}

/// One HTTP reply (status line and body), or `None` if the server closed the
/// connection first.
async fn http_reply(conn: &mut tokio::io::DuplexStream) -> Option<(u16, String)> {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&got).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|n| n.trim().parse().unwrap())
                })
                .unwrap_or(0);
            if body.len() >= length {
                let status = head[9..12].parse().unwrap();
                return Some((status, body.to_string()));
            }
        }
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

const COUNT_CALL: &str = r#"{"id":1,"method":"getblockcount"}"#;

#[tokio::test(start_paused = true)]
async fn idle_and_trickling_connections_are_closed_after_30_seconds() {
    use tokio::io::AsyncWriteExt;
    use tokio::time::Instant;
    use trust_issues::rpc::RPC_IDLE_SECS;
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let server = PipeServer::start(node);

    // A request head sent one line every 10 seconds never finishes in time.
    let start = Instant::now();
    let (mut read, mut write) = tokio::io::split(server.connect());
    tokio::spawn(async move {
        write.write_all(b"POST / HTTP/1.1\r\n").await?;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            write.write_all(b"X-Slow: 1\r\n").await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, std::io::Error>(())
    });
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::io::AsyncReadExt::read(&mut read, &mut buf),
    )
    .await
    .expect("the server closes a trickling connection");
    assert!(matches!(n, Ok(0) | Err(_)));
    assert_eq!(start.elapsed().as_secs(), RPC_IDLE_SECS);

    // A kept-alive connection gets 30 seconds for its next request.
    let mut conn = server.connect();
    conn.write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    let (status, body) = http_reply(&mut conn).await.unwrap();
    assert_eq!(status, 200, "{body}");
    let answered = Instant::now();
    tokio::time::sleep(Duration::from_secs(RPC_IDLE_SECS - 1)).await;
    conn.write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    assert_eq!(http_reply(&mut conn).await.unwrap().0, 200);
    let again = Instant::now();
    assert!(
        tokio::time::timeout(Duration::from_secs(120), http_reply(&mut conn))
            .await
            .expect("closed when idle")
            .is_none()
    );
    assert_eq!(again.duration_since(answered).as_secs(), RPC_IDLE_SECS - 1);
    assert_eq!(again.elapsed().as_secs(), RPC_IDLE_SECS);
}

#[tokio::test(start_paused = true)]
async fn a_slow_body_gets_408_but_a_slow_answer_is_not_cut() {
    use tokio::io::AsyncWriteExt;
    use tokio::time::Instant;
    let pair = RelayPair::new().await;
    let server = PipeServer::start(pair.node.clone());

    // A logged-in client that stops sending its body.
    let start = Instant::now();
    let mut conn = server.connect();
    conn.write_all(http_post("{\"id\":1,", 100).as_bytes())
        .await
        .unwrap();
    let (status, _) = tokio::time::timeout(Duration::from_secs(120), http_reply(&mut conn))
        .await
        .expect("an answer for a stalled body")
        .unwrap();
    assert_eq!((status, start.elapsed().as_secs()), (408, 30));

    // A broadcast that takes 40 seconds still gets its answer.
    for s in [&pair.a, &pair.b] {
        s.with(|st| st.request_delay = Some(Duration::from_secs(40)));
    }
    let call =
        json!({"id": 2, "method": "sendrawtransaction", "params": [tx_hex(&pair.tx)]}).to_string();
    let start = Instant::now();
    let mut conn = server.connect();
    conn.write_all(http_post(&call, call.len()).as_bytes())
        .await
        .unwrap();
    let (status, body) = http_reply(&mut conn).await.expect("not cut while working");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&pair.tx.compute_txid().to_string()), "{body}");
    assert!(start.elapsed().as_secs() >= 40);
}

#[tokio::test(start_paused = true)]
async fn silent_connections_cannot_lock_a_logged_in_client_out() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant;
    use trust_issues::rpc::RPC_MAX_UNAUTHENTICATED;
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let server = PipeServer::start(node);
    let start = Instant::now();
    // LND logs in on a kept-alive connection.
    let mut lnd = server.connect();
    lnd.write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    assert_eq!(http_reply(&mut lnd).await.unwrap().0, 200);
    // Anyone who can reach the port opens far more connections than the cap
    // and sends nothing.
    let mut silent: Vec<_> = (0..RPC_MAX_UNAUTHENTICATED + 200)
        .map(|_| server.connect())
        .collect();
    // A new connection from LND is still answered at once, not after the
    // silent ones time out.
    let mut fresh = server.connect();
    fresh
        .write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), http_reply(&mut fresh))
        .await
        .expect("a logged-in client must not queue behind silent sockets");
    assert_eq!(reply.unwrap().0, 200);
    // So is the connection it already had open.
    lnd.write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    assert_eq!(http_reply(&mut lnd).await.unwrap().0, 200);
    assert_eq!(start.elapsed().as_secs(), 0);
    // The oldest silent connections made room; the newest are still open.
    let mut buf = [0u8; 16];
    assert!(matches!(silent[0].read(&mut buf).await, Ok(0) | Err(_)));
    let newest = silent.last_mut().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), newest.read(&mut buf))
            .await
            .is_err(),
        "still open"
    );
}

#[tokio::test(start_paused = true)]
async fn a_client_picked_for_eviction_keeps_its_connection_once_it_logs_in() {
    use tokio::io::AsyncWriteExt;
    use trust_issues::rpc::RPC_MAX_UNAUTHENTICATED;
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let server = PipeServer::start(node);
    // LND's request head is already waiting when a burst of silent
    // connections arrives, so the server picks LND as the oldest one before
    // it has read a byte from it.
    let mut lnd = server.connect();
    let head = http_post("", COUNT_CALL.len());
    lnd.write_all(head.as_bytes()).await.unwrap();
    let _silent: Vec<_> = (0..RPC_MAX_UNAUTHENTICATED)
        .map(|_| server.connect())
        .collect();
    // LND logs in and its body follows a moment later.
    tokio::time::sleep(Duration::from_millis(100)).await;
    lnd.write_all(COUNT_CALL.as_bytes()).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), http_reply(&mut lnd))
        .await
        .expect("an answer");
    let (status, body) = reply.expect("a logged-in connection is never closed to make room");
    assert_eq!(status, 200, "{body}");
    // And the kept-alive connection still works afterwards.
    lnd.write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(http_reply(&mut lnd).await.unwrap().0, 200);
}

#[tokio::test(start_paused = true)]
async fn a_request_already_sent_survives_a_burst_of_silent_connections() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use trust_issues::rpc::RPC_MAX_UNAUTHENTICATED;
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let server = PipeServer::start(node);
    // CLN's bitcoin-cli opens a new connection for every call and sends its
    // whole request at once. A burst of silent sockets lands before the
    // server gets to it.
    let mut cln = server.connect();
    cln.write_all(http_post(COUNT_CALL, COUNT_CALL.len()).as_bytes())
        .await
        .unwrap();
    let mut silent: Vec<_> = (0..RPC_MAX_UNAUTHENTICATED)
        .map(|_| server.connect())
        .collect();
    let reply = tokio::time::timeout(Duration::from_secs(5), http_reply(&mut cln))
        .await
        .expect("an answer");
    assert_eq!(reply.expect("not closed to make room").0, 200);
    // The cap still holds: CLN has logged in, so the 64 silent sockets fill
    // it, and one more closes the oldest of them and nothing else.
    let _one_more = server.connect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut buf = [0u8; 16];
    let mut closed = Vec::new();
    for (i, conn) in silent.iter_mut().enumerate() {
        if let Ok(Ok(0) | Err(_)) =
            tokio::time::timeout(Duration::from_millis(10), conn.read(&mut buf)).await
        {
            closed.push(i);
        }
    }
    assert_eq!(closed, vec![0]);
}

#[tokio::test(start_paused = true)]
async fn a_body_cut_short_is_a_bad_request_not_too_large() {
    use tokio::io::AsyncWriteExt;
    let blocks = build_chain(2, 1);
    let (node, _) = started_node(&[FakeSource::honest("a", &blocks)], &blocks).await;
    let server = PipeServer::start(node);
    let mut conn = server.connect();
    conn.write_all(http_post("{\"id\":1,", 100).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.shutdown().await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), http_reply(&mut conn))
        .await
        .expect("an answer");
    let (status, _) = reply.expect("a reply before the close");
    assert_eq!(status, 400, "a short body isn't too large");
}

// ---------- answers never claim more than the proofs show ----------

#[tokio::test(start_paused = true)]
async fn getrawtransaction_keeps_asking_until_a_confirmation_is_proven() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let tx = blocks[2].txdata[0].clone();
    let txid = tx.compute_txid().to_string();
    // A's index lags: it can't see block 2 and still has the tx in its mempool.
    a.with(|s| {
        s.visible = 1;
        s.mempool.insert(tx.compute_txid(), tx.clone());
    });
    // Two calls, so the rotation starts at A once.
    for _ in 0..2 {
        let v = rpc(&node, "getrawtransaction", json!([txid, true])).await.1;
        assert_eq!(v["result"]["blockhash"], blocks[2].block_hash().to_string());
        assert_eq!(v["result"]["confirmations"], 2);
    }
    // Two explorers that don't know a transaction still mean "not found".
    let unknown = spend(&blocks[1].txdata[0], 0, 1, 77).compute_txid();
    let v = rpc(
        &node,
        "getrawtransaction",
        json!([unknown.to_string(), true]),
    )
    .await
    .1;
    assert_eq!(v["error"]["code"], -5);
    // LND reads -5 as final, so a lookup that merely failed must say "try again".
    for s in [&a, &b] {
        s.with(|s| s.fail = Some(SourceError::Transport("tor".into())));
    }
    let v = rpc(&node, "getrawtransaction", json!([txid, true])).await.1;
    assert_eq!(v["error"]["code"], -1);
}

#[tokio::test(start_paused = true)]
async fn getrawtransaction_never_calls_an_unprovable_confirmation_unconfirmed() {
    // Block 5 is below the checkpoint and nothing has walked down to it, so
    // the explorers' "confirmed at 5" can't be checked against our headers.
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a, b], &blocks).await;
    let old = blocks[5].txdata[0].compute_txid().to_string();
    let v = rpc(&node, "getrawtransaction", json!([old, true])).await.1;
    assert_eq!(v["error"]["code"], -1, "{v}");

    // A claim for a block that isn't on our chain proves nothing either way,
    // so the other explorer's "unconfirmed" still stands.
    let blocks = build_chain(3, 1);
    let stale = fork(&blocks, 0, 1, 9);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let pending = spend(&blocks[1].txdata[0], 0, 4000, 8);
    for s in [&a, &b] {
        s.with(|s| s.mempool.insert(pending.compute_txid(), pending.clone()));
    }
    a.with(|s| s.claim_confirmed_in = Some(stale[1].block_hash()));
    let (node, _) = started_node(&[a, b], &blocks).await;
    for _ in 0..2 {
        let id = pending.compute_txid().to_string();
        let v = rpc(&node, "getrawtransaction", json!([id, true])).await.1;
        assert_eq!(v["result"]["txid"], id, "{v}");
        assert!(v["result"].get("blockhash").is_none());
    }
}

#[tokio::test]
async fn test_accept_ignores_one_explorers_unconfirmed_spend() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let liar = FakeSource::honest("liar", &blocks);
    // Unsigned, and only in the liar's mempool.
    let fake = spend(&blocks[1].txdata[0], 0, 1, 99);
    liar.with(|s| s.mempool.insert(fake.compute_txid(), fake.clone()));
    let (node, _) = started_node(&[liar, a, b], &blocks).await;
    let justice = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let v = node.test_accept(&tx_hex(&justice)).await.unwrap();
    assert_eq!(v["allowed"], true, "{v}");
}

#[tokio::test]
async fn test_accept_allows_an_rbf_replacement_of_our_own_broadcast() {
    let pair = RelayPair::new().await;
    pair.send().await;
    // LND's fee bump: same input, new txid. The explorers' mempool rules
    // decide when we post it.
    let mut bump = pair.tx.clone();
    bump.output[0].value = bitcoin::Amount::from_sat(3000);
    let v = pair.node.test_accept(&tx_hex(&bump)).await.unwrap();
    assert_eq!(v["allowed"], true, "{v}");
}

#[tokio::test(start_paused = true)]
async fn one_explorers_unconfirmed_is_not_enough_to_call_a_tx_unconfirmed() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a.clone(), b], &blocks).await;
    let tx = blocks[2].txdata[0].clone();
    let txid = tx.compute_txid().to_string();
    // A's index lags behind block 2 and still shows the tx as unconfirmed,
    // and B, which would prove the block, is paused.
    a.with(|s| {
        s.visible = 1;
        s.mempool.insert(tx.compute_txid(), tx.clone());
    });
    rpc(&node, "pausesource", json!(["b"])).await;
    let v = rpc(&node, "getrawtransaction", json!([txid, true])).await.1;
    assert_eq!(v["error"]["code"], -1, "{v}");

    // Our own broadcast, with only one explorer left to ask.
    let pair = RelayPair::new().await;
    pair.send().await;
    rpc(&pair.node, "pausesource", json!(["bob"])).await;
    let id = pair.tx.compute_txid().to_string();
    let v = rpc(&pair.node, "getrawtransaction", json!([id, true]))
        .await
        .1;
    assert_eq!(v["error"]["code"], -1, "{v}");
}

#[tokio::test]
async fn test_accept_fetches_a_spender_only_once_its_confirmation_is_proven() {
    let blocks = build_chain(4, 1);
    let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
    // An unconfirmed sweep of three outputs, in every explorer's mempool.
    let mut sweep = spend(&blocks[1].txdata[0], 0, 4000, 8);
    for h in [2, 3] {
        let mut input = sweep.input[0].clone();
        input.previous_output.txid = blocks[h].txdata[0].compute_txid();
        sweep.input.push(input);
    }
    for s in &sources {
        s.with(|s| s.mempool.insert(sweep.compute_txid(), sweep.clone()));
    }
    let (node, _) = started_node(&sources, &blocks).await;
    let lookups = || {
        sources
            .iter()
            .map(|s| s.with(|s| s.raw_tx_calls + s.status_calls))
            .sum::<usize>()
    };
    let before = lookups();
    // LND's fee bump of the sweep.
    let mut bump = sweep.clone();
    bump.output[0].value = bitcoin::Amount::from_sat(3000);
    let v = node.test_accept(&tx_hex(&bump)).await.unwrap();
    assert_eq!(v["allowed"], true, "{v}");
    assert_eq!(
        lookups() - before,
        3 * sources.len(),
        "one status per input per explorer, no bytes"
    );
}

#[tokio::test]
async fn verified_bytes_come_back_when_every_status_lookup_fails() {
    let pair = RelayPair::new().await;
    pair.send().await;
    for s in [&pair.a, &pair.b] {
        s.with(|s| s.fail = Some(SourceError::Transport("tor".into())));
    }
    let txid = pair.tx.compute_txid();
    // Verbose callers need the block, so they hear "try again"...
    let v = rpc(
        &pair.node,
        "getrawtransaction",
        json!([txid.to_string(), true]),
    )
    .await
    .1;
    assert_eq!(v["error"]["code"], -1, "{v}");
    // ...but the bytes of our own broadcast are ours to give.
    let v = rpc(&pair.node, "getrawtransaction", json!([txid.to_string()]))
        .await
        .1;
    assert_eq!(v["result"], tx_hex(&pair.tx), "{v}");

    // Someone else's tx: both explorers serve bytes but no status.
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
    let tx = blocks[2].txdata[0].clone();
    let id = tx.compute_txid();
    for s in [&a, &b] {
        s.with(|s| s.missing_status = Some(id));
    }
    assert_eq!(node.get_tx(id).await.unwrap_err().code, -1);
    let statuses = || a.with(|s| s.status_calls) + b.with(|s| s.status_calls);
    let before = statuses();
    let v = rpc(&node, "getrawtransaction", json!([id.to_string(), false]))
        .await
        .1;
    assert_eq!(v["result"], tx_hex(&tx), "{v}");
    assert_eq!(statuses(), before, "no status lookups for bytes alone");
}

#[tokio::test]
async fn non_verbose_getrawtransaction_gives_bytes_without_a_block() {
    // LDK's default call. Our own broadcast, one of two explorers paused.
    let pair = RelayPair::new().await;
    pair.send().await;
    let id = pair.tx.compute_txid().to_string();
    rpc(&pair.node, "pausesource", json!(["bob"])).await;
    let v = rpc(&pair.node, "getrawtransaction", json!([id])).await.1;
    assert_eq!(v["result"], tx_hex(&pair.tx), "{v}");
    // Every explorer paused.
    rpc(&pair.node, "pausesource", json!(["alice"])).await;
    let v = rpc(&pair.node, "getrawtransaction", json!([id])).await.1;
    assert_eq!(v["result"], tx_hex(&pair.tx), "{v}");

    // Someone else's tx, confirmed below a checkpoint we haven't walked to.
    let blocks = build_chain(20, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let node = node_from_block_10(&[a, b], &blocks).await;
    let tx = blocks[5].txdata[0].clone();
    let v = rpc(
        &node,
        "getrawtransaction",
        json!([tx.compute_txid().to_string()]),
    )
    .await
    .1;
    assert_eq!(v["result"], tx_hex(&tx), "{v}");
}

#[tokio::test]
async fn unconfirmed_and_unknown_count_only_from_explorers_at_our_tip() {
    let blocks = build_chain(3, 1);
    let tx = blocks[2].txdata[0].clone();
    let id = tx.compute_txid().to_string();
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    // A's and B's indexers are stuck below block 2 and still have the tx
    // in their mempools.
    for s in [&a, &b] {
        s.with(|s| {
            s.visible = 1;
            s.mempool.insert(tx.compute_txid(), tx.clone());
        });
    }
    let (node, _) = started_node(&[a, b, c], &blocks).await;
    assert_eq!(node.with_chain(|ch| ch.tip_height()), 3);
    // C, which would prove block 2, is paused.
    rpc(&node, "pausesource", json!(["c"])).await;
    let v = rpc(&node, "getrawtransaction", json!([id, true])).await.1;
    assert_eq!(v["error"]["code"], -1, "{v}");
    // Our tip block's coinbase was never in their mempools, so their "not
    // found" is no -5 either.
    let mined = blocks[3].txdata[0].compute_txid().to_string();
    for verbose in [true, false] {
        let v = rpc(&node, "getrawtransaction", json!([mined, verbose]))
            .await
            .1;
        assert_eq!(v["error"]["code"], -1, "{v}");
    }

    // A tx only C knows, and C's request fails: "try again", not -5.
    let blocks = build_chain(3, 1);
    let other = spend(&blocks[1].txdata[0], 0, 4000, 8);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let c = FakeSource::honest("c", &blocks);
    c.with(|s| s.mempool.insert(other.compute_txid(), other.clone()));
    let (node, _) = started_node(&[a, b, c.clone()], &blocks).await;
    c.with(|s| s.fail = Some(SourceError::Transport("tor".into())));
    let id = other.compute_txid().to_string();
    for verbose in [true, false] {
        let v = rpc(&node, "getrawtransaction", json!([id, verbose]))
            .await
            .1;
        assert_eq!(v["error"]["code"], -1, "{v}");
    }
}

#[tokio::test]
async fn explorers_left_on_the_losing_branch_cannot_call_a_tx_unconfirmed() {
    let base = build_chain(5, 1);
    let tx = spend(&base[1].txdata[0], 0, 4000, 8);
    let mut losing = base.clone();
    losing.push(mine(&base[5].header, 6, vec![tx.clone()], 9, REGTEST_BITS));
    let mut winning = base.clone();
    winning.push(mine(&base[5].header, 6, vec![tx.clone()], 1, REGTEST_BITS));
    extend(&mut winning, 1, 1);
    let a = FakeSource::honest("a", &losing);
    let b = FakeSource::honest("b", &losing);
    let c = FakeSource::honest("c", &losing);
    let (node, _) = started_node(&[a, b, c.clone()], &losing).await;
    // C moves to the branch with more work, where the tx is in another block 6.
    c.set_chain(&winning);
    node.tick().await;
    assert_eq!(node.with_chain(|ch| ch.tip_hash()), winning[7].block_hash());
    rpc(&node, "pausesource", json!(["c"])).await;
    // A and B say "block 6", which isn't ours: that is no "unconfirmed".
    let id = tx.compute_txid().to_string();
    let v = rpc(&node, "getrawtransaction", json!([id, true])).await.1;
    assert_eq!(v["error"]["code"], -1, "{v}");
}

// ---------- gettxout script descriptions ----------

const GENERATOR_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const DOUBLE_GENERATOR: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

async fn mined_script_pubkeys(scripts: &[String]) -> Vec<Value> {
    let mut blocks = build_chain(1, 1);
    let mut funding = spend(&blocks[1].txdata[0], 0, 1_000_000, 4);
    funding.output = scripts
        .iter()
        .map(|hex| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000_000),
            script_pubkey: bitcoin::ScriptBuf::from_hex(hex).unwrap(),
        })
        .collect();
    let id = funding.compute_txid().to_string();
    blocks.push(mine(&blocks[1].header, 2, vec![funding], 1, REGTEST_BITS));
    extend(&mut blocks, 3, 1);
    let sources = ["alice", "bob"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    let mut results = Vec::new();
    for (i, hex) in scripts.iter().enumerate() {
        let (_, reply) = rpc(&node, "gettxout", json!([id, i])).await;
        assert!(reply["error"].is_null(), "{reply}");
        let spk = &reply["result"]["scriptPubKey"];
        assert_eq!(
            reply["result"],
            json!({
                "bestblock": blocks[5].block_hash().to_string(),
                "confirmations": 4,
                "value": 0.01,
                "scriptPubKey": spk,
                "coinbase": false,
            })
        );
        assert_eq!(spk["hex"], hex.as_str());
        results.push(spk.clone());
    }
    results
}

fn assert_addr(spk: &Value, kind: &str, address: &str, checksum: &str) {
    assert_eq!(spk["type"], kind);
    assert_eq!(spk["address"], address);
    assert_eq!(spk["desc"], format!("addr({address})#{checksum}"));
}

fn assert_raw(spk: &Value, kind: &str, checksum: &str) {
    assert_eq!(spk["type"], kind);
    assert!(spk.get("address").is_none());
    let hex = spk["hex"].as_str().unwrap();
    assert_eq!(spk["desc"], format!("raw({hex})#{checksum}"));
}

#[tokio::test]
async fn gettxout_names_the_script_type_and_descriptor_like_core() {
    let wpkh = "11".repeat(20);
    let v2 = "22".repeat(32);
    let wsh = "33".repeat(32);
    let pkh = "44".repeat(20);
    let sh = "55".repeat(20);
    let key = format!("02{GENERATOR_X}");
    let spk = mined_script_pubkeys(&[
        format!("0014{wpkh}"),
        format!("5120{GENERATOR_X}"),
        format!("5220{v2}"),
        format!("0020{wsh}"),
        format!("76a914{pkh}88ac"),
        format!("a914{sh}87"),
        format!("21{key}ac"),
        format!("5121{key}21{DOUBLE_GENERATOR}52ae"),
        "6a02abcd".into(),
        "51024e73".into(),
    ])
    .await;
    let asm = [
        format!("OP_0 OP_PUSHBYTES_20 {wpkh}"),
        format!("OP_PUSHNUM_1 OP_PUSHBYTES_32 {GENERATOR_X}"),
        format!("OP_PUSHNUM_2 OP_PUSHBYTES_32 {v2}"),
        format!("OP_0 OP_PUSHBYTES_32 {wsh}"),
        format!("OP_DUP OP_HASH160 OP_PUSHBYTES_20 {pkh} OP_EQUALVERIFY OP_CHECKSIG"),
        format!("OP_HASH160 OP_PUSHBYTES_20 {sh} OP_EQUAL"),
        format!("OP_PUSHBYTES_33 {key} OP_CHECKSIG"),
        format!(
            "OP_PUSHNUM_1 OP_PUSHBYTES_33 {key} OP_PUSHBYTES_33 {DOUBLE_GENERATOR} OP_PUSHNUM_2 OP_CHECKMULTISIG"
        ),
        "OP_RETURN OP_PUSHBYTES_2 abcd".into(),
        "OP_PUSHNUM_1 OP_PUSHBYTES_2 4e73".into(),
    ];
    for (output, expected) in spk.iter().zip(asm) {
        assert_eq!(output["asm"], expected);
    }
    assert_addr(
        &spk[0],
        "witness_v0_keyhash",
        "bcrt1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3lgth6c",
        "r4xeeasu",
    );
    assert_eq!(spk[1]["type"], "witness_v1_taproot");
    assert_eq!(
        spk[1]["address"],
        "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6"
    );
    assert_eq!(spk[1]["desc"], format!("rawtr({GENERATOR_X})#xsjqcczm"));
    assert_addr(
        &spk[2],
        "witness_unknown",
        "bcrt1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qmdh8p8",
        "h2a09pmh",
    );
    assert_addr(
        &spk[3],
        "witness_v0_scripthash",
        "bcrt1qxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxveszjzva7",
        "zskslqcv",
    );
    assert_addr(
        &spk[4],
        "pubkeyhash",
        "mmjv2METU5E68VeWKkKzgx9oVo4thkSw5x",
        "8he8sqmd",
    );
    assert_addr(
        &spk[5],
        "scripthash",
        "2N12ReerZjRK2ES3LohjEscmnuNasK5rSM1",
        "zadk0j9h",
    );
    assert_eq!(spk[6]["type"], "pubkey");
    assert!(spk[6].get("address").is_none());
    assert_eq!(spk[6]["desc"], format!("pk({key})#gn28ywm7"));
    assert_eq!(spk[7]["type"], "multisig");
    assert!(spk[7].get("address").is_none());
    assert_eq!(
        spk[7]["desc"],
        format!("multi(1,{key},{DOUBLE_GENERATOR})#l5sy3u48")
    );
    assert_raw(&spk[8], "nulldata", "qyc2mpnf");
    assert_addr(&spk[9], "anchor", "bcrt1pfeesnyr2tx", "swxgse0y");
}

#[tokio::test]
async fn commitments_are_never_read_as_keys() {
    let invalid = "ff".repeat(32);
    let generator_y = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    let spk = mined_script_pubkeys(&[
        format!("5220{GENERATOR_X}"),
        format!("5120{invalid}"),
        format!("2102{invalid}ac"),
        format!("4106{GENERATOR_X}{generator_y}ac"),
        format!("512102{GENERATOR_X}2102{invalid}52ae"),
    ])
    .await;
    assert_addr(
        &spk[0],
        "witness_unknown",
        "bcrt1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqs635n3",
        "906fgunm",
    );
    assert_addr(
        &spk[1],
        "witness_v1_taproot",
        "bcrt1plllllllllllllllllllllllllllllllllllllllllllllllllllse0lp4e",
        "f6jd6wfe",
    );
    assert_raw(&spk[2], "pubkey", "kelp485s");
    assert_raw(&spk[3], "pubkey", "qhj9gd8d");
    assert_raw(&spk[4], "multisig", "8rjaence");
}

#[tokio::test]
async fn odd_scripts_get_a_type_and_never_break_gettxout() {
    let key = format!("02{GENERATOR_X}");
    let push = format!("21{key}");
    let spk = mined_script_pubkeys(&[
        format!("0015{}", "00".repeat(21)),
        format!("5121{}", "22".repeat(33)),
        format!("6028{}", "33".repeat(40)),
        format!("5229{}", "44".repeat(41)),
        String::new(),
        // A 10,000-byte script with a long run of empty pushes.
        format!("51{}", "00".repeat(9_999)),
        format!("01012102{GENERATOR_X}51ae"), // non-minimal push of 1
        "6a76".into(),                        // OP_RETURN followed by a non-push
        "6a02ff".into(),                      // truncated push
        format!("514c21{key}51ae"),
        format!("514d2100{key}51ae"),
        format!("514e21000000{key}51ae"),
        format!("4c0101{push}51ae"),
        format!("51{}0111ae", push.repeat(17)),
        format!("51{}0114ae", push.repeat(290)),
    ])
    .await;
    assert_raw(&spk[0], "nonstandard", "8r4uja8p");
    assert_addr(
        &spk[1],
        "witness_unknown",
        "bcrt1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zy55tc0z",
        "d5r9yt8u",
    );
    assert_addr(
        &spk[2],
        "witness_unknown",
        "bcrt1sxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxven0pawsz",
        "65hpvt8g",
    );
    assert_raw(&spk[3], "nonstandard", "8pzfv2k3");
    assert_raw(&spk[4], "nonstandard", "58lrscpx");
    assert_raw(&spk[5], "nonstandard", "t33nhxvp");
    assert_raw(&spk[6], "nonstandard", "w3gwnjfh");
    assert_raw(&spk[7], "nonstandard", "n79zaxuc");
    assert_raw(&spk[8], "nonstandard", "sd4fywkt");
    assert_raw(&spk[9], "multisig", "y64c2an9");
    assert_raw(&spk[10], "multisig", "2930hjyr");
    assert_raw(&spk[11], "multisig", "7kd8f0sy");
    assert_raw(&spk[12], "nonstandard", "u8v6vpqk");
    let keys = [key.as_str(); 17].join(",");
    assert_eq!(spk[13]["type"], "multisig");
    assert!(spk[13].get("address").is_none());
    assert_eq!(spk[13]["desc"], format!("multi(1,{keys})#58a7llg3"));
    assert_raw(&spk[14], "nonstandard", "q9d2psz4");
}

// ---------- Votes across a tip poll ----------

fn chain_with_funding() -> (Vec<bitcoin::Block>, bitcoin::Transaction) {
    use bitcoin::hashes::Hash;
    use bitcoin::{ScriptBuf, WScriptHash};

    let mut blocks = build_chain(1, 1);
    let mut funding = spend(&blocks[1].txdata[0], 0, 1_000_000, 4);
    funding.output[0].script_pubkey = ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([4; 32]));
    let b2 = mine(&blocks[1].header, 2, vec![funding.clone()], 1, REGTEST_BITS);
    blocks.push(b2);
    extend(&mut blocks, 3, 1);
    (blocks, funding)
}

fn chain_with_spend() -> (Vec<bitcoin::Block>, bitcoin::Transaction) {
    let (mut blocks, funding) = chain_with_funding();
    let spender = spend(&funding, 0, 900_000, 5);
    blocks.push(mine(&blocks[5].header, 6, vec![spender], 1, REGTEST_BITS));
    (blocks, funding)
}

// A and A2 answer from block 5. C sets our starting tip. Slow holds the
// lookup open while we poll again, always one block behind us.
struct TipRace {
    node: Arc<Node>,
    a: Arc<FakeSource>,
    a2: Arc<FakeSource>,
    c: Arc<FakeSource>,
    slow: Arc<FakeSource>,
}

impl TipRace {
    async fn start(blocks: &[bitcoin::Block], tip: u32, rotation: usize) -> Self {
        let [a, a2, slow, c] =
            ["a", "a2", "slow", "c"].map(|name| FakeSource::honest(name, blocks));
        for source in [&a, &a2] {
            source.with(|s| s.visible = 5);
        }
        c.with(|s| s.visible = tip);
        slow.with(|s| s.visible = tip - 1);
        let mut sources = [a.clone(), a2.clone(), slow.clone(), c.clone()];
        // With C paused, the first three rotations still try each starting source.
        sources.rotate_left(rotation);
        let (node, _) = started_node(&sources, blocks).await;
        assert_eq!(node.with_chain(|ch| ch.tip_height()), tip);
        slow.with(|s| s.request_delay = Some(Duration::from_secs(10)));
        Self {
            node,
            a,
            a2,
            c,
            slow,
        }
    }

    async fn pause_c(&self) {
        let (_, pause) = rpc(&self.node, "pausesource", json!(["c"])).await;
        assert!(pause["error"].is_null());
    }

    async fn show_block_six(&self) {
        for source in [&self.a, &self.a2] {
            source.with(|s| s.visible = 6);
        }
        self.poll_with_c_at_six().await;
    }

    async fn show_block_six_on_c_only(&self, block_five: bitcoin::BlockHash) {
        for source in [&self.a, &self.a2] {
            source.with(|s| s.tip_lie = Some(block_five));
        }
        self.poll_with_c_at_six().await;
    }

    async fn poll_with_c_at_six(&self) {
        // Slow's in-flight request is already asleep. Let the poll run at once.
        self.slow.with(|s| {
            s.request_delay = None;
            s.visible = 5;
        });
        self.c.with(|s| s.visible = 6);
        self.node.tick().await;
        assert_eq!(self.node.with_chain(|ch| ch.tip_height()), 6);
    }

    async fn get_txout_across_poll(&self, params: Value) {
        let poll = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            for source in [&self.a, &self.a2] {
                assert_eq!(source.with(|s| s.outspend_calls), 1);
            }
            assert_eq!(self.slow.with(|s| s.outspend_calls), 0);
            self.show_block_six().await;
        };
        let ((status, v), ()) = tokio::join!(rpc(&self.node, "gettxout", params), poll);
        assert_eq!(status, 200);
        assert!(v["error"].is_null());
        assert_eq!(v.get("result"), Some(&Value::Null));
    }
}

#[tokio::test(start_paused = true)]
async fn an_unspent_vote_cast_before_the_explorer_saw_our_tip_does_not_count() {
    let (blocks, funding) = chain_with_spend();
    let race = TipRace::start(&blocks, 6, 0).await;
    // Only C has seen the block that spent the coin.
    race.pause_c().await;
    let params = json!([funding.compute_txid().to_string(), 0]);
    race.get_txout_across_poll(params).await;
}

#[tokio::test(start_paused = true)]
async fn a_gettxout_that_straddles_a_new_block_answers_unsure() {
    let (blocks, funding) = chain_with_spend();
    let race = TipRace::start(&blocks, 5, 0).await;
    let params = json!([funding.compute_txid().to_string(), 0]);
    race.get_txout_across_poll(params.clone()).await;

    // A fresh lookup gets the spender's bytes and proves the spend.
    let spender = blocks[6].txdata[1].compute_txid();
    let (status, v) = rpc(&race.node, "gettxout", params).await;
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));
    assert_eq!(race.a.with(|s| s.last_raw_tx), Some(spender));
}

#[tokio::test(start_paused = true)]
async fn a_not_found_cast_before_the_explorer_saw_our_tip_is_not_final() {
    let (blocks, _) = chain_with_spend();
    let id = blocks[6].txdata[1].compute_txid().to_string();
    for verbose in [true, false] {
        let mut saw_both_early = false;
        for rotation in 0..3 {
            let race = TipRace::start(&blocks, 6, rotation).await;
            race.pause_c().await;
            let ((_, v), both_early) = tokio::join!(
                rpc(&race.node, "getrawtransaction", json!([id, verbose])),
                async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let reads = [&race.a, &race.a2].map(|s| s.with(|st| st.raw_tx_calls));
                    race.show_block_six().await;
                    reads == [1, 1]
                }
            );
            if both_early {
                saw_both_early = true;
                assert_eq!(v["error"]["code"], -1);
                assert_eq!(
                    v["error"]["message"],
                    "Transaction lookup failed; try again"
                );
            } else {
                // A source asked after the poll can supply the transaction.
                assert!(v["error"].is_null());
                if verbose {
                    assert_eq!(v["result"]["blockhash"], blocks[6].block_hash().to_string());
                } else {
                    assert!(v["result"].is_string());
                }
            }
        }
        assert!(
            saw_both_early,
            "both misses before the poll, verbose={verbose}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_vote_cast_before_the_block_is_not_final() {
    let (blocks, _) = chain_with_spend();
    let tx = &blocks[6].txdata[1];
    let id = tx.compute_txid().to_string();
    let mut saw_both_early = false;
    for rotation in 0..3 {
        let race = TipRace::start(&blocks, 5, rotation).await;
        race.pause_c().await;
        for source in [&race.a, &race.a2, &race.slow] {
            source.with(|s| s.mempool.insert(tx.compute_txid(), tx.clone()));
        }
        let ((_, v), both_early) = tokio::join!(
            rpc(&race.node, "getrawtransaction", json!([id, true])),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                // One raw copy suffices. The two votes are the status replies.
                let reads = [&race.a, &race.a2].map(|s| s.with(|st| st.status_calls));
                race.show_block_six().await;
                reads == [1, 1]
            }
        );
        saw_both_early |= both_early;
        if v["error"].is_null() {
            assert_eq!(v["result"]["blockhash"], blocks[6].block_hash().to_string());
        } else {
            assert_eq!(v["error"]["code"], -1);
            assert_eq!(
                v["error"]["message"],
                "Transaction confirmation can't be checked yet; try again"
            );
        }
    }
    assert!(saw_both_early, "both unconfirmed replies before the poll");
}

#[tokio::test(start_paused = true)]
async fn two_explorers_at_our_tip_still_answer_and_cost_no_extra_requests() {
    struct Counts {
        calls: usize,
        outspends: usize,
        tx_reads: usize,
        chain_reads: [usize; 4],
    }

    let (blocks, funding) = chain_with_funding();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    let counts = || {
        sources.each_ref().map(|source| {
            source.with(|s| Counts {
                calls: s.calls,
                outspends: s.outspend_calls,
                tx_reads: s.raw_tx_calls + s.status_calls + s.merkle_calls,
                chain_reads: [
                    s.raw_block_calls,
                    s.header_calls,
                    s.hash_at_calls,
                    s.tip_height_calls,
                ],
            })
        })
    };
    let check_cost = |before: [Counts; 2], outspends: usize, expected_reads: usize| {
        let mut total_reads = 0;
        for (old, new) in before.into_iter().zip(counts()) {
            assert_eq!(new.outspends - old.outspends, outspends);
            assert_eq!(new.chain_reads, old.chain_reads);
            // tip_hash has no counter of its own. Every call must be accounted for.
            let reads = new.tx_reads - old.tx_reads;
            assert_eq!(new.calls - old.calls, outspends + reads);
            total_reads += reads;
        }
        assert_eq!(total_reads, expected_reads);
    };

    let before = counts();
    let params = json!([funding.compute_txid().to_string(), 0]);
    let (_, v) = rpc(&node, "gettxout", params).await;
    assert_eq!(v["result"]["bestblock"], blocks[5].block_hash().to_string());
    assert_eq!(v["result"]["confirmations"], 4);
    check_cost(before, 1, 3); // Funding bytes, status and Merkle proof.

    let pending = spend(&blocks[3].txdata[0], 0, 4000, 8);
    for source in &sources {
        source.with(|s| s.mempool.insert(pending.compute_txid(), pending.clone()));
    }
    let id = pending.compute_txid().to_string();
    let before = counts();
    let (_, v) = rpc(&node, "getrawtransaction", json!([id, true])).await;
    assert_eq!(v["result"]["txid"], id);
    assert!(v["result"].get("blockhash").is_none());
    check_cost(before, 0, 3); // One copy and both statuses.

    let unknown = spend(&blocks[1].txdata[0], 0, 1, 77).compute_txid();
    let before = counts();
    let params = json!([unknown.to_string(), true]);
    let (_, v) = rpc(&node, "getrawtransaction", params).await;
    assert_eq!(v["error"]["code"], -5);
    check_cost(before, 0, 2); // Both raw lookups miss.
}

#[tokio::test(start_paused = true)]
async fn a_voter_that_falls_off_our_tip_mid_call_does_not_count() {
    let (blocks, funding) = chain_with_funding();
    let side = fork(&blocks, 4, 1, 9);
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    // Hold the funding lookup open after both unspent votes are in.
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(10)));
    }
    let params = json!([funding.compute_txid().to_string(), 0]);
    let poll = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in &sources {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        sources[0].set_chain(&side);
        node.tick().await;
        assert!(node.with_chain(|ch| ch.contains(&side[5].block_hash())));
        assert_eq!(node.with_chain(|ch| ch.tip_hash()), blocks[5].block_hash());
    };
    let ((status, v), ()) = tokio::join!(rpc(&node, "gettxout", params), poll);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));
}

#[tokio::test(start_paused = true)]
async fn gettxout_rejects_unspent_votes_left_at_the_old_tip() {
    let (blocks, funding) = chain_with_spend();
    let race = TipRace::start(&blocks, 5, 0).await;
    let params = json!([funding.compute_txid().to_string(), 0]);
    let poll = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in [&race.a, &race.a2, &race.c] {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        assert_eq!(race.slow.with(|s| s.outspend_calls), 0);
        race.show_block_six_on_c_only(blocks[5].block_hash()).await;
    };
    let ((status, v), ()) = tokio::join!(rpc(&race.node, "gettxout", params), poll);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));
}

fn assert_confirmation_retry(v: &Value) {
    assert_eq!(v["error"]["code"], -1);
    assert_eq!(
        v["error"]["message"],
        "Transaction confirmation can't be checked yet; try again"
    );
    assert!(v["result"].is_null());
}

#[tokio::test(start_paused = true)]
async fn getrawtransaction_rejects_unconfirmed_votes_left_at_the_old_tip() {
    let (blocks, _) = chain_with_spend();
    let tx = &blocks[6].txdata[1];
    let id = tx.compute_txid().to_string();
    let mut saw_both_early_retry = false;
    for rotation in 0..4 {
        let race = TipRace::start(&blocks, 5, rotation).await;
        for source in [&race.a, &race.a2, &race.slow, &race.c] {
            source.with(|s| s.mempool.insert(tx.compute_txid(), tx.clone()));
        }
        let ((_, v), both_early) = tokio::join!(
            rpc(&race.node, "getrawtransaction", json!([id, true])),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let reads = [&race.a, &race.a2].map(|s| s.with(|st| st.status_calls));
                race.show_block_six_on_c_only(blocks[5].block_hash()).await;
                reads == [1, 1]
            }
        );
        if v["error"].is_null() {
            // Even with both replies in, C can prove the block if it follows Slow.
            assert_eq!(v["result"]["blockhash"], blocks[6].block_hash().to_string());
        } else {
            assert_confirmation_retry(&v);
            saw_both_early_retry |= both_early;
        }
    }
    assert!(saw_both_early_retry, "C and both voters before the poll");
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_vote_cast_before_the_explorer_saw_our_tip_is_not_final() {
    let (blocks, funding) = chain_with_spend();
    let tx = &blocks[6].txdata[1];
    let id = tx.compute_txid().to_string();
    let mut saw_both_early = false;
    for rotation in 0..3 {
        let race = TipRace::start(&blocks, 6, rotation).await;
        race.pause_c().await;
        for source in [&race.a, &race.a2, &race.slow] {
            source.with(|s| s.mempool.insert(tx.compute_txid(), tx.clone()));
        }
        let ((_, v), both_early) = tokio::join!(
            rpc(&race.node, "getrawtransaction", json!([id, true])),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let reads = [&race.a, &race.a2].map(|s| s.with(|st| st.status_calls));
                race.show_block_six().await;
                reads == [1, 1]
            }
        );
        saw_both_early |= both_early;
        if both_early || !v["error"].is_null() {
            assert_confirmation_retry(&v);
        } else {
            assert_eq!(v["result"]["blockhash"], blocks[6].block_hash().to_string());
        }
    }
    assert!(saw_both_early, "both unconfirmed replies before the poll");

    // Isolate eligibility before the status request even when no tip changes.
    // A serves the wrong bytes and is marked bad. A2 supplies the right ones.
    let sources = ["a", "a2", "slow"].map(|name| FakeSource::honest(name, &blocks[..=5]));
    let [a, a2, slow] = &sources;
    slow.with(|s| s.visible = 4);
    let (node, clock) = started_node(&sources, &blocks).await;
    for source in &sources {
        source.with(|s| s.mempool.insert(tx.compute_txid(), tx.clone()));
    }
    a.with(|s| s.raw_tx_override = Some(funding));
    slow.with(|s| s.request_delay = Some(Duration::from_secs(10)));
    let expire_ban = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!([a, a2].map(|s| s.with(|st| st.status_calls)), [1, 1]);
        assert_eq!(node.status()["sources"][0]["bad"], true);
        clock.advance(trust_issues::node::BAD_FOR_SECS);
        assert_eq!(node.status()["sources"][0]["bad"], false);
    };
    let params = json!([id, true]);
    let ((_, v), ()) = tokio::join!(rpc(&node, "getrawtransaction", params), expire_ban);
    assert_confirmation_retry(&v);
}

#[tokio::test(start_paused = true)]
async fn an_unspent_voter_that_cools_off_during_the_funding_lookup_does_not_count() {
    let (blocks, funding) = chain_with_funding();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(10)));
    }
    let params = json!([funding.compute_txid().to_string(), 0]);
    let poll = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in &sources {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        // The raw read is still asleep, so the tip poll takes the rate limit.
        sources[0].with(|s| {
            s.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(60),
            })
        });
        node.tick().await;
        assert_eq!(node.status()["sources"][0]["cooling"], true);
    };
    let ((status, v), ()) = tokio::join!(rpc(&node, "gettxout", params), poll);
    assert_eq!(sources[1].with(|s| s.merkle_calls), 1);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));
}

#[tokio::test(start_paused = true)]
async fn an_unspent_vote_does_not_revive_when_the_voter_returns_to_our_tip() {
    let (blocks, funding) = chain_with_spend();
    let sources = ["a", "a2", "slow", "c"].map(|name| FakeSource::honest(name, &blocks));
    let [a, a2, slow, _] = &sources;
    slow.with(|s| s.visible = 5);
    let (node, _) = started_node(&sources, &blocks).await;
    let check_voters = |height: u32| {
        let status = node.status();
        assert_eq!(status["sources"][0]["tip_height"], height);
        assert_eq!(status["sources"][1]["tip_height"], height);
        assert_eq!(node.with_chain(|ch| ch.tip_hash()), blocks[6].block_hash());
    };
    check_voters(6);
    slow.with(|s| s.request_delay = Some(Duration::from_secs(10)));
    let (_, pause) = rpc(&node, "pausesource", json!(["c"])).await;
    assert!(pause["error"].is_null());
    // They answer from block 5 before we learn that they left block 6.
    for source in [a, a2] {
        source.with(|s| s.visible = 5);
    }
    let params = json!([funding.compute_txid().to_string(), 0]);
    let poll = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in [a, a2] {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        assert_eq!(slow.with(|s| s.outspend_calls), 0);
        slow.with(|s| s.request_delay = None);
        node.tick().await;
        check_voters(5);
        for source in [a, a2] {
            source.with(|s| s.visible = 6);
        }
        node.tick().await;
        check_voters(6);
    };
    let ((status, v), ()) = tokio::join!(rpc(&node, "gettxout", params), poll);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));
}

#[tokio::test(start_paused = true)]
async fn a_not_found_cast_while_banned_does_not_count_after_the_ban_expires() {
    let (blocks, funding) = chain_with_funding();
    let known = funding.compute_txid();
    let missing = spend(&funding, 0, 900_000, 5).compute_txid();
    for verbose in [true, false] {
        // Startup leaves the rotation at zero. Only A and B are at our tip.
        let sources = ["first", "a", "b", "last"].map(|name| FakeSource::honest(name, &blocks));
        let [first, a, b, last] = &sources;
        for source in [first, last] {
            source.with(|s| s.visible = 4);
        }
        let (node, clock) = started_node(&sources, &blocks).await;
        assert_eq!(node.with_chain(|ch| ch.tip_height()), 5);
        for source in [first, last] {
            source.with(|s| s.request_delay = Some(Duration::from_secs(10)));
        }
        a.with(|s| s.raw_tx_lie.insert(known, blocks[1].txdata[0].clone()));
        let reads = || sources.each_ref().map(|s| s.with(|st| st.raw_tx_calls));
        let ban_and_expire = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(reads(), [0, 0, 0, 0]);
            assert_eq!(node.status()["sources"][1]["bad"], false);

            // While First sleeps, the next lookup rotates to A. A lies only
            // about the funding tx, which B then supplies.
            let params = json!([known.to_string(), false]);
            let (_, v) = rpc(&node, "getrawtransaction", params).await;
            assert!(v["error"].is_null());
            assert_eq!(reads(), [0, 1, 1, 0]);
            assert_eq!(a.with(|s| s.last_raw_tx), Some(known));
            assert_eq!(node.status()["sources"][1]["bad"], true);

            // Wait for both misses, then let the ban end while Last sleeps.
            // Neither voter's view of our tip changes.
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert_eq!(reads(), [1, 2, 2, 0]);
            for source in [a, b] {
                assert_eq!(source.with(|s| s.last_raw_tx), Some(missing));
            }
            assert_eq!(node.status()["sources"][1]["bad"], true);
            clock.advance(trust_issues::node::BAD_FOR_SECS);
            assert_eq!(node.status()["sources"][1]["bad"], false);
        };
        let params = json!([missing.to_string(), verbose]);
        let ((_, v), ()) = tokio::join!(rpc(&node, "getrawtransaction", params), ban_and_expire);
        assert_eq!(reads(), [1, 2, 2, 1]);
        assert_eq!(v["error"]["code"], -1, "verbose={verbose}");
        assert_eq!(
            v["error"]["message"],
            "Transaction lookup failed; try again"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_explorer_paused_while_its_outspend_is_in_flight_makes_gettxout_unsure() {
    let (blocks, funding) = chain_with_funding();
    let sources = ["a", "b", "c"].map(|name| FakeSource::honest(name, &blocks));
    let [a, b, c] = &sources;
    let (node, _) = started_node(&sources, &blocks).await;
    c.with(|s| s.request_delay = Some(Duration::from_secs(10)));
    let params = json!([funding.compute_txid().to_string(), 0]);
    let pause = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in [a, b] {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        assert_eq!(c.with(|s| s.outspend_calls), 0);
        let (_, v) = rpc(&node, "pausesource", json!(["c"])).await;
        assert!(v["error"].is_null());
    };
    // C was at our tip when we asked and its answer is thrown away by the
    // pause: it might have known of a spend, so this one call is unsure.
    let ((status, v), ()) = tokio::join!(rpc(&node, "gettxout", params.clone()), pause);
    assert_eq!(c.with(|s| s.outspend_calls), 1);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));

    // The next call doesn't ask the paused explorer, and A and B agree.
    let (_, v) = rpc(&node, "gettxout", params).await;
    assert!(v["error"].is_null());
    assert_eq!(v["result"]["value"], 0.01);
    assert_eq!(c.with(|s| s.outspend_calls), 1);
}

#[cfg(feature = "signet-check")]
#[tokio::test(start_paused = true)]
async fn an_explorer_that_withheld_the_last_block_waits_for_its_next_poll() {
    use bitcoin::consensus::deserialize;
    use bitcoin::hex::FromHex;
    use bitcoin::{Block, Network};

    let checkpoint = Block {
        header: deserialize(
            &Vec::<u8>::from_hex(include_str!("fixtures/signet-331279-header.hex").trim()).unwrap(),
        )
        .unwrap(),
        txdata: Vec::new(),
    };
    let block = |hex: &str| deserialize(&Vec::<u8>::from_hex(hex.trim()).unwrap()).unwrap();
    let blocks = [
        checkpoint,
        block(include_str!("fixtures/signet-331280-block.hex")),
        block(include_str!("fixtures/signet-331281-block.hex")),
        block(include_str!("fixtures/signet-331282-block.hex")),
    ];
    let tip = blocks[3].block_hash();
    let [a, b] = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let genesis = bitcoin::constants::genesis_block(Network::Signet).block_hash();
    for source in [&a, &b] {
        source.with(|s| {
            s.genesis_override = Some(genesis);
            s.visible = 0;
        });
    }
    let mut signet_settings = settings(Some((331_279, blocks[0].block_hash())));
    signet_settings.network = Network::Signet;
    let clock = Arc::new(ManualClock::new(u64::from(blocks[3].header.time) + 60));
    let node = Node::new(signet_settings, vec![a.clone(), b.clone()], clock);
    node.start().await.unwrap();

    a.with(|s| {
        s.visible = 3;
        s.withheld_blocks.insert(tip);
    });
    // Let A finish its poll at 331281 before B connects the last block.
    b.with(|s| {
        s.visible = 3;
        s.request_delay = Some(Duration::from_secs(5));
    });
    node.tick().await;
    b.with(|s| s.request_delay = None);
    assert_eq!(node.with_chain(|ch| ch.tip_hash()), tip);
    let status = node.status();
    assert_eq!(status["sources"][0].get("tip_height"), Some(&Value::Null));
    assert_eq!(status["sources"][1]["tip_height"], 331_282);
    // A still follows us with no height of its own.
    assert_eq!(status["sources"][0]["healthy"], true);
    assert!(!has_alarm(&node, "source-bad:"));

    let id = "00".repeat(32);
    let check_lookup = async |code: i32, message: &str| {
        for verbose in [false, true] {
            let (_, v) = rpc(&node, "getrawtransaction", json!([id, verbose])).await;
            assert_eq!(v["error"]["code"], code, "verbose={verbose}");
            assert_eq!(v["error"]["message"], message);
        }
    };
    check_lookup(-1, "Transaction lookup failed; try again").await;

    // A still withholds the body, but now its poll finds the tip on our chain.
    node.tick().await;
    assert_eq!(node.status()["sources"][0]["tip_height"], 331_282);
    check_lookup(-5, "No such mempool or blockchain transaction").await;
}

#[tokio::test(start_paused = true)]
async fn a_not_found_is_not_final_when_our_own_tip_moves_during_the_lookup() {
    let (blocks, funding) = chain_with_spend();
    let id = spend(&funding, 0, 800_000, 9).compute_txid().to_string();
    for verbose in [false, true] {
        for rotation in 0..4 {
            let race = TipRace::start(&blocks, 5, rotation).await;
            let poll = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_eq!(
                    race.slow.with(|s| (s.raw_tx_starts, s.raw_tx_calls)),
                    (1, 0)
                );
                // A and A2 stay at block 5 even as our tip moves to 6.
                race.show_block_six_on_c_only(blocks[5].block_hash()).await;
            };
            let params = json!([id, verbose]);
            let ((_, v), ()) = tokio::join!(rpc(&race.node, "getrawtransaction", params), poll);
            assert_eq!(
                v["error"]["code"], -1,
                "verbose={verbose}, rotation={rotation}"
            );
            assert_eq!(
                v["error"]["message"],
                "Transaction lookup failed; try again"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_poll_that_changes_nothing_keeps_the_unspent_votes() {
    let (blocks, funding) = chain_with_funding();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(10)));
    }
    let params = json!([funding.compute_txid().to_string(), 0]);
    let poll = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in &sources {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        node.tick().await;
    };
    let ((status, v), ()) = tokio::join!(rpc(&node, "gettxout", params), poll);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert!(v["result"].is_object());
    assert_eq!(v["result"]["value"], 0.01);
    assert_eq!(v["result"]["bestblock"], blocks[5].block_hash().to_string());
    assert_eq!(v["result"]["confirmations"], 4);
}

#[tokio::test(start_paused = true)]
async fn a_voter_that_stops_following_us_and_returns_on_the_same_tip_does_not_count() {
    let (blocks, funding) = chain_with_funding();
    let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let (node, _) = started_node(&sources, &blocks).await;
    for source in &sources {
        source.with(|s| s.raw_tx_delay = Some(Duration::from_secs(10)));
    }
    let params = json!([funding.compute_txid().to_string(), 0]);
    let poll = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for source in &sources {
            assert_eq!(source.with(|s| s.outspend_calls), 1);
        }
        // A can't supply this header, so it stops following us without tracing a new tip.
        sources[0].with(|s| s.tip_lie = Some(build_chain(1, 33)[1].block_hash()));
        node.tick().await;
        assert_eq!(node.with_chain(|ch| ch.tip_hash()), blocks[5].block_hash());
        assert_eq!(
            node.status()["sources"][0].get("tip_height"),
            Some(&Value::Null)
        );
        sources[0].with(|s| s.tip_lie = None);
        node.tick().await;
        assert_eq!(node.with_chain(|ch| ch.tip_hash()), blocks[5].block_hash());
        assert_eq!(node.status()["sources"][0]["tip_height"], 5);
    };
    let ((status, v), ()) = tokio::join!(rpc(&node, "gettxout", params.clone()), poll);
    assert_eq!(status, 200);
    assert!(v["error"].is_null());
    assert_eq!(v.get("result"), Some(&Value::Null));

    for source in &sources {
        source.with(|s| s.raw_tx_delay = None);
    }
    let (_, v) = rpc(&node, "gettxout", params).await;
    assert!(v["error"].is_null());
    assert_eq!(v["result"]["value"], 0.01);
}

// As in chain_rules.rs, retarget every 16 blocks. At 800 seconds per
// block the target stays at regtest's limit across each retarget.
fn retargeting_regtest() -> bitcoin::params::Params {
    let mut p = bitcoin::params::Params::new(bitcoin::Network::Regtest);
    p.no_pow_retargeting = false;
    p.pow_target_timespan = 16 * 600;
    p
}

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

#[tokio::test(start_paused = true)]
async fn electrum_history_waits_for_an_explorer_with_no_height_of_its_own_at_our_tip() {
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use trust_issues::electrum::serve_connection;

    // The retarget at 160 needs header 144, below our checkpoint. All
    // six blocks needed for history (155 through 160) are above it.
    let blocks = slow_chain(160);
    let [a, b] = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
    let cfg = settings(Some((154, blocks[154].block_hash())));
    let clock = Arc::new(ManualClock::new(u64::from(blocks[160].header.time) + 60));
    let node = Arc::new(
        Node::new(cfg, vec![a.clone(), b.clone()], clock).with_chain_params(retargeting_regtest()),
    );

    // Let both explorers trace 160 before either connects 159. Otherwise
    // held_below_retarget makes the second poll return early.
    for source in [&a, &b] {
        source.with(|s| s.header_delay = Some(Duration::from_millis(10)));
    }
    node.tick().await;
    for source in [&a, &b] {
        source.with(|s| s.header_delay = None);
    }
    let status = node.status();
    assert_eq!(status["tip"]["height"], 159);
    assert!(node.alarms().contains_key("retarget-held"));
    assert!(node.with_chain(|ch| ch.walk_back_done()));
    for i in 0..2 {
        assert_eq!(status["sources"][i].get("tip_height"), Some(&Value::Null));
        assert_eq!(status["sources"][i]["healthy"], true);
    }

    // Fail only B's tip request. NotFound leaves B reachable without
    // cooling it, so it can answer both lookups after A connects 160.
    b.with(|s| s.fail_next.push_back(SourceError::NotFound));
    node.tick().await;
    assert!(b.with(|s| s.fail_next.is_empty()));
    assert!(!node.alarms().contains_key("retarget-held"));
    assert!(!has_alarm(&node, "source-bad:"));
    assert_eq!(
        node.with_chain(|ch| ch.tip_hash()),
        blocks[160].block_hash()
    );
    let status = node.status();
    assert_eq!(status["tip"]["height"], 160);
    assert_eq!(status["sources"][0]["tip_height"], 160);
    assert_eq!(status["sources"][1].get("tip_height"), Some(&Value::Null));
    assert_eq!(status["sources"][1]["healthy"], true);
    assert_eq!(status["sources"][1]["cooling"], false);

    let params = json!(["00".repeat(32)]);
    let (_, v) = rpc(&node, "getrawtransaction", params.clone()).await;
    assert_eq!(v["error"]["code"], -1);
    assert_eq!(
        v["error"]["message"],
        "Transaction lookup failed; try again"
    );
    assert_eq!(b.with(|s| s.raw_tx_calls), 1);

    // Regtest follows headers alone. Load the verified bodies before
    // history checks the votes, or it will return busy first.
    for block in &blocks[155..=160] {
        node.get_block(block.block_hash()).await.unwrap();
    }
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(serve_connection(
        node.clone(),
        Ipv4Addr::LOCALHOST.into(),
        server,
    ));
    let mut client = BufReader::new(client);
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "blockchain.scripthash.get_history",
        "params": ["00".repeat(32)],
    });
    let mut get_history = async || {
        client
            .get_mut()
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(65), client.read_line(&mut line))
            .await
            .expect("Electrum reply")
            .unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    };
    let empty = json!({"jsonrpc": "2.0", "id": 1, "result": []});
    // B has no height of its own for our tip, so history has one voter
    // and refuses, as getrawtransaction did above.
    let refused = get_history().await;
    assert_eq!(refused["error"]["code"], 1);
    assert_eq!(
        refused["error"]["message"],
        "not enough explorers answered for this address yet"
    );

    node.tick().await;
    assert_eq!(node.status()["sources"][1]["tip_height"], 160);
    let (_, v) = rpc(&node, "getrawtransaction", params).await;
    assert_eq!(v["error"]["code"], -5);
    assert_eq!(
        v["error"]["message"],
        "No such mempool or blockchain transaction"
    );

    // B has its height now, so the same script gets two voters.
    let sessions = b.with(|s| s.history_isolations);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(get_history().await, empty);
    assert!(b.with(|s| s.history_isolations) > sessions);
}
