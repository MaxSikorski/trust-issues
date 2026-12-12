//! Running as a service: the `/health` probe, the progress clock behind the
//! systemd watchdog, and the notify protocol itself.

mod common;

use common::*;
use trust_issues::node::HEALTHY_WITHIN_SECS;
use trust_issues::rpc::{Auth, router};
use trust_issues::source::SourceError;
use trust_issues::systemd;

#[tokio::test]
async fn health_needs_no_login_and_says_only_up_and_synced() {
    let blocks = build_chain(2, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a, b.clone()], &blocks).await;
    let app = router(
        node.clone(),
        Auth {
            cookie_password: "c00k1e".into(),
            user: None,
            password: None,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let r = client
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"status": "ok", "ready": true, "synced": true})
    );

    // The detailed status page still needs the login.
    let r = client
        .get(format!("http://{addr}/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // One source down for over 5 minutes: still up, no longer synced.
    b.with(|s| s.fail = Some(SourceError::Transport("down".into())));
    clock.advance(HEALTHY_WITHIN_SECS + 1);
    node.tick().await;
    let r = client
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["synced"], false);
}

#[tokio::test]
async fn a_source_that_only_answers_a_refused_status_still_counts_as_reachable() {
    // This pins today's behaviour. A refused status below 500 is treated
    // like a 400. The follow-up is tracked separately.
    let blocks = build_chain(2, 1);
    let http = |status| SourceError::Http {
        status,
        body: String::new(),
    };
    for (error, synced) in [
        (http(204), true),
        (http(400), true),
        (SourceError::Invalid("empty".into()), false),
    ] {
        let a = FakeSource::honest("a", &blocks);
        let b = FakeSource::honest("b", &blocks);
        let (node, clock) = started_node(&[a, b.clone()], &blocks).await;
        assert!(node.is_synced());
        b.with(|s| s.fail = Some(error.clone()));
        clock.advance(HEALTHY_WITHIN_SECS + 1);
        node.tick().await;
        assert_eq!(node.is_synced(), synced, "{error:?}");
    }
}

#[tokio::test]
async fn progress_resets_on_every_poll_even_when_every_source_fails() {
    let blocks = build_chain(3, 1);
    let a = FakeSource::honest("a", &blocks);
    let b = FakeSource::honest("b", &blocks);
    let (node, clock) = started_node(&[a.clone(), b.clone()], &blocks).await;
    assert_eq!(node.seconds_since_progress(), 0);
    clock.advance(500);
    assert_eq!(
        node.seconds_since_progress(),
        500,
        "nothing ran, so it grows"
    );
    node.tick().await;
    assert_eq!(node.seconds_since_progress(), 0);

    // Explorers down is not a hang: the node keeps working (and alarming),
    // so the watchdog must not restart it in a loop.
    for s in [&a, &b] {
        s.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    }
    clock.advance(500);
    node.tick().await;
    assert_eq!(node.seconds_since_progress(), 0);
}

#[test]
fn the_watchdog_pings_only_while_the_node_makes_progress() {
    let poll = 60;
    assert!(systemd::should_ping(0, poll));
    assert!(systemd::should_ping(poll + systemd::STALL_GRACE_SECS, poll));
    assert!(!systemd::should_ping(
        poll + systemd::STALL_GRACE_SECS + 1,
        poll
    ));
}

#[test]
fn watchdog_settings_are_read_like_systemd_means_them() {
    use std::time::Duration;
    let f = systemd::watchdog_interval_from;
    assert_eq!(f(Some("2000000"), None, 7), Some(Duration::from_secs(1)));
    assert_eq!(
        f(Some("2000000"), Some("7"), 7),
        Some(Duration::from_secs(1))
    );
    assert_eq!(
        f(Some("2000000"), Some("8"), 7),
        None,
        "meant for another process"
    );
    assert_eq!(f(Some("0"), None, 7), None);
    assert_eq!(f(Some("soon"), None, 7), None);
    assert_eq!(f(None, None, 7), None, "no WatchdogSec");
}

#[cfg(unix)]
#[test]
fn notify_sends_one_datagram_to_the_socket() {
    use std::os::unix::net::UnixDatagram;
    let path = std::env::temp_dir().join(format!("ti-notify-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixDatagram::bind(&path).unwrap();
    systemd::notify_to(&path, "READY=1\nSTATUS=listening").unwrap();
    let mut buf = [0u8; 256];
    let n = listener.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1\nSTATUS=listening");
    let _ = std::fs::remove_file(&path);

    assert!(
        systemd::notify_to(std::path::Path::new("@abstract"), "READY=1").is_err(),
        "abstract sockets are refused, not misread as a file path"
    );
}

#[tokio::test(start_paused = true)]
async fn systemd_hears_ready_only_once_the_checkpoint_is_agreed() {
    // Before the checkpoint most calls answer -28, and LND and Core Lightning
    // give up on a backend that keeps saying that. So units ordered after us
    // must wait for the checkpoint, not just for the RPC port.
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use trust_issues::node::{ManualClock, Node};
    use trust_issues::source::Source;
    let blocks = build_chain(2, 1);
    let sources: Vec<Arc<dyn Source>> = vec![
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let clock = Arc::new(ManualClock::new(u64::from(blocks[2].header.time) + 60));
    let node = Arc::new(Node::new(
        settings(Some((0, genesis().block_hash()))),
        sources,
        clock.clone(),
    ));
    let sent = Arc::new(Mutex::new(Vec::<String>::new()));
    let waiter = tokio::spawn({
        let (node, sent) = (node.clone(), sent.clone());
        async move {
            systemd::wait_until_ready(&node, 60, |m| {
                sent.lock().unwrap().push(m.to_string());
                true
            })
            .await
        }
    });

    // Still starting and making progress: ask systemd for more start-up time.
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert!(!waiter.is_finished());
    let asked = std::mem::take(&mut *sent.lock().unwrap());
    assert_eq!(asked, vec!["EXTEND_TIMEOUT_USEC=90000000"; 3]);

    // A start that has stopped making progress stops asking, so systemd's
    // start timeout ends it.
    clock.advance(systemd::stall_limit(60) + 1);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(sent.lock().unwrap().is_empty());
    assert!(!waiter.is_finished());

    // The checkpoint is agreed: the wait ends at the next check.
    node.start().await.unwrap();
    node.tick().await;
    assert!(node.is_ready());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(waiter.is_finished());
    assert!(
        sent.lock().unwrap().is_empty(),
        "READY=1 is the caller's to send"
    );
}

#[test]
fn the_readme_says_when_systemd_hears_ready() {
    // A unit that waits minutes in "activating" needs a documented reason.
    let readme =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")).unwrap();
    let systemd = readme
        .split("**systemd:**")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .expect("the README's systemd paragraph");
    assert!(!systemd.contains("ready once the RPC server is listening"));
    assert!(systemd.contains("checkpoint"), "{systemd}");
    let minutes = format!("{} minutes", systemd::START_CEILING_SECS / 60);
    assert!(systemd.contains(&minutes), "{systemd}");
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_during_a_slow_start_stops_the_ready_wait() {
    // SIGTERM or the stop RPC while the sources are still agreeing a
    // checkpoint. After STOPPING=1, asking systemd for more time would
    // stretch the stop timeout, and READY=1 would be noise in the journal.
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::time::Instant;
    use trust_issues::node::{ManualClock, Node};
    use trust_issues::source::Source;
    let blocks = build_chain(2, 1);
    let (a, b) = (
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    );
    for s in [&a, &b] {
        s.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    }
    let sources: Vec<Arc<dyn Source>> = vec![a, b];
    let clock = Arc::new(ManualClock::new(u64::from(blocks[2].header.time) + 60));
    let node = Arc::new(Node::new(
        settings(Some((1, blocks[1].block_hash()))),
        sources,
        clock.clone(),
    ));
    let start = Instant::now();
    let sent = Arc::new(Mutex::new(Vec::<u64>::new()));
    let waiter = tokio::spawn({
        let (node, sent) = (node.clone(), sent.clone());
        async move {
            systemd::wait_until_ready(&node, 60, |_| {
                sent.lock().unwrap().push(start.elapsed().as_secs());
                true
            })
            .await
        }
    });
    // Still starting, and still polling (failed polls count as progress).
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(sent.lock().unwrap().len(), 3);
    node.request_shutdown();
    let stopped_at = start.elapsed().as_secs();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(30)).await;
        clock.advance(30);
        node.tick().await;
    }
    assert!(waiter.is_finished(), "the wait ends with the shutdown");
    assert!(!waiter.await.unwrap(), "and says it didn't get ready");
    let asked = sent.lock().unwrap().clone();
    assert!(asked.iter().all(|&at| at < stopped_at), "{asked:?}");
}

#[tokio::test(start_paused = true)]
async fn a_start_that_never_agrees_stops_holding_up_boot() {
    // Tor still bootstrapping or every explorer down: each poll fails, but a
    // failed poll still counts as progress. Units ordered after us (and the
    // boot target that wants us) must not wait for that forever.
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::time::Instant;
    use trust_issues::node::{ManualClock, Node};
    use trust_issues::source::Source;
    let blocks = build_chain(2, 1);
    let (a, b) = (
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    );
    for s in [&a, &b] {
        s.with(|st| st.fail = Some(SourceError::Transport("down".into())));
    }
    let sources: Vec<Arc<dyn Source>> = vec![a, b];
    let clock = Arc::new(ManualClock::new(u64::from(blocks[2].header.time) + 60));
    // A checkpoint above genesis, so starting needs the sources.
    let node = Arc::new(Node::new(
        settings(Some((1, blocks[1].block_hash()))),
        sources,
        clock.clone(),
    ));
    let start = Instant::now();
    let sent = Arc::new(Mutex::new(Vec::<u64>::new()));
    let waiter = tokio::spawn({
        let (node, sent) = (node.clone(), sent.clone());
        async move {
            systemd::wait_until_ready(&node, 60, |_| {
                sent.lock().unwrap().push(start.elapsed().as_secs());
                true
            })
            .await
        }
    });

    // Six hours of polls, a minute apart, all failing.
    for _ in 0..6 * 60 {
        tokio::time::sleep(Duration::from_secs(60)).await;
        clock.advance(60);
        node.tick().await;
    }
    assert!(!node.is_ready());
    assert!(waiter.is_finished(), "the wait gives up");
    // It kept asking for more time up to the ceiling, and not after it.
    let ceiling = systemd::START_CEILING_SECS;
    assert_eq!(ceiling, 30 * 60);
    let asked = sent.lock().unwrap().clone();
    assert!(
        asked.last().is_some_and(|&at| at >= ceiling - 60),
        "{asked:?}"
    );
    assert!(asked.iter().all(|&at| at < ceiling), "{asked:?}");
}
