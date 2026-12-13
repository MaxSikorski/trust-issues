//! The coordinator: polls every source, keeps the verified header chain,
//! decides when we're "synced", fetches and checks blocks and transactions,
//! combines fee estimates, broadcasts to every source and watches what
//! happens to our broadcasts. Everything that can go wrong raises an alarm.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use crate::time::Instant;
use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::sha256;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::pow::Work;
use bitcoin::{BlockHash, Network, OutPoint, Transaction, Txid};
use futures::FutureExt;
use futures::channel::oneshot;
use futures::future::join_all;
use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::chain::{ChainError, HeaderChain, derive_target};
use crate::fees;
use crate::limits::{BACKOFF_CAP, TokenBucket, backoff};
use crate::proof::{
    ProofError, coinbase_height_is, verify_block_for, verify_merkle_branch, verify_tx,
};
use crate::source::{FeeMap, MerkleProof, Source, SourceError, TxStatus};

#[cfg(feature = "server")]
mod electrum;
#[cfg(feature = "server")]
mod history;
#[cfg(feature = "server")]
pub(crate) use electrum::busy as explorers_busy;
#[cfg(feature = "server")]
pub use history::History;
#[cfg(feature = "server")]
pub(crate) use history::HistoryPin;

/// How deep below the agreed tip a bootstrap checkpoint is taken.
pub const BOOTSTRAP_DEPTH: u32 = 6;
/// A saved chain whose tip is older than this gives a restart no head start
/// worth keeping: with no pinned checkpoint we bootstrap afresh, and with
/// one we keep only the checkpoint and the walk below it (see
/// [`Node::load_state`]).
pub const SAVED_STALE_SECS: u64 = 2 * 24 * 60 * 60;
/// How far back we follow a source's tip looking for our chain.
pub const MAX_WALK: usize = 2016;
/// How many headers to try from the tip before asking the source about
/// heights. Ordinary new blocks and short forks cost only their headers.
const SHORT_WALK: usize = 6;
/// The longest this round waits to continue after a discovery request
/// puts the source on cooldown. Longer waits resume on the next eligible poll.
const CATCH_UP_COOLDOWN_WAIT_MAX: Duration = Duration::from_secs(10);
const MAX_STORED_STEPS: usize = 8;
/// How many steps each round's walk back below the checkpoint takes at most
/// (see [`Node::walk_back`]). A step proves one header, or a run of them from
/// one list, with one answered request; requests that bring nothing back (a
/// missing list, a source without the header) come on top, each held back
/// by its own backoff. One header per step, 2015 take about 32 rounds; a
/// source that lists 10 at a time proves up to 640 a round with the same
/// number of steps.
pub const WALK_BACK_PER_TICK: usize = 64;
/// The most headers the walk takes from one bulk answer (see
/// [`Node::walk_bulk`]); Esplora lists 10.
#[cfg(feature = "signet-check")]
const WALK_BULK_MAX: usize = 100;
/// How long a source whose bulk answer was missing or didn't link in full
/// gets asked for single walk headers only; it doubles with each miss in a
/// row, up to [`BULK_RETRY_MAX`].
#[cfg(feature = "signet-check")]
const BULK_RETRY_FIRST: Duration = Duration::from_secs(60 * 60);
#[cfg(feature = "signet-check")]
const BULK_RETRY_MAX: Duration = Duration::from_secs(24 * 60 * 60);
/// A list still not answered after this long when the round runs out counts
/// as missing (see [`Node::walk_bulk`]), so a route that hangs can't stop
/// the walk from that source; one cut off sooner by the round's end isn't.
#[cfg(feature = "signet-check")]
const BULK_TOO_SLOW: Duration = Duration::from_secs(10);
/// How long one round's walk back from the checkpoint may take, whatever
/// the sources do. It runs before the fee refresh in the same
/// round, so a slow source must not hold that up. 20 s keeps a round well
/// inside the default 60 s poll interval and is plenty for a few dozen
/// headers from a working explorer over Tor; the rest wait for the next
/// round (see [`Node::walk_back`]).
pub const WALK_BACK_ROUND_LIMIT: Duration = Duration::from_secs(20);
/// The most one round's walk back may take. When a round runs out of time
/// without proving a header (every source slower than the limit), the next
/// round gets twice as long, up to this; a round that proves some but runs
/// out of time halves it, and one that ends in time sets it back to
/// [`WALK_BACK_ROUND_LIMIT`]. So a slow but working explorer always
/// gets a header through, and fees wait at most this long,
/// only while every source is that slow.
pub const WALK_BACK_ROUND_LIMIT_MAX: Duration = Duration::from_secs(120);
/// How long one round may spend on the wallet-only part of the walk (below
/// what consensus needs, down to `electrum_headers_from`). It runs only once
/// we're synced and after the fee refresh, and this limit never grows, so it
/// can't slow a start, a catch-up, "synced" or fees (see
/// [`Node::walk_back_deep`]).
pub const DEEP_WALK_ROUND_LIMIT: Duration = Duration::from_secs(30);
/// How far below our tip to first look for a shared block. If it differs,
/// look twice as deep each time until we find one or reach our checkpoint.
pub const CATCH_UP_OVERLAP: u32 = 144;
/// A source must have answered within this long to count as healthy.
pub const HEALTHY_WITHIN_SECS: u64 = 5 * 60;
/// A source more than 2 blocks behind for this long is "lagging".
pub const LAG_BLOCKS: u32 = 2;
pub const LAG_SECS: u64 = 30 * 60;
/// No new block for this long: warning, then critical (and "not synced").
pub const TIP_WARN_SECS: u64 = 90 * 60;
pub const TIP_CRITICAL_SECS: u64 = 3 * 60 * 60;
/// A source caught lying is ignored for a day.
pub const BAD_FOR_SECS: u64 = 24 * 60 * 60;
/// A source that names this many spenders in a row and then says it doesn't
/// have them is treated as lying. One can be an RBF race; several in a row
/// is an explorer inventing spends to make every `gettxout` null.
pub const UNKNOWN_SPENDER_STRIKES: u32 = 3;
#[cfg(feature = "server")]
pub(crate) const DEFAULT_PAUSE_MINUTES: u64 = 60;
#[cfg(feature = "server")]
const MAX_PAUSE_MINUTES: u64 = 24 * 60;
pub const FEE_REFRESH_SECS: u64 = 5 * 60;
/// A source's fee quote this much older than the newest quote (three missed
/// refreshes) no longer counts, so a stale low quote can't cap a fresh one.
/// It's measured against the newest quote, not the clock, so slow polling
/// ages every quote together instead of leaving LND with no fee at all.
pub const FEE_MAX_AGE_SECS: u64 = 3 * FEE_REFRESH_SECS;
/// Broadcast follow-up: first check, later checks, alarm, give up.
pub const BROADCAST_FIRST_CHECK_SECS: u64 = 60;
pub const BROADCAST_RECHECK_SECS: u64 = 10 * 60;
pub const BROADCAST_ALARM_SECS: u64 = 5 * 60;
pub const BROADCAST_GIVE_UP_SECS: u64 = 14 * 24 * 60 * 60;
const BROADCAST_SHARE_LIMIT: Duration = Duration::from_secs(30);
#[cfg(feature = "server")]
const BROADCAST_EARLY_ANSWER_SECS: u64 = 55;
#[cfg(feature = "server")]
const MAX_BROADCAST_DRAINS: u32 = 16;
const BROADCAST_WATCH_DEPTH: u32 = 6;
const BROADCAST_SCAN_INTERVAL: Duration = Duration::from_secs(15);
/// The most requests one follow-up spends on one source looking for a mined
/// conflict (see [`Node::confirmed_conflict`]).
const CONFLICT_LOOKUPS_PER_CHECK: usize = 8;
#[cfg(feature = "server")]
const RECENT_BLOCKS: u32 = 6;
pub const BLOCK_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// Sources needed for "synced", for "unspent", and to count a broadcast as seen.
pub const MIN_AGREEING: usize = 2;
/// The longest an old-block lookup waits for a missed source's backoff
/// before asking it once more. Longer than that (a long `Retry-After`), we
/// fail closed instead of holding the wallet's RPC call open.
pub const OLD_BLOCK_RETRY_MAX_WAIT: Duration = Duration::from_secs(15);
/// The queue, votes, retry and header fetch leave headroom inside a 60 s
/// client timeout. A following getblockheader or getblock has its own RPC budget.
pub const OLD_BLOCK_DEADLINE: Duration = Duration::from_secs(45);
/// Share 30 s across getmempoolentry's body downloads, leaving room for
/// proofs and parent reads inside LND's and Core Lightning's 60 s RPC timeout.
const MEMPOOL_BODY_DEADLINE: Duration = Duration::from_secs(30);
/// Give an explorer this long to start sending an old block before asking another.
const OLD_BLOCK_FIRST_BYTE_WAIT: Duration = Duration::from_secs(15);
const OLD_BLOCK_BODY_WAIT: Duration = Duration::from_secs(30);
/// How long a caller waits for someone else's download of the same block
/// before fetching it from its own source. Long enough for a healthy
/// download over Tor (a few seconds for a 4 MB block) to finish and be
/// shared; short enough that one stalled explorer (its request budget,
/// then the 90 s HTTP timeout) can't hold up a ready one, well inside
/// LND's and Core Lightning's 60 s RPC timeouts.
pub const IN_FLIGHT_WAIT: Duration = Duration::from_secs(10);

/// Unix seconds. Injected so tests can move time deterministically.
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;

    fn now_millis(&self) -> u64 {
        self.now().saturating_mul(1000)
    }
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        self.now_millis() / 1000
    }

    fn now_millis(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// A clock tests can set by hand.
pub struct ManualClock(std::sync::atomic::AtomicU64);

impl ManualClock {
    pub fn new(t: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(t))
    }
    pub fn set(&self, t: u64) {
        self.0.store(t, Ordering::SeqCst);
    }
    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// An error in bitcoind's own codes, so LND and CLN understand it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub const RPC_MISC_ERROR: i32 = -1;
pub const RPC_INVALID_PARAMETER: i32 = -8;
pub const RPC_NOT_FOUND: i32 = -5;
pub const RPC_DESERIALIZATION_ERROR: i32 = -22;
pub const RPC_VERIFY_ERROR: i32 = -25;
pub const RPC_VERIFY_REJECTED: i32 = -26;
pub const RPC_VERIFY_ALREADY_IN_CHAIN: i32 = -27;
pub const RPC_IN_WARMUP: i32 = -28;

const ALREADY_CONFIRMED_MESSAGE: &str = "Transaction outputs already in utxo set";

/// Alarms shown on /status but kept out of the RPC `warnings` field that LND and
/// Core Lightning read: notes that are on much of the time on a healthy node.
pub const STATUS_ONLY_ALARMS: &[&str] = &["fee-two-sources", "fee-ceiling"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AlarmLevel {
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    pub level: AlarmLevel,
    pub message: String,
    pub since: u64,
}

#[cfg(feature = "server")]
const RPC_LOGIN_HINT: &str = "Repeated RPC login failures. Check for stale client credentials, e.g. restart LND if it was started before Trust Issues changed its cookie.";

#[cfg(feature = "server")]
#[derive(Default)]
struct RpcLoginFailures {
    /// Oldest first. Three timestamps suffice even under a flood of requests.
    recent: [Option<Instant>; 3],
    since: Option<u64>,
    last_warning: Option<Instant>,
}

#[cfg(feature = "server")]
impl RpcLoginFailures {
    const WINDOW: Duration = Duration::from_secs(60);

    fn active_since(&self, now: Instant) -> Option<u64> {
        self.since.filter(|_| {
            self.recent[2].is_some_and(|last| now.saturating_duration_since(last) < Self::WINDOW)
        })
    }

    fn record(&mut self, now: Instant, wall_time: u64) {
        self.since = self.active_since(now);
        self.recent.rotate_left(1);
        self.recent[2] = Some(now);
        if self.recent[0].is_some_and(|first| now.saturating_duration_since(first) < Self::WINDOW) {
            self.since.get_or_insert(wall_time);
        }
        if self.since.is_some()
            && self
                .last_warning
                .is_none_or(|last| now.saturating_duration_since(last) >= Self::WINDOW)
        {
            self.last_warning = Some(now);
            warn!("{RPC_LOGIN_HINT}");
        }
    }
}

pub struct Settings {
    pub network: Network,
    pub checkpoint: Option<(u32, BlockHash)>,
    pub electrum_headers_from: Option<u32>,
    pub fee_ceiling_sat_vb: f64,
    pub requests_per_sec: f64,
    pub burst: f64,
    /// Jitter source for backoff, in [0, 1). Fixed in tests.
    pub jitter: fn() -> f64,
}

const MINUTES_PER_DAY: usize = 24 * 60;

/// Requests handed to one source since startup, newest minute first.
/// After a backward clock step, the next request moves the newest minute
/// back without clearing any buckets. If the clock jumps forward again,
/// earlier calls look older by the size of the step. The windows age from
/// the corrected time and recover within 24 hours. The total stays exact.
struct RequestCounts {
    total: u64,
    newest_minute: u64,
    buckets: [u32; MINUTES_PER_DAY],
}

impl RequestCounts {
    fn elapsed_minutes(&self, now: u64) -> usize {
        (now / 60)
            .saturating_sub(self.newest_minute)
            .min(MINUTES_PER_DAY as u64) as usize
    }

    fn record(&mut self, now: u64) {
        let elapsed = self.elapsed_minutes(now);
        if elapsed > 0 {
            self.buckets.rotate_right(elapsed);
            self.buckets[..elapsed].fill(0);
        }
        self.newest_minute = now / 60;
        self.buckets[0] = self.buckets[0].saturating_add(1);
        self.total = self.total.saturating_add(1);
    }

    fn totals(&self, now: u64) -> Value {
        // Age the windows even when idle, without moving any buckets on a read.
        let elapsed = self.elapsed_minutes(now);
        let count = |minutes: usize| {
            self.buckets[..minutes.saturating_sub(elapsed)]
                .iter()
                .fold(0u64, |sum, &n| sum.saturating_add(u64::from(n)))
        };
        json!({
            "total": self.total,
            "last_hour": count(60),
            "last_24h": count(MINUTES_PER_DAY),
        })
    }
}

struct SourceState {
    bucket: TokenBucket,
    requests: RequestCounts,
    /// Ordinary reservations still waiting to dispatch, including overdue tickets.
    booked: usize,
    cooling_until: Option<Instant>,
    failures: u32,
    /// Consecutive old-block requests cut off after at least 20 s in flight.
    old_block_misses: u32,
    old_block_retry_at: Option<Instant>,
    genesis_ok: Option<bool>,
    bad_until: u64,
    bad_reason: Option<String>,
    paused_until: u64,
    last_ok: Option<u64>,
    last_error: Option<String>,
    tip_height: Option<u32>,
    /// Its latest tip is on our chain or connected to it, so its chain
    /// includes our checkpoint (see [`Node::refuse_votes_against_proof`]).
    follows_us: bool,
    /// The tip whose headers we last connected for it, even if a retarget
    /// hold kept the newest ones back: polling the same tip again keeps
    /// `follows_us`.
    traced_tip: Option<BlockHash>,
    /// Invalidate earlier votes even if the source returns to the same tip.
    tip_version: u64,
    /// Its latest tip runs past a header more than two hours ahead of our
    /// clock (see [`Node::follow_tip`]).
    ahead_of_clock: bool,
    /// After a walk fails to connect, keep trying nearby tips but give
    /// this explorer a break from long walks until our tip changes or
    /// the wait runs out.
    catch_up_backoff: Option<CatchUpBackoff>,
    /// Resume the tip walk after a discovery error with a long cooldown.
    resume_tip_walk: bool,
    /// Last stored step this source matched. Recheck it before stepping further.
    last_matched_step: Option<(u32, BlockHash)>,
    behind_since: Option<u64>,
    lagging: bool,
    /// Spenders it named in a row and then said it doesn't have (see
    /// [`UNKNOWN_SPENDER_STRIKES`]).
    unknown_spenders: u32,
    fees: Option<Arc<FeeMap>>,
    fees_at: u64,
    /// How long this source took over its last walk-back header, not
    /// counting waits for its own request budget (see [`Node::walk_back`]).
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    walk_took: Option<Duration>,
    /// Walk-back headers it said it doesn't have, in a row, and when it may
    /// be asked for one again (see [`Node::walk_back`]).
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    walk_misses: u32,
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    walk_retry_at: Option<Instant>,
    /// Bulk walk answers it didn't have or that didn't link in full, in a
    /// row, and when it may be asked for one again (see [`Node::walk_bulk`]).
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    bulk_misses: u32,
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    bulk_retry_at: Option<Instant>,
}

#[derive(Clone, Copy)]
enum RequestKind {
    Lookup,
    Broadcast,
}

impl SourceState {
    fn set_tip_view(&mut self, follows_us: bool, traced_tip: Option<BlockHash>) {
        if self.follows_us != follows_us || self.traced_tip != traced_tip {
            self.tip_version += 1;
            self.follows_us = follows_us;
            self.traced_tip = traced_tip;
        }
    }

    fn allows_request(&self, now: u64, kind: RequestKind) -> bool {
        match kind {
            RequestKind::Lookup => self.paused_until <= now,
            RequestKind::Broadcast => self.genesis_ok == Some(true) && self.bad_until <= now,
        }
    }

    fn usable(&self, now: u64) -> bool {
        self.allows_request(now, RequestKind::Broadcast)
            && self.allows_request(now, RequestKind::Lookup)
    }
}

struct Handle {
    source: Arc<dyn Source>,
    state: Mutex<SourceState>,
    /// At most [`DOWNLOADS_PER_SOURCE`] block downloads from this source
    /// at once, whatever blocks they are (see [`Node::download_turn`]).
    downloads: [futures::lock::Mutex<()>; DOWNLOADS_PER_SOURCE],
}

/// How many block bodies we download from one source at the same time.
pub const DOWNLOADS_PER_SOURCE: usize = 2;

/// How many extra downloads of one block may run beside the first, each
/// started only after waiting [`IN_FLIGHT_WAIT`] (see
/// [`Node::fetch_block_from`]). Two, so two slow explorers can't hold up
/// a third, ready one, and still at most three downloads per block.
pub const EXTRA_DOWNLOADS_PER_BLOCK: usize = 2;

/// One block's download slots: the first download, and at most
/// [`EXTRA_DOWNLOADS_PER_BLOCK`] extra ones when the first takes longer
/// than [`IN_FLIGHT_WAIT`] (see [`Node::fetch_block_from`]).
#[derive(Default)]
struct DownloadSlot {
    first: futures::lock::Mutex<()>,
    extras: [futures::lock::Mutex<()>; EXTRA_DOWNLOADS_PER_BLOCK],
    progress: Mutex<DownloadProgress>,
}

impl DownloadSlot {
    async fn turn(&self, fallback: bool) -> futures::lock::MutexGuard<'_, ()> {
        // Wait our turn, but not for long. Giving up drops our place in the
        // queue (passing any wake-up on), so a stalled download holds up
        // nobody for more than IN_FLIGHT_WAIT.
        use futures::future::{Either, select};
        if let Some(guard) = self.first.try_lock() {
            guard
        } else if !crate::time::has_timer() {
            // No clock to bound the wait by (the demo, driven by hand,
            // where nothing stalls): wait.
            self.first.lock().await
        } else {
            let first = if fallback {
                // This RPC already waited for the first download. A fallback
                // can use a free extra slot without paying that wait again.
                None
            } else {
                let turn = std::pin::pin!(self.first.lock());
                let timer = std::pin::pin!(crate::time::sleep(IN_FLIGHT_WAIT));
                match select(turn, timer).await {
                    Either::Left((guard, _)) => Some(guard),
                    Either::Right(_) => None,
                }
                // Our place in the first slot's queue is dropped here,
                // passing any wake-up on.
            };
            match first {
                Some(guard) => guard,
                // Someone else's download is taking too long: a caller
                // gets its own copy if an extra slot is free (checked and
                // blamed the same way); the rest wait for whichever
                // download ends first.
                None => match self.extras.iter().find_map(|m| m.try_lock()) {
                    Some(guard) => guard,
                    None => {
                        let all = std::iter::once(&self.first).chain(&self.extras);
                        futures::future::select_all(all.map(|m| m.lock())).await.0
                    }
                },
            }
        }
    }
}

#[derive(Default)]
struct DownloadProgress {
    live: Vec<LiveDownload>,
    had_backup: bool,
    // Dropping the sender wakes every caller watching this hash.
    changed: Option<(oneshot::Sender<()>, DownloadChange)>,
}

type DownloadChange = futures::future::Shared<oneshot::Receiver<()>>;

struct LiveDownload {
    source: usize,
    since: Instant,
    started: Arc<AtomicBool>,
}

struct DownloadAttempt<'a> {
    slot: &'a DownloadSlot,
    started: Arc<AtomicBool>,
}

impl DownloadProgress {
    fn register<'a>(&mut self, slot: &'a DownloadSlot, source: usize) -> DownloadAttempt<'a> {
        self.had_backup = !self.live.is_empty();
        let started = Arc::new(AtomicBool::new(false));
        self.live.push(LiveDownload {
            source,
            since: Instant::now(),
            started: started.clone(),
        });
        DownloadAttempt { slot, started }
    }

    /// When another old-block request can start. A lone streaming source
    /// gets one backup at 30 s. Once it has had a backup, let it finish.
    fn next_attempt_in(&self, body_fallback_at: Instant) -> Option<Duration> {
        let Some(last) = self.live.last() else {
            return Some(Duration::ZERO);
        };
        if !crate::time::has_timer() || self.live.len() > EXTRA_DOWNLOADS_PER_BLOCK {
            return None;
        }
        let silence_at = last.since + OLD_BLOCK_FIRST_BYTE_WAIT;
        let sending = self.live.iter().any(|d| d.started.load(Ordering::Relaxed));
        let at = match (sending, self.had_backup) {
            (true, true) => return None,
            (true, false) => body_fallback_at,
            (false, true) => silence_at,
            (false, false) => silence_at.min(body_fallback_at),
        };
        Some(at.saturating_duration_since(Instant::now()))
    }

    fn changed(&mut self) -> DownloadChange {
        self.changed
            .get_or_insert_with(|| {
                let (tx, rx) = oneshot::channel();
                (tx, rx.shared())
            })
            .1
            .clone()
    }
}

impl Drop for DownloadAttempt<'_> {
    fn drop(&mut self) {
        let mut progress = lock(&self.slot.progress);
        progress
            .live
            .retain(|d| !Arc::ptr_eq(&d.started, &self.started));
        progress.changed.take();
    }
}

struct Pending {
    claim: Arc<futures::lock::Mutex<()>>,
    generation: u64,
    confirmation: Option<BlockHash>,
    // Which explorers verified a pending sighting at this best tip.
    unconfirmed_at_tip: Option<(BlockHash, BTreeSet<usize>)>,
    next_check: u64,
    // Even an expired saved entry might have been a watch. Check it on the
    // installed chain before deciding whether to make a final send.
    needs_restore_check: bool,
    // A disconnect or expiry calls for a POST even if the index says confirmed.
    resend: Option<ResendRound>,
    last_seen: usize,
    // Presence misses per source since it last served the transaction. The
    // value counts accepted re-sends, so repeated refusals alone don't warn.
    missed: BTreeMap<usize, u32>,
    hex: Arc<str>,
    posts: Arc<BroadcastPosts>,
    first_sent: u64,
    unseen_since: u64,
    last_check: u64,
    checks: u32,
}

#[derive(Default)]
struct ResendRound {
    final_send: bool,
    answered: BTreeSet<usize>,
    last_attempt: Option<u64>,
}

enum BroadcastSighting {
    Held {
        status_unconfirmed: bool,
    },
    Unverified,
    Missing {
        accepted: bool,
        already_confirmed: bool,
    },
    // Another transaction spending one of its inputs is proven on our best chain.
    Replaced {
        spender: Txid,
        block: BlockHash,
    },
}

struct BroadcastSends {
    answered: BTreeSet<usize>,
    accepted: usize,
    accepted_while_usable: usize,
    already_confirmed: usize,
    errors: Vec<RpcError>,
}

// Shared by RPCs and follow-ups for this transaction. A disconnect starts
// with a fresh book, so even a POST still in flight on the old branch is isolated.
#[derive(Default)]
struct BroadcastPosts {
    // Compared and updated under the pending lock. Kept here so an expired
    // entry's outstanding callers still agree on the newest accepted submission.
    last_submission: AtomicU64,
    sources: Mutex<HashMap<(usize, Arc<str>), InFlightPost>>,
    // How far each source has got looking for a mined conflict.
    conflict_scans: Mutex<HashMap<usize, ConflictScan>>,
}

/// Source `i`'s search of our inputs for a mined conflict. One can only
/// appear with a new block, so each tip needs every input looked at once.
#[derive(Clone, Copy)]
struct ConflictScan {
    tip: BlockHash,
    // The next input to look at, wrapping around.
    next: usize,
    // How many inputs got an answer at `tip`.
    answered: usize,
}

/// A conflict lookup that got no answer (a failed circuit, a 5xx, the
/// budget spent): look at that input again on the next check.
struct Unanswered;

#[derive(Default)]
struct PostSlot {
    sender: futures::lock::Mutex<()>,
    answer: std::sync::OnceLock<CompletedPost>,
    // An explicit caller can join a follow-up while it waits for budget.
    explicit: AtomicBool,
}

#[derive(Clone)]
struct CompletedPost {
    source: usize,
    #[cfg(feature = "server")]
    at: Instant,
    answer: PostAnswer,
}

#[cfg(feature = "server")]
struct BroadcastServer {
    runtime: tokio::runtime::Handle,
    node: Weak<Node>,
    drains: Arc<tokio::sync::Semaphore>,
    // Hung-up callers' sends that found every drain busy. They can't be
    // refused or finished inline, so shutdown waits for them separately.
    overflow: Mutex<tokio::task::JoinSet<()>>,
}

// One explicit send's POSTs. A client that hangs up (LDK Node gives a
// broadcast 5 s) makes the RPC server drop its call. The POSTs still
// outstanding then carry on in a drain, which starts the watch as soon as
// one explorer has taken it.
#[cfg(feature = "server")]
struct Fanout {
    node: Arc<Node>,
    txid: Txid,
    hex: Arc<str>,
    posts: Arc<BroadcastPosts>,
    submission: u64,
    watched: bool,
    pending: FuturesUnordered<futures::future::BoxFuture<'static, CompletedPost>>,
    answers: Vec<CompletedPost>,
}

#[cfg(feature = "server")]
impl Drop for Fanout {
    fn drop(&mut self) {
        // Empty once every POST has answered or a drain has taken the rest.
        if self.pending.is_empty() {
            return;
        }
        let Some(server) = self.node.broadcast_server.get() else {
            return;
        };
        let mut pending = std::mem::take(&mut self.pending);
        let mut answers = std::mem::take(&mut self.answers);
        let (node, txid, hex, posts) = (
            self.node.clone(),
            self.txid,
            self.hex.clone(),
            self.posts.clone(),
        );
        let (submission, watched) = (self.submission, self.watched);
        info!(%txid, outstanding = pending.len(), "broadcast caller went away; finishing the send");
        let drain = async move {
            // Watch it as soon as one explorer has taken it, as a send past
            // its deadline does: a shutdown while slower explorers are still
            // answering then saves it.
            let took = |p: &CompletedPost| {
                matches!(p.answer, PostAnswer::Accepted) && node.can_broadcast(p.source, node.now())
            };
            let mut taken = answers.iter().any(took);
            while !taken && let Some(answer) = pending.next().await {
                taken = took(&answer);
                answers.push(answer);
            }
            if taken {
                let _ = node.watch_broadcast(txid, hex, posts, submission, watched);
                while pending.next().await.is_some() {}
                return;
            }
            answers.sort_unstable_by_key(|p| p.source);
            let sends = node.count_broadcast_answers(answers);
            let _ = node.finish_broadcast(txid, hex, posts, submission, watched, sends);
        };
        if let Ok(permit) = server.drains.clone().try_acquire_owned() {
            server.runtime.spawn(async move {
                let _permit = permit;
                drain.await;
            });
        } else {
            let mut overflow = lock(&server.overflow);
            while overflow.try_join_next().is_some() {}
            overflow.spawn_on(drain, &server.runtime);
        }
    }
}

#[cfg(feature = "server")]
impl BroadcastServer {
    /// None means a timely acceptance qualified and a drain owns the remaining POSTs.
    async fn send(
        &self,
        mut fanout: Fanout,
        list: &[usize],
        cutoff: Instant,
    ) -> Option<BroadcastSends> {
        let mut slots = Vec::with_capacity(list.len());
        for &i in list {
            let slot = fanout.posts.slot(i, &fanout.hex, true);
            slots.push(slot.clone());
            let (node, hex, posts) = (
                fanout.node.clone(),
                fanout.hex.clone(),
                fanout.posts.clone(),
            );
            let txid = fanout.txid;
            fanout.pending.push(
                async move { node.post_to_source(txid, &hex, &posts, i, slot).await }.boxed(),
            );
        }
        let Fanout {
            node,
            txid,
            pending,
            answers,
            ..
        } = &mut fanout;
        // Poll ready POSTs before the timer, including an answer at exactly 55 s.
        let collect = async {
            while let Some(answer) = pending.next().await {
                answers.push(answer);
            }
        };
        if tokio::time::timeout_at(cutoff, collect).await.is_err() {
            // Sample eligibility when this caller processes the timer.
            let now = node.now();
            // Each slot covers one source, even if this caller's waiter has yet to wake.
            if !pending.is_empty()
                && slots.iter().filter_map(|s| s.answer.get()).any(|p| {
                    p.at <= cutoff
                        && matches!(p.answer, PostAnswer::Accepted)
                        && node.can_broadcast(p.source, now)
                })
                && let Ok(permit) = self.drains.clone().try_acquire_owned()
            {
                info!(%txid, outstanding = pending.len(), "broadcast accepted at deadline");
                let mut pending = std::mem::take(pending);
                self.runtime.spawn(async move {
                    let _permit = permit;
                    while pending.next().await.is_some() {}
                });
                return None;
            }
            while let Some(answer) = pending.next().await {
                answers.push(answer);
            }
        }
        let mut answers = std::mem::take(answers);
        answers.sort_unstable_by_key(|p| p.source);
        Some(node.count_broadcast_answers(answers))
    }
}

struct InFlightPost {
    slot: Weak<PostSlot>,
    started: Instant,
}

impl BroadcastPosts {
    fn slot(&self, i: usize, hex: &Arc<str>, explicit: bool) -> Arc<PostSlot> {
        let key = (i, hex.clone());
        let mut sources = lock(&self.sources);
        let now = Instant::now();
        sources.retain(|_, post| {
            post.slot.strong_count() > 0
                && now.saturating_duration_since(post.started) < BROADCAST_SHARE_LIMIT
        });
        let slot = sources
            .get(&key)
            .and_then(|post| post.slot.upgrade())
            .unwrap_or_else(|| {
                let slot = Arc::new(PostSlot::default());
                sources.insert(
                    key,
                    InFlightPost {
                        slot: Arc::downgrade(&slot),
                        started: now,
                    },
                );
                slot
            });
        if explicit {
            slot.explicit.store(true, Ordering::Relaxed);
        }
        slot
    }

    /// Where source `i` picks up looking for a mined conflict at `tip`, and
    /// how many of the transaction's `inputs` it still has to look at there.
    fn conflict_scan(&self, i: usize, tip: BlockHash, inputs: usize) -> (usize, usize) {
        match lock(&self.conflict_scans).get(&i) {
            Some(scan) if scan.tip == tip => (scan.next, inputs.saturating_sub(scan.answered)),
            Some(scan) => (scan.next, inputs),
            None => (0, inputs),
        }
    }

    fn conflict_scanned(&self, i: usize, tip: BlockHash, next: usize, answered: usize) {
        let mut scans = lock(&self.conflict_scans);
        let scan = scans.entry(i).or_insert(ConflictScan {
            tip,
            next,
            answered: 0,
        });
        if scan.tip != tip {
            scan.tip = tip;
            scan.answered = 0;
        }
        scan.next = next;
        scan.answered += answered;
    }
}

#[derive(Clone)]
enum PostAnswer {
    Accepted,
    AlreadyConfirmed,
    Refused(RpcError),
    Unavailable(RpcError),
    WrongTxid,
}

#[derive(Default)]
struct FeeSummaries {
    map: HashMap<BlockHash, Option<fees::BlockSummary>>,
    order: VecDeque<BlockHash>,
}

#[derive(Default)]
struct MempoolSightings {
    first_seen: HashMap<Txid, (u64, u32)>,
    order: VecDeque<Txid>,
}

impl MempoolSightings {
    fn record(&mut self, txid: Txid, time: u64, height: u32) -> (u64, u32) {
        // Keep first-seen metadata in memory, bounded even for external txids.
        const CAPACITY: usize = 4096;
        if let Some(&seen) = self.first_seen.get(&txid) {
            return seen;
        }
        if self.order.len() == CAPACITY
            && let Some(old) = self.order.pop_front()
        {
            self.first_seen.remove(&old);
        }
        self.order.push_back(txid);
        self.first_seen.insert(txid, (time, height));
        (time, height)
    }
}

impl FeeSummaries {
    fn insert(
        &mut self,
        hash: BlockHash,
        summary: Option<fees::BlockSummary>,
        chain: &HeaderChain,
    ) {
        // Keep a catch-up batch and competing branches independently of raw-body eviction.
        const CAPACITY: usize = 4096;
        // Two downloads of the same block can both arrive: keep the first.
        if self.map.contains_key(&hash) {
            return;
        }
        if self.order.len() == CAPACITY {
            let index = self
                .order
                .iter()
                .position(|hash| {
                    chain
                        .confirmations(hash)
                        .is_none_or(|depth| depth > fees::BAND_HEIGHTS)
                })
                .expect("the fee window is smaller than the cache");
            let old = self.order.remove(index).expect("fee cache order");
            self.map.remove(&old);
        }
        self.map.insert(hash, summary);
        self.order.push_back(hash);
    }
}

#[derive(Default)]
struct BlockCache {
    map: HashMap<BlockHash, Arc<Vec<u8>>>,
    order: VecDeque<BlockHash>,
    bytes: usize,
    recent: Vec<BlockHash>,
    recent_depth: usize,
}

impl BlockCache {
    fn get(&self, h: &BlockHash) -> Option<Arc<Vec<u8>>> {
        self.map.get(h).cloned()
    }
    #[cfg(feature = "server")]
    fn pin_recent(&mut self, chain: &HeaderChain) {
        let tip = chain.tip_height();
        let heights = tip.saturating_sub(RECENT_BLOCKS - 1)..=tip;
        self.recent_depth = (tip - *heights.start() + 1) as usize;
        self.recent = heights
            .rev()
            .map_while(|h| chain.hash_at(h).or_else(|| chain.proven_hash_below(h)))
            .collect();
        self.extend_pins();
    }

    // At a fresh checkpoint the node may know only the hash of its parent.
    // Each verified body authenticates the next hash further back.
    fn extend_pins(&mut self) {
        while self.recent.len() < self.recent_depth {
            let Some(raw) = self.recent.last().and_then(|h| self.map.get(h)) else {
                break;
            };
            let Ok((header, _)) = bitcoin::consensus::encode::deserialize_partial::<Header>(raw)
            else {
                break;
            };
            self.recent.push(header.prev_blockhash);
        }
    }

    fn insert(&mut self, h: BlockHash, raw: Arc<Vec<u8>>) {
        if self.map.contains_key(&h) {
            return;
        }
        self.bytes += raw.len();
        self.map.insert(h, raw);
        self.order.push_back(h);
        self.extend_pins();
        while self.bytes > BLOCK_CACHE_BYTES {
            let at = self
                .order
                .iter()
                .position(|h| !self.recent.contains(h))
                .expect("six verified blocks fit in the cache");
            let old = self.order.remove(at).expect("cache order");
            if let Some(r) = self.map.remove(&old) {
                self.bytes -= r.len();
            }
        }
    }
}

struct CatchUpBackoff {
    our_tip: BlockHash,
    retry_at: u64,
    wait_secs: u64,
}

enum CatchUpStart {
    Tip,
    UnmatchedCheckpoint(u32),
    Step(BlockHash),
}

enum SpendCheck {
    Proven,
    Disproven,
    Unknown,
}

pub struct Node {
    #[cfg(feature = "server")]
    pub(crate) zmq: std::sync::OnceLock<crate::zmq::Publisher>,
    #[cfg(feature = "server")]
    pub(crate) electrum_connections: Mutex<crate::electrum::Connections>,
    #[cfg(feature = "server")]
    pub(crate) subscription_slots: Arc<tokio::sync::Semaphore>,
    #[cfg(feature = "server")]
    pub(crate) subscription_refresh: tokio::sync::Mutex<()>,
    #[cfg(feature = "server")]
    /// The chain lock and history cache mutex must never nest in either order.
    /// Snapshot chain membership and release the lock before updating history.
    history_cache: Arc<Mutex<history::Cache>>,
    #[cfg(feature = "server")]
    history_omissions: Mutex<history::OmissionAlarms>,
    /// Per source, the blocks right after our tip that its merkle proofs
    /// used before we had them (see `check_proof` in node/electrum.rs).
    #[cfg(feature = "server")]
    ahead_claims: Mutex<HashMap<usize, Vec<(u32, BlockHash)>>>,
    #[cfg(feature = "server")]
    electrum_slots: Arc<tokio::sync::Semaphore>,
    #[cfg(feature = "server")]
    electrum_relays: Mutex<HashMap<Txid, electrum::Relay>>,
    #[cfg(feature = "server")]
    relayed_witnesses: Mutex<electrum::RelayedWitnesses>,
    settings: Settings,
    clock: Arc<dyn Clock>,
    sources: Vec<Handle>,
    chain: RwLock<HeaderChain>,
    ready: AtomicBool,
    #[cfg(feature = "server")]
    shutdown_requested: tokio::sync::watch::Sender<bool>,
    blocks: Mutex<BlockCache>,
    fee_summaries: Mutex<FeeSummaries>,
    #[cfg(feature = "server")]
    recent_changed: std::sync::OnceLock<tokio::sync::Notify>,
    pending: Mutex<BTreeMap<Txid, Pending>>,
    mempool_sightings: Mutex<MempoolSightings>,
    // Shares explicit sends while there is no pending entry (before the first
    // acceptance, or when expiry finishes before an overlapping renewal).
    starting_posts: Mutex<HashMap<Txid, Weak<BroadcastPosts>>>,
    // Broadcasts retired for a conflict mined in this block, until it is
    // BROADCAST_WATCH_DEPTH deep (see Node::retire_broadcast).
    replaced_broadcasts: Mutex<BTreeMap<Txid, (BlockHash, Pending)>>,
    #[cfg(feature = "server")]
    broadcast_server: std::sync::OnceLock<BroadcastServer>,
    broadcast_slots: [futures::lock::Mutex<()>; 4],
    resend_slots: [futures::lock::Mutex<()>; 4],
    next_generation: AtomicU64,
    next_submission: AtomicU64,
    tip_polled: AtomicBool,
    /// State loaded from disk, used by the next [`Node::start`].
    saved: Mutex<Option<crate::state::SavedState>>,
    /// We resumed from a saved state: not "synced" until two sources' tips
    /// are seen on (or connected to) our chain.
    restored: AtomicBool,
    alarms: Mutex<BTreeMap<String, Alarm>>,
    #[cfg(feature = "server")]
    rpc_login_failures: Mutex<RpcLoginFailures>,
    last_fee_refresh: Mutex<Option<u64>>,
    rotation: AtomicUsize,
    started_at: u64,
    /// When (node clock) a source request or a poll round last finished,
    /// successful or not. The systemd watchdog pings only while this is
    /// recent, so a hung node gets restarted instead of serving a stale tip.
    last_progress: AtomicU64,
    /// Headers below the checkpoint that two sources agreed on (see
    /// [`Node::deep_hash_at`]). Cross-checked, not proven to link to our
    /// chain, so they're kept apart from it.
    deep: Mutex<DeepHeaders>,
    /// One old-block lookup at a time (see [`Node::deep_hash_at`]).
    deep_lookup: futures::lock::Mutex<()>,
    /// Fetches of a proven height's header, one at a time, apart from the
    /// voted lookups so a slow vote can't hold up a proven answer.
    proven_fetch: futures::lock::Mutex<()>,
    /// Cleaned names of RPC methods clients asked for that we don't support
    /// (at most [`UNSUPPORTED_RPC_MAX`]); shown on `/status`.
    unsupported_rpc: Mutex<BTreeSet<String>>,
    /// One block download per hash at a time (see [`Node::fetch_block_from`]).
    in_flight: Mutex<HashMap<BlockHash, Arc<DownloadSlot>>>,
    /// Blocks refused because their signet solution can't be judged here,
    /// with why (see [`Node::fetch_block_from`]).
    unjudged: Mutex<HashMap<BlockHash, String>>,
    /// A failure to decode belongs to one source's copy. Other sources
    /// can still supply the same block or transaction.
    unreadable: Mutex<HashMap<DataId, Unreadable>>,
    /// Unjudgeable blocks that stopped us following a source's chain, with
    /// the work their branch would have and why. The warning stays while
    /// one of them could still be the best chain (see
    /// [`Node::refresh_unjudged_alarm`]).
    blocked_unjudged: Mutex<HashMap<BlockHash, (Work, String)>>,
    /// The retarget height we're holding back at, if any (see
    /// [`Node::poll_tip`]).
    retarget_hold: Mutex<Option<u32>>,
    /// Consensus parameters other than the network's, for tests only (see
    /// [`Node::with_chain_params`]).
    chain_params: Option<bitcoin::params::Params>,
    /// One walk back from the checkpoint at a time (see [`Node::walk_back`]).
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    walk_lock: futures::lock::Mutex<()>,
    /// This round's walk-back time limit (see [`WALK_BACK_ROUND_LIMIT_MAX`]).
    #[cfg_attr(not(feature = "signet-check"), allow(dead_code))]
    walk_limit: Mutex<Duration>,
}

/// One caller's share of a block's download slot. Dropping it (normally or
/// because the caller gave up) removes the slot once nobody else holds it,
/// so a cancelled download leaves nothing behind.
struct InFlightEntry<'a> {
    map: &'a Mutex<HashMap<BlockHash, Arc<DownloadSlot>>>,
    hash: BlockHash,
    slot: Option<Arc<DownloadSlot>>,
}

impl<'a> InFlightEntry<'a> {
    fn join(map: &'a Mutex<HashMap<BlockHash, Arc<DownloadSlot>>>, hash: BlockHash) -> Self {
        let slot = lock(map).entry(hash).or_default().clone();
        Self {
            map,
            hash,
            slot: Some(slot),
        }
    }

    fn slot(&self) -> &DownloadSlot {
        self.slot.as_ref().expect("held until dropped")
    }
}

impl Drop for InFlightEntry<'_> {
    fn drop(&mut self) {
        // Every clone is made and dropped under the map's lock, so the
        // count is exact: 1 means only the map holds it now.
        let mut map = lock(self.map);
        drop(self.slot.take());
        if map
            .get(&self.hash)
            .is_some_and(|s| Arc::strong_count(s) == 1)
        {
            map.remove(&self.hash);
        }
    }
}

/// Only short, conventional RPC names may reach diagnostics.
pub(crate) fn rpc_method_label(method: &str) -> &str {
    if (1..=32).contains(&method.len())
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !(method.len() >= 16 && method.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        method
    } else {
        "<invalid>"
    }
}

/// How many distinct unsupported RPC method names to remember.
pub const UNSUPPORTED_RPC_MAX: usize = 64;

/// How many unjudgeable blocks to remember (forgotten all at once past this).
const UNJUDGED_MAX: usize = 1024;
/// Allow a fresh download after a possibly broken transfer.
const UNREADABLE_RETRY_SECS: u64 = 600;

/// Raised while blocks look more than two hours ahead of our clock.
const CLOCK_BEHIND: &str = "clock-behind";

/// What fetching a block from one source came to.
/// Why a saved state wasn't resumed.
enum Restore {
    /// Too few sources answered to prove it; try again next round.
    TryLater(Box<crate::state::SavedState>, String),
    /// It doesn't hold up; start fresh.
    Discard(String),
}

/// Why a saved checkpoint couldn't be proven again.
enum Reprove {
    TooFew(String),
    Refused(String),
}

enum BlockDispatch<'a> {
    Ordinary,
    Old(&'a OldBlockDeadline),
    // A broadcast follow-up's own circuit (see [`Node::call_on`]).
    Isolated(&'a Arc<dyn Source>),
    #[cfg(feature = "server")]
    Electrum(Arc<dyn Source>),
}

enum Fetched {
    /// Proven to be the block (and on signet, signed); now in the cache.
    Verified(Arc<Vec<u8>>),
    /// The source didn't supply it (not found, down, rate-limited).
    Missing,
    /// The source served something provably false.
    Lied,
    /// We can't read this copy. Keep asking for a proven one.
    Undecodable(String),
    /// A real copy of the block, but we can't judge its signet signature.
    Unjudged(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum DataId {
    Block(BlockHash),
    Tx(Txid),
}

impl DataId {
    fn code(self) -> &'static str {
        match self {
            Self::Block(_) => "undecodable-block",
            Self::Tx(_) => "undecodable-tx",
        }
    }
}

impl std::fmt::Display for DataId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block(hash) => write!(f, "block {hash}"),
            Self::Tx(txid) => write!(f, "transaction {txid}"),
        }
    }
}

enum WarnUntil {
    NewBlock,
    MoreWork(Work),
    CaughtUp(Work),
}

#[derive(Default)]
struct Unreadable {
    copies: HashMap<usize, (sha256::Hash, u64)>,
    warning: Option<(WarnUntil, String)>,
}

/// Only a fresh block in this pass can contradict a proof. A remembered
/// refusal still rules out "not found", but can never earn a later ban.
struct CopyLookup<'a> {
    node: &'a Node,
    id: DataId,
    fresh: Vec<usize>,
    refused: bool,
}

impl<'a> CopyLookup<'a> {
    fn new(node: &'a Node, id: DataId) -> Self {
        Self {
            node,
            id,
            fresh: Vec::new(),
            refused: false,
        }
    }

    fn remembered(&mut self, i: usize) -> bool {
        let cached = self.node.was_unreadable(self.id, i);
        self.refused |= cached;
        cached
    }

    fn unreadable(&mut self, source: Option<usize>) {
        self.refused = true;
        self.fresh.extend(source);
    }

    fn block_reply(&mut self, source: Option<usize>, reply: Fetched) -> Option<Fetched> {
        match reply {
            Fetched::Verified(_) => self.proven(),
            Fetched::Unjudged(_) => {}
            Fetched::Undecodable(_) => {
                self.unreadable(source);
                return None;
            }
            Fetched::Missing | Fetched::Lied => return None,
        }
        Some(reply)
    }

    fn cached_block(&mut self, hash: BlockHash) -> Option<Fetched> {
        let cached = self.node.cached_block(hash)?;
        self.block_reply(None, cached)
    }

    fn unavailable_block(&self) -> Fetched {
        if self.refused {
            Fetched::Undecodable(format!(
                "cannot decode {} and no copy could be proven",
                self.id
            ))
        } else {
            Fetched::Missing
        }
    }

    fn proven(&mut self) {
        self.refused = false;
        // A txid doesn't commit to the witness or its serialization.
        if let DataId::Tx(_) = self.id {
            self.node.clear_unreadable(self.id);
            return;
        }
        for &i in &self.fresh {
            let reason = format!(
                "served unreadable bytes for {}, but another copy was proven against our header",
                self.id
            );
            self.node.set_ban(i, reason, true);
        }
    }
}

// Also report a refusal if the lookup runs out of time waiting for a fallback.
impl Drop for CopyLookup<'_> {
    fn drop(&mut self) {
        if self.refused {
            self.node.warn_unreadable(self.id, None);
        }
    }
}

/// How many below-checkpoint headers to remember.
const DEEP_CACHE_MAX: usize = 4096;

#[derive(Default)]
struct DeepHeaders {
    by_height: HashMap<u32, BlockHash>,
    by_hash: HashMap<BlockHash, (u32, Header)>,
    /// Oldest first, for eviction.
    order: VecDeque<BlockHash>,
}

impl DeepHeaders {
    fn hash_at(&self, height: u32) -> Option<BlockHash> {
        self.by_height.get(&height).copied()
    }

    fn insert(&mut self, height: u32, hash: BlockHash, header: Header) {
        if self.by_hash.contains_key(&hash) {
            return;
        }
        while self.order.len() >= DEEP_CACHE_MAX {
            if let Some(old) = self.order.pop_front()
                && let Some((h, _)) = self.by_hash.remove(&old)
            {
                self.by_height.remove(&h);
            }
        }
        self.by_height.insert(height, hash);
        self.by_hash.insert(hash, (height, header));
        self.order.push_back(hash);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One wallet RPC. Only requests already dispatched and still waiting when
/// its timer wins, after at least 20 s in flight, count as misses. Other
/// cancellations can happen normally (for instance, when the walk proves the answer).
struct OldBlockDeadline {
    at: Instant,
    expired: AtomicBool,
}

impl OldBlockDeadline {
    fn new() -> Self {
        Self {
            at: Instant::now() + OLD_BLOCK_DEADLINE,
            expired: AtomicBool::new(false),
        }
    }

    async fn run<T>(&self, lookup: impl Future<Output = T>) -> Option<T> {
        use futures::future::{Either, select};
        if !crate::time::has_timer() {
            return Some(lookup.await);
        }
        // select polls its first future first, so a ready answer wins a tie.
        match select(
            std::pin::pin!(lookup),
            std::pin::pin!(crate::time::sleep(
                self.at.saturating_duration_since(Instant::now())
            )),
        )
        .await
        {
            Either::Left((answer, _)) => Some(answer),
            Either::Right(_) => {
                self.expired.store(true, Ordering::Relaxed);
                None
            }
        }
    }

    async fn call<T, Fut: Future<Output = Result<T, SourceError>>>(
        &self,
        node: &Node,
        i: usize,
        f: impl FnOnce(Arc<dyn Source>) -> Fut,
    ) -> Result<T, SourceError> {
        let cutoff = crate::time::has_timer().then_some(self.at);
        if cutoff.is_some_and(|at| Instant::now() >= at) {
            // Let the outer timer perform the final proof and disagreement checks.
            return futures::future::pending().await;
        }
        node.call_before(i, cutoff, |s| async move {
            let _sent = OldBlockRequest {
                deadline: self,
                node,
                source: i,
                sent_at: Instant::now(),
            };
            let answer = f(s).await;
            if answer.is_ok() {
                let mut st = lock(&node.sources[i].state);
                st.old_block_misses = 0;
                st.old_block_retry_at = None;
            }
            answer
        })
        .await
    }
}

struct OldBlockRequest<'a> {
    deadline: &'a OldBlockDeadline,
    node: &'a Node,
    source: usize,
    sent_at: Instant,
}

impl Drop for OldBlockRequest<'_> {
    fn drop(&mut self) {
        if self.deadline.expired.load(Ordering::Relaxed)
            && self.deadline.at.saturating_duration_since(self.sent_at) >= Duration::from_secs(20)
        {
            let mut st = lock(&self.node.sources[self.source].state);
            st.old_block_misses += 1;
            let wait = backoff(st.old_block_misses, (self.node.settings.jitter)());
            st.old_block_retry_at = Some(self.deadline.at + wait);
        }
    }
}

/// A slot is spent only when the request reaches dispatch.
struct ReservedToken<'a> {
    state: &'a Mutex<SourceState>,
    ticket: u64,
    sent: bool,
}

impl ReservedToken<'_> {
    fn dispatch(
        mut self,
        deadline: Option<Instant>,
        clock: &dyn Clock,
        kind: RequestKind,
    ) -> Result<bool, SourceError> {
        let mut st = lock(self.state);
        let now = Instant::now();
        if deadline.is_some_and(|at| now >= at) {
            return Ok(false);
        }
        // A pause or cooldown may have started while this request waited.
        if !st.allows_request(clock.now(), kind)
            || st.cooling_until.is_some_and(|until| now < until)
        {
            return Err(SourceError::Cooling);
        }
        st.bucket.dispatch(self.ticket);
        st.booked -= 1;
        self.sent = true;
        Ok(true)
    }
}

impl Drop for ReservedToken<'_> {
    fn drop(&mut self) {
        if !self.sent {
            let mut st = lock(self.state);
            st.bucket.refund(self.ticket);
            st.booked -= 1;
        }
    }
}

fn old_block_timeout() -> RpcError {
    RpcError::new(
        RPC_MISC_ERROR,
        "Sources took too long for this old block. Try again.",
    )
}

impl Node {
    pub fn new(settings: Settings, sources: Vec<Arc<dyn Source>>, clock: Arc<dyn Clock>) -> Self {
        let genesis = bitcoin::constants::genesis_block(settings.network).header;
        let now_i = Instant::now();
        let handles = sources
            .into_iter()
            .map(|source| Handle {
                source,
                downloads: Default::default(),
                state: Mutex::new(SourceState {
                    bucket: TokenBucket::new(settings.requests_per_sec, settings.burst, now_i),
                    requests: RequestCounts {
                        total: 0,
                        newest_minute: 0,
                        buckets: [0; MINUTES_PER_DAY],
                    },
                    booked: 0,
                    cooling_until: None,
                    failures: 0,
                    old_block_misses: 0,
                    old_block_retry_at: None,
                    genesis_ok: None,
                    bad_until: 0,
                    bad_reason: None,
                    paused_until: 0,
                    last_ok: None,
                    last_error: None,
                    tip_height: None,
                    follows_us: false,
                    traced_tip: None,
                    tip_version: 0,
                    ahead_of_clock: false,
                    catch_up_backoff: None,
                    resume_tip_walk: false,
                    last_matched_step: None,
                    behind_since: None,
                    lagging: false,
                    unknown_spenders: 0,
                    fees: None,
                    fees_at: 0,
                    walk_took: None,
                    walk_misses: 0,
                    walk_retry_at: None,
                    bulk_misses: 0,
                    bulk_retry_at: None,
                }),
            })
            .collect();
        let started_at = clock.now();
        Self {
            #[cfg(feature = "server")]
            zmq: Default::default(),
            #[cfg(feature = "server")]
            electrum_connections: Default::default(),
            #[cfg(feature = "server")]
            subscription_slots: Arc::new(tokio::sync::Semaphore::new(
                crate::electrum::MAX_TOTAL_SUBSCRIPTIONS,
            )),
            #[cfg(feature = "server")]
            subscription_refresh: Default::default(),
            #[cfg(feature = "server")]
            history_omissions: Default::default(),
            #[cfg(feature = "server")]
            ahead_claims: Default::default(),
            #[cfg(feature = "server")]
            history_cache: Default::default(),
            #[cfg(feature = "server")]
            electrum_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            #[cfg(feature = "server")]
            electrum_relays: Default::default(),
            #[cfg(feature = "server")]
            relayed_witnesses: Default::default(),
            chain: RwLock::new(HeaderChain::new(settings.network, 0, genesis)),
            settings,
            clock,
            sources: handles,
            ready: AtomicBool::new(false),
            #[cfg(feature = "server")]
            shutdown_requested: tokio::sync::watch::Sender::new(false),
            blocks: Mutex::new(BlockCache::default()),
            fee_summaries: Mutex::default(),
            #[cfg(feature = "server")]
            recent_changed: Default::default(),
            pending: Mutex::new(BTreeMap::new()),
            mempool_sightings: Mutex::default(),
            starting_posts: Default::default(),
            replaced_broadcasts: Default::default(),
            #[cfg(feature = "server")]
            broadcast_server: Default::default(),
            broadcast_slots: Default::default(),
            resend_slots: Default::default(),
            next_generation: AtomicU64::new(0),
            next_submission: AtomicU64::new(1),
            tip_polled: AtomicBool::new(false),
            saved: Mutex::new(None),
            restored: AtomicBool::new(false),
            alarms: Mutex::new(BTreeMap::new()),
            #[cfg(feature = "server")]
            rpc_login_failures: Mutex::default(),
            last_fee_refresh: Mutex::new(None),
            rotation: AtomicUsize::new(0),
            started_at,
            last_progress: AtomicU64::new(started_at),
            deep: Mutex::new(DeepHeaders::default()),
            deep_lookup: futures::lock::Mutex::new(()),
            proven_fetch: futures::lock::Mutex::new(()),
            unsupported_rpc: Mutex::new(BTreeSet::new()),
            in_flight: Mutex::new(HashMap::new()),
            unjudged: Mutex::new(HashMap::new()),
            unreadable: Mutex::new(HashMap::new()),
            blocked_unjudged: Mutex::new(HashMap::new()),
            retarget_hold: Mutex::new(None),
            chain_params: None,
            walk_lock: futures::lock::Mutex::new(()),
            walk_limit: Mutex::new(WALK_BACK_ROUND_LIMIT),
        }
    }

    /// Check headers with these consensus parameters instead of the
    /// network's. For tests only: they give regtest a short retarget
    /// interval, so the difficulty rules can be tested on blocks a test can
    /// mine (see [`HeaderChain::with_params`]).
    #[doc(hidden)]
    pub fn with_chain_params(mut self, params: bitcoin::params::Params) -> Self {
        self.chain_params = Some(params);
        self
    }

    /// The block hash at a height below our checkpoint, for wallets that
    /// look up old blocks (LND's wallet searches from block 0 for its
    /// "birthday", then rescans from there). Heights the walk back from
    /// the checkpoint proved, and the one just below the lowest header we
    /// hold (it names that block's hash), are answered from that proof and
    /// never voted on; a source voting against it, even one whose vote
    /// was already on its way, is marked bad. The rest we can't prove link
    /// to our chain, so we cross-check and fail closed:
    /// - two usable sources are asked (rotating). If they agree, that's the
    ///   answer. If not, the rest are asked too, and a hash wins only with
    ///   at least two votes and a strict majority; otherwise we refuse.
    ///   Either way a disagreement raises an alarm (we can't prove who's
    ///   wrong, so nobody is marked bad for it);
    /// - the header must hash to that block and meet its own proof-of-work
    ///   target within the network's limit. A source serving a header that
    ///   doesn't is marked bad. (On signet that target is very easy, so the
    ///   real protection here is the two-source agreement.)
    ///
    /// Old headers don't get their signet signature checked here: that
    /// needs the whole block, and LND's birthday search and rescan walk
    /// hundreds of old heights, so it would double the requests of a lookup
    /// that already fails closed on any disagreement. When a wallet then
    /// asks for an old block's contents, [`Node::get_block`] does check its
    /// signature, and a source serving one from another signet is marked
    /// bad there.
    ///
    /// Lookups run one at a time, so a wallet rescan can't book the sources'
    /// request budget far ahead of tip polling. The tip, which Lightning's
    /// safety depends on, never comes from here.
    pub async fn deep_hash_at(&self, height: u32) -> Result<BlockHash, RpcError> {
        let deadline = OldBlockDeadline::new();
        let mut answers = Vec::new();
        if let Some(answer) = deadline
            .run(self.lookup_old_hash(height, &deadline, &mut answers))
            .await
        {
            return answer;
        }
        self.drop_impossible_votes(height, &mut answers);
        if let Some(hash) = self.refuse_votes_against_proof(height, &answers) {
            return Ok(hash);
        }
        answers.retain(|&(i, _)| self.usable(i, self.clock.now()));
        self.warn_old_block_disagreement(height, &answers);
        Err(old_block_timeout())
    }

    async fn lookup_old_hash(
        &self,
        height: u32,
        deadline: &OldBlockDeadline,
        answers: &mut Vec<(usize, BlockHash)>,
    ) -> Result<BlockHash, RpcError> {
        if height >= self.read_chain().base_height() {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Block height out of range",
            ));
        }
        let mut turn = None;
        loop {
            let proven = self.read_chain().proven_hash_below(height);
            if let Some(h) = proven {
                return Ok(self.proven_answer(height, h, deadline).await);
            }
            let cached = lock(&self.deep).hash_at(height);
            if let Some(h) = cached.filter(|h| !self.impossible_below_checkpoint(height, h)) {
                return Ok(h);
            }
            if turn.is_some() {
                return self.vote_old_hash(height, deadline, answers).await;
            }
            turn = self.while_unproven(height, self.deep_lookup.lock()).await;
        }
    }

    /// Stop waiting if the walk proves this height meanwhile.
    async fn while_unproven<T>(&self, height: u32, wait: impl Future<Output = T>) -> Option<T> {
        use futures::future::{Either, select};
        if !crate::time::has_timer() {
            return Some(wait.await);
        }
        let proof = async {
            loop {
                crate::time::sleep(Duration::from_secs(1)).await;
                if self.read_chain().proven_hash_below(height).is_some() {
                    break;
                }
            }
        };
        match select(std::pin::pin!(wait), std::pin::pin!(proof)).await {
            Either::Left((value, _)) => Some(value),
            Either::Right(_) => None,
        }
    }

    async fn vote_old_hash(
        &self,
        height: u32,
        deadline: &OldBlockDeadline,
        answers: &mut Vec<(usize, BlockHash)>,
    ) -> Result<BlockHash, RpcError> {
        let order = self.old_block_sources();
        if order.len() < MIN_AGREEING {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "fewer than two sources are usable for old blocks right now",
            ));
        }
        let ask = |i| async move {
            let reply = deadline
                .call(self, i, |s| async move { s.block_hash_at(height).await })
                .await;
            (i, reply)
        };
        let mut missed = Vec::new();
        let mut collect_votes = async |batch: &[usize], answers: &mut Vec<(usize, BlockHash)>| {
            let mut pending: FuturesUnordered<_> = batch.iter().copied().map(ask).collect();
            while let Some((i, reply)) = pending.next().await {
                match reply {
                    Ok(h) => {
                        answers.push((i, h));
                        self.drop_impossible_votes(height, answers);
                    }
                    Err(
                        SourceError::Transport(_)
                        | SourceError::RateLimited { .. }
                        | SourceError::Cooling
                        | SourceError::Http { status: 500.., .. },
                    ) => missed.push(i),
                    Err(_) => {}
                }
            }
            self.drop_impossible_votes(height, answers);
            answers.retain(|&(i, _)| self.usable(i, self.clock.now()));
        };
        let (first, rest) = order.split_at(MIN_AGREEING);
        collect_votes(first, answers).await;
        if !rest.is_empty() && Self::old_block_winner(answers).is_none() {
            // The walk may have settled the disagreement during the first vote.
            if let Some(h) = self.refuse_votes_against_proof(height, answers) {
                return Ok(self.proven_answer(height, h, deadline).await);
            }
            collect_votes(rest, answers).await;
        }
        // The first votes and retry candidates keep their original source
        // order even when a later voter answered first.
        let position = |i| order.iter().position(|&source| source == i);
        answers.sort_by_key(|&(i, _)| position(i));
        missed.sort_by_key(|&i| position(i));
        // One missed lookup used to fail the whole call, and LND's rescan
        // doesn't ask again (2026-11-17). So when there's no winner yet, ask
        // each missed source once more, after its own backoff has run out,
        // never sooner. Still two agreeing answers or nothing.
        if Self::old_block_winner(answers).is_none() && !missed.is_empty() {
            let now = Instant::now();
            let waits: Vec<(usize, Duration)> = missed
                .iter()
                .map(|&i| {
                    let until = lock(&self.sources[i].state).cooling_until;
                    (
                        i,
                        until.map_or(Duration::ZERO, |u| u.saturating_duration_since(now)),
                    )
                })
                .filter(|(_, d)| *d <= OLD_BLOCK_RETRY_MAX_WAIT)
                .collect();
            if let Some(wait) = waits.iter().map(|(_, d)| *d).max() {
                crate::time::sleep(wait).await;
                // Caught lying while we waited: not asked.
                let now = self.clock.now();
                let mut out: Vec<usize> = waits
                    .into_iter()
                    .map(|(i, _)| i)
                    .filter(|&i| self.usable(i, now))
                    .collect();
                let mut pending: FuturesUnordered<_> = out.iter().copied().map(ask).collect();
                // Stop as soon as the answers still out can't change the
                // outcome, so one hung source can't hold the wallet's call
                // past its timeout (LND's and CLN's are 60 s).
                while let Some((i, r)) = pending.next().await {
                    if let Ok(h) = r {
                        answers.push((i, h));
                        self.drop_impossible_votes(height, answers);
                    }
                    out.retain(|&j| j != i);
                    let now = self.clock.now();
                    answers.retain(|&(j, _)| self.usable(j, now));
                    // Votes still out from sources since caught lying would
                    // be dropped anyway, so they don't hold us up.
                    let still_out = out.iter().filter(|&&j| self.usable(j, now)).count();
                    let lead = Self::old_block_votes(answers).first().map_or(0, |v| v.1);
                    if Self::old_block_winner(answers).is_some()
                        && 2 * lead > answers.len() + still_out
                    {
                        break;
                    }
                }
            }
        }
        self.drop_impossible_votes(height, answers);
        answers.retain(|&(i, _)| self.usable(i, self.clock.now()));
        // The walk back may have proven this height while we asked: then
        // that answers it, and a vote against it is a provable lie.
        if let Some(h) = self.refuse_votes_against_proof(height, answers) {
            return Ok(self.proven_answer(height, h, deadline).await);
        }
        if !self.warn_old_block_disagreement(height, answers)
            && Self::old_block_winner(answers).is_some()
        {
            // Cleared by agreement, never by sources that didn't answer.
            self.clear_alarm("old-block-disagreement");
        }
        let Some(winner) = Self::old_block_winner(answers) else {
            let why = if answers.len() < MIN_AGREEING {
                "fewer than two sources answered for this height"
            } else {
                "sources disagree about the block at this height"
            };
            return Err(RpcError::new(RPC_MISC_ERROR, why));
        };
        let genesis = bitcoin::constants::genesis_block(self.settings.network).block_hash();
        if winner == genesis && height != 0 {
            // Genesis is the block whose parent is all zeros: height 0 only.
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "sources gave the genesis block for a later height",
            ));
        }
        if self.read_chain().contains(&winner) {
            // A block on our proven chain can't also be an old one below it.
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "sources gave a block from our own chain for an older height",
            ));
        }
        let hash = winner;
        // Every vote stays in `answers` for the proof checks below: a
        // minority vote the walk proves wrong meanwhile is still blamed.
        let voters: Vec<usize> = answers
            .iter()
            .filter(|(_, h)| *h == hash)
            .map(|&(i, _)| i)
            .collect();
        let params = bitcoin::params::Params::new(self.settings.network);
        for i in voters {
            let fetch = deadline.call(self, i, move |s| async move { s.header(hash).await });
            let Some(reply) = self.while_unproven(height, fetch).await else {
                break;
            };
            let Ok(header) = reply else {
                continue;
            };
            let pow_ok =
                derive_target(header.bits, &params).is_some_and(|t| header.validate_pow(t).is_ok());
            if header.block_hash() != hash || !pow_ok {
                self.mark_bad(i, format!("served a bad header for old block {hash}"));
                continue;
            }
            // Checked again just before answering: the walk goes on while
            // we fetch.
            if let Some(h) = self.refuse_votes_against_proof(height, answers) {
                return Ok(self.proven_answer(height, h, deadline).await);
            }
            let now = self.now();
            answers.retain(|&(i, _)| !self.paused(i, now));
            if Self::old_block_winner(answers) != Some(hash) {
                return Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "source agreement changed while fetching the header",
                ));
            }
            if self.impossible_below_checkpoint(height, &hash) {
                self.drop_impossible_votes(height, answers);
                return Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "the walk back proved the agreed block sits at another height",
                ));
            }
            lock(&self.deep).insert(height, hash, header);
            return Ok(hash);
        }
        // The voters couldn't serve the header, but the walk may have
        // proven the height meanwhile: then that answers it.
        if let Some(h) = self.refuse_votes_against_proof(height, answers) {
            return Ok(self.proven_answer(height, h, deadline).await);
        }
        Err(RpcError::new(
            RPC_MISC_ERROR,
            "no source served a valid header for this height",
        ))
    }

    fn warn_old_block_disagreement(&self, height: u32, answers: &[(usize, BlockHash)]) -> bool {
        if !answers.windows(2).any(|pair| pair[0].1 != pair[1].1) {
            return false;
        }
        let names: Vec<String> = answers.iter().map(|(i, _)| self.name(*i)).collect();
        warn!(height, sources = ?names, "sources disagree about an old block");
        self.set_alarm(
            "old-block-disagreement",
            AlarmLevel::Warning,
            format!(
                "{} disagree about the block at height {height} (below our checkpoint)",
                names.join(", ")
            ),
        );
        true
    }

    /// Distinct hashes among old-block answers, most votes first.
    fn old_block_votes(answers: &[(usize, BlockHash)]) -> Vec<(BlockHash, usize)> {
        let mut votes: Vec<(BlockHash, usize)> = Vec::new();
        for (_, h) in answers {
            match votes.iter_mut().find(|(v, _)| v == h) {
                Some((_, n)) => *n += 1,
                None => votes.push((*h, 1)),
            }
        }
        votes.sort_by_key(|v| std::cmp::Reverse(v.1));
        votes
    }

    /// The old-block hash with at least two votes and a strict majority of
    /// all answers (2–1–1 is not a majority).
    fn old_block_winner(answers: &[(usize, BlockHash)]) -> Option<BlockHash> {
        match Self::old_block_votes(answers).as_slice() {
            [(h, n), ..] if *n >= MIN_AGREEING && 2 * *n > answers.len() => Some(*h),
            _ => None,
        }
    }

    /// If `height` is proven now (see [`HeaderChain::proven_hash_below`]),
    /// its hash; the proven hash wins over any vote. A source that named
    /// another block there while its own chain includes our checkpoint
    /// contradicts itself, which is a provable lie: it's marked bad. One
    /// whose chain doesn't reach our checkpoint is on another branch, and
    /// naming that branch's block is honest: it's reported, not blamed.
    fn refuse_votes_against_proof(
        &self,
        height: u32,
        answers: &[(usize, BlockHash)],
    ) -> Option<BlockHash> {
        let proven = self.read_chain().proven_hash_below(height)?;
        for &(i, h) in answers {
            if h == proven {
                continue;
            }
            let follows_us = {
                let st = lock(&self.sources[i].state);
                // A lookup pause does not invalidate evidence from an earlier vote.
                if st.genesis_ok != Some(true) || st.bad_until > self.now() {
                    continue;
                }
                st.follows_us
            };
            if follows_us || self.impossible_below_checkpoint(height, &h) {
                self.mark_bad(
                    i,
                    format!(
                        "named block {h} at height {height}, but our checkpoint's ancestry proves {proven}"
                    ),
                );
            } else {
                let name = self.name(i);
                self.set_alarm(
                    &format!("old-block-other-branch:{name}"),
                    AlarmLevel::Warning,
                    format!(
                        "{name} named block {h} at height {height}; our checkpoint's ancestry proves {proven}, and its chain doesn't reach our checkpoint (another branch)"
                    ),
                );
            }
        }
        Some(proven)
    }

    /// True if no branch at all can have block `hash` at `height` (below our
    /// checkpoint): genesis anywhere but 0, a block of our chain above the
    /// checkpoint, or a walked header that sits at another height.
    fn impossible_below_checkpoint(&self, height: u32, hash: &BlockHash) -> bool {
        let genesis = bitcoin::constants::genesis_block(self.settings.network).block_hash();
        if *hash == genesis {
            return height != 0;
        }
        let chain = self.read_chain();
        if let Some(at) = chain.proven_height_of(hash) {
            return at != height;
        }
        // Any other block we hold (a side branch above the checkpoint).
        chain.contains(hash)
    }

    /// Mark bad and drop every answer that no branch could give.
    fn drop_impossible_votes(&self, height: u32, answers: &mut Vec<(usize, BlockHash)>) {
        answers.retain(|&(i, h)| {
            if !self.impossible_below_checkpoint(height, &h) {
                return true;
            }
            if self.usable(i, self.clock.now()) {
                self.mark_bad(
                    i,
                    format!("named block {h} at height {height}, which no chain can have there"),
                );
            }
            false
        });
    }

    /// Answer an old-block lookup with `hash`, proven to be at `height`.
    /// Wallets ask for the header next, so when we don't hold it (only the
    /// one just below the lowest header we hold), it's fetched by hash
    /// from the first source that has it and proven by hashing it. The
    /// caller can cancel this fetch at the deadline and return the proven
    /// hash. Concurrent callers share one fetch. When both locks are needed,
    /// the lookup lock is taken first.
    async fn proven_answer(
        &self,
        height: u32,
        hash: BlockHash,
        deadline: &OldBlockDeadline,
    ) -> BlockHash {
        if self.deep_header(&hash).is_some() || height == 0 {
            return hash;
        }
        let _one_fetch = self.proven_fetch.lock().await;
        if self.deep_header(&hash).is_some() {
            return hash;
        }
        for i in self.rotated() {
            match deadline
                .call(self, i, move |s| async move { s.header(hash).await })
                .await
            {
                Ok(h) if h.block_hash() == hash => {
                    lock(&self.deep).insert(height, hash, h);
                    break;
                }
                Ok(_) => self.mark_bad(
                    i,
                    format!(
                        "served a header that doesn't hash to the requested block (height {height})"
                    ),
                ),
                Err(_) => {}
            }
        }
        hash
    }

    /// A below-checkpoint header found by [`Node::deep_hash_at`], with its height.
    /// Headers the walk back from the checkpoint proved come first, and a
    /// cross-checked one the walk has since proven wrong is never served.
    pub fn deep_header(&self, hash: &BlockHash) -> Option<(u32, Header)> {
        let chain = self.read_chain();
        if let Some(found) = chain.walked_header(hash) {
            return Some(found);
        }
        let found = lock(&self.deep).by_hash.get(hash).copied()?;
        match chain.proven_hash_below(found.0) {
            Some(p) if p != *hash => None,
            _ => Some(found),
        }
    }

    /// An old header for getblockheader. The preceding getblockhash may
    /// have returned the proven parent hash before its header arrived.
    #[cfg(feature = "server")]
    pub(crate) async fn lookup_deep_header(
        &self,
        hash: BlockHash,
    ) -> Result<(u32, Header), RpcError> {
        if let Some(found) = self.deep_header(&hash) {
            return Ok(found);
        }
        let genesis = bitcoin::constants::genesis_block(self.network()).header;
        if hash == genesis.block_hash() {
            return Ok((0, genesis));
        }
        let height = self
            .proven_old_height(&hash)
            .ok_or_else(|| RpcError::new(RPC_NOT_FOUND, "Block not found"))?;
        let deadline = OldBlockDeadline::new();
        deadline
            .run(self.proven_answer(height, hash, &deadline))
            .await;
        self.deep_header(&hash).ok_or_else(|| {
            RpcError::new(
                RPC_MISC_ERROR,
                "sources didn't serve this old header in time; try again",
            )
        })
    }

    fn proven_old_height(&self, hash: &BlockHash) -> Option<u32> {
        self.with_chain(|c| c.proven_height_of(hash).filter(|h| *h < c.base_height()))
    }

    fn mark_progress(&self) {
        self.last_progress
            .store(self.clock.now(), Ordering::Relaxed);
    }

    /// Seconds since a source request or a poll round last finished. Failed
    /// requests count: they show the node is still working. Only a hang
    /// (nothing finishing at all) makes this grow past one poll interval.
    pub fn seconds_since_progress(&self) -> u64 {
        self.clock
            .now()
            .saturating_sub(self.last_progress.load(Ordering::Relaxed))
    }

    pub fn network(&self) -> Network {
        self.settings.network
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    #[cfg(feature = "server")]
    pub(crate) fn now_millis(&self) -> u64 {
        self.clock.now_millis()
    }

    /// Start a graceful shutdown: the `stop` RPC, or a signal to the
    /// process. Everything waiting in [`Node::wait_for_shutdown`] hears it.
    #[cfg(feature = "server")]
    pub fn request_shutdown(&self) {
        self.shutdown_requested.send_replace(true);
    }

    /// Wait for a graceful shutdown to be requested, even if it already was.
    #[cfg(feature = "server")]
    pub async fn wait_for_shutdown(&self) {
        self.shutdown_requested
            .subscribe()
            .wait_for(|requested| *requested)
            .await
            .expect("the node holds the shutdown sender");
    }

    pub fn uptime(&self) -> u64 {
        self.clock.now().saturating_sub(self.started_at)
    }

    fn name(&self, i: usize) -> String {
        self.sources[i].source.name().to_string()
    }

    // ---------- talking to sources, politely ----------

    #[cfg(feature = "server")]
    fn source_index(&self, name: &str) -> Result<usize, RpcError> {
        let mut matches = self
            .sources
            .iter()
            .enumerate()
            .filter(|(_, h)| h.source.name() == name);
        let Some((i, _)) = matches.next() else {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Unknown configured source name",
            ));
        };
        if matches.next().is_some() {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Configured source name is ambiguous",
            ));
        }
        Ok(i)
    }

    #[cfg(feature = "server")]
    pub(crate) fn pause_source(&self, name: &str, minutes: u64) -> Result<u64, RpcError> {
        let i = self.source_index(name)?;
        if !(1..=MAX_PAUSE_MINUTES).contains(&minutes) {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "minutes must be from 1 to 1440",
            ));
        }
        let paused_until = {
            let mut st = lock(&self.sources[i].state);
            st.paused_until = self.now().saturating_add(minutes * 60);
            st.behind_since = None;
            st.lagging = false;
            st.paused_until
        };
        // Alarms are set with no source lock held.
        self.clear_alarm(&format!("source-lagging:{name}"));
        info!(
            source = %crate::source::clean_text(self.sources[i].source.name()),
            minutes, paused_until, "operator paused source"
        );
        Ok(paused_until)
    }

    #[cfg(feature = "server")]
    pub(crate) fn resume_source(&self, name: &str) -> Result<(), RpcError> {
        let i = self.source_index(name)?;
        let was_paused = {
            let mut st = lock(&self.sources[i].state);
            let paused = st.paused_until > self.now();
            st.paused_until = 0;
            paused
        };
        info!(
            source = %crate::source::clean_text(self.sources[i].source.name()),
            was_paused, "operator resumed source"
        );
        Ok(())
    }

    async fn call<T, F, Fut>(&self, i: usize, f: F) -> Result<T, SourceError>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        self.call_before(i, None, f).await
    }

    /// [`Node::call`] with an absolute request deadline: a slot
    /// that would only come after it isn't booked (the source answers
    /// `Cooling`, so the caller can try another), and a request isn't sent
    /// once it has passed. The caller must also end the wait at the deadline.
    async fn call_before<T, F, Fut>(
        &self,
        i: usize,
        deadline: Option<Instant>,
        f: F,
    ) -> Result<T, SourceError>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        self.call_source(i, deadline, RequestKind::Lookup, None, f)
            .await
    }

    /// One request within source `i`'s budget, on `session` when given (a
    /// circuit of its own: see [`Node::dispatched`]) or else on the source.
    async fn call_source<T, F, Fut>(
        &self,
        i: usize,
        deadline: Option<Instant>,
        kind: RequestKind,
        session: Option<Arc<dyn Source>>,
        f: F,
    ) -> Result<T, SourceError>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        let h = &self.sources[i];
        let reservation = {
            let mut st = lock(&h.state);
            if !st.allows_request(self.now(), kind) {
                return Err(SourceError::Cooling);
            }
            let now = Instant::now();
            if let Some(until) = st.cooling_until {
                if now < until {
                    return Err(SourceError::Cooling);
                }
                st.cooling_until = None;
            }
            let wait = st.bucket.take(now);
            let ticket = st.bucket.last_ticket();
            if deadline.is_some_and(|at| now + wait >= at) {
                // The slot falls outside this RPC's budget. Release it before
                // another caller books a later one, and let the caller move
                // on to another source that may have the answer now.
                st.bucket.refund(ticket);
                None
            } else {
                st.booked += 1;
                Some((
                    wait,
                    ReservedToken {
                        state: &h.state,
                        ticket,
                        sent: false,
                    },
                ))
            }
        };
        let Some((wait, token)) = reservation else {
            return Err(SourceError::Cooling);
        };
        if !wait.is_zero() {
            crate::time::sleep(wait).await;
        }
        if !token.dispatch(deadline, self.clock.as_ref(), kind)? {
            return futures::future::pending().await;
        }
        self.dispatched(i, session, kind, f).await
    }

    // A circuit-local failure cannot establish failure of the ordinary route.
    async fn dispatched<T, Fut: Future<Output = Result<T, SourceError>>>(
        &self,
        i: usize,
        session: Option<Arc<dyn Source>>,
        kind: RequestKind,
        f: impl FnOnce(Arc<dyn Source>) -> Fut,
    ) -> Result<T, SourceError> {
        let h = &self.sources[i];
        let isolated = session.is_some();
        {
            let mut st = lock(&h.state);
            let now = self.now();
            if !st.allows_request(now, kind) {
                return Err(SourceError::Cooling);
            }
            // Count every request handed to the source, even if the caller
            // drops the future in flight.
            st.requests.record(now);
        }
        let res = f(session.unwrap_or_else(|| h.source.clone())).await;
        self.mark_progress();
        let now = self.clock.now();
        let clock_behind = matches!(
            res,
            Err(SourceError::RateLimited {
                retry_after: Some(_)
            })
        ) && self.clock_looks_behind();
        let mut st = lock(&h.state);
        // A lookup already on the wire can finish. Preserve its cooldown,
        // but don't pass its answer to a caller while the source is paused.
        let allowed = st.allows_request(now, kind);
        if isolated && !matches!(res, Err(SourceError::RateLimited { .. })) {
            return if allowed {
                res
            } else {
                Err(SourceError::Cooling)
            };
        }
        match &res {
            Ok(_) | Err(SourceError::NotFound) => {
                st.failures = 0;
                st.last_ok = Some(now);
            }
            Err(e @ SourceError::RateLimited { retry_after }) => {
                let failures = st.failures.saturating_add(1);
                if !isolated {
                    st.failures = failures;
                    st.last_error = Some(e.to_string());
                }
                // Honour the explorer's own wait past our backoff cap, up to an
                // hour. An HTTP-date Retry-After is read against our clock, so
                // while that looks behind, a long wait may be our mistake.
                // A wait sent to an isolated (wallet) circuit still cools the
                // whole source, but only up to our own cap, so it can't stop
                // our tip polls for an hour (or tie that wallet lookup to our
                // polling circuit for that long).
                const RETRY_AFTER_CAP: Duration = Duration::from_secs(60 * 60);
                let cap = if clock_behind || isolated {
                    BACKOFF_CAP
                } else {
                    RETRY_AFTER_CAP
                };
                let d = match retry_after.filter(|&s| s > 0) {
                    Some(s) => Duration::from_secs(s).min(cap),
                    None => backoff(failures, (self.settings.jitter)()).min(BACKOFF_CAP),
                };
                st.cooling_until = st.cooling_until.max(Some(Instant::now() + d));
                warn!(source = %h.source.name(), wait_secs = d.as_secs(), "rate limited; backing off");
            }
            Err(
                e @ (SourceError::Transport(_)
                | SourceError::Http { status: 500.., .. }
                | SourceError::BroadcastRejected { status: 500.., .. }),
            ) => {
                st.failures += 1;
                let d = backoff(st.failures, (self.settings.jitter)());
                st.cooling_until = st.cooling_until.max(Some(Instant::now() + d));
                st.last_error = Some(e.to_string());
            }
            Err(e @ (SourceError::Http { .. } | SourceError::BroadcastRejected { .. })) => {
                // It answered (for example a broadcast rejection): reachable.
                st.failures = 0;
                st.last_ok = Some(now);
                st.last_error = Some(e.to_string());
            }
            Err(e @ SourceError::Invalid(_)) => st.last_error = Some(e.to_string()),
            Err(SourceError::Cooling) => {}
        }
        if allowed {
            res
        } else {
            Err(SourceError::Cooling)
        }
    }

    fn usable(&self, i: usize, now: u64) -> bool {
        lock(&self.sources[i].state).usable(now)
    }

    fn paused(&self, i: usize, now: u64) -> bool {
        lock(&self.sources[i].state).paused_until > now
    }

    fn usable_list(&self) -> Vec<usize> {
        let now = self.clock.now();
        (0..self.sources.len())
            .filter(|&i| self.usable(i, now))
            .collect()
    }

    fn can_broadcast(&self, i: usize, now: u64) -> bool {
        lock(&self.sources[i].state).allows_request(now, RequestKind::Broadcast)
    }

    // Keep relaying justice transactions to paused sources, with the usual
    // network, quarantine and rate limits. Follow-up reads still respect pauses.
    fn broadcast_sources(&self) -> Vec<usize> {
        let now = self.now();
        (0..self.sources.len())
            .filter(|&i| self.can_broadcast(i, now))
            .collect()
    }

    /// Usable sources, starting at a rotating position so load spreads out.
    fn rotated(&self) -> Vec<usize> {
        let list = self.usable_list();
        if list.is_empty() {
            return list;
        }
        let start = self.rotation.fetch_add(1, Ordering::Relaxed) % list.len();
        list[start..]
            .iter()
            .chain(&list[..start])
            .copied()
            .collect()
    }

    fn old_block_sources(&self) -> Vec<usize> {
        let mut order = self.rotated();
        let now = Instant::now();
        order.sort_by_cached_key(|&i| {
            lock(&self.sources[i].state)
                .old_block_retry_at
                .is_some_and(|at| now < at)
        });
        order
    }

    fn healthy(&self, i: usize, now: u64) -> bool {
        let st = lock(&self.sources[i].state);
        // Its tip must be on our chain (or connect to it): a source whose
        // tip never lands there can't vouch that we're current.
        st.usable(now)
            && st.follows_us
            && !st.lagging
            && st
                .last_ok
                .is_some_and(|t| now.saturating_sub(t) <= HEALTHY_WITHIN_SECS)
    }

    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    pub fn healthy_count(&self) -> usize {
        let now = self.clock.now();
        (0..self.sources.len())
            .filter(|&i| self.healthy(i, now))
            .count()
    }

    /// Record that source `i` lied in a provable way.
    fn mark_bad(&self, i: usize, reason: String) {
        self.set_ban(i, reason, false);
    }

    fn set_ban(&self, i: usize, reason: String, keep_existing: bool) {
        let name = self.name(i);
        {
            let mut st = lock(&self.sources[i].state);
            let now = self.clock.now();
            if keep_existing && st.bad_until > now {
                return;
            }
            st.bad_until = st.bad_until.max(now + BAD_FOR_SECS);
            st.bad_reason = Some(reason.clone());
        }
        warn!(source = %name, %reason, "source caught serving bad data; ignoring it for 24 hours");
        self.set_alarm(
            &format!("source-bad:{name}"),
            AlarmLevel::Critical,
            format!("{name} served data that failed our checks: {reason}"),
        );
    }

    fn set_alarm(&self, code: &str, level: AlarmLevel, message: String) {
        let now = self.clock.now();
        let mut alarms = lock(&self.alarms);
        match alarms.get_mut(code) {
            Some(a) if a.level == level => a.message = message,
            _ => {
                alarms.insert(
                    code.to_string(),
                    Alarm {
                        level,
                        message,
                        since: now,
                    },
                );
            }
        }
    }

    fn clear_alarm(&self, code: &str) {
        lock(&self.alarms).remove(code);
    }

    fn was_unreadable(&self, id: DataId, i: usize) -> bool {
        let now = self.now();
        let mut records = lock(&self.unreadable);
        let Some(record) = records.get_mut(&id) else {
            return false;
        };
        record
            .copies
            .retain(|_, (_, when)| now.saturating_sub(*when) < UNREADABLE_RETRY_SECS);
        record.copies.contains_key(&i)
    }

    fn unreadable_warning(&self, id: DataId) -> bool {
        lock(&self.unreadable)
            .get(&id)
            .is_some_and(|record| record.warning.is_some())
    }

    fn record_unreadable(&self, id: DataId, i: usize, raw: &[u8]) {
        use bitcoin::hashes::Hash;
        let digest = sha256::Hash::hash(raw);
        let now = self.now();
        let mut records = lock(&self.unreadable);
        // Reserve the last slot for the other kind if it has no entries yet.
        let full = |records: &HashMap<DataId, Unreadable>| {
            records.len() >= UNJUDGED_MAX
                || (records.len() == UNJUDGED_MAX - 1
                    && records.keys().all(|other| other.code() == id.code()))
        };
        if full(&records) && !records.contains_key(&id) {
            records.retain(|_, record| {
                record.warning.is_some()
                    || record
                        .copies
                        .values()
                        .any(|(_, when)| now.saturating_sub(*when) < UNREADABLE_RETRY_SECS)
            });
            if full(&records) {
                records.retain(|other, _| other.code() != id.code());
                self.clear_alarm(id.code());
            }
        }
        records
            .entry(id)
            .or_default()
            .copies
            .insert(i, (digest, now));
    }

    // Take chain work before the records lock. Never take a source lock
    // while holding it. Only the alarm lock nests inside the records lock.
    fn warn_unreadable(&self, id: DataId, branch: Option<Work>) {
        let until = match id {
            DataId::Tx(_) => WarnUntil::NewBlock,
            DataId::Block(hash) => match branch {
                Some(work) => WarnUntil::CaughtUp(work),
                None => WarnUntil::MoreWork(self.with_chain(|c| {
                    if c.is_best(&hash) {
                        c.tip_work()
                    } else {
                        c.work_of(&hash).unwrap_or_else(|| c.tip_work())
                    }
                })),
            },
        };
        let mut records = lock(&self.unreadable);
        let Some(record) = records.get_mut(&id) else {
            // A concurrent proof already removed it.
            return;
        };
        let mut copies = record.copies.values();
        let Some((first, _)) = copies.next() else {
            return;
        };
        let count = record.copies.len();
        let served = if count == 1 {
            "source served bytes"
        } else if copies.all(|(digest, _)| digest == first) {
            "sources served the same bytes"
        } else {
            "sources served different bytes"
        };
        let message = format!(
            "Refusing {id}. {count} {served} we cannot decode. No source had a copy we could prove. \
             Bitcoin's rules may be newer than this program. Check for a Trust Issues upgrade. \
             No source is blamed for the unreadable copies."
        );
        // Keep the longest branch seen above a refused signet block.
        let until = match (&record.warning, until) {
            (Some((WarnUntil::CaughtUp(old), _)), WarnUntil::CaughtUp(new)) => {
                WarnUntil::CaughtUp(new.max(*old))
            }
            (Some((WarnUntil::CaughtUp(old), _)), _) => WarnUntil::CaughtUp(*old),
            (_, until) => until,
        };
        record.warning = Some((until, message.clone()));
        self.set_alarm(id.code(), AlarmLevel::Warning, message);
    }

    // Several hashes can share an alarm code. Resolving one must not
    // silence a refusal for another hash.
    fn refresh_unreadable(&self, records: &HashMap<DataId, Unreadable>, code: &str) {
        let other = records.iter().find_map(|(id, record)| {
            let (_, message) = record.warning.as_ref()?;
            (id.code() == code).then_some(message)
        });
        if let Some(message) = other {
            self.set_alarm(code, AlarmLevel::Warning, message.clone());
        } else {
            self.clear_alarm(code);
        }
    }

    fn clear_unreadable(&self, id: DataId) {
        let mut records = lock(&self.unreadable);
        if records.remove(&id).is_some_and(|r| r.warning.is_some()) {
            self.refresh_unreadable(&records, id.code());
        }
    }

    fn clear_superseded(&self, code: &str, tip: Work) {
        let mut records = lock(&self.unreadable);
        let mut changed = false;
        for (id, record) in records.iter_mut() {
            if id.code() == code
                && record
                    .warning
                    .as_ref()
                    .is_some_and(|(until, _)| match until {
                        WarnUntil::NewBlock => true,
                        WarnUntil::MoreWork(work) => tip > *work,
                        WarnUntil::CaughtUp(work) => tip >= *work,
                    })
            {
                record.warning = None;
                changed = true;
            }
        }
        if changed {
            self.refresh_unreadable(&records, code);
        }
    }

    fn clock_looks_behind(&self) -> bool {
        lock(&self.alarms).contains_key(CLOCK_BEHIND)
    }

    pub fn alarms(&self) -> BTreeMap<String, Alarm> {
        let alarms = lock(&self.alarms).clone();
        #[cfg(feature = "server")]
        let alarms = {
            let mut alarms = alarms;
            lock(&self.history_omissions).omission_alarms(&mut alarms);
            alarms
        };
        alarms
    }

    // ---------- starting up ----------

    async fn check_unknown_networks(&self) {
        let unchecked: Vec<usize> = (0..self.sources.len())
            .filter(|&i| lock(&self.sources[i].state).genesis_ok.is_none())
            .collect();
        join_all(unchecked.into_iter().map(|i| self.check_genesis(i))).await;
    }

    async fn check_genesis(&self, i: usize) {
        let expected = bitcoin::constants::genesis_block(self.settings.network).block_hash();
        match self
            .call(i, |s| async move { s.block_hash_at(0).await })
            .await
        {
            Ok(h) if h == expected => lock(&self.sources[i].state).genesis_ok = Some(true),
            Ok(_) => {
                lock(&self.sources[i].state).genesis_ok = Some(false);
                let name = self.name(i);
                warn!(source = %name, "source is on a different network; it will never be used");
                self.set_alarm(
                    &format!("wrong-network:{name}"),
                    AlarmLevel::Critical,
                    format!("{name} is not on {}; check its URL", self.settings.network),
                );
            }
            Err(_) => {}
        }
    }

    /// Take a saved state (see [`crate::state`]) for the next
    /// [`Node::start`] to resume from. A file that isn't a whole state for
    /// our network is refused here, with a `saved-state-discarded` warning;
    /// the headers in one that is are checked at start.
    pub fn load_state(&self, bytes: &[u8]) -> Result<(), String> {
        let decoded = crate::state::decode(bytes).and_then(|s| {
            if s.network == self.settings.network {
                Ok(s)
            } else {
                Err(format!(
                    "saved for {}, not {}",
                    s.network, self.settings.network
                ))
            }
        });
        match decoded {
            Ok(mut s) => {
                // Only broadcasts from this network and pin may be relayed.
                // Make them visible before even the first genesis request.
                if let Err(why) = self.check_saved_checkpoint(&s) {
                    self.discard_saved_state(&why);
                    *lock(&self.saved) = None;
                    return Ok(());
                }
                self.restore_broadcasts(std::mem::take(&mut s.pending));
                *lock(&self.saved) = Some(s);
                Ok(())
            }
            Err(why) => {
                self.discard_saved_state(&why);
                Err(why)
            }
        }
    }

    fn check_saved_checkpoint(&self, s: &crate::state::SavedState) -> Result<(), String> {
        if let Some((h, hash)) = self.settings.checkpoint {
            if s.base_height != h || s.base.block_hash() != hash {
                return Err(format!(
                    "saved from checkpoint {} at {}, but the checkpoint is now {hash} at {h}",
                    s.base.block_hash(),
                    s.base_height
                ));
            }
            let genesis = bitcoin::constants::genesis_block(self.settings.network).block_hash();
            if (h == 0) != (hash == genesis) {
                return Err("the saved checkpoint breaks the genesis rule".into());
            }
        }
        Ok(())
    }

    fn discard_saved_state(&self, why: &str) {
        warn!(reason = why, "saved state not used; starting fresh");
        self.set_alarm(
            "saved-state-discarded",
            AlarmLevel::Warning,
            format!("the saved state wasn't used ({why}); started fresh from the checkpoint"),
        );
    }

    /// Our state to save (see [`crate::state`]), once started.
    pub fn save_state(&self) -> Option<Vec<u8>> {
        if !self.is_ready() {
            return None;
        }
        let (base_height, base, walked, best) = {
            let c = self.read_chain();
            (
                c.base_height(),
                c.base_header(),
                c.walked_headers().to_vec(),
                c.best_headers(),
            )
        };
        // Retired broadcasts are saved as pending ones: after a restart the
        // follow-up proves their conflict again, or sends them again if a
        // reorg took it away while we were down.
        let pending = lock(&self.pending);
        let replaced = lock(&self.replaced_broadcasts);
        let retired = replaced
            .iter()
            .filter(|(txid, _)| !pending.contains_key(*txid))
            .map(|(txid, (_, p))| (txid, p));
        let pending = pending
            .iter()
            .chain(retired)
            .filter_map(|(txid, p)| {
                Some(crate::state::SavedBroadcast {
                    txid: *txid,
                    raw: Vec::<u8>::from_hex(&p.hex).ok()?,
                    first_sent: p.first_sent,
                    last_check: p.last_check,
                    checks: p.checks,
                })
            })
            .collect();
        Some(crate::state::encode(&crate::state::SavedState {
            network: self.settings.network,
            base_height,
            base,
            walked,
            best,
            pending,
        }))
    }

    /// Numbers that change whenever there's something new to save: the
    /// first for the chain (tip and walk), the second for our broadcasts
    /// (and their follow-ups). Take them before [`Node::save_state`]: a
    /// change in between only means one more save.
    pub fn state_fingerprints(&self) -> (u64, u64) {
        use std::hash::{Hash, Hasher};
        let mut c = std::collections::hash_map::DefaultHasher::new();
        {
            let chain = self.read_chain();
            chain.tip_hash().hash(&mut c);
            chain.walked_len().hash(&mut c);
        }
        let mut b = std::collections::hash_map::DefaultHasher::new();
        let pending = lock(&self.pending);
        let replaced = lock(&self.replaced_broadcasts);
        let retired = replaced.iter().map(|(txid, (_, p))| (txid, p));
        for (txid, p) in pending.iter().chain(retired) {
            txid.hash(&mut b);
            p.hex.hash(&mut b);
            p.first_sent.hash(&mut b);
            p.checks.hash(&mut b);
            p.last_check.hash(&mut b);
        }
        (c.finish(), b.finish())
    }

    /// The saved state was written: a warning about an earlier file that
    /// wasn't used no longer applies.
    pub fn state_saved(&self) {
        self.clear_alarm("saved-state-discarded");
    }

    /// Resume from a saved state, proving it as far as a fresh start would:
    /// - with a pinned checkpoint, the saved one must be it; with none, the
    ///   saved checkpoint is proven again exactly like a fresh bootstrap
    ///   (two sources name it at its height, its proof of work, and on
    ///   signet its block, signature and BIP34 height);
    /// - a tip more than [`SAVED_STALE_SECS`] old triggers a fresh bootstrap
    ///   that can reuse its hash-linked ancestors. With a pin we keep the
    ///   checkpoint and its walk;
    /// - every header is checked again (see [`Node::restore_chain`]), and
    ///   the best chain is kept only if its tip's block is proven against
    ///   its header (and on signet signed): the signer never builds on a
    ///   forged block, so a signed tip vouches for every header below it;
    /// - our broadcasts come back first, whatever happens to the chain;
    /// - until two sources' tips are seen on our chain we don't report
    ///   "synced", so a saved branch they've left can't pass for current.
    async fn restore(&self, s: crate::state::SavedState) -> Result<(), Restore> {
        let mut s = s;
        let tip_time = s.best.last().unwrap_or(&s.base).time;
        let stale = self.clock.now().saturating_sub(u64::from(tip_time)) > SAVED_STALE_SECS;
        if self.settings.checkpoint.is_none() {
            if stale {
                let (height, header) = match self.bootstrap_checkpoint().await {
                    Ok(checkpoint) => checkpoint,
                    Err(why) => return Err(Restore::TryLater(Box::new(s), why)),
                };
                let mut chain = self.chain_at_checkpoint(height, header);
                // The wallet floor first: with it the walk isn't "done" yet,
                // so the saved headers are kept until the walk reaches them.
                if let Some(floor) = self.settings.electrum_headers_from {
                    chain.set_walk_floor(floor);
                }
                match self.restore_chain(&s) {
                    Ok(saved) => chain.reuse_ancestors(saved),
                    Err(Restore::Discard(why) | Restore::TryLater(_, why)) => {
                        self.discard_saved_state(&why)
                    }
                }
                self.install_starting_chain(chain);
                self.clear_alarm("starting");
                info!(height, "fresh checkpoint after a stale saved tip");
                return Ok(());
            }
        } else if stale {
            s.best.clear();
        }
        // Our own checks first: they need no explorer, so a saved chain that
        // waits for our clock doesn't ask every explorer again each round.
        let mut chain = self.restore_chain(&s)?;
        if self.settings.checkpoint.is_none() {
            match self.reprove_saved_base(&s).await {
                Ok(()) => {}
                Err(Reprove::TooFew(why)) => return Err(Restore::TryLater(Box::new(s), why)),
                Err(Reprove::Refused(why)) => return Err(Restore::Discard(why)),
            }
        }
        if !s.best.is_empty() && !self.fetch_verified_body(chain.tip_hash()).await {
            // The saved headers weren't installed when the lookup warned.
            let id = DataId::Block(chain.tip_hash());
            let work = chain.tip_work();
            if let Some((WarnUntil::MoreWork(until), _)) = lock(&self.unreadable)
                .get_mut(&id)
                .and_then(|record| record.warning.as_mut())
            {
                *until = work;
            }
            warn!(
                "the saved tip's block couldn't be proven; keeping only the checkpoint and the walk"
            );
            s.best.clear();
            chain = self.restore_chain(&s)?;
        }
        let (height, tip) = (chain.tip_height(), chain.tip_hash());
        self.restored.store(true, Ordering::SeqCst);
        self.install_starting_chain(chain);
        self.clear_alarm("starting");
        info!(height, hash = %tip, base = s.base_height, "resumed from the saved state");
        Ok(())
    }

    /// With no pinned checkpoint, the saved one is proven again like a
    /// fresh bootstrap's (see [`Node::bootstrap_checkpoint`]).
    async fn reprove_saved_base(&self, s: &crate::state::SavedState) -> Result<(), Reprove> {
        let (height, hash) = (s.base_height, s.base.block_hash());
        let list = self.usable_list();
        let tips: Vec<u32> = join_all(
            list.iter()
                .map(|&i| self.call(i, |src| async move { src.tip_height().await })),
        )
        .await
        .into_iter()
        .zip(&list)
        .filter_map(|(reply, &i)| reply.ok().filter(|_| !self.paused(i, self.now())))
        .collect();
        if tips.len() < MIN_AGREEING {
            return Err(Reprove::TooFew(
                "fewer than two sources answered to prove the saved checkpoint".into(),
            ));
        }
        // As deep as a fresh automatic checkpoint, so a reorg near the tip
        // can't strand it.
        let lowest_tip = tips.iter().copied().min().unwrap_or(0);
        if height.saturating_add(BOOTSTRAP_DEPTH) > lowest_tip {
            return Err(Reprove::Refused(format!(
                "the saved checkpoint at {height} is less than {BOOTSTRAP_DEPTH} blocks below the sources' tips"
            )));
        }
        let named: Vec<BlockHash> = join_all(
            list.iter()
                .map(|&i| self.call(i, move |src| async move { src.block_hash_at(height).await })),
        )
        .await
        .into_iter()
        .zip(&list)
        .filter_map(|(reply, &i)| reply.ok().filter(|_| !self.paused(i, self.now())))
        .collect();
        if named.len() < MIN_AGREEING {
            return Err(Reprove::TooFew(
                "fewer than two sources named a block at the saved checkpoint's height".into(),
            ));
        }
        if named.iter().any(|h| *h != hash) {
            return Err(Reprove::Refused(format!(
                "the sources don't agree the saved checkpoint {hash} is at height {height}"
            )));
        }
        let header = self
            .fetch_checkpoint_header(height, hash)
            .await
            .map_err(Reprove::Refused)?;
        if header != s.base {
            return Err(Reprove::Refused(
                "the saved checkpoint header isn't the one the sources serve".into(),
            ));
        }
        if self.settings.network == Network::Signet && height > 0 {
            self.prove_bootstrap_block(height, hash)
                .await
                .map_err(Reprove::Refused)?;
        }
        Ok(())
    }

    /// Fetch a body by its authenticated hash through the ordinary download
    /// slots. Restore and the recent-block worker share verification and caching.
    async fn fetch_verified_body(&self, hash: BlockHash) -> bool {
        matches!(self.fetch_block_copies(hash).await, Fetched::Verified(_))
    }

    /// One pass for getblock, bootstrap, restore or the recent-block worker.
    async fn fetch_block_copies(&self, hash: BlockHash) -> Fetched {
        let mut lookup = CopyLookup::new(self, DataId::Block(hash));
        let mut lied = false;
        for i in self.rotated() {
            let (source, reply) = self.fetch_block_from(i, hash).await;
            lied |= matches!(reply, Fetched::Lied);
            if let Some(answer) = lookup.block_reply(source, reply) {
                return answer;
            }
        }
        if let Some(cached) = lookup.cached_block(hash) {
            cached
        } else if lied && !lookup.refused {
            Fetched::Lied
        } else {
            lookup.unavailable_block()
        }
    }

    /// The chain in a saved state, if it fits our settings and every header
    /// checks out again: walked ones by hash, the best chain by the full
    /// rules (links, proof of work, exact difficulty, median time). Signet
    /// signatures can't be checked again without the blocks; only headers
    /// that passed them were ever saved, and the file is ours (0600).
    fn restore_chain(&self, s: &crate::state::SavedState) -> Result<HeaderChain, Restore> {
        let params = bitcoin::params::Params::new(self.settings.network);
        if !derive_target(s.base.bits, &params).is_some_and(|t| s.base.validate_pow(t).is_ok()) {
            return Err(Restore::Discard(
                "the saved checkpoint fails its proof of work".into(),
            ));
        }
        let mut chain = self.chain_at_checkpoint(s.base_height, s.base);
        let expected = u32::try_from(s.best.len())
            .ok()
            .and_then(|n| s.base_height.checked_add(n))
            .ok_or_else(|| {
                Restore::Discard("the saved chain runs past the largest height".into())
            })?;
        let saved_floor = u32::try_from(s.walked.len())
            .ok()
            .and_then(|n| s.base_height.checked_sub(n))
            .ok_or_else(|| Restore::Discard("the saved walk runs below genesis".into()))?;
        chain.set_walk_floor(
            self.settings
                .electrum_headers_from
                .unwrap_or(saved_floor)
                .min(saved_floor),
        );
        for w in &s.walked {
            chain.add_walked(*w).map_err(Restore::Discard)?;
        }
        if !s.best.is_empty() {
            let now = self.clock.now();
            match chain.check(&s.best, now) {
                Ok(()) => {}
                // Our own saved headers ahead of our clock: the clock went
                // back. Keep them until it catches up.
                Err(e @ ChainError::TimeTooNew { .. }) => {
                    let why = format!("our clock may be behind: the saved chain's {e}");
                    self.set_alarm(CLOCK_BEHIND, AlarmLevel::Warning, why.clone());
                    return Err(Restore::TryLater(Box::new(s.clone()), why));
                }
                Err(e) => return Err(Restore::Discard(e.to_string())),
            }
            chain
                .connect(&s.best, now)
                .map_err(|e| Restore::Discard(e.to_string()))?;
        }
        if chain.tip_height() != expected {
            return Err(Restore::Discard(
                "the saved best chain doesn't connect end to end".into(),
            ));
        }
        Ok(chain)
    }

    /// Resume our broadcasts from a saved state; each must match its txid.
    fn restore_broadcasts(&self, saved: Vec<crate::state::SavedBroadcast>) {
        let mut pending = lock(&self.pending);
        let now = self.now();
        for (index, b) in saved.into_iter().enumerate() {
            let ok = bitcoin::consensus::deserialize::<bitcoin::Transaction>(&b.raw)
                .is_ok_and(|tx| tx.compute_txid() == b.txid);
            if !ok {
                continue;
            }
            pending.entry(b.txid).or_insert_with(|| Pending {
                claim: Default::default(),
                generation: self.next_generation.fetch_add(1, Ordering::Relaxed),
                // Spread overdue entries across four 15-second scans.
                next_check: now
                    .max(b.first_sent.saturating_add(BROADCAST_FIRST_CHECK_SECS))
                    .saturating_add((index % 4) as u64 * BROADCAST_SCAN_INTERVAL.as_secs()),
                needs_restore_check: true,
                resend: None,
                last_seen: 0,
                missed: Default::default(),
                confirmation: None,
                unconfirmed_at_tip: None,
                hex: b.raw.to_lower_hex_string().into(),
                posts: Default::default(),
                first_sent: b.first_sent,
                // Not saved: after a restart the not-seen clock starts again, and
                // the restore check decides before any alarm.
                unseen_since: self.now(),
                last_check: b.last_check,
                checks: b.checks,
            });
        }
    }

    fn chain_at_checkpoint(&self, height: u32, header: Header) -> HeaderChain {
        match &self.chain_params {
            Some(p) => HeaderChain::with_params(p.clone(), height, header),
            None => HeaderChain::new(self.settings.network, height, header),
        }
    }

    fn install_starting_chain(&self, mut chain: HeaderChain) {
        if let Some(floor) = self.settings.electrum_headers_from {
            chain.set_walk_floor(floor);
        }
        let mut current = self.chain.write().unwrap_or_else(|e| e.into_inner());
        *current = chain;
        self.tip_polled.store(false, Ordering::Relaxed);
        self.ready.store(true, Ordering::SeqCst);
        #[cfg(feature = "server")]
        self.pin_recent_blocks(&current);
    }

    #[cfg(feature = "server")]
    fn pin_recent_blocks(&self, chain: &HeaderChain) {
        if let Some(changed) = self.recent_changed.get() {
            lock(&self.blocks).pin_recent(chain);
            changed.notify_one();
        }
    }

    /// Background chain-follow work. A tip change (including restore) wakes the
    /// worker. Ordinary per-hash download turns coalesce it with other readers.
    /// A missing body gets another chance on the next poll.
    #[cfg(feature = "server")]
    pub async fn follow_recent_blocks(&self) {
        let changed = self.recent_changed.get_or_init(Default::default);
        while !self.is_ready() {
            changed.notified().await;
        }
        self.pin_recent_blocks(&self.read_chain());
        loop {
            changed.notified().await;
            let mut failed = Vec::new();
            for _ in 0..RECENT_BLOCKS {
                let missing = {
                    let blocks = lock(&self.blocks);
                    blocks
                        .recent
                        .iter()
                        .find(|h| !blocks.map.contains_key(*h) && !failed.contains(*h))
                        .copied()
                };
                let Some(hash) = missing else { break };
                if !self.fetch_verified_body(hash).await {
                    failed.push(hash);
                }
            }
        }
    }

    fn update_watches(&self, chain: &HeaderChain) {
        lock(&self.pending).retain(|txid, p| {
            let Some(block) = p.confirmation else {
                return true;
            };
            if let Some(depth) = chain.confirmations(&block) {
                return depth < BROADCAST_WATCH_DEPTH;
            }
            info!(%txid, %block, "broadcast confirmation disconnected; resending");
            self.schedule_disconnect(p);
            true
        });
    }

    fn schedule_disconnect(&self, p: &mut Pending) {
        p.claim = Default::default();
        p.generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        p.posts = Default::default();
        p.confirmation = None;
        p.unconfirmed_at_tip = None;
        p.resend = Some(ResendRound::default());
        p.last_seen = 0;
        p.next_check = self.now();
        // A reorg starts the not-seen clock again: the explorers had it mined.
        p.unseen_since = self.now();
        p.missed.clear();
    }

    /// Check every source's network, then settle on a checkpoint. Safe to
    /// call again until it succeeds.
    ///
    /// A build without the `signet-check` feature (the browser demo) has no
    /// signet signature checker, so it refuses to start on signet at all
    /// rather than follow headers it can't check: it never becomes ready.
    pub async fn start(&self) -> Result<(), String> {
        if self.settings.network == Network::Signet && !cfg!(feature = "signet-check") {
            let why = "this build can't check signet block signatures (no `signet-check` feature); refusing to run on signet";
            self.set_alarm("signet-check-missing", AlarmLevel::Critical, why.into());
            return Err(why.into());
        }
        self.check_unknown_networks().await;
        let saved = lock(&self.saved).take();
        if let Some(s) = saved {
            match self.restore(s).await {
                Ok(()) => return Ok(()),
                Err(Restore::TryLater(s, why)) => {
                    // Too few sources answered to prove it: keep it for the
                    // next round rather than throw it away.
                    *lock(&self.saved) = Some(*s);
                    return Err(why);
                }
                Err(Restore::Discard(why)) => self.discard_saved_state(&why),
            }
        }

        let (height, header) = match self.settings.checkpoint {
            Some((h, hash)) => (h, self.fetch_checkpoint_header(h, hash).await?),
            None => self.bootstrap_checkpoint().await?,
        };
        let chain = self.chain_at_checkpoint(height, header);
        self.install_starting_chain(chain);
        self.clear_alarm("starting");
        info!(height, hash = %header.block_hash(), "checkpoint set; following the chain from here");
        Ok(())
    }

    async fn fetch_checkpoint_header(
        &self,
        height: u32,
        hash: BlockHash,
    ) -> Result<Header, String> {
        let genesis = bitcoin::constants::genesis_block(self.settings.network);
        if height == 0 {
            if hash != genesis.block_hash() {
                return Err("checkpoint at height 0 must be this network's genesis block".into());
            }
            return Ok(genesis.header);
        }
        if hash == genesis.block_hash() {
            return Err(format!(
                "the genesis block can't be the checkpoint at height {height}"
            ));
        }
        let params = bitcoin::params::Params::new(self.settings.network);
        for i in self.rotated() {
            match self
                .call(i, move |s| async move { s.header(hash).await })
                .await
            {
                Ok(h) if h.block_hash() == hash => {
                    // The header is the one this hash names, so if it
                    // misses its own target the hash itself is no block.
                    if !derive_target(h.bits, &params).is_some_and(|t| h.validate_pow(t).is_ok()) {
                        return Err(format!("the checkpoint {hash} fails its proof of work"));
                    }
                    return Ok(h);
                }
                Ok(_) => self.mark_bad(
                    i,
                    "served a header that doesn't hash to the requested block".into(),
                ),
                Err(_) => {}
            }
        }
        Err(format!(
            "no source could supply the checkpoint header {hash}"
        ))
    }

    async fn bootstrap_checkpoint(&self) -> Result<(u32, Header), String> {
        let list = self.usable_list();
        let heights: Vec<u32> = join_all(
            list.iter()
                .map(|&i| self.call(i, |s| async move { s.tip_height().await })),
        )
        .await
        .into_iter()
        .zip(&list)
        .filter_map(|(reply, &i)| reply.ok().filter(|_| !self.paused(i, self.now())))
        .collect();
        if heights.len() < MIN_AGREEING {
            self.set_alarm(
                "starting",
                AlarmLevel::Warning,
                format!(
                    "waiting for two sources to agree on a starting point ({} answered)",
                    heights.len()
                ),
            );
            return Err("fewer than two sources answered; can't pick a starting point".into());
        }
        let height = heights
            .iter()
            .copied()
            .min()
            .unwrap_or(0)
            .saturating_sub(BOOTSTRAP_DEPTH);
        let hashes: Vec<BlockHash> = join_all(
            list.iter()
                .map(|&i| self.call(i, move |s| async move { s.block_hash_at(height).await })),
        )
        .await
        .into_iter()
        .zip(&list)
        .filter_map(|(reply, &i)| reply.ok().filter(|_| !self.paused(i, self.now())))
        .collect();
        let first = hashes.first().copied();
        if hashes.len() < MIN_AGREEING || hashes.iter().any(|h| Some(*h) != first) {
            self.set_alarm(
                "starting",
                AlarmLevel::Critical,
                format!("sources don't agree on block {height}; not starting"),
            );
            return Err(format!("sources disagree about block {height}"));
        }
        let hash = first.expect("checked non-empty");
        let header = match self.fetch_checkpoint_header(height, hash).await {
            Ok(h) => h,
            Err(why) => {
                self.set_alarm(
                    "starting",
                    AlarmLevel::Critical,
                    format!(
                        "sources agree on block {height} ({hash}), but {why}; not starting from it"
                    ),
                );
                return Err(why);
            }
        };
        if self.settings.network == Network::Signet && height > 0 {
            self.prove_bootstrap_block(height, hash).await?;
        }
        warn!(
            height,
            %hash,
            "no checkpoint configured: starting from the block {} sources agree on (set `checkpoint` to pin one)",
            hashes.len()
        );
        Ok((height, header))
    }

    /// On signet, agreement isn't enough for an automatic starting point:
    /// every signet shares one genesis block, so two explorers following
    /// another signet would agree on a checkpoint from it. Like every block
    /// we follow, the checkpoint's block must be proven and signed for our
    /// signet (it then sits in the block cache, ready for `getblock`), and
    /// its coinbase must name the height the sources gave it (BIP34): a
    /// real block offered at the wrong height would put every later height
    /// off. If no source can give a copy that passes, we don't start from it.
    async fn prove_bootstrap_block(&self, height: u32, hash: BlockHash) -> Result<(), String> {
        let why = match self.fetch_block_copies(hash).await {
            Fetched::Verified(raw) => {
                if deserialize::<bitcoin::Block>(&raw).is_ok_and(|b| coinbase_height_is(&b, height))
                {
                    return Ok(());
                }
                // The block is proven, so its height is a fact. The sources
                // that put it here all claimed otherwise.
                format!("its coinbase says it isn't at height {height}")
            }
            Fetched::Missing => "no source could supply it".into(),
            Fetched::Lied => "it isn't signed for our signet or doesn't match".into(),
            Fetched::Unjudged(why) | Fetched::Undecodable(why) => why,
        };
        self.set_alarm(
            "starting",
            AlarmLevel::Critical,
            format!("sources agree on block {height} ({hash}), but {why}; not starting from it"),
        );
        Err(format!(
            "the agreed starting block {hash} couldn't be proven: {why}"
        ))
    }

    // ---------- the polling loop ----------

    /// Run chain maintenance alongside broadcast follow-ups that become due during it.
    pub async fn tick(&self) {
        self.follow_broadcasts_during(self.poll_round()).await;
    }

    /// Run due checks immediately and every 15 seconds while other work is
    /// pending. Let checks already on the wire finish, including the final send.
    pub async fn follow_broadcasts_during(&self, work: impl Future<Output = ()>) {
        let timer = futures::stream::repeat_with(|| ()).then(|()| async {
            if crate::time::has_timer() {
                crate::time::sleep(BROADCAST_SCAN_INTERVAL).await;
            } else {
                std::future::pending::<()>().await;
            }
        });
        futures::stream::once(std::future::ready(()))
            .chain(timer)
            .take_until(work)
            .for_each_concurrent(None, |()| self.recheck_broadcasts())
            .await;
        // Also pick up a watch disconnected by the last poll of the round.
        self.recheck_broadcasts().await;
    }

    /// Poll the chain and refresh alarms and fees once.
    pub async fn poll_round(&self) {
        let starting = !self.is_ready();
        if starting && let Err(e) = self.start().await {
            warn!(error = %e, "not started yet");
            self.mark_progress();
            return;
        }
        self.update_alarms(self.clock.now());
        // start() already checked genesis. Give healthy sources their tip
        // poll before retrying an unanswered genesis request next round.
        if !starting {
            self.check_unknown_networks().await;
        }

        let list = self.usable_list();
        join_all(list.into_iter().map(|i| self.poll_tip(i))).await;
        #[cfg(feature = "server")]
        if let Some(changed) = self.recent_changed.get() {
            changed.notify_one();
        }
        self.walk_back(WALK_BACK_PER_TICK).await;
        self.refresh_unjudged_alarm();
        let now = self.clock.now();
        self.update_lag(now);
        self.refresh_fees_if_due(now).await;
        self.walk_back_deep(WALK_BACK_PER_TICK).await;
        let now = self.clock.now();
        self.update_alarms(now);
        self.update_fee_warnings(now);
        self.mark_progress();
    }

    async fn poll_tip(&self, i: usize) {
        let Ok(tip) = self.call(i, |s| async move { s.tip_hash().await }).await else {
            // No tip this round, so no say on our clock: only sources that
            // answered now count towards the clock-behind warning.
            lock(&self.sources[i].state).ahead_of_clock = false;
            return;
        };
        self.follow_tip(i, tip).await;
        if self.read_chain().contains(&tip) {
            self.tip_polled.store(true, Ordering::Relaxed);
        }
    }

    async fn follow_tip(&self, i: usize, tip: BlockHash) {
        if let Some(h) = self.read_chain().height_of(&tip) {
            {
                let mut st = lock(&self.sources[i].state);
                st.tip_height = Some(h);
                st.set_tip_view(true, Some(tip));
                st.ahead_of_clock = false;
            }
            self.clear_alarm(&format!("old-block-other-branch:{}", self.name(i)));
            return;
        }
        // Its tip isn't on our chain (yet): it counts as ours again only once
        // the tip connects below, unless it's the very tip we already traced
        // to our chain (held back by a retarget, say).
        {
            let mut st = lock(&self.sources[i].state);
            let traced_tip = st.traced_tip;
            st.set_tip_view(traced_tip == Some(tip), traced_tip);
            st.ahead_of_clock = false;
        }
        // Held just below a retarget until the walk back proves its
        // period's first header: nothing past it can be followed yet, so
        // fetching headers up to it would only spend the source's budget.
        if self.held_below_retarget() {
            return;
        }
        let Some((mut headers, from_tip)) = self.headers_to_our_chain(i, tip).await else {
            // Its tip doesn't connect to our chain (yet): it has no height
            // on it, so the lag check reports it as off our chain.
            lock(&self.sources[i].state).tip_height = None;
            return;
        };
        let now = self.clock.now();
        // The cheap checks first (links, proof of work, difficulty, times),
        // so a bad header never costs us a block download.
        let checked = self.read_chain().check(&headers, now);
        let mut ahead_of_clock = false;
        // Where a header too new for our clock sits, if one does.
        let mut too_new = None;
        match checked {
            Ok(()) => {}
            Err(ChainError::NeedPeriodStart { height, at }) => {
                // We can't check the retarget header exactly until the walk
                // back reaches its period's first header: follow the
                // headers before it, hold it back, and blame nobody.
                self.hold_retarget(
                    at,
                    format!(
                        "the retarget needs the block at height {height}, below our checkpoint, and the walk back to it (each header proven by its hash) isn't there yet"
                    ),
                );
                let Some(parent) = self.read_chain().height_of(&headers[0].prev_blockhash) else {
                    return;
                };
                headers.truncate(at.saturating_sub(parent + 1) as usize);
                if headers.is_empty() {
                    return;
                }
                if let Err(e) = self.read_chain().check(&headers, now) {
                    self.mark_bad(i, e.to_string());
                    return;
                }
            }
            Err(ChainError::TimeTooNew { hash }) => {
                // Too far ahead of *our* clock, which may be the one that's
                // wrong (Core doesn't blame peers for this either): follow
                // the headers before it, blame nobody, and try again next
                // round. On signet its block's signature is still checked
                // below: a forged one is a lie whatever our clock says.
                ahead_of_clock = true;
                lock(&self.sources[i].state).ahead_of_clock = true;
                let at = headers.iter().position(|h| h.block_hash() == hash);
                too_new = at;
                headers.truncate(at.map_or(0, |at| at + 1));
            }
            Err(e) => {
                self.mark_bad(i, e.to_string());
                return;
            }
        }
        if self.settings.network == Network::Signet && !headers.is_empty() {
            match self.signed_prefix(i, &headers).await {
                Some(n) => headers.truncate(n),
                None => return,
            }
        }
        if let Some(at) = too_new {
            headers.truncate(at);
        }
        if headers.is_empty() {
            return;
        }
        let (result, added_headers, old_tip) = {
            let mut chain = self.chain.write().unwrap_or_else(|e| e.into_inner());
            let new_headers = headers
                .last()
                .is_some_and(|h| !chain.contains(&h.block_hash()));
            let old_tip = chain.tip_height();
            let result = chain.connect(&headers, now);
            if let Ok(change) = &result
                && change.new_best
            {
                #[cfg(feature = "server")]
                {
                    self.pin_recent_blocks(&chain);
                    if let Some(publisher) = self.zmq.get() {
                        // Enqueue in commit order. Only hashes cross the chain lock.
                        let fork = old_tip - change.reorg_depth;
                        let tip = chain.tip_height();
                        let first =
                            (fork + 1).max(tip.saturating_sub(crate::zmq::MAX_CATCH_UP_BLOCKS - 1));
                        for height in first..=tip {
                            publisher.connected(chain.hash_at(height).expect("best chain height"));
                        }
                    }
                }
                self.update_watches(&chain);
                self.restore_replaced_broadcasts_locked(&chain, &mut lock(&self.pending));
            }
            (result, new_headers, old_tip)
        };
        match result {
            Ok(c) => {
                if c.new_best {
                    // A getblock refusal is reported until the next block.
                    self.clear_alarm("signet-unjudged-getblock");
                    let chain = self.read_chain();
                    self.clear_superseded("undecodable-tx", chain.tip_work());
                    let hold = *lock(&self.retarget_hold);
                    if hold.is_some_and(|at| chain.tip_height() >= at) {
                        *lock(&self.retarget_hold) = None;
                        self.clear_alarm("retarget-held");
                    }
                    info!(height = chain.tip_height(), hash = %chain.tip_hash(), source = %self.name(i), "new tip");
                    if c.reorg_depth > 0 {
                        warn!(
                            depth = c.reorg_depth,
                            "reorg: switched to a branch with more work"
                        );
                    }
                    // A known side branch can reconnect below the first new
                    // header. Signet also verifies bodies before connecting.
                    if lock(&self.pending)
                        .values()
                        .any(|p| p.confirmation.is_none())
                    {
                        let fork = old_tip - c.reorg_depth;
                        let tip = chain.tip_height();
                        let first = (fork + 1).max(tip.saturating_sub(BROADCAST_WATCH_DEPTH - 1));
                        let connected: Vec<_> = (first..=tip)
                            .filter_map(|height| chain.hash_at(height))
                            .collect();
                        drop(chain);
                        for hash in connected {
                            let raw = lock(&self.blocks).get(&hash);
                            if let Some(raw) = raw
                                && let Ok(block) = deserialize::<bitcoin::Block>(&raw)
                            {
                                self.confirm_broadcasts_in(hash, &block);
                            }
                        }
                    }
                }
                let h = self.read_chain().height_of(&tip);
                // Not while a header we hold back for our clock is in the way.
                let follows_us = !ahead_of_clock && (from_tip || h.is_some());
                {
                    let mut st = lock(&self.sources[i].state);
                    if added_headers {
                        st.catch_up_backoff = None;
                    }
                    st.tip_height = h;
                    st.set_tip_view(follows_us, follows_us.then_some(tip));
                }
                if follows_us {
                    self.clear_alarm(&format!("old-block-other-branch:{}", self.name(i)));
                }
            }
            Err(e) => self.mark_bad(i, e.to_string()),
        }
    }

    /// If discovery fails, continue the tip walk once the source is ready.
    async fn catch_up_start(&self, i: usize) -> Option<CatchUpStart> {
        if let Ok(start) = self.discover_catch_up_start(i).await {
            return start;
        }
        let until = lock(&self.sources[i].state).cooling_until;
        if let Some(until) = until {
            let wait = until.saturating_duration_since(Instant::now());
            if wait > CATCH_UP_COOLDOWN_WAIT_MAX || !crate::time::has_timer() {
                lock(&self.sources[i].state).resume_tip_walk = true;
                return None;
            }
            crate::time::sleep(wait).await;
        }
        Some(CatchUpStart::Tip)
    }

    /// Find a block we hold on the source's chain, including on a branch
    /// that hasn't won on work yet. Its answers only choose where to walk.
    async fn discover_catch_up_start(&self, i: usize) -> Result<Option<CatchUpStart>, SourceError> {
        let (our_tip, base, saved) = {
            let chain = self.read_chain();
            let mut st = lock(&self.sources[i].state);
            if st
                .catch_up_backoff
                .as_ref()
                .is_some_and(|b| b.our_tip == chain.tip_hash() && self.clock.now() < b.retry_at)
            {
                return Ok(None);
            }
            if std::mem::take(&mut st.resume_tip_walk) {
                return Ok(Some(CatchUpStart::Tip));
            }
            (
                chain.tip_height(),
                chain.base_height(),
                st.last_matched_step,
            )
        };
        let tip_height = || self.call(i, |s| async move { s.tip_height().await });
        let (anchor, reported_height) = match self.catch_up_anchor(i, our_tip, base, saved).await {
            Ok(anchor) => (anchor, None),
            Err(SourceError::NotFound) => {
                // The first probe can land past a shorter branch's tip.
                // Use its reported height to put the probes in range.
                let height = tip_height().await?;
                let first_probe = our_tip.saturating_sub(CATCH_UP_OVERLAP).max(base);
                if height < base || height >= first_probe {
                    return Ok(Some(CatchUpStart::Tip));
                }
                (
                    self.catch_up_anchor(i, height, base, None).await?,
                    Some(height),
                )
            }
            Err(e) => return Err(e),
        };
        let Some(mut anchor) = anchor else {
            // The checkpoint lookup may be stale. Finish walking by hash.
            return Ok(Some(CatchUpStart::UnmatchedCheckpoint(base)));
        };
        let height = match reported_height {
            Some(height) => height,
            None => tip_height().await?,
        };
        for _ in 0..MAX_STORED_STEPS {
            // The height endpoint can lag the tip hash by a few blocks.
            if height <= anchor.saturating_add((MAX_WALK - SHORT_WALK) as u32) {
                return Ok(Some(CatchUpStart::Tip));
            }
            let step = anchor.saturating_add(MAX_WALK as u32).min(height);
            let hash = self
                .call(i, move |s| async move { s.block_hash_at(step).await })
                .await?;
            if self.read_chain().height_of(&hash) != Some(step) {
                return Ok(Some(CatchUpStart::Step(hash)));
            }
            lock(&self.sources[i].state).last_matched_step = Some((step, hash));
            anchor = step;
        }
        Ok(None)
    }

    async fn catch_up_anchor(
        &self,
        i: usize,
        our_tip: u32,
        base: u32,
        saved: Option<(u32, BlockHash)>,
    ) -> Result<Option<u32>, SourceError> {
        let known_hash = async |height| -> Result<Option<BlockHash>, SourceError> {
            let hash = self
                .call(i, move |s| async move { s.block_hash_at(height).await })
                .await?;
            Ok((self.read_chain().height_of(&hash) == Some(height)).then_some(hash))
        };
        if let Some((height, hash)) = saved {
            match known_hash(height).await {
                Ok(Some(known)) if known == hash => return Ok(Some(height)),
                Ok(_) | Err(SourceError::NotFound) => {}
                Err(e) => return Err(e),
            }
            lock(&self.sources[i].state).last_matched_step = None;
        }
        let mut depth = CATCH_UP_OVERLAP;
        let mut miss = None;
        let mut anchor = loop {
            let h = our_tip.saturating_sub(depth).max(base);
            if known_hash(h).await?.is_some() {
                break h;
            }
            if h == base {
                return Ok(None);
            }
            miss = Some(h);
            depth = depth.saturating_mul(2);
        };
        // On this branch, every parent of a header we hold is known back
        // to the checkpoint. Between a miss and a match, find its last
        // known header so the next step advances a full walk from there.
        if let Some(mut upper) = miss {
            while upper - anchor > 1 {
                let mid = anchor + (upper - anchor) / 2;
                if known_hash(mid).await?.is_some() {
                    anchor = mid;
                } else {
                    upper = mid;
                }
            }
        }
        Ok(Some(anchor))
    }

    /// Headers back to a known parent, oldest first, and whether we
    /// traced the source's tip all the way there.
    async fn headers_to_our_chain(&self, i: usize, tip: BlockHash) -> Option<(Vec<Header>, bool)> {
        let mut headers = Vec::new();
        let mut from_tip = true;
        let mut unmatched_checkpoint = None;
        let mut fallback_step = false;
        let mut cur = tip;
        while headers.len() < MAX_WALK {
            let hdr = match self
                .call(i, move |s| async move { s.header(cur).await })
                .await
            {
                Ok(header) => header,
                Err(SourceError::NotFound) if unmatched_checkpoint.is_some() => break,
                Err(SourceError::NotFound) if fallback_step => return None,
                Err(SourceError::NotFound) if !from_tip || headers.len() >= SHORT_WALK => {
                    self.failed_walk(i, format!("missing header {cur} during catch-up"));
                    return None;
                }
                Err(_) => return None,
            };
            if hdr.block_hash() != cur {
                self.mark_bad(
                    i,
                    "served a header that doesn't hash to the requested block".into(),
                );
                return None;
            }
            let parent = hdr.prev_blockhash;
            headers.push(hdr);
            if self.read_chain().contains(&parent) {
                headers.reverse();
                return Some((headers, from_tip));
            }
            cur = parent;
            let step = if from_tip && headers.len() == SHORT_WALK {
                match self.catch_up_start(i).await? {
                    CatchUpStart::Step(hash) if hash != tip => Some(hash),
                    CatchUpStart::UnmatchedCheckpoint(base) => {
                        unmatched_checkpoint = Some(base);
                        None
                    }
                    _ => None,
                }
            } else if from_tip && headers.len() == MAX_WALK && unmatched_checkpoint.is_none() {
                // Discovery failed or the reported height was stale. The tip
                // walk ran out, so try the overlapping step from our best tip.
                fallback_step = true;
                let above = self
                    .read_chain()
                    .tip_height()
                    .saturating_add(MAX_WALK as u32 - CATCH_UP_OVERLAP);
                match self
                    .call(i, move |s| async move { s.block_hash_at(above).await })
                    .await
                {
                    Ok(hash) => Some(hash),
                    Err(e @ SourceError::NotFound) => {
                        self.failed_walk(
                            i,
                            format!("couldn't look up catch-up step at {above}: {e}"),
                        );
                        return None;
                    }
                    Err(_) => return None,
                }
            } else {
                None
            };
            if let Some(start) = step {
                from_tip = false;
                headers.clear();
                cur = start;
            }
        }
        let reason = match unmatched_checkpoint {
            Some(base) => format!("its chain forked from ours below our checkpoint at {base}"),
            None => format!("its chain doesn't connect to ours within {MAX_WALK} headers"),
        };
        self.failed_walk(i, reason);
        None
    }

    /// Wait ten minutes after a walk doesn't connect, then twice as long
    /// after each further failure, up to an hour. Transport errors can
    /// be tried again on the next poll.
    fn failed_walk(&self, i: usize, reason: String) {
        let our_tip = self.read_chain().tip_hash();
        let mut st = lock(&self.sources[i].state);
        let wait_secs = st
            .catch_up_backoff
            .as_ref()
            .map_or(10 * 60, |b| (2 * b.wait_secs).min(60 * 60));
        st.catch_up_backoff = Some(CatchUpBackoff {
            our_tip,
            retry_at: self.clock.now().saturating_add(wait_secs),
            wait_secs,
        });
        st.last_error = Some(reason);
        let traced_tip = st.traced_tip;
        st.set_tip_view(false, traced_tip);
    }

    /// Walk back from the checkpoint by up to `max` steps (see
    /// [`HeaderChain::walk_back_next_deep`]). Each header is fetched by its
    /// hash, through [`Node::call`] and so the sources' budgets, from the
    /// first usable source (rotating) that has it, and proven by hashing
    /// it: one honest source is enough, and a source serving a header with
    /// another hash is marked bad (the next one is asked). A source that
    /// lists blocks gives up to 10 a request instead, each proven the same
    /// way (see [`Node::walk_bulk`]). Genesis is
    /// known here and never fetched. If no source has the next header
    /// right now, the walk stops and picks up there next round.
    ///
    /// It runs a step at a time each round, after the tips are polled, so
    /// it never holds up following the chain, and stops for the round
    /// after [`WALK_BACK_ROUND_LIMIT`], so a slow source can't hold up the
    /// fee refresh after it either. The source that
    /// answered fastest last time is asked first. A source that says it
    /// doesn't have a header isn't blamed (explorers can be missing old
    /// headers), but isn't asked for walk headers again until a backoff
    /// runs out (5 s, doubling to 10 minutes), so it costs a few requests
    /// an hour at most. The required part costs 2015 successful requests
    /// at most. Wallet history can extend it. Until it reaches the period's first
    /// header, the first retarget above the checkpoint waits (see
    /// [`Node::poll_tip`]).
    ///
    /// The browser demo runs on regtest without an Electrum server and
    /// leaves the walk out to stay small.
    #[cfg(not(feature = "signet-check"))]
    async fn walk_back(&self, _max: usize) {}

    #[cfg(feature = "signet-check")]
    async fn walk_back(&self, max: usize) {
        let Some(_one_walk) = self.walk_lock.try_lock() else {
            return;
        };
        let limit = *lock(&self.walk_limit);
        let deadline = Instant::now() + limit;
        // Steps, not headers: one answer can prove a run.
        let mut proved = 0;
        for _ in 0..max {
            let Some((height, hash)) = self.read_chain().walk_back_next() else {
                break;
            };
            let Some(run) = self.walk_run(height, hash, deadline).await else {
                break;
            };
            if let Err((height, why)) = self.add_walked_run(height, &run, false) {
                warn!(height, error = %why, "walk back from the checkpoint stopped");
                break;
            }
            proved += 1;
        }
        let timed_out = Instant::now() >= deadline;
        let mut next = lock(&self.walk_limit);
        *next = if !timed_out {
            WALK_BACK_ROUND_LIMIT
        } else if proved == 0 {
            (limit * 2).min(WALK_BACK_ROUND_LIMIT_MAX)
        } else if proved == 1 {
            // Just enough time for one answer: keep it, or a steady slow
            // source would lose every other round.
            limit
        } else {
            // Headers flow but the round ran out: come back down, so fees
            // and broadcasts don't keep waiting once the sources are quick.
            (limit / 2).max(WALK_BACK_ROUND_LIMIT)
        };
    }

    /// The wallet-only part of the walk: below the headers consensus needs,
    /// down to `electrum_headers_from`, so wallets like Sparrow can check
    /// their confirmed payments. Same proof (each header hashes to its
    /// child's parent) and the same per-request budgets as
    /// [`Node::walk_back`], but only once the required part is done and
    /// we're synced, after the fee refresh, and for at most
    /// [`DEEP_WALK_ROUND_LIMIT`] a round.
    #[cfg(not(feature = "signet-check"))]
    async fn walk_back_deep(&self, _max: usize) {}

    #[cfg(feature = "signet-check")]
    async fn walk_back_deep(&self, max: usize) {
        let Some(floor) = self.settings.electrum_headers_from else {
            return;
        };
        if !self.read_chain().walk_back_done() || !self.is_synced() {
            return;
        }
        let Some(_one_walk) = self.walk_lock.try_lock() else {
            return;
        };
        self.chain
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_walk_floor(floor);
        let deadline = Instant::now() + DEEP_WALK_ROUND_LIMIT;
        for _ in 0..max {
            let Some((height, hash)) = self.read_chain().walk_back_next_deep() else {
                break;
            };
            let Some(run) = self.walk_run(height, hash, deadline).await else {
                break;
            };
            if let Err((height, why)) = self.add_walked_run(height, &run, true) {
                warn!(height, error = %why, "walk back for wallet headers stopped");
                break;
            }
        }
    }

    /// The walk-back header at `height`, which must hash to `hash`, and as
    /// many below it as one source's bulk answer proves, newest first (see
    /// [`Node::walk_bulk`]); otherwise just that header (see
    /// [`Node::walk_header`]). Genesis is known here and never fetched.
    #[cfg(feature = "signet-check")]
    async fn walk_run(
        &self,
        height: u32,
        hash: BlockHash,
        deadline: Instant,
    ) -> Option<Vec<Header>> {
        if height == 0 {
            let genesis = bitcoin::constants::genesis_block(self.settings.network);
            return Some(vec![genesis.header]);
        }
        // One turn of the rotation a step, whichever way it's fetched.
        let rotated = self.rotated();
        if let Some(run) = self.walk_bulk(height, hash, deadline, &rotated).await {
            return Some(run);
        }
        self.walk_header(height, hash, deadline, &rotated)
            .await
            .map(|h| vec![h])
    }

    /// Add a run from [`Node::walk_run`], its first header at `height`.
    /// Each later one is added only while the walk still asks for exactly
    /// it: partway through a run the floor may be reached or saved headers
    /// spliced in, and the rest isn't needed. On a refusal, its height and why.
    #[cfg(feature = "signet-check")]
    fn add_walked_run(&self, height: u32, run: &[Header], deep: bool) -> Result<(), (u32, String)> {
        let mut chain = self.chain.write().unwrap_or_else(|e| e.into_inner());
        for (k, header) in run.iter().enumerate() {
            let at = height - k as u32;
            if k > 0 {
                let wanted = if deep {
                    chain.walk_back_next_deep()
                } else {
                    chain.walk_back_next()
                };
                if wanted != Some((at, header.block_hash())) {
                    break;
                }
            }
            // Checked again under the lock: the chain may have been
            // replaced meanwhile (then nobody is at fault).
            chain.add_walked(*header).map_err(|why| (at, why))?;
        }
        Ok(())
    }

    /// The `rotated` sources that may be asked for a walk request now,
    /// fastest last time first; with `bulk`, only those not held back from
    /// bulk answers.
    #[cfg(feature = "signet-check")]
    fn walk_order(&self, rotated: &[usize], bulk: bool) -> Vec<usize> {
        let now = Instant::now();
        let mut order: Vec<usize> = rotated
            .iter()
            .copied()
            .filter(|&i| {
                let st = lock(&self.sources[i].state);
                st.walk_retry_at.is_none_or(|t| t <= now)
                    && !(bulk && st.bulk_retry_at.is_some_and(|t| t > now))
            })
            .collect();
        // Not asked yet counts as fastest, so every source gets measured.
        // Sources that failed walk headers lately go last, however quickly
        // they failed (a backoff may have run out between far-apart polls);
        // then the fastest first.
        order.sort_by_key(|&i| {
            let st = lock(&self.sources[i].state);
            (st.walk_misses, st.walk_took.unwrap_or_default())
        });
        order
    }

    /// One walk request to source `i` through [`Node::call`]. `None` if
    /// `deadline` has already passed; otherwise the answer (`None` if the
    /// deadline came first) and how long the source took, timed from when
    /// the request was sent so a wait for the source's own budget doesn't
    /// count (`None` if it was never sent).
    #[cfg(feature = "signet-check")]
    async fn walk_call<T, F, Fut>(
        &self,
        i: usize,
        deadline: Instant,
        f: F,
    ) -> Option<(Option<Result<T, SourceError>>, Option<Duration>)>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        use futures::future::{Either, select};
        let started = Instant::now();
        let left = deadline.saturating_duration_since(started);
        if left.is_zero() {
            return None;
        }
        // When the request was sent (milliseconds after `started`) and how
        // long it took; u64::MAX until then.
        let sent_ms = AtomicU64::new(u64::MAX);
        let took_ms = AtomicU64::new(u64::MAX);
        let (sent, took) = (&sent_ms, &took_ms);
        let fetch = self.call(i, move |s| async move {
            let t = Instant::now();
            let after = t.saturating_duration_since(started).as_millis();
            sent.store(after as u64, Ordering::Relaxed);
            let r = f(s).await;
            let ms = Instant::now().saturating_duration_since(t).as_millis();
            took.store(ms as u64, Ordering::Relaxed);
            r
        });
        let answer = if crate::time::has_timer() {
            match select(
                std::pin::pin!(fetch),
                std::pin::pin!(crate::time::sleep(left)),
            )
            .await
            {
                Either::Left((r, _)) => Some(r),
                Either::Right(_) => None,
            }
        } else {
            Some(fetch.await)
        };
        let took = match (
            sent_ms.load(Ordering::Relaxed),
            took_ms.load(Ordering::Relaxed),
        ) {
            (u64::MAX, _) => None,
            // Cut off by the deadline while on the wire.
            (sent, u64::MAX) => {
                let at = started + Duration::from_millis(sent);
                Some(Instant::now().saturating_duration_since(at))
            }
            (_, ms) => Some(Duration::from_millis(ms)),
        };
        Some((answer, took))
    }

    /// No blame, but not first in line for walk headers again until a
    /// backoff runs out (see [`Node::walk_header`]).
    #[cfg(feature = "signet-check")]
    fn walk_miss(&self, st: &mut SourceState) {
        st.walk_misses += 1;
        let wait = backoff(st.walk_misses, (self.settings.jitter)());
        st.walk_retry_at = Some(Instant::now() + wait);
    }

    /// The walk-back header at `height` and the ones below it from one
    /// source's list of blocks (Esplora's `/blocks/{height}`, 10 a request):
    /// the longest run that starts with `hash` and goes down one height at
    /// a time, each header hashing to the parent its child names. That's
    /// the same proof as for one header, and every header still goes
    /// through [`HeaderChain::add_walked`].
    ///
    /// Asked by height, a list from another chain proves no lie, so nobody
    /// is blamed here: the header by hash (see [`Node::walk_header`]) is
    /// where a lie shows. A source with no such list, a list that doesn't
    /// link in full, or a list route that fails, hangs or asks us to slow
    /// down, is asked for single headers only for an hour, doubling to a
    /// day, so a broken route never stops the walk from that source (an
    /// explorer can rate-limit `/blocks` alone; [`Node::call`] already backs
    /// the whole source off).
    #[cfg(feature = "signet-check")]
    async fn walk_bulk(
        &self,
        height: u32,
        hash: BlockHash,
        deadline: Instant,
        rotated: &[usize],
    ) -> Option<Vec<Header>> {
        for i in self.walk_order(rotated, true) {
            let (answer, took) = self
                .walk_call(i, deadline, move |s| async move {
                    s.headers_down_from(height, WALK_BULK_MAX).await
                })
                .await?;
            let mut st = lock(&self.sources[i].state);
            let list = match answer {
                // Out of time for this round; the next one goes on.
                // A wait for our own budget, with nothing sent, isn't held
                // against the source.
                None => {
                    if let Some(took) = took {
                        st.walk_took = Some(took);
                        if took >= BULK_TOO_SLOW {
                            Self::bulk_miss(&mut st);
                        }
                    }
                    return None;
                }
                Some(Ok(list)) => {
                    st.walk_took = took.or(st.walk_took);
                    list
                }
                Some(Err(SourceError::Cooling)) => continue,
                Some(Err(_)) => {
                    Self::bulk_miss(&mut st);
                    continue;
                }
            };
            let run = Self::linked_run(height, hash, &list);
            if run.is_empty() || run.len() < list.len() {
                Self::bulk_miss(&mut st);
            } else {
                st.bulk_misses = 0;
                st.bulk_retry_at = None;
                st.walk_misses = 0;
                st.walk_retry_at = None;
            }
            if !run.is_empty() {
                return Some(run);
            }
        }
        None
    }

    /// The longest run of `list` that starts at `height` with a header
    /// hashing to `hash`, then goes down one height at a time, each header
    /// hashing to the parent the one before it names.
    #[cfg(feature = "signet-check")]
    fn linked_run(height: u32, hash: BlockHash, list: &[(u32, Header)]) -> Vec<Header> {
        let mut want = (height, hash);
        let mut run = Vec::new();
        for &(at, header) in list {
            if (at, header.block_hash()) != want {
                break;
            }
            run.push(header);
            let Some(below) = at.checked_sub(1) else {
                break;
            };
            want = (below, header.prev_blockhash);
        }
        run
    }

    /// Single walk headers only from this source for an hour, doubling to
    /// a day (see [`Node::walk_bulk`]).
    #[cfg(feature = "signet-check")]
    fn bulk_miss(st: &mut SourceState) {
        st.bulk_misses += 1;
        let wait = BULK_RETRY_FIRST
            .saturating_mul(1 << (st.bulk_misses - 1).min(5))
            .min(BULK_RETRY_MAX);
        st.bulk_retry_at = Some(Instant::now() + wait);
    }

    /// The walk-back header at `height`, which must hash to `hash`, from
    /// the first of the `rotated` sources that has it, fastest last time
    /// first; `None` if nobody has it now or `deadline` passes (see
    /// [`Node::walk_back`]).
    #[cfg(feature = "signet-check")]
    async fn walk_header(
        &self,
        height: u32,
        hash: BlockHash,
        deadline: Instant,
        rotated: &[usize],
    ) -> Option<Header> {
        for i in self.walk_order(rotated, false) {
            let (answer, took) = self
                .walk_call(i, deadline, move |s| async move { s.header(hash).await })
                .await?;
            let mut st = lock(&self.sources[i].state);
            // Nothing sent (a local cooldown, say) measured nothing.
            if took.is_some() {
                st.walk_took = took;
            }
            match answer {
                // Out of time for this round; the next one goes on.
                None => return None,
                Some(Ok(h)) if h.block_hash() == hash => {
                    st.walk_misses = 0;
                    st.walk_retry_at = None;
                    return Some(h);
                }
                Some(Ok(_)) => {
                    drop(st);
                    self.mark_bad(
                        i,
                        format!(
                            "served a header that doesn't hash to the requested block (height {height}, below our checkpoint)"
                        ),
                    );
                }
                // Not found, or any other failure: no blame (explorers can
                // be missing old headers, or be down), but not first in line
                // again until a backoff runs out, so a quick failure can't
                // keep pushing a slow honest source past the round's limit.
                // Nothing was sent: not a miss.
                Some(Err(SourceError::Cooling)) => {}
                Some(Err(_)) => self.walk_miss(&mut st),
            }
        }
        None
    }

    /// On signet, a header is only as good as its block's signature
    /// (BIP325): proof of work there is cheap, and every signet shares one
    /// genesis block, so a source following another signet could otherwise
    /// feed us its chain. For each new header (oldest first) we fetch the
    /// block from the source that offered it, prove it matches the header
    /// and check its signature. The verified block goes into the block
    /// cache, so in steady state this costs no extra requests overall: LND
    /// and Core Lightning fetch every new block right after, and get it
    /// from there.
    ///
    /// Catching up is different: every new block is fetched before its
    /// header is followed, so a long catch-up costs about two requests per
    /// block (its header from each source that offers it, plus one download
    /// of the block, shared between sources). With a bootstrap checkpoint
    /// 6 blocks down, or after a short outage, that's a handful; a node
    /// that was off for a day re-reads about 144 blocks.
    ///
    /// Returns how many headers from the start are proven signed. A block
    /// the source can't supply right now stops the run there (we connect
    /// what's proven and try the rest next round), and so does a block
    /// whose signature we can't judge (see [`Node::fetch_block_from`]). A
    /// block that fails its checks is a provable lie: the source is marked
    /// bad and `None` is returned, so none of its headers are used this
    /// round.
    async fn signed_prefix(&self, i: usize, headers: &[Header]) -> Option<usize> {
        // Count the whole competing branch, including headers above the
        // first body we cannot judge.
        let branch_work = || {
            let base = self.read_chain().work_of(&headers[0].prev_blockhash)?;
            Some(headers.iter().fold(base, |w, h| w + h.work()))
        };
        for (n, header) in headers.iter().enumerate() {
            let hash = header.block_hash();
            if self.read_chain().contains(&hash) {
                // Already checked: everything in the chain went through
                // `verify_block_for` on this network.
                continue;
            }
            match self.fetch_block_from(i, hash).await.1 {
                Fetched::Verified(_) => {}
                Fetched::Missing => return Some(n),
                Fetched::Undecodable(_) => {
                    self.warn_unreadable(DataId::Block(hash), branch_work());
                    return Some(n);
                }
                Fetched::Unjudged(why) => {
                    if let Some(work) = branch_work() {
                        let mut blocked = lock(&self.blocked_unjudged);
                        if blocked.len() >= UNJUDGED_MAX {
                            blocked.clear();
                        }
                        // Another source (or round) may know a longer branch.
                        let work = blocked.get(&hash).map_or(work, |(w, _)| work.max(*w));
                        blocked.insert(hash, (work, why));
                    }
                    return Some(n);
                }
                Fetched::Lied => return None,
            }
        }
        Some(headers.len())
    }

    /// The warning about an unjudgeable block stays up while any block we
    /// refused that way could still be the best chain: until our tip has
    /// at least as much work as its branch would. A block refused again
    /// from the cache counts again (it was recorded again).
    fn refresh_unjudged_alarm(&self) {
        let tip_work = self.read_chain().tip_work();
        self.clear_superseded("undecodable-block", tip_work);
        let mut blocked = lock(&self.blocked_unjudged);
        blocked.retain(|_, (work, _)| *work > tip_work);
        match blocked.values().next() {
            Some((_, why)) => {
                let why = why.clone();
                drop(blocked);
                self.set_alarm(
                    "signet-unjudged",
                    AlarmLevel::Warning,
                    format!(
                        "not following {why}; no source is blamed, since Bitcoin Core may accept it"
                    ),
                );
            }
            None => {
                drop(blocked);
                self.clear_alarm("signet-unjudged");
            }
        }
    }

    /// Our tip is held just below a retarget until the walk back proves its
    /// period's first header (see [`Node::hold_retarget`]).
    fn held_below_retarget(&self) -> bool {
        let chain = self.read_chain();
        lock(&self.retarget_hold)
            .is_some_and(|at| chain.tip_height() + 1 >= at && !chain.walk_back_done())
    }

    /// Hold back the retarget header at `at`, with a warning saying why.
    /// The warning is about our best chain only: once it is past `at`, a
    /// header someone offers there on another branch changes nothing.
    fn hold_retarget(&self, at: u32, why: String) {
        if self.read_chain().tip_height() >= at {
            return;
        }
        *lock(&self.retarget_hold) = Some(at);
        self.set_alarm(
            "retarget-held",
            AlarmLevel::Warning,
            format!("not following past height {at} yet: {why}; no source is blamed"),
        );
    }

    /// Get block `hash` from source `i` and prove it is that block (and, on
    /// signet, signed for our signet) before it goes into the cache.
    /// Usually one download per block runs at a time: sources are polled
    /// together and usually offer the same new block, so the others wait
    /// and then take it from the cache. They wait at most
    /// [`IN_FLIGHT_WAIT`]; then one of them downloads it from its own
    /// source, so a stalled explorer can't hold up a ready one. At most
    /// [`EXTRA_DOWNLOADS_PER_BLOCK`] such extra downloads run per block
    /// (two, so two stalled explorers can't hold up a third): everyone else
    /// keeps waiting for whichever finishes first (2026-11-17: 20 callers
    /// used to mean 20 downloads). Every download also needs one of its source's
    /// [`DOWNLOADS_PER_SOURCE`] turns. Only a fresh download names its
    /// supplier in the result. A cached refusal can never implicate one.
    ///
    /// A signet solution this checker doesn't model is refused but blamed on
    /// nobody (Core might accept it); the callers raise the warning. It's
    /// remembered so the block isn't downloaded again every round. That verdict belongs to the
    /// block, not the copy: the body is proven against the header first,
    /// and the solution is inside the coinbase the header commits to.
    async fn fetch_block_from(&self, i: usize, hash: BlockHash) -> (Option<usize>, Fetched) {
        self.fetch_block_via(i, hash, BlockDispatch::Ordinary).await
    }

    /// [`Node::fetch_block_from`], with the download sent as `dispatch` says.
    async fn fetch_block_via(
        &self,
        i: usize,
        hash: BlockHash,
        dispatch: BlockDispatch<'_>,
    ) -> (Option<usize>, Fetched) {
        let entry = InFlightEntry::join(&self.in_flight, hash);
        let slot = entry.slot();
        let _turn = slot.turn(false).await;
        // A remembered refusal must not use a streaming download's backup.
        if let Some(fetched) = self.cached_block_from(i, hash) {
            return (None, fetched);
        }
        let attempt = lock(&slot.progress).register(slot, i);
        self.fetch_block_once(i, hash, dispatch, &attempt.started)
            .await
    }

    /// Electrum's download turn: only on a source with no download running,
    /// and only the last of its turns, so an ordinary `getblock` always finds
    /// the first turn free on that source.
    #[cfg(feature = "server")]
    pub(crate) fn try_idle_download_turn(
        &self,
        i: usize,
    ) -> Option<futures::lock::MutexGuard<'_, ()>> {
        let [first, last] = &self.sources[i].downloads;
        let _idle = first.try_lock()?;
        last.try_lock()
    }

    fn try_download_turn(&self, i: usize) -> Option<futures::lock::MutexGuard<'_, ()>> {
        self.sources[i]
            .downloads
            .iter()
            .find_map(|slot| slot.try_lock())
    }

    /// One of source `i`'s [`DOWNLOADS_PER_SOURCE`] download turns, waiting
    /// for one to come free.
    async fn download_turn(&self, i: usize) -> futures::lock::MutexGuard<'_, ()> {
        use futures::future::{Either, select};
        let [a, b] = &self.sources[i].downloads;
        if let Some(guard) = self.try_download_turn(i) {
            return guard;
        }
        match select(std::pin::pin!(a.lock()), std::pin::pin!(b.lock())).await {
            Either::Left((guard, _)) | Either::Right((guard, _)) => guard,
        }
    }

    /// How many block hashes have a download slot right now. For tests:
    /// it must fall back to zero once no download is running.
    #[doc(hidden)]
    pub fn in_flight_len(&self) -> usize {
        lock(&self.in_flight).len()
    }

    async fn fetch_block_once(
        &self,
        i: usize,
        hash: BlockHash,
        dispatch: BlockDispatch<'_>,
        started: &AtomicBool,
    ) -> (Option<usize>, Fetched) {
        if let Some(fetched) = self.cached_block_from(i, hash) {
            return (None, fetched);
        }
        let _download = self.download_turn(i).await;
        if let Some(fetched) = self.cached_block_from(i, hash) {
            return (None, fetched);
        }
        (
            Some(i),
            self.download_block(i, hash, dispatch, started).await,
        )
    }

    fn cached_block_from(&self, i: usize, hash: BlockHash) -> Option<Fetched> {
        self.cached_block(hash).or_else(|| {
            self.was_unreadable(DataId::Block(hash), i)
                .then(|| Fetched::Undecodable(format!("cannot decode block {hash}")))
        })
    }

    fn cached_block(&self, hash: BlockHash) -> Option<Fetched> {
        if let Some(raw) = lock(&self.blocks).get(&hash) {
            return Some(Fetched::Verified(raw));
        }
        lock(&self.unjudged)
            .get(&hash)
            .cloned()
            .map(Fetched::Unjudged)
    }

    /// Download while holding both the hash turn and a per-source download turn.
    async fn download_block(
        &self,
        i: usize,
        hash: BlockHash,
        dispatch: BlockDispatch<'_>,
        started: &AtomicBool,
    ) -> Fetched {
        let download =
            |s: Arc<dyn Source>| async move { s.raw_block_with_progress(hash, started).await };
        let reply = match dispatch {
            BlockDispatch::Old(deadline) => deadline.call(self, i, download).await,
            BlockDispatch::Ordinary => self.call(i, download).await,
            BlockDispatch::Isolated(session) => self.call_on(i, session, download).await,
            #[cfg(feature = "server")]
            BlockDispatch::Electrum(session) => {
                self.dispatched(i, Some(session), RequestKind::Lookup, download)
                    .await
            }
        };
        let Ok(raw) = reply else {
            return Fetched::Missing;
        };

        match verify_block_for(self.settings.network, &raw, hash) {
            Ok(block) => {
                // The download turn serializes inserts for this hash. Compute weight
                // outside the cache lock so a large body does not hold up status.
                if !lock(&self.fee_summaries).map.contains_key(&hash) {
                    let summary = fees::BlockSummary::from_block(&block);
                    let chain = self.read_chain();
                    lock(&self.fee_summaries).insert(hash, summary, &chain);
                }
                let raw = Arc::new(raw);
                lock(&self.blocks).insert(hash, raw.clone());
                self.confirm_broadcasts_in(hash, &block);
                self.clear_unreadable(DataId::Block(hash));
                Fetched::Verified(raw)
            }
            Err(ProofError::Undecodable) => {
                // An extra turn may have proved this block during the download.
                if let Some(cached) = lock(&self.blocks).get(&hash) {
                    return Fetched::Verified(cached);
                }
                self.record_unreadable(DataId::Block(hash), i, &raw);
                // A proof can also race the recording of the refusal.
                let cached = lock(&self.blocks).get(&hash);
                if let Some(cached) = cached {
                    self.clear_unreadable(DataId::Block(hash));
                    return Fetched::Verified(cached);
                }
                Fetched::Undecodable(format!("cannot decode block {hash}"))
            }
            Err(e) if e.proves_a_lie() => {
                self.mark_bad(i, format!("served block {hash} that fails checks: {e}"));
                Fetched::Lied
            }
            Err(e) => {
                let why = format!("block {hash}: {e}");
                warn!(%hash, error = %e, "refusing a block we can't judge; no source blamed");
                let mut unjudged = lock(&self.unjudged);
                if unjudged.len() >= UNJUDGED_MAX {
                    unjudged.clear();
                }
                unjudged.insert(hash, why.clone());
                Fetched::Unjudged(why)
            }
        }
    }

    fn read_chain(&self) -> std::sync::RwLockReadGuard<'_, HeaderChain> {
        self.chain.read().unwrap_or_else(|e| e.into_inner())
    }

    fn update_lag(&self, now: u64) {
        let best = self.read_chain().tip_height();
        let held = self.held_below_retarget();
        for h in &self.sources {
            let mut st = lock(&h.state);
            let behind = st.allows_request(now, RequestKind::Lookup)
                && match st.tip_height {
                    Some(t) => best > t + LAG_BLOCKS,
                    // It answers, but its tip never lands on our chain. One
                    // held back for our clock is reported apart, and while
                    // our own retarget hold stops us, no new tip can land.
                    None => !held && !st.follows_us && !st.ahead_of_clock && st.last_ok.is_some(),
                };
            if behind {
                let since = *st.behind_since.get_or_insert(now);
                st.lagging = now.saturating_sub(since) >= LAG_SECS;
            } else {
                st.behind_since = None;
                st.lagging = false;
            }
        }
    }

    /// Seconds since the tip block's own timestamp.
    pub fn tip_age(&self) -> u64 {
        let t = u64::from(self.read_chain().tip_header().time);
        self.clock.now().saturating_sub(t)
    }

    /// Synced = started, at least two healthy sources, and the tip isn't stale.
    pub fn is_synced(&self) -> bool {
        self.synced_with_chain(&self.read_chain())
    }

    fn synced_with_chain(&self, chain: &HeaderChain) -> bool {
        self.is_ready()
            && self.healthy_count() >= MIN_AGREEING
            && self
                .now()
                .saturating_sub(u64::from(chain.tip_header().time))
                < TIP_CRITICAL_SECS
            && (!self.restored.load(Ordering::SeqCst) || self.following_us() >= MIN_AGREEING)
    }

    /// How many usable sources' latest tips are on or connect to our chain.
    fn following_us(&self) -> usize {
        let now = self.clock.now();
        (0..self.sources.len())
            .filter(|&i| self.usable(i, now) && lock(&self.sources[i].state).follows_us)
            .count()
    }

    fn update_alarms(&self, now: u64) {
        let age = self.tip_age();
        let catching_up = !self.tip_polled.load(Ordering::Relaxed);
        if age >= TIP_CRITICAL_SECS {
            self.set_alarm(
                "tip-stale",
                AlarmLevel::Critical,
                if catching_up {
                    format!("catching up from a tip {} minutes old; reporting NOT synced", age / 60)
                } else {
                    format!("no new block for {} minutes: sources may be hiding blocks; reporting NOT synced", age / 60)
                },
            );
        } else if age >= TIP_WARN_SECS {
            self.set_alarm(
                "tip-stale",
                AlarmLevel::Warning,
                if catching_up {
                    format!("catching up from a tip {} minutes old", age / 60)
                } else {
                    format!("no new block for {} minutes", age / 60)
                },
            );
        } else {
            self.clear_alarm("tip-stale");
        }

        let healthy = (0..self.sources.len())
            .filter(|&i| self.healthy(i, now))
            .count();
        if healthy < MIN_AGREEING {
            self.set_alarm(
                "too-few-sources",
                AlarmLevel::Warning,
                format!("only {healthy} healthy source(s); need {MIN_AGREEING} to report synced"),
            );
        } else {
            self.clear_alarm("too-few-sources");
        }

        // One source could be lying about the time; two agreeing on a block
        // from our future point at our clock.
        let ahead = (0..self.sources.len())
            .filter(|&i| {
                let st = lock(&self.sources[i].state);
                st.usable(now) && st.ahead_of_clock
            })
            .count();
        if ahead >= MIN_AGREEING {
            self.set_alarm(
                CLOCK_BEHIND,
                AlarmLevel::Warning,
                format!(
                    "our clock may be behind: {ahead} sources offer a block more than two hours ahead of it; we'll follow it once our clock gets there (check NTP)"
                ),
            );
        } else {
            self.clear_alarm(CLOCK_BEHIND);
        }

        for i in 0..self.sources.len() {
            let name = self.name(i);
            let (lagging, off_chain, bad_expired) = {
                let mut st = lock(&self.sources[i].state);
                let expired = st.bad_reason.is_some() && st.bad_until <= now;
                if expired {
                    st.bad_reason = None;
                }
                (st.lagging, st.tip_height.is_none(), expired)
            };
            if lagging {
                self.set_alarm(
                    &format!("source-lagging:{name}"),
                    AlarmLevel::Warning,
                    if off_chain {
                        format!("{name}'s tip hasn't been on our chain for over 30 minutes")
                    } else {
                        format!(
                            "{name} has been more than {LAG_BLOCKS} blocks behind for over 30 minutes"
                        )
                    },
                );
            } else {
                self.clear_alarm(&format!("source-lagging:{name}"));
            }
            if bad_expired {
                self.clear_alarm(&format!("source-bad:{name}"));
            }
        }
    }

    // ---------- fees ----------

    async fn refresh_fees_if_due(&self, now: u64) {
        {
            let last = lock(&self.last_fee_refresh);
            if last.is_some_and(|t| now.saturating_sub(t) < FEE_REFRESH_SECS) {
                return;
            }
        }
        // Only wait the full interval after a refresh that got some fees.
        if self.refresh_fee_quotes().await > 0 {
            *lock(&self.last_fee_refresh) = Some(now);
        }
    }

    /// Ask every usable source for fee estimates; returns how many answered.
    pub async fn refresh_fees(&self) -> usize {
        let answered = self.refresh_fee_quotes().await;
        self.update_fee_warnings(self.clock.now());
        answered
    }

    async fn refresh_fee_quotes(&self) -> usize {
        let list = self.usable_list();
        // Each quote is stamped when its own answer arrived, not when the
        // whole batch (or the slowest onion) finished.
        let results = join_all(list.iter().map(|&i| async move {
            let r = self
                .call(i, |s| async move { s.fee_estimates().await })
                .await;
            (r, self.clock.now())
        }))
        .await;
        let mut answered = 0;
        for (i, (r, at)) in list.into_iter().zip(results) {
            if let Ok(map) = r
                && !map.is_empty()
            {
                let mut st = lock(&self.sources[i].state);
                st.fees = Some(Arc::new(map));
                st.fees_at = at;
                answered += 1;
            }
        }
        // Nobody answered and what we have is old: keep serving it (better
        // than no fee at all), but say so.
        let now = self.clock.now();
        let (newest, _) = self.fee_maps(now);
        if answered == 0 && newest.is_none_or(|at| now.saturating_sub(at) > FEE_MAX_AGE_SECS) {
            self.set_alarm(
                "fee-stale",
                AlarmLevel::Warning,
                "no source has given a fee estimate recently; serving the last figures we had"
                    .into(),
            );
        } else if answered > 0 {
            self.clear_alarm("fee-stale");
        }
        answered
    }

    /// Keep the newest timestamp even when that source has since been quarantined.
    fn fee_maps(&self, now: u64) -> (Option<u64>, Vec<Arc<FeeMap>>) {
        let mut newest = None;
        let mut maps = Vec::new();
        for source in &self.sources {
            let st = lock(&source.state);
            if let Some(map) = &st.fees {
                newest = Some(newest.unwrap_or(0).max(st.fees_at));
                if st.usable(now) {
                    maps.push((st.fees_at, map.clone()));
                }
            }
        }
        let eligible = maps
            .into_iter()
            .filter(|(at, _)| newest.unwrap_or(0).saturating_sub(*at) <= FEE_MAX_AGE_SECS)
            .map(|(_, map)| map)
            .collect();
        (newest, eligible)
    }

    fn fee_band(&self, chain: &HeaderChain, now: u64) -> fees::FeeBand {
        let tip = chain.tip_height();
        let first = tip
            .saturating_sub(fees::BAND_HEIGHTS - 1)
            .max(chain.base_height())
            .max(1);
        let cache = lock(&self.fee_summaries);
        let rows = (first..=tip).map(|height| {
            let hash = chain.hash_at(height).expect("best-chain height");
            let time = chain.header(&hash).expect("best-chain header").time;
            (height, u64::from(time), cache.map.get(&hash).copied())
        });
        fees::band(
            self.settings.network,
            now,
            chain.tip_header().time.into(),
            rows,
        )
    }

    fn fee_decision(&self, maps: &[Arc<FeeMap>], target: u16, p75: Option<f64>) -> fees::Decision {
        let values: Vec<_> = maps
            .iter()
            .filter_map(|map| fees::pick(map, target))
            .collect();
        fees::decision(&values, target, self.settings.fee_ceiling_sat_vb, p75)
    }

    fn update_fee_warnings(&self, now: u64) {
        fn figure(value: f64) -> String {
            // A finite quote can still print hundreds of digits.
            if value >= 1e15 {
                format!("{value:.1e}").replace(".0e", "e")
            } else {
                format!("{value:.1}").trim_end_matches(".0").to_owned()
            }
        }

        let (_, maps) = self.fee_maps(now);
        let band = self.fee_band(&self.read_chain(), now);
        let targets: Vec<_> = (1..=fees::URGENT_TARGET)
            .map(|t| (t, self.fee_decision(&maps, t, band.p75)))
            .collect();
        let urgent = || targets.iter();
        let two: Vec<_> = urgent()
            .filter(|(_, d)| d.quotes == 2)
            .map(|(t, _)| t.to_string())
            .collect();
        let alone = urgent().find(|(_, d)| d.quotes == 1).map(|(t, _)| {
            format!("only one source has a recent fee estimate for {t} blocks; it can't be cross-checked")
        });
        let band_rule = |d: &fees::Decision| {
            let band_detail = band.p75.map_or_else(
                || "no fee band yet, so the 50 sat/vB policy floor".into(),
                |p| format!("fee band P75 {} sat/vB", figure(p)),
            );
            format!(
                " (band cap would serve {}, {band_detail})",
                figure(d.proposed.unwrap())
            )
        };
        // Only the time-critical targets, as before: slow targets often differ
        // by 2x between explorers and that isn't worth a warning.
        let split = urgent().find(|(_, d)| d.disagreement()).map(|(t, d)| {
            let rule = if d.quotes == 2 || d.proposed != d.served {
                band_rule(d)
            } else {
                String::new()
            };
            format!(
                "sources' fee estimates differ by more than 2x for {t} blocks: lowest {}, highest {} sat/vB from {} sources; serving {}{rule}",
                figure(d.low.unwrap().max(fees::FLOOR_SAT_VB)),
                figure(d.high.unwrap().max(fees::FLOOR_SAT_VB)),
                d.quotes,
                figure(d.served.unwrap()),
            )
        });
        let ceiling = urgent().find(|(_, d)| d.at_ceiling >= 2).map(|(t, d)| {
            let rule = band_rule(d);
            format!(
                "{} of {} sources quote at or above the {} sat/vB ceiling for {t} blocks: lowest {}, highest {} sat/vB; serving {}{rule}",
                d.at_ceiling,
                d.quotes,
                figure(self.settings.fee_ceiling_sat_vb),
                figure(d.low.unwrap().max(fees::FLOOR_SAT_VB)),
                figure(d.high.unwrap().max(fees::FLOOR_SAT_VB)),
                figure(d.served.unwrap()),
            )
        });
        let two_sources = (!two.is_empty()).then(|| {
            format!(
                "exactly two fee quotes contribute for targets {}",
                two.join(", ")
            )
        });
        let mut alarms = lock(&self.alarms);
        for (code, message) in [
            ("fee-two-sources", two_sources),
            ("fee-single-source", alone),
            ("fee-disagreement", split),
            ("fee-ceiling", ceiling),
        ] {
            if let Some(message) = message {
                if let Some(alarm) = alarms.get_mut(code) {
                    alarm.message = message;
                } else {
                    alarms.insert(
                        code.to_owned(),
                        Alarm {
                            level: AlarmLevel::Warning,
                            since: now,
                            message,
                        },
                    );
                }
            } else {
                alarms.remove(code);
            }
        }
    }

    /// Our fee estimate in sat/vB for `target` blocks, if any source gave one.
    pub fn estimate_fee(&self, target: u16) -> Option<f64> {
        let (_, maps) = self.fee_maps(self.clock.now());
        self.fee_decision(&maps, target, None).served
    }

    // ---------- chain questions ----------

    pub fn with_chain<T>(&self, f: impl FnOnce(&HeaderChain) -> T) -> T {
        f(&self.read_chain())
    }

    /// A verified copy of a block whose hash we know from our chain, its
    /// proven ancestry, or a cross-checked old header. The block's contents
    /// are proven against that header (hash, merkle root, witness commitment)
    /// and, on signet, its signature is checked: for old blocks that's the
    /// only signature check they get (see [`Node::deep_hash_at`]).
    pub async fn get_block(&self, hash: BlockHash) -> Result<Arc<Vec<u8>>, RpcError> {
        if self.read_chain().contains(&hash) {
            return self.verified_block(hash, None).await;
        }
        let deadline = OldBlockDeadline::new();
        let missing_header_at = if self.deep_header(&hash).is_none() {
            Some(
                self.proven_old_height(&hash)
                    .ok_or_else(|| RpcError::new(RPC_NOT_FOUND, "Block not found"))?,
            )
        } else {
            None
        };
        let raw = deadline
            .run(self.verified_block(hash, Some(&deadline)))
            .await
            .unwrap_or_else(|| lock(&self.blocks).get(&hash).ok_or_else(old_block_timeout))?;
        if let Some(height) = missing_header_at {
            let (header, _) = bitcoin::consensus::encode::deserialize_partial(&raw)
                .expect("a verified block starts with a header");
            lock(&self.deep).insert(height, hash, header);
        }
        Ok(raw)
    }

    async fn verified_block(
        &self,
        hash: BlockHash,
        deadline: Option<&OldBlockDeadline>,
    ) -> Result<Arc<Vec<u8>>, RpcError> {
        if let Some(raw) = lock(&self.blocks).get(&hash) {
            return Ok(raw);
        }
        let fetched = if let Some(deadline) = deadline {
            self.fetch_old_block(hash, deadline).await
        } else {
            self.fetch_block_copies(hash).await
        };
        match fetched {
            Fetched::Verified(raw) => Ok(raw),
            Fetched::Undecodable(why) => Err(RpcError::new(
                RPC_MISC_ERROR,
                format!("Block refused (unreadable copies, no source blamed for them): {why}"),
            )),
            Fetched::Unjudged(why) => {
                self.set_alarm(
                    "signet-unjudged-getblock",
                    AlarmLevel::Warning,
                    format!("refused to serve {why} (shown until the next new block); no source is blamed, since Bitcoin Core may accept it"),
                );
                Err(RpcError::new(
                    RPC_MISC_ERROR,
                    format!("Block refused (no source blamed): {why}"),
                ))
            }
            Fetched::Missing | Fetched::Lied => Err(RpcError::new(
                RPC_MISC_ERROR,
                "Block not available: no source could supply a verified copy right now",
            )),
        }
    }

    /// Keep earlier downloads in the race when a silent source gets a fallback.
    /// All attempts borrow the RPC deadline and are dropped together on return.
    async fn fetch_old_block(&self, hash: BlockHash, deadline: &OldBlockDeadline) -> Fetched {
        use futures::future::{Either, select};
        let entry = InFlightEntry::join(&self.in_flight, hash);
        let slot = entry.slot();
        let mut remaining = self.old_block_sources();
        let mut lookup = CopyLookup::new(self, DataId::Block(hash));
        let mut active = FuturesUnordered::new();
        let body_fallback_at = Instant::now() + OLD_BLOCK_BODY_WAIT;
        loop {
            // A remembered refusal must not use the one backup download
            // allowed while another source is streaming.
            remaining.retain(|&i| !lookup.remembered(i));
            let (changed, delay) = {
                // Check progress, reserve the source and subscribe under one
                // lock, so callers can't both decide to start the same backup.
                let mut progress = lock(&slot.progress);
                let cached = lock(&self.blocks).get(&hash);
                if let Some(raw) = cached {
                    drop(progress);
                    lookup.proven();
                    return Fetched::Verified(raw);
                }
                if remaining.is_empty() && progress.live.is_empty() {
                    return lookup.unavailable_block();
                }
                let next = remaining
                    .iter()
                    .position(|&i| !progress.live.iter().any(|d| d.source == i));
                let delay = next.and_then(|_| progress.next_attempt_in(body_fallback_at));
                if let (Some(index), Some(Duration::ZERO)) = (next, delay) {
                    let i = remaining.remove(index);
                    let overlapping = !progress.live.is_empty();
                    let attempt = progress.register(slot, i);
                    active.push(async move {
                        let _turn = slot.turn(overlapping).await;
                        self.fetch_block_once(
                            i,
                            hash,
                            BlockDispatch::Old(deadline),
                            &attempt.started,
                        )
                        .await
                    });
                    continue;
                }
                (progress.changed(), delay)
            };
            let wake = std::pin::pin!(async {
                if let Some(delay) = delay {
                    select(changed, std::pin::pin!(crate::time::sleep(delay))).await;
                } else {
                    let _ = changed.await;
                }
            });
            if active.is_empty() {
                wake.await;
            } else if let Either::Left((Some((source, reply)), _)) =
                select(active.next(), wake).await
                && let Some(settled) = lookup.block_reply(source, reply)
            {
                return settled;
            }
        }
    }

    async fn tx_status(&self, i: usize, txid: Txid) -> Result<TxStatus, SourceError> {
        self.call(i, |s| source_tx_status(s, txid)).await
    }

    /// Ask source `i` where `txid` confirmed, and check its merkle proof against our headers.
    /// `Ok(None)`: as far as this source shows, it isn't confirmed on our chain
    /// (unconfirmed, or in a block other than ours at that height). `Err`: it
    /// didn't answer, or it claims a block we can't check yet. On `session`
    /// when given (see [`Node::call_on`]), else on the polling circuit.
    async fn verified_confirmation(
        &self,
        i: usize,
        txid: Txid,
        session: Option<&Arc<dyn Source>>,
    ) -> Result<Option<(BlockHash, u32)>, ()> {
        let status = self
            .call_via(i, session, |s| source_tx_status(s, txid))
            .await
            .map_err(|_| ())?;
        if !status.confirmed {
            return Ok(None);
        }
        if let (Some(height), Some(claimed)) = (status.block_height, status.block_hash)
            && self
                .read_chain()
                .hash_at(height)
                .is_some_and(|ours| ours != claimed)
        {
            return Ok(None);
        }
        self.prove_tx_confirmation(i, txid, status, session)
            .await
            .map(Some)
    }

    async fn prove_tx_confirmation(
        &self,
        i: usize,
        txid: Txid,
        status: TxStatus,
        session: Option<&Arc<dyn Source>>,
    ) -> Result<(BlockHash, u32), ()> {
        let proof = self
            .call_via(i, session, |s| source_merkle(s, txid))
            .await
            .map_err(|_| ())?;
        let header = self.read_chain().header_at(proof.block_height).ok_or(())?;
        if status.block_height.is_some_and(|h| h != proof.block_height) {
            return Err(());
        }
        let claimed = match status.block_hash {
            Some(hash) => hash,
            None => self
                .call_via(i, session, |s| async move {
                    s.block_hash_at(proof.block_height).await
                })
                .await
                .map_err(|_| ())?,
        };
        self.confirmation_in(i, txid, &proof, &header, claimed)
            .map(|hash| (hash, proof.block_height))
            .ok_or(())
    }

    /// A stale status can belong to another branch. Only a branch checked
    /// against the intended header authenticates the height and position.
    fn confirmation_in(
        &self,
        i: usize,
        txid: Txid,
        proof: &MerkleProof,
        header: &Header,
        claimed: BlockHash,
    ) -> Option<BlockHash> {
        let hash = header.block_hash();
        if claimed != hash {
            return None;
        }
        if let Err(e) = verify_merkle_branch(txid, &proof.merkle, proof.pos, header) {
            // A cross-checked deep header can authenticate a matching branch,
            // but only a locally proven block justifies quarantining a supplier.
            let chain = self.read_chain();
            if chain
                .hash_at(proof.block_height)
                .or_else(|| chain.proven_hash_below(proof.block_height))
                == Some(hash)
            {
                self.mark_bad(i, format!("merkle proof doesn't check out: {e}"));
            }
            return None;
        }
        Some(hash)
    }

    async fn verified_source_tx(&self, i: usize, txid: Txid) -> Option<Transaction> {
        if self.was_unreadable(DataId::Tx(txid), i) {
            self.warn_unreadable(DataId::Tx(txid), None);
            return None;
        }
        let raw = self.call(i, |s| source_raw_tx(s, txid)).await.ok()?;
        self.check_source_tx(i, txid, &raw, true)
    }

    fn check_source_tx(
        &self,
        i: usize,
        txid: Txid,
        raw: &[u8],
        blame_malformed: bool,
    ) -> Option<Transaction> {
        let mut lookup = blame_malformed.then(|| CopyLookup::new(self, DataId::Tx(txid)));
        self.check_tx_copy(i, txid, raw, lookup.as_mut())
    }

    fn check_tx_copy(
        &self,
        i: usize,
        txid: Txid,
        raw: &[u8],
        lookup: Option<&mut CopyLookup<'_>>,
    ) -> Option<Transaction> {
        match verify_tx(raw, txid) {
            Ok(tx) => {
                if let Some(lookup) = lookup {
                    lookup.proven();
                }
                Some(tx)
            }
            Err(ProofError::SuspiciousSize) => None,
            Err(ProofError::Undecodable) => {
                if let Some(lookup) = lookup {
                    self.record_unreadable(DataId::Tx(txid), i, raw);
                    lookup.unreadable(None);
                }
                None
            }
            Err(e) => {
                self.mark_bad(i, format!("served transaction that fails checks: {e}"));
                None
            }
        }
    }

    /// Our own broadcast's bytes, and its block once proven on our best chain.
    fn pending_tx(&self, txid: Txid) -> Option<(Transaction, Option<(BlockHash, u32)>)> {
        let (hex, proven) = {
            let chain = self.read_chain();
            let pending = lock(&self.pending);
            let p = pending.get(&txid)?;
            let proven = p.confirmation.as_ref().and_then(|c| {
                chain
                    .height_of(c)
                    .filter(|_| chain.is_best(c))
                    .map(|h| (*c, h))
            });
            (p.hex.clone(), proven)
        };
        let bytes = Vec::<u8>::from_hex(&hex).ok()?;
        Some((verify_tx(&bytes, txid).ok()?, proven))
    }

    /// The first bytes from `order` that hash to `txid`. -5 only when two
    /// sources at our tip say they don't know it and none failed (one that's
    /// behind may not have the block it's in yet); anything else is "try again".
    async fn source_tx(
        &self,
        txid: Txid,
        order: &[usize],
        stamp: (BlockHash, u32),
    ) -> Result<Transaction, RpcError> {
        let mut not_found = Vec::new();
        let mut unsure = false;
        let mut lookup = CopyLookup::new(self, DataId::Tx(txid));
        for &i in order {
            if lookup.remembered(i) {
                unsure = true;
                continue;
            }
            let (eligible, version) = self.vote_state(i, stamp);
            match self.call(i, |s| source_raw_tx(s, txid)).await {
                Ok(raw) => match self.check_tx_copy(i, txid, &raw, Some(&mut lookup)) {
                    Some(tx) => return Ok(tx),
                    None => unsure = true,
                },
                Err(SourceError::NotFound) if eligible => not_found.push((i, version)),
                Err(SourceError::NotFound) => {}
                Err(_) => unsure = true,
            }
        }
        // Pausing a source or retrying an expired transfer doesn't resolve
        // an outstanding refusal for this transaction.
        if unsure
            || self.unreadable_warning(DataId::Tx(txid))
            || self.votes_stand(stamp, &not_found) < MIN_AGREEING
        {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "Transaction lookup failed; try again",
            ));
        }
        Err(RpcError::new(
            RPC_NOT_FOUND,
            "No such mempool or blockchain transaction",
        ))
    }

    /// Verified bytes alone, for callers that don't need the block
    /// (non-verbose `getrawtransaction`): no confirmation lookups, so a
    /// failing status endpoint can't hide bytes we hold or can check.
    pub async fn get_raw_tx(&self, txid: Txid) -> Result<Transaction, RpcError> {
        let stamp = self.tip_stamp();
        if let Some((tx, _)) = self.pending_tx(txid) {
            self.clear_unreadable(DataId::Tx(txid));
            return Ok(tx);
        }
        self.source_tx(txid, &self.rotated(), stamp).await
    }

    /// A verified transaction and, when proven, the best-chain block it's in.
    /// LND takes "no block" and -5 as final, so we say unconfirmed only when
    /// at least two sources at our tip said so and none failed, and -5 only
    /// when two at our tip say they don't know it. Anything less answers
    /// "try again".
    pub async fn get_tx(
        &self,
        txid: Txid,
    ) -> Result<(Transaction, Option<(BlockHash, u32)>), RpcError> {
        self.get_tx_at(txid, self.tip_stamp()).await
    }

    async fn get_tx_at(
        &self,
        txid: Txid,
        stamp: (BlockHash, u32),
    ) -> Result<(Transaction, Option<(BlockHash, u32)>), RpcError> {
        let ours = self
            .pending_tx(txid)
            .inspect(|_| self.clear_unreadable(DataId::Tx(txid)));
        if let Some((tx, Some(conf))) = ours {
            return Ok((tx, Some(conf)));
        }
        let our_broadcast = ours.is_some();
        let order = self.rotated();
        let tx = match ours {
            Some((tx, _)) => tx,
            None => self.source_tx(txid, &order, stamp).await?,
        };
        let mut unconfirmed = Vec::new();
        let mut unsure = false;
        for i in order {
            let (eligible, version) = self.vote_state(i, stamp);
            match self.verified_confirmation(i, txid, None).await {
                Ok(Some((block, height))) if our_broadcast => {
                    if let Some(mined) = self.transaction_in_block(i, txid, block, None).await {
                        return Ok((mined, Some((block, height))));
                    }
                    unsure = true;
                }
                Ok(Some(conf)) => return Ok((tx, Some(conf))),
                Ok(None) if eligible => unconfirmed.push((i, version)),
                Ok(None) => {}
                Err(()) => unsure = true,
            }
        }
        if unsure || self.votes_stand(stamp, &unconfirmed) < MIN_AGREEING {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "Transaction confirmation can't be checked yet; try again",
            ));
        }
        Ok((tx, None))
    }

    pub async fn mempool_entry(&self, txid: Txid) -> Result<Value, RpcError> {
        let missing = || RpcError::new(RPC_NOT_FOUND, "Transaction not in mempool");
        let ours = match lock(&self.pending).get(&txid) {
            Some(p) if p.confirmation.is_some() => return Err(missing()),
            Some(_) => true,
            None => false,
        };

        let body_deadline = Instant::now() + MEMPOOL_BODY_DEADLINE;
        let list = self.rotated();
        let statuses = join_all(list.iter().map(|&i| self.tx_status(i, txid))).await;
        let mut claims = statuses
            .iter()
            .filter(|s| s.as_ref().is_ok_and(|s| s.confirmed))
            .count();
        let mut unconfirmed = Vec::new();
        let mut awaiting_body = None;
        for (i, status) in list.into_iter().zip(statuses) {
            let Ok(status) = status else { continue };
            if !status.confirmed {
                unconfirmed.push(i);
                continue;
            }
            claims -= 1;
            if awaiting_body.is_some() && Instant::now() >= body_deadline {
                break;
            }
            if let Ok((hash, _)) = self.prove_tx_confirmation(i, txid, status, None).await {
                if !self.read_chain().is_best(&hash) {
                    continue;
                }
                let generation = {
                    let pending = lock(&self.pending);
                    let Some(p) = pending.get(&txid) else {
                        return Err(missing());
                    };
                    if p.confirmation.is_some() || Self::superseded(&pending).contains(&txid) {
                        return Err(missing());
                    }
                    p.generation
                };
                // A merkle proof alone can't tell us which witness to keep.
                // A download records it, but a cache hit needs the same check
                // here. A reorg during the lookup must not schedule a resend.
                awaiting_body = Some(i);
                let left = body_deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                // Reserve a share of the remaining time for each other
                // source claiming confirmation. A quick miss frees its share.
                let body = self.transaction_in_block(i, txid, hash, None);
                let tx = if crate::time::has_timer() {
                    use futures::future::{Either, select};
                    let timer = crate::time::sleep(left / (claims + 1) as u32);
                    match select(std::pin::pin!(body), std::pin::pin!(timer)).await {
                        Either::Left((tx, _)) => tx,
                        Either::Right(_) => continue,
                    }
                } else {
                    body.await
                };
                if let Some(tx) = tx {
                    let chain = self.read_chain();
                    let mut pending = lock(&self.pending);
                    if chain.is_best(&hash) && self.is_ready() {
                        self.record_confirmation_locked(
                            &chain,
                            &mut pending,
                            txid,
                            generation,
                            hash,
                            &tx,
                        );
                    }
                    if pending.get(&txid).is_none_or(|p| p.confirmation.is_some()) {
                        return Err(missing());
                    }
                }
            }
        }
        for i in awaiting_body.into_iter().chain(unconfirmed) {
            let explorer_copy = if awaiting_body == Some(i) {
                // The proof already establishes a sighting.
                None
            } else {
                // Esplora can report unknown txids as unconfirmed. Require
                // a txid-checked sighting even when we hold our own bytes.
                let Some(tx) = self.verified_source_tx(i, txid).await else {
                    continue;
                };
                (!ours).then_some(tx)
            };
            let tx = match explorer_copy {
                Some(tx) => tx,
                None => {
                    // The watch may have disappeared or confirmed during the fetch.
                    let Some((tx, None)) = self.pending_tx(txid) else {
                        return Err(missing());
                    };
                    tx
                }
            };
            if tx.is_coinbase() {
                return Err(missing());
            }
            // LDK Node src/chain/bitcoind.rs (afa6b97) reads time and height
            // at lines 1409-1429 and treats -5 as absent (1020-1030).
            // Its list call passes verbose=false (980-986).
            // lightning-block-sync/src/rpc.rs (4d46c56), lines 90-118,
            // decodes the JSON-RPC error even on HTTP 500.
            // Use our own clock and tip at the first verified sighting (or
            // accepted local broadcast). Esplora supplies neither value.
            let height = self.read_chain().tip_height();
            let (time, height) = lock(&self.mempool_sightings).record(txid, self.now(), height);
            let parents: BTreeSet<_> = tx.input.iter().map(|i| i.previous_output.txid).collect();
            // Match getmempoolinfo's zero when the fee is unknown.
            let fee = self
                .mempool_entry_fee(i, &tx, &parents)
                .await
                .map_or(0.0, bitcoin::Amount::to_btc);
            let pending = lock(&self.pending);
            // A deep confirmation or a conflict can remove our watch while
            // the parent reads are in flight. Explorer-only entries have none.
            if pending
                .get(&txid)
                .map_or(ours, |p| p.confirmation.is_some())
            {
                return Err(missing());
            }
            // Only the local broadcast watch cheaply tells us which parents
            // are in our mempool view. No remote ancestry walk.
            let depends: Vec<_> = parents
                .iter()
                .filter(|&id| pending.get(id).is_some_and(|p| p.confirmation.is_none()))
                .map(Txid::to_string)
                .collect();
            // Size and weight include the witness we sent for our broadcasts.
            // For other people's transactions the txid cannot prove the witness.
            // NBitcoin's RPCClient.GetMempoolEntryAsync requires wtxid and
            // ancestor/descendant totals. Those totals cover this tx alone:
            // we don't have the explorer's mempool graph or priority deltas.
            let vsize = tx.vsize();
            return Ok(json!({
                "vsize": vsize,
                "weight": tx.weight().to_wu(),
                "time": time,
                "height": height,
                "wtxid": tx.compute_wtxid().to_string(),
                "ancestorcount": 1,
                "ancestorsize": vsize,
                "descendantcount": 1,
                "descendantsize": vsize,
                "fees": {"base": fee, "modified": fee, "ancestor": fee, "descendant": fee},
                "depends": depends,
                "spentby": [],
                "bip125-replaceable": tx.is_explicitly_rbf(),
                "unbroadcast": false,
            }));
        }
        if self.unreadable_warning(DataId::Tx(txid)) {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "We cannot decode this transaction. Please try again",
            ));
        }
        Err(missing())
    }

    async fn mempool_entry_fee(
        &self,
        i: usize,
        tx: &Transaction,
        parents: &BTreeSet<Txid>,
    ) -> Option<bitcoin::Amount> {
        // At most four distinct parent fetches from the source that holds
        // the child. Values are committed by the parent txids.
        if parents.len() > 4 {
            return None;
        }
        let mut verified = BTreeMap::new();
        for &id in parents {
            verified.insert(id, self.verified_source_tx(i, id).await?);
        }
        let mut spent = BTreeSet::new();
        let input = tx.input.iter().try_fold(0u64, |sum, input| {
            let prev = input.previous_output;
            if !spent.insert(prev) {
                return None;
            }
            sum.checked_add(
                verified[&prev.txid]
                    .output
                    .get(prev.vout as usize)?
                    .value
                    .to_sat(),
            )
            .filter(|&value| value <= bitcoin::Amount::MAX_MONEY.to_sat())
        })?;
        let output = tx
            .output
            .iter()
            .try_fold(0u64, |sum, out| sum.checked_add(out.value.to_sat()))?;
        Some(bitcoin::Amount::from_sat(input.checked_sub(output)?))
    }

    /// On `session` when given (see [`Node::call_on`]), else on the polling circuit.
    async fn check_spend(
        &self,
        i: usize,
        spender: Txid,
        outpoint: OutPoint,
        session: Option<&Arc<dyn Source>>,
    ) -> SpendCheck {
        let id = DataId::Tx(spender);
        if self.was_unreadable(id, i) {
            self.warn_unreadable(id, None);
            return SpendCheck::Unknown;
        }
        let fetched = self
            .call_via(i, session, |s| source_raw_tx(s, spender))
            .await;
        // One spender it doesn't have isn't a lie: a mempool spender can be
        // replaced (RBF) or evicted between the outspend answer and this
        // request. Several in a row is.
        let struck_out = {
            let mut st = lock(&self.sources[i].state);
            match &fetched {
                Ok(_) => st.unknown_spenders = 0,
                Err(SourceError::NotFound) => st.unknown_spenders += 1,
                Err(_) => {}
            }
            let out = st.unknown_spenders >= UNKNOWN_SPENDER_STRIKES;
            if out {
                st.unknown_spenders = 0;
            }
            out
        };
        if struck_out {
            self.mark_bad(
                i,
                format!(
                    "named {UNKNOWN_SPENDER_STRIKES} spenders in a row that it then said it doesn't have"
                ),
            );
        }
        match fetched {
            Ok(raw) => match verify_tx(&raw, spender) {
                Ok(tx) => {
                    self.clear_unreadable(id);
                    if tx.input.iter().any(|inp| inp.previous_output == outpoint) {
                        SpendCheck::Proven
                    } else {
                        SpendCheck::Disproven
                    }
                }
                Err(ProofError::Undecodable) => {
                    self.record_unreadable(id, i, &raw);
                    self.warn_unreadable(id, None);
                    SpendCheck::Unknown
                }
                Err(ProofError::SuspiciousSize) => SpendCheck::Unknown,
                Err(_) => SpendCheck::Disproven,
            },
            Err(_) => SpendCheck::Unknown,
        }
    }

    /// One best block for the whole lookup, including any funding lookup.
    fn tip_stamp(&self) -> (BlockHash, u32) {
        let chain = self.read_chain();
        (chain.tip_hash(), chain.tip_height())
    }

    /// The explorer's last successful poll put this exact tip on our chain at
    /// this height. A same-height fork can miss a spend, so the hash must
    /// match too.
    fn at_tip(&self, st: &SourceState, stamp: (BlockHash, u32)) -> bool {
        st.usable(self.now())
            && st.follows_us
            && st.traced_tip == Some(stamp.0)
            && st.tip_height == Some(stamp.1)
    }

    fn vote_state(&self, i: usize, stamp: (BlockHash, u32)) -> (bool, u64) {
        let st = lock(&self.sources[i].state);
        (self.at_tip(&st, stamp), st.tip_version)
    }

    /// Count only voters still eligible whose tip view hasn't changed since we asked.
    fn votes_stand(&self, stamp: (BlockHash, u32), voters: &[(usize, u64)]) -> usize {
        let chain = self.read_chain();
        if chain.tip_hash() != stamp.0 {
            return 0;
        }
        voters
            .iter()
            .filter(|&&(i, version)| {
                let st = lock(&self.sources[i].state);
                // A cooling source at our tip can still veto an unspent
                // answer by failing to respond, but its vote can't count.
                st.tip_version == version
                    && self.at_tip(&st, stamp)
                    && st.cooling_until.is_none_or(|t| t <= Instant::now())
            })
            .count()
    }

    /// bitcoind's `gettxout`. "Spent" can be proven; "unspent" can't, so it
    /// needs two sources at our tip agreeing, none of them failing to answer,
    /// and a proven confirmation, or we answer null.
    pub async fn get_txout(&self, txid: Txid, vout: u32) -> Result<Option<Value>, RpcError> {
        let stamp = self.tip_stamp();
        let list: Vec<_> = self
            .usable_list()
            .into_iter()
            .map(|i| (i, self.vote_state(i, stamp)))
            .collect();
        let answers = join_all(
            list.iter()
                .map(|&(i, _)| self.call(i, move |s| async move { s.outspend(txid, vout).await })),
        )
        .await;
        let outpoint = OutPoint { txid, vout };
        let mut unspent_voters = Vec::new();
        let mut unsure = false;
        for ((i, (eligible, version)), answer) in list.into_iter().zip(answers) {
            match answer {
                // A source at our tip before or after the request might know of a spend.
                Err(_) if eligible || self.at_tip(&lock(&self.sources[i].state), stamp) => {
                    unsure = true;
                }
                Ok(_) if self.paused(i, self.now()) => continue,
                Ok(o) if o.spent => match o.txid {
                    Some(spender) => match self.check_spend(i, spender, outpoint, None).await {
                        SpendCheck::Proven => return Ok(None),
                        SpendCheck::Disproven => self.mark_bad(
                            i,
                            format!(
                                "said {txid}:{vout} is spent by {spender}, which doesn't spend it"
                            ),
                        ),
                        SpendCheck::Unknown => unsure = true,
                    },
                    None => unsure = true,
                },
                Ok(_) if eligible => unspent_voters.push((i, version)),
                _ => {}
            }
        }
        if unsure || self.votes_stand(stamp, &unspent_voters) < MIN_AGREEING {
            return Ok(None);
        }
        let Ok((tx, Some((_, height)))) = self.get_tx_at(txid, stamp).await else {
            return Ok(None);
        };
        let Some(out) = tx.output.get(vout as usize) else {
            return Ok(None);
        };
        // get_tx_at can catch a voter lying (marked bad), and a voter can be
        // paused or fall behind meanwhile: count only those still eligible.
        if self.votes_stand(stamp, &unspent_voters) < MIN_AGREEING {
            return Ok(None);
        }
        let (tip_hash, tip_height) = stamp;
        let script = &out.script_pubkey;
        let hex = script.as_bytes().to_lower_hex_string();
        let address = bitcoin::Address::from_script(script, self.settings.network).ok();
        let (kind, desc) = describe_script(script, address.as_ref(), &hex);
        let mut spk = json!({
            "hex": hex,
            "asm": script.to_asm_string(),
            "type": kind,
            "desc": desc,
        });
        if let Some(addr) = address {
            spk["address"] = json!(addr.to_string());
        }
        Ok(Some(json!({
            "bestblock": tip_hash.to_string(),
            "confirmations": tip_height.saturating_sub(height) + 1,
            "value": out.value.to_btc(),
            "scriptPubKey": spk,
            "coinbase": tx.is_coinbase(),
        })))
    }
}

/// Core classifies a public key by its encoding. Descriptors require a
/// real curve point and must also reproduce the original bytes exactly.
fn pubkey_shape(bytes: &[u8]) -> bool {
    matches!(
        (bytes.len(), bytes.first().copied()),
        (33, Some(2 | 3)) | (65, Some(4 | 6 | 7))
    )
}

/// Recognize `m <keys> n CHECKMULTISIG` before attempting any key parsing.
/// Only the counts must be minimal. A multi descriptor needs direct key pushes too.
fn bare_multisig(script: &bitcoin::Script) -> Option<(usize, Vec<&[u8]>, bool)> {
    use bitcoin::opcodes::all::OP_CHECKMULTISIG;
    use bitcoin::script::Instruction;

    const MAX_KEYS: usize = 20;
    let count = |(i, instruction): (usize, Instruction<'_>)| {
        let n = usize::try_from(instruction.script_num()?).ok()?;
        match n {
            1..=16 if instruction.opcode().is_some() => Some(n),
            17..=MAX_KEYS if script.as_bytes()[i] == 1 => Some(n),
            _ => None,
        }
    };

    let mut instructions = script.instruction_indices();
    let required = count(instructions.next()?.ok()?)?;
    let mut keys = Vec::new();
    let mut direct = true;
    let declared = loop {
        let (i, instruction) = instructions.next()?.ok()?;
        if let Instruction::PushBytes(bytes) = instruction
            && pubkey_shape(bytes.as_bytes())
        {
            direct &= usize::from(script.as_bytes()[i]) == bytes.len();
            keys.push(bytes.as_bytes());
        } else {
            break count((i, instruction))?;
        }
    };
    if declared != keys.len()
        || required > declared
        || instructions.next()?.ok()?.1.opcode() != Some(OP_CHECKMULTISIG)
        || instructions.next().is_some()
    {
        return None;
    }
    Some((required, keys, direct))
}

/// Infer a descriptor without a wallet. `Address::from_script` already
/// enforces the crate's witness program rules, including v0's two sizes.
fn describe_script(
    script: &bitcoin::Script,
    address: Option<&bitcoin::Address>,
    hex: &str,
) -> (&'static str, String) {
    use bitcoin::AddressType;

    let (kind, descriptor) = if let Some(addr) = address {
        let kind = match addr.address_type() {
            Some(AddressType::P2pkh) => "pubkeyhash",
            Some(AddressType::P2sh) => "scripthash",
            Some(AddressType::P2wpkh) => "witness_v0_keyhash",
            Some(AddressType::P2wsh) => "witness_v0_scripthash",
            Some(AddressType::P2tr) => "witness_v1_taproot",
            Some(AddressType::P2a) => "anchor",
            _ => "witness_unknown",
        };
        // Other witness programs can be commitments even if their bytes
        // happen to encode a point. Only taproot commits to an output key.
        let body = addr
            .witness_program()
            .filter(|p| p.is_p2tr())
            .and_then(|p| bitcoin::XOnlyPublicKey::from_slice(p.program().as_bytes()).ok())
            .map_or_else(|| format!("addr({addr})"), |key| format!("rawtr({key})"));
        (kind, Some(body))
    } else if script.is_p2pk() && pubkey_shape(&script.as_bytes()[1..script.len() - 1]) {
        (
            "pubkey",
            script.p2pk_public_key().map(|key| format!("pk({key})")),
        )
    } else if script.is_op_return() && script[1..].is_push_only() {
        ("nulldata", None)
    } else if let Some((required, keys, direct)) = bare_multisig(script) {
        let body = direct.then_some(keys).and_then(|keys| {
            let mut parsed = Vec::new();
            for bytes in keys {
                parsed.push(bitcoin::PublicKey::from_slice(bytes).ok()?.to_string());
            }
            Some(format!("multi({required},{})", parsed.join(",")))
        });
        ("multisig", body)
    } else {
        ("nonstandard", None)
    };
    let mut body = descriptor.unwrap_or_else(|| format!("raw({hex})"));
    let checksum = descriptor_checksum(&body);
    body.push('#');
    body.push_str(&checksum);
    (kind, body)
}

/// BIP 380. Feed the low five bits of each character's position, then
/// one base-three group symbol for every three characters (or the tail).
fn descriptor_checksum(body: &str) -> String {
    const INPUT: &str = concat!(
        "0123456789()[],'/*abcdefgh@:$%{}",
        "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~",
        "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ",
    );
    const OUTPUT: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    fn polymod(c: u64, symbol: u64) -> u64 {
        const GENERATORS: [u64; 5] = [
            0xf5dee51989,
            0xa9fdca3312,
            0x1bab10e32d,
            0x3706b1677a,
            0x644d626ffd,
        ];
        let high = c >> 35;
        let mut next = ((c & 0x7ffffffff) << 5) ^ symbol;
        for (i, generator) in GENERATORS.into_iter().enumerate() {
            if high & (1 << i) != 0 {
                next ^= generator;
            }
        }
        next
    }

    let mut c = 1;
    for group in body.as_bytes().chunks(3) {
        let mut high = 0;
        for &byte in group {
            let Some(pos) = INPUT.find(char::from(byte)) else {
                return String::new();
            };
            c = polymod(c, (pos & 31) as u64);
            high = high * 3 + (pos >> 5) as u64;
        }
        c = polymod(c, high);
    }
    for _ in 0..8 {
        c = polymod(c, 0);
    }
    c ^= 1;
    (0..8)
        .rev()
        .map(|i| char::from(OUTPUT[((c >> (5 * i)) & 31) as usize]))
        .collect()
}

impl Node {
    /// bitcoind's `testmempoolaccept`, for one transaction, from local checks:
    /// it decodes, isn't a coinbase, and none of its inputs is spent by another
    /// transaction proven confirmed on our best chain. LND needs this to answer
    /// before it will publish, and it never publishes after "missing inputs".
    pub async fn test_accept(&self, hex: &str) -> Result<Value, RpcError> {
        let bytes = Vec::<u8>::from_hex(hex.trim())
            .map_err(|_| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
        let tx: Transaction = deserialize(&bytes)
            .map_err(|_| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
        let txid = tx.compute_txid();
        let base = json!({ "txid": txid.to_string(), "wtxid": tx.compute_wtxid().to_string() });
        let reject = |reason: &str| {
            let mut v = base.clone();
            v["allowed"] = json!(false);
            v["reject-reason"] = json!(reason);
            Ok(v)
        };
        if tx.base_size() == 64 {
            return reject("tx-size-small");
        }
        if tx.is_coinbase() {
            return reject("coinbase");
        }
        if let Some(p) = lock(&self.pending).get(&txid) {
            return reject(if p.confirmation.is_some() {
                "txn-already-known"
            } else {
                "txn-already-in-mempool"
            });
        }
        // LND asks just before it publishes: these lookups get circuits of
        // their own, like the POSTs, so they can't tie the transaction to a
        // source's polling.
        let sessions: Vec<_> = self
            .usable_list()
            .into_iter()
            .filter_map(|i| Some((i, self.sources[i].source.clone().history_session().ok()?)))
            .collect();
        for inp in &tx.input {
            let prev = inp.previous_output;
            for (i, session) in &sessions {
                let i = *i;
                let Ok(o) = self
                    .call_on(i, session, move |s| async move {
                        s.outspend(prev.txid, prev.vout).await
                    })
                    .await
                else {
                    continue;
                };
                if let (true, Some(spender)) = (o.spent, o.txid) {
                    if spender == txid {
                        return reject("txn-already-in-mempool");
                    }
                    // A spend still in a mempool (an RBF bump, or one explorer's
                    // made-up transaction) is for the explorers' own mempool
                    // rules to judge when we post. Its status comes first, so
                    // a fee bump's unconfirmed spender costs one request, not two.
                    if let Ok(Some((block, height))) =
                        self.verified_confirmation(i, spender, Some(session)).await
                        && self.read_chain().hash_at(height) == Some(block)
                        && let SpendCheck::Proven =
                            self.check_spend(i, spender, prev, Some(session)).await
                    {
                        return reject("bad-txns-inputs-missingorspent");
                    }
                }
            }
        }
        let mut v = base;
        v["allowed"] = json!(true);
        v["vsize"] = json!(tx.vsize());
        Ok(v)
    }

    // ---------- broadcasting ----------

    /// Allow timed replies and background POSTs only on this server runtime.
    #[cfg(feature = "server")]
    pub fn enable_broadcast_drains(self: &Arc<Self>, runtime: tokio::runtime::Handle) {
        self.broadcast_server.get_or_init(|| BroadcastServer {
            runtime,
            node: Arc::downgrade(self),
            drains: Arc::new(tokio::sync::Semaphore::new(MAX_BROADCAST_DRAINS as usize)),
            overflow: Default::default(),
        });
    }

    #[cfg(feature = "server")]
    pub async fn wait_for_broadcast_drains(&self) {
        if let Some(server) = self.broadcast_server.get() {
            let mut overflow = std::mem::take(&mut *lock(&server.overflow));
            let live =
                MAX_BROADCAST_DRAINS as usize - server.drains.available_permits() + overflow.len();
            if live > 0 {
                info!(live, "shutdown waiting for broadcast drains");
            }
            let all = async {
                let _ = server.drains.acquire_many(MAX_BROADCAST_DRAINS).await;
                while overflow.join_next().await.is_some() {}
            };
            let _ = tokio::time::timeout(Duration::from_secs(30), all).await;
            // Past the wait they carry on like the others, rather than abort.
            overflow.detach_all();
        }
    }

    /// Send to every relay-eligible source at once. Success if any accepts.
    pub async fn broadcast(&self, hex: &str) -> Result<Txid, RpcError> {
        #[cfg(feature = "server")]
        let cutoff = Instant::now() + Duration::from_secs(BROADCAST_EARLY_ANSWER_SECS);
        let submission = self.next_submission.fetch_add(1, Ordering::Relaxed);
        let (tx, hex) = decode_broadcast(hex)?;
        let txid = tx.compute_txid();
        let (posts, watched) = {
            let chain = self.read_chain();
            let pending = lock(&self.pending);
            if let Some(p) = pending.get(&txid) {
                if p.confirmation.is_some_and(|block| chain.is_best(&block))
                    && self.synced_with_chain(&chain)
                {
                    return Err(RpcError::new(
                        RPC_VERIFY_ALREADY_IN_CHAIN,
                        "Transaction already in block chain",
                    ));
                }
                (p.posts.clone(), p.confirmation.is_some())
            } else {
                let mut starting = lock(&self.starting_posts);
                starting.retain(|_, posts| posts.strong_count() > 0);
                let slot = starting.entry(txid).or_default();
                let posts = slot.upgrade().unwrap_or_else(|| {
                    let posts = Arc::new(BroadcastPosts::default());
                    *slot = Arc::downgrade(&posts);
                    posts
                });
                (posts, false)
            }
        };
        let list = self.broadcast_sources();
        if list.is_empty() {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "no usable source to broadcast to",
            ));
        }
        // The entry-time runtime check assumes a pending call stays on that runtime.
        #[cfg(feature = "server")]
        let sends = if let Some(server) = self.broadcast_server.get()
            && tokio::runtime::Handle::try_current().is_ok_and(|h| h.id() == server.runtime.id())
            && let Some(node) = server.node.upgrade()
        {
            let fanout = Fanout {
                node,
                txid,
                hex: hex.clone(),
                posts: posts.clone(),
                submission,
                watched,
                pending: FuturesUnordered::new(),
                answers: Vec::with_capacity(list.len()),
            };
            let Some(sends) = server.send(fanout, &list, cutoff).await else {
                return self.watch_broadcast(txid, hex, posts, submission, watched);
            };
            sends
        } else {
            self.send_broadcast(txid, &hex, &posts, &list, true).await
        };
        #[cfg(not(feature = "server"))]
        let sends = self.send_broadcast(txid, &hex, &posts, &list, true).await;
        self.finish_broadcast(txid, hex, posts, submission, watched, sends)
    }

    /// Answer an explicit send from its POSTs, and watch it if any took it.
    fn finish_broadcast(
        &self,
        txid: Txid,
        hex: Arc<str>,
        posts: Arc<BroadcastPosts>,
        submission: u64,
        watched: bool,
        sends: BroadcastSends,
    ) -> Result<Txid, RpcError> {
        info!(%txid, tried = sends.answered.len(), accepted = sends.accepted, "broadcast finished");
        if sends.accepted == 0 {
            if sends.already_confirmed >= MIN_AGREEING {
                return Err(RpcError::new(
                    RPC_VERIFY_ALREADY_IN_CHAIN,
                    ALREADY_CONFIRMED_MESSAGE,
                ));
            }
            if sends.already_confirmed > 0 {
                return Err(RpcError::new(RPC_VERIFY_ERROR, "missing inputs"));
            }
            return Err(most_common(sends.errors).unwrap_or_else(|| {
                RpcError::new(RPC_VERIFY_REJECTED, "no source accepted the transaction")
            }));
        }

        self.watch_broadcast(txid, hex, posts, submission, watched)
    }

    fn watch_broadcast(
        &self,
        txid: Txid,
        hex: Arc<str>,
        posts: Arc<BroadcastPosts>,
        submission: u64,
        watched: bool,
    ) -> Result<Txid, RpcError> {
        let height = self.read_chain().tip_height();
        let mut pending = lock(&self.pending);
        let now = self.now();
        let mut next_check = now.saturating_add(BROADCAST_FIRST_CHECK_SECS);
        let mut resend = None;
        let mut unseen_since = now;
        let mut last_seen = 0;
        let mut missed = BTreeMap::new();
        let mut renewed = false;
        if submission
            < posts
                .last_submission
                .fetch_max(submission, Ordering::Relaxed)
        {
            return Ok(txid);
        }
        if let Some(p) = pending.get_mut(&txid) {
            // A disconnect replaces the shared POST set.
            if !Arc::ptr_eq(&posts, &p.posts) {
                return Ok(txid);
            }
            if p.confirmation.is_some() {
                if watched {
                    p.first_sent = now;
                }
                return Ok(txid);
            }
            renewed = p.hex == hex;
            if renewed {
                // A renewal cannot discharge the mandatory disconnect POSTs.
                if p.resend.as_ref().is_some_and(|r| !r.final_send) {
                    p.first_sent = now;
                    return Ok(txid);
                }
                // Keep the first check due even if a sweeper keeps renewing.
                if p.checks == 0 && p.claim.try_lock().is_some() {
                    next_check = next_check.min(p.next_check);
                }
                unseen_since = p.unseen_since;
                last_seen = p.last_seen;
                missed = std::mem::take(&mut p.missed);
            }
            resend = p.resend.take().filter(|r| !r.final_send);
            // A replacement witness needs its own mandatory POSTs.
            if let Some(round) = &mut resend {
                round.answered.clear();
            }
        } else {
            let mut starting = lock(&self.starting_posts);
            if !starting
                .get(&txid)
                .is_some_and(|s| s.ptr_eq(&Arc::downgrade(&posts)))
            {
                return Ok(txid);
            }
            starting.remove(&txid);
            #[cfg(feature = "server")]
            if let Some(publisher) = self.zmq.get() {
                publisher.accepted(&hex);
            }
        }
        pending.insert(
            txid,
            Pending {
                claim: Default::default(),
                generation: self.next_generation.fetch_add(1, Ordering::Relaxed),
                next_check,
                needs_restore_check: false,
                resend,
                last_seen,
                missed,
                confirmation: None,
                unconfirmed_at_tip: None,
                hex,
                posts,
                first_sent: now,
                unseen_since,
                last_check: now,
                checks: 0,
            },
        );
        lock(&self.mempool_sightings).record(txid, now, height);
        if !renewed {
            self.clear_alarm(&format!("broadcast-not-seen:{txid}"));
            self.clear_alarm(&format!("broadcast-forgotten:{txid}"));
        }
        self.clear_alarm(&format!("broadcast-gave-up:{txid}"));
        Ok(txid)
    }

    fn inputs_of(hex: &str) -> Vec<OutPoint> {
        #[cfg(all(test, feature = "server"))]
        tests::INPUT_DECODES.set(tests::INPUT_DECODES.get() + 1);
        Vec::<u8>::from_hex(hex)
            .ok()
            .and_then(|raw| deserialize::<Transaction>(&raw).ok())
            .map(|tx| tx.input.iter().map(|i| i.previous_output).collect())
            .unwrap_or_default()
    }

    /// Our broadcasts that a newer one of ours replaced (RBF) or
    /// double-spent: another entry, confirmed or sent later, spends one of
    /// their inputs. Our broadcasts that spend their outputs go with them:
    /// they can't confirm unless the replaced one does. They're still
    /// followed and re-sent, because an explorer may have refused the newer
    /// one, but their absence raises no alarm and they aren't listed as in
    /// our mempool.
    fn superseded(pending: &BTreeMap<Txid, Pending>) -> BTreeSet<Txid> {
        let mut newest = HashMap::new();
        let inputs: Vec<_> = pending
            .iter()
            .map(|(&txid, p)| {
                let rank = (p.confirmation.is_some(), p.first_sent, p.generation, txid);
                let inputs = Self::inputs_of(&p.hex);
                for &o in &inputs {
                    let best = newest.entry(o).or_insert(rank);
                    *best = rank.max(*best);
                }
                (txid, inputs)
            })
            .collect();
        let mut superseded: BTreeSet<Txid> = inputs
            .iter()
            .filter(|(txid, inputs)| inputs.iter().any(|o| newest[o].3 != *txid))
            .map(|(txid, _)| *txid)
            .collect();
        loop {
            let children: Vec<Txid> = inputs
                .iter()
                .filter(|(txid, inputs)| {
                    !superseded.contains(txid)
                        && inputs.iter().any(|o| superseded.contains(&o.txid))
                })
                .map(|(txid, _)| *txid)
                .collect();
            if children.is_empty() {
                return superseded;
            }
            superseded.extend(children);
        }
    }

    /// Stop following a broadcast that `by` replaced or double-spent in
    /// best-chain block `block`, and our broadcasts that spend its outputs:
    /// none of them can confirm while that block stands. No more re-sends
    /// and no not-seen alarm. They're kept aside (and saved) until the block
    /// is [`BROADCAST_WATCH_DEPTH`] deep: a reorg that drops it brings them
    /// back (see [`Node::restore_replaced_broadcasts`]).
    fn retire_broadcast(
        &self,
        pending: &mut BTreeMap<Txid, Pending>,
        txid: Txid,
        by: Txid,
        block: BlockHash,
        mut children: Option<&mut HashMap<Txid, Vec<Txid>>>,
    ) {
        let mut replaced = lock(&self.replaced_broadcasts);
        let mut retiring = vec![txid];
        while let Some(old) = retiring.pop() {
            let Some(p) = pending.remove(&old) else {
                continue;
            };
            replaced.insert(old, (block, p));
            if old == txid {
                info!(%txid, spender = %by, %block, "broadcast replaced or double-spent by a confirmed transaction; no longer following it");
            } else {
                info!(txid = %old, replaced = %txid, "broadcast depends on a replaced one; no longer following it");
            }
            for alarm in [
                "broadcast-not-seen",
                "broadcast-forgotten",
                "broadcast-gave-up",
            ] {
                self.clear_alarm(&format!("{alarm}:{old}"));
            }
            if let Some(children) = &mut children {
                retiring.extend(children.remove(&old).unwrap_or_default());
            } else {
                retiring.extend(
                    pending
                        .iter()
                        .filter(|(_, p)| Self::inputs_of(&p.hex).iter().any(|o| o.txid == old))
                        .map(|(t, _)| *t),
                );
            }
        }
    }

    /// Follow a retired broadcast again, like one of ours disconnected,
    /// once the block with its conflict leaves our best chain. Forget it
    /// once that block is [`BROADCAST_WATCH_DEPTH`] deep.
    fn restore_replaced_broadcasts(&self) {
        let chain = self.read_chain();
        self.restore_replaced_broadcasts_locked(&chain, &mut lock(&self.pending));
    }

    fn restore_replaced_broadcasts_locked(
        &self,
        chain: &HeaderChain,
        pending: &mut BTreeMap<Txid, Pending>,
    ) {
        let mut replaced = lock(&self.replaced_broadcasts);
        if replaced.is_empty() {
            return;
        }
        let disconnected: Vec<Txid> = replaced
            .iter()
            .filter(|(_, (block, _))| chain.confirmations(block).is_none())
            .map(|(&txid, _)| txid)
            .collect();
        replaced.retain(|_, (block, _)| {
            chain
                .confirmations(block)
                .is_none_or(|depth| depth < BROADCAST_WATCH_DEPTH)
        });
        for txid in disconnected {
            let Some((block, mut p)) = replaced.remove(&txid) else {
                continue;
            };
            info!(%txid, %block, "the block that replaced our broadcast was disconnected; resending");
            self.schedule_disconnect(&mut p);
            pending.entry(txid).or_insert(p);
        }
    }

    async fn send_broadcast(
        &self,
        txid: Txid,
        hex: &Arc<str>,
        posts: &BroadcastPosts,
        list: &[usize],
        explicit: bool,
    ) -> BroadcastSends {
        let results = join_all(
            list.iter()
                .map(|&i| self.post_to_source(txid, hex, posts, i, posts.slot(i, hex, explicit))),
        )
        .await;
        self.count_broadcast_answers(results)
    }

    fn count_broadcast_answers(&self, results: Vec<CompletedPost>) -> BroadcastSends {
        let mut sends = BroadcastSends {
            answered: Default::default(),
            accepted: 0,
            accepted_while_usable: 0,
            already_confirmed: 0,
            errors: Vec::new(),
        };
        for CompletedPost {
            source: i, answer, ..
        } in results
        {
            if !matches!(answer, PostAnswer::Unavailable(_)) {
                sends.answered.insert(i);
            }
            match answer {
                PostAnswer::Accepted => {
                    let now = self.now();
                    let st = lock(&self.sources[i].state);
                    sends.accepted += usize::from(st.allows_request(now, RequestKind::Broadcast));
                    sends.accepted_while_usable += usize::from(st.usable(now));
                }
                PostAnswer::AlreadyConfirmed if self.can_broadcast(i, self.now()) => {
                    sends.already_confirmed += 1;
                }
                PostAnswer::Refused(e) | PostAnswer::Unavailable(e) => sends.errors.push(e),
                _ => {}
            }
            #[cfg(all(test, feature = "server"))]
            if tests::DISQUALIFY_AFTER_ANSWER.take() {
                self.mark_bad(0, "bad block".into());
            }
        }
        sends
    }

    async fn post_to_source(
        &self,
        txid: Txid,
        hex: &Arc<str>,
        posts: &BroadcastPosts,
        i: usize,
        slot: Arc<PostSlot>,
    ) -> CompletedPost {
        // Waiters share even a refusal. If the sender is cancelled, a waiter
        // takes its place, and a slot with no remaining callers expires.
        let _sender = slot.sender.lock().await;
        if let Some(answer) = slot.answer.get() {
            return answer.clone();
        }
        let mut skipped = false;
        let answer = CompletedPost {
            source: i,
            answer: self.post_once(i, txid, hex, &slot, &mut skipped).await,
            #[cfg(feature = "server")]
            at: Instant::now(),
        };
        // A cancellation isn't a shared answer. An explicit waiter that
        // joined just after the dispatch check can still take the slot.
        if skipped {
            return answer;
        }
        let key = (i, hex.clone());
        let mut sources = lock(&posts.sources);
        // A slow answer may arrive after a newer POST has taken this key.
        if sources
            .get(&key)
            .is_some_and(|post| post.slot.ptr_eq(&Arc::downgrade(&slot)))
        {
            sources.remove(&key);
        }
        slot.answer.get_or_init(|| answer).clone()
    }

    async fn post_once(
        &self,
        i: usize,
        txid: Txid,
        hex: &str,
        slot: &PostSlot,
        skipped: &mut bool,
    ) -> PostAnswer {
        let result = self
            .call_source(i, None, RequestKind::Broadcast, None, |s| async move {
                if !slot.explicit.load(Ordering::Relaxed)
                    && lock(&self.pending)
                        .get(&txid)
                        .is_none_or(|p| p.confirmation.is_some())
                {
                    *skipped = true;
                    return Err(SourceError::Cooling);
                }
                let answer = post_raw(s, hex).await;
                if already_known(&answer) {
                    info!(%txid, source = %self.name(i), "explorer already had it");
                    Ok(txid)
                } else {
                    answer
                }
            })
            .await;
        match result {
            Err(SourceError::BroadcastRejected {
                status: 500..=599,
                code,
                reason,
            }) => PostAnswer::Unavailable(rejection_rpc_error(code, reason)),
            Err(SourceError::BroadcastRejected {
                status,
                code,
                reason,
            }) => {
                warn!(%txid, source = %self.name(i), code, %reason, "explorer refused broadcast");
                if status == 400 && reason == ALREADY_CONFIRMED_MESSAGE {
                    PostAnswer::AlreadyConfirmed
                } else {
                    PostAnswer::Refused(rejection_rpc_error(code, reason))
                }
            }
            Ok(t) if t == txid => PostAnswer::Accepted,
            Ok(_) => {
                self.mark_bad(
                    i,
                    format!("answered broadcast of {txid} with a different txid"),
                );
                PostAnswer::WrongTxid
            }
            Err(e) => {
                let error = RpcError::new(RPC_MISC_ERROR, e.to_string());
                if matches!(
                    e,
                    SourceError::Cooling
                        | SourceError::RateLimited { .. }
                        | SourceError::Transport(_)
                ) {
                    PostAnswer::Unavailable(error)
                } else {
                    PostAnswer::Refused(error)
                }
            }
        }
    }

    /// Claim each due generation once, including while waiting for a source slot.
    pub async fn recheck_broadcasts(&self) {
        self.restore_replaced_broadcasts();
        let now = self.now();
        let ready = self.is_ready();
        let mut due = Vec::new();
        let mut resends = Vec::new();
        let alarming = |p: &Pending| {
            p.confirmation.is_none()
                && p.last_seen < MIN_AGREEING
                && now.saturating_sub(p.unseen_since) >= BROADCAST_ALARM_SECS
        };
        let superseded = {
            let pending = lock(&self.pending);
            if pending.values().any(&alarming) {
                Self::superseded(&pending)
            } else {
                BTreeSet::new()
            }
        };
        for (&txid, p) in lock(&self.pending).iter_mut() {
            if p.confirmation.is_some() {
                continue;
            }
            if alarming(&*p) {
                let unseen_age = now.saturating_sub(p.unseen_since);
                self.broadcast_alarm(txid, p.last_seen, unseen_age, superseded.contains(&txid));
            }
            if ready
                && !p.needs_restore_check
                && now.saturating_sub(p.first_sent) >= BROADCAST_GIVE_UP_SECS
                && p.resend.as_ref().is_none_or(|r| !r.final_send)
            {
                p.generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
                p.claim = Default::default();
                p.resend = Some(ResendRound {
                    final_send: true,
                    ..Default::default()
                });
            }
            if (p.resend.is_some() || now >= p.next_check)
                && let Some(claim) = p.claim.try_lock_owned()
            {
                if let Some(round) = &p.resend {
                    resends.push((round.last_attempt, txid, p.generation, claim));
                } else {
                    let fresh = p.checks == 0
                        && !p.needs_restore_check
                        && now.saturating_sub(p.next_check) <= BROADCAST_SCAN_INTERVAL.as_secs();
                    due.push((txid, p.generation, claim, fresh));
                }
            }
        }
        // A batch of first checks can occupy three slots for a full transport
        // timeout. Keep the fourth for a fresh RPC arriving on its own.
        let mut fresh = due.iter().filter(|entry| entry.3);
        let priority = fresh
            .next()
            .map(|entry| entry.1)
            .filter(|_| fresh.next().is_none());
        let checks = join_all(
            due.into_iter()
                .map(|(txid, generation, claim, _)| async move {
                    let _claim = claim;
                    let slots = if Some(generation) == priority {
                        &self.broadcast_slots[..]
                    } else {
                        &self.broadcast_slots[..3]
                    };
                    let _slot = futures::future::select_all(slots.iter().rev().map(|s| s.lock()))
                        .await
                        .0;
                    self.check_broadcast(txid, generation).await;
                }),
        );

        // Take only the re-send slots free at the start of this scan. An
        // offline peer can keep a round open, so give older attempts priority.
        resends.sort_by_key(|entry| entry.0);
        let free_slots = self.resend_slots.iter().filter_map(|s| s.try_lock());
        let posts = join_all(resends.into_iter().zip(free_slots).map(
            |((_, txid, generation, claim), slot)| async move {
                let (_claim, _slot) = (claim, slot);
                self.check_broadcast(txid, generation).await;
            },
        ));
        futures::join!(checks, posts);
    }

    async fn check_broadcast(&self, txid: Txid, generation: u64) {
        let list = self.broadcast_sources();
        let started = self.now();
        let ready = self.is_ready();
        let tip = self.read_chain().tip_hash();
        let (hex, posts, resend, check_sources, raw_only) = {
            let pending = lock(&self.pending);
            let Some(p) = pending
                .get(&txid)
                .filter(|p| p.generation == generation && p.confirmation.is_none())
            else {
                return;
            };
            let (post, mut check): (Vec<_>, Vec<_>) = list
                .iter()
                .copied()
                .partition(|i| p.resend.as_ref().is_some_and(|r| !r.answered.contains(i)));
            // A peer that already got its disconnect POST still needs regular
            // presence checks while another peer's POST keeps failing.
            if p.resend.as_ref().is_some_and(|r| r.final_send) {
                check.clear();
            } else {
                check.retain(|&i| self.usable(i, started));
            }
            // With no new best-chain block, a fresh unconfirmed sighting can
            // skip one status read. Probe again on the next check in case the
            // explorer was slow to index a block we already know.
            let raw_only = p
                .unconfirmed_at_tip
                .as_ref()
                .filter(|(checked_tip, _)| ready && *checked_tip == tip)
                .map(|(_, sources)| sources.clone())
                .unwrap_or_default();
            (p.hex.clone(), p.posts.clone(), post, check, raw_only)
        };
        let checks = join_all(check_sources.iter().copied().map(|i| {
            self.check_broadcast_source(i, txid, generation, &hex, &posts, raw_only.contains(&i))
        }));
        let resends = self.send_broadcast(txid, &hex, &posts, &resend, false);
        let (sends, sightings) = futures::join!(resends, checks);
        let replaced =
            check_sources
                .iter()
                .zip(&sightings)
                .find_map(|(&i, sighting)| match sighting {
                    Some(BroadcastSighting::Replaced { spender, block })
                        if self.usable(i, self.now()) =>
                    {
                        Some((*spender, *block))
                    }
                    _ => None,
                });
        if let Some((spender, block)) = replaced {
            // The same lock order as a tip switch, as in record_confirmation.
            let chain = self.read_chain();
            let mut pending = lock(&self.pending);
            if chain.is_best(&block)
                && pending
                    .get(&txid)
                    .is_some_and(|p| p.generation == generation && p.confirmation.is_none())
            {
                self.retire_broadcast(&mut pending, txid, spender, block, None);
                return;
            }
        }
        let mut pending = lock(&self.pending);
        let Some(p) = pending
            .get_mut(&txid)
            .filter(|p| p.generation == generation && p.confirmation.is_none())
        else {
            return;
        };
        let mut checked = false;
        let mut seen = sends.accepted_while_usable;
        let mut unconfirmed = BTreeSet::new();
        for (i, sighting) in check_sources.into_iter().zip(sightings) {
            // A source paused while its check was in flight doesn't count.
            if !self.usable(i, self.now()) {
                continue;
            }
            checked |= sighting.is_some();
            match sighting {
                Some(BroadcastSighting::Held { status_unconfirmed }) => {
                    p.missed.remove(&i);
                    seen += 1;
                    if status_unconfirmed {
                        unconfirmed.insert(i);
                    }
                }
                Some(BroadcastSighting::Missing {
                    accepted,
                    already_confirmed,
                }) => {
                    // Only an earlier re-send it took (or answered "already in the
                    // block chain") makes this a repeat. Either answer counts once:
                    // said again without the explorer showing us the transaction,
                    // it's only a claim, and two liars could hide a dropped penalty.
                    let took = accepted || already_confirmed;
                    let repeated = p.missed.get(&i).is_some_and(|c| *c > 0);
                    let count = p.missed.entry(i).or_default();
                    *count = count.saturating_add(u32::from(took));
                    seen += usize::from(took && !repeated);
                }
                Some(BroadcastSighting::Unverified | BroadcastSighting::Replaced { .. }) | None => {
                }
            }
        }
        p.unconfirmed_at_tip = (ready && !unconfirmed.is_empty()).then_some((tip, unconfirmed));
        if checked {
            self.broadcast_forgotten_alarm(txid, &p.missed);
        }
        if let Some(round) = &mut p.resend {
            round.last_attempt = Some(started);
            round.answered.extend(sends.answered);
            let all_answered = !list.is_empty() && list.iter().all(|i| round.answered.contains(i));
            if round.final_send {
                if sends.accepted == 0 && !all_answered {
                    return;
                }
                info!(%txid, tried = round.answered.len(), accepted = sends.accepted, "giving up broadcast after 14 days");
                // An explicit send may still be awaiting its own answer. Let
                // that branch's callers install a renewed watch after retirement.
                lock(&self.starting_posts).insert(txid, Arc::downgrade(&p.posts));
                pending.remove(&txid);
                self.clear_alarm(&format!("broadcast-not-seen:{txid}"));
                self.clear_alarm(&format!("broadcast-forgotten:{txid}"));
                if sends.accepted == 0 {
                    self.set_alarm(&format!("broadcast-gave-up:{txid}"), AlarmLevel::Warning,
                        format!("gave up broadcasting transaction {txid} after 14 days; no source accepted the final send"));
                }
                return;
            }
            if all_answered {
                p.resend = None;
                p.next_check = started.saturating_add(BROADCAST_FIRST_CHECK_SECS);
                return;
            }
        }
        if !checked {
            return;
        }
        p.checks = p.checks.saturating_add(1);
        p.last_check = started;
        p.next_check = started.saturating_add(BROADCAST_RECHECK_SECS);
        p.needs_restore_check = !ready;
        // The not-seen clock: while enough explorers hold it, it keeps
        // moving; the first check that finds too few starts it there. Until
        // five minutes have passed it looks again every minute, so a short
        // outage clears before the alarm, and an explorer that really
        // dropped it is caught within five minutes.
        if seen >= MIN_AGREEING {
            p.unseen_since = started;
        } else {
            if p.last_seen >= MIN_AGREEING {
                p.unseen_since = started;
            }
            // With fewer explorers than that, looking again can't change
            // the answer: keep the normal pace (be polite).
            if self.sources.len() >= MIN_AGREEING
                && started.saturating_sub(p.unseen_since) < BROADCAST_ALARM_SECS
            {
                p.next_check = started.saturating_add(BROADCAST_FIRST_CHECK_SECS);
            }
        }
        p.last_seen = seen;
        let age = self.now().saturating_sub(p.unseen_since);
        let superseded = seen < MIN_AGREEING && Self::superseded(&pending).contains(&txid);
        self.broadcast_alarm(txid, seen, age, superseded);
    }

    /// A txid proof alone cannot identify the mined witness. Take the bytes
    /// we will report and resend from the witness-verified block, fetched on
    /// `session` when given (a follow-up's own circuit).
    async fn transaction_in_block(
        &self,
        i: usize,
        txid: Txid,
        block: BlockHash,
        session: Option<&Arc<dyn Source>>,
    ) -> Option<Transaction> {
        let dispatch = session.map_or(BlockDispatch::Ordinary, BlockDispatch::Isolated);
        let raw = match self.fetch_block_via(i, block, dispatch).await.1 {
            Fetched::Verified(raw) => raw,
            Fetched::Undecodable(_) => {
                self.warn_unreadable(DataId::Block(block), None);
                return None;
            }
            Fetched::Missing | Fetched::Lied | Fetched::Unjudged(_) => return None,
        };
        deserialize::<bitcoin::Block>(&raw)
            .ok()?
            .txdata
            .into_iter()
            .find(|tx| tx.compute_txid() == txid)
            .inspect(|_| self.clear_unreadable(DataId::Tx(txid)))
    }

    /// Check a verified body without holding up broadcasts or a tip switch
    /// while hashing the block's transactions.
    fn confirm_broadcasts_in(&self, hash: BlockHash, block: &bitcoin::Block) {
        let watched: BTreeSet<_> = {
            let chain = self.read_chain();
            let mut pending = lock(&self.pending);
            self.restore_replaced_broadcasts_locked(&chain, &mut pending);
            pending
                .iter()
                .filter(|(_, p)| p.confirmation.is_none())
                .map(|(&txid, _)| txid)
                .collect()
        };
        if watched.is_empty() {
            return;
        }
        let mut hits: Vec<_> = block
            .txdata
            .iter()
            .filter_map(|tx| {
                let txid = tx.compute_txid();
                watched.contains(&txid).then_some((txid, tx))
            })
            .collect();
        if hits.is_empty() {
            return;
        }

        let chain = self.read_chain();
        let mut pending = lock(&self.pending);
        // A side-branch body is not a disconnected proof. It must never
        // schedule a resend or replace the bytes we are following.
        if !chain.is_best(&hash) || !self.is_ready() {
            return;
        }
        hits.retain(|&(txid, tx)| {
            let Some(generation) = pending.get(&txid).map(|p| p.generation) else {
                return false;
            };
            self.mark_confirmed_locked(&chain, &mut pending, txid, generation, hash, tx)
        });
        self.retire_conflicts(&mut pending, hash, &hits);
        drop(pending);
        drop(chain);
        for (txid, _) in hits {
            self.clear_unreadable(DataId::Tx(txid));
        }
    }

    fn record_confirmation(&self, txid: Txid, generation: u64, block: BlockHash, tx: Transaction) {
        // Use the same lock order as a tip switch: a proof must still be on
        // the best chain at the instant it changes the pending entry.
        let chain = self.read_chain();
        let mut pending = lock(&self.pending);
        self.record_confirmation_locked(&chain, &mut pending, txid, generation, block, &tx);
    }

    fn record_confirmation_locked(
        &self,
        chain: &HeaderChain,
        pending: &mut BTreeMap<Txid, Pending>,
        txid: Txid,
        generation: u64,
        block: BlockHash,
        tx: &Transaction,
    ) {
        if !self.mark_confirmed_locked(chain, pending, txid, generation, block, tx) {
            return;
        }
        // A single proof keeps the existing replacement and descendant walk.
        let replaced: Vec<Txid> = pending
            .iter()
            .filter(|(t, p)| {
                **t != txid
                    && p.confirmation.is_none()
                    && Self::inputs_of(&p.hex)
                        .iter()
                        .any(|o| tx.input.iter().any(|i| i.previous_output == *o))
            })
            .map(|(&t, _)| t)
            .collect();
        for old in replaced {
            self.retire_broadcast(pending, old, txid, block, None);
        }
    }

    fn mark_confirmed_locked(
        &self,
        chain: &HeaderChain,
        pending: &mut BTreeMap<Txid, Pending>,
        txid: Txid,
        generation: u64,
        block: BlockHash,
        tx: &Transaction,
    ) -> bool {
        let Some(p) = pending
            .get_mut(&txid)
            .filter(|p| p.generation == generation && p.confirmation.is_none())
        else {
            return false;
        };
        // Keep the watcher's verify_tx safeguard against ambiguous merkle leaves.
        if tx.base_size() == 64 {
            return false;
        }
        let Some(depth) = chain.confirmations(&block) else {
            self.schedule_disconnect(p);
            return false;
        };
        if let Ok(raw) = Vec::<u8>::from_hex(&p.hex)
            && let Ok(ours) = deserialize::<Transaction>(&raw)
        {
            let our_wtxid = ours.compute_wtxid();
            let mined_wtxid = tx.compute_wtxid();
            if our_wtxid != mined_wtxid {
                warn!(%txid, %block, %our_wtxid, %mined_wtxid, "our broadcast was mined with a different witness");
            }
        }
        p.hex = serialize(tx).to_lower_hex_string().into();
        info!(%txid, %block, depth, "our broadcast is confirmed");
        if depth >= BROADCAST_WATCH_DEPTH {
            pending.remove(&txid);
        } else {
            p.confirmation = Some(block);
            p.needs_restore_check = false;
            p.missed.clear();
        }
        self.clear_alarm(&format!("broadcast-not-seen:{txid}"));
        self.clear_alarm(&format!("broadcast-forgotten:{txid}"));
        true
    }

    /// After marking the whole batch, decode each remaining unconfirmed
    /// watch once for both double spends and their dependent broadcasts.
    fn retire_conflicts(
        &self,
        pending: &mut BTreeMap<Txid, Pending>,
        block: BlockHash,
        mined: &[(Txid, &Transaction)],
    ) {
        if mined.is_empty() {
            return;
        }
        let mut spent = HashMap::new();
        for &(txid, tx) in mined {
            for input in &tx.input {
                spent.insert(input.previous_output, txid);
            }
        }
        let mut replaced = Vec::new();
        let mut children: HashMap<Txid, Vec<Txid>> = HashMap::new();
        for (&old, p) in pending.iter().filter(|(_, p)| p.confirmation.is_none()) {
            let inputs = Self::inputs_of(&p.hex);
            if let Some(&by) = inputs.iter().find_map(|o| spent.get(o)) {
                replaced.push((old, by));
            }
            for input in inputs {
                if pending.contains_key(&input.txid) {
                    children.entry(input.txid).or_default().push(old);
                }
            }
        }
        for (old, by) in replaced {
            self.retire_broadcast(pending, old, by, block, Some(&mut children));
        }
    }

    /// A newer broadcast of ours that took this one's place (`superseded`)
    /// explains its absence: no alarm for that.
    fn broadcast_alarm(&self, txid: Txid, seen: usize, age: u64, superseded: bool) {
        let code = format!("broadcast-not-seen:{txid}");
        if seen >= MIN_AGREEING || superseded {
            self.clear_alarm(&code);
        } else if age >= BROADCAST_ALARM_SECS {
            self.set_alarm(
                &code,
                AlarmLevel::Critical,
                format!(
                    "transaction {txid} is known to only {seen} source(s) after {} minutes",
                    age / 60
                ),
            );
        }
    }

    fn broadcast_forgotten_alarm(&self, txid: Txid, missed: &BTreeMap<usize, u32>) {
        let code = format!("broadcast-forgotten:{txid}");
        let messages: Vec<_> = missed
            .iter()
            .filter(|(_, count)| **count >= 2)
            .map(|(&i, count)| {
                format!(
                    "{} keeps dropping transaction {txid}; re-sent {count} times",
                    self.name(i)
                )
            })
            .collect();
        if messages.is_empty() {
            self.clear_alarm(&code);
        } else {
            self.set_alarm(&code, AlarmLevel::Warning, messages.join("\n"));
        }
    }

    async fn check_broadcast_source(
        &self,
        i: usize,
        txid: Txid,
        generation: u64,
        hex: &Arc<str>,
        posts: &BroadcastPosts,
        raw_only: bool,
    ) -> Option<BroadcastSighting> {
        // Follow-ups get a circuit of their own, like the POSTs, so they
        // can't tie this broadcast to the source's polling. Without one,
        // this check is unknown.
        let session = self.sources[i].source.clone().history_session().ok()?;
        let status = if raw_only {
            None
        } else {
            Some(
                self.call_on(i, &session, |s| source_tx_status(s, txid))
                    .await,
            )
        };
        let status_unconfirmed = matches!(&status, Some(Ok(st)) if !st.confirmed);
        let presence = match status {
            Some(Ok(st)) if st.confirmed => {
                if self.is_ready()
                    && let Some(block) = st.block_hash
                    && self.read_chain().is_best(&block)
                    && let Ok(raw) = Vec::<u8>::from_hex(hex)
                    && verify_tx(&raw, txid).is_ok()
                    && let Some(tx) = self
                        .transaction_in_block(i, txid, block, Some(&session))
                        .await
                {
                    self.record_confirmation(txid, generation, block, tx);
                    return Some(BroadcastSighting::Held {
                        status_unconfirmed: false,
                    });
                }
                // A "confirmed" we couldn't prove (not ready yet, a block off
                // our best chain, no valid proof) is only a claim: two lying
                // explorers could otherwise hide the not-seen alarm. Check
                // that it really has our transaction instead.
                self.call_on(i, &session, |s| source_raw_tx(s, txid)).await
            }
            // Esplora can report an unknown transaction as unconfirmed.
            Some(Ok(_)) | None => self.call_on(i, &session, |s| source_raw_tx(s, txid)).await,
            Some(Err(SourceError::NotFound)) => Err(SourceError::NotFound),
            // Unreachable for now (including a 5xx): unknown, not a "no".
            Some(Err(
                SourceError::Cooling
                | SourceError::RateLimited { .. }
                | SourceError::Transport(_)
                | SourceError::Http {
                    status: 500..=599, ..
                },
            )) => return None,
            Some(Err(_)) => return Some(BroadcastSighting::Unverified),
        };
        match presence {
            Ok(raw) => {
                if self.check_source_tx(i, txid, &raw, false).is_some() {
                    Some(BroadcastSighting::Held { status_unconfirmed })
                } else {
                    Some(BroadcastSighting::Unverified)
                }
            }
            Err(SourceError::NotFound) => {
                if !lock(&self.pending)
                    .get(&txid)
                    .is_some_and(|p| p.generation == generation && p.confirmation.is_none())
                {
                    return None;
                }
                let sends = self.send_broadcast(txid, hex, posts, &[i], false).await;
                if sends.accepted > 0 {
                    info!(%txid, source = %self.name(i), "re-sent broadcast to a source that didn't have it");
                } else if sends.already_confirmed == 0
                    && sends.answered.contains(&i)
                    // Only "missing or spent inputs" can mean a mined conflict.
                    && sends.errors.iter().any(|e| e.code == RPC_VERIFY_ERROR)
                    && let Some((spender, block)) =
                        self.confirmed_conflict(i, &session, txid, hex, posts).await
                {
                    return Some(BroadcastSighting::Replaced { spender, block });
                }
                // "Already in the block chain" means its node has it mined
                // even if its index hasn't caught up.
                Some(BroadcastSighting::Missing {
                    accepted: sends.accepted > 0,
                    already_confirmed: sends.already_confirmed > 0,
                })
            }
            // A garbled body is an answer, and not our transaction: it doesn't
            // count as holding it (and can't stall the follow-up forever).
            Err(SourceError::Invalid(_)) => Some(BroadcastSighting::Unverified),
            // A failed raw read (a timeout, a 5xx) says nothing either way.
            Err(_) => None,
        }
    }

    /// [`Node::call`] on a broadcast follow-up's own session: the source's
    /// budget, but never its polling circuit, and the answer doesn't count
    /// toward that circuit's health (a fresh circuit failing to build says
    /// nothing about it).
    async fn call_on<T, F, Fut>(
        &self,
        i: usize,
        session: &Arc<dyn Source>,
        f: F,
    ) -> Result<T, SourceError>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        self.call_source(i, None, RequestKind::Lookup, Some(session.clone()), f)
            .await
    }

    /// [`Node::call_on`] on `session` when given, else [`Node::call`] on the
    /// polling circuit.
    async fn call_via<T, F, Fut>(
        &self,
        i: usize,
        session: Option<&Arc<dyn Source>>,
        f: F,
    ) -> Result<T, SourceError>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        match session {
            Some(session) => self.call_on(i, session, f).await,
            None => self.call(i, f).await,
        }
    }

    /// After source `i` refused to take our transaction back: a different
    /// transaction spending one of its inputs, proven in a best-chain block.
    /// At most [`CONFLICT_LOOKUPS_PER_CHECK`] requests a check, so a sweep
    /// of hundreds of inputs can't take the source's polling budget: the
    /// rest wait for later checks, once per input per tip. An input whose
    /// lookup got no answer is looked at again on the next check.
    async fn confirmed_conflict(
        &self,
        i: usize,
        session: &Arc<dyn Source>,
        txid: Txid,
        hex: &str,
        posts: &BroadcastPosts,
    ) -> Option<(Txid, BlockHash)> {
        if !self.is_ready() {
            return None;
        }
        let tip = self.read_chain().tip_hash();
        let inputs = Self::inputs_of(hex);
        let (mut next, left) = posts.conflict_scan(i, tip, inputs.len());
        let mut budget = CONFLICT_LOOKUPS_PER_CHECK;
        let mut answered = 0;
        let mut found = None;
        while answered < left {
            next %= inputs.len();
            match self
                .input_conflict(i, session, txid, inputs[next], &mut budget)
                .await
            {
                Ok(Some(conflict)) => {
                    found = Some(conflict);
                    break;
                }
                Ok(None) => {
                    answered += 1;
                    next += 1;
                }
                Err(Unanswered) => break,
            }
        }
        posts.conflict_scanned(i, tip, next, answered);
        found
    }

    /// Whether `prev` is spent by a transaction other than `txid` that is
    /// proven in a best-chain block. A lie or a "no" from the source is an
    /// answer (`None`); a request that failed for now isn't.
    async fn input_conflict(
        &self,
        i: usize,
        session: &Arc<dyn Source>,
        txid: Txid,
        prev: OutPoint,
        budget: &mut usize,
    ) -> Result<Option<(Txid, BlockHash)>, Unanswered> {
        let Some(spent) = self
            .conflict_lookup(i, session, budget, move |s| async move {
                s.outspend(prev.txid, prev.vout).await
            })
            .await?
        else {
            return Ok(None);
        };
        let Some(spender) = spent.txid.filter(|&t| spent.spent && t != txid) else {
            return Ok(None);
        };
        let Some(status) = self
            .conflict_lookup(i, session, budget, |s| source_tx_status(s, spender))
            .await?
        else {
            return Ok(None);
        };
        let Some(claimed) = status.block_hash.filter(|_| status.confirmed) else {
            return Ok(None);
        };
        // The txid commits to the inputs, and the merkle proof to our headers.
        let Some(raw) = self
            .conflict_lookup(i, session, budget, |s| source_raw_tx(s, spender))
            .await?
        else {
            return Ok(None);
        };
        if !verify_tx(&raw, spender)
            .is_ok_and(|tx| tx.input.iter().any(|inp| inp.previous_output == prev))
        {
            return Ok(None);
        }
        let Some(proof) = self
            .conflict_lookup(i, session, budget, |s| source_merkle(s, spender))
            .await?
        else {
            return Ok(None);
        };
        if status.block_height.is_some_and(|h| h != proof.block_height) {
            return Ok(None);
        }
        let Some(header) = self.read_chain().header_at(proof.block_height) else {
            return Ok(None);
        };
        Ok(self
            .confirmation_in(i, spender, &proof, &header, claimed)
            .filter(|block| self.read_chain().is_best(block))
            .map(|block| (spender, block)))
    }

    /// One conflict lookup from `budget`. `None` is a "no" (not found, a
    /// refusal); a failure that says nothing either way is [`Unanswered`].
    async fn conflict_lookup<T, F, Fut>(
        &self,
        i: usize,
        session: &Arc<dyn Source>,
        budget: &mut usize,
        f: F,
    ) -> Result<Option<T>, Unanswered>
    where
        F: FnOnce(Arc<dyn Source>) -> Fut,
        Fut: Future<Output = Result<T, SourceError>>,
    {
        let Some(left) = budget.checked_sub(1) else {
            return Err(Unanswered);
        };
        *budget = left;
        match self.call_on(i, session, f).await {
            Ok(v) => Ok(Some(v)),
            Err(
                SourceError::Cooling
                | SourceError::RateLimited { .. }
                | SourceError::Transport(_)
                | SourceError::Http {
                    status: 500..=599, ..
                },
            ) => Err(Unanswered),
            Err(_) => Ok(None),
        }
    }

    /// Which of our own unconfirmed broadcasts spends this output, if any.
    pub fn our_spender_of(&self, txid: Txid, vout: u32) -> Option<Txid> {
        let outpoint = OutPoint { txid, vout };
        let pending = lock(&self.pending);
        let superseded = Self::superseded(&pending);
        pending
            .iter()
            .filter(|(t, p)| p.confirmation.is_none() && !superseded.contains(*t))
            .find_map(|(t, p)| {
                let bytes = Vec::<u8>::from_hex(&p.hex).ok()?;
                let tx: Transaction = deserialize(&bytes).ok()?;
                tx.input
                    .iter()
                    .any(|i| i.previous_output == outpoint)
                    .then_some(*t)
            })
    }

    /// Our own unconfirmed broadcasts: the only "mempool" we show.
    pub fn our_mempool(&self) -> Vec<(Txid, usize)> {
        let pending = lock(&self.pending);
        let superseded = Self::superseded(&pending);
        pending
            .iter()
            .filter(|(t, p)| p.confirmation.is_none() && !superseded.contains(*t))
            .map(|(t, p)| (*t, p.hex.len() / 2))
            .collect()
    }

    // ---------- status ----------

    /// Remember that a client asked for an RPC method we don't support.
    /// Returns true the first time a (cleaned) name is seen and there is
    /// room for it; the set can't grow past [`UNSUPPORTED_RPC_MAX`].
    pub fn note_unsupported_rpc(&self, method: &str) -> bool {
        let mut set = lock(&self.unsupported_rpc);
        if set.len() >= UNSUPPORTED_RPC_MAX || !set.insert(rpc_method_label(method).to_owned()) {
            return false;
        }
        if set.len() == UNSUPPORTED_RPC_MAX {
            // The set never shrinks, so this happens once.
            warn!(
                max = UNSUPPORTED_RPC_MAX,
                "the unsupported-RPC list is full; later method names won't be listed"
            );
        }
        true
    }

    #[cfg(feature = "server")]
    pub(crate) fn record_rpc_login_failure(&self) {
        let mut failures = lock(&self.rpc_login_failures);
        failures.record(Instant::now(), self.clock.now());
    }

    /// Login failures belong only on authenticated status, outside the chain
    /// warnings returned by bitcoind-compatible RPC methods.
    fn status_alarms(&self) -> BTreeMap<String, Alarm> {
        #[cfg(feature = "server")]
        {
            let mut alarms = self.alarms();
            if let Some(since) = lock(&self.rpc_login_failures).active_since(Instant::now()) {
                alarms.insert(
                    "rpc-login-failures".into(),
                    Alarm {
                        level: AlarmLevel::Warning,
                        message: RPC_LOGIN_HINT.into(),
                        since,
                    },
                );
            }
            alarms
        }
        #[cfg(not(feature = "server"))]
        self.alarms()
    }

    pub fn status(&self) -> Value {
        let now = self.clock.now();
        let (tip_height, tip_hash, tip_age, base, proven_from, wanted_from, band) = {
            let c = self.read_chain();
            (
                c.tip_height(),
                c.tip_hash(),
                now.saturating_sub(c.tip_header().time.into()),
                c.base_height(),
                c.headers_proven_from(),
                self.settings.electrum_headers_from.map(|_| c.walk_floor()),
                self.fee_band(&c, now),
            )
        };
        let sources: Vec<Value> = (0..self.sources.len())
            .map(|i| {
                let healthy = self.healthy(i, now);
                let st = lock(&self.sources[i].state);
                let paused = st.paused_until > now;
                json!({
                    "name": self.sources[i].source.name(),
                    "healthy": healthy,
                    "network_ok": st.genesis_ok,
                    "bad": st.bad_until > now,
                    "bad_reason": st.bad_reason,
                    "paused_until": paused.then_some(st.paused_until),
                    "paused_reason": paused.then_some("Paused by operator"),
                    "lagging": st.lagging,
                    "tip_height": st.tip_height,
                    "last_ok_secs_ago": st.last_ok.map(|t| now.saturating_sub(t)),
                    "last_error": st.last_error,
                    "cooling": st.cooling_until.is_some_and(|u| Instant::now() < u),
                    "requests": st.requests.totals(now),
                })
            })
            .collect();
        let (_, maps) = self.fee_maps(now);
        let decisions: BTreeMap<_, _> = [1, 2, 3, 6, 12, 144]
            .into_iter()
            .map(|t| (t, self.fee_decision(&maps, t, band.p75)))
            .collect();
        let counts = json!({"positive":band.positive,"zero":band.zero,"empty":band.empty,"missing":band.missing,"unsummarized":band.unsummarized});
        let alarms: Vec<Value> = self
            .status_alarms()
            .into_iter()
            .map(|(code, a)| json!({"code": code, "level": format!("{:?}", a.level).to_lowercase(), "message": a.message, "since": a.since}))
            .collect();
        json!({
            "network": self.settings.network.to_string(),
            "ready": self.is_ready(),
            "synced": self.is_synced(),
            "checkpoint_height": base,
            "headers_proven_from": proven_from,
            "headers_wanted_from": wanted_from,
            "tip": { "height": tip_height, "hash": tip_hash.to_string(), "age_secs": tip_age },
            "healthy_sources": self.healthy_count(),
            "sources": sources,
            "alarms": alarms,
            "unsupported_rpc_methods": lock(&self.unsupported_rpc).iter().cloned().collect::<Vec<_>>(),
            "pending_broadcasts": self.our_mempool().iter().map(|(t, _)| t.to_string()).collect::<Vec<_>>(),
            "fee_band": band.p75.map(|p75| json!({"p25":band.p25,"p75":p75,"counts":counts})),
            "fee_band_reason":band.reason,
            "fee_band_counts":counts,
            "fee_targets":decisions,
            "fee_estimates_sat_vb": {
                "2": decisions[&2].served,
                "6": decisions[&6].served,
                "12": decisions[&12].served,
                "144": decisions[&144].served,
            },
        })
    }
}

fn decode_broadcast(hex: &str) -> Result<(Transaction, Arc<str>), RpcError> {
    let hex = hex.trim().to_ascii_lowercase();
    let bytes = Vec::<u8>::from_hex(&hex)
        .map_err(|_| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
    let tx: Transaction = deserialize(&bytes)
        .map_err(|_| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
    Ok((tx, hex.into()))
}

async fn post_raw(source: Arc<dyn Source>, hex: &str) -> Result<Txid, SourceError> {
    source.broadcast(hex).await.map_err(|e| match e {
        SourceError::Http { status, body } => broadcast_rejection(status, &body),
        SourceError::NotFound => broadcast_rejection(404, ""),
        SourceError::Invalid(_) => SourceError::Invalid("bad broadcast answer".into()),
        SourceError::Transport(_) => SourceError::Transport("broadcast request failed".into()),
        other => other,
    })
}

fn already_known(answer: &Result<Txid, SourceError>) -> bool {
    matches!(
        answer,
        Err(SourceError::BroadcastRejected {
            status: 400,
            reason: "already in mempool" | "already known",
            ..
        })
    )
}

async fn source_tx_status(s: Arc<dyn Source>, txid: Txid) -> Result<TxStatus, SourceError> {
    s.tx_status(txid).await.map_err(|e| {
        clean_lookup_error(
            e,
            "transaction status request failed",
            "invalid transaction status",
        )
    })
}

async fn source_raw_tx(s: Arc<dyn Source>, txid: Txid) -> Result<Vec<u8>, SourceError> {
    s.raw_tx(txid)
        .await
        .map_err(|e| clean_lookup_error(e, "transaction request failed", "invalid transaction"))
}

async fn source_merkle(s: Arc<dyn Source>, txid: Txid) -> Result<MerkleProof, SourceError> {
    s.merkle_proof(txid)
        .await
        .map_err(|e| clean_lookup_error(e, "merkle proof request failed", "invalid merkle proof"))
}

fn clean_lookup_error(e: SourceError, message: &'static str, invalid: &'static str) -> SourceError {
    match e {
        SourceError::Http { status, .. } | SourceError::BroadcastRejected { status, .. } => {
            SourceError::Http {
                status,
                body: message.into(),
            }
        }
        SourceError::Transport(_) => SourceError::Transport(message.into()),
        SourceError::Invalid(_) => SourceError::Invalid(invalid.into()),
        other => other,
    }
}

/// Esplora forwards bitcoind's rejection, usually as
/// `sendrawtransaction RPC error: {"code":-26,"message":"..."}`.
pub fn parse_reject(body: &str) -> RpcError {
    let (code, reason) = reject_reason(body);
    rejection_rpc_error(code, reason)
}

// A single source can report an unknown refusal even when a peer accepts.
// Only the all-refused RPC response describes the outcome across explorers.
fn rejection_rpc_error(code: i32, reason: &str) -> RpcError {
    if reason == ALREADY_CONFIRMED_MESSAGE {
        return RpcError::new(RPC_VERIFY_ERROR, "missing inputs");
    }
    let message = if reason == "other" {
        "rejected by every explorer"
    } else {
        reason
    };
    RpcError::new(code, message)
}

pub(crate) fn broadcast_rejection(status: u16, body: &str) -> SourceError {
    let (code, reason) = if status == 400 {
        reject_reason(body)
    } else {
        (RPC_VERIFY_REJECTED, "other")
    };
    SourceError::BroadcastRejected {
        status,
        code,
        reason,
    }
}

fn reject_reason(body: &str) -> (i32, &'static str) {
    #[derive(serde::Deserialize)]
    struct Inner {
        message: String,
    }
    let text = body.trim();
    let json = text
        .strip_prefix("sendrawtransaction RPC error:")
        .unwrap_or(text)
        .trim();
    let inner = serde_json::from_str::<Inner>(json).ok();
    let message = inner.as_ref().map_or(text, |e| e.message.as_str());
    let lower = message.to_ascii_lowercase();
    match lower.as_str() {
        "txn-already-known" | "already known" => (RPC_VERIFY_REJECTED, "already known"),
        "txn-already-in-mempool" | "already in mempool" => {
            (RPC_VERIFY_REJECTED, "already in mempool")
        }
        "bad-txns-inputs-missingorspent" => (RPC_VERIFY_ERROR, "bad-txns-inputs-missingorspent"),
        "transaction outputs already in utxo set"
        | "transaction already in block chain"
        | "already in block chain"
        | "already-in-chain"
        | "txn-already-in-chain"
        | "txn-already-confirmed" => (RPC_VERIFY_ALREADY_IN_CHAIN, ALREADY_CONFIRMED_MESSAGE),
        s if s.contains("missingorspent")
            || s.contains("missing-inputs")
            || s.contains("missing inputs")
            || s.contains("already in block chain")
            || s.contains("already-in-chain") =>
        {
            (RPC_VERIFY_ERROR, "missing inputs")
        }
        s if s.contains("min relay fee not met") => (RPC_VERIFY_REJECTED, "min relay fee not met"),
        s if s.contains("mempool min fee not met") => {
            (RPC_VERIFY_REJECTED, "mempool min fee not met")
        }
        s if s.contains("insufficient fee") || s.contains("insufficient absolute fee") => {
            (RPC_VERIFY_REJECTED, "insufficient fee")
        }
        s if s.contains("txn-mempool-conflict") => (RPC_VERIFY_REJECTED, "txn-mempool-conflict"),
        s if s.contains("non-standard") || s.contains("nonstandard") => {
            (RPC_VERIFY_REJECTED, "non-standard")
        }
        _ => (RPC_VERIFY_REJECTED, "other"),
    }
}

fn most_common(errors: Vec<RpcError>) -> Option<RpcError> {
    let mut counts: BTreeMap<(i32, String), usize> = BTreeMap::new();
    for e in errors {
        *counts.entry((e.code, e.message)).or_default() += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|((code, message), _)| RpcError { code, message })
}

/// Serialize a header to hex (for `getblockheader` with verbose=false).
pub fn header_hex(h: &Header) -> String {
    serialize(h).to_lower_hex_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn descriptor_checksums_match_the_published_vectors() {
        // BIP 380.
        assert_eq!(descriptor_checksum("raw(deadbeef)"), "89f8spxm");
        assert_ne!(descriptor_checksum("raw(deedbeef)"), "89f8spxm");
        assert!(descriptor_checksum("raw(Ü)").is_empty());

        // Bitcoin Core's deriveaddresses help in src/rpc/output_script.cpp.
        let wpkh = "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)";
        assert_eq!(descriptor_checksum(wpkh), "cjjspncu");

        // rust-miniscript's src/descriptor/checksum.rs, from Core's descriptor_tests.cpp.
        let pkh = "pkh(tpubD6NzVbkrYhZ4XHndKkuB8FifXm8r5FQHwrN6oZuWCz13qb93rtgKvD4PQsqC4HP4yhV3tA2fqr2RbY5mNXfM7RxXUoeABoDtsFUq2zJq6YK/44'/1'/0'/0/*)";
        assert_eq!(descriptor_checksum(pkh), "lasegmfs");
    }

    #[test]
    fn historical_fee_summaries_cannot_evict_the_tip_window() {
        let blocks = crate::demo::fakes::build_chain(12, 1);
        let headers: Vec<_> = blocks[1..].iter().map(|block| block.header).collect();
        let mut chain = HeaderChain::new(Network::Regtest, 0, blocks[0].header);
        chain
            .connect(&headers, u64::from(headers.last().unwrap().time))
            .unwrap();
        let mut cache = FeeSummaries::default();
        for block in &blocks[1..] {
            cache.insert(
                block.block_hash(),
                fees::BlockSummary::from_block(block),
                &chain,
            );
        }
        for nonce in 0..4096 {
            let mut old = blocks[0].header;
            old.nonce = nonce;
            cache.insert(old.block_hash(), None, &chain);
        }
        assert_eq!(cache.map.len(), 4096);
        assert!(
            blocks[1..]
                .iter()
                .all(|block| cache.map.contains_key(&block.block_hash()))
        );
        assert_eq!(chain.tip_height(), fees::BAND_HEIGHTS);
    }

    use super::*;
    use crate::proof::verify_block_for;

    #[cfg(feature = "server")]
    thread_local! {
        pub(super) static DISQUALIFY_AFTER_ANSWER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static INPUT_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn a_body_confirms_a_batch_and_retires_replacements_with_linear_decodes() {
        use crate::demo::fakes::{
            FakeSource, REGTEST_BITS, build_chain, mine, spend, started_node, tx_hex,
        };

        let mut blocks = build_chain(32, 1);
        let sources = ["alice", "bob"].map(|name| FakeSource::honest(name, &blocks));
        let (node, clock) = started_node(&sources, &blocks).await;
        let original = spend(&blocks[1].txdata[0], 0, 4000, 8);
        let child = spend(&original, 0, 3000, 9);
        for tx in [&original, &child] {
            node.broadcast(&tx_hex(tx)).await.unwrap();
        }
        let mined: Vec<_> = blocks[1..]
            .iter()
            .map(|b| spend(&b.txdata[0], 0, 3000, 8))
            .collect();
        for tx in &mined {
            node.broadcast(&tx_hex(tx)).await.unwrap();
        }
        assert_eq!(node.our_mempool().len(), 32);
        blocks.push(mine(&blocks[32].header, 33, mined, 1, REGTEST_BITS));
        for source in &sources {
            source.set_chain(&blocks);
        }
        node.poll_round().await;
        let hash = blocks[33].block_hash();
        INPUT_DECODES.set(0);
        node.get_block(hash).await.unwrap();
        let decodes = INPUT_DECODES.take();
        assert!(decodes <= 34, "{decodes} input decodes for 34 watches");
        assert!(node.our_mempool().is_empty());
        {
            let pending = lock(&node.pending);
            assert_eq!(pending.len(), 32);
            assert!(pending.values().all(|p| p.confirmation == Some(hash)));
            let retired = lock(&node.replaced_broadcasts);
            assert!(retired.contains_key(&original.compute_txid()));
            assert!(retired.contains_key(&child.compute_txid()));
        }
        clock.advance(BROADCAST_RECHECK_SECS);
        node.recheck_broadcasts().await;
        for source in &sources {
            assert_eq!(source.with(|s| (s.status_calls, s.received.len())), (0, 34));
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn hybrid_checks_eligibility_in_configured_order() {
        use crate::demo::fakes::{FakeSource, build_chain, spend, started_node, tx_hex};

        for enabled in [false, true] {
            let blocks = build_chain(2, 1);
            let a = FakeSource::honest("alice", &blocks);
            let b = FakeSource::honest("bob", &blocks);
            let (node, _) = started_node(&[a.clone(), b.clone()], &blocks).await;
            if enabled {
                node.enable_broadcast_drains(tokio::runtime::Handle::current());
            }
            a.with(|s| s.request_delay = Some(Duration::from_secs(4)));
            b.with(|s| s.reject_body = Some("txn-already-confirmed".into()));
            let tx = spend(&blocks[1].txdata[0], 0, 4000, 8);
            DISQUALIFY_AFTER_ANSWER.set(true);
            assert_eq!(
                node.broadcast(&tx_hex(&tx)).await.unwrap(),
                tx.compute_txid()
            );
            assert!(node.alarms().contains_key("source-bad:alice"));
        }
    }

    #[cfg(all(feature = "server", feature = "signet-check"))]
    #[tokio::test(start_paused = true)]
    async fn a_list_held_up_by_our_own_budget_isnt_held_against_the_source() {
        use crate::demo::fakes::{FakeSource, build_chain};

        let blocks = build_chain(1300, 1);
        let top = blocks.len() - 1;
        let s = FakeSource::honest("bulk", &blocks);
        s.with(|st| st.bulk_page = Some(10));
        let witness = FakeSource::honest("witness", &blocks);
        witness.with(|st| st.tip_only = true);
        // One request every 10 s at most, no burst.
        let mut cfg = crate::demo::fakes::settings(Some((top as u32, blocks[top].block_hash())));
        cfg.electrum_headers_from = Some(0);
        cfg.requests_per_sec = 0.1;
        cfg.burst = 1.0;
        let clock = ManualClock::new(u64::from(blocks[top].header.time) + 60);
        let sources: Vec<Arc<dyn Source>> = vec![s.clone(), witness];
        let node = Node::new(cfg, sources, Arc::new(clock));
        node.start().await.expect("start");
        node.tick().await;
        let walked = || node.with_chain(|c| c.walked_len());
        let lists = || s.with(|st| st.bulk_calls);
        let (before, sent) = (walked(), lists());
        assert!(before > 0 && sent > 0);
        // Other lookups have booked the source's budget 50 s ahead, past
        // the wallet walk's 30 s round: the list is never sent.
        {
            let mut st = lock(&node.sources[0].state);
            let now = Instant::now();
            for _ in 0..5 {
                st.bucket.take(now);
            }
        }
        node.walk_back_deep(WALK_BACK_PER_TICK).await;
        assert_eq!((walked(), lists()), (before, sent));
        // Our own wait isn't the source being slow: once the budget has
        // room again, it's asked for lists again.
        tokio::time::advance(Duration::from_secs(60)).await;
        node.walk_back_deep(WALK_BACK_PER_TICK).await;
        assert!(lists() > sent, "no list asked for after our own wait");
        assert!(walked() > before);
    }

    fn settings(network: Network) -> Settings {
        Settings {
            network,
            checkpoint: Some((0, bitcoin::constants::genesis_block(network).block_hash())),
            electrum_headers_from: None,
            fee_ceiling_sat_vb: 1000.0,
            requests_per_sec: 2.0,
            burst: 10.0,
            jitter: || 0.0,
        }
    }

    fn genesis_raw(network: Network) -> (Vec<u8>, BlockHash) {
        let g = bitcoin::constants::genesis_block(network);
        (serialize(&g), g.block_hash())
    }

    /// The browser build (`--no-default-features`) has no signet checker:
    /// every signet block is refused and a node won't start on signet.
    /// Regtest, which the demo uses, is unaffected.
    #[cfg(not(feature = "signet-check"))]
    #[test]
    fn without_the_signet_check_feature_signet_is_refused() {
        use crate::proof::ProofError;
        use crate::signet::SignetError;

        let (raw, hash) = genesis_raw(Network::Signet);
        assert_eq!(
            verify_block_for(Network::Signet, &raw, hash).unwrap_err(),
            ProofError::BadSignetSignature(SignetError::NotBuilt)
        );
        let node = Node::new(
            settings(Network::Signet),
            Vec::new(),
            Arc::new(ManualClock::new(0)),
        );
        let err = futures::executor::block_on(node.start()).unwrap_err();
        assert!(err.contains("signet-check"), "{err}");
        futures::executor::block_on(node.tick());
        assert!(!node.is_ready());
        assert_eq!(
            node.alarms()["signet-check-missing"].level,
            AlarmLevel::Critical
        );

        let (raw, hash) = genesis_raw(Network::Regtest);
        assert!(verify_block_for(Network::Regtest, &raw, hash).is_ok());
        let node = Node::new(
            settings(Network::Regtest),
            Vec::new(),
            Arc::new(ManualClock::new(0)),
        );
        futures::executor::block_on(node.start()).expect("regtest starts");
        assert!(node.is_ready());
    }

    /// The counterpart: with the checker built in (the real program),
    /// signet starts and its genesis block passes.
    #[cfg(feature = "signet-check")]
    #[tokio::test]
    async fn with_the_signet_check_feature_signet_runs() {
        let (raw, hash) = genesis_raw(Network::Signet);
        assert!(verify_block_for(Network::Signet, &raw, hash).is_ok());
        let node = Node::new(
            settings(Network::Signet),
            Vec::new(),
            Arc::new(ManualClock::new(0)),
        );
        node.start().await.expect("signet starts");
        assert!(node.is_ready());
        assert!(!node.alarms().contains_key("signet-check-missing"));
    }
}
