//! Two complete script indexes nominate a baseline, verified against
//! transaction bytes, prevouts and block positions. Subsequent verified
//! blocks extend it locally. Recognizing spends by outpoint assumes that
//! the baseline contained every wallet coin. A rotating full lookup
//! cross-checks this assumption.
use super::electrum::{ProofCheck, Spare};
use super::*;
use crate::electrum::MEMPOOL_POLL;
use crate::source::{HistoryItem, MAX_MEMPOOL_TXIDS_BODY};
use bitcoin::hashes::{Hash, sha256};
use std::collections::HashSet;
use std::fmt::Write;

const PAGE: usize = 25;
const PAGES: usize = 200;
const MEMPOOL: usize = 50;
const EXTERNAL_PARENTS: usize = 100;
const OMISSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const SCRIPT_ENTRY_LIMIT: usize = 5_000;
const HISTORY_BYTES: usize = 64 * 1024 * 1024;
const UNPINNED_SCRIPTS: usize = 5000;
const TTL: Duration = Duration::from_secs(60);
const POLL_WAIT: Duration = Duration::from_secs(20);
const LIST_GRACE: Duration = Duration::from_secs(2);
const TIMER_FETCHES: usize = 20;
const SECOND_LOOK_INTERVALS: u32 = 3;
// A mempool backlog that this many tips of byte fetches cannot clear is not
// worth an id list at every tip.
const BACKLOG_TIPS: usize = 6;
// A compact JSON list uses 67 bytes per quoted id, plus one for the brackets.
const MAX_POOL_IDS: usize = (MAX_MEMPOOL_TXIDS_BODY - 1) / 67;
const MAX_POOL_TOUCHES: usize = 2 * UNPINNED_SCRIPTS;
const OUTPOINT_BYTES: usize = size_of::<(OutPoint, ScriptHash)>();

type ScriptHash = [u8; 32];
type Mark = (u32, BlockHash);

fn too_long() -> RpcError {
    RpcError::new(1, "address history too long")
}

fn unavailable() -> RpcError {
    RpcError::new(1, "address history could not be verified")
}

pub(super) fn need_explorers() -> RpcError {
    RpcError::new(1, "not enough explorers answered for this address yet")
}

#[derive(Debug)]
struct Entry {
    txid: Txid,
    height: i64,
    pos: Option<u32>,
    fee: u64,
}

impl Entry {
    fn json(&self) -> Value {
        let mut row = json!({"tx_hash":self.txid.to_string(),"height":self.height});
        if self.pos.is_none() {
            row["fee"] = json!(self.fee);
        }
        row
    }
}

#[derive(Debug)]
struct Coin {
    out: OutPoint,
    value: u64,
    height: u32,
    pos: Option<u32>,
}

#[derive(Debug, Default)]
struct HistoryData {
    status: Option<String>,
    entries: Vec<Entry>,
    coins: Vec<Coin>,
    deep_headers: BTreeMap<u32, BlockHash>,
    confirmed: i64,
    unconfirmed: i64,
}

/// Cheaply cloned cache snapshot. All wallet methods observe the same sorted entries.
#[derive(Clone, Debug)]
pub struct History(Arc<HistoryData>);

impl HistoryData {
    fn finish(mut self) -> History {
        self.entries.sort_by_cached_key(|e| match e.pos {
            Some(pos) => (false, e.height, pos, String::new()),
            None => (true, -e.height, 0, e.txid.to_string()),
        });
        self.coins.sort_by_cached_key(|c| {
            (
                c.pos.is_none(),
                c.height,
                c.pos,
                c.pos.is_none().then(|| c.out.txid.to_string()),
                c.out.vout,
            )
        });
        if !self.entries.is_empty() {
            let mut data = String::new();
            for e in &self.entries {
                write!(data, "{}:{}:", e.txid, e.height).expect("write to string");
            }
            self.status = Some(sha256::Hash::hash(data.as_bytes()).to_string());
        }
        History(Arc::new(self))
    }

    // A walk back from the checkpoint can disprove a cross-checked header
    // even while the best tip stays still.
    fn deep_headers_current(&self, node: &Node) -> bool {
        self.deep_headers.iter().all(|(&height, &hash)| {
            node.electrum_hash_at(height)
                .is_none_or(|known| known == hash)
                && !node.impossible_below_checkpoint(height, &hash)
        })
    }
}

impl History {
    pub fn history(&self) -> Value {
        Value::Array(self.0.entries.iter().map(Entry::json).collect())
    }
    pub fn mempool(&self) -> Value {
        Value::Array(
            self.0
                .entries
                .iter()
                .filter(|e| e.pos.is_none())
                .map(Entry::json)
                .collect(),
        )
    }
    pub fn status(&self) -> Option<String> {
        self.0.status.clone()
    }
    pub fn balance(&self) -> Value {
        json!({"confirmed":self.0.confirmed,"unconfirmed":self.0.unconfirmed})
    }
    pub fn unspent(&self) -> Value {
        Value::Array(
            self.0
                .coins
                .iter()
                .map(|coin| {
                    json!({
                        "tx_hash": coin.out.txid.to_string(),
                        "tx_pos": coin.out.vout,
                        "value": coin.value,
                        "height": coin.height,
                    })
                })
                .collect(),
        )
    }
}

struct Cached {
    at: Instant,
    tip: BlockHash,
    voters: Vec<usize>,
    mempool_sources: BTreeSet<usize>,
    history: History,
}

#[derive(Clone, Copy)]
struct Confirmation {
    hash: BlockHash,
    height: u32,
    pos: u32,
    first_seen: Instant,
}

/// Script-specific facts authenticated by transaction bytes. Wallet inputs retain
/// their parent's txid, output index and value even after the raw bytes are evicted.
#[derive(Clone, Default)]
struct KnownTx {
    confirmation: Option<Confirmation>,
    outputs: Box<[(u32, u64)]>,
    spent: Arc<[OutPoint]>,
    wallet_inputs: Box<[(OutPoint, u64)]>,
    needs_prevouts: bool,
}

impl KnownTx {
    fn bytes(&self) -> usize {
        size_of::<(Txid, Arc<Self>)>()
            + size_of::<Self>()
            + 2 * size_of::<usize>()
            + size_of_val(&*self.outputs)
            + size_of_val(&*self.spent)
            + size_of_val(&*self.wallet_inputs)
    }

    fn wallet_output(&self, vout: u32) -> Option<u64> {
        let i = self.outputs.binary_search_by_key(&vout, |&(n, _)| n).ok()?;
        Some(self.outputs[i].1)
    }

    fn check_parent_limit(&self, listed: impl Fn(&Txid) -> bool) -> Result<(), RpcError> {
        let mut external = HashSet::new();
        for out in self.spent.iter() {
            if !listed(&out.txid) && external.insert(out.txid) && external.len() > EXTERNAL_PARENTS
            {
                return Err(too_long());
            }
        }
        Ok(())
    }
}

type Remembered = HashMap<Txid, Arc<KnownTx>>;

#[derive(Default)]
struct WalletMatch {
    outputs: Vec<(u32, u64)>,
    inputs: Vec<(OutPoint, u64)>,
}

impl WalletMatch {
    fn facts(
        self,
        tx: &Transaction,
        confirmation: Option<Confirmation>,
        spent: Arc<[OutPoint]>,
    ) -> KnownTx {
        KnownTx {
            confirmation,
            outputs: self.outputs.into(),
            spent,
            wallet_inputs: self.inputs.into(),
            // A later full lookup must still check every other parent.
            needs_prevouts: !tx.is_coinbase(),
        }
    }
}

fn spent_outputs(tx: &Transaction) -> Arc<[OutPoint]> {
    tx.input
        .iter()
        .map(|i| i.previous_output)
        .filter(|o| !o.is_null())
        .collect()
}

fn wallet_matches(
    tx: &Transaction,
    watches: impl Fn(&ScriptHash) -> bool,
    owner: impl Fn(OutPoint) -> Option<(ScriptHash, u64)>,
) -> HashMap<ScriptHash, WalletMatch> {
    let mut hits = HashMap::<ScriptHash, WalletMatch>::new();
    for (n, o) in tx.output.iter().enumerate() {
        let sh = sha256::Hash::hash(o.script_pubkey.as_bytes()).to_byte_array();
        if watches(&sh) {
            hits.entry(sh)
                .or_default()
                .outputs
                .push((n as u32, o.value.to_sat()));
        }
    }
    for i in &tx.input {
        let out = i.previous_output;
        if !out.is_null()
            && let Some((sh, value)) = owner(out)
        {
            hits.entry(sh).or_default().inputs.push((out, value));
        }
    }
    hits
}

struct ScannedTx {
    id: Txid,
    tx: Arc<Transaction>,
    position: Confirmation,
    hits: HashMap<ScriptHash, WalletMatch>,
}

impl ScannedTx {
    fn scan(
        tx: Transaction,
        block: Mark,
        pos: usize,
        watches: impl Fn(&ScriptHash) -> bool,
        owner: impl Fn(OutPoint) -> Option<(ScriptHash, u64)>,
    ) -> Self {
        Self {
            id: tx.compute_txid(),
            hits: wallet_matches(&tx, watches, owner),
            tx: Arc::new(tx),
            position: Confirmation {
                height: block.0,
                hash: block.1,
                pos: pos as u32,
                first_seen: Instant::now(),
            },
        }
    }

    fn cache(&self, cache: &mut Cache) -> Confirmation {
        cache.cache_mined_tx(self.id, self.tx.clone(), self.position.hash);
        cache.confirm(self.id, self.position)
    }
}

struct Script {
    // Admission only. Chain maintenance and warnings never wait for a lookup.
    lookup: Arc<tokio::sync::Semaphore>,
    remembered: Remembered,
    // Complete, proven confirmed history through this block. A failed or
    // cancelled full lookup must never leave a partial baseline eligible.
    scanned_to: Option<Mark>,
    bytes: usize,
    too_long: bool,
    pins: usize,
    subscriptions: usize,
    status: Option<String>,
    revision: u64,
    changed_at: u64,
    retry_at: Option<Instant>,
    last_second_look: Option<Instant>,
    last_used: u64,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            lookup: Arc::new(tokio::sync::Semaphore::new(1)),
            remembered: HashMap::new(),
            scanned_to: None,
            bytes: 0,
            too_long: false,
            pins: 0,
            subscriptions: 0,
            status: None,
            revision: 0,
            changed_at: 0,
            retry_at: None,
            last_second_look: None,
            last_used: 0,
        }
    }
}

impl Script {
    fn retry_due(&self, now: Instant) -> bool {
        self.retry_at.is_some_and(|at| now >= at)
    }

    fn next_second_look(&self) -> Option<Instant> {
        self.last_second_look
            .map(|last| last + SECOND_LOOK_INTERVALS * MEMPOOL_POLL)
    }

    fn queue_look(&mut self, changes: &mut u64, now: Instant, first: bool) {
        if !first {
            self.last_second_look = Some(now);
        }
        self.retry_at = Some(now + SECOND_LOOK_INTERVALS * MEMPOOL_POLL);
        self.revise(changes, true);
    }

    // An old answer can become unusable before the next look is due.
    fn revise(&mut self, changes: &mut u64, notify: bool) {
        *changes += 1;
        self.revision = *changes;
        if notify {
            self.changed_at = self.revision;
        }
    }
}

/// A live subscription or lookup keeps the script out of the eviction queue.
pub(crate) struct HistoryPin {
    cache: Arc<Mutex<Cache>>,
    sh: [u8; 32],
    subscription: bool,
    lookup: Arc<tokio::sync::Semaphore>,
}

impl Drop for HistoryPin {
    fn drop(&mut self) {
        let mut cache = lock(&self.cache);
        let script = cache.scripts.get_mut(&self.sh).expect("pinned script");
        script.pins -= 1;
        script.subscriptions -= usize::from(self.subscription);
        if script.pins == 0 {
            let last_used = script.last_used;
            cache.idle.insert((last_used, self.sh));
            if cache.idle.len() > UNPINNED_SCRIPTS {
                cache.evict_idle();
            }
        }
    }
}

struct Verified {
    tx: Arc<Transaction>,
    size: usize,
    confirmation: Option<Confirmation>,
    checked_pending: Option<BlockHash>,
    mined_bytes: Option<BlockHash>,
    branch: Option<(BlockHash, Box<[bitcoin::TxMerkleNode]>)>,
    used: u64,
}

#[derive(Default)]
struct VerifiedCache {
    txs: HashMap<Txid, Verified>,
    order: BTreeSet<(u64, Txid)>,
    clock: u64,
    bytes: usize,
}

impl VerifiedCache {
    fn get(&mut self, id: Txid) -> Option<(Arc<Transaction>, Option<Confirmation>)> {
        let entry = self.txs.get_mut(&id)?;
        self.order.remove(&(entry.used, id));
        self.clock += 1;
        entry.used = self.clock;
        self.order.insert((self.clock, id));
        Some((entry.tx.clone(), entry.confirmation))
    }

    fn insert_new(&mut self, id: Txid, tx: Arc<Transaction>, size: usize) {
        self.clock += 1;
        self.bytes += size;
        self.order.insert((self.clock, id));
        self.txs.insert(
            id,
            Verified {
                tx,
                size,
                confirmation: None,
                checked_pending: None,
                mined_bytes: None,
                branch: None,
                used: self.clock,
            },
        );
        if self.txs.len() > 20_000 {
            self.evict();
        }
    }

    fn evict(&mut self) {
        let (_, oldest) = self.order.pop_first().expect("nonempty cache");
        self.bytes -= self.txs.remove(&oldest).expect("cache order").size;
    }
}

#[derive(Clone)]
struct PoolList {
    version: u64,
    // None when only earlier observations survived this round.
    received: Option<Instant>,
    ids: BTreeMap<Txid, Instant>,
}

struct Pool {
    tip: BlockHash,
    at: Instant,
    // Last positive observation per voter and id. New lists take priority
    // over older nominations within the same MAX_POOL_IDS allowance.
    lists: BTreeMap<usize, PoolList>,
    // Empty sets are checked negatives. Recheck the bytes against the live
    // wallet index next time, since a script or a coin may have been added.
    touches: HashMap<Txid, HashSet<ScriptHash>>,
}

impl Pool {
    fn current_voters(&self) -> impl Iterator<Item = usize> + '_ {
        self.lists
            .iter()
            .filter_map(|(&i, list)| list.received.map(|_| i))
    }

    fn retain_voters(&mut self, node: &Node) {
        let eligible = node.history_versions(self.tip);
        self.lists
            .retain(|&i, list| eligible[i] == Some(list.version));
    }

    fn include_recent_votes(&mut self, old: &Pool) {
        let now = Instant::now();
        for (&i, earlier) in &old.lists {
            let list = self.lists.entry(i).or_insert_with(|| PoolList {
                version: earlier.version,
                received: None,
                ids: BTreeMap::new(),
            });
            if list.version != earlier.version {
                continue;
            }
            for (&id, &seen) in &earlier.ids {
                if list.ids.len() == MAX_POOL_IDS {
                    break;
                }
                if now.saturating_duration_since(seen) <= 2 * MEMPOOL_POLL {
                    list.ids.entry(id).or_insert(seen);
                }
            }
        }
    }

    // Combine votes after collecting the lists. Waiting for byte tokens
    // doesn't move the window, but a voter may still be lost.
    fn vouched(&self, id: &Txid) -> bool {
        let mut current = false;
        let mut count = 0;
        for list in self.lists.values() {
            if let Some(&seen) = list.ids.get(id) {
                count += 1;
                current |= list.received == Some(seen);
            }
        }
        current && count >= MIN_AGREEING
    }

    fn fresh_quorum(&self, id: &Txid) -> bool {
        self.lists
            .values()
            .filter(|list| {
                list.received
                    .is_some_and(|at| list.ids.get(id) == Some(&at))
            })
            .take(MIN_AGREEING)
            .count()
            == MIN_AGREEING
    }
}

struct Poll {
    pool: Pool,
    transactions: Vec<(Txid, Arc<Transaction>)>,
    reused: bool,
}

#[derive(Clone, Copy)]
enum PollFor {
    Tip { fast: usize },
    Timer,
}

enum NoPoll {
    Backoff,
    Incomplete,
}

#[derive(Default)]
pub(super) struct Cache {
    scripts: HashMap<[u8; 32], Script>,
    outpoints: HashMap<OutPoint, ScriptHash>,
    gate: Arc<tokio::sync::Mutex<()>>,
    last_pass: Option<BlockHash>,
    polled: Option<BlockHash>,
    last_poll: Option<Instant>,
    backlog: usize,
    timer_backlog: usize,
    changes: u64,
    ancestors: Vec<Mark>,
    cursor: Option<ScriptHash>,
    pool: Option<Pool>,
    idle: BTreeSet<(u64, [u8; 32])>,
    clock: u64,
    verified: VerifiedCache,
    remembered_bytes: usize,
    negative_claims: HashMap<(usize, Txid), Instant>,
    map: HashMap<[u8; 32], Cached>,
}

#[derive(Default)]
pub(super) struct OmissionAlarms(HashMap<String, (Instant, Alarm)>);

impl OmissionAlarms {
    fn record_omission(&mut self, name: &str, now: u64) {
        let (last, alarm) = self
            .0
            .entry(format!("history-omission:{name}"))
            .or_insert_with(|| {
                (
                    Instant::now(),
                    Alarm {
                        since: now,
                        level: AlarmLevel::Warning,
                        message: format!("{name} omitted a confirmed transaction"),
                    },
                )
            });
        if last.elapsed() >= OMISSION_TTL {
            alarm.since = now;
        }
        *last = Instant::now();
    }

    pub(super) fn omission_alarms(&self, alarms: &mut BTreeMap<String, Alarm>) {
        for (code, (last, alarm)) in &self.0 {
            if last.elapsed() < OMISSION_TTL {
                alarms.insert(code.clone(), alarm.clone());
            }
        }
    }
}

impl Cache {
    fn evict_idle(&mut self) {
        let (_, oldest) = self.idle.pop_first().expect("idle script");
        self.retain(oldest, |_| false);
        self.scripts.remove(&oldest);
        self.map.remove(&oldest);
    }

    // The least recently used idle script goes first. Active subscriptions
    // retain their evidence. Verified bytes can always be fetched again.
    fn make_room(&mut self, extra: usize) -> bool {
        while self.remembered_bytes + self.verified.bytes + extra > HISTORY_BYTES {
            if !self.idle.is_empty() {
                self.evict_idle();
            } else if !self.verified.txs.is_empty() {
                self.verified.evict();
            } else {
                return false;
            }
        }
        true
    }

    fn cache_tx(&mut self, id: Txid, tx: Arc<Transaction>) {
        if self.verified.get(id).is_some() {
            return;
        }
        // Include the decoded input/output arrays and indexes in addition to
        // serialized bytes (scripts and witnesses can dominate that size).
        let size = tx.total_size()
            + size_of::<Transaction>()
            + size_of::<(Txid, Verified)>()
            + size_of::<(u64, Txid)>()
            + tx.input.capacity() * size_of::<bitcoin::TxIn>()
            + tx.output.capacity() * size_of::<bitcoin::TxOut>();
        if self.make_room(size) {
            self.verified.insert_new(id, tx, size);
        }
    }

    fn cache_mined_tx(&mut self, id: Txid, tx: Arc<Transaction>, hash: BlockHash) {
        if let Some(old) = self.verified.txs.get(&id)
            && *old.tx != *tx
        {
            let old = self.verified.txs.remove(&id).expect("cached transaction");
            self.verified.order.remove(&(old.used, id));
            self.verified.bytes -= old.size;
        }
        self.cache_tx(id, tx);
        if let Some(entry) = self.verified.txs.get_mut(&id) {
            entry.mined_bytes = Some(hash);
        }
    }

    fn confirm(&mut self, id: Txid, mut c: Confirmation) -> Confirmation {
        if let Some(entry) = self.verified.txs.get_mut(&id) {
            if let Some(prior) = entry.confirmation
                && prior.hash == c.hash
            {
                c.first_seen = c.first_seen.min(prior.first_seen);
            }
            entry.confirmation = Some(c);
            entry.checked_pending = None;
        }
        c
    }

    fn keep_branch(&mut self, id: Txid, c: Confirmation, branch: Vec<bitcoin::TxMerkleNode>) {
        let size = size_of_val(branch.as_slice());
        let Some(entry) = self.verified.txs.get(&id) else {
            return;
        };
        let old = entry.branch.as_ref().map_or(0, |(_, b)| size_of_val(&**b));
        if self.make_room(size.saturating_sub(old))
            && let Some(entry) = self.verified.txs.get_mut(&id)
        {
            self.verified.bytes = self.verified.bytes - old + size;
            entry.size = entry.size - old + size;
            entry.branch = Some((c.hash, branch.into_boxed_slice()));
        }
    }

    fn remember(&mut self, sh: ScriptHash, id: Txid, known: Arc<KnownTx>) -> Result<(), RpcError> {
        let script = self.scripts.get_mut(&sh).expect("cached script");
        let old = script.remembered.get(&id).map_or(0, |tx| tx.bytes());
        let spend = !known.wallet_inputs.is_empty();
        if old == 0 && script.remembered.len() >= SCRIPT_ENTRY_LIMIT {
            script.scanned_to = None;
            script.too_long = true;
            if !spend {
                return Err(too_long());
            }
        }
        // The txid commits to all outputs. Replacing a position or filling in
        // prevouts cannot add a second copy of the same coin to the index.
        let mut size = known.bytes();
        if old == 0 {
            size += OUTPOINT_BYTES
                * known
                    .outputs
                    .iter()
                    .filter(|&&(vout, _)| !self.outpoints.contains_key(&OutPoint::new(id, vout)))
                    .count();
        }
        // A node-wide scan may be updating an idle script. Don't evict it
        // while making room, or change its position in the LRU.
        let key = (script.last_used, sh);
        let idle = self.idle.remove(&key);
        let fits = size <= old || self.make_room(size - old);
        if idle {
            self.idle.insert(key);
        }
        let script = self.scripts.get_mut(&sh).expect("cached script");
        if !fits {
            script.scanned_to = None;
            if old == 0 && !spend {
                return Err(electrum::busy());
            }
            warn!(
                bytes = self.remembered_bytes + size - old,
                "retaining wallet evidence above the history memory budget"
            );
        }
        if old == 0 {
            for &(vout, _) in &known.outputs {
                self.outpoints.entry(OutPoint::new(id, vout)).or_insert(sh);
            }
        }
        script.remembered.insert(id, known);
        script.bytes = script.bytes - old + size;
        self.remembered_bytes = self.remembered_bytes - old + size;
        Ok(())
    }

    fn retain(&mut self, sh: ScriptHash, keep: impl Fn(&Txid) -> bool) {
        let script = self.scripts.get_mut(&sh).expect("cached script");
        let before = script.remembered.len();
        script.remembered.retain(|id, known| {
            if keep(id) {
                return true;
            }
            script.scanned_to = None;
            let mut size = known.bytes();
            for &(vout, _) in &known.outputs {
                let out = OutPoint::new(*id, vout);
                if self.outpoints.get(&out) == Some(&sh) {
                    self.outpoints.remove(&out);
                    size += OUTPOINT_BYTES;
                }
            }
            script.bytes -= size;
            self.remembered_bytes -= size;
            false
        });
        if script.remembered.len() < before {
            script.remembered.shrink_to_fit();
        }
    }

    fn remember_confirmed(&mut self, sh: ScriptHash, details: &Remembered) -> Result<(), RpcError> {
        // Release displaced and unvouched entries before counting replacements.
        self.retain(sh, |id| details.contains_key(id));
        for (&id, known) in details {
            if known.confirmation.is_some()
                && !self.scripts[&sh]
                    .remembered
                    .get(&id)
                    .is_some_and(|old| Arc::ptr_eq(old, known))
            {
                self.remember(sh, id, known.clone())?;
            }
        }
        if self.scripts[&sh].too_long {
            return Err(too_long());
        }
        Ok(())
    }

    // All chain-dependent arguments are snapshots. Looking up a cached wallet
    // answer under this mutex cannot call back into the node.
    fn hit(
        &self,
        sh: [u8; 32],
        tip: BlockHash,
        eligible: &[bool],
    ) -> Result<Option<History>, RpcError> {
        if self.scripts[&sh].too_long {
            return Err(too_long());
        }
        Ok(self
            .map
            .get(&sh)
            .filter(|hit| {
                hit.tip == tip
                    && hit.at.elapsed() < TTL
                    && hit.mempool_sources.iter().all(|&i| eligible[i])
                    && hit.voters.iter().filter(|&&i| eligible[i]).count() >= MIN_AGREEING
            })
            .map(|hit| hit.history.clone()))
    }

    fn insert(&mut self, sh: ScriptHash, entry: Cached) {
        if entry.history.0.deep_headers.is_empty() {
            Self::store_answers(&mut self.map, &self.scripts, entry.tip, [(sh, entry)]);
        }
    }

    // Prune and sum once for the whole block, not once per address.
    fn store_answers(
        map: &mut HashMap<ScriptHash, Cached>,
        scripts: &HashMap<ScriptHash, Script>,
        tip: BlockHash,
        answers: impl IntoIterator<Item = (ScriptHash, Cached)>,
    ) {
        // Opening a large wallet can take longer than TTL. Keep its early
        // snapshots within the same size limits so a good poll can renew
        // them. hit() still refuses expired answers until that happens.
        map.retain(|sh, c| c.tip == tip && (c.at.elapsed() < TTL || scripts[sh].subscriptions > 0));
        let rows = |c: &Cached| c.history.0.entries.len() + c.history.0.coins.len();
        let mut total: usize = map.values().map(rows).sum();
        for (sh, entry) in answers {
            if let Some(old) = map.remove(&sh) {
                total -= rows(&old);
            }
            if map.len() >= UNPINNED_SCRIPTS {
                if scripts[&sh].pins == 0 {
                    continue;
                }
                if let Some(&idle) = map.keys().find(|key| scripts[*key].subscriptions == 0) {
                    total -= rows(&map.remove(&idle).expect("cached answer"));
                }
            }
            if map.len() >= UNPINNED_SCRIPTS || total + rows(&entry) > 100_000 {
                if scripts[&sh].subscriptions == 0 {
                    continue;
                }
                map.clear();
                total = 0;
            }
            total += rows(&entry);
            map.insert(sh, entry);
        }
    }
}

#[derive(Default)]
struct Listing {
    entries: HashMap<Txid, HistoryItem>,
    complete: bool,
    more: bool,
    cursor: Option<Txid>,
}

fn list_error(e: SourceError) -> SourceError {
    clean_lookup_error(
        e,
        "address history request failed",
        "invalid address history",
    )
}

impl Listing {
    fn chain_page(&mut self, rows: Option<Vec<HistoryItem>>) {
        self.more = false;
        if let Some(rows) = rows
            && rows.len() <= PAGE
            && rows.iter().all(|r| r.confirmed)
        {
            self.cursor = rows.last().map(|r| r.txid);
            let full = rows.len() == PAGE;
            for row in rows {
                if self
                    .entries
                    .insert(row.txid, row)
                    .is_some_and(|old| old.confirmed)
                {
                    self.complete = false;
                    return;
                }
            }
            self.more = full;
        } else {
            self.complete = false;
        }
    }

    fn unique_cap(i: usize, lists: &[(usize, Listing)], node: &Node) -> usize {
        PAGE + lists
            .iter()
            .filter(|(j, l)| *j != i && l.complete && !l.more && node.history_voter(*j))
            .map(|(_, l)| l.entries.len())
            .max()
            .unwrap_or(0)
    }

    fn within_cap(&self, i: usize, lists: &[(usize, Listing)], node: &Node) -> bool {
        let cap = Self::unique_cap(i, lists, node);
        self.entries.len() <= cap
            || self
                .entries
                .keys()
                .filter(|id| {
                    !lists
                        .iter()
                        .any(|(j, l)| *j != i && l.entries.contains_key(*id))
                })
                .take(cap + 1)
                .count()
                <= cap
    }
}

async fn listings(
    node: &Node,
    spare: &Spare<'_>,
    sh: [u8; 32],
) -> Result<Vec<(usize, Listing)>, RpcError> {
    // Each source advances independently. Keep already received rows even when
    // the quorum lets us drop its next request mid-flight.
    #[derive(Clone, Copy)]
    enum Request {
        Mempool,
        Chain { after: Option<Txid>, page: usize },
    }
    let read = |slot: usize, i: usize, request: Request| async move {
        let reply = spare
            .call_next(&mut vec![i], |s| async move {
                match request {
                    Request::Mempool => s.scripthash_mempool_txs(sh).await,
                    Request::Chain { after, .. } => s.scripthash_chain_txs(sh, after).await,
                }
                .map_err(list_error)
            })
            .await;
        (slot, request, reply)
    };
    let mut lists = Vec::new();
    let mut requests = FuturesUnordered::new();
    for i in node.usable_list() {
        requests.push(read(lists.len(), i, Request::Mempool));
        lists.push((
            i,
            Listing {
                more: true,
                ..Default::default()
            },
        ));
    }
    // Poll all currently ready replies together, then decide whether another
    // page is needed. Dropping the stream cancels every outstanding read.
    while let Some(replies) = requests
        .by_ref()
        .ready_chunks(lists.len().max(1))
        .next()
        .await
    {
        let mut next_pages = Vec::new();
        for (slot, request, reply) in replies {
            let rows = reply?.and_then(|(_, r)| r.ok());
            let list = &mut lists[slot].1;
            let page = match request {
                Request::Mempool => {
                    if let Some(rows) = rows
                        && rows.len() <= MEMPOOL
                        && rows.iter().all(|r| !r.confirmed)
                    {
                        list.complete = rows.len() < MEMPOOL;
                        list.entries.extend(rows.into_iter().map(|r| (r.txid, r)));
                    }
                    0
                }
                Request::Chain { page, .. } => {
                    list.chain_page(rows);
                    page + 1
                }
            };
            if page == PAGES && list.more {
                list.complete = false;
                list.more = false;
            }
            if list.more {
                next_pages.push((slot, page));
            }
        }

        if lists
            .iter()
            .filter(|(i, l)| {
                l.complete && !l.more && node.history_voter(*i) && l.within_cap(*i, &lists, node)
            })
            .take(MIN_AGREEING)
            .count()
            == MIN_AGREEING
        {
            break;
        }
        for (slot, page) in next_pages {
            let (i, list) = &lists[slot];
            if lists.iter().all(|(j, l)| j == i || !l.more) && !list.within_cap(*i, &lists, node) {
                lists[slot].1.complete = false;
                lists[slot].1.more = false;
                continue;
            }
            requests.push(read(
                slot,
                *i,
                Request::Chain {
                    after: list.cursor,
                    page,
                },
            ));
        }
    }
    for (_, l) in &mut lists {
        l.complete &= !l.more;
    }
    Ok(lists)
}

type Claims<'a> = Vec<(usize, &'a HistoryItem)>;

enum Evidence {
    Mined(Confirmation),
    Pending(HashSet<usize>),
    Unvouched,
}

struct Checker<'a> {
    node: &'a Node,
    spare: Spare<'a>,
    tip: BlockHash,
    sh: [u8; 32],
    revision: u64,
    raw: HashMap<Txid, Arc<Transaction>>,
    missing: HashSet<Txid>,
    all_not_found: HashSet<Txid>,
    confirmations: HashMap<Txid, Confirmation>,
    remembered: Remembered,
    recent_spends: HashSet<OutPoint>,
    pending: HashMap<Txid, HashSet<usize>>,
    bytes: usize,
}

impl Checker<'_> {
    // Membership was sampled under one chain read, without the cache mutex.
    fn restore(
        &mut self,
        union: &mut BTreeMap<Txid, Claims<'_>>,
        proven: HashSet<Txid>,
    ) -> HashSet<Txid> {
        for (&id, known) in &self.remembered {
            union.entry(id).or_default();
            if proven.contains(&id) {
                self.confirmations
                    .insert(id, known.confirmation.expect("proven entry"));
            }
        }
        proven
    }

    fn known_wallet_value(&self, out: OutPoint) -> Option<u64> {
        self.remembered
            .get(&out.txid)
            .and_then(|p| p.wallet_output(out.vout))
            .or_else(|| {
                self.prevout(out)
                    .filter(|p| self.pays(p))
                    .map(|p| p.value.to_sat())
            })
    }

    fn known_spend(&self, tx: &Transaction) -> bool {
        tx.input
            .iter()
            .any(|i| self.known_wallet_value(i.previous_output).is_some())
    }

    fn direct_facts(&self, id: Txid) -> KnownTx {
        let tx = &self.raw[&id];
        wallet_matches(
            tx,
            |sh| *sh == self.sh,
            |out| Some((self.sh, self.known_wallet_value(out)?)),
        )
        .remove(&self.sh)
        .unwrap_or_default()
        .facts(tx, self.confirmations.get(&id).copied(), spent_outputs(tx))
    }

    // Bytes and a best-chain position already prove every outpoint spent.
    // Keep those facts even if the next parent fetch fails or is cancelled.
    fn remember_mined(
        &mut self,
        id: Txid,
        c: Confirmation,
        hit: Option<WalletMatch>,
    ) -> Result<(), RpcError> {
        if !self.node.with_chain(|chain| {
            c.height >= chain.base_height() && chain.hash_at(c.height) == Some(c.hash)
        }) {
            return Ok(());
        }
        let known = match self.remembered.get(&id) {
            Some(old) if old.confirmation.is_some_and(|prior| prior.hash == c.hash) => {
                return Ok(());
            }
            Some(old) => KnownTx {
                confirmation: Some(c),
                ..(**old).clone()
            },
            None => match hit {
                Some(hit) => hit.facts(&self.raw[&id], Some(c), spent_outputs(&self.raw[&id])),
                None => self.direct_facts(id),
            },
        };
        let known = Arc::new(known);
        let mut cache = lock(&self.node.history_cache);
        if cache.scripts[&self.sh].revision != self.revision {
            self.remembered.insert(id, known);
            return Ok(());
        }
        let entries = &cache.scripts[&self.sh].remembered;
        if entries.len() >= SCRIPT_ENTRY_LIMIT && !entries.contains_key(&id) {
            // Reserve space for proven facts first. The lookup snapshot still
            // nominates displaced and pending entries for fresh verification.
            cache.retain(self.sh, |id| self.confirmations.contains_key(id));
        }
        // Final accounting retries refused credits. Finish checking this
        // block and its nominations so a new credit cannot hide a later spend.
        if let Err(error) = cache.remember(self.sh, id, known.clone())
            && error != electrum::busy()
        {
            return Err(error);
        }
        self.remembered.insert(id, known);
        Ok(())
    }

    async fn facts(
        &mut self,
        id: Txid,
        union: &BTreeMap<Txid, Claims<'_>>,
    ) -> Result<Arc<KnownTx>, RpcError> {
        let confirmation = self.confirmations.get(&id).copied();
        let mut facts = if let Some(known) = self.remembered.get(&id) {
            if !known.needs_prevouts
                && known.confirmation.map(|c| c.hash) == confirmation.map(|c| c.hash)
            {
                return Ok(known.clone());
            }
            KnownTx {
                confirmation,
                ..(**known).clone()
            }
        } else {
            self.direct_facts(id)
        };
        if facts.needs_prevouts {
            facts.check_parent_limit(|id| union.contains_key(id))?;
            let partial: HashMap<_, _> = facts.wallet_inputs.iter().copied().collect();
            let mut wallet_inputs = Vec::new();
            for &out in facts.spent.iter() {
                if let Some(value) = partial
                    .get(&out)
                    .copied()
                    .or_else(|| self.known_wallet_value(out))
                {
                    wallet_inputs.push((out, value));
                    continue;
                }
                self.load(out.txid).await?;
                let prev = self.prevout(out).ok_or_else(need_explorers)?;
                if self.pays(prev) {
                    wallet_inputs.push((out, prev.value.to_sat()));
                }
            }
            facts.wallet_inputs = wallet_inputs.into_boxed_slice();
            facts.needs_prevouts = false;
        }
        Ok(Arc::new(facts))
    }

    fn pays(&self, out: &bitcoin::TxOut) -> bool {
        sha256::Hash::hash(out.script_pubkey.as_bytes()).to_byte_array() == self.sh
    }

    async fn load(&mut self, id: Txid) -> Result<bool, RpcError> {
        if self.node.read_chain().tip_hash() != self.tip {
            return Err(unavailable());
        }
        if self.raw.contains_key(&id) {
            return Ok(true);
        }
        if self.missing.contains(&id) {
            return Ok(false);
        }
        // Another script may have learned a newer confirmation for these bytes.
        let hit = lock(&self.node.history_cache).verified.get(id);
        let tx = if let Some((tx, confirmation)) = hit {
            if let Some(c) = confirmation
                && self.node.with_chain(|chain| {
                    c.height >= chain.base_height() && chain.hash_at(c.height) == Some(c.hash)
                })
            {
                self.confirmations.insert(id, c);
            } else if tx.base_size() == 64 {
                // This leaf was authenticated by a full block. Once that
                // confirmation is lost it is ambiguous in a standalone branch.
                self.missing.insert(id);
                return Ok(false);
            }
            tx
        } else {
            match self.spare.fetch_raw_tx(id).await? {
                (Some(tx), _) => {
                    let tx = Arc::new(tx);
                    lock(&self.node.history_cache).cache_tx(id, tx.clone());
                    tx
                }
                (None, absent) => {
                    if absent {
                        self.all_not_found.insert(id);
                    }
                    self.missing.insert(id);
                    return Ok(false);
                }
            }
        };
        self.raw.insert(id, tx.clone());
        if let Some(&c) = self.confirmations.get(&id)
            && self.known_spend(&tx)
        {
            self.remember_mined(id, c, None)?;
        }
        self.count_bytes(&tx)?;
        Ok(true)
    }

    fn count_bytes(&mut self, tx: &Transaction) -> Result<(), RpcError> {
        self.bytes += tx.total_size();
        if self.bytes > HISTORY_BYTES {
            return Err(unavailable());
        }
        Ok(())
    }

    /// Process the verified bodies in chain order so an earlier output can be
    /// spent later in the same block or elsewhere in the six-block window.
    async fn scan_recent(
        &mut self,
        blocks: Vec<CachedBlock>,
        union: &mut BTreeMap<Txid, Claims<'_>>,
    ) -> Result<HashSet<Txid>, RpcError> {
        let mut found = HashSet::new();
        for (height, hash, raw) in blocks.into_iter().rev() {
            let block = tokio::task::spawn_blocking(move || decode_body(&raw, hash))
                .await
                .map_err(|_| electrum::busy())??;
            for (pos, tx) in block.txdata.into_iter().enumerate() {
                self.recent_spends.extend(
                    tx.input
                        .iter()
                        .map(|i| i.previous_output)
                        .filter(|out| !out.is_null()),
                );
                let mut scanned = ScannedTx::scan(
                    tx,
                    (height, hash),
                    pos,
                    |sh| *sh == self.sh,
                    |out| Some((self.sh, self.known_wallet_value(out)?)),
                );
                // The initial lookup may know a parent's id but not its outputs.
                if scanned.hits.is_empty() {
                    for input in &scanned.tx.input {
                        let out = input.previous_output;
                        if !out.is_null()
                            && union.contains_key(&out.txid)
                            && !self.remembered.contains_key(&out.txid)
                        {
                            self.load(out.txid).await?;
                            if let Some(value) = self.known_wallet_value(out) {
                                scanned
                                    .hits
                                    .entry(self.sh)
                                    .or_default()
                                    .inputs
                                    .push((out, value));
                                break;
                            }
                        }
                    }
                }
                // A listed spender may need an external prevout to establish
                // touch later. Its own inputs must never conflict with itself.
                let id = scanned.id;
                if !scanned.hits.is_empty() || union.contains_key(&id) {
                    let new = self.raw.insert(id, scanned.tx.clone()).is_none();
                    if let Some(old) = self.remembered.get(&id).and_then(|k| k.confirmation)
                        && old.hash == hash
                    {
                        scanned.position.first_seen = old.first_seen;
                    }
                    let c = scanned.cache(&mut lock(&self.node.history_cache));
                    self.confirmations.insert(id, c);
                    if let Some(hit) = scanned.hits.remove(&self.sh) {
                        self.remember_mined(id, c, Some(hit))?;
                        union.entry(id).or_default();
                        found.insert(id);
                    }
                    if new {
                        self.count_bytes(&scanned.tx)?;
                    }
                }
            }
        }
        Ok(found)
    }

    fn prevout(&self, out: OutPoint) -> Option<&bitcoin::TxOut> {
        self.raw.get(&out.txid)?.output.get(out.vout as usize)
    }

    // Index members come first. An authenticated external wallet prevout really
    // does touch, but its omission from the union prevents a complete balance.
    async fn touches(
        &mut self,
        id: Txid,
        tx: &Transaction,
        union: &BTreeMap<Txid, Claims<'_>>,
    ) -> Result<Option<bool>, RpcError> {
        if self.remembered.contains_key(&id)
            || self.known_spend(tx)
            || tx.output.iter().any(|o| self.pays(o))
        {
            return Ok(Some(true));
        }
        let mut known = true;
        let mut external = HashSet::new();
        for listed in [true, false] {
            for input in &tx.input {
                let out = input.previous_output;
                if out.is_null() || union.contains_key(&out.txid) != listed {
                    continue;
                }
                if !listed && external.insert(out.txid) && external.len() > EXTERNAL_PARENTS {
                    return Ok(None);
                }
                if self
                    .remembered
                    .get(&out.txid)
                    .and_then(|p| p.wallet_output(out.vout))
                    .is_some()
                {
                    return Ok(Some(true));
                }
                self.load(out.txid).await?;
                match self.prevout(out) {
                    Some(o) if self.pays(o) => return Ok(Some(true)),
                    None => known = false,
                    _ => {}
                }
            }
        }
        Ok(known.then_some(false))
    }

    async fn evidence(
        &self,
        id: Txid,
        claims: &[(usize, &HistoryItem)],
        voters: &mut HashSet<usize>,
    ) -> Result<Evidence, RpcError> {
        if let Some(&c) = self.confirmations.get(&id) {
            return Ok(Evidence::Mined(c));
        }
        let mut vouchers: HashSet<_> = claims
            .iter()
            .filter_map(|&(i, row)| (!row.confirmed && self.node.history_voter(i)).then_some(i))
            .collect();
        // Current lists can renew a checked pending transaction. Every lookup
        // still checks its parents, and the cache never supplies a voucher.
        if claims.iter().all(|(_, row)| !row.confirmed)
            && vouchers.len() >= MIN_AGREEING
            && lock(&self.node.history_cache)
                .verified
                .txs
                .get(&id)
                .is_some_and(|e| e.checked_pending.is_some())
        {
            return Ok(Evidence::Pending(vouchers));
        }
        let mut sources = self.node.rotated();
        let mut unchecked = false;
        while !sources.is_empty() {
            // Wait for a voter's token, but let a cooling voter fall back
            // with the non-voters. A reply can change who votes next.
            let (mut preferred, mut fallback): (Vec<_>, Vec<_>) =
                sources.iter().copied().partition(|&i| {
                    self.node.history_voter(i)
                        && lock(&self.node.sources[i].state)
                            .cooling_until
                            .is_none_or(|until| until <= Instant::now())
                });
            let proof = |s| source_merkle(s, id);
            let mut next = self.spare.call_next(&mut preferred, proof).await?;
            if next.is_none() {
                next = self.spare.call_next(&mut fallback, proof).await?;
            }
            let Some((i, reply)) = next else {
                break;
            };
            sources.retain(|&j| j != i);
            match reply {
                Ok(proof) => {
                    let claim = claims
                        .iter()
                        .find(|(source, row)| {
                            *source == i && row.block_height == Some(proof.block_height)
                        })
                        .map(|(_, row)| *row);
                    let claimed = claim.and_then(|row| row.block_hash);
                    match self.spare.check_proof(i, id, &proof, claimed).await? {
                        ProofCheck::Verified(hash) => {
                            let name = self.node.name(i);
                            self.node.clear_alarm(&format!("history-bad-proof:{name}"));
                            // Clear the listing warning here because this proof verifies
                            // a confirmed claim from the same source that supplied it.
                            if claim.is_some_and(|row| row.confirmed) {
                                self.node
                                    .clear_alarm(&format!("history-unverifiable:{name}"));
                            }
                            let c = self.confirmation(id, hash, proof.block_height, proof.pos);
                            lock(&self.node.history_cache).keep_branch(id, c, proof.merkle);
                            return Ok(Evidence::Mined(c));
                        }
                        ProofCheck::Unknown => {
                            unchecked = true;
                            continue;
                        }
                        ProofCheck::Wrong => {}
                    }
                }
                Err(SourceError::Invalid(_)) => {}
                Err(_) => continue,
            }
            let name = self.node.name(i);
            self.node.set_alarm(
                &format!("history-bad-proof:{name}"),
                AlarmLevel::Warning,
                format!("{name} supplied a merkle proof that could not be verified"),
            );
        }
        if claims.iter().any(|(_, row)| row.confirmed) {
            let confirmed = claims.iter().copied().filter(|(_, row)| row.confirmed);
            if unchecked {
                // A proof we couldn't check yet blames nobody. The listers
                // sit this lookup out and the wallet tries again later.
                for (i, _) in confirmed {
                    voters.remove(&i);
                }
            } else {
                self.unverifiable(confirmed, voters);
            }
        } else if !vouchers.is_empty() {
            // With only mempool nominations a lister may retract its own report.
            // A negative status (also returned for unknown ids) never adds one.
            let mut sources: Vec<_> = claims.iter().map(|(i, _)| *i).collect();
            while let Some((i, reply)) = self
                .spare
                .call_next(&mut sources, |s| source_tx_status(s, id))
                .await?
            {
                if reply.is_ok_and(|status| status.confirmed) {
                    vouchers.remove(&i);
                }
            }
            if vouchers.is_empty() {
                self.unverifiable(claims.iter().copied(), voters);
            }
        }
        Ok(if vouchers.len() >= MIN_AGREEING {
            Evidence::Pending(vouchers)
        } else {
            Evidence::Unvouched
        })
    }

    fn confirmation(&self, id: Txid, hash: BlockHash, height: u32, pos: u32) -> Confirmation {
        let c = Confirmation {
            hash,
            height,
            pos,
            first_seen: self
                .remembered
                .get(&id)
                .and_then(|known| known.confirmation)
                .filter(|c| c.hash == hash)
                .map_or_else(Instant::now, |c| c.first_seen),
        };
        lock(&self.node.history_cache).confirm(id, c)
    }

    fn foreign(&self, claims: &[(usize, &HistoryItem)]) {
        for &(i, _) in claims {
            self.node.mark_bad(
                i,
                "listed a transaction that doesn't touch the address".into(),
            );
        }
    }

    fn unverifiable<'a>(
        &self,
        claims: impl Iterator<Item = (usize, &'a HistoryItem)>,
        voters: &mut HashSet<usize>,
    ) {
        for (i, _) in claims {
            voters.remove(&i);
            let name = self.node.name(i);
            self.node.set_alarm(
                &format!("history-unverifiable:{name}"),
                AlarmLevel::Warning,
                format!("{name} listed an unverifiable transaction"),
            );
        }
    }

    // Resolve pending ancestors depth first, without using the process stack.
    // Only finished, independently supported transactions can supply inputs.
    async fn verify(
        &mut self,
        union: &BTreeMap<Txid, Claims<'_>>,
        voters: &mut HashSet<usize>,
        touched: &mut HashSet<Txid>,
    ) -> Result<(), RpcError> {
        enum Work {
            Inspect(Txid),
            Finish(Txid, HashSet<usize>),
        }
        let mut work: Vec<_> = union.keys().rev().copied().map(Work::Inspect).collect();
        let mut visited = touched.clone();
        let mut dropped = HashSet::new();
        while let Some(task) = work.pop() {
            let id = match task {
                Work::Finish(id, vouchers) => {
                    let tx = self.raw[&id].clone();
                    for input in &tx.input {
                        let out = input.previous_output;
                        if self.remembered.contains_key(&out.txid)
                            && self.input_value(out).is_none()
                        {
                            self.load(out.txid).await?;
                        }
                    }
                    if self.funded(&tx) {
                        self.pending.insert(id, vouchers);
                        if let Some(entry) =
                            lock(&self.node.history_cache).verified.txs.get_mut(&id)
                        {
                            entry.checked_pending = Some(self.tip);
                        }
                    }
                    continue;
                }
                Work::Inspect(id) => id,
            };
            if !visited.insert(id) {
                continue;
            }
            let claims = union.get(&id).map_or(&[][..], Vec::as_slice);
            let single = match claims {
                [(i, _)] if !self.remembered.contains_key(&id) => Some(*i),
                _ => None,
            };
            if let Some(i) = single {
                if dropped.contains(&i) {
                    continue;
                }
                let cached = lock(&self.node.history_cache)
                    .negative_claims
                    .get(&(i, id))
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(600));
                if cached {
                    self.unverifiable(claims.iter().copied(), voters);
                    continue;
                }
            }
            if !claims.is_empty()
                && !self.remembered.contains_key(&id)
                && claims
                    .iter()
                    .all(|(i, _)| !self.node.usable(*i, self.node.now()))
            {
                continue;
            }
            if !self.load(id).await? {
                if let Some(i) = single
                    && self.all_not_found.contains(&id)
                {
                    dropped.insert(i);
                    let mut cache = lock(&self.node.history_cache);
                    cache
                        .negative_claims
                        .retain(|_, at| at.elapsed() < Duration::from_secs(600));
                    cache.negative_claims.insert((i, id), Instant::now());
                }
                let claimed_confirmed = claims.iter().any(|(_, row)| row.confirmed);
                self.unverifiable(
                    claims
                        .iter()
                        .copied()
                        .filter(|(_, row)| !claimed_confirmed || row.confirmed),
                    voters,
                );
                continue;
            }
            let tx = self.raw[&id].clone();
            if union.contains_key(&id) {
                match self.touches(id, &tx, union).await? {
                    Some(true) => {
                        touched.insert(id);
                    }
                    Some(false) => {
                        self.foreign(claims);
                        continue;
                    }
                    None => {
                        self.unverifiable(
                            claims.iter().copied().filter(|(_, r)| r.confirmed),
                            voters,
                        );
                        continue;
                    }
                }
            }
            match self.evidence(id, claims, voters).await? {
                Evidence::Mined(c) => {
                    self.confirmations.insert(id, c);
                    if self.known_spend(&tx) {
                        touched.insert(id);
                    }
                    if touched.contains(&id) {
                        self.remember_mined(id, c, None)?;
                    }
                }
                Evidence::Pending(vouchers) => {
                    let parents: BTreeSet<_> =
                        tx.input.iter().map(|i| i.previous_output.txid).collect();
                    if parents.iter().filter(|&p| !union.contains_key(p)).count()
                        <= EXTERNAL_PARENTS
                    {
                        work.push(Work::Finish(id, vouchers));
                        work.extend(
                            parents
                                .into_iter()
                                .filter(|p| !visited.contains(p))
                                .map(Work::Inspect),
                        );
                    }
                }
                Evidence::Unvouched => {}
            }
        }
        Ok(())
    }

    fn input_value(&self, out: OutPoint) -> Option<u64> {
        self.prevout(out)
            .map(|o| o.value.to_sat())
            .or_else(|| self.remembered.get(&out.txid)?.wallet_output(out.vout))
    }

    fn funded(&self, tx: &Transaction) -> bool {
        let mut inputs = 0u128;
        let mut seen = HashSet::new();
        for input in &tx.input {
            let out = input.previous_output;
            if !seen.insert(out)
                || !(self.confirmations.contains_key(&out.txid)
                    || self.pending.contains_key(&out.txid))
            {
                return false;
            }
            let Some(value) = self.input_value(out) else {
                return false;
            };
            inputs += u128::from(value);
        }
        !seen.is_empty() && inputs >= tx.output.iter().map(|o| u128::from(o.value.to_sat())).sum()
    }

    fn accepted(&self) -> HashSet<Txid> {
        let mut children: HashMap<Txid, Vec<Txid>> = HashMap::new();
        let mut accepted: HashSet<_> = self
            .confirmations
            .keys()
            .chain(self.pending.keys())
            .copied()
            .collect();
        let mut excluded = Vec::new();
        for (&id, vouchers) in &self.pending {
            if vouchers
                .iter()
                .filter(|&&i| self.node.history_voter(i))
                .count()
                < MIN_AGREEING
                || self.raw[&id]
                    .input
                    .iter()
                    .any(|i| self.recent_spends.contains(&i.previous_output))
            {
                excluded.push(id);
            }
            for input in &self.raw[&id].input {
                children
                    .entry(input.previous_output.txid)
                    .or_default()
                    .push(id);
            }
        }
        let prune = |accepted: &mut HashSet<Txid>, excluded: &mut Vec<Txid>| {
            while let Some(id) = excluded.pop() {
                if self.pending.contains_key(&id)
                    && accepted.remove(&id)
                    && let Some(deps) = children.get(&id)
                {
                    excluded.extend(deps);
                }
            }
        };
        prune(&mut accepted, &mut excluded);
        let mut owners = HashMap::new();
        for &id in &accepted {
            let mut claim = |out: OutPoint| {
                if !out.is_null()
                    && let Some(other) = owners.insert(out, id)
                {
                    excluded.extend([other, id]);
                }
            };
            if let Some(known) = self.remembered.get(&id) {
                known.spent.iter().copied().for_each(claim);
            } else {
                for input in &self.raw[&id].input {
                    claim(input.previous_output);
                }
            }
        }
        prune(&mut accepted, &mut excluded);
        accepted
    }

    fn record(
        &self,
        id: Txid,
        facts: &KnownTx,
        members: &Remembered,
        history: &mut HistoryData,
        spent: &mut HashSet<OutPoint>,
    ) -> Result<(), RpcError> {
        if facts.confirmation.is_some() {
            return history.record_confirmed(id, facts, members, spent);
        }
        let mut inputs = 0i128;
        for &out in facts.spent.iter() {
            inputs += i128::from(self.input_value(out).ok_or_else(need_explorers)?);
        }
        let outputs: i128 = self.raw[&id]
            .output
            .iter()
            .map(|o| i128::from(o.value.to_sat()))
            .sum();
        let all_mined = facts
            .spent
            .iter()
            .all(|out| self.confirmations.contains_key(&out.txid));
        let entry = Entry {
            txid: id,
            height: if all_mined { 0 } else { -1 },
            pos: None,
            fee: u64::try_from(inputs - outputs).map_err(|_| unavailable())?,
        };
        history.record_entry(entry, facts, members, spent)
    }
}

impl HistoryData {
    fn record_confirmed(
        &mut self,
        id: Txid,
        facts: &KnownTx,
        members: &Remembered,
        spent: &mut HashSet<OutPoint>,
    ) -> Result<(), RpcError> {
        let c = facts.confirmation.ok_or_else(need_explorers)?;
        let entry = Entry {
            txid: id,
            height: i64::from(c.height),
            pos: Some(c.pos),
            fee: 0,
        };
        self.record_entry(entry, facts, members, spent)
    }

    fn record_entry(
        &mut self,
        entry: Entry,
        facts: &KnownTx,
        members: &Remembered,
        spent: &mut HashSet<OutPoint>,
    ) -> Result<(), RpcError> {
        let mut delta = 0i128;
        spent.extend(facts.spent.iter().copied());
        for &(out, value) in &facts.wallet_inputs {
            if !members.contains_key(&out.txid) {
                return Err(need_explorers());
            }
            delta -= i128::from(value);
        }
        for &(vout, value) in &facts.outputs {
            delta += i128::from(value);
            self.coins.push(Coin {
                out: OutPoint::new(entry.txid, vout),
                value,
                height: facts.confirmation.map_or(0, |c| c.height),
                pos: entry.pos,
            });
        }
        let balance = if entry.pos.is_some() {
            &mut self.confirmed
        } else {
            &mut self.unconfirmed
        };
        *balance = i64::try_from(i128::from(*balance) + delta).map_err(|_| unavailable())?;
        self.entries.push(entry);
        Ok(())
    }

    fn from_confirmed(records: &Remembered) -> Result<History, RpcError> {
        let mut data = Self::default();
        let mut spent = HashSet::new();
        for (&id, facts) in records {
            if facts.needs_prevouts {
                facts.check_parent_limit(|parent| records.contains_key(parent))?;
            }
            data.record_confirmed(id, facts, records, &mut spent)?;
        }
        data.coins.retain(|c| !spent.contains(&c.out));
        Ok(data.finish())
    }
}

type CachedBlock = (u32, BlockHash, Arc<Vec<u8>>);

fn decode_body(raw: &[u8], hash: BlockHash) -> Result<bitcoin::Block, RpcError> {
    let block: bitcoin::Block = deserialize(raw).map_err(|_| electrum::busy())?;
    if block.block_hash() != hash {
        return Err(electrum::busy());
    }
    Ok(block)
}

#[derive(Clone, Copy)]
struct ScanStart {
    old: Mark,
    from: Mark,
}

type Starts = BTreeMap<ScriptHash, ScanStart>;

// The ring may have advanced while this script was idle. Check both
// branches, not just the new chain's hash at a plausible fork height.
fn scan_start(chain: &HeaderChain, old: Mark, ancestors: &[Mark]) -> Option<Mark> {
    let (mut height, mut hash) = old;
    if chain.hash_at(height) == Some(hash) {
        return Some(old);
    }
    for _ in 0..RECENT_BLOCKS {
        if height <= chain.base_height() {
            break;
        }
        hash = chain.header(&hash)?.prev_blockhash;
        height -= 1;
        if ancestors.contains(&(height, hash)) && chain.hash_at(height) == Some(hash) {
            return Some((height, hash));
        }
    }
    None
}

// Work on a snapshot. Neither a cancelled lookup nor a bad body halfway
// through the walk can publish a prefix of the scan.
fn scan_blocks(
    cache: &Mutex<Cache>,
    starts: &Starts,
    blocks: Vec<CachedBlock>,
) -> Result<Vec<ScannedTx>, RpcError> {
    // Only outputs from this pass need temporary storage. An idle block
    // need not duplicate the entire wallet outpoint index.
    let mut coins = HashMap::new();
    let mut found = Vec::new();
    let mut bytes = 0;
    for (height, hash, raw) in blocks.into_iter().rev() {
        let block = decode_body(&raw, hash)?;
        let active = |sh: &ScriptHash| starts.get(sh).is_some_and(|s| s.from.0 < height);
        for (pos, tx) in block.txdata.into_iter().enumerate() {
            let scanned = ScannedTx::scan(tx, (height, hash), pos, active, |out| {
                if let Some(&coin) = coins.get(&out) {
                    return Some(coin);
                }
                let cache = lock(cache);
                let sh = *cache.outpoints.get(&out)?;
                let from = starts.get(&sh)?.from.0;
                let known = cache.scripts.get(&sh)?.remembered.get(&out.txid)?;
                if from >= height || known.confirmation?.height > from {
                    return None;
                }
                Some((sh, known.wallet_output(out.vout)?))
            });
            if scanned.hits.is_empty() {
                continue;
            }
            bytes += scanned.tx.total_size();
            if bytes > HISTORY_BYTES {
                return Err(electrum::busy());
            }
            for (&sh, hit) in &scanned.hits {
                for &(n, value) in &hit.outputs {
                    coins.insert(OutPoint::new(scanned.id, n), (sh, value));
                }
            }
            found.push(scanned);
        }
    }
    Ok(found)
}

impl Cache {
    fn apply_scan(
        &mut self,
        starts: &mut Starts,
        found: Vec<ScannedTx>,
        tip: Mark,
    ) -> BTreeSet<ScriptHash> {
        // A concurrent full lookup withdraws its mark before learning any
        // partial facts. A script evicted in the meantime also sits this out.
        starts.retain(|sh, s| {
            self.scripts
                .get(sh)
                .is_some_and(|script| script.scanned_to == Some(s.old))
        });
        let mut changed = BTreeSet::new();
        for (&sh, start) in starts.iter() {
            if start.from != start.old {
                let disconnected: HashSet<_> = self.scripts[&sh]
                    .remembered
                    .iter()
                    .filter_map(|(&id, tx)| (tx.confirmation?.height > start.from.0).then_some(id))
                    .collect();
                if !disconnected.is_empty() {
                    self.retain(sh, |id| !disconnected.contains(id));
                    changed.insert(sh);
                }
                self.scripts.get_mut(&sh).expect("cached script").scanned_to = Some(start.from);
            }
        }
        for scanned in found {
            let c = scanned.cache(self);
            // Fan-out to many watched scripts must not copy a large input
            // array for every recipient. Charge each script conservatively.
            let spent = spent_outputs(&scanned.tx);
            for (sh, hit) in scanned.hits {
                if !starts.contains_key(&sh) || !self.scripts.contains_key(&sh) {
                    continue;
                }
                let facts = hit.facts(&scanned.tx, Some(c), spent.clone());
                // A refused credit clears the mark. Still retain any later
                // proven spend, just as the full lookup does.
                if self.remember(sh, scanned.id, Arc::new(facts)).is_ok() {
                    changed.insert(sh);
                }
            }
        }
        starts.retain(|sh, _| {
            let Some(script) = self.scripts.get_mut(sh) else {
                return false;
            };
            if script.scanned_to.is_none() || script.too_long {
                return false;
            }
            script.scanned_to = Some(tip);
            true
        });
        changed
    }

    fn classify(&self, pool: &mut Pool, transactions: Vec<(Txid, Arc<Transaction>)>) -> bool {
        let mut count = 0;
        for (id, tx) in transactions {
            let hits = wallet_matches(
                &tx,
                |sh| self.scripts.contains_key(sh),
                |out| {
                    let sh = *self.outpoints.get(&out)?;
                    let known = self.scripts[&sh].remembered.get(&out.txid)?;
                    Some((sh, known.wallet_output(out.vout)?))
                },
            );
            count += hits.len();
            if count > MAX_POOL_TOUCHES {
                return false;
            }
            pool.touches.insert(id, hits.into_keys().collect());
        }
        true
    }

    fn publish_scan(
        &mut self,
        starts: Starts,
        sample: ScriptHash,
        pool: Pool,
        reused: bool,
        changed: &mut BTreeSet<ScriptHash>,
    ) {
        let mut full = HashSet::from([sample]);
        // Both new and disappearing nominations require independent lists.
        for (id, hits) in &pool.touches {
            full.extend(hits);
            if self
                .pool
                .as_ref()
                .is_none_or(|old| !old.touches.contains_key(id))
            {
                changed.extend(hits);
            }
        }
        if let Some(old) = &self.pool {
            for (id, hits) in &old.touches {
                // Only proven confirmations were removed from a reused poll.
                if reused && !pool.touches.contains_key(id) {
                    continue;
                }
                full.extend(hits);
                if !pool.touches.contains_key(id) {
                    changed.extend(hits);
                }
            }
        }
        let voters: Vec<_> = pool.current_voters().collect();
        let mut keys: Vec<_> = starts.into_keys().collect();
        keys.sort_unstable_by_key(|sh| self.scripts[sh].subscriptions == 0);
        let answers = keys.into_iter().filter_map(|sh| {
            if full.contains(&sh) {
                return None;
            }
            let script = self.scripts.get(&sh)?;
            let history = HistoryData::from_confirmed(&script.remembered).ok()?;
            Some((
                sh,
                Cached {
                    tip: pool.tip,
                    at: pool.at,
                    voters: voters.clone(),
                    mempool_sources: BTreeSet::new(),
                    history,
                },
            ))
        });
        Self::store_answers(&mut self.map, &self.scripts, pool.tip, answers);
        self.pool = Some(pool);
    }

    // After an incomplete timer poll, retry due scripts with their own
    // lists. Back-off is bounded, but oversized lists may never shrink.
    // Leave the previous pool and every cached answer alone.
    fn retry_refreshes(&mut self, now: Instant) -> Vec<ScriptHash> {
        let mut changed = Vec::new();
        for (&sh, script) in &mut self.scripts {
            if script.subscriptions > 0
                && script.lookup.available_permits() > 0
                && script.retry_due(now)
                && script.next_second_look().is_none_or(|at| now >= at)
            {
                script.queue_look(&mut self.changes, now, false);
                changed.push(sh);
            }
        }
        changed.sort_unstable();
        changed
    }

    // The timer can invalidate a full answer, never create a pending entry.
    // Compare hits as well as ids: a new subscription or coin can turn an
    // already checked negative into a match.
    fn publish_round(&mut self, pool: Pool) -> Vec<ScriptHash> {
        let old = self.pool.as_ref().filter(|old| old.tip == pool.tip);
        let mut moved = HashSet::new();
        let mut arrivals = HashSet::new();
        let mut departures = HashSet::new();
        let mut unresolved = HashSet::new();
        for (id, hits) in &pool.touches {
            let previous = old.and_then(|old| old.touches.get(id));
            let fresh = pool.fresh_quorum(id);
            for &sh in hits {
                let new = previous.is_none_or(|seen| !seen.contains(&sh));
                if new {
                    moved.insert(sh);
                }
                if !self.scripts[&sh].remembered.contains_key(id) {
                    if new {
                        arrivals.insert(sh);
                    }
                    if fresh {
                        unresolved.insert(sh);
                    }
                }
            }
        }
        if let Some(old) = old {
            for (id, hits) in &old.touches {
                for &sh in hits {
                    if pool.touches.get(id).is_some_and(|now| now.contains(&sh)) {
                        continue;
                    }
                    moved.insert(sh);
                    if self.scripts.get(&sh).is_some_and(|s| {
                        s.remembered
                            .get(id)
                            .is_none_or(|tx| tx.confirmation.is_none())
                    }) {
                        departures.insert(sh);
                    }
                }
            }
        }

        let mut changed = Vec::new();
        for (&sh, script) in &mut self.scripts {
            let looking = script.lookup.available_permits() == 0;
            let stale = looking && moved.contains(&sh);
            if script.subscriptions == 0 {
                if moved.contains(&sh) {
                    self.map.remove(&sh);
                    if looking {
                        script.revise(&mut self.changes, false);
                    }
                }
                continue;
            }
            // An initial subscription may have seen a payment before the pool.
            let missing = script.remembered.iter().any(|(id, tx)| {
                tx.confirmation.is_none()
                    && pool.touches.get(id).is_none_or(|hits| !hits.contains(&sh))
            });
            // Recompute unresolved matches even after a successful empty
            // lookup. Only a proven entry or a lost quorum clears one.
            let unresolved = unresolved.contains(&sh);
            let retry = script.retry_due(pool.at);
            let due = script.next_second_look();
            let first = arrivals.contains(&sh);
            let needs_look = unresolved || missing || departures.contains(&sh) || retry;
            let repeat = (stale || (!looking && needs_look)) && due.is_none_or(|at| pool.at >= at);
            if first || repeat {
                self.map.remove(&sh);
                script.queue_look(&mut self.changes, pool.at, first);
                changed.push(sh);
                continue;
            }
            if stale {
                // Discard the in-flight result now, but wait our turn to
                // ask for the same script again.
                self.map.remove(&sh);
                script.retry_at = due;
                script.revise(&mut self.changes, false);
                continue;
            }
            // Only renew an existing complete answer. In particular the
            // window alone cannot extend the lifetime of a pending credit.
            if !missing
                && !unresolved
                && script.scanned_to.is_some_and(|(_, tip)| tip == pool.tip)
                && let Some(hit) = self.map.get_mut(&sh)
                && hit.tip == pool.tip
                && hit
                    .history
                    .0
                    .entries
                    .iter()
                    .all(|e| e.pos.is_some() || pool.fresh_quorum(&e.txid))
            {
                hit.at = pool.at;
            }
        }
        self.pool = Some(pool);
        changed.sort_unstable();
        changed
    }

    // A block just after a successful poll still needs the local scan and
    // sample. Reclassify the already checked bytes against the new coins.
    // No id nomination crosses the tip boundary, even for the same voter.
    fn reuse_poll(&mut self, tip: BlockHash, eligible: &[Option<u64>]) -> Option<Poll> {
        let previous = self.pool.as_ref()?;
        if self.last_poll != Some(previous.at) {
            return None;
        }
        let mut pool = Pool {
            tip,
            at: previous.at,
            lists: BTreeMap::new(),
            touches: HashMap::new(),
        };
        for (&i, old) in &previous.lists {
            let Some(version) = eligible[i] else {
                continue;
            };
            if previous.tip == tip {
                if old.version == version {
                    let mut list = old.clone();
                    list.ids
                        .retain(|_, seen| seen.elapsed() <= 2 * MEMPOOL_POLL);
                    pool.lists.insert(i, list);
                }
            } else if old.received.is_some() {
                pool.lists.insert(
                    i,
                    PoolList {
                        version,
                        received: old.received,
                        ids: BTreeMap::new(),
                    },
                );
            }
        }
        if pool.current_voters().count() < MIN_AGREEING {
            return None;
        }
        let transactions = previous
            .touches
            .keys()
            .map(|&id| {
                let (tx, _) = self.verified.get(id)?;
                Some((id, tx))
            })
            .collect::<Option<_>>()?;
        Some(Poll {
            pool,
            transactions,
            reused: true,
        })
    }
}

pub(super) enum WalletTransaction {
    BlockBytes(Arc<Transaction>, BlockHash, u32),
    Pending(Arc<Transaction>),
    Raw(Arc<Transaction>),
    Mined(BlockHash, u32),
}

impl Node {
    pub(super) fn cached_wallet_transaction(&self, id: Txid) -> Option<WalletTransaction> {
        let (tx, confirmation, mined_bytes, pending_tip) = {
            let mut cache = lock(&self.history_cache);
            let (tx, c) = cache.verified.get(id)?;
            let entry = &cache.verified.txs[&id];
            (tx, c, entry.mined_bytes, entry.checked_pending)
        };
        if let Some(c) = confirmation
            && self.electrum_hash_at(c.height) == Some(c.hash)
        {
            return Some(if mined_bytes == Some(c.hash) {
                WalletTransaction::BlockBytes(tx, c.hash, c.height)
            } else {
                WalletTransaction::Mined(c.hash, c.height)
            });
        }
        if pending_tip == Some(self.read_chain().tip_hash()) {
            return Some(WalletTransaction::Pending(tx));
        }
        (tx.base_size() != 64).then_some(WalletTransaction::Raw(tx))
    }

    pub(super) fn remembered_wallet_block(&self, id: Txid) -> Option<(BlockHash, u32)> {
        let positions: BTreeSet<_> = lock(&self.history_cache)
            .scripts
            .values()
            .filter_map(|script| {
                let c = script.remembered.get(&id)?.confirmation?;
                Some((c.hash, c.height))
            })
            .collect();
        positions
            .into_iter()
            .find(|(hash, height)| self.electrum_hash_at(*height) == Some(*hash))
    }

    /// The mined transaction from a cached verified block. Decoding a large
    /// block is CPU work, so it runs on a blocking thread, and a wallet
    /// request without its own admission permit must take one first: wallet
    /// lookups can never occupy the async workers LND's RPCs need.
    pub(super) async fn cached_mined_tx(
        &self,
        id: Txid,
        hash: BlockHash,
        height: u32,
        admitted: bool,
    ) -> Result<Option<Transaction>, RpcError> {
        let Some(raw) = lock(&self.blocks).get(&hash) else {
            return Ok(None);
        };
        let _permit = if admitted {
            None
        } else {
            Some(
                self.electrum_slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| super::electrum::busy())?,
            )
        };
        let tx = tokio::task::spawn_blocking(move || {
            let block = deserialize::<bitcoin::Block>(&raw).ok()?;
            block.txdata.into_iter().find(|tx| tx.compute_txid() == id)
        })
        .await
        .ok()
        .flatten();
        Ok(tx.filter(|_| self.electrum_hash_at(height) == Some(hash)))
    }

    pub(super) fn cached_history_branch(
        &self,
        id: Txid,
        hash: BlockHash,
        height: u32,
    ) -> Option<MerkleProof> {
        let cache = lock(&self.history_cache);
        let entry = cache.verified.txs.get(&id)?;
        let c = entry.confirmation?;
        let (block, branch) = entry.branch.as_ref()?;
        (c.height == height && c.hash == hash && *block == hash).then(|| MerkleProof {
            block_height: height,
            pos: c.pos,
            merkle: branch.to_vec(),
        })
    }

    pub(super) fn cached_transaction_leaf(&self, id: Txid, hash: BlockHash) -> bool {
        lock(&self.history_cache)
            .verified
            .txs
            .get(&id)
            .is_some_and(|entry| entry.tx.base_size() != 64 || entry.mined_bytes == Some(hash))
    }

    /// Follow only verified cached bodies, including across a checkpoint.
    fn recent_history_blocks(
        &self,
        tip: BlockHash,
        height: u32,
    ) -> Result<Vec<CachedBlock>, RpcError> {
        let first = height.saturating_sub(RECENT_BLOCKS - 1);
        let blocks = self.history_blocks(tip, height, first)?;
        if blocks.last().is_none_or(|b| b.0 != first) {
            return Err(electrum::busy());
        }
        Ok(blocks)
    }

    fn history_blocks(
        &self,
        tip: BlockHash,
        height: u32,
        first: u32,
    ) -> Result<Vec<CachedBlock>, RpcError> {
        let mut blocks = Vec::new();
        let mut hash = tip;
        for h in (first..=height).rev() {
            let Some(raw) = lock(&self.blocks).get(&hash) else {
                break;
            };
            let (header, _): (Header, _) = bitcoin::consensus::encode::deserialize_partial(&raw)
                .map_err(|_| electrum::busy())?;
            if header.block_hash() != hash {
                return Err(electrum::busy());
            }
            blocks.push((h, hash, raw));
            hash = header.prev_blockhash;
        }
        if let Some(&(oldest, _, _)) = blocks.last()
            && self.with_chain(|c| oldest > c.base_height() && c.hash_at(oldest - 1) != Some(hash))
        {
            return Err(electrum::busy());
        }
        Ok(blocks)
    }

    pub(crate) fn pin_history(&self, sh: [u8; 32]) -> HistoryPin {
        self.history_pin(sh, true)
    }

    fn history_pin(&self, sh: ScriptHash, subscription: bool) -> HistoryPin {
        let mut cache = lock(&self.history_cache);
        cache.clock += 1;
        let now = cache.clock;
        let script = cache.scripts.entry(sh).or_default();
        let last_used = script.last_used;
        script.last_used = now;
        script.pins += 1;
        script.subscriptions += usize::from(subscription);
        let lookup = script.lookup.clone();
        cache.idle.remove(&(last_used, sh));
        HistoryPin {
            cache: self.history_cache.clone(),
            sh,
            subscription,
            lookup,
        }
    }

    pub(super) fn history_voter(&self, i: usize) -> bool {
        self.vote_state(i, self.tip_stamp()).0
    }

    fn history_versions(&self, tip: BlockHash) -> Vec<Option<u64>> {
        let height = self.read_chain().height_of(&tip);
        (0..self.sources.len())
            .map(|i| {
                let (eligible, version) = self.vote_state(i, (tip, height?));
                eligible.then_some(version)
            })
            .collect()
    }

    pub(crate) fn has_subscriptions(&self) -> bool {
        lock(&self.history_cache)
            .scripts
            .values()
            .any(|s| s.subscriptions > 0)
    }

    pub(crate) fn history_changes(
        &self,
        since: &mut u64,
        watched: impl Iterator<Item = (ScriptHash, u64)>,
    ) -> Vec<ScriptHash> {
        let cache = lock(&self.history_cache);
        if cache.changes == *since {
            return Vec::new();
        }
        let changed = watched
            .filter_map(|(sh, seen)| {
                (cache.scripts.get(&sh)?.changed_at > seen.max(*since)).then_some(sh)
            })
            .collect();
        *since = cache.changes;
        changed
    }

    pub(crate) fn history_revision(&self, sh: ScriptHash) -> u64 {
        lock(&self.history_cache)
            .scripts
            .get(&sh)
            .map_or(0, |s| s.revision)
    }

    pub(crate) fn next_mempool_poll(&self) -> Option<Instant> {
        lock(&self.history_cache)
            .last_poll
            .map(|at| at + MEMPOOL_POLL)
    }

    /// One shared between-block poll. A failure leaves the last published
    /// answers and their expiry times alone. Admission shares the deadline.
    pub async fn mempool_round(&self) -> Vec<[u8; 32]> {
        if !matches!(self.settings.network, Network::Signet | Network::Regtest)
            || !self.is_ready()
            || !self.has_subscriptions()
        {
            return Vec::new();
        }
        let deadline = Instant::now() + POLL_WAIT;
        self.try_mempool_round(deadline).await.unwrap_or_default()
    }

    async fn try_mempool_round(&self, deadline: Instant) -> Option<Vec<ScriptHash>> {
        let gate = lock(&self.history_cache).gate.clone();
        let _turn = tokio::time::timeout_at(deadline, gate.lock()).await.ok()?;
        let tip = self.read_chain().tip_hash();
        // Even a round without enough voters to open sessions must forget
        // a lost vote. Never nest the chain and history locks.
        let eligible = self.history_versions(tip);
        {
            let mut cache = lock(&self.history_cache);
            if let Some(pool) = &mut cache.pool {
                let same_tip = pool.tip == tip;
                pool.lists.retain(|&i, list| {
                    list.ids
                        .retain(|_, at| same_tip && at.elapsed() <= 2 * MEMPOOL_POLL);
                    eligible[i].is_some_and(|v| !same_tip || v == list.version)
                });
            }
            if cache
                .last_poll
                .is_some_and(|at| at.elapsed() < MEMPOOL_POLL)
            {
                return None;
            }
        }
        let spare = tokio::time::timeout_at(deadline, Spare::for_history(self, deadline))
            .await
            .ok()?
            .ok()?;
        if !self.has_subscriptions() || self.read_chain().tip_hash() != tip {
            return None;
        }
        let poll = match self
            .poll_history_pool(&spare, tip, PollFor::Timer, deadline)
            .await
        {
            Err(NoPoll::Backoff) => return None,
            Ok(poll) if Instant::now() < deadline => Some(poll),
            _ => None,
        };
        if self.read_chain().tip_hash() != tip {
            return None;
        }
        let mut cache = lock(&self.history_cache);
        if let Some(Poll {
            mut pool,
            transactions,
            ..
        }) = poll
            && cache.classify(&mut pool, transactions)
            && Instant::now() < deadline
        {
            return Some(cache.publish_round(pool));
        }
        // Only backlog back-off pauses these retries. Each skip halves
        // the backlog, but a broken or oversized list can last forever.
        Some(cache.retry_refreshes(Instant::now()))
    }

    async fn pool_lists(
        &self,
        spare: &Spare<'_>,
        sources: Vec<(usize, u64)>,
        tip: BlockHash,
        at: Instant,
        timer: bool,
        deadline: Instant,
    ) -> Option<Pool> {
        let mut pool = Pool {
            tip,
            at,
            lists: BTreeMap::new(),
            touches: HashMap::new(),
        };
        {
            let requests = FuturesUnordered::new();
            for (i, version) in sources {
                requests.push(async move {
                    let reply = spare
                        .call_next(&mut vec![i], |s| async move {
                            s.mempool_txids().await.map_err(list_error)
                        })
                        .await;
                    (version, Instant::now(), reply)
                });
            }
            let size = requests.len();
            let mut batches = requests.ready_chunks(size);
            let mut until = deadline;
            while let Ok(Some(replies)) = tokio::time::timeout_at(until, batches.next()).await {
                for (version, received, reply) in replies {
                    let Some((i, reply)) = reply.ok()? else {
                        continue;
                    };
                    let ids = match reply {
                        Ok(ids) if ids.len() <= MAX_POOL_IDS => ids,
                        Ok(_) | Err(SourceError::Invalid(_)) => return None,
                        Err(_) => continue,
                    };
                    let len = ids.len();
                    let ids: BTreeMap<_, _> = ids.into_iter().map(|id| (id, received)).collect();
                    if ids.len() != len {
                        return None;
                    }
                    pool.lists.insert(
                        i,
                        PoolList {
                            version,
                            received: Some(received),
                            ids,
                        },
                    );
                }
                pool.retain_voters(self);
                if pool.lists.len() >= MIN_AGREEING {
                    if !timer || Instant::now() + LIST_GRACE >= deadline {
                        break;
                    }
                    // The first two lists may disagree. Give the other
                    // requests already in flight a short time to answer.
                    until = until.min(Instant::now() + LIST_GRACE);
                }
            }
        }
        pool.retain_voters(self);
        (pool.lists.len() >= MIN_AGREEING && Instant::now() < deadline).then_some(pool)
    }

    async fn poll_history_pool(
        &self,
        spare: &Spare<'_>,
        tip: BlockHash,
        kind: PollFor,
        deadline: Instant,
    ) -> Result<Poll, NoPoll> {
        let sources = spare.history_sources();
        let mut remaining = match kind {
            PollFor::Tip { fast } => {
                let saved = 2 * MIN_AGREEING * fast;
                MEMPOOL.min(saved.saturating_sub(sources.len()))
            }
            PollFor::Timer => TIMER_FETCHES,
        };
        let eligible = self.history_versions(tip);
        // Cooling prevents a request, but does not revoke a list we have.
        let sources: Vec<_> = sources
            .into_iter()
            .filter_map(|i| {
                let version = eligible[i]?;
                lock(&self.sources[i].state)
                    .cooling_until
                    .is_none_or(|until| until <= Instant::now())
                    .then_some((i, version))
            })
            .collect();
        let at = Instant::now();
        let timer = matches!(kind, PollFor::Timer);
        {
            let mut cache = lock(&self.history_cache);
            if !timer && cache.polled == Some(tip) {
                return Err(NoPoll::Incomplete);
            }
            // The first caller reserves the interval, including on timeout
            // or cancellation. Without subscriptions only the original
            // once-per-tip rule applies to successive block scans.
            if cache
                .last_poll
                .is_some_and(|last| last.elapsed() < MEMPOOL_POLL)
            {
                if timer {
                    return Err(NoPoll::Incomplete);
                }
                if cache.scripts.values().any(|s| s.subscriptions > 0)
                    && let Some(poll) = cache.reuse_poll(tip, &eligible)
                {
                    return Ok(poll);
                }
            }
            let backlog = if timer {
                &mut cache.timer_backlog
            } else {
                &mut cache.backlog
            };
            if remaining == 0 || *backlog > BACKLOG_TIPS * remaining {
                *backlog /= 2;
                return Err(NoPoll::Backoff);
            }
            if sources.len() < MIN_AGREEING {
                return Err(NoPoll::Incomplete);
            }
            // Cancellation may retry the local walk, never the requests.
            if !timer {
                cache.polled = Some(tip);
            }
            cache.last_poll = Some(at);
        }
        let mut pool = self
            .pool_lists(spare, sources, tip, at, timer, deadline)
            .await
            .ok_or(NoPoll::Incomplete)?;
        // At least one nomination must be current. When both explorers
        // drop an id the wallet gets a second look on this very round.
        let candidates: BTreeSet<_> = pool
            .lists
            .values()
            .flat_map(|list| list.ids.keys().copied())
            .collect();
        if timer {
            let cache = lock(&self.history_cache);
            if let Some(old) = cache.pool.as_ref().filter(|p| p.tip == tip) {
                pool.include_recent_votes(old);
            }
        }
        pool.retain_voters(self);
        let mut transactions = Vec::new();
        let mut fetch = Vec::new();
        let mut bytes = 0;
        {
            let mut cache = lock(&self.history_cache);
            for id in candidates {
                if !pool.vouched(&id) {
                    continue;
                }
                if let Some((tx, _)) = cache.verified.get(id) {
                    bytes += tx.total_size();
                    transactions.push((id, tx));
                } else {
                    fetch.push(id);
                }
            }
        }
        if bytes > HISTORY_BYTES || transactions.len() + fetch.len() > MAX_POOL_IDS {
            return Err(NoPoll::Incomplete);
        }
        let cached = transactions.len();
        let needed = fetch.len();
        'fetch: for id in fetch {
            let mut sources = self.rotated();
            // Count retries too. A wrong copy can also remove a voter.
            let tx = loop {
                if remaining == 0 {
                    break 'fetch;
                }
                pool.retain_voters(self);
                if self.read_chain().tip_hash() != tip
                    || pool.current_voters().count() < MIN_AGREEING
                    || !pool.vouched(&id)
                {
                    return Err(NoPoll::Incomplete);
                }
                let read = spare.call_next(&mut sources, |s| source_raw_tx(s, id));
                let Ok(Ok(Some((i, reply)))) = tokio::time::timeout_at(deadline, read).await else {
                    if timer {
                        // Retain checked bytes and the size of the remaining
                        // backlog, but never publish an incomplete round.
                        break 'fetch;
                    }
                    return Err(NoPoll::Incomplete);
                };
                remaining -= 1;
                if let Ok(raw) = reply
                    && let Some(tx) = self.check_source_tx(i, id, &raw, false)
                {
                    break Arc::new(tx);
                }
            };
            // The block walk keeps its partial work even on cancellation.
            // Timer bytes are staged until the final tip check below.
            if !timer {
                lock(&self.history_cache).cache_tx(id, tx.clone());
            }
            bytes += tx.total_size();
            if bytes > HISTORY_BYTES {
                return Err(NoPoll::Incomplete);
            }
            transactions.push((id, tx));
        }
        pool.retain_voters(self);
        if pool.current_voters().count() < MIN_AGREEING
            || transactions.iter().any(|(id, _)| !pool.vouched(id))
            || self.read_chain().tip_hash() != tip
        {
            return Err(NoPoll::Incomplete);
        }
        let outstanding = needed - (transactions.len() - cached);
        if timer {
            let mut cache = lock(&self.history_cache);
            for (id, tx) in &transactions[cached..] {
                cache.cache_tx(*id, tx.clone());
            }
            cache.timer_backlog = outstanding;
        } else if outstanding > 0 {
            lock(&self.history_cache).backlog = outstanding;
        }
        if outstanding > 0 {
            return Err(NoPoll::Incomplete);
        }
        Ok(Poll {
            pool,
            transactions,
            reused: false,
        })
    }

    fn history_ancestors(chain: &HeaderChain) -> Vec<Mark> {
        let height = chain.tip_height();
        (height
            .saturating_sub(RECENT_BLOCKS)
            .max(chain.base_height())..height)
            .rev()
            .filter_map(|h| Some((h, chain.hash_at(h)?)))
            .collect()
    }

    async fn history_spare(
        &self,
        until: Instant,
        requester: Option<ScriptHash>,
    ) -> Result<Spare<'_>, RpcError> {
        Spare::for_history(self, until).await.inspect_err(|error| {
            // Retry a refused lookup as soon as a round has enough voters.
            // A full lookup can clear the mark and another wallet's scan
            // can advance it without answering this script.
            if *error == need_explorers()
                && let Some(sh) = requester
                && let Some(script) = lock(&self.history_cache).scripts.get_mut(&sh)
                && script.subscriptions > 0
            {
                script.retry_at = Some(Instant::now());
            }
        })
    }

    /// One admitted walk per tip across all wallets. The caller's connection
    /// only needs to compare its own statuses. Never hold the gate while doing
    /// an individual address lookup.
    pub(super) async fn refresh_history(
        &self,
        tip: BlockHash,
        height: u32,
        until: Instant,
        requester: Option<ScriptHash>,
    ) -> Result<Vec<ScriptHash>, RpcError> {
        let gate = lock(&self.history_cache).gate.clone();
        let _turn = gate.lock().await;
        let base = self.read_chain().base_height();
        let (mut starts, ancestors) = {
            let cache = lock(&self.history_cache);
            if cache.last_pass == Some(tip) {
                return Ok(Vec::new());
            }
            let mut starts = Starts::new();
            for (&sh, script) in &cache.scripts {
                let Some(old) = script.scanned_to else {
                    continue;
                };
                if old.1 != tip
                    && old.0 >= base
                    && !script.too_long
                    && script
                        .remembered
                        .values()
                        .all(|tx| tx.confirmation.is_some_and(|c| c.height >= base))
                {
                    starts.insert(sh, ScanStart { old, from: old });
                }
            }
            (starts, cache.ancestors.clone())
        };
        // The chain and history locks must never nest. A shallow fork can
        // only use an ancestor that this particular script had already seen.
        let mut disconnected = Vec::new();
        let next_ancestors = {
            let chain = self.read_chain();
            if chain.tip_hash() != tip || chain.base_height() != base {
                return Err(unavailable());
            }
            starts.retain(|&sh, s| {
                let Some(from) = scan_start(&chain, s.old, &ancestors) else {
                    disconnected.push((sh, s.old));
                    return false;
                };
                s.from = from;
                true
            });
            Self::history_ancestors(&chain)
        };
        // A deep reorg needs the full path. Preserve the displaced txids
        // as nominations in case a payment was mined again outside the window.
        if !disconnected.is_empty() {
            let mut cache = lock(&self.history_cache);
            for (sh, old) in disconnected {
                if let Some(script) = cache.scripts.get_mut(&sh)
                    && script.scanned_to == Some(old)
                {
                    script.scanned_to = None;
                }
            }
        }
        let Some(start) = starts.values().map(|s| s.from.0).min() else {
            return Ok(Vec::new());
        };
        let Ok(blocks) = self.history_blocks(tip, height, start + 1) else {
            return Ok(Vec::new());
        };
        let Some(&(oldest, _, _)) = blocks.last() else {
            return Ok(Vec::new());
        };
        let sample = {
            let cache = lock(&self.history_cache);
            starts.retain(|sh, s| s.from.0 >= oldest - 1 && cache.scripts.contains_key(sh));
            // Subscriptions all refresh. Otherwise check the script being asked for.
            let Some(sample) = starts.keys().copied().min_by_key(|sh| {
                let idle = cache.scripts[sh].subscriptions == 0;
                (
                    idle,
                    idle && Some(*sh) != requester,
                    cache.cursor.is_some_and(|c| *sh <= c),
                    *sh,
                )
            }) else {
                return Ok(Vec::new());
            };
            sample
        };
        let spare = self.history_spare(until, requester).await?;
        let cache = self.history_cache.clone();
        let (mut starts, found) = tokio::task::spawn_blocking(move || {
            let found = scan_blocks(&cache, &starts, blocks);
            (starts, found)
        })
        .await
        .map_err(|_| electrum::busy())?;
        let found = found?;
        if !self.with_chain(|c| c.tip_hash() == tip && c.base_height() == base) {
            return Err(unavailable());
        }
        let deadline = until.min(Instant::now() + POLL_WAIT);
        let mut poll = self
            .poll_history_pool(
                &spare,
                tip,
                PollFor::Tip {
                    fast: starts.len() - 1,
                },
                deadline,
            )
            .await
            .ok()
            .filter(|_| Instant::now() < deadline);
        if let Some(Poll {
            transactions,
            reused: true,
            ..
        }) = &mut poll
        {
            // A different lookup may already have proved a position.
            let positions: Vec<_> = {
                let cache = lock(&self.history_cache);
                transactions
                    .iter()
                    .filter_map(|(id, _)| Some((*id, cache.verified.txs.get(id)?.confirmation?)))
                    .collect()
            };
            let mut mined: HashSet<_> = found.iter().map(|tx| tx.id).collect();
            let chain = self.read_chain();
            for (id, c) in positions {
                if chain.hash_at(c.height) == Some(c.hash) {
                    mined.insert(id);
                }
            }
            transactions.retain(|(id, _)| !mined.contains(id));
        }
        if !self.with_chain(|c| c.tip_hash() == tip && c.base_height() == base) {
            return Err(unavailable());
        }
        let mut cache = lock(&self.history_cache);
        let mut changed = cache.apply_scan(&mut starts, found, (height, tip));
        cache.last_pass = Some(tip);
        cache.cursor = Some(sample);
        cache.ancestors = next_ancestors;
        if let Some(Poll {
            mut pool,
            transactions,
            reused,
        }) = poll
            && cache.classify(&mut pool, transactions)
        {
            cache.backlog = 0;
            cache.publish_scan(starts, sample, pool, reused, &mut changed);
        }
        Ok(changed.into_iter().collect())
    }

    pub async fn scripthash_history(&self, sh: [u8; 32]) -> Result<History, RpcError> {
        self.history_with_revision(sh)
            .await
            .map(|(history, _)| history)
    }

    pub(crate) async fn history_with_revision(
        &self,
        sh: ScriptHash,
    ) -> Result<(History, u64), RpcError> {
        let until = Instant::now() + Duration::from_secs(60);
        let result = tokio::time::timeout_at(until, self.lookup_history(sh, until))
            .await
            .unwrap_or_else(|_| Err(electrum::busy()));
        if let Err(error) = &result
            && let Some(script) = lock(&self.history_cache).scripts.get_mut(&sh)
            && script.subscriptions > 0
        {
            // Another wallet may have cleared the round's retry before
            // this subscriber consumed its revision. Keep any earlier turn.
            if *error == too_long() {
                script.retry_at = None;
            } else {
                script
                    .retry_at
                    .get_or_insert_with(|| Instant::now() + SECOND_LOOK_INTERVALS * MEMPOOL_POLL);
            }
        }
        result
    }

    fn history_hit(
        &self,
        sh: ScriptHash,
        tip: BlockHash,
    ) -> Result<Option<(History, u64)>, RpcError> {
        let eligible: Vec<_> = self
            .history_versions(tip)
            .iter()
            .map(Option::is_some)
            .collect();
        let hit = {
            let mut cache = lock(&self.history_cache);
            cache.hit(sh, tip, &eligible)?.map(|history| {
                // A block scan may have supplied a new baseline locally.
                let Cache {
                    scripts, changes, ..
                } = &mut *cache;
                let script = scripts.get_mut(&sh).expect("pinned script");
                if script.status != history.0.status {
                    script.status = history.status();
                    script.revise(changes, true);
                }
                script.retry_at = None;
                (history, script.revision)
            })
        };
        if self.read_chain().tip_hash() != tip {
            return Err(unavailable());
        }
        Ok(hit)
    }

    async fn lookup_history(
        &self,
        sh: [u8; 32],
        until: Instant,
    ) -> Result<(History, u64), RpcError> {
        if !self.is_ready() {
            return Err(unavailable());
        }
        let pin = self.history_pin(sh, false);
        // Concurrent lookups for this script must observe each other's discoveries.
        let _turn = pin
            .lookup
            .acquire()
            .await
            .expect("script admission stays open");
        let (tip, height) = self.with_chain(|c| (c.tip_hash(), c.tip_height()));
        if let Some(history) = self.history_hit(sh, tip)? {
            return Ok(history);
        }
        let moved = lock(&self.history_cache).scripts[&sh]
            .scanned_to
            .is_some_and(|(_, h)| h != tip);
        if moved {
            self.refresh_history(tip, height, until, Some(sh)).await?;
            if let Some(history) = self.history_hit(sh, tip)? {
                return Ok(history);
            }
        }
        let blocks = self.recent_history_blocks(tip, height)?;
        let (old_mark, revision) = {
            let mut cache = lock(&self.history_cache);
            cache.map.remove(&sh);
            let script = cache.scripts.get_mut(&sh).expect("pinned script");
            (script.scanned_to.take(), script.revision)
        };
        let spare = self.history_spare(until, Some(sh)).await?;
        let lists = listings(self, &spare, sh).await?;
        let mut voters: HashSet<_> = lists
            .iter()
            .filter_map(|(i, l)| (l.complete && self.history_voter(*i)).then_some(*i))
            .collect();
        let mut union: BTreeMap<Txid, Claims<'_>> = BTreeMap::new();
        for (i, list) in &lists {
            for (&id, row) in &list.entries {
                union.entry(id).or_default().push((*i, row));
            }
        }
        let caps: HashMap<_, _> = lists
            .iter()
            .map(|(i, _)| (*i, Listing::unique_cap(*i, &lists, self)))
            .collect();
        let mut unique = HashMap::new();
        union.retain(|_, claims| {
            if let [(i, _)] = claims.as_slice() {
                let count = unique.entry(*i).or_insert(0);
                *count += 1;
                if *count > caps[i] {
                    voters.remove(i);
                    return false;
                }
            }
            true
        });
        if voters.len() < MIN_AGREEING {
            return Err(need_explorers());
        }

        let mut remembered = lock(&self.history_cache).scripts[&sh].remembered.clone();
        let proven: HashSet<_> = self.with_chain(|chain| {
            // A below-base record preserves its observation time. Its former
            // position cannot nominate it or supply proof on a later lookup.
            remembered.retain(|id, known| {
                known
                    .confirmation
                    .is_none_or(|c| c.height >= chain.base_height())
                    || union.contains_key(id)
            });
            remembered
                .iter()
                .filter_map(|(&id, known)| {
                    let c = known.confirmation?;
                    (c.height >= chain.base_height() && chain.hash_at(c.height) == Some(c.hash))
                        .then_some(id)
                })
                .collect()
        });
        let mut check = Checker {
            node: self,
            spare,
            tip,
            sh,
            revision,
            raw: HashMap::new(),
            missing: HashSet::new(),
            all_not_found: HashSet::new(),
            pending: HashMap::new(),
            confirmations: HashMap::new(),
            recent_spends: HashSet::new(),
            remembered,
            bytes: 0,
        };
        let mut touched = check.restore(&mut union, proven.clone());
        touched.extend(check.scan_recent(blocks, &mut union).await?);
        check.verify(&union, &mut voters, &mut touched).await?;
        touched.retain(|id| check.confirmations.contains_key(id) || check.pending.contains_key(id));
        let mut history = HistoryData::default();
        let mut spent = HashSet::new();
        let mut details = Remembered::new();
        for &id in &touched {
            let known = check.facts(id, &union).await?;
            details.insert(id, known);
        }
        // A prevout load can reveal a further proven wallet spend. Its record
        // is durable now and the next lookup will include it from the start.
        if check.remembered.iter().any(|(id, known)| {
            !touched.contains(id)
                && known.confirmation.is_some_and(|c| {
                    check
                        .confirmations
                        .get(id)
                        .is_some_and(|current| current.hash == c.hash)
                })
        }) {
            return Err(need_explorers());
        }
        let accepted = check.accepted();
        touched.retain(|id| accepted.contains(id));
        details.retain(|id, _| touched.contains(id));
        // Keep authenticated spends even when accounting below discovers a
        // missing funding transaction. Below-base positions require fresh proof.
        let base = self.read_chain().base_height();
        for c in check.confirmations.values() {
            if c.height < base
                && history
                    .deep_headers
                    .insert(c.height, c.hash)
                    .is_some_and(|h| h != c.hash)
            {
                return Err(unavailable());
            }
        }
        voters.retain(|&i| self.history_voter(i));
        if voters.len() < MIN_AGREEING {
            return Err(need_explorers());
        }
        if Instant::now() >= until {
            return Err(electrum::busy());
        }
        if self.read_chain().tip_hash() != tip || !history.deep_headers_current(self) {
            return Err(unavailable());
        }
        for (&id, known) in &details {
            if let Err(error) = check.record(id, known, &details, &mut history, &mut spent) {
                let mut cache = lock(&self.history_cache);
                if cache.scripts[&sh].revision == revision {
                    cache.remember_confirmed(sh, &details)?;
                }
                return Err(error);
            }
        }
        for (i, list) in &lists {
            if !voters.contains(i) {
                continue;
            }
            if touched
                .iter()
                .filter_map(|id| Some((id, check.confirmations.get(id)?)))
                .any(|(id, c)| {
                    height.saturating_sub(c.height) >= 2
                        && c.first_seen.elapsed() >= Duration::from_secs(600)
                        && !list.entries.contains_key(id)
                })
            {
                lock(&self.history_omissions).record_omission(&self.name(*i), self.now());
            }
        }
        history.coins.retain(|c| !spent.contains(&c.out));
        let history = history.finish();
        let (ancestors, prior) = {
            let chain = self.read_chain();
            if chain.tip_hash() != tip {
                return Err(unavailable());
            }
            let prior = old_mark
                .filter(|&(h, hash)| h >= chain.base_height() && chain.hash_at(h) == Some(hash));
            (Self::history_ancestors(&chain), prior)
        };
        let missed = prior.is_some_and(|(h, _)| {
            details.iter().any(|(id, tx)| {
                tx.confirmation.is_some_and(|c| c.height <= h) && !proven.contains(id)
            })
        });
        if missed {
            self.set_alarm(
                "history-scan-missed",
                AlarmLevel::Critical,
                "A full wallet lookup proved a transaction missing from the local block scan"
                    .into(),
            );
        }
        let mut cache = lock(&self.history_cache);
        if cache.scripts[&sh].revision != revision {
            // The request still has a proven answer. Only the queued
            // refresh may publish a baseline for the newer pool.
            if cache.scripts[&sh].too_long || details.len() > SCRIPT_ENTRY_LIMIT {
                return Err(too_long());
            }
            return Ok((history, revision));
        }
        cache.remember_confirmed(sh, &details)?;
        for (&id, known) in &details {
            if known.confirmation.is_none() {
                cache.remember(sh, id, known.clone())?;
            }
        }
        if cache.scripts[&sh].too_long {
            return Err(too_long());
        }
        cache.ancestors = ancestors;
        let Cache {
            scripts, changes, ..
        } = &mut *cache;
        let script = scripts.get_mut(&sh).expect("pinned script");
        // Compare complete answers, even if the lookup already saved a
        // mined spend or the previous cache entry expired.
        if script.status != history.0.status || script.revision != script.changed_at {
            script.status = history.status();
            script.revise(changes, true);
        }
        let revision = script.revision;
        // This clears the failed attempt. A fresh unresolved match still
        // gets its turn in publish_round.
        script.retry_at = None;
        if !missed && history.0.deep_headers.is_empty() {
            script.scanned_to = Some((height, tip));
        }
        cache.insert(
            sh,
            Cached {
                at: Instant::now(),
                tip,
                voters: voters.into_iter().collect(),
                mempool_sources: check
                    .pending
                    .iter()
                    .filter(|(id, _)| accepted.contains(*id))
                    .flat_map(|(_, v)| v.iter().copied())
                    .collect(),
                history: history.clone(),
            },
        );
        Ok((history, revision))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::fakes;

    #[tokio::test(start_paused = true)]
    async fn a_tip_change_during_a_timer_round_discards_the_result() {
        let (node, sources, old_tip, paid) = payment_pass().await;
        let _pin = node.pin_history(paid);
        let blocks = fakes::build_chain(3, 3);
        let payment = fakes::spend(&blocks[1].txdata[0], 0, 700, 7);
        let id = payment.compute_txid();
        for source in &sources {
            source.with(|s| {
                s.mempool.insert(id, payment.clone());
                s.raw_tx_delay = Some(Duration::from_secs(5));
            });
        }
        let mut round = std::pin::pin!(node.mempool_round());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut round)
                .await
                .is_err()
        );
        for source in &sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
            source.set_chain(&blocks);
        }
        node.tick().await;
        assert_ne!(node.with_chain(|c| c.tip_hash()), old_tip);
        assert!(round.await.is_empty());
        let cache = lock(&node.history_cache);
        assert!(cache.gate.try_lock().is_ok());
        assert!(cache.pool.is_none());
        assert!(!cache.verified.txs.contains_key(&id));
    }

    #[tokio::test(start_paused = true)]
    async fn the_mempool_round_refuses_mainnet() {
        // Keep a ready regtest chain, a live subscription and two eligible
        // fakes. Only the network guard should prevent the first poll.
        let blocks = fakes::build_chain(1, 3);
        let sources = ["a", "b"].map(|n| fakes::FakeSource::honest(n, &blocks));
        let (node, _) = fakes::started_node(&sources, &blocks).await;
        let mut node = Arc::into_inner(node).expect("sole owner");
        let _pin = node.pin_history([7; 32]);
        node.settings.network = Network::Bitcoin;
        assert!(node.mempool_round().await.is_empty());
        for source in &sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 0);
        }
        node.settings.network = Network::Regtest;
        assert!(node.mempool_round().await.is_empty());
        for source in &sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
        }
    }

    async fn payment_pass() -> (
        Arc<Node>,
        [Arc<fakes::FakeSource>; 2],
        BlockHash,
        ScriptHash,
    ) {
        use crate::demo::fakes::{build_chain, extend, p2wpkh_like, started_node};
        let mut blocks = build_chain(1, 3);
        let sources = ["a", "b"].map(|n| fakes::FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for block in &blocks {
            node.get_block(block.block_hash()).await.unwrap();
        }
        let paid = sha256::Hash::hash(p2wpkh_like(7).as_bytes()).to_byte_array();
        for sh in [[0; 32], paid] {
            assert_eq!(node.scripthash_history(sh).await.unwrap().status(), None);
        }
        extend(&mut blocks, 1, 7);
        for source in &sources {
            source.set_chain(&blocks);
        }
        node.tick().await;
        let tip = blocks[2].block_hash();
        node.get_block(tip).await.unwrap();
        tokio::time::advance(Duration::from_secs(15)).await;
        (node, sources, tip, paid)
    }

    #[tokio::test(start_paused = true)]
    async fn a_poll_timeout_releases_the_gate_and_keeps_the_scan() {
        for (limit, expected) in [(60, 20), (5, 5)] {
            let (node, sources, tip, paid) = payment_pass().await;
            sources[0].with(|s| s.request_delay = Some(Duration::from_secs(120)));
            let start = Instant::now();
            let changed = node
                .refresh_history(tip, 2, start + Duration::from_secs(limit), None)
                .await
                .unwrap();
            assert_eq!(changed, [paid]);
            assert_eq!(start.elapsed().as_secs(), expected);
            let cache = lock(&node.history_cache);
            assert!(cache.gate.try_lock().is_ok());
            assert_eq!(cache.scripts[&paid].scanned_to, Some((2, tip)));
            assert_eq!(cache.last_pass, Some(tip));
            assert!(cache.pool.is_none());
            for source in &sources {
                assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_poll_retries_the_scan_without_polling_twice() {
        let (node, sources, tip, paid) = payment_pass().await;
        for source in &sources {
            source.with(|s| s.request_delay = Some(Duration::from_secs(5)));
        }
        let pass = node.refresh_history(tip, 2, Instant::now() + TTL, None);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), pass)
                .await
                .is_err()
        );
        {
            let cache = lock(&node.history_cache);
            assert_eq!(cache.last_pass, None);
            assert_eq!(cache.cursor, None);
        }
        for source in &sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
            source.with(|s| s.request_delay = None);
        }
        let changed = node
            .refresh_history(tip, 2, Instant::now() + TTL, None)
            .await
            .unwrap();
        assert_eq!(changed, [paid]);
        let cache = lock(&node.history_cache);
        assert_eq!(cache.scripts[&paid].scanned_to, Some((2, tip)));
        assert!(cache.pool.is_none());
        for source in &sources {
            assert_eq!(source.with(|s| s.mempool_txids_calls), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_histories_cannot_wipe_subscribed_fast_answers() {
        use crate::demo::fakes::{extend, genesis, started_node};
        let mut blocks = vec![genesis()];
        let sources = ["a", "b"].map(|n| fakes::FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        let base = blocks[0].block_hash();
        node.get_block(base).await.unwrap();
        let mut pins = Vec::new();
        // Seed empty baselines at genesis without 5,001 full lookups.
        for n in 0_u32..5_001 {
            let mut sh = [0; 32];
            sh[..4].copy_from_slice(&n.to_be_bytes());
            if n < 100 {
                pins.push(node.pin_history(sh));
            } else {
                drop(node.history_pin(sh, false));
            }
            lock(&node.history_cache)
                .scripts
                .get_mut(&sh)
                .unwrap()
                .scanned_to = Some((0, base));
        }
        extend(&mut blocks, 1, 3);
        for source in &sources {
            source.set_chain(&blocks);
        }
        node.tick().await;
        node.get_block(blocks[1].block_hash()).await.unwrap();
        for source in &sources {
            source.with(|s| {
                s.calls = 0;
                s.list_order = Some(Vec::new());
            });
        }
        for pin in &pins {
            assert_eq!(
                node.scripthash_history(pin.sh).await.unwrap().status(),
                None
            );
        }
        for source in &sources {
            source.with(|s| {
                assert_eq!(s.mempool_txids_calls, 1);
                assert_eq!(s.list_order.as_deref(), Some([pins[0].sh].as_slice()));
                assert_eq!(s.calls, 3);
            });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pending_arrivals_and_departures_are_reported_by_the_pass() {
        use crate::demo::fakes::{build_chain, extend, spend, started_node};
        let mut blocks = build_chain(1, 3);
        let sources = ["a", "b"].map(|n| fakes::FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for block in &blocks {
            node.get_block(block.block_hash()).await.unwrap();
        }
        let payment = spend(&blocks[1].txdata[0], 0, 700, 7);
        let paid = sha256::Hash::hash(payment.output[0].script_pubkey.as_bytes()).to_byte_array();
        for sh in [[0; 32], paid] {
            node.scripthash_history(sh).await.unwrap();
        }
        for height in [2, 3] {
            extend(&mut blocks, 1, 3);
            for source in &sources {
                source.set_chain(&blocks);
                source.with(|s| {
                    if height == 2 {
                        s.mempool.insert(payment.compute_txid(), payment.clone());
                    } else {
                        s.mempool.clear();
                    }
                });
            }
            node.tick().await;
            let tip = blocks[height as usize].block_hash();
            node.get_block(tip).await.unwrap();
            let changed = node
                .refresh_history(tip, height, Instant::now() + TTL, None)
                .await
                .unwrap();
            assert_eq!(changed, [paid]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wallet_outpoints_follow_replacements_retention_and_eviction() {
        use crate::demo::fakes::build_chain;
        let blocks = build_chain(1, 7);
        let sh = [1; 32];
        let id = blocks[1].txdata[0].compute_txid();
        let hash = blocks[1].block_hash();
        let mut cache = Cache::default();
        cache.scripts.entry(sh).or_default();
        let facts = Arc::new(KnownTx {
            confirmation: Some(Confirmation {
                hash,
                height: 1,
                pos: 0,
                first_seen: Instant::now(),
            }),
            outputs: Box::new([(0, 700), (2, 800)]),
            ..Default::default()
        });
        let first = OutPoint::new(id, 0);
        let last = OutPoint::new(id, 2);
        cache.remember(sh, id, facts.clone()).unwrap();
        let bytes = cache.remembered_bytes;
        assert!(bytes >= facts.bytes() + 2 * size_of::<(OutPoint, [u8; 32])>());
        cache.remember(sh, id, facts.clone()).unwrap();
        assert_eq!(cache.remembered_bytes, bytes);
        assert_eq!(cache.outpoints, HashMap::from([(first, sh), (last, sh)]));
        cache.scripts.get_mut(&sh).unwrap().scanned_to = Some((1, hash));
        cache.retain(sh, |_| true);
        assert_eq!(cache.scripts[&sh].scanned_to, Some((1, hash)));
        cache.retain(sh, |_| false);
        assert!(cache.scripts[&sh].scanned_to.is_none());
        assert!(cache.outpoints.is_empty());
        assert_eq!(cache.remembered_bytes, 0);
        cache.remember(sh, id, facts).unwrap();
        cache.idle.insert((0, sh));
        cache.evict_idle();
        assert!(cache.outpoints.is_empty());
        assert_eq!(cache.remembered_bytes, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_credit_invalidates_the_scan_mark() {
        use crate::demo::fakes::genesis;
        let block = genesis();
        let id = block.txdata[0].compute_txid();
        let mut cache = Cache::default();
        let sh = [1; 32];
        cache.scripts.entry(sh).or_default().scanned_to = Some((0, block.block_hash()));
        cache.remembered_bytes = HISTORY_BYTES;
        assert_eq!(
            cache.remember(sh, id, Arc::default()),
            Err(electrum::busy())
        );
        assert!(cache.scripts[&sh].scanned_to.is_none());
        assert!(cache.outpoints.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_cached_body_prevents_fast_answers_without_blame() {
        use crate::demo::fakes::{FakeSource, build_chain, extend, started_node, unreadable_block};
        let mut blocks = build_chain(1, 3);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for b in &blocks {
            node.get_block(b.block_hash()).await.unwrap();
        }
        let scripts = [[0; 32], [1; 32], [2; 32]];
        for sh in scripts {
            node.scripthash_history(sh).await.unwrap();
        }
        extend(&mut blocks, 1, 7);
        for s in &sources {
            s.set_chain(&blocks);
        }
        node.tick().await;
        let b = &blocks[2];
        lock(&node.blocks).insert(b.block_hash(), Arc::new(unreadable_block(b)));
        let alarms = node.alarms();
        let reads = || sources.each_ref().map(|s| s.with(|st| st.raw_block_calls));
        let before = reads();
        for sh in scripts.into_iter().rev() {
            assert_eq!(
                node.scripthash_history(sh).await.unwrap_err(),
                electrum::busy()
            );
        }
        assert_eq!(node.alarms(), alarms);
        assert_eq!(reads(), before);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sample_proving_a_missing_old_credit_raises_a_critical_alarm() {
        use crate::demo::fakes::{FakeSource, build_chain, extend, started_node};
        let mut blocks = build_chain(1, 7);
        extend(&mut blocks, 6, 3);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for b in &blocks[2..] {
            node.get_block(b.block_hash()).await.unwrap();
        }
        let tx = &blocks[1].txdata[0];
        let sh = sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array();
        let credit = HistoryItem {
            txid: tx.compute_txid(),
            confirmed: true,
            block_height: Some(1),
            block_hash: Some(blocks[1].block_hash()),
            fee: None,
        };
        // Both explorers omitted the old coin from the baseline.
        assert_eq!(node.scripthash_history(sh).await.unwrap().status(), None);
        extend(&mut blocks, 1, 3);
        for s in &sources {
            s.set_chain(&blocks);
            s.with(|st| st.chain_pages.insert((sh, None), Ok(vec![credit.clone()])));
        }
        node.tick().await;
        node.get_block(blocks[8].block_hash()).await.unwrap();
        let result = node.scripthash_history(sh).await.unwrap();
        assert_eq!(result.unspent()[0]["tx_hash"], credit.txid.to_string());
        assert_eq!(
            node.alarms()["history-scan-missed"].level,
            AlarmLevel::Critical
        );
        assert!(lock(&node.history_cache).scripts[&sh].scanned_to.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_script_cannot_rewind_using_a_different_forks_ring() {
        use crate::demo::fakes::{FakeSource, build_chain, extend, fork, started_node};
        let mut blocks = build_chain(4, 3);
        extend(&mut blocks, 1, 7);
        extend(&mut blocks, 4, 3);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        let output = &blocks[5].txdata[0].output[0];
        let sh = sha256::Hash::hash(output.script_pubkey.as_bytes()).to_byte_array();
        for b in &blocks[4..] {
            node.get_block(b.block_hash()).await.unwrap();
        }
        node.scripthash_history([0; 32]).await.unwrap();
        assert!(
            node.scripthash_history(sh)
                .await
                .unwrap()
                .status()
                .is_some()
        );
        let mut replacement = fork(&blocks, 2, 8, 1);
        for height in [10, 11] {
            if height == 11 {
                extend(&mut replacement, 1, 1);
            }
            for s in &sources {
                s.set_chain(&replacement);
                s.with(|st| st.list_order = Some(Vec::new()));
            }
            node.tick().await;
            for b in replacement.iter().rev().take(6) {
                node.get_block(b.block_hash()).await.unwrap();
            }
            if height == 10 {
                node.scripthash_history([0; 32]).await.unwrap();
                assert!(lock(&node.history_cache).scripts[&sh].scanned_to.is_none());
            } else {
                assert_eq!(
                    node.scripthash_history(sh).await.unwrap().history(),
                    json!([])
                );
                for s in &sources {
                    s.with(|st| assert_eq!(st.list_order.as_deref(), Some([sh].as_slice())));
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_tip_change_during_the_shared_poll_cannot_publish_a_stale_scan() {
        use crate::demo::fakes::{FakeSource, build_chain, extend, started_node};
        let mut blocks = build_chain(1, 3);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for b in &blocks {
            node.get_block(b.block_hash()).await.unwrap();
        }
        for sh in [[0; 32], [1; 32]] {
            node.scripthash_history(sh).await.unwrap();
        }
        extend(&mut blocks, 1, 3);
        for s in &sources {
            s.set_chain(&blocks);
        }
        node.tick().await;
        let tip = blocks[2].block_hash();
        node.get_block(tip).await.unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        for s in &sources {
            s.with(|st| st.request_delay = Some(Duration::from_secs(5)));
        }
        let mut lookup = std::pin::pin!(node.scripthash_history([1; 32]));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut lookup)
                .await
                .is_err()
        );
        extend(&mut blocks, 1, 3);
        for s in &sources {
            assert_eq!(s.with(|st| st.mempool_txids_calls), 1);
            s.with(|st| st.request_delay = None);
            s.set_chain(&blocks);
        }
        node.tick().await;
        assert_ne!(node.with_chain(|c| c.tip_hash()), tip);
        assert!(lookup.await.is_err());
        let cache = lock(&node.history_cache);
        assert!(cache.map.values().all(|entry| entry.tip != tip));
        assert!(
            cache
                .scripts
                .values()
                .all(|script| script.scanned_to != Some((2, tip)))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_pass_indexes_a_thousand_credits_within_the_history_budget() {
        use crate::demo::fakes::{FakeSource, REGTEST_BITS, genesis, mine, spend, started_node};
        let mut blocks = vec![genesis()];
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        node.get_block(blocks[0].block_hash()).await.unwrap();
        let mut payment = spend(&blocks[0].txdata[0], 0, 1, 7);
        let mut scripts = BTreeSet::new();
        payment.output = (0_u32..1000)
            .map(|i| {
                let mut out = payment.output[0].clone();
                out.script_pubkey = bitcoin::ScriptBuf::from_bytes(i.to_le_bytes().to_vec());
                scripts.insert(sha256::Hash::hash(out.script_pubkey.as_bytes()).to_byte_array());
                out
            })
            .collect();
        let mut pins = Vec::new();
        for &sh in &scripts {
            pins.push(node.pin_history(sh));
            node.scripthash_history(sh).await.unwrap();
        }
        blocks.push(mine(&blocks[0].header, 1, vec![payment], 3, REGTEST_BITS));
        for s in &sources {
            s.set_chain(&blocks);
        }
        node.tick().await;
        let tip = blocks[1].block_hash();
        node.get_block(tip).await.unwrap();
        let changed = node
            .refresh_history(tip, 1, Instant::now() + TTL, None)
            .await
            .unwrap();
        assert_eq!(changed.into_iter().collect::<BTreeSet<_>>(), scripts);
        let cache = lock(&node.history_cache);
        assert_eq!(cache.outpoints.len(), 1000);
        assert!(cache.remembered_bytes + cache.verified.bytes <= HISTORY_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_position_learned_during_transaction_get_selects_the_block_witness() {
        use crate::demo::fakes::{FakeSource, build_chain, started_node};
        let blocks = build_chain(1, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for b in &blocks {
            node.get_block(b.block_hash()).await.unwrap();
        }
        let tx = &blocks[1].txdata[0];
        let id = tx.compute_txid();
        let mut altered = tx.clone();
        altered.input[0].witness.push([7]);
        for s in &sources {
            s.with(|st| {
                st.raw_tx_override = Some(altered.clone());
                st.missing_status = Some(id);
                st.request_delay = Some(Duration::from_secs(1));
            });
        }
        let mut get = std::pin::pin!(node.get_tx_for_electrum(id));
        while sources.iter().all(|s| s.with(|st| st.raw_tx_calls == 0)) {
            assert!(futures::poll!(&mut get).is_pending());
            tokio::time::advance(Duration::from_millis(250)).await;
        }
        for s in &sources {
            s.with(|st| st.request_delay = None);
        }
        let sh = sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array();
        node.scripthash_history(sh).await.unwrap();
        assert_eq!(get.await.unwrap(), *tx);
    }

    #[tokio::test(start_paused = true)]
    async fn negative_claims_need_two_404s_and_no_conflicting_answer() {
        use crate::demo::fakes::{FakeSource, coinbase, genesis, started_node};
        let blocks = [genesis()];
        let sources = ["a", "b", "c", "d"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        tokio::time::advance(TTL).await;
        lock(&node.sources[3].state).cooling_until = Some(Instant::now() + TTL);
        let spare = Spare::for_history(&node, Instant::now() + TTL)
            .await
            .unwrap();
        let id = coinbase(99, 3).compute_txid();
        let offline = Some(SourceError::Transport("offline".into()));
        sources[2].with(|st| st.fail = offline.clone());
        for (second, expected) in [(offline, false), (None, true)] {
            sources[1].with(|st| st.fail = second);
            assert_eq!(spare.fetch_raw_tx(id).await.unwrap(), (None, expected));
        }
        sources[2].with(|st| st.fail = Some(SourceError::Invalid("bad bytes".into())));
        assert_eq!(spare.fetch_raw_tx(id).await.unwrap(), (None, false));
        assert_eq!(sources[3].with(|st| st.raw_tx_calls), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reloading_a_mined_prevout_cannot_replace_its_block_witness() {
        use crate::demo::fakes::{
            FakeSource, REGTEST_BITS, build_chain, extend, mine, spend, started_node,
        };
        let mut blocks = build_chain(1, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for b in &blocks {
            node.get_block(b.block_hash()).await.unwrap();
        }
        let parent = blocks[1].txdata[0].clone();
        let id = parent.compute_txid();
        let script = |tx: &Transaction| {
            sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array()
        };
        node.scripthash_history(script(&parent)).await.unwrap();
        lock(&node.history_cache).verified = VerifiedCache::default();
        let mut alternate = parent.clone();
        alternate.input[0].witness.push([7]);
        let child = spend(&parent, 0, 900, 9);
        let sh = script(&child);
        extend(&mut blocks, 6, 3);
        blocks.push(mine(&blocks[7].header, 8, vec![child], 3, REGTEST_BITS));
        for s in &sources {
            s.set_chain(&blocks);
            s.with(|st| {
                st.raw_tx_override = Some(alternate.clone());
                st.missing_status = Some(id);
            });
        }
        node.tick().await;
        for b in &blocks[3..] {
            node.get_block(b.block_hash()).await.unwrap();
        }
        assert_eq!(
            node.scripthash_history(sh).await.unwrap().balance()["confirmed"],
            900
        );
        assert_eq!(node.get_tx_for_electrum(id).await.unwrap(), parent);
        *lock(&node.blocks) = BlockCache::default();
        let before: usize = sources
            .iter()
            .map(|s| s.with(|st| st.raw_block_calls))
            .sum();
        assert_eq!(node.get_tx_for_electrum(id).await.unwrap(), parent);
        let after: usize = sources
            .iter()
            .map(|s| s.with(|st| st.raw_block_calls))
            .sum();
        assert_eq!(after, before + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_proven_spend_outlives_a_full_pinned_budget() {
        use crate::demo::fakes::{
            FakeSource, REGTEST_BITS, build_chain, extend, mine, spend, started_node,
        };
        for new_credit_first in [false, true] {
            let mut blocks = build_chain(1, 7);
            let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
            let (node, _) = started_node(&sources, &blocks).await;
            for b in &blocks {
                node.get_block(b.block_hash()).await.unwrap();
            }
            let funding = &blocks[1].txdata[0];
            let sh = sha256::Hash::hash(funding.output[0].script_pubkey.as_bytes()).to_byte_array();
            let _wallet = node.pin_history(sh);
            let _other = node.pin_history([1; 32]);
            assert_eq!(
                node.scripthash_history(sh)
                    .await
                    .unwrap()
                    .unspent()
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            {
                let mut cache = lock(&node.history_cache);
                let count = (HISTORY_BYTES - cache.remembered_bytes - KnownTx::default().bytes())
                    / size_of::<(u32, u64)>();
                let filler = KnownTx {
                    outputs: vec![(0, 1); count].into(),
                    ..Default::default()
                };
                cache
                    .remember([1; 32], funding.compute_txid(), Arc::new(filler))
                    .unwrap();
                assert!(HISTORY_BYTES - cache.remembered_bytes < size_of::<(u32, u64)>());
            }
            let spender = spend(funding, 0, 900, 3);
            let id = spender.compute_txid();
            blocks.push(mine(
                &blocks[1].header,
                2,
                vec![spender],
                if new_credit_first { 7 } else { 3 },
                REGTEST_BITS,
            ));
            for depth in [0, 6] {
                extend(&mut blocks, depth, 3);
                for s in &sources {
                    s.set_chain(&blocks);
                }
                node.tick().await;
                for b in blocks.iter().rev().take(6) {
                    node.get_block(b.block_hash()).await.unwrap();
                }
                let result = node.scripthash_history(sh).await;
                if new_credit_first && depth == 0 {
                    assert_eq!(result.unwrap_err(), electrum::busy());
                    continue;
                }
                let history = result.unwrap();
                assert_eq!(history.unspent(), json!([]));
                assert_eq!(history.balance()["confirmed"], 0);
                assert_eq!(history.history()[1]["tx_hash"], id.to_string());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn isolated_results_preserve_ordinary_health_and_synced() {
        use crate::demo::fakes::{FakeSource, genesis, started_node};
        let blocks = [genesis()];
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, clock) = started_node(&sources, &blocks).await;
        clock.advance(HEALTHY_WITHIN_SECS + 1);
        node.call(1, |s| async move { s.tip_height().await })
            .await
            .unwrap();
        sources[0].with(|st| {
            st.fail_next
                .push_back(SourceError::Transport("ordinary".into()))
        });
        node.call(0, |s| async move { s.tip_height().await })
            .await
            .unwrap_err();
        assert!(!node.is_synced());
        let health = || {
            let st = lock(&node.sources[0].state);
            (
                st.failures,
                st.cooling_until,
                st.last_ok,
                st.last_error.clone(),
            )
        };
        let ordinary = health();
        tokio::time::advance(Duration::from_secs(120)).await;
        let spare = Spare::for_history(&node, Instant::now() + TTL)
            .await
            .unwrap();
        for error in [
            None,
            Some(SourceError::NotFound),
            Some(SourceError::Transport("isolated".into())),
            Some(SourceError::Http {
                status: 503,
                body: "unavailable".into(),
            }),
        ] {
            sources[0].with(|st| st.fail_next.extend(error.clone()));
            let answer = spare
                .call_next(&mut vec![0], |s| async move { s.tip_height().await })
                .await
                .unwrap()
                .unwrap()
                .1;
            assert_eq!(answer.err(), error);
            assert!(!node.is_synced());
            assert_eq!(health(), ordinary);
        }
        for retry_after in [Some(120), None, Some(0)] {
            sources[0].with(|st| {
                st.fail_next
                    .push_back(SourceError::RateLimited { retry_after })
            });
            // Dispatch directly to model an already in-flight session.
            let session = node.sources[0].source.clone().history_session().unwrap();
            node.dispatched(0, Some(session), RequestKind::Lookup, |s| async move {
                s.tip_height().await
            })
            .await
            .unwrap_err();
            let (failures, until, last_ok, last_error) = health();
            assert_eq!(
                (failures, last_ok, last_error),
                (ordinary.0, ordinary.2, ordinary.3.clone())
            );
            let delay = until.unwrap() - Instant::now();
            let expected = retry_after
                .filter(|&s| s > 0)
                .map(Duration::from_secs)
                .unwrap_or_else(|| backoff(ordinary.0 + 1, (node.settings.jitter)()));
            assert_eq!(delay, expected);
            tokio::time::advance(delay).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_isolated_retry_after_cools_the_source_no_longer_than_the_backoff_cap() {
        use crate::demo::fakes::{FakeSource, genesis, started_node};
        let blocks = [genesis()];
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        sources[0].with(|st| {
            st.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(3600),
            })
        });
        // A wallet lookup on its own circuit is told to wait an hour.
        let session = node.sources[0].source.clone().history_session().unwrap();
        node.dispatched(0, Some(session), RequestKind::Lookup, |s| async move {
            s.tip_height().await
        })
        .await
        .unwrap_err();
        let until = lock(&node.sources[0].state).cooling_until.unwrap();
        assert_eq!(until - Instant::now(), BACKOFF_CAP);
        // Our ordinary tip polls go back to that explorer after our cap.
        tokio::time::advance(BACKOFF_CAP + Duration::from_secs(1)).await;
        let calls = sources[0].with(|s| s.calls);
        node.tick().await;
        assert!(sources[0].with(|s| s.calls) > calls);
    }

    #[tokio::test(start_paused = true)]
    async fn below_base_omission_age_survives_decoded_eviction() {
        use crate::demo::fakes::{FakeSource, build_chain, extend, settings};
        let mut blocks = build_chain(1, 7);
        extend(&mut blocks, 14, 3);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let node = Node::new(
            settings(Some((8, blocks[8].block_hash()))),
            vec![sources[0].clone(), sources[1].clone()],
            Arc::new(ManualClock::new(blocks[15].header.time.into())),
        );
        node.tick().await;
        for b in &blocks[10..] {
            node.get_block(b.block_hash()).await.unwrap();
        }
        let tx = &blocks[1].txdata[0];
        let sh = sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array();
        let row = HistoryItem {
            txid: tx.compute_txid(),
            confirmed: true,
            block_height: Some(1),
            block_hash: Some(blocks[1].block_hash()),
            fee: None,
        };
        sources[1].with(|s| s.chain_pages.insert((sh, None), Ok(vec![row])));
        assert_eq!(
            node.scripthash_history(sh).await.unwrap().balance()["confirmed"],
            5_000_000_000u64
        );
        assert!(!node.alarms().contains_key("history-omission:a"));
        lock(&node.history_cache).verified = VerifiedCache::default();
        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!(
            node.scripthash_history(sh).await.unwrap().balance()["confirmed"],
            5_000_000_000u64
        );
        assert!(node.alarms().contains_key("history-omission:a"));
    }

    #[tokio::test(start_paused = true)]
    async fn warmer_registering_between_install_and_ready_pins_six_blocks() {
        use crate::demo::fakes::{FakeSource, build_chain, started_node};
        let blocks = build_chain(8, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        node.ready.store(false, Ordering::SeqCst);
        let mut worker = std::pin::pin!(node.follow_recent_blocks());
        assert!(futures::poll!(&mut worker).is_pending());
        node.ready.store(true, Ordering::SeqCst);
        node.tick().await;
        assert!(futures::poll!(&mut worker).is_pending());
        let cache = lock(&node.blocks);
        for b in &blocks[3..] {
            assert!(cache.recent.contains(&b.block_hash()));
        }
    }

    #[test]
    fn large_cached_merkle_branches_require_admission_and_a_blocking_thread() {
        use crate::demo::fakes::{FakeSource, REGTEST_BITS, coinbase, genesis, mine, started_node};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = genesis();
            let txs = (0..1000)
                .map(|n| crate::demo::fakes::spend(&coinbase(n, 9), 0, 900, 7))
                .collect();
            let block = mine(&root.header, 1, txs, 7, REGTEST_BITS);
            let blocks = [root, block];
            let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
            let (node, _) = started_node(&sources, &blocks).await;
            node.get_block(blocks[1].block_hash()).await.unwrap();
            let id = blocks[1].txdata[1000].compute_txid();
            let all = node
                .electrum_slots
                .clone()
                .try_acquire_many_owned(2)
                .unwrap();
            assert_eq!(
                node.get_merkle(id, 1).await.unwrap_err().message,
                electrum::busy().message
            );
            drop(all);
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || wait.recv());
            let mut request = std::pin::pin!(node.get_merkle(id, 1));
            assert!(futures::poll!(&mut request).is_pending());
            assert_eq!(node.electrum_slots.available_permits(), 1);
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            let branch = request.await.unwrap();
            assert_eq!(branch.pos, 1000);
            verify_merkle_branch(id, &branch.merkle, branch.pos, &blocks[1].header).unwrap();
        });
    }

    #[test]
    fn cached_mined_transactions_need_admission_and_decode_off_the_async_workers() {
        use crate::demo::fakes::{FakeSource, REGTEST_BITS, coinbase, genesis, mine, started_node};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = genesis();
            let txs = (0..1000)
                .map(|n| crate::demo::fakes::spend(&coinbase(n, 9), 0, 900, 7))
                .collect();
            let block = mine(&root.header, 1, txs, 7, REGTEST_BITS);
            let blocks = [root, block];
            let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
            let (node, _) = started_node(&sources, &blocks).await;
            let hash = blocks[1].block_hash();
            node.get_block(hash).await.unwrap();
            let id = blocks[1].txdata[1000].compute_txid();
            // Without its own permit, a wallet request waits its turn like any
            // other Electrum work: with both permits taken it is told "busy".
            let all = node
                .electrum_slots
                .clone()
                .try_acquire_many_owned(2)
                .unwrap();
            assert_eq!(
                node.cached_mined_tx(id, hash, 1, false)
                    .await
                    .unwrap_err()
                    .message,
                electrum::busy().message
            );
            drop(all);
            // The decode runs on the blocking pool, not on an async worker:
            // with the only blocking thread occupied, the request stays pending.
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || wait.recv());
            let mut request = std::pin::pin!(node.cached_mined_tx(id, hash, 1, false));
            assert!(futures::poll!(&mut request).is_pending());
            assert_eq!(node.electrum_slots.available_permits(), 1);
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            let tx = request.await.unwrap().unwrap();
            assert_eq!(tx.compute_txid(), id);
            assert_eq!(node.electrum_slots.available_permits(), 2);
        });
    }

    #[tokio::test(start_paused = true)]
    async fn blockchain_warnings_are_available_while_the_history_cache_is_locked() {
        use crate::demo::fakes::{FakeSource, genesis, started_node};
        let blocks = [genesis()];
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        std::thread::scope(|scope| {
            let held = lock(&node.history_cache);
            let (response, received) = std::sync::mpsc::channel();
            let reader = node.clone();
            scope.spawn(move || {
                let info = futures::executor::block_on(crate::rpc::dispatch(
                    &reader,
                    "getblockchaininfo",
                    &json!([]),
                ));
                let _ = response.send(info);
            });
            let info = received.recv_timeout(Duration::from_secs(3));
            drop(held);
            assert!(
                info.expect("warnings do not wait for history").unwrap()["warnings"].is_string()
            );
        });
    }

    #[tokio::test(start_paused = true)]
    async fn two_refilled_sources_skip_a_third_with_no_spare_tokens() {
        use crate::demo::fakes::{FakeSource, genesis, started_node};
        let blocks = [genesis()];
        let sources = ["a", "b", "c"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        node.get_block(blocks[0].block_hash()).await.unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
        for (source, n) in node.sources.iter().zip([1, 1, 30]) {
            let mut state = lock(&source.state);
            for _ in 0..n {
                state.bucket.take(Instant::now());
            }
        }
        let calls = sources[2].with(|s| s.calls);
        let start = Instant::now();
        node.scripthash_history([0; 32]).await.unwrap();
        assert_eq!(sources[2].with(|s| s.calls), calls);
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_recent_cached_block_returns_busy_without_a_download() {
        use crate::demo::fakes::{FakeSource, build_chain, started_node};
        let blocks = build_chain(8, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for b in &blocks[4..] {
            node.get_block(b.block_hash()).await.unwrap();
        }
        let calls = || sources.each_ref().map(|s| s.with(|st| st.raw_block_calls));
        let before = calls();
        let result = node.scripthash_history([0; 32]).await;
        assert_eq!(calls(), before);
        assert_eq!(result.unwrap_err().message, electrum::busy().message);
        node.get_block(blocks[3].block_hash()).await.unwrap();
        let warmed = calls();
        node.scripthash_history([0; 32]).await.unwrap();
        assert_eq!(calls(), warmed);
        *lock(&node.blocks) = BlockCache::default();
        assert_eq!(
            node.scripthash_history([0; 32]).await.unwrap().history(),
            json!([])
        );
        tokio::time::advance(TTL).await;
        assert_eq!(
            node.scripthash_history([0; 32]).await.unwrap_err().message,
            electrum::busy().message
        );
        assert_eq!(calls(), warmed);
    }

    #[tokio::test(start_paused = true)]
    async fn a_remembered_position_serves_mined_bytes_after_verified_tx_eviction() {
        use crate::demo::fakes::{FakeSource, build_chain, started_node};
        let blocks = build_chain(1, 7);
        let tx = &blocks[1].txdata[0];
        let sh = sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes()).to_byte_array();
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        for block in &blocks {
            node.get_block(block.block_hash()).await.unwrap();
        }
        node.scripthash_history(sh).await.unwrap();
        lock(&node.history_cache).verified = VerifiedCache::default();
        let calls = || {
            sources
                .each_ref()
                .map(|s| s.with(|st| (st.calls, st.history_isolations)))
        };
        let before = calls();
        assert_eq!(
            node.get_tx_for_electrum(tx.compute_txid()).await.unwrap(),
            *tx
        );
        assert_eq!(calls(), before);
    }

    #[test]
    fn removing_remembered_entries_releases_the_script_table() {
        let sh = [0; 32];
        let mut cache = Cache::default();
        cache.scripts.entry(sh).or_default();
        for n in 0..1024 {
            let id = crate::demo::fakes::coinbase(n, 7).compute_txid();
            cache.remember(sh, id, Arc::default()).unwrap();
        }
        cache.retain(sh, |_| false);
        assert_eq!(cache.scripts[&sh].remembered.capacity(), 0);
        assert_eq!(cache.remembered_bytes, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn isolated_session_failures_leave_ordinary_dispatch_available() {
        use crate::demo::fakes::{FakeSource, genesis, started_node};
        let blocks = [genesis()];
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let spare = Spare::for_history(&node, Instant::now() + Duration::from_secs(60))
            .await
            .unwrap();
        for error in [
            SourceError::Transport("offline".into()),
            SourceError::Http {
                status: 502,
                body: String::new(),
            },
        ] {
            sources[0].with(|s| s.fail_next.push_back(error));
            assert!(
                spare
                    .call_next(&mut vec![0], |s| async move { s.tip_height().await })
                    .await
                    .unwrap()
                    .unwrap()
                    .1
                    .is_err()
            );
            let start = Instant::now();
            assert_eq!(
                node.call(0, |s| async move { s.tip_height().await })
                    .await
                    .unwrap(),
                0
            );
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
        sources[0].with(|s| {
            s.fail_next.push_back(SourceError::RateLimited {
                retry_after: Some(120),
            })
        });
        let _ = spare
            .call_next(&mut vec![0], |s| async move { s.tip_height().await })
            .await
            .unwrap();
        assert_eq!(
            node.call(0, |s| async move { s.tip_height().await }).await,
            Err(SourceError::Cooling)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ordinary_chain_following_leaves_the_block_cache_unpinned() {
        use crate::demo::fakes::{FakeSource, build_chain, started_node};
        let blocks = build_chain(8, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        assert!(lock(&node.blocks).recent.is_empty());
        assert_eq!(
            sources.each_ref().map(|s| s.with(|st| st.raw_block_calls)),
            [0, 0]
        );
    }

    #[test]
    fn verified_cache_evicts_the_least_recently_used_transaction() {
        use crate::demo::fakes::coinbase;
        let mut cache = Cache::default();
        let ids: Vec<_> = (0..20_000)
            .map(|n| {
                let tx = Arc::new(coinbase(n, 7));
                let id = tx.compute_txid();
                cache.cache_tx(id, tx);
                id
            })
            .collect();
        assert!(cache.verified.get(ids[0]).is_some());
        let extra = Arc::new(coinbase(20_000, 7));
        cache.cache_tx(extra.compute_txid(), extra);
        assert_eq!(cache.verified.txs.len(), 20_000);
        assert!(cache.verified.get(ids[0]).is_some());
        assert!(cache.verified.get(ids[1]).is_none());
    }

    #[test]
    fn status_uses_block_position_then_mempool_height_and_display_txid() {
        let mut history = HistoryData::default();
        assert_eq!(HistoryData::default().finish().status(), None);
        for (id, height, pos) in [
            (1, -1, None),
            (4, 8, Some(1)),
            (3, 0, None),
            (5, 8, Some(0)),
            (2, 0, None),
        ] {
            history.entries.push(Entry {
                txid: format!("{id:064x}").parse().unwrap(),
                height,
                pos,
                fee: 0,
            });
        }
        let history = history.finish();
        assert_eq!(
            history.status().as_deref(),
            Some("b7a63cd793ecc50dadbd1f459ce8c196d814f053710d8313d8e0026499ac58ec")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn remembered_and_verified_bytes_share_one_budget_and_evict_idle_scripts_first() {
        use crate::demo::fakes::{FakeSource, build_chain, coinbase, started_node};
        let blocks = build_chain(1, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        let tx = coinbase(1, 7);
        let id = tx.compute_txid();
        // Each distinct script has about 1 MiB of relevant output data.
        let count = (1024 * 1024 / size_of::<(u32, u64)>()) as u32;
        let outputs: Box<[(u32, u64)]> = (0..count).map(|n| (n, 1)).collect();
        let mut pins = Vec::new();
        for n in 0..63 {
            let sh = [n; 32];
            let pin = node.pin_history(sh);
            let known = KnownTx {
                outputs: outputs.clone(),
                ..Default::default()
            };
            lock(&node.history_cache)
                .remember(sh, id, Arc::new(known))
                .unwrap();
            if n == 0 {
                pins.push(pin);
            }
        }
        let mut large = tx;
        large.input[0].witness.push(vec![0; 2 * 1024 * 1024]);
        let mut cache = lock(&node.history_cache);
        cache.cache_tx(id, Arc::new(large));
        assert!(cache.scripts.contains_key(&[0; 32]));
        assert!(!cache.scripts.contains_key(&[1; 32]));
        assert!(cache.scripts.contains_key(&[62; 32]));
        assert!(cache.verified.get(id).is_some());
        assert!(cache.remembered_bytes + cache.verified.bytes <= 64 * 1024 * 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn old_block_rescans_cannot_evict_the_six_recent_verified_bodies() {
        use crate::demo::fakes::{FakeSource, build_chain, started_node};
        let blocks = build_chain(7, 7);
        let sources = ["a", "b"].map(|n| FakeSource::honest(n, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        let mut worker = std::pin::pin!(node.follow_recent_blocks());
        assert!(futures::poll!(&mut worker).is_pending());
        for b in &blocks[2..] {
            node.get_block(b.block_hash()).await.unwrap();
        }
        // Share the buffer to apply a full cache's worth of pressure cheaply.
        let raw = Arc::new(vec![0; 4 * 1024 * 1024]);
        {
            let mut cache = lock(&node.blocks);
            for n in 0..64 {
                cache.insert(BlockHash::from_byte_array([n; 32]), raw.clone());
            }
        }
        node.get_block(blocks[1].block_hash()).await.unwrap();
        let cache = lock(&node.blocks);
        for b in &blocks[2..] {
            assert!(cache.get(&b.block_hash()).is_some());
        }
        assert!(cache.bytes <= BLOCK_CACHE_BYTES);
    }
}
