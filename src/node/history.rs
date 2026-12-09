//! Address history from the union of independently paged script indexes.
//! Index rows nominate transactions. Only verified bytes, prevouts and
//! merkle positions enter the wallet's balance, coins and status.
use super::electrum::{ProofCheck, Spare};
use super::*;
use crate::source::HistoryItem;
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

fn too_long() -> RpcError {
    RpcError::new(1, "address history too long")
}
const UNPINNED_SCRIPTS: usize = 5000;
const TTL: Duration = Duration::from_secs(60);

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
    spent: Box<[OutPoint]>,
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
}

type Remembered = HashMap<Txid, Arc<KnownTx>>;

struct Script {
    // Admission only. Chain maintenance and warnings never wait for a lookup.
    lookup: Arc<tokio::sync::Semaphore>,
    remembered: Remembered,
    bytes: usize,
    too_long: bool,
    pins: usize,
    last_used: u64,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            lookup: Arc::new(tokio::sync::Semaphore::new(1)),
            remembered: HashMap::new(),
            bytes: 0,
            too_long: false,
            pins: 0,
            last_used: 0,
        }
    }
}

/// A live subscription or lookup keeps the script out of the eviction queue.
pub(crate) struct HistoryPin {
    cache: Arc<Mutex<Cache>>,
    sh: [u8; 32],
    lookup: Arc<tokio::sync::Semaphore>,
}

impl Drop for HistoryPin {
    fn drop(&mut self) {
        let mut cache = lock(&self.cache);
        let script = cache.scripts.get_mut(&self.sh).expect("pinned script");
        script.pins -= 1;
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

#[derive(Default)]
pub(super) struct Cache {
    scripts: HashMap<[u8; 32], Script>,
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
        self.remembered_bytes -= self.scripts.remove(&oldest).expect("idle script").bytes;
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

    fn remember(&mut self, sh: [u8; 32], id: Txid, known: Arc<KnownTx>) -> Result<(), RpcError> {
        let script = &self.scripts[&sh];
        let old = script.remembered.get(&id).map_or(0, |tx| tx.bytes());
        let spend = !known.wallet_inputs.is_empty();
        if old == 0 && script.remembered.len() >= SCRIPT_ENTRY_LIMIT {
            self.scripts.get_mut(&sh).expect("pinned script").too_long = true;
            if !spend {
                return Err(too_long());
            }
        }
        let size = known.bytes();
        if size > old && !self.make_room(size - old) {
            if old == 0 && !spend {
                return Err(electrum::busy());
            }
            warn!(
                bytes = self.remembered_bytes + size - old,
                "retaining wallet evidence above the history memory budget"
            );
        }
        let script = self.scripts.get_mut(&sh).expect("pinned script");
        script.remembered.insert(id, known);
        script.bytes = script.bytes - old + size;
        self.remembered_bytes = self.remembered_bytes - old + size;
        Ok(())
    }

    fn retain(&mut self, sh: [u8; 32], keep: impl Fn(&Txid) -> bool) {
        let script = self.scripts.get_mut(&sh).expect("pinned script");
        let before = script.remembered.len();
        script.remembered.retain(|id, known| {
            if keep(id) {
                return true;
            }
            script.bytes -= known.bytes();
            self.remembered_bytes -= known.bytes();
            false
        });
        if script.remembered.len() < before {
            script.remembered.shrink_to_fit();
        }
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

    fn insert(&mut self, sh: [u8; 32], entry: Cached) {
        if !entry.history.0.deep_headers.is_empty() {
            return;
        }
        self.map
            .retain(|_, c| c.tip == entry.tip && c.at.elapsed() < TTL);
        // Bound both gap-limit probes for empty scripts and retained wallet data.
        if self.map.len() >= 5000
            || self
                .map
                .values()
                .map(|c| c.history.0.entries.len() + c.history.0.coins.len())
                .sum::<usize>()
                > 100_000
        {
            self.map.clear();
        }
        self.map.insert(sh, entry);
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
        KnownTx {
            confirmation: self.confirmations.get(&id).copied(),
            outputs: tx
                .output
                .iter()
                .enumerate()
                .filter(|(_, o)| self.pays(o))
                .map(|(n, o)| (n as u32, o.value.to_sat()))
                .collect(),
            spent: tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .filter(|o| !o.is_null())
                .collect(),
            wallet_inputs: tx
                .input
                .iter()
                .filter_map(|i| {
                    let out = i.previous_output;
                    Some((out, self.known_wallet_value(out)?))
                })
                .collect(),
            needs_prevouts: !tx.is_coinbase(),
        }
    }

    // Bytes and a best-chain position already prove every outpoint spent.
    // Keep those facts even if the next parent fetch fails or is cancelled.
    fn remember_mined(&mut self, id: Txid, c: Confirmation) -> Result<(), RpcError> {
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
            None => self.direct_facts(id),
        };
        let known = Arc::new(known);
        let mut cache = lock(&self.node.history_cache);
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
            let mut external = HashSet::new();
            for out in &facts.spent {
                if !union.contains_key(&out.txid)
                    && external.insert(out.txid)
                    && external.len() > EXTERNAL_PARENTS
                {
                    return Err(too_long());
                }
            }
            let partial: HashMap<_, _> = facts.wallet_inputs.iter().copied().collect();
            let mut wallet_inputs = Vec::new();
            for &out in &facts.spent {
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
            self.remember_mined(id, c)?;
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
            let block: bitcoin::Block = deserialize(&raw).map_err(|_| electrum::busy())?;
            for (pos, tx) in block.txdata.into_iter().enumerate() {
                self.recent_spends.extend(
                    tx.input
                        .iter()
                        .map(|i| i.previous_output)
                        .filter(|out| !out.is_null()),
                );
                let mut touches = self.known_spend(&tx) || tx.output.iter().any(|o| self.pays(o));
                if !touches {
                    for input in &tx.input {
                        let out = input.previous_output;
                        if !out.is_null() && union.contains_key(&out.txid) {
                            if self.remembered.contains_key(&out.txid) {
                                continue; // known_spend already checked this output
                            }
                            self.load(out.txid).await?;
                            if self.prevout(out).is_some_and(|o| self.pays(o)) {
                                touches = true;
                                break;
                            }
                        }
                    }
                }
                // A listed spender may need an external prevout to establish
                // touch later. Its own inputs must never conflict with itself.
                let id = tx.compute_txid();
                if touches || union.contains_key(&id) {
                    let tx = Arc::new(tx);
                    let new = self.raw.insert(id, tx.clone()).is_none();
                    lock(&self.node.history_cache).cache_mined_tx(id, tx.clone(), hash);
                    let c = self.confirmation(id, hash, height, pos as u32);
                    self.confirmations.insert(id, c);
                    if touches {
                        self.remember_mined(id, c)?;
                        union.entry(id).or_default();
                        found.insert(id);
                    }
                    if new {
                        self.count_bytes(&tx)?;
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
        while let Some((i, reply)) = self
            .spare
            .call_next(&mut sources, |s| source_merkle(s, id))
            .await?
        {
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
        let mut c = Confirmation {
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
        if let Some(entry) = lock(&self.node.history_cache).verified.txs.get_mut(&id) {
            if let Some(prior) = entry.confirmation
                && prior.hash == hash
            {
                c.first_seen = c.first_seen.min(prior.first_seen);
            }
            entry.confirmation = Some(c);
            entry.checked_pending = None;
        }
        c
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
                        self.remember_mined(id, c)?;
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
        members: &HashSet<Txid>,
        history: &mut HistoryData,
        spent: &mut HashSet<OutPoint>,
    ) -> Result<(), RpcError> {
        let mined = facts.confirmation;
        let mut delta = 0i128;
        spent.extend(facts.spent.iter().copied());
        for &(out, value) in &facts.wallet_inputs {
            if !members.contains(&out.txid) {
                return Err(need_explorers());
            }
            delta -= i128::from(value);
        }
        for &(vout, value) in &facts.outputs {
            delta += i128::from(value);
            history.coins.push(Coin {
                out: OutPoint::new(id, vout),
                value,
                height: mined.map_or(0, |c| c.height),
                pos: mined.map(|c| c.pos),
            });
        }
        let (height, pos, fee, balance) = match mined {
            Some(c) => (i64::from(c.height), Some(c.pos), 0, &mut history.confirmed),
            None => {
                let mut inputs = 0i128;
                for &out in &facts.spent {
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
                (
                    if all_mined { 0 } else { -1 },
                    None,
                    u64::try_from(inputs - outputs).map_err(|_| unavailable())?,
                    &mut history.unconfirmed,
                )
            }
        };
        *balance = i64::try_from(i128::from(*balance) + delta).map_err(|_| unavailable())?;
        history.entries.push(Entry {
            txid: id,
            height,
            pos,
            fee,
        });
        Ok(())
    }
}
type CachedBlock = (u32, BlockHash, Arc<Vec<u8>>);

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
        let mut blocks = Vec::new();
        let mut hash = tip;
        for h in (height.saturating_sub(RECENT_BLOCKS - 1)..=height).rev() {
            let raw = lock(&self.blocks).get(&hash).ok_or_else(electrum::busy)?;
            let (header, _): (Header, _) = bitcoin::consensus::encode::deserialize_partial(&raw)
                .map_err(|_| electrum::busy())?;
            blocks.push((h, hash, raw));
            hash = header.prev_blockhash;
        }
        Ok(blocks)
    }

    pub(crate) fn pin_history(&self, sh: [u8; 32]) -> HistoryPin {
        let mut cache = lock(&self.history_cache);
        cache.clock += 1;
        let now = cache.clock;
        let script = cache.scripts.entry(sh).or_default();
        let last_used = script.last_used;
        script.last_used = now;
        script.pins += 1;
        let lookup = script.lookup.clone();
        cache.idle.remove(&(last_used, sh));
        HistoryPin {
            cache: self.history_cache.clone(),
            sh,
            lookup,
        }
    }

    pub(super) fn history_voter(&self, i: usize) -> bool {
        let tip = self.read_chain().tip_hash();
        self.history_voter_at(i, tip)
    }

    fn history_voter_at(&self, i: usize, tip: BlockHash) -> bool {
        if !self.usable(i, self.now()) {
            return false;
        }
        let st = lock(&self.sources[i].state);
        st.follows_us && st.traced_tip == Some(tip)
    }

    pub async fn scripthash_history(&self, sh: [u8; 32]) -> Result<History, RpcError> {
        let until = Instant::now() + Duration::from_secs(60);
        tokio::time::timeout_at(until, self.lookup_history(sh, until))
            .await
            .map_err(|_| electrum::busy())?
    }

    async fn lookup_history(&self, sh: [u8; 32], until: Instant) -> Result<History, RpcError> {
        if !self.is_ready() {
            return Err(unavailable());
        }
        let pin = self.pin_history(sh);
        // Concurrent lookups for this script must observe each other's discoveries.
        let _turn = pin
            .lookup
            .acquire()
            .await
            .expect("script admission stays open");
        let (tip, height) = self.with_chain(|c| (c.tip_hash(), c.tip_height()));
        let eligible: Vec<_> = (0..self.sources.len())
            .map(|i| self.history_voter_at(i, tip))
            .collect();
        let hit = lock(&self.history_cache).hit(sh, tip, &eligible)?;
        if let Some(history) = hit
            && self.read_chain().tip_hash() == tip
        {
            return Ok(history);
        }
        let blocks = self.recent_history_blocks(tip, height)?;
        lock(&self.history_cache).map.remove(&sh);
        let spare = Spare::for_history(self, until).await?;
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
        let proven = self.with_chain(|chain| {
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
            raw: HashMap::new(),
            missing: HashSet::new(),
            all_not_found: HashSet::new(),
            pending: HashMap::new(),
            confirmations: HashMap::new(),
            recent_spends: HashSet::new(),
            remembered,
            bytes: 0,
        };
        let mut touched = check.restore(&mut union, proven);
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
        {
            let mut cache = lock(&self.history_cache);
            // Release displaced and unvouched entries before counting replacements.
            cache.retain(sh, |id| details.contains_key(id));
            for (&id, known) in &details {
                if known.confirmation.is_some()
                    && !cache.scripts[&sh]
                        .remembered
                        .get(&id)
                        .is_some_and(|old| Arc::ptr_eq(old, known))
                {
                    cache.remember(sh, id, known.clone())?;
                }
            }
            if cache.scripts[&sh].too_long {
                return Err(too_long());
            }
        }
        for (&id, known) in &details {
            check.record(id, known, &touched, &mut history, &mut spent)?;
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
        let mut cache = lock(&self.history_cache);
        for (&id, known) in &details {
            if known.confirmation.is_none() {
                cache.remember(sh, id, known.clone())?;
            }
        }
        if cache.scripts[&sh].too_long {
            return Err(too_long());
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
        Ok(history)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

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
