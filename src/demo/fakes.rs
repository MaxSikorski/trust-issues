//! Deterministic regtest chains and fake explorers that can be told to lie,
//! withhold, rate-limit or drop broadcasts. Used by the demo and the tests.
//! No network, no keys, no real coins.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::node::{ManualClock, Node, Settings};
use crate::source::{FeeMap, HistoryItem, MerkleProof, Outspend, Source, SourceError, TxStatus};
use async_trait::async_trait;
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Txid, Witness,
};

pub const REGTEST_BITS: u32 = 0x207f_ffff;

pub fn genesis() -> Block {
    bitcoin::constants::genesis_block(Network::Regtest)
}

pub fn coinbase(height: u32, tag: u8) -> Transaction {
    let mut sig = height.to_le_bytes().to_vec();
    sig.push(tag);
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(sig),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50 * 100_000_000),
            script_pubkey: p2wpkh_like(tag),
        }],
    }
}

/// A 22-byte witness-v0 script (keeps test transactions well clear of 64 bytes).
pub fn p2wpkh_like(tag: u8) -> ScriptBuf {
    let mut s = vec![0x00, 0x14];
    s.extend([tag; 20]);
    ScriptBuf::from_bytes(s)
}

/// Spend output `vout` of `prev`, paying `value` sat.
pub fn spend(prev: &Transaction, vout: u32, value: u64, tag: u8) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: prev.compute_txid(),
                vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: p2wpkh_like(tag),
        }],
    }
}

pub fn mine(prev: &Header, height: u32, mut txs: Vec<Transaction>, tag: u8, bits: u32) -> Block {
    txs.insert(0, coinbase(height, tag));
    let mut block = Block {
        header: Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: prev.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: prev.time + 600,
            bits: CompactTarget::from_consensus(bits),
            nonce: 0,
        },
        txdata: txs,
    };
    block.header.merkle_root = block.compute_merkle_root().expect("has txs");
    while block.header.validate_pow(block.header.target()).is_err() {
        block.header.nonce += 1;
    }
    block
}

/// A chain from regtest genesis: `blocks[h]` is the block at height `h`.
pub fn build_chain(len: u32, tag: u8) -> Vec<Block> {
    let mut blocks = vec![genesis()];
    extend(&mut blocks, len, tag);
    blocks
}

/// Keep the requested header but use an unknown segwit flag in the body.
pub fn unreadable_block(block: &Block) -> Vec<u8> {
    let mut tx = block.txdata[0].clone();
    tx.input[0].witness = Witness::from_slice(&[[0; 32]]);
    let mut bytes = serialize(&tx);
    // Four version bytes, then the marker and flag.
    bytes[5] = 0x02;
    let mut raw = serialize(&block.header);
    raw.push(1);
    raw.extend(bytes);
    raw
}

pub fn extend(blocks: &mut Vec<Block>, n: u32, tag: u8) {
    for _ in 0..n {
        let prev = blocks.last().expect("non-empty").header;
        let h = blocks.len() as u32;
        blocks.push(mine(&prev, h, vec![], tag, REGTEST_BITS));
    }
}

/// A copy of `blocks[..=fork_at]` extended by `n` different blocks.
pub fn fork(blocks: &[Block], fork_at: u32, n: u32, tag: u8) -> Vec<Block> {
    let mut f = blocks[..=fork_at as usize].to_vec();
    extend(&mut f, n, tag);
    f
}

pub use crate::proof::merkle_branch;

type ChainPages = HashMap<([u8; 32], Option<Txid>), Result<Vec<HistoryItem>, SourceError>>;

#[derive(Default)]
pub struct FakeState {
    pub blocks: Vec<Block>,
    /// Withholding: show nothing above this height.
    pub visible: u32,
    pub genesis_override: Option<BlockHash>,
    /// Every call fails with this.
    pub fail: Option<SourceError>,
    /// The next calls fail with these, one each, front first; then the
    /// source answers normally again (a flaky explorer or Tor circuit).
    pub fail_next: VecDeque<SourceError>,
    pub tamper_blocks: bool,
    /// Return these bytes even when they cannot be decoded.
    pub raw_block_bytes: HashMap<BlockHash, Vec<u8>>,
    pub raw_tx_bytes: HashMap<Txid, Vec<u8>>,
    /// header(hash) answers this instead of the truth.
    pub header_lie: Option<Header>,
    /// tip_hash answers this instead of the truth.
    pub tip_lie: Option<BlockHash>,
    /// Lies for specific outspend lookups.
    pub outspend_lie: HashMap<(Txid, u32), Outspend>,
    pub fees: FeeMap,
    /// Reject broadcasts with this HTTP 400 body.
    pub reject_body: Option<String>,
    /// Accept broadcasts but then forget them (drop their bytes).
    pub forget_broadcasts: bool,
    /// Refuse a broadcast whose parent it doesn't have, like a real mempool.
    pub refuse_orphans: bool,
    pub received: Vec<String>,
    /// Scripted pages can omit, add or lag entries, or fail at a specific cursor.
    pub chain_pages: ChainPages,
    pub mempool_lists: HashMap<[u8; 32], Result<Vec<HistoryItem>, SourceError>>,
    pub mempool: HashMap<Txid, Transaction>,
    pub mempool_txids_calls: usize,
    /// Override the shared list independently of the available transaction bytes.
    pub mempool_ids: Option<Result<Vec<Txid>, SourceError>>,
    /// Serve these transaction bytes independently of the block and its proof.
    pub raw_tx_override: Option<Transaction>,
    /// Lie: answer every status as confirmed in this block, known or not.
    pub claim_confirmed_in: Option<BlockHash>,
    /// Only the raw-transaction read fails, with this error.
    pub raw_tx_fail: Option<SourceError>,
    pub raw_tx_delay: Option<Duration>,
    /// Only the Merkle endpoint fails.
    pub merkle_error: Option<SourceError>,
    /// Lies for specific transactions' status, raw bytes and Merkle proofs.
    pub status_lie: HashMap<Txid, TxStatus>,
    pub raw_tx_lie: HashMap<Txid, Transaction>,
    pub merkle_lie: HashMap<Txid, MerkleProof>,
    /// The next this many outspend lookups fail as a broken circuit would.
    pub outspend_failures: usize,
    pub calls: usize,
    pub request_delay: Option<Duration>,
    pub status_calls: usize,
    pub missing_status: Option<Txid>,
    /// Return HTTP 404 for unknown txids. By default, return unconfirmed like Blockstream electrs.
    pub unknown_status_404: bool,
    /// Includes reads cancelled during either delay.
    pub raw_tx_starts: usize,
    pub raw_tx_calls: usize,
    pub last_raw_tx: Option<Txid>,
    pub isolated_calls: usize,
    pub merkle_calls: usize,
    pub outspend_calls: usize,
    pub history_isolations: usize,
    /// Delay either chain pages (true) or mempool lists (false).
    pub history_delay: Option<(bool, Duration)>,
    pub delayed_lists: usize,
    pub list_order: Option<Vec<[u8; 32]>>,
    /// How many times `raw_block` was asked.
    pub raw_block_calls: usize,
    /// Wait before the first byte of a block.
    pub raw_block_delay: Option<Duration>,
    /// Wait between the first byte and the rest of the block.
    pub raw_block_body_delay: Option<Duration>,
    /// How many times `header` was asked.
    pub header_calls: usize,
    pub header_hashes: Option<Vec<BlockHash>>,
    /// `header` waits this long before answering (a slow explorer).
    pub header_delay: Option<Duration>,
    /// How many times `block_hash_at` was asked.
    pub hash_at_calls: usize,
    /// Requested heights, when a test is tracking the order of lookups.
    pub hash_at_heights: Option<Vec<u32>>,
    /// How many times `tip_height` was asked.
    pub tip_height_calls: usize,
    /// Only the tip height endpoint fails.
    pub tip_height_error: Option<SourceError>,
    /// Only this hash-at-height lookup fails.
    pub hash_at_error: Option<(u32, SourceError)>,
    /// An archive miss while walking headers by hash.
    pub missing_header: Option<BlockHash>,
    /// `block_hash_at` waits this long before answering.
    pub hash_at_delay: Option<Duration>,
    /// `raw_block` answers "not found" for these (withholding a block
    /// while showing its header).
    pub withheld_blocks: HashSet<BlockHash>,
    /// `blocks[i]` is at height `height_offset + i` for `tip_height` and
    /// `block_hash_at` (real signet blocks sit at real heights).
    pub height_offset: u32,
    /// `block_hash_at` answers these first (a header far below the rest).
    pub at_height: HashMap<u32, BlockHash>,
    /// `header` answers these by hash before looking in `blocks`: headers
    /// below the ones it shows (or, set by a test, lies about them).
    pub extra_headers: HashMap<BlockHash, Header>,
    /// `headers_down_from` lists up to this many headers, like Esplora's
    /// `/blocks/{height}` (10). `None`: no such endpoint ("not found").
    pub bulk_page: Option<usize>,
    /// How many times `headers_down_from` was asked.
    pub bulk_calls: usize,
    /// Changes each bulk answer before it's given (a lying or broken list).
    pub bulk_tamper: Option<BulkTamper>,
    /// The next bulk answer is this error instead.
    pub bulk_error: Option<SourceError>,
    /// Every bulk answer is this error instead (a broken `/blocks` route).
    pub bulk_error_always: Option<SourceError>,
    /// `headers_down_from` waits this long before answering.
    pub bulk_delay: Option<Duration>,
    /// `header` (except for the shown tip) and `headers_down_from` answer
    /// `Cooling`, so nothing counts as sent: a second source that vouches
    /// for the tip and stays out of the walk's request counts.
    pub tip_only: bool,
}

/// Changes a bulk answer (see [`FakeState::bulk_tamper`]).
pub type BulkTamper = fn(&mut Vec<(u32, Header)>);

pub struct FakeSource {
    pub name: String,
    pub state: Arc<Mutex<FakeState>>,
    isolated: bool,
}

impl FakeSource {
    pub fn honest(name: &str, blocks: &[Block]) -> Arc<Self> {
        let mut fees = FeeMap::new();
        fees.insert(1, 20.0);
        fees.insert(6, 10.0);
        fees.insert(144, 2.0);
        Arc::new(Self {
            name: name.into(),
            isolated: false,
            state: Arc::new(Mutex::new(FakeState {
                visible: blocks.len() as u32 - 1,
                blocks: blocks.to_vec(),
                fees,
                ..Default::default()
            })),
        })
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut FakeState) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    /// Replace this source's chain and show all of it.
    pub fn set_chain(&self, blocks: &[Block]) {
        self.with(|s| {
            s.blocks = blocks.to_vec();
            s.visible = blocks.len() as u32 - 1;
        });
    }

    fn visible_blocks(s: &FakeState) -> &[Block] {
        &s.blocks[..=(s.visible as usize).min(s.blocks.len() - 1)]
    }

    async fn guard(&self) -> Result<std::sync::MutexGuard<'_, FakeState>, SourceError> {
        let delay = self.with(|s| s.request_delay);
        if let Some(d) = delay {
            crate::time::sleep(d).await;
        }
        let mut s = self.state.lock().unwrap();
        s.calls += 1;
        s.isolated_calls += usize::from(self.isolated);
        if let Some(e) = &s.fail {
            return Err(e.clone());
        }
        if let Some(e) = s.fail_next.pop_front() {
            return Err(e);
        }
        Ok(s)
    }

    async fn delay_list(&self, page: bool) {
        let delay = self.with(|s| {
            let (_, delay) = s.history_delay.filter(|(chain, _)| *chain == page)?;
            s.delayed_lists += 1;
            Some(delay)
        });
        if let Some(delay) = delay {
            crate::time::sleep(delay).await;
        }
    }

    fn find_tx(s: &FakeState, txid: Txid) -> Option<(Transaction, Option<(u32, usize)>)> {
        for (h, b) in Self::visible_blocks(s).iter().enumerate() {
            if let Some(pos) = b.txdata.iter().position(|t| t.compute_txid() == txid) {
                return Some((b.txdata[pos].clone(), Some((h as u32, pos))));
            }
        }
        s.mempool.get(&txid).map(|t| (t.clone(), None))
    }
}

#[async_trait]
impl Source for FakeSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn history_session(self: Arc<Self>) -> Result<Arc<dyn Source>, SourceError> {
        self.with(|s| s.history_isolations += 1);
        Ok(Arc::new(Self {
            name: self.name.clone(),
            state: self.state.clone(),
            isolated: true,
        }))
    }

    async fn scripthash_chain_txs(
        &self,
        sh: [u8; 32],
        after: Option<Txid>,
    ) -> Result<Vec<HistoryItem>, SourceError> {
        self.delay_list(true).await;
        self.guard()
            .await?
            .chain_pages
            .get(&(sh, after))
            .cloned()
            .unwrap_or(Ok(vec![]))
    }
    async fn scripthash_mempool_txs(&self, sh: [u8; 32]) -> Result<Vec<HistoryItem>, SourceError> {
        self.delay_list(false).await;
        let mut state = self.guard().await?;
        if let Some(order) = &mut state.list_order {
            order.push(sh);
        }
        state.mempool_lists.get(&sh).cloned().unwrap_or(Ok(vec![]))
    }

    async fn mempool_txids(&self) -> Result<Vec<Txid>, SourceError> {
        self.with(|s| s.mempool_txids_calls += 1);
        let state = self.guard().await?;
        if let Some(reply) = &state.mempool_ids {
            return reply.clone();
        }
        let mut ids: Vec<_> = state.mempool.keys().copied().collect();
        ids.sort_unstable();
        Ok(ids)
    }

    async fn tip_hash(&self) -> Result<BlockHash, SourceError> {
        let s = self.guard().await?;
        if let Some(h) = s.tip_lie {
            return Ok(h);
        }
        Ok(Self::visible_blocks(&s).last().unwrap().block_hash())
    }

    async fn tip_height(&self) -> Result<u32, SourceError> {
        self.with(|s| s.tip_height_calls += 1);
        let s = self.guard().await?;
        if let Some(e) = &s.tip_height_error {
            return Err(e.clone());
        }
        Ok(s.height_offset + Self::visible_blocks(&s).len() as u32 - 1)
    }

    async fn block_hash_at(&self, height: u32) -> Result<BlockHash, SourceError> {
        let delay = self.with(|s| {
            s.hash_at_calls += 1;
            if let Some(heights) = &mut s.hash_at_heights {
                heights.push(height);
            }
            s.hash_at_delay
        });
        if let Some(d) = delay {
            crate::time::sleep(d).await;
        }
        let s = self.guard().await?;
        if let Some((at, error)) = &s.hash_at_error
            && *at == height
        {
            return Err(error.clone());
        }
        if height == 0
            && let Some(g) = s.genesis_override
        {
            return Ok(g);
        }
        if let Some(h) = s.at_height.get(&height) {
            return Ok(*h);
        }
        let Some(i) = height.checked_sub(s.height_offset) else {
            return Err(SourceError::NotFound);
        };
        Self::visible_blocks(&s)
            .get(i as usize)
            .map(|b| b.block_hash())
            .ok_or(SourceError::NotFound)
    }

    async fn header(&self, hash: BlockHash) -> Result<Header, SourceError> {
        let delay = {
            let mut s = self.state.lock().unwrap();
            s.header_calls += 1;
            if let Some(hashes) = &mut s.header_hashes {
                hashes.push(hash);
            }
            s.header_delay
        };
        if let Some(d) = delay {
            crate::time::sleep(d).await;
        }
        let s = self.guard().await?;
        if s.tip_only && Self::visible_blocks(&s).last().map(|b| b.block_hash()) != Some(hash) {
            return Err(SourceError::Cooling);
        }
        if s.missing_header == Some(hash) {
            return Err(SourceError::NotFound);
        }
        if let Some(h) = s.header_lie {
            return Ok(h);
        }
        if let Some(h) = s.extra_headers.get(&hash) {
            return Ok(*h);
        }
        s.blocks
            .iter()
            .find(|b| b.block_hash() == hash)
            .map(|b| b.header)
            .ok_or(SourceError::NotFound)
    }

    /// Like electrs: the block at `height` on the shown chain, then down
    /// by parent hash (`extra_headers` first), stopping after genesis.
    async fn headers_down_from(
        &self,
        height: u32,
        max: usize,
    ) -> Result<Vec<(u32, Header)>, SourceError> {
        let (page, delay) = {
            let mut s = self.state.lock().unwrap();
            s.bulk_calls += 1;
            if s.tip_only {
                return Err(SourceError::Cooling);
            }
            // No endpoint, so nothing to ask (but a down source is down).
            let Some(page) = s.bulk_page else {
                return Err(s.fail.clone().unwrap_or(SourceError::NotFound));
            };
            if let Some(e) = s.bulk_error.take().or_else(|| s.bulk_error_always.clone()) {
                return Err(e);
            }
            (page.min(max), s.bulk_delay)
        };
        if let Some(d) = delay {
            crate::time::sleep(d).await;
        }
        let s = self.guard().await?;
        let start = height
            .checked_sub(s.height_offset)
            .and_then(|i| Self::visible_blocks(&s).get(i as usize))
            .ok_or(SourceError::NotFound)?;
        let mut list = vec![(height, start.header)];
        while list.len() < page {
            let &(h, child) = list.last().unwrap();
            let Some(below) = h.checked_sub(1) else { break };
            let parent = child.prev_blockhash;
            let Some(header) = s.extra_headers.get(&parent).copied().or_else(|| {
                s.blocks
                    .iter()
                    .find(|b| b.block_hash() == parent)
                    .map(|b| b.header)
            }) else {
                break;
            };
            list.push((below, header));
        }
        if let Some(tamper) = s.bulk_tamper {
            tamper(&mut list);
        }
        Ok(list)
    }

    async fn raw_block(&self, hash: BlockHash) -> Result<Vec<u8>, SourceError> {
        self.raw_block_with_progress(hash, &AtomicBool::new(false))
            .await
    }

    async fn raw_block_with_progress(
        &self,
        hash: BlockHash,
        started: &AtomicBool,
    ) -> Result<Vec<u8>, SourceError> {
        let (first_byte_delay, body_delay) = {
            let mut s = self.state.lock().unwrap();
            s.raw_block_calls += 1;
            (s.raw_block_delay, s.raw_block_body_delay)
        };
        if let Some(d) = first_byte_delay {
            crate::time::sleep(d).await;
        }
        started.store(true, Ordering::Relaxed);
        if let Some(d) = body_delay {
            crate::time::sleep(d).await;
        }
        let s = self.guard().await?;
        if s.withheld_blocks.contains(&hash) {
            return Err(SourceError::NotFound);
        }
        if let Some(raw) = s.raw_block_bytes.get(&hash) {
            return Ok(raw.clone());
        }
        let mut b = s
            .blocks
            .iter()
            .find(|b| b.block_hash() == hash)
            .cloned()
            .ok_or(SourceError::NotFound)?;
        if s.tamper_blocks {
            b.txdata[0].output[0].value = Amount::from_sat(21_000_000 * 100_000_000);
        }
        Ok(serialize(&b))
    }

    async fn raw_tx(&self, txid: Txid) -> Result<Vec<u8>, SourceError> {
        if let Some(delay) = self.with(|s| {
            s.raw_tx_starts += 1;
            s.raw_tx_delay
        }) {
            crate::time::sleep(delay).await;
        }
        let mut s = self.guard().await?;
        s.raw_tx_calls += 1;
        s.last_raw_tx = Some(txid);
        if let Some(e) = &s.raw_tx_fail {
            return Err(e.clone());
        }
        if let Some(raw) = s.raw_tx_bytes.get(&txid) {
            return Ok(raw.clone());
        }
        if let Some(tx) = s.raw_tx_override.as_ref().or(s.raw_tx_lie.get(&txid)) {
            return Ok(serialize(tx));
        }
        Self::find_tx(&s, txid)
            .map(|(t, _)| serialize(&t))
            .ok_or(SourceError::NotFound)
    }

    async fn tx_status(&self, txid: Txid) -> Result<TxStatus, SourceError> {
        self.with(|s| s.status_calls += 1);
        let s = self.guard().await?;
        if let Some(hash) = s.claim_confirmed_in {
            return Ok(TxStatus {
                confirmed: true,
                block_height: Some(1),
                block_hash: Some(hash),
            });
        }
        if let Some(status) = s.status_lie.get(&txid) {
            return Ok(status.clone());
        }
        if s.missing_status == Some(txid) {
            return Err(SourceError::NotFound);
        }
        match Self::find_tx(&s, txid) {
            Some((_, Some((h, _)))) => Ok(TxStatus {
                confirmed: true,
                block_height: Some(h),
                block_hash: Some(s.blocks[h as usize].block_hash()),
            }),
            None if s.unknown_status_404 => Err(SourceError::NotFound),
            _ => Ok(TxStatus {
                confirmed: false,
                block_height: None,
                block_hash: None,
            }),
        }
    }

    async fn merkle_proof(&self, txid: Txid) -> Result<MerkleProof, SourceError> {
        let mut s = self.guard().await?;
        s.merkle_calls += 1;
        if let Some(e) = &s.merkle_error {
            return Err(e.clone());
        }
        if let Some(proof) = s.merkle_lie.get(&txid) {
            return Ok(proof.clone());
        }
        match Self::find_tx(&s, txid) {
            Some((_, Some((h, pos)))) => Ok(MerkleProof {
                block_height: h,
                merkle: merkle_branch(&s.blocks[h as usize], pos),
                pos: pos as u32,
            }),
            _ => Err(SourceError::NotFound),
        }
    }

    async fn outspend(&self, txid: Txid, vout: u32) -> Result<Outspend, SourceError> {
        let mut s = self.guard().await?;
        s.outspend_calls += 1;
        if s.outspend_failures > 0 {
            s.outspend_failures -= 1;
            return Err(SourceError::Transport("circuit failed".into()));
        }
        if let Some(o) = s.outspend_lie.get(&(txid, vout)) {
            return Ok(o.clone());
        }
        let target = OutPoint { txid, vout };
        let in_blocks = Self::visible_blocks(&s)
            .iter()
            .flat_map(|b| b.txdata.iter());
        for t in in_blocks.chain(s.mempool.values()) {
            if let Some(vin) = t.input.iter().position(|i| i.previous_output == target) {
                return Ok(Outspend {
                    spent: true,
                    txid: Some(t.compute_txid()),
                    vin: Some(vin as u32),
                });
            }
        }
        Ok(Outspend {
            spent: false,
            txid: None,
            vin: None,
        })
    }

    async fn fee_estimates(&self) -> Result<FeeMap, SourceError> {
        let s = self.guard().await?;
        Ok(s.fees.clone())
    }

    async fn broadcast(&self, tx_hex: &str) -> Result<Txid, SourceError> {
        let mut s = self.guard().await?;
        s.received.push(tx_hex.to_string());
        if let Some(body) = &s.reject_body {
            return Err(SourceError::Http {
                status: 400,
                body: body.clone(),
            });
        }
        let bytes = <Vec<u8> as bitcoin::hex::FromHex>::from_hex(tx_hex).map_err(|_| {
            SourceError::Http {
                status: 400,
                body: "bad hex".into(),
            }
        })?;
        let tx: Transaction =
            bitcoin::consensus::encode::deserialize(&bytes).map_err(|_| SourceError::Http {
                status: 400,
                body: "TX decode failed".into(),
            })?;
        if s.refuse_orphans
            && tx
                .input
                .iter()
                .any(|i| Self::find_tx(&s, i.previous_output.txid).is_none())
        {
            return Err(SourceError::Http {
                status: 400,
                body: r#"sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}"#.into(),
            });
        }
        let txid = tx.compute_txid();
        if !s.forget_broadcasts {
            s.mempool.insert(txid, tx);
        }
        Ok(txid)
    }
}

pub fn tx_hex(tx: &Transaction) -> String {
    serialize(tx).to_lower_hex_string()
}

pub fn fixed_jitter() -> f64 {
    0.0
}

pub fn settings(checkpoint: Option<(u32, BlockHash)>) -> Settings {
    Settings {
        network: Network::Regtest,
        checkpoint,
        electrum_headers_from: None,
        fee_ceiling_sat_vb: 1000.0,
        requests_per_sec: 2.0,
        burst: 1_000_000.0,
        jitter: fixed_jitter,
    }
}

/// A node over these fakes, its clock set just after `blocks`' tip, started
/// from genesis and ticked once.
pub async fn started_node(
    sources: &[Arc<FakeSource>],
    blocks: &[Block],
) -> (Arc<Node>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(
        u64::from(blocks.last().unwrap().header.time) + 60,
    ));
    let dyns: Vec<Arc<dyn Source>> = sources
        .iter()
        .map(|s| s.clone() as Arc<dyn Source>)
        .collect();
    let node = Arc::new(Node::new(
        settings(Some((0, genesis().block_hash()))),
        dyns,
        clock.clone(),
    ));
    node.start().await.expect("start");
    node.tick().await;
    (node, clock)
}

pub fn alarm_codes(node: &Node) -> Vec<String> {
    node.alarms().keys().cloned().collect()
}

pub fn sorted<T: Ord>(v: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut v: Vec<T> = v.into_iter().collect();
    v.sort();
    v
}
