//! Explorer admission for Electrum. Each wallet operation gets one permit and
//! shares one spare-token deadline across its reads, proofs and fallbacks.
use super::*;
use bitcoin::Wtxid;
use std::borrow::Cow;
use tokio::sync::{OwnedSemaphorePermit, watch};

const LOOKUP_WAIT: Duration = Duration::from_secs(10);
const RELAY_WAIT: Duration = Duration::from_secs(30);
/// After an unconfirmed answer, how long to wait for each remaining source
/// while none has claimed confirmation.
const STATUS_STEP: Duration = Duration::from_secs(3);

pub(crate) fn busy() -> RpcError {
    RpcError::new(RPC_MISC_ERROR, "explorers are busy, try again shortly")
}

fn tx_lookup_failed() -> RpcError {
    RpcError::new(RPC_MISC_ERROR, "Transaction lookup failed; try again")
}

enum RawTx {
    Found(Transaction),
    OtherWitness,
    NoCopy { agreed: bool },
}

/// Where a wallet transaction is, as far as we know.
enum TxPosition {
    /// Proven: the block's header is ours and its merkle proof or body checked out.
    Mined(BlockHash, u32),
    /// An explorer said it isn't confirmed and none proved otherwise.
    Unconfirmed,
    /// No explorer told us either way.
    Unknown,
}

/// How many unsettled blocks-after-our-tip to remember per source.
const AHEAD_CLAIMS_MAX: usize = 16;

/// What a merkle proof told us.
pub(super) enum ProofCheck {
    Verified(BlockHash),
    /// The proof, or the explorer's own answers about it, are wrong.
    Wrong,
    /// We couldn't check it yet: it's in the block after our tip, or another
    /// explorer's vote for an old header failed. That says nothing about the
    /// explorer that supplied it.
    Unknown,
}

pub(super) struct Spare<'a> {
    node: &'a Node,
    until: Instant,
    sessions: Option<HashMap<usize, Arc<dyn Source>>>,
    address_lookup: bool,
    _permit: OwnedSemaphorePermit,
}

impl<'a> Spare<'a> {
    fn new(node: &'a Node, until: Instant) -> Result<Self, RpcError> {
        Ok(Self {
            node,
            until,
            sessions: None,
            address_lookup: false,
            _permit: node
                .electrum_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| busy())?,
        })
    }

    pub(super) async fn for_history(node: &'a Node, until: Instant) -> Result<Self, RpcError> {
        let mut spare = Self::new(node, until)?;
        let sources = loop {
            let usable = node.usable_list();
            if usable.iter().filter(|&&i| node.history_voter(i)).count() < MIN_AGREEING {
                return Err(history::need_explorers());
            }
            let now = Instant::now();
            let ready: Vec<_> = usable
                .into_iter()
                .filter(|&i| {
                    let mut st = lock(&node.sources[i].state);
                    st.booked == 0
                        && st.cooling_until.is_none_or(|t| t <= now)
                        && st.bucket.has_spare(now)
                })
                .collect();
            if ready.iter().filter(|&&i| node.history_voter(i)).count() >= MIN_AGREEING {
                break ready;
            }
            spare.wait_for_spare(until).await?;
        };
        spare.open_sessions(sources);
        spare.address_lookup = true;
        Ok(spare)
    }

    fn open_sessions(&mut self, sources: Vec<usize>) {
        self.sessions = Some(
            sources
                .into_iter()
                .filter_map(|i| {
                    Some((
                        i,
                        self.node.sources[i].source.clone().history_session().ok()?,
                    ))
                })
                .collect(),
        );
    }

    pub(super) fn history_sources(&self) -> Vec<usize> {
        let mut sources = self.node.usable_list();
        if let Some(sessions) = &self.sessions {
            sources.retain(|i| sessions.contains_key(i));
        }
        sources
    }

    fn for_transaction(node: &'a Node) -> Result<Self, RpcError> {
        let mut spare = Self::new(node, Instant::now() + LOOKUP_WAIT)?;
        spare.open_sessions(node.usable_list());
        Ok(spare)
    }

    fn cooling(&self, i: usize) -> bool {
        lock(&self.node.sources[i].state)
            .cooling_until
            .is_some_and(|t| t > Instant::now())
    }

    fn try_take(&self, i: usize, until: Instant, kind: RequestKind) -> bool {
        let mut st = lock(&self.node.sources[i].state);
        let now = Instant::now();
        now < until
            && st.allows_request(self.node.now(), kind)
            && st.booked == 0
            && st.cooling_until.is_none_or(|t| now >= t)
            && st.bucket.try_take_spare(now)
    }

    async fn wait_for_spare(&self, until: Instant) -> Result<(), RpcError> {
        let now = Instant::now();
        if now >= until {
            return Err(busy());
        }
        tokio::time::sleep_until(until.min(now + Duration::from_millis(250))).await;
        Ok(())
    }

    /// Dispatch to the first eligible source with a spare token. Only sources
    /// actually tried are removed, so a busy first choice cannot stall its peers.
    pub(super) async fn call_next<T, Fut: Future<Output = Result<T, SourceError>>>(
        &self,
        sources: &mut Vec<usize>,
        f: impl FnOnce(Arc<dyn Source>) -> Fut,
    ) -> Result<Option<(usize, Result<T, SourceError>)>, RpcError> {
        self.call_next_with_kind(sources, RequestKind::Lookup, f)
            .await
    }

    async fn call_next_with_kind<T, Fut: Future<Output = Result<T, SourceError>>>(
        &self,
        sources: &mut Vec<usize>,
        kind: RequestKind,
        f: impl FnOnce(Arc<dyn Source>) -> Fut,
    ) -> Result<Option<(usize, Result<T, SourceError>)>, RpcError> {
        let until = self.until;
        loop {
            sources.retain(|&i| {
                let now = self.node.now();
                let eligible = match kind {
                    RequestKind::Lookup => self.node.usable(i, now),
                    RequestKind::Broadcast => self.node.can_broadcast(i, now),
                };
                eligible
                    && self
                        .sessions
                        .as_ref()
                        .is_none_or(|sessions| sessions.contains_key(&i))
            });
            if let Some(sessions) = &self.sessions
                && sources.iter().any(|&i| self.cooling(i))
                && sessions
                    .keys()
                    .filter(|&&i| self.node.history_voter(i) && !self.cooling(i))
                    .count()
                    >= MIN_AGREEING
            {
                sources.retain(|&i| !self.cooling(i));
            }
            if sources.is_empty() {
                return Ok(None);
            }
            if let Some(at) = sources.iter().position(|&i| self.try_take(i, until, kind)) {
                let i = sources.remove(at);
                return Ok(Some((
                    i,
                    self.node
                        .dispatched(
                            i,
                            self.sessions.as_ref().map(|sessions| sessions[&i].clone()),
                            kind,
                            f,
                        )
                        .await,
                )));
            }
            self.wait_for_spare(until).await?;
        }
    }

    async fn find<T, U, Fut: Future<Output = Result<T, SourceError>>>(
        &self,
        mut sources: Vec<usize>,
        f: impl Fn(Arc<dyn Source>) -> Fut,
        check: impl Fn(usize, T) -> Option<U>,
    ) -> Result<Option<U>, RpcError> {
        while let Some((i, answer)) = self.call_next(&mut sources, &f).await? {
            if let Ok(value) = answer
                && let Some(result) = check(i, value)
            {
                return Ok(Some(result));
            }
        }
        Ok(None)
    }

    pub(super) async fn fetch_raw_tx(
        &self,
        txid: Txid,
    ) -> Result<(Option<Transaction>, bool), RpcError> {
        let raw = self
            .fetch_raw_tx_matching(txid, &OurWitnesses::default())
            .await?;
        Ok(match raw {
            RawTx::Found(tx) => (Some(tx), false),
            RawTx::OtherWitness => (None, false),
            RawTx::NoCopy { agreed } => (None, agreed),
        })
    }

    // Count explicit misses among answering sources. Unavailable circuits
    // abstain, while an answer containing invalid bytes prevents unanimity.
    // A different witness proves a sighting for the RPC watch. For an
    // Electrum relay alone, keep looking without blaming the source.
    async fn fetch_raw_tx_matching(
        &self,
        txid: Txid,
        ours: &OurWitnesses,
    ) -> Result<RawTx, RpcError> {
        let mut sources = self.node.rotated();
        let mut not_found = Vec::new();
        let mut unanimous = true;
        let mut different_witness = false;
        let mut lookup =
            (!self.address_lookup).then(|| CopyLookup::new(self.node, DataId::Tx(txid)));
        loop {
            // Another wallet may have received a refusal while we waited.
            if let Some(lookup) = &mut lookup {
                sources.retain(|&i| !lookup.remembered(i));
                unanimous &= !lookup.refused;
            }
            let Some((i, answer)) = self
                .call_next(&mut sources, |s| source_raw_tx(s, txid))
                .await?
            else {
                break;
            };
            match answer {
                Ok(raw) => {
                    if let Some(tx) = self.node.check_tx_copy(i, txid, &raw, lookup.as_mut()) {
                        if let Some(tx) = ours.read_back(Cow::Owned(tx)) {
                            return Ok(RawTx::Found(tx));
                        }
                        different_witness = true;
                    }
                    unanimous = false;
                }
                Err(SourceError::NotFound) => not_found.push(i),
                Err(
                    SourceError::Transport(_)
                    | SourceError::RateLimited { .. }
                    | SourceError::Cooling
                    | SourceError::Http {
                        status: 500..=599, ..
                    },
                ) => {}
                Err(_) => unanimous = false,
            }
        }
        if different_witness {
            return Ok(RawTx::OtherWitness);
        }
        let now = self.node.now();
        not_found.retain(|&i| !self.node.paused(i, now));
        if !self.address_lookup && self.node.unreadable_warning(DataId::Tx(txid)) {
            unanimous = false;
        }
        Ok(RawTx::NoCopy {
            agreed: unanimous && not_found.len() >= MIN_AGREEING,
        })
    }

    async fn raw_tx(&self, txid: Txid) -> Result<Transaction, RpcError> {
        self.raw_tx_with_witness(txid, &OurWitnesses::default())
            .await?
            .ok_or_else(tx_lookup_failed)
    }

    // With only a different witness and no RPC watch, leave the lookup
    // open for a proven block to supply the transaction.
    async fn raw_tx_with_witness(
        &self,
        txid: Txid,
        ours: &OurWitnesses,
    ) -> Result<Option<Transaction>, RpcError> {
        let lookup = self.fetch_raw_tx_matching(txid, ours);
        let result = if ours.is_empty() {
            lookup.await?
        } else {
            // Waiting for a spare token can expire at the same time as the timer.
            match tokio::time::timeout_at(self.until, lookup).await {
                Ok(result) if Instant::now() < self.until => result?,
                _ => return Err(tx_lookup_failed()),
            }
        };
        match result {
            RawTx::Found(tx) => Ok(Some(tx)),
            RawTx::OtherWitness => Ok(None),
            _ if !self.address_lookup && self.node.unreadable_warning(DataId::Tx(txid)) => {
                Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "We cannot decode this transaction. Please try again",
                ))
            }
            RawTx::NoCopy { agreed: false } if !ours.is_empty() => Err(tx_lookup_failed()),
            RawTx::NoCopy { .. } => Err(RpcError::new(
                RPC_NOT_FOUND,
                "No such mempool or blockchain transaction",
            )),
        }
    }

    /// Check the same branch and transaction-leaf rules as verified_confirmation.
    /// A proof older than our checkpoint needs the independent deep-header votes.
    pub(super) async fn check_proof(
        &self,
        i: usize,
        txid: Txid,
        proof: &MerkleProof,
        expected_hash: Option<BlockHash>,
    ) -> Result<ProofCheck, RpcError> {
        if self.node.ahead_claim_broken(i) {
            return Ok(ProofCheck::Wrong);
        }
        let height = proof.block_height;
        let claimed = match expected_hash {
            Some(hash) => hash,
            None => match self
                .call_next(&mut vec![i], |s| source_tx_status(s, txid))
                .await?
            {
                Some((_, Ok(status)))
                    if status.confirmed && status.block_height.is_some_and(|h| h != height) =>
                {
                    return Ok(ProofCheck::Wrong);
                }
                Some((
                    _,
                    Ok(TxStatus {
                        confirmed: true,
                        block_hash: Some(hash),
                        ..
                    }),
                )) => hash,
                _ => {
                    let reply = self
                        .call_next(&mut vec![i], |s| async move {
                            s.block_hash_at(height).await.map_err(|e| {
                                clean_lookup_error(
                                    e,
                                    "block hash request failed",
                                    "invalid block hash",
                                )
                            })
                        })
                        .await?;
                    // The explorer can't back up its own proof.
                    let Some((_, Ok(hash))) = reply else {
                        return Ok(ProofCheck::Wrong);
                    };
                    hash
                }
            },
        };
        let local = self.node.with_chain(|c| {
            (height >= c.base_height()).then(|| {
                let header = c.hash_at(height).and_then(|h| c.header(&h));
                (header, height <= c.tip_height().saturating_add(1))
            })
        });
        let header = match local {
            Some((Some(header), _)) => header,
            // The explorer may simply have the next block before our next poll.
            // Once we have that height, the block must turn out to be ours.
            Some((None, true)) => {
                self.node.remember_ahead_claim(i, height, claimed);
                return Ok(ProofCheck::Unknown);
            }
            // No honest explorer is further ahead of us than that.
            Some((None, false)) => return Ok(ProofCheck::Wrong),
            None => {
                let mut refused = Vec::new();
                match self
                    .node
                    .old_header_with_spare(height, self, &mut refused)
                    .await
                {
                    Ok(header) => header,
                    Err(e) if e.message == busy().message => return Err(e),
                    // It couldn't name the block its own proof is in.
                    Err(_) if refused.contains(&i) => return Ok(ProofCheck::Wrong),
                    Err(_) => return Ok(ProofCheck::Unknown),
                }
            }
        };
        let verified = if self.address_lookup {
            // The list, status and branch can straddle a source reorg.
            (claimed == header.block_hash()
                && verify_merkle_branch(txid, &proof.merkle, proof.pos, &header).is_ok())
            .then_some(claimed)
        } else {
            self.node.confirmation_in(i, txid, proof, &header, claimed)
        };
        Ok(verified.map_or(ProofCheck::Wrong, ProofCheck::Verified))
    }

    async fn proof(
        &self,
        txid: Txid,
        expected_hash: Option<BlockHash>,
        height: Option<u32>,
    ) -> Result<Option<(BlockHash, MerkleProof)>, RpcError> {
        let mut sources = self.node.rotated();
        while let Some((i, reply)) = self
            .call_next(&mut sources, |s| source_merkle(s, txid))
            .await?
        {
            if let Ok(proof) = reply
                && height.is_none_or(|h| h == proof.block_height)
                && let ProofCheck::Verified(hash) = self.check_proof(i, txid, &proof, None).await?
                && expected_hash.is_none_or(|expected| expected == hash)
            {
                return Ok(Some((hash, proof)));
            }
        }
        Ok(None)
    }

    async fn block(&self, hash: BlockHash) -> Result<Fetched, RpcError> {
        let node = self.node;
        let mut lookup = CopyLookup::new(node, DataId::Block(hash));
        let entry = InFlightEntry::join(&node.in_flight, hash);
        let slot = entry.slot();
        let sessions = self.sessions.as_ref().expect("transaction sessions");
        let mut sources = node.rotated();
        sources.retain(|i| sessions.contains_key(i));
        loop {
            if let Some(fetched) = lookup.cached_block(hash) {
                return Ok(fetched);
            }
            sources.retain(|&i| node.usable(i, node.now()) && !lookup.remembered(i));
            if sources.is_empty() {
                return Ok(lookup.unavailable_block());
            }
            // Join any existing download. Hold neither turn while waiting for
            // spare capacity, so an ordinary fetch of this hash can start immediately.
            if let Some(_turn) = slot.first.try_lock() {
                let next = {
                    let mut progress = lock(&slot.progress);
                    if let Some(cached) = node.cached_block(hash) {
                        drop(progress);
                        if matches!(cached, Fetched::Verified(_)) {
                            lookup.proven();
                        }
                        return Ok(cached);
                    }
                    // An ordinary fallback may still be downloading in an extra turn.
                    sources.iter().enumerate().find_map(|(at, &i)| {
                        if !progress.live.is_empty() {
                            return None;
                        }
                        let turn = node.try_idle_download_turn(i)?;
                        if !self.try_take(i, self.until, RequestKind::Lookup) {
                            return None;
                        }
                        Some((at, turn, progress.register(slot, i)))
                    })
                };
                if let Some((at, _download, attempt)) = next {
                    let i = sources.remove(at);
                    let fetched = node
                        .download_block(
                            i,
                            hash,
                            BlockDispatch::Electrum(sessions[&i].clone()),
                            &attempt.started,
                        )
                        .await;
                    if let Some(fetched) = lookup.block_reply(Some(i), fetched) {
                        return Ok(fetched);
                    }
                    continue;
                }
            }
            self.wait_for_spare(self.until).await?;
        }
    }

    async fn mined_tx(
        &self,
        txid: Txid,
        hash: BlockHash,
        height: u32,
    ) -> Result<Transaction, RpcError> {
        let unavailable = || RpcError::new(RPC_MISC_ERROR, "confirmed transaction unavailable");
        let Fetched::Verified(raw) = self.block(hash).await? else {
            return Err(unavailable());
        };
        let tx = deserialize::<bitcoin::Block>(&raw)
            .ok()
            .and_then(|b| b.txdata.into_iter().find(|tx| tx.compute_txid() == txid))
            .ok_or_else(unavailable)?;
        (self.node.electrum_hash_at(height) == Some(hash))
            .then_some(tx)
            .ok_or_else(unavailable)
    }

    async fn relay(&self, txid: Txid, hex: &str) -> Result<Txid, RpcError> {
        let replies = join_all(
            self.node
                .broadcast_sources()
                .into_iter()
                .map(|i| async move {
                    let (_, answer) = self
                        .call_next_with_kind(&mut vec![i], RequestKind::Broadcast, |s| {
                            post_raw(s, hex)
                        })
                        .await?
                        .ok_or_else(busy)?;
                    if self.node.can_broadcast(i, self.node.now())
                        && (answer == Ok(txid) || already_known(&answer))
                    {
                        return Ok(PostAnswer::Accepted);
                    }
                    Ok(match answer {
                        Err(SourceError::BroadcastRejected { code, reason, .. }) => {
                            PostAnswer::Refused(rejection_rpc_error(code, reason))
                        }
                        Err(e) => {
                            PostAnswer::Unavailable(RpcError::new(RPC_MISC_ERROR, e.to_string()))
                        }
                        Ok(_) => PostAnswer::WrongTxid,
                    })
                }),
        )
        .await;
        let mut refused = Vec::new();
        let mut unavailable = Vec::new();
        for reply in replies {
            match reply {
                Ok(PostAnswer::Accepted) => return Ok(txid),
                Ok(PostAnswer::Refused(e)) => refused.push(e),
                Ok(PostAnswer::Unavailable(e)) | Err(e) => unavailable.push(e),
                _ => {}
            }
        }
        Err(most_common(refused)
            .or_else(|| most_common(unavailable))
            .unwrap_or_else(|| {
                RpcError::new(RPC_VERIFY_REJECTED, "no source accepted the transaction")
            }))
    }
}

pub(super) struct Relay {
    witness: Wtxid,
    answer: watch::Receiver<Option<(Instant, Result<Txid, RpcError>)>>,
}

// Bound the memory a busy relay client can occupy after its requests finish.
const MAX_RELAYED_TXIDS: usize = 1_024;
// Keep the first witnesses so later relays cannot displace the wallet's own.
const MAX_WITNESSES_PER_TXID: usize = 4;

#[derive(Default)]
pub(super) struct RelayedWitnesses {
    by_txid: HashMap<Txid, Vec<Wtxid>>,
    order: VecDeque<Txid>,
}

impl RelayedWitnesses {
    fn record(&mut self, txid: Txid, witness: Wtxid) {
        if let Some(known) = self.by_txid.get_mut(&txid) {
            if known.len() < MAX_WITNESSES_PER_TXID && !known.contains(&witness) {
                known.push(witness);
            }
            return;
        }
        if self.order.len() == MAX_RELAYED_TXIDS
            && let Some(oldest) = self.order.pop_front()
        {
            self.by_txid.remove(&oldest);
        }
        self.order.push_back(txid);
        self.by_txid.insert(txid, vec![witness]);
    }

    fn get(&self, txid: Txid) -> &[Wtxid] {
        self.by_txid.get(&txid).map_or(&[][..], Vec::as_slice)
    }
}

#[derive(Default)]
struct OurWitnesses {
    relayed: Vec<Wtxid>,
    watched: Option<Transaction>,
}

impl OurWitnesses {
    fn is_empty(&self) -> bool {
        self.relayed.is_empty() && self.watched.is_none()
    }

    // A matching wtxid pins every byte of the sighted copy. Only the RPC
    // watch can supply a replacement when the witness differs.
    fn read_back(&self, seen: Cow<'_, Transaction>) -> Option<Transaction> {
        if self.is_empty() {
            return Some(seen.into_owned());
        }
        let wtxid = seen.compute_wtxid();
        if self.relayed.contains(&wtxid)
            || self.watched.as_ref().map(Transaction::compute_wtxid) == Some(wtxid)
        {
            Some(seen.into_owned())
        } else {
            self.watched.clone()
        }
    }
}

impl Node {
    async fn mined_wallet_transaction(
        &self,
        txid: Txid,
        cached: Option<&history::WalletTransaction>,
        session: Option<&Spare<'_>>,
    ) -> Result<Option<(Transaction, BlockHash, u32)>, RpcError> {
        let pending_block = lock(&self.pending).get(&txid).and_then(|p| p.confirmation);
        let mined = pending_block.and_then(|hash| {
            self.with_chain(|c| {
                c.height_of(&hash)
                    .filter(|_| c.is_best(&hash))
                    .map(|height| (hash, height))
            })
        });
        let mined = match cached {
            Some(history::WalletTransaction::BlockBytes(tx, hash, height)) if mined.is_none() => {
                return Ok(Some(((**tx).clone(), *hash, *height)));
            }
            Some(history::WalletTransaction::Mined(hash, height)) => {
                mined.or(Some((*hash, *height)))
            }
            _ => mined.or_else(|| self.remembered_wallet_block(txid)),
        };
        let Some((hash, height)) = mined else {
            return Ok(None);
        };
        if let Some(tx) = self
            .cached_mined_tx(txid, hash, height, session.is_some())
            .await?
        {
            return Ok(Some((tx, hash, height)));
        }
        let fresh;
        let spare = match session {
            Some(spare) => spare,
            None => {
                fresh = Spare::for_transaction(self)?;
                &fresh
            }
        };
        let tx = spare.mined_tx(txid, hash, height).await?;
        Ok(Some((tx, hash, height)))
    }

    pub(crate) async fn get_tx_for_electrum(&self, txid: Txid) -> Result<Transaction, RpcError> {
        Ok(self.located_tx_for_electrum(txid).await?.0)
    }

    /// The transaction with its block hash, confirmations and block time when
    /// we've proven where it was mined, or None when explorers say it's unconfirmed.
    pub(crate) async fn verbose_tx_for_electrum(
        &self,
        txid: Txid,
    ) -> Result<(Transaction, Option<(BlockHash, u32, u32)>), RpcError> {
        let (tx, position) = self.located_tx_for_electrum(txid).await?;
        let block = match position {
            TxPosition::Unconfirmed => None,
            TxPosition::Mined(hash, height) => Some(
                self.electrum_confirmation(hash, height)
                    .map(|(confirmations, time)| (hash, confirmations, time))
                    .ok_or_else(|| {
                        RpcError::new(RPC_MISC_ERROR, "confirmed transaction unavailable")
                    })?,
            ),
            // Leaving the block fields out would tell the wallet "unconfirmed".
            TxPosition::Unknown => {
                return Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "transaction status unavailable",
                ));
            }
        };
        Ok((tx, block))
    }

    /// Confirmations and block time of a block proven at this height,
    /// including one below the checkpoint.
    fn electrum_confirmation(&self, hash: BlockHash, height: u32) -> Option<(u32, u32)> {
        if self.electrum_hash_at(height) != Some(hash) {
            return None;
        }
        let header = match self.with_chain(|c| c.header(&hash)) {
            Some(header) => header,
            None => self.deep_header(&hash)?.1,
        };
        let confirmations = self.with_chain(|c| c.tip_height().checked_sub(height))? + 1;
        Some((confirmations, header.time))
    }

    async fn located_tx_for_electrum(
        &self,
        txid: Txid,
    ) -> Result<(Transaction, TxPosition), RpcError> {
        let cached = self.cached_wallet_transaction(txid);
        if let Some((tx, hash, height)) = self
            .mined_wallet_transaction(txid, cached.as_ref(), None)
            .await?
        {
            return Ok((tx, TxPosition::Mined(hash, height)));
        }
        // Even an RPC broadcast needs a sighting in the cache or at an explorer.
        let ours = OurWitnesses {
            watched: match self.pending_tx(txid) {
                Some((tx, None)) => Some(tx),
                _ => None,
            },
            relayed: lock(&self.relayed_witnesses).get(txid).to_vec(),
        };
        let local = match &cached {
            Some(history::WalletTransaction::Pending(tx) | history::WalletTransaction::Raw(tx)) => {
                ours.read_back(Cow::Borrowed(tx))
            }
            _ => None,
        };
        if matches!(cached, Some(history::WalletTransaction::Pending(_)))
            && let Some(tx) = local
        {
            return Ok((tx, TxPosition::Unconfirmed));
        }
        let spare = Spare::for_transaction(self)?;
        let tx = match local {
            Some(tx) => Some(tx),
            None => spare.raw_tx_with_witness(txid, &ours).await?,
        };
        let mut sources = self.rotated();
        let mut claimed_confirmed = false;
        let mut saw_unconfirmed = false;
        loop {
            let next = spare.call_next(&mut sources, |s| source_tx_status(s, txid));
            let short_step = saw_unconfirmed && !claimed_confirmed;
            let reply = if short_step || !ours.is_empty() {
                let until = if short_step {
                    // Leave time for a faster source to prove a confirmation.
                    spare.until.min(Instant::now() + STATUS_STEP)
                } else {
                    spare.until
                };
                match tokio::time::timeout_at(until, next).await {
                    // With a copy in hand, only short follow-ups tolerate a busy reply.
                    Ok(Err(e)) if !short_step && tx.is_some() => return Err(e),
                    Ok(Ok(reply)) if tx.is_some() || Instant::now() < spare.until => reply,
                    Err(_) if Instant::now() < spare.until => continue,
                    _ => break,
                }
            } else {
                next.await?
            };
            let Some((_, answer)) = reply else { break };
            let Ok(status) = answer else { continue };
            if status.confirmed {
                claimed_confirmed = true;
                if let Some((hash, proof)) = spare
                    .proof(txid, status.block_hash, status.block_height)
                    .await?
                {
                    let tx = spare.mined_tx(txid, hash, proof.block_height).await?;
                    return Ok((tx, TxPosition::Mined(hash, proof.block_height)));
                }
            } else {
                saw_unconfirmed = true;
            }
        }
        // A concurrent history lookup may have proved the position while
        // this session was waiting for bytes or status.
        let cached = self.cached_wallet_transaction(txid);
        if let Some((tx, hash, height)) = self
            .mined_wallet_transaction(txid, cached.as_ref(), Some(&spare))
            .await?
        {
            return Ok((tx, TxPosition::Mined(hash, height)));
        }
        let tx = tx.ok_or_else(tx_lookup_failed)?;
        if claimed_confirmed {
            Err(RpcError::new(
                RPC_MISC_ERROR,
                "confirmed transaction unavailable",
            ))
        } else if saw_unconfirmed {
            Ok((tx, TxPosition::Unconfirmed))
        } else {
            Ok((tx, TxPosition::Unknown))
        }
    }

    /// Return a verified branch for a transaction leaf in the requested best-chain block.
    pub async fn get_merkle(&self, txid: Txid, height: u32) -> Result<MerkleProof, RpcError> {
        let unavailable =
            || RpcError::new(RPC_NOT_FOUND, "no verified merkle proof at this height");

        let local = self.electrum_hash_at(height);
        if let Some(hash) = local {
            if let Some(proof) = self.cached_history_branch(txid, hash, height) {
                return (self.electrum_hash_at(height) == Some(hash))
                    .then_some(proof)
                    .ok_or_else(unavailable);
            }
            let raw = lock(&self.blocks).get(&hash);
            if let Some(raw) = raw {
                let permit = self
                    .electrum_slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| busy())?;
                // Read the CompactSize following the 80-byte header before
                // decoding a potentially large block on the runtime thread.
                let (count, _) = raw
                    .get(Header::SIZE..)
                    .and_then(|bytes| {
                        bitcoin::consensus::deserialize_partial::<bitcoin::VarInt>(bytes).ok()
                    })
                    .ok_or_else(unavailable)?;
                let build = move || {
                    // A cancelled caller may leave a blocking job running.
                    let _permit = permit;
                    let block = deserialize::<bitcoin::Block>(&raw).ok()?;
                    let pos = block
                        .txdata
                        .iter()
                        .position(|tx| tx.compute_txid() == txid)?;
                    Some(MerkleProof {
                        block_height: height,
                        pos: pos as u32,
                        merkle: crate::proof::merkle_branch(&block, pos),
                    })
                };
                let proof = if count.0 > 1_000 {
                    tokio::task::spawn_blocking(build)
                        .await
                        .map_err(|_| unavailable())?
                } else {
                    build()
                }
                .ok_or_else(unavailable)?;
                return (self.electrum_hash_at(height) == Some(hash))
                    .then_some(proof)
                    .ok_or_else(unavailable);
            }
        }
        let spare = Spare::for_transaction(self)?;
        // Bind the branch to an actual transaction leaf before returning the position.
        let expected = match local {
            Some(hash) => hash,
            None if height < self.read_chain().base_height() => self
                .old_header_with_spare(height, &spare, &mut Vec::new())
                .await?
                .block_hash(),
            None => return Err(unavailable()),
        };
        if !self.cached_transaction_leaf(txid, expected) {
            spare.raw_tx(txid).await?;
        }
        let (hash, proof) = spare
            .proof(txid, Some(expected), Some(height))
            .await?
            .ok_or_else(unavailable)?;
        (self.electrum_hash_at(height) == Some(hash))
            .then_some(proof)
            .ok_or_else(unavailable)
    }

    pub(super) fn electrum_hash_at(&self, height: u32) -> Option<BlockHash> {
        let chain = self.read_chain();
        if height >= chain.base_height() {
            return chain.hash_at(height);
        }
        if let Some(hash) = chain.proven_hash_below(height) {
            return Some(hash);
        }
        let hash = lock(&self.deep).hash_at(height)?;
        drop(chain);
        (!self.impossible_below_checkpoint(height, &hash)).then_some(hash)
    }

    fn cached_old_header(&self, height: u32) -> Option<Header> {
        if height == 0 {
            return Some(bitcoin::constants::genesis_block(self.network()).header);
        }
        let hash = self.electrum_hash_at(height)?;
        if self.impossible_below_checkpoint(height, &hash) {
            return None;
        }
        let (h, header) = self.deep_header(&hash)?;
        (h == height).then_some(header)
    }

    pub(crate) async fn old_header_for_electrum(&self, height: u32) -> Result<Header, RpcError> {
        if let Some(header) = self.cached_old_header(height) {
            return Ok(header);
        }
        let spare = Spare::new(self, Instant::now() + LOOKUP_WAIT)?;
        self.old_header_with_spare(height, &spare, &mut Vec::new())
            .await
    }

    /// Remember that source `i` proved a transaction in block `hash`, the
    /// one right after our tip at `height`, before we had it.
    fn remember_ahead_claim(&self, i: usize, height: u32, hash: BlockHash) {
        let mut claims = lock(&self.ahead_claims);
        let list = claims.entry(i).or_default();
        if !list.contains(&(height, hash)) {
            if list.len() >= AHEAD_CLAIMS_MAX {
                list.remove(0);
            }
            list.push((height, hash));
        }
    }

    /// Whether a block source `i` proved against before we had its height
    /// turned out not to be our block there: then that proof was against a
    /// block that never came. Settled claims are forgotten either way.
    fn ahead_claim_broken(&self, i: usize) -> bool {
        let pending = std::mem::take(lock(&self.ahead_claims).entry(i).or_default());
        if pending.is_empty() {
            return false;
        }
        let settled: Vec<Option<bool>> = self.with_chain(|c| {
            pending
                .iter()
                .map(|&(h, hash)| (h <= c.tip_height()).then(|| c.hash_at(h) == Some(hash)))
                .collect()
        });
        let mut broken = false;
        let mut keep = Vec::new();
        for (claim, ours) in pending.into_iter().zip(settled) {
            match ours {
                Some(ours) => broken |= !ours,
                None => keep.push(claim),
            }
        }
        if !keep.is_empty() {
            lock(&self.ahead_claims).entry(i).or_default().extend(keep);
        }
        broken
    }

    /// `refused` collects the sources whose vote failed.
    async fn old_header_with_spare(
        &self,
        height: u32,
        spare: &Spare<'_>,
        refused: &mut Vec<usize>,
    ) -> Result<Header, RpcError> {
        if let Some(header) = self.cached_old_header(height) {
            return Ok(header);
        }
        tokio::time::timeout(
            OLD_BLOCK_DEADLINE,
            self.fetch_electrum_header(height, spare, refused),
        )
        .await
        .map_err(|_| old_block_timeout())?
    }

    async fn fetch_electrum_header(
        &self,
        height: u32,
        spare: &Spare<'_>,
        refused: &mut Vec<usize>,
    ) -> Result<Header, RpcError> {
        // Keep slow wallet votes out of LND's serialized deep_lookup and proven_fetch.
        let unavailable = || RpcError::new(RPC_MISC_ERROR, "old header unavailable");
        let history = spare.address_lookup;
        let proven_hash = |votes: &[(usize, BlockHash)]| {
            if history {
                self.read_chain().proven_hash_below(height)
            } else {
                self.refuse_votes_against_proof(height, votes)
            }
        };
        let mut votes = Vec::new();
        let mut sources = self.old_block_sources();
        let (hash, voters) = loop {
            if let Some(hash) = proven_hash(&votes) {
                if let Some((_, header)) = self.deep_header(&hash) {
                    return Ok(header);
                }
                break (hash, self.rotated());
            }
            votes.retain(|&(i, _)| self.usable(i, self.now()));
            // Two initial agreements suffice. After a split, count the remaining
            // usable voters before deciding the majority, as in the LND lookup.
            if (votes.len() == MIN_AGREEING || sources.is_empty())
                && let Some(hash) = Self::old_block_winner(&votes)
            {
                self.warn_old_block_disagreement(height, &votes);
                break (
                    hash,
                    votes
                        .iter()
                        .filter_map(|&(i, h)| (h == hash).then_some(i))
                        .collect(),
                );
            }
            let Some((i, reply)) = spare
                .call_next(&mut sources, |s| async move {
                    s.block_hash_at(height).await.map_err(|e| {
                        clean_lookup_error(
                            e,
                            "old block hash request failed",
                            "invalid old block hash",
                        )
                    })
                })
                .await?
            else {
                self.warn_old_block_disagreement(height, &votes);
                return Err(unavailable());
            };
            let Ok(hash) = reply else {
                refused.push(i);
                continue;
            };
            votes.push((i, hash));
            if history {
                votes.retain(|(_, hash)| !self.impossible_below_checkpoint(height, hash));
            } else {
                self.drop_impossible_votes(height, &mut votes);
            }
        };
        let params = bitcoin::params::Params::new(self.network());
        let header = spare
            .find(
                voters,
                |s| async move {
                    s.header(hash).await.map_err(|e| {
                        clean_lookup_error(e, "old header request failed", "invalid old header")
                    })
                },
                |i, header| {
                    if header.block_hash() == hash
                        && derive_target(header.bits, &params)
                            .is_some_and(|t| header.validate_pow(t).is_ok())
                    {
                        Some(header)
                    } else {
                        if !history {
                            self.mark_bad(i, "served a bad old header".into());
                        }
                        None
                    }
                },
            )
            .await?
            .ok_or_else(unavailable)?;
        let proven = proven_hash(&votes);
        let now = self.now();
        votes.retain(|&(i, _)| !self.paused(i, now));
        if proven.or_else(|| Self::old_block_winner(&votes)) != Some(hash)
            || self.impossible_below_checkpoint(height, &hash)
        {
            return Err(unavailable());
        }
        lock(&self.deep).insert(height, hash, header);
        Ok(header)
    }

    /// Keep only the wtxid of an accepted relay for read-back after the
    /// short-lived shared outcome expires.
    pub async fn relay_for_electrum(self: &Arc<Self>, hex: &str) -> Result<Txid, RpcError> {
        self.relay_for_electrum_until(hex, None).await
    }

    pub(crate) async fn relay_for_electrum_until(
        self: &Arc<Self>,
        hex: &str,
        batch_until: Option<Instant>,
    ) -> Result<Txid, RpcError> {
        let (tx, hex) = decode_broadcast(hex)?;
        let txid = tx.compute_txid();
        let witness = tx.compute_wtxid();
        let mut answer = {
            let mut relays = lock(&self.electrum_relays);
            let now = Instant::now();
            relays.retain(|_, r| match &*r.answer.borrow() {
                Some((at, _)) => now.duration_since(*at) < RELAY_WAIT,
                None => r.answer.has_changed().is_ok(),
            });
            if let Some(relay) = relays.get(&txid) {
                if relay.witness != witness {
                    return Err(busy());
                }
                relay.answer.clone()
            } else {
                if self.broadcast_sources().is_empty() {
                    return Err(RpcError::new(
                        RPC_MISC_ERROR,
                        "no usable source to broadcast to",
                    ));
                }
                let permit = self
                    .electrum_slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| busy())?;
                let (send, answer) = watch::channel(None);
                relays.insert(
                    txid,
                    Relay {
                        witness,
                        answer: answer.clone(),
                    },
                );
                // Finish the fan-out even if the connection that started it disappears.
                let node = self.clone();
                tokio::spawn(async move {
                    let until = now + RELAY_WAIT;
                    let spare = Spare {
                        node: &node,
                        until: batch_until.map_or(until, |batch| batch.min(until)),
                        sessions: None,
                        address_lookup: false,
                        _permit: permit,
                    };
                    let result = spare.relay(txid, &hex).await;
                    if result.is_ok() {
                        lock(&node.relayed_witnesses).record(txid, witness);
                    } else if matches!(&result, Err(e) if e.message == busy().message) {
                        // Nothing was posted: let the next try start fresh.
                        lock(&node.electrum_relays).remove(&txid);
                    }
                    send.send_replace(Some((Instant::now(), result)));
                });
                answer
            }
        };
        answer
            .wait_for(Option::is_some)
            .await
            .map_err(|_| busy())?
            .as_ref()
            .expect("relay finished")
            .1
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::RelayedWitnesses;
    use bitcoin::hashes::Hash;
    use bitcoin::{Txid, Wtxid};

    #[test]
    fn relayed_witnesses_are_bounded() {
        let id = |n: u32| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&n.to_le_bytes());
            Txid::from_byte_array(bytes)
        };
        let witness = |n| Wtxid::from_byte_array([n; 32]);
        let mut relayed = RelayedWitnesses::default();
        for n in 0..1024 {
            relayed.record(id(n), witness(1));
        }
        relayed.record(id(0), witness(1));
        assert_eq!(relayed.get(id(0)), &[witness(1)]);
        relayed.record(id(1024), witness(1));
        assert!(relayed.get(id(0)).is_empty());
        assert_eq!(relayed.get(id(1)), &[witness(1)]);

        for n in [2, 1, 3, 4] {
            relayed.record(id(1024), witness(n));
        }
        let first_four = [1, 2, 3, 4].map(witness);
        assert_eq!(relayed.get(id(1024)), &first_four);
        relayed.record(id(1024), witness(5));
        assert_eq!(relayed.get(id(1024)), &first_four);
        relayed.record(id(1024), witness(2));
        assert_eq!(relayed.get(id(1024)), &first_four);
        assert_eq!(relayed.get(id(1)), &[witness(1)]);
    }
}
