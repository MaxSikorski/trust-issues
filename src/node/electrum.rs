//! Explorer admission for Electrum. Each wallet operation gets one permit and
//! shares one spare-token deadline across its reads, proofs and fallbacks.
use super::*;
use tokio::sync::{OwnedSemaphorePermit, watch};

const LOOKUP_WAIT: Duration = Duration::from_secs(10);
const RELAY_WAIT: Duration = Duration::from_secs(30);
/// Once raw bytes are in hand, how long each remaining source may take to
/// answer a status request before the next one is asked.
const STATUS_STEP: Duration = Duration::from_secs(3);

pub(crate) fn busy() -> RpcError {
    RpcError::new(RPC_MISC_ERROR, "explorers are busy, try again shortly")
}

struct Spare<'a> {
    node: &'a Node,
    until: Instant,
    _permit: OwnedSemaphorePermit,
}

impl<'a> Spare<'a> {
    fn new(node: &'a Node, wait: Duration) -> Result<Self, RpcError> {
        Ok(Self {
            node,
            until: Instant::now() + wait,
            _permit: node
                .electrum_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| busy())?,
        })
    }

    fn try_take(&self, i: usize) -> bool {
        let mut st = lock(&self.node.sources[i].state);
        let now = Instant::now();
        now < self.until
            && st.booked == 0
            && st.cooling_until.is_none_or(|t| now >= t)
            && st.bucket.try_take_spare(now)
    }

    async fn wait_for_spare(&self) -> Result<(), RpcError> {
        let now = Instant::now();
        if now >= self.until {
            return Err(busy());
        }
        tokio::time::sleep_until(self.until.min(now + Duration::from_millis(250))).await;
        Ok(())
    }

    /// Dispatch to the first eligible source with a spare token. Only sources
    /// actually tried are removed, so a busy first choice cannot stall its peers.
    async fn call_next<T, Fut: Future<Output = Result<T, SourceError>>>(
        &self,
        sources: &mut Vec<usize>,
        f: impl FnOnce(Arc<dyn Source>) -> Fut,
    ) -> Result<Option<(usize, Result<T, SourceError>)>, RpcError> {
        loop {
            sources.retain(|&i| self.node.usable(i, self.node.now()));
            if sources.is_empty() {
                return Ok(None);
            }
            if let Some(at) = sources.iter().position(|&i| self.try_take(i)) {
                let i = sources.remove(at);
                return Ok(Some((i, self.node.dispatched(i, f).await)));
            }
            self.wait_for_spare().await?;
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

    async fn raw_tx(&self, txid: Txid) -> Result<Transaction, RpcError> {
        self.find(
            self.node.rotated(),
            |s| source_raw_tx(s, txid),
            |i, raw| self.node.check_source_tx(i, txid, &raw),
        )
        .await?
        .ok_or_else(|| RpcError::new(RPC_NOT_FOUND, "No such mempool or blockchain transaction"))
    }

    async fn proof(
        &self,
        txid: Txid,
        expected_hash: Option<BlockHash>,
        height: Option<u32>,
    ) -> Result<Option<(BlockHash, MerkleProof)>, RpcError> {
        self.find(
            self.node.rotated(),
            |s| source_merkle(s, txid),
            |i, proof| {
                if height.is_some_and(|h| h != proof.block_height) {
                    return None;
                }
                let (hash, header) = self.node.with_chain(|chain| {
                    let hash = chain.hash_at(proof.block_height)?;
                    let header = chain
                        .header(&hash)
                        .or_else(|| chain.walked_header(&hash).map(|(_, header)| header))?;
                    Some((hash, header))
                })?;
                if expected_hash.is_some_and(|h| h != hash) {
                    return None;
                }
                self.node
                    .check_branch(i, txid, &proof, &header)
                    .then_some((hash, proof))
            },
        )
        .await
    }

    async fn block(&self, hash: BlockHash) -> Result<Fetched, RpcError> {
        let node = self.node;
        let entry = InFlightEntry::join(&node.in_flight, hash);
        let slot = entry.slot();
        let mut sources = node.rotated();
        loop {
            if let Some(fetched) = node.cached_block(hash) {
                return Ok(fetched);
            }
            sources.retain(|&i| node.usable(i, node.now()));
            if sources.is_empty() {
                return Ok(Fetched::Missing);
            }
            // Join any existing download. Hold neither turn while waiting for
            // spare capacity, so an ordinary fetch of this hash can start immediately.
            if let Some(_turn) = slot.first.try_lock() {
                let next = {
                    let mut progress = lock(&slot.progress);
                    if let Some(fetched) = node.cached_block(hash) {
                        return Ok(fetched);
                    }
                    // An ordinary fallback may still be downloading in an extra turn.
                    sources.iter().enumerate().find_map(|(at, &i)| {
                        if !progress.live.is_empty() {
                            return None;
                        }
                        let turn = node.try_idle_download_turn(i)?;
                        if !self.try_take(i) {
                            return None;
                        }
                        Some((at, turn, progress.register(slot, i)))
                    })
                };
                if let Some((at, _download, attempt)) = next {
                    let i = sources.remove(at);
                    let fetched = node
                        .download_block(i, hash, BlockDispatch::Electrum, &attempt.started)
                        .await;
                    if !matches!(fetched, Fetched::Missing | Fetched::Lied) {
                        return Ok(fetched);
                    }
                    continue;
                }
            }
            self.wait_for_spare().await?;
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
        (self.node.read_chain().hash_at(height) == Some(hash))
            .then_some(tx)
            .ok_or_else(unavailable)
    }

    async fn relay(&self, txid: Txid, hex: &str) -> Result<Txid, RpcError> {
        let replies = join_all(self.node.usable_list().into_iter().map(|i| async move {
            let (_, answer) = self
                .call_next(&mut vec![i], |s| post_raw(s, hex))
                .await?
                .ok_or_else(busy)?;
            if self.node.usable(i, self.node.now())
                && (answer == Ok(txid) || already_known(&answer))
            {
                return Ok(PostAnswer::Accepted);
            }
            Ok(match answer {
                Err(SourceError::BroadcastRejected { code, reason, .. }) => {
                    PostAnswer::Refused(rejection_rpc_error(code, reason))
                }
                Err(e) => PostAnswer::Unavailable(RpcError::new(RPC_MISC_ERROR, e.to_string())),
                Ok(_) => PostAnswer::WrongTxid,
            })
        }))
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
    witness: bitcoin::Wtxid,
    answer: watch::Receiver<Option<(Instant, Result<Txid, RpcError>)>>,
}

impl Node {
    pub(crate) async fn get_tx_for_electrum(&self, txid: Txid) -> Result<Transaction, RpcError> {
        let spare = Spare::new(self, LOOKUP_WAIT)?;
        let confirmation = lock(&self.pending).get(&txid).and_then(|p| p.confirmation);
        if let Some((hash, height)) = confirmation.and_then(|h| {
            self.with_chain(|c| {
                c.height_of(&h)
                    .filter(|_| c.is_best(&h))
                    .map(|height| (h, height))
            })
        }) {
            return spare.mined_tx(txid, hash, height).await;
        }
        let tx = spare.raw_tx(txid).await?;
        let mut sources = self.rotated();
        let mut claimed_confirmed = false;
        let mut saw_unconfirmed = false;
        loop {
            let next = spare.call_next(&mut sources, |s| source_tx_status(s, txid));
            let reply = if saw_unconfirmed && !claimed_confirmed {
                // Raw bytes are already a possible answer. A slow remaining
                // source gets only the time left from the original lookup.
                // Each remaining source gets at most STATUS_STEP, so one slow
                // explorer can't use up the time a faster one needs.
                let step = spare.until.min(Instant::now() + STATUS_STEP);
                match tokio::time::timeout_at(step, next).await {
                    Ok(Ok(reply)) => reply,
                    Ok(Err(_)) => break,
                    Err(_) if Instant::now() >= spare.until => break,
                    Err(_) => continue,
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
                    return spare.mined_tx(txid, hash, proof.block_height).await;
                }
            } else {
                saw_unconfirmed = true;
            }
        }
        if claimed_confirmed {
            Err(RpcError::new(
                RPC_MISC_ERROR,
                "confirmed transaction unavailable",
            ))
        } else {
            Ok(tx)
        }
    }

    /// Return a verified branch for a transaction leaf in the requested best-chain block.
    pub async fn get_merkle(&self, txid: Txid, height: u32) -> Result<MerkleProof, RpcError> {
        let unavailable =
            || RpcError::new(RPC_NOT_FOUND, "no verified merkle proof at this height");
        let hash = self.read_chain().hash_at(height).ok_or_else(unavailable)?;
        let spare = Spare::new(self, LOOKUP_WAIT)?;
        // Bind the branch to an actual transaction leaf before returning the position.
        spare.raw_tx(txid).await?;
        let (_, proof) = spare
            .proof(txid, Some(hash), Some(height))
            .await?
            .ok_or_else(unavailable)?;
        (self.read_chain().hash_at(height) == Some(hash))
            .then_some(proof)
            .ok_or_else(unavailable)
    }

    pub(crate) async fn old_header_for_electrum(&self, height: u32) -> Result<Header, RpcError> {
        let proven = self.read_chain().proven_hash_below(height);
        let cached = lock(&self.deep).hash_at(height);
        let cached = cached.filter(|hash| !self.impossible_below_checkpoint(height, hash));
        if let Some(hash) = proven.or(cached)
            && let Some((h, header)) = self.deep_header(&hash)
            && h == height
        {
            return Ok(header);
        }
        if height == 0 {
            return Ok(bitcoin::constants::genesis_block(self.network()).header);
        }
        let spare = Spare::new(self, LOOKUP_WAIT)?;
        tokio::time::timeout(
            OLD_BLOCK_DEADLINE,
            self.fetch_electrum_header(height, &spare),
        )
        .await
        .map_err(|_| old_block_timeout())?
    }

    async fn fetch_electrum_header(
        &self,
        height: u32,
        spare: &Spare<'_>,
    ) -> Result<Header, RpcError> {
        // Keep slow wallet votes out of LND's serialized deep_lookup and proven_fetch.
        let unavailable = || RpcError::new(RPC_MISC_ERROR, "old header unavailable");
        let mut votes = Vec::new();
        let mut sources = self.old_block_sources();
        let (hash, voters) = loop {
            if let Some(hash) = self.refuse_votes_against_proof(height, &votes) {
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
                .call_next(
                    &mut sources,
                    |s| async move { s.block_hash_at(height).await },
                )
                .await?
            else {
                self.warn_old_block_disagreement(height, &votes);
                return Err(unavailable());
            };
            if let Ok(hash) = reply {
                votes.push((i, hash));
                self.drop_impossible_votes(height, &mut votes);
            }
        };
        let params = bitcoin::params::Params::new(self.network());
        let header = spare
            .find(
                voters,
                |s| async move { s.header(hash).await },
                |i, header| {
                    if header.block_hash() == hash
                        && derive_target(header.bits, &params)
                            .is_some_and(|t| header.validate_pow(t).is_ok())
                    {
                        Some(header)
                    } else {
                        self.mark_bad(i, "served a bad old header".into());
                        None
                    }
                },
            )
            .await?
            .ok_or_else(unavailable)?;
        if self
            .refuse_votes_against_proof(height, &votes)
            .is_some_and(|h| h != hash)
            || self.impossible_below_checkpoint(height, &hash)
        {
            return Err(unavailable());
        }
        lock(&self.deep).insert(height, hash, header);
        Ok(header)
    }

    /// A relay belongs to its clients. Only the short-lived outcome is shared.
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
                if self.usable_list().is_empty() {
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
                        _permit: permit,
                    };
                    let result = spare.relay(txid, &hex).await;
                    if matches!(&result, Err(e) if e.message == busy().message) {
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
