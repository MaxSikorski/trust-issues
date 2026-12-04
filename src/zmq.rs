//! Optional bitcoind-compatible notifications. The chain and broadcast paths only
//! enqueue identifiers or already-owned bytes. One worker preserves their order.
use crate::{config::Config, node::Node};
use anyhow::{Context, Result};
use axum::body::Bytes;
use bitcoin::{Block, BlockHash, consensus, hex::FromHex};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tokio::sync::mpsc;
use tracing::debug;
use zeromq::{Endpoint, PubSocket, Socket, SocketSend, ZmqMessage};

const HWM: usize = 1000;
/// After a long catch-up only the newest blocks are announced (bitcoind skips
/// rawblock during initial sync). LND fetches any gap over RPC when it sees
/// a block whose parent it lacks, so the tip must never be the one dropped.
pub(crate) const MAX_CATCH_UP_BLOCKS: u32 = 16;
/// Waits between attempts to get a block's verified body (the last is unused).
/// Short on purpose: later blocks wait behind a retry, and LND fills any gap
/// over RPC at the next block anyway.
const BLOCK_RETRY_WAITS: [std::time::Duration; 3] = [
    std::time::Duration::from_millis(500),
    std::time::Duration::from_millis(1500),
    std::time::Duration::ZERO,
];

enum Event {
    Block(BlockHash),
    Transaction(Arc<str>),
}

pub(crate) struct Publisher {
    block: Option<SocketAddr>,
    tx: Option<SocketAddr>,
    sender: mpsc::Sender<Event>,
}

impl Publisher {
    pub(crate) fn connected(&self, hash: BlockHash) {
        self.enqueue(Event::Block(hash));
    }

    pub(crate) fn accepted(&self, hex: &Arc<str>) {
        if self.tx.is_some() {
            self.enqueue(Event::Transaction(hex.clone()));
        }
    }

    fn enqueue(&self, event: Event) {
        if self.sender.try_send(event).is_err() {
            debug!("dropping ZMQ notification: publisher queue full or closed");
        }
    }

    pub(crate) fn notifications(&self) -> Value {
        [("pubrawblock", self.block), ("pubrawtx", self.tx)]
            .into_iter()
            .filter_map(|(kind, addr)| {
                addr.map(|a| json!({"type": kind, "address": format!("tcp://{a}"), "hwm": HWM}))
            })
            .collect()
    }
}

/// Bind all configured endpoints before the first poll or RPC request.
pub async fn start(node: &Arc<Node>, cfg: &Config) -> Result<()> {
    if cfg.zmq_pub_raw_block.is_none() && cfg.zmq_pub_raw_tx.is_none() {
        return Ok(());
    }
    Sockets::bind(cfg.zmq_pub_raw_block, cfg.zmq_pub_raw_tx)
        .await?
        .start(node)
}

// When enabled, rawblock uses the first socket and rawtx the last. A shared
// endpoint has just one socket. Advertise the actual port for an ephemeral bind.
struct Sockets {
    sockets: Vec<PubSocket>,
    block: Option<SocketAddr>,
    tx: Option<SocketAddr>,
}

impl Sockets {
    async fn bind(block: Option<SocketAddr>, tx: Option<SocketAddr>) -> Result<Self> {
        let mut sockets = Vec::new();
        let shared = block == tx;
        let mut bind = async |addr: SocketAddr| -> Result<SocketAddr> {
            let mut socket = PubSocket::new();
            let endpoint = socket
                .bind(&format!("tcp://{addr}"))
                .await
                .with_context(|| format!("binding ZMQ publisher at {addr}"))?;
            let Endpoint::Tcp(_, port) = endpoint else {
                anyhow::bail!("expected bound TCP endpoint")
            };
            sockets.push(socket);
            Ok(SocketAddr::new(addr.ip(), port))
        };
        let block = match block {
            Some(addr) => Some(bind(addr).await?),
            None => None,
        };
        let tx = match tx {
            Some(_) if shared => block,
            Some(addr) => Some(bind(addr).await?),
            None => None,
        };
        Ok(Self { sockets, block, tx })
    }

    fn start(self, node: &Arc<Node>) -> Result<()> {
        let (sender, rx) = mpsc::channel(HWM);
        node.zmq
            .set(Publisher {
                block: self.block,
                tx: self.tx,
                sender,
            })
            .map_err(|_| anyhow::anyhow!("ZMQ publisher already running"))?;
        tokio::spawn(self.run(Arc::downgrade(node), rx));
        Ok(())
    }

    async fn run(mut self, node: Weak<Node>, mut rx: mpsc::Receiver<Event>) {
        let mut block_seq = 0u32;
        let mut tx_seq = 0u32;
        while let Some(event) = rx.recv().await {
            match event {
                Event::Block(hash) => {
                    let Some(node) = node.upgrade() else { break };
                    // A body can be briefly unavailable (sources slow or rate
                    // limited): try a few times before giving up on this block, so
                    // LND isn't left a block behind. Order is kept: later blocks wait.
                    let mut raw = None;
                    for (attempt, wait) in BLOCK_RETRY_WAITS.iter().enumerate() {
                        match node.get_block(hash).await {
                            Ok(bytes) => {
                                raw = Some(bytes);
                                break;
                            }
                            Err(_) if attempt + 1 < BLOCK_RETRY_WAITS.len() => {
                                tokio::time::sleep(*wait).await;
                            }
                            Err(_) => {}
                        }
                    }
                    let Some(raw) = raw else {
                        debug!(%hash,"skipping ZMQ block without a verified body");
                        continue;
                    };
                    // Like bitcoind (BlockConnected): the block's transactions
                    // first, then the block itself.
                    if self.tx.is_some() {
                        // Keep full-block decoding and transaction serialization off Tokio workers.
                        let bytes = raw.clone();
                        let transactions = tokio::task::spawn_blocking(move || {
                            let block = consensus::deserialize::<Block>(&bytes)?;
                            Ok::<_, consensus::encode::Error>(
                                block
                                    .txdata
                                    .iter()
                                    .map(consensus::serialize)
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .await;
                        match transactions {
                            Ok(Ok(txs)) => {
                                for tx in txs {
                                    self.send_tx(tx, &mut tx_seq).await;
                                }
                            }
                            _ => {
                                // Never a block without its transactions first.
                                debug!(%hash,"could not decode verified block for ZMQ; skipping it");
                                continue;
                            }
                        }
                    }
                    if self.block.is_some() {
                        send(
                            &mut self.sockets[0],
                            "rawblock",
                            Bytes::copy_from_slice(&raw),
                            &mut block_seq,
                        )
                        .await;
                    }
                }
                Event::Transaction(hex) => {
                    // The node validated these exact bytes before accepting the broadcast.
                    if let Ok(raw) = Vec::from_hex(&hex) {
                        self.send_tx(raw, &mut tx_seq).await;
                    }
                }
            }
        }
    }

    async fn send_tx(&mut self, raw: Vec<u8>, seq: &mut u32) {
        send(
            self.sockets.last_mut().expect("rawtx enabled"),
            "rawtx",
            raw.into(),
            seq,
        )
        .await;
    }
}

async fn send(socket: &mut PubSocket, topic: &'static str, body: Bytes, seq: &mut u32) {
    let mut msg = ZmqMessage::from(Bytes::from_static(topic.as_bytes()));
    msg.push_back(body);
    msg.push_back(Bytes::copy_from_slice(&seq.to_le_bytes()));
    // Like bitcoind, the sequence only moves on a message that went out.
    if socket.send(msg).await.is_err() {
        debug!(topic, "ZMQ send failed");
        return;
    }
    *seq = seq.wrapping_add(1);
}

#[cfg(test)]
mod tests;
