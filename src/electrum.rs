//! Electrum 1.4 over newline-delimited JSON-RPC on a private TCP connection.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{BlockHash, Txid};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, sleep_until, timeout_at};
use tracing::{debug, warn};

use crate::fees;
use crate::node::{Node, RpcError, explorers_busy, header_hex};
use crate::rpc::{RPC_INVALID_REQUEST, RPC_METHOD_NOT_FOUND, RPC_PARSE_ERROR};

const SERVER: &str = concat!("Trust Issues ", env!("CARGO_PKG_VERSION"));
const MAX_LINE: usize = 512 * 1024;
const MAX_BATCH: usize = 100;
const MAX_CONNECTIONS: usize = 16;
const MAX_HEADERS: u32 = 2016;
const SUBSCRIBE: &str = "blockchain.headers.subscribe";

pub fn peer_allowed(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const BATCH_TIMEOUT: Duration = Duration::from_secs(120);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Default)]
pub(crate) struct Connections {
    peers: HashMap<IpAddr, usize>,
    total: usize,
    last_public_warning: Option<Instant>,
    last_limit_warning: Option<Instant>,
}

fn may_warn(last: &mut Option<Instant>) -> bool {
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(60)) {
        return false;
    }
    *last = Some(now);
    true
}

struct Connection {
    node: Arc<Node>,
    peer: IpAddr,
}

impl Connection {
    fn admit(node: Arc<Node>, peer: IpAddr) -> Option<Self> {
        let peer = peer.to_canonical();
        let mut limits = node.electrum_connections.lock().unwrap();
        if !peer_allowed(peer) {
            if may_warn(&mut limits.last_public_warning) {
                warn!("refused a connection from outside the private network");
            }
            return None;
        }
        if limits.total >= MAX_CONNECTIONS || limits.peers.get(&peer) == Some(&4) {
            if may_warn(&mut limits.last_limit_warning) {
                warn!("Electrum connection limit reached");
            }
            return None;
        }
        limits.total += 1;
        *limits.peers.entry(peer).or_default() += 1;
        drop(limits);
        Some(Self { node, peer })
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut limits = self.node.electrum_connections.lock().unwrap();
        limits.total -= 1;
        let count = limits.peers.get_mut(&self.peer).unwrap();
        *count -= 1;
        if *count == 0 {
            limits.peers.remove(&self.peer);
        }
    }
}

pub async fn run(listener: TcpListener, node: Arc<Node>) {
    // Dropping the listener task during shutdown also cancels its clients.
    let mut clients = JoinSet::new();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(_) => {
                warn!("Electrum could not accept a connection");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        while clients.try_join_next().is_some() {}
        if let Some(connection) = Connection::admit(node.clone(), peer.ip()) {
            clients.spawn(serve_admitted(connection, stream));
        }
    }
}

struct Session {
    version_seen: bool,
    close: bool,
    last_header: Option<BlockHash>,
    subscriber_v2: bool,
    idle_at: Instant,
}

pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    node: Arc<Node>,
    peer: IpAddr,
    stream: S,
) -> io::Result<()> {
    let Some(connection) = Connection::admit(node, peer) else {
        return Ok(());
    };
    serve_admitted(connection, stream).await
}

async fn serve_admitted<S: AsyncRead + AsyncWrite + Unpin>(
    connection: Connection,
    stream: S,
) -> io::Result<()> {
    let node = &connection.node;
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    let mut session = Session {
        version_seen: false,
        close: false,
        last_header: None,
        subscriber_v2: false,
        idle_at: Instant::now() + IDLE_TIMEOUT,
    };
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    while !session.close {
        let mut deadline = session.idle_at;
        loop {
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => return Ok(()),
                _ = timer.tick(), if session.last_header.is_some() => {
                    let changed = node.with_chain(|chain| {
                        (Some(chain.tip_hash()) != session.last_header).then(|| {
                            (chain.tip_hash(), header_at_tip(chain))
                        })
                    });
                    if let Some((hash, tip)) = changed {
                        let mut note = json!({"method": SUBSCRIBE, "params": [tip]});
                        if session.subscriber_v2 {
                            note["jsonrpc"] = json!("2.0");
                        } else {
                            note["id"] = Value::Null;
                        }
                        write_reply(&mut writer, b"", Some(&note), b"\n", deadline).await?;
                        session.last_header = Some(hash);
                    }
                }
                chunk = reader.fill_buf() => {
                    let chunk = chunk?;
                    if chunk.is_empty() { return Ok(()); }
                    if line.is_empty() {
                        deadline = session.idle_at.min(Instant::now() + FRAME_TIMEOUT);
                    }
                    let end = chunk.iter().position(|&c| c == b'\n');
                    let len = end.unwrap_or(chunk.len());
                    if len > MAX_LINE - line.len() { return Ok(()); }
                    line.extend_from_slice(&chunk[..len]);
                    reader.consume(len + usize::from(end.is_some()));
                    if end.is_some() {
                        break;
                    }
                }
            }
        }
        session.answer_line(node, &line, &mut writer).await?;
        recycle_line(&mut line);
    }
    Ok(())
}

fn header_at_tip(chain: &crate::chain::HeaderChain) -> Value {
    json!({"height": chain.tip_height(), "hex": header_hex(&chain.tip_header())})
}

async fn write_reply(
    writer: &mut (impl AsyncWrite + Unpin),
    prefix: &[u8],
    value: Option<&Value>,
    suffix: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    timeout_at(deadline.min(Instant::now() + FRAME_TIMEOUT), async {
        writer.write_all(prefix).await?;
        if let Some(value) = value {
            writer.write_all(&serde_json::to_vec(value)?).await?;
        }
        writer.write_all(suffix).await?;
        writer.flush().await
    })
    .await?
}

// Retain at most the first 100 raw elements, even for a frame full of tiny numbers.
fn raw_batch(line: &[u8]) -> serde_json::Result<Option<Vec<Box<RawValue>>>> {
    use serde::de::{IgnoredAny, SeqAccess, Visitor};
    struct Batch;
    impl<'de> Visitor<'de> for Batch {
        type Value = Option<Vec<Box<RawValue>>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of requests")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut elements = Vec::new();
            while elements.len() < MAX_BATCH {
                let Some(raw) = seq.next_element()? else {
                    return Ok(Some(elements));
                };
                elements.push(raw);
            }
            if seq.next_element::<IgnoredAny>()?.is_none() {
                return Ok(Some(elements));
            }
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }
    let mut de = serde_json::Deserializer::from_slice(line);
    let batch = serde::Deserializer::deserialize_seq(&mut de, Batch)?;
    de.end()?;
    Ok(batch)
}

fn response(v2: bool, id: &Value, answer: Result<Value, RpcError>) -> Value {
    let error = |e: RpcError| json!({"code": e.code, "message": e.message});
    match (v2, answer) {
        (true, Ok(value)) => json!({"jsonrpc": "2.0", "id": id, "result": value}),
        (true, Err(e)) => json!({"jsonrpc": "2.0", "id": id, "error": error(e)}),
        (false, Ok(value)) => json!({"id": id, "result": value, "error": null}),
        (false, Err(e)) => json!({"id": id, "result": null, "error": error(e)}),
    }
}

impl Session {
    async fn answer_line(
        &mut self,
        node: &Arc<Node>,
        line: &[u8],
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        let parse_error = || {
            response(
                true,
                &Value::Null,
                Err(RpcError::new(RPC_PARSE_ERROR, "parse error")),
            )
        };
        let mut headers_left = 2 * MAX_HEADERS;
        let reply = if line.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'[') {
            let until = Instant::now() + BATCH_TIMEOUT;
            // A slow reader gets one final write window for the remaining busy replies.
            let write_until = until + FRAME_TIMEOUT;
            match raw_batch(line) {
                Err(_) => Some(parse_error()),
                Ok(Some(batch)) if !batch.is_empty() => {
                    let mut first = true;
                    for raw in batch {
                        let reply = match serde_json::from_str(raw.get()) {
                            Ok(req) => {
                                self.request(node, &req, &mut headers_left, Some(until))
                                    .await
                            }
                            Err(_) => Some(parse_error()),
                        };
                        if let Some(value) = reply {
                            write_reply(
                                writer,
                                if first { b"[" } else { b"," },
                                Some(&value),
                                b"",
                                self.idle_at.min(write_until),
                            )
                            .await?;
                            first = false;
                        }
                        if self.close {
                            break;
                        }
                    }
                    if !first {
                        write_reply(writer, b"", None, b"]\n", self.idle_at.min(write_until))
                            .await?;
                    }
                    None
                }
                Ok(_) => Some(response(
                    true,
                    &Value::Null,
                    Err(RpcError::new(
                        RPC_INVALID_REQUEST,
                        "batch must contain 1 to 100 requests",
                    )),
                )),
            }
        } else {
            match serde_json::from_slice(line) {
                Ok(req) => self.request(node, &req, &mut headers_left, None).await,
                Err(_) => Some(parse_error()),
            }
        };
        if let Some(value) = reply {
            write_reply(writer, b"", Some(&value), b"\n", self.idle_at).await?;
        }
        Ok(())
    }

    async fn request(
        &mut self,
        node: &Arc<Node>,
        req: &Value,
        headers_left: &mut u32,
        batch_until: Option<Instant>,
    ) -> Option<Value> {
        let v2 = req["jsonrpc"] == "2.0";
        let id = &req["id"];
        let invalid = || {
            Some(response(
                v2 || !req.is_object(),
                &Value::Null,
                Err(RpcError::new(RPC_INVALID_REQUEST, "invalid request")),
            ))
        };
        let Some(method) = req["method"].as_str() else {
            return invalid();
        };
        if (!v2 && req.get("jsonrpc").is_some_and(|v| v != "1.0"))
            || !(id.is_null() || id.is_string() || id.is_number())
        {
            return invalid();
        }
        let notification = req.get("id").is_none() || (!v2 && id.is_null());
        if batch_until.is_some_and(|until| Instant::now() >= until) {
            return (!notification).then(|| response(v2, id, Err(explorers_busy())));
        }
        if notification && method != "server.ping" {
            self.idle_at = Instant::now() + IDLE_TIMEOUT;
            return None;
        }
        let params = &req["params"];
        let answer = if req.get("params").is_none() || params.is_array() || params.is_object() {
            let dispatch = self.dispatch(node, method, params, v2, headers_left, batch_until);
            let answer = match batch_until {
                Some(until) => tokio::select! {
                    biased;
                    _ = sleep_until(until) => Err(explorers_busy()),
                    answer = dispatch => answer,
                },
                None => dispatch.await,
            };
            // Unknown method names may themselves contain private input.
            if !matches!(&answer, Err(e) if e.code == RPC_METHOD_NOT_FOUND) {
                debug!(method, "Electrum request");
            }
            answer
        } else {
            Err(bad_params())
        };
        self.idle_at = Instant::now() + IDLE_TIMEOUT;
        (!notification).then(|| response(v2, id, answer))
    }

    async fn dispatch(
        &mut self,
        node: &Arc<Node>,
        method: &str,
        params: &Value,
        v2: bool,
        headers_left: &mut u32,
        batch_until: Option<Instant>,
    ) -> Result<Value, RpcError> {
        let arg = |index: usize, name: &str| params.get(index).or_else(|| params.get(name));
        let uint = |index, name| {
            arg(index, name)
                .and_then(Value::as_u64)
                .ok_or_else(bad_params)
        };
        let height = |index, name| u32::try_from(uint(index, name)?).map_err(|_| bad_params());
        let txid = || {
            arg(0, "tx_hash")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Txid>().ok())
                .ok_or_else(bad_params)
        };
        let checkpoint = |index| match arg(index, "cp_height") {
            None => Ok(()),
            Some(value) if value.as_u64() == Some(0) => Ok(()),
            Some(value) if value.is_number() => {
                Err(RpcError::new(1, "checkpoint proofs are not supported yet"))
            }
            _ => Err(bad_params()),
        };

        match method {
            "server.version" => {
                if self.version_seen {
                    return Err(RpcError::new(1, "server.version already called"));
                }
                if arg(0, "client_name").is_some_and(|v| !v.is_string()) {
                    return Err(bad_params());
                }
                let version = match arg(1, "protocol_version") {
                    Some(offer) => negotiate(offer)?,
                    None => Some("1.4"),
                };
                self.version_seen = true;
                match version {
                    Some(version) => Ok(json!([SERVER, version])),
                    None => {
                        self.close = true;
                        Err(RpcError::new(1, "unsupported protocol version"))
                    }
                }
            }
            "server.features" => Ok(json!({
                "genesis_hash": bitcoin::constants::genesis_block(node.network()).block_hash().to_string(),
                "hosts": {},
                "protocol_min": "1.4",
                "protocol_max": "1.4.2",
                "pruning": null,
                "server_version": SERVER,
                "hash_function": "sha256",
            })),
            "server.banner" => Ok(json!(format!(
                "Trust Issues: chain data from {} block explorers over Tor, checked where it can be proven.\n{}",
                node.source_count(),
                if node.is_synced() {
                    "Synced"
                } else {
                    "Not synced yet"
                }
            ))),
            "server.ping" => Ok(Value::Null),
            "server.donation_address" => Ok(json!("")),
            "server.peers.subscribe" | "mempool.get_fee_histogram" => Ok(json!([])),
            SUBSCRIBE => {
                chain_ready(node)?;
                Ok(node.with_chain(|chain| {
                    self.last_header = Some(chain.tip_hash());
                    self.subscriber_v2 = v2;
                    header_at_tip(chain)
                }))
            }
            "blockchain.block.header" => {
                checkpoint(1)?;
                chain_ready(node)?;
                single_header(node, height(0, "height")?).await
            }
            "blockchain.block.headers" => {
                checkpoint(2)?;
                chain_ready(node)?;
                let start = height(0, "start_height")?;
                let count = uint(1, "count")?.min(MAX_HEADERS.into()) as u32;
                *headers_left = headers_left
                    .checked_sub(count)
                    .ok_or_else(|| RpcError::new(1, "batch exceeds 4032 headers"))?;
                header_range(node, start, count)
            }
            "blockchain.estimatefee" => {
                let target = uint(0, "number")?.clamp(1, 1008) as u16;
                Ok(node
                    .estimate_fee(target)
                    .map_or(json!(-1), |fee| json!(fees::sat_vb_to_btc_kvb(fee))))
            }
            "blockchain.relayfee" => Ok(json!(fees::sat_vb_to_btc_kvb(fees::FLOOR_SAT_VB))),
            "blockchain.transaction.get" => {
                match arg(1, "verbose").map(Value::as_bool) {
                    Some(Some(true)) => {
                        return Err(RpcError::new(
                            1,
                            "verbose transactions are currently unsupported",
                        ));
                    }
                    None | Some(Some(false)) => {}
                    _ => return Err(bad_params()),
                }
                chain_ready(node)?;
                let tx = node.get_tx_for_electrum(txid()?).await?;
                Ok(json!(serialize_hex(&tx)))
            }
            "blockchain.transaction.get_merkle" => {
                chain_ready(node)?;
                let proof = node.get_merkle(txid()?, height(1, "height")?).await?;
                Ok(json!({
                    "block_height": proof.block_height,
                    "merkle": proof.merkle.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "pos": proof.pos,
                }))
            }
            "blockchain.transaction.broadcast" => {
                chain_ready(node)?;
                let raw = arg(0, "raw_tx")
                    .and_then(Value::as_str)
                    .ok_or_else(bad_params)?;
                Ok(json!(
                    node.relay_for_electrum_until(raw, batch_until)
                        .await?
                        .to_string()
                ))
            }
            "blockchain.scripthash.get_history"
            | "blockchain.scripthash.get_mempool"
            | "blockchain.scripthash.get_balance"
            | "blockchain.scripthash.listunspent"
            | "blockchain.scripthash.subscribe"
            | "blockchain.scripthash.unsubscribe" => Err(RpcError::new(
                1,
                "address lookups are coming in the next version",
            )),
            _ => Err(RpcError::new(RPC_METHOD_NOT_FOUND, "unknown method")),
        }
    }
}

fn bad_params() -> RpcError {
    RpcError::new(-32602, "invalid parameters")
}

fn chain_ready(node: &Node) -> Result<(), RpcError> {
    if node.is_ready() {
        Ok(())
    } else {
        Err(RpcError::new(1, "waiting for a starting checkpoint"))
    }
}

fn negotiate(offer: &Value) -> Result<Option<&'static str>, RpcError> {
    fn parse(value: &Value) -> Result<[u32; 3], RpcError> {
        let mut parts = value.as_str().ok_or_else(bad_params)?.split('.');
        let mut next = || {
            parts
                .next()
                .map(|s| s.parse::<u32>().map_err(|_| bad_params()))
                .transpose()
        };
        let version = [
            next()?.ok_or_else(bad_params)?,
            next()?.unwrap_or(0),
            next()?.unwrap_or(0),
        ];
        if parts.next().is_some() {
            return Err(bad_params());
        }
        Ok(version)
    }
    let (min, max) = if let Some(pair) = offer.as_array() {
        let [min, max] = pair.as_slice() else {
            return Err(bad_params());
        };
        (parse(min)?, parse(max)?)
    } else {
        let exact = parse(offer)?;
        (exact, exact)
    };
    Ok(["1.4", "1.4.1", "1.4.2"]
        .into_iter()
        .enumerate()
        .rev()
        .find(|(patch, _)| (min..=max).contains(&[1, 4, *patch as u32]))
        .map(|(_, s)| s))
}

async fn single_header(node: &Node, height: u32) -> Result<Value, RpcError> {
    let local = node.with_chain(|chain| {
        (height >= chain.base_height())
            .then(|| chain.hash_at(height).and_then(|hash| chain.header(&hash)))
    });
    let header = match local {
        Some(Some(header)) => header,
        Some(None) => return Err(RpcError::new(1, "block height out of range")),
        None => node.old_header_for_electrum(height).await?,
    };
    Ok(json!(header_hex(&header)))
}

fn header_range(node: &Node, start: u32, count: u32) -> Result<Value, RpcError> {
    let headers = node.with_chain(|chain| {
        if start < chain.base_height() {
            return Err(RpcError::new(
                1,
                "header ranges below the checkpoint are not supported yet",
            ));
        }
        (start..=chain.tip_height())
            .take(count as usize)
            .map(|height| {
                chain
                    .hash_at(height)
                    .and_then(|hash| chain.header(&hash))
                    .ok_or_else(|| RpcError::new(1, "header unavailable"))
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    let hex: String = headers.iter().map(header_hex).collect();
    Ok(json!({"count": headers.len(), "hex": hex, "max": MAX_HEADERS}))
}

fn recycle_line(line: &mut Vec<u8>) {
    line.clear();
    line.shrink_to(64 * 1024);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_frame_storage_is_released_before_the_next_read() {
        let mut line = vec![0; MAX_LINE];
        recycle_line(&mut line);
        assert!(line.is_empty());
        assert!(line.capacity() <= 64 * 1024);
    }
}
