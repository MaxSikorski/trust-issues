//! Electrum 1.4 over newline-delimited JSON-RPC on a private TCP connection.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, Txid};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, sleep_until, timeout_at};
use tracing::{debug, warn};

use crate::fees;
use crate::node::{HistoryPin, Node, RpcError, explorers_busy, header_hex};
use crate::rpc::{RPC_INVALID_REQUEST, RPC_METHOD_NOT_FOUND, RPC_PARSE_ERROR};

const SERVER: &str = concat!("Trust Issues ", env!("CARGO_PKG_VERSION"));
const MAX_LINE: usize = 1024 * 1024;
// Openers and commas outside strings, per line. A 100-request batch has under
// 1,000 and BlueWallet's 200-item batch about 1,600 (it must still reach "Batch
// limit exceeded"). Without it a 1 MiB line of tiny objects parses to ~99 MiB.
const MAX_VALUES: usize = 8192;
const MAX_BATCH: usize = 100;
const MAX_CONNECTIONS: usize = 16;
const MAX_HEADERS: u32 = 2016;
pub(crate) const MAX_TOTAL_SUBSCRIPTIONS: usize = 5000;
const SCRIPT_SUBSCRIBE: &str = "blockchain.scripthash.subscribe";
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
pub const MEMPOOL_POLL: Duration = Duration::from_secs(30);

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

/// One timer for all clients. Measure from dispatch, so a slow round does
/// not add its duration to every interval. Never catch up missed rounds.
pub async fn mempool_timer(node: Arc<Node>) {
    let mut next = Instant::now() + MEMPOOL_POLL;
    loop {
        sleep_until(next).await;
        let start = Instant::now();
        if node.is_ready() && node.has_subscriptions() {
            node.mempool_round().await;
        }
        next = node
            .next_mempool_poll()
            .filter(|&due| due > Instant::now())
            .unwrap_or(start + MEMPOOL_POLL);
    }
}

pub async fn run(listener: TcpListener, node: Arc<Node>) {
    // Dropping the listener task during shutdown also cancels its clients.
    let mut clients = JoinSet::new();
    let timer_node = node.clone();
    clients.spawn(async move {
        mempool_timer(timer_node).await;
        Ok(())
    });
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

struct Subscription {
    refreshed: u64,
    last_failed_tip: Option<u64>,
    failures: u8,
    yield_next_tip: bool,
    wire: String,
    v2: bool,
    status: Option<String>,
    revision: u64,
    generation: u64,
    _slot: (OwnedSemaphorePermit, HistoryPin),
}

impl Subscription {
    /// A failed refresh retains its priority through the next two tips.
    fn advance_after_refresh(
        &mut self,
        success: bool,
        attempted_tip: u64,
        current_tip: u64,
    ) -> bool {
        if success {
            self.failures = 0;
            self.last_failed_tip = None;
            return true;
        }
        if self.last_failed_tip == Some(attempted_tip) {
            return false;
        }
        if self.last_failed_tip.and_then(|n| n.checked_add(1)) != Some(attempted_tip) {
            self.failures = 0;
        }
        self.last_failed_tip = Some(attempted_tip);
        self.failures += 1;
        if self.failures < 3 {
            return false;
        }
        self.failures = 0;
        // If the next queue already exists the caller moves us to its back now.
        self.yield_next_tip = attempted_tip == current_tip;
        true
    }
}

fn reserve_subscription(
    slots: &Arc<Semaphore>,
    count: usize,
) -> Result<OwnedSemaphorePermit, RpcError> {
    let full = || RpcError::new(1, "address subscription limit reached");
    if count >= 1000 {
        return Err(full());
    }
    slots.clone().try_acquire_owned().map_err(|_| full())
}

fn parse_scripthash(wire: &str) -> Result<[u8; 32], RpcError> {
    let mut hash = <[u8; 32]>::from_hex(wire).map_err(|_| bad_params())?;
    hash.reverse();
    Ok(hash)
}

struct Session {
    scripts: HashMap<[u8; 32], Subscription>,
    generation: u64,
    version_seen: bool,
    bluewallet: bool,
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
        scripts: HashMap::new(),
        generation: 0,
        version_seen: false,
        bluewallet: false,
        close: false,
        last_header: None,
        subscriber_v2: false,
        idle_at: Instant::now() + IDLE_TIMEOUT,
    };
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_tip = node.with_chain(|c| c.tip_hash());
    let mut tip_number = 0u64;
    let mut changes = 0;
    let mut queue = VecDeque::new();
    // At most one refresh per connection, in its own task so a slow explorer
    // cannot hold up pings, unsubscribes, partial frames or EOF. It also keeps
    // running while this connection answers a request, so it never sits on
    // the shared refresh turn, the script's lookup or an explorer slot.
    // Dropping the set on disconnect cancels it.
    let mut refresh = JoinSet::new();
    let mut refreshing = None;
    while !session.close {
        let mut deadline = session.idle_at;
        loop {
            if refresh.is_empty() {
                while let Some(sh) = queue.pop_front() {
                    let Some(sub) = session.scripts.get(&sh) else {
                        continue;
                    };
                    let generation = sub.generation;
                    let node = node.clone();
                    refreshing = Some(sh);
                    refresh.spawn(async move {
                        let _turn = node.subscription_refresh.lock().await;
                        let before = node.history_revision(sh);
                        // A successful lookup can itself publish a new revision.
                        let (revision, answer) = match node.history_with_revision(sh).await {
                            Ok((history, revision)) => (revision, Ok(history.status())),
                            Err(error) => (before, Err(error)),
                        };
                        (sh, generation, tip_number, revision, answer)
                    });
                    break;
                }
            }
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => return Ok(()),
                _ = timer.tick(), if session.last_header.is_some() || !session.scripts.is_empty() => {
                    let tip_hash = node.with_chain(|c| c.tip_hash());
                    let watched = session.scripts.iter().map(|(&sh, sub)| (sh, sub.revision));
                    let mut changed = node.history_changes(&mut changes, watched);
                    if tip_hash != last_tip {
                        tip_number += 1;
                        let mut order: Vec<_> = session.scripts.iter_mut().map(|(&sh, sub)| {
                            (std::mem::take(&mut sub.yield_next_tip), sub.refreshed, sh)
                        }).collect();
                        order.sort_unstable();
                        queue = order.into_iter().map(|(_, _, sh)| sh).collect();
                        last_tip = tip_hash;
                    } else {
                        changed.sort_unstable_by_key(|sh| (session.scripts[sh].refreshed, *sh));
                        for sh in changed {
                            if !queue.contains(&sh) {
                                queue.push_back(sh);
                            }
                        }
                    }
                    let changed = node.with_chain(|chain| {
                        session.last_header.is_some_and(|h| h != chain.tip_hash()).then(|| {
                            (chain.tip_hash(), header_at_tip(chain))
                        })
                    });
                    if let Some((hash, tip)) = changed {
                        let note = notification(SUBSCRIBE, json!([tip]), session.subscriber_v2);
                        write_reply(&mut writer, b"", Some(&note), b"\n", deadline).await?;
                        session.last_header = Some(hash);
                    }
                }
                Some(result) = refresh.join_next(), if !refresh.is_empty() => {
                    let Ok((sh, generation, attempted_tip, revision, answer)) = result else { continue };
                    let Some(sub) = session.scripts.get_mut(&sh) else { continue };
                    if generation != sub.generation || revision != node.history_revision(sh) { continue; }
                    let current = attempted_tip == tip_number && node.with_chain(|c| c.tip_hash()) == last_tip;
                    if current && answer.is_ok() {
                        sub.revision = revision;
                    }
                    if (answer.is_err() || current)
                        && sub.advance_after_refresh(answer.is_ok(), attempted_tip, tip_number) {
                        session.generation += 1;
                        sub.refreshed = session.generation;
                        if let Some(at) = queue.iter().position(|&id| id == sh) {
                            queue.remove(at);
                            // A tick can queue the answer we just received.
                            if answer.is_err() {
                                queue.push_back(sh);
                            }
                        }
                    }
                    if let Ok(status) = answer && current && status != sub.status {
                        let note = notification(SCRIPT_SUBSCRIBE, json!([sub.wire, status]), sub.v2);
                        write_reply(&mut writer, b"", Some(&note), b"\n", deadline).await?;
                        sub.status = status;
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
                    if len > MAX_LINE - line.len() {
                        let reply = response(
                            true,
                            &Value::Null,
                            Err(RpcError::new(
                                RPC_INVALID_REQUEST,
                                format!("request too large (limit {MAX_LINE} bytes)"),
                            )),
                        );
                        // Use only the time left for this frame and never drain the rest.
                        let _ = write_reply(&mut writer, b"", Some(&reply), b"\n", deadline).await;
                        return Ok(());
                    }
                    append_bounded(&mut line, &chunk[..len]);
                    reader.consume(len + usize::from(end.is_some()));
                    if end.is_some() {
                        break;
                    }
                }
            }
        }
        session.answer_line(node, &line, &mut writer).await?;
        if refreshing.is_some_and(|sh| !session.scripts.contains_key(&sh)) {
            // Unsubscribed: stop its refresh now.
            refresh.abort_all();
        }
        recycle_line(&mut line);
    }
    Ok(())
}

fn notification(method: &str, params: Value, v2: bool) -> Value {
    if v2 {
        json!({"jsonrpc":"2.0","method":method,"params":params})
    } else {
        json!({"id":null,"method":method,"params":params})
    }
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

// Each nonempty container contributes its opener and one comma per further value.
fn too_many_values(line: &[u8]) -> bool {
    let mut count = 0;
    let mut in_string = false;
    let mut bytes = line.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\\' if in_string => {
                bytes.next();
            }
            b'"' => in_string = !in_string,
            b'{' | b'[' | b',' if !in_string => {
                count += 1;
                if count > MAX_VALUES {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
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
        let reply = if too_many_values(line) {
            Some(response(
                true,
                &Value::Null,
                Err(RpcError::new(
                    RPC_INVALID_REQUEST,
                    format!("request too complex (limit {MAX_VALUES} values)"),
                )),
            ))
        } else if line.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'[') {
            let until = Instant::now() + BATCH_TIMEOUT;
            // A slow reader gets one final write window for the remaining busy replies.
            let write_until = until + FRAME_TIMEOUT;
            match raw_batch(line) {
                Err(_) => Some(parse_error()),
                Ok(Some(batch)) if !batch.is_empty() && !self.bluewallet => {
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
                Ok(Some(batch)) if batch.is_empty() => Some(response(
                    true,
                    &Value::Null,
                    Err(RpcError::new(RPC_INVALID_REQUEST, "empty batch")),
                )),
                // BlueWallet's client only recovers from a reply containing this
                // text. BlueWallet then sends the same requests one at a time,
                // each with its own lookup time, so we refuse all its batches:
                // a slow Tor round can't turn the tail of its 200 balances into
                // errors, and a failed verbose transaction is left out instead
                // of breaking its whole transaction list.
                Ok(_) => Some(response(
                    true,
                    &Value::Null,
                    Err(RpcError::new(RPC_INVALID_REQUEST, "Batch limit exceeded")),
                )),
            }
        } else {
            // As in raw_batch, validate first so Value cannot reparse a private
            // RawValue string as JSON that the structural count never saw.
            let request = serde_json::from_slice::<&RawValue>(line)
                .and_then(|raw| serde_json::from_str(raw.get()));
            match request {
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
                self.bluewallet = arg(0, "client_name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| name.to_ascii_lowercase().starts_with("bluewallet"));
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
            "server.peers.subscribe" => Ok(json!([])),
            // We don't see the mempool, so we have no histogram. Electrum and
            // Sparrow need a list here and take fees from estimatefee anyway.
            // BlueWallet uses any list it gets (an empty one pins its fast fee
            // near 2 sat/vB) and falls back to estimatefee only on null.
            "mempool.get_fee_histogram" if self.bluewallet => Ok(Value::Null),
            "mempool.get_fee_histogram" => Ok(json!([])),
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
                let verbose = match arg(1, "verbose").map(Value::as_bool) {
                    Some(Some(verbose)) => verbose,
                    None => false,
                    _ => return Err(bad_params()),
                };
                chain_ready(node)?;
                if !verbose {
                    let tx = node.get_tx_for_electrum(txid()?).await?;
                    return Ok(json!(serialize_hex(&tx)));
                }
                verbose_tx(node, txid()?).await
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
            | SCRIPT_SUBSCRIBE
            | "blockchain.scripthash.unsubscribe" => {
                let wire = arg(0, "scripthash")
                    .and_then(Value::as_str)
                    .ok_or_else(bad_params)?;
                let sh = parse_scripthash(wire)?;
                if method == "blockchain.scripthash.unsubscribe" {
                    return Ok(json!(self.scripts.remove(&sh).is_some()));
                }
                chain_ready(node)?;
                // Reserving before the lookup enforces both caps across concurrent clients.
                // A failed or cancelled lookup releases the reservation automatically.
                let slot = if method == SCRIPT_SUBSCRIBE && !self.scripts.contains_key(&sh) {
                    let permit =
                        reserve_subscription(&node.subscription_slots, self.scripts.len())?;
                    Some((permit, node.pin_history(sh)))
                } else {
                    None
                };
                let (history, revision) = node.history_with_revision(sh).await?;
                match method {
                    "blockchain.scripthash.get_history" => Ok(history.history()),
                    "blockchain.scripthash.get_mempool" => Ok(history.mempool()),
                    "blockchain.scripthash.get_balance" => Ok(history.balance()),
                    "blockchain.scripthash.listunspent" => Ok(history.unspent()),
                    _ => {
                        let status = history.status();
                        self.generation += 1;
                        if let Some(slot) = slot {
                            self.scripts.insert(
                                sh,
                                Subscription {
                                    refreshed: self.generation,
                                    last_failed_tip: None,
                                    failures: 0,
                                    yield_next_tip: false,
                                    wire: wire.into(),
                                    status: status.clone(),
                                    revision,
                                    v2,
                                    generation: self.generation,
                                    _slot: slot,
                                },
                            );
                        } else if let Some(sub) = self.scripts.get_mut(&sh) {
                            sub.status = status.clone();
                            sub.revision = revision;
                            sub.v2 = v2;
                            sub.wire = wire.into();
                            sub.generation = self.generation;
                            sub.refreshed = self.generation;
                            sub.last_failed_tip = None;
                            sub.failures = 0;
                            sub.yield_next_tip = false;
                        }
                        Ok(json!(status))
                    }
                }
            }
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

/// The same JSON as getrawtransaction's verbose answer, built here from the
/// checked transaction. Block fields appear only for a proven position.
async fn verbose_tx(node: &Node, txid: Txid) -> Result<Value, RpcError> {
    let (tx, block) = node.verbose_tx_for_electrum(txid).await?;
    let mut json = crate::rpc::tx_json(&tx, node.network());
    json["hex"] = json!(serialize_hex(&tx));
    if let Some((hash, confirmations, time)) = block {
        json["blockhash"] = json!(hash.to_string());
        json["confirmations"] = json!(confirmations);
        json["time"] = json!(time);
        json["blocktime"] = json!(time);
    }
    Ok(json)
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
        if height > chain.tip_height() {
            return Err(RpcError::new(1, "block height out of range"));
        }
        // The same rule as header ranges: a height the walk will still prove
        // (consensus or wallet floor) waits for it instead of a vote.
        let lowest = chain.headers_proven_from();
        if height < lowest && height >= chain.walk_floor() && !chain.deep_walk_done() {
            return Err(headers_still_being_checked(lowest, height));
        }
        // Below the walk's floor, or once it's done, an unavailable single
        // header still goes through the existing old-header lookup.
        Ok(chain.header_at(height))
    })?;
    let header = match local {
        Some(header) => header,
        None => node.old_header_for_electrum(height).await?,
    };
    Ok(json!(header_hex(&header)))
}

fn headers_still_being_checked(lowest: u32, height: u32) -> RpcError {
    let remaining = lowest - height;
    RpcError::new(
        1,
        format!(
            "headers below height {lowest} are still being checked ({remaining} to go); try again later"
        ),
    )
}

fn header_range(node: &Node, start: u32, count: u32) -> Result<Value, RpcError> {
    let headers = node.with_chain(|chain| {
        let lowest = chain.headers_proven_from();
        if count > 0 && start < lowest {
            if start < chain.walk_floor() || chain.deep_walk_done() {
                return Err(RpcError::new(
                    1,
                    format!(
                        "this server serves headers from height {lowest} only (see electrum_headers_from)"
                    ),
                ));
            }
            return Err(headers_still_being_checked(lowest, start));
        }
        (start..=chain.tip_height())
            .take(count as usize)
            .map(|height| {
                chain
                    .header_at(height)
                    .ok_or_else(|| RpcError::new(1, "header unavailable"))
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    let hex: String = headers.iter().map(header_hex).collect();
    Ok(json!({"count": headers.len(), "hex": hex, "max": MAX_HEADERS}))
}

fn append_bounded(line: &mut Vec<u8>, chunk: &[u8]) {
    if line.capacity() - line.len() < chunk.len() {
        let extra = chunk.len().max(line.len()).min(MAX_LINE - line.len());
        line.reserve_exact(extra);
    }
    line.extend_from_slice(chunk);
}

fn recycle_line(line: &mut Vec<u8>) {
    line.clear();
    line.shrink_to(64 * 1024);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2wpkh_scripthash_reverses_the_electrum_wire_bytes_once() {
        use bitcoin::hashes::{Hash, sha256};
        let script = crate::demo::fakes::p2wpkh_like(7);
        let digest = sha256::Hash::hash(script.as_bytes());
        assert_eq!(
            digest.to_string(),
            "0ea2d48fdf09b1521eba65fa69ce789da92c0eebd5089508cbaa977032da3209"
        );
        let wire = "0932da327097aacb089508d5eb0e2ca99d78ce69fa65ba1e52b109df8fd4a20e";
        assert_eq!(parse_scripthash(wire).unwrap(), digest.to_byte_array());
        for bad in [&wire[1..], &format!("{wire}0"), &"zz".repeat(32)] {
            assert!(parse_scripthash(bad).is_err());
        }
    }

    #[test]
    fn the_value_limit_counts_openers_and_commas() {
        let mut line = format!("[{}0]", "0,".repeat(MAX_VALUES - 1));
        assert!(!too_many_values(line.as_bytes()));
        line.insert_str(1, "0,");
        assert!(too_many_values(line.as_bytes()));
    }

    #[test]
    fn the_value_limit_ignores_structure_inside_escaped_strings() {
        let mut prefix = format!("[{}", "0,".repeat(MAX_VALUES - 3));
        prefix.push_str(r#""a\"[,{","a\\","#);
        assert!(!too_many_values(format!("{prefix}0]").as_bytes()));
        assert!(too_many_values(format!("{prefix}{{}}]").as_bytes()));
    }

    #[test]
    fn a_full_line_never_reserves_more_than_the_cap() {
        let mut line = Vec::new();
        for _ in 0..128 {
            append_bounded(&mut line, &[0; 8191]);
        }
        append_bounded(&mut line, &[0; 128]);
        assert_eq!(line.len(), MAX_LINE);
        assert!(line.capacity() <= MAX_LINE);
    }

    #[test]
    fn large_frame_storage_is_released_before_the_next_read() {
        let mut line = vec![0; MAX_LINE];
        recycle_line(&mut line);
        assert!(line.is_empty());
        assert!(line.capacity() <= 64 * 1024);
    }
}
