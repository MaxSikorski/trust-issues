//! A bitcoind-compatible JSON-RPC server: the subset LND, Core Lightning's
//! `bcli` and the platforms' sync screens call.
//! No wallet calls exist at all.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Extension, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::serve::{IncomingStream, Listener};
use base64::Engine;
use bitcoin::address::AddressType;
use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::{Hash, cmp::fixed_time_eq, sha256};
use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Block, BlockHash, Network, Transaction, Txid};
use futures::task::AtomicWaker;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use tracing::{debug, warn};

use crate::fees;
use crate::node::{
    DEFAULT_PAUSE_MINUTES, Node, RPC_IN_WARMUP, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
    RPC_NOT_FOUND, RpcError, header_hex,
};

pub const RPC_METHOD_NOT_FOUND: i32 = -32601;
pub const RPC_INVALID_REQUEST: i32 = -32600;
pub const RPC_PARSE_ERROR: i32 = -32700;

/// We report bitcoind 28 compatibility (LND and CLN check the number) but
/// the subversion says plainly what we are, the way Knots does.
pub const VERSION: u32 = 280000;
pub const SUBVERSION: &str = concat!(
    "/Satoshi:28.0.0/trust-issues:",
    env!("CARGO_PKG_VERSION"),
    "/"
);

/// Accepted credentials: the cookie (always) and an optional user/password.
pub struct Auth {
    pub cookie_password: String,
    pub user: Option<String>,
    pub password: Option<String>,
}

struct CredentialDigests {
    cookie: sha256::Hash,
    fixed: sha256::Hash,
}

impl From<Auth> for CredentialDigests {
    fn from(auth: Auth) -> Self {
        let cookie = sha256::Hash::hash(format!("__cookie__:{}", auth.cookie_password).as_bytes());
        // A Basic username cannot contain a colon, and an empty password is
        // no password (bitcoind then takes the cookie only, too). With no
        // usable fixed login, check the cookie in both slots.
        let fixed = match (auth.user, auth.password) {
            (Some(user), Some(pass)) if !user.contains(':') && !pass.is_empty() => {
                sha256::Hash::hash(format!("{user}:{pass}").as_bytes())
            }
            _ => cookie,
        };
        Self { cookie, fixed }
    }
}

impl CredentialDigests {
    fn allows(&self, credential: &[u8]) -> bool {
        let digest = sha256::Hash::hash(credential);
        fixed_time_eq(digest.as_byte_array(), self.cookie.as_byte_array())
            | fixed_time_eq(digest.as_byte_array(), self.fixed.as_byte_array())
    }
}

fn basic_credentials(headers: &HeaderMap) -> Option<Vec<u8>> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()
        .filter(|pair| pair.contains(&b':'))
}

#[derive(Clone)]
struct AppState {
    node: Arc<Node>,
    auth: Arc<CredentialDigests>,
    peer_networks: Arc<[&'static str]>,
}

pub fn router(node: Arc<Node>, auth: Auth) -> Router {
    router_with_peer_networks(node, auth, Vec::new())
}

/// [`router`], also telling `getpeerinfo` each source's network the way
/// Bitcoin Core names it ("onion" or "not_publicly_routable"), in the
/// config's order of sources.
pub fn router_with_peer_networks(
    node: Arc<Node>,
    auth: Auth,
    peer_networks: Vec<&'static str>,
) -> Router {
    Router::new()
        .route("/", post(handle_rpc))
        .route("/status", get(handle_status))
        .route("/health", get(handle_health))
        .layer(middleware::from_fn(mark_busy))
        .with_state(AppState {
            node,
            auth: Arc::new(auth.into()),
            peer_networks: peer_networks.into(),
        })
}

/// Bitcoin Core's `-rpcservertimeout` default. A connection with no request
/// being answered gets this long to send its next request in full, and a
/// request body this long to arrive. An answer that takes longer (a
/// broadcast can take a minute) is never cut.
pub const RPC_IDLE_SECS: u64 = 30;

/// Connections kept open that haven't logged in yet. Every connection is
/// accepted, and a new one closes the oldest of these, so sockets that never
/// log in can't keep LND out (bitcoind accepts every connection too).
/// Silent ones go first: one that has sent us anything is closed only when
/// no silent one is left, and one that turns out to have its request waiting
/// keeps its place. Logged-in connections don't count; the idle timeout
/// closes them.
pub const RPC_MAX_UNAUTHENTICATED: usize = 64;

/// The largest request body read (axum's own default limit).
const MAX_BODY_BYTES: usize = 2 << 20;

/// Serve the router on `listener` with the limits above, until `shutdown`.
pub async fn serve<L>(
    listener: L,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()>
where
    L: Listener,
    L::Addr: std::fmt::Debug,
{
    let listener = Limited {
        inner: listener,
        unauthenticated: VecDeque::new(),
    };
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<ConnectionClock>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// A listener that keeps at most [`RPC_MAX_UNAUTHENTICATED`] connections
/// that haven't logged in, oldest first.
struct Limited<L> {
    inner: L,
    unauthenticated: VecDeque<Weak<ClockState>>,
}

impl<L: Listener> Listener for Limited<L> {
    type Io = Connection<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = self.inner.accept().await;
        let clock = ConnectionClock(Arc::new(ClockState {
            busy: AtomicBool::new(false),
            idle_since: Mutex::new(Instant::now()),
            logged_in: AtomicBool::new(false),
            spoke: AtomicBool::new(false),
            evicted: AtomicU8::new(KEPT),
            waker: AtomicWaker::new(),
        }));
        self.make_room();
        self.unauthenticated.push_back(Arc::downgrade(&clock.0));
        let deadline = Box::pin(tokio::time::sleep_until(clock.deadline()));
        let io = Connection {
            io,
            clock,
            deadline,
        };
        (io, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl<L> Limited<L> {
    /// Pick connections to close until a new one fits under the cap. A
    /// connection picked while silent may still have its request waiting
    /// (its task hasn't run yet); it then keeps its place and counts again.
    fn make_room(&mut self) {
        // Gone, logged in, or closing whatever it says: no longer counted.
        self.unauthenticated.retain(|c| {
            c.upgrade().is_some_and(|c| {
                !c.logged_in.load(Ordering::SeqCst) && c.evicted.load(Ordering::SeqCst) != CLOSE
            })
        });
        let open: Vec<Arc<ClockState>> = self
            .unauthenticated
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|c| c.evicted.load(Ordering::SeqCst) == KEPT)
            .collect();
        let excess = (open.len() + 1).saturating_sub(RPC_MAX_UNAUTHENTICATED);
        if excess == 0 {
            return;
        }
        // Oldest silent ones first, then the oldest that sent something but
        // isn't being answered, then (only if every one is mid-request) the
        // oldest of the rest.
        let idle = |c: &&Arc<ClockState>| !c.busy.load(Ordering::SeqCst);
        let silent = |c: &&Arc<ClockState>| !c.spoke.load(Ordering::SeqCst);
        let order = open
            .iter()
            .filter(|c| idle(c) && silent(c))
            .chain(open.iter().filter(|c| idle(c) && !silent(c)))
            .chain(open.iter().filter(|c| !idle(c)));
        for c in order.take(excess) {
            let how = if c.spoke.load(Ordering::SeqCst) {
                CLOSE
            } else {
                CLOSE_IF_SILENT
            };
            c.evicted.store(how, Ordering::SeqCst);
            c.waker.wake();
        }
    }
}

/// [`ClockState::evicted`]: not picked.
const KEPT: u8 = 0;
/// Picked while it had sent nothing: closed if it still hasn't.
const CLOSE_IF_SILENT: u8 = 1;
/// Picked after it had sent something: closed unless it logs in first.
const CLOSE: u8 = 2;

/// When a connection last finished something, and whether a request on it
/// is being answered right now. Requests see it through `ConnectInfo`.
#[derive(Clone, Debug)]
struct ConnectionClock(Arc<ClockState>);

#[derive(Debug)]
struct ClockState {
    busy: AtomicBool,
    idle_since: Mutex<Instant>,
    logged_in: AtomicBool,
    /// We've read at least one byte from it.
    spoke: AtomicBool,
    /// Picked to make room for a newer connection that hasn't logged in:
    /// [`KEPT`], [`CLOSE_IF_SILENT`] or [`CLOSE`].
    evicted: AtomicU8,
    waker: AtomicWaker,
}

impl ConnectionClock {
    fn log_in(&self) {
        self.0.logged_in.store(true, Ordering::SeqCst);
    }

    fn touch(&self) {
        *self.0.idle_since.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn deadline(&self) -> Instant {
        *self.0.idle_since.lock().unwrap_or_else(|e| e.into_inner())
            + Duration::from_secs(RPC_IDLE_SECS)
    }
}

impl<L: Listener> Connected<IncomingStream<'_, Limited<L>>> for ConnectionClock {
    fn connect_info(stream: IncomingStream<'_, Limited<L>>) -> Self {
        stream.io().clock.clone()
    }
}

/// Marks the connection busy while its request is answered.
struct Busy(ConnectionClock);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.touch();
        self.0.0.busy.store(false, Ordering::SeqCst);
    }
}

async fn mark_busy(request: Request, next: Next) -> Response {
    let _busy = request
        .extensions()
        .get::<ConnectInfo<ConnectionClock>>()
        .map(|ConnectInfo(clock)| {
            clock.0.busy.store(true, Ordering::SeqCst);
            Busy(clock.clone())
        });
    next.run(request).await
}

/// One connection. Reads never move its deadline, so a request head sent a
/// byte at a time still has to finish in time. Writes do: they're our
/// answer going out.
struct Connection<Io> {
    io: Io,
    clock: ConnectionClock,
    deadline: Pin<Box<Sleep>>,
}

impl<Io> Connection<Io> {
    /// An error once an idle connection's time is up, or once it's evicted.
    /// Until then it arms the timer, so the server hears about it even if
    /// the peer stays silent.
    fn check_idle(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        let state = &self.clock.0;
        state.waker.register(cx.waker());
        if state.busy.load(Ordering::SeqCst) {
            return Ok(());
        }
        // A connection that has logged in is never closed to make room.
        if !state.logged_in.load(Ordering::SeqCst) {
            if state.spoke.load(Ordering::SeqCst) {
                // Picked before we'd read anything, but its request was
                // waiting: it keeps its place (and counts again).
                let _ = state.evicted.compare_exchange(
                    CLOSE_IF_SILENT,
                    KEPT,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
            if state.evicted.load(Ordering::SeqCst) != KEPT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "too many RPC connections without a login",
                ));
            }
        }
        let deadline = self.clock.deadline();
        if self.deadline.deadline() != deadline {
            self.deadline.as_mut().reset(deadline);
        }
        match self.deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "idle RPC connection",
            )),
            Poll::Pending => Ok(()),
        }
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Connection<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() > before => {
                this.clock.0.spoke.store(true, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                this.check_idle(cx)?;
                Poll::Pending
            }
            ready => ready,
        }
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Connection<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.io).poll_write(cx, data) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.clock.touch();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Pending => {
                this.check_idle(cx)?;
                Poll::Pending
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"jsonrpc\"")],
        "",
    )
        .into_response()
}

/// `GET /health`, with no login: for Docker's HEALTHCHECK, systemd and
/// platform dashboards. It says only that we're up and whether we'd tell
/// Lightning "synced"; everything else stays behind the login on `/status`.
async fn handle_health(State(s): State<AppState>) -> Response {
    axum::Json(json!({
        "status": "ok",
        "ready": s.node.is_ready(),
        "synced": s.node.is_synced(),
    }))
    .into_response()
}

/// The connection a request came in on; absent when the router is called
/// without [`serve`] (as in tests).
type ThisConnection = Option<Extension<ConnectInfo<ConnectionClock>>>;

fn logged_in(connection: ThisConnection) {
    if let Some(Extension(ConnectInfo(clock))) = connection {
        clock.log_in();
    }
}

async fn handle_status(
    State(s): State<AppState>,
    connection: ThisConnection,
    headers: HeaderMap,
) -> Response {
    if !basic_credentials(&headers).is_some_and(|pair| s.auth.allows(&pair)) {
        return unauthorized();
    }
    logged_in(connection);
    axum::Json(s.node.status()).into_response()
}

/// The whole request body: 413 past [`MAX_BODY_BYTES`], 400 if it breaks
/// off (a short body, a dropped connection).
async fn read_body(body: Body) -> Result<Vec<u8>, StatusCode> {
    use futures::StreamExt;
    let mut stream = body.into_data_stream();
    let mut read = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
        if read.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        read.extend_from_slice(&chunk);
    }
    Ok(read)
}

struct StopAfterReply {
    node: Arc<Node>,
    requested: bool,
}

impl Drop for StopAfterReply {
    fn drop(&mut self) {
        if self.requested {
            self.node.request_shutdown();
        }
    }
}

async fn handle_rpc(
    State(s): State<AppState>,
    connection: ThisConnection,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // The login is in the headers: check it before reading any of the body.
    let Some(pair) = basic_credentials(&headers) else {
        return unauthorized();
    };
    if !s.auth.allows(&pair) {
        s.node.record_rpc_login_failure();
        return unauthorized();
    }
    logged_in(connection);
    let read = read_body(body);
    let body = match tokio::time::timeout(Duration::from_secs(RPC_IDLE_SECS), read).await {
        Ok(Ok(body)) => body,
        Ok(Err(status)) => return status.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let mut stop = StopAfterReply {
        node: s.node,
        requested: false,
    };
    let (status, value) = process_request_body(
        &stop.node,
        &body,
        Some(&mut stop.requested),
        &s.peer_networks,
    )
    .await;
    let reply = to_core_json(&value);
    // The streamed stop reply still says its length, like every other reply.
    let length = stop.requested.then_some(reply.len());
    let body = if stop.requested {
        // Yield the full reply before signalling. Dropping the body on a
        // disconnect also honours the stop. Axum drains the active connection.
        let mut reply = Some(reply);
        let mut stop = Some(stop);
        Body::from_stream(futures::stream::poll_fn(move |_| {
            if let Some(reply) = reply.take() {
                return Poll::Ready(Some(Ok::<_, Infallible>(reply)));
            }
            drop(stop.take());
            Poll::Ready(None)
        }))
    } else {
        Body::from(reply)
    };
    let mut response = (status, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    if let Some(length) = length {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, header::HeaderValue::from(length));
    }
    response
}

/// Fields Bitcoin Core prints as BTC amounts.
const AMOUNT_KEYS: &[&str] = &[
    "value",
    "feerate",
    "relayfee",
    "incrementalfee",
    "mempoolminfee",
    "minrelaytxfee",
    "incrementalrelayfee",
    "total_fee",
    "base",
    "modified",
    "ancestor",
    "descendant",
];

/// JSON text the way Bitcoin Core writes it: amounts always with exactly 8
/// decimals (`0.00001000`, not `0.00001`). Core Lightning's `bcli` parses
/// amounts strictly and refuses any other form.
pub fn to_core_json(v: &Value) -> String {
    let mut out = String::new();
    write_core_json(v, false, &mut out);
    out
}

fn write_core_json(v: &Value, amount: bool, out: &mut String) {
    match v {
        Value::Number(n) if amount => match n.as_f64() {
            Some(f) => out.push_str(&format!("{f:.8}")),
            None => out.push_str(&n.to_string()),
        },
        Value::Array(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_core_json(x, false, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, x)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_core_json(x, AMOUNT_KEYS.contains(&k.as_str()), out);
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Most requests accepted in one batch. LND, Core Lightning's `bcli` and
/// LDK's `lightning-block-sync` send single requests (or a handful at most);
/// the cap stops one login from turning a 2 MiB body into tens of thousands
/// of calls and log lines.
pub const MAX_BATCH: usize = 256;

/// Handle one HTTP body: a single request or a batch. Public so tests can
/// drive it without a socket.
pub async fn process_body(node: &Node, body: &[u8]) -> (StatusCode, Value) {
    process_request_body(node, body, None, &[]).await
}

async fn process_request_body(
    node: &Node,
    body: &[u8],
    mut defer_stop: Option<&mut bool>,
    peer_networks: &[&str],
) -> (StatusCode, Value) {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                reply(
                    Value::Null,
                    Err(RpcError::new(RPC_PARSE_ERROR, "Parse error")),
                ),
            );
        }
    };
    match parsed {
        Value::Array(reqs) if reqs.len() > MAX_BATCH => (
            StatusCode::BAD_REQUEST,
            reply(
                Value::Null,
                Err(RpcError::new(
                    RPC_INVALID_REQUEST,
                    format!("Batch too large: at most {MAX_BATCH} requests"),
                )),
            ),
        ),
        Value::Array(reqs) => {
            let mut out = Vec::with_capacity(reqs.len());
            for r in reqs {
                out.push(
                    process_one(node, r, defer_stop.as_deref_mut(), peer_networks)
                        .await
                        .1,
                );
            }
            (StatusCode::OK, Value::Array(out))
        }
        single => process_one(node, single, defer_stop, peer_networks).await,
    }
}

async fn process_one(
    node: &Node,
    req: Value,
    defer_stop: Option<&mut bool>,
    peer_networks: &[&str],
) -> (StatusCode, Value) {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return (
            StatusCode::BAD_REQUEST,
            reply(
                id,
                Err(RpcError::new(
                    RPC_INVALID_REQUEST,
                    "Method must be a string",
                )),
            ),
        );
    };
    let params = req.get("params").cloned().unwrap_or(Value::Array(vec![]));
    let clean_method = crate::node::rpc_method_label(method);
    debug!(method = %clean_method, "rpc call");
    // "Unsupported" is decided from our own list, before dispatch, so neither
    // an upstream error code nor warm-up can change it. LND asks for getinfo
    // (gone from Bitcoin Core since 0.16) at every start, and "Method not
    // found" is what tells it this is bitcoind: expected, so not listed.
    let unsupported = !SUPPORTED.contains(&method) && method != "getinfo";
    let result = dispatch_request(node, method, &params, defer_stop, peer_networks).await;
    if unsupported && node.note_unsupported_rpc(clean_method) {
        warn!(
            method = %clean_method,
            "a client asked for an RPC method Trust Issues doesn't support yet"
        );
    }
    let status = match &result {
        Ok(_) => StatusCode::OK,
        Err(e) if e.code == RPC_METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, reply(id, result))
}

fn reply(id: Value, result: Result<Value, RpcError>) -> Value {
    match result {
        Ok(v) => json!({"result": v, "error": null, "id": id}),
        Err(e) => {
            json!({"result": null, "error": {"code": e.code, "message": e.message}, "id": id})
        }
    }
}

// ---------- parameters ----------

fn param<'a>(params: &'a Value, idx: usize, name: &str) -> Option<&'a Value> {
    let v = match params {
        Value::Array(a) => a.get(idx),
        Value::Object(o) => o.get(name),
        _ => None,
    };
    v.filter(|v| !v.is_null())
}

fn bad_param(name: &str) -> RpcError {
    RpcError::new(
        RPC_INVALID_PARAMETER,
        format!("Invalid or missing parameter: {name}"),
    )
}

fn req_str<'a>(params: &'a Value, idx: usize, name: &str) -> Result<&'a str, RpcError> {
    param(params, idx, name)
        .and_then(Value::as_str)
        .ok_or_else(|| bad_param(name))
}

fn req_parse<T: FromStr>(params: &Value, idx: usize, name: &str) -> Result<T, RpcError> {
    req_str(params, idx, name)?
        .parse::<T>()
        .map_err(|_| bad_param(name))
}

fn req_u64(params: &Value, idx: usize, name: &str) -> Result<u64, RpcError> {
    param(params, idx, name)
        .and_then(Value::as_u64)
        .ok_or_else(|| bad_param(name))
}

/// Booleans or 0/1/2 levels, as bitcoind accepts both for `verbose`.
fn verbosity(params: &Value, idx: usize, name: &str, default: u64) -> u64 {
    match param(params, idx, name) {
        Some(Value::Bool(b)) => u64::from(*b),
        Some(v) => v.as_u64().unwrap_or(default),
        None => default,
    }
}

fn chain_name(n: Network) -> &'static str {
    match n {
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        Network::Testnet => "test",
        Network::Testnet4 => "testnet4",
        _ => "main",
    }
}

/// Calls that work before the node has a checkpoint.
const WARMUP_OK: &[&str] = &[
    "help",
    "pausesource",
    "resumesource",
    "stop",
    "uptime",
    "validateaddress",
    "getnetworkinfo",
    "getnettotals",
    "getconnectioncount",
    "getpeerinfo",
];

pub async fn dispatch(node: &Node, method: &str, params: &Value) -> Result<Value, RpcError> {
    dispatch_request(node, method, params, None, &[]).await
}

async fn dispatch_request(
    node: &Node,
    method: &str,
    params: &Value,
    defer_stop: Option<&mut bool>,
    peer_networks: &[&str],
) -> Result<Value, RpcError> {
    if !node.is_ready() && !WARMUP_OK.contains(&method) {
        return Err(RpcError::new(
            RPC_IN_WARMUP,
            "Starting: waiting for sources to agree on a checkpoint",
        ));
    }
    match method {
        "help" => Ok(json!(format!(
            "trust-issues: a bitcoind stand-in. Supported: {}\n\
             Trust Issues extensions\n\
             pausesource <name> [minutes]  Pause lookups and votes for a configured explorer. \
             The pause expires automatically (1–1440 minutes, default 60) and is cleared on restart. \
             Transaction broadcast POSTs still go to paused explorers.\n\
             resumesource <name>  End an explorer's pause early.",
            SUPPORTED.join(", ")
        ))),
        "pausesource" => {
            let name = req_str(params, 0, "name")?;
            let minutes = match param(params, 1, "minutes") {
                None => DEFAULT_PAUSE_MINUTES,
                // bitcoin-cli sends the arguments of methods it doesn't know as text.
                Some(Value::String(s)) => s.parse().map_err(|_| bad_param("minutes"))?,
                Some(v) => v.as_u64().ok_or_else(|| bad_param("minutes"))?,
            };
            let paused_until = node.pause_source(name, minutes)?;
            Ok(json!({"name": name, "paused_until": paused_until}))
        }
        "resumesource" => {
            let name = req_str(params, 0, "name")?;
            node.resume_source(name)?;
            Ok(json!({"name": name, "paused_until": null}))
        }
        "stop" => {
            // Only the authenticated HTTP server can stop us, after its reply.
            // Library callers of dispatch/process_body get an error, so a future
            // caller can't turn this into an unauthenticated stop.
            let Some(requested) = defer_stop else {
                return Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "stop is only available through the RPC server",
                ));
            };
            *requested = true;
            Ok(json!("Bitcoin Core stopping"))
        }
        "uptime" => Ok(json!(node.uptime())),
        "validateaddress" => Ok(validate_address(
            node.network(),
            req_str(params, 0, "address")?,
        )),
        "getnettotals" => Ok(json!({
            // No P2P traffic or aggregate explorer upload/download accounting.
            "totalbytesrecv": 0,
            "totalbytessent": 0,
            "timemillis": node.now_millis(),
            "uploadtarget": {
                "timeframe": 86400,
                "target": 0,
                "target_reached": false,
                "serve_historical_blocks": true,
                "bytes_left_in_cycle": 0,
                "time_left_in_cycle": 0,
            },
        })),
        "getnetworkinfo" => Ok(json!({
            "version": VERSION,
            "subversion": SUBVERSION,
            "protocolversion": 70016,
            "localservices": "0000000000000000",
            "localservicesnames": [],
            "localrelay": true,
            "timeoffset": 0,
            "networkactive": true,
            "connections": node.healthy_count(),
            "connections_in": 0,
            "connections_out": node.healthy_count(),
            "networks": [],
            "relayfee": fees::sat_vb_to_btc_kvb(fees::FLOOR_SAT_VB),
            "incrementalfee": fees::sat_vb_to_btc_kvb(fees::FLOOR_SAT_VB),
            "localaddresses": [],
            "warnings": warnings(node),
        })),
        "getconnectioncount" => Ok(json!(node.healthy_count())),
        "getpeerinfo" => Ok(peer_info(node, peer_networks)),
        "getblockchaininfo" => Ok(blockchain_info(node)),
        "getblockcount" => Ok(json!(node.with_chain(|c| c.tip_height()))),
        "getbestblockhash" => Ok(json!(node.with_chain(|c| c.tip_hash().to_string()))),
        "getdifficulty" => Ok(json!(
            node.with_chain(|c| c.tip_header().difficulty_float())
        )),
        "getblockhash" => {
            let height = req_u64(params, 0, "height")?;
            let height = u32::try_from(height).map_err(|_| bad_param("height"))?;
            if let Some(h) = node.with_chain(|c| c.hash_at(height)) {
                return Ok(json!(h.to_string()));
            }
            if height > node.with_chain(|c| c.tip_height()) {
                return Err(RpcError::new(
                    RPC_INVALID_PARAMETER,
                    "Block height out of range",
                ));
            }
            // Below our checkpoint: cross-checked across sources, not proven.
            node.deep_hash_at(height)
                .await
                .map(|h| json!(h.to_string()))
        }
        "getblockheader" => {
            let hash: BlockHash = req_parse(params, 0, "blockhash")?;
            let verbose = verbosity(params, 1, "verbose", 1) != 0;
            let Some(h) = node.with_chain(|c| c.header(&hash)) else {
                // An old block a wallet looked up by height (below the checkpoint).
                let (height, h) = node.lookup_deep_header(hash).await?;
                if !verbose {
                    return Ok(json!(header_hex(&h)));
                }
                return Ok(deep_header_json(node, &hash, height, &h));
            };
            if verbose {
                Ok(header_json(node, &hash, None))
            } else {
                Ok(json!(header_hex(&h)))
            }
        }
        "getblock" => {
            let hash: BlockHash = req_parse(params, 0, "blockhash")?;
            let level = verbosity(params, 1, "verbosity", 1);
            let raw = node.get_block(hash).await?;
            if level == 0 {
                return Ok(json!(raw.to_lower_hex_string()));
            }
            let block: Block = deserialize(&raw)
                .map_err(|_| RpcError::new(RPC_MISC_ERROR, "Block decode failed"))?;
            Ok(block_json(node, &hash, &block, raw.len(), level))
        }
        "getrawtransaction" => {
            let txid: Txid = req_parse(params, 0, "txid")?;
            let verbose = verbosity(params, 1, "verbose", 0) != 0;
            let in_block = param(params, 2, "blockhash").and_then(Value::as_str);
            let (tx, conf) = match in_block {
                Some(b) => {
                    let bh: BlockHash = b.parse().map_err(|_| bad_param("blockhash"))?;
                    let raw = node.get_block(bh).await?;
                    let block: Block = deserialize(&raw)
                        .map_err(|_| RpcError::new(RPC_MISC_ERROR, "Block decode failed"))?;
                    let tx = block
                        .txdata
                        .into_iter()
                        .find(|t| t.compute_txid() == txid)
                        .ok_or_else(|| {
                            RpcError::new(
                                RPC_NOT_FOUND,
                                "No such transaction found in the provided block",
                            )
                        })?;
                    let height = node
                        .with_chain(|c| c.height_of(&bh))
                        .or_else(|| node.deep_header(&bh).map(|(h, _)| h))
                        .unwrap_or(0);
                    (tx, Some((bh, height)))
                }
                // The bytes alone need no block, so a failing status lookup
                // can't hide a transaction we hold or can check.
                None if !verbose => (node.get_raw_tx(txid).await?, None),
                None => node.get_tx(txid).await?,
            };
            let hex = serialize(&tx).to_lower_hex_string();
            if !verbose {
                return Ok(json!(hex));
            }
            let mut v = tx_json(&tx, node.network());
            v["hex"] = json!(hex);
            if let Some((bh, _)) = conf {
                v["blockhash"] = json!(bh.to_string());
                let (confs, time) =
                    node.with_chain(|c| (c.confirmations(&bh), c.header(&bh).map(|h| h.time)));
                v["confirmations"] = json!(confs.unwrap_or(0));
                if let Some(t) = time {
                    v["time"] = json!(t);
                    v["blocktime"] = json!(t);
                }
            }
            Ok(v)
        }
        "gettxout" => {
            let txid: Txid = req_parse(params, 0, "txid")?;
            let n = u32::try_from(req_u64(params, 1, "n")?).map_err(|_| bad_param("n"))?;
            Ok(node.get_txout(txid, n).await?.unwrap_or(Value::Null))
        }
        "estimatesmartfee" => {
            let target = req_u64(params, 0, "conf_target")?.clamp(1, 1008) as u16;
            Ok(match node.estimate_fee(target) {
                Some(f) => json!({"feerate": fees::sat_vb_to_btc_kvb(f), "blocks": target}),
                None => {
                    json!({"errors": ["Insufficient data or no feerate found"], "blocks": target})
                }
            })
        }
        "getmempoolinfo" => {
            let ours = node.our_mempool();
            let bytes: usize = ours.iter().map(|(_, b)| b).sum();
            let floor = fees::sat_vb_to_btc_kvb(fees::FLOOR_SAT_VB);
            Ok(json!({
                "loaded": true, "size": ours.len(), "bytes": bytes, "usage": bytes, "total_fee": 0.0,
                "maxmempool": 300_000_000u64, "mempoolminfee": floor, "minrelaytxfee": floor,
                "incrementalrelayfee": floor, "unbroadcastcount": 0, "fullrbf": true,
            }))
        }
        "getmempoolentry" => node.mempool_entry(req_parse(params, 0, "txid")?).await,
        "getrawmempool" => {
            let ours = node.our_mempool();
            if verbosity(params, 0, "verbose", 0) != 0 {
                let mut m = serde_json::Map::new();
                for (t, b) in ours {
                    m.insert(t.to_string(), json!({"vsize": b, "depends": []}));
                }
                Ok(Value::Object(m))
            } else {
                Ok(json!(
                    ours.iter().map(|(t, _)| t.to_string()).collect::<Vec<_>>()
                ))
            }
        }
        "sendrawtransaction" => {
            let hex = req_str(params, 0, "hexstring")?;
            Ok(json!(node.broadcast(hex).await?.to_string()))
        }
        "testmempoolaccept" => {
            let Some(Value::Array(txs)) = param(params, 0, "rawtxs") else {
                return Err(bad_param("rawtxs"));
            };
            if txs.len() != 1 {
                return Err(RpcError::new(
                    RPC_INVALID_PARAMETER,
                    "Only one transaction at a time is supported",
                ));
            }
            let hex = txs[0].as_str().ok_or_else(|| bad_param("rawtxs"))?;
            Ok(json!([node.test_accept(hex).await?]))
        }
        "gettxspendingprevout" => {
            // bitcoind answers this from its mempool; ours is only our own broadcasts.
            let Some(Value::Array(outs)) = param(params, 0, "outputs") else {
                return Err(bad_param("outputs"));
            };
            let mut res = Vec::new();
            for o in outs {
                let txid = o
                    .get("txid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad_param("outputs"))?;
                let vout = o
                    .get("vout")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| bad_param("outputs"))?;
                let mut entry = json!({"txid": txid, "vout": vout});
                if let Ok(prev) = txid.parse::<Txid>()
                    && let Some(spender) = node.our_spender_of(prev, vout as u32)
                {
                    entry["spendingtxid"] = json!(spender.to_string());
                }
                res.push(entry);
            }
            Ok(Value::Array(res))
        }
        "getindexinfo" => Ok(json!({})),
        "getzmqnotifications" => Ok(node
            .zmq
            .get()
            .map_or_else(|| json!([]), |p| p.notifications())),
        "getnodeaddresses" => Ok(json!([])),
        "getmininginfo" => Ok(json!({
            "blocks": node.with_chain(|c| c.tip_height()),
            "difficulty": node.with_chain(|c| c.tip_header().difficulty_float()),
            "networkhashps": 0, "pooledtx": node.our_mempool().len(),
            "chain": chain_name(node.network()), "warnings": warnings(node),
        })),
        "getdeploymentinfo" => Ok(deployment_info(node)),
        _ => Err(RpcError::new(RPC_METHOD_NOT_FOUND, "Method not found")),
    }
}

pub const SUPPORTED: &[&str] = &[
    "help",
    "pausesource",
    "resumesource",
    "stop",
    "uptime",
    "validateaddress",
    "getnetworkinfo",
    "getnettotals",
    "getconnectioncount",
    "getpeerinfo",
    "getblockchaininfo",
    "getblockcount",
    "getbestblockhash",
    "getdifficulty",
    "getblockhash",
    "getblockheader",
    "getblock",
    "getrawtransaction",
    "gettxout",
    "estimatesmartfee",
    "getmempoolinfo",
    "getmempoolentry",
    "getrawmempool",
    "sendrawtransaction",
    "testmempoolaccept",
    "gettxspendingprevout",
    "getindexinfo",
    "getzmqnotifications",
    "getnodeaddresses",
    "getmininginfo",
    "getdeploymentinfo",
];

fn validate_address(network: Network, input: &str) -> Value {
    // No address is longer than 90 characters (BIP173); don't decode more.
    if input.len() > 128 {
        return json!({"isvalid": false, "error": "Invalid address format", "error_locations": []});
    }
    let address = match input
        .parse::<Address<_>>()
        .and_then(|address| address.require_network(network))
    {
        Ok(address) => address,
        Err(error) => {
            return json!({"isvalid": false, "error": error.to_string(), "error_locations": []});
        }
    };
    let witness = address.witness_program();
    let mut result = json!({
        "isvalid": true,
        "address": address.to_string(),
        "scriptPubKey": address.script_pubkey().as_bytes().to_lower_hex_string(),
        "iswitness": witness.is_some(),
    });
    // Like Core (DescribeAddressVisitor): P2SH, P2WSH, P2TR and P2A are
    // "scripts"; an unknown witness version gets no isscript field at all.
    if let Some(kind) = address.address_type() {
        result["isscript"] = json!(matches!(
            kind,
            AddressType::P2sh | AddressType::P2wsh | AddressType::P2tr | AddressType::P2a
        ));
    }
    if let Some(witness) = witness {
        result["witness_version"] = json!(witness.version().to_num());
        result["witness_program"] = json!(witness.program().as_bytes().to_lower_hex_string());
    }
    result
}

fn warnings(node: &Node) -> String {
    node.alarms()
        .iter()
        .filter(|(code, _)| !crate::node::STATUS_ONLY_ALARMS.contains(&code.as_str()))
        .map(|(_, a)| a.message.clone())
        .collect::<Vec<_>>()
        .join("; ")
}

/// One healthy explorer per entry, with every field of Bitcoin Core's shape:
/// NBitcoin (NBXplorer, BTCPay) reads them all without a fallback. Zero where
/// we keep no count; the network only when the config told us.
fn peer_info(node: &Node, networks: &[&str]) -> Value {
    let status = node.status();
    let now = node.now();
    // We talk to every explorer from the start.
    let conntime = now.saturating_sub(node.uptime());
    let empty = vec![];
    let peers: Vec<Value> = status["sources"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .enumerate()
        .filter(|(_, s)| s["healthy"].as_bool() == Some(true))
        .map(|(i, s)| {
            // Its last answer: we asked just before and heard back then.
            let last = s["last_ok_secs_ago"]
                .as_u64()
                .map_or(0, |ago| now.saturating_sub(ago));
            let mut peer = json!({
                "id": i, "addr": s["name"], "services": "0000000000000000",
                "servicesnames": [], "lastsend": last, "lastrecv": last,
                "bytessent": 0, "bytesrecv": 0, "conntime": conntime, "timeoffset": 0,
                "version": 0, "subver": "esplora", "inbound": false,
                "synced_headers": s["tip_height"], "synced_blocks": s["tip_height"],
                "inflight": [], "permissions": [],
                "connection_type": "outbound-full-relay",
            });
            if let Some(network) = networks.get(i) {
                peer["network"] = json!(network);
            }
            peer
        })
        .collect();
    Value::Array(peers)
}

/// `getdeploymentinfo`, the way Bitcoin Core reports it. These are the
/// network's fixed consensus rules, not something we measured: on signet and
/// regtest every soft fork up to and including taproot is enforced from the
/// first blocks (Core's chainparams), so they're all "buried" and active.
/// Lightning asks this to check the backend understands taproot (LND
/// v0.21's `backendSupportsTaproot`). We don't validate scripts ourselves;
/// the explorers' own bitcoinds do, and they enforce these same rules.
fn deployment_info(node: &Node) -> Value {
    let (bip34, segwit) = match node.network() {
        Network::Regtest => (1, 0),
        _ => (1, 1),
    };
    let buried = |height: u32| json!({"type": "buried", "active": true, "height": height});
    node.with_chain(|c| {
        json!({
            "hash": c.tip_hash().to_string(),
            "height": c.tip_height(),
            "script_flags": [
                "P2SH", "DERSIG", "NULLDUMMY", "CHECKLOCKTIMEVERIFY",
                "CHECKSEQUENCEVERIFY", "WITNESS", "TAPROOT"
            ],
            "deployments": {
                "bip34": buried(bip34),
                "bip66": buried(1),
                "bip65": buried(1),
                "csv": buried(1),
                "segwit": buried(segwit),
                "taproot": buried(0),
            },
        })
    })
}

fn blockchain_info(node: &Node) -> Value {
    let synced = node.is_synced();
    let progress = if !node.is_ready() {
        0.0
    } else if synced {
        1.0
    } else {
        0.99
    };
    let warnings = warnings(node);
    node.with_chain(|c| {
        let tip = c.tip_hash();
        let h = c.tip_header();
        json!({
            "chain": chain_name(node.network()),
            "blocks": c.tip_height(),
            "headers": c.tip_height(),
            "bestblockhash": tip.to_string(),
            "difficulty": h.difficulty_float(),
            "time": h.time,
            "mediantime": c.median_time_past(&tip),
            "verificationprogress": progress,
            "initialblockdownload": !synced,
            "chainwork": c.tip_work().to_be_bytes().to_lower_hex_string(),
            "size_on_disk": 0,
            "pruned": false,
            "warnings": warnings,
        })
    })
}

/// Header JSON for an old block below the checkpoint (cross-checked, see
/// `Node::deep_hash_at`). No chainwork or median time: we don't hold the
/// headers around it. Confirmations are 0: two sources agree it's there,
/// but we haven't proven it links to our chain.
fn deep_header_json(_node: &Node, hash: &BlockHash, height: u32, h: &Header) -> Value {
    json!({
        "hash": hash.to_string(),
        "confirmations": 0,
        "height": height,
        "version": h.version.to_consensus(),
        "versionHex": format!("{:08x}", h.version.to_consensus()),
        "merkleroot": h.merkle_root.to_string(),
        "time": h.time,
        "nonce": h.nonce,
        "bits": format!("{:08x}", h.bits.to_consensus()),
        "difficulty": h.difficulty_float(),
        "previousblockhash": h.prev_blockhash.to_string(),
    })
}

fn header_json(node: &Node, hash: &BlockHash, n_tx: Option<usize>) -> Value {
    // Proven beats cross-checked: the chain is asked first.
    if node.with_chain(|c| c.header(hash)).is_none()
        && let Some((height, h)) = node.deep_header(hash)
    {
        let mut v = deep_header_json(node, hash, height, &h);
        if let Some(n) = n_tx {
            v["nTx"] = json!(n);
        }
        return v;
    }
    node.with_chain(|c| {
        let Some(h) = c.header(hash) else {
            return Value::Null;
        };
        let mut v = json!({
            "hash": hash.to_string(),
            "confirmations": c.confirmations(hash).map_or(-1, i64::from),
            "height": c.height_of(hash),
            "version": h.version.to_consensus(),
            "versionHex": format!("{:08x}", h.version.to_consensus()),
            "merkleroot": h.merkle_root.to_string(),
            "time": h.time,
            "mediantime": c.median_time_past(hash),
            "nonce": h.nonce,
            "bits": format!("{:08x}", h.bits.to_consensus()),
            "difficulty": h.difficulty_float(),
            "chainwork": c.work_of(hash).map(|w| w.to_be_bytes().to_lower_hex_string()),
            "previousblockhash": h.prev_blockhash.to_string(),
        });
        if let Some(n) = n_tx {
            v["nTx"] = json!(n);
        }
        if let Some(next) = c.next_on_best(hash) {
            v["nextblockhash"] = json!(next.to_string());
        }
        v
    })
}

fn block_json(node: &Node, hash: &BlockHash, block: &Block, size: usize, level: u64) -> Value {
    let mut v = header_json(node, hash, Some(block.txdata.len()));
    v["size"] = json!(size);
    v["weight"] = json!(block.weight().to_wu());
    v["tx"] = if level >= 2 {
        let net = node.network();
        json!(
            block
                .txdata
                .iter()
                .map(|t| {
                    let mut j = tx_json(t, net);
                    j["hex"] = json!(serialize(t).to_lower_hex_string());
                    j
                })
                .collect::<Vec<_>>()
        )
    } else {
        json!(
            block
                .txdata
                .iter()
                .map(|t| t.compute_txid().to_string())
                .collect::<Vec<_>>()
        )
    };
    v
}

pub(crate) fn tx_json(tx: &Transaction, network: Network) -> Value {
    let vin: Vec<Value> = tx
        .input
        .iter()
        .map(|i| {
            let witness: Vec<String> = i.witness.iter().map(|w| w.to_lower_hex_string()).collect();
            if tx.is_coinbase() {
                json!({"coinbase": i.script_sig.as_bytes().to_lower_hex_string(), "txinwitness": witness, "sequence": i.sequence.0})
            } else {
                json!({
                    "txid": i.previous_output.txid.to_string(), "vout": i.previous_output.vout,
                    "scriptSig": {"asm": i.script_sig.to_asm_string(), "hex": i.script_sig.as_bytes().to_lower_hex_string()},
                    "txinwitness": witness, "sequence": i.sequence.0,
                })
            }
        })
        .collect();
    let vout: Vec<Value> = tx
        .output
        .iter()
        .enumerate()
        .map(|(n, o)| {
            let mut spk = json!({"asm": o.script_pubkey.to_asm_string(), "hex": o.script_pubkey.as_bytes().to_lower_hex_string()});
            if let Ok(a) = bitcoin::Address::from_script(&o.script_pubkey, network) {
                spk["address"] = json!(a.to_string());
            }
            json!({"value": o.value.to_btc(), "n": n, "scriptPubKey": spk})
        })
        .collect();
    json!({
        "txid": tx.compute_txid().to_string(),
        "hash": tx.compute_wtxid().to_string(),
        "version": tx.version.0,
        "size": tx.total_size(),
        "vsize": tx.vsize(),
        "weight": tx.weight().to_wu(),
        "locktime": tx.lock_time.to_consensus_u32(),
        "vin": vin,
        "vout": vout,
    })
}
