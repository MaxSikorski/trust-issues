//! Bounded TCP PUB for ZMTP 3.0 and 3.1 with NULL security.
use super::HWM;
use axum::body::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::Notify,
    task::{JoinHandle, JoinSet},
};

pub(super) const MAX_PEERS: usize = 16; // Per listener, including handshakes.
pub(super) const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_SUBSCRIPTIONS: usize = 64;
pub(super) const MAX_PREFIX: usize = 256;
const MAX_INBOUND: usize = MAX_PREFIX + 1 + b"SUBSCRIBE".len();
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The topics one endpoint publishes.
pub(super) type Topics = &'static [&'static [u8]];

/// How long a peer may hold one of the endpoint's slots without being useful.
#[derive(Clone, Copy)]
pub(super) struct Timeouts {
    /// Closed if, checked this often, it subscribes to nothing this endpoint
    /// publishes.
    pub(super) unsubscribed: Duration,
    /// Closed if one write takes this long: it has stopped reading. It loses
    /// what was queued, like any reconnect, and LND fills the gap over RPC.
    /// Small writes land in the kernel's buffers, so a peer that stops reading
    /// is only noticed once those fill. A peer whose host vanished is left to
    /// TCP keepalive (see `listen`).
    pub(super) stalled_write: Duration,
    /// A full endpoint is logged at most this often.
    pub(super) full_warning: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            unsubscribed: Duration::from_secs(30),
            stalled_write: Duration::from_secs(300),
            full_warning: Duration::from_secs(60),
        }
    }
}

const MORE: u8 = 1;
const LONG: u8 = 2;
const COMMAND: u8 = 4;

pub(super) struct PubSocket {
    peers: Peers,
    listener: JoinHandle<()>,
    topics: Topics,
}

type Peers = Arc<Mutex<HashMap<SocketAddr, Peer>>>;

#[derive(Default)]
struct Peer {
    prefixes: Vec<Vec<u8>>,
    queue: VecDeque<Publication>,
    // Include the publication being written until all three frames reach TCP.
    outstanding: usize,
    bytes: usize,
    pong: Option<Vec<u8>>,
    ready: Arc<Notify>,
    #[cfg(test)]
    keepalive: bool,
    #[cfg(test)]
    write_gate: Option<Arc<tokio::sync::Semaphore>>,
}

#[cfg(test)]
pub(super) struct PeerSnapshot {
    pub(super) prefixes: Vec<Vec<u8>>,
    pub(super) outstanding: usize,
    pub(super) queued: usize,
    pub(super) bytes: usize,
    pub(super) keepalive: bool,
}

#[derive(Clone)]
struct Publication {
    topic: &'static [u8],
    body: Bytes,
    sequence: [u8; 4],
}

impl Publication {
    fn wire_len(&self) -> usize {
        [self.topic, &self.body, &self.sequence]
            .iter()
            .map(|frame| frame.len() + if frame.len() <= 255 { 2 } else { 9 })
            .sum()
    }

    async fn write(&self, stream: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        write_frame(stream, MORE, self.topic).await?;
        write_frame(stream, MORE, &self.body).await?;
        write_frame(stream, 0, &self.sequence).await
    }
}

impl PubSocket {
    pub(super) async fn bind(addr: SocketAddr, topics: Topics) -> io::Result<(Self, SocketAddr)> {
        Self::bind_with(addr, Timeouts::default(), topics).await
    }

    pub(super) async fn bind_with(
        addr: SocketAddr,
        timeouts: Timeouts,
        topics: Topics,
    ) -> io::Result<(Self, SocketAddr)> {
        let listener = listen(addr)?;
        let bound = listener.local_addr()?;
        let peers = Peers::default();
        let listener = tokio::spawn(accept(listener, bound, peers.clone(), timeouts, topics));
        Ok((
            Self {
                peers,
                listener,
                topics,
            },
            bound,
        ))
    }

    pub(super) fn publish(&self, topic: &'static [u8], body: Bytes, sequence: u32) {
        debug_assert!(self.topics.contains(&topic), "not this endpoint's topic");
        let message = Publication {
            topic,
            body,
            sequence: sequence.to_le_bytes(),
        };
        let bytes = message.wire_len();
        for peer in self.peers.lock().unwrap().values_mut() {
            if peer.outstanding < HWM
                && bytes <= MAX_QUEUED_BYTES - peer.bytes
                && peer.prefixes.iter().any(|prefix| topic.starts_with(prefix))
            {
                peer.outstanding += 1;
                peer.bytes += bytes;
                peer.queue.push_back(message.clone());
                peer.ready.notify_one();
            }
        }
    }

    #[cfg(test)]
    pub(super) fn peer_snapshot(&self, addr: SocketAddr) -> Option<PeerSnapshot> {
        let peers = self.peers.lock().unwrap();
        let peer = peers.get(&addr)?;
        Some(PeerSnapshot {
            prefixes: peer.prefixes.clone(),
            outstanding: peer.outstanding,
            queued: peer.queue.len(),
            bytes: peer.bytes,
            keepalive: peer.keepalive,
        })
    }

    #[cfg(test)]
    pub(super) fn topics(&self) -> Topics {
        self.topics
    }

    #[cfg(test)]
    pub(super) fn has_subscriptions(&self, prefixes: &[&[u8]]) -> bool {
        self.peers.lock().unwrap().values().any(|peer| {
            prefixes
                .iter()
                .all(|prefix| peer.prefixes.iter().any(|p| p.as_slice() == *prefix))
        })
    }

    #[cfg(test)]
    pub(super) fn pause_writer(&self, addr: SocketAddr) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.peers
            .lock()
            .unwrap()
            .get_mut(&addr)
            .unwrap()
            .write_gate = Some(gate.clone());
        gate
    }
}

/// Like `TcpListener::bind`, with TCP keepalive on: accepted connections
/// inherit it, so the OS drops a subscriber whose host vanished without a FIN
/// or reset, which may never make a write block. It uses the OS's timing
/// (about two hours of silence on Linux and macOS by default).
fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // As TcpListener::bind does, so a restart can rebind at once.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.set_keepalive(true)?;
    socket.bind(addr)?;
    socket.listen(128)
}

/// Whether the OS has TCP keepalive on for this accepted connection.
#[cfg(test)]
fn keepalive(stream: &TcpStream) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        // A duplicate of the descriptor, closed again when it's dropped.
        let fd = stream.as_fd().try_clone_to_owned().unwrap();
        TcpSocket::from_std_stream(fd.into()).keepalive().unwrap()
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        false
    }
}

impl Drop for PubSocket {
    fn drop(&mut self) {
        // Dropping the listener's JoinSet also cancels handshakes and blocked writers.
        self.listener.abort();
    }
}

async fn accept(
    listener: TcpListener,
    endpoint: SocketAddr,
    peers: Peers,
    timeouts: Timeouts,
    topics: Topics,
) {
    let mut tasks = JoinSet::new();
    let mut warned: Option<tokio::time::Instant> = None;
    let missing = if topics.contains(&b"rawblock".as_slice()) {
        "blocks"
    } else {
        "transactions"
    };
    loop {
        tokio::select! {
            biased;
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = listener.accept() => match incoming {
                Ok((stream, addr)) if tasks.len() < MAX_PEERS => {
                    tasks.spawn(serve(stream, peers.clone(), addr, timeouts, topics));
                }
                // Close immediately, even if existing peers are handshaking, but
                // say so: LND's client retries quietly and would just stop
                // getting blocks.
                Ok(_) => {
                    if warned.is_none_or(|at| at.elapsed() >= timeouts.full_warning) {
                        warned = Some(tokio::time::Instant::now());
                        tracing::warn!(
                            "ZMQ endpoint {endpoint} is full ({MAX_PEERS} connections): \
                             refusing a new subscriber, so LND may not be getting new {missing}"
                        );
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, "ZMQ accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

struct PeerEntry {
    peers: Peers,
    addr: SocketAddr,
}

impl PeerEntry {
    fn with_peer<T>(&self, f: impl FnOnce(&mut Peer) -> T) -> T {
        f(self.peers.lock().unwrap().get_mut(&self.addr).unwrap())
    }
}

impl Drop for PeerEntry {
    fn drop(&mut self) {
        self.peers.lock().unwrap().remove(&self.addr);
    }
}

async fn serve(
    mut stream: TcpStream,
    peers: Peers,
    addr: SocketAddr,
    timeouts: Timeouts,
    topics: Topics,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let commands = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream)).await??;
    let peer = Peer {
        #[cfg(test)]
        keepalive: keepalive(&stream),
        ..Peer::default()
    };
    let ready = peer.ready.clone();
    peers.lock().unwrap().insert(addr, peer);
    let entry = PeerEntry { peers, addr };
    let (mut reader, mut writer) = stream.split();
    // Both halves are cancelled on EOF, protocol error, write error or shutdown.
    tokio::select! {
        result = read_controls(&mut reader, &entry, commands) => result,
        result = write_publications(&mut writer, &entry, &ready, timeouts.stalled_write) => result,
        result = close_when_unsubscribed(&entry, timeouts.unsubscribed, topics) => result,
    }
}

// Only this endpoint's topics count: with separate endpoints, a rawtx
// subscription on the rawblock endpoint is never sent anything.
async fn close_when_unsubscribed(
    entry: &PeerEntry,
    every: Duration,
    topics: Topics,
) -> io::Result<()> {
    loop {
        tokio::time::sleep(every).await;
        let useful = entry.with_peer(|peer| {
            peer.prefixes
                .iter()
                .any(|prefix| topics.iter().any(|topic| topic.starts_with(prefix)))
        });
        if !useful {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ZMQ peer subscribes to nothing we publish",
            ));
        }
    }
}

async fn read_controls(
    reader: &mut (impl AsyncRead + Unpin),
    entry: &PeerEntry,
    commands: bool,
) -> io::Result<()> {
    let mut buf = [0; MAX_INBOUND];
    loop {
        let (command, frame) = read_control_frame(reader, &mut buf).await?;
        let subscription = if command && commands {
            if let Some(context) = frame
                .strip_prefix(b"\x04PING")
                .and_then(|data| data.get(2..))
                && context.len() <= 16
            {
                entry.with_peer(|peer| {
                    if peer.pong.is_some() {
                        return Err(invalid("too many pending ZMTP heartbeats"));
                    }
                    let mut pong = b"\x04PONG".to_vec();
                    pong.extend_from_slice(context);
                    peer.pong = Some(pong);
                    peer.ready.notify_one();
                    Ok(())
                })?;
                continue;
            }
            frame
                .strip_prefix(b"\x09SUBSCRIBE")
                .map(|prefix| (true, prefix))
                .or_else(|| {
                    frame
                        .strip_prefix(b"\x06CANCEL")
                        .map(|prefix| (false, prefix))
                })
        } else {
            match (command, frame) {
                (false, [1, prefix @ ..]) => Some((true, prefix)),
                (false, [0, prefix @ ..]) => Some((false, prefix)),
                _ => None,
            }
        };
        let (subscribe, prefix) = subscription.ok_or_else(|| invalid("unexpected ZMTP control"))?;
        if prefix.len() > MAX_PREFIX {
            return Err(invalid("ZMTP subscription prefix too long"));
        }
        entry.with_peer(|peer| {
            // Subscriptions are additive. Each CANCEL removes one occurrence.
            if subscribe {
                if peer.prefixes.len() == MAX_SUBSCRIPTIONS {
                    return Err(invalid("too many ZMTP subscriptions"));
                }
                peer.prefixes.push(prefix.to_vec());
            } else if let Some(index) = peer.prefixes.iter().position(|p| p == prefix) {
                peer.prefixes.swap_remove(index);
            }
            Ok(())
        })?;
    }
}

async fn write_publications(
    writer: &mut (impl AsyncWrite + Unpin),
    entry: &PeerEntry,
    ready: &Notify,
    stalled: Duration,
) -> io::Result<()> {
    let stalled_error = |_| io::Error::new(io::ErrorKind::TimedOut, "ZMQ peer stopped reading");
    loop {
        let (pong, message) = entry.with_peer(|peer| match peer.pong.take() {
            Some(pong) => (Some(pong), None),
            None => (None, peer.queue.pop_front()),
        });
        if let Some(pong) = pong {
            tokio::time::timeout(stalled, write_frame(writer, COMMAND, &pong))
                .await
                .map_err(stalled_error)??;
        } else if let Some(message) = message {
            #[cfg(test)]
            let _permit = match entry.with_peer(|peer| peer.write_gate.clone()) {
                Some(gate) => Some(gate.acquire_owned().await.unwrap()),
                None => None,
            };
            let bytes = message.wire_len();
            tokio::time::timeout(stalled, message.write(writer))
                .await
                .map_err(stalled_error)??;
            drop(message);
            entry.with_peer(|peer| {
                peer.outstanding -= 1;
                peer.bytes -= bytes;
            });
        } else {
            // notify_one stores a permit if publication races the empty check.
            ready.notified().await;
        }
    }
}

async fn handshake(stream: &mut TcpStream) -> io::Result<bool> {
    // LND's gozmq writes 3.0 and accepts major >= 3, NULL and as-server=0.
    // Its SUB READY sends Socket-Type and it expects READY with parseable metadata.
    // https://github.com/lightninglabs/gozmq/blob/master/zmq.go#L81-L119
    // https://github.com/lightninglabs/gozmq/blob/master/zmq.go#L161-L170
    // https://github.com/lightninglabs/gozmq/blob/master/zmq.go#L215-L252
    let mut greeting = [0; 64];
    greeting[0] = 0xff;
    greeting[9..16].copy_from_slice(b"\x7f\x03\x01NULL");
    stream.write_all(&greeting).await?;
    let mut peer = [0; 64];
    stream.read_exact(&mut peer[..11]).await?;
    // The signature padding is opaque (libzmq puts a legacy length there).
    if peer[0] != 0xff || peer[9] != 0x7f || peer[10] < 3 {
        return Err(invalid("invalid ZMTP signature or version"));
    }
    stream.read_exact(&mut peer[11..]).await?;
    if peer[12..] != greeting[12..] {
        return Err(invalid("invalid ZMTP NULL greeting"));
    }

    let mut buf = [0; MAX_INBOUND];
    let (command, frame) = read_control_frame(stream, &mut buf).await?;
    if !command
        || !frame
            .strip_prefix(b"\x05READY")
            .is_some_and(valid_sub_ready)
    {
        return Err(invalid("expected ZMTP READY for SUB or XSUB"));
    }
    write_frame(stream, COMMAND, b"\x05READY\x0bSocket-Type\0\0\0\x03PUB").await?;
    Ok(peer[10] > 3 || peer[11] > 0)
}

fn valid_sub_ready(mut properties: &[u8]) -> bool {
    let mut socket_type = None;
    while !properties.is_empty() {
        let Some((&name_len, rest)) = properties.split_first() else {
            return false;
        };
        let Some((name, rest)) = rest.split_at_checked(usize::from(name_len)) else {
            return false;
        };
        let Some((size, rest)) = rest.split_first_chunk::<4>() else {
            return false;
        };
        let Some((value, remaining)) = rest.split_at_checked(u32::from_be_bytes(*size) as usize)
        else {
            return false;
        };
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(b))
        {
            return false;
        }
        if name.eq_ignore_ascii_case(b"Socket-Type") && socket_type.replace(value).is_some() {
            return false;
        }
        properties = remaining;
    }
    matches!(socket_type, Some(b"SUB" | b"XSUB"))
}

// Peer frames must be complete, single-frame controls. Reject oversized lengths
// from the header alone, before reading a body, and never allocate from them.
async fn read_control_frame<'a>(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &'a mut [u8; MAX_INBOUND],
) -> io::Result<(bool, &'a [u8])> {
    let flags = reader.read_u8().await?;
    if flags & !(LONG | COMMAND) != 0 {
        return Err(invalid("invalid ZMTP control frame flags"));
    }
    let len = if flags & LONG != 0 {
        reader.read_u64().await?
    } else {
        u64::from(reader.read_u8().await?)
    };
    if len > MAX_INBOUND as u64 {
        return Err(invalid("ZMTP control frame too long"));
    }
    let frame = &mut buf[..len as usize];
    reader.read_exact(frame).await?;
    Ok((flags & COMMAND != 0, frame))
}

async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    flags: u8,
    body: &[u8],
) -> io::Result<()> {
    if let Ok(len) = u8::try_from(body.len()) {
        writer.write_all(&[flags, len]).await?;
    } else {
        let mut header = [flags | LONG; 9];
        header[1..].copy_from_slice(&(body.len() as u64).to_be_bytes());
        writer.write_all(&header).await?;
    }
    writer.write_all(body).await
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
