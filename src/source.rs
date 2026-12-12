//! What we ask of a chain-data source. The real one is [`crate::esplora`];
//! tests use scripted fakes that lie in specific ways.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use bitcoin::block::Header;
use bitcoin::{BlockHash, TxMerkleNode, Txid};

#[derive(Debug, Clone, PartialEq)]
pub enum SourceError {
    /// HTTP 429: slow down. `retry_after` in seconds, when the source told us.
    RateLimited {
        retry_after: Option<u64>,
    },
    /// We are backing off this source after earlier failures; nothing was sent.
    Cooling,
    NotFound,
    /// Any other HTTP status, with a short, cleaned-up body.
    Http {
        status: u16,
        body: String,
    },
    /// A broadcast refusal reduced to a local reason before it reaches diagnostics.
    BroadcastRejected {
        status: u16,
        code: i32,
        reason: &'static str,
    },
    /// Couldn't reach it (Tor, DNS, timeout, connection).
    Transport(String),
    /// It answered, but the answer isn't well formed.
    Invalid(String),
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceError::RateLimited { retry_after } => {
                write!(f, "rate limited (retry after {retry_after:?} s)")
            }
            SourceError::Cooling => f.write_str("backing off after earlier failures"),
            SourceError::NotFound => f.write_str("not found"),
            SourceError::Http { status, body } => write!(f, "HTTP {status}: {body}"),
            SourceError::BroadcastRejected {
                status,
                code,
                reason,
            } => write!(f, "HTTP {status}: {code} {reason}"),
            SourceError::Transport(e) => write!(f, "unreachable: {e}"),
            SourceError::Invalid(e) => write!(f, "malformed answer: {e}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStatus {
    pub confirmed: bool,
    pub block_height: Option<u32>,
    pub block_hash: Option<BlockHash>,
}

/// One entry from an explorer's script index. Confirmation fields are hints
/// until the transaction and its merkle branch have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryItem {
    pub txid: Txid,
    pub confirmed: bool,
    pub block_height: Option<u32>,
    pub block_hash: Option<BlockHash>,
    pub fee: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub block_height: u32,
    pub merkle: Vec<TxMerkleNode>,
    pub pos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outspend {
    pub spent: bool,
    pub txid: Option<Txid>,
    pub vin: Option<u32>,
}

/// Fee estimates in sat/vB, keyed by confirmation target in blocks.
pub type FeeMap = BTreeMap<u16, f64>;

/// Bound the shared /mempool/txids response before parsing it.
#[cfg(feature = "server")]
pub(crate) const MAX_MEMPOOL_TXIDS_BODY: usize = 256 * 1024;

#[async_trait]
pub trait Source: Send + Sync {
    /// A short label for logs and the status page (never a secret).
    fn name(&self) -> &str;
    /// Open an isolated session for the lifetime of one address lookup.
    fn history_session(self: Arc<Self>) -> Result<Arc<dyn Source>, SourceError> {
        Err(SourceError::NotFound)
    }

    /// Both script index methods take SHA-256(scriptPubKey) in natural order.
    async fn scripthash_chain_txs(
        &self,
        _sh: [u8; 32],
        _last_seen: Option<Txid>,
    ) -> Result<Vec<HistoryItem>, SourceError> {
        Err(SourceError::NotFound)
    }
    async fn scripthash_mempool_txs(&self, _sh: [u8; 32]) -> Result<Vec<HistoryItem>, SourceError> {
        Err(SourceError::NotFound)
    }
    /// The complete list of distinct mempool transaction IDs, or an error.
    async fn mempool_txids(&self) -> Result<Vec<Txid>, SourceError> {
        Err(SourceError::NotFound)
    }

    async fn tip_hash(&self) -> Result<BlockHash, SourceError>;
    async fn tip_height(&self) -> Result<u32, SourceError>;
    async fn block_hash_at(&self, height: u32) -> Result<BlockHash, SourceError>;
    async fn header(&self, hash: BlockHash) -> Result<Header, SourceError>;
    /// Up to `max` consecutive headers going down from `height` on the
    /// source's best chain, `height` first, each with the height it claims.
    /// Unproven: the caller checks every hash. A source without a bulk
    /// endpoint keeps this default.
    async fn headers_down_from(
        &self,
        _height: u32,
        _max: usize,
    ) -> Result<Vec<(u32, Header)>, SourceError> {
        Err(SourceError::NotFound)
    }
    async fn raw_block(&self, hash: BlockHash) -> Result<Vec<u8>, SourceError>;
    /// Set `started` on the first body bytes so an old-block lookup can
    /// give an active download time to finish. Buffered sources can just
    /// return their complete answer.
    async fn raw_block_with_progress(
        &self,
        hash: BlockHash,
        _started: &AtomicBool,
    ) -> Result<Vec<u8>, SourceError> {
        self.raw_block(hash).await
    }
    async fn raw_tx(&self, txid: Txid) -> Result<Vec<u8>, SourceError>;
    async fn tx_status(&self, txid: Txid) -> Result<TxStatus, SourceError>;
    async fn merkle_proof(&self, txid: Txid) -> Result<MerkleProof, SourceError>;
    async fn outspend(&self, txid: Txid, vout: u32) -> Result<Outspend, SourceError>;
    async fn fee_estimates(&self) -> Result<FeeMap, SourceError>;
    /// Send a raw transaction (hex). Real sources use a fresh Tor circuit for each call.
    async fn broadcast(&self, tx_hex: &str) -> Result<Txid, SourceError>;
}

/// Characters that are not "control" to Rust but still fake line breaks,
/// reorder text or hide it: zero-width and direction marks (U+200B-200F,
/// U+061C), line/paragraph separators and bidi overrides (U+2028-202E),
/// invisible operators and bidi isolates (U+2060-206F), U+180E, U+FEFF.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Keep only printable characters and at most 200 of them: answers from
/// sources are untrusted text. Control characters (including U+0085) and the
/// invisible ones above are dropped.
pub fn clean_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_invisible(*c))
        .take(200)
        .collect::<String>()
        .trim()
        .to_string()
}
