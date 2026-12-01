//! What a node keeps across restarts, and its file format.
//!
//! Only what's proven or ours: the checkpoint header, the headers the walk
//! back proved below it, the best chain above it, and our pending
//! broadcasts. Not blocks (a cache), not voted old-block answers
//! (cross-checked, not proven), not fees or alarms.
//!
//! The format is small and explicit: a magic and version, the network, the
//! fields in Bitcoin's own encoding, then a 4-byte double-SHA256 checksum
//! of everything before it, so a torn or corrupted file is refused. A file
//! that decodes is still only a claim: [`crate::node::Node`] checks every
//! header again before it uses any of it. Writing it to disk is the
//! server's job (`main.rs`); this module never touches the filesystem, so
//! the browser build can use it too.

use bitcoin::block::Header;
use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::p2p::Magic;
use bitcoin::{Network, Txid};

/// The first 8 bytes of a version-one state file.
pub const MAGIC: &[u8; 8] = b"TISTATE1";
const MAGIC_WITH_UNSEEN_SINCE: &[u8; 8] = b"TISTATE2";

/// A node's saved state (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedState {
    pub network: Network,
    /// The checkpoint: the chain is followed from here.
    pub base_height: u32,
    pub base: Header,
    /// Headers below the checkpoint, its parent first, each the parent of
    /// the one before (proven by hash).
    pub walked: Vec<Header>,
    /// The best chain above the checkpoint, oldest first.
    pub best: Vec<Header>,
    pub pending: Vec<SavedBroadcast>,
}

/// A transaction we sent and still follow up on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedBroadcast {
    pub txid: Txid,
    pub raw: Vec<u8>,
    pub first_sent: u64,
    pub unseen_since: u64,
    pub last_check: u64,
    pub checks: u32,
}

/// The most headers one list may hold: about 190 years of blocks. Bitcoin's
/// own list encoding stops at 4 MB (about a year of signet headers), so
/// headers get a count of their own.
const MAX_HEADERS: u64 = 10_000_000;

fn encode_headers(headers: &[Header], w: &mut Vec<u8>) {
    bitcoin::VarInt(headers.len() as u64)
        .consensus_encode(w)
        .expect("vec");
    for h in headers {
        h.consensus_encode(w).expect("vec");
    }
}

fn decode_headers(r: &mut &[u8]) -> Result<Vec<Header>, bitcoin::consensus::encode::Error> {
    let n = bitcoin::VarInt::consensus_decode(r)?.0;
    // Never trust a count further than the bytes that are really there.
    if n > MAX_HEADERS || n.saturating_mul(80) > r.len() as u64 {
        return Err(bitcoin::consensus::encode::Error::ParseFailed(
            "header count larger than the file",
        ));
    }
    (0..n).map(|_| Header::consensus_decode(r)).collect()
}

/// The file's bytes for `state`.
pub fn encode(state: &SavedState) -> Vec<u8> {
    let mut out = Vec::new();
    let has_unseen_since = state.pending.iter().any(|p| p.unseen_since != p.first_sent);
    out.extend_from_slice(if has_unseen_since {
        MAGIC_WITH_UNSEEN_SINCE
    } else {
        MAGIC
    });
    out.extend_from_slice(&state.network.magic().to_bytes());
    // Writing to a Vec can't fail.
    let w = &mut out;
    state.base_height.consensus_encode(w).expect("vec");
    state.base.consensus_encode(w).expect("vec");
    encode_headers(&state.walked, w);
    encode_headers(&state.best, w);
    bitcoin::VarInt(state.pending.len() as u64)
        .consensus_encode(w)
        .expect("vec");
    for p in &state.pending {
        p.txid.consensus_encode(w).expect("vec");
        p.raw.consensus_encode(w).expect("vec");
        p.first_sent.consensus_encode(w).expect("vec");
        p.last_check.consensus_encode(w).expect("vec");
        p.checks.consensus_encode(w).expect("vec");
        if has_unseen_since {
            p.unseen_since.consensus_encode(w).expect("vec");
        }
    }
    let sum = sha256d::Hash::hash(&out);
    out.extend_from_slice(&sum.as_byte_array()[..4]);
    out
}

/// The state in `bytes`, if they're a whole, uncorrupted state file. This
/// checks the format only; the headers are checked when they're used.
pub fn decode(bytes: &[u8]) -> Result<SavedState, String> {
    if bytes.len() < MAGIC.len() + 4 + 4 {
        return Err("too short to be a saved state".into());
    }
    let (body, sum) = bytes.split_at(bytes.len() - 4);
    if sha256d::Hash::hash(body).as_byte_array()[..4] != *sum {
        return Err("checksum doesn't match (a torn or corrupted file)".into());
    }
    let has_unseen_since = match &body[..MAGIC.len()] {
        magic if magic == MAGIC => false,
        magic if magic == MAGIC_WITH_UNSEEN_SINCE => true,
        _ => return Err("not a saved state file, or another version".into()),
    };
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&body[MAGIC.len()..MAGIC.len() + 4]);
    let network = Network::from_magic(Magic::from_bytes(magic))
        .ok_or_else(|| "saved for an unknown network".to_string())?;
    let mut r = &body[MAGIC.len() + 4..];
    let bad = |e: bitcoin::consensus::encode::Error| format!("malformed saved state: {e}");
    let base_height = u32::consensus_decode(&mut r).map_err(bad)?;
    let base = Header::consensus_decode(&mut r).map_err(bad)?;
    let walked = decode_headers(&mut r).map_err(bad)?;
    let best = decode_headers(&mut r).map_err(bad)?;
    let n = bitcoin::VarInt::consensus_decode(&mut r).map_err(bad)?.0;
    let mut pending = Vec::new();
    for _ in 0..n {
        let txid = Txid::consensus_decode(&mut r).map_err(bad)?;
        let raw = Vec::<u8>::consensus_decode(&mut r).map_err(bad)?;
        let first_sent = u64::consensus_decode(&mut r).map_err(bad)?;
        let last_check = u64::consensus_decode(&mut r).map_err(bad)?;
        let checks = u32::consensus_decode(&mut r).map_err(bad)?;
        let unseen_since = if has_unseen_since {
            u64::consensus_decode(&mut r).map_err(bad)?
        } else {
            first_sent
        };
        pending.push(SavedBroadcast {
            txid,
            raw,
            first_sent,
            unseen_since,
            last_check,
            checks,
        });
    }
    if !r.is_empty() {
        return Err("trailing bytes after the saved state".into());
    }
    Ok(SavedState {
        network,
        base_height,
        base,
        walked,
        best,
        pending,
    })
}
