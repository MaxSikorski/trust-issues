//! A real source: an Esplora-compatible HTTP API (mempool.space, blockstream.info
//! or your own), reached over Tor for onions.
//!
//! Each source gets its own Tor circuit (a distinct SOCKS username, which Tor
//! isolates by default), and each broadcast or address lookup gets a fresh one.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bitcoin::block::Header;
use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, TxMerkleNode, Txid};
use serde::Deserialize;

use crate::config::{Route, SourceSpec};
use crate::source::{
    FeeMap, HistoryItem, MerkleProof, Outspend, Source, SourceError, TxStatus, clean_text,
};

const TIMEOUT: Duration = Duration::from_secs(90);
/// Signet and mainnet blocks are at most 4 MB; refuse anything far bigger.
const MAX_BODY: usize = 8 * 1024 * 1024;
const USER_AGENT: &str = "trust-issues/0.1";

pub struct EsploraSource {
    name: String,
    base: String,
    route: Route,
    client: reqwest::Client,
    /// Session tag that keeps this source on its own circuit.
    session: String,
    isolations: AtomicU64,
    /// Body bytes taken from this source's answers so far (a test checks
    /// that an oversized answer stops being read near the limit).
    body_bytes: AtomicU64,
}

fn build_client(route: &Route, isolation: &str) -> Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none());
    let builder = match route {
        Route::Tor(socks) => {
            // socks5h: the onion name is resolved inside Tor, never locally.
            let proxy = reqwest::Proxy::all(format!("socks5h://{isolation}:x@{socks}"))
                .map_err(|e| e.to_string())?;
            builder.proxy(proxy)
        }
        Route::Direct => builder.no_proxy(),
    };
    builder.build().map_err(|e| e.to_string())
}

fn random_tag() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The error and its causes, cleaned, e.g. "error sending request: socks connect error: …".
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push_str(": ");
        out.push_str(&s.to_string());
        cur = s.source();
    }
    clean_text(&out)
}

impl EsploraSource {
    pub fn new(spec: &SourceSpec) -> Result<Self, String> {
        let session = format!("eb-{}", random_tag());
        Ok(Self {
            name: spec.name.clone(),
            base: spec.url.trim_end_matches('/').to_string(),
            route: spec.route.clone(),
            client: build_client(&spec.route, &session)?,
            session,
            isolations: AtomicU64::new(0),
            body_bytes: AtomicU64::new(0),
        })
    }

    async fn get_bytes(
        &self,
        path: &str,
        started: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, SourceError> {
        let resp = self
            .client
            .get(format!("{}{}", self.base, path))
            .send()
            .await
            .map_err(|e| SourceError::Transport(error_chain(&e.without_url())))?;
        read_body_counted(resp, &self.body_bytes, started, http_error).await
    }

    async fn get_text(&self, path: &str) -> Result<String, SourceError> {
        let bytes = self.get_bytes(path, None).await?;
        String::from_utf8(bytes)
            .map(|s| s.trim().to_string())
            .map_err(|_| SourceError::Invalid("not text".into()))
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T, SourceError> {
        let bytes = self.get_bytes(path, None).await?;
        serde_json::from_slice(&bytes).map_err(|e| SourceError::Invalid(clean_text(&e.to_string())))
    }
}

/// Count each chunk as it arrives, including bytes from cancelled downloads.
async fn read_body_counted(
    mut resp: reqwest::Response,
    taken: &AtomicU64,
    started: Option<&AtomicBool>,
    error: fn(u16, &str) -> SourceError,
) -> Result<Vec<u8>, SourceError> {
    let status = resp.status().as_u16();
    // A slow-down needs no body. Returning before reading one means the
    // instruction is recorded even if the caller stops waiting meanwhile.
    let header = resp.headers().get(reqwest::header::RETRY_AFTER);
    if status == 429 || (status == 503 && header.is_some()) {
        let retry_after = header.and_then(|v| {
            let value = v.to_str().ok()?.trim();
            value.parse::<u64>().ok().or_else(|| {
                let date = httpdate::parse_http_date(value).ok()?;
                let delay = date.duration_since(std::time::SystemTime::now()).ok()?;
                Some(delay.as_secs() + u64::from(delay.subsec_nanos() != 0))
            })
        });
        return Err(SourceError::RateLimited { retry_after });
    }
    if resp.content_length().is_some_and(|l| l as usize > MAX_BODY) {
        return Err(SourceError::Invalid("answer too large".into()));
    }
    // Read piece by piece and stop as soon as it's too big: a chunked
    // answer has no length up front, and must not be held whole first.
    let mut body = Vec::new();
    let mut started = started.filter(|_| resp.status().is_success());
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SourceError::Transport(error_chain(&e.without_url())))?
    {
        taken.fetch_add(chunk.len() as u64, Ordering::Relaxed);
        if !chunk.is_empty()
            && let Some(flag) = started.take()
        {
            flag.store(true, Ordering::Relaxed);
        }
        if body.len() + chunk.len() > MAX_BODY {
            return Err(SourceError::Invalid("answer too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    // Any 2xx counts: mempool.space answers /fee-estimates with 203.
    if resp.status().is_success() {
        Ok(body)
    } else {
        Err(error(status, &String::from_utf8_lossy(&body)))
    }
}

fn http_error(status: u16, body: &str) -> SourceError {
    if status == 404 {
        return SourceError::NotFound;
    }
    SourceError::Http {
        status,
        body: clean_text(body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn classify_response(
        status: u16,
        retry_after: Option<&str>,
    ) -> Result<Vec<u8>, SourceError> {
        let mut response = axum::http::Response::builder().status(status);
        if let Some(value) = retry_after {
            response = response.header("retry-after", value);
        }
        read_body_counted(
            response.body("").unwrap().into(),
            &AtomicU64::new(0),
            None,
            http_error,
        )
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_dates_and_malformed_headers_on_503_and_429() {
        use crate::demo::fakes::{FakeSource, genesis, started_node};
        use std::time::{SystemTime, UNIX_EPOCH};
        let blocks = [genesis()];
        let sources = ["a", "b"].map(|name| FakeSource::honest(name, &blocks));
        let (node, _) = started_node(&sources, &blocks).await;
        node.get_block(blocks[0].block_hash()).await.unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        for status in [503, 429] {
            let now = SystemTime::now();
            let retry_at = now + Duration::from_secs(120);
            let date = httpdate::fmt_http_date(retry_at);
            let error = classify_response(status, Some(&date)).await.unwrap_err();
            let SourceError::RateLimited {
                retry_after: Some(wait),
            } = error
            else {
                panic!("{error:?}")
            };
            // HTTP dates have whole-second precision. Allow the wall clock to
            // cross a second between formatting and parsing the header.
            let epoch = |time: SystemTime| time.duration_since(UNIX_EPOCH).unwrap().as_secs();
            assert!((epoch(retry_at) - epoch(SystemTime::now())..=120).contains(&wait));
            sources[0].with(|s| s.fail_next.push_back(error));
            let mut lookup = std::pin::pin!(node.scripthash_history([0; 32]));
            let _ = futures::poll!(&mut lookup);
            let cooling = || node.status()["sources"][0]["cooling"].as_bool().unwrap();
            assert!(cooling());
            tokio::time::advance(Duration::from_secs(wait - 1)).await;
            assert!(cooling());
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(!cooling());
            assert_eq!(
                classify_response(status, Some("invalid")).await,
                Err(SourceError::RateLimited { retry_after: None })
            );
        }
    }

    #[tokio::test]
    async fn retry_after_on_a_503_is_a_rate_limit() {
        assert!(matches!(
            classify_response(503, Some("600")).await,
            Err(SourceError::RateLimited {
                retry_after: Some(600)
            })
        ));
        assert!(matches!(
            classify_response(503, None).await,
            Err(SourceError::Http { status: 503, .. })
        ));
        assert!(matches!(
            classify_response(429, None).await,
            Err(SourceError::RateLimited { retry_after: None })
        ));
    }

    #[tokio::test]
    async fn only_successful_body_bytes_mark_a_block_started_and_cancelled_bytes_count() {
        use bitcoin::hashes::Hash;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = EsploraSource::new(&SourceSpec {
            name: "loopback".into(),
            url: format!("http://{}", listener.local_addr().unwrap()),
            route: Route::Direct,
        })
        .unwrap();
        let reply = |response: &'static [u8]| async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(&mut socket).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
            }
            socket.write_all(response).await.unwrap();
            socket
        };
        let started = AtomicBool::new(false);
        let download = || source.raw_block_with_progress(BlockHash::all_zeros(), &started);
        let (missing, _) = tokio::join!(
            download(),
            reply(b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad")
        );
        assert!(matches!(missing, Err(SourceError::NotFound)));
        assert!(!started.load(Ordering::Relaxed));

        let (empty, _) = tokio::join!(
            download(),
            reply(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        );
        assert!(empty.unwrap().is_empty());
        assert!(!started.load(Ordering::Relaxed));

        let mut partial = download();
        tokio::select! {
            result = &mut partial => panic!("unfinished download returned {result:?}"),
            _ = async {
                let mut socket = reply(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n").await;
                socket.write_all(b"abc").await.unwrap();
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !started.load(Ordering::Relaxed) {
                        tokio::task::yield_now().await;
                    }
                }).await.expect("first body chunk marked the download started");
            } => {}
        }
        drop(partial);
        assert_eq!(source.body_bytes.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn history_pages_parse_only_wallet_fields_and_reject_malformed_rows() {
        use serde_json::json;
        let id = "ab".repeat(32);
        let hash = "12".repeat(32);
        let row = json!({"txid":id,"status":{"confirmed":true,"block_hash":hash,"block_height":42},
                         "fee":123,"vin":"ignored","vout":[{}]});
        let parse = |row| parse_history(&serde_json::to_vec(&json!([row])).unwrap(), true);
        let item = parse(row.clone()).unwrap().remove(0);
        assert_eq!(item.txid.to_string(), id);
        assert_eq!(item.block_hash.unwrap().to_string(), hash);
        assert_eq!(
            (item.confirmed, item.block_height, item.fee),
            (true, Some(42), Some(123))
        );
        for (field, value) in [
            ("txid", json!("bad")),
            ("fee", json!(-1)),
            ("status", json!({"confirmed":true})),
            ("status", json!({"confirmed":"true"})),
            (
                "status",
                json!({"confirmed":true,"block_hash":"wrong","block_height":4}),
            ),
        ] {
            let mut bad = row.clone();
            bad[field] = value;
            assert!(matches!(parse(bad), Err(SourceError::Invalid(_))));
        }
        let unconfirmed = json!([{"txid":id,"status":{"confirmed":false}}]);
        let mem = parse_history(&serde_json::to_vec(&unconfirmed).unwrap(), false).unwrap();
        assert_eq!(
            (mem[0].confirmed, mem[0].fee, mem[0].block_height),
            (false, None, None)
        );
        assert!(parse_history(b"{}", false).is_err());
    }

    /// A chunked answer has no length up front. A tiny HTTP server on
    /// loopback (no network) streams 64 MiB in 64 KiB chunks; we must stop
    /// reading soon after 8 MiB instead of holding the whole answer first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_chunked_answer_is_cut_off_at_the_limit_while_streaming() {
        use bitcoin::hashes::Hash;
        use std::io::{Read, Write};

        const TOTAL: usize = 64 * 1024 * 1024;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // Never hang the test: a reader that stalls ends the stream.
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut req: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => return 0,
                    Ok(n) => req.extend(&buf[..n]),
                }
            }
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if s.write_all(head.as_bytes()).is_err() {
                return 0;
            }
            let chunk = vec![0u8; 64 * 1024];
            let size = format!("{:x}\r\n", chunk.len());
            let mut sent = 0;
            while sent < TOTAL {
                let ok = s.write_all(size.as_bytes()).is_ok()
                    && s.write_all(&chunk).is_ok()
                    && s.write_all(b"\r\n").is_ok();
                if !ok {
                    return sent;
                }
                sent += chunk.len();
            }
            let _ = s.write_all(b"0\r\n\r\n");
            sent
        });
        let source = EsploraSource::new(&SourceSpec {
            name: "loopback".into(),
            url: format!("http://{addr}"),
            route: Route::Direct,
        })
        .unwrap();
        let res = source.raw_block(BlockHash::all_zeros()).await;
        let taken = source.body_bytes.load(Ordering::Relaxed) as usize;
        assert!(
            matches!(&res, Err(SourceError::Invalid(m)) if m.contains("too large")),
            "{res:?}"
        );
        // It stops at the first piece that crosses 8 MiB: at most one
        // 64 KiB chunk (the server's chunk size) past the limit.
        assert!(taken > MAX_BODY, "took {taken} bytes");
        assert!(taken <= MAX_BODY + 64 * 1024, "took {taken} bytes");
        drop(source);
        // Joined off the runtime, so the client can finish hanging up.
        let sent = tokio::task::spawn_blocking(move || server.join().unwrap())
            .await
            .unwrap();
        // What the server got rid of: what we read plus what the kernel's
        // socket buffers took before we hung up. Far less than all of it.
        assert!(sent < 24 * 1024 * 1024, "server sent {sent} bytes");
    }
}

fn parse<T: FromStr>(s: &str, what: &str) -> Result<T, SourceError> {
    s.trim()
        .parse::<T>()
        .map_err(|_| SourceError::Invalid(format!("bad {what}")))
}

#[derive(Deserialize)]
struct StatusJson {
    confirmed: bool,
    block_height: Option<u32>,
    block_hash: Option<String>,
}

fn parse_history(bytes: &[u8], chain: bool) -> Result<Vec<HistoryItem>, SourceError> {
    #[derive(Deserialize)]
    struct Row {
        txid: String,
        status: StatusJson,
        fee: Option<u64>,
    }
    let invalid = || SourceError::Invalid("invalid address history".into());
    let rows: Vec<Row> = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if rows.len() > if chain { 25 } else { 50 } {
        return Err(invalid());
    }
    rows.into_iter()
        .map(|row| {
            let status = row.status;
            if status.confirmed != chain
                || status.block_height.is_some() != chain
                || status.block_hash.is_some() != chain
            {
                return Err(invalid());
            }
            Ok(HistoryItem {
                txid: row.txid.parse().map_err(|_| invalid())?,
                confirmed: status.confirmed,
                block_height: status.block_height,
                block_hash: status
                    .block_hash
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|_| invalid())?,
                fee: row.fee,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct MerkleJson {
    block_height: u32,
    merkle: Vec<String>,
    pos: u32,
}

#[derive(Deserialize)]
struct OutspendJson {
    spent: bool,
    txid: Option<String>,
    vin: Option<u32>,
}

#[async_trait]
impl Source for EsploraSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn history_session(self: Arc<Self>) -> Result<Arc<dyn Source>, SourceError> {
        let n = self.isolations.fetch_add(1, Ordering::Relaxed);
        let session = format!("{}-history{n}-{}", self.session, random_tag());
        Ok(Arc::new(Self {
            client: build_client(&self.route, &session)
                .map_err(|_| SourceError::Transport("cannot open address lookup session".into()))?,
            session,
            name: self.name.clone(),
            base: self.base.clone(),
            route: self.route.clone(),
            isolations: AtomicU64::new(0),
            body_bytes: AtomicU64::new(0),
        }))
    }

    async fn scripthash_chain_txs(
        &self,
        sh: [u8; 32],
        last_seen: Option<Txid>,
    ) -> Result<Vec<HistoryItem>, SourceError> {
        let mut path = format!("/scripthash/{}/txs/chain", sh.as_hex());
        if let Some(after) = last_seen {
            path.push('/');
            path.push_str(&after.to_string());
        }
        parse_history(&self.get_bytes(&path, None).await?, true)
    }

    async fn scripthash_mempool_txs(&self, sh: [u8; 32]) -> Result<Vec<HistoryItem>, SourceError> {
        let path = format!("/scripthash/{}/txs/mempool", sh.as_hex());
        parse_history(&self.get_bytes(&path, None).await?, false)
    }

    async fn tip_hash(&self) -> Result<BlockHash, SourceError> {
        parse(&self.get_text("/blocks/tip/hash").await?, "block hash")
    }

    async fn tip_height(&self) -> Result<u32, SourceError> {
        parse(&self.get_text("/blocks/tip/height").await?, "height")
    }

    async fn block_hash_at(&self, height: u32) -> Result<BlockHash, SourceError> {
        parse(
            &self.get_text(&format!("/block-height/{height}")).await?,
            "block hash",
        )
    }

    async fn header(&self, hash: BlockHash) -> Result<Header, SourceError> {
        let hex = self.get_text(&format!("/block/{hash}/header")).await?;
        let bytes =
            Vec::<u8>::from_hex(&hex).map_err(|_| SourceError::Invalid("header hex".into()))?;
        if bytes.len() != 80 {
            return Err(SourceError::Invalid("header is not 80 bytes".into()));
        }
        deserialize(&bytes).map_err(|_| SourceError::Invalid("header".into()))
    }

    async fn raw_block(&self, hash: BlockHash) -> Result<Vec<u8>, SourceError> {
        self.get_bytes(&format!("/block/{hash}/raw"), None).await
    }

    async fn raw_block_with_progress(
        &self,
        hash: BlockHash,
        started: &AtomicBool,
    ) -> Result<Vec<u8>, SourceError> {
        self.get_bytes(&format!("/block/{hash}/raw"), Some(started))
            .await
    }

    async fn raw_tx(&self, txid: Txid) -> Result<Vec<u8>, SourceError> {
        let hex = self.get_text(&format!("/tx/{txid}/hex")).await?;
        Vec::<u8>::from_hex(&hex).map_err(|_| SourceError::Invalid("tx hex".into()))
    }

    async fn tx_status(&self, txid: Txid) -> Result<TxStatus, SourceError> {
        let s: StatusJson = self.get_json(&format!("/tx/{txid}/status")).await?;
        let block_hash = match s.block_hash {
            Some(h) => Some(parse(&h, "block hash")?),
            None => None,
        };
        Ok(TxStatus {
            confirmed: s.confirmed,
            block_height: s.block_height,
            block_hash,
        })
    }

    async fn merkle_proof(&self, txid: Txid) -> Result<MerkleProof, SourceError> {
        let m: MerkleJson = self.get_json(&format!("/tx/{txid}/merkle-proof")).await?;
        let merkle = m
            .merkle
            .iter()
            .map(|s| parse::<TxMerkleNode>(s, "merkle node"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(MerkleProof {
            block_height: m.block_height,
            merkle,
            pos: m.pos,
        })
    }

    async fn outspend(&self, txid: Txid, vout: u32) -> Result<Outspend, SourceError> {
        let o: OutspendJson = self
            .get_json(&format!("/tx/{txid}/outspend/{vout}"))
            .await?;
        let txid = match o.txid {
            Some(t) => Some(parse(&t, "txid")?),
            None => None,
        };
        Ok(Outspend {
            spent: o.spent,
            txid,
            vin: o.vin,
        })
    }

    async fn fee_estimates(&self) -> Result<FeeMap, SourceError> {
        let raw: std::collections::BTreeMap<String, f64> = self.get_json("/fee-estimates").await?;
        let mut out = FeeMap::new();
        for (k, v) in raw {
            if let Ok(target) = k.parse::<u16>()
                && v.is_finite()
                && v > 0.0
            {
                out.insert(target, v);
            }
        }
        Ok(out)
    }

    async fn broadcast(&self, tx_hex: &str) -> Result<Txid, SourceError> {
        // A fresh circuit for every broadcast, so sends can't be linked to
        // each other or to this source's polling.
        let n = self.isolations.fetch_add(1, Ordering::Relaxed);
        let client = build_client(
            &self.route,
            &format!("{}-tx{n}-{}", self.session, random_tag()),
        )
        .map_err(SourceError::Transport)?;
        let resp = client
            .post(format!("{}/tx", self.base))
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body(tx_hex.to_string())
            .send()
            .await
            .map_err(|e| SourceError::Transport(error_chain(&e.without_url())))?;
        let bytes = read_body_counted(
            resp,
            &self.body_bytes,
            None,
            crate::node::broadcast_rejection,
        )
        .await?;
        let text = String::from_utf8_lossy(&bytes);
        parse(&text, "txid")
    }
}
