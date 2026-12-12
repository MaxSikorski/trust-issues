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
use bitcoin::block::{Header, Version};
use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, CompactTarget, TxMerkleNode, Txid};
use serde::Deserialize;

use crate::config::{Route, SourceSpec};
use crate::source::{
    FeeMap, HistoryItem, MAX_MEMPOOL_TXIDS_BODY, MerkleProof, Outspend, Source, SourceError,
    TxStatus, clean_text,
};

const TIMEOUT: Duration = Duration::from_secs(90);
/// Signet and mainnet blocks are at most 4 MB; refuse anything far bigger.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// A `/blocks/{height}` list is about 4.5 KB for the usual 10 blocks.
const MAX_BLOCKS_BODY: usize = 256 * 1024;
/// The most blocks one `/blocks/{height}` answer may list. Blockstream's
/// electrs always lists 10; mempool's fork lists 10 unless its operator
/// changes that.
const MAX_BLOCKS_LISTED: usize = 100;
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
        self.get_bytes_up_to(path, started, MAX_BODY).await
    }

    async fn get_bytes_up_to(
        &self,
        path: &str,
        started: Option<&AtomicBool>,
        max: usize,
    ) -> Result<Vec<u8>, SourceError> {
        let resp = self
            .client
            .get(format!("{}{}", self.base, path))
            .send()
            .await
            .map_err(|e| SourceError::Transport(error_chain(&e.without_url())))?;
        read_body_counted(
            resp,
            &self.body_bytes,
            started,
            max,
            read_status,
            http_error,
        )
        .await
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

enum BodyPolicy {
    Accept,
    SkipBody,
    ReadErrorBody,
}

// mempool.space answers /fee-estimates with 203. We never send Range,
// so a 206 Partial Content cannot answer any of our reads.
fn read_status(status: u16) -> BodyPolicy {
    match status {
        200 | 203 => BodyPolicy::Accept,
        400.. => BodyPolicy::ReadErrorBody,
        _ => BodyPolicy::SkipBody,
    }
}

fn broadcast_status(status: u16) -> BodyPolicy {
    match status {
        200..=299 => BodyPolicy::Accept,
        _ => BodyPolicy::ReadErrorBody,
    }
}

/// Count each chunk as it arrives, including bytes from cancelled downloads.
async fn read_body_counted(
    mut resp: reqwest::Response,
    taken: &AtomicU64,
    started: Option<&AtomicBool>,
    max: usize,
    policy: fn(u16) -> BodyPolicy,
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
    let accepted = match policy(status) {
        BodyPolicy::Accept => true,
        BodyPolicy::SkipBody => return Err(error(status, "")),
        BodyPolicy::ReadErrorBody => false,
    };
    if resp.content_length().is_some_and(|l| l as usize > max) {
        return Err(SourceError::Invalid("answer too large".into()));
    }
    // Read piece by piece and stop as soon as it's too big: a chunked
    // answer has no length up front, and must not be held whole first.
    let mut body = Vec::new();
    let mut started = started.filter(|_| accepted);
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
        if body.len() + chunk.len() > max {
            return Err(SourceError::Invalid("answer too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    if accepted {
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
        classify_response_with_body(status, retry_after, "", &AtomicU64::new(0)).await
    }

    async fn classify_response_with_body(
        status: u16,
        retry_after: Option<&str>,
        body: &'static str,
        taken: &AtomicU64,
    ) -> Result<Vec<u8>, SourceError> {
        let mut response = axum::http::Response::builder().status(status);
        if let Some(value) = retry_after {
            response = response.header("retry-after", value);
        }
        read_body_counted(
            response.body(body).unwrap().into(),
            taken,
            None,
            MAX_BODY,
            read_status,
            http_error,
        )
        .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_200_and_203_count_as_a_whole_answer() {
        for status in [200, 203] {
            assert_eq!(classify_response(status, None).await, Ok(Vec::new()));
        }
        for status in [
            201, 202, 204, 205, 206, 207, 226, 300, 301, 302, 303, 304, 307, 308, 400, 500,
        ] {
            assert_eq!(
                classify_response(status, None).await,
                Err(SourceError::Http {
                    status,
                    body: String::new(),
                })
            );
        }
        assert_eq!(
            classify_response(404, None).await,
            Err(SourceError::NotFound)
        );
    }

    #[tokio::test]
    async fn a_refused_answer_below_400_is_dropped_without_reading_its_body() {
        let taken = AtomicU64::new(0);
        for status in [204, 206, 300, 302, 304] {
            assert_eq!(
                classify_response_with_body(status, None, "Moved", &taken).await,
                Err(SourceError::Http {
                    status,
                    body: String::new(),
                })
            );
            assert_eq!(taken.load(Ordering::Relaxed), 0, "HTTP {status}");
        }

        let body = "bad";
        assert_eq!(
            classify_response_with_body(400, None, body, &taken).await,
            Err(SourceError::Http {
                status: 400,
                body: body.into(),
            })
        );
        assert_eq!(taken.load(Ordering::Relaxed), body.len() as u64);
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

    /// A `/blocks/{height}` entry written the way electrs writes it, with
    /// fields we don't use.
    fn block_json(height: u32, header: &Header) -> serde_json::Value {
        serde_json::json!({
            "id": header.block_hash().to_string(),
            "height": height,
            "version": header.version.to_consensus() as u32,
            "timestamp": header.time,
            "tx_count": 1,
            "size": 250,
            "weight": 1000,
            "merkle_root": header.merkle_root.to_string(),
            "previousblockhash": (height > 0).then(|| header.prev_blockhash.to_string()),
            "mediantime": header.time,
            "nonce": header.nonce,
            "bits": header.bits.to_consensus(),
            "difficulty": 1.0,
        })
    }

    /// Regtest headers `top` down to `low`, newest first, and their list.
    fn block_list(top: u32, low: u32) -> (Vec<(u32, Header)>, Vec<serde_json::Value>) {
        let chain = crate::demo::fakes::build_chain(top, 1);
        let headers: Vec<_> = (low..=top)
            .rev()
            .map(|h| (h, chain[h as usize].header))
            .collect();
        let rows = headers.iter().map(|(h, b)| block_json(*h, b)).collect();
        (headers, rows)
    }

    #[test]
    fn a_block_list_rebuilds_each_header_byte_for_byte() {
        use bitcoin::consensus::encode::serialize;
        let (mut headers, _) = block_list(12, 0);
        // A version with the top bit set is written as a large unsigned number.
        headers[1].1.version = Version::from_consensus(0xe000_0000_u32 as i32);
        let rows: Vec<_> = headers.iter().map(|(h, b)| block_json(*h, b)).collect();
        assert_eq!(rows[1]["version"], 3_758_096_384_u32);
        assert_eq!(rows[12]["previousblockhash"], serde_json::Value::Null);
        let parsed = parse_blocks(&serde_json::to_vec(&rows).unwrap(), 12, 100).unwrap();
        assert_eq!(parsed.len(), 13);
        for ((h, want), (at, got)) in headers.iter().zip(&parsed) {
            assert_eq!(at, h);
            assert_eq!(serialize(got), serialize(want));
        }
    }

    #[test]
    fn a_block_list_with_anything_wrong_is_refused_whole() {
        use serde_json::{Value, json};
        let (_, rows) = block_list(12, 3);
        let parse = |rows: &[Value], height, max| {
            parse_blocks(&serde_json::to_vec(rows).unwrap(), height, max)
        };
        let mut extra = rows.clone();
        extra[0]["extras"] = json!({"header": "00"});
        assert_eq!(parse(&extra, 12, 100).unwrap().len(), 10);
        let refused = |rows: &[Value], height, max| {
            let r = parse(rows, height, max);
            assert!(matches!(r, Err(SourceError::Invalid(_))), "{r:?}");
        };
        type Change = (&'static str, fn(&mut Vec<Value>));
        let changes: [Change; 16] = [
            ("bits as a float", |r| r[2]["bits"] = json!(1.5)),
            ("bits as hex", |r| r[2]["bits"] = json!("207fffff")),
            ("a negative version", |r| r[2]["version"] = json!(-1)),
            ("a version past 32 bits", |r| {
                r[2]["version"] = json!(1_u64 << 32)
            }),
            ("no nonce", |r| {
                r[2].as_object_mut().unwrap().remove("nonce");
            }),
            ("a merkle root that isn't hex", |r| {
                r[2]["merkle_root"] = json!("zz")
            }),
            ("an id that isn't hex", |r| r[2]["id"] = json!("zz")),
            ("a field changed", |r| {
                r[4]["nonce"] = json!(r[4]["nonce"].as_u64().unwrap() + 1);
            }),
            ("another block's id", |r| r[4]["id"] = r[5]["id"].clone()),
            ("heights going up", |r| r.reverse()),
            ("a skipped height", |r| {
                r.remove(5);
            }),
            ("a repeated height", |r| r[5] = r[4].clone()),
            ("no parent above genesis", |r| {
                r[3]["previousblockhash"] = Value::Null;
            }),
            ("a missing parent above genesis", |r| {
                r[3].as_object_mut().unwrap().remove("previousblockhash");
            }),
            ("no blocks", |r| r.clear()),
            ("a claimed height off by one", |r| {
                r[0]["height"] = json!(13)
            }),
        ];
        for (why, change) in changes {
            let mut bad = rows.clone();
            change(&mut bad);
            let r = parse(&bad, 12, 100);
            assert!(matches!(r, Err(SourceError::Invalid(_))), "{why}: {r:?}");
        }
        // Not starting at the height asked for, or more blocks than allowed.
        refused(&rows, 13, 100);
        refused(&rows, 12, 9);
        assert!(matches!(
            parse_blocks(b"{}", 12, 100),
            Err(SourceError::Invalid(_))
        ));
    }

    /// One HTTP answer on loopback (no network): `write` sends it and says
    /// how many body bytes it sent. Gives the URL and, at the end, the
    /// request line and that count.
    fn answer_once(
        write: impl FnOnce(&mut std::net::TcpStream) -> usize + Send + 'static,
    ) -> (String, std::thread::JoinHandle<(String, usize)>) {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend(&buf[..n]),
                }
            }
            let line = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            (line, write(&mut s))
        });
        (url, server)
    }

    fn loopback(url: String) -> EsploraSource {
        EsploraSource::new(&SourceSpec {
            name: "loopback".into(),
            url,
            route: Route::Direct,
        })
        .unwrap()
    }

    fn answer_with_body(
        status: &str,
        body: &str,
    ) -> (String, std::thread::JoinHandle<(String, usize)>) {
        answer_with_length(status, body.len(), body)
    }

    fn answer_with_length(
        status: &str,
        len: usize,
        body: &str,
    ) -> (String, std::thread::JoinHandle<(String, usize)>) {
        use std::io::Write;
        let sent = body.len();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}"
        );
        answer_once(move |s| {
            let _ = s.write_all(response.as_bytes());
            sent
        })
    }

    async fn request_line(server: std::thread::JoinHandle<(String, usize)>) -> String {
        let (line, _) = tokio::task::spawn_blocking(move || server.join().unwrap())
            .await
            .unwrap();
        line
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_partial_raw_block_is_refused_and_never_marks_the_download_started() {
        use std::io::Write;
        let hash = BlockHash::all_zeros();
        // The refusal must also take precedence over the length limit.
        for len in [3, MAX_BODY + 1] {
            let (url, server) = answer_once(move |s| {
                let response = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/{}\r\n\
                     Content-Length: {len}\r\nConnection: close\r\n\r\nabc",
                    len - 1,
                    len + 1
                );
                let _ = s.write_all(response.as_bytes());
                3
            });
            let source = loopback(url);
            let started = AtomicBool::new(false);
            let result = source.raw_block_with_progress(hash, &started).await;
            assert!(
                matches!(result, Err(SourceError::Http { status: 206, .. })),
                "{result:?}"
            );
            assert!(!started.load(Ordering::Relaxed));
            assert_eq!(source.body_bytes.load(Ordering::Relaxed), 0);
            assert_eq!(
                request_line(server).await,
                format!("GET /block/{hash}/raw HTTP/1.1")
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_partial_answer_with_no_length_and_no_end_is_refused_at_once() {
        use std::io::Write;
        let (url, server) = answer_once(|s| {
            let _ = s.write_all(
                b"HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\n\
                  Connection: close\r\n\r\n3\r\nabc\r\n",
            );
            3
        });
        let source = loopback(url);
        let hash = BlockHash::all_zeros();
        let started = AtomicBool::new(false);
        let result = source.raw_block_with_progress(hash, &started).await;
        assert!(
            matches!(result, Err(SourceError::Http { status: 206, .. })),
            "{result:?}"
        );
        assert!(!started.load(Ordering::Relaxed));
        assert_eq!(source.body_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            request_line(server).await,
            format!("GET /block/{hash}/raw HTTP/1.1")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn conflicting_length_headers_are_a_transport_failure_whatever_the_status() {
        use std::io::Write;
        // The status rules apply only once the response headers have been parsed.
        for status in ["206 Partial Content", "429 Too Many Requests"] {
            let (url, server) = answer_once(move |s| {
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 3\r\nContent-Length: 5\r\n\
                     Connection: close\r\n\r\nabc"
                );
                let _ = s.write_all(response.as_bytes());
                3
            });
            let result = loopback(url).tip_hash().await;
            assert!(
                matches!(result, Err(SourceError::Transport(_))),
                "{status} gave {result:?}"
            );
            assert_eq!(request_line(server).await, "GET /blocks/tip/hash HTTP/1.1");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_partial_transaction_is_refused_even_when_its_bytes_would_parse() {
        let txid = Txid::all_zeros();
        let (url, server) = answer_with_body("206 Partial Content", "00ff");
        let result = loopback(url).raw_tx(txid).await;
        assert!(
            matches!(result, Err(SourceError::Http { status: 206, .. })),
            "{result:?}"
        );
        assert_eq!(
            request_line(server).await,
            format!("GET /tx/{txid}/hex HTTP/1.1")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_read_endpoint_refuses_a_partial_answer() {
        // Keep the calls together even though their success types differ.
        macro_rules! refused {
            ($method:ident($($arg:expr),*), $body:expr) => {{
                let (url, server) = answer_with_body("206 Partial Content", $body);
                let result = loopback(url).$method($($arg),*).await;
                assert!(
                    matches!(result, Err(SourceError::Http { status: 206, .. })),
                    "{} returned {result:?}",
                    stringify!($method)
                );
                request_line(server).await;
            }};
        }

        let header = crate::demo::fakes::genesis().header;
        let hash = header.block_hash();
        let blocks = serde_json::to_string(&[block_json(0, &header)]).unwrap();
        let txid = Txid::all_zeros();
        let started = AtomicBool::new(false);
        refused!(tip_hash(), &hash.to_string());
        refused!(tip_height(), "5");
        refused!(block_hash_at(0), &hash.to_string());
        refused!(header(hash), &crate::node::header_hex(&header));
        refused!(headers_down_from(0, 1), &blocks);
        refused!(raw_block(hash), "abc");
        refused!(raw_block_with_progress(hash, &started), "abc");
        refused!(raw_tx(txid), "00ff");
        refused!(tx_status(txid), r#"{"confirmed":false}"#);
        refused!(
            merkle_proof(txid),
            r#"{"block_height":5,"merkle":[],"pos":0}"#
        );
        refused!(outspend(txid, 0), r#"{"spent":false}"#);
        refused!(fee_estimates(), "{}");
        refused!(mempool_txids(), "[]");
        refused!(scripthash_chain_txs([0; 32], None), "[]");
        refused!(scripthash_mempool_txs([0; 32]), "[]");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fee_estimates_still_accepts_a_203() {
        let (url, server) = answer_with_body("203 Non-Authoritative Information", r#"{"1":2.5}"#);
        let fees = loopback(url).fee_estimates().await.unwrap();
        assert_eq!(fees, FeeMap::from([(1, 2.5)]));
        assert_eq!(request_line(server).await, "GET /fee-estimates HTTP/1.1");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirect_is_not_followed_and_is_a_failed_request() {
        use std::io::{ErrorKind, Write};
        let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let addr = target.local_addr().unwrap();
        for broadcast in [false, true] {
            let (url, server) = answer_once(move |s| {
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{addr}/\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = s.write_all(response.as_bytes());
                0
            });
            let source = loopback(url);
            if broadcast {
                assert!(matches!(
                    source.broadcast("00").await,
                    Err(SourceError::BroadcastRejected { status: 302, .. })
                ));
                assert_eq!(request_line(server).await, "POST /tx HTTP/1.1");
            } else {
                assert!(matches!(
                    source.tip_hash().await,
                    Err(SourceError::Http { status: 302, .. })
                ));
                assert_eq!(request_line(server).await, "GET /blocks/tip/hash HTTP/1.1");
            }
            assert_eq!(target.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirect_with_a_body_costs_no_bytes_whatever_its_length() {
        let body = "Moved";
        for len in [body.len(), MAX_BODY + 1] {
            let (url, server) = answer_with_length("302 Found", len, body);
            let source = loopback(url);
            let result = source.tip_hash().await;
            assert!(
                matches!(result, Err(SourceError::Http { status: 302, .. })),
                "length {len} gave {result:?}"
            );
            assert_eq!(source.body_bytes.load(Ordering::Relaxed), 0);
            assert_eq!(request_line(server).await, "GET /blocks/tip/hash HTTP/1.1");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_broadcast_redirect_cut_short_stays_retryable_and_a_read_is_just_refused() {
        let (url, server) = answer_with_length("302 Found", 5, "");
        let broadcast = loopback(url).broadcast("00").await;
        assert_eq!(request_line(server).await, "POST /tx HTTP/1.1");

        let (url, server) = answer_with_length("302 Found", 5, "");
        let read = loopback(url).tip_hash().await;
        assert_eq!(request_line(server).await, "GET /blocks/tip/hash HTTP/1.1");
        assert!(
            matches!(read, Err(SourceError::Http { status: 302, .. })),
            "{read:?}"
        );
        assert!(
            matches!(broadcast, Err(SourceError::Transport(_))),
            "{broadcast:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_broadcast_rejection_still_carries_its_reason() {
        let body = r#"sendrawtransaction RPC error: {"code":-27,"message":"txn-already-known"}"#;
        let (url, server) = answer_with_body("400 Bad Request", body);
        assert!(matches!(
            loopback(url).broadcast("00").await,
            Err(SourceError::BroadcastRejected {
                status: 400,
                reason: "already known",
                ..
            })
        ));
        assert_eq!(request_line(server).await, "POST /tx HTTP/1.1");

        let txid = Txid::from_byte_array([0xab; 32]);
        for status in ["200 OK", "202 Accepted"] {
            let (url, server) = answer_with_body(status, &txid.to_string());
            assert_eq!(loopback(url).broadcast("00").await, Ok(txid));
            assert_eq!(request_line(server).await, "POST /tx HTTP/1.1");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_block_list_is_asked_for_by_height_and_cut_to_what_we_want() {
        use std::io::Write;
        let (headers, rows) = block_list(12, 3);
        let body = serde_json::to_vec(&rows).unwrap();
        let (url, server) = answer_once(move |s| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&body).unwrap();
            body.len()
        });
        let got = loopback(url).headers_down_from(12, 4).await.unwrap();
        assert_eq!(got, headers[..4]);
        let (line, _) = tokio::task::spawn_blocking(move || server.join().unwrap())
            .await
            .unwrap();
        assert_eq!(line, "GET /blocks/12 HTTP/1.1");
    }

    const LIST_CHUNK: usize = 16 * 1024;

    fn oversized_list() -> (String, std::thread::JoinHandle<(String, usize)>) {
        use std::io::Write;
        answer_once(|s| {
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if s.write_all(head.as_bytes()).is_err() {
                return 0;
            }
            let chunk = vec![b' '; LIST_CHUNK];
            let size = format!("{LIST_CHUNK:x}\r\n");
            let mut sent = 0;
            while sent < 32 * 1024 * 1024 {
                let ok = s.write_all(size.as_bytes()).is_ok()
                    && s.write_all(&chunk).is_ok()
                    && s.write_all(b"\r\n").is_ok();
                if !ok {
                    break;
                }
                sent += LIST_CHUNK;
            }
            let _ = s.write_all(b"0\r\n\r\n");
            sent
        })
    }

    /// A list is a few kilobytes: a streamed answer stops being read soon
    /// after 256 KiB, far below the 8 MiB allowed for a block.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oversized_block_list_is_cut_off_at_its_own_limit() {
        let (url, server) = oversized_list();
        let source = loopback(url);
        let res = source.headers_down_from(12, 10).await;
        assert!(
            matches!(&res, Err(SourceError::Invalid(m)) if m.contains("too large")),
            "{res:?}"
        );
        let taken = source.body_bytes.load(Ordering::Relaxed) as usize;
        assert!(taken > MAX_BLOCKS_BODY, "took {taken} bytes");
        assert!(taken <= MAX_BLOCKS_BODY + LIST_CHUNK, "took {taken} bytes");
        drop(source);
        let (_, sent) = tokio::task::spawn_blocking(move || server.join().unwrap())
            .await
            .unwrap();
        assert!(sent < 32 * 1024 * 1024, "server sent {sent} bytes");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mempool_ids_are_asked_for_at_the_txids_path() {
        use std::io::Write;
        let ids = [
            Txid::from_byte_array([2; 32]),
            Txid::from_byte_array([1; 32]),
        ];
        let body = serde_json::to_vec(&ids.map(|id| id.to_string())).unwrap();
        let (url, server) = answer_once(move |s| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&body).unwrap();
            body.len()
        });
        let got = loopback(url).mempool_txids().await.unwrap();
        assert_eq!(got, ids);
        let (line, _) = tokio::task::spawn_blocking(move || server.join().unwrap())
            .await
            .unwrap();
        assert_eq!(line, "GET /mempool/txids HTTP/1.1");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_streamed_mempool_id_list_is_cut_off_at_256_kib() {
        let (url, server) = oversized_list();
        let source = loopback(url);
        let res = source.mempool_txids().await;
        assert!(matches!(
            res,
            Err(SourceError::Invalid(why)) if why.contains("too large")
        ));
        let taken = source.body_bytes.load(Ordering::Relaxed) as usize;
        let limit = 256 * 1024;
        assert!(taken > limit, "took {taken} bytes");
        assert!(taken <= limit + LIST_CHUNK, "took {taken} bytes");
        drop(source);
        let (_, sent) = tokio::task::spawn_blocking(move || server.join().unwrap())
            .await
            .unwrap();
        assert!(sent < 8 * 1024 * 1024, "server sent {sent} bytes");
    }

    #[tokio::test(start_paused = true)]
    async fn an_oversized_mempool_id_list_is_cut_off_at_its_own_limit() {
        // An empty list with trailing whitespace is valid even one byte over
        // the cap. Only the length check can reject the second response.
        let response = |len| {
            let mut body = b"[]".to_vec();
            body.resize(len, b' ');
            axum::http::Response::new(body).into()
        };
        let taken = AtomicU64::new(0);
        let read = |len| {
            read_body_counted(
                response(len),
                &taken,
                None,
                MAX_MEMPOOL_TXIDS_BODY,
                read_status,
                http_error,
            )
        };
        let limit = 256 * 1024;
        let bytes = read(limit).await.unwrap();
        assert!(parse_mempool_txids(&bytes).unwrap().is_empty());
        assert_eq!(taken.load(Ordering::Relaxed) as usize, limit);
        assert!(matches!(
            read(limit + 1).await,
            Err(SourceError::Invalid(why)) if why.contains("too large")
        ));
        assert_eq!(taken.load(Ordering::Relaxed) as usize, limit);
    }

    #[test]
    fn a_mempool_id_list_requires_distinct_64_digit_hex_strings() {
        use serde_json::json;
        let id = "ab".repeat(32);
        let other = "cd".repeat(32);
        let parse = |list| parse_mempool_txids(&serde_json::to_vec(&list).unwrap());
        assert_eq!(
            parse(json!([id, other])).unwrap(),
            [id.parse::<Txid>().unwrap(), other.parse::<Txid>().unwrap()]
        );
        for list in [
            json!({}),
            json!([id, id]),
            json!([id, id.to_ascii_uppercase()]),
            json!([id, "ab".repeat(31)]),
            json!([id, "ab".repeat(33)]),
            json!([id, "gg".repeat(32)]),
            json!([id, 42]),
            json!([id, null]),
        ] {
            assert!(matches!(parse(list), Err(SourceError::Invalid(_))));
        }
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

fn parse_mempool_txids(bytes: &[u8]) -> Result<Vec<Txid>, SourceError> {
    let invalid = || SourceError::Invalid("invalid mempool transaction list".into());
    let rows: Vec<String> = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let mut seen = std::collections::HashSet::new();
    rows.into_iter()
        .map(|row| {
            let id = row.parse::<Txid>().map_err(|_| invalid())?;
            if !seen.insert(id) {
                return Err(invalid());
            }
            Ok(id)
        })
        .collect()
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

/// One block in a `/blocks/{height}` list: the six header fields, plus the
/// hash and height the source gives it. Other fields are ignored.
#[derive(Deserialize)]
struct BlockJson {
    id: String,
    height: u32,
    /// The header's signed version, written as the same 32 bits unsigned.
    version: u32,
    previousblockhash: Option<String>,
    merkle_root: String,
    timestamp: u32,
    bits: u32,
    nonce: u32,
}

/// A `/blocks/{height}` list as headers rebuilt byte for byte, newest
/// first. The whole answer is refused unless it lists 1 to `max` blocks,
/// starts at `height`, goes down one height at a time, names no parent
/// only at height 0, and each rebuilt header hashes to its `id`. Whether
/// they link to our chain is for the caller to prove.
fn parse_blocks(bytes: &[u8], height: u32, max: usize) -> Result<Vec<(u32, Header)>, SourceError> {
    let invalid = |why: &str| SourceError::Invalid(format!("block list: {why}"));
    let rows: Vec<BlockJson> =
        serde_json::from_slice(bytes).map_err(|_| invalid("not a list of blocks"))?;
    if rows.is_empty() || rows.len() > max {
        return Err(invalid("wrong number of blocks"));
    }
    rows.into_iter()
        .enumerate()
        .map(|(k, b)| {
            if height.checked_sub(k as u32) != Some(b.height) {
                return Err(invalid("heights out of order"));
            }
            let prev_blockhash = match (b.previousblockhash, b.height) {
                (Some(prev), _) => parse(&prev, "previous block hash")?,
                (None, 0) => BlockHash::all_zeros(),
                (None, _) => return Err(invalid("a block names no parent")),
            };
            let header = Header {
                version: Version::from_consensus(b.version as i32),
                prev_blockhash,
                merkle_root: parse(&b.merkle_root, "merkle root")?,
                time: b.timestamp,
                bits: CompactTarget::from_consensus(b.bits),
                nonce: b.nonce,
            };
            if header.block_hash() != parse::<BlockHash>(&b.id, "block hash")? {
                return Err(invalid("a block doesn't hash to its id"));
            }
            Ok((b.height, header))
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

    async fn mempool_txids(&self) -> Result<Vec<Txid>, SourceError> {
        let bytes = self
            .get_bytes_up_to("/mempool/txids", None, MAX_MEMPOOL_TXIDS_BODY)
            .await?;
        parse_mempool_txids(&bytes)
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

    /// Esplora's `GET /blocks/{height}`: the source walks its best chain down
    /// from `height` by parent hash, so an honest list is contiguous. Never
    /// mempool's `/api/v1/blocks`, which can make its server index whole
    /// blocks.
    async fn headers_down_from(
        &self,
        height: u32,
        max: usize,
    ) -> Result<Vec<(u32, Header)>, SourceError> {
        let bytes = self
            .get_bytes_up_to(&format!("/blocks/{height}"), None, MAX_BLOCKS_BODY)
            .await?;
        let mut headers = parse_blocks(&bytes, height, MAX_BLOCKS_LISTED)?;
        headers.truncate(max);
        Ok(headers)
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
            MAX_BODY,
            broadcast_status,
            crate::node::broadcast_rejection,
        )
        .await?;
        let text = String::from_utf8_lossy(&bytes);
        parse(&text, "txid")
    }
}
