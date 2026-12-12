#![cfg(feature = "server")]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use trust_issues::electrum::serve_connection;

const MIB: usize = 1024 * 1024;

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Pass pointers and layouts through to System unchanged. The counters
// never allocate. Default realloc counts both blocks while copying.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(live, Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
}

fn ping_with_objects(count: usize) -> Vec<u8> {
    let mut line = br#"{"jsonrpc":"2.0","id":1,"method":"server.ping","ignored":["#.to_vec();
    for i in 0..count {
        if i > 0 {
            line.push(b',');
        }
        line.extend_from_slice(br#"{"":0}"#);
    }
    line.extend_from_slice(b"]}");
    line
}

async fn measured_reply(client: &mut BufReader<DuplexStream>, line: &[u8]) -> (Value, usize) {
    // Both requests stay live in the baseline. The rise includes the server,
    // duplex buffering and the client's reply buffer and JSON parsing.
    let baseline = LIVE.load(Relaxed);
    PEAK.store(baseline, Relaxed);
    client.get_mut().write_all(line).await.unwrap();
    let mut reply = String::new();
    client.read_line(&mut reply).await.unwrap();
    let value = serde_json::from_str(&reply).unwrap();
    (value, PEAK.load(Relaxed) - baseline)
}

// Keep this the only test in the binary. The allocator is process-wide.
#[tokio::test(start_paused = true)]
async fn a_request_line_cannot_cost_more_than_16_mib_to_parse() {
    let blocks = [genesis()];
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let (node, _) = started_node(&sources, &blocks).await;
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(serve_connection(node, Ipv4Addr::LOCALHOST.into(), server));
    let mut client = BufReader::new(client);

    let mut refused = ping_with_objects(149_000);
    assert!((1_000_001..=MIB).contains(&refused.len()));
    refused.push(b'\n');
    // One outer object, three commas, one array, n objects and n - 1 commas.
    let mut accepted = ping_with_objects((8192 - 4) / 2);
    accepted.resize(MIB, b' ');
    accepted.push(b'\n');

    let (reply, rise) = measured_reply(&mut client, &refused).await;
    assert_eq!(
        reply,
        json!({
            "jsonrpc": "2.0", "id": null,
            "error": {"code": -32600, "message": "request too complex (limit 8192 values)"}
        })
    );
    assert!(rise < 4 * MIB, "refusal peak rose by {rise} bytes");

    let (reply, rise) = measured_reply(&mut client, &accepted).await;
    assert_eq!(reply, json!({"jsonrpc":"2.0","id":1,"result":null}));
    assert!(rise < 16 * MIB, "accepted peak rose by {rise} bytes");
}
