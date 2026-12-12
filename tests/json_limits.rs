//! Hostile JSON from the network must be refused, never crash the node.
//!
//! RUSTSEC-2026-0650: before serde_json 1.0.157, nesting hidden inside
//! "$serde_json::private::RawValue" strings skipped the depth limit of 128 and
//! could overflow the stack while parsing a `serde_json::Value`. The Electrum
//! port parses requests into a `Value` and has no login, so anyone
//! on the network could have crashed Trust Issues with one line.

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use trust_issues::electrum::serve_connection;
use trust_issues::node::Node;

/// The advisory's payload, with as many layers as fit in one Electrum line.
fn nested_raw_value(max_len: usize) -> String {
    let mut nested = "1".to_string();
    loop {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        let next = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        if next.len() > max_len {
            return nested;
        }
        nested = next;
    }
}

async fn one_exchange(node: Arc<Node>, line: &str) -> Option<Value> {
    let (client, server) = tokio::io::duplex(1 << 20);
    tokio::spawn(serve_connection(node, Ipv4Addr::LOCALHOST.into(), server));
    let mut client = BufReader::new(client);
    client.get_mut().write_all(line.as_bytes()).await.unwrap();
    client.get_mut().write_all(b"\n").await.unwrap();
    let mut reply = String::new();
    let n = tokio::time::timeout(Duration::from_secs(65), client.read_line(&mut reply))
        .await
        .expect("an answer or a closed connection, not a hang")
        .unwrap();
    (n != 0).then(|| serde_json::from_str(&reply).unwrap())
}

#[tokio::test]
async fn a_raw_value_nesting_bomb_on_the_electrum_port_is_refused() {
    let blocks = build_chain(3, 1);
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let (node, _) = started_node(&sources, &blocks).await;

    // Exercise the parser above the old 512 KiB cap and below the new 1 MiB cap.
    let bomb = nested_raw_value(1000 * 1024);
    let request = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"server.ping","params":[{bomb}]}}"#);
    assert!(
        request.len() > 512 * 1024,
        "the bomb must exceed the old cap"
    );
    assert!(request.len() < 1_048_576, "the bomb must reach the parser");
    // A ping would succeed if the parser accepted these params.
    let reply = one_exchange(node.clone(), &request)
        .await
        .expect("an error reply to the bomb");
    assert_eq!(
        reply,
        json!({
            "jsonrpc": "2.0", "id": null,
            "error": {"code": -32700, "message": "parse error"}
        })
    );

    // The node is still alive and answering.
    let hello =
        json!({"jsonrpc":"2.0","id":2,"method":"server.version","params":["json-limits","1.4"]});
    let reply = one_exchange(node, &hello.to_string())
        .await
        .expect("a reply");
    assert!(
        reply.get("result").is_some(),
        "the node must still answer: {reply}"
    );
}
