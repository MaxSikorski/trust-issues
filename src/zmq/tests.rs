use super::*;
use crate::{demo::fakes::*, rpc::process_body};
use bitcoin::consensus::serialize;
use serde_json::json;
use std::time::Duration;
use zeromq::{SocketRecv, SubSocket};

async fn fixture() -> (Arc<Node>, [Arc<FakeSource>; 2]) {
    let blocks = build_chain(0, 1);
    let sources = [
        FakeSource::honest("a", &blocks),
        FakeSource::honest("b", &blocks),
    ];
    let (node, clock) = started_node(&sources, &blocks).await;
    clock.advance(86400);
    (node, sources)
}

#[tokio::test]
async fn zmq_rpc_lists_only_enabled_topics() {
    let addr = "127.0.0.1:23332".parse().unwrap();
    for (block, tx) in [
        (None, None),
        (Some(addr), None),
        (None, Some(addr)),
        (Some(addr), Some(addr)),
    ] {
        let (node, _) = fixture().await;
        let (sender, _rx) = mpsc::channel(1);
        if block.is_some() || tx.is_some() {
            assert!(node.zmq.set(Publisher { block, tx, sender }).is_ok());
        }
        let (_, reply) = process_body(
            &node,
            br#"{"id":1,"method":"getzmqnotifications","params":[]}"#,
        )
        .await;
        let expected: Vec<_> = [("pubrawblock", block), ("pubrawtx", tx)]
            .into_iter()
            .filter_map(|(kind, addr)| {
                addr.map(|a| json!({"type":kind,"address":format!("tcp://{a}"),"hwm":1000}))
            })
            .collect();
        assert_eq!(reply["result"], json!(expected));
    }
}

#[tokio::test]
async fn zmq_full_queue_does_not_stall_chain_or_broadcast() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:23332".parse().unwrap());
    let (sender, mut rx) = mpsc::channel(1);
    assert!(
        node.zmq
            .set(Publisher {
                block: addr,
                tx: addr,
                sender
            })
            .is_ok()
    );
    let chain = build_chain(3, 1);
    for s in &sources {
        s.set_chain(&chain);
    }
    node.tick().await;
    node.broadcast(&tx_hex(&spend(&chain[1].txdata[0], 0, 4000, 7)))
        .await
        .unwrap();
    assert_eq!(node.with_chain(|c| c.tip_height()), 3);
    assert!(matches!(rx.try_recv(),Ok(Event::Block(h)) if h == chain[1].block_hash()));
}

async fn subscriber(socket: &mut PubSocket, endpoint: &str) -> SubSocket {
    let mut sub = SubSocket::new();
    sub.subscribe("rawblock").await.unwrap();
    sub.subscribe("rawtx").await.unwrap();
    sub.connect(endpoint).await.unwrap();
    // Confirm the subscription reached PUB before driving any chain events.
    tokio::time::timeout(Duration::from_secs(5), async {
        for topic in ["rawblock", "rawtx"] {
            let probe = format!("{topic}-ready");
            loop {
                socket.send(ZmqMessage::from(probe.clone())).await.unwrap();
                if let Ok(message) =
                    tokio::time::timeout(Duration::from_millis(20), sub.recv()).await
                    && message.unwrap().get(0).unwrap().as_ref() == probe.as_bytes()
                {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    sub
}

async fn next(sub: &mut SubSocket) -> ZmqMessage {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = sub.recv().await.unwrap();
            if msg.len() != 1
                || !matches!(
                    msg.get(0).unwrap().as_ref(),
                    b"rawblock-ready" | b"rawtx-ready"
                )
            {
                return msg;
            }
        }
    })
    .await
    .unwrap()
}

async fn expect(sub: &mut SubSocket, topic: &str, bytes: Vec<u8>, seq: u32) {
    let msg = next(sub).await;
    assert_eq!(msg.len(), 3);
    assert_eq!(msg.get(0).unwrap().as_ref(), topic.as_bytes());
    assert_eq!(msg.get(1).unwrap().as_ref(), bytes);
    assert_eq!(msg.get(2).unwrap().as_ref(), seq.to_le_bytes());
}

#[tokio::test]
async fn zmq_wire_follows_connections_reorgs_and_first_acceptance() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:0".parse().unwrap());
    let mut sockets = Sockets::bind(addr, addr).await.unwrap();
    assert_eq!(sockets.sockets.len(), 1);
    let endpoint = format!("tcp://{}", sockets.block.unwrap());
    let mut sub = subscriber(&mut sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();

    let mut chain = build_chain(2, 1);
    let tx = spend(&chain[1].txdata[0], 0, 4000, 7);
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    node.broadcast(&tx_hex(&tx)).await.unwrap();
    expect(&mut sub, "rawtx", serialize(&tx), 0).await;
    chain.push(mine(&chain[2].header, 3, vec![tx], 1, REGTEST_BITS));
    let forked = fork(&chain, 1, 3, 2);
    let mut block_seq = 0;
    let mut tx_seq = 1;
    for (blocks, first) in [(&chain, 1), (&forked, 2)] {
        if first == 2 {
            // Store the competing branch at equal work first. The last header
            // then connects the entire winning branch, including stored blocks.
            for s in &sources {
                s.set_chain(&blocks[..4]);
            }
            node.tick().await;
            assert_eq!(node.with_chain(|c| c.tip_hash()), chain[3].block_hash());
        }
        for s in &sources {
            s.set_chain(blocks);
        }
        node.tick().await;
        for b in &blocks[first..] {
            // bitcoind's order: the block's transactions, then the block.
            for tx in &b.txdata {
                expect(&mut sub, "rawtx", serialize(tx), tx_seq).await;
                tx_seq += 1;
            }
            expect(&mut sub, "rawblock", serialize(b), block_seq).await;
            block_seq += 1;
        }
    }
}

#[tokio::test]
async fn zmq_tampered_body_emits_neither_topic() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:0".parse().unwrap());
    let mut sockets = Sockets::bind(addr, addr).await.unwrap();
    let endpoint = format!("tcp://{}", sockets.tx.unwrap());
    let mut sub = subscriber(&mut sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();
    let chain = build_chain(1, 1);
    for s in &sources {
        s.set_chain(&chain);
        s.with(|s| s.tamper_blocks = true);
    }
    // A marker on the same queue fences the failed block fetch, even after quarantine.
    node.tick().await;
    let tx = spend(&chain[1].txdata[0], 0, 4000, 8);
    node.zmq.get().unwrap().accepted(&tx_hex(&tx).into());
    expect(&mut sub, "rawtx", serialize(&tx), 0).await;
    assert!(sources.iter().all(|s| s.with(|s| s.raw_block_calls > 0)));
}

#[tokio::test]
async fn zmq_separate_endpoints_work_without_a_subscriber() {
    let (node, sources) = fixture().await;
    let sockets = Sockets::bind(
        Some("127.0.0.1:0".parse().unwrap()),
        Some("[::1]:0".parse().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(sockets.sockets.len(), 2);
    sockets.start(&node).unwrap();
    let chain = build_chain(2, 1);
    for s in &sources {
        s.set_chain(&chain);
    }
    node.tick().await;
    node.broadcast(&tx_hex(&spend(&chain[1].txdata[0], 0, 4000, 7)))
        .await
        .unwrap();
    assert_eq!(node.with_chain(|c| c.tip_height()), 2);
}

#[tokio::test]
async fn zmq_a_long_catch_up_announces_only_the_newest_blocks_ending_at_the_tip() {
    let (node, sources) = fixture().await;
    let addr = Some("127.0.0.1:0".parse().unwrap());
    let mut sockets = Sockets::bind(addr, None).await.unwrap();
    let endpoint = format!("tcp://{}", sockets.block.unwrap());
    let mut sub = subscriber(&mut sockets.sockets[0], &endpoint).await;
    sockets.start(&node).unwrap();
    // 40 new blocks in one poll: only the newest 16 go out, in order, and the
    // last one is the tip (LND fetches the gap over RPC).
    let chain = build_chain(40, 1);
    for s in &sources {
        s.set_chain(&chain);
    }
    node.tick().await;
    let tip = node.with_chain(|c| c.tip_height()) as usize;
    assert_eq!(tip, 40);
    let first = tip + 1 - crate::zmq::MAX_CATCH_UP_BLOCKS as usize;
    for (seq, b) in chain[first..=tip].iter().enumerate() {
        expect(&mut sub, "rawblock", serialize(b), seq as u32).await;
    }
}
