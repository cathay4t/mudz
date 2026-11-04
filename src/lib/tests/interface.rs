// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for upstream interface binding.
//!
//! Each test starts a fake UDP upstream on loopback, points the embedded
//! server at `udp://<upstream>%lo`, and checks that a client query is
//! resolved through that interface.

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use mudz::{
    DnsClass, DnsPacket, DnsResourceRecord, DnsResponseCode, DnsType,
    MudzConfig, MudzFallbackConfig, MudzMainConfig, MudzServer,
};
use tokio::net::UdpSocket;

const DOMAIN: &str = "interface.example";
const ANSWER: [u8; 4] = [10, 20, 30, 40];
const ANSWER_STR: &str = "10.20.30.40";
const QUERY_BUDGET: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ipv4_upstream_interface_binding() {
    run_interface_test("127.0.0.1:53570", "127.0.0.1:0", |addr| {
        format!("udp://{addr}%lo")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ipv6_upstream_interface_binding() {
    run_interface_test("127.0.0.1:53571", "[::1]:0", |addr| {
        format!("udp://{addr}%lo")
    })
    .await;
}

async fn run_interface_test(
    server_bind: &str,
    upstream_bind: &str,
    upstream_endpoint: impl Fn(SocketAddr) -> String,
) {
    let (upstream_addr, upstream_task) =
        spawn_fake_upstream(upstream_bind).await;
    let mut config = MudzConfig::default();
    config.main = MudzMainConfig::new(
        server_bind.to_string(),
        None,
        64,
        "error".to_string(),
        true,
    );
    config.fallback =
        MudzFallbackConfig::new(vec![upstream_endpoint(upstream_addr)], false);

    let server = MudzServer::new(config)
        .await
        .expect("create server with an interface-bound upstream");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run_with_shutdown(async move {
        let _ = rx.await;
    }));

    assert_eq!(
        query_a(server_bind).await.as_deref(),
        Some(ANSWER_STR),
        "query through the interface-bound upstream"
    );

    tx.send(()).expect("send shutdown signal");
    task.await
        .expect("join server task")
        .expect("server shutdown failed");
    upstream_task.abort();
}

async fn spawn_fake_upstream(
    bind: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind(bind).await.expect("bind fake upstream");
    let addr = socket.local_addr().expect("fake upstream address");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Ok(query) = DnsPacket::parse(&buf[..len]) else {
                continue;
            };
            let Some(question) = query.first_question() else {
                continue;
            };
            let mut reply = DnsPacket::new_reply(
                query.header.id,
                DnsResponseCode::NoError,
                question.domain.clone(),
                question.kind,
                question.class,
                query.header.rd,
            );
            reply.answers.push(DnsResourceRecord::new(
                question.domain.clone(),
                DnsType::A,
                DnsClass::IN,
                60,
                ANSWER.to_vec(),
            ));
            reply.header.ancount = 1;
            let _ = socket.send_to(&reply.to_bytes(), peer).await;
        }
    });
    (addr, task)
}

async fn query_a(server: &str) -> Option<String> {
    let server: SocketAddr = server.parse().expect("server address");
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind query socket");
    socket.connect(server).await.expect("connect query socket");
    let query = DnsPacket::new_query(DOMAIN, DnsType::A).expect("build query");
    let bytes = query.to_bytes();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + QUERY_BUDGET;
    loop {
        socket.send(&bytes).await.expect("send query");
        if let Ok(Ok(len)) = tokio::time::timeout(
            Duration::from_millis(200),
            socket.recv(&mut buf),
        )
        .await
            && let Ok(packet) = DnsPacket::parse(&buf[..len])
            && packet.header.id == query.header.id
            && packet.header.qr
        {
            return packet
                .answers
                .iter()
                .find(|record| record.kind == DnsType::A)
                .and_then(|record| {
                    <[u8; 4]>::try_from(record.rdata.as_slice()).ok()
                })
                .map(|octets| Ipv4Addr::from(octets).to_string());
        }
        assert!(
            Instant::now() <= deadline,
            "no reply from {server} within {QUERY_BUDGET:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
