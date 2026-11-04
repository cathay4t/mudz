// SPDX-License-Identifier: Apache-2.0

//! Tests for the framed stream transports (RFC 7766 TCP and RFC 7858 DoT).
//!
//! * The framing decode (`read_frame`) is hermetic: it is generic over any
//!   `AsyncRead`, verified against an in-memory `tokio::io::duplex` pair and
//!   edge cases (zero length, EOF mid-body).
//! * The plain-TCP transport is exercised against local fake upstreams,
//!   including the peer-initiated idle close (RFC 7766 section 6.2.3) that must
//!   trigger a transparent reconnect instead of a transport teardown.
//! * `test_dot_upstream_end_to_end` is a real network exercise against the
//!   public Alidns DoT endpoint (`223.5.5.5:853`); it is `#[ignore]`d so `cargo
//!   test` stays hermetic. Run with `cargo test -- --ignored` when network
//!   access to port 853 is available.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::DnsResponseCode;

// --- framing decode -------------------------------------------------------

/// A round-trip: a correctly framed DNS message read back byte-for-byte.
#[tokio::test]
async fn test_read_frame_roundtrip() {
    let payload = DnsPacket::new_query("example.com", DnsType::A)
        .expect("query")
        .to_bytes();

    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);

    let (mut writer, mut reader) = tokio::io::duplex(1024);
    writer.write_all(&frame).await.expect("frame into duplex");

    let got = read_frame(&mut reader).await.expect("decode frame");
    assert_eq!(got, payload, "decoded frame must match the sent payload");
}

/// A zero byte length is not a valid RFC 7766/7858 frame and must be rejected.
#[tokio::test]
async fn test_read_frame_rejects_zero_length() {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer
        .write_all(&[0u8, 0u8])
        .await
        .expect("zero length into duplex");
    let got = read_frame(&mut reader).await.expect_err("zero length");
    assert_eq!(
        got.kind(),
        std::io::ErrorKind::InvalidData,
        "zero-length frames must fail as InvalidData"
    );
}

/// A frame whose 2-byte length promise exceeds the bytes actually written
/// surfaces as a read failure (the caller tears the transport down).
#[tokio::test]
async fn test_read_frame_eof_in_body() {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer
        .write_all(&[0u8, 16u8])
        .await
        .expect("length prefix into duplex");
    // Close the write end: the read half will get EOF after 0 body bytes.
    drop(writer);
    // read_exact expects 16 more bytes; only 0 will ever arrive, so it must
    // fail (not hang).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let got = tokio::time::timeout_at(deadline, read_frame(&mut reader))
        .await
        .expect("read_frame must not hang")
        .expect_err("mid-body EOF");
    assert!(matches!(
        got.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    ));
}

// --- plain DNS over TCP (hermetic) ----------------------------------------

/// A local RFC 7766 server: framed query in, framed reply out. Unlike the
/// DoT test this needs no certificate or network access, so the plain-TCP
/// transport is covered by the default test run.
#[tokio::test]
async fn test_tcp_upstream_end_to_end() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        loop {
            let mut prefix = [0u8; 2];
            if socket.read_exact(&mut prefix).await.is_err() {
                return;
            }
            let mut message = vec![0u8; u16::from_be_bytes(prefix) as usize];
            if socket.read_exact(&mut message).await.is_err() {
                return;
            }
            let Ok(query) = DnsPacket::parse(&message) else {
                return;
            };
            let question = &query.questions[0];
            let reply = DnsPacket::new_reply(
                query.header.id,
                DnsResponseCode::NoError,
                question.domain.clone(),
                question.kind,
                question.class,
                true,
            );
            let bytes = reply.to_bytes();
            if socket
                .write_all(&(bytes.len() as u16).to_be_bytes())
                .await
                .is_err()
                || socket.write_all(&bytes).await.is_err()
            {
                return;
            }
            socket.flush().await.ok();
        }
    });

    let name = format!("tcp://{server_addr}%lo");
    let transport =
        DnsTcpTransport::new_tcp(&name, server_addr, "test", Some("lo"))
            .await
            .expect("plain TCP connect through interface 'lo' must succeed");
    assert!(!transport.is_broken());

    let query = DnsPacket::new_query("example.com", DnsType::A).expect("query");
    let key = (
        "example.com".to_string(),
        DnsType::A,
        DnsClass::IN,
        query.header.id,
    );
    let rx = transport
        .send_query(&query.to_bytes(), &key)
        .await
        .expect("send over TCP");
    let resp = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("TCP reply must not hang")
        .expect("TCP reply must deliver");
    assert!(resp.header.qr, "response must have the QR bit set");
    assert_eq!(resp.header.rcode, DnsResponseCode::NoError);

    drop(transport);
    server.abort();
}

// --- reconnecting after a peer-initiated close -----------------------------

/// Serve exactly one framed DNS query on `socket` and return the framed
/// reply bytes, or `None` if the peer closed early or sent garbage.
async fn read_one_query_frame(
    socket: &mut tokio::net::TcpStream,
) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 2];
    socket.read_exact(&mut prefix).await.ok()?;
    let mut message = vec![0u8; u16::from_be_bytes(prefix) as usize];
    socket.read_exact(&mut message).await.ok()?;
    let query = DnsPacket::parse(&message).ok()?;
    let question = query.first_question()?;
    let reply = DnsPacket::new_reply(
        query.header.id,
        DnsResponseCode::NoError,
        question.domain.clone(),
        question.kind,
        question.class,
        true,
    );
    let bytes = reply.to_bytes();
    let mut frame = Vec::with_capacity(2 + bytes.len());
    frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(&bytes);
    Some(frame)
}

/// Send one query over `transport` and await its reply.
async fn send_query_and_receive(
    transport: &DnsTcpTransport,
    domain: &str,
) -> DnsPacket {
    let query = DnsPacket::new_query(domain, DnsType::A).expect("query");
    let key = (
        domain.to_string(),
        DnsType::A,
        DnsClass::IN,
        query.header.id,
    );
    let rx = transport
        .send_query(&query.to_bytes(), &key)
        .await
        .expect("send query");
    tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("upstream reply must not hang")
        .expect("upstream reply must deliver")
}

/// Wait until the transport's receive loop has exited (the peer closed).
async fn wait_for_recv_loop_exit(transport: &DnsTcpTransport) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        {
            let connection = transport.connection.lock().await;
            if connection.recv_task.is_finished() {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the receive loop did not observe the peer close"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A peer may close an idle connection at any time (RFC 7766 section
/// 6.2.3). That is a normal close, not a transport failure: the transport
/// must stay live and the next query must reconnect transparently instead
/// of letting the group evict and rebuild the transport.
#[tokio::test]
async fn test_tcp_reconnects_after_idle_peer_close() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            // Answer one query, then close the connection cleanly at the
            // end of the iteration, as a server does with an idle one.
            let Some(frame) = read_one_query_frame(&mut socket).await else {
                return;
            };
            if socket.write_all(&frame).await.is_err() {
                return;
            }
            socket.flush().await.ok();
        }
    });

    let name = format!("tcp://{server_addr}");
    let transport = DnsTcpTransport::new_tcp(&name, server_addr, "test", None)
        .await
        .expect("plain TCP connect must succeed");

    let first = send_query_and_receive(&transport, "first.example").await;
    assert_eq!(first.header.rcode, DnsResponseCode::NoError);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // The server's FIN is read as a clean EOF with no waiter registered:
    // the transport must stay usable, not be marked broken.
    wait_for_recv_loop_exit(&transport).await;
    assert!(
        !transport.is_broken(),
        "an idle peer close must not mark the transport broken"
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "the transport must not reconnect before the next query"
    );

    let second = send_query_and_receive(&transport, "second.example").await;
    assert_eq!(second.header.rcode, DnsResponseCode::NoError);
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "the next query must reconnect after the idle close"
    );
    assert!(!transport.is_broken());

    drop(transport);
    server.abort();
}

/// Interface binding must work on an IPv6 loopback upstream too.
#[tokio::test]
async fn test_tcp_upstream_ipv6_interface() {
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let name = format!("tcp://{server_addr}%lo");
    let transport =
        DnsTcpTransport::new_tcp(&name, server_addr, "test", Some("lo"))
            .await
            .expect("IPv6 TCP connect through interface 'lo' must succeed");
    assert!(!transport.is_broken());

    drop(transport);
    server.abort();
}

/// A close while a query is in flight loses that response: the transport
/// must be marked broken so the group recreates it, and the waiter must
/// fail immediately instead of waiting for the full query timeout.
#[tokio::test]
async fn test_tcp_close_with_in_flight_query_marks_broken() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        // Read the query, then close without ever replying.
        let mut prefix = [0u8; 2];
        socket.read_exact(&mut prefix).await.ok();
        let mut message = vec![0u8; u16::from_be_bytes(prefix) as usize];
        socket.read_exact(&mut message).await.ok();
        drop(socket);
    });

    let name = format!("tcp://{server_addr}");
    let transport = DnsTcpTransport::new_tcp(&name, server_addr, "test", None)
        .await
        .expect("plain TCP connect must succeed");
    let query = DnsPacket::new_query("example.com", DnsType::A).expect("query");
    let key = (
        "example.com".to_string(),
        DnsType::A,
        DnsClass::IN,
        query.header.id,
    );
    let rx = transport
        .send_query(&query.to_bytes(), &key)
        .await
        .expect("write must succeed before the peer closes");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let result = tokio::time::timeout_at(deadline, rx)
        .await
        .expect("the waiter must fail fast, not wait for the query timeout");
    assert!(
        result.is_err(),
        "the reply channel must close when the peer drops the query"
    );
    assert!(
        transport.is_broken(),
        "a close with queries in flight must mark the transport broken"
    );

    server.await.ok();
}

/// When the reconnect itself fails (nothing listens any more), the
/// transport must be marked broken so the group replaces it after the
/// cooldown instead of every later query retrying a dead stream.
#[tokio::test]
async fn test_tcp_failed_reconnect_marks_broken() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let frame = read_one_query_frame(&mut socket).await.expect("query");
        socket.write_all(&frame).await.ok();
        socket.flush().await.ok();
        drop(socket);
        // Refuse every later reconnect.
        drop(listener);
    });

    let name = format!("tcp://{server_addr}");
    let transport = DnsTcpTransport::new_tcp(&name, server_addr, "test", None)
        .await
        .expect("plain TCP connect must succeed");
    let first = send_query_and_receive(&transport, "first.example").await;
    assert_eq!(first.header.rcode, DnsResponseCode::NoError);
    wait_for_recv_loop_exit(&transport).await;
    assert!(!transport.is_broken());

    let query =
        DnsPacket::new_query("second.example", DnsType::A).expect("query");
    let key = (
        "second.example".to_string(),
        DnsType::A,
        DnsClass::IN,
        query.header.id,
    );
    let err = transport
        .send_query(&query.to_bytes(), &key)
        .await
        .expect_err("the reconnect must fail once the listener is gone");
    assert!(
        err.to_string().contains("reconnect"),
        "unexpected error: {err}"
    );
    assert!(
        transport.is_broken(),
        "a failed reconnect must mark the transport broken for recreation"
    );

    server.await.ok();
}

// --- end-to-end over a real DoT server (network-required) ------------------

/// Exercise the transport end-to-end against Alidns's public DoT endpoint
/// (223.5.5.5:853), mirroring `dig @223.5.5.5 bing.com +tls`. Requires a
/// working network to that host and an Alidns cert that webpki-roots trusts.
///
/// `#[ignore]`d so the default `cargo test` stays hermetic; run only when
/// the environment has such access (e.g. on a corporate/dev machine):
///   cargo test -- --ignored test_dot_upstream_end_to_end
///
/// The test is written against the crate-internal `DnsDotTransport` API
/// (unlike `client::DnsUdpClient`, which has no TLS) to keep it in the same
/// module as `DnsDotTransport` without exposing it in the public API.
#[tokio::test]
#[ignore = "requires outbound connectivity to 223.5.5.5:853 and a trusted cert"]
async fn test_dot_upstream_end_to_end() {
    let dot_addr: SocketAddr = "223.5.5.5:853".parse().expect("literal");
    let transport = DnsDotTransport::new_dot(
        "tls://223.5.5.5",
        dot_addr,
        "223.5.5.5",
        "test",
        None,
    )
    .await
    .expect("DoT probe to 223.5.5.5 must succeed (TLS handshake)");
    assert!(
        !transport.is_broken(),
        "a freshly established DoT transport must be live"
    );

    let query = DnsPacket::new_query("bing.com", DnsType::A).expect("query");
    let key = (
        "bing.com".to_string(),
        DnsType::A,
        DnsClass::IN,
        query.header.id,
    );
    let rx = transport
        .send_query(&query.to_bytes(), &key)
        .await
        .expect("send over DoT");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let resp = tokio::time::timeout_at(deadline, rx)
        .await
        .expect("upstream reply must not hang")
        .expect("upstream reply must deliver");
    assert!(resp.header.qr, "response must have the QR bit set");
    assert_eq!(
        resp.header.rcode,
        DnsResponseCode::NoError,
        "Alidns should answer bing.com A with NoError"
    );
    assert!(
        !resp.answers.is_empty(),
        "bing.com should resolve to at least one A record"
    );
}
