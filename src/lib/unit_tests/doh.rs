// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
};

use super::*;
use crate::DnsType;

#[tokio::test]
async fn test_pinned_connector_rejects_unknown_hostname() {
    let mut connector = PinnedTcpConnector::new(Arc::new(
        BootstrapResolvCache::new(HashMap::new()),
    ));
    let uri = Uri::from_static("https://unknown.test/dns-query");

    let err = connector
        .call(uri)
        .await
        .expect_err("hostname outside the pinned registry must not connect");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[tokio::test]
async fn test_pinned_connector_uses_pinned_ip_and_uri_port() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut store = HashMap::new();
    store.insert(
        "doh.test".to_string(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let mut connector =
        PinnedTcpConnector::new(Arc::new(BootstrapResolvCache::new(store)));
    // Mixed-case hostname and non-default port: the connector must match the
    // pinned entry case-insensitively and connect to the port from the URI.
    let uri = format!("https://DoH.test:{port}/dns-query")
        .parse::<Uri>()
        .unwrap();

    let (accepted, connected) =
        tokio::join!(listener.accept(), connector.call(uri));
    let (_stream, peer) = accepted.expect("pinned connector must connect");
    connected.expect("pinned connector must return the TCP stream");
    assert!(peer.ip().is_loopback());
}

const DOH_PROXY_HOST: &str = "dns.alidns.com";

struct BlackholeProxy {
    port: u16,
    blackhole: tokio::sync::watch::Sender<bool>,
}

impl BlackholeProxy {
    fn url(&self, hostname: &str) -> String {
        format!("https://{hostname}:{}/dns-query", self.port)
    }
}

/// Resolve the real DoH endpoint and start a TCP passthrough proxy on
/// loopback.
///
/// Connections opened before [`BlackholeProxy::blackhole`] is signalled stop
/// forwarding data but stay open, emulating a pooled connection that became
/// half-open after suspend or a network change. Connections opened afterwards
/// are relayed normally.
async fn spawn_blackhole_proxy(hostname: &str) -> BlackholeProxy {
    let targets: Vec<SocketAddr> =
        tokio::net::lookup_host((hostname, DOH_HTTPS_PORT))
            .await
            .expect("resolve DoH endpoint for the test proxy")
            .collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test proxy");
    let port = listener.local_addr().unwrap().port();
    let (blackhole, blackhole_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            let Some(upstream) = connect_any(&targets).await else {
                continue;
            };
            if *blackhole_rx.borrow() {
                tokio::spawn(relay(client, upstream));
            } else {
                tokio::spawn(relay_until_blackholed(
                    client,
                    upstream,
                    blackhole_rx.clone(),
                ));
            }
        }
    });
    BlackholeProxy { port, blackhole }
}

async fn connect_any(targets: &[SocketAddr]) -> Option<TcpStream> {
    for target in targets {
        if let Ok(stream) = TcpStream::connect(target).await {
            return Some(stream);
        }
    }
    None
}

async fn relay(mut client: TcpStream, mut upstream: TcpStream) {
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

async fn relay_until_blackholed(
    mut client: TcpStream,
    mut upstream: TcpStream,
    mut blackhole: tokio::sync::watch::Receiver<bool>,
) {
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
        _ = blackhole.changed() => {
            // Keep the sockets owned and open without reading or writing:
            // the client sees an ESTABLISHED connection that silently
            // swallows requests, like a stale pooled connection whose NAT
            // mapping disappeared during suspend.
            let _held = (client, upstream);
            std::future::pending::<()>().await;
        }
    }
}

/// Regression test for the DoH client wedging after suspend: a request that
/// lands on a blackholed pooled connection must be retried on a fresh
/// connection instead of failing until the daemon is restarted.
#[tokio::test]
async fn test_doh_client_recovers_from_blackholed_connection() {
    // The proxy relays TLS transparently, so the certificate is still the
    // real endpoint's and webpki validation stays enabled.
    let proxy = spawn_blackhole_proxy(DOH_PROXY_HOST).await;
    let mut store = HashMap::new();
    store.insert(
        DOH_PROXY_HOST.to_string(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let client = DohClient::new(
        &proxy.url(DOH_PROXY_HOST),
        Arc::new(BootstrapResolvCache::new(store)),
        DohOptions::default(),
    )
    .expect("create DoH client");

    let query = DnsPacket::new_query("i.root-servers.net", DnsType::A)
        .expect("build query");
    let first = client
        .request(&query)
        .await
        .expect("first DoH request must succeed through the proxy");
    assert!(
        !first.answers.is_empty(),
        "first reply must carry an answer"
    );

    proxy
        .blackhole
        .send(true)
        .expect("signal the proxy to blackhole the pooled connection");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = std::time::Instant::now();
    let second = client.request(&query).await.expect(
        "a request over the blackholed pooled connection must recover on a \
         fresh connection",
    );
    assert!(
        !second.answers.is_empty(),
        "recovered reply must carry an answer"
    );
    assert!(
        started.elapsed() < DEFAULT_TIMEOUT_SEC,
        "recovery must stay within the DoH timeout budget, took {:?}",
        started.elapsed()
    );
}

#[test]
fn test_doh_transport_error_classification() {
    for kind in [ErrorKind::Timeout, ErrorKind::Bug] {
        assert!(
            is_transport_error(&MudzError::new(
                kind.clone(),
                "transport failure"
            )),
            "{kind} must count as a transport failure"
        );
    }
    for kind in [
        ErrorKind::InvalidPacket,
        ErrorKind::Rejected,
        ErrorKind::InvalidConfig,
        ErrorKind::InvalidArgument,
    ] {
        assert!(
            !is_transport_error(&MudzError::new(
                kind.clone(),
                "protocol failure"
            )),
            "{kind} must not count as a transport failure"
        );
    }
}

#[test]
fn test_doh_http_status_classification() {
    let retryable = |status: hyper::StatusCode| {
        DohAttemptError::http(status, None).retryable
    };
    assert!(retryable(hyper::StatusCode::TOO_MANY_REQUESTS));
    assert!(retryable(hyper::StatusCode::INTERNAL_SERVER_ERROR));
    assert!(retryable(hyper::StatusCode::SERVICE_UNAVAILABLE));
    assert!(!retryable(hyper::StatusCode::NOT_ACCEPTABLE));
    assert!(!retryable(hyper::StatusCode::UNSUPPORTED_MEDIA_TYPE));
    assert!(!retryable(hyper::StatusCode::BAD_REQUEST));
    // 401 is permanent today (no credentials to refresh). Once
    // authentication lands it becomes the one status worth a single
    // same-server retry — but not before.
    assert!(!retryable(hyper::StatusCode::UNAUTHORIZED));
}

#[test]
fn test_doh_http_status_error_kinds() {
    let kind = |status: hyper::StatusCode| {
        DohAttemptError::http(status, None).error.kind
    };
    // Transient failures share the `Timeout` identity and stay retryable.
    assert_eq!(
        kind(hyper::StatusCode::TOO_MANY_REQUESTS),
        ErrorKind::Timeout
    );
    assert_eq!(
        kind(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        ErrorKind::Timeout
    );
    assert_eq!(
        kind(hyper::StatusCode::SERVICE_UNAVAILABLE),
        ErrorKind::Timeout
    );
    // Permanent refusals carry their own identity — a 401 is a server
    // refusing a valid request, not a malformed DNS message — and are
    // distinctly *not* `InvalidPacket`.
    let statuses = [
        hyper::StatusCode::UNAUTHORIZED,           // 401
        hyper::StatusCode::FORBIDDEN,              // 403
        hyper::StatusCode::NOT_FOUND,              // 404
        hyper::StatusCode::NOT_ACCEPTABLE,         // 406
        hyper::StatusCode::UNSUPPORTED_MEDIA_TYPE, // 415
    ];
    for status in statuses {
        assert_eq!(kind(status), ErrorKind::Rejected, "status {status}");
        assert_ne!(kind(status), ErrorKind::InvalidPacket, "status {status}");
    }
}

#[test]
fn test_doh_retry_after_parsing() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(header::RETRY_AFTER, "7".parse().unwrap());
    assert_eq!(parse_retry_after(&headers), Some(Duration::from_secs(7)));

    headers.insert(header::RETRY_AFTER, "not-a-number".parse().unwrap());
    assert_eq!(parse_retry_after(&headers), None);
}

#[test]
fn test_doh_retry_after_http_date() {
    let mut headers = hyper::HeaderMap::new();

    let future = SystemTime::now() + Duration::from_secs(30);
    headers.insert(
        header::RETRY_AFTER,
        httpdate::fmt_http_date(future).parse().unwrap(),
    );
    let delay = parse_retry_after(&headers).expect("HTTP-date must parse");
    assert!(
        (Duration::from_secs(20)..=Duration::from_secs(30)).contains(&delay),
        "unexpected Retry-After delay: {delay:?}"
    );

    // A date in the past means "retry now", not "ignore the header". All
    // three HTTP-date formats are accepted.
    for date in [
        "Sun, 06 Nov 1994 08:49:37 GMT",  // IMF-fixdate
        "Sunday, 06-Nov-94 08:49:37 GMT", // obsolete RFC 850
        "Sun Nov  6 08:49:37 1994",       // ANSI C asctime
    ] {
        headers.insert(header::RETRY_AFTER, date.parse().unwrap());
        assert_eq!(
            parse_retry_after(&headers),
            Some(Duration::ZERO),
            "date {date} must be accepted"
        );
    }

    headers.insert(
        header::RETRY_AFTER,
        "Sun, 31 Feb 2030 00:00:00 GMT".parse().unwrap(),
    );
    assert_eq!(parse_retry_after(&headers), None);
}

#[test]
fn test_doh_address_rotation_wraps() {
    assert_eq!(rotated_address_index(0, 0, 3), 0);
    assert_eq!(rotated_address_index(2, 1, 3), 0);
    assert_eq!(rotated_address_index(usize::MAX, 1, 3), 0);
}
