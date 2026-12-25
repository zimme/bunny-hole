#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::http_bridge::{HttpLimits, HttpRoute, OriginScheme, bridge_http1};
use carrothole::quic::cancel_pair;
use carrothole::stream::ReliableStream;
use carrothole::transport::CloseReason;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Mutex;

struct TestStream(DuplexStream);

impl AsyncRead for TestStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ReliableStream for TestStream {
    fn reset(&mut self, _reason: CloseReason) {}
}

fn route() -> HttpRoute {
    HttpRoute::new("api.example.test", OriginScheme::Http, "127.0.0.1", 8080).unwrap()
}

#[tokio::test]
async fn streams_sse_and_preserves_application_headers_while_stripping_spoofing() {
    let (viewer, tunnel) = tokio::io::duplex(16 * 1024);
    let (origin_io, mut origin_peer) = tokio::io::duplex(16 * 1024);
    let origin_slot = Arc::new(Mutex::new(Some(origin_io)));
    let connect_slot = origin_slot.clone();
    let (trigger, token) = cancel_pair();
    let bridge = tokio::spawn(bridge_http1(
        TestStream(tunnel),
        route(),
        move |_origin| {
            let slot = connect_slot.clone();
            async move {
                slot.lock()
                    .await
                    .take()
                    .ok_or_else(|| io::Error::other("already used"))
            }
        },
        HttpLimits::default(),
        token,
    ));

    let (release, wait) = tokio::sync::oneshot::channel();
    let origin = tokio::spawn(async move {
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = origin_peer.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "origin closed before request headers");
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        origin_peer.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nConnection: x-hidden\r\nX-Hidden: secret\r\nTransfer-Encoding: chunked\r\n\r\nB\r\ndata: one\n\n\r\n",
        ).await.unwrap();
        wait.await.unwrap();
        origin_peer.write_all(b"0\r\n\r\n").await.unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });

    let mut viewer = viewer;
    viewer.write_all(
        b"GET /events HTTP/1.1\r\nHost: api.example.test:443\r\nConnection: x-drop, keep-alive\r\nX-Drop: no\r\nX-Carrothole-Token: secret\r\nX-Forwarded-Host: evil.test\r\nForwarded: for=attacker\r\nAuthorization: Bearer app\r\nCookie: sid=app\r\n\r\n",
    ).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !response.windows(11).any(|w| w == b"data: one\n\n") {
            assert_ne!(viewer.read_buf(&mut response).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), viewer.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let forwarded = origin.await.unwrap().to_ascii_lowercase();
    let response = String::from_utf8_lossy(&response).to_ascii_lowercase();

    assert!(forwarded.contains("host: 127.0.0.1:8080"));
    assert!(forwarded.contains("authorization: bearer app"));
    assert!(forwarded.contains("cookie: sid=app"));
    assert!(forwarded.contains("x-forwarded-host: api.example.test"));
    assert!(forwarded.contains("x-forwarded-proto: https"));
    assert!(!forwarded.contains("x-drop:"));
    assert!(!forwarded.contains("x-carrothole-token:"));
    assert!(!forwarded.contains("evil.test"));
    assert!(!forwarded.contains("for=attacker"));
    assert!(response.contains("content-type: text/event-stream"));
    assert_eq!(response.matches("set-cookie:").count(), 2);
    assert!(response.contains("data: one\n\n"));
    assert!(!response.contains("x-hidden:"));
    assert!(response.contains("cache-control: no-store"));
    drop(trigger);
    assert!(bridge.await.unwrap().is_ok());
}

#[tokio::test]
async fn malformed_or_mismatched_host_authorities_fail_before_origin_connect() {
    for (host, status) in [
        ("api.example.test.attacker", "421"),
        ("user@api.example.test", "400"),
        ("api.example.test:65536", "400"),
        ("api.example.test:invalid", "400"),
        ("api.example.test:0443", "421"),
    ] {
        let (viewer, tunnel) = tokio::io::duplex(4096);
        let (trigger, token) = cancel_pair();
        let connects = Arc::new(AtomicUsize::new(0));
        let count = connects.clone();
        let bridge = tokio::spawn(bridge_http1(
            TestStream(tunnel),
            route(),
            move |_origin| {
                count.fetch_add(1, Ordering::SeqCst);
                async { Err::<DuplexStream, _>(io::Error::other("must not connect")) }
            },
            HttpLimits::default(),
            token,
        ));
        let mut viewer = viewer;
        viewer
            .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), viewer.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&response).starts_with(&format!("HTTP/1.1 {status}")));
        assert_eq!(connects.load(Ordering::SeqCst), 0);
        drop(trigger);
        assert!(bridge.await.unwrap().is_ok());
    }
}

#[tokio::test]
async fn forbidden_method_does_not_open_an_origin() {
    let (viewer, tunnel) = tokio::io::duplex(4096);
    let (trigger, token) = cancel_pair();
    let connects = Arc::new(AtomicUsize::new(0));
    let count = connects.clone();
    let bridge = tokio::spawn(bridge_http1(
        TestStream(tunnel),
        route(),
        move |_origin| {
            count.fetch_add(1, Ordering::SeqCst);
            async { Err::<DuplexStream, _>(io::Error::other("must not connect")) }
        },
        HttpLimits::default(),
        token,
    ));
    let mut viewer = viewer;
    viewer
        .write_all(b"TRACE / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), viewer.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 405"));
    assert_eq!(connects.load(Ordering::SeqCst), 0);
    drop(trigger);
    assert!(bridge.await.unwrap().is_ok());
}

#[tokio::test]
async fn header_count_over_the_limit_fails_before_origin_connect() {
    let (viewer, tunnel) = tokio::io::duplex(16 * 1024);
    let (trigger, token) = cancel_pair();
    let connects = Arc::new(AtomicUsize::new(0));
    let count = connects.clone();
    let bridge = tokio::spawn(bridge_http1(
        TestStream(tunnel),
        route(),
        move |_origin| {
            count.fetch_add(1, Ordering::SeqCst);
            async { Err::<DuplexStream, _>(io::Error::other("must not connect")) }
        },
        HttpLimits::default(),
        token,
    ));
    let mut viewer = viewer;
    let mut request = String::from("GET / HTTP/1.1\r\nHost: api.example.test\r\n");
    for index in 0..100 {
        request.push_str(&format!("X-Test-{index}: a\r\n"));
    }
    request.push_str("\r\n");
    viewer.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), viewer.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 431"));
    assert_eq!(connects.load(Ordering::SeqCst), 0);
    drop(trigger);
    assert!(matches!(
        bridge.await.unwrap(),
        Err(carrothole::http_bridge::HttpError::Protocol)
    ));
}

#[tokio::test]
async fn oversized_declared_response_is_rejected_before_forwarding() {
    let (viewer, tunnel) = tokio::io::duplex(4096);
    let (origin_io, mut origin_peer) = tokio::io::duplex(4096);
    let origin_slot = Arc::new(Mutex::new(Some(origin_io)));
    let connect_slot = origin_slot.clone();
    let (trigger, token) = cancel_pair();
    let bridge = tokio::spawn(bridge_http1(
        TestStream(tunnel),
        route(),
        move |_origin| {
            let slot = connect_slot.clone();
            async move {
                slot.lock()
                    .await
                    .take()
                    .ok_or_else(|| io::Error::other("already used"))
            }
        },
        HttpLimits {
            body_bytes: 4,
            idle_timeout: Duration::from_secs(1),
        },
        token,
    ));
    let origin = tokio::spawn(async move {
        let mut request = Vec::new();
        let mut buf = [0; 512];
        loop {
            let n = origin_peer.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        origin_peer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")
            .await
            .unwrap();
    });
    let mut viewer = viewer;
    viewer
        .write_all(b"GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), viewer.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 502 "));
    assert!(response.ends_with(b"\r\n\r\n"));
    origin.await.unwrap();
    assert!(bridge.await.unwrap().is_ok());
    drop(trigger);
}

const WS_REQUEST: &str = "GET /socket HTTP/1.1\r\nHost: api.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\nX-Carrothole-Route: fake\r\n\r\n";
const WS_ACCEPT: &str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: chat\r\n\r\n";

async fn headers_only(io: &mut DuplexStream) -> String {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut bytes = vec![];
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(io.read_u8().await.unwrap());
            assert!(bytes.len() < 16384);
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn websocket_requires_an_explicit_route_and_valid_nonce() {
    for (enabled, request, status) in [
        (false, WS_REQUEST.to_string(), "405"),
        (
            true,
            WS_REQUEST.replace("dGhlIHNhbXBsZSBub25jZQ==", "AAAA"),
            "400",
        ),
        (
            true,
            WS_REQUEST.replace("Upgrade: websocket", "Upgrade: arbitrary"),
            "400",
        ),
        (
            true,
            WS_REQUEST.replace("Connection: Upgrade", "Connection: Upgrade, Authorization"),
            "400",
        ),
    ] {
        let (mut viewer, tunnel) = tokio::io::duplex(8192);
        let (_trigger, token) = cancel_pair();
        let task = tokio::spawn(bridge_http1(
            TestStream(tunnel),
            route().with_websocket(enabled),
            |_| async {
                panic!("invalid upgrade reached origin");
                #[allow(unreachable_code)]
                Ok::<DuplexStream, io::Error>(unreachable!())
            },
            HttpLimits::default(),
            token,
        ));
        viewer.write_all(request.as_bytes()).await.unwrap();
        assert!(
            headers_only(&mut viewer)
                .await
                .starts_with(&format!("HTTP/1.1 {status}"))
        );
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn websocket_authenticates_the_upgrade_and_cancels_both_halves() {
    for reply in [
        WS_ACCEPT.replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "bogus"),
        WS_ACCEPT.replace("chat", "unoffered"),
        WS_ACCEPT.to_owned(),
    ] {
        let (mut viewer, tunnel) = tokio::io::duplex(8192);
        let (origin, mut peer) = tokio::io::duplex(8192);
        let slot = Arc::new(Mutex::new(Some(origin)));
        let (trigger, token) = cancel_pair();
        let task = tokio::spawn(bridge_http1(
            TestStream(tunnel),
            route().with_websocket(true),
            move |_| {
                let slot = slot.clone();
                async move { Ok(slot.lock().await.take().unwrap()) }
            },
            HttpLimits::default(),
            token,
        ));
        viewer.write_all(WS_REQUEST.as_bytes()).await.unwrap();
        let forwarded = headers_only(&mut peer).await.to_ascii_lowercase();
        assert!(forwarded.contains("upgrade: websocket"));
        assert!(!forwarded.contains("x-carrothole-route"));
        peer.write_all(reply.as_bytes()).await.unwrap();
        let response = headers_only(&mut viewer).await;
        if reply != WS_ACCEPT {
            assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        } else {
            assert!(response.starts_with("HTTP/1.1 101"), "{response}");
            tokio::time::timeout(Duration::from_secs(3), async {
                let frame = [0x81, 0x81, 1, 2, 3, 4, b'x' ^ 1];
                viewer.write_all(&frame).await.unwrap();
                let mut got = [0; 7];
                peer.read_exact(&mut got).await.unwrap();
                assert_eq!(frame, got);
                peer.write_all(&[0x81, 1, b'x']).await.unwrap();
                let mut answer = [0; 3];
                viewer.read_exact(&mut answer).await.unwrap();
                assert_eq!(answer, [0x81, 1, b'x']);
            })
            .await
            .unwrap();
            trigger.cancel(CloseReason::Revoked);
        }
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
