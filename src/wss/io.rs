//! The WebSocket as a byte stream for Yamux, plus the handshake size bound.
//!
//! Only binary messages carry data. A text frame, an oversized message (enforced by the
//! WebSocket library's `max_message_size`/`max_frame_size`) or any other protocol error
//! ends the session as a violation. Pings are sent on request of the session driver and
//! every inbound message, a pong included, counts as liveness.

use super::MAX_MESSAGE_BYTES;
use futures_util::io::{AsyncRead, AsyncWrite};
use futures_util::{Sink, Stream};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Bytes, Error as WsError, Message};

pub(super) type TlsIo = tokio_rustls::TlsStream<TcpStream>;

/// How the peer ended the WebSocket, as observed by the reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PeerClose {
    None,
    NoCode,
    Code(u16),
}

/// State shared between the adapter (inside Yamux) and the session driver.
pub(super) struct Ctl {
    start: Instant,
    last_rx_ms: AtomicU64,
    ping_due: AtomicBool,
    /// WebSocket close code the driver asks the adapter to send; zero until requested.
    close_request: AtomicU16,
    /// The close frame was handed to the socket and flushed.
    close_flushed: AtomicBool,
    /// Zero: nothing; `u32::MAX`: a close frame without a code; otherwise the code.
    peer_close: AtomicU32,
    violation: AtomicBool,
}

impl Ctl {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
            ping_due: AtomicBool::new(false),
            close_request: AtomicU16::new(0),
            close_flushed: AtomicBool::new(false),
            peer_close: AtomicU32::new(0),
            violation: AtomicBool::new(false),
        })
    }

    fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_rx_ms.store(ms, Ordering::Release);
    }

    /// Time since anything was last received.
    pub(super) fn idle_for(&self) -> Duration {
        let last = Duration::from_millis(self.last_rx_ms.load(Ordering::Acquire));
        self.start.elapsed().saturating_sub(last)
    }

    pub(super) fn request_ping(&self) {
        self.ping_due.store(true, Ordering::Release);
    }

    /// Ask the adapter to send a close frame with `code` at its next flush.
    pub(super) fn request_close(&self, code: u16) {
        self.close_request.store(code.max(1), Ordering::Release);
    }

    pub(super) fn close_flushed(&self) -> bool {
        self.close_flushed.load(Ordering::Acquire)
    }

    pub(super) fn peer_close(&self) -> PeerClose {
        match self.peer_close.load(Ordering::Acquire) {
            0 => PeerClose::None,
            u32::MAX => PeerClose::NoCode,
            code => PeerClose::Code(u16::try_from(code).unwrap_or(0)),
        }
    }

    fn set_peer_close(&self, code: Option<u16>) {
        let value = code.map_or(u32::MAX, |c| u32::from(c).max(1));
        self.peer_close.store(value, Ordering::Release);
    }

    pub(super) fn violated(&self) -> bool {
        self.violation.load(Ordering::Acquire)
    }

    fn violate(&self) {
        self.violation.store(true, Ordering::Release);
    }
}

/// Fails reads once `remaining` bytes were consumed, until disarmed. Bounds the HTTP
/// upgrade head, which the WebSocket library would otherwise buffer without limit.
pub(super) struct Bounded<S> {
    inner: S,
    remaining: Arc<AtomicUsize>,
}

pub(super) struct Disarm(Arc<AtomicUsize>);

impl Disarm {
    /// Keep a separate aggregate budget across every WebSocket frame, including
    /// control frames, until the pinned inner TLS handshake has succeeded.
    pub(super) fn begin_inner_tls(&self) {
        self.0.store(64 * 1024, Ordering::Release);
    }

    pub(super) fn disarm(&self) {
        self.0.store(usize::MAX, Ordering::Release);
    }
}

impl<S> Bounded<S> {
    pub(super) fn new(inner: S, limit: usize) -> (Self, Disarm) {
        let remaining = Arc::new(AtomicUsize::new(limit));
        (
            Self {
                inner,
                remaining: Arc::clone(&remaining),
            },
            Disarm(remaining),
        )
    }
}

impl<S: TokioRead + Unpin> TokioRead for Bounded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = self.remaining.load(Ordering::Acquire);
        if remaining == usize::MAX {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        if remaining == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake exceeds its size bound",
            )));
        }
        let unfilled = buf.initialize_unfilled();
        let take = unfilled.len().min(remaining);
        let mut limited = ReadBuf::new(&mut unfilled[..take]);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut limited))?;
        let n = limited.filled().len();
        buf.advance(n);
        // The handshake may be disarmed concurrently; saturate rather than wrap.
        let _ = self
            .remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                (r != usize::MAX).then(|| r.saturating_sub(n))
            });
        Poll::Ready(Ok(()))
    }
}

impl<S: TokioWrite + Unpin> TokioWrite for Bounded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn write_error(error: WsError) -> io::Error {
    match error {
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            io::Error::from(io::ErrorKind::BrokenPipe)
        }
        WsError::Io(e) => e,
        _ => io::Error::other("websocket write failed"),
    }
}

/// The adapter Yamux runs on. Yamux flushes after every frame, so each frame becomes one
/// binary message of at most [`MAX_MESSAGE_BYTES`].
pub(super) struct WsIo<S = Bounded<TlsIo>> {
    ws: WebSocketStream<S>,
    ctl: Arc<Ctl>,
    rbuf: Bytes,
    wbuf: Vec<u8>,
    close_sent: bool,
}

/// Adapts the futures-IO WebSocket adapter to tokio-IO for rustls.
pub(super) struct FuturesToTokio<T>(pub(super) T);

impl<T: AsyncRead + Unpin> TokioRead for FuturesToTokio<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Fill the caller's buffer directly, preserving already-filled bytes.
        match Pin::new(&mut self.0).poll_read(cx, buf.initialize_unfilled()) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> TokioWrite for FuturesToTokio<T> {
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
        Pin::new(&mut self.0).poll_close(cx)
    }
}

/// rustls uses tokio-IO but Yamux uses futures-IO; bridge only at this boundary.
pub(super) struct TokioToFutures<T>(pub(super) T);

impl<T: TokioRead + Unpin> AsyncRead for TokioToFutures<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: TokioWrite + Unpin> AsyncWrite for TokioToFutures<T> {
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

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

type InnerClient = tokio_rustls::client::TlsStream<FuturesToTokio<WsIo>>;
type InnerServer = tokio_rustls::server::TlsStream<FuturesToTokio<WsIo>>;
pub(super) type UpgradedWsIo = WsIo<Bounded<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>>;
type InnerUpgradedServer = tokio_rustls::server::TlsStream<FuturesToTokio<UpgradedWsIo>>;

/// TLS 1.3 layered over the WebSocket byte stream. Yamux carries only this protected IO.
pub(super) enum InnerTlsIo {
    Client(InnerClient),
    Server(InnerServer),
    UpgradedServer(InnerUpgradedServer),
}

impl InnerTlsIo {
    pub(super) fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(stream) => stream.get_ref().1.alpn_protocol(),
            Self::Server(stream) => stream.get_ref().1.alpn_protocol(),
            Self::UpgradedServer(stream) => stream.get_ref().1.alpn_protocol(),
        }
    }

    pub(super) fn export(&self, out: &mut [u8], label: &[u8]) -> Result<(), rustls::Error> {
        match self {
            Self::Client(stream) => stream
                .get_ref()
                .1
                .export_keying_material(out, label, None)
                .map(|_| ()),
            Self::Server(stream) => stream
                .get_ref()
                .1
                .export_keying_material(out, label, None)
                .map(|_| ()),
            Self::UpgradedServer(stream) => stream
                .get_ref()
                .1
                .export_keying_material(out, label, None)
                .map(|_| ()),
        }
    }
}

impl TokioRead for InnerTlsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Client(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Server(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::UpgradedServer(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl TokioWrite for InnerTlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Client(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Server(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::UpgradedServer(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Client(stream) => Pin::new(stream).poll_flush(cx),
            Self::Server(stream) => Pin::new(stream).poll_flush(cx),
            Self::UpgradedServer(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Client(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Server(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::UpgradedServer(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl<S> WsIo<S>
where
    S: TokioRead + TokioWrite + Unpin,
{
    pub(super) fn new(ws: WebSocketStream<S>, ctl: Arc<Ctl>) -> Self {
        Self {
            ws,
            ctl,
            rbuf: Bytes::new(),
            wbuf: Vec::with_capacity(MAX_MESSAGE_BYTES),
            close_sent: false,
        }
    }

    /// Hand the buffered bytes to the WebSocket as one binary message.
    fn emit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wbuf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(write_error)?;
        let message = Message::Binary(Bytes::from(std::mem::take(&mut self.wbuf)));
        Pin::new(&mut self.ws)
            .start_send(message)
            .map_err(write_error)?;
        self.wbuf.reserve(MAX_MESSAGE_BYTES);
        Poll::Ready(Ok(()))
    }

    /// A text frame is a violation: say so on the wire, best effort, and stop reading.
    fn refuse_text(&mut self, cx: &mut Context<'_>) {
        self.ctl.violate();
        if let Poll::Ready(Ok(())) = Pin::new(&mut self.ws).poll_ready(cx) {
            let frame = CloseFrame {
                code: CloseCode::Unsupported,
                reason: "".into(),
            };
            let _ = Pin::new(&mut self.ws).start_send(Message::Close(Some(frame)));
            self.close_sent = true;
        }
        let _ = Pin::new(&mut self.ws).poll_flush(cx);
    }
}

impl<S> AsyncRead for WsIo<S>
where
    S: TokioRead + TokioWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if !this.rbuf.is_empty() {
                let n = buf.len().min(this.rbuf.len());
                let head = this.rbuf.split_to(n);
                buf[..n].copy_from_slice(&head);
                return Poll::Ready(Ok(n));
            }
            match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                None => return Poll::Ready(Ok(0)),
                Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                    return Poll::Ready(Ok(0));
                }
                Some(Err(WsError::Protocol(tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake))) => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                Some(Err(WsError::Io(e))) => return Poll::Ready(Err(e)),
                Some(Err(_)) => {
                    // Oversize message, bad framing, invalid close: a violation. The
                    // library's error text is never surfaced.
                    this.ctl.violate();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "websocket protocol violation",
                    )));
                }
                Some(Ok(message)) => {
                    this.ctl.touch();
                    match message {
                        Message::Binary(bytes) => this.rbuf = bytes,
                        // The library queued the pong; push it out without waiting.
                        Message::Ping(_) | Message::Pong(_) => {
                            let _ = Pin::new(&mut this.ws).poll_flush(cx);
                        }
                        Message::Text(_) => {
                            this.refuse_text(cx);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "text frames are not accepted",
                            )));
                        }
                        Message::Close(frame) => {
                            this.ctl.set_peer_close(frame.map(|f| u16::from(f.code)));
                            // Echo the close frame the library queued, best effort.
                            let _ = Pin::new(&mut this.ws).poll_flush(cx);
                            return Poll::Ready(Ok(0));
                        }
                        Message::Frame(_) => {}
                    }
                }
            }
        }
    }
}

impl<S> WsIo<S>
where
    S: TokioRead + TokioWrite + Unpin,
{
    /// Queue and flush the close frame requested by the driver. Nothing is sent after it.
    fn send_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.close_sent {
            // Whatever is still buffered goes out first; a dead socket needs no close.
            if ready!(self.emit(cx)).is_err() {
                self.ctl.close_flushed.store(true, Ordering::Release);
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.ws).poll_ready(cx)) {
                Ok(()) => {
                    let code = match self.ctl.close_request.load(Ordering::Acquire) {
                        0 => 1000,
                        code => code,
                    };
                    let frame = CloseFrame {
                        code: CloseCode::from(code),
                        reason: "".into(),
                    };
                    let _ = Pin::new(&mut self.ws).start_send(Message::Close(Some(frame)));
                }
                Err(_) => {
                    self.ctl.close_flushed.store(true, Ordering::Release);
                    return Poll::Ready(Ok(()));
                }
            }
            self.close_sent = true;
        }
        let _ = ready!(Pin::new(&mut self.ws).poll_flush(cx));
        self.ctl.close_flushed.store(true, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncWrite for WsIo<S>
where
    S: TokioRead + TokioWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.close_sent {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.wbuf.len() >= MAX_MESSAGE_BYTES {
            ready!(this.emit(cx))?;
        }
        let n = buf.len().min(MAX_MESSAGE_BYTES - this.wbuf.len());
        this.wbuf.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.close_sent || this.ctl.close_request.load(Ordering::Acquire) != 0 {
            return this.send_close(cx);
        }
        if this.ctl.ping_due.swap(false, Ordering::AcqRel) {
            match Pin::new(&mut this.ws).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    Pin::new(&mut this.ws)
                        .start_send(Message::Ping(Bytes::new()))
                        .map_err(write_error)?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(write_error(e))),
                // Try again on the next flush.
                Poll::Pending => this.ctl.request_ping(),
            }
        }
        ready!(this.emit(cx))?;
        Pin::new(&mut this.ws).poll_flush(cx).map_err(write_error)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().send_close(cx)
    }
}
