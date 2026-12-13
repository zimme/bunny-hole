//! One WSS stream: a Yamux stream plus the in-band framing that gives it the semantics
//! of [`crate::stream`] (distinguishable reset with a reason, no truncation mistaken for
//! a clean end).
//!
//! Frames are `tag(1) | field(2, big endian)`:
//!
//! | tag | meaning                                                        |
//! | --- | -------------------------------------------------------------- |
//! | 1   | DATA: `field` payload bytes follow (1..=`MAX_CHUNK`)           |
//! | 2   | END: the sender finished; `field` is zero                      |
//! | 3   | RESET: the sender aborted; `field` is the `CloseReason` code   |
//!
//! A stream whose Yamux half ends without END ended unexpectedly: a reset with
//! `Cancelled`, or the session's close reason when the session is gone.

use super::conn::Link;
use crate::quic::{StreamPermit, reason_code, reason_from_code};
use crate::stream::{ReliableStream, StreamError};
use crate::transport::CloseReason;
use futures_util::io::{AsyncRead, AsyncWrite};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite, ReadBuf};
use tokio::time::Sleep;

const TAG_DATA: u8 = 1;
const TAG_END: u8 = 2;
const TAG_RESET: u8 = 3;
const HEADER: usize = 3;

/// Largest DATA payload, so a frame fits one Yamux split (16 KiB).
pub(super) const MAX_CHUNK: usize = 16 * 1024 - HEADER;

/// Holds the per-session and host-wide stream budget until the stream is dropped.
pub(super) struct Permits {
    pub(super) _session: Option<StreamPermit>,
    pub(super) _host: Option<StreamPermit>,
}

impl Permits {
    pub(super) fn none() -> Self {
        Self {
            _session: None,
            _host: None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReadEnd {
    Eof,
    Failed(StreamError),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WriteState {
    Open,
    EndQueued,
    Closed,
}

/// One bidirectional stream. See [`crate::stream`] for its semantics.
pub struct WssStream {
    /// Dropped (which resets the Yamux stream) once the stream is reset.
    inner: Option<yamux::Stream>,
    link: Arc<Link>,
    _permits: Permits,
    chunk_max: usize,
    header: [u8; HEADER],
    header_len: usize,
    chunk_left: usize,
    read_end: Option<ReadEnd>,
    out: Vec<u8>,
    out_pos: usize,
    write_state: WriteState,
    /// The stream finished or was reset: dropping it is not an abort.
    done: bool,
    /// Set by a local reset so later operations fail with its reason.
    local_reset: Option<CloseReason>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl WssStream {
    pub(super) fn new(inner: yamux::Stream, link: Arc<Link>, permits: Permits) -> Self {
        let chunk_max = link.chunk_max();
        Self {
            inner: Some(inner),
            link,
            _permits: permits,
            chunk_max,
            header: [0; HEADER],
            header_len: 0,
            chunk_left: 0,
            read_end: None,
            out: Vec::new(),
            out_pos: 0,
            write_state: WriteState::Open,
            done: false,
            local_reset: None,
            timer: None,
        }
    }

    /// The error every operation reports once the stream or the session is gone.
    fn terminal(&self) -> StreamError {
        if let Some(reason) = self.link.ended() {
            return StreamError::SessionClosed(reason);
        }
        if let Some(ReadEnd::Failed(error)) = self.read_end {
            return error;
        }
        match self.local_reset {
            Some(reason) => StreamError::Reset(reason),
            None => StreamError::Reset(CloseReason::Cancelled),
        }
    }

    fn session_error(&self) -> Option<StreamError> {
        self.link.ended().map(StreamError::SessionClosed)
    }

    fn abort(&mut self, reason: CloseReason) {
        if self.local_reset.is_some() {
            return;
        }
        self.local_reset = Some(reason);
        self.done = true;
        // A frame already partly written must not be followed by the marker: the peer
        // would read the marker's bytes as the rest of that frame's payload.
        let partial = self.out_pos > 0 && self.out_pos < self.out.len();
        self.out.clear();
        self.out_pos = 0;
        // Best effort: the marker only goes out between frames and if the stream has
        // credit right now. A peer that does not see it still sees the Yamux reset, as
        // `Cancelled`.
        if self.write_state == WriteState::Open
            && !partial
            && let Some(inner) = self.inner.as_mut()
        {
            let code = reason_code(reason) as u16;
            let frame = [TAG_RESET, (code >> 8) as u8, code as u8];
            let mut cx = Context::from_waker(Waker::noop());
            let _ = Pin::new(inner).poll_write(&mut cx, &frame);
        }
        self.write_state = WriteState::Closed;
        // Dropping the Yamux stream queues its reset after the marker.
        self.inner = None;
    }

    /// Run the operation deadline on a pending write-side operation.
    fn pending_write<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let op = self.link.operation_timeout();
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(op)));
        if timer.as_mut().poll(cx).is_ready() {
            self.timer = None;
            return Poll::Ready(Err(StreamError::Timeout.into_io()));
        }
        Poll::Pending
    }

    /// Push the staged frame into Yamux, which pends on peer credit.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let Some(inner) = self.inner.as_mut() else {
                return Poll::Ready(Err(self.terminal().into_io()));
            };
            match Pin::new(inner).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(self.terminal().into_io()));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn stage(&mut self, tag: u8, field: u16, payload: &[u8]) {
        self.out.clear();
        self.out.push(tag);
        self.out.extend_from_slice(&field.to_be_bytes());
        self.out.extend_from_slice(payload);
        self.out_pos = 0;
    }

    fn fail_read(&mut self, error: StreamError) -> io::Error {
        self.read_end = Some(ReadEnd::Failed(error));
        error.into_io()
    }
}

impl fmt::Debug for WssStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WssStream(..)")
    }
}

impl Drop for WssStream {
    fn drop(&mut self) {
        if !self.done {
            self.abort(CloseReason::Cancelled);
        }
    }
}

impl TokioRead for WssStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Nothing is delivered once the session has ended, buffered or not.
        if let Some(error) = this.session_error() {
            return Poll::Ready(Err(error.into_io()));
        }
        loop {
            match this.read_end {
                Some(ReadEnd::Eof) => return Poll::Ready(Ok(())),
                Some(ReadEnd::Failed(error)) => return Poll::Ready(Err(error.into_io())),
                None => {}
            }
            if let Some(reason) = this.local_reset {
                return Poll::Ready(Err(StreamError::Reset(reason).into_io()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(Err(this.terminal().into_io()));
            };
            if this.chunk_left == 0 {
                let start = this.header_len;
                let n = match ready!(Pin::new(inner).poll_read(cx, &mut this.header[start..])) {
                    Ok(n) => n,
                    Err(_) => return Poll::Ready(Err(this.fail_read(this.terminal()))),
                };
                if n == 0 {
                    // The Yamux half ended without END: truncated, never a clean end.
                    return Poll::Ready(Err(this.fail_read(this.terminal())));
                }
                this.header_len += n;
                if this.header_len < HEADER {
                    continue;
                }
                this.header_len = 0;
                let field = u16::from_be_bytes([this.header[1], this.header[2]]);
                match this.header[0] {
                    TAG_DATA if (1..=MAX_CHUNK).contains(&usize::from(field)) => {
                        this.chunk_left = usize::from(field);
                    }
                    TAG_END if field == 0 => this.read_end = Some(ReadEnd::Eof),
                    TAG_RESET => {
                        let reason = reason_from_code(u64::from(field));
                        this.read_end = Some(ReadEnd::Failed(StreamError::Reset(reason)));
                    }
                    _ => {
                        // A malformed frame: abort our side and report the violation.
                        this.abort(CloseReason::ProtocolError);
                        let error = StreamError::Reset(CloseReason::ProtocolError);
                        return Poll::Ready(Err(this.fail_read(error)));
                    }
                }
                continue;
            }
            let want = buf.remaining().min(this.chunk_left);
            let dst = buf.initialize_unfilled_to(want);
            let n = match ready!(Pin::new(inner).poll_read(cx, dst)) {
                Ok(n) => n,
                Err(_) => return Poll::Ready(Err(this.fail_read(this.terminal()))),
            };
            if n == 0 {
                return Poll::Ready(Err(this.fail_read(this.terminal())));
            }
            buf.advance(n);
            this.chunk_left -= n;
            return Poll::Ready(Ok(()));
        }
    }
}

impl TokioWrite for WssStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.session_error() {
            return Poll::Ready(Err(error.into_io()));
        }
        if let Some(reason) = this.local_reset {
            return Poll::Ready(Err(StreamError::Reset(reason).into_io()));
        }
        if this.write_state != WriteState::Open {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        match this.drain(cx) {
            Poll::Pending => return this.pending_write(cx),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => this.timer = None,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(this.chunk_max);
        // `n` is at most MAX_CHUNK, which fits the two byte field.
        this.stage(TAG_DATA, n as u16, &buf[..n]);
        // Push eagerly; whatever does not fit now goes out before the next write.
        if let Poll::Ready(Err(e)) = this.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.session_error() {
            return Poll::Ready(Err(error.into_io()));
        }
        if let Some(reason) = this.local_reset {
            return Poll::Ready(Err(StreamError::Reset(reason).into_io()));
        }
        match this.drain(cx) {
            Poll::Pending => return this.pending_write(cx),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => this.timer = None,
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(inner).poll_flush(cx) {
            Poll::Pending => this.pending_write(cx),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Err(this.terminal().into_io())),
        }
    }

    /// Half close: END, then the Yamux half close. The receiving direction stays open.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A reset or a lost session is reported before the "already closed" shortcut:
        // a shutdown after an abort is not a clean finish.
        if let Some(error) = this.session_error() {
            return Poll::Ready(Err(error.into_io()));
        }
        if let Some(reason) = this.local_reset {
            return Poll::Ready(Err(StreamError::Reset(reason).into_io()));
        }
        if this.write_state == WriteState::Closed {
            return Poll::Ready(Ok(()));
        }
        match this.drain(cx) {
            Poll::Pending => return this.pending_write(cx),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => this.timer = None,
        }
        if this.write_state == WriteState::Open {
            this.stage(TAG_END, 0, &[]);
            this.write_state = WriteState::EndQueued;
            match this.drain(cx) {
                Poll::Pending => return this.pending_write(cx),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => this.timer = None,
            }
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(this.terminal().into_io()));
        };
        match Pin::new(inner).poll_close(cx) {
            Poll::Pending => this.pending_write(cx),
            Poll::Ready(Ok(())) => {
                this.timer = None;
                this.write_state = WriteState::Closed;
                this.done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(this.terminal().into_io())),
        }
    }
}

impl ReliableStream for WssStream {
    fn reset(&mut self, reason: CloseReason) {
        self.abort(reason);
    }
}

#[cfg(test)]
mod tests {
    //! The framing against a raw Yamux peer: what a hostile or broken WSS peer could put
    //! on a stream, which a real `WssStream` on the other end would never send.

    use super::*;
    use crate::transport::Limits;
    use futures_util::io::AsyncWriteExt as _;
    use std::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::oneshot;

    /// A tokio duplex pipe as a futures-io transport for Yamux.
    struct Pipe(DuplexStream);

    impl AsyncRead for Pipe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut read = ReadBuf::new(buf);
            ready!(Pin::new(&mut self.0).poll_read(cx, &mut read))?;
            Poll::Ready(Ok(read.filled().len()))
        }
    }

    impl AsyncWrite for Pipe {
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

    /// Drive one Yamux connection forever, handing out the first stream it sees or
    /// opens.
    async fn drive(
        mut conn: yamux::Connection<Pipe>,
        open: bool,
        first: oneshot::Sender<yamux::Stream>,
    ) {
        let mut first = Some(first);
        let mut want_open = open;
        loop {
            enum Ev {
                Opened(yamux::Result<yamux::Stream>),
                Inbound(Option<yamux::Result<yamux::Stream>>),
            }
            let event = poll_fn(|cx| {
                if want_open && let Poll::Ready(opened) = conn.poll_new_outbound(cx) {
                    return Poll::Ready(Ev::Opened(opened));
                }
                conn.poll_next_inbound(cx).map(Ev::Inbound)
            })
            .await;
            match event {
                Ev::Opened(Ok(stream)) => {
                    want_open = false;
                    if let Some(tx) = first.take() {
                        let _ = tx.send(stream);
                    }
                }
                Ev::Inbound(Some(Ok(stream))) => {
                    if let Some(tx) = first.take() {
                        let _ = tx.send(stream);
                    }
                }
                Ev::Opened(Err(_)) | Ev::Inbound(None | Some(Err(_))) => return,
            }
        }
    }

    /// A `WssStream` whose peer is a raw Yamux stream that has already written `first`
    /// (a stream becomes visible to its peer with its first byte).
    async fn pair(first: &[u8]) -> (WssStream, yamux::Stream, Arc<Link>) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let client = yamux::Connection::new(Pipe(a), yamux::Config::default(), yamux::Mode::Client);
        let server = yamux::Connection::new(Pipe(b), yamux::Config::default(), yamux::Mode::Server);
        let (client_tx, client_rx) = oneshot::channel();
        let (server_tx, server_rx) = oneshot::channel();
        tokio::spawn(drive(client, true, client_tx));
        tokio::spawn(drive(server, false, server_tx));
        let mut raw = within(client_rx).await.unwrap();
        within(raw.write_all(first)).await.unwrap();
        within(raw.flush()).await.unwrap();
        let theirs = within(server_rx).await.unwrap();
        let link = Link::new(&Limits::default());
        let stream = WssStream::new(theirs, Arc::clone(&link), Permits::none());
        (stream, raw, link)
    }

    /// Every wait on the peer is bounded, so a broken guard fails the test instead of
    /// hanging it.
    async fn within<F: std::future::Future>(f: F) -> F::Output {
        tokio::time::timeout(std::time::Duration::from_secs(5), f)
            .await
            .expect("timed out waiting on the peer")
    }

    fn error_of(result: io::Result<impl Sized>) -> StreamError {
        StreamError::from_io(&result.err().expect("expected an error")).expect("a stream error")
    }

    #[tokio::test]
    async fn a_yamux_end_without_the_end_frame_is_a_reset_not_a_clean_end() {
        let (mut stream, mut raw, _link) = pair(&[TAG_DATA, 0, 2, b'h', b'i']).await;
        // The peer's half closes cleanly at the Yamux level, but never sent END.
        within(raw.close()).await.unwrap();
        let mut got = [0u8; 2];
        within(AsyncReadExt::read_exact(&mut stream, &mut got))
            .await
            .unwrap();
        assert_eq!(&got, b"hi");
        let mut rest = Vec::new();
        let result = within(AsyncReadExt::read_to_end(&mut stream, &mut rest)).await;
        assert_eq!(error_of(result), StreamError::Reset(CloseReason::Cancelled));
    }

    #[tokio::test]
    async fn the_end_frame_is_a_clean_end_and_a_reset_frame_carries_its_reason() {
        let (mut stream, raw, _link) = pair(&[TAG_DATA, 0, 1, b'x', TAG_END, 0, 0]).await;
        let mut all = Vec::new();
        within(AsyncReadExt::read_to_end(&mut stream, &mut all))
            .await
            .unwrap();
        assert_eq!(all, b"x");
        drop(raw);
        let reason = reason_code(CloseReason::RouteGone) as u8;
        let (mut stream, _raw, _link) = pair(&[TAG_RESET, 0, reason]).await;
        let result = within(AsyncReadExt::read_to_end(&mut stream, &mut Vec::new())).await;
        assert_eq!(error_of(result), StreamError::Reset(CloseReason::RouteGone));
    }

    #[tokio::test]
    async fn data_frames_must_carry_between_one_and_max_chunk_bytes() {
        // The largest legal frame is accepted whole.
        let mut frame = vec![TAG_DATA, (MAX_CHUNK >> 8) as u8, MAX_CHUNK as u8];
        frame.extend(std::iter::repeat_n(7u8, MAX_CHUNK));
        frame.extend_from_slice(&[TAG_END, 0, 0]);
        let (mut stream, _raw, _link) = pair(&frame).await;
        let mut all = Vec::new();
        within(AsyncReadExt::read_to_end(&mut stream, &mut all))
            .await
            .unwrap();
        assert_eq!(all.len(), MAX_CHUNK);

        // Empty and oversized lengths are protocol errors, as are the other malformed
        // headers below.
        let too_big = (MAX_CHUNK + 1) as u16;
        let malformed: [[u8; 3]; 5] = [
            [TAG_DATA, 0, 0],
            [TAG_DATA, (too_big >> 8) as u8, too_big as u8],
            [TAG_END, 0, 1],
            [9, 0, 0],
            [0, 0, 0],
        ];
        for header in malformed {
            let (mut stream, _raw, _link) = pair(&header).await;
            let result = within(AsyncReadExt::read_to_end(&mut stream, &mut Vec::new())).await;
            assert_eq!(
                error_of(result),
                StreamError::Reset(CloseReason::ProtocolError),
                "{header:?}"
            );
            // The stream is dead afterwards: later reads and writes fail too.
            let mut byte = [0u8; 1];
            let again = within(AsyncReadExt::read(&mut stream, &mut byte)).await;
            assert_eq!(
                error_of(again),
                StreamError::Reset(CloseReason::ProtocolError)
            );
            let write = within(AsyncWriteExt::write(&mut stream, b"x")).await;
            assert_eq!(
                error_of(write),
                StreamError::Reset(CloseReason::ProtocolError)
            );
        }
    }

    #[tokio::test]
    async fn nothing_is_delivered_or_accepted_once_the_session_has_ended() {
        let (mut stream, _raw, link) = pair(&[TAG_DATA, 0, 3, b'a', b'b', b'c']).await;
        // Let the bytes arrive, then end the session: buffered data is not delivered.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        link.set_ended(CloseReason::Revoked);
        let closed = StreamError::SessionClosed(CloseReason::Revoked);
        let mut buf = [0u8; 8];
        assert_eq!(
            error_of(within(AsyncReadExt::read(&mut stream, &mut buf)).await),
            closed
        );
        assert_eq!(
            error_of(within(AsyncWriteExt::write(&mut stream, b"x")).await),
            closed
        );
        assert_eq!(
            error_of(within(AsyncWriteExt::flush(&mut stream)).await),
            closed
        );
        assert_eq!(
            error_of(within(AsyncWriteExt::shutdown(&mut stream)).await),
            closed
        );
    }
}
