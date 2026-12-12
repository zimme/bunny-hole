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
        self.out.clear();
        self.out_pos = 0;
        // Best effort: the marker only goes out if the stream has credit right now. A
        // peer that does not see it still sees the Yamux reset, as `Cancelled`.
        if self.write_state == WriteState::Open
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
        if this.write_state == WriteState::Closed {
            return Poll::Ready(Ok(()));
        }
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
