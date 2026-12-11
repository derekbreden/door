//! A stream wrapper that counts bytes in both directions and keeps a copy of the first bytes
//! read, so the opening of a protocol can be inspected after the fact.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Shared view of what a [`Tap`] has seen.
#[derive(Debug, Default)]
pub struct TapState {
    read: AtomicU64,
    written: AtomicU64,
    head: Mutex<Vec<u8>>,
    capture: usize,
}

impl TapState {
    pub fn bytes_read(&self) -> u64 {
        self.read.load(Ordering::Relaxed)
    }

    pub fn bytes_written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// The first bytes read, up to the capture limit.
    pub fn head(&self) -> Vec<u8> {
        match self.head.lock() {
            Ok(head) => head.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

#[derive(Debug)]
pub struct Tap<S> {
    inner: S,
    state: Arc<TapState>,
}

impl<S> Tap<S> {
    /// Wraps `inner`, keeping a copy of the first `capture` bytes read.
    pub fn new(inner: S, capture: usize) -> (Self, Arc<TapState>) {
        let state = Arc::new(TapState {
            capture,
            ..TapState::default()
        });
        (
            Tap {
                inner,
                state: state.clone(),
            },
            state,
        )
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let fresh = &buf.filled()[before..];
            if !fresh.is_empty() {
                self.state
                    .read
                    .fetch_add(fresh.len() as u64, Ordering::Relaxed);
                if let Ok(mut head) = self.state.head.lock() {
                    let room = self.state.capture.saturating_sub(head.len());
                    if room > 0 {
                        head.extend_from_slice(&fresh[..fresh.len().min(room)]);
                    }
                }
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.state.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &result {
            self.state.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_both_directions_and_keeps_the_head() {
        let (mut client, server) = tokio::io::duplex(64);
        let (mut tapped, state) = Tap::new(server, 4);
        client.write_all(b"abcdefgh").await.unwrap();
        let mut got = [0u8; 8];
        tapped.read_exact(&mut got).await.unwrap();
        tapped.write_all(b"xyz").await.unwrap();
        assert_eq!(state.bytes_read(), 8);
        assert_eq!(state.bytes_written(), 3);
        assert_eq!(state.head(), b"abcd");
    }
}
