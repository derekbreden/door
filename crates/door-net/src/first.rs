//! Reading the opening bytes of a connection, then handing the connection on with those
//! bytes put back in front.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// What a caller-supplied check says about the bytes read so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    NeedMore,
    /// These bytes are not what the caller is waiting for.
    Reject,
    /// The first `len` bytes are a complete message.
    Complete(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstOutcome {
    Complete(usize),
    Rejected,
    /// The peer closed before the message was complete.
    Eof,
    TimedOut,
    /// `limit` bytes arrived without the message completing.
    TooLarge,
    /// The read failed.
    Failed,
}

#[derive(Debug)]
pub struct FirstBytes {
    /// Everything read from the stream, whatever the outcome.
    pub bytes: Vec<u8>,
    pub outcome: FirstOutcome,
}

/// Reads from `stream` until `progress` says the message is complete or wrong, the peer
/// closes, `limit` bytes have arrived, or `deadline` passes.
pub async fn read_first<S>(
    stream: &mut S,
    limit: usize,
    deadline: Duration,
    progress: impl Fn(&[u8]) -> Progress,
) -> FirstBytes
where
    S: AsyncRead + Unpin,
{
    let mut bytes = Vec::with_capacity(1024);
    let outcome = tokio::time::timeout(deadline, async {
        loop {
            match progress(&bytes) {
                Progress::Complete(len) => return FirstOutcome::Complete(len.min(bytes.len())),
                Progress::Reject => return FirstOutcome::Rejected,
                Progress::NeedMore => {}
            }
            if bytes.len() >= limit {
                return FirstOutcome::TooLarge;
            }
            let room = (limit - bytes.len()).min(4096);
            let start = bytes.len();
            bytes.resize(start + room, 0);
            match stream.read(&mut bytes[start..]).await {
                Ok(0) => {
                    bytes.truncate(start);
                    return FirstOutcome::Eof;
                }
                Ok(n) => bytes.truncate(start + n),
                Err(_) => {
                    bytes.truncate(start);
                    return FirstOutcome::Failed;
                }
            }
        }
    })
    .await;
    match outcome {
        Ok(outcome) => FirstBytes { bytes, outcome },
        Err(_) => FirstBytes {
            bytes,
            outcome: FirstOutcome::TimedOut,
        },
    }
}

/// A stream that yields `prefix` first and then whatever `inner` yields. Writes go straight
/// through.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Prefixed {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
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

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ends_with_newline(buf: &[u8]) -> Progress {
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => Progress::Complete(i + 1),
            None if buf.first() == Some(&b'!') => Progress::Reject,
            None => Progress::NeedMore,
        }
    }

    #[tokio::test]
    async fn completes_across_several_reads_and_replays_everything() {
        let (mut client, mut server) = tokio::io::duplex(8);
        let writer = tokio::spawn(async move {
            client.write_all(b"hello ").await.unwrap();
            client.write_all(b"world\nrest").await.unwrap();
            client.shutdown().await.unwrap();
        });
        let first = read_first(&mut server, 1024, Duration::from_secs(5), ends_with_newline).await;
        assert_eq!(first.outcome, FirstOutcome::Complete(12));
        let mut replay = Prefixed::new(first.bytes, server);
        let mut all = Vec::new();
        replay.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"hello world\nrest");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn reports_rejection_eof_limit_and_timeout() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"!nope").await.unwrap();
        let first = read_first(&mut server, 1024, Duration::from_secs(5), ends_with_newline).await;
        assert_eq!(first.outcome, FirstOutcome::Rejected);
        assert_eq!(first.bytes, b"!nope");

        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"partial").await.unwrap();
        client.shutdown().await.unwrap();
        let first = read_first(&mut server, 1024, Duration::from_secs(5), ends_with_newline).await;
        assert_eq!(first.outcome, FirstOutcome::Eof);
        assert_eq!(first.bytes, b"partial");

        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"0123456789").await.unwrap();
        let first = read_first(&mut server, 8, Duration::from_secs(5), ends_with_newline).await;
        assert_eq!(first.outcome, FirstOutcome::TooLarge);
        assert_eq!(first.bytes.len(), 8);

        let (_client, mut server) = tokio::io::duplex(64);
        let first = read_first(
            &mut server,
            1024,
            Duration::from_millis(30),
            ends_with_newline,
        )
        .await;
        assert_eq!(first.outcome, FirstOutcome::TimedOut);
    }

    #[tokio::test]
    async fn prefixed_passes_writes_through() {
        let (client, server) = tokio::io::duplex(64);
        let mut wrapped = Prefixed::new(b"abc".to_vec(), server);
        wrapped.write_all(b"reply").await.unwrap();
        wrapped.flush().await.unwrap();
        let mut client = client;
        let mut got = [0u8; 5];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"reply");
    }
}
