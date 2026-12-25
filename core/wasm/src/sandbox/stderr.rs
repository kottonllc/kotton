// SPDX-License-Identifier: AGPL-3.0-or-later
//! The app's standard error: the runner's own, up to [`APP_STDERR_MAX`].

use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::{OutputStream, Pollable, StreamError, StreamResult};
use wasmtime_wasi_io::bytes::Bytes;

use crate::limits::APP_STDERR_MAX;

/// What one app may write to `W`, over the instance's life.
///
/// Every stream the app opens on its standard error shares this one count. Past the cap a
/// line says so, once, and what follows is dropped. The app is not told: a write it makes
/// while it fails is not a second failure.
pub(super) struct AppStderr<W>(Arc<Mutex<Passed<W>>>);

struct Passed<W> {
    to: W,
    /// What may still pass. `None` once the marker is written.
    left: Option<usize>,
}

impl<W: Write> AppStderr<W> {
    pub(super) fn new(to: W) -> Self {
        Self(Arc::new(Mutex::new(Passed {
            to,
            left: Some(APP_STDERR_MAX),
        })))
    }

    fn pass(&self, bytes: &[u8]) -> io::Result<()> {
        let passed = &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(left) = passed.left else {
            return Ok(());
        };
        if bytes.len() <= left {
            passed.left = Some(left - bytes.len());
            return passed.to.write_all(bytes);
        }
        passed.left = None;
        passed.to.write_all(&bytes[..left])?;
        writeln!(
            passed.to,
            "\n[over the limit: the app wrote more than {APP_STDERR_MAX} bytes to its standard error, and the rest is dropped]"
        )
    }

    fn flushed(&self) -> io::Result<()> {
        let mut passed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        passed.to.flush()
    }
}

impl<W> Clone for AppStderr<W> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<W> IsTerminal for AppStderr<W> {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl<W: Write + Send + 'static> StdoutStream for AppStderr<W> {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(self.clone())
    }

    fn p2_stream(&self) -> Box<dyn OutputStream> {
        Box::new(self.clone())
    }
}

fn failed(e: io::Error) -> StreamError {
    StreamError::LastOperationFailed(e.into())
}

impl<W: Write + Send + 'static> OutputStream for AppStderr<W> {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        self.pass(&bytes).map_err(failed)
    }

    fn flush(&mut self) -> StreamResult<()> {
        self.flushed().map_err(failed)
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(64 * 1024)
    }
}

#[wasmtime_wasi::async_trait]
impl<W: Write + Send + 'static> Pollable for AppStderr<W> {
    async fn ready(&mut self) {}
}

impl<W: Write> AsyncWrite for AppStderr<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.pass(bytes).map(|()| bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.flushed())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exactly the cap passes with nothing added. The byte after it is dropped and a line
    /// says so, once, whichever of the app's streams it was written to.
    #[test]
    fn an_apps_standard_error_passes_up_to_its_cap_and_then_says_so_once() {
        let stderr = AppStderr::new(Vec::new());
        let written = || stderr.0.lock().unwrap().to.clone();
        let (mut one, mut two) = (stderr.p2_stream(), stderr.p2_stream());
        one.write(vec![b'a'; APP_STDERR_MAX - 1].into()).unwrap();
        two.write(b"b".as_slice().into()).unwrap();
        assert_eq!(written().len(), APP_STDERR_MAX);
        assert_eq!(written().last(), Some(&b'b'));

        two.write(b"later".as_slice().into()).unwrap();
        let after = String::from_utf8(written().split_off(APP_STDERR_MAX)).unwrap();
        assert!(after.starts_with("\n[over the limit: "), "{after}");
        assert!(
            after.ends_with("]\n") && !after.contains("later"),
            "{after}"
        );
        one.write(b"later".as_slice().into()).unwrap();
        assert_eq!(written().len(), APP_STDERR_MAX + after.len());
    }
}
