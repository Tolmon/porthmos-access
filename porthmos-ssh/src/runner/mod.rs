use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use anyhow::anyhow;
use porthmos_vfs::{CommandOutput, CommandRunner, CommandStream, ErrorKind, ProtocolError, StreamEnd, async_trait};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf},
    sync::oneshot,
    task::JoinHandle,
};

use crate::{ExecChannel, Session, open_exec};

const MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_STREAM_STDERR_BYTES: usize = 4 * 1024;
const SINK_BUFFER: usize = 64 * 1024;

pub struct SshRunner {
    session: Arc<Session>,
}

impl SshRunner {
    pub fn new(session: Arc<Session>) -> Self {
        Self { session }
    }
}

fn failed(reason: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(ErrorKind::Other, anyhow!("{reason}"))
}

pub(crate) struct StreamReader {
    output: DuplexStream,
    task: JoinHandle<()>,
    reached_end: bool,
}

impl AsyncRead for StreamReader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let had_room = buf.remaining() > 0;
        let polled = Pin::new(&mut self.output).poll_read(cx, buf);
        if had_room && matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() == before {
            self.reached_end = true;
        }
        polled
    }
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        if !self.reached_end {
            self.task.abort();
        }
    }
}

pub(crate) struct SinkWriter {
    input: DuplexStream,
    ended: oneshot::Receiver<Result<(), String>>,
    outcome: Option<Result<(), String>>,
}

impl SinkWriter {
    fn poll_outcome(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), String>> {
        if let Some(outcome) = &self.outcome {
            return Poll::Ready(outcome.clone());
        }
        Pin::new(&mut self.ended).poll(cx).map(|ended| {
            let outcome = ended.unwrap_or_else(|_| Err("the connection ended before the data was stored".to_string()));
            self.outcome = Some(outcome.clone());
            outcome
        })
    }
}

impl AsyncWrite for SinkWriter {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match ready!(Pin::new(&mut self.input).poll_write(cx, data)) {
            Err(broken) => match ready!(self.poll_outcome(cx)) {
                Err(reason) => Poll::Ready(Err(io::Error::other(reason))),
                Ok(()) => Poll::Ready(Err(broken)),
            },
            written => Poll::Ready(written),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.input).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.input).poll_shutdown(cx))?;
        self.poll_outcome(cx).map(|outcome| outcome.map_err(io::Error::other))
    }
}

pub(crate) fn first_line(stderr: &[u8], status: Option<u32>) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().map(str::trim).find(|line| !line.is_empty()).map(str::to_string);
    line.unwrap_or_else(|| match status {
        Some(status) => format!("the command failed (exit {status})"),
        None => "the server did not run the command".to_string(),
    })
}

/// Pumps what is written into the channel; the writer's shutdown reports whether the command succeeded.
pub(crate) fn start_sink(channel: ExecChannel) -> SinkWriter {
    let (input, mut far) = tokio::io::duplex(SINK_BUFFER);
    let (ended_tx, ended) = oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = vec![0; SINK_BUFFER];
        loop {
            match far.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if channel.input.send(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
        drop(far);
        let _ = channel.input.close().await;
        let finished = channel.finish().await;
        let _ = ended_tx.send(match finished.status {
            Some(0) => Ok(()),
            status => Err(first_line(&finished.stderr, status)),
        });
    });
    SinkWriter { input, ended, outcome: None }
}

/// Hands back the command's output as it arrives; `end` builds what the end receiver yields.
pub(crate) fn start_stream<E: Send + 'static>(
    mut channel: ExecChannel, end: fn(Option<u32>, Vec<u8>) -> E,
) -> (StreamReader, oneshot::Receiver<E>) {
    channel.input.terminate_when_abandoned();
    let output = std::mem::replace(&mut channel.output, tokio::io::duplex(1).1);
    let (ended_tx, ended) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut finished = channel.finish().await;
        finished.stderr.truncate(MAX_STREAM_STDERR_BYTES);
        let _ = ended_tx.send(end(finished.status, finished.stderr));
    });
    (StreamReader { output, task, reached_end: false }, ended)
}

#[async_trait]
impl CommandRunner for SshRunner {
    async fn open_sink(&self, command: &str) -> Result<Box<dyn AsyncWrite + Send + Unpin>, ProtocolError> {
        Ok(Box::new(start_sink(open_exec(&self.session, command).await?)))
    }

    async fn run_with_input(&self, command: &str, input: &[u8]) -> Result<CommandOutput, ProtocolError> {
        let mut channel = open_exec(&self.session, command).await?;
        if !input.is_empty() {
            channel.input.send(input).await.map_err(failed)?;
        }
        channel.input.close().await.map_err(failed)?;
        let mut stdout = Vec::new();
        (&mut channel.output).take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut stdout).await.map_err(failed)?;
        if stdout.len() as u64 > MAX_OUTPUT_BYTES {
            return Err(failed("the command printed too much output"));
        }
        let finished = channel.finish().await;
        let Some(status) = finished.status else {
            return Err(failed("the server did not run the command"));
        };
        Ok(CommandOutput { stdout, stderr: finished.stderr, status: Some(status) })
    }
    async fn open_stream(&self, command: &str, input: &[u8]) -> Result<CommandStream, ProtocolError> {
        let channel = open_exec(&self.session, command).await?;
        if !input.is_empty() {
            channel.input.send(input).await.map_err(failed)?;
        }
        channel.input.close().await.map_err(failed)?;
        let (output, ended) = start_stream(channel, |status, stderr| StreamEnd { status, stderr });
        Ok(CommandStream { output: Box::new(output), ended })
    }
}

#[cfg(test)]
mod tests;
