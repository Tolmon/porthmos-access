use std::sync::Arc;

use porthmos_error::Error;
use porthmos_exec::{Command, CommandOutput, CommandStream, Exec, ExecError, Invocation, Privilege, StreamEnd};
use porthmos_vfs::{async_trait, shell_quote};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::{
    ExecChannel, Session, open_exec,
    runner::{start_sink, start_stream},
};

const MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;

/// Runs commands on the other end of an SSH connection, one exec channel per command.
// shortcut: Root is refused, not wrapped in sudo; the decision page does not say how remote elevation works.
pub struct SshExec {
    session: Arc<Session>,
}

impl SshExec {
    pub fn new(session: Arc<Session>) -> Self {
        Self { session }
    }

    async fn open(&self, command: &Command) -> Result<ExecChannel, ExecError> {
        let line = command_line(command)?;
        open_exec(&self.session, &line).await.map_err(|error| {
            Error::new("exec.ssh_channel_failed").cause(error).affects(describe(command)).fix("exec.check_connection")
        })
    }

    /// Sends `input` and closes the command's stdin.
    async fn feed(channel: &ExecChannel, command: &Command, input: &[u8]) -> Result<(), ExecError> {
        if !input.is_empty() {
            channel.input.send(input).await.map_err(|error| io_error(command, error))?;
        }
        channel.input.close().await.map_err(|error| io_error(command, error))
    }
}

/// The single line the server's shell runs: a program and its arguments are quoted one by one.
fn command_line(command: &Command) -> Result<String, ExecError> {
    if command.privilege == Privilege::Root {
        return Err(Error::new("exec.root_unsupported").affects(describe(command)).fix("exec.run_as_root_yourself"));
    }
    Ok(match &command.invocation {
        Invocation::Program { program, args } => {
            std::iter::once(program).chain(args).map(|word| shell_quote(word)).collect::<Vec<_>>().join(" ")
        }
        Invocation::Shell(line) => line.clone(),
    })
}

/// Names the command in `affects`: the program, never its arguments (they may hold secrets).
fn describe(command: &Command) -> String {
    match &command.invocation {
        Invocation::Program { program, .. } => program.clone(),
        Invocation::Shell(_) => "shell line".to_string(),
    }
}

fn io_error(command: &Command, error: std::io::Error) -> ExecError {
    Error::new("exec.io_failed").cause(error).affects(describe(command))
}

fn not_run(command: &Command) -> ExecError {
    Error::new("exec.not_run").affects(describe(command)).fix("exec.check_connection")
}

#[async_trait]
impl Exec for SshExec {
    async fn run_with_input(&self, command: &Command, input: &[u8]) -> Result<CommandOutput, ExecError> {
        let mut channel = self.open(command).await?;
        Self::feed(&channel, command, input).await?;
        let mut stdout = Vec::new();
        (&mut channel.output)
            .take(MAX_OUTPUT_BYTES + 1)
            .read_to_end(&mut stdout)
            .await
            .map_err(|error| io_error(command, error))?;
        if stdout.len() as u64 > MAX_OUTPUT_BYTES {
            return Err(Error::new("exec.output_too_large").affects(describe(command)).fix("exec.print_less"));
        }
        let finished = channel.finish().await;
        let Some(status) = finished.status else { return Err(not_run(command)) };
        Ok(CommandOutput { stdout, stderr: finished.stderr, status: Some(status) })
    }

    async fn open_stream(&self, command: &Command, input: &[u8]) -> Result<CommandStream, ExecError> {
        let channel = self.open(command).await?;
        Self::feed(&channel, command, input).await?;
        let (output, ended) = start_stream(channel, |status, stderr| StreamEnd { status, stderr });
        Ok(CommandStream { output: Box::new(output) as Box<dyn AsyncRead + Send + Unpin>, ended })
    }

    async fn open_sink(&self, command: &Command) -> Result<Box<dyn AsyncWrite + Send + Unpin>, ExecError> {
        Ok(Box::new(start_sink(self.open(command).await?)))
    }
}

#[cfg(test)]
mod tests;
