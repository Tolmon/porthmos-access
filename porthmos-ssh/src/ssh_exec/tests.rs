use std::{sync::Arc, time::Duration};

use porthmos_exec::{Command, Exec, Privilege};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use super::{SshExec, command_line};
use crate::testing::{Options, SshServer};

async fn exec(server: &SshServer) -> SshExec {
    SshExec::new(Arc::new(server.session().await))
}

#[test]
fn arguments_are_quoted_one_by_one_and_a_shell_line_is_left_alone() {
    let program = Command::new("echo").arg("a b").arg("it's").arg("$HOME");
    assert_eq!(command_line(&program).unwrap(), r"'echo' 'a b' 'it'\''s' '$HOME'");
    assert_eq!(command_line(&Command::shell("ls | wc -l")).unwrap(), "ls | wc -l");
}

#[test]
fn root_is_refused_without_naming_the_arguments() {
    let error = command_line(&Command::new("systemctl").arg("secret").privilege(Privilege::Root)).unwrap_err();
    assert_eq!(error.code, "exec.root_unsupported");
    assert_eq!(error.affects, "systemctl");
    assert_eq!(error.fix.as_deref(), Some("exec.run_as_root_yourself"));
}

#[tokio::test]
async fn run_returns_output_stderr_and_a_non_zero_status_as_ok() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let output = exec.run(&Command::shell("echo out; echo err >&2; exit 3")).await.unwrap();

    assert_eq!((output.stdout, output.stderr, output.status), (b"out\n".to_vec(), b"err\n".to_vec(), Some(3)));
}

#[tokio::test]
async fn run_passes_arguments_without_a_shell_and_feeds_stdin() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let echoed = exec.run(&Command::new("echo").arg("a  b;").arg("$HOME")).await.unwrap();
    let fed = exec.run_with_input(&Command::new("cat"), b"in").await.unwrap();

    assert_eq!(echoed.stdout, b"a  b; $HOME\n");
    assert_eq!(fed.stdout, b"in");
}

#[tokio::test]
async fn a_missing_program_is_a_status_not_an_error() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let output = exec.run(&Command::new("porthmos-no-such-program")).await.unwrap();

    assert_eq!(output.status, Some(127));
}

#[tokio::test]
async fn root_is_refused_before_a_channel_is_opened() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let error = exec.run(&Command::new("true").privilege(Privilege::Root)).await.unwrap_err();

    assert_eq!(error.code, "exec.root_unsupported");
    assert_eq!(server.started_commands(), 0);
}

#[tokio::test]
async fn too_much_output_is_an_error() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let error = exec.run(&Command::shell("head -c 5000000 /dev/zero")).await.unwrap_err();

    assert_eq!(error.code, "exec.output_too_large");
}

#[tokio::test]
async fn a_server_that_runs_nothing_is_an_error() {
    let server = SshServer::start(Options { refuse_exec: true, ..Default::default() }).await;
    let exec = exec(&server).await;

    let error = exec.run(&Command::new("true")).await.unwrap_err();

    assert!(matches!(&*error.code, "exec.ssh_channel_failed" | "exec.not_run" | "exec.io_failed"), "{error}");
}

#[tokio::test]
async fn a_stream_hands_back_bytes_early_then_reports_status_and_stderr() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let mut stream = exec.open_stream(&Command::shell("echo first; echo err >&2; exit 4"), &[]).await.unwrap();
    let mut text = Vec::new();
    timeout(Duration::from_secs(20), stream.output.read_to_end(&mut text)).await.unwrap().unwrap();
    let end = timeout(Duration::from_secs(5), stream.ended).await.unwrap().unwrap();

    assert_eq!((text, end.status, end.stderr), (b"first\n".to_vec(), Some(4), b"err\n".to_vec()));
}

#[tokio::test]
async fn dropping_a_stream_mid_run_asks_the_server_to_terminate_the_command() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;

    let mut stream = exec.open_stream(&Command::shell("echo first; sleep 30"), &[]).await.unwrap();
    let mut buffer = [0u8; 6];
    timeout(Duration::from_secs(5), stream.output.read_exact(&mut buffer)).await.unwrap().unwrap();
    drop(stream);

    for _ in 0..100 {
        if !server.received_signals().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.received_signals(), ["TERM"]);
}

#[tokio::test]
async fn a_sink_stores_what_is_written_and_reports_a_failed_command() {
    let server = SshServer::start(Default::default()).await;
    let exec = exec(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("stored");

    let mut sink = exec.open_sink(&Command::new("tee").arg(file.to_string_lossy())).await.unwrap();
    sink.write_all(&[7u8; 200_000]).await.unwrap();
    sink.shutdown().await.unwrap();

    assert_eq!(std::fs::read(&file).unwrap(), [7u8; 200_000]);
    let mut refused = exec.open_sink(&Command::shell("echo no room >&2; exit 1")).await.unwrap();
    let _ = refused.write_all(b"x").await;
    assert_eq!(refused.shutdown().await.unwrap_err().to_string(), "no room");
}
