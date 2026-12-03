// SPDX-License-Identifier: MPL-2.0

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};

use crate::proto::c2v1::ExecutorType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogChunk {
    pub stream: &'static str,
    pub chunk: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub error_message: String,
}

/// Executes a resolved command asynchronously, streaming stdout/stderr lines and
/// honoring both timeout and immediate abort cancellation.
pub async fn run_command(
    executor: ExecutorType,
    command: &str,
    timeout: Option<Duration>,
    log_tx: mpsc::Sender<LogChunk>,
    mut abort_rx: oneshot::Receiver<()>,
) -> ExecutionOutcome {
    let mut cmd = build_command(executor, command);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return ExecutionOutcome {
                exit_code: -1,
                error_message: format!("failed to spawn process: {err}"),
            };
        }
    };

    let stdout_task = child
        .stdout
        .take()
        .map(|s| tokio::spawn(pump_lines(s, "stdout", log_tx.clone())));
    let stderr_task = child
        .stderr
        .take()
        .map(|s| tokio::spawn(pump_lines(s, "stderr", log_tx)));

    let outcome = match timeout {
        Some(limit) => {
            tokio::select! {
                _ = &mut abort_rx => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    ExecutionOutcome {
                        exit_code: -1,
                        error_message: "aborted by C2 control action".to_string(),
                    }
                }
                _ = tokio::time::sleep(limit) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    ExecutionOutcome {
                        exit_code: -1,
                        error_message: format!("execution timed out after {}s", limit.as_secs()),
                    }
                }
                status = child.wait() => status_to_outcome(status),
            }
        }
        None => {
            tokio::select! {
                _ = &mut abort_rx => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    ExecutionOutcome {
                        exit_code: -1,
                        error_message: "aborted by C2 control action".to_string(),
                    }
                }
                status = child.wait() => status_to_outcome(status),
            }
        }
    };

    if let Some(t) = stdout_task {
        let _ = t.await;
    }
    if let Some(t) = stderr_task {
        let _ = t.await;
    }

    outcome
}

fn build_command(executor: ExecutorType, script: &str) -> Command {
    match executor {
        ExecutorType::Bash | ExecutorType::Unspecified => {
            if cfg!(windows) {
                let mut c = Command::new("cmd");
                c.args(["/C", script]);
                c
            } else {
                let mut c = Command::new("bash");
                c.args(["-c", script]);
                c
            }
        }
        ExecutorType::Powershell => {
            let bin = if cfg!(windows) { "powershell" } else { "pwsh" };
            let mut c = Command::new(bin);
            c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
            c
        }
        ExecutorType::Python => {
            let bin = if cfg!(windows) { "python" } else { "python3" };
            let mut c = Command::new(bin);
            c.args(["-c", script]);
            c
        }
    }
}

async fn pump_lines<R>(reader: R, stream_name: &'static str, tx: mpsc::Sender<LogChunk>)
where
    R: AsyncRead + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if tx
            .send(LogChunk {
                stream: stream_name,
                chunk: line,
            })
            .await
            .is_err()
        {
            break;
        }
    }
}

fn status_to_outcome(status: std::io::Result<std::process::ExitStatus>) -> ExecutionOutcome {
    match status {
        Ok(st) if st.success() => ExecutionOutcome {
            exit_code: st.code().unwrap_or(0),
            error_message: String::new(),
        },
        Ok(st) => {
            let code = st.code().unwrap_or(-1);
            ExecutionOutcome {
                exit_code: code,
                error_message: format!("process exited with status {code}"),
            }
        }
        Err(err) => ExecutionOutcome {
            exit_code: -1,
            error_message: format!("wait failed: {err}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streams_stdout_and_stderr_lines() {
        let (tx, mut rx) = mpsc::channel(16);
        let (_abort_tx, abort_rx) = oneshot::channel();
        let outcome = run_command(
            ExecutorType::Bash,
            "echo out-line; echo err-line >&2",
            Some(Duration::from_secs(5)),
            tx,
            abort_rx,
        )
        .await;

        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.error_message.is_empty());

        let mut logs = Vec::new();
        while let Ok(item) = rx.try_recv() {
            logs.push(item);
        }
        assert!(
            logs.iter()
                .any(|l| l.stream == "stdout" && l.chunk == "out-line")
        );
        assert!(
            logs.iter()
                .any(|l| l.stream == "stderr" && l.chunk == "err-line")
        );
    }

    #[tokio::test]
    async fn enforces_timeout_and_kills_child() {
        let (tx, _rx) = mpsc::channel(8);
        let (_abort_tx, abort_rx) = oneshot::channel();
        let outcome = run_command(
            ExecutorType::Bash,
            "sleep 5",
            Some(Duration::from_millis(120)),
            tx,
            abort_rx,
        )
        .await;

        assert_ne!(outcome.exit_code, 0);
        assert!(outcome.error_message.contains("timed out"));
    }

    #[tokio::test]
    async fn aborts_running_process_immediately() {
        let (tx, _rx) = mpsc::channel(8);
        let (abort_tx, abort_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = abort_tx.send(());
        });

        let outcome = run_command(
            ExecutorType::Bash,
            "sleep 5",
            Some(Duration::from_secs(10)),
            tx,
            abort_rx,
        )
        .await;

        assert_ne!(outcome.exit_code, 0);
        assert!(outcome.error_message.contains("aborted"));
    }
}
