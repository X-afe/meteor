// SPDX-License-Identifier: MPL-2.0

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};

use crate::art::RunExecutor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogChunk {
    pub stream: &'static str,
    pub chunk: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub error_message: String,
    pub aborted: bool,
}

/// Executes a resolved command asynchronously, streaming stdout/stderr lines and
/// honoring both timeout and immediate process-tree abort cancellation.
pub async fn run_command(
    executor: RunExecutor,
    command: &str,
    timeout: Option<Duration>,
    log_tx: mpsc::Sender<LogChunk>,
    mut abort_rx: oneshot::Receiver<()>,
) -> ExecutionOutcome {
    let mut cmd = build_command(executor, command);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return ExecutionOutcome {
                exit_code: -1,
                error_message: format!("failed to spawn process: {err}"),
                aborted: false,
            };
        }
    };

    #[cfg(windows)]
    let mut job_guard = assign_kill_on_close_job(&child);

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
                    #[cfg(windows)]
                    kill_process_tree(&mut child, job_guard.as_mut()).await;
                    #[cfg(not(windows))]
                    kill_process_tree(&mut child).await;
                    ExecutionOutcome {
                        exit_code: -1,
                        error_message: "aborted by C2 control action".to_string(),
                        aborted: true,
                    }
                }
                _ = tokio::time::sleep(limit) => {
                    #[cfg(windows)]
                    kill_process_tree(&mut child, job_guard.as_mut()).await;
                    #[cfg(not(windows))]
                    kill_process_tree(&mut child).await;
                    ExecutionOutcome {
                        exit_code: -1,
                        error_message: format!("execution timed out after {}s", limit.as_secs()),
                        aborted: false,
                    }
                }
                status = child.wait() => status_to_outcome(status),
            }
        }
        None => {
            tokio::select! {
                _ = &mut abort_rx => {
                    #[cfg(windows)]
                    kill_process_tree(&mut child, job_guard.as_mut()).await;
                    #[cfg(not(windows))]
                    kill_process_tree(&mut child).await;
                    ExecutionOutcome {
                        exit_code: -1,
                        error_message: "aborted by C2 control action".to_string(),
                        aborted: true,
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

#[cfg(windows)]
struct WindowsJob(isize);

#[cfg(windows)]
impl WindowsJob {
    fn terminate(&mut self) -> bool {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::JobObjects::TerminateJobObject;
        if self.0 == 0 {
            return false;
        }
        let h = HANDLE(self.0 as *mut core::ffi::c_void);
        let ok = unsafe { TerminateJobObject(h, 1).is_ok() };
        unsafe {
            let _ = CloseHandle(h);
        }
        self.0 = 0;
        ok
    }
}

#[cfg(windows)]
impl Drop for WindowsJob {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        if self.0 != 0 {
            let h = HANDLE(self.0 as *mut core::ffi::c_void);
            unsafe {
                let _ = CloseHandle(h);
            }
            self.0 = 0;
        }
    }
}

#[cfg(windows)]
fn assign_kill_on_close_job(child: &Child) -> Option<WindowsJob> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    let raw = child.raw_handle()?;
    unsafe {
        let job = CreateJobObjectW(None, None).ok()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .is_err()
        {
            let _ = CloseHandle(job);
            return None;
        }
        if AssignProcessToJobObject(job, HANDLE(raw)).is_err() {
            let _ = CloseHandle(job);
            return None;
        }
        Some(WindowsJob(job.0 as isize))
    }
}

async fn kill_process_tree(child: &mut Child, #[cfg(windows)] job: Option<&mut WindowsJob>) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id()
            && let Ok(pgid) = i32::try_from(pid)
            && pgid > 0
        {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            const SIGKILL: i32 = 9;
            // SAFETY: child was spawned in its own process group (`process_group(0)`),
            // and `pgid > 0` ensures negating it signals only that descendant group.
            unsafe {
                let _ = kill(-pgid, SIGKILL);
            }
        }
    }
    #[cfg(windows)]
    {
        let killed_by_job = job.map(WindowsJob::terminate).unwrap_or(false);
        if !killed_by_job && let Some(pid) = child.id() {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

fn build_command(executor: RunExecutor, script: &str) -> Command {
    match executor {
        RunExecutor::Bash => {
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
        RunExecutor::CmdPrompt => {
            if cfg!(windows) {
                let mut c = Command::new("cmd");
                c.args(["/C", script]);
                c
            } else {
                let mut c = Command::new("sh");
                c.args(["-c", script]);
                c
            }
        }
        RunExecutor::Powershell => {
            let bin = if cfg!(windows) { "powershell" } else { "pwsh" };
            let mut c = Command::new(bin);
            c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
            c
        }
        RunExecutor::Python => {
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
            aborted: false,
        },
        Ok(st) => {
            let code = st.code().unwrap_or(-1);
            ExecutionOutcome {
                exit_code: code,
                error_message: format!("process exited with status {code}"),
                aborted: false,
            }
        }
        Err(err) => ExecutionOutcome {
            exit_code: -1,
            error_message: format!("wait failed: {err}"),
            aborted: false,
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
            RunExecutor::Bash,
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
            RunExecutor::Bash,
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
            RunExecutor::Bash,
            "sleep 5",
            Some(Duration::from_secs(10)),
            tx,
            abort_rx,
        )
        .await;

        assert_ne!(outcome.exit_code, 0);
        assert!(outcome.error_message.contains("aborted"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn aborts_grandchild_process_group_without_pipe_hang() {
        let (tx, _rx) = mpsc::channel(8);
        let (abort_tx, abort_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = abort_tx.send(());
        });

        let started = std::time::Instant::now();
        let outcome = run_command(
            RunExecutor::Bash,
            "sleep 30 & wait",
            Some(Duration::from_secs(10)),
            tx,
            abort_rx,
        )
        .await;

        assert_ne!(outcome.exit_code, 0);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
