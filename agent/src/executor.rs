// SPDX-License-Identifier: MPL-2.0

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::art::RunExecutor;

/// Time left to read the last output once the process tree is killed.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Maximum raw bytes buffered per emitted log chunk.
/// Keeping this at 64 KiB caps worst-case 3x UTF-8 replacement expansion
/// (`U+FFFD`) at 192 KiB, well below gRPC's default 4 MiB receive limit.
const MAX_CHUNK_BYTES: usize = 64 * 1024;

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
///
/// The command is finished when its shell has exited and its output is closed. A background
/// process that keeps the output open is therefore still covered by the timeout and the abort.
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

    let mut pumps: Vec<JoinHandle<()>> = Vec::with_capacity(2);
    if let Some(out) = child.stdout.take() {
        pumps.push(tokio::spawn(pump_lines(out, "stdout", log_tx.clone())));
    }
    if let Some(err) = child.stderr.take() {
        pumps.push(tokio::spawn(pump_lines(err, "stderr", log_tx)));
    }

    let deadline = async {
        match timeout {
            Some(limit) => {
                tokio::time::sleep(limit).await;
                limit
            }
            None => std::future::pending().await,
        }
    };

    let interrupted = tokio::select! {
        _ = &mut abort_rx => ExecutionOutcome {
            exit_code: -1,
            error_message: "aborted by C2 control action".to_string(),
            aborted: true,
        },
        limit = deadline => ExecutionOutcome {
            exit_code: -1,
            error_message: format!("execution timed out after {}s", limit.as_secs()),
            aborted: false,
        },
        status = async {
            // Drain output before reaping so the shell PID/PGID (Unix zombie) and process HANDLE
            // (Windows) stay pinned until kill_process_tree finishes on timeout or abort.
            for pump in &mut pumps {
                let _ = pump.await;
            }
            child.wait().await
        } => return status_to_outcome(status),
    };

    #[cfg(windows)]
    kill_process_tree(&mut child, job_guard.as_mut()).await;
    #[cfg(not(windows))]
    kill_process_tree(&mut child).await;

    // A process that left the group survives the kill and can keep the output open: stop reading.
    let grace = tokio::time::Instant::now() + DRAIN_GRACE;
    for pump in &mut pumps {
        if !pump.is_finished() && tokio::time::timeout_at(grace, &mut *pump).await.is_err() {
            pump.abort();
            let _ = pump.await;
        }
    }

    interrupted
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

/// Returns the length of the leading slice to emit now while leaving at most
/// 3 trailing bytes that start an incomplete multi-byte UTF-8 sequence.
fn utf8_safe_prefix_len(bytes: &[u8]) -> usize {
    let start = bytes.len().saturating_sub(3);
    for idx in start..bytes.len() {
        match std::str::from_utf8(&bytes[idx..]) {
            Ok(_) => return bytes.len(),
            Err(err) if err.error_len().is_none() => return idx + err.valid_up_to(),
            Err(_) => {}
        }
    }
    bytes.len()
}

async fn pump_lines<R>(reader: R, stream_name: &'static str, tx: mpsc::Sender<LogChunk>)
where
    R: AsyncRead + Unpin,
{
    // Commands can print any bytes (OEM code pages, binary files): replace what is not UTF-8
    // instead of stopping, which would lose the rest and close the pipe under the process.
    // Emit on newlines for lines within MAX_CHUNK_BYTES, and flush bounded chunks when output
    // lacks newlines while carrying over up to 3 trailing incomplete UTF-8 bytes.
    let mut reader = BufReader::with_capacity(MAX_CHUNK_BYTES, reader);
    let mut buf = Vec::with_capacity(MAX_CHUNK_BYTES);
    while let Ok(available) = reader.fill_buf().await {
        if available.is_empty() {
            // EOF: flush any trailing bytes (including incomplete UTF-8) lossily.
            if !buf.is_empty() {
                let chunk = String::from_utf8_lossy(&buf).into_owned();
                let _ = tx
                    .send(LogChunk {
                        stream: stream_name,
                        chunk,
                    })
                    .await;
            }
            break;
        }

        let remaining = MAX_CHUNK_BYTES.saturating_sub(buf.len());
        let slice = &available[..available.len().min(remaining)];
        if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
            buf.extend_from_slice(&slice[..nl_pos]);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let chunk = String::from_utf8_lossy(&buf).into_owned();
            buf.clear();
            if tx
                .send(LogChunk {
                    stream: stream_name,
                    chunk,
                })
                .await
                .is_err()
            {
                break;
            }
            continue;
        }

        buf.extend_from_slice(slice);
        let consumed = slice.len();
        reader.consume(consumed);

        if buf.len() == MAX_CHUNK_BYTES {
            let split = utf8_safe_prefix_len(&buf);
            if split > 0 {
                let chunk = String::from_utf8_lossy(&buf[..split]).into_owned();
                buf.drain(..split);
                if tx
                    .send(LogChunk {
                        stream: stream_name,
                        chunk,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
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

    #[tokio::test]
    async fn keeps_output_after_non_utf8_bytes() {
        let (tx, mut rx) = mpsc::channel(16);
        let (_abort_tx, abort_rx) = oneshot::channel();
        let outcome = run_command(
            RunExecutor::Bash,
            r"printf 'first\ncaf\351\r\nlast\n'",
            Some(Duration::from_secs(5)),
            tx,
            abort_rx,
        )
        .await;

        assert_eq!(outcome.exit_code, 0, "{}", outcome.error_message);
        let mut chunks = Vec::new();
        while let Ok(item) = rx.try_recv() {
            chunks.push(item.chunk);
        }
        assert_eq!(chunks, ["first", "caf\u{fffd}", "last"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_covers_background_process_holding_output() {
        let (tx, _rx) = mpsc::channel(8);
        let (_abort_tx, abort_rx) = oneshot::channel();
        let started = std::time::Instant::now();
        let outcome = run_command(
            RunExecutor::Bash,
            "sleep 30 &",
            Some(Duration::from_millis(500)),
            tx,
            abort_rx,
        )
        .await;

        assert!(outcome.error_message.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn abort_covers_background_process_holding_output() {
        let (tx, _rx) = mpsc::channel(8);
        let (abort_tx, abort_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = abort_tx.send(());
        });

        let started = std::time::Instant::now();
        let outcome = run_command(RunExecutor::Bash, "sleep 30 &", None, tx, abort_rx).await;

        assert!(outcome.aborted);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    struct PidFileGuard {
        path: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl PidFileGuard {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "meteor-exec-{label}-{}-{id}.pid",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            Self { path }
        }

        fn read_pid(&self) -> Option<i32> {
            std::fs::read_to_string(&self.path)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .filter(|&pid| pid > 0)
        }
    }

    #[cfg(unix)]
    impl Drop for PidFileGuard {
        fn drop(&mut self) {
            if let Some(pid) = self.read_pid() {
                unsafe extern "C" {
                    fn kill(pid: i32, sig: i32) -> i32;
                }
                // Best-effort cleanup so a failing assertion cannot leave a sleep process behind.
                unsafe {
                    let _ = kill(pid, 9);
                }
            }
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[cfg(unix)]
    fn is_process_gone(pid: i32) -> bool {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // SAFETY: signal 0 only probes existence without delivering a signal.
        if unsafe { kill(pid, 0) } != 0 {
            return true;
        }
        // Under a container PID 1 that delays reaping, a killed child can briefly remain a zombie.
        #[cfg(target_os = "linux")]
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(after_comm) = stat.rsplit_once(')')
        {
            return after_comm.1.trim_start().starts_with('Z');
        }
        false
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_process_group_when_shell_exits_early() {
        let guard = PidFileGuard::new("pg-kill");
        let pidfile = guard.path.display();
        let script = format!("sleep 30 &\necho $! > '{pidfile}'");

        let (tx, mut rx) = mpsc::channel(8);
        let (_abort_tx, abort_rx) = oneshot::channel();
        let started = std::time::Instant::now();
        let outcome = run_command(
            RunExecutor::Bash,
            &script,
            Some(Duration::from_millis(300)),
            tx,
            abort_rx,
        )
        .await;

        assert!(outcome.error_message.contains("timed out"), "{outcome:?}");
        // Returning well before DRAIN_GRACE proves EOF came from killing the process group.
        assert!(
            started.elapsed() < DRAIN_GRACE,
            "elapsed: {:?}",
            started.elapsed()
        );
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));

        let bg_pid = guard.read_pid().expect("background pid should be recorded");
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !is_process_gone(bg_pid) && std::time::Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            is_process_gone(bg_pid),
            "background process {bg_pid} should have been killed with the process group"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timeout_aborts_pumps_and_drops_tx_for_setsid_child() {
        let guard = PidFileGuard::new("setsid");
        let pidfile = guard.path.display();
        let script = format!("setsid sh -c 'echo $$ > \"$1\"; exec sleep 30' _ '{pidfile}' &");

        let (tx, mut rx) = mpsc::channel(8);
        let (_abort_tx, abort_rx) = oneshot::channel();
        let started = std::time::Instant::now();
        let outcome = run_command(
            RunExecutor::Bash,
            &script,
            Some(Duration::from_millis(200)),
            tx,
            abort_rx,
        )
        .await;

        assert!(outcome.error_message.contains("timed out"), "{outcome:?}");
        assert!(started.elapsed() >= DRAIN_GRACE);
        assert!(started.elapsed() < Duration::from_secs(5));
        // `pump.abort(); let _ = pump.await;` must drop all `log_tx` clones before returning.
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(
            guard.read_pid().is_some(),
            "setsid child pid should be recorded"
        );
    }

    #[tokio::test]
    async fn bounds_large_newline_free_invalid_binary_output() {
        const INPUT_LEN: usize = 2 * 1024 * 1024 + 512 * 1024;
        let data = vec![0xFFu8; INPUT_LEN];
        let (tx, mut rx) = mpsc::channel::<LogChunk>(16);

        let collector = tokio::spawn(async move {
            let mut chunks = Vec::new();
            while let Some(item) = rx.recv().await {
                chunks.push(item.chunk);
            }
            chunks
        });

        pump_lines(std::io::Cursor::new(data), "stdout", tx).await;
        let chunks = collector.await.expect("collector should complete");

        assert_eq!(chunks.len(), INPUT_LEN / MAX_CHUNK_BYTES);
        let mut total_replacements = 0usize;
        for chunk in &chunks {
            assert!(!chunk.is_empty());
            assert!(chunk.len() <= MAX_CHUNK_BYTES * 3);
            assert!(chunk.len() < 4 * 1024 * 1024);
            assert!(chunk.chars().all(|c| c == '\u{fffd}'));
            total_replacements += chunk.chars().count();
        }
        assert_eq!(total_replacements, INPUT_LEN);
    }

    #[tokio::test]
    async fn preserves_multibyte_utf8_across_chunk_boundary() {
        let cases = [
            (MAX_CHUNK_BYTES - 1, "\u{1f980}"), // 1 + 3 split across boundary
            (MAX_CHUNK_BYTES - 2, "\u{1f980}"), // 2 + 2 split across boundary
            (MAX_CHUNK_BYTES - 3, "\u{1f980}"), // 3 + 1 split across boundary
            (MAX_CHUNK_BYTES - 1, "\u{20ac}"),  // 1 + 2 split across boundary
            (MAX_CHUNK_BYTES - 2, "\u{20ac}"),  // 2 + 1 split across boundary
            (MAX_CHUNK_BYTES - 1, "\u{00e9}"),  // 1 + 1 split across boundary
        ];

        for (prefix_len, ch) in cases {
            let mut data = vec![b'a'; prefix_len];
            data.extend_from_slice(ch.as_bytes());
            data.extend_from_slice(b"tail\n");

            let (tx, mut rx) = mpsc::channel(8);
            pump_lines(std::io::Cursor::new(data), "stdout", tx).await;

            let mut combined = String::new();
            while let Ok(item) = rx.try_recv() {
                assert!(item.chunk.len() <= MAX_CHUNK_BYTES * 3);
                combined.push_str(&item.chunk);
            }
            let expected = format!("{}{}tail", "a".repeat(prefix_len), ch);
            assert_eq!(combined, expected, "split at prefix_len={prefix_len}");
            assert!(!combined.contains('\u{fffd}'));
        }

        // Invalid byte immediately preceding a 4-byte character split across the boundary.
        let mut data = vec![b'a'; MAX_CHUNK_BYTES - 2];
        data.push(0xFF);
        data.extend_from_slice("\u{1f980}ok\n".as_bytes());

        let (tx, mut rx) = mpsc::channel(8);
        pump_lines(std::io::Cursor::new(data), "stdout", tx).await;

        let mut combined = String::new();
        while let Ok(item) = rx.try_recv() {
            combined.push_str(&item.chunk);
        }
        assert_eq!(
            combined,
            format!("{}\u{fffd}\u{1f980}ok", "a".repeat(MAX_CHUNK_BYTES - 2))
        );
    }

    #[tokio::test]
    async fn flushes_trailing_incomplete_utf8_at_eof() {
        let (tx, mut rx) = mpsc::channel(8);
        pump_lines(
            std::io::Cursor::new(b"prefix\xf0\x9f".to_vec()),
            "stdout",
            tx,
        )
        .await;
        let mut chunks = Vec::new();
        while let Ok(item) = rx.try_recv() {
            chunks.push(item.chunk);
        }
        assert_eq!(chunks, ["prefix\u{fffd}"]);

        let mut data = vec![b'a'; MAX_CHUNK_BYTES - 1];
        data.extend_from_slice(&[0xF0, 0x9F, 0xA6]);
        let (tx, mut rx) = mpsc::channel(8);
        pump_lines(std::io::Cursor::new(data), "stdout", tx).await;
        let mut chunks = Vec::new();
        while let Ok(item) = rx.try_recv() {
            chunks.push(item.chunk);
        }
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], "a".repeat(MAX_CHUNK_BYTES - 1));
        assert_eq!(chunks[1], "\u{fffd}");

        let mut overlong = vec![b'a'; MAX_CHUNK_BYTES - 2];
        overlong.extend_from_slice(&[0xE0, 0x80]);
        let (tx, mut rx) = mpsc::channel(8);
        pump_lines(std::io::Cursor::new(overlong), "stdout", tx).await;
        let mut combined = String::new();
        while let Ok(item) = rx.try_recv() {
            combined.push_str(&item.chunk);
        }
        assert_eq!(
            combined,
            format!("{}\u{fffd}\u{fffd}", "a".repeat(MAX_CHUNK_BYTES - 2))
        );
    }
}
