// SPDX-License-Identifier: MPL-2.0

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::time::Duration;

use chrono::Utc;
use tokio::sync::{mpsc, oneshot};

use crate::art::resolve_payload;
use crate::executor::{LogChunk, run_command};
use crate::host::{collect_heartbeat, is_elevated};
use crate::proto::c2v1::{
    AgentEvent, ControlAction, ControlActionType, CoreCommand, ExecuteTask, ExecutorType,
    TaskCompleted, TaskLog, TaskStarted, agent_event, core_command,
};

#[derive(Debug, Clone)]
struct QueuedTask {
    priority: i32,
    seq: u64,
    task: ExecuteTask,
}

impl PartialEq for QueuedTask {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}

impl Eq for QueuedTask {}

impl Ord for QueuedTask {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for QueuedTask {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct RunningTask {
    abort_tx: tokio::sync::watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

/// Coordinates queued and running tasks, control actions, and telemetry emission.
pub struct Scheduler {
    agent_id: String,
    max_workers: usize,
    paused_global: bool,
    paused_tasks: HashSet<String>,
    next_seq: u64,
    max_priority: i32,
    queue: BinaryHeap<QueuedTask>,
    running: HashMap<String, RunningTask>,
    kill_switch_tx: tokio::sync::watch::Sender<bool>,
    event_tx: mpsc::Sender<AgentEvent>,
    done_tx: mpsc::Sender<String>,
    done_rx: mpsc::Receiver<String>,
}

impl Scheduler {
    pub fn new(agent_id: String, max_workers: usize, event_tx: mpsc::Sender<AgentEvent>) -> Self {
        let (done_tx, done_rx) = mpsc::channel(64);
        let (kill_switch_tx, _) = tokio::sync::watch::channel(false);
        Self {
            agent_id,
            max_workers: max_workers.max(1),
            paused_global: false,
            paused_tasks: HashSet::new(),
            next_seq: 0,
            max_priority: 0,
            queue: BinaryHeap::new(),
            running: HashMap::new(),
            kill_switch_tx,
            event_tx,
            done_tx,
            done_rx,
        }
    }

    pub fn active_workers(&self) -> u32 {
        self.running.len() as u32
    }

    pub fn queue_depth(&self) -> u32 {
        self.queue.len() as u32
    }

    #[cfg(test)]
    pub fn is_paused_global(&self) -> bool {
        self.paused_global
    }

    /// Runs the scheduler event loop until `cmd_rx` closes or `shutdown` triggers.
    pub async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<CoreCommand>,
        heartbeat_interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut hb_tick = tokio::time::interval(heartbeat_interval);
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        self.abort_all_running().await;
                        self.join_all_running().await;
                        break;
                    }
                }
                _ = hb_tick.tick() => {
                    let hb = collect_heartbeat(self.active_workers(), self.queue_depth());
                    self.send_event(agent_event::Kind::Heartbeat(hb)).await;
                }
                Some(finished_id) = self.done_rx.recv() => {
                    self.running.remove(&finished_id);
                    self.dispatch_ready().await;
                }
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => self.handle_command(cmd).await,
                        None => {
                            self.abort_all_running().await;
                            self.join_all_running().await;
                            break;
                        }
                    }
                }
            }
        }
    }

    pub async fn handle_command(&mut self, cmd: CoreCommand) {
        match cmd.kind {
            Some(core_command::Kind::ExecuteTask(task)) => {
                self.enqueue_task(task);
                self.dispatch_ready().await;
            }
            Some(core_command::Kind::ControlAction(action)) => {
                self.handle_control_action(action).await;
            }
            Some(core_command::Kind::Ping(_)) => {
                let hb = collect_heartbeat(self.active_workers(), self.queue_depth());
                self.send_event(agent_event::Kind::Heartbeat(hb)).await;
            }
            None => {}
        }
    }

    fn enqueue_task(&mut self, task: ExecuteTask) {
        self.next_seq += 1;
        if task.priority > self.max_priority {
            self.max_priority = task.priority;
        }
        self.queue.push(QueuedTask {
            priority: task.priority,
            seq: self.next_seq,
            task,
        });
    }

    async fn handle_control_action(&mut self, action: ControlAction) {
        if action.global_kill_switch {
            self.paused_global = true;
            let _ = self.kill_switch_tx.send(true);
            let drained: Vec<_> = self.queue.drain().collect();
            for item in drained {
                self.paused_tasks.remove(&item.task.task_id);
                self.emit_aborted(&item.task.task_id, "aborted by global kill switch")
                    .await;
            }
            self.abort_all_running().await;
            return;
        }

        let Ok(kind) = ControlActionType::try_from(action.action) else {
            return;
        };

        match kind {
            ControlActionType::Pause => {
                if action.task_id.is_empty() {
                    self.paused_global = true;
                } else {
                    self.paused_tasks.insert(action.task_id);
                }
            }
            ControlActionType::Resume => {
                if action.task_id.is_empty() {
                    self.paused_global = false;
                    let _ = self.kill_switch_tx.send(false);
                } else {
                    self.paused_tasks.remove(&action.task_id);
                }
                self.dispatch_ready().await;
            }
            ControlActionType::Prioritize => {
                if !action.task_id.is_empty() {
                    self.promote_task(&action.task_id);
                    self.dispatch_ready().await;
                }
            }
            ControlActionType::Abort => {
                let task_id = action.task_id.trim();
                if !task_id.is_empty() {
                    if let Some(task) = self.running.get(task_id) {
                        let _ = task.abort_tx.send(true);
                    } else if self.remove_queued(task_id) {
                        self.paused_tasks.remove(task_id);
                        self.emit_aborted(task_id, "aborted while queued").await;
                    } else {
                        self.emit_task_log(
                            task_id,
                            "stderr",
                            &format!(
                                "abort ignored: task '{task_id}' is neither running nor queued"
                            ),
                        )
                        .await;
                    }
                } else if !self.running.is_empty() {
                    self.abort_all_running().await;
                } else {
                    self.emit_task_log(
                        "",
                        "stderr",
                        "abort ignored: no running task matched empty task_id",
                    )
                    .await;
                }
            }
            ControlActionType::Unspecified => {}
        }
    }

    fn promote_task(&mut self, task_id: &str) {
        let mut items: Vec<QueuedTask> = self.queue.drain().collect();
        self.max_priority = self.max_priority.saturating_add(1);
        for item in &mut items {
            if item.task.task_id == task_id {
                item.priority = self.max_priority;
            }
        }
        self.queue.extend(items);
    }

    fn remove_queued(&mut self, task_id: &str) -> bool {
        let mut items: Vec<QueuedTask> = self.queue.drain().collect();
        let before = items.len();
        items.retain(|q| q.task.task_id != task_id);
        let removed = items.len() < before;
        self.queue.extend(items);
        removed
    }

    async fn abort_all_running(&mut self) {
        for task in self.running.values() {
            let _ = task.abort_tx.send(true);
        }
    }

    async fn join_all_running(&mut self) {
        let handles: Vec<_> = self.running.drain().map(|(_, t)| t.handle).collect();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for handle in handles {
                let _ = handle.await;
            }
        })
        .await;
    }

    async fn dispatch_ready(&mut self) {
        if self.paused_global {
            return;
        }

        let mut skipped_paused = Vec::new();
        while self.running.len() < self.max_workers {
            let Some(item) = self.queue.pop() else {
                break;
            };
            if self.paused_tasks.contains(&item.task.task_id) {
                skipped_paused.push(item);
                continue;
            }
            self.start_task(item.task).await;
        }
        self.queue.extend(skipped_paused);
    }

    async fn start_task(&mut self, task: ExecuteTask) {
        let exec_type = ExecutorType::try_from(task.executor).unwrap_or(ExecutorType::Unspecified);
        let art_test = (!task.art_test.trim().is_empty()).then_some(task.art_test.as_str());
        let resolved =
            match resolve_payload(&task.payload, exec_type, std::env::consts::OS, art_test) {
                Ok(r) => r,
                Err(err) => {
                    self.emit_aborted(&task.task_id, &err).await;
                    return;
                }
            };

        let started_at = Utc::now().to_rfc3339();
        self.send_event(agent_event::Kind::TaskStarted(TaskStarted {
            task_id: task.task_id.clone(),
            started_at_rfc3339: started_at,
            target_host: task.target_host.clone(),
            mitre_technique_id: task.mitre_technique_id.clone(),
            process_cmd_hash: resolved.process_cmd_hash.clone(),
        }))
        .await;

        if resolved.elevation_required && !is_elevated() {
            let label = resolved.test_name.as_deref().unwrap_or(&task.task_id);
            self.emit_task_log(
                &task.task_id,
                "stderr",
                &format!(
                    "warning: atomic test '{label}' requires elevated privileges but agent is running unprivileged"
                ),
            )
            .await;
        }
        if !resolved.dependencies.is_empty() {
            let summary: Vec<&str> = resolved
                .dependencies
                .iter()
                .map(|d| {
                    if d.description.is_empty() {
                        "unnamed dependency"
                    } else {
                        d.description.as_str()
                    }
                })
                .collect();
            self.emit_task_log(
                &task.task_id,
                "stdout",
                &format!(
                    "[art] {} dependency requirement(s): {}",
                    resolved.dependencies.len(),
                    summary.join("; ")
                ),
            )
            .await;
        }

        let (abort_tx, mut abort_rx) = tokio::sync::watch::channel(false);

        let agent_id = self.agent_id.clone();
        let event_tx = self.event_tx.clone();
        let done_tx = self.done_tx.clone();
        let task_id = task.task_id.clone();
        let timeout = (task.timeout_sec > 0).then(|| Duration::from_secs(task.timeout_sec as u64));
        let mut kill_rx = self.kill_switch_tx.subscribe();

        let handle = tokio::spawn(async move {
            let (log_tx, mut log_rx) = mpsc::channel::<LogChunk>(64);
            let log_event_tx = event_tx.clone();
            let log_agent_id = agent_id.clone();
            let log_task_id = task_id.clone();

            let log_forwarder = tokio::spawn(async move {
                while let Some(chunk) = log_rx.recv().await {
                    let evt = AgentEvent {
                        agent_id: log_agent_id.clone(),
                        kind: Some(agent_event::Kind::TaskLog(TaskLog {
                            task_id: log_task_id.clone(),
                            stream: chunk.stream.to_string(),
                            chunk: chunk.chunk,
                        })),
                    };
                    if log_event_tx.send(evt).await.is_err() {
                        break;
                    }
                }
            });

            let (main_abort_tx, main_abort_rx) = oneshot::channel();
            let mut main_abort_watch = abort_rx.clone();
            let main_watcher = tokio::spawn(async move {
                if *main_abort_watch.borrow() {
                    let _ = main_abort_tx.send(());
                    return;
                }
                while main_abort_watch.changed().await.is_ok() {
                    if *main_abort_watch.borrow() {
                        let _ = main_abort_tx.send(());
                        break;
                    }
                }
            });

            let mut outcome = run_command(
                resolved.executor,
                &resolved.command,
                timeout,
                log_tx.clone(),
                main_abort_rx,
            )
            .await;
            main_watcher.abort();

            if let Some(cleanup) = resolved.cleanup_command
                && !outcome.aborted
                && !*kill_rx.borrow()
                && !*abort_rx.borrow()
            {
                let (cleanup_abort_tx, cleanup_abort_rx) = oneshot::channel();
                let watcher = tokio::spawn(async move {
                    loop {
                        if *kill_rx.borrow() || *abort_rx.borrow() {
                            let _ = cleanup_abort_tx.send(());
                            break;
                        }
                        tokio::select! {
                            res = kill_rx.changed() => {
                                if res.is_err() {
                                    break;
                                }
                            }
                            res = abort_rx.changed() => {
                                if res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                let cleanup_outcome = run_command(
                    resolved.executor,
                    &cleanup,
                    Some(Duration::from_secs(15)),
                    log_tx,
                    cleanup_abort_rx,
                )
                .await;
                watcher.abort();
                if cleanup_outcome.aborted && outcome.exit_code == 0 {
                    outcome.aborted = true;
                    outcome.exit_code = cleanup_outcome.exit_code;
                    outcome.error_message = cleanup_outcome.error_message;
                }
            } else {
                drop(log_tx);
            }

            let _ = log_forwarder.await;

            let completed = AgentEvent {
                agent_id,
                kind: Some(agent_event::Kind::TaskCompleted(TaskCompleted {
                    task_id: task_id.clone(),
                    exit_code: outcome.exit_code,
                    finished_at_rfc3339: Utc::now().to_rfc3339(),
                    error_message: outcome.error_message,
                })),
            };
            let _ = event_tx.send(completed).await;
            let _ = done_tx.send(task_id).await;
        });

        self.running
            .insert(task.task_id, RunningTask { abort_tx, handle });
    }

    async fn emit_aborted(&self, task_id: &str, reason: &str) {
        self.send_event(agent_event::Kind::TaskCompleted(TaskCompleted {
            task_id: task_id.to_string(),
            exit_code: -1,
            finished_at_rfc3339: Utc::now().to_rfc3339(),
            error_message: reason.to_string(),
        }))
        .await;
    }

    async fn emit_task_log(&self, task_id: &str, stream: &str, chunk: &str) {
        self.send_event(agent_event::Kind::TaskLog(TaskLog {
            task_id: task_id.to_string(),
            stream: stream.to_string(),
            chunk: chunk.to_string(),
        }))
        .await;
    }

    async fn send_event(&self, kind: agent_event::Kind) {
        let evt = AgentEvent {
            agent_id: self.agent_id.clone(),
            kind: Some(kind),
        };
        let _ = self.event_tx.send(evt).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_task(id: &str, cmd: &str, priority: i32) -> ExecuteTask {
        ExecuteTask {
            task_id: id.to_string(),
            mitre_technique_id: "T1033".to_string(),
            target_host: "target-01".to_string(),
            executor: ExecutorType::Bash as i32,
            payload: cmd.to_string(),
            timeout_sec: 5,
            priority,
            art_test: String::new(),
        }
    }

    fn mk_control(action: ControlActionType, task_id: &str, kill: bool) -> CoreCommand {
        CoreCommand {
            kind: Some(core_command::Kind::ControlAction(ControlAction {
                action: action as i32,
                task_id: task_id.to_string(),
                global_kill_switch: kill,
            })),
        }
    }

    #[tokio::test]
    async fn pause_prioritize_resume_orders_queue_and_executes() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        // Global pause so we can queue and reorder deterministically.
        sched
            .handle_command(mk_control(ControlActionType::Pause, "", false))
            .await;
        assert!(sched.is_paused_global());

        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-low", "echo low", 1,
                ))),
            })
            .await;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-mid", "echo mid", 5,
                ))),
            })
            .await;
        // Prioritize t-low above t-mid.
        sched
            .handle_command(mk_control(ControlActionType::Prioritize, "t-low", false))
            .await;

        assert_eq!(sched.queue_depth(), 2);
        assert_eq!(sched.active_workers(), 0);

        // Resume and let both tasks execute sequentially (max_workers = 1).
        sched
            .handle_command(mk_control(ControlActionType::Resume, "", false))
            .await;
        assert!(!sched.is_paused_global());

        let mut started_order = Vec::new();
        let mut completed = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while completed < 2 && tokio::time::Instant::now() < deadline {
            tokio::select! {
                Some(done_id) = sched.done_rx.recv() => {
                    sched.running.remove(&done_id);
                    sched.dispatch_ready().await;
                }
                Some(evt) = event_rx.recv() => {
                    match evt.kind {
                        Some(agent_event::Kind::TaskStarted(s)) => started_order.push(s.task_id),
                        Some(agent_event::Kind::TaskCompleted(_)) => completed += 1,
                        _ => {}
                    }
                }
                else => break,
            }
        }

        assert_eq!(started_order, vec!["t-low", "t-mid"]);
        assert_eq!(completed, 2);
    }

    #[tokio::test]
    async fn global_kill_switch_aborts_running_and_queued_tasks() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-running",
                    "sleep 10",
                    5,
                ))),
            })
            .await;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-queued",
                    "echo never",
                    1,
                ))),
            })
            .await;

        assert_eq!(sched.active_workers(), 1);
        assert_eq!(sched.queue_depth(), 1);

        sched
            .handle_command(mk_control(ControlActionType::Abort, "", true))
            .await;

        assert!(sched.is_paused_global());
        assert_eq!(sched.queue_depth(), 0);

        let mut aborted_ids = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while aborted_ids.len() < 2 && tokio::time::Instant::now() < deadline {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && let Some(agent_event::Kind::TaskCompleted(done)) = evt.kind
            {
                assert_ne!(done.exit_code, 0);
                aborted_ids.push(done.task_id);
            }
        }

        assert!(aborted_ids.contains(&"t-queued".to_string()));
        assert!(aborted_ids.contains(&"t-running".to_string()));
    }

    #[tokio::test]
    async fn global_kill_switch_honored_even_with_pause_action_and_runs_art_cleanup() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        // Execute ART task with cleanup_command.
        let art_yaml = r#"
attack_technique: T1087.001
atomic_tests:
  - name: Cleanup Check
    supported_platforms:
      - linux
      - windows
    executor:
      name: bash
      command: "echo main-step"
      cleanup_command: "echo cleanup-step"
"#;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(ExecuteTask {
                    task_id: "t-art-clean".to_string(),
                    mitre_technique_id: "T1087.001".to_string(),
                    target_host: "target-01".to_string(),
                    executor: ExecutorType::Unspecified as i32,
                    payload: art_yaml.to_string(),
                    timeout_sec: 5,
                    priority: 1,
                    art_test: String::new(),
                })),
            })
            .await;

        let mut logs = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && let Some(kind) = evt.kind
            {
                match kind {
                    agent_event::Kind::TaskLog(l) => logs.push(l.chunk),
                    agent_event::Kind::TaskCompleted(_) => break,
                    _ => {}
                }
            }
        }
        assert!(logs.iter().any(|l| l == "main-step"));
        assert!(logs.iter().any(|l| l == "cleanup-step"));

        // Drain done_rx before kill-switch check.
        while let Ok(done_id) = sched.done_rx.try_recv() {
            sched.running.remove(&done_id);
        }

        sched
            .handle_command(mk_control(ControlActionType::Pause, "", true))
            .await;
        assert!(sched.is_paused_global());
    }

    #[tokio::test]
    async fn global_kill_switch_skips_and_aborts_cleanup_command() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        // Long cleanup_command after a fast main step should abort immediately on kill switch.
        let art_yaml = r#"
attack_technique: T1087.001
atomic_tests:
  - name: Slow Cleanup
    supported_platforms:
      - linux
      - windows
    executor:
      name: bash
      command: "echo fast-main"
      cleanup_command: "sleep 15"
"#;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(ExecuteTask {
                    task_id: "t-kill-clean".to_string(),
                    mitre_technique_id: "T1087.001".to_string(),
                    target_host: "target-01".to_string(),
                    executor: ExecutorType::Unspecified as i32,
                    payload: art_yaml.to_string(),
                    timeout_sec: 5,
                    priority: 1,
                    art_test: String::new(),
                })),
            })
            .await;

        // Wait until main-step output arrives so cleanup_command is active.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && let Some(agent_event::Kind::TaskLog(l)) = evt.kind
                && l.chunk == "fast-main"
            {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started = tokio::time::Instant::now();
        sched
            .handle_command(mk_control(ControlActionType::Abort, "", true))
            .await;

        let mut completed = false;
        while tokio::time::Instant::now() < started + Duration::from_secs(2) {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && let Some(agent_event::Kind::TaskCompleted(done)) = evt.kind
                && done.task_id == "t-kill-clean"
            {
                completed = true;
                break;
            }
        }
        assert!(
            completed,
            "cleanup_command must abort promptly on kill switch"
        );
    }

    #[tokio::test]
    async fn per_task_abort_cancels_inflight_cleanup_command() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        let art_yaml = r#"
attack_technique: T1087.001
atomic_tests:
  - name: Per-Task Cleanup Abort
    supported_platforms:
      - linux
      - windows
    executor:
      name: bash
      command: "echo main-done"
      cleanup_command: "sleep 15"
"#;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(ExecuteTask {
                    task_id: "t-abort-clean".to_string(),
                    mitre_technique_id: "T1087.001".to_string(),
                    target_host: "target-01".to_string(),
                    executor: ExecutorType::Unspecified as i32,
                    payload: art_yaml.to_string(),
                    timeout_sec: 5,
                    priority: 1,
                    art_test: String::new(),
                })),
            })
            .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && let Some(agent_event::Kind::TaskLog(l)) = evt.kind
                && l.chunk == "main-done"
            {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started = tokio::time::Instant::now();
        sched
            .handle_command(mk_control(ControlActionType::Abort, "t-abort-clean", false))
            .await;

        let mut done_evt = None;
        while tokio::time::Instant::now() < started + Duration::from_secs(2) {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && let Some(agent_event::Kind::TaskCompleted(done)) = evt.kind
                && done.task_id == "t-abort-clean"
            {
                done_evt = Some(done);
                break;
            }
        }
        let done = done_evt.expect("cleanup_command must abort promptly on per-task Abort");
        assert_ne!(done.exit_code, 0);
        assert!(!sched.is_paused_global());
    }

    #[tokio::test]
    async fn scheduler_shutdown_joins_active_tasks() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let sched = Scheduler::new("bot-1".to_string(), 1, event_tx);
        let run_handle = tokio::spawn(sched.run(cmd_rx, Duration::from_secs(30), shutdown_rx));

        cmd_tx
            .send(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-shutdown",
                    "sleep 15",
                    1,
                ))),
            })
            .await
            .unwrap();

        // Wait until task has started before triggering shutdown.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
                && matches!(evt.kind, Some(agent_event::Kind::TaskStarted(_)))
            {
                break;
            }
        }

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(3), run_handle)
            .await
            .expect("scheduler must join active tasks on shutdown")
            .unwrap();

        let mut saw_completed = false;
        while let Ok(evt) = event_rx.try_recv() {
            if let Some(agent_event::Kind::TaskCompleted(done)) = evt.kind
                && done.task_id == "t-shutdown"
            {
                saw_completed = true;
            }
        }
        assert!(
            saw_completed,
            "expected TaskCompleted emitted before Scheduler::run exited"
        );
    }

    #[tokio::test]
    async fn per_task_pause_and_resume_holds_only_targeted_task() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        // Pause only t-held before enqueuing t-held (high priority) and t-free (low priority).
        sched
            .handle_command(mk_control(ControlActionType::Pause, "t-held", false))
            .await;
        assert!(!sched.is_paused_global());

        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-held",
                    "echo held",
                    10,
                ))),
            })
            .await;
        assert_eq!(sched.active_workers(), 0);
        assert_eq!(sched.queue_depth(), 1);

        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-free",
                    "echo free",
                    1,
                ))),
            })
            .await;

        let mut started = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            tokio::select! {
                Some(done_id) = sched.done_rx.recv() => {
                    sched.running.remove(&done_id);
                    sched.dispatch_ready().await;
                    if done_id == "t-free" {
                        break;
                    }
                }
                Some(evt) = event_rx.recv() => {
                    if let Some(agent_event::Kind::TaskStarted(s)) = evt.kind {
                        started.push(s.task_id);
                    }
                }
            }
        }
        assert_eq!(started, vec!["t-free"]);
        assert_eq!(sched.queue_depth(), 1);

        // Resume t-held and verify it runs.
        sched
            .handle_command(mk_control(ControlActionType::Resume, "t-held", false))
            .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut held_completed = false;
        while tokio::time::Instant::now() < deadline && !held_completed {
            tokio::select! {
                Some(done_id) = sched.done_rx.recv() => {
                    sched.running.remove(&done_id);
                    if done_id == "t-held" {
                        held_completed = true;
                    }
                }
                Some(evt) = event_rx.recv() => {
                    if let Some(agent_event::Kind::TaskStarted(s)) = evt.kind {
                        started.push(s.task_id);
                    }
                }
            }
        }
        assert!(held_completed);
        assert_eq!(started, vec!["t-free", "t-held"]);
    }

    #[tokio::test]
    async fn per_task_abort_handles_queued_running_and_unknown_tasks() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-run", "sleep 15", 5,
                ))),
            })
            .await;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-q",
                    "echo queued",
                    1,
                ))),
            })
            .await;
        assert_eq!(sched.active_workers(), 1);
        assert_eq!(sched.queue_depth(), 1);

        // Abort queued task first.
        sched
            .handle_command(mk_control(ControlActionType::Abort, "t-q", false))
            .await;
        assert_eq!(sched.queue_depth(), 0);
        assert_eq!(sched.active_workers(), 1);

        // Abort unknown task ID emits stderr log instead of silent drop.
        sched
            .handle_command(mk_control(ControlActionType::Abort, "t-missing", false))
            .await;

        // Abort running task.
        sched
            .handle_command(mk_control(ControlActionType::Abort, "t-run", false))
            .await;

        let mut aborted_ids = Vec::new();
        let mut saw_unknown_log = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (aborted_ids.len() < 2 || !saw_unknown_log) && tokio::time::Instant::now() < deadline
        {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
            {
                match evt.kind {
                    Some(agent_event::Kind::TaskCompleted(done)) => {
                        assert_ne!(done.exit_code, 0);
                        aborted_ids.push(done.task_id);
                    }
                    Some(agent_event::Kind::TaskLog(log))
                        if log.task_id == "t-missing" && log.stream == "stderr" =>
                    {
                        saw_unknown_log = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(aborted_ids.contains(&"t-q".to_string()));
        assert!(aborted_ids.contains(&"t-run".to_string()));
        assert!(saw_unknown_log);
        assert!(!sched.is_paused_global());
    }

    #[tokio::test]
    async fn empty_id_abort_aborts_running_task_without_global_pause_or_draining_queue() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-running",
                    "sleep 15",
                    5,
                ))),
            })
            .await;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(mk_task(
                    "t-next",
                    "echo after-abort",
                    1,
                ))),
            })
            .await;
        assert_eq!(sched.active_workers(), 1);
        assert_eq!(sched.queue_depth(), 1);

        // Empty-ID Abort with global_kill_switch=false must abort currently running task(s)
        // while keeping queued tasks intact and not pausing the scheduler.
        sched
            .handle_command(mk_control(ControlActionType::Abort, "", false))
            .await;
        assert!(!sched.is_paused_global());
        assert_eq!(sched.queue_depth(), 1);

        let mut running_aborted = false;
        let mut next_succeeded = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while (!running_aborted || !next_succeeded) && tokio::time::Instant::now() < deadline {
            tokio::select! {
                Some(done_id) = sched.done_rx.recv() => {
                    sched.running.remove(&done_id);
                    sched.dispatch_ready().await;
                }
                Some(evt) = event_rx.recv() => {
                    if let Some(agent_event::Kind::TaskCompleted(done)) = evt.kind {
                        if done.task_id == "t-running" {
                            assert_ne!(done.exit_code, 0);
                            running_aborted = true;
                        } else if done.task_id == "t-next" {
                            assert_eq!(done.exit_code, 0);
                            next_succeeded = true;
                        }
                    }
                }
            }
        }
        assert!(running_aborted, "expected t-running to be aborted");
        assert!(
            next_succeeded,
            "expected queued t-next to run after empty-ID abort"
        );
    }

    #[tokio::test]
    async fn empty_id_abort_with_no_running_task_emits_error_log() {
        let (event_tx, mut event_rx) = mpsc::channel(16);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        sched
            .handle_command(mk_control(ControlActionType::Abort, "", false))
            .await;

        let evt = tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("expected TaskLog event")
            .expect("event channel open");
        match evt.kind {
            Some(agent_event::Kind::TaskLog(log)) => {
                assert_eq!(log.stream, "stderr");
                assert!(log.chunk.contains("no running task"));
            }
            other => panic!("expected stderr TaskLog for idle empty-ID abort, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn art_elevation_and_dependencies_emit_metadata_logs() {
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let mut sched = Scheduler::new("bot-1".to_string(), 1, event_tx);

        let art_yaml = r#"
attack_technique: T1087.001
atomic_tests:
  - name: Elevated Discovery
    supported_platforms:
      - linux
      - windows
    dependencies:
      - description: "Check echo binary"
        prereq_command: "command -v echo"
    executor:
      name: bash
      elevation_required: true
      command: "echo meta-ok"
"#;
        sched
            .handle_command(CoreCommand {
                kind: Some(core_command::Kind::ExecuteTask(ExecuteTask {
                    task_id: "t-art-meta".to_string(),
                    mitre_technique_id: "T1087.001".to_string(),
                    target_host: "target-01".to_string(),
                    executor: ExecutorType::Unspecified as i32,
                    payload: art_yaml.to_string(),
                    timeout_sec: 5,
                    priority: 1,
                    art_test: String::new(),
                })),
            })
            .await;

        let mut logs = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(evt)) =
                tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await
            {
                match evt.kind {
                    Some(agent_event::Kind::TaskLog(l)) => logs.push((l.stream, l.chunk)),
                    Some(agent_event::Kind::TaskCompleted(_)) => break,
                    _ => {}
                }
            }
        }
        assert!(
            logs.iter()
                .any(|(s, c)| s == "stdout" && c.contains("Check echo binary")),
            "expected dependency metadata log, got {logs:?}"
        );
        if !is_elevated() {
            assert!(
                logs.iter()
                    .any(|(s, c)| s == "stderr" && c.contains("requires elevated privileges")),
                "expected elevation warning when unprivileged, got {logs:?}"
            );
        }
    }
}
