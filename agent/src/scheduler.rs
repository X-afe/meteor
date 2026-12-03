// SPDX-License-Identifier: MPL-2.0

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::time::Duration;

use chrono::Utc;
use tokio::sync::{mpsc, oneshot};

use crate::art::resolve_payload;
use crate::executor::{LogChunk, run_command};
use crate::host::collect_heartbeat;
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

/// Coordinates queued and running tasks, control actions, and telemetry emission.
pub struct Scheduler {
    agent_id: String,
    max_workers: usize,
    paused_global: bool,
    paused_tasks: HashSet<String>,
    next_seq: u64,
    max_priority: i32,
    queue: BinaryHeap<QueuedTask>,
    running: HashMap<String, oneshot::Sender<()>>,
    event_tx: mpsc::Sender<AgentEvent>,
    done_tx: mpsc::Sender<String>,
    done_rx: mpsc::Receiver<String>,
}

impl Scheduler {
    pub fn new(agent_id: String, max_workers: usize, event_tx: mpsc::Sender<AgentEvent>) -> Self {
        let (done_tx, done_rx) = mpsc::channel(64);
        Self {
            agent_id,
            max_workers: max_workers.max(1),
            paused_global: false,
            paused_tasks: HashSet::new(),
            next_seq: 0,
            max_priority: 0,
            queue: BinaryHeap::new(),
            running: HashMap::new(),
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
                if action.global_kill_switch {
                    self.paused_global = true;
                    let drained: Vec<_> = self.queue.drain().collect();
                    for item in drained {
                        self.paused_tasks.remove(&item.task.task_id);
                        self.emit_aborted(&item.task.task_id, "aborted by global kill switch")
                            .await;
                    }
                    self.abort_all_running().await;
                } else if !action.task_id.is_empty() {
                    if let Some(tx) = self.running.remove(&action.task_id) {
                        let _ = tx.send(());
                    } else if self.remove_queued(&action.task_id) {
                        self.paused_tasks.remove(&action.task_id);
                        self.emit_aborted(&action.task_id, "aborted while queued")
                            .await;
                    }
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
        for (_, tx) in self.running.drain() {
            let _ = tx.send(());
        }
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
        let resolved = match resolve_payload(&task.payload, exec_type, std::env::consts::OS) {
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

        let (abort_tx, abort_rx) = oneshot::channel();
        self.running.insert(task.task_id.clone(), abort_tx);

        let agent_id = self.agent_id.clone();
        let event_tx = self.event_tx.clone();
        let done_tx = self.done_tx.clone();
        let task_id = task.task_id.clone();
        let timeout = (task.timeout_sec > 0).then(|| Duration::from_secs(task.timeout_sec as u64));

        tokio::spawn(async move {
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

            let outcome = run_command(
                resolved.executor,
                &resolved.command,
                timeout,
                log_tx,
                abort_rx,
            )
            .await;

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
}
