use bscl_core::protocol::{
    PipeEventItem, PipeEventPayload, PipeRequest, PipeResponse, ProcessAlert, WatcherActivityEvent,
    WatcherThreatEvent,
};
use bscl_runtime::engine_host::EngineHost;
use bscl_runtime::RuntimeSink;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const MAX_EVENT_BUFFER: usize = 256;

/// Thread-safe event buffer shared between background monitors and Named Pipe pollers.
pub struct EventQueueSink {
    next_seq: AtomicU64,
    queue: Mutex<VecDeque<PipeEventItem>>,
}

impl Default for EventQueueSink {
    fn default() -> Self {
        Self::new()
    }
}

impl EventQueueSink {
    pub fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            queue: Mutex::new(VecDeque::with_capacity(MAX_EVENT_BUFFER)),
        }
    }

    pub fn poll_since(&self, since_seq: u64) -> (u64, Vec<PipeEventItem>) {
        let latest = self.next_seq.load(Ordering::Acquire).saturating_sub(1);
        let Ok(guard) = self.queue.lock() else {
            return (latest, Vec::new());
        };
        let items: Vec<PipeEventItem> = guard.iter().filter(|it| it.seq > since_seq).cloned().collect();
        (latest, items)
    }

    fn push(&self, payload: PipeEventPayload) {
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.queue.lock() {
            if guard.len() >= MAX_EVENT_BUFFER {
                guard.pop_front();
            }
            guard.push_back(PipeEventItem { seq, event: payload });
        }
    }
}

impl RuntimeSink for EventQueueSink {
    fn emit_activity(&self, event: WatcherActivityEvent) {
        self.push(PipeEventPayload::WatcherActivity(event));
    }

    fn emit_threat(&self, event: WatcherThreatEvent) {
        self.push(PipeEventPayload::ThreatAlert(event));
    }

    fn emit_process(&self, alert: ProcessAlert) {
        self.push(PipeEventPayload::ProcessAlert(alert));
    }
}

/// Dispatches an incoming authenticated Named Pipe request against the `EngineHost`.
pub fn handle_request(
    host: &EngineHost,
    events: &EventQueueSink,
    rt: &tokio::runtime::Runtime,
    req: PipeRequest,
) -> PipeResponse {
    match req {
        PipeRequest::GetStatus => PipeResponse::Status(host.daemon_status()),
        PipeRequest::GetSettings => PipeResponse::Settings(host.get_settings()),
        PipeRequest::UpdateSettings(next) => match host.update_settings(&next) {
            Ok(()) => PipeResponse::Unit,
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::ScanPath { path } => match rt.block_on(host.scan_path(&path)) {
            Ok(outcome) => PipeResponse::ScanOutcome(outcome),
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::RunQuickScan => match rt.block_on(host.run_quick_scan()) {
            Ok(summary) => PipeResponse::QuickScan(summary),
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::GetHistory { limit } => match host.get_history(limit.min(500)) {
            Ok(items) => PipeResponse::History(items),
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::GetQuarantineList => match host.get_quarantine_list() {
            Ok(list) => PipeResponse::QuarantineList(list),
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::QuarantineFile { path, reason } => match host.quarantine_file(&path, &reason) {
            Ok(rec) => PipeResponse::QuarantineRec(rec),
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::RestoreQuarantine { id, exclude_hash } => {
            match host.restore_quarantine(&id, exclude_hash) {
                Ok(restored) => PipeResponse::RestoredPath(restored),
                Err(message) => PipeResponse::Error { message },
            }
        }
        PipeRequest::PurgeQuarantine { id } => match host.purge_quarantine(&id) {
            Ok(()) => PipeResponse::Unit,
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::ExcludeSha256 { sha256, note } => match host.exclude_sha256(&sha256, &note) {
            Ok(()) => PipeResponse::Unit,
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::StopProcess { pid } => match host.stop_process(pid) {
            Ok(()) => PipeResponse::Unit,
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::UpdateRules => match rt.block_on(host.update_yara_rules()) {
            Ok(res) => PipeResponse::RulesUpdated(res),
            Err(message) => PipeResponse::Error { message },
        },
        PipeRequest::PollEvents { since_seq } => {
            let (latest_seq, items) = events.poll_since(since_seq);
            PipeResponse::Events { latest_seq, items }
        }
    }
}
