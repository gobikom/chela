//! An external implementor of the kernel's `Worker` trait (chela#43 P3-c1, X3).
//!
//! Proves the trait can be implemented outside `chela-kernel` with the implementor's own
//! handle type, driven by a `Granted` obtained through the public `Ceiling::admit`. P3-c2's
//! supervisor tick reuses this pattern.

use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
use chela_context::{WorkerResult, WorkerStatus};
use chela_kernel::capability::{Capabilities, Ceiling, Enforces, Granted, PolicyLevel, Request};
use chela_kernel::worker::{Collected, DispatchId, Job, Liveness, Worker, WorkerError};
use std::collections::BTreeSet;

fn sample_result() -> WorkerResult {
    WorkerResult {
        schema: WORKER_RESULT_SCHEMA,
        task_id: "task-7".into(),
        session_id: None,
        status: WorkerStatus::Completed,
        exit_reason: "done".into(),
        exit_code: 0,
        summary: "external ok".into(),
        artifacts: Vec::new(),
        decisions: Vec::new(),
        irreversible_requests: Vec::new(),
        pending: Vec::new(),
        git: None,
        chain_depth: 0,
        context_pct_at_exit: 0,
        cost: CostSummary::ZERO,
        duration_secs: 0.0,
        truncated: false,
        persisted: false,
    }
}

fn granted() -> Granted {
    let caps = Capabilities {
        tools: BTreeSet::from(["read_file".to_owned()]),
        policy: PolicyLevel::AllowAll,
        policy_explicit: true,
        profile: None,
        trusted_paths: Vec::new(),
        task_state_root: None,
        ping_reply_root: None,
        sandbox: None,
        gh_flags: Vec::new(),
        tmux_flags: Vec::new(),
        approval_tools: BTreeSet::new(),
        attended: false,
        subscription_auth: false,
        session_id: None,
    };
    Ceiling::new(caps, |s| s.to_owned())
        .admit(&Request::default())
        .expect("admit a default request")
}

/// The implementor's own opaque handle type.
struct ExtHandle(u64);

struct ExtState {
    beats: u32,
    result: Option<WorkerResult>,
    taken: bool,
}

/// Minimal external worker: exits after three heartbeat beats, then yields one result.
struct ExternalWorker {
    next: u64,
    states: Vec<ExtState>,
    calls: Vec<String>,
}

impl ExternalWorker {
    fn new() -> Self {
        Self {
            next: 0,
            states: Vec::new(),
            calls: Vec::new(),
        }
    }
}

impl Worker for ExternalWorker {
    type Handle = ExtHandle;

    fn kind(&self) -> &'static str {
        "external-test"
    }

    fn enforces(&self) -> Enforces {
        Enforces::ALL
    }

    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<ExtHandle, WorkerError> {
        let _grant = grant;
        self.calls.push(format!("dispatch:{}", job.call_id()));
        if job.attempt < 1 {
            return Err(WorkerError::Spec("attempt must be positive".into()));
        }
        let id = self.next;
        self.next += 1;
        self.states.push(ExtState {
            beats: 0,
            result: Some(sample_result()),
            taken: false,
        });
        Ok(ExtHandle(id))
    }

    fn heartbeat(&mut self, h: &ExtHandle) -> Liveness {
        self.calls.push(format!("heartbeat:{}", h.0));
        let s = &mut self.states[h.0 as usize];
        s.beats += 1;
        if s.beats < 3 {
            Liveness::Alive {
                progressed: s.beats == 2,
            }
        } else {
            Liveness::Exited
        }
    }

    fn cancel(&mut self, h: &ExtHandle) -> Result<(), WorkerError> {
        self.calls.push(format!("cancel:{}", h.0));
        Ok(())
    }

    fn collect(&mut self, h: &ExtHandle) -> Collected {
        self.calls.push(format!("collect:{}", h.0));
        let s = &mut self.states[h.0 as usize];
        if s.beats < 3 {
            return Collected::NotReady;
        }
        if s.taken {
            return Collected::AlreadyTaken;
        }
        s.taken = true;
        match s.result.take() {
            Some(r) => Collected::Result(r),
            None => Collected::Lost {
                reason: "no result".into(),
            },
        }
    }
}

#[test]
fn external_implementor_drives_one_result() {
    let grant = granted();
    let mut worker = ExternalWorker::new();
    let job = Job {
        task_id: 7,
        attempt: 1,
        dispatch_id: DispatchId::mint(),
        spec_json: "{}".into(),
        irreversible_grant: None,
    };
    let handle = worker.dispatch(&job, grant).expect("dispatch");

    // Harness loop: heartbeat until Exited, collecting only NotReady before that.
    while let Liveness::Alive { .. } = worker.heartbeat(&handle) {
        assert_eq!(worker.collect(&handle), Collected::NotReady);
    }
    assert_eq!(worker.collect(&handle), Collected::Result(sample_result()));
    assert_eq!(worker.collect(&handle), Collected::AlreadyTaken);
    assert_eq!(worker.cancel(&handle), Ok(()));
    assert_eq!(worker.cancel(&handle), Ok(()));
    assert_eq!(worker.kind(), "external-test");
    assert_eq!(
        worker.calls,
        vec![
            format!("dispatch:{}", job.call_id()),
            "heartbeat:0".to_owned(),
            "collect:0".to_owned(),
            "heartbeat:0".to_owned(),
            "collect:0".to_owned(),
            "heartbeat:0".to_owned(),
            "collect:0".to_owned(),
            "collect:0".to_owned(),
            "cancel:0".to_owned(),
            "cancel:0".to_owned(),
        ]
    );
}
