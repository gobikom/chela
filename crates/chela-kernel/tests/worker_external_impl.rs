//! External-implementor proof for the kernel `Worker` trait (chela#1388 P3-c1, X3): a
//! minimal worker outside the kernel crate with its own handle type, one `Granted` from
//! the public `Ceiling::admit`, driven dispatch -> heartbeat until Exited -> collect once
//! (then `None`).

use std::collections::BTreeSet;

use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
use chela_context::{WorkerResult, WorkerStatus};
use chela_kernel::capability::{Capabilities, Ceiling, Granted, PolicyLevel, Request};
use chela_kernel::worker::{DispatchId, Job, Liveness, Worker, WorkerError};

/// The implementor's own handle type, defined outside the kernel crate.
struct MyHandle(DispatchId);

#[derive(Default)]
struct MyWorker {
    alive: u32,
    exited: bool,
    result: Option<WorkerResult>,
}

impl Worker for MyWorker {
    type Handle = MyHandle;

    fn kind(&self) -> &'static str {
        "external-test"
    }

    fn dispatch(&mut self, job: &Job, _grant: Granted) -> Result<MyHandle, WorkerError> {
        self.alive = 1;
        self.exited = false;
        self.result = Some(WorkerResult {
            schema: WORKER_RESULT_SCHEMA,
            task_id: job.task_id.to_string(),
            session_id: None,
            status: WorkerStatus::Completed,
            exit_reason: "done".into(),
            exit_code: 0,
            summary: "external worker result".into(),
            artifacts: Vec::new(),
            decisions: Vec::new(),
            pending: Vec::new(),
            git: None,
            chain_depth: 0,
            context_pct_at_exit: 0,
            cost: CostSummary::ZERO,
            duration_secs: 0.0,
            truncated: false,
            persisted: false,
        });
        Ok(MyHandle(job.dispatch_id.clone()))
    }

    fn heartbeat(&mut self, _h: &MyHandle) -> Liveness {
        if self.alive > 0 {
            self.alive -= 1;
            Liveness::Alive { progressed: true }
        } else {
            self.exited = true;
            Liveness::Exited
        }
    }

    fn cancel(&mut self, _h: &MyHandle) {}

    fn collect(&mut self, _h: &MyHandle) -> Option<WorkerResult> {
        if self.exited {
            self.result.take()
        } else {
            None
        }
    }
}

fn normalize(name: &str) -> String {
    name.to_owned()
}

/// A `Granted` through the public ceiling API only.
fn granted() -> Granted {
    let parent = Capabilities {
        tools: BTreeSet::new(),
        policy: PolicyLevel::AllowAll,
        policy_explicit: false,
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
    Ceiling::new(parent, normalize)
        .admit(&Request::default())
        .expect("request admitted")
}

#[test]
fn external_implementor_drives_the_worker_contract() {
    let mut worker = MyWorker::default();
    assert_eq!(worker.kind(), "external-test");
    let job = Job {
        task_id: 42,
        attempt: 1,
        dispatch_id: DispatchId::mint(),
        spec_json: "{\"kind\":\"subagent\"}".into(),
    };
    let handle = worker.dispatch(&job, granted()).expect("dispatch");
    assert_eq!(handle.0, job.dispatch_id);
    assert_eq!(job.call_id(), format!("ledger-42-{}", job.dispatch_id));
    assert!(worker.collect(&handle).is_none(), "collect before Exited");

    // Harness loop: heartbeat until Exited.
    let mut probes = 0u32;
    while let Liveness::Alive { .. } = worker.heartbeat(&handle) {
        assert!(worker.collect(&handle).is_none(), "collect while Alive");
        probes += 1;
        assert!(probes <= 8, "worker never exited");
    }

    let result = worker.collect(&handle).expect("collect once after Exited");
    assert_eq!(result.status, WorkerStatus::Completed);
    assert_eq!(result.task_id, "42");
    assert_eq!(result.summary, "external worker result");
    assert!(worker.collect(&handle).is_none(), "second collect is None");
}
