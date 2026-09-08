//! chela-orchestrate — session continuation, migration logic, and the
//! `--supervise` respawn loop. No LLM calls — pure control-flow.

pub mod continue_session;
pub mod migrate;
pub mod run_log;
pub mod supervise;
