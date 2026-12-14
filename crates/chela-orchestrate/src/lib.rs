//! chela-orchestrate — session continuation, migration logic, the
//! `--supervise` respawn loop, and `--orchestrate` task orchestration.
//! No direct LLM calls — pure control-flow.

pub mod continue_session;
pub mod migrate;
pub mod orchestrate;
pub mod run_log;
pub mod supervise;

#[cfg(test)]
mod test_support;
