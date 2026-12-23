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

#[cfg(test)]
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
#[cfg(test)]
mod exec_support_tests {
    #[cfg(unix)]
    include!("../../../test-support/write_executable_tests.rs");
}
