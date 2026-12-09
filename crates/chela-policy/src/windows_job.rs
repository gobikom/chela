//! Windows process-tree supervision (chela#1178 T4 PR-3): a kill-on-close job object.
//!
//! Invariant: no instruction of a supervised child runs outside its job. The spawn site
//! creates the child `CREATE_SUSPENDED`; [`confine`] puts it in the job and only then
//! resumes it. Every failure ends the child (`TerminateProcess`) and refuses, so the child
//! never runs unsupervised. The job has `KILL_ON_JOB_CLOSE` and no breakaway flag.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenThread, ResumeThread, TerminateProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    THREAD_SUSPEND_RESUME,
};

/// `CREATE_SUSPENDED`, for the spawn sites (`creation_flags`), so they need no windows-sys.
pub const CREATE_SUSPENDED: u32 = 0x0000_0004;

/// Test hook: the step that must fail, to prove a failure leaves no running child.
#[cfg(test)]
pub(crate) static FAIL_AT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
fn forced(step: u8) -> bool {
    FAIL_AT.load(std::sync::atomic::Ordering::SeqCst) == step
}

#[cfg(not(test))]
fn forced(_step: u8) -> bool {
    false
}

/// Step numbers for [`FAIL_AT`].
pub(crate) const STEP_SET_INFO: u8 = 1;
pub(crate) const STEP_ASSIGN: u8 = 2;
pub(crate) const STEP_THREAD: u8 = 3;

fn last_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// Closes a handle on drop.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a handle this module opened and has not closed.
            if unsafe { CloseHandle(self.0) } == 0 {
                eprintln!("[chela] CloseHandle failed (error {})", last_error());
            }
        }
    }
}

/// Opens `pid` for assignment and termination; `None` when it cannot be opened.
fn open_process(pid: u32) -> Option<Owned> {
    // SAFETY: plain FFI call; a null result is checked.
    let handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
    (!handle.is_null()).then_some(Owned(handle))
}

/// Ends `pid`; the error names the failing call and its Win32 error code (chela#1234).
pub fn kill_pid(pid: u32) -> Result<(), String> {
    let process =
        open_process(pid).ok_or_else(|| format!("OpenProcess failed (error {})", last_error()))?;
    // SAFETY: a live process handle with PROCESS_TERMINATE.
    if unsafe { TerminateProcess(process.0, 1) } == 0 {
        // Read before `process` drops: CloseHandle may overwrite the last error.
        return Err(format!("TerminateProcess failed (error {})", last_error()));
    }
    Ok(())
}

/// The one thread of the suspended child `pid`, or why there is not exactly one.
fn only_thread(pid: u32) -> Result<u32, String> {
    // SAFETY: plain FFI call; the result is checked.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot.is_null() || snapshot as isize == -1 {
        return Err(format!("thread snapshot failed (error {})", last_error()));
    }
    let snapshot = Owned(snapshot);
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        cntUsage: 0,
        th32ThreadID: 0,
        th32OwnerProcessID: 0,
        tpBasePri: 0,
        tpDeltaPri: 0,
        dwFlags: 0,
    };
    let mut found = Vec::new();
    // SAFETY: `entry` is initialised with its size, `snapshot` is a live handle.
    let mut more = unsafe { Thread32First(snapshot.0, &mut entry) } != 0;
    if !more {
        return Err(format!(
            "thread enumeration failed (error {})",
            last_error()
        ));
    }
    while more {
        if entry.th32OwnerProcessID == pid {
            found.push(entry.th32ThreadID);
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(snapshot.0, &mut entry) } != 0;
    }
    // ERROR_NO_MORE_FILES (18) is the normal end; anything else is a truncated walk.
    let end = last_error();
    if end != 18 {
        return Err(format!("thread enumeration failed (error {end})"));
    }
    match found.as_slice() {
        [thread] if !forced(STEP_THREAD) => Ok(*thread),
        other => Err(format!("expected exactly 1 thread, found {}", other.len())),
    }
}

/// Resumes `thread`, which must have been suspended exactly once (`CREATE_SUSPENDED`).
fn resume_once(thread: u32) -> Result<(), String> {
    // SAFETY: plain FFI call; the result is checked.
    let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread) };
    if handle.is_null() {
        return Err(format!("OpenThread failed (error {})", last_error()));
    }
    let handle = Owned(handle);
    // SAFETY: a live thread handle with THREAD_SUSPEND_RESUME.
    match unsafe { ResumeThread(handle.0) } {
        1 => Ok(()),
        // Not suspended: it was already running outside the job, so it is not trusted.
        0 => Err("the child was not created suspended (previous suspend count 0)".into()),
        u32::MAX => Err(format!("ResumeThread failed (error {})", last_error())),
        count => Err(format!("unexpected previous suspend count {count}")),
    }
}

/// Creates a kill-on-close job with no breakaway; the raw handle as `usize`.
fn create_job() -> Result<Owned, String> {
    // SAFETY: plain FFI call; null attributes and name; the result is checked.
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(format!("CreateJobObjectW failed (error {})", last_error()));
    }
    let job = Owned(job);
    // SAFETY: all-zero is a valid value for this plain C struct.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `info` is the structure the information class names, with its size.
    let set = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&info).cast::<c_void>(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set == 0 || forced(STEP_SET_INFO) {
        return Err(format!(
            "SetInformationJobObject failed (error {})",
            last_error()
        ));
    }
    Ok(job)
}

/// Puts the suspended child `pid` in a new job, then resumes it.
///
/// # Errors
/// Any step failed. The child is terminated first, so it never ran outside the job; the
/// `bool` says whether that termination landed (`false`: the caller must end it).
pub fn confine(pid: u32) -> Result<usize, (String, bool)> {
    let Some(process) = open_process(pid) else {
        return Err((
            format!("OpenProcess failed (error {})", last_error()),
            false,
        ));
    };
    // The job handle stays open until the process is terminated: closing it first starts
    // KILL_ON_JOB_CLOSE, and TerminateProcess on a process that is already ending can fail
    // (access denied), which would report a dead child as one that may still exist.
    let (job, why) = match create_job() {
        Ok(job) => match attach(&job, &process, pid) {
            Ok(()) => {
                let raw = job.0 as usize;
                std::mem::forget(job);
                return Ok(raw);
            }
            Err(why) => (Some(job), why),
        },
        Err(why) => (None, why),
    };
    // SAFETY: a live process handle with PROCESS_TERMINATE.
    let killed = unsafe { TerminateProcess(process.0, 1) } != 0;
    drop(job);
    Err((why, killed))
}

/// Assigns the suspended child to `job`, then resumes its only thread.
fn attach(job: &Owned, process: &Owned, pid: u32) -> Result<(), String> {
    // SAFETY: both handles are live; the process handle has PROCESS_SET_QUOTA.
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 || forced(STEP_ASSIGN) {
        return Err(format!(
            "AssignProcessToJobObject failed (error {})",
            last_error()
        ));
    }
    only_thread(pid).and_then(resume_once)
}

/// `TerminateJobObject` on a handle [`confine`] returned.
pub fn terminate_job(job: usize) -> bool {
    // SAFETY: `job` is a live job handle held by the registry.
    unsafe { TerminateJobObject(job as HANDLE, 1) != 0 }
}

/// Closes a handle [`confine`] returned; `KILL_ON_JOB_CLOSE` ends any member still alive.
pub fn close_job(job: usize) {
    drop(Owned(job as HANDLE));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A long-lived child; `suspended` as the production spawn sites create it.
    fn sleeper(suspended: bool) -> Child {
        let mut command = Command::new("cmd");
        command
            .args(["/c", "ping -n 30 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        if suspended {
            command.creation_flags(CREATE_SUSPENDED);
        }
        command.spawn().expect("spawn")
    }

    fn running(child: &mut Child) -> bool {
        matches!(child.try_wait(), Ok(None))
    }

    /// chela#1234: the error names the failing call and its Win32 code. PID 0 is the System
    /// Idle Process, which OpenProcess refuses with ERROR_INVALID_PARAMETER (87).
    #[test]
    fn kill_pid_reports_the_win32_error() {
        assert_eq!(
            kill_pid(0),
            Err("OpenProcess failed (error 87)".to_string())
        );
    }

    #[test]
    fn a_suspended_child_is_confined_resumed_and_killed_with_its_job() {
        let _guard = serial();
        let mut child = sleeper(true);
        let job = confine(child.id()).expect("confined");
        assert!(running(&mut child), "resumed after assignment");
        assert!(terminate_job(job));
        child.wait().expect("reaped");
        close_job(job);
    }

    #[test]
    fn closing_the_job_kills_the_child() {
        let _guard = serial();
        let mut child = sleeper(true);
        let job = confine(child.id()).expect("confined");
        close_job(job);
        child.wait().expect("killed by KILL_ON_JOB_CLOSE");
    }

    /// B16: a grandchild dies with the job, not only the direct child.
    #[test]
    fn a_grandchild_dies_with_the_job() {
        let _guard = serial();
        let mut child = Command::new("cmd")
            .args([
                "/c",
                "start /b ping -n 30 127.0.0.1 >nul & ping -n 30 127.0.0.1 >nul",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .creation_flags(CREATE_SUSPENDED)
            .spawn()
            .expect("spawn");
        let job = confine(child.id()).expect("confined");
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(terminate_job(job));
        child.wait().expect("reaped");
        close_job(job);
    }

    /// A child that was NOT created suspended already ran outside the job: refused, ended.
    #[test]
    fn a_running_child_has_suspend_count_zero_and_is_terminated() {
        let _guard = serial();
        let mut child = sleeper(false);
        let (why, killed) = confine(child.id()).expect_err("refused");
        assert!(why.contains("suspend count 0"), "{why}");
        assert!(killed);
        child.wait().expect("terminated");
    }

    #[test]
    fn each_forced_failure_terminates_the_child_unresumed() {
        let _guard = serial();
        for step in [STEP_SET_INFO, STEP_ASSIGN, STEP_THREAD] {
            let mut child = sleeper(true);
            FAIL_AT.store(step, Ordering::SeqCst);
            let result = confine(child.id());
            FAIL_AT.store(0, Ordering::SeqCst);
            let (_why, killed) = result.expect_err("refused");
            assert!(killed, "step {step}");
            child.wait().expect("terminated, never resumed");
        }
    }

    /// B16: `kill_all` ends a registered tree, and a spawn after it is refused and ended.
    #[test]
    fn kill_all_ends_a_registered_tree_and_refuses_later_spawns() {
        use crate::process_registry::{kill_all, reset_shutdown_for_tests, TrackedGroup};
        let _guard = serial();
        let mut child = sleeper(true);
        let group = TrackedGroup::new(child.id()).expect("registered");
        assert!(running(&mut child));
        kill_all();
        child.wait().expect("ended by the sweep");
        let mut late = sleeper(true);
        assert!(TrackedGroup::new(late.id()).is_err());
        late.wait()
            .expect("a refused child is ended, never resumed");
        drop(group);
        reset_shutdown_for_tests();
    }

    /// Only the suspended-spawn sites may use the wider gate; the rest stay refused.
    #[test]
    fn only_the_suspended_gate_is_open_on_windows() {
        use crate::process_registry::{
            process_tree_supervision_supported, process_tree_supervision_supported_suspended,
        };
        assert!(!process_tree_supervision_supported());
        assert!(process_tree_supervision_supported_suspended());
    }
}
