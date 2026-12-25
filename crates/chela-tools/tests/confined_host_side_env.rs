//! chela#902: the host-side processes that set up confinement never load code from the
//! workspace. Its own test binary on purpose: the capability probe runs once per process
//! (cached for the process), so in a shared binary an earlier test hides it. Here the probe and the
//! launcher both run for the first time under the planted `LD_PRELOAD`.

mod common;

#[cfg(target_os = "linux")]
use common::confined_output;
use common::{confined, lock, scratch, Cleanup, EnvGuard};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

/// chela#910 Design 4: the exact number of load lines one confined `bash -lc "echo
/// ran:$PWD"` call produces from the command's own SHELL (`bash`) — measured, not guessed;
/// the measured log is cited in the PR body. Exactly one: the login shell itself. `echo`
/// is a builtin, so the shell spawns nothing that re-loads. The login shell's
/// `/etc/profile.d` helpers (`locale-check`, `locale` on this host) also load the planted
/// library with the workspace as cwd, but they run AFTER the shell starts, post-pivot,
/// inside the sandbox — the filter below allows loads only from the shell's side of the
/// log in time, never by name. If this number is wrong the assert prints the measured
/// log — update this const from that log, never by guess.
#[cfg(target_os = "linux")]
const EXPECTED_SHELL_LOADS: usize = 1;

/// chela#902: the host-side launcher loads libraries with the workspace as its cwd, so a
/// loader variable pointing into the workspace must never reach it. The planted library's
/// constructor writes a marker OUTSIDE the workspace; that path is not mounted in the
/// sandbox, so only a host-side load can create it. Needs a C compiler to build the
/// library; without one the test skips, or fails under a REQUIRING `CHELA_REQUIRE_CONFINEMENT`
/// value (`1`/`true`/`yes`/`on`, or any unrecognized value — strict parse, chela#917; this
/// helper approximates "requiring" with `is_some()`, the parser is `pub(crate)`).
/// Perturbation that must turn this red: let the launcher inherit `LD_PRELOAD`.
#[test]
fn workspace_planted_library_is_never_loaded_on_the_host() {
    let _guard = lock();
    let (ws, outside) = (scratch("ws4"), scratch("outside4"));
    std::env::set_current_dir(&ws).expect("cwd");
    let marker = outside.join("lib-loaded");
    let _cleanup = Cleanup(vec![ws.clone(), outside.clone()]);
    let source = outside.join("p.c");
    let object = outside.join("p.so");
    std::fs::write(
        &source,
        format!(
            "#include <fcntl.h>\n#include <unistd.h>\n\
             __attribute__((constructor)) static void p(void) {{ close(open(\"{}\", O_CREAT|O_WRONLY, 0600)); }}\n",
            marker.display()
        ),
    )
    .expect("source");
    let built = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&object)
        .arg(&source)
        .status();
    if !built.is_ok_and(|s| s.success()) {
        assert!(
            std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_none(),
            "no C compiler to build the planted library"
        );
        println!("SKIPPED: no C compiler");
        return;
    }
    // What a confined call could have written into the workspace.
    std::fs::copy(&object, ws.join("p.so")).expect("plant");
    let _preload = EnvGuard::set("LD_PRELOAD", ws.join("p.so"));
    let _library_path = EnvGuard::set("LD_LIBRARY_PATH", format!(":{}", ws.display()));
    let Some((_, stdout)) = confined(
        &format!("touch {}/ok && echo ok:ws", ws.display()),
        serde_json::json!({}),
    ) else {
        return;
    };
    assert!(
        !marker.exists(),
        "the workspace library was loaded by the host-side launcher"
    );
    assert!(
        stdout.contains("ok:ws"),
        "the confined call works: {stdout}"
    );
}

/// chela#903: builds a library whose constructor appends `<exe> <cwd>` to `log` (an absolute
/// path that is writable both before and after the pivot). `None` when there is no C compiler
/// (a failure under a REQUIRING `CHELA_REQUIRE_CONFINEMENT` value).
#[cfg(target_os = "linux")]
fn build_logging_library(dir: &Path, log: &Path) -> Option<PathBuf> {
    let (source, object) = (dir.join("l.c"), dir.join("l.so"));
    std::fs::write(
        &source,
        format!(
            "#include <fcntl.h>\n#include <limits.h>\n#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n\
             unsigned int la_version(unsigned int v) {{ return v; }}\n\
             __attribute__((constructor)) static void p(void) {{\n\
               char exe[PATH_MAX] = \"?\", cwd[PATH_MAX] = \"?\", line[2 * PATH_MAX + 4];\n\
               ssize_t n = readlink(\"/proc/self/exe\", exe, sizeof exe - 1); if (n > 0) exe[n] = 0;\n\
               n = readlink(\"/proc/self/cwd\", cwd, sizeof cwd - 1); if (n > 0) cwd[n] = 0;\n\
               int fd = open(\"{}\", O_CREAT|O_WRONLY|O_APPEND, 0600);\n\
               if (fd >= 0) {{ snprintf(line, sizeof line, \"%s %s\\n\", exe, cwd); write(fd, line, strlen(line)); close(fd); }}\n\
             }}\n",
            log.display()
        ),
    )
    .expect("source");
    let built = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&object)
        .arg(&source)
        .status();
    if built.is_ok_and(|s| s.success()) {
        return Some(object);
    }
    assert!(
        std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_none(),
        "no C compiler to build the planted library"
    );
    println!("SKIPPED: no C compiler");
    None
}

/// chela#903 Invariant: with a loader variable naming a workspace library, no process that runs
/// before the command's own shell (`unshare`, the `sh` that sets up the namespace, the nested
/// `unshare`) loads it; the shell does (the command still gets its variables) with the
/// workspace as cwd. The other launcher modes are covered by the sandbox unit tests;
/// the operator presets do not expose a network-only or namespace-only mode.
/// Perturbation that must turn this red: restore the carried variables before the nested
/// `unshare`, or spawn a launcher without `isolate_launcher_env`.
#[cfg(target_os = "linux")]
fn planted_library_loads_only_in_the_command_shell(tag: &str, var: &'static str) {
    let _guard = lock();
    let (ws, outside) = (scratch(tag), scratch(&format!("{tag}-out")));
    std::env::set_current_dir(&ws).expect("cwd");
    let _cleanup = Cleanup(vec![ws.clone(), outside.clone()]);
    let log = ws.join("loads.log");
    let Some(object) = build_logging_library(&outside, &log) else {
        return;
    };
    let planted = ws.join("l.so");
    std::fs::copy(&object, &planted).expect("plant");
    let _var = EnvGuard::set(var, &planted);
    let _library_path = EnvGuard::set("LD_LIBRARY_PATH", format!(":{}", ws.display()));
    // chela#515: the command also reports, from INSIDE the shell, what a later reader needs to
    // tell the outcomes apart. Builtins only (`echo`, `[`), so nothing new is spawned and the
    // load count below is unchanged.
    let command = format!(
        "echo ran:$PWD; echo \"var:${{{var}-<unset>}}\"; \
         if [ -r \"${{{var}-}}\" ]; then echo lib:readable; else echo lib:unreadable; fi; \
         if [ -w . ]; then echo ws:writable; else echo ws:read-only; fi; \
         if [ -e \"{}\" ]; then echo log:present; else echo log:absent; fi",
        log.display()
    );
    let Some(out) = confined_output(&command) else {
        return;
    };
    // No wait and no retry here, on purpose (chela#515). The loader runs the planted
    // library's constructor, which writes its line with one unbuffered `write`, BEFORE the
    // shell runs its first builtin, in the same process, and the tool call returns only
    // after that process was reaped. So once stdout has `ran:`, the line is either in the
    // log or was never written: reading later cannot change the answer, and polling would
    // only hide a real miss. Three outcomes, three messages:
    //   (c) the shell did not run          -> no verdict on the property, own message;
    //   (b) the shell ran, nothing loaded  -> the confinement failure, with the evidence;
    //   (a) the shell ran and loaded it    -> the ordering checks below.
    let (loads, log_state) = match std::fs::read(&log) {
        Ok(bytes) => (
            String::from_utf8_lossy(&bytes).into_owned(),
            format!("present, {} byte(s)", bytes.len()),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            (String::new(), "absent".to_string())
        }
        Err(error) => panic!(
            "no verdict on {var}: the load log {} could not be read: {error}",
            log.display()
        ),
    };
    println!("chela#910 measured loads ({tag}, {var}): {loads:?}");
    let mut entries: Vec<String> = std::fs::read_dir(&ws)
        .map(|dir| {
            dir.flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    entries.sort();
    let evidence = format!(
        "load log on the host: {log_state}\n\
         {var} restored in the shell: {}\n\
         workspace entries on the host: {entries:?}\n\
         exit note: {:?}; interrupted: {}; truncated: {:?}\n\
         stdout of the confined call:\n{}\n\
         stderr of the confined call (a loader refusal is printed here):\n{}",
        out.stdout.contains(&format!("var:{}", planted.display())),
        out.return_code_interpretation,
        out.interrupted,
        out.output_truncated,
        out.stdout,
        out.stderr,
    );
    assert!(
        out.stdout.contains("ran:"),
        "no verdict on {var}: the confined shell did not run its command, so nothing was \
         measured\n{evidence}"
    );
    // chela#910 Design 4: exact filter, measured not guessed (measured log cited in the
    // PR body). Each line is `<exe> <cwd>`. The log is append-only, so it is also
    // TIME-ORDERED — and that is the discriminator: anything that loads the planted
    // library BEFORE the command's own shell is a host-side process (the launcher chain:
    // `unshare`, the launcher `sh`, a helper), whatever its exe is called and whatever
    // its cwd is. The old `cwd != ws` filter (chela#903 R4) was blind to a host-side
    // spawn that ran with the workspace as its cwd (#910 finding 6); a name allowlist
    // cannot fix that, because the command's own login shell legitimately runs
    // `/etc/profile.d` helpers (`locale-check`, `locale` here) that load the library
    // with cwd = ws too — only their position in time separates the sides. So: the
    // FIRST line must be the command's own shell (exe basename `bash`, cwd exactly `ws`)
    // — a host-side load before it fails, even a host-side `bash`. After it, loads are
    // the shell's own descendants, post-pivot inside the sandbox: the command's own
    // doing, not a host-side leak. And there is exactly one shell line: a second `bash`
    // would be a nested or host-side bash.
    let ws_string = ws.display().to_string();
    let lines: Vec<&str> = loads.lines().collect();
    let is_shell_line = |line: &str| {
        let (exe, cwd) = line.split_once(' ').unwrap_or(("", ""));
        Path::new(exe)
            .file_name()
            .is_some_and(|name| name == "bash")
            && cwd == ws_string
    };
    assert!(
        !lines.is_empty(),
        "the command's shell never loaded {var}: it RAN (stdout has `ran:`) with no load \
         recorded; measured log:\n{loads}\n{evidence}"
    );
    assert!(
        is_shell_line(lines[0]),
        "a host-side process loaded {var} before the command's shell: {:?}; measured log:\n{loads}",
        lines[0]
    );
    let shell_loads = lines.iter().filter(|line| is_shell_line(line)).count();
    assert_eq!(
        shell_loads, EXPECTED_SHELL_LOADS,
        "expected exactly {EXPECTED_SHELL_LOADS} shell load(s); measured log:\n{loads}"
    );
}

/// Linux-only: LD_PRELOAD/LD_AUDIT and /proc/self/{exe,cwd} do not exist on macOS (dyld ignores LD_*; chela#1231).
#[test]
#[cfg(target_os = "linux")]
fn full_mode_ld_preload_loads_only_in_the_command_shell() {
    planted_library_loads_only_in_the_command_shell("l903a", "LD_PRELOAD");
}

/// Linux-only: LD_PRELOAD/LD_AUDIT and /proc/self/{exe,cwd} do not exist on macOS (dyld ignores LD_*; chela#1231).
#[test]
#[cfg(target_os = "linux")]
fn full_mode_ld_audit_loads_only_in_the_command_shell() {
    planted_library_loads_only_in_the_command_shell("l903b", "LD_AUDIT");
}
