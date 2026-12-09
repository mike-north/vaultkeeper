//! Conformance test runner for the native Rust CLI binary.
//!
//! Exercises the compiled `vaultkeeper` binary against the data-driven
//! conformance cases defined in `vaultkeeper-conformance`.
//!
//! Each test case runs in an isolated temp directory with its own
//! `VAULTKEEPER_CONFIG_DIR`.

use std::fs;
use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use vaultkeeper_conformance::{ConformanceCase, all_cases, matches_output};

/// Find the vaultkeeper binary built by cargo.
fn vaultkeeper_bin() -> std::path::PathBuf {
    // When running via `cargo test`, CARGO_BIN_EXE_vaultkeeper may be set
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_vaultkeeper") {
        return std::path::PathBuf::from(path);
    }
    let exe = std::env::current_exe().expect("can't find current exe");
    profile_dir_binary(
        &exe,
        &format!("vaultkeeper{}", std::env::consts::EXE_SUFFIX),
    )
}

/// Resolve `name` inside the Cargo profile directory (e.g. `target/debug`)
/// that holds the running test executable `exe`.
///
/// The test executable's depth below that directory depends on Cargo's
/// layout: historically `target/debug/deps/<test>`, but rustc 1.100 places it
/// under `target/debug/build/<pkg>/<hash>/out/<test>`. The profile directory
/// is the nearest ancestor holding Cargo's `.cargo-lock` file, which both
/// layouts keep at the profile root (unlike `.fingerprint`, which rustc 1.100
/// moves under `build/<pkg>/<hash>/fingerprint`). The walk
/// stops there and never looks further up, so a stray `vaultkeeper` binary
/// higher in the tree (e.g. at the checkout root) can't stand in for the one
/// this workspace built.
fn profile_dir_binary(exe: &std::path::Path, name: &str) -> std::path::PathBuf {
    let profile_dir = exe
        .ancestors()
        .skip(1)
        .find(|dir| dir.join(".cargo-lock").is_file())
        // No Cargo profile marker found: keep the historical two-level guess.
        .or_else(|| exe.parent().and_then(|p| p.parent()))
        .expect("can't locate the cargo profile directory");
    profile_dir.join(name)
}

/// Default config JSON matching the TypeScript CLI's test config.
fn default_config_json() -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "version": 1,
        "backends": [{ "type": "file", "enabled": true }],
        "keyRotation": { "gracePeriodDays": 7 },
        "defaults": { "ttlMinutes": 60, "trustTier": "3" }
    }))
    .unwrap()
        + "\n"
}

/// Reject any `extra_files` path that isn't made up entirely of plain,
/// relative name components — i.e. every [`std::path::Component`] must be
/// `Normal`, so absolute paths, `.` and `..` segments, an empty path, and
/// Windows path prefixes/root-dirs are all rejected — so a
/// malicious/malformed conformance case can never write outside the case's
/// isolated temp directory.
///
/// `Path::components()` alone is not enough: it silently collapses repeated
/// separators (`a//b` parses as the same two `Normal` components as `a/b`),
/// so a doubled separator would otherwise slip past the component check —
/// and disagree with the TS runner's equivalent validator, which rejects it.
/// A raw string split on `/` (and `\` for symmetry with the TS side, which
/// also treats it as a separator) catches that case explicitly.
fn validate_extra_file_path(rel_path: &str) -> Result<(), String> {
    let components: Vec<_> = std::path::Path::new(rel_path).components().collect();
    let is_safe_relative = !components.is_empty()
        && components
            .iter()
            .all(|c| matches!(c, std::path::Component::Normal(_)));

    let raw_segments: Vec<&str> = rel_path.split(['/', '\\']).collect();
    let has_no_bad_raw_segments = !raw_segments.is_empty()
        && raw_segments
            .iter()
            .all(|s| !s.is_empty() && *s != "." && *s != "..");

    if is_safe_relative && has_no_bad_raw_segments {
        Ok(())
    } else {
        Err(format!(
            "extra_files path {rel_path:?} must be relative and contain no '.', '..', or empty \
             path segments"
        ))
    }
}

/// Run a single conformance case and return a detailed error message on failure.
fn run_case(case: &ConformanceCase, bin: &std::path::Path) -> Result<(), String> {
    let dir = TempDir::new().map_err(|e| format!("failed to create temp dir: {e}"))?;
    let config_path = dir.path().join("config.json");

    if case.needs_config {
        fs::write(&config_path, default_config_json())
            .map_err(|e| format!("failed to write config: {e}"))?;
    }

    for (rel_path, content) in &case.extra_files {
        validate_extra_file_path(rel_path).map_err(|e| format!("case '{}': {e}", case.name))?;

        let path = dir.path().join(rel_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir for extra file {rel_path}: {e}"))?;
        }
        fs::write(&path, content)
            .map_err(|e| format!("failed to write extra file {rel_path}: {e}"))?;
    }

    // Substitute __SELF_BINARY__ with the actual vaultkeeper binary path
    let args: Vec<String> = case
        .command
        .iter()
        .map(|arg| {
            if arg == "__SELF_BINARY__" {
                bin.to_string_lossy().into_owned()
            } else {
                arg.clone()
            }
        })
        .collect();

    let mut cmd = Command::new(bin);
    cmd.args(&args);
    cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path());
    cmd.env("HOME", dir.path());
    cmd.env("USERPROFILE", dir.path());

    let output = run_command(
        &mut cmd,
        case.stdin.as_deref(),
        &case.name,
        Duration::from_secs(15),
        case.name == "store requires --name" && case.expected_exit_code == 2,
    )?;
    check_output(case, &output, &config_path)
}

/// Drain both output pipes and write stdin concurrently while enforcing one deadline.
fn run_command(
    cmd: &mut Command,
    input: Option<&str>,
    case_name: &str,
    timeout: Duration,
    allow_broken_pipe: bool,
) -> Result<Output, String> {
    let mut child = cmd
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("case '{case_name}': failed to spawn: {e}"))?;
    let deadline = Instant::now() + timeout;
    let (tx, rx) = mpsc::channel();
    for (is_stdout, mut pipe) in [
        (
            true,
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        ),
        (
            false,
            Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
        ),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
            let _ = tx.send((is_stdout, result));
        });
    }
    let writer = child.stdin.take().map(|mut stdin| {
        let bytes = input.unwrap().as_bytes().to_vec();
        std::thread::spawn(move || stdin.write_all(&bytes))
    });
    let mut status = None;
    let mut stdout = None;
    let mut stderr = None;
    loop {
        if status.is_none() {
            status = child
                .try_wait()
                .map_err(|e| format!("case '{case_name}': failed to wait: {e}"))?;
        }
        while let Ok((is_stdout, result)) = rx.try_recv() {
            let bytes =
                result.map_err(|e| format!("case '{case_name}': failed to read output: {e}"))?;
            if is_stdout {
                stdout = Some(bytes);
            } else {
                stderr = Some(bytes);
            }
        }
        if status.is_some()
            && stdout.is_some()
            && stderr.is_some()
            && writer.as_ref().is_none_or(|thread| thread.is_finished())
        {
            break;
        }
        if Instant::now() >= deadline {
            if status.is_none() {
                child.kill().map_err(|e| {
                    format!("case '{case_name}': failed to kill timed-out child: {e}")
                })?;
                child.wait().map_err(|e| {
                    format!("case '{case_name}': failed to reap timed-out child: {e}")
                })?;
            }
            return Err(format!("case '{case_name}' timed out after {timeout:?}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if let Some(writer) = writer {
        match writer
            .join()
            .map_err(|_| format!("case '{case_name}': stdin writer panicked"))?
        {
            Err(e) if !allow_broken_pipe || e.kind() != std::io::ErrorKind::BrokenPipe => {
                return Err(format!("case '{case_name}': failed to write stdin: {e}"));
            }
            _ => {}
        }
    }
    Ok(Output {
        status: status.unwrap(),
        stdout: stdout.unwrap(),
        stderr: stderr.unwrap(),
    })
}

fn check_output(
    case: &ConformanceCase,
    output: &std::process::Output,
    config_path: &std::path::Path,
) -> Result<(), String> {
    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let mut errors = Vec::new();

    // Check exit code (-1 means don't check)
    if case.expected_exit_code != -1 && exit_code != case.expected_exit_code {
        errors.push(format!(
            "exit code: expected {}, got {}",
            case.expected_exit_code, exit_code
        ));
    }

    if !matches_output(&case.expected_stdout, &stdout) {
        errors.push(format!(
            "stdout mismatch: expected {:?}, got {:?}",
            case.expected_stdout,
            stdout.chars().take(200).collect::<String>()
        ));
    }

    if !matches_output(&case.expected_stderr, &stderr) {
        errors.push(format!(
            "stderr mismatch: expected {:?}, got {:?}",
            case.expected_stderr,
            stderr.chars().take(200).collect::<String>()
        ));
    }

    if let Some(ref matcher) = case.expected_config_file {
        match fs::read_to_string(config_path) {
            Ok(content) => {
                if !matches_output(matcher, &content) {
                    errors.push(format!(
                        "config file mismatch: expected {matcher:?}, got {:?}",
                        content.chars().take(300).collect::<String>()
                    ));
                }
            }
            Err(e) => {
                errors.push(format!("failed to read config file: {e}"));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Case '{}' failed:\n  {}\n  stdout={:?}\n  stderr={:?}\n  exit={}",
            case.name,
            errors.join("\n  "),
            stdout.chars().take(300).collect::<String>(),
            stderr.chars().take(300).collect::<String>(),
            exit_code
        ))
    }
}

#[cfg(all(test, unix))]
mod subprocess_tests {
    use super::*;

    #[test]
    fn deadline_covers_both_stdin_paths() {
        for input in [None, Some("input")] {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "exec sleep 10"]);
            let error = run_command(
                &mut cmd,
                input,
                "hanging case",
                Duration::from_millis(100),
                false,
            )
            .unwrap_err();
            assert!(
                error.contains("hanging case") && error.contains("timed out"),
                "{error}"
            );
        }
    }

    #[test]
    fn early_stdin_close_still_checks_output() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exec 0<&-; printf expected; exit 2"]);
        let input = "x".repeat(1_000_000);
        let output = run_command(
            &mut cmd,
            Some(&input),
            "early close",
            Duration::from_secs(5),
            true,
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"expected");
    }

    #[test]
    fn early_stdin_close_fails_successful_case() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exec 0<&-; printf expected; exit 0"]);
        let input = "x".repeat(1_000_000);
        let error = run_command(
            &mut cmd,
            Some(&input),
            "early close",
            Duration::from_secs(5),
            false,
        )
        .unwrap_err();
        assert!(error.contains("failed to write stdin"), "{error}");
    }
}

#[cfg(test)]
mod profile_dir_binary_tests {
    use super::profile_dir_binary;
    use std::fs;
    use tempfile::TempDir;

    /// Lays out `<root>/target/debug` as a Cargo profile dir and returns it.
    fn profile_dir(root: &std::path::Path) -> std::path::PathBuf {
        let profile = root.join("target").join("debug");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        profile
    }

    #[test]
    fn resolves_the_profile_dir_from_the_rustc_1_100_build_layout() {
        let root = TempDir::new().unwrap();
        let profile = profile_dir(root.path());
        let exe = profile
            .join("build")
            .join("vaultkeeper-conformance")
            .join("0123abcd")
            .join("out")
            .join("run_conformance-0123abcd");
        assert_eq!(
            profile_dir_binary(&exe, "vaultkeeper"),
            profile.join("vaultkeeper")
        );
    }

    #[test]
    fn resolves_the_profile_dir_from_the_legacy_deps_layout() {
        let root = TempDir::new().unwrap();
        let profile = profile_dir(root.path());
        let exe = profile.join("deps").join("run_conformance-0123abcd");
        assert_eq!(
            profile_dir_binary(&exe, "vaultkeeper"),
            profile.join("vaultkeeper")
        );
    }

    // Regression test: an earlier version walked every ancestor and took the
    // first `vaultkeeper` it found, so with the profile binary missing a
    // binary at the checkout root (e.g. a symlink to another checkout's CLI)
    // was silently used instead. The lookup must stay in the profile dir.
    #[test]
    fn ignores_a_binary_above_the_profile_dir_when_the_profile_binary_is_missing() {
        let root = TempDir::new().unwrap();
        let profile = profile_dir(root.path());
        fs::write(root.path().join("vaultkeeper"), b"not the workspace build").unwrap();
        let exe = profile
            .join("build")
            .join("vaultkeeper-conformance")
            .join("0123abcd")
            .join("out")
            .join("run_conformance-0123abcd");
        let resolved = profile_dir_binary(&exe, "vaultkeeper");
        assert_eq!(resolved, profile.join("vaultkeeper"));
        assert!(!resolved.exists());
    }
}

#[cfg(test)]
mod extra_file_path_validation_tests {
    use super::validate_extra_file_path;

    #[test]
    fn accepts_a_plain_relative_path() {
        assert!(validate_extra_file_path("profiles/empty-profile.json").is_ok());
    }

    #[test]
    fn rejects_an_absolute_path() {
        assert!(validate_extra_file_path("/etc/passwd").is_err());
    }

    #[test]
    fn rejects_a_parent_directory_traversal() {
        assert!(validate_extra_file_path("../../etc/passwd").is_err());
    }

    #[test]
    fn rejects_a_parent_directory_component_in_the_middle_of_the_path() {
        assert!(validate_extra_file_path("profiles/../../escape.json").is_err());
    }

    #[test]
    fn rejects_an_empty_path() {
        assert!(validate_extra_file_path("").is_err());
    }

    // Regression test: `Path::components()` collapses a doubled separator
    // ("a//b") into the same two `Normal` components as "a/b", so the
    // component-only check would accept it — while the TS runner's
    // string-level check rejects it, a cross-runner divergence on the same
    // conformance case. This must fail before the explicit raw-string
    // segment check is added, and pass after.
    #[test]
    fn rejects_a_doubled_path_separator() {
        assert!(validate_extra_file_path("a//b").is_err());
    }
}

#[test]
fn all_conformance_cases_pass() {
    let bin = vaultkeeper_bin();
    assert!(
        bin.exists(),
        "vaultkeeper binary not found at {}",
        bin.display()
    );

    let cases = all_cases();
    let mut failures = Vec::new();

    for case in &cases {
        if let Err(msg) = run_case(case, &bin) {
            failures.push(msg);
        }
    }

    if !failures.is_empty() {
        panic!(
            "{} of {} conformance cases failed:\n\n{}",
            failures.len(),
            cases.len(),
            failures.join("\n\n")
        );
    }
}
