//! Integration tests for the vaultkeeper CLI binary.
//!
//! These tests spawn the compiled `vaultkeeper` binary as a subprocess and
//! verify exit codes, stdout, and stderr — mirroring the TypeScript CLI UATs
//! in `packages/cli-tests/`.
//!
//! Each test uses an isolated temp directory via `VAULTKEEPER_CONFIG_DIR`.

#![allow(deprecated)] // cargo_bin is deprecated but cargo_bin_cmd! macro doesn't return Result

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

/// Create an isolated config environment with a default config.json.
fn cli_test_env() -> (Command, TempDir) {
    let dir = TempDir::new().expect("failed to create temp dir");
    let config = serde_json::json!({
        "version": 1,
        "backends": [{ "type": "file", "enabled": true }],
        "keyRotation": { "gracePeriodDays": 7 },
        "defaults": { "ttlMinutes": 60, "trustTier": "3" }
    });
    let config_path = dir.path().join("config.json");
    fs::write(
        &config_path,
        serde_json::to_string_pretty(&config).unwrap() + "\n",
    )
    .expect("failed to write config");

    let mut cmd = Command::cargo_bin("vaultkeeper").expect("binary not found");
    cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path());
    // File deletion also covers the pre-#99 account-home store; keep both
    // Unix and Windows home resolution inside this disposable boundary.
    cmd.env("HOME", dir.path());
    cmd.env("USERPROFILE", dir.path());
    (cmd, dir)
}

/// Create a command pointing at an isolated (but empty) config dir.
fn cli_test_env_no_config() -> (Command, TempDir) {
    let dir = TempDir::new().expect("failed to create temp dir");
    let mut cmd = Command::cargo_bin("vaultkeeper").expect("binary not found");
    cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path());
    cmd.env("HOME", dir.path());
    cmd.env("USERPROFILE", dir.path());
    (cmd, dir)
}

/// A second name for a recovery copy would outlive its removal.
#[test]
fn delete_refuses_a_linked_recovery_copy() {
    let (mut seed, dir) = cli_test_env();
    seed.args(["store", "--name", "a"])
        .write_stdin("value")
        .assert()
        .success();
    let backup = dir.path().join("file/.backup-v1/61.enc");
    fs::create_dir(backup.parent().unwrap()).unwrap();
    fs::write(&backup, b"older").unwrap();
    fs::hard_link(&backup, dir.path().join("alias")).unwrap();
    Command::cargo_bin("vaultkeeper")
        .unwrap()
        .env("VAULTKEEPER_CONFIG_DIR", dir.path())
        .args(["delete", "--name", "a"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("hard link"));
    assert!(backup.exists());
}

/// A version-one record under a fixed development key. Keeping the fixture
/// static gives both CLIs the same pre-upgrade bytes and expected counts.
#[test]
fn migrate_file_store_preview_and_marker() {
    let (mut preview, dir) = cli_test_env();
    let store = dir.path().join("file");
    fs::create_dir(&store).unwrap();
    fs::write(store.join(".key"), [0u8; 32]).unwrap();
    let entry = store.join("61.enc");
    // AES-256-GCM with a zero key and IV and an empty plaintext.
    let older = b"AAAAAAAAAAAAAAAA:Uw+K+8dFNrmpY7TxxMtziw==:";
    fs::write(&entry, older).unwrap();
    preview
        .env("VAULTKEEPER_DEV_PLAIN_KEY", "1")
        .args(["migrate", "--offline", "--dry-run"])
        .assert()
        .success()
        .stdout("Would migrate: 1, already current: 0\n")
        .stderr("");
    assert_eq!(fs::read_dir(&store).unwrap().count(), 2);
    assert_eq!(fs::read(&entry).unwrap(), older);

    let migrate = || {
        let mut cmd = Command::cargo_bin("vaultkeeper").unwrap();
        cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .env("VAULTKEEPER_DEV_PLAIN_KEY", "1")
            .args(["migrate", "--offline"]);
        cmd
    };
    migrate()
        .assert()
        .success()
        .stdout("Migrated: 1, already current: 0\n")
        .stderr("");
    assert!(fs::read(&entry).unwrap().starts_with(b"v2:"));
    assert!(store.join(".format").is_file());

    fs::write(&entry, older).unwrap();
    migrate()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("already migrated"));
    assert_eq!(fs::read(&entry).unwrap(), older);
}

/// The host can write records and backups, but the OS refuses the final
/// commit marker. The CLI must leave the original ciphertext in its old name.
#[cfg(target_os = "macos")]
#[test]
fn migrate_file_store_restores_original_when_commit_is_denied() {
    let (_, dir) = cli_test_env();
    let store = fs::canonicalize(dir.path()).unwrap().join("file");
    fs::create_dir(&store).unwrap();
    fs::write(store.join(".key"), [0u8; 32]).unwrap();
    let entry = store.join("61.enc");
    let older = b"AAAAAAAAAAAAAAAA:Uw+K+8dFNrmpY7TxxMtziw==:";
    fs::write(&entry, older).unwrap();

    let marker = store.join(".format");
    let profile = format!(
        "(version 1) (allow default) (deny file-write* (literal {:?}))",
        marker.to_str().unwrap()
    );
    Command::new("/usr/bin/sandbox-exec")
        .args([
            "-p",
            &profile,
            env!("CARGO_BIN_EXE_vaultkeeper"),
            "migrate",
            "--offline",
        ])
        .env("VAULTKEEPER_CONFIG_DIR", dir.path())
        .env("VAULTKEEPER_DEV_PLAIN_KEY", "1")
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(".format"));
    assert_eq!(fs::read(&entry).unwrap(), older);
    assert_eq!(fs::read(store.join(".backup-v1/61.enc")).unwrap(), older);
    assert!(!marker.exists());
}

/// Audit refusal precedes secret storage, deletion, backend inspection, and
/// first-time sealed-key publication through the native command surface.
#[test]
fn administrative_operations_refuse_before_custody_when_audit_is_unavailable() {
    let (mut seed, dir) = cli_test_env();
    seed.args(["store", "--name", "keep"])
        .write_stdin("retained credential")
        .assert()
        .success();
    let entry = dir.path().join("file/6b656570.enc");
    let original = fs::read(&entry).unwrap();
    let audit = dir.path().join("keeper-audit.jsonl");
    if audit.is_file() {
        fs::remove_file(&audit).unwrap();
    }
    fs::create_dir(&audit).unwrap();
    for args in [
        &["store", "--name", "keep"][..],
        &["delete", "--name", "keep"],
        &["backend", "capabilities", "--json"],
        &["rotate-key"],
        &["migrate", "--offline"],
    ] {
        let mut command = Command::cargo_bin("vaultkeeper").unwrap();
        command
            .env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .env("HOME", dir.path())
            .env("USERPROFILE", dir.path())
            .args(args);
        if args[0] == "store" {
            command.write_stdin("withheld replacement");
        }
        command.assert().failure().stdout("").stderr(
            predicate::str::contains("audit record was not acknowledged")
                .and(predicate::str::contains("retry"))
                .and(predicate::str::contains("withheld replacement").not()),
        );
        assert_eq!(fs::read(&entry).unwrap(), original);
        assert!(!dir.path().join("keys.enc").exists());
        assert!(!dir.path().join(".keys.wrap").exists());
        assert!(!dir.path().join("file/.format").exists());
    }
}

/// A broken recorder cannot leave an existing vault key or its leases live.
/// Rotation must leave the same authoritative bytes untouched in that state.
#[test]
fn administrative_revocation_survives_audit_outage_but_rotation_does_not() {
    let (mut seed, dir) = cli_test_env();
    seed.arg("rotate-key").assert().success();
    let keys = dir.path().join("keys.enc");
    let original = fs::read(&keys).unwrap();
    let audit = dir.path().join("keeper-audit.jsonl");
    let records = fs::read_to_string(&audit).unwrap();
    assert_eq!(
        records.lines().count(),
        2,
        "initialization and rotation each record an allow"
    );
    fs::remove_file(&audit).unwrap();
    fs::create_dir(&audit).unwrap();
    let command = || {
        let mut command = Command::cargo_bin("vaultkeeper").unwrap();
        command.env("VAULTKEEPER_CONFIG_DIR", dir.path());
        command
    };
    command()
        .arg("rotate-key")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "audit record was not acknowledged",
        ));
    assert_eq!(fs::read(&keys).unwrap(), original);
    for args in [
        &["session", "revoke", "--jti", "lease-id"][..],
        &["session", "revoke", "--key", "signer"],
        &["revoke-key"],
    ] {
        let before = fs::read(&keys).unwrap();
        command().args(args).assert().success();
        assert_ne!(fs::read(&keys).unwrap(), before);
    }
}

/// Deny just the ACL utility. The vault remains writable, making ACL removal
/// the reason to refuse staging rather than an ordinary filesystem failure.
#[cfg(target_os = "macos")]
#[test]
fn macos_acl_failure_requires_a_per_invocation_bypass() {
    let (mut cmd, dir) = cli_test_env();
    // Establish a private audit file first, so the denied chmod exercises
    // custody key staging and the separate profile publication path.
    cmd.args(["backend", "capabilities", "--json"])
        .assert()
        .success();
    let config_path = dir.path().join("config.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["dangerouslySkipAclCheck"] = true.into();
    fs::write(&config_path, config.to_string()).unwrap();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit,directory_inherit"])
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );

    let sandboxed = || {
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.args([
            "-p",
            "(version 1) (allow default) (deny process-exec (literal \"/bin/chmod\"))",
            env!("CARGO_BIN_EXE_vaultkeeper"),
        ])
        .env("VAULTKEEPER_CONFIG_DIR", dir.path());
        cmd
    };
    let guidance = || {
        predicate::str::contains("inherited ACL")
            .and(predicate::str::contains("sharing change"))
            .and(predicate::str::contains("chmod -N"))
            .and(predicate::str::contains("folder you own"))
            .and(predicate::str::contains("/bin/chmod"))
            .and(predicate::str::contains("--allow-child-process"))
    };

    // Fresh store exercises key publication. Profile init exercises write_file
    // independently, without needing to open a vault or create a key first.
    sandboxed()
        .args(["store", "--name", "example"])
        .write_stdin("value")
        .assert()
        .failure()
        .stderr(guidance());
    let profile = dir.path().join("example.json");
    sandboxed()
        .args(["profile", "init", "example", "--profile-file"])
        .arg(&profile)
        .assert()
        .failure()
        .stderr(guidance());
    assert_eq!(fs::read_dir(dir.path().join("file")).unwrap().count(), 0);
    assert!(!profile.exists());

    let warning = || predicate::str::contains("may be readable by other users");
    sandboxed()
        .args(["--dangerously-skip-acl-check", "store", "--name", "example"])
        .write_stdin("value")
        .assert()
        .success()
        .stderr(warning());
    assert_eq!(fs::read(dir.path().join("file/.key")).unwrap().len(), 32);
    sandboxed()
        .args([
            "profile",
            "init",
            "example",
            "--dangerously-skip-acl-check",
            "--profile-file",
        ])
        .arg(&profile)
        .assert()
        .success()
        .stderr(warning());
    assert!(profile.is_file());
}

/// A configured file store must receive writes and support subsequent deletes.
#[test]
fn configured_file_path_is_used_for_store_and_delete() {
    let (mut store, dir) = cli_test_env();
    let storage = dir.path().join("isolated");
    let config = serde_json::json!({
        "version": 1,
        "backends": [{ "type": "file", "enabled": true, "path": storage }],
        "keyRotation": { "gracePeriodDays": 7 },
        "defaults": { "ttlMinutes": 60, "trustTier": 3 }
    });
    fs::write(dir.path().join("config.json"), config.to_string()).unwrap();
    store
        .args(["store", "--name", "isolated"])
        .write_stdin("value")
        .assert()
        .success();
    assert!(storage.join("69736f6c61746564.enc").exists());
    assert!(!dir.path().join("file").exists());
    let mut delete = Command::cargo_bin("vaultkeeper").unwrap();
    delete
        .env("VAULTKEEPER_CONFIG_DIR", dir.path())
        .args(["delete", "--name", "isolated"])
        .assert()
        .success();
    assert!(!storage.join("69736f6c61746564.enc").exists());
}

/// An inaccessible config must not redirect writes to the default store.
#[cfg(unix)]
#[test]
fn inaccessible_config_does_not_use_default_store() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (mut store, dir) = cli_test_env();
    let blocked = dir.path().join("blocked");
    fs::create_dir(&blocked).unwrap();
    fs::write(blocked.join("config.json"), b"{}").unwrap();
    fs::remove_file(dir.path().join("config.json")).unwrap();
    symlink(blocked.join("config.json"), dir.path().join("config.json")).unwrap();
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o0)).unwrap();
    // Privileged users bypass permission bits and cannot exercise this case.
    if fs::metadata(blocked.join("config.json")).is_err() {
        store
            .args(["store", "--name", "test"])
            .write_stdin("value")
            .assert()
            .failure();
        assert!(!dir.path().join("file").exists());
    }
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
}

/// A blank path must not redirect secrets into the process working directory.
#[test]
fn blank_file_path_is_rejected() {
    let (mut store, dir) = cli_test_env();
    let config = serde_json::json!({
        "version": 1,
        "backends": [{ "type": "file", "enabled": true, "path": "   " }],
        "keyRotation": { "gracePeriodDays": 7 },
        "defaults": { "ttlMinutes": 60, "trustTier": 3 }
    });
    fs::write(dir.path().join("config.json"), config.to_string()).unwrap();
    store
        .current_dir(dir.path())
        .args(["store", "--name", "test"])
        .write_stdin("value")
        .assert()
        .failure();
    assert!(!dir.path().join("   ").exists());
}

// ─── Help and usage ──────────────────────────────────────────────

mod help {
    use super::*;

    #[test]
    fn no_args_prints_help_and_exits_0() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("Usage: vaultkeeper"));
    }

    #[test]
    fn help_flag_prints_help_and_exits_0() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("--help")
            .assert()
            .success()
            .stdout(predicate::str::contains("Usage: vaultkeeper"));
    }

    #[test]
    fn short_help_flag_prints_help_and_exits_0() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("-h")
            .assert()
            .success()
            .stdout(predicate::str::contains("Usage: vaultkeeper"));
    }

    #[test]
    fn lists_all_expected_commands_in_help() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("--help").assert().success().stdout(
            predicate::str::contains("run")
                .and(predicate::str::contains("doctor"))
                .and(predicate::str::contains("approve"))
                .and(predicate::str::contains("dev-mode"))
                .and(predicate::str::contains("store"))
                .and(predicate::str::contains("delete"))
                .and(predicate::str::contains("config"))
                .and(predicate::str::contains("backend"))
                .and(predicate::str::contains("rotate-key"))
                .and(predicate::str::contains("revoke-key"))
                .and(predicate::str::contains("session")),
        );
    }

    /// `exec` is a hidden, deprecated alias (issue #333, ruling B9) — it must
    /// not appear in `--help`'s documented command list, even though the
    /// subcommand itself still works (see `run_token` tests).
    #[test]
    fn exec_is_hidden_from_help() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("--help")
            .assert()
            .success()
            .stdout(predicate::str::contains("exec").not());
    }

    #[test]
    fn unknown_command_exits_2_with_error() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("not-a-real-command")
            .assert()
            .code(2)
            .stderr(predicate::str::contains("unrecognized subcommand"));
    }

    #[test]
    fn version_flag_prints_version() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("--version")
            .assert()
            .success()
            .stdout(predicate::str::contains("vaultkeeper"));
    }
}

// ─── Doctor command ──────────────────────────────────────────────

mod doctor {
    use super::*;

    #[test]
    fn doctor_runs_and_produces_output() {
        let (mut cmd, _dir) = cli_test_env();
        let output = cmd.arg("doctor").output().expect("failed to run");
        let exit_code = output.status.code().unwrap_or(-1);
        // Doctor may exit 0 (all pass) or 1 (some fail) depending on environment.
        assert!(
            exit_code == 0 || exit_code == 1,
            "expected exit 0 or 1, got {exit_code}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Output should contain status lines: check markers (✓/✗) or readiness info
        let has_output = stdout.contains('\u{2713}')
            || stdout.contains('\u{2717}')
            || stdout.contains("System ready")
            || stdout.contains("Next steps");
        assert!(has_output, "expected doctor output: {stdout}");
    }

    // Issue #116: a fresh doctor run whose resolved backend is `file` (the
    // post-#98 default) must not show a failing check for an unused plugin
    // backend (ykman/op) — the file backend needs neither. Before the fix,
    // doctor always rendered every non-Ok check with ✗ regardless of
    // whether it was required, so a brand-new file-default install looked
    // broken on the very first command.
    //
    // This asserts specifically on the unused plugin-backend lines, not on
    // overall success/exit code: doctor can legitimately exit 1 (and show a
    // ✗) for a genuinely missing *core* tool like openssl on some hosts, and
    // that's an unrelated, orthogonal failure mode this test must not flake
    // on. The CLI renders each check as `  {icon} {name}...`, so the icon is
    // immediately followed by the check name.
    #[test]
    fn does_not_show_a_failing_check_for_unused_plugin_backends_on_a_fresh_file_default_run() {
        let (mut cmd, _dir) = cli_test_env();
        let output = cmd.arg("doctor").output().expect("failed to run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("\u{2717} ykman"),
            "expected no failing ykman check: {stdout}"
        );
        assert!(
            !stdout.contains("\u{2717} op"),
            "expected no failing op check: {stdout}"
        );
    }

    // Issue #116, acceptance criterion 3: opt-in backends still get their
    // dependency checks when actually configured — the yubikey backend
    // promotes the ykman check back to required, so it's surfaced (most
    // CI/dev machines don't have ykman installed).
    #[test]
    fn surfaces_the_ykman_check_when_the_yubikey_backend_is_configured() {
        let dir = TempDir::new().expect("failed to create temp dir");
        let config = serde_json::json!({
            "version": 1,
            "backends": [{ "type": "yubikey", "enabled": true, "plugin": true }],
            "keyRotation": { "gracePeriodDays": 7 },
            "defaults": { "ttlMinutes": 60, "trustTier": "3" }
        });
        fs::write(
            dir.path().join("config.json"),
            serde_json::to_string_pretty(&config).unwrap() + "\n",
        )
        .expect("failed to write config");

        let mut cmd = Command::cargo_bin("vaultkeeper").expect("binary not found");
        cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path());
        cmd.arg("doctor")
            .assert()
            .stdout(predicate::str::contains("ykman"));
    }
}

// ─── Store and delete lifecycle ──────────────────────────────────

mod store_delete {
    use super::*;

    #[test]
    fn store_exits_1_when_stdin_is_empty() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["store", "--name", "test-secret"])
            .write_stdin("")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("No secret provided on stdin"));
    }

    #[test]
    fn store_refuses_invalid_utf8_stdin_with_remediation() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["store", "--name", "binary"])
            .write_stdin(vec![0xff])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Cannot store secret from stdin"))
            .stderr(predicate::str::contains("requires UTF-8"))
            .stderr(predicate::str::contains("Supply UTF-8 text"));
    }

    #[test]
    fn store_succeeds_with_valid_secret() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["store", "--name", "my-key"])
            .write_stdin("super-secret-value")
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "Secret \"my-key\" stored successfully",
            ));
    }

    #[test]
    fn delete_succeeds() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["delete", "--name", "some-key"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Secret \"some-key\" deleted"));
    }

    // ─── Presence-per-use enforcement (issue #242) ───────────────
    //
    // The `file` backend never implements `PresenceCapableBackend`, so it is
    // never presence-per-use capable — `--require-presence-per-use` must
    // refuse with a `NotCapable` error before the backend is touched at all.

    #[test]
    fn store_with_require_presence_per_use_refuses_before_touching_backend() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["store", "--name", "api-key", "--require-presence-per-use"])
            .write_stdin("sk-live-abc123")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("active backend ('file')"))
            .stderr(predicate::str::contains("YubiKey"))
            .stderr(predicate::str::contains("1Password"));
    }

    #[test]
    fn store_without_the_flag_is_not_gated() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["store", "--name", "api-key"])
            .write_stdin("sk-live-abc123")
            .assert()
            .success();
    }

    #[test]
    fn delete_with_require_presence_per_use_refuses_before_touching_backend() {
        // Note: this CLI's `delete` is deliberately idempotent for a missing
        // secret (see cmd_delete), so a follow-up unflagged `delete` can't be
        // used as after-the-fact proof the backend was untouched — that
        // guarantee is structural (the presence check runs before
        // `backend.delete()` is ever called) and is covered directly by the
        // `fresh_action_demands` assertions in
        // `crates/vaultkeeper-core/tests/presence_capability.rs`.
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["delete", "--name", "api-key", "--require-presence-per-use"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("active backend ('file')"))
            .stderr(predicate::str::contains("YubiKey"))
            .stderr(predicate::str::contains("1Password"));
    }
}

// ─── Config command ──────────────────────────────────────────────

mod config {
    use super::*;

    #[test]
    fn config_show_exits_0_and_prints_json() {
        let (mut cmd, _dir) = cli_test_env();
        let output = cmd
            .args(["config", "show"])
            .output()
            .expect("failed to run");
        assert!(output.status.success(), "expected exit 0");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).expect("stdout should be valid JSON");
        assert_eq!(parsed["version"], 1);
        assert!(parsed["backends"].is_array());
    }

    #[test]
    fn config_init_exits_1_when_config_already_exists() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["config", "init"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Error: Config already exists at"));
    }

    #[test]
    fn config_init_creates_config_when_none_exists() {
        let (mut cmd, dir) = cli_test_env_no_config();
        cmd.args(["config", "init"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Config created at"));
        // Verify file was created with valid JSON
        let content =
            fs::read_to_string(dir.path().join("config.json")).expect("config should exist");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("should be valid JSON");
        assert_eq!(parsed["version"], 1);
    }

    #[test]
    fn config_init_uses_file_backend_on_every_platform() {
        // Regression test for #98 / #235: `config init`'s zero-config default
        // must be the 'file' backend on every platform, never a
        // platform-native keychain/dpapi store.
        let (mut cmd, dir) = cli_test_env_no_config();
        cmd.args(["config", "init"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Config created at"));
        let content =
            fs::read_to_string(dir.path().join("config.json")).expect("config should exist");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("should be valid JSON");
        let backend_type = parsed["backends"][0]["type"].as_str().unwrap_or("");
        assert_eq!(
            backend_type, "file",
            "zero-config default must be 'file' (#98)"
        );
        // The generated default leaves the optional storage override unset.
        let backend_obj = parsed["backends"][0]
            .as_object()
            .expect("backend entry should be a JSON object");
        assert!(
            !backend_obj.contains_key("path"),
            "file backend config should not contain a 'path' field"
        );
    }

    #[test]
    fn config_show_exits_1_when_no_config_exists() {
        let (mut cmd, _dir) = cli_test_env_no_config();
        cmd.args(["config", "show"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains(
                "Error: No config file found. Run 'vaultkeeper config init' to create one.",
            ));
    }

    #[test]
    fn config_with_no_subcommand_exits_2() {
        let (mut cmd, _dir) = cli_test_env();
        // Clap shows usage info and exits 2 for missing required subcommand
        cmd.arg("config").assert().code(2);
    }

    // -----------------------------------------------------------------
    // Issue #255: `config init` must create the config directory 0o700
    // (owner-only), matching the TS library's contract.
    // -----------------------------------------------------------------

    /// AC1 + AC3: `config init` creating the config directory from scratch
    /// (a `VAULTKEEPER_CONFIG_DIR` that doesn't exist yet) must leave it
    /// `0o700` on Unix. Skipped on Windows, where POSIX mode bits don't
    /// apply.
    #[test]
    #[cfg(unix)]
    fn config_init_creates_fresh_config_dir_as_0700() {
        use std::os::unix::fs::PermissionsExt;

        let parent = TempDir::new().expect("failed to create temp dir");
        let config_dir = parent.path().join("vk-config");
        assert!(!config_dir.exists(), "config dir must not pre-exist");

        let mut cmd = Command::cargo_bin("vaultkeeper").expect("binary not found");
        cmd.env("VAULTKEEPER_CONFIG_DIR", &config_dir);
        cmd.args(["config", "init"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Config created at"));

        let mode = fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "freshly created config dir must be 0o700, got {mode:o}"
        );
    }

    /// AC2: if the config directory already exists with broader
    /// permissions, `config init` must leave those permissions untouched —
    /// no chmod-on-startup surprise.
    #[test]
    #[cfg(unix)]
    fn config_init_leaves_existing_wider_permission_dir_untouched() {
        use std::os::unix::fs::PermissionsExt;

        let parent = TempDir::new().expect("failed to create temp dir");
        let config_dir = parent.path().join("vk-config");
        fs::create_dir(&config_dir).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cmd = Command::cargo_bin("vaultkeeper").expect("binary not found");
        cmd.env("VAULTKEEPER_CONFIG_DIR", &config_dir);
        cmd.args(["config", "init"]).assert().success();

        let mode = fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "pre-existing config dir permissions must be left untouched"
        );
    }

    /// AC3 on non-Unix: `config init` still creates the directory (mode
    /// bits are a Unix-only concept, so there's nothing to assert there).
    #[test]
    #[cfg(not(unix))]
    fn config_init_creates_fresh_config_dir_on_non_unix() {
        let parent = TempDir::new().expect("failed to create temp dir");
        let config_dir = parent.path().join("vk-config");
        assert!(!config_dir.exists(), "config dir must not pre-exist");

        let mut cmd = Command::cargo_bin("vaultkeeper").expect("binary not found");
        cmd.env("VAULTKEEPER_CONFIG_DIR", &config_dir);
        cmd.args(["config", "init"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Config created at"));

        assert!(config_dir.is_dir());
    }
}

// ─── Backend capabilities command (issue #262) ────────────────────

mod backend_capabilities {
    use super::*;

    #[test]
    fn capabilities_exits_0_and_reports_file_backend_as_not_presence_capable() {
        // Exact match, not a substring check: the Rust CLI reports exactly
        // one row (the active/configured `file` backend — there is no
        // config-driven multi-backend registry wired into the CLI), so its
        // own output is fully deterministic. This pins the Rust CLI's own
        // output byte-for-byte; it is not a claim that this string equals
        // the TS CLI's output, which enumerates every registered backend
        // type (six rows) — see the PR description for the byte-diff
        // evidence of that difference.
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["backend", "capabilities"])
            .assert()
            .success()
            .stdout(predicate::eq(
                "Backend capabilities (per configured instance):\n\n  file  Encrypted File Store  presence-per-use: no\n\nA backend with presence-per-use: yes forces a distinct, fresh human action\nper operation and can satisfy `--require-presence-per-use`.\n",
            ));
    }

    #[test]
    fn capabilities_json_emits_a_row_with_type_display_name_and_presence_per_use() {
        let (mut cmd, _dir) = cli_test_env();
        let output = cmd
            .args(["backend", "capabilities", "--json"])
            .output()
            .expect("failed to run");
        assert!(output.status.success(), "expected exit 0");
        // Assert on the real bytes rather than `from_utf8_lossy`, which would
        // silently replace any invalid byte with U+FFFD and let a real
        // encoding/serialization bug in the CLI's output pass unnoticed.
        let stdout = String::from_utf8(output.stdout).expect("stdout should be valid UTF-8");
        // Byte-exact pin, deliberately order-sensitive: the row struct's
        // field declaration order must keep matching the TS CLI's
        // (`type`, `displayName`, `presencePerUse`). A parse-then-compare
        // assertion alone would keep passing if the serialization ever
        // regressed to serde_json's alphabetical map order.
        assert_eq!(
            stdout,
            "[\n  {\n    \"type\": \"file\",\n    \"displayName\": \"Encrypted File Store\",\n    \"presencePerUse\": false\n  }\n]\n",
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).expect("stdout should be valid JSON");
        let rows = parsed.as_array().expect("expected a JSON array");
        assert!(!rows.is_empty(), "expected at least one row");
        let file_row = rows
            .iter()
            .find(|r| r["type"] == "file")
            .expect("expected a 'file' backend row");
        assert_eq!(file_row["displayName"], "Encrypted File Store");
        assert_eq!(file_row["presencePerUse"], false);
    }

    #[test]
    fn capabilities_works_without_a_config_file() {
        // Discovery must be available before any config exists, mirroring
        // that `store`/`delete` refusal (--require-presence-per-use) is
        // meant to be checkable ahead of time.
        //
        // The command is intentionally config-independent today: it always
        // reports the hardcoded active `FileBackend`, the same way every
        // other command does (see PR #266 discussion) — so the row content
        // here matches `capabilities_json_emits_a_row_with_type_display_name_and_presence_per_use`
        // exactly, config file or not.
        let (mut cmd, _dir) = cli_test_env_no_config();
        let output = cmd
            .args(["backend", "capabilities", "--json"])
            .output()
            .expect("failed to run");
        assert!(output.status.success(), "expected exit 0");
        let stdout = String::from_utf8(output.stdout).expect("stdout should be valid UTF-8");
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).expect("stdout should be valid JSON");
        let rows = parsed.as_array().expect("expected a JSON array");
        assert!(!rows.is_empty(), "expected at least one row");
        let file_row = rows
            .iter()
            .find(|r| r["type"] == "file")
            .expect("expected a 'file' backend row");
        assert_eq!(file_row["displayName"], "Encrypted File Store");
        assert_eq!(file_row["presencePerUse"], false);
    }

    #[test]
    fn backend_with_no_subcommand_exits_2() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("backend").assert().code(2);
    }

    #[test]
    fn backend_help_documents_capabilities_subcommand() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["backend", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("capabilities"));
    }
}

// ─── Argument validation ─────────────────────────────────────────

mod argument_validation {
    use super::*;

    #[test]
    fn store_exits_2_when_name_is_missing() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("store")
            .write_stdin("some-secret")
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--name"));
    }

    #[test]
    fn delete_exits_2_when_name_is_missing() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("delete")
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--name"));
    }

    #[test]
    fn exec_exits_2_when_token_is_missing() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("exec")
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--token"));
    }

    #[test]
    fn dev_mode_exits_2_without_required_args() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("dev-mode")
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--path"));
    }

    #[test]
    fn approve_exits_2_without_path() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("approve")
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--path"));
    }
}

// ─── Rotate-key command ──────────────────────────────────────────

mod rotate_key {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn dangling_state_symlink_does_not_create_a_wrapping_key() {
        let (mut cmd, dir) = cli_test_env();
        let state = dir.path().join("keys.enc");
        std::os::unix::fs::symlink("missing-target", &state).unwrap();
        cmd.arg("rotate-key").assert().failure();
        assert_eq!(
            fs::read_link(state).unwrap(),
            std::path::Path::new("missing-target")
        );
        assert!(!dir.path().join(".keys.wrap").exists());
    }

    #[test]
    fn corrupt_non_utf8_state_does_not_create_a_wrapping_key() {
        let (mut cmd, dir) = cli_test_env();
        let state = dir.path().join("keys.enc");
        fs::write(&state, [0xff]).unwrap();
        cmd.arg("rotate-key").assert().failure();
        assert_eq!(fs::read(state).unwrap(), [0xff]);
        assert!(!dir.path().join(".keys.wrap").exists());
    }

    #[cfg(unix)]
    #[test]
    fn restrictive_umask_keeps_published_keys_readable() {
        use std::os::unix::fs::PermissionsExt;
        let (_, dir) = cli_test_env();
        let binary = env!("CARGO_BIN_EXE_vaultkeeper");
        for args in ["store --name first", "store --name second", "rotate-key"] {
            let mut cmd = std::process::Command::new("sh");
            let status = cmd
                .arg("-c")
                .arg(format!("umask 400; exec \"$1\" {args}"))
                .arg("sh")
                .arg(binary)
                .env("VAULTKEEPER_CONFIG_DIR", dir.path())
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            let mut child = status;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"test secret\n")
                .unwrap();
            assert!(child.wait().unwrap().success());
        }
        for path in ["file/.key", ".keys.wrap", "keys.enc"] {
            assert_eq!(
                fs::metadata(dir.path().join(path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::metadata(dir.path().join("file"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn rotate_key_succeeds_with_valid_config() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("rotate-key")
            .assert()
            .success()
            .stdout(predicate::str::contains("Key rotated successfully"));
    }

    /// Issue #238, AC5: key state persists to the config dir, so the
    /// grace-period guard survives across processes. Each `Command::cargo_bin`
    /// call here is a fresh OS process sharing only the config dir — before
    /// persistence, the second process would start with no in-memory previous
    /// key and rotate again successfully instead of rejecting.
    #[test]
    fn second_rotate_rejects_while_grace_period_is_active_across_processes() {
        let (mut first, dir) = cli_test_env();
        first
            .arg("rotate-key")
            .assert()
            .success()
            .stdout(predicate::str::contains("Key rotated successfully"));

        let mut second = Command::cargo_bin("vaultkeeper").expect("binary not found");
        second.env("VAULTKEEPER_CONFIG_DIR", dir.path());
        second
            .arg("rotate-key")
            .assert()
            .failure()
            .stderr(predicate::str::contains("rotation is already in progress"));
    }
}

// ─── Revoke-key command ──────────────────────────────────────────

mod revoke_key {
    use super::*;

    #[test]
    fn revoke_key_succeeds_with_valid_config() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("revoke-key")
            .assert()
            .success()
            .stdout(predicate::str::contains("Key revoked successfully"));
    }
}

// ─── Approve command ────────────────────────────────────────────

mod approve {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn approve_creates_private_config_directories() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("executable");
        fs::write(&executable, "executable").unwrap();
        let parent = dir.path().join("new-parent");
        let config = parent.join("config");
        let mut cmd = Command::cargo_bin("vaultkeeper").unwrap();
        cmd.env("VAULTKEEPER_CONFIG_DIR", &config)
            .args(["approve", "--path"])
            .arg(&executable)
            .assert()
            .success();
        for path in [parent, config] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn approve_succeeds_with_existing_file() {
        let (_, dir) = cli_test_env();

        // Create a file to approve
        let script_path = dir.path().join("test-script.sh");
        std::fs::write(&script_path, "#!/bin/bash\necho hello").unwrap();

        let mut cmd = Command::cargo_bin("vaultkeeper").unwrap();
        cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .args(["approve", "--path", &script_path.to_string_lossy()])
            .assert()
            .success()
            .stdout(predicate::str::contains("Approved"));
    }

    #[test]
    fn concurrent_approvals_recover_a_dead_owner_and_keep_every_hash() {
        use std::process::{Command as Process, Stdio};

        let (_, dir) = cli_test_env();
        let binary = assert_cmd::cargo::cargo_bin("vaultkeeper");
        let mut owner = Process::new(&binary)
            .arg("--version")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let marker = format!("{}-00000000-0000-4000-8000-000000000000", owner.id());
        assert!(owner.wait().unwrap().success());
        let lock = dir.path().join("trust-manifest.json.lock");
        fs::create_dir(&lock).unwrap();
        fs::write(lock.join(marker), []).unwrap();

        let approvals: Vec<_> = (0..12)
            .map(|i| {
                let executable = dir.path().join(format!("script-{i}"));
                fs::write(&executable, format!("content-{i}")).unwrap();
                let child = Process::new(&binary)
                    .env("VAULTKEEPER_CONFIG_DIR", dir.path())
                    .args(["approve", "--path"])
                    .arg(&executable)
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                (child, executable)
            })
            .collect();

        let manifest_path = dir.path().join("trust-manifest.json");
        let mut executables = Vec::new();
        for (child, executable) in approvals {
            let outcome = child.wait_with_output().unwrap();
            assert!(
                outcome.status.success(),
                "{}",
                String::from_utf8_lossy(&outcome.stderr)
            );
            executables.push(executable);
        }
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
        let entries = manifest["entries"].as_object().unwrap();
        assert_eq!(entries.len(), executables.len());
        for executable in executables {
            assert_eq!(
                entries[executable.to_str().unwrap()]["hashes"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
        assert!(!lock.exists());
    }

    #[test]
    fn approve_fails_for_nonexistent_file() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["approve", "--path", "/nonexistent/script.sh"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Error"));
    }
}

// ─── Profile command (issue #277) ───────────────────────────────

mod profile {
    use super::*;

    fn write_profile(dir: &TempDir, name: &str, json: &serde_json::Value) {
        let profiles_dir = dir.path().join("profiles");
        fs::create_dir_all(&profiles_dir).expect("failed to create profiles dir");
        fs::write(
            profiles_dir.join(format!("{name}.json")),
            serde_json::to_string_pretty(json).unwrap(),
        )
        .expect("failed to write profile");
    }

    #[test]
    fn init_creates_a_loadable_profile() {
        let (mut cmd, dir) = cli_test_env();
        cmd.args(["profile", "init", "my-profile"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Profile created at"));

        let content = fs::read_to_string(dir.path().join("profiles").join("my-profile.json"))
            .expect("profile file should exist");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("should be valid JSON");
        assert_eq!(parsed["name"], "my-profile");
        assert_eq!(parsed["version"], 1);
    }

    #[test]
    fn init_exits_1_when_profile_already_exists() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "my-profile",
            &serde_json::json!({ "version": 1, "name": "my-profile", "entries": {} }),
        );
        cmd.args(["profile", "init", "my-profile"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("already exists"));
    }

    #[test]
    fn list_reports_no_profiles_when_none_exist() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["profile", "list"])
            .assert()
            .success()
            .stdout(predicate::str::contains("(no profiles)"));
    }

    #[test]
    fn list_reports_created_profile_names() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({ "version": 1, "name": "github-mcp", "entries": {} }),
        );
        cmd.args(["profile", "list"])
            .assert()
            .success()
            .stdout(predicate::eq("github-mcp\n"));
    }

    #[cfg(unix)]
    #[test]
    fn list_retains_symlinked_profile_names() {
        let (mut cmd, dir) = cli_test_env();
        let profiles = dir.path().join("profiles");
        fs::create_dir(&profiles).unwrap();
        fs::write(dir.path().join("shared.json"), "{}").unwrap();
        std::os::unix::fs::symlink(dir.path().join("shared.json"), profiles.join("linked.json"))
            .unwrap();

        cmd.args(["profile", "list"])
            .assert()
            .success()
            .stdout(predicate::eq("linked\n"));
    }

    #[test]
    fn show_exits_1_when_profile_does_not_exist() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["profile", "show", "does-not-exist"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("No profile found"));
    }

    #[test]
    fn show_reports_shape_and_never_the_stored_secret_value() {
        // AC5 (UAT): plant a known sentinel secret value reachable from the
        // profile, then grep the FULL command output for its absence.
        const SENTINEL: &str = "sk-live-VERY-SECRET-SENTINEL-VALUE-0xdeadbeef";

        let (mut store_cmd, dir) = cli_test_env();
        store_cmd
            .args(["store", "--name", "github-pat"])
            .write_stdin(SENTINEL)
            .assert()
            .success();

        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": {
                    "GITHUB_TOKEN": {
                        "secret": "github-pat",
                        "materialize": "secret",
                        "minTrust": "registry"
                    }
                }
            }),
        );

        let mut show_cmd = Command::cargo_bin("vaultkeeper").unwrap();
        let output = show_cmd
            .env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .args(["profile", "show", "github-mcp"])
            .output()
            .expect("failed to run");
        let stdout = String::from_utf8(output.stdout).expect("stdout should be valid UTF-8");
        let stderr = String::from_utf8(output.stderr).expect("stderr should be valid UTF-8");

        assert!(output.status.success(), "expected exit 0: {stderr}");
        assert!(
            stdout.contains("GITHUB_TOKEN"),
            "expected entry name in output: {stdout}"
        );
        assert!(
            stdout.contains("github-pat"),
            "the secret *name* is safe to print: {stdout}"
        );
        assert!(
            !stdout.contains(SENTINEL) && !stderr.contains(SENTINEL),
            "show must never print the secret value: stdout={stdout} stderr={stderr}"
        );
    }

    #[test]
    fn lint_reports_shape_and_never_the_stored_secret_value() {
        // AC5 (UAT), lint half of the same requirement.
        const SENTINEL: &str = "sk-live-ANOTHER-SECRET-SENTINEL-0xfeedface";

        let (mut store_cmd, dir) = cli_test_env();
        store_cmd
            .args(["store", "--name", "github-pat"])
            .write_stdin(SENTINEL)
            .assert()
            .success();

        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": {
                    "GITHUB_TOKEN": {
                        "secret": "github-pat",
                        "materialize": "secret",
                        "minTrust": "unverified",
                        "requirePresencePerUse": false
                    }
                }
            }),
        );

        let mut lint_cmd = Command::cargo_bin("vaultkeeper").unwrap();
        let output = lint_cmd
            .env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .args(["profile", "lint", "github-mcp"])
            .output()
            .expect("failed to run");
        let stdout = String::from_utf8(output.stdout).expect("stdout should be valid UTF-8");
        let stderr = String::from_utf8(output.stderr).expect("stderr should be valid UTF-8");

        assert!(output.status.success(), "expected exit 0: {stderr}");
        assert!(
            stdout.contains("schema OK"),
            "expected schema-OK line: {stdout}"
        );
        assert!(
            stdout.contains("per-machine") && stdout.contains("per-repository"),
            "expected the per-machine/per-repository caveat: {stdout}"
        );
        // The config.json default trustTier ("3" == Dev/unverified in this
        // test env) matches the profile's "unverified" minTrust exactly, so
        // no loosening warning is expected here — this test is about the
        // secret-value guarantee, not the warning logic (covered by Rust
        // unit tests in crates/vaultkeeper-core/src/profile/lint.rs).
        assert!(
            !stdout.contains(SENTINEL) && !stderr.contains(SENTINEL),
            "lint must never print the secret value: stdout={stdout} stderr={stderr}"
        );
    }

    #[test]
    fn show_and_lint_reject_a_profile_that_violates_a_load_time_invariant() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "broken",
            &serde_json::json!({
                "version": 1,
                "name": "broken",
                "entries": {
                    "K": { "signingKey": "sk", "materialize": "secret" }
                }
            }),
        );
        cmd.args(["profile", "show", "broken"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("materialize"));
    }

    #[test]
    fn profile_with_no_subcommand_exits_2() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("profile").assert().code(2);
    }

    // --- Security anchor: profile-name validation (review follow-up) ---

    #[test]
    fn init_rejects_a_parent_directory_traversal_name_and_writes_nothing_outside_profiles() {
        let (mut cmd, dir) = cli_test_env();
        cmd.args(["profile", "init", "../evil"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Error"));

        // Nothing was written outside (or even inside) profiles/ — the
        // rejection must happen before any path construction, let alone a
        // file write.
        assert!(
            !dir.path().parent().unwrap().join("evil.json").exists(),
            "must not have written a file outside the temp config dir"
        );
        let profiles_dir = dir.path().join("profiles");
        if profiles_dir.exists() {
            let remaining: Vec<_> = fs::read_dir(&profiles_dir)
                .expect("failed to read profiles dir")
                .collect();
            assert!(
                remaining.is_empty(),
                "profiles dir must be empty after a rejected hostile name"
            );
        }
    }

    #[test]
    fn init_rejects_a_bare_path_separator_name() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["profile", "init", "a/b"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Error"));
    }

    #[test]
    fn show_rejects_a_parent_directory_traversal_name() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["profile", "show", "../../../etc/passwd"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Error"));
    }

    // --- CLI usage: NAME and --profile-file are mutually exclusive ---

    #[test]
    fn show_with_both_name_and_profile_file_is_a_usage_error() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({ "version": 1, "name": "github-mcp", "entries": {} }),
        );
        let profile_file_path = dir.path().join("profiles").join("github-mcp.json");
        cmd.args([
            "profile",
            "show",
            "foo",
            "--profile-file",
            &profile_file_path.to_string_lossy(),
        ])
        .assert()
        .code(2);
    }

    #[test]
    fn lint_with_both_name_and_profile_file_is_a_usage_error() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({ "version": 1, "name": "github-mcp", "entries": {} }),
        );
        let profile_file_path = dir.path().join("profiles").join("github-mcp.json");
        cmd.args([
            "profile",
            "lint",
            "foo",
            "--profile-file",
            &profile_file_path.to_string_lossy(),
        ])
        .assert()
        .code(2);
    }

    #[test]
    fn show_with_neither_name_nor_profile_file_is_a_usage_error() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["profile", "show"]).assert().code(2);
    }

    #[test]
    fn show_loads_via_profile_file_without_a_name() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({ "version": 1, "name": "github-mcp", "entries": {} }),
        );
        let profile_file_path = dir.path().join("profiles").join("github-mcp.json");
        cmd.args([
            "profile",
            "show",
            "--profile-file",
            &profile_file_path.to_string_lossy(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("github-mcp"));
    }

    // --- `profile lint` warnings: advisory-only, always exits 0 ---

    #[test]
    fn lint_reports_warnings_on_stdout_and_still_exits_0() {
        // cli_test_env's config.json default trustTier is "3" (unverified);
        // an entry requesting "sigstore" is *stronger*, not weaker, so no
        // minTrust warning fires from that axis. useLimit absent and
        // requirePresencePerUse absent (defaults to false) both loosen
        // relative to LintBaseline::default() (useLimit: 1,
        // requirePresencePerUse: true), which is enough to trigger warnings
        // without needing a weaker minTrust.
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "loose",
            &serde_json::json!({
                "version": 1,
                "name": "loose",
                "entries": {
                    "K": {
                        "secret": "s",
                        "materialize": "secret",
                        "minTrust": "sigstore"
                    }
                }
            }),
        );
        cmd.args(["profile", "lint", "loose"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Policy-loosening warnings"))
            .stdout(predicate::str::contains("useLimit"))
            .stdout(predicate::str::contains("requirePresencePerUse"));
    }

    // --- File mode: profiles are owner-only (0o600), matching config.json ---

    #[cfg(unix)]
    #[test]
    fn init_writes_the_profile_file_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let (mut cmd, dir) = cli_test_env();
        cmd.args(["profile", "init", "my-profile"])
            .assert()
            .success();

        let path = dir.path().join("profiles").join("my-profile.json");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "profile file must be owner-only (0o600)");
    }
}

// ─── Session revoke command (issue #298) ─────────────────────────
//
// Deep enforcement semantics (jti/kgen checks, tamper/rollback/deletion
// fail-closed, read-modify-write vs. rotateKey/revokeKey, cross-process
// persistence) are proven at the `vaultkeeper-core` layer in
// `crates/vaultkeeper-core/tests/lease_revocation_integration.rs`, using the
// same "independent instances sharing only a backing store" technique this
// codebase already uses for process-boundary testing (see
// `crates/vaultkeeper-core/src/keys/storage.rs`'s own cross-process doc and
// its `save_then_load_round_trips_*` tests) — there is no `vaultkeeper
// session check`/`sign` command yet to drive that enforcement through a real
// subprocess. These tests instead cover the CLI surface itself: argument
// parsing, exit codes, and that the command actually persists state to
// `keys.enc` rather than crashing or silently no-op'ing.

mod session {
    use super::*;

    #[test]
    fn revoke_by_jti_succeeds() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["session", "revoke", "--jti", "some-jti-001"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Lease some-jti-001 revoked"));
    }

    #[test]
    fn revoke_by_key_succeeds() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["session", "revoke", "--key", "release-signer"])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "Every outstanding lease for key \"release-signer\" revoked",
            ));
    }

    #[test]
    fn revoke_with_neither_jti_nor_key_is_a_usage_error() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["session", "revoke"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("exactly one of --jti or --key"));
    }

    #[test]
    fn revoke_with_both_jti_and_key_is_a_clap_usage_error() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args([
            "session",
            "revoke",
            "--jti",
            "some-jti",
            "--key",
            "release-signer",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be used with"));
    }

    #[test]
    fn session_with_no_subcommand_exits_2() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.arg("session").assert().code(2);
    }

    /// A `session revoke` actually persists `keys.enc` to the config dir —
    /// not a silent in-memory-only no-op — and a second, independent
    /// subprocess invocation against the same config dir (the cross-process
    /// case) succeeds too, i.e. it reads back whatever the first process
    /// wrote via the same read-modify-write path rather than erroring on it.
    #[test]
    fn revoke_persists_and_a_second_process_can_revoke_again() {
        let (mut first, dir) = cli_test_env();
        first
            .args(["session", "revoke", "--jti", "cross-process-jti"])
            .assert()
            .success();

        assert!(
            dir.path().join("keys.enc").exists(),
            "session revoke must persist keys.enc"
        );

        let mut second = Command::cargo_bin("vaultkeeper").expect("binary not found");
        second.env("VAULTKEEPER_CONFIG_DIR", dir.path());
        second
            .args(["session", "revoke", "--key", "release-signer"])
            .assert()
            .success();

        // rotate-key afterwards must still succeed — a corrupt read-modify-write
        // merge in either revoke call would otherwise leave keys.enc unreadable.
        let mut third = Command::cargo_bin("vaultkeeper").expect("binary not found");
        third.env("VAULTKEEPER_CONFIG_DIR", dir.path());
        third
            .arg("rotate-key")
            .assert()
            .success()
            .stdout(predicate::str::contains("Key rotated successfully"));
    }

    #[test]
    fn session_help_documents_revoke_subcommand() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["session", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("revoke"));
    }
}

// ─── Session mint command (issue #299) ───────────────────────────
//
// Unit coverage for presence evidence, host approval and lease authority lives at the
// `vaultkeeper-core` layer (`crates/vaultkeeper-core/src/vault.rs`'s
// `mint_signing_lease_tests`), using mock `SigningBackend`/`HostPlatform`
// doubles the `file` backend can't provide (it never advertises
// presence-per-use). These tests instead cover the CLI's real, unattended
// input contract: `assert_cmd` pipes the child's stdin/stdout/stderr, so
// `stderr` is genuinely not a terminal here — exactly the "unattended MCP
// restart" shape the non-interactive fail-closed rule exists for.

mod session_mint {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use vaultkeeper_core::backend::{
        ExecOptions, ExecOutput, FileBackend, HostPlatform, Platform, SigningBackend,
    };
    use vaultkeeper_core::errors::VaultError;
    use vaultkeeper_core::types::SigningAlgorithm;

    /// A signing key lookup must wait for the same owner-only audit sink used
    /// by other governed calls. A failed audit cannot yield a lease on stdout.
    #[tokio::test]
    async fn signing_lease_is_withheld_when_audit_cannot_acknowledge() {
        let (mut cmd, dir) = cli_test_env();
        let host = RealFsHost {
            config_dir: dir.path().to_path_buf(),
        };
        vaultkeeper_core::VaultKeeper::init(
            &host,
            Some(vaultkeeper_core::vault::VaultKeeperOptions {
                skip_doctor: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        // Leave the key absent. A lookup before audit would surface a key
        // error instead of refusing at the audit boundary.
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": { "VK_SIGNING_LEASE": {
                    "signingKey": "release-signer", "materialize": "lease"
                } }
            }),
        );
        std::fs::create_dir(dir.path().join("keeper-audit.jsonl")).unwrap();
        cmd.args([
            "session",
            "mint",
            "github-mcp",
            "--entry",
            "VK_SIGNING_LEASE",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "audit record was not acknowledged",
        ));
    }

    /// File custody cannot satisfy a profile's per-signature presence policy.
    /// Issuance must not silently turn that profile into a usable lease.
    #[tokio::test]
    async fn file_signing_lease_refuses_per_use_presence_policy() {
        let (mut cmd, dir) = cli_test_env();
        enroll_signing_key(dir.path(), "release-signer").await;
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": { "VK_SIGNING_LEASE": {
                    "signingKey": "release-signer", "materialize": "lease",
                    "requirePresencePerUse": true
                } }
            }),
        );
        cmd.args([
            "session",
            "mint",
            "github-mcp",
            "--entry",
            "VK_SIGNING_LEASE",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "file backend cannot prove fresh presence per signature",
        ));
    }

    /// Read a regular file of at most `max_len` bytes through one handle,
    /// without following a link at its final component and without blocking
    /// (the `HostPlatform::read_regular_file` contract).
    fn read_regular_file_no_follow(path: &Path, max_len: u64) -> Result<Vec<u8>, VaultError> {
        use std::io::Read;
        let error = |message: String, code: &str| VaultError::Filesystem {
            message,
            path: path.display().to_string(),
            permission: "read".to_string(),
            code: Some(code.to_string()),
        };
        let not_regular = || error(format!("not a regular file: {}", path.display()), "ELOOP");
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
        }
        #[cfg(not(unix))]
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.is_file() => return Err(not_regular()),
            _ => {}
        }
        let file = match options.open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(error(format!("read {}: {e}", path.display()), "ENOENT"));
            }
            Err(e) => {
                return match std::fs::symlink_metadata(path) {
                    Ok(metadata) if !metadata.is_file() => Err(not_regular()),
                    _ => Err(error(format!("read {}: {e}", path.display()), "EIO")),
                };
            }
        };
        let metadata = file
            .metadata()
            .map_err(|e| error(format!("stat {}: {e}", path.display()), "EIO"))?;
        if !metadata.is_file() {
            return Err(not_regular());
        }
        let mut bytes = Vec::new();
        file.take(max_len.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| error(format!("read {}: {e}", path.display()), "EIO"))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_len {
            return Err(error(format!("too large: {}", path.display()), "EFBIG"));
        }
        Ok(bytes)
    }

    /// A `HostPlatform` backed by the real filesystem, scoped to a single
    /// config directory. It enrolls a file key before native `session mint`
    /// and redeems a lease against the same on-disk vault afterward.
    struct RealFsHost {
        config_dir: PathBuf,
    }

    #[async_trait::async_trait]
    impl HostPlatform for RealFsHost {
        fn key_unlock(&self) -> vaultkeeper_core::backend::KeyUnlock {
            vaultkeeper_core::backend::KeyUnlock::development_plain_key()
        }
        /// The CLI subprocess has finished publishing the key state before the
        /// test redeems its lease. This fixture never replaces the key store.
        async fn file_fingerprint(
            &self,
            path: &Path,
        ) -> Result<vaultkeeper_core::backend::FileFingerprintStatus, VaultError> {
            use vaultkeeper_core::backend::{FileFingerprint, FileFingerprintStatus};
            match std::fs::metadata(path) {
                Ok(metadata) => Ok(FileFingerprintStatus::Present(FileFingerprint {
                    device: 1,
                    inode: 1,
                    size: metadata.len(),
                    modified_ns: 0,
                })),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Ok(FileFingerprintStatus::Absent)
                }
                Err(error) => Err(VaultError::Other(error.to_string())),
            }
        }
        async fn exec(
            &self,
            _cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            Ok(ExecOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 0,
            })
        }
        /// Never follows a link at the final component or blocks on a FIFO,
        /// as `NativeHostPlatform` does.
        async fn read_regular_file(
            &self,
            path: &Path,
            max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            read_regular_file_no_follow(path, max_len)
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            std::fs::read(path).map_err(|e| VaultError::Filesystem {
                message: format!("read {}: {e}", path.display()),
                path: path.display().to_string(),
                permission: "read".to_string(),
                code: None,
            })
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| VaultError::Filesystem {
                    message: format!("mkdir {}: {e}", parent.display()),
                    path: parent.display().to_string(),
                    permission: "write".to_string(),
                    code: None,
                })?;
            }
            std::fs::write(path, content).map_err(|e| VaultError::Filesystem {
                message: format!("write {}: {e}", path.display()),
                path: path.display().to_string(),
                permission: "write".to_string(),
                code: None,
            })
        }
        async fn write_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<bool, VaultError> {
            use std::io::Write;
            let publish = || -> std::io::Result<bool> {
                let parent = path.parent().unwrap();
                std::fs::create_dir_all(parent)?;
                let mut temp = tempfile::NamedTempFile::new_in(parent)?;
                temp.write_all(content)?;
                match temp.persist_noclobber(path) {
                    Ok(_) => Ok(true),
                    Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                    Err(err) => Err(err.error),
                }
            };
            publish().map_err(|err| VaultError::Other(err.to_string()))
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            Ok(path.exists())
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            std::fs::remove_file(path).map_err(|e| VaultError::Filesystem {
                message: format!("delete {}: {e}", path.display()),
                path: path.display().to_string(),
                permission: "write".to_string(),
                code: None,
            })
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            std::fs::rename(from, to).map_err(|e| VaultError::Filesystem {
                message: format!("rename {} -> {}: {e}", from.display(), to.display()),
                path: to.display().to_string(),
                permission: "write".to_string(),
                code: None,
            })
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            match std::fs::read_dir(path) {
                Ok(entries) => Ok(entries
                    .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
                    .collect()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(VaultError::Filesystem {
                    message: format!("readdir {}: {e}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                }),
            }
        }
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    /// Enroll a real ML-DSA-87 signing key named `key_name` in the `file`
    /// backend rooted at `config_dir`, so a subsequently spawned CLI
    /// subprocess pointed at the same config dir can mint a lease against it.
    async fn enroll_signing_key(config_dir: &Path, key_name: &str) {
        let host = Arc::new(RealFsHost {
            config_dir: config_dir.to_path_buf(),
        });
        let backend = FileBackend::new(host);
        backend
            .generate_signing_key(
                &format!("signing-key:{key_name}"),
                SigningAlgorithm::MlDsa87,
            )
            .await
            .expect("failed to enroll test signing key");
    }

    fn write_profile(dir: &TempDir, name: &str, json: &serde_json::Value) {
        let profiles_dir = dir.path().join("profiles");
        fs::create_dir_all(&profiles_dir).expect("failed to create profiles dir");
        fs::write(
            profiles_dir.join(format!("{name}.json")),
            serde_json::to_string_pretty(json).unwrap(),
        )
        .expect("failed to write profile");
    }

    // --- AC4: non-interactive presence-requiring entry fails closed ---

    #[tokio::test]
    async fn presence_requiring_entry_fails_closed_when_non_interactive() {
        let (mut cmd, dir) = cli_test_env();
        enroll_signing_key(dir.path(), "release-signer").await;
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": {
                    "VK_SIGNING_LEASE": {
                        "signingKey": "release-signer",
                        "materialize": "lease",
                        "ttlSeconds": 28800,
                        "useLimit": 200,
                        "requirePresenceAtMint": true
                    }
                }
            }),
        );

        // assert_cmd pipes stdin/stdout/stderr for the child process, so
        // stderr is genuinely not a terminal here — the exact "unattended
        // restart" shape the non-interactive rule exists for. Bound the wait
        // explicitly: a regression to an unbounded interactive hang must fail
        // this test rather than hang the test suite itself.
        let start = Instant::now();
        let output = cmd
            .args([
                "session",
                "mint",
                "github-mcp",
                "--entry",
                "VK_SIGNING_LEASE",
            ])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("command must return within the bounded timeout, not hang");
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(5),
            "must return promptly, not block waiting for input: took {elapsed:?}"
        );
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Error: profile 'github-mcp' entry 'VK_SIGNING_LEASE'"));
        assert!(stderr.contains("requires human presence at mint"));
        assert!(stderr.contains("non-interactive"));
        assert!(stderr.contains("stderr is not a terminal"));
        assert!(stderr.contains("offers no approval mechanism"));
        assert!(stderr.contains("unattended restart"));
        assert!(stderr.contains("Remove requirePresenceAtMint"));
        assert!(stderr.contains("vaultkeeper profile lint github-mcp"));
        assert!(
            output.stdout.is_empty(),
            "must not print a lease on failure"
        );
    }

    // --- AC5: a non-presence profile resolves unattended, no prompt ---

    #[tokio::test]
    async fn non_presence_entry_mints_unattended_with_no_prompt() {
        let (mut cmd, dir) = cli_test_env();
        enroll_signing_key(dir.path(), "release-signer").await;
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": {
                    "VK_SIGNING_LEASE": {
                        "signingKey": "release-signer",
                        "materialize": "lease",
                        "ttlSeconds": 900,
                        "useLimit": 1
                    }
                }
            }),
        );

        let output = cmd
            .args([
                "session",
                "mint",
                "github-mcp",
                "--entry",
                "VK_SIGNING_LEASE",
            ])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("command must return within the bounded timeout");

        assert!(
            output.status.success(),
            "expected success: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        // A JWE compact token is header.encrypted_key.iv.ciphertext.tag — 5
        // dot-separated parts.
        let jwe = stdout.trim();
        assert_eq!(
            jwe.split('.').count(),
            5,
            "expected a compact JWE on stdout: {jwe}"
        );

        // Decrypt it for real rather than trusting the dot count alone: the
        // test env owns the same config dir the subprocess just persisted
        // its key state into, so a second, in-process `VaultKeeper::init`
        // against that same dir hydrates the identical key and can decrypt
        // exactly like `mint_signing_lease_tests` does at the core layer.
        let host = Arc::new(RealFsHost {
            config_dir: dir.path().to_path_buf(),
        });
        let mut vault = vaultkeeper_core::VaultKeeper::init(
            host.as_ref(),
            Some(vaultkeeper_core::vault::VaultKeeperOptions {
                skip_doctor: true,
                ..Default::default()
            }),
        )
        .await
        .expect("failed to hydrate the vault the subprocess just persisted keys into");
        let key = vault
            .key_manager()
            .get_current_key()
            .expect("current key must exist after the subprocess's own init");
        let claims = vaultkeeper_core::jwe::decrypt_token(&key.key, jwe)
            .expect("must decrypt with the vault's own current key");

        assert_eq!(
            claims.kty,
            Some(vaultkeeper_core::types::ClaimsKind::SigningKey)
        );
        assert!(
            !claims.kid.as_deref().unwrap_or_default().is_empty(),
            "kid must be non-empty"
        );
        assert!(claims.kgen.is_some(), "kgen must be present");
        assert!(
            claims.val.is_none(),
            "val must never be present on a signing-key lease"
        );

        let audit_lines = std::fs::read_to_string(dir.path().join("keeper-audit.jsonl")).unwrap();
        let records: Vec<serde_json::Value> = audit_lines
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            records.len(),
            2,
            "first issuance initializes vault keys and looks up the public key"
        );
        for record in &records {
            assert_eq!(record["outcome"], "decision");
            assert_eq!(record["decision"], "allow");
            assert!(record["evidence"].is_null());
        }
        assert_ne!(records[0]["requestDigest"], records[1]["requestDigest"]);

        // Exercise the trusted Rust adapter with a lease produced by the
        // shipping native command. The same sealed key supplies the JWS and
        // its independently loaded verification key.
        let backend = FileBackend::from_config(host.clone(), vault.config()).unwrap();
        let public_key = backend
            .get_public_key("signing-key:release-signer")
            .await
            .unwrap();
        let signer = vaultkeeper_keeper::SigningKeeper::new(Box::new(backend), TestSigningAudit);
        let (handle, _) = vault
            .redeem_signing_lease(host.as_ref(), jwe)
            .await
            .unwrap();
        let payload = b"authorize this payload\x00\xff";
        let jws = vault
            .sign_with_handle(host.as_ref(), &signer, &handle, payload, false)
            .await
            .unwrap();
        assert!(
            vaultkeeper_core::signing::verify_detached_jws(
                &vaultkeeper_core::types::VerifyRequest {
                    payload: payload.to_vec(),
                    jws,
                    public_key: public_key.public_key_pem,
                }
            )
            .unwrap()
        );
        assert!(matches!(
            vault
                .sign_with_handle(host.as_ref(), &signer, &handle, b"another payload", false)
                .await,
            Err(VaultError::AuthorizationDenied { .. })
        ));
        assert!(
            vault
                .redeem_signing_lease(host.as_ref(), jwe)
                .await
                .is_err()
        );
    }

    /// The signing half of the round trip uses an in-process trusted audit port.
    struct TestSigningAudit;

    #[async_trait::async_trait]
    impl vaultkeeper_keeper::AuditSink for TestSigningAudit {
        async fn record(&self, _: &vaultkeeper_keeper::AuditRecord) -> Result<(), VaultError> {
            Ok(())
        }
    }

    #[test]
    fn mint_exits_2_when_required_flags_are_missing() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["session", "mint"]).assert().code(2);
    }

    #[test]
    fn mint_fails_when_the_profile_does_not_exist() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args([
            "session",
            "mint",
            "does-not-exist",
            "--entry",
            "VK_SIGNING_LEASE",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("No profile found"));
    }

    #[test]
    fn mint_fails_when_the_entry_does_not_exist() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({ "version": 1, "name": "github-mcp", "entries": {} }),
        );
        cmd.args(["session", "mint", "github-mcp", "--entry", "DOES_NOT_EXIST"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("has no entry 'DOES_NOT_EXIST'"))
            .stderr(predicate::str::contains(
                "vaultkeeper profile show github-mcp",
            ));
    }

    #[test]
    fn mint_fails_for_a_secret_backed_entry() {
        let (mut cmd, dir) = cli_test_env();
        write_profile(
            &dir,
            "github-mcp",
            &serde_json::json!({
                "version": 1,
                "name": "github-mcp",
                "entries": {
                    "GITHUB_TOKEN": {
                        "secret": "github-pat",
                        "materialize": "secret",
                        "minTrust": "registry"
                    }
                }
            }),
        );
        cmd.args(["session", "mint", "github-mcp", "--entry", "GITHUB_TOKEN"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("is secret-backed"));
    }

    #[test]
    fn session_help_documents_mint_subcommand() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["session", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("mint"));
    }
}

// ─── Dev-mode command ───────────────────────────────────────────

mod dev_mode {
    use super::*;

    #[test]
    fn dev_mode_enable_succeeds() {
        let (mut cmd, _dir) = cli_test_env();
        cmd.args(["dev-mode", "--path", "/usr/bin/test-app", "--enable"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Dev mode enabled"));
    }

    #[test]
    fn dev_mode_disable_succeeds() {
        let (mut cmd, _dir) = cli_test_env();
        // First enable
        cmd.args(["dev-mode", "--path", "/usr/bin/test-app", "--enable"])
            .assert()
            .success();

        // Then disable
        let mut cmd2 = Command::cargo_bin("vaultkeeper").unwrap();
        let dir = _dir; // Reuse same config dir
        cmd2.env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .args(["dev-mode", "--path", "/usr/bin/test-app"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Dev mode disabled"));
    }
}

/// With a passphrase the store key rests wrapped, never as a plain key file,
/// and the store opens only for that passphrase.
#[test]
fn file_store_key_is_wrapped_under_the_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let run = |passphrase: Option<&str>, dev_plain: bool, args: &[&str], stdin: &str| {
        let mut cmd = Command::cargo_bin("vaultkeeper").unwrap();
        cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .env_remove("VAULTKEEPER_PASSPHRASE")
            .env_remove("VAULTKEEPER_DEV_PLAIN_KEY")
            .args(args)
            .write_stdin(stdin);
        if let Some(passphrase) = passphrase {
            cmd.env("VAULTKEEPER_PASSPHRASE", passphrase);
        }
        if dev_plain {
            cmd.env("VAULTKEEPER_DEV_PLAIN_KEY", "1");
        }
        cmd.assert()
    };
    run(
        Some("correct horse"),
        false,
        &["store", "--name", "a"],
        "value",
    )
    .success();
    let key = fs::read(dir.path().join("file/.key")).unwrap();
    assert!(key.starts_with(b"vkkey1:argon2id:"), "key must be wrapped");
    run(
        Some("correct horse"),
        false,
        &["store", "--name", "b"],
        "value",
    )
    .success();
    run(Some("wrong"), false, &["store", "--name", "c"], "value")
        .failure()
        .stderr(predicate::str::contains("Wrong passphrase"));
    assert_eq!(fs::read(dir.path().join("file/.key")).unwrap(), key);
    run(None, false, &["store", "--name", "c"], "value").failure();
    // A passphrase-protected key is not opened by the development flag alone.
    run(None, true, &["store", "--name", "c"], "value").failure();
    run(Some("correct horse"), false, &["delete", "--name", "a"], "").success();
}

/// A plain key file is refused unless the development flag is set.
#[test]
fn plain_store_key_needs_the_development_flag() {
    let dir = tempfile::tempdir().unwrap();
    let run = |dev_plain: bool| {
        let mut cmd = Command::cargo_bin("vaultkeeper").unwrap();
        cmd.env("VAULTKEEPER_CONFIG_DIR", dir.path())
            .env_remove("VAULTKEEPER_PASSPHRASE")
            .env_remove("VAULTKEEPER_DEV_PLAIN_KEY")
            .args(["store", "--name", "a"])
            .write_stdin("value");
        if dev_plain {
            cmd.env("VAULTKEEPER_DEV_PLAIN_KEY", "1");
        }
        cmd.assert()
    };
    run(false).failure();
    run(true).success();
    assert_eq!(fs::read(dir.path().join("file/.key")).unwrap().len(), 32);
    run(false).failure();
}
