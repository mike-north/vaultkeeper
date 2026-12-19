//! Individual preflight check functions for each system dependency.

use crate::backend::{ExecOptions, HostPlatform};
use crate::types::{PreflightCheck, PreflightCheckStatus};

/// Parse a semver-like version string and return (major, minor, patch).
fn parse_version(raw: &str) -> Option<(u32, u32, u32)> {
    let re_like = raw
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|seg| seg.contains('.'))?;

    let parts: Vec<&str> = re_like.splitn(4, '.').collect();
    if parts.len() < 3 {
        return None;
    }
    let major = parts[0].parse().ok()?;
    let minor = parts[1].parse().ok()?;
    let patch = parts[2].parse().ok()?;
    Some((major, minor, patch))
}

/// Returns true if `a >= b` by semver precedence.
fn version_gte(a: (u32, u32, u32), b: (u32, u32, u32)) -> bool {
    if a.0 != b.0 {
        return a.0 > b.0;
    }
    if a.1 != b.1 {
        return a.1 > b.1;
    }
    a.2 >= b.2
}

/// Check that openssl is present and >= 1.1.1.
pub async fn check_openssl(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "openssl".to_string();
    match host
        .exec("openssl", &["version"], ExecOptions::default())
        .await
    {
        Ok(output) if output.exit_code == 0 => {
            let version_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
            match parse_version(&version_str) {
                Some(v) if version_gte(v, (1, 1, 1)) => PreflightCheck {
                    name,
                    status: PreflightCheckStatus::Ok,
                    version: Some(version_str),
                    reason: None,
                },
                Some(_) => PreflightCheck {
                    name,
                    status: PreflightCheckStatus::VersionUnsupported,
                    version: Some(version_str),
                    reason: Some("openssl >= 1.1.1 is required".to_string()),
                },
                None => PreflightCheck {
                    name,
                    status: PreflightCheckStatus::VersionUnsupported,
                    version: Some(version_str),
                    reason: Some("Could not parse openssl version".to_string()),
                },
            }
        }
        _ => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some("openssl not found in PATH".to_string()),
        },
    }
}

/// Check that bash is present.
pub async fn check_bash(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "bash".to_string();
    match host
        .exec("bash", &["--version"], ExecOptions::default())
        .await
    {
        Ok(output) if output.exit_code == 0 => {
            let full = String::from_utf8_lossy(&output.stdout);
            let first_line = full.lines().next().unwrap_or("").trim().to_string();
            PreflightCheck {
                name,
                status: PreflightCheckStatus::Ok,
                version: Some(first_line),
                reason: None,
            }
        }
        _ => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some("bash not found in PATH".to_string()),
        },
    }
}

/// Check that PowerShell is present (Windows only).
pub async fn check_powershell(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "powershell".to_string();
    match host
        .exec(
            "powershell",
            &["-Command", "$PSVersionTable.PSVersion"],
            ExecOptions::default(),
        )
        .await
    {
        Ok(output) if output.exit_code == 0 => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            PreflightCheck {
                name,
                status: PreflightCheckStatus::Ok,
                version: Some(version),
                reason: None,
            }
        }
        _ => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some("powershell not found in PATH".to_string()),
        },
    }
}

/// Fixed location of the macOS `security` CLI. It ships with the OS in a
/// SIP-protected directory, so presence here is the same fact a `PATH` lookup
/// would establish.
const SECURITY_CLI_PATH: &str = "/usr/bin/security";

/// Check that the macOS `security` CLI is present (macOS only, for Keychain
/// access).
///
/// This only checks that the binary exists on disk and never spawns it: any
/// `security` invocation can reach the user's real keychain (and raise a
/// password prompt), so a preflight check must not be one.
pub async fn check_security(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "security".to_string();
    match host
        .file_exists(std::path::Path::new(SECURITY_CLI_PATH))
        .await
    {
        Ok(true) => PreflightCheck {
            name,
            status: PreflightCheckStatus::Ok,
            version: None,
            reason: None,
        },
        Ok(false) => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some(format!("security command not found at {SECURITY_CLI_PATH}")),
        },
        Err(e) => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some(format!(
                "could not verify the security command at {SECURITY_CLI_PATH}: {e}"
            )),
        },
    }
}

/// Check that secret-tool is present (Linux only).
pub async fn check_secret_tool(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "secret-tool".to_string();
    match host
        .exec("secret-tool", &["--version"], ExecOptions::default())
        .await
    {
        Ok(output) if output.exit_code == 0 => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            PreflightCheck {
                name,
                status: PreflightCheckStatus::Ok,
                version: Some(version),
                reason: None,
            }
        }
        _ => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some("secret-tool not found in PATH (install libsecret-tools)".to_string()),
        },
    }
}

/// Check that 1Password CLI (op) is present (optional).
pub async fn check_op(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "op".to_string();
    match host
        .exec("op", &["--version"], ExecOptions::default())
        .await
    {
        Ok(output) if output.exit_code == 0 => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            PreflightCheck {
                name,
                status: PreflightCheckStatus::Ok,
                version: Some(version),
                reason: None,
            }
        }
        _ => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some("op (1Password CLI) not found in PATH".to_string()),
        },
    }
}

/// Check that ykman (YubiKey Manager CLI) is present (optional).
pub async fn check_ykman(host: &dyn HostPlatform) -> PreflightCheck {
    let name = "ykman".to_string();
    match host
        .exec("ykman", &["--version"], ExecOptions::default())
        .await
    {
        Ok(output) if output.exit_code == 0 => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            PreflightCheck {
                name,
                status: PreflightCheckStatus::Ok,
                version: Some(version),
                reason: None,
            }
        }
        _ => PreflightCheck {
            name,
            status: PreflightCheckStatus::Missing,
            version: None,
            reason: Some("ykman (YubiKey Manager) not found in PATH".to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_extracts_semver() {
        assert_eq!(parse_version("OpenSSL 3.2.1 21 Nov 2023"), Some((3, 2, 1)));
        assert_eq!(parse_version("1.1.1w"), Some((1, 1, 1)));
        assert_eq!(parse_version("3.0.0"), Some((3, 0, 0)));
    }

    #[test]
    fn parse_version_returns_none_for_garbage() {
        assert_eq!(parse_version("no version here"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn version_gte_comparisons() {
        assert!(version_gte((3, 0, 0), (1, 1, 1)));
        assert!(version_gte((1, 1, 1), (1, 1, 1)));
        assert!(!version_gte((1, 1, 0), (1, 1, 1)));
        assert!(version_gte((1, 2, 0), (1, 1, 9)));
        assert!(!version_gte((0, 9, 9), (1, 0, 0)));
    }

    /// Host double whose `exec` panics: a preflight check for the macOS
    /// `security` CLI must never spawn it, because any invocation can reach the
    /// user's real keychain.
    struct NoExecHost {
        security_present: Result<bool, ()>,
    }

    #[async_trait::async_trait]
    impl HostPlatform for NoExecHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<crate::backend::ExecOutput, crate::errors::VaultError> {
            panic!("check_security spawned `{cmd}`; it must only look for the binary on disk");
        }
        async fn read_regular_file(
            &self,
            _path: &std::path::Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, crate::errors::VaultError> {
            unreachable!()
        }
        async fn read_file(
            &self,
            _path: &std::path::Path,
        ) -> Result<Vec<u8>, crate::errors::VaultError> {
            unreachable!()
        }
        async fn write_file(
            &self,
            _path: &std::path::Path,
            _content: &[u8],
            _mode: u32,
        ) -> Result<(), crate::errors::VaultError> {
            unreachable!()
        }
        async fn file_exists(
            &self,
            path: &std::path::Path,
        ) -> Result<bool, crate::errors::VaultError> {
            assert_eq!(path, std::path::Path::new("/usr/bin/security"));
            self.security_present
                .map_err(|()| crate::errors::VaultError::Other("denied".into()))
        }
        async fn delete_file(
            &self,
            _path: &std::path::Path,
        ) -> Result<(), crate::errors::VaultError> {
            unreachable!()
        }
        async fn list_dir(
            &self,
            _path: &std::path::Path,
        ) -> Result<Vec<String>, crate::errors::VaultError> {
            unreachable!()
        }
        fn platform(&self) -> crate::backend::Platform {
            crate::backend::Platform::Darwin
        }
        fn config_dir(&self) -> &std::path::Path {
            std::path::Path::new("/test/config")
        }
    }

    #[tokio::test]
    async fn check_security_ok_when_binary_present_without_spawning_it() {
        let host = NoExecHost {
            security_present: Ok(true),
        };
        let result = check_security(&host).await;
        assert_eq!(result.name, "security");
        assert_eq!(result.status, PreflightCheckStatus::Ok);
    }

    #[tokio::test]
    async fn check_security_missing_when_binary_absent() {
        let host = NoExecHost {
            security_present: Ok(false),
        };
        let result = check_security(&host).await;
        assert_eq!(result.status, PreflightCheckStatus::Missing);
        assert!(result.reason.unwrap().contains("/usr/bin/security"));
    }

    #[tokio::test]
    async fn check_security_missing_when_presence_cannot_be_verified() {
        let host = NoExecHost {
            security_present: Err(()),
        };
        let result = check_security(&host).await;
        assert_eq!(result.status, PreflightCheckStatus::Missing);
        assert!(result.reason.unwrap().contains("could not verify"));
    }
}
