use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("runtime sandbox policy violation: {0}")]
    InvalidPolicy(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxLevel {
    Enforced,
    BestEffort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkPolicy {
    /// All network requests must be brokered by `teamslite-runtime-host`.
    BrokerOnly,
    /// Direct network access is forbidden inside the sandboxed process.
    Denied,
}

/// Policy enforced when launching the out-of-process `teamslite-runtime` worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub level: SandboxLevel,
    pub writable_dirs: Vec<PathBuf>,
    pub network: NetworkPolicy,
    pub allow_subprocess: bool,
    pub allow_keyring: bool,
}

impl SandboxPolicy {
    /// Default strict policy for `teamslite-runtime` workers.
    pub fn strict_runtime(profile_dir: PathBuf) -> Self {
        Self {
            level: SandboxLevel::Enforced,
            writable_dirs: vec![profile_dir],
            network: NetworkPolicy::BrokerOnly,
            allow_subprocess: false,
            allow_keyring: false,
        }
    }

    /// Validates that the policy meets TeamsLite's mandatory security invariants.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.allow_subprocess {
            return Err(SandboxError::InvalidPolicy(
                "allow_subprocess must be false for runtime workers".into(),
            ));
        }
        if self.allow_keyring {
            return Err(SandboxError::InvalidPolicy(
                "allow_keyring must be false for runtime workers".into(),
            ));
        }
        if self.writable_dirs.iter().any(|p| !p.is_absolute()) {
            return Err(SandboxError::InvalidPolicy(
                "all writable_dirs must be absolute paths".into(),
            ));
        }
        Ok(())
    }
}

/// Describes the OS sandbox primitives available on the current platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformSandboxInfo {
    pub os: &'static str,
    pub mechanism: &'static str,
}

impl PlatformSandboxInfo {
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                os: "linux",
                mechanism: "namespaces + seccomp-bpf + landlock",
            }
        }
        #[cfg(target_os = "windows")]
        {
            Self {
                os: "windows",
                mechanism: "restricted-token + job-object + appcontainer",
            }
        }
        #[cfg(target_os = "macos")]
        {
            Self {
                os: "macos",
                mechanism: "seatbelt-sandbox-profile",
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Self {
                os: std::env::consts::OS,
                mechanism: "process-isolation",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_validates_and_rejects_escalation() {
        let abs = std::env::temp_dir().join("teamslite-test-profile");
        let valid = SandboxPolicy::strict_runtime(abs.clone());
        assert!(valid.validate().is_ok());

        let mut bad_subproc = valid.clone();
        bad_subproc.allow_subprocess = true;
        assert!(bad_subproc.validate().is_err());

        let mut bad_keyring = valid.clone();
        bad_keyring.allow_keyring = true;
        assert!(bad_keyring.validate().is_err());

        let bad_rel = SandboxPolicy::strict_runtime(PathBuf::from("relative/path"));
        assert!(bad_rel.validate().is_err());
    }

    #[test]
    fn current_platform_sandbox_info_is_populated() {
        let info = PlatformSandboxInfo::current();
        assert!(!info.os.is_empty());
        assert!(!info.mechanism.is_empty());
    }
}
