#![forbid(unsafe_code)]

//! Cross-platform abstractions for TeamsLite (paths, OS keyring, sandbox policy,
//! and platform capability discovery).

pub mod capabilities;
pub mod keyring;
pub mod paths;
pub mod sandbox;

pub use capabilities::PlatformCapabilities;
pub use keyring::{MemorySecretStore, OsKeyringStore, SecretStore, SecretStoreError};
pub use paths::{AppPaths, PathError, ensure_private_dir, validate_profile_id};
pub use sandbox::{NetworkPolicy, PlatformSandboxInfo, SandboxError, SandboxLevel, SandboxPolicy};
