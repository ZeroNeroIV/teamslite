use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use thiserror::Error;

const QUALIFIER: &str = "";
const ORGANIZATION: &str = "";
const APPLICATION: &str = "RustyTeams";
const MAX_PROFILE_ID_LEN: usize = 64;

#[derive(Debug, Error)]
pub enum PathError {
    #[error("could not resolve OS application directories")]
    Unavailable,
    #[error("invalid profile id `{0}`: must be 1..=64 ASCII [a-z0-9_-]")]
    InvalidProfileId(String),
    #[error("failed to create private directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Resolved per-user directories for TeamsLite data, config, and cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl AppPaths {
    /// Resolves the standard OS directories for TeamsLite.
    pub fn resolve() -> Result<Self, PathError> {
        let dirs = ProjectDirs::from(QUALIFIER, ORGANIZATION, APPLICATION)
            .ok_or(PathError::Unavailable)?;
        Ok(Self {
            data_dir: dirs.data_local_dir().to_path_buf(),
            config_dir: dirs.config_dir().to_path_buf(),
            cache_dir: dirs.cache_dir().to_path_buf(),
        })
    }

    /// Constructs an `AppPaths` rooted at a custom base (primarily for tests).
    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref();
        Self {
            data_dir: root.join("data"),
            config_dir: root.join("config"),
            cache_dir: root.join("cache"),
        }
    }

    /// Returns the isolated runtime profile directory for `profile_id` after
    /// validating that `profile_id` cannot escape `data_dir`.
    pub fn runtime_profile_dir(&self, profile_id: &str) -> Result<PathBuf, PathError> {
        validate_profile_id(profile_id)?;
        Ok(self.data_dir.join(format!("runtime-profile-{profile_id}")))
    }
}

/// Validates that `profile_id` is 1..=64 characters of `[a-z0-9_-]`.
pub fn validate_profile_id(profile_id: &str) -> Result<(), PathError> {
    if profile_id.is_empty()
        || profile_id.len() > MAX_PROFILE_ID_LEN
        || !profile_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(PathError::InvalidProfileId(profile_id.to_owned()));
    }
    Ok(())
}

/// Ensures `dir` exists and restricts permissions to owner-only (`0o700`) on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PathError> {
    std::fs::create_dir_all(dir).map_err(|source| PathError::CreateDir {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| PathError::CreateDir {
                path: dir.to_path_buf(),
                source,
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_rejects_traversal_and_special_chars() {
        assert!(validate_profile_id("work").is_ok());
        assert!(validate_profile_id("personal_01-a").is_ok());

        for bad in [
            "",
            "..",
            "../etc",
            "a/b",
            "a\\b",
            "Work",
            "has space",
            &"a".repeat(65),
        ] {
            assert!(validate_profile_id(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn runtime_profile_dir_and_private_creation_work() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path());
        let dir = paths.runtime_profile_dir("work").unwrap();
        ensure_private_dir(&dir).unwrap();
        assert!(dir.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }
}
