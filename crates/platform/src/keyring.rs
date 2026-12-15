use std::collections::HashMap;
use std::sync::Mutex;

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum SecretStoreError {
    #[error("secret not found")]
    NotFound,
    #[error("keyring backend error: {0}")]
    Backend(String),
}

/// Abstract OS secret store for refresh tokens and credentials.
pub trait SecretStore: Send + Sync {
    fn get(&self, service: &str, account: &str) -> Result<Zeroizing<String>, SecretStoreError>;
    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), SecretStoreError>;
    fn delete(&self, service: &str, account: &str) -> Result<(), SecretStoreError>;
}

/// Production `SecretStore` backed by the OS keyring (`keyring` crate).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringStore;

impl SecretStore for OsKeyringStore {
    fn get(&self, service: &str, account: &str) -> Result<Zeroizing<String>, SecretStoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| SecretStoreError::Backend(e.to_string()))?;
        match entry.get_password() {
            Ok(secret) => Ok(Zeroizing::new(secret)),
            Err(keyring::Error::NoEntry) => Err(SecretStoreError::NotFound),
            Err(e) => Err(SecretStoreError::Backend(e.to_string())),
        }
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), SecretStoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| SecretStoreError::Backend(e.to_string()))?;
        entry
            .set_password(secret)
            .map_err(|e| SecretStoreError::Backend(e.to_string()))
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), SecretStoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| SecretStoreError::Backend(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(SecretStoreError::Backend(e.to_string())),
        }
    }
}

/// In-memory `SecretStore` for deterministic unit and integration tests.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<(String, String), Zeroizing<String>>>,
}

impl std::fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySecretStore").finish_non_exhaustive()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, service: &str, account: &str) -> Result<Zeroizing<String>, SecretStoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::Backend("mutex poisoned".into()))?;
        guard
            .get(&(service.to_owned(), account.to_owned()))
            .cloned()
            .ok_or(SecretStoreError::NotFound)
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), SecretStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::Backend("mutex poisoned".into()))?;
        guard.insert(
            (service.to_owned(), account.to_owned()),
            Zeroizing::new(secret.to_owned()),
        );
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), SecretStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::Backend("mutex poisoned".into()))?;
        guard.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_secret_store_crud_and_redacted_debug() {
        let store = MemorySecretStore::default();
        assert!(matches!(
            store.get("svc", "acct"),
            Err(SecretStoreError::NotFound)
        ));

        store.set("svc", "acct", "super-secret-value").unwrap();
        let got = store.get("svc", "acct").unwrap();
        assert_eq!(got.as_str(), "super-secret-value");

        let dbg = format!("{store:?}");
        assert!(!dbg.contains("super-secret-value"));

        store.delete("svc", "acct").unwrap();
        assert!(matches!(
            store.get("svc", "acct"),
            Err(SecretStoreError::NotFound)
        ));
        // Deleting missing entry is idempotent.
        store.delete("svc", "acct").unwrap();
    }
}
