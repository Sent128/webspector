use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::{AppError, Result};
use crate::types::SecretSlot;

pub trait SecretStore: Send + Sync {
    fn get(&self, slot: SecretSlot) -> Result<Option<String>>;
    fn set(&self, slot: SecretSlot, value: &str) -> Result<()>;
    /// Succeeds when there is nothing to delete.
    fn delete(&self, slot: SecretSlot) -> Result<()>;
}

/// macOS Keychain, Windows Credential Manager or Linux Secret Service.
pub struct Keychain { pub service: &'static str }

impl Keychain {
    fn entry(&self, slot: SecretSlot) -> Result<keyring::Entry> {
        keyring::Entry::new(self.service, &format!("{slot:?}")).map_err(keychain_error)
    }
}

fn keychain_error(e: keyring::Error) -> AppError {
    AppError::Storage(tr!("The OS keychain cannot be used: {error}", error = e))
}

impl SecretStore for Keychain {
    fn get(&self, slot: SecretSlot) -> Result<Option<String>> {
        match self.entry(slot)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keychain_error(e)),
        }
    }
    fn set(&self, slot: SecretSlot, value: &str) -> Result<()> {
        self.entry(slot)?.set_password(value).map_err(keychain_error)
    }
    fn delete(&self, slot: SecretSlot) -> Result<()> {
        match self.entry(slot)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keychain_error(e)),
        }
    }
}

/// For tests, so they never open the user's keychain.
#[derive(Default)]
pub struct MemorySecrets(Mutex<HashMap<SecretSlot, String>>);

impl SecretStore for MemorySecrets {
    fn get(&self, slot: SecretSlot) -> Result<Option<String>> { Ok(self.0.lock().expect("lock").get(&slot).cloned()) }
    fn set(&self, slot: SecretSlot, value: &str) -> Result<()> { self.0.lock().expect("lock").insert(slot, value.into()); Ok(()) }
    fn delete(&self, slot: SecretSlot) -> Result<()> { self.0.lock().expect("lock").remove(&slot); Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run by hand: `cargo test --lib real_keychain -- --ignored`. Uses its own service name and
    /// leaves nothing behind.
    #[test]
    #[ignore = "writes to the OS keychain"]
    fn real_keychain_stores_replaces_and_deletes() {
        let store = Keychain { service: "io.github.sent128.webspector.selftest" };
        store.delete(SecretSlot::GitHub).unwrap();
        assert_eq!(store.get(SecretSlot::GitHub).unwrap(), None);
        store.set(SecretSlot::GitHub, "first").unwrap();
        store.set(SecretSlot::GitHub, "second").unwrap();
        // A second handle, as after a restart.
        let reopened = Keychain { service: "io.github.sent128.webspector.selftest" };
        let read = reopened.get(SecretSlot::GitHub);
        store.delete(SecretSlot::GitHub).unwrap();
        assert_eq!(read.unwrap().as_deref(), Some("second"));
        assert_eq!(store.get(SecretSlot::GitHub).unwrap(), None);
    }
}
