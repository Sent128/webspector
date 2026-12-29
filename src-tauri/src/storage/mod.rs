//! Local persistence: results in SQLite, credentials in the OS keychain. The two never mix.

mod db;
mod secrets;

pub use db::Db;
pub use secrets::{Keychain, MemorySecrets, SecretStore};

/// 128 random bits as hex.
pub fn new_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the OS random source is available");
    hex::encode(bytes)
}
