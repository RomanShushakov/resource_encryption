//! Persistent storage for encrypted resource vaults.

#![forbid(unsafe_code)]

pub mod error;
pub mod record;
pub mod schema;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub mod indexed_db;

#[cfg(all(test, target_arch = "wasm32", target_os = "unknown"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_dedicated_worker);

pub use error::{StorageError, StorageResult};
pub use record::VaultRecord;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use indexed_db::VaultStorage;
