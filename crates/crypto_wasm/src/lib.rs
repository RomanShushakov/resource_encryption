//! WebAssembly runtime for client-side resource encryption.
//!
//! Provides in-memory vault management, persistent vault
//! lifecycle orchestration and browser-facing bindings.

#![forbid(unsafe_code)]

pub mod bindings;
pub mod error;
pub mod vault;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub mod persistent_vault;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use bindings::WasmPersistentVault;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use persistent_vault::{PersistentVault, PersistentVaultStatus};

use crypto_core::context::FORMAT_VERSION;
use wasm_bindgen::prelude::*;

#[cfg(all(test, target_arch = "wasm32", target_os = "unknown"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// Returns the resource encryption persistence format version.
#[wasm_bindgen]
pub fn format_version() -> u16 {
    FORMAT_VERSION
}

/// Returns the version of the WASM bindings crate.
#[wasm_bindgen]
pub fn library_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_supported_format_version() {
        assert_eq!(format_version(), 1);
    }

    #[test]
    fn returns_library_version() {
        assert_eq!(library_version(), env!("CARGO_PKG_VERSION"));
    }
}
