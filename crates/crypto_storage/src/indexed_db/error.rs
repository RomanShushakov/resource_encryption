//! IndexedDB error translation.
//!
//! Converts browser-specific errors into stable,
//! platform-independent storage errors.

use wasm_bindgen::{JsCast, JsValue};
use web_sys::DomException;

use crate::error::StorageError;

/// Translate a browser error encountered while
/// opening an IndexedDB database.
pub(super) fn map_open_error(error: &JsValue) -> StorageError {
    let Some(exception) = error.dyn_ref::<DomException>() else {
        return StorageError::StorageFailed("Unable to open IndexedDB database");
    };

    match exception.name().as_str() {
        "SecurityError" | "NotSupportedError" => {
            StorageError::StorageUnavailable("IndexedDB is unavailable or inaccessible")
        }

        "VersionError" => StorageError::UnsupportedSchema("Unsupported IndexedDB database version"),

        "QuotaExceededError" => StorageError::StorageFailed("IndexedDB storage quota exceeded"),

        "AbortError" => StorageError::StorageFailed("IndexedDB database opening was aborted"),

        _ => StorageError::StorageFailed("Unable to open IndexedDB database"),
    }
}

/// Translate a browser transaction or request error.
pub(super) fn map_transaction_error(error: &JsValue) -> StorageError {
    let Some(exception) = error.dyn_ref::<DomException>() else {
        return StorageError::StorageFailed("IndexedDB transaction failed");
    };
    match exception.name().as_str() {
        "ConstraintError" => StorageError::VaultAlreadyExists,
        "InvalidStateError" => StorageError::StorageNotOpen("IndexedDB connection is unavailable"),
        "SecurityError" | "NotSupportedError" => {
            StorageError::StorageUnavailable("IndexedDB is unavailable")
        }
        "QuotaExceededError" => StorageError::StorageFailed("IndexedDB storage quota exceeded"),
        "AbortError" => StorageError::StorageFailed("IndexedDB transaction aborted"),
        _ => StorageError::StorageFailed("IndexedDB transaction failed"),
    }
}
