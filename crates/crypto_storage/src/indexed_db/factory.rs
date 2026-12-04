//! IndexedDB factory discovery.
//!
//! Supports both browser windows and Web Worker
//! execution contexts.

use wasm_bindgen::JsCast;
use web_sys::{IdbFactory, Window, WorkerGlobalScope};

use crate::error::{StorageError, StorageResult};

/// Obtain the IndexedDB factory from the current
/// browser execution context.
///
/// Returns an error when IndexedDB is unavailable,
/// inaccessible or unsupported by the current context.
pub fn indexed_db_factory() -> StorageResult<IdbFactory> {
    let global = js_sys::global();

    let factory = if let Some(window) = global.dyn_ref::<Window>() {
        window.indexed_db()
    } else if let Some(worker) = global.dyn_ref::<WorkerGlobalScope>() {
        worker.indexed_db()
    } else {
        return Err(StorageError::StorageUnavailable(
            "Unsupported browser execution context",
        ));
    };

    factory
        .map_err(|_| StorageError::StorageUnavailable("Unable to access IndexedDB"))?
        .ok_or(StorageError::StorageUnavailable("IndexedDB is unavailable"))
}
