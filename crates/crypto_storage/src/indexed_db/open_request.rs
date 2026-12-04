//! IndexedDB database opening event processing.
//!
//! Handles database upgrade, successful opening
//! and asynchronous request failures.

use wasm_bindgen::JsCast;
use web_sys::{IdbDatabase, IdbOpenDbRequest};

use crate::error::{StorageError, StorageResult};

use super::{
    database::Database,
    error::map_open_error,
    schema::{create_vault_store, validate_database_schema},
};

/// Extract the database associated with an opening request.
///
/// Available during the upgrade event and after
/// successful database opening.
fn request_database(request: &IdbOpenDbRequest) -> StorageResult<IdbDatabase> {
    let result = request.result().map_err(|error| map_open_error(&error))?;

    result
        .dyn_into::<IdbDatabase>()
        .map_err(|_| StorageError::StorageFailed("Invalid IndexedDB database opening result"))
}

/// Process a database upgrade event.
///
/// Must be called synchronously within the active
/// version-change transaction.
///
/// Preserves the original initialization failure
/// when attempting to abort an unsuccessful upgrade.
pub fn handle_open_upgrade(request: &IdbOpenDbRequest) -> StorageResult<()> {
    let transaction = request.transaction().ok_or(StorageError::StorageFailed(
        "IndexedDB upgrade transaction is unavailable",
    ))?;

    let result = request_database(request).and_then(|database| create_vault_store(&database));

    if result.is_err() {
        let _ = transaction.abort();
    }

    result
}

/// Process a successful database opening event.
///
/// Returns an owned database connection only if its
/// physical schema is compatible with vault storage.
///
/// Incompatible connections are closed automatically.
pub fn handle_open_success(request: &IdbOpenDbRequest) -> StorageResult<Database> {
    let database = Database::new(request_database(request)?)?;

    validate_database_schema(database.as_database())?;

    Ok(database)
}

/// Translate an asynchronous database opening failure.
pub fn handle_open_error(request: &IdbOpenDbRequest) -> StorageError {
    match request.error() {
        Ok(Some(exception)) => map_open_error(exception.as_ref()),

        Ok(None) => StorageError::StorageFailed("IndexedDB database opening failed"),

        Err(error) => map_open_error(&error),
    }
}
