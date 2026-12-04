//! IndexedDB database schema management.
//!
//! Creates and validates the physical database schema
//! used for persistent vault storage.

use wasm_bindgen::JsValue;
use web_sys::{IdbDatabase, IdbObjectStoreParameters, IdbTransactionMode};

use crate::{
    error::{StorageError, StorageResult},
    schema::{DATABASE_VERSION, VAULT_STORE_KEY_PATH, VAULT_STORE_NAME},
};

/// Create the vault object store.
///
/// Must be called synchronously within an active
/// IndexedDB version-change transaction.
///
/// Existing object stores are not replaced or removed.
pub fn create_vault_store(database: &IdbDatabase) -> StorageResult<()> {
    let parameters = IdbObjectStoreParameters::new();

    parameters.set_key_path(&JsValue::from_str(VAULT_STORE_KEY_PATH));

    parameters.set_auto_increment(false);

    database
        .create_object_store_with_optional_parameters(VAULT_STORE_NAME, &parameters)
        .map_err(|_| {
            StorageError::StorageFailed("Unable to create IndexedDB vault object store")
        })?;

    Ok(())
}

/// Validate an existing IndexedDB database schema.
///
/// Checks the database version, required object store,
/// primary key path and automatic key generation.
///
/// Does not modify the database or its stored records.
pub fn validate_database_schema(database: &IdbDatabase) -> StorageResult<()> {
    if database.version() != f64::from(DATABASE_VERSION) {
        return Err(StorageError::UnsupportedSchema(
            "Unsupported IndexedDB database version",
        ));
    }

    if !database.object_store_names().contains(VAULT_STORE_NAME) {
        return Err(StorageError::UnsupportedSchema(
            "IndexedDB vault object store is missing",
        ));
    }

    let transaction = database
        .transaction_with_str_and_mode(VAULT_STORE_NAME, IdbTransactionMode::Readonly)
        .map_err(|_| StorageError::StorageFailed("Unable to inspect IndexedDB database schema"))?;

    let store = transaction.object_store(VAULT_STORE_NAME).map_err(|_| {
        StorageError::StorageFailed("Unable to access IndexedDB vault object store")
    })?;

    let key_path = store
        .key_path()
        .map_err(|_| StorageError::StorageFailed("Unable to inspect IndexedDB vault key path"))?;

    if key_path.as_string().as_deref() != Some(VAULT_STORE_KEY_PATH) {
        return Err(StorageError::UnsupportedSchema(
            "Unsupported IndexedDB vault key path",
        ));
    }

    if store.auto_increment() {
        return Err(StorageError::UnsupportedSchema(
            "Unsupported IndexedDB vault automatic key generation",
        ));
    }

    Ok(())
}
