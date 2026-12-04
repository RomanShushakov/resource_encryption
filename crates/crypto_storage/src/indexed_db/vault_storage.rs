//! Persistent vault storage backed by IndexedDB.

use uuid::Uuid;
use wasm_bindgen::JsValue;
use web_sys::IdbTransactionMode;

use crate::{
    error::{StorageError, StorageResult},
    record::VaultRecord,
    schema::{
        validate_account_id, validate_master_envelope, validate_revision, validate_timestamp,
    },
};

use super::{
    connection_manager::ConnectionManager,
    connection_state::ConnectionState,
    error::map_transaction_error,
    record_codec::{decode_record, encode_record},
    transaction::{execute_transaction, on_request_success},
};

/// Account-scoped persistent vault storage.
pub struct VaultStorage {
    connection: ConnectionManager,
}

impl VaultStorage {
    /// Construct a closed storage instance.
    pub fn new(database_name: &str) -> StorageResult<Self> {
        Ok(Self {
            connection: ConnectionManager::new(database_name)?,
        })
    }

    pub fn database_name(&self) -> &str {
        self.connection.database_name()
    }

    pub fn state(&self) -> ConnectionState {
        self.connection.state()
    }

    pub fn is_open(&self) -> bool {
        self.connection.is_open()
    }

    pub async fn open(&self) -> StorageResult<()> {
        self.connection.open().await
    }

    pub fn close(&self) {
        self.connection.close();
    }

    /// Retrieve and validate a persisted record, if present.
    pub async fn get(&self, account_id: &str) -> StorageResult<Option<VaultRecord>> {
        validate_account_id(account_id)?;
        let account_id = account_id.to_owned();

        execute_transaction(
            &self.connection,
            IdbTransactionMode::Readonly,
            move |store, state| {
                let request = store
                    .get(&JsValue::from_str(&account_id))
                    .map_err(|error| map_transaction_error(&error))?;

                on_request_success(request, state, move |value, state| {
                    let record = if value.is_undefined() {
                        None
                    } else {
                        let record = decode_record(&value)?;
                        record.assert_account(&account_id)?;
                        Some(record)
                    };
                    state.set_result(record);
                    Ok(())
                })
            },
        )
        .await
    }

    /// Persist an initial record without replacing an existing account.
    /// Return the committed record with its fresh generation identifier.
    pub async fn create(&self, record: &VaultRecord) -> StorageResult<VaultRecord> {
        let record = record.prepare_for_creation()?;
        let encoded = encode_record(&record)?;

        execute_transaction(
            &self.connection,
            IdbTransactionMode::Readwrite,
            move |store, state| {
                let request = store
                    .add(&encoded)
                    .map_err(|error| map_transaction_error(&error))?;
                on_request_success(request, state, move |_, state| {
                    state.set_result(record);
                    Ok(())
                })
            },
        )
        .await
    }

    /// Replace the envelope only if the persisted installation and revision match.
    pub async fn update(
        &self,
        account_id: &str,
        expected_vault_id: Uuid,
        expected_generation_id: Uuid,
        expected_revision: u64,
        master_envelope: &str,
        timestamp: u64,
    ) -> StorageResult<VaultRecord> {
        validate_expectation(
            account_id,
            expected_vault_id,
            expected_generation_id,
            expected_revision,
        )?;
        validate_master_envelope(master_envelope, expected_vault_id)?;
        validate_timestamp(timestamp)?;
        let account_id = account_id.to_owned();
        let master_envelope = master_envelope.to_owned();

        execute_transaction(
            &self.connection,
            IdbTransactionMode::Readwrite,
            move |store, state| {
                let request = store
                    .get(&JsValue::from_str(&account_id))
                    .map_err(|error| map_transaction_error(&error))?;
                on_request_success(request, state, move |value, state| {
                    let record = require_record(
                        &value,
                        &account_id,
                        expected_vault_id,
                        expected_generation_id,
                        expected_revision,
                    )?;
                    let updated = record.revise(&master_envelope, timestamp)?;
                    let encoded = encode_record(&updated)?;
                    let request = store
                        .put(&encoded)
                        .map_err(|error| map_transaction_error(&error))?;
                    on_request_success(request, state, move |_, state| {
                        state.set_result(updated);
                        Ok(())
                    })
                })
            },
        )
        .await
    }

    /// Remove only the expected persisted installation and revision.
    pub async fn remove(
        &self,
        account_id: &str,
        expected_vault_id: Uuid,
        expected_generation_id: Uuid,
        expected_revision: u64,
    ) -> StorageResult<()> {
        validate_expectation(
            account_id,
            expected_vault_id,
            expected_generation_id,
            expected_revision,
        )?;
        let account_id = account_id.to_owned();

        execute_transaction(
            &self.connection,
            IdbTransactionMode::Readwrite,
            move |store, state| {
                let request = store
                    .get(&JsValue::from_str(&account_id))
                    .map_err(|error| map_transaction_error(&error))?;
                on_request_success(request, state, move |value, state| {
                    require_record(
                        &value,
                        &account_id,
                        expected_vault_id,
                        expected_generation_id,
                        expected_revision,
                    )?;
                    let request = store
                        .delete(&JsValue::from_str(&account_id))
                        .map_err(|error| map_transaction_error(&error))?;
                    on_request_success(request, state, |_, state| {
                        state.set_result(());
                        Ok(())
                    })
                })
            },
        )
        .await
    }
}

/// Validate caller expectations before opening a transaction.
fn validate_expectation(
    account_id: &str,
    vault_id: Uuid,
    generation_id: Uuid,
    revision: u64,
) -> StorageResult<()> {
    validate_account_id(account_id)?;
    if vault_id.is_nil() {
        return Err(StorageError::InvalidArgument("Invalid vault identifier"));
    }
    if generation_id.is_nil() {
        return Err(StorageError::InvalidArgument(
            "Invalid vault generation identifier",
        ));
    }
    validate_revision(revision)
}

/// Decode and verify the current record inside the write transaction.
fn require_record(
    value: &JsValue,
    account_id: &str,
    vault_id: Uuid,
    generation_id: Uuid,
    revision: u64,
) -> StorageResult<VaultRecord> {
    if value.is_undefined() {
        return Err(StorageError::VaultNotFound);
    }
    let record = decode_record(value)?;
    record.assert_account(account_id)?;
    record.assert_revision(vault_id, generation_id, revision)?;
    Ok(record)
}
