//! Integration tests for persistent vault CRUD operations.

use std::{
    cell::OnceCell,
    future::Future,
    task::{Context, Waker},
};

use crypto_core::{
    context::VaultIdentity, envelope::MasterKeyEnvelope, key_derivation::KdfParameters,
    key_manager::MasterKey,
};
use uuid::Uuid;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;
use web_sys::IdbTransactionMode;

use crate::{StorageError, VaultRecord};

use super::{
    ConnectionManager, ConnectionState, VaultStorage,
    connection_tests::{delete_database, temporary_database_name},
    error::map_transaction_error,
    transaction::{execute_transaction, on_request_success},
};

const TIMESTAMP: u64 = 1_796_202_000_000;

thread_local! {
    static ENVELOPE: OnceCell<String> = const { OnceCell::new() };
    static UPDATED_ENVELOPE_A: OnceCell<String> = const { OnceCell::new() };
    static UPDATED_ENVELOPE_B: OnceCell<String> = const { OnceCell::new() };
    static RETRY_ENVELOPE: OnceCell<String> = const { OnceCell::new() };
}

fn make_record(account_id: &str) -> VaultRecord {
    let vault_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
    ENVELOPE.with(|envelope| {
        let envelope = envelope.get_or_init(|| {
            MasterKeyEnvelope::create(
                &VaultIdentity { vault_id },
                &MasterKey::generate().unwrap(),
                b"vault-storage-test-passphrase",
                &KdfParameters::default(),
            )
            .unwrap()
            .to_json()
            .unwrap()
        });
        VaultRecord::create(account_id, vault_id, envelope, TIMESTAMP).unwrap()
    })
}

async fn open_storage() -> VaultStorage {
    let storage = VaultStorage::new(&temporary_database_name()).unwrap();
    storage.open().await.unwrap();
    storage
}

async fn cleanup(storage: VaultStorage) {
    storage.close();
    delete_database(storage.database_name()).await.unwrap();
}

#[wasm_bindgen_test]
async fn manages_storage_connection() {
    let name = temporary_database_name();
    let storage = VaultStorage::new(&name).unwrap();
    assert_eq!(storage.database_name(), name);
    assert!(storage.state() == ConnectionState::Closed);
    storage.open().await.unwrap();
    assert!(storage.is_open());
    storage.close();
    assert!(!storage.is_open());
    cleanup(storage).await;
}

#[wasm_bindgen_test]
fn rejects_invalid_database_name() {
    assert!(matches!(
        VaultStorage::new(""),
        Err(StorageError::InvalidArgument(_))
    ));
}

#[wasm_bindgen_test]
async fn rejects_operations_on_closed_storage() {
    let storage = VaultStorage::new(&temporary_database_name()).unwrap();
    assert!(matches!(
        storage.get("account").await,
        Err(StorageError::StorageNotOpen(_))
    ));
    assert!(matches!(
        storage.create(&make_record("account")).await,
        Err(StorageError::StorageNotOpen(_))
    ));
}

#[wasm_bindgen_test]
async fn returns_none_for_missing_account() {
    let storage = open_storage().await;
    assert!(storage.get("missing").await.unwrap().is_none());
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn creates_and_reads_record() {
    let storage = open_storage().await;
    let original = make_record("account");
    let snapshot = original.clone();
    let created = storage.create(&original).await.unwrap();
    assert!(original == snapshot);
    assert_ne!(created.generation_id(), original.generation_id());
    assert_eq!(created.vault_id(), original.vault_id());
    assert_eq!(created.account_id(), original.account_id());
    assert_eq!(created.master_envelope(), original.master_envelope());
    assert_eq!(created.revision(), 1);
    assert_eq!(created.created_at(), original.created_at());
    assert_eq!(created.updated_at(), original.updated_at());
    assert!(storage.get("account").await.unwrap() == Some(created));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_duplicate_creation_without_overwriting() {
    let storage = open_storage().await;
    let original = make_record("account");
    let created = storage.create(&original).await.unwrap();
    assert!(matches!(
        storage.create(&original).await,
        Err(StorageError::VaultAlreadyExists)
    ));
    assert!(storage.get("account").await.unwrap() == Some(created));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn isolates_accounts() {
    let storage = open_storage().await;
    let first = storage.create(&make_record("first")).await.unwrap();
    let second = storage.create(&make_record("second")).await.unwrap();
    assert!(storage.get("first").await.unwrap() == Some(first));
    assert!(storage.get("second").await.unwrap() == Some(second));
    assert!(storage.get("third").await.unwrap().is_none());
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn persists_record_across_reopening() {
    let storage = open_storage().await;
    let created = storage.create(&make_record("account")).await.unwrap();
    let name = storage.database_name().to_owned();
    drop(storage);
    let reopened = VaultStorage::new(&name).unwrap();
    reopened.open().await.unwrap();
    assert!(reopened.get("account").await.unwrap() == Some(created));
    cleanup(reopened).await;
}

#[wasm_bindgen_test]
async fn rejects_invalid_account_identifier() {
    let storage = open_storage().await;
    assert!(matches!(
        storage.get("").await,
        Err(StorageError::InvalidArgument(_))
    ));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_noninitial_creation() {
    let storage = open_storage().await;
    let original = make_record("account");
    let revised = original
        .revise(original.master_envelope(), TIMESTAMP + 1)
        .unwrap();
    assert!(matches!(
        storage.create(&revised).await,
        Err(StorageError::InvalidArgument(_))
    ));
    assert!(storage.get("account").await.unwrap().is_none());
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_corrupted_persisted_record() {
    let storage = open_storage().await;
    let manager = ConnectionManager::new(storage.database_name()).unwrap();
    manager.open().await.unwrap();
    execute_transaction(&manager, IdbTransactionMode::Readwrite, |store, state| {
        let value = js_sys::JSON::parse(r#"{"account_id":"corrupt"}"#).unwrap();
        let request = store
            .add(&value)
            .map_err(|error| map_transaction_error(&error))?;
        on_request_success(request, state, |_, state| {
            state.set_result(());
            Ok(())
        })
    })
    .await
    .unwrap();
    assert!(matches!(
        storage.get("corrupt").await,
        Err(StorageError::InvalidRecord(_))
    ));
    assert!(storage.create(&make_record("healthy")).await.is_ok());
    manager.close();
    cleanup(storage).await;
}

fn updated_envelope(record: &VaultRecord) -> String {
    let envelope = MasterKeyEnvelope::from_json(record.master_envelope()).unwrap();
    crypto_core::backup::change_passphrase(
        &envelope,
        &envelope.identity(),
        b"vault-storage-test-passphrase",
        b"updated-vault-storage-test-passphrase",
        &KdfParameters::default(),
    )
    .unwrap()
    .to_json()
    .unwrap()
}

#[wasm_bindgen_test]
async fn updates_persisted_record() {
    let storage = open_storage().await;
    let original = storage.create(&make_record("account")).await.unwrap();
    let envelope = updated_envelope(&original);
    let updated = storage
        .update(
            "account",
            original.vault_id(),
            original.generation_id(),
            original.revision(),
            &envelope,
            TIMESTAMP + 1000,
        )
        .await
        .unwrap();
    assert!(updated == original.revise(&envelope, TIMESTAMP + 1000).unwrap());
    assert_ne!(updated.master_envelope(), original.master_envelope());
    storage.close();
    storage.open().await.unwrap();
    assert!(storage.get("account").await.unwrap() == Some(updated));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn removes_persisted_record() {
    let storage = open_storage().await;
    let record = storage.create(&make_record("account")).await.unwrap();
    let other = storage.create(&make_record("other")).await.unwrap();
    storage
        .remove(
            "account",
            record.vault_id(),
            record.generation_id(),
            record.revision(),
        )
        .await
        .unwrap();
    storage.close();
    storage.open().await.unwrap();
    assert!(storage.get("account").await.unwrap().is_none());
    assert!(storage.get("other").await.unwrap() == Some(other));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_missing_mutation_target() {
    let storage = open_storage().await;
    let record = make_record("account");
    assert!(matches!(
        storage
            .update(
                "account",
                record.vault_id(),
                record.generation_id(),
                1,
                record.master_envelope(),
                TIMESTAMP
            )
            .await,
        Err(StorageError::VaultNotFound)
    ));
    assert_eq!(
        storage
            .remove("account", record.vault_id(), record.generation_id(), 1)
            .await,
        Err(StorageError::VaultNotFound)
    );
    assert!(storage.get("account").await.unwrap().is_none());
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_stale_revision_mutations() {
    let storage = open_storage().await;
    let record = storage.create(&make_record("account")).await.unwrap();
    let updated = storage
        .update(
            "account",
            record.vault_id(),
            record.generation_id(),
            1,
            record.master_envelope(),
            TIMESTAMP + 1,
        )
        .await
        .unwrap();
    assert!(matches!(
        storage
            .update(
                "account",
                record.vault_id(),
                record.generation_id(),
                1,
                record.master_envelope(),
                TIMESTAMP + 2
            )
            .await,
        Err(StorageError::VaultConflict)
    ));
    assert_eq!(
        storage
            .remove("account", record.vault_id(), record.generation_id(), 1)
            .await,
        Err(StorageError::VaultConflict)
    );
    assert!(storage.get("account").await.unwrap() == Some(updated));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_wrong_generation_mutations() {
    let storage = open_storage().await;
    let proposed = make_record("account");
    let record = storage.create(&proposed).await.unwrap();
    assert!(matches!(
        storage
            .update(
                "account",
                record.vault_id(),
                proposed.generation_id(),
                1,
                record.master_envelope(),
                TIMESTAMP
            )
            .await,
        Err(StorageError::VaultConflict)
    ));
    assert_eq!(
        storage
            .remove("account", record.vault_id(), proposed.generation_id(), 1)
            .await,
        Err(StorageError::VaultConflict)
    );
    assert!(storage.get("account").await.unwrap() == Some(record));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_wrong_vault_mutations() {
    let storage = open_storage().await;
    let record = storage.create(&make_record("account")).await.unwrap();
    let other_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440001").unwrap();
    let envelope = MasterKeyEnvelope::create(
        &VaultIdentity { vault_id: other_id },
        &MasterKey::generate().unwrap(),
        b"other-vault",
        &KdfParameters::default(),
    )
    .unwrap()
    .to_json()
    .unwrap();
    assert!(matches!(
        storage
            .update(
                "account",
                other_id,
                record.generation_id(),
                1,
                &envelope,
                TIMESTAMP
            )
            .await,
        Err(StorageError::VaultConflict)
    ));
    assert_eq!(
        storage
            .remove("account", other_id, record.generation_id(), 1)
            .await,
        Err(StorageError::VaultConflict)
    );
    assert!(storage.get("account").await.unwrap() == Some(record));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_invalid_mutation_arguments() {
    let storage = open_storage().await;
    let record = storage.create(&make_record("account")).await.unwrap();
    for (account, vault, generation, revision) in [
        ("", record.vault_id(), record.generation_id(), 1),
        ("account", Uuid::nil(), record.generation_id(), 1),
        ("account", record.vault_id(), Uuid::nil(), 1),
        ("account", record.vault_id(), record.generation_id(), 0),
        (
            "account",
            record.vault_id(),
            record.generation_id(),
            crate::schema::MAX_SAFE_INTEGER + 1,
        ),
    ] {
        assert!(matches!(
            storage
                .update(
                    account,
                    vault,
                    generation,
                    revision,
                    record.master_envelope(),
                    TIMESTAMP
                )
                .await,
            Err(StorageError::InvalidArgument(_))
        ));
        assert!(matches!(
            storage.remove(account, vault, generation, revision).await,
            Err(StorageError::InvalidArgument(_))
        ));
    }
    assert!(matches!(
        storage
            .update(
                "account",
                record.vault_id(),
                record.generation_id(),
                1,
                "{}",
                TIMESTAMP
            )
            .await,
        Err(StorageError::InvalidArgument(_))
    ));
    assert!(matches!(
        storage
            .update(
                "account",
                record.vault_id(),
                record.generation_id(),
                1,
                record.master_envelope(),
                crate::schema::MAX_SAFE_INTEGER + 1
            )
            .await,
        Err(StorageError::InvalidArgument(_))
    ));
    assert!(storage.get("account").await.unwrap() == Some(record));
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn rejects_mutations_on_closed_storage() {
    let storage = VaultStorage::new(&temporary_database_name()).unwrap();
    let record = make_record("account");
    assert!(matches!(
        storage
            .update(
                "account",
                record.vault_id(),
                record.generation_id(),
                1,
                record.master_envelope(),
                TIMESTAMP
            )
            .await,
        Err(StorageError::StorageNotOpen(_))
    ));
    assert!(matches!(
        storage
            .remove("account", record.vault_id(), record.generation_id(), 1)
            .await,
        Err(StorageError::StorageNotOpen(_))
    ));
}

#[wasm_bindgen_test]
async fn preserves_timestamp_when_updating_with_older_clock() {
    let storage = open_storage().await;
    let record = storage.create(&make_record("account")).await.unwrap();
    let updated = storage
        .update(
            "account",
            record.vault_id(),
            record.generation_id(),
            1,
            record.master_envelope(),
            TIMESTAMP - 1,
        )
        .await
        .unwrap();
    assert_eq!(updated.updated_at(), TIMESTAMP);
    assert_eq!(updated.revision(), 2);
    assert!(storage.get("account").await.unwrap() == Some(updated));
    cleanup(storage).await;
}

/// Submit two operations before awaiting either result.
async fn concurrently<A, B>(
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> (A, B) {
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(first.as_mut().poll(&mut context).is_pending());
        assert!(second.as_mut().poll(&mut context).is_pending());
    }

    (first.await, second.await)
}

/// Open an independent connection to an existing database.
async fn open_peer(storage: &VaultStorage) -> VaultStorage {
    let peer = VaultStorage::new(storage.database_name()).unwrap();
    peer.open().await.unwrap();
    peer
}

/// Verify that exactly one creation succeeded.
fn creation_winner(
    first: Result<VaultRecord, StorageError>,
    second: Result<VaultRecord, StorageError>,
) -> VaultRecord {
    match (first, second) {
        (Ok(record), Err(StorageError::VaultAlreadyExists))
        | (Err(StorageError::VaultAlreadyExists), Ok(record)) => record,

        _ => panic!("Expected exactly one successful vault creation"),
    }
}

#[wasm_bindgen_test]
async fn concurrent_creation_same_account() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let first_record = make_record("account");

    let second_record = VaultRecord::create(
        "account",
        first_record.vault_id(),
        first_record.master_envelope(),
        TIMESTAMP + 1000,
    )
    .unwrap();

    let (first_result, second_result) =
        concurrently(first.create(&first_record), second.create(&second_record)).await;

    let winner = creation_winner(first_result, second_result);

    assert_eq!(winner.revision(), 1);

    assert!(
        winner.created_at() == first_record.created_at()
            || winner.created_at() == second_record.created_at()
    );

    assert!(first.get("account").await.unwrap() == Some(winner.clone()));
    assert!(second.get("account").await.unwrap() == Some(winner));

    // Both connections must remain usable after the conflict.
    assert!(first.create(&make_record("first-recovery")).await.is_ok());
    assert!(second.create(&make_record("second-recovery")).await.is_ok());

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_creation_reused_record() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = make_record("account");
    let snapshot = original.clone();

    let (first_result, second_result) =
        concurrently(first.create(&original), second.create(&original)).await;

    let winner = creation_winner(first_result, second_result);

    assert!(original == snapshot);

    assert_ne!(winner.generation_id(), original.generation_id());

    assert_eq!(winner.vault_id(), original.vault_id());
    assert_eq!(winner.revision(), original.revision());
    assert_eq!(winner.master_envelope(), original.master_envelope());

    assert!(first.get("account").await.unwrap() == Some(winner.clone()));
    assert!(second.get("account").await.unwrap() == Some(winner));

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_creation_different_accounts() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let first_record = make_record("first");
    let second_record = make_record("second");

    let (first_result, second_result) =
        concurrently(first.create(&first_record), second.create(&second_record)).await;

    let first_created = first_result.unwrap();
    let second_created = second_result.unwrap();

    assert_ne!(
        first_created.generation_id(),
        second_created.generation_id()
    );

    assert_eq!(first_created.account_id(), "first");
    assert_eq!(second_created.account_id(), "second");

    for storage in [&first, &second] {
        assert!(storage.get("first").await.unwrap() == Some(first_created.clone()));

        assert!(storage.get("second").await.unwrap() == Some(second_created.clone()));

        assert!(storage.get("missing").await.unwrap().is_none());
    }

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_creation_multiple_connections() {
    let first = open_storage().await;
    let second = open_peer(&first).await;
    let third = open_peer(&first).await;

    let original = make_record("account");

    let mut first_operation = Box::pin(first.create(&original));
    let mut second_operation = Box::pin(second.create(&original));
    let mut third_operation = Box::pin(third.create(&original));

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(first_operation.as_mut().poll(&mut context).is_pending());
        assert!(second_operation.as_mut().poll(&mut context).is_pending());
        assert!(third_operation.as_mut().poll(&mut context).is_pending());
    }

    let results = [
        first_operation.await,
        second_operation.await,
        third_operation.await,
    ];

    let mut winner = None;
    let mut conflicts = 0;

    for result in results {
        match result {
            Ok(record) => {
                assert!(winner.is_none());
                winner = Some(record);
            }

            Err(StorageError::VaultAlreadyExists) => {
                conflicts += 1;
            }

            Err(error) => {
                panic!("Unexpected creation error: {error}");
            }
        }
    }

    let winner = winner.expect("Expected one successful creation");

    assert_eq!(conflicts, 2);
    assert_eq!(winner.revision(), 1);

    for storage in [&first, &second, &third] {
        assert!(storage.get("account").await.unwrap() == Some(winner.clone()));
    }

    third.close();
    second.close();
    cleanup(first).await;
}

/// Submit an update using the identity and revision of a known record.
async fn update_from_record(
    storage: &VaultStorage,
    record: &VaultRecord,
    envelope: &str,
    timestamp: u64,
) -> Result<VaultRecord, StorageError> {
    storage
        .update(
            record.account_id(),
            record.vault_id(),
            record.generation_id(),
            record.revision(),
            envelope,
            timestamp,
        )
        .await
}

/// Verify that exactly one concurrent update succeeded.
fn update_winner(
    first: Result<VaultRecord, StorageError>,
    second: Result<VaultRecord, StorageError>,
) -> VaultRecord {
    match (first, second) {
        (Ok(record), Err(StorageError::VaultConflict))
        | (Err(StorageError::VaultConflict), Ok(record)) => record,

        _ => panic!("Expected exactly one successful vault update"),
    }
}

/// Return the first reusable replacement envelope.
fn replacement_envelope_a() -> String {
    UPDATED_ENVELOPE_A.with(|envelope| {
        envelope
            .get_or_init(|| updated_envelope(&make_record("fixture")))
            .clone()
    })
}

/// Return an independently generated replacement envelope.
fn replacement_envelope_b() -> String {
    UPDATED_ENVELOPE_B.with(|envelope| {
        envelope
            .get_or_init(|| updated_envelope(&make_record("fixture")))
            .clone()
    })
}

/// Return a reusable envelope for subsequent revision updates.
fn retry_envelope_fixture() -> String {
    RETRY_ENVELOPE.with(|envelope| {
        envelope
            .get_or_init(|| {
                let current = MasterKeyEnvelope::from_json(&replacement_envelope_a()).unwrap();

                crypto_core::backup::change_passphrase(
                    &current,
                    &current.identity(),
                    b"updated-vault-storage-test-passphrase",
                    b"retry-vault-storage-test-passphrase",
                    &KdfParameters::default(),
                )
                .unwrap()
                .to_json()
                .unwrap()
            })
            .clone()
    })
}

#[wasm_bindgen_test]
async fn concurrent_update_same_revision() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();
    let snapshot = second.get("account").await.unwrap().unwrap();

    assert!(original == snapshot);

    let first_envelope = replacement_envelope_a();
    let second_envelope = replacement_envelope_b();

    assert_ne!(first_envelope, second_envelope);

    let (first_result, second_result) = concurrently(
        update_from_record(&first, &original, &first_envelope, TIMESTAMP + 1000),
        update_from_record(&second, &snapshot, &second_envelope, TIMESTAMP + 2000),
    )
    .await;

    let winner = update_winner(first_result, second_result);

    let first_expected = original.revise(&first_envelope, TIMESTAMP + 1000).unwrap();

    let second_expected = original.revise(&second_envelope, TIMESTAMP + 2000).unwrap();

    assert!(winner == first_expected || winner == second_expected);

    assert_eq!(winner.revision(), original.revision() + 1);
    assert_eq!(winner.vault_id(), original.vault_id());
    assert_eq!(winner.generation_id(), original.generation_id());
    assert_eq!(winner.created_at(), original.created_at());

    for storage in [&first, &second] {
        assert!(storage.get("account").await.unwrap() == Some(winner.clone()));
    }

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_update_multiple_connections() {
    let first = open_storage().await;
    let second = open_peer(&first).await;
    let third = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();

    let envelope = replacement_envelope_a();

    let mut first_operation = Box::pin(update_from_record(
        &first,
        &original,
        &envelope,
        TIMESTAMP + 1000,
    ));

    let mut second_operation = Box::pin(update_from_record(
        &second,
        &original,
        &envelope,
        TIMESTAMP + 2000,
    ));

    let mut third_operation = Box::pin(update_from_record(
        &third,
        &original,
        &envelope,
        TIMESTAMP + 3000,
    ));

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(first_operation.as_mut().poll(&mut context).is_pending());
        assert!(second_operation.as_mut().poll(&mut context).is_pending());
        assert!(third_operation.as_mut().poll(&mut context).is_pending());
    }

    let results = [
        first_operation.await,
        second_operation.await,
        third_operation.await,
    ];

    let mut winner = None;
    let mut conflicts = 0;

    for (index, result) in results.into_iter().enumerate() {
        match result {
            Ok(record) => {
                assert!(winner.is_none());

                let timestamp = TIMESTAMP + (index as u64 + 1) * 1000;

                assert!(record == original.revise(&envelope, timestamp).unwrap());

                winner = Some(record);
            }

            Err(StorageError::VaultConflict) => {
                conflicts += 1;
            }

            Err(error) => {
                panic!("Unexpected update error: {error}");
            }
        }
    }

    let winner = winner.expect("Expected one successful update");

    assert_eq!(conflicts, 2);
    assert_eq!(winner.revision(), original.revision() + 1);

    for storage in [&first, &second, &third] {
        assert!(storage.get("account").await.unwrap() == Some(winner.clone()));
    }

    third.close();
    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_update_different_accounts() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let first_record = first.create(&make_record("first")).await.unwrap();
    let second_record = second.create(&make_record("second")).await.unwrap();

    let first_envelope = replacement_envelope_a();
    let second_envelope = replacement_envelope_b();

    let (first_result, second_result) = concurrently(
        update_from_record(&first, &first_record, &first_envelope, TIMESTAMP + 1000),
        update_from_record(&second, &second_record, &second_envelope, TIMESTAMP + 2000),
    )
    .await;

    let first_updated = first_result.unwrap();
    let second_updated = second_result.unwrap();

    assert!(
        first_updated
            == first_record
                .revise(&first_envelope, TIMESTAMP + 1000)
                .unwrap()
    );

    assert!(
        second_updated
            == second_record
                .revise(&second_envelope, TIMESTAMP + 2000)
                .unwrap()
    );

    assert_eq!(first_updated.revision(), 2);
    assert_eq!(second_updated.revision(), 2);

    for storage in [&first, &second] {
        assert!(storage.get("first").await.unwrap() == Some(first_updated.clone()));

        assert!(storage.get("second").await.unwrap() == Some(second_updated.clone()));
    }

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_update_retry_after_conflict() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();

    let first_envelope = replacement_envelope_a();
    let second_envelope = replacement_envelope_b();

    let (first_result, second_result) = concurrently(
        update_from_record(&first, &original, &first_envelope, TIMESTAMP + 1000),
        update_from_record(&second, &original, &second_envelope, TIMESTAMP + 2000),
    )
    .await;

    let (winner, losing_storage) = match (first_result, second_result) {
        (Ok(record), Err(StorageError::VaultConflict)) => (record, &second),

        (Err(StorageError::VaultConflict), Ok(record)) => (record, &first),

        _ => panic!("Expected exactly one successful vault update"),
    };

    assert!(losing_storage.is_open());
    assert_eq!(winner.revision(), 2);

    // Refresh the persisted state before constructing a new update.
    let refreshed = losing_storage.get("account").await.unwrap().unwrap();

    assert!(refreshed == winner);

    // Use a valid replacement envelope for the refreshed vault revision.
    // Cryptographic passphrase replacement is tested separately.
    let retry_envelope = retry_envelope_fixture();

    let retried = update_from_record(
        losing_storage,
        &refreshed,
        &retry_envelope,
        TIMESTAMP + 3000,
    )
    .await
    .unwrap();

    assert_eq!(retried.revision(), 3);
    assert_eq!(retried.vault_id(), original.vault_id());
    assert_eq!(retried.generation_id(), original.generation_id());
    assert_eq!(retried.created_at(), original.created_at());

    assert!(retried == refreshed.revise(&retry_envelope, TIMESTAMP + 3000).unwrap());

    for storage in [&first, &second] {
        assert!(storage.get("account").await.unwrap() == Some(retried.clone()));
    }

    second.close();
    cleanup(first).await;
}

/// Submit a removal using the identity and revision of a known record.
async fn remove_from_record(
    storage: &VaultStorage,
    record: &VaultRecord,
) -> Result<(), StorageError> {
    storage
        .remove(
            record.account_id(),
            record.vault_id(),
            record.generation_id(),
            record.revision(),
        )
        .await
}

#[wasm_bindgen_test]
async fn concurrent_update_before_removal() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();
    let snapshot = second.get("account").await.unwrap().unwrap();

    assert!(original == snapshot);

    let envelope = replacement_envelope_a();

    let (update_result, removal_result) = concurrently(
        update_from_record(&first, &original, &envelope, TIMESTAMP + 1000),
        remove_from_record(&second, &snapshot),
    )
    .await;

    let updated = update_result.unwrap();

    assert_eq!(removal_result, Err(StorageError::VaultConflict));

    assert_eq!(updated.revision(), 2);

    assert!(updated == original.revise(&envelope, TIMESTAMP + 1000).unwrap());

    for storage in [&first, &second] {
        assert!(storage.is_open());

        assert!(storage.get("account").await.unwrap() == Some(updated.clone()));
    }

    // Removal remains possible after refreshing the persisted revision.
    let refreshed = second.get("account").await.unwrap().unwrap();

    remove_from_record(&second, &refreshed).await.unwrap();

    assert!(first.get("account").await.unwrap().is_none());
    assert!(second.get("account").await.unwrap().is_none());

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_removal_before_update() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();
    let snapshot = second.get("account").await.unwrap().unwrap();

    assert!(original == snapshot);

    let envelope = replacement_envelope_a();

    let (removal_result, update_result) = concurrently(
        remove_from_record(&first, &original),
        update_from_record(&second, &snapshot, &envelope, TIMESTAMP + 1000),
    )
    .await;

    removal_result.unwrap();

    assert!(matches!(update_result, Err(StorageError::VaultNotFound)));

    for storage in [&first, &second] {
        assert!(storage.is_open());
        assert!(storage.get("account").await.unwrap().is_none());
    }

    // Verify that the rejected update did not persist any data.
    first.close();
    first.open().await.unwrap();

    assert!(first.get("account").await.unwrap().is_none());

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_removal_same_revision() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();
    let snapshot = second.get("account").await.unwrap().unwrap();

    let (first_result, second_result) = concurrently(
        remove_from_record(&first, &original),
        remove_from_record(&second, &snapshot),
    )
    .await;

    assert!(matches!(
        (first_result, second_result),
        (Ok(()), Err(StorageError::VaultNotFound)) | (Err(StorageError::VaultNotFound), Ok(()))
    ));

    for storage in [&first, &second] {
        assert!(storage.is_open());
        assert!(storage.get("account").await.unwrap().is_none());
    }

    // Both connections remain usable after the competing removals.
    let first_created = first.create(&make_record("first-recovery")).await.unwrap();

    let second_created = second
        .create(&make_record("second-recovery"))
        .await
        .unwrap();

    assert!(second.get("first-recovery").await.unwrap() == Some(first_created));

    assert!(first.get("second-recovery").await.unwrap() == Some(second_created));

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn concurrent_update_and_removal_different_accounts() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let first_record = first.create(&make_record("first")).await.unwrap();
    let second_record = second.create(&make_record("second")).await.unwrap();
    let untouched = first.create(&make_record("untouched")).await.unwrap();

    let envelope = replacement_envelope_a();

    let (update_result, removal_result) = concurrently(
        update_from_record(&first, &first_record, &envelope, TIMESTAMP + 1000),
        remove_from_record(&second, &second_record),
    )
    .await;

    let updated = update_result.unwrap();

    removal_result.unwrap();

    assert_eq!(updated.revision(), 2);

    assert!(updated == first_record.revise(&envelope, TIMESTAMP + 1000).unwrap());

    for storage in [&first, &second] {
        assert!(storage.is_open());

        assert!(storage.get("first").await.unwrap() == Some(updated.clone()));

        assert!(storage.get("second").await.unwrap().is_none());

        assert!(storage.get("untouched").await.unwrap() == Some(untouched.clone()));
    }

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn generation_same_vault_restoration() {
    let storage = open_storage().await;

    let original = storage.create(&make_record("account")).await.unwrap();

    remove_from_record(&storage, &original).await.unwrap();

    assert!(storage.get("account").await.unwrap().is_none());

    let restored = storage.create(&original).await.unwrap();

    assert_eq!(restored.account_id(), original.account_id());
    assert_eq!(restored.vault_id(), original.vault_id());
    assert_eq!(restored.master_envelope(), original.master_envelope());
    assert_eq!(restored.revision(), original.revision());
    assert_eq!(restored.created_at(), original.created_at());
    assert_eq!(restored.updated_at(), original.updated_at());

    assert_ne!(restored.generation_id(), original.generation_id());

    assert_eq!(restored.revision(), 1);

    assert!(storage.get("account").await.unwrap() == Some(restored.clone()));

    // The new generation must survive connection reopening.
    storage.close();
    storage.open().await.unwrap();

    assert!(storage.get("account").await.unwrap() == Some(restored));

    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn generation_reused_creation_record() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = make_record("account");
    let snapshot = original.clone();

    let mut generations = vec![original.generation_id()];

    for index in 0..5 {
        let storage = if index % 2 == 0 { &first } else { &second };

        let created = storage.create(&original).await.unwrap();

        assert!(!generations.contains(&created.generation_id()));

        generations.push(created.generation_id());

        assert_eq!(created.account_id(), original.account_id());
        assert_eq!(created.vault_id(), original.vault_id());
        assert_eq!(created.master_envelope(), original.master_envelope());
        assert_eq!(created.revision(), 1);
        assert_eq!(created.created_at(), original.created_at());
        assert_eq!(created.updated_at(), original.updated_at());

        for peer in [&first, &second] {
            assert!(peer.get("account").await.unwrap() == Some(created.clone()));
        }

        remove_from_record(storage, &created).await.unwrap();

        for peer in [&first, &second] {
            assert!(peer.get("account").await.unwrap().is_none());
        }
    }

    assert_eq!(generations.len(), 6);

    // Persistent creation must never mutate the caller's record.
    assert!(original == snapshot);

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn generation_stale_connection_after_restoration() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();

    let stale = second.get("account").await.unwrap().unwrap();

    assert!(original == stale);

    remove_from_record(&first, &original).await.unwrap();

    assert!(second.get("account").await.unwrap().is_none());

    let restored = first.create(&original).await.unwrap();

    // Reproduce the ABA scenario.
    assert_eq!(restored.account_id(), stale.account_id());
    assert_eq!(restored.vault_id(), stale.vault_id());
    assert_eq!(restored.revision(), stale.revision());
    assert_eq!(restored.master_envelope(), stale.master_envelope());

    assert_ne!(restored.generation_id(), stale.generation_id());

    let envelope = replacement_envelope_a();

    // A previously valid update must now be rejected.
    assert!(matches!(
        update_from_record(&second, &stale, &envelope, TIMESTAMP + 1000).await,
        Err(StorageError::VaultConflict)
    ));

    assert!(first.get("account").await.unwrap() == Some(restored.clone()));

    // A previously valid removal must also be rejected.
    assert_eq!(
        remove_from_record(&second, &stale).await,
        Err(StorageError::VaultConflict)
    );

    for storage in [&first, &second] {
        assert!(storage.is_open());
        assert!(storage.get("account").await.unwrap() == Some(restored.clone()));
    }

    // Refreshing the persisted generation permits a valid mutation.
    let refreshed = second.get("account").await.unwrap().unwrap();

    let updated = update_from_record(&second, &refreshed, &envelope, TIMESTAMP + 2000)
        .await
        .unwrap();

    assert_eq!(updated.revision(), 2);
    assert_eq!(updated.generation_id(), restored.generation_id());

    assert!(updated == restored.revise(&envelope, TIMESTAMP + 2000).unwrap());

    for storage in [&first, &second] {
        assert!(storage.get("account").await.unwrap() == Some(updated.clone()));
    }

    second.close();
    cleanup(first).await;
}

#[wasm_bindgen_test]
async fn generation_concurrent_stale_and_current_mutations() {
    let first = open_storage().await;
    let second = open_peer(&first).await;

    let original = first.create(&make_record("account")).await.unwrap();

    let stale = second.get("account").await.unwrap().unwrap();

    remove_from_record(&first, &original).await.unwrap();

    let restored = first.create(&original).await.unwrap();

    assert_eq!(restored.vault_id(), stale.vault_id());
    assert_eq!(restored.revision(), stale.revision());
    assert_ne!(restored.generation_id(), stale.generation_id());

    let stale_envelope = replacement_envelope_a();
    let current_envelope = replacement_envelope_b();

    assert_ne!(stale_envelope, current_envelope);

    // A stale update must not prevent a current update.
    let (stale_result, current_result) = concurrently(
        update_from_record(&second, &stale, &stale_envelope, TIMESTAMP + 1000),
        update_from_record(&first, &restored, &current_envelope, TIMESTAMP + 2000),
    )
    .await;

    assert!(matches!(stale_result, Err(StorageError::VaultConflict)));

    let updated = current_result.unwrap();

    assert_eq!(updated.revision(), 2);
    assert_eq!(updated.generation_id(), restored.generation_id());

    assert!(
        updated
            == restored
                .revise(&current_envelope, TIMESTAMP + 2000)
                .unwrap()
    );

    for storage in [&first, &second] {
        assert!(storage.get("account").await.unwrap() == Some(updated.clone()));
    }

    // Recreate the vault again to reproduce matching revisions.
    remove_from_record(&first, &updated).await.unwrap();

    let recreated = first.create(&original).await.unwrap();

    assert_eq!(recreated.vault_id(), stale.vault_id());
    assert_eq!(recreated.revision(), stale.revision());

    assert_ne!(recreated.generation_id(), stale.generation_id());
    assert_ne!(recreated.generation_id(), restored.generation_id());

    // A stale removal must not prevent a current removal.
    let (stale_result, current_result) = concurrently(
        remove_from_record(&second, &stale),
        remove_from_record(&first, &recreated),
    )
    .await;

    assert_eq!(stale_result, Err(StorageError::VaultConflict));

    current_result.unwrap();

    for storage in [&first, &second] {
        assert!(storage.is_open());
        assert!(storage.get("account").await.unwrap().is_none());
    }

    second.close();
    cleanup(first).await;
}

/// Persist an unvalidated record for storage integrity testing.
async fn put_raw_record(manager: &ConnectionManager, json: &str) {
    let value = js_sys::JSON::parse(json).unwrap();

    execute_transaction(
        manager,
        IdbTransactionMode::Readwrite,
        move |store, state| {
            let request = store
                .put(&value)
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, |_, state| {
                state.set_result(());
                Ok(())
            })
        },
    )
    .await
    .unwrap();
}

/// Retrieve an unvalidated persisted record.
async fn get_raw_record(
    manager: &ConnectionManager,
    account_id: &str,
) -> Option<serde_json::Value> {
    let account_id = account_id.to_owned();

    execute_transaction(
        manager,
        IdbTransactionMode::Readonly,
        move |store, state| {
            let request = store
                .get(&JsValue::from_str(&account_id))
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, |value, state| {
                let record = if value.is_undefined() {
                    None
                } else {
                    let json = js_sys::JSON::stringify(&value)
                        .unwrap()
                        .as_string()
                        .unwrap();

                    Some(serde_json::from_str(&json).unwrap())
                };

                state.set_result(record);
                Ok(())
            })
        },
    )
    .await
    .unwrap()
}

/// Open an independent connection for raw storage operations.
async fn open_raw_connection(storage: &VaultStorage) -> ConnectionManager {
    let manager = ConnectionManager::new(storage.database_name()).unwrap();

    manager.open().await.unwrap();

    manager
}

/// Verify that an invalid persisted record cannot be modified
/// through the public vault storage interface.
async fn assert_rejected_record(
    storage: &VaultStorage,
    manager: &ConnectionManager,
    record: &VaultRecord,
    expected_error: &str,
) {
    let account_id = record.account_id();

    let original = get_raw_record(manager, account_id)
        .await
        .expect("Expected persisted invalid record");

    // Reading must report the validation failure.
    let error = storage
        .get(account_id)
        .await
        .err()
        .expect("Expected record validation failure");

    assert_eq!(error.code(), expected_error);

    assert_eq!(
        get_raw_record(manager, account_id).await,
        Some(original.clone())
    );

    // Creation must not overwrite an existing invalid record.
    assert!(matches!(
        storage.create(record).await,
        Err(StorageError::VaultAlreadyExists)
    ));

    assert_eq!(
        get_raw_record(manager, account_id).await,
        Some(original.clone())
    );

    // Updating must validate the current persisted record first.
    let error = update_from_record(storage, record, record.master_envelope(), TIMESTAMP + 1000)
        .await
        .err()
        .expect("Expected update validation failure");

    assert_eq!(error.code(), expected_error);

    assert_eq!(
        get_raw_record(manager, account_id).await,
        Some(original.clone())
    );

    // Removal must also validate the current persisted record.
    let error = remove_from_record(storage, record)
        .await
        .expect_err("Expected removal validation failure");

    assert_eq!(error.code(), expected_error);

    assert_eq!(get_raw_record(manager, account_id).await, Some(original));

    assert!(storage.is_open());
}

#[wasm_bindgen_test]
async fn integrity_rejects_malformed_persisted_record() {
    let storage = open_storage().await;
    let manager = open_raw_connection(&storage).await;

    let original = storage.create(&make_record("account")).await.unwrap();

    let malformed = serde_json::json!({
        "account_id": original.account_id(),
        "schema_version": crate::schema::RECORD_SCHEMA_VERSION,
    });

    put_raw_record(&manager, &malformed.to_string()).await;

    assert_rejected_record(&storage, &manager, &original, "INVALID_RECORD").await;

    manager.close();
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn integrity_rejects_unsupported_persisted_schema() {
    let storage = open_storage().await;
    let manager = open_raw_connection(&storage).await;

    let original = storage.create(&make_record("account")).await.unwrap();

    let mut unsupported: serde_json::Value =
        serde_json::from_str(&original.to_json().unwrap()).unwrap();

    unsupported["schema_version"] = serde_json::json!(crate::schema::RECORD_SCHEMA_VERSION + 1);

    unsupported["future_metadata"] = serde_json::json!({
        "format": "future-format",
        "enabled": true,
    });

    put_raw_record(&manager, &unsupported.to_string()).await;

    assert_rejected_record(&storage, &manager, &original, "UNSUPPORTED_SCHEMA").await;

    // Unsupported records must remain unchanged after reopening.
    storage.close();
    storage.open().await.unwrap();

    assert!(matches!(
        storage.get("account").await,
        Err(StorageError::UnsupportedSchema(_))
    ));

    assert_eq!(get_raw_record(&manager, "account").await, Some(unsupported));

    manager.close();
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn integrity_rejects_invalid_persisted_envelope() {
    let storage = open_storage().await;
    let manager = open_raw_connection(&storage).await;

    let original = storage.create(&make_record("account")).await.unwrap();

    let mut corrupted: serde_json::Value =
        serde_json::from_str(&original.to_json().unwrap()).unwrap();

    corrupted["master_envelope"] = serde_json::json!("{}");

    put_raw_record(&manager, &corrupted.to_string()).await;

    assert_rejected_record(&storage, &manager, &original, "INVALID_RECORD").await;

    manager.close();
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn integrity_isolates_corrupted_accounts() {
    let storage = open_storage().await;
    let manager = open_raw_connection(&storage).await;

    let corrupted = storage.create(&make_record("corrupted")).await.unwrap();

    let healthy = storage.create(&make_record("healthy")).await.unwrap();

    let mut invalid: serde_json::Value =
        serde_json::from_str(&corrupted.to_json().unwrap()).unwrap();

    invalid["revision"] = serde_json::json!(0);

    put_raw_record(&manager, &invalid.to_string()).await;

    assert_rejected_record(&storage, &manager, &corrupted, "INVALID_RECORD").await;

    // An unrelated account must remain accessible.
    assert!(storage.get("healthy").await.unwrap() == Some(healthy.clone()));

    // Updating an unrelated account must remain possible.
    let updated = update_from_record(
        &storage,
        &healthy,
        healthy.master_envelope(),
        TIMESTAMP + 1000,
    )
    .await
    .unwrap();

    assert!(
        updated
            == healthy
                .revise(healthy.master_envelope(), TIMESTAMP + 1000)
                .unwrap()
    );

    // Creation and removal must remain operational.
    let created = storage.create(&make_record("recovery")).await.unwrap();

    assert!(storage.get("recovery").await.unwrap() == Some(created.clone()));

    remove_from_record(&storage, &created).await.unwrap();

    assert!(storage.get("recovery").await.unwrap().is_none());

    // Successful transactions must not affect the corrupted account.
    assert_eq!(get_raw_record(&manager, "corrupted").await, Some(invalid));

    // Verify that a repaired record can be accessed again.
    put_raw_record(&manager, &corrupted.to_json().unwrap()).await;

    assert!(storage.get("corrupted").await.unwrap() == Some(corrupted.clone()));

    let recovered = update_from_record(
        &storage,
        &corrupted,
        corrupted.master_envelope(),
        TIMESTAMP + 2000,
    )
    .await
    .unwrap();

    assert!(
        recovered
            == corrupted
                .revise(corrupted.master_envelope(), TIMESTAMP + 2000)
                .unwrap()
    );

    assert!(storage.get("corrupted").await.unwrap() == Some(recovered));

    assert!(storage.get("healthy").await.unwrap() == Some(updated));

    manager.close();
    cleanup(storage).await;
}

#[wasm_bindgen_test]
async fn generation_different_vault_replacement() {
    let first = open_storage().await;
    let second = open_peer(&first).await;
    let original = first.create(&make_record("account")).await.unwrap();
    let stale = second.get("account").await.unwrap().unwrap();
    assert!(original == stale);
    remove_from_record(&first, &original).await.unwrap();
    assert!(second.get("account").await.unwrap().is_none());

    let vault_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440001").unwrap();
    let envelope = MasterKeyEnvelope::create(
        &VaultIdentity { vault_id },
        &MasterKey::generate().unwrap(),
        b"replacement-vault",
        &KdfParameters::default(),
    )
    .unwrap()
    .to_json()
    .unwrap();
    let proposed = VaultRecord::create("account", vault_id, &envelope, TIMESTAMP + 1000).unwrap();
    let replacement = first.create(&proposed).await.unwrap();
    assert_ne!(replacement.vault_id(), stale.vault_id());
    assert_ne!(replacement.generation_id(), stale.generation_id());
    assert_eq!(replacement.revision(), stale.revision());
    assert_eq!(replacement.account_id(), stale.account_id());

    assert!(matches!(
        update_from_record(&second, &stale, stale.master_envelope(), TIMESTAMP + 2000).await,
        Err(StorageError::VaultConflict)
    ));
    assert!(first.get("account").await.unwrap() == Some(replacement.clone()));
    assert_eq!(
        remove_from_record(&second, &stale).await,
        Err(StorageError::VaultConflict)
    );
    for storage in [&first, &second] {
        assert!(storage.is_open());
        assert!(storage.get("account").await.unwrap() == Some(replacement.clone()));
    }
    let refreshed = second.get("account").await.unwrap().unwrap();
    let updated = update_from_record(&second, &refreshed, &envelope, TIMESTAMP + 3000)
        .await
        .unwrap();
    assert!(updated == replacement.revise(&envelope, TIMESTAMP + 3000).unwrap());
    first.close();
    first.open().await.unwrap();
    assert!(first.get("account").await.unwrap() == Some(updated.clone()));
    remove_from_record(&first, &updated).await.unwrap();
    assert!(second.get("account").await.unwrap().is_none());
    second.close();
    cleanup(first).await;
}
