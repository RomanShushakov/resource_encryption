//! Persistent vault lifecycle integration tests.

use super::*;

use std::{
    future::Future,
    task::{Context, Waker},
};

use crypto_core::{context::generate_id, envelope::ResourceEnvelope, error::CryptoError};
use crypto_storage::schema::MAX_SAFE_INTEGER;

use wasm_bindgen_test::wasm_bindgen_test;

const DATABASE_NAME: &str = "resource_encryption_lifecycle_tests";

const PASSPHRASE: &[u8] = b"persistent-vault-test-passphrase";

const TIMESTAMP: u64 = 1_796_202_000_000;

const NEW_PASSPHRASE: &[u8] = b"updated-persistent-vault-passphrase";

const CONTENT: &[u8] = b"Confidential persistent resource";

const UPDATED_CONTENT: &[u8] = b"Updated confidential persistent resource";

/// Generate an independent account identifier for each test.
fn temporary_account_id() -> String {
    format!("test-account-{}", generate_id().unwrap())
}

/// Construct an independent persistent vault.
fn make_vault() -> PersistentVault {
    PersistentVault::new(&temporary_account_id(), DATABASE_NAME).unwrap()
}

/// Create a vault using the standard cryptographic parameters.
async fn create_vault(vault: &mut PersistentVault) -> VaultResult<()> {
    vault
        .create(PASSPHRASE, &KdfParameters::default(), TIMESTAMP)
        .await
}

/// Change the passphrase using the standard cryptographic parameters.
async fn change_passphrase(vault: &mut PersistentVault) -> VaultResult<()> {
    vault
        .change_passphrase(
            PASSPHRASE,
            NEW_PASSPHRASE,
            &KdfParameters::default(),
            TIMESTAMP + 1,
        )
        .await
}

/// Retrieve a committed record independently of the runtime.
async fn read_record(account_id: &str) -> Option<VaultRecord> {
    let storage = VaultStorage::new(DATABASE_NAME).unwrap();

    storage.open().await.unwrap();

    let record = storage.get(account_id).await.unwrap();

    storage.close();

    record
}

/// Remove a committed test record.
async fn cleanup(account_id: &str) {
    let storage = VaultStorage::new(DATABASE_NAME).unwrap();

    storage.open().await.unwrap();

    if let Some(record) = storage.get(account_id).await.unwrap() {
        storage
            .remove(
                account_id,
                record.vault_id(),
                record.generation_id(),
                record.revision(),
            )
            .await
            .unwrap();
    }

    storage.close();
}

#[wasm_bindgen_test]
fn constructs_uninitialized_vault() {
    let vault = make_vault();

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(!vault.account_id().is_empty());
    assert_eq!(vault.database_name(), DATABASE_NAME);

    assert!(vault.vault_id().is_none());
    assert!(vault.record().is_none());
}

#[wasm_bindgen_test]
fn rejects_invalid_account_identifier() {
    for account_id in ["", " account", "account "] {
        let result = PersistentVault::new(account_id, DATABASE_NAME);

        assert!(matches!(
            result,
            Err(VaultError::Storage(StorageError::InvalidArgument(_)))
        ));
    }
}

#[wasm_bindgen_test]
fn rejects_invalid_database_name() {
    let result = PersistentVault::new("test-account", "");

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::InvalidArgument(_)))
    ));
}

#[wasm_bindgen_test]
async fn initializes_empty_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(vault.vault_id().is_none());
    assert!(vault.record().is_none());

    assert!(read_record(vault.account_id()).await.is_none());
}

#[wasm_bindgen_test]
async fn rejects_creation_before_initialization() {
    let mut vault = make_vault();

    let result = create_vault(&mut vault).await;

    assert!(matches!(result, Err(VaultError::NotInitialized)));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(read_record(vault.account_id()).await.is_none());
}

#[wasm_bindgen_test]
async fn creates_and_persists_unlocked_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    let record = vault.record().unwrap();

    assert_eq!(record.account_id(), vault.account_id());
    assert_eq!(Some(record.vault_id()), vault.vault_id());

    assert!(!record.vault_id().is_nil());
    assert!(!record.generation_id().is_nil());

    assert_eq!(record.revision(), 1);
    assert_eq!(record.created_at(), TIMESTAMP);
    assert_eq!(record.updated_at(), TIMESTAMP);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(record == &persisted);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn loads_existing_vault_in_locked_state() {
    let mut first = make_vault();

    first.initialize().await.unwrap();

    create_vault(&mut first).await.unwrap();

    let original = first.record().unwrap().clone();

    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();

    second.initialize().await.unwrap();

    assert_eq!(second.status(), PersistentVaultStatus::Locked);

    assert_eq!(second.vault_id(), first.vault_id());

    assert!(second.record().unwrap() == &original);

    assert_eq!(first.status(), PersistentVaultStatus::Unlocked);

    cleanup(first.account_id()).await;
}

#[wasm_bindgen_test]
async fn reloads_vault_in_locked_state() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_creation_when_configured() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let result = create_vault(&mut vault).await;

    assert!(matches!(result, Err(VaultError::AlreadyConfigured)));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_creation_with_invalid_timestamp() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    let result = vault
        .create(PASSPHRASE, &KdfParameters::default(), MAX_SAFE_INTEGER + 1)
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::InvalidArgument(_)))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(vault.record().is_none());

    assert!(read_record(vault.account_id()).await.is_none());
}

#[wasm_bindgen_test]
async fn rejects_creation_from_stale_empty_state() {
    let mut first = make_vault();

    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();

    first.initialize().await.unwrap();
    second.initialize().await.unwrap();

    create_vault(&mut first).await.unwrap();

    let original = first.record().unwrap().clone();

    let result = create_vault(&mut second).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultAlreadyExists))
    ));

    assert_eq!(second.status(), PersistentVaultStatus::Uninitialized);

    assert!(second.record().is_none());

    second.initialize().await.unwrap();

    assert_eq!(second.status(), PersistentVaultStatus::Locked);

    assert!(second.record().unwrap() == &original);

    cleanup(first.account_id()).await;
}

#[wasm_bindgen_test]
async fn isolates_independent_accounts() {
    let mut first = make_vault();
    let mut second = make_vault();

    first.initialize().await.unwrap();
    second.initialize().await.unwrap();

    create_vault(&mut first).await.unwrap();
    create_vault(&mut second).await.unwrap();

    assert_ne!(first.account_id(), second.account_id());
    assert_ne!(first.vault_id(), second.vault_id());

    let first_record = read_record(first.account_id()).await.unwrap();

    let second_record = read_record(second.account_id()).await.unwrap();

    assert!(first.record().unwrap() == &first_record);
    assert!(second.record().unwrap() == &second_record);

    cleanup(first.account_id()).await;
    cleanup(second.account_id()).await;
}

#[wasm_bindgen_test]
async fn concurrent_creation_preserves_single_vault() {
    let mut first = make_vault();

    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();

    first.initialize().await.unwrap();
    second.initialize().await.unwrap();

    let (first_result, second_result) = {
        let mut first_creation = std::pin::pin!(create_vault(&mut first));

        let mut second_creation = std::pin::pin!(create_vault(&mut second));

        {
            let mut context = Context::from_waker(Waker::noop());

            assert!(first_creation.as_mut().poll(&mut context).is_pending());

            assert!(second_creation.as_mut().poll(&mut context).is_pending());
        }

        (first_creation.await, second_creation.await)
    };

    let (winner, loser) = match (first_result, second_result) {
        (Ok(()), Err(VaultError::Storage(StorageError::VaultAlreadyExists))) => (&first, &second),

        (Err(VaultError::Storage(StorageError::VaultAlreadyExists)), Ok(())) => (&second, &first),

        _ => panic!("Expected exactly one successful creation"),
    };

    assert_eq!(winner.status(), PersistentVaultStatus::Unlocked);

    assert_eq!(loser.status(), PersistentVaultStatus::Uninitialized);

    assert!(loser.record().is_none());

    let persisted = read_record(winner.account_id()).await.unwrap();

    assert!(winner.record().unwrap() == &persisted);

    cleanup(winner.account_id()).await;
}

#[wasm_bindgen_test]
async fn cancelled_creation_requires_reinitialization() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    {
        let mut creation = std::pin::pin!(create_vault(&mut vault));

        let mut context = Context::from_waker(Waker::noop());

        assert!(creation.as_mut().poll(&mut context).is_pending());
    }

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());
    assert!(vault.vault_id().is_none());

    vault.initialize().await.unwrap();

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &persisted);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_unlocking_uninitialized_vault() {
    let mut vault = make_vault();

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(result, Err(VaultError::NotInitialized)));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);
}

#[wasm_bindgen_test]
async fn rejects_unlocking_empty_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(result, Err(VaultError::NotConfigured)));

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);
}

#[wasm_bindgen_test]
async fn unlocks_persisted_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    vault.unlock(PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn preserves_locked_state_after_failed_unlock() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    let original = vault.record().unwrap().clone();

    let result = vault.unlock(b"incorrect-passphrase").await;

    assert!(matches!(result, Err(VaultError::Crypto(_))));

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &original);

    vault.unlock(PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_unlocking_unlocked_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(result, Err(VaultError::AlreadyUnlocked)));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
fn locking_uninitialized_vault_is_harmless() {
    let mut vault = make_vault();

    vault.lock();
    vault.lock();

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);
}

#[wasm_bindgen_test]
async fn locking_empty_vault_is_harmless() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    vault.lock();
    vault.lock();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(vault.record().is_none());
}

#[wasm_bindgen_test]
async fn locks_vault_without_modifying_record() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    vault.lock();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &original);

    assert!(vault.storage.is_open());

    vault.lock();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn removes_locked_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    vault.remove_local_vault().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(vault.vault_id().is_none());
    assert!(vault.record().is_none());
    assert!(vault.storage.is_open());

    assert!(read_record(vault.account_id()).await.is_none());

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);
}

#[wasm_bindgen_test]
async fn rejects_removal_in_unavailable_states() {
    let mut vault = make_vault();

    assert!(matches!(
        vault.remove_local_vault().await,
        Err(VaultError::NotInitialized)
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    vault.initialize().await.unwrap();

    assert!(matches!(
        vault.remove_local_vault().await,
        Err(VaultError::NotConfigured)
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    assert!(matches!(
        vault.remove_local_vault().await,
        Err(VaultError::AlreadyUnlocked)
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert!(vault.record().unwrap() == &original);

    assert!(read_record(vault.account_id()).await == Some(original));

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_removal_from_stale_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    let original = vault.record().unwrap().clone();

    let peer = VaultStorage::new(DATABASE_NAME).unwrap();

    peer.open().await.unwrap();

    let updated = peer
        .update(
            vault.account_id(),
            original.vault_id(),
            original.generation_id(),
            original.revision(),
            original.master_envelope(),
            TIMESTAMP + 1,
        )
        .await
        .unwrap();

    assert!(matches!(
        vault.remove_local_vault().await,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());
    assert!(vault.vault_id().is_none());

    assert!(read_record(vault.account_id()).await == Some(updated));

    peer.close();

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn restores_resources_after_local_vault_removal() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let encrypted = vault
        .encrypt_resource(ResourceType::Chat, CONTENT)
        .await
        .unwrap();

    let envelope = ResourceEnvelope::from_json(&encrypted).unwrap();

    let resource_id = envelope.identity().resource_id;

    vault.lock();

    let backup = vault.export_backup().await.unwrap();

    vault.remove_local_vault().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(read_record(vault.account_id()).await.is_none());

    vault
        .import_backup(&backup, PASSPHRASE, TIMESTAMP + 1)
        .await
        .unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    let restored = vault.record().unwrap();

    assert_eq!(restored.vault_id(), original.vault_id());

    assert_ne!(restored.generation_id(), original.generation_id());

    assert_eq!(restored.revision(), 1);

    let decrypted = vault
        .decrypt_resource(ResourceType::Chat, resource_id, &encrypted)
        .await
        .unwrap();

    assert_eq!(decrypted.as_slice(), CONTENT);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
fn closing_uninitialized_vault_is_harmless() {
    let mut vault = make_vault();

    vault.close();
    vault.close();

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(!vault.storage.is_open());
}

#[wasm_bindgen_test]
async fn closes_and_reopens_empty_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    assert!(vault.storage.is_open());

    vault.close();

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(!vault.storage.is_open());

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(vault.storage.is_open());
}

#[wasm_bindgen_test]
async fn closes_and_recovers_configured_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    vault.close();

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());
    assert!(vault.vault_id().is_none());
    assert!(!vault.storage.is_open());

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &original);

    vault.unlock(PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn closes_locked_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    let original = vault.record().unwrap().clone();

    vault.close();
    vault.close();

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(!vault.storage.is_open());

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_unlocking_stale_revision() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    let original = vault.record().unwrap().clone();

    let peer = VaultStorage::new(DATABASE_NAME).unwrap();

    peer.open().await.unwrap();

    let updated = peer
        .update(
            vault.account_id(),
            original.vault_id(),
            original.generation_id(),
            original.revision(),
            original.master_envelope(),
            TIMESTAMP + 1,
        )
        .await
        .unwrap();

    assert_eq!(updated.revision(), original.revision() + 1);

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &updated);

    vault.unlock(PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    peer.close();

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_unlocking_removed_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    cleanup(vault.account_id()).await;

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);
}

#[wasm_bindgen_test]
async fn rejects_unlocking_replaced_generation() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    let original = vault.record().unwrap().clone();

    cleanup(vault.account_id()).await;

    let peer = VaultStorage::new(DATABASE_NAME).unwrap();

    peer.open().await.unwrap();

    let replacement = peer.create(&original).await.unwrap();

    assert_eq!(replacement.vault_id(), original.vault_id());

    assert_eq!(replacement.revision(), original.revision());

    assert_ne!(replacement.generation_id(), original.generation_id());

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());

    vault.initialize().await.unwrap();

    assert!(vault.record().unwrap() == &replacement);

    vault.unlock(PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    peer.close();

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn invalidates_state_when_storage_is_closed() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    vault.storage.close();

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::StorageNotOpen(_)))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);

    assert!(vault.record().is_none());

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    vault.unlock(PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn persists_passphrase_change() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    change_passphrase(&mut vault).await.unwrap();

    let updated = vault.record().unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert_eq!(updated.vault_id(), original.vault_id());
    assert_eq!(updated.generation_id(), original.generation_id());

    assert_eq!(updated.revision(), original.revision() + 1);

    assert_eq!(updated.created_at(), original.created_at());
    assert_eq!(updated.updated_at(), TIMESTAMP + 1);

    assert_ne!(updated.master_envelope(), original.master_envelope());

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(updated == &persisted);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn recovers_changed_passphrase_after_reopening() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    change_passphrase(&mut vault).await.unwrap();

    let updated = vault.record().unwrap().clone();

    vault.close();

    vault.initialize().await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &updated);

    let result = vault.unlock(PASSPHRASE).await;

    assert!(matches!(
        result,
        Err(VaultError::Crypto(CryptoError::DecryptionFailed))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    vault.unlock(NEW_PASSPHRASE).await.unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn preserves_resources_after_persistent_passphrase_change() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let resource = vault
        .encrypt_resource(ResourceType::Chat, CONTENT)
        .await
        .unwrap();

    let identity = ResourceEnvelope::from_json(&resource).unwrap().identity();

    change_passphrase(&mut vault).await.unwrap();

    let plaintext = vault
        .decrypt_resource(ResourceType::Chat, identity.resource_id, &resource)
        .await
        .unwrap();

    assert_eq!(plaintext, CONTENT);

    vault.close();

    vault.initialize().await.unwrap();

    vault.unlock(NEW_PASSPHRASE).await.unwrap();

    let plaintext = vault
        .decrypt_resource(ResourceType::Chat, identity.resource_id, &resource)
        .await
        .unwrap();

    assert_eq!(plaintext, CONTENT);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn preserves_state_after_failed_passphrase_change() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let result = vault
        .change_passphrase(
            b"incorrect-passphrase",
            NEW_PASSPHRASE,
            &KdfParameters::default(),
            TIMESTAMP + 1,
        )
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Crypto(CryptoError::DecryptionFailed))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_passphrase_change_with_invalid_timestamp() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let result = vault
        .change_passphrase(
            PASSPHRASE,
            NEW_PASSPHRASE,
            &KdfParameters::default(),
            MAX_SAFE_INTEGER + 1,
        )
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::InvalidArgument(_)))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_passphrase_change_with_empty_replacement() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let result = vault
        .change_passphrase(PASSPHRASE, b"", &KdfParameters::default(), TIMESTAMP + 1)
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Crypto(CryptoError::EmptyPassphrase))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_passphrase_change_in_unavailable_states() {
    let mut vault = make_vault();

    assert!(matches!(
        change_passphrase(&mut vault).await,
        Err(VaultError::NotInitialized)
    ));

    vault.initialize().await.unwrap();

    assert!(matches!(
        change_passphrase(&mut vault).await,
        Err(VaultError::NotConfigured)
    ));

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    assert!(matches!(
        change_passphrase(&mut vault).await,
        Err(VaultError::Locked)
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_passphrase_change_from_stale_vault() {
    let mut first = make_vault();

    first.initialize().await.unwrap();

    create_vault(&mut first).await.unwrap();

    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();

    second.initialize().await.unwrap();

    second.unlock(PASSPHRASE).await.unwrap();

    change_passphrase(&mut first).await.unwrap();

    let committed = first.record().unwrap().clone();

    let result = change_passphrase(&mut second).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));

    assert_eq!(second.status(), PersistentVaultStatus::Uninitialized);

    assert!(second.record().is_none());

    second.initialize().await.unwrap();

    assert!(second.record().unwrap() == &committed);

    second.unlock(NEW_PASSPHRASE).await.unwrap();

    cleanup(first.account_id()).await;
}

#[wasm_bindgen_test]
async fn exports_backup_from_configured_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let backup = vault.export_backup().await.unwrap();

    assert_eq!(backup, original.master_envelope());

    vault.lock();

    let locked_backup = vault.export_backup().await.unwrap();

    assert_eq!(locked_backup, backup);

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn restores_backup_with_new_generation() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let backup = vault.export_backup().await.unwrap();

    vault.close();

    cleanup(vault.account_id()).await;

    vault.initialize().await.unwrap();

    vault
        .import_backup(&backup, PASSPHRASE, TIMESTAMP + 1)
        .await
        .unwrap();

    let restored = vault.record().unwrap();

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    assert_eq!(restored.vault_id(), original.vault_id());

    assert_ne!(restored.generation_id(), original.generation_id());

    assert_eq!(restored.revision(), 1);

    assert_eq!(restored.created_at(), TIMESTAMP + 1);
    assert_eq!(restored.updated_at(), TIMESTAMP + 1);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(restored == &persisted);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn restores_resources_from_persistent_backup() {
    let mut original = make_vault();

    original.initialize().await.unwrap();

    create_vault(&mut original).await.unwrap();

    let resource = original
        .encrypt_resource(ResourceType::Note, CONTENT)
        .await
        .unwrap();

    let identity = ResourceEnvelope::from_json(&resource).unwrap().identity();

    let backup = original.export_backup().await.unwrap();

    let vault_id = original.vault_id();

    original.close();

    let mut restored = make_vault();

    restored.initialize().await.unwrap();

    restored
        .import_backup(&backup, PASSPHRASE, TIMESTAMP)
        .await
        .unwrap();

    assert_eq!(restored.vault_id(), vault_id);

    restored.close();

    restored.initialize().await.unwrap();

    restored.unlock(PASSPHRASE).await.unwrap();

    let plaintext = restored
        .decrypt_resource(ResourceType::Note, identity.resource_id, &resource)
        .await
        .unwrap();

    assert_eq!(plaintext, CONTENT);

    cleanup(original.account_id()).await;
    cleanup(restored.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_backup_with_incorrect_passphrase() {
    let mut original = make_vault();

    original.initialize().await.unwrap();

    create_vault(&mut original).await.unwrap();

    let backup = original.export_backup().await.unwrap();

    let mut restored = make_vault();

    restored.initialize().await.unwrap();

    let result = restored
        .import_backup(&backup, b"incorrect-passphrase", TIMESTAMP)
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Crypto(CryptoError::DecryptionFailed))
    ));

    assert_eq!(restored.status(), PersistentVaultStatus::Empty);

    assert!(restored.record().is_none());

    assert!(read_record(restored.account_id()).await.is_none());

    cleanup(original.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_invalid_persistent_backup() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    let result = vault
        .import_backup("invalid-json", PASSPHRASE, TIMESTAMP)
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Crypto(CryptoError::InvalidEnvelope))
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);

    assert!(read_record(vault.account_id()).await.is_none());
}

#[wasm_bindgen_test]
async fn rejects_backup_import_into_configured_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let backup = vault.export_backup().await.unwrap();

    let result = vault
        .import_backup(&backup, PASSPHRASE, TIMESTAMP + 1)
        .await;

    assert!(matches!(result, Err(VaultError::AlreadyConfigured)));

    assert_eq!(vault.status(), PersistentVaultStatus::Unlocked);

    vault.lock();

    let result = vault
        .import_backup(&backup, PASSPHRASE, TIMESTAMP + 1)
        .await;

    assert!(matches!(result, Err(VaultError::AlreadyConfigured)));

    assert_eq!(vault.status(), PersistentVaultStatus::Locked);

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_backup_import_from_stale_empty_state() {
    let mut first = make_vault();

    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();

    first.initialize().await.unwrap();
    second.initialize().await.unwrap();

    create_vault(&mut first).await.unwrap();

    let original = first.record().unwrap().clone();

    let backup = first.export_backup().await.unwrap();

    let result = second
        .import_backup(&backup, PASSPHRASE, TIMESTAMP + 1)
        .await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultAlreadyExists))
    ));

    assert_eq!(second.status(), PersistentVaultStatus::Uninitialized);

    assert!(second.record().is_none());

    second.initialize().await.unwrap();

    assert!(second.record().unwrap() == &original);

    cleanup(first.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_backup_operations_in_unavailable_states() {
    let mut vault = make_vault();

    assert!(matches!(
        vault.export_backup().await,
        Err(VaultError::NotInitialized)
    ));

    assert!(matches!(
        vault.import_backup("", PASSPHRASE, TIMESTAMP).await,
        Err(VaultError::NotInitialized)
    ));

    vault.initialize().await.unwrap();

    assert!(matches!(
        vault.export_backup().await,
        Err(VaultError::NotConfigured)
    ));

    assert_eq!(vault.status(), PersistentVaultStatus::Empty);
}

#[wasm_bindgen_test]
async fn updates_persistent_resource() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();

    let resource = vault
        .encrypt_resource(ResourceType::Note, CONTENT)
        .await
        .unwrap();

    let identity = ResourceEnvelope::from_json(&resource).unwrap().identity();

    let updated = vault
        .update_resource(
            ResourceType::Note,
            identity.resource_id,
            &resource,
            UPDATED_CONTENT,
        )
        .await
        .unwrap();

    let plaintext = vault
        .decrypt_resource(ResourceType::Note, identity.resource_id, &updated)
        .await
        .unwrap();

    assert_eq!(plaintext, UPDATED_CONTENT);

    assert_ne!(resource, updated);

    assert_eq!(
        ResourceEnvelope::from_json(&updated).unwrap().identity(),
        identity
    );

    assert!(vault.record().unwrap() == &original);

    let persisted = read_record(vault.account_id()).await.unwrap();

    assert!(persisted == original);

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_resource_operations_in_locked_vault() {
    let mut vault = make_vault();

    vault.initialize().await.unwrap();

    create_vault(&mut vault).await.unwrap();

    vault.lock();

    assert!(matches!(
        vault.encrypt_resource(ResourceType::Chat, CONTENT).await,
        Err(VaultError::Locked)
    ));

    assert!(matches!(
        vault
            .decrypt_resource(ResourceType::Chat, Uuid::nil(), "")
            .await,
        Err(VaultError::Locked)
    ));

    assert!(matches!(
        vault
            .update_resource(ResourceType::Chat, Uuid::nil(), "", CONTENT,)
            .await,
        Err(VaultError::Locked)
    ));

    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_resource_operation_after_peer_passphrase_change() {
    let mut first = make_vault();

    first.initialize().await.unwrap();

    create_vault(&mut first).await.unwrap();

    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();

    second.initialize().await.unwrap();

    second.unlock(PASSPHRASE).await.unwrap();

    change_passphrase(&mut first).await.unwrap();

    let result = second.encrypt_resource(ResourceType::Chat, CONTENT).await;

    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));

    assert_eq!(second.status(), PersistentVaultStatus::Uninitialized);

    assert!(second.record().is_none());

    second.initialize().await.unwrap();

    second.unlock(NEW_PASSPHRASE).await.unwrap();

    assert!(
        second
            .encrypt_resource(ResourceType::Chat, CONTENT)
            .await
            .is_ok()
    );

    cleanup(first.account_id()).await;
}

/// Wait for previously submitted verification reads to complete.
/// A readwrite transaction on the same store cannot overtake them.
async fn verification_barrier(record: &VaultRecord) {
    let storage = VaultStorage::new(DATABASE_NAME).unwrap();
    storage.open().await.unwrap();

    let result = storage
        .remove(
            &temporary_account_id(),
            record.vault_id(),
            record.generation_id(),
            record.revision(),
        )
        .await;

    assert!(matches!(result, Err(StorageError::VaultNotFound)));
    storage.close();
}

#[wasm_bindgen_test]
async fn concurrent_passphrase_changes_preserve_single_revision() {
    let mut first = make_vault();
    first.initialize().await.unwrap();
    create_vault(&mut first).await.unwrap();

    let original = first.record().unwrap().clone();
    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();
    second.initialize().await.unwrap();
    second.unlock(PASSPHRASE).await.unwrap();

    let alternative = b"alternative-persistent-vault-passphrase";
    let parameters = KdfParameters::default();

    let (first_result, second_result) = {
        let mut a = std::pin::pin!(change_passphrase(&mut first));
        let mut b = std::pin::pin!(second.change_passphrase(
            PASSPHRASE,
            alternative,
            &parameters,
            TIMESTAMP + 2,
        ));

        {
            let mut context = Context::from_waker(Waker::noop());
            assert!(a.as_mut().poll(&mut context).is_pending());
            assert!(b.as_mut().poll(&mut context).is_pending());
        }

        verification_barrier(&original).await;

        // Both verification reads precede either submitted update.
        {
            let mut context = Context::from_waker(Waker::noop());
            assert!(a.as_mut().poll(&mut context).is_pending());
            assert!(b.as_mut().poll(&mut context).is_pending());
        }

        (a.await, b.await)
    };

    let (winner, loser, passphrase, timestamp) = match (first_result, second_result) {
        (Ok(()), Err(VaultError::Storage(StorageError::VaultConflict))) => {
            (&first, &mut second, NEW_PASSPHRASE, TIMESTAMP + 1)
        }
        (Err(VaultError::Storage(StorageError::VaultConflict)), Ok(())) => {
            (&second, &mut first, alternative.as_slice(), TIMESTAMP + 2)
        }
        _ => panic!("Expected exactly one successful passphrase change"),
    };

    assert_eq!(winner.status(), PersistentVaultStatus::Unlocked);
    assert_eq!(loser.status(), PersistentVaultStatus::Uninitialized);
    assert!(loser.record().is_none());

    let committed = read_record(winner.account_id()).await.unwrap();
    assert!(winner.record().unwrap() == &committed);
    assert_eq!(committed.revision(), original.revision() + 1);
    assert_eq!(committed.vault_id(), original.vault_id());
    assert_eq!(committed.generation_id(), original.generation_id());
    assert_eq!(committed.updated_at(), timestamp);

    loser.initialize().await.unwrap();
    assert!(loser.record().unwrap() == &committed);
    loser.unlock(passphrase).await.unwrap();
    cleanup(winner.account_id()).await;
}

#[wasm_bindgen_test]
async fn cancelled_passphrase_change_requires_reinitialization() {
    let mut vault = make_vault();
    vault.initialize().await.unwrap();
    create_vault(&mut vault).await.unwrap();

    let original = vault.record().unwrap().clone();
    let resource = vault
        .encrypt_resource(ResourceType::Chat, CONTENT)
        .await
        .unwrap();
    let identity = ResourceEnvelope::from_json(&resource).unwrap().identity();

    {
        let mut change = std::pin::pin!(change_passphrase(&mut vault));
        {
            let mut context = Context::from_waker(Waker::noop());
            assert!(change.as_mut().poll(&mut context).is_pending());
        }
        verification_barrier(&original).await;
        let mut context = Context::from_waker(Waker::noop());
        assert!(change.as_mut().poll(&mut context).is_pending());
    }

    assert_eq!(vault.status(), PersistentVaultStatus::Uninitialized);
    assert!(vault.record().is_none());
    assert!(vault.vault_id().is_none());

    vault.initialize().await.unwrap();
    assert_eq!(vault.status(), PersistentVaultStatus::Locked);
    let committed = read_record(vault.account_id()).await.unwrap();
    assert!(vault.record().unwrap() == &committed);
    assert_eq!(committed.revision(), original.revision() + 1);
    assert_eq!(committed.vault_id(), original.vault_id());
    assert_eq!(committed.generation_id(), original.generation_id());
    assert_eq!(committed.updated_at(), TIMESTAMP + 1);

    vault.unlock(NEW_PASSPHRASE).await.unwrap();
    let plaintext = vault
        .decrypt_resource(ResourceType::Chat, identity.resource_id, &resource)
        .await
        .unwrap();
    assert_eq!(plaintext, CONTENT);
    cleanup(vault.account_id()).await;
}

#[wasm_bindgen_test]
async fn concurrent_backup_restoration_preserves_single_installation() {
    let mut source = make_vault();
    source.initialize().await.unwrap();
    create_vault(&mut source).await.unwrap();
    let original = source.record().unwrap().clone();
    let backup = source.export_backup().await.unwrap();

    let mut first = make_vault();
    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();
    first.initialize().await.unwrap();
    second.initialize().await.unwrap();

    let (first_result, second_result) = {
        let mut a = std::pin::pin!(first.import_backup(&backup, PASSPHRASE, TIMESTAMP + 1));
        let mut b = std::pin::pin!(second.import_backup(&backup, PASSPHRASE, TIMESTAMP + 2));
        {
            let mut context = Context::from_waker(Waker::noop());
            assert!(a.as_mut().poll(&mut context).is_pending());
            assert!(b.as_mut().poll(&mut context).is_pending());
        }
        (a.await, b.await)
    };

    let (winner, loser, timestamp) = match (first_result, second_result) {
        (Ok(()), Err(VaultError::Storage(StorageError::VaultAlreadyExists))) => {
            (&first, &mut second, TIMESTAMP + 1)
        }
        (Err(VaultError::Storage(StorageError::VaultAlreadyExists)), Ok(())) => {
            (&second, &mut first, TIMESTAMP + 2)
        }
        _ => panic!("Expected exactly one successful restoration"),
    };

    assert_eq!(winner.status(), PersistentVaultStatus::Unlocked);
    assert_eq!(loser.status(), PersistentVaultStatus::Uninitialized);
    assert!(loser.record().is_none());
    let committed = read_record(winner.account_id()).await.unwrap();
    assert!(winner.record().unwrap() == &committed);
    assert_eq!(committed.vault_id(), original.vault_id());
    assert_ne!(committed.generation_id(), original.generation_id());
    assert_eq!(committed.revision(), 1);
    assert_eq!(committed.created_at(), timestamp);

    loser.initialize().await.unwrap();
    assert_eq!(loser.status(), PersistentVaultStatus::Locked);
    assert!(loser.record().unwrap() == &committed);
    loser.unlock(PASSPHRASE).await.unwrap();
    cleanup(winner.account_id()).await;
    cleanup(source.account_id()).await;
}

#[wasm_bindgen_test]
async fn cancelled_backup_restoration_requires_reinitialization() {
    let mut source = make_vault();
    source.initialize().await.unwrap();
    create_vault(&mut source).await.unwrap();
    let original = source.record().unwrap().clone();
    let resource = source
        .encrypt_resource(ResourceType::Note, CONTENT)
        .await
        .unwrap();
    let identity = ResourceEnvelope::from_json(&resource).unwrap().identity();
    let backup = source.export_backup().await.unwrap();

    let mut restored = make_vault();
    restored.initialize().await.unwrap();
    {
        let mut restoration =
            std::pin::pin!(restored.import_backup(&backup, PASSPHRASE, TIMESTAMP + 1));
        let mut context = Context::from_waker(Waker::noop());
        assert!(restoration.as_mut().poll(&mut context).is_pending());
    }

    assert_eq!(restored.status(), PersistentVaultStatus::Uninitialized);
    assert!(restored.record().is_none());
    assert!(restored.vault_id().is_none());
    restored.initialize().await.unwrap();
    assert_eq!(restored.status(), PersistentVaultStatus::Locked);
    let committed = read_record(restored.account_id()).await.unwrap();
    assert!(restored.record().unwrap() == &committed);
    assert_eq!(committed.vault_id(), original.vault_id());
    assert_ne!(committed.generation_id(), original.generation_id());
    assert_eq!(committed.revision(), 1);
    assert_eq!(committed.created_at(), TIMESTAMP + 1);

    restored.unlock(PASSPHRASE).await.unwrap();
    let plaintext = restored
        .decrypt_resource(ResourceType::Note, identity.resource_id, &resource)
        .await
        .unwrap();
    assert_eq!(plaintext, CONTENT);
    cleanup(restored.account_id()).await;
    cleanup(source.account_id()).await;
}

#[wasm_bindgen_test]
async fn rejects_backup_export_from_stale_vault() {
    let mut first = make_vault();
    first.initialize().await.unwrap();
    create_vault(&mut first).await.unwrap();
    let original = first.export_backup().await.unwrap();
    let mut second = PersistentVault::new(first.account_id(), DATABASE_NAME).unwrap();
    second.initialize().await.unwrap();
    assert_eq!(second.status(), PersistentVaultStatus::Locked);

    change_passphrase(&mut first).await.unwrap();
    let committed = first.record().unwrap().clone();
    let result = second.export_backup().await;
    assert!(matches!(
        result,
        Err(VaultError::Storage(StorageError::VaultConflict))
    ));
    assert_eq!(second.status(), PersistentVaultStatus::Uninitialized);
    assert!(second.record().is_none());

    second.initialize().await.unwrap();
    assert_eq!(second.status(), PersistentVaultStatus::Locked);
    let backup = second.export_backup().await.unwrap();
    assert_eq!(backup, committed.master_envelope());
    assert_ne!(backup, original);
    cleanup(first.account_id()).await;
}
