//! Persistent vault lifecycle orchestration.
//!
//! Coordinates in-memory cryptographic state with transactional
//! vault persistence. Plaintext master keys remain owned by Vault
//! and are never passed to the storage layer.

use crypto_core::{context::ResourceType, key_derivation::KdfParameters};
use crypto_storage::{
    VaultStorage, error::StorageError, record::VaultRecord, schema::validate_account_id,
};

use uuid::Uuid;

use crate::{
    error::{VaultError, VaultResult},
    vault::{Vault, VaultStatus},
};

/// Public representation of the persistent vault lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistentVaultStatus {
    Uninitialized,
    Empty,
    Locked,
    Unlocked,
}

/// Internal persistent vault state.
///
/// A configured vault owns both its cryptographic state
/// and the corresponding committed record snapshot.
enum PersistentState {
    Uninitialized,

    Empty,

    Configured {
        vault: Box<Vault>,
        record: VaultRecord,
    },
}

/// Owns the persistent lifecycle of an account-scoped vault.
pub struct PersistentVault {
    account_id: String,
    storage: VaultStorage,
    state: PersistentState,
}

impl PersistentVault {
    /// Construct an uninitialized persistent vault.
    ///
    /// Construction validates the account and database identifiers
    /// without opening the underlying database.
    pub fn new(account_id: &str, database_name: &str) -> VaultResult<Self> {
        validate_account_id(account_id)?;

        let storage = VaultStorage::new(database_name)?;

        Ok(Self {
            account_id: account_id.to_owned(),
            storage,
            state: PersistentState::Uninitialized,
        })
    }

    /// Return the immutable application account identifier.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Return the configured database name.
    pub fn database_name(&self) -> &str {
        self.storage.database_name()
    }

    /// Return the current persistent lifecycle status.
    pub fn status(&self) -> PersistentVaultStatus {
        match &self.state {
            PersistentState::Uninitialized => PersistentVaultStatus::Uninitialized,

            PersistentState::Empty => PersistentVaultStatus::Empty,

            PersistentState::Configured { vault, .. } => match vault.status() {
                VaultStatus::Empty => {
                    unreachable!("Configured persistent vault is empty")
                }

                VaultStatus::Locked => PersistentVaultStatus::Locked,

                VaultStatus::Unlocked => PersistentVaultStatus::Unlocked,
            },
        }
    }

    /// Return the configured cryptographic vault identity.
    pub fn vault_id(&self) -> Option<Uuid> {
        match &self.state {
            PersistentState::Configured { record, .. } => Some(record.vault_id()),

            _ => None,
        }
    }

    /// Return the committed persistent record snapshot.
    ///
    /// The record contains only encrypted key material
    /// and local persistence metadata.
    pub fn record(&self) -> Option<&VaultRecord> {
        match &self.state {
            PersistentState::Configured { record, .. } => Some(record),

            _ => None,
        }
    }

    /// Initialize or reload the persistent vault.
    ///
    /// Any previous in-memory configuration is discarded.
    /// Existing persistent records are loaded in the locked state.
    ///
    /// Failed or interrupted initialization leaves the vault
    /// uninitialized.
    pub async fn initialize(&mut self) -> VaultResult<()> {
        self.state = PersistentState::Uninitialized;

        self.storage.open().await?;

        let record = self.storage.get(&self.account_id).await?;

        self.state = match record {
            None => PersistentState::Empty,

            Some(record) => {
                let mut vault = Vault::new();

                vault.load(record.master_envelope())?;

                PersistentState::Configured {
                    vault: Box::new(vault),
                    record,
                }
            }
        };

        Ok(())
    }

    /// Create and persist a new encryption vault.
    ///
    /// Creation is permitted only from the initialized empty state.
    /// The candidate vault becomes active only after successful
    /// persistent transaction completion.
    ///
    /// Failed or interrupted persistence requires reinitialization
    /// before another creation attempt.
    pub async fn create(
        &mut self,
        passphrase: &[u8],
        parameters: &KdfParameters,
        timestamp: u64,
    ) -> VaultResult<()> {
        match &self.state {
            PersistentState::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentState::Configured { .. } => {
                return Err(VaultError::AlreadyConfigured);
            }

            PersistentState::Empty => {}
        }

        if !self.storage.is_open() {
            self.state = PersistentState::Uninitialized;

            return Err(
                StorageError::StorageNotOpen("Persistent vault storage is not open").into(),
            );
        }

        let mut candidate = Vault::new();

        let envelope = candidate.create(passphrase, parameters)?;

        let identity = candidate.identity().ok_or(VaultError::NotConfigured)?;

        let proposed =
            VaultRecord::create(&self.account_id, identity.vault_id, &envelope, timestamp)?;

        // A submitted transaction may complete even when its
        // awaiting future is cancelled. Invalidate the local
        // state before starting persistent creation.
        self.state = PersistentState::Uninitialized;

        let record = self.storage.create(&proposed).await?;

        self.state = PersistentState::Configured {
            vault: Box::new(candidate),
            record,
        };

        Ok(())
    }

    /// Verify that the configured vault still corresponds
    /// to the current committed persistent record.
    ///
    /// Missing or modified records invalidate the local
    /// configuration and require reinitialization.
    async fn verify_current_record(&mut self) -> VaultResult<()> {
        let expected = match &self.state {
            PersistentState::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentState::Empty => {
                return Err(VaultError::NotConfigured);
            }

            PersistentState::Configured { record, .. } => record,
        };

        let current = self.storage.get(&self.account_id).await;

        match current {
            Ok(Some(record)) if &record == expected => Ok(()),

            Ok(_) => {
                self.state = PersistentState::Uninitialized;

                Err(StorageError::VaultConflict.into())
            }

            Err(error) => {
                self.state = PersistentState::Uninitialized;

                Err(error.into())
            }
        }
    }

    /// Authenticate and unlock the configured persistent vault.
    ///
    /// The committed record is verified before authentication.
    /// Failed authentication preserves the locked state.
    /// Stale persistent state requires reinitialization.
    pub async fn unlock(&mut self, passphrase: &[u8]) -> VaultResult<()> {
        match self.status() {
            PersistentVaultStatus::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentVaultStatus::Empty => {
                return Err(VaultError::NotConfigured);
            }

            PersistentVaultStatus::Unlocked => {
                return Err(VaultError::AlreadyUnlocked);
            }

            PersistentVaultStatus::Locked => {}
        }

        self.verify_current_record().await?;

        match &mut self.state {
            PersistentState::Configured { vault, .. } => vault.unlock(passphrase),

            _ => Err(VaultError::NotConfigured),
        }
    }

    /// Change the passphrase protecting the persistent master key.
    ///
    /// Preparation does not modify the active cryptographic state.
    /// The replacement becomes active only after successful
    /// persistent transaction completion.
    ///
    /// Failed or interrupted persistence requires reinitialization.
    pub async fn change_passphrase(
        &mut self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
        parameters: &KdfParameters,
        timestamp: u64,
    ) -> VaultResult<()> {
        match self.status() {
            PersistentVaultStatus::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentVaultStatus::Empty => {
                return Err(VaultError::NotConfigured);
            }

            PersistentVaultStatus::Locked => {
                return Err(VaultError::Locked);
            }

            PersistentVaultStatus::Unlocked => {}
        }

        self.verify_current_record().await?;

        let (updated, envelope) = match &self.state {
            PersistentState::Configured { vault, record } => {
                let updated = vault.prepare_passphrase_change(
                    current_passphrase,
                    new_passphrase,
                    parameters,
                )?;

                let envelope = updated.to_json()?;

                // Validate the proposed revision before moving
                // the active vault into the pending operation.
                record.revise(&envelope, timestamp)?;

                (updated, envelope)
            }

            _ => unreachable!("Verified persistent vault is not configured"),
        };

        // Move the existing cryptographic state into the pending
        // operation. Cancellation must not leave an outdated
        // configuration active.
        let previous = std::mem::replace(&mut self.state, PersistentState::Uninitialized);

        let PersistentState::Configured { mut vault, record } = previous else {
            unreachable!("Prepared persistent vault is not configured");
        };

        let committed = self
            .storage
            .update(
                &self.account_id,
                record.vault_id(),
                record.generation_id(),
                record.revision(),
                &envelope,
                timestamp,
            )
            .await?;

        vault.install_passphrase_change(updated);

        self.state = PersistentState::Configured {
            vault,
            record: committed,
        };

        Ok(())
    }

    /// Lock the configured vault and release its plaintext master key.
    ///
    /// Locking does not modify persistent records or close storage.
    /// Repeated locking is harmless.
    pub fn lock(&mut self) {
        if let PersistentState::Configured { vault, .. } = &mut self.state {
            vault.lock();
        }
    }

    /// Remove the current locked vault from local persistent storage.
    ///
    /// Removal does not require the vault passphrase.
    /// Only the expected account, vault, generation and revision
    /// may be removed.
    ///
    /// Failed or interrupted persistence requires reinitialization.
    /// Successful removal leaves the persistent vault empty.
    pub async fn remove_local_vault(&mut self) -> VaultResult<()> {
        match self.status() {
            PersistentVaultStatus::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentVaultStatus::Empty => {
                return Err(VaultError::NotConfigured);
            }

            PersistentVaultStatus::Unlocked => {
                return Err(VaultError::AlreadyUnlocked);
            }

            PersistentVaultStatus::Locked => {}
        }

        self.verify_current_record().await?;

        // Invalidate the local configuration before submitting
        // the persistent removal transaction.
        let previous = std::mem::replace(&mut self.state, PersistentState::Uninitialized);

        let PersistentState::Configured { record, .. } = previous else {
            unreachable!("Verified persistent vault is not configured");
        };

        self.storage
            .remove(
                &self.account_id,
                record.vault_id(),
                record.generation_id(),
                record.revision(),
            )
            .await?;

        self.state = PersistentState::Empty;

        Ok(())
    }

    /// Release the current vault configuration and close storage.
    ///
    /// Persistent records remain unchanged.
    /// Reinitialization is required before further vault operations.
    pub fn close(&mut self) {
        self.state = PersistentState::Uninitialized;

        self.storage.close();
    }

    /// Export the encrypted backup of the current committed vault.
    ///
    /// Exporting is permitted while locked or unlocked.
    /// Stale persistent records require reinitialization.
    pub async fn export_backup(&mut self) -> VaultResult<String> {
        self.verify_current_record().await?;

        match &self.state {
            PersistentState::Configured { vault, .. } => vault.export_backup(),

            _ => unreachable!("Verified persistent vault is not configured"),
        }
    }

    /// Authenticate and restore an encrypted vault backup.
    ///
    /// Restoration is permitted only from the initialized
    /// empty state.
    ///
    /// The restored cryptographic identity is preserved,
    /// while persistence creates a new local generation.
    ///
    /// Failed or interrupted persistence requires reinitialization.
    pub async fn import_backup(
        &mut self,
        json: &str,
        passphrase: &[u8],
        timestamp: u64,
    ) -> VaultResult<()> {
        match &self.state {
            PersistentState::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentState::Configured { .. } => {
                return Err(VaultError::AlreadyConfigured);
            }

            PersistentState::Empty => {}
        }

        if !self.storage.is_open() {
            self.state = PersistentState::Uninitialized;

            return Err(
                StorageError::StorageNotOpen("Persistent vault storage is not open").into(),
            );
        }

        let mut candidate = Box::new(Vault::new());

        candidate.import_backup(json, passphrase)?;

        let identity = candidate.identity().ok_or(VaultError::NotConfigured)?;

        let envelope = candidate.export_envelope()?;

        let proposed =
            VaultRecord::create(&self.account_id, identity.vault_id, &envelope, timestamp)?;

        self.state = PersistentState::Uninitialized;

        let record = self.storage.create(&proposed).await?;

        self.state = PersistentState::Configured {
            vault: candidate,
            record,
        };

        Ok(())
    }

    /// Return the verified unlocked cryptographic vault.
    ///
    /// Persistent state is checked before each resource operation.
    async fn unlocked_vault(&mut self) -> VaultResult<&Vault> {
        match self.status() {
            PersistentVaultStatus::Uninitialized => {
                return Err(VaultError::NotInitialized);
            }

            PersistentVaultStatus::Empty => {
                return Err(VaultError::NotConfigured);
            }

            PersistentVaultStatus::Locked => {
                return Err(VaultError::Locked);
            }

            PersistentVaultStatus::Unlocked => {}
        }

        self.verify_current_record().await?;

        match &self.state {
            PersistentState::Configured { vault, .. } => Ok(vault.as_ref()),

            _ => unreachable!("Verified persistent vault is not configured"),
        }
    }

    /// Encrypt a new resource using the verified persistent vault.
    pub async fn encrypt_resource(
        &mut self,
        resource_type: ResourceType,
        plaintext: &[u8],
    ) -> VaultResult<String> {
        self.unlocked_vault()
            .await?
            .encrypt_resource(resource_type, plaintext)
    }

    /// Decrypt a resource using the verified persistent vault.
    pub async fn decrypt_resource(
        &mut self,
        resource_type: ResourceType,
        resource_id: Uuid,
        json: &str,
    ) -> VaultResult<Vec<u8>> {
        self.unlocked_vault()
            .await?
            .decrypt_resource(resource_type, resource_id, json)
    }

    /// Update an existing encrypted resource.
    pub async fn update_resource(
        &mut self,
        resource_type: ResourceType,
        resource_id: Uuid,
        json: &str,
        plaintext: &[u8],
    ) -> VaultResult<String> {
        self.unlocked_vault()
            .await?
            .update_resource(resource_type, resource_id, json, plaintext)
    }
}

#[cfg(test)]
#[path = "persistent_vault_tests.rs"]
mod tests;
