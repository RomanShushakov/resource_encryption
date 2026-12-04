//! In-memory vault lifecycle and secret key ownership.
//!
//! The vault does not perform persistent storage operations.
//! Plaintext master keys remain owned by Rust.

use crypto_core::{
    backup,
    context::{ResourceIdentity, ResourceType, VaultIdentity},
    envelope::{MasterKeyEnvelope, ResourceEnvelope},
    key_derivation::KdfParameters,
    key_manager::MasterKey,
};

use uuid::Uuid;

use crate::error::{VaultError, VaultResult};

/// Public representation of the current vault status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    Empty,
    Locked,
    Unlocked,
}

/// Internal vault state.
///
/// Secret key material is present only in the unlocked state.
enum VaultState {
    Empty,

    Locked {
        envelope: MasterKeyEnvelope,
    },

    Unlocked {
        envelope: MasterKeyEnvelope,
        master_key: MasterKey,
    },
}

/// Owns the current encryption vault and its lifecycle.
pub struct Vault {
    state: VaultState,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Vault {
    /// Create an empty vault manager.
    pub fn new() -> Self {
        Self {
            state: VaultState::Empty,
        }
    }

    /// Return the current vault status.
    pub fn status(&self) -> VaultStatus {
        match &self.state {
            VaultState::Empty => VaultStatus::Empty,

            VaultState::Locked { .. } => VaultStatus::Locked,

            VaultState::Unlocked { .. } => VaultStatus::Unlocked,
        }
    }

    /// Return the configured vault identity.
    ///
    /// An empty vault has no associated identity.
    pub fn identity(&self) -> Option<VaultIdentity> {
        match &self.state {
            VaultState::Empty => None,

            VaultState::Locked { envelope } | VaultState::Unlocked { envelope, .. } => {
                Some(envelope.identity())
            }
        }
    }

    /// Create a new encryption vault.
    ///
    /// The returned JSON contains only the encrypted
    /// master key envelope.
    pub fn create(&mut self, passphrase: &[u8], parameters: &KdfParameters) -> VaultResult<String> {
        if self.status() != VaultStatus::Empty {
            return Err(VaultError::AlreadyConfigured);
        }

        let identity = VaultIdentity::generate()?;
        let master_key = MasterKey::generate()?;

        let envelope = MasterKeyEnvelope::create(&identity, &master_key, passphrase, parameters)?;

        let json = envelope.to_json()?;

        self.state = VaultState::Unlocked {
            envelope,
            master_key,
        };

        Ok(json)
    }

    /// Load an existing encrypted master key envelope.
    ///
    /// Loading performs structural validation only.
    /// Authentication occurs during unlocking.
    pub fn load(&mut self, json: &str) -> VaultResult<()> {
        if self.status() != VaultStatus::Empty {
            return Err(VaultError::AlreadyConfigured);
        }

        let envelope = MasterKeyEnvelope::from_json(json)?;

        self.state = VaultState::Locked { envelope };

        Ok(())
    }

    /// Unlock the configured vault.
    ///
    /// A failed authentication attempt leaves the
    /// original locked state unchanged.
    pub fn unlock(&mut self, passphrase: &[u8]) -> VaultResult<()> {
        let master_key = match &self.state {
            VaultState::Empty => {
                return Err(VaultError::NotConfigured);
            }

            VaultState::Unlocked { .. } => {
                return Err(VaultError::AlreadyUnlocked);
            }

            VaultState::Locked { envelope } => envelope.unlock(&envelope.identity(), passphrase)?,
        };

        let previous = std::mem::replace(&mut self.state, VaultState::Empty);

        match previous {
            VaultState::Locked { envelope } => {
                self.state = VaultState::Unlocked {
                    envelope,
                    master_key,
                };

                Ok(())
            }

            other => {
                self.state = other;

                Err(VaultError::NotConfigured)
            }
        }
    }

    /// Lock the vault and drop its plaintext master key.
    ///
    /// Locking an already locked vault is harmless.
    pub fn lock(&mut self) {
        let previous = std::mem::replace(&mut self.state, VaultState::Empty);

        self.state = match previous {
            VaultState::Unlocked {
                envelope,
                master_key,
            } => {
                drop(master_key);

                VaultState::Locked { envelope }
            }

            other => other,
        };
    }

    /// Clear the current in-memory vault configuration.
    ///
    /// This does not delete persistent envelopes or
    /// encrypted resources.
    pub fn reset(&mut self) {
        self.state = VaultState::Empty;
    }

    /// Return the encrypted master key envelope.
    ///
    /// Exporting does not require an unlocked vault.
    pub fn export_envelope(&self) -> VaultResult<String> {
        match &self.state {
            VaultState::Empty => Err(VaultError::NotConfigured),

            VaultState::Locked { envelope } | VaultState::Unlocked { envelope, .. } => {
                Ok(envelope.to_json()?)
            }
        }
    }

    /// Return the identity and master key of an unlocked vault.
    ///
    /// Secret key access remains private to the vault implementation.
    fn unlocked_context(&self) -> VaultResult<(VaultIdentity, &MasterKey)> {
        match &self.state {
            VaultState::Empty => Err(VaultError::NotConfigured),

            VaultState::Locked { .. } => Err(VaultError::Locked),

            VaultState::Unlocked {
                envelope,
                master_key,
            } => Ok((envelope.identity(), master_key)),
        }
    }

    /// Create an encrypted resource with a new resource identifier.
    ///
    /// A fresh resource key is generated by crypto_core.
    /// The returned JSON contains only the encrypted resource envelope.
    pub fn encrypt_resource(
        &self,
        resource_type: ResourceType,
        plaintext: &[u8],
    ) -> VaultResult<String> {
        let (vault_identity, master_key) = self.unlocked_context()?;

        let identity = ResourceIdentity::generate(&vault_identity, resource_type)?;

        let envelope = ResourceEnvelope::create(master_key, &identity, plaintext)?;

        Ok(envelope.to_json()?)
    }

    /// Decrypt a resource using an independently supplied identity.
    ///
    /// The expected vault identifier is obtained from the
    /// currently unlocked vault.
    pub fn decrypt_resource(
        &self,
        resource_type: ResourceType,
        resource_id: Uuid,
        json: &str,
    ) -> VaultResult<Vec<u8>> {
        let (vault_identity, master_key) = self.unlocked_context()?;

        let expected_identity = ResourceIdentity {
            vault_id: vault_identity.vault_id,
            resource_type,
            resource_id,
        };

        expected_identity.validate()?;

        let envelope = ResourceEnvelope::from_json(json)?;

        let plaintext = envelope.decrypt(master_key, &expected_identity)?;

        Ok(plaintext)
    }

    /// Update an existing encrypted resource.
    ///
    /// The original resource is authenticated before creating
    /// a new encrypted revision with a fresh resource key.
    pub fn update_resource(
        &self,
        resource_type: ResourceType,
        resource_id: Uuid,
        json: &str,
        plaintext: &[u8],
    ) -> VaultResult<String> {
        let (vault_identity, master_key) = self.unlocked_context()?;

        let expected_identity = ResourceIdentity {
            vault_id: vault_identity.vault_id,
            resource_type,
            resource_id,
        };

        expected_identity.validate()?;

        let envelope = ResourceEnvelope::from_json(json)?;

        let updated = envelope.update(master_key, &expected_identity, plaintext)?;

        Ok(updated.to_json()?)
    }

    /// Export an encrypted backup of the configured vault.
    ///
    /// The backup contains the encrypted master key envelope.
    /// Plaintext master key material is never exported.
    ///
    /// Exporting is permitted while the vault is locked.
    pub fn export_backup(&self) -> VaultResult<String> {
        match &self.state {
            VaultState::Empty => Err(VaultError::NotConfigured),

            VaultState::Locked { envelope } | VaultState::Unlocked { envelope, .. } => {
                Ok(backup::export_backup(envelope)?)
            }
        }
    }

    /// Authenticate and restore an encrypted vault backup.
    ///
    /// Importing is permitted only when no vault is configured.
    /// A successful import leaves the restored vault unlocked.
    ///
    /// Failed authentication does not modify the current state.
    pub fn import_backup(&mut self, json: &str, passphrase: &[u8]) -> VaultResult<()> {
        if self.status() != VaultStatus::Empty {
            return Err(VaultError::AlreadyConfigured);
        }

        let (envelope, master_key) = backup::import_backup(json, passphrase)?;

        self.state = VaultState::Unlocked {
            envelope,
            master_key,
        };

        Ok(())
    }

    /// Prepare a replacement master key envelope without
    /// modifying the current vault.
    ///
    /// The vault must be unlocked, and the current
    /// passphrase must be authenticated.
    pub(crate) fn prepare_passphrase_change(
        &self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
        parameters: &KdfParameters,
    ) -> VaultResult<MasterKeyEnvelope> {
        let envelope = match &self.state {
            VaultState::Empty => {
                return Err(VaultError::NotConfigured);
            }

            VaultState::Locked { .. } => {
                return Err(VaultError::Locked);
            }

            VaultState::Unlocked { envelope, .. } => envelope,
        };

        let identity = envelope.identity();

        Ok(backup::change_passphrase(
            envelope,
            &identity,
            current_passphrase,
            new_passphrase,
            parameters,
        )?)
    }

    /// Install a prepared replacement master key envelope.
    ///
    /// The caller must supply an envelope prepared from
    /// this unlocked vault.
    pub(crate) fn install_passphrase_change(&mut self, updated: MasterKeyEnvelope) {
        match &mut self.state {
            VaultState::Unlocked { envelope, .. } => {
                *envelope = updated;
            }

            _ => unreachable!("Passphrase replacement requires an unlocked vault"),
        }
    }

    /// Change the passphrase protecting the current master key.
    ///
    /// The existing master key and resource identities are
    /// preserved. Existing encrypted resources remain valid.
    ///
    /// Returns the updated encrypted master key envelope.
    ///
    /// The vault must be unlocked, and the current passphrase
    /// must be authenticated before changing it.
    pub fn change_passphrase(
        &mut self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
        parameters: &KdfParameters,
    ) -> VaultResult<String> {
        let updated =
            self.prepare_passphrase_change(current_passphrase, new_passphrase, parameters)?;

        let json = updated.to_json()?;

        self.install_passphrase_change(updated);

        Ok(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crypto_core::error::CryptoError;

    const PASSPHRASE: &[u8] = b"vault-test-passphrase";

    fn create_vault() -> VaultResult<(Vault, String)> {
        let mut vault = Vault::new();

        let envelope = vault.create(PASSPHRASE, &KdfParameters::default())?;

        Ok((vault, envelope))
    }

    #[test]
    fn starts_empty() {
        let vault = Vault::new();

        assert_eq!(vault.status(), VaultStatus::Empty);
        assert!(vault.identity().is_none());
    }

    #[test]
    fn creates_unlocked_vault() -> VaultResult<()> {
        let (vault, json) = create_vault()?;

        assert_eq!(vault.status(), VaultStatus::Unlocked);
        assert!(vault.identity().is_some());

        let envelope = MasterKeyEnvelope::from_json(&json)?;

        assert_eq!(vault.identity(), Some(envelope.identity()));

        Ok(())
    }

    #[test]
    fn rejects_creation_of_second_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        assert!(matches!(
            vault.create(PASSPHRASE, &KdfParameters::default()),
            Err(VaultError::AlreadyConfigured)
        ));

        Ok(())
    }

    #[test]
    fn rejects_empty_passphrase() {
        let mut vault = Vault::new();

        assert!(matches!(
            vault.create(b"", &KdfParameters::default()),
            Err(VaultError::Crypto(CryptoError::EmptyPassphrase))
        ));

        assert_eq!(vault.status(), VaultStatus::Empty);
    }

    #[test]
    fn loads_locked_vault() -> VaultResult<()> {
        let (original, json) = create_vault()?;

        let mut restored = Vault::new();

        restored.load(&json)?;

        assert_eq!(restored.status(), VaultStatus::Locked);
        assert_eq!(restored.identity(), original.identity());

        Ok(())
    }

    #[test]
    fn rejects_invalid_envelope() {
        let mut vault = Vault::new();

        assert!(vault.load("invalid-json").is_err());

        assert_eq!(vault.status(), VaultStatus::Empty);
    }

    #[test]
    fn rejects_replacing_configured_vault() -> VaultResult<()> {
        let (mut vault, json) = create_vault()?;

        assert!(matches!(
            vault.load(&json),
            Err(VaultError::AlreadyConfigured)
        ));

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        Ok(())
    }

    #[test]
    fn locks_unlocked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        let identity = vault.identity();

        vault.lock();

        assert_eq!(vault.status(), VaultStatus::Locked);
        assert_eq!(vault.identity(), identity);

        Ok(())
    }

    #[test]
    fn unlocks_locked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.lock();
        vault.unlock(PASSPHRASE)?;

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        Ok(())
    }

    #[test]
    fn preserves_state_after_failed_unlock() -> VaultResult<()> {
        let (mut vault, json) = create_vault()?;

        vault.lock();

        assert!(matches!(
            vault.unlock(b"incorrect-passphrase"),
            Err(VaultError::Crypto(CryptoError::DecryptionFailed))
        ));

        assert_eq!(vault.status(), VaultStatus::Locked);
        assert_eq!(vault.export_envelope()?, json);

        vault.unlock(PASSPHRASE)?;

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        Ok(())
    }

    #[test]
    fn rejects_unlocking_empty_vault() {
        let mut vault = Vault::new();

        assert!(matches!(
            vault.unlock(PASSPHRASE),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn rejects_unlocking_unlocked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        assert!(matches!(
            vault.unlock(PASSPHRASE),
            Err(VaultError::AlreadyUnlocked)
        ));

        Ok(())
    }

    #[test]
    fn locking_is_idempotent() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.lock();
        vault.lock();

        assert_eq!(vault.status(), VaultStatus::Locked);

        Ok(())
    }

    #[test]
    fn locking_empty_vault_is_harmless() {
        let mut vault = Vault::new();

        vault.lock();

        assert_eq!(vault.status(), VaultStatus::Empty);
    }

    #[test]
    fn resets_unlocked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.reset();

        assert_eq!(vault.status(), VaultStatus::Empty);
        assert!(vault.identity().is_none());

        Ok(())
    }

    #[test]
    fn resets_locked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.lock();
        vault.reset();

        assert_eq!(vault.status(), VaultStatus::Empty);

        Ok(())
    }

    #[test]
    fn exports_envelope_while_locked() -> VaultResult<()> {
        let (mut vault, json) = create_vault()?;

        vault.lock();

        assert_eq!(vault.export_envelope()?, json);

        Ok(())
    }

    #[test]
    fn rejects_exporting_empty_vault() {
        let vault = Vault::new();

        assert!(matches!(
            vault.export_envelope(),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn restores_vault_after_reset() -> VaultResult<()> {
        let (mut vault, json) = create_vault()?;

        let identity = vault.identity();

        vault.reset();

        vault.load(&json)?;
        vault.unlock(PASSPHRASE)?;

        assert_eq!(vault.status(), VaultStatus::Unlocked);
        assert_eq!(vault.identity(), identity);

        Ok(())
    }

    #[test]
    fn restores_vault_in_new_instance() -> VaultResult<()> {
        let (original, json) = create_vault()?;

        let identity = original.identity();

        drop(original);

        let mut restored = Vault::new();

        restored.load(&json)?;
        restored.unlock(PASSPHRASE)?;

        assert_eq!(restored.status(), VaultStatus::Unlocked);
        assert_eq!(restored.identity(), identity);

        Ok(())
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    use crypto_core::error::CryptoError;

    const PASSPHRASE: &[u8] = b"resource-test-passphrase";
    const CONTENT: &[u8] = b"Confidential resource content";
    const UPDATED_CONTENT: &[u8] = b"Updated confidential content";

    fn create_vault() -> VaultResult<(Vault, String)> {
        let mut vault = Vault::new();

        let envelope = vault.create(PASSPHRASE, &KdfParameters::default())?;

        Ok((vault, envelope))
    }

    fn create_resource(
        vault: &Vault,
        resource_type: ResourceType,
    ) -> VaultResult<(ResourceIdentity, String)> {
        let json = vault.encrypt_resource(resource_type, CONTENT)?;

        let envelope = ResourceEnvelope::from_json(&json)?;

        Ok((envelope.identity(), json))
    }

    #[test]
    fn encrypts_chat_resource() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        assert_eq!(identity.resource_type, ResourceType::Chat);

        assert!(!json.contains("Confidential resource content"));

        Ok(())
    }

    #[test]
    fn encrypts_note_resource() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, _) = create_resource(&vault, ResourceType::Note)?;

        assert_eq!(identity.resource_type, ResourceType::Note);

        Ok(())
    }

    #[test]
    fn encrypts_file_resource() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, _) = create_resource(&vault, ResourceType::File)?;

        assert_eq!(identity.resource_type, ResourceType::File);

        Ok(())
    }

    #[test]
    fn decrypts_resource() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        let plaintext = vault.decrypt_resource(ResourceType::Chat, identity.resource_id, &json)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn updates_resource() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        let updated = vault.update_resource(
            ResourceType::Chat,
            identity.resource_id,
            &json,
            UPDATED_CONTENT,
        )?;

        let plaintext =
            vault.decrypt_resource(ResourceType::Chat, identity.resource_id, &updated)?;

        assert_eq!(plaintext, UPDATED_CONTENT);
        assert_ne!(json, updated);

        let envelope = ResourceEnvelope::from_json(&updated)?;

        assert_eq!(envelope.identity(), identity);

        Ok(())
    }

    #[test]
    fn rejects_encryption_with_empty_vault() {
        let vault = Vault::new();

        assert!(matches!(
            vault.encrypt_resource(ResourceType::Chat, CONTENT),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn rejects_decryption_with_empty_vault() {
        let vault = Vault::new();

        assert!(matches!(
            vault.decrypt_resource(ResourceType::Chat, Uuid::nil(), ""),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn rejects_update_with_empty_vault() {
        let vault = Vault::new();

        assert!(matches!(
            vault.update_resource(ResourceType::Chat, Uuid::nil(), "", CONTENT),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn rejects_encryption_with_locked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.lock();

        assert!(matches!(
            vault.encrypt_resource(ResourceType::Chat, CONTENT),
            Err(VaultError::Locked)
        ));

        Ok(())
    }

    #[test]
    fn rejects_decryption_with_locked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        vault.lock();

        assert!(matches!(
            vault.decrypt_resource(ResourceType::Chat, identity.resource_id, &json),
            Err(VaultError::Locked)
        ));

        Ok(())
    }

    #[test]
    fn rejects_update_with_locked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        vault.lock();

        assert!(matches!(
            vault.update_resource(
                ResourceType::Chat,
                identity.resource_id,
                &json,
                UPDATED_CONTENT,
            ),
            Err(VaultError::Locked)
        ));

        Ok(())
    }

    #[test]
    fn rejects_incorrect_resource_type() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        assert!(matches!(
            vault.decrypt_resource(ResourceType::Note, identity.resource_id, &json),
            Err(VaultError::Crypto(CryptoError::ResourceIdentityMismatch))
        ));

        Ok(())
    }

    #[test]
    fn rejects_incorrect_resource_id() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (_, json) = create_resource(&vault, ResourceType::Chat)?;

        let (other_identity, _) = create_resource(&vault, ResourceType::Chat)?;

        assert!(matches!(
            vault.decrypt_resource(ResourceType::Chat, other_identity.resource_id, &json),
            Err(VaultError::Crypto(CryptoError::ResourceIdentityMismatch))
        ));

        Ok(())
    }

    #[test]
    fn rejects_resource_from_another_vault() -> VaultResult<()> {
        let (first, _) = create_vault()?;
        let (second, _) = create_vault()?;

        let (identity, json) = create_resource(&first, ResourceType::Chat)?;

        assert!(matches!(
            second.decrypt_resource(ResourceType::Chat, identity.resource_id, &json),
            Err(VaultError::Crypto(CryptoError::ResourceIdentityMismatch))
        ));

        Ok(())
    }

    #[test]
    fn rejects_update_with_incorrect_identity() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        assert!(matches!(
            vault.update_resource(
                ResourceType::Note,
                identity.resource_id,
                &json,
                UPDATED_CONTENT,
            ),
            Err(VaultError::Crypto(CryptoError::ResourceIdentityMismatch))
        ));

        Ok(())
    }

    #[test]
    fn decrypts_resource_after_unlocking() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        let (identity, json) = create_resource(&vault, ResourceType::Chat)?;

        vault.lock();
        vault.unlock(PASSPHRASE)?;

        let plaintext = vault.decrypt_resource(ResourceType::Chat, identity.resource_id, &json)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn restores_resource_in_new_vault_instance() -> VaultResult<()> {
        let (original, master_envelope) = create_vault()?;

        let (identity, resource_envelope) = create_resource(&original, ResourceType::Chat)?;

        drop(original);

        let mut restored = Vault::new();

        restored.load(&master_envelope)?;
        restored.unlock(PASSPHRASE)?;

        let plaintext = restored.decrypt_resource(
            ResourceType::Chat,
            identity.resource_id,
            &resource_envelope,
        )?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn supports_binary_resource_content() -> VaultResult<()> {
        let (vault, _) = create_vault()?;

        let content = [0x00, 0xff, 0x80, 0x01];

        let json = vault.encrypt_resource(ResourceType::File, &content)?;

        let identity = ResourceEnvelope::from_json(&json)?.identity();

        let plaintext = vault.decrypt_resource(ResourceType::File, identity.resource_id, &json)?;

        assert_eq!(plaintext, content);

        Ok(())
    }
}

#[cfg(test)]
mod backup_tests {
    use super::*;

    use crypto_core::error::CryptoError;

    const PASSPHRASE: &[u8] = b"original-vault-passphrase";

    const NEW_PASSPHRASE: &[u8] = b"updated-vault-passphrase";

    const CONTENT: &[u8] = b"Confidential resource content";

    fn create_vault() -> VaultResult<(Vault, String)> {
        let mut vault = Vault::new();

        let envelope = vault.create(PASSPHRASE, &KdfParameters::default())?;

        Ok((vault, envelope))
    }

    #[test]
    fn exports_backup_from_unlocked_vault() -> VaultResult<()> {
        let (vault, envelope) = create_vault()?;

        assert_eq!(vault.export_backup()?, envelope);

        Ok(())
    }

    #[test]
    fn exports_backup_from_locked_vault() -> VaultResult<()> {
        let (mut vault, envelope) = create_vault()?;

        vault.lock();

        assert_eq!(vault.export_backup()?, envelope);

        assert_eq!(vault.status(), VaultStatus::Locked);

        Ok(())
    }

    #[test]
    fn rejects_backup_export_from_empty_vault() {
        let vault = Vault::new();

        assert!(matches!(
            vault.export_backup(),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn imports_backup_into_empty_vault() -> VaultResult<()> {
        let (original, _) = create_vault()?;

        let identity = original.identity();
        let backup = original.export_backup()?;

        let mut restored = Vault::new();

        restored.import_backup(&backup, PASSPHRASE)?;

        assert_eq!(restored.status(), VaultStatus::Unlocked);

        assert_eq!(restored.identity(), identity);

        Ok(())
    }

    #[test]
    fn rejects_invalid_backup() {
        let mut vault = Vault::new();

        assert!(vault.import_backup("invalid-json", PASSPHRASE).is_err());

        assert_eq!(vault.status(), VaultStatus::Empty);
    }

    #[test]
    fn rejects_incorrect_backup_passphrase() -> VaultResult<()> {
        let (original, _) = create_vault()?;

        let backup = original.export_backup()?;

        let mut restored = Vault::new();

        assert!(matches!(
            restored.import_backup(&backup, b"incorrect-passphrase"),
            Err(VaultError::Crypto(CryptoError::DecryptionFailed))
        ));

        assert_eq!(restored.status(), VaultStatus::Empty);

        Ok(())
    }

    #[test]
    fn rejects_import_into_unlocked_vault() -> VaultResult<()> {
        let (mut vault, envelope) = create_vault()?;

        assert!(matches!(
            vault.import_backup(&envelope, PASSPHRASE),
            Err(VaultError::AlreadyConfigured)
        ));

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        assert_eq!(vault.export_envelope()?, envelope);

        Ok(())
    }

    #[test]
    fn rejects_import_into_locked_vault() -> VaultResult<()> {
        let (mut vault, envelope) = create_vault()?;

        vault.lock();

        assert!(matches!(
            vault.import_backup(&envelope, PASSPHRASE),
            Err(VaultError::AlreadyConfigured)
        ));

        assert_eq!(vault.status(), VaultStatus::Locked);

        assert_eq!(vault.export_envelope()?, envelope);

        Ok(())
    }

    #[test]
    fn restores_resources_after_backup_import() -> VaultResult<()> {
        let (original, _) = create_vault()?;

        let resource = original.encrypt_resource(ResourceType::Chat, CONTENT)?;

        let identity = ResourceEnvelope::from_json(&resource)?.identity();

        let backup = original.export_backup()?;

        drop(original);

        let mut restored = Vault::new();

        restored.import_backup(&backup, PASSPHRASE)?;

        let plaintext =
            restored.decrypt_resource(ResourceType::Chat, identity.resource_id, &resource)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn changes_passphrase() -> VaultResult<()> {
        let (mut vault, original) = create_vault()?;

        let identity = vault.identity();

        let updated =
            vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default())?;

        assert_ne!(original, updated);

        assert_eq!(vault.identity(), identity);

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        assert_eq!(vault.export_envelope()?, updated);

        Ok(())
    }

    #[test]
    fn unlocks_with_new_passphrase() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default())?;

        vault.lock();

        vault.unlock(NEW_PASSPHRASE)?;

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        Ok(())
    }

    #[test]
    fn rejects_old_passphrase_after_change() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default())?;

        vault.lock();

        assert!(matches!(
            vault.unlock(PASSPHRASE),
            Err(VaultError::Crypto(CryptoError::DecryptionFailed))
        ));

        assert_eq!(vault.status(), VaultStatus::Locked);

        Ok(())
    }

    #[test]
    fn preserves_resources_after_passphrase_change() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        let resource = vault.encrypt_resource(ResourceType::Note, CONTENT)?;

        let identity = ResourceEnvelope::from_json(&resource)?.identity();

        let updated =
            vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default())?;

        drop(vault);

        let mut restored = Vault::new();

        restored.import_backup(&updated, NEW_PASSPHRASE)?;

        let plaintext =
            restored.decrypt_resource(ResourceType::Note, identity.resource_id, &resource)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn preserves_envelope_after_failed_change() -> VaultResult<()> {
        let (mut vault, original) = create_vault()?;

        assert!(matches!(
            vault.change_passphrase(
                b"incorrect-passphrase",
                NEW_PASSPHRASE,
                &KdfParameters::default(),
            ),
            Err(VaultError::Crypto(CryptoError::DecryptionFailed))
        ));

        assert_eq!(vault.export_envelope()?, original);

        assert_eq!(vault.status(), VaultStatus::Unlocked);

        Ok(())
    }

    #[test]
    fn rejects_empty_new_passphrase() -> VaultResult<()> {
        let (mut vault, original) = create_vault()?;

        assert!(matches!(
            vault.change_passphrase(PASSPHRASE, b"", &KdfParameters::default()),
            Err(VaultError::Crypto(CryptoError::EmptyPassphrase))
        ));

        assert_eq!(vault.export_envelope()?, original);

        Ok(())
    }

    #[test]
    fn rejects_passphrase_change_in_empty_vault() {
        let mut vault = Vault::new();

        assert!(matches!(
            vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default()),
            Err(VaultError::NotConfigured)
        ));
    }

    #[test]
    fn rejects_passphrase_change_in_locked_vault() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        vault.lock();

        assert!(matches!(
            vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default()),
            Err(VaultError::Locked)
        ));

        Ok(())
    }

    #[test]
    fn previous_backup_remains_recoverable() -> VaultResult<()> {
        let (mut vault, _) = create_vault()?;

        let original_backup = vault.export_backup()?;

        let identity = vault.identity();

        vault.change_passphrase(PASSPHRASE, NEW_PASSPHRASE, &KdfParameters::default())?;

        let mut restored = Vault::new();

        restored.import_backup(&original_backup, PASSPHRASE)?;

        assert_eq!(restored.identity(), identity);

        assert_eq!(restored.status(), VaultStatus::Unlocked);

        Ok(())
    }
}
