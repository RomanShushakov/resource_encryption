//! Encrypted master key backup and recovery operations.

use crate::{
    context::VaultIdentity, envelope::MasterKeyEnvelope, error::CryptoResult,
    key_derivation::KdfParameters, key_manager::MasterKey,
};

/// Export an encrypted master key envelope.
///
/// No plaintext key material is included in the backup.
pub fn export_backup(envelope: &MasterKeyEnvelope) -> CryptoResult<String> {
    envelope.to_json()
}

/// Import and authenticate an encrypted master key backup.
///
/// The imported vault identity is authenticated during unlocking.
/// The caller must explicitly approve importing this vault.
pub fn import_backup(
    json: &str,
    passphrase: &[u8],
) -> CryptoResult<(MasterKeyEnvelope, MasterKey)> {
    let envelope = MasterKeyEnvelope::from_json(json)?;

    let identity = envelope.identity();

    let master_key = envelope.unlock(&identity, passphrase)?;

    Ok((envelope, master_key))
}

/// Protect the existing master key using a new passphrase.
///
/// The vault identity and master key remain unchanged.
/// A fresh salt and encryption nonce are generated.
pub fn change_passphrase(
    envelope: &MasterKeyEnvelope,
    expected_identity: &VaultIdentity,
    current_passphrase: &[u8],
    new_passphrase: &[u8],
    parameters: &KdfParameters,
) -> CryptoResult<MasterKeyEnvelope> {
    let master_key = envelope.unlock(expected_identity, current_passphrase)?;

    MasterKeyEnvelope::create(expected_identity, &master_key, new_passphrase, parameters)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        context::{ResourceIdentity, ResourceType},
        envelope::ResourceEnvelope,
        error::CryptoError,
    };

    const PASSPHRASE: &[u8] = b"original-passphrase";
    const NEW_PASSPHRASE: &[u8] = b"new-passphrase";
    const CONTENT: &[u8] = b"Confidential resource content";

    fn create_vault() -> CryptoResult<(VaultIdentity, MasterKey, MasterKeyEnvelope)> {
        let identity = VaultIdentity::generate()?;
        let master_key = MasterKey::generate()?;

        let envelope = MasterKeyEnvelope::create(
            &identity,
            &master_key,
            PASSPHRASE,
            &KdfParameters::default(),
        )?;

        Ok((identity, master_key, envelope))
    }

    #[test]
    fn exports_encrypted_backup() -> CryptoResult<()> {
        let (identity, _, envelope) = create_vault()?;

        let backup = export_backup(&envelope)?;

        let restored = MasterKeyEnvelope::from_json(&backup)?;

        assert_eq!(restored.identity(), identity);

        Ok(())
    }

    #[test]
    fn imports_encrypted_backup() -> CryptoResult<()> {
        let (identity, master_key, envelope) = create_vault()?;

        let backup = export_backup(&envelope)?;

        let (restored, restored_master) = import_backup(&backup, PASSPHRASE)?;

        assert_eq!(restored.identity(), identity);

        assert!(master_key.as_bytes() == restored_master.as_bytes());

        Ok(())
    }

    #[test]
    fn rejects_incorrect_backup_passphrase() -> CryptoResult<()> {
        let (_, _, envelope) = create_vault()?;

        let backup = export_backup(&envelope)?;

        assert!(matches!(
            import_backup(&backup, b"incorrect-passphrase"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_invalid_backup() {
        assert!(matches!(
            import_backup("invalid-json", PASSPHRASE),
            Err(CryptoError::InvalidEnvelope)
        ));
    }

    #[test]
    fn changes_passphrase() -> CryptoResult<()> {
        let (identity, master_key, envelope) = create_vault()?;

        let updated = change_passphrase(
            &envelope,
            &identity,
            PASSPHRASE,
            NEW_PASSPHRASE,
            &KdfParameters::default(),
        )?;

        let restored = updated.unlock(&identity, NEW_PASSPHRASE)?;

        assert_eq!(updated.identity(), identity);

        assert!(master_key.as_bytes() == restored.as_bytes());

        Ok(())
    }

    #[test]
    fn rejects_old_passphrase_after_change() -> CryptoResult<()> {
        let (identity, _, envelope) = create_vault()?;

        let updated = change_passphrase(
            &envelope,
            &identity,
            PASSPHRASE,
            NEW_PASSPHRASE,
            &KdfParameters::default(),
        )?;

        assert!(matches!(
            updated.unlock(&identity, PASSPHRASE),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_incorrect_current_passphrase() -> CryptoResult<()> {
        let (identity, _, envelope) = create_vault()?;

        assert!(matches!(
            change_passphrase(
                &envelope,
                &identity,
                b"incorrect-passphrase",
                NEW_PASSPHRASE,
                &KdfParameters::default(),
            ),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_empty_new_passphrase() -> CryptoResult<()> {
        let (identity, _, envelope) = create_vault()?;

        assert!(matches!(
            change_passphrase(
                &envelope,
                &identity,
                PASSPHRASE,
                b"",
                &KdfParameters::default(),
            ),
            Err(CryptoError::EmptyPassphrase)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unexpected_vault() -> CryptoResult<()> {
        let (_, _, envelope) = create_vault()?;

        let another = VaultIdentity::generate()?;

        assert!(matches!(
            change_passphrase(
                &envelope,
                &another,
                PASSPHRASE,
                NEW_PASSPHRASE,
                &KdfParameters::default(),
            ),
            Err(CryptoError::VaultIdentityMismatch)
        ));

        Ok(())
    }

    #[test]
    fn preserves_original_envelope() -> CryptoResult<()> {
        let (identity, master_key, envelope) = create_vault()?;

        let original_json = envelope.to_json()?;

        let _updated = change_passphrase(
            &envelope,
            &identity,
            PASSPHRASE,
            NEW_PASSPHRASE,
            &KdfParameters::default(),
        )?;

        assert_eq!(envelope.to_json()?, original_json);

        let restored = envelope.unlock(&identity, PASSPHRASE)?;

        assert!(master_key.as_bytes() == restored.as_bytes());

        Ok(())
    }

    #[test]
    fn changes_kdf_parameters() -> CryptoResult<()> {
        let (identity, master_key, envelope) = create_vault()?;

        let parameters = KdfParameters {
            time_cost: 4,
            ..KdfParameters::default()
        };

        let updated = change_passphrase(
            &envelope,
            &identity,
            PASSPHRASE,
            NEW_PASSPHRASE,
            &parameters,
        )?;

        let restored = updated.unlock(&identity, NEW_PASSPHRASE)?;

        assert!(master_key.as_bytes() == restored.as_bytes());

        let json: serde_json::Value =
            serde_json::from_str(&updated.to_json()?).expect("Invalid envelope JSON");

        assert_eq!(json["kdf"]["time_cost"], 4);

        Ok(())
    }

    #[test]
    fn generates_fresh_salt_and_nonce() -> CryptoResult<()> {
        let (identity, _, envelope) = create_vault()?;

        let updated = change_passphrase(
            &envelope,
            &identity,
            PASSPHRASE,
            PASSPHRASE,
            &KdfParameters::default(),
        )?;

        let original: serde_json::Value =
            serde_json::from_str(&envelope.to_json()?).expect("Invalid original envelope");

        let modified: serde_json::Value =
            serde_json::from_str(&updated.to_json()?).expect("Invalid updated envelope");

        assert_ne!(original["kdf"]["salt"], modified["kdf"]["salt"]);

        assert_ne!(
            original["wrapped_key"]["nonce"],
            modified["wrapped_key"]["nonce"],
        );

        Ok(())
    }

    #[test]
    fn restores_resources_after_backup_import() -> CryptoResult<()> {
        let (vault, master_key, envelope) = create_vault()?;

        let identity = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let resource = ResourceEnvelope::create(&master_key, &identity, CONTENT)?;

        let resource_json = resource.to_json()?;
        let backup = export_backup(&envelope)?;

        drop(master_key);
        drop(envelope);
        drop(resource);

        let (_, restored_master) = import_backup(&backup, PASSPHRASE)?;

        let restored_resource = ResourceEnvelope::from_json(&resource_json)?;

        assert_eq!(
            restored_resource.decrypt(&restored_master, &identity)?,
            CONTENT,
        );

        Ok(())
    }

    #[test]
    fn preserves_resources_after_passphrase_change() -> CryptoResult<()> {
        let (vault, master_key, envelope) = create_vault()?;

        let identity = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let resource = ResourceEnvelope::create(&master_key, &identity, CONTENT)?;

        let resource_json = resource.to_json()?;

        let updated = change_passphrase(
            &envelope,
            &vault,
            PASSPHRASE,
            NEW_PASSPHRASE,
            &KdfParameters::default(),
        )?;

        let backup = export_backup(&updated)?;

        drop(master_key);
        drop(envelope);
        drop(updated);
        drop(resource);

        let (_, restored_master) = import_backup(&backup, NEW_PASSPHRASE)?;

        let restored_resource = ResourceEnvelope::from_json(&resource_json)?;

        assert_eq!(
            restored_resource.decrypt(&restored_master, &identity)?,
            CONTENT,
        );

        Ok(())
    }
}
