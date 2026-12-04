//! Authenticated wrapping and restoration of secret keys.

use zeroize::Zeroizing;

use crate::{
    cipher::{EncryptedData, KEY_SIZE, TAG_SIZE, decrypt, encrypt},
    error::{CryptoError, CryptoResult},
    key_derivation::KeyEncryptionKey,
    key_manager::{MasterKey, ResourceKey},
};

const MASTER_KEY_DOMAIN: &[u8] = b"resource-encryption:v1:master-key";

const RESOURCE_KEY_DOMAIN: &[u8] = b"resource-encryption:v1:resource-key";

const MAX_CONTEXT_SIZE: usize = 4096;

/// Encrypted representation of a master key.
pub struct WrappedMasterKey {
    pub encrypted: EncryptedData,
}

/// Encrypted representation of a resource key.
pub struct WrappedResourceKey {
    pub encrypted: EncryptedData,
}

/// Construct domain-separated authenticated associated data.
fn wrapping_aad(domain: &[u8], context: &[u8]) -> CryptoResult<Vec<u8>> {
    if context.is_empty() || context.len() > MAX_CONTEXT_SIZE {
        return Err(CryptoError::InvalidWrappingContext);
    }

    let mut aad = Vec::with_capacity(domain.len() + 1 + context.len());

    aad.extend_from_slice(domain);
    aad.push(0);
    aad.extend_from_slice(context);

    Ok(aad)
}

/// Encrypt a master key using a passphrase-derived key.
pub fn wrap_master_key(
    kek: &KeyEncryptionKey,
    master_key: &MasterKey,
    context: &[u8],
) -> CryptoResult<WrappedMasterKey> {
    let aad = wrapping_aad(MASTER_KEY_DOMAIN, context)?;

    let encrypted = encrypt(kek.as_bytes(), master_key.as_bytes(), &aad)?;

    Ok(WrappedMasterKey { encrypted })
}

/// Restore a master key using a passphrase-derived key.
pub fn unwrap_master_key(
    kek: &KeyEncryptionKey,
    wrapped: &WrappedMasterKey,
    context: &[u8],
) -> CryptoResult<MasterKey> {
    let aad = wrapping_aad(MASTER_KEY_DOMAIN, context)?;

    if wrapped.encrypted.ciphertext.len() != KEY_SIZE + TAG_SIZE {
        return Err(CryptoError::InvalidKeyLength);
    }

    let plaintext = Zeroizing::new(decrypt(kek.as_bytes(), &wrapped.encrypted, &aad)?);

    let bytes: &[u8; KEY_SIZE] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;

    Ok(MasterKey::from_bytes(bytes))
}

/// Encrypt a resource key using the master key.
pub fn wrap_resource_key(
    master_key: &MasterKey,
    resource_key: &ResourceKey,
    context: &[u8],
) -> CryptoResult<WrappedResourceKey> {
    let aad = wrapping_aad(RESOURCE_KEY_DOMAIN, context)?;

    let encrypted = encrypt(master_key.as_bytes(), resource_key.as_bytes(), &aad)?;

    Ok(WrappedResourceKey { encrypted })
}

/// Restore a resource key using the master key.
pub fn unwrap_resource_key(
    master_key: &MasterKey,
    wrapped: &WrappedResourceKey,
    context: &[u8],
) -> CryptoResult<ResourceKey> {
    let aad = wrapping_aad(RESOURCE_KEY_DOMAIN, context)?;

    if wrapped.encrypted.ciphertext.len() != KEY_SIZE + TAG_SIZE {
        return Err(CryptoError::InvalidKeyLength);
    }

    let plaintext = Zeroizing::new(decrypt(master_key.as_bytes(), &wrapped.encrypted, &aad)?);

    let bytes: &[u8; KEY_SIZE] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;

    Ok(ResourceKey::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_derivation::{KdfParameters, derive_key, generate_salt};

    const VAULT_CONTEXT: &[u8] = b"vault:test-vault";
    const RESOURCE_CONTEXT: &[u8] = b"chat:test-resource";

    fn generate_kek() -> CryptoResult<KeyEncryptionKey> {
        derive_key(
            b"test-passphrase",
            &generate_salt()?,
            &KdfParameters::default(),
        )
    }

    #[test]
    fn wraps_and_unwraps_master_key() -> CryptoResult<()> {
        let kek = generate_kek()?;
        let original = MasterKey::generate()?;

        let wrapped = wrap_master_key(&kek, &original, VAULT_CONTEXT)?;

        let restored = unwrap_master_key(&kek, &wrapped, VAULT_CONTEXT)?;

        assert!(original.as_bytes() == restored.as_bytes());

        Ok(())
    }

    #[test]
    fn wraps_and_unwraps_resource_key() -> CryptoResult<()> {
        let master = MasterKey::generate()?;
        let original = ResourceKey::generate()?;

        let wrapped = wrap_resource_key(&master, &original, RESOURCE_CONTEXT)?;

        let restored = unwrap_resource_key(&master, &wrapped, RESOURCE_CONTEXT)?;

        assert!(original.as_bytes() == restored.as_bytes());

        Ok(())
    }

    #[test]
    fn rejects_incorrect_passphrase() -> CryptoResult<()> {
        let salt = generate_salt()?;
        let parameters = KdfParameters::default();

        let correct = derive_key(b"correct-passphrase", &salt, &parameters)?;

        let incorrect = derive_key(b"incorrect-passphrase", &salt, &parameters)?;

        let master = MasterKey::generate()?;

        let wrapped = wrap_master_key(&correct, &master, VAULT_CONTEXT)?;

        assert!(matches!(
            unwrap_master_key(&incorrect, &wrapped, VAULT_CONTEXT),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_incorrect_master_key() -> CryptoResult<()> {
        let correct = MasterKey::generate()?;
        let incorrect = MasterKey::generate()?;
        let resource = ResourceKey::generate()?;

        let wrapped = wrap_resource_key(&correct, &resource, RESOURCE_CONTEXT)?;

        assert!(matches!(
            unwrap_resource_key(&incorrect, &wrapped, RESOURCE_CONTEXT),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_incorrect_resource_context() -> CryptoResult<()> {
        let master = MasterKey::generate()?;
        let resource = ResourceKey::generate()?;

        let wrapped = wrap_resource_key(&master, &resource, RESOURCE_CONTEXT)?;

        assert!(matches!(
            unwrap_resource_key(&master, &wrapped, b"chat:another-resource"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_wrapped_key() -> CryptoResult<()> {
        let master = MasterKey::generate()?;
        let resource = ResourceKey::generate()?;

        let mut wrapped = wrap_resource_key(&master, &resource, RESOURCE_CONTEXT)?;

        wrapped.encrypted.ciphertext[0] ^= 1;

        assert!(matches!(
            unwrap_resource_key(&master, &wrapped, RESOURCE_CONTEXT),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_invalid_wrapped_key_length() -> CryptoResult<()> {
        let master = MasterKey::generate()?;
        let resource = ResourceKey::generate()?;

        let mut wrapped = wrap_resource_key(&master, &resource, RESOURCE_CONTEXT)?;

        wrapped.encrypted.ciphertext.pop();

        assert!(matches!(
            unwrap_resource_key(&master, &wrapped, RESOURCE_CONTEXT),
            Err(CryptoError::InvalidKeyLength)
        ));

        Ok(())
    }

    #[test]
    fn rejects_invalid_context() -> CryptoResult<()> {
        let master = MasterKey::generate()?;
        let resource = ResourceKey::generate()?;

        let oversized = vec![0u8; MAX_CONTEXT_SIZE + 1];

        for context in [&[][..], oversized.as_slice()] {
            assert!(matches!(
                wrap_resource_key(&master, &resource, context),
                Err(CryptoError::InvalidWrappingContext)
            ));
        }

        Ok(())
    }

    #[test]
    fn separates_wrapping_domains() -> CryptoResult<()> {
        let key = Zeroizing::new(crate::random::random_bytes::<KEY_SIZE>()?);

        let master_aad = wrapping_aad(MASTER_KEY_DOMAIN, VAULT_CONTEXT)?;

        let resource_aad = wrapping_aad(RESOURCE_KEY_DOMAIN, VAULT_CONTEXT)?;

        let encrypted = encrypt(&key, b"test-key-material", &master_aad)?;

        assert!(matches!(
            decrypt(&key, &encrypted, &resource_aad),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn restores_complete_key_hierarchy() -> CryptoResult<()> {
        let salt = generate_salt()?;
        let parameters = KdfParameters::default();
        let passphrase = b"test-passphrase";

        let (wrapped_master, wrapped_resource, encrypted) = {
            let kek = derive_key(passphrase, &salt, &parameters)?;

            let master = MasterKey::generate()?;
            let resource = ResourceKey::generate()?;

            let wrapped_master = wrap_master_key(&kek, &master, VAULT_CONTEXT)?;

            let wrapped_resource = wrap_resource_key(&master, &resource, RESOURCE_CONTEXT)?;

            let encrypted = resource.encrypt(b"Confidential chat history", RESOURCE_CONTEXT)?;

            (wrapped_master, wrapped_resource, encrypted)
        };

        // Original secret key objects have been dropped.

        let restored_kek = derive_key(passphrase, &salt, &parameters)?;

        let restored_master = unwrap_master_key(&restored_kek, &wrapped_master, VAULT_CONTEXT)?;

        let restored_resource =
            unwrap_resource_key(&restored_master, &wrapped_resource, RESOURCE_CONTEXT)?;

        let plaintext = restored_resource.decrypt(&encrypted, RESOURCE_CONTEXT)?;

        assert_eq!(plaintext, b"Confidential chat history");

        Ok(())
    }
}
