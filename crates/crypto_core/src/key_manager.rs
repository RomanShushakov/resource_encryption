//! Secret key types and secure key generation.

use zeroize::ZeroizeOnDrop;

use crate::{
    cipher::{EncryptedData, KEY_SIZE, decrypt, encrypt},
    error::CryptoResult,
    random::fill_random,
};

/// Master key used to protect individual resource keys.
#[derive(ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; KEY_SIZE],
}

impl MasterKey {
    /// Generate a new master key using secure randomness.
    pub fn generate() -> CryptoResult<Self> {
        let mut key = Self {
            bytes: [0u8; KEY_SIZE],
        };

        fill_random(&mut key.bytes)?;

        Ok(key)
    }

    /// Access key material within the cryptographic core.
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }

    /// Restore a master key from authenticated key material.
    pub(crate) fn from_bytes(bytes: &[u8; KEY_SIZE]) -> Self {
        Self { bytes: *bytes }
    }
}

/// Independent encryption key for a single resource.
#[derive(ZeroizeOnDrop)]
pub struct ResourceKey {
    bytes: [u8; KEY_SIZE],
}

impl ResourceKey {
    /// Generate a new resource encryption key.
    pub fn generate() -> CryptoResult<Self> {
        let mut key = Self {
            bytes: [0u8; KEY_SIZE],
        };

        fill_random(&mut key.bytes)?;

        Ok(key)
    }

    /// Access key material within the cryptographic core.
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }

    /// Encrypt resource content.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> CryptoResult<EncryptedData> {
        encrypt(self.as_bytes(), plaintext, aad)
    }

    /// Decrypt and authenticate resource content.
    pub fn decrypt(&self, encrypted: &EncryptedData, aad: &[u8]) -> CryptoResult<Vec<u8>> {
        decrypt(self.as_bytes(), encrypted, aad)
    }

    /// Restore a resource key from authenticated key material.
    pub(crate) fn from_bytes(bytes: &[u8; KEY_SIZE]) -> Self {
        Self { bytes: *bytes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CryptoError;

    #[test]
    fn generates_master_key() -> CryptoResult<()> {
        let key = MasterKey::generate()?;

        assert_eq!(key.bytes.len(), KEY_SIZE);
        assert!(key.bytes.iter().any(|&byte| byte != 0));

        Ok(())
    }

    #[test]
    fn generates_independent_master_keys() -> CryptoResult<()> {
        let first = MasterKey::generate()?;
        let second = MasterKey::generate()?;

        assert!(first.bytes != second.bytes);

        Ok(())
    }

    #[test]
    fn generates_resource_key() -> CryptoResult<()> {
        let key = ResourceKey::generate()?;

        assert_eq!(key.bytes.len(), KEY_SIZE);
        assert!(key.bytes.iter().any(|&byte| byte != 0));

        Ok(())
    }

    #[test]
    fn generates_independent_resource_keys() -> CryptoResult<()> {
        let first = ResourceKey::generate()?;
        let second = ResourceKey::generate()?;

        assert!(first.bytes != second.bytes);

        Ok(())
    }

    #[test]
    fn encrypts_resource_content() -> CryptoResult<()> {
        let key = ResourceKey::generate()?;

        let plaintext = b"Confidential chat history";
        let aad = b"chat:resource-1";

        let encrypted = key.encrypt(plaintext, aad)?;
        let decrypted = key.decrypt(&encrypted, aad)?;

        assert_eq!(decrypted, plaintext);

        Ok(())
    }

    #[test]
    fn rejects_different_resource_key() -> CryptoResult<()> {
        let first = ResourceKey::generate()?;
        let second = ResourceKey::generate()?;

        let encrypted = first.encrypt(b"Confidential content", b"resource:1")?;

        assert!(matches!(
            second.decrypt(&encrypted, b"resource:1"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }
}
