//! Passphrase-based key derivation using Argon2id.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::ZeroizeOnDrop;

use crate::{
    cipher::KEY_SIZE,
    error::{CryptoError, CryptoResult},
    random::random_bytes,
};

pub const SALT_SIZE: usize = 16;

pub const DEFAULT_MEMORY_COST_KIB: u32 = 65_536;
pub const DEFAULT_TIME_COST: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 1;

/// Public parameters required to reproduce a derived key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParameters {
    pub memory_cost_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl Default for KdfParameters {
    fn default() -> Self {
        Self {
            memory_cost_kib: DEFAULT_MEMORY_COST_KIB,
            time_cost: DEFAULT_TIME_COST,
            parallelism: DEFAULT_PARALLELISM,
        }
    }
}

impl KdfParameters {
    /// Validate parameters against supported resource limits.
    pub fn validate(&self) -> CryptoResult<()> {
        if !(65_536..=262_144).contains(&self.memory_cost_kib)
            || !(3..=10).contains(&self.time_cost)
            || self.parallelism != 1
        {
            return Err(CryptoError::InvalidKdfParameters);
        }

        Ok(())
    }
}

/// Passphrase-derived key used to protect the master key.
#[derive(ZeroizeOnDrop)]
pub struct KeyEncryptionKey {
    bytes: [u8; KEY_SIZE],
}

impl KeyEncryptionKey {
    /// Access key material within the cryptographic core.
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }
}

/// Generate a new random salt for key derivation.
pub fn generate_salt() -> CryptoResult<[u8; SALT_SIZE]> {
    random_bytes::<SALT_SIZE>()
}

/// Derive a key encryption key from a passphrase.
pub fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_SIZE],
    parameters: &KdfParameters,
) -> CryptoResult<KeyEncryptionKey> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }

    parameters.validate()?;

    let params = Params::new(
        parameters.memory_cost_kib,
        parameters.time_cost,
        parameters.parallelism,
        Some(KEY_SIZE),
    )
    .map_err(|_| CryptoError::InvalidKdfParameters)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = KeyEncryptionKey {
        bytes: [0u8; KEY_SIZE],
    };

    argon2
        .hash_password_into(passphrase, salt, &mut key.bytes)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_salt() -> CryptoResult<()> {
        let salt = generate_salt()?;

        assert_eq!(salt.len(), SALT_SIZE);

        Ok(())
    }

    #[test]
    fn generates_independent_salts() -> CryptoResult<()> {
        let first = generate_salt()?;
        let second = generate_salt()?;

        assert_ne!(first, second);

        Ok(())
    }

    #[test]
    fn derives_key() -> CryptoResult<()> {
        let salt = generate_salt()?;
        let parameters = KdfParameters::default();

        let key = derive_key(b"test-passphrase", &salt, &parameters)?;

        assert_eq!(key.bytes.len(), KEY_SIZE);
        assert!(key.bytes.iter().any(|&byte| byte != 0));

        Ok(())
    }

    #[test]
    fn derives_same_key_from_same_input() -> CryptoResult<()> {
        let salt = generate_salt()?;
        let parameters = KdfParameters::default();

        let first = derive_key(b"test-passphrase", &salt, &parameters)?;

        let second = derive_key(b"test-passphrase", &salt, &parameters)?;

        assert!(first.bytes == second.bytes);

        Ok(())
    }

    #[test]
    fn derives_different_keys_from_different_passphrases() -> CryptoResult<()> {
        let salt = generate_salt()?;
        let parameters = KdfParameters::default();

        let first = derive_key(b"first-passphrase", &salt, &parameters)?;

        let second = derive_key(b"second-passphrase", &salt, &parameters)?;

        assert!(first.bytes != second.bytes);

        Ok(())
    }

    #[test]
    fn derives_different_keys_from_different_salts() -> CryptoResult<()> {
        let first_salt = generate_salt()?;
        let mut second_salt = first_salt;

        second_salt[0] ^= 1;

        let parameters = KdfParameters::default();

        let first = derive_key(b"test-passphrase", &first_salt, &parameters)?;

        let second = derive_key(b"test-passphrase", &second_salt, &parameters)?;

        assert!(first.bytes != second.bytes);

        Ok(())
    }

    #[test]
    fn rejects_empty_passphrase() -> CryptoResult<()> {
        let salt = generate_salt()?;
        let parameters = KdfParameters::default();

        assert!(matches!(
            derive_key(b"", &salt, &parameters),
            Err(CryptoError::EmptyPassphrase)
        ));

        Ok(())
    }

    #[test]
    fn rejects_insufficient_memory_cost() {
        let parameters = KdfParameters {
            memory_cost_kib: 1024,
            ..KdfParameters::default()
        };

        assert!(matches!(
            parameters.validate(),
            Err(CryptoError::InvalidKdfParameters)
        ));
    }

    #[test]
    fn rejects_excessive_memory_cost() {
        let parameters = KdfParameters {
            memory_cost_kib: u32::MAX,
            ..KdfParameters::default()
        };

        assert!(matches!(
            parameters.validate(),
            Err(CryptoError::InvalidKdfParameters)
        ));
    }

    #[test]
    fn rejects_invalid_time_cost() {
        for time_cost in [0, 2, 11, u32::MAX] {
            let parameters = KdfParameters {
                time_cost,
                ..KdfParameters::default()
            };

            assert!(matches!(
                parameters.validate(),
                Err(CryptoError::InvalidKdfParameters)
            ));
        }
    }

    #[test]
    fn rejects_invalid_parallelism() {
        for parallelism in [0, 2, u32::MAX] {
            let parameters = KdfParameters {
                parallelism,
                ..KdfParameters::default()
            };

            assert!(matches!(
                parameters.validate(),
                Err(CryptoError::InvalidKdfParameters)
            ));
        }
    }

    #[test]
    fn accepts_default_parameters() -> CryptoResult<()> {
        KdfParameters::default().validate()
    }

    #[test]
    fn matches_argon2id_known_answer() -> CryptoResult<()> {
        let passphrase = b"resource-encryption-test";
        let salt = b"0123456789abcdef";

        let expected = [
            0xe1, 0x1e, 0x5e, 0x20, 0x23, 0xd1, 0x8b, 0xd7, 0xf2, 0x02, 0xf0, 0xa5, 0xf2, 0x93,
            0xee, 0xdd, 0x3a, 0xfb, 0xac, 0xc2, 0x94, 0x9f, 0xc0, 0x48, 0x24, 0x70, 0x6c, 0xc1,
            0x49, 0x59, 0xe3, 0xe1,
        ];

        let key = derive_key(passphrase, salt, &KdfParameters::default())?;

        assert!(key.as_bytes() == &expected);

        Ok(())
    }
}
