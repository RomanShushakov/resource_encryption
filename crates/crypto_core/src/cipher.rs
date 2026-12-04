//! AES-256-GCM authenticated encryption.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};

use crate::{
    error::{CryptoError, CryptoResult},
    random::random_bytes,
};

pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;

/// Encrypted content with its associated nonce.
///
/// The ciphertext includes the authentication tag.
pub struct EncryptedData {
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

/// Encrypt plaintext using a freshly generated nonce.
///
/// Associated data is authenticated but not encrypted.
pub fn encrypt(key: &[u8; KEY_SIZE], plaintext: &[u8], aad: &[u8]) -> CryptoResult<EncryptedData> {
    let cipher = Aes256Gcm::new(key.into());

    let nonce = random_bytes::<NONCE_SIZE>()?;

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedData { nonce, ciphertext })
}

/// Decrypt and authenticate previously encrypted content.
pub fn decrypt(
    key: &[u8; KEY_SIZE],
    encrypted: &EncryptedData,
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());

    cipher
        .decrypt(
            &Nonce::from(encrypted.nonce),
            Payload {
                msg: &encrypted.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn encrypts_and_decrypts() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);
        let plaintext = b"Client-side encrypted chat";
        let aad = b"chat:test-resource";

        let encrypted = encrypt(&key, plaintext, aad)?;
        let decrypted = decrypt(&key, &encrypted, aad)?;

        assert_eq!(decrypted, plaintext);
        assert_eq!(encrypted.ciphertext.len(), plaintext.len() + TAG_SIZE);

        Ok(())
    }

    #[test]
    fn supports_empty_plaintext() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);

        let encrypted = encrypt(&key, b"", b"")?;
        let decrypted = decrypt(&key, &encrypted, b"")?;

        assert!(decrypted.is_empty());
        assert_eq!(encrypted.ciphertext.len(), TAG_SIZE);

        Ok(())
    }

    #[test]
    fn supports_binary_plaintext() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);
        let plaintext = [0, 1, 127, 128, 255];

        let encrypted = encrypt(&key, &plaintext, b"")?;
        let decrypted = decrypt(&key, &encrypted, b"")?;

        assert_eq!(decrypted, plaintext);

        Ok(())
    }

    #[test]
    fn generates_fresh_nonces() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);

        let first = encrypt(&key, b"message", b"")?;
        let second = encrypt(&key, b"message", b"")?;

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);

        Ok(())
    }

    #[test]
    fn rejects_incorrect_key() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);
        let mut wrong_key = Zeroizing::new(*key);

        wrong_key[0] ^= 1;

        let encrypted = encrypt(&key, b"message", b"")?;

        assert!(matches!(
            decrypt(&wrong_key, &encrypted, b""),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_ciphertext() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);

        let mut encrypted = encrypt(&key, b"message", b"")?;

        encrypted.ciphertext[0] ^= 1;

        assert!(matches!(
            decrypt(&key, &encrypted, b""),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_nonce() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);

        let mut encrypted = encrypt(&key, b"message", b"")?;

        encrypted.nonce[0] ^= 1;

        assert!(matches!(
            decrypt(&key, &encrypted, b""),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_incorrect_associated_data() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);

        let encrypted = encrypt(&key, b"message", b"chat:resource-1")?;

        assert!(matches!(
            decrypt(&key, &encrypted, b"chat:resource-2"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_truncated_ciphertext() -> CryptoResult<()> {
        let key = Zeroizing::new(random_bytes::<KEY_SIZE>()?);

        let mut encrypted = encrypt(&key, b"message", b"")?;

        encrypted.ciphertext.pop();

        assert!(matches!(
            decrypt(&key, &encrypted, b""),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn matches_aes256_gcm_known_answer() -> CryptoResult<()> {
        let key = zeroize::Zeroizing::new([0u8; KEY_SIZE]);

        let encrypted = EncryptedData {
            nonce: [0u8; NONCE_SIZE],
            ciphertext: vec![
                // Ciphertext.
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
                0x9d, 0x18, // Authentication tag.
                0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
                0xb9, 0x19,
            ],
        };

        let plaintext = decrypt(&key, &encrypted, b"")?;

        assert_eq!(plaintext, [0u8; 16]);

        Ok(())
    }
}
