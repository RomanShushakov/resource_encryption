//! Versioned persistence representations for encrypted resources.

use serde::{Deserialize, Serialize};

use crate::{
    cipher::{EncryptedData, KEY_SIZE, NONCE_SIZE, TAG_SIZE},
    context::{FORMAT_VERSION, ResourceIdentity, VaultIdentity, validate_version},
    encoding::{decode, decode_fixed, encode},
    error::{CryptoError, CryptoResult},
    key_derivation::{KdfParameters, SALT_SIZE, derive_key, generate_salt},
    key_manager::{MasterKey, ResourceKey},
    key_wrapping::{
        WrappedMasterKey, WrappedResourceKey, unwrap_master_key, unwrap_resource_key,
        wrap_master_key, wrap_resource_key,
    },
};

const CIPHER_ALGORITHM: &str = "AES-256-GCM";
const KDF_ALGORITHM: &str = "argon2id";
const KDF_VERSION: u32 = 0x13;

const WRAPPED_KEY_SIZE: usize = KEY_SIZE + TAG_SIZE;

pub const MAX_MASTER_ENVELOPE_SIZE: usize = 16 * 1024;

pub const MAX_RESOURCE_CONTENT_SIZE: usize = 16 * 1024 * 1024;

const MAX_RESOURCE_CIPHERTEXT_SIZE: usize = MAX_RESOURCE_CONTENT_SIZE + TAG_SIZE;

pub const MAX_RESOURCE_ENVELOPE_SIZE: usize =
    MAX_RESOURCE_CIPHERTEXT_SIZE.div_ceil(3) * 4 + 16 * 1024;

/// Serializable representation of key derivation metadata.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfEnvelope {
    algorithm: String,
    version: u32,
    memory_cost_kib: u32,
    time_cost: u32,
    parallelism: u32,
    salt: String,
}

/// Serializable representation of an encrypted key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedKeyEnvelope {
    nonce: String,
    ciphertext: String,
}

/// Versioned encrypted representation of a master key.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterKeyEnvelope {
    version: u16,
    identity: VaultIdentity,
    cipher: String,
    kdf: KdfEnvelope,
    wrapped_key: WrappedKeyEnvelope,
}

impl KdfEnvelope {
    fn new(parameters: &KdfParameters, salt: &[u8; SALT_SIZE]) -> Self {
        Self {
            algorithm: KDF_ALGORITHM.to_owned(),
            version: KDF_VERSION,
            memory_cost_kib: parameters.memory_cost_kib,
            time_cost: parameters.time_cost,
            parallelism: parameters.parallelism,
            salt: encode(salt),
        }
    }

    fn parameters(&self) -> CryptoResult<KdfParameters> {
        if self.algorithm != KDF_ALGORITHM || self.version != KDF_VERSION {
            return Err(CryptoError::UnsupportedAlgorithm);
        }

        let parameters = KdfParameters {
            memory_cost_kib: self.memory_cost_kib,
            time_cost: self.time_cost,
            parallelism: self.parallelism,
        };

        parameters.validate()?;

        Ok(parameters)
    }

    fn salt(&self) -> CryptoResult<[u8; SALT_SIZE]> {
        decode_fixed::<SALT_SIZE>(&self.salt)
    }
}

impl WrappedKeyEnvelope {
    fn from_encrypted(encrypted: &EncryptedData) -> Self {
        Self {
            nonce: encode(&encrypted.nonce),
            ciphertext: encode(&encrypted.ciphertext),
        }
    }

    fn to_encrypted(&self) -> CryptoResult<EncryptedData> {
        let nonce = decode_fixed::<NONCE_SIZE>(&self.nonce)?;

        let ciphertext = decode_fixed::<WRAPPED_KEY_SIZE>(&self.ciphertext)?;

        Ok(EncryptedData {
            nonce,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// Construct the authenticated master key envelope context.
fn master_envelope_context(
    identity: &VaultIdentity,
    parameters: &KdfParameters,
    salt: &[u8; SALT_SIZE],
) -> CryptoResult<Vec<u8>> {
    parameters.validate()?;

    let mut context = Vec::new();

    context.extend_from_slice(&identity.wrapping_context()?);

    context.extend_from_slice(&KDF_VERSION.to_be_bytes());

    context.extend_from_slice(&parameters.memory_cost_kib.to_be_bytes());

    context.extend_from_slice(&parameters.time_cost.to_be_bytes());

    context.extend_from_slice(&parameters.parallelism.to_be_bytes());

    context.extend_from_slice(salt);

    Ok(context)
}

impl MasterKeyEnvelope {
    /// Protect an existing master key using a passphrase.
    pub fn create(
        identity: &VaultIdentity,
        master_key: &MasterKey,
        passphrase: &[u8],
        parameters: &KdfParameters,
    ) -> CryptoResult<Self> {
        identity.validate()?;
        parameters.validate()?;

        let salt = generate_salt()?;

        let kek = derive_key(passphrase, &salt, parameters)?;

        let context = master_envelope_context(identity, parameters, &salt)?;

        let wrapped = wrap_master_key(&kek, master_key, &context)?;

        Ok(Self {
            version: FORMAT_VERSION,
            identity: *identity,
            cipher: CIPHER_ALGORITHM.to_owned(),
            kdf: KdfEnvelope::new(parameters, &salt),
            wrapped_key: WrappedKeyEnvelope::from_encrypted(&wrapped.encrypted),
        })
    }

    /// Return the public vault identity.
    pub fn identity(&self) -> VaultIdentity {
        self.identity
    }

    /// Validate the envelope structure and supported parameters.
    pub fn validate(&self) -> CryptoResult<()> {
        validate_version(self.version)?;

        self.identity.validate()?;

        if self.cipher != CIPHER_ALGORITHM {
            return Err(CryptoError::UnsupportedAlgorithm);
        }

        self.kdf.parameters()?;
        self.kdf.salt()?;
        self.wrapped_key.to_encrypted()?;

        Ok(())
    }

    /// Restore the master key using the supplied passphrase.
    pub fn unlock(
        &self,
        expected_identity: &VaultIdentity,
        passphrase: &[u8],
    ) -> CryptoResult<MasterKey> {
        self.validate()?;
        expected_identity.validate()?;

        if self.identity != *expected_identity {
            return Err(CryptoError::VaultIdentityMismatch);
        }

        let parameters = self.kdf.parameters()?;
        let salt = self.kdf.salt()?;

        let context = master_envelope_context(&self.identity, &parameters, &salt)?;

        let kek = derive_key(passphrase, &salt, &parameters)?;

        let wrapped = WrappedMasterKey {
            encrypted: self.wrapped_key.to_encrypted()?,
        };

        unwrap_master_key(&kek, &wrapped, &context)
    }

    /// Serialize the encrypted envelope as JSON.
    pub fn to_json(&self) -> CryptoResult<String> {
        self.validate()?;

        let json = serde_json::to_string(self).map_err(|_| CryptoError::SerializationFailed)?;

        if json.len() > MAX_MASTER_ENVELOPE_SIZE {
            return Err(CryptoError::EnvelopeSizeLimitExceeded);
        }

        Ok(json)
    }

    /// Parse and validate a bounded JSON envelope.
    pub fn from_json(json: &str) -> CryptoResult<Self> {
        if json.len() > MAX_MASTER_ENVELOPE_SIZE {
            return Err(CryptoError::EnvelopeSizeLimitExceeded);
        }

        let envelope: Self =
            serde_json::from_str(json).map_err(|_| CryptoError::InvalidEnvelope)?;

        envelope.validate()?;

        Ok(envelope)
    }
}

/// Serializable representation of encrypted resource content.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedContentEnvelope {
    nonce: String,
    ciphertext: String,
}

impl EncryptedContentEnvelope {
    fn from_encrypted(encrypted: &EncryptedData) -> Self {
        Self {
            nonce: encode(&encrypted.nonce),
            ciphertext: encode(&encrypted.ciphertext),
        }
    }

    fn to_encrypted(&self) -> CryptoResult<EncryptedData> {
        let nonce = decode_fixed::<NONCE_SIZE>(&self.nonce)?;

        let ciphertext = decode(&self.ciphertext, MAX_RESOURCE_CIPHERTEXT_SIZE)?;

        if ciphertext.len() < TAG_SIZE {
            return Err(CryptoError::InvalidEnvelope);
        }

        Ok(EncryptedData { nonce, ciphertext })
    }
}

/// Versioned encrypted representation of a resource.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceEnvelope {
    version: u16,
    identity: ResourceIdentity,
    cipher: String,
    wrapped_key: WrappedKeyEnvelope,
    content: EncryptedContentEnvelope,
}

impl ResourceEnvelope {
    /// Create an encrypted resource using a new resource key.
    pub fn create(
        master_key: &MasterKey,
        identity: &ResourceIdentity,
        plaintext: &[u8],
    ) -> CryptoResult<Self> {
        identity.validate()?;

        if plaintext.len() > MAX_RESOURCE_CONTENT_SIZE {
            return Err(CryptoError::ResourceSizeLimitExceeded);
        }

        let resource_key = ResourceKey::generate()?;

        let wrapped = wrap_resource_key(master_key, &resource_key, &identity.wrapping_context()?)?;

        let encrypted = resource_key.encrypt(plaintext, &identity.content_context()?)?;

        Ok(Self {
            version: FORMAT_VERSION,
            identity: *identity,
            cipher: CIPHER_ALGORITHM.to_owned(),
            wrapped_key: WrappedKeyEnvelope::from_encrypted(&wrapped.encrypted),
            content: EncryptedContentEnvelope::from_encrypted(&encrypted),
        })
    }

    /// Return the public resource identity.
    pub fn identity(&self) -> ResourceIdentity {
        self.identity
    }

    /// Validate the structure of the encrypted resource.
    pub fn validate(&self) -> CryptoResult<()> {
        validate_version(self.version)?;

        self.identity.validate()?;

        if self.cipher != CIPHER_ALGORITHM {
            return Err(CryptoError::UnsupportedAlgorithm);
        }

        self.wrapped_key.to_encrypted()?;
        self.content.to_encrypted()?;

        Ok(())
    }

    /// Restore the resource key and authenticate its content.
    pub fn decrypt(
        &self,
        master_key: &MasterKey,
        expected_identity: &ResourceIdentity,
    ) -> CryptoResult<Vec<u8>> {
        validate_version(self.version)?;

        self.identity.validate_expected(expected_identity)?;

        if self.cipher != CIPHER_ALGORITHM {
            return Err(CryptoError::UnsupportedAlgorithm);
        }

        let wrapped = WrappedResourceKey {
            encrypted: self.wrapped_key.to_encrypted()?,
        };

        let resource_key =
            unwrap_resource_key(master_key, &wrapped, &expected_identity.wrapping_context()?)?;

        let encrypted = self.content.to_encrypted()?;

        resource_key.decrypt(&encrypted, &expected_identity.content_context()?)
    }

    /// Replace authenticated resource content with a new revision.
    ///
    /// A fresh resource key is generated for the new revision.
    pub fn update(
        &self,
        master_key: &MasterKey,
        expected_identity: &ResourceIdentity,
        plaintext: &[u8],
    ) -> CryptoResult<Self> {
        if plaintext.len() > MAX_RESOURCE_CONTENT_SIZE {
            return Err(CryptoError::ResourceSizeLimitExceeded);
        }

        // Authenticate the existing resource before replacing it.
        let previous = zeroize::Zeroizing::new(self.decrypt(master_key, expected_identity)?);

        drop(previous);

        Self::create(master_key, expected_identity, plaintext)
    }

    /// Serialize the encrypted resource as JSON.
    pub fn to_json(&self) -> CryptoResult<String> {
        self.validate()?;

        let json = serde_json::to_string(self).map_err(|_| CryptoError::SerializationFailed)?;

        if json.len() > MAX_RESOURCE_ENVELOPE_SIZE {
            return Err(CryptoError::EnvelopeSizeLimitExceeded);
        }

        Ok(json)
    }

    /// Parse and validate a bounded JSON resource envelope.
    pub fn from_json(json: &str) -> CryptoResult<Self> {
        if json.len() > MAX_RESOURCE_ENVELOPE_SIZE {
            return Err(CryptoError::EnvelopeSizeLimitExceeded);
        }

        let envelope: Self =
            serde_json::from_str(json).map_err(|_| CryptoError::InvalidEnvelope)?;

        envelope.validate()?;

        Ok(envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &[u8] = b"test-passphrase";

    fn create_envelope() -> CryptoResult<MasterKeyEnvelope> {
        let identity = VaultIdentity::generate()?;
        let master = MasterKey::generate()?;

        MasterKeyEnvelope::create(&identity, &master, PASSPHRASE, &KdfParameters::default())
    }

    #[test]
    fn creates_master_key_envelope() -> CryptoResult<()> {
        let envelope = create_envelope()?;

        envelope.validate()?;

        assert_eq!(envelope.version, FORMAT_VERSION);
        assert_eq!(envelope.cipher, CIPHER_ALGORITHM);

        Ok(())
    }

    #[test]
    fn restores_master_key_from_json() -> CryptoResult<()> {
        let identity = VaultIdentity::generate()?;
        let master = MasterKey::generate()?;

        let envelope =
            MasterKeyEnvelope::create(&identity, &master, PASSPHRASE, &KdfParameters::default())?;

        let json = envelope.to_json()?;

        let restored = MasterKeyEnvelope::from_json(&json)?;

        let restored_master = restored.unlock(&identity, PASSPHRASE)?;

        assert!(master.as_bytes() == restored_master.as_bytes());

        Ok(())
    }

    #[test]
    fn rejects_incorrect_passphrase() -> CryptoResult<()> {
        let envelope = create_envelope()?;

        assert!(matches!(
            envelope.unlock(&envelope.identity(), b"incorrect-passphrase"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unexpected_vault() -> CryptoResult<()> {
        let envelope = create_envelope()?;
        let another_vault = VaultIdentity::generate()?;

        assert!(matches!(
            envelope.unlock(&another_vault, PASSPHRASE),
            Err(CryptoError::VaultIdentityMismatch)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unsupported_format_version() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.version = 2;

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::UnsupportedFormatVersion)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unsupported_cipher() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.cipher = "unknown-cipher".to_owned();

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::UnsupportedAlgorithm)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unsupported_kdf() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.kdf.algorithm = "unknown-kdf".to_owned();

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::UnsupportedAlgorithm)
        ));

        Ok(())
    }

    #[test]
    fn rejects_excessive_kdf_parameters() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.kdf.memory_cost_kib = u32::MAX;

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::InvalidKdfParameters)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_kdf_parameters() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.kdf.time_cost += 1;

        assert!(matches!(
            envelope.unlock(&envelope.identity(), PASSPHRASE),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_salt() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        let mut salt = envelope.kdf.salt()?;

        salt[0] ^= 1;

        envelope.kdf.salt = encode(&salt);

        assert!(matches!(
            envelope.unlock(&envelope.identity(), PASSPHRASE),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_wrapped_key() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        let mut encrypted = envelope.wrapped_key.to_encrypted()?;

        encrypted.ciphertext[0] ^= 1;

        envelope.wrapped_key = WrappedKeyEnvelope::from_encrypted(&encrypted);

        assert!(matches!(
            envelope.unlock(&envelope.identity(), PASSPHRASE),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(matches!(
            MasterKeyEnvelope::from_json("invalid-json"),
            Err(CryptoError::InvalidEnvelope)
        ));
    }

    #[test]
    fn rejects_oversized_json() {
        let json = " ".repeat(MAX_MASTER_ENVELOPE_SIZE + 1);

        assert!(matches!(
            MasterKeyEnvelope::from_json(&json),
            Err(CryptoError::EnvelopeSizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_unknown_json_fields() -> CryptoResult<()> {
        let envelope = create_envelope()?;
        let json = envelope.to_json()?;

        let modified = format!("{{\"unexpected\":true,{}", &json[1..]);

        assert!(matches!(
            MasterKeyEnvelope::from_json(&modified),
            Err(CryptoError::InvalidEnvelope)
        ));

        Ok(())
    }

    #[test]
    fn rejects_invalid_nonce_length() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.wrapped_key.nonce = encode(&[0u8; 11]);

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::InvalidDecodedLength)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_vault_identity() -> CryptoResult<()> {
        let mut envelope = create_envelope()?;

        envelope.identity = VaultIdentity::generate()?;

        assert!(matches!(
            envelope.unlock(&envelope.identity(), PASSPHRASE),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    use crate::context::ResourceType;

    const CONTENT: &[u8] = b"Confidential chat history";

    fn create_resource() -> CryptoResult<(MasterKey, ResourceIdentity, ResourceEnvelope)> {
        let vault = VaultIdentity::generate()?;
        let master = MasterKey::generate()?;

        let identity = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let envelope = ResourceEnvelope::create(&master, &identity, CONTENT)?;

        Ok((master, identity, envelope))
    }

    #[test]
    fn creates_resource_envelope() -> CryptoResult<()> {
        let (_, identity, envelope) = create_resource()?;

        envelope.validate()?;

        assert_eq!(envelope.identity(), identity);
        assert_eq!(envelope.version, FORMAT_VERSION);
        assert_eq!(envelope.cipher, CIPHER_ALGORITHM);

        Ok(())
    }

    #[test]
    fn decrypts_resource_envelope() -> CryptoResult<()> {
        let (master, identity, envelope) = create_resource()?;

        let plaintext = envelope.decrypt(&master, &identity)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn restores_resource_from_json() -> CryptoResult<()> {
        let (master, identity, envelope) = create_resource()?;

        let json = envelope.to_json()?;

        let restored = ResourceEnvelope::from_json(&json)?;

        let plaintext = restored.decrypt(&master, &identity)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn supports_empty_content() -> CryptoResult<()> {
        let (master, identity, _) = create_resource()?;

        let envelope = ResourceEnvelope::create(&master, &identity, b"")?;

        assert!(envelope.decrypt(&master, &identity)?.is_empty());

        Ok(())
    }

    #[test]
    fn supports_binary_content() -> CryptoResult<()> {
        let (master, identity, _) = create_resource()?;

        let content = [0, 1, 127, 128, 255];

        let envelope = ResourceEnvelope::create(&master, &identity, &content)?;

        assert_eq!(envelope.decrypt(&master, &identity)?, content);

        Ok(())
    }

    #[test]
    fn rejects_incorrect_master_key() -> CryptoResult<()> {
        let (_, identity, envelope) = create_resource()?;

        let incorrect = MasterKey::generate()?;

        assert!(matches!(
            envelope.decrypt(&incorrect, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unexpected_resource_identity() -> CryptoResult<()> {
        let (master, identity, envelope) = create_resource()?;

        let another = ResourceIdentity {
            resource_id: crate::context::generate_id()?,
            ..identity
        };

        assert!(matches!(
            envelope.decrypt(&master, &another),
            Err(CryptoError::ResourceIdentityMismatch)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_resource_identity() -> CryptoResult<()> {
        let (master, _, mut envelope) = create_resource()?;

        envelope.identity.resource_id = crate::context::generate_id()?;

        assert!(matches!(
            envelope.decrypt(&master, &envelope.identity()),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_resource_type() -> CryptoResult<()> {
        let (master, _, mut envelope) = create_resource()?;

        envelope.identity.resource_type = ResourceType::Note;

        assert!(matches!(
            envelope.decrypt(&master, &envelope.identity()),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_content() -> CryptoResult<()> {
        let (master, identity, mut envelope) = create_resource()?;

        let mut encrypted = envelope.content.to_encrypted()?;

        encrypted.ciphertext[0] ^= 1;

        envelope.content = EncryptedContentEnvelope::from_encrypted(&encrypted);

        assert!(matches!(
            envelope.decrypt(&master, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_content_nonce() -> CryptoResult<()> {
        let (master, identity, mut envelope) = create_resource()?;

        let mut encrypted = envelope.content.to_encrypted()?;

        encrypted.nonce[0] ^= 1;

        envelope.content = EncryptedContentEnvelope::from_encrypted(&encrypted);

        assert!(matches!(
            envelope.decrypt(&master, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_wrapped_key() -> CryptoResult<()> {
        let (master, identity, mut envelope) = create_resource()?;

        let mut encrypted = envelope.wrapped_key.to_encrypted()?;

        encrypted.ciphertext[0] ^= 1;

        envelope.wrapped_key = WrappedKeyEnvelope::from_encrypted(&encrypted);

        assert!(matches!(
            envelope.decrypt(&master, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_content_from_another_resource() -> CryptoResult<()> {
        let (master, identity, mut envelope) = create_resource()?;

        let another_identity = ResourceIdentity {
            resource_id: crate::context::generate_id()?,
            ..identity
        };

        let another = ResourceEnvelope::create(&master, &another_identity, b"Another resource")?;

        envelope.content = another.content;

        assert!(matches!(
            envelope.decrypt(&master, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unsupported_format_version() -> CryptoResult<()> {
        let (_, _, mut envelope) = create_resource()?;

        envelope.version = 2;

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::UnsupportedFormatVersion)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unsupported_cipher() -> CryptoResult<()> {
        let (_, _, mut envelope) = create_resource()?;

        envelope.cipher = "unknown-cipher".to_owned();

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::UnsupportedAlgorithm)
        ));

        Ok(())
    }

    #[test]
    fn rejects_truncated_content() -> CryptoResult<()> {
        let (_, _, mut envelope) = create_resource()?;

        envelope.content.ciphertext = encode(&[0u8; 15]);

        assert!(matches!(
            envelope.validate(),
            Err(CryptoError::InvalidEnvelope)
        ));

        Ok(())
    }

    #[test]
    fn rejects_oversized_content() -> CryptoResult<()> {
        let (master, identity, _) = create_resource()?;

        let content = vec![0u8; MAX_RESOURCE_CONTENT_SIZE + 1];

        assert!(matches!(
            ResourceEnvelope::create(&master, &identity, &content),
            Err(CryptoError::ResourceSizeLimitExceeded)
        ));

        Ok(())
    }

    #[test]
    fn rejects_oversized_json() {
        let json = " ".repeat(MAX_RESOURCE_ENVELOPE_SIZE + 1);

        assert!(matches!(
            ResourceEnvelope::from_json(&json),
            Err(CryptoError::EnvelopeSizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(matches!(
            ResourceEnvelope::from_json("invalid-json"),
            Err(CryptoError::InvalidEnvelope)
        ));
    }

    #[test]
    fn rejects_unknown_json_fields() -> CryptoResult<()> {
        let (_, _, envelope) = create_resource()?;

        let json = envelope.to_json()?;

        let modified = format!("{{\"unexpected\":true,{}", &json[1..]);

        assert!(matches!(
            ResourceEnvelope::from_json(&modified),
            Err(CryptoError::InvalidEnvelope)
        ));

        Ok(())
    }

    #[test]
    fn updates_resource_content() -> CryptoResult<()> {
        let (master, identity, envelope) = create_resource()?;

        let updated = envelope.update(&master, &identity, b"Updated confidential content")?;

        assert_eq!(updated.identity(), identity);

        assert_eq!(
            updated.decrypt(&master, &identity)?,
            b"Updated confidential content",
        );

        assert_eq!(envelope.decrypt(&master, &identity)?, CONTENT);

        Ok(())
    }

    #[test]
    fn updates_with_fresh_resource_key() -> CryptoResult<()> {
        let (master, identity, envelope) = create_resource()?;

        let updated = envelope.update(&master, &identity, CONTENT)?;

        let original_wrapped = WrappedResourceKey {
            encrypted: envelope.wrapped_key.to_encrypted()?,
        };

        let updated_wrapped = WrappedResourceKey {
            encrypted: updated.wrapped_key.to_encrypted()?,
        };

        let context = identity.wrapping_context()?;

        let original_key = unwrap_resource_key(&master, &original_wrapped, &context)?;

        let updated_key = unwrap_resource_key(&master, &updated_wrapped, &context)?;

        assert!(original_key.as_bytes() != updated_key.as_bytes());

        Ok(())
    }

    #[test]
    fn rejects_update_with_incorrect_master_key() -> CryptoResult<()> {
        let (_, identity, envelope) = create_resource()?;

        let incorrect = MasterKey::generate()?;

        assert!(matches!(
            envelope.update(&incorrect, &identity, b"Updated content"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_update_of_modified_content() -> CryptoResult<()> {
        let (master, identity, mut envelope) = create_resource()?;

        let mut encrypted = envelope.content.to_encrypted()?;

        encrypted.ciphertext[0] ^= 1;

        envelope.content = EncryptedContentEnvelope::from_encrypted(&encrypted);

        assert!(matches!(
            envelope.update(&master, &identity, b"Updated content"),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn restores_complete_vault_from_json() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let identity = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let passphrase = b"test-passphrase";

        let (master_json, resource_json) = {
            let master = MasterKey::generate()?;

            let master_envelope =
                MasterKeyEnvelope::create(&vault, &master, passphrase, &KdfParameters::default())?;

            let resource_envelope = ResourceEnvelope::create(&master, &identity, CONTENT)?;

            (master_envelope.to_json()?, resource_envelope.to_json()?)
        };

        // All original secret key objects have been dropped.

        let restored_master_envelope = MasterKeyEnvelope::from_json(&master_json)?;

        let restored_master = restored_master_envelope.unlock(&vault, passphrase)?;

        let restored_resource = ResourceEnvelope::from_json(&resource_json)?;

        let plaintext = restored_resource.decrypt(&restored_master, &identity)?;

        assert_eq!(plaintext, CONTENT);

        Ok(())
    }

    #[test]
    fn rejects_mixed_resource_revisions() -> CryptoResult<()> {
        let (master, identity, mut original) = create_resource()?;

        let updated = original.update(&master, &identity, b"Updated confidential content")?;

        original.content = updated.content;

        assert!(matches!(
            original.decrypt(&master, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_wrapped_key_from_another_revision() -> CryptoResult<()> {
        let (master, identity, mut original) = create_resource()?;

        let updated = original.update(&master, &identity, b"Updated confidential content")?;

        original.wrapped_key = updated.wrapped_key;

        assert!(matches!(
            original.decrypt(&master, &identity),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn rejects_modified_resource_vault() -> CryptoResult<()> {
        let (master, _, mut envelope) = create_resource()?;

        envelope.identity.vault_id = crate::context::generate_id()?;

        assert!(matches!(
            envelope.decrypt(&master, &envelope.identity()),
            Err(CryptoError::DecryptionFailed)
        ));

        Ok(())
    }

    #[test]
    fn supports_maximum_resource_size() -> CryptoResult<()> {
        let (master, identity, _) = create_resource()?;

        let content = vec![0x42u8; MAX_RESOURCE_CONTENT_SIZE];

        let envelope = ResourceEnvelope::create(&master, &identity, &content)?;

        let json = envelope.to_json()?;

        assert!(json.len() <= MAX_RESOURCE_ENVELOPE_SIZE);

        let restored = ResourceEnvelope::from_json(&json)?;

        let plaintext = restored.decrypt(&master, &identity)?;

        assert_eq!(plaintext, content);

        Ok(())
    }

    #[test]
    fn previous_valid_revision_remains_decryptable() -> CryptoResult<()> {
        let (master, identity, original) = create_resource()?;

        let updated = original.update(&master, &identity, b"Updated content")?;

        assert_eq!(updated.decrypt(&master, &identity)?, b"Updated content");

        // V1 does not provide rollback protection.
        // A complete previous envelope remains valid.
        assert_eq!(original.decrypt(&master, &identity)?, CONTENT);

        Ok(())
    }
}
