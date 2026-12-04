//! Error types for resource encryption operations.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Secure random generation failed")]
    RandomGenerationFailed,

    #[error("Encryption failed")]
    EncryptionFailed,

    #[error("Decryption or authentication failed")]
    DecryptionFailed,

    #[error("Passphrase must not be empty")]
    EmptyPassphrase,

    #[error("Invalid key derivation parameters")]
    InvalidKdfParameters,

    #[error("Key derivation failed")]
    KeyDerivationFailed,

    #[error("Invalid key length")]
    InvalidKeyLength,

    #[error("Invalid key wrapping context")]
    InvalidWrappingContext,

    #[error("Invalid Base64 encoding")]
    InvalidEncoding,

    #[error("Invalid decoded data length")]
    InvalidDecodedLength,

    #[error("Encoded data exceeds the supported size limit")]
    EncodingSizeLimitExceeded,

    #[error("Invalid identifier")]
    InvalidIdentifier,

    #[error("Unsupported format version")]
    UnsupportedFormatVersion,

    #[error("Resource identity mismatch")]
    ResourceIdentityMismatch,

    #[error("Envelope serialization failed")]
    SerializationFailed,

    #[error("Invalid encrypted envelope")]
    InvalidEnvelope,

    #[error("Envelope exceeds the supported size limit")]
    EnvelopeSizeLimitExceeded,

    #[error("Unsupported cryptographic algorithm")]
    UnsupportedAlgorithm,

    #[error("Vault identity mismatch")]
    VaultIdentityMismatch,

    #[error("Resource content exceeds the supported size limit")]
    ResourceSizeLimitExceeded,
}

pub type CryptoResult<T> = Result<T, CryptoError>;

impl CryptoError {
    /// Return the stable external error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RandomGenerationFailed => "RANDOM_GENERATION_FAILED",
            Self::EncryptionFailed => "ENCRYPTION_FAILED",
            Self::DecryptionFailed => "DECRYPTION_FAILED",
            Self::EmptyPassphrase => "EMPTY_PASSPHRASE",
            Self::InvalidKdfParameters => "INVALID_KDF_PARAMETERS",
            Self::KeyDerivationFailed => "KEY_DERIVATION_FAILED",
            Self::InvalidKeyLength => "INVALID_KEY_LENGTH",
            Self::InvalidWrappingContext => "INVALID_WRAPPING_CONTEXT",
            Self::InvalidEncoding => "INVALID_ENCODING",
            Self::InvalidDecodedLength => "INVALID_DECODED_LENGTH",
            Self::EncodingSizeLimitExceeded => "ENCODING_SIZE_LIMIT_EXCEEDED",
            Self::InvalidIdentifier => "INVALID_IDENTIFIER",
            Self::UnsupportedFormatVersion => "UNSUPPORTED_FORMAT_VERSION",
            Self::ResourceIdentityMismatch => "RESOURCE_IDENTITY_MISMATCH",
            Self::SerializationFailed => "SERIALIZATION_FAILED",
            Self::InvalidEnvelope => "INVALID_ENVELOPE",
            Self::EnvelopeSizeLimitExceeded => "ENVELOPE_SIZE_LIMIT_EXCEEDED",
            Self::UnsupportedAlgorithm => "UNSUPPORTED_ALGORITHM",
            Self::VaultIdentityMismatch => "VAULT_IDENTITY_MISMATCH",
            Self::ResourceSizeLimitExceeded => "RESOURCE_SIZE_LIMIT_EXCEEDED",
        }
    }
}
