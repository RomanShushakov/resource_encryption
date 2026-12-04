//! Errors associated with the vault lifecycle.

use crypto_core::error::CryptoError;
use thiserror::Error;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use crypto_storage::error::StorageError;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("A vault is already configured")]
    AlreadyConfigured,

    #[error("No vault is configured")]
    NotConfigured,

    #[error("The vault is locked")]
    Locked,

    #[error("The vault is already unlocked")]
    AlreadyUnlocked,

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("{0}")]
    InvalidArgument(&'static str),

    #[error("Unsupported resource type")]
    InvalidResourceType,

    #[error("Invalid resource identifier")]
    InvalidResourceId,

    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    #[error("The persistent vault is not initialized")]
    NotInitialized,

    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    #[error(transparent)]
    Storage(#[from] StorageError),
}

pub type VaultResult<T> = Result<T, VaultError>;

impl VaultError {
    /// Return the stable external error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::AlreadyConfigured => "VAULT_ALREADY_CONFIGURED",
            Self::NotConfigured => "VAULT_NOT_CONFIGURED",
            Self::Locked => "VAULT_LOCKED",
            Self::AlreadyUnlocked => "VAULT_ALREADY_UNLOCKED",
            Self::Crypto(error) => error.code(),
            Self::InvalidArgument(_) => "INVALID_ARGUMENT",
            Self::InvalidResourceType => "INVALID_RESOURCE_TYPE",
            Self::InvalidResourceId => "INVALID_RESOURCE_ID",
            #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
            Self::NotInitialized => "VAULT_NOT_INITIALIZED",
            #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
            Self::Storage(error) => error.code(),
        }
    }
}
