//! Error types for persistent vault storage.
//!
//! Storage failures are independent of cryptographic
//! operation failures.

use thiserror::Error;

/// Result of a persistent storage operation.
pub type StorageResult<T> = Result<T, StorageError>;

/// Persistent vault storage errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StorageError {
    #[error("{0}")]
    InvalidArgument(&'static str),

    #[error("{0}")]
    InvalidRecord(&'static str),

    #[error("{0}")]
    UnsupportedSchema(&'static str),

    #[error("{0}")]
    StorageUnavailable(&'static str),

    #[error("{0}")]
    StorageNotOpen(&'static str),

    #[error("{0}")]
    StorageBlocked(&'static str),

    #[error("{0}")]
    StorageFailed(&'static str),

    #[error("Vault record already exists")]
    VaultAlreadyExists,

    #[error("Vault record does not exist")]
    VaultNotFound,

    #[error("Vault identity or revision has changed")]
    VaultConflict,
}

impl StorageError {
    /// Return the stable external error code.
    ///
    /// Error codes remain compatible with the browser
    /// storage interface.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "INVALID_ARGUMENT",
            Self::InvalidRecord(_) => "INVALID_RECORD",
            Self::UnsupportedSchema(_) => "UNSUPPORTED_SCHEMA",

            Self::StorageUnavailable(_) => "STORAGE_UNAVAILABLE",
            Self::StorageNotOpen(_) => "STORAGE_NOT_OPEN",
            Self::StorageBlocked(_) => "STORAGE_BLOCKED",
            Self::StorageFailed(_) => "STORAGE_FAILED",

            Self::VaultAlreadyExists => "VAULT_ALREADY_EXISTS",
            Self::VaultNotFound => "VAULT_NOT_FOUND",
            Self::VaultConflict => "VAULT_CONFLICT",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_validation_error_codes() {
        assert_eq!(
            StorageError::InvalidArgument("Invalid argument").code(),
            "INVALID_ARGUMENT"
        );

        assert_eq!(
            StorageError::InvalidRecord("Invalid record").code(),
            "INVALID_RECORD"
        );

        assert_eq!(
            StorageError::UnsupportedSchema("Unsupported schema").code(),
            "UNSUPPORTED_SCHEMA"
        );
    }

    #[test]
    fn preserves_storage_error_codes() {
        assert_eq!(
            StorageError::StorageUnavailable("Unavailable").code(),
            "STORAGE_UNAVAILABLE"
        );

        assert_eq!(
            StorageError::StorageNotOpen("Not open").code(),
            "STORAGE_NOT_OPEN"
        );

        assert_eq!(
            StorageError::StorageBlocked("Blocked").code(),
            "STORAGE_BLOCKED"
        );

        assert_eq!(
            StorageError::StorageFailed("Failed").code(),
            "STORAGE_FAILED"
        );
    }

    #[test]
    fn preserves_vault_error_codes() {
        assert_eq!(
            StorageError::VaultAlreadyExists.code(),
            "VAULT_ALREADY_EXISTS"
        );

        assert_eq!(StorageError::VaultNotFound.code(), "VAULT_NOT_FOUND");

        assert_eq!(StorageError::VaultConflict.code(), "VAULT_CONFLICT");
    }

    #[test]
    fn preserves_custom_error_message() {
        let error = StorageError::InvalidArgument("Invalid account identifier");

        assert_eq!(error.to_string(), "Invalid account identifier");
    }

    #[test]
    fn preserves_vault_error_messages() {
        assert_eq!(
            StorageError::VaultAlreadyExists.to_string(),
            "Vault record already exists"
        );

        assert_eq!(
            StorageError::VaultNotFound.to_string(),
            "Vault record does not exist"
        );

        assert_eq!(
            StorageError::VaultConflict.to_string(),
            "Vault identity or revision has changed"
        );
    }

    #[test]
    fn supports_error_comparison() {
        assert_eq!(StorageError::VaultConflict, StorageError::VaultConflict);

        assert_ne!(StorageError::VaultConflict, StorageError::VaultNotFound);
    }

    #[test]
    fn supports_error_cloning() {
        let error = StorageError::StorageFailed("Vault storage transaction aborted");

        assert_eq!(error.clone(), error);
    }

    #[test]
    fn supports_storage_result() {
        fn operation() -> StorageResult<()> {
            Err(StorageError::VaultNotFound)
        }

        assert_eq!(operation(), Err(StorageError::VaultNotFound));
    }
}
