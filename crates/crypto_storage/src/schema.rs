//! Persistent vault storage schema and validation.
//!
//! Defines the storage format and validates values independently
//! of the underlying persistence implementation.

use crypto_core::envelope::{MAX_MASTER_ENVELOPE_SIZE, MasterKeyEnvelope};
use uuid::Uuid;

use crate::error::{StorageError, StorageResult};

/// Default IndexedDB database name.
pub const DATABASE_NAME: &str = "resource_encryption";

/// IndexedDB database version.
pub const DATABASE_VERSION: u32 = 1;

/// Object store containing persistent vault records.
pub const VAULT_STORE_NAME: &str = "vaults";

pub const VAULT_STORE_KEY_PATH: &str = "account_id";

/// Current persistent vault record schema version.
pub const RECORD_SCHEMA_VERSION: u32 = 1;

/// Maximum serialized vault record size in bytes.
///
/// Includes the encrypted master envelope, JSON escaping
/// and local persistence metadata.
pub const MAX_VAULT_RECORD_SIZE: usize = 128 * 1024;

/// Maximum account identifier length in UTF-16 code units.
pub const MAX_ACCOUNT_ID_LENGTH: usize = 256;

/// Maximum database name length in UTF-16 code units.
pub const MAX_DATABASE_NAME_LENGTH: usize = 256;

/// Maximum integer that can be represented safely in JavaScript.
///
/// Persistent numeric values must remain within this limit
/// to preserve compatibility with IndexedDB.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Check whether a character is removed by JavaScript String.trim().
///
/// Rust and JavaScript use slightly different whitespace definitions.
fn is_js_whitespace(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// Validate an opaque application identifier.
///
/// Identifiers must be non-empty, have no surrounding whitespace
/// and remain within the configured UTF-16 length limit.
fn is_valid_identifier(value: &str, max_length: usize) -> bool {
    !value.is_empty()
        && value.encode_utf16().count() <= max_length
        && value.trim_matches(is_js_whitespace) == value
}

/// Validate an application account identifier.
///
/// Account identifiers are opaque application values.
/// They are not cryptographic identities.
pub fn validate_account_id(account_id: &str) -> StorageResult<()> {
    if !is_valid_identifier(account_id, MAX_ACCOUNT_ID_LENGTH) {
        return Err(StorageError::InvalidArgument("Invalid account identifier"));
    }

    Ok(())
}

/// Validate an IndexedDB database name.
pub fn validate_database_name(database_name: &str) -> StorageResult<()> {
    if !is_valid_identifier(database_name, MAX_DATABASE_NAME_LENGTH) {
        return Err(StorageError::InvalidArgument("Invalid database name"));
    }

    Ok(())
}

/// Parse a canonical, non-nil UUID.
///
/// Only lowercase, hyphenated UUID representations are accepted.
fn parse_canonical_uuid(value: &str, error_message: &'static str) -> StorageResult<Uuid> {
    let uuid = Uuid::parse_str(value).map_err(|_| StorageError::InvalidArgument(error_message))?;

    if uuid.is_nil() || uuid.hyphenated().to_string() != value {
        return Err(StorageError::InvalidArgument(error_message));
    }

    Ok(uuid)
}

/// Validate and parse a permanent cryptographic vault identifier.
pub fn validate_vault_id(vault_id: &str) -> StorageResult<Uuid> {
    parse_canonical_uuid(vault_id, "Invalid vault identifier")
}

/// Validate and parse a local vault generation identifier.
///
/// Generation identifiers distinguish independent local
/// installations of the same cryptographic vault.
pub fn validate_generation_id(generation_id: &str) -> StorageResult<Uuid> {
    parse_canonical_uuid(generation_id, "Invalid vault generation identifier")
}

/// Validate a positive record revision.
pub fn validate_revision(revision: u64) -> StorageResult<()> {
    if revision == 0 || revision > MAX_SAFE_INTEGER {
        return Err(StorageError::InvalidArgument("Invalid vault revision"));
    }

    Ok(())
}

/// Validate a Unix timestamp in milliseconds.
pub fn validate_timestamp(timestamp: u64) -> StorageResult<()> {
    if timestamp > MAX_SAFE_INTEGER {
        return Err(StorageError::InvalidArgument("Invalid timestamp"));
    }

    Ok(())
}

/// Validate an encrypted master key envelope.
///
/// Verifies the envelope structure and its expected vault identity.
///
/// This operation does not derive keys, decrypt the envelope
/// or authenticate the encrypted master key.
pub fn validate_master_envelope(
    master_envelope: &str,
    expected_vault_id: Uuid,
) -> StorageResult<()> {
    if expected_vault_id.is_nil() {
        return Err(StorageError::InvalidArgument("Invalid vault identifier"));
    }

    if master_envelope.is_empty() || master_envelope.len() > MAX_MASTER_ENVELOPE_SIZE {
        return Err(StorageError::InvalidArgument(
            "Invalid master envelope size",
        ));
    }

    let envelope = MasterKeyEnvelope::from_json(master_envelope)
        .map_err(|_| StorageError::InvalidArgument("Invalid master envelope"))?;

    if envelope.identity().vault_id != expected_vault_id {
        return Err(StorageError::InvalidArgument(
            "Master envelope identity mismatch",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT_ID: &str = "12345678-1234-4234-8234-123456789abc";
    const GENERATION_ID: &str = "87654321-4321-4321-8321-cba987654321";
    const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

    #[test]
    fn preserves_storage_schema_constants() {
        assert_eq!(DATABASE_NAME, "resource_encryption");
        assert_eq!(DATABASE_VERSION, 1);
        assert_eq!(VAULT_STORE_NAME, "vaults");
        assert_eq!(VAULT_STORE_KEY_PATH, "account_id");
        assert_eq!(RECORD_SCHEMA_VERSION, 1);
        assert_eq!(MAX_ACCOUNT_ID_LENGTH, 256);
        assert_eq!(MAX_DATABASE_NAME_LENGTH, 256);
        assert_eq!(MAX_SAFE_INTEGER, (1_u64 << 53) - 1);
        assert_eq!(MAX_VAULT_RECORD_SIZE, 128 * 1024);
    }

    #[test]
    fn accepts_valid_account_identifiers() {
        for account_id in [
            "account-1",
            "user@example.com",
            VAULT_ID,
            "account with spaces",
            "account/tenant/user",
        ] {
            assert!(validate_account_id(account_id).is_ok());
        }
    }

    #[test]
    fn rejects_empty_account_identifier() {
        assert_eq!(
            validate_account_id(""),
            Err(StorageError::InvalidArgument("Invalid account identifier"))
        );
    }

    #[test]
    fn rejects_surrounding_account_whitespace() {
        for account_id in [
            " account",
            "account ",
            "\taccount",
            "account\n",
            " ",
            "\u{00A0}account",
            "account\u{FEFF}",
        ] {
            assert!(validate_account_id(account_id).is_err());
        }
    }

    #[test]
    fn preserves_javascript_whitespace_semantics() {
        // JavaScript trim() removes the byte order mark.
        assert!(validate_account_id("\u{FEFF}account").is_err());

        // JavaScript trim() does not remove these characters.
        assert!(validate_account_id("\u{0085}account").is_ok());
        assert!(validate_account_id("\u{180E}account").is_ok());
        assert!(validate_account_id("\u{200B}account").is_ok());
    }

    #[test]
    fn accepts_maximum_account_identifier_length() {
        let account_id = "a".repeat(MAX_ACCOUNT_ID_LENGTH);

        assert!(validate_account_id(&account_id).is_ok());
    }

    #[test]
    fn rejects_excessive_account_identifier_length() {
        let account_id = "a".repeat(MAX_ACCOUNT_ID_LENGTH + 1);

        assert!(validate_account_id(&account_id).is_err());
    }

    #[test]
    fn measures_account_length_in_utf16_code_units() {
        // A BMP character occupies one UTF-16 code unit.
        let bmp = "\u{00E9}".repeat(256);

        assert!(validate_account_id(&bmp).is_ok());

        // A supplementary character occupies two UTF-16 code units.
        let valid = "\u{1F600}".repeat(128);
        let invalid = "\u{1F600}".repeat(129);

        assert!(validate_account_id(&valid).is_ok());
        assert!(validate_account_id(&invalid).is_err());
    }

    #[test]
    fn accepts_valid_database_names() {
        assert!(validate_database_name(DATABASE_NAME).is_ok());
        assert!(validate_database_name("vault-storage-test").is_ok());

        let name = "a".repeat(MAX_DATABASE_NAME_LENGTH);

        assert!(validate_database_name(&name).is_ok());
    }

    #[test]
    fn rejects_invalid_database_names() {
        for name in ["", " ", " database", "database ", "\tdatabase"] {
            assert_eq!(
                validate_database_name(name),
                Err(StorageError::InvalidArgument("Invalid database name"))
            );
        }

        let name = "a".repeat(MAX_DATABASE_NAME_LENGTH + 1);

        assert!(validate_database_name(&name).is_err());
    }

    #[test]
    fn accepts_canonical_vault_identifier() {
        let uuid = validate_vault_id(VAULT_ID).unwrap();

        assert_eq!(uuid.hyphenated().to_string(), VAULT_ID);
    }

    #[test]
    fn rejects_nil_vault_identifier() {
        assert_eq!(
            validate_vault_id(NIL_UUID),
            Err(StorageError::InvalidArgument("Invalid vault identifier"))
        );
    }

    #[test]
    fn rejects_noncanonical_vault_identifiers() {
        let invalid = [
            String::new(),
            "invalid-uuid".to_owned(),
            VAULT_ID.to_uppercase(),
            VAULT_ID.replace('-', ""),
            format!("{{{VAULT_ID}}}"),
            format!("urn:uuid:{VAULT_ID}"),
            format!(" {VAULT_ID}"),
            format!("{VAULT_ID} "),
        ];

        for value in invalid {
            assert!(validate_vault_id(&value).is_err());
        }
    }

    #[test]
    fn accepts_canonical_generation_identifier() {
        let uuid = validate_generation_id(GENERATION_ID).unwrap();

        assert_eq!(uuid.hyphenated().to_string(), GENERATION_ID);
    }

    #[test]
    fn rejects_nil_generation_identifier() {
        assert_eq!(
            validate_generation_id(NIL_UUID),
            Err(StorageError::InvalidArgument(
                "Invalid vault generation identifier"
            ))
        );
    }

    #[test]
    fn rejects_noncanonical_generation_identifiers() {
        let invalid = [
            String::new(),
            "invalid-generation".to_owned(),
            GENERATION_ID.to_uppercase(),
            GENERATION_ID.replace('-', ""),
            format!("{{{GENERATION_ID}}}"),
        ];

        for value in invalid {
            assert!(validate_generation_id(&value).is_err());
        }
    }

    #[test]
    fn accepts_valid_revisions() {
        for revision in [1, 2, 100, MAX_SAFE_INTEGER] {
            assert!(validate_revision(revision).is_ok());
        }
    }

    #[test]
    fn rejects_zero_revision() {
        assert_eq!(
            validate_revision(0),
            Err(StorageError::InvalidArgument("Invalid vault revision"))
        );
    }

    #[test]
    fn rejects_revision_above_safe_integer_limit() {
        assert!(validate_revision(MAX_SAFE_INTEGER + 1).is_err());
        assert!(validate_revision(u64::MAX).is_err());
    }

    #[test]
    fn accepts_valid_timestamps() {
        for timestamp in [0, 1, 1_800_000_000_000, MAX_SAFE_INTEGER] {
            assert!(validate_timestamp(timestamp).is_ok());
        }
    }

    #[test]
    fn rejects_timestamp_above_safe_integer_limit() {
        assert!(validate_timestamp(MAX_SAFE_INTEGER + 1).is_err());
        assert!(validate_timestamp(u64::MAX).is_err());
    }
}
