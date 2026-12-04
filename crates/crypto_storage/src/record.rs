//! Persistent vault record representation.
//!
//! Vault records contain encrypted master key envelopes
//! and local persistence metadata.
//!
//! Plaintext cryptographic keys are never stored here.

use crypto_core::context::generate_id;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{StorageError, StorageResult},
    schema::{
        MAX_SAFE_INTEGER, MAX_VAULT_RECORD_SIZE, RECORD_SCHEMA_VERSION, validate_account_id,
        validate_generation_id, validate_master_envelope, validate_revision, validate_timestamp,
        validate_vault_id,
    },
};

/// Serializable representation of a persistent vault record.
///
/// Values obtained from persistent storage are untrusted
/// until converted into a validated VaultRecord.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredVaultRecord {
    pub(crate) schema_version: u32,
    pub(crate) account_id: String,
    pub(crate) vault_id: String,
    pub(crate) generation_id: String,
    pub(crate) revision: u64,
    pub(crate) master_envelope: String,
    pub(crate) created_at: u64,
    pub(crate) updated_at: u64,
}

/// Schema header used to identify serialized record versions.
///
/// Additional fields are intentionally ignored at this stage.
/// Full record validation is performed separately.
#[derive(Deserialize)]
struct StoredVaultRecordHeader {
    schema_version: u32,
}

/// Validated persistent vault record.
///
/// Fields remain private to preserve record invariants.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultRecord {
    account_id: String,
    vault_id: Uuid,
    generation_id: Uuid,
    revision: u64,
    master_envelope: String,
    created_at: u64,
    updated_at: u64,
}

/// Convert an argument validation error into a record error.
fn map_record_error(error: StorageError) -> StorageError {
    match error {
        StorageError::InvalidArgument(message) => StorageError::InvalidRecord(message),
        other => other,
    }
}

/// Generate a fresh local vault installation identifier.
///
/// Uses the secure random source provided by the
/// cryptographic core.
fn generate_generation_id() -> StorageResult<Uuid> {
    generate_id()
        .map_err(|_| StorageError::StorageFailed("Unable to generate vault generation identifier"))
}

impl TryFrom<StoredVaultRecord> for VaultRecord {
    type Error = StorageError;

    fn try_from(record: StoredVaultRecord) -> StorageResult<Self> {
        if record.schema_version != RECORD_SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema(
                "Unsupported vault record schema",
            ));
        }

        validate_account_id(&record.account_id).map_err(map_record_error)?;

        let vault_id = validate_vault_id(&record.vault_id).map_err(map_record_error)?;

        let generation_id =
            validate_generation_id(&record.generation_id).map_err(map_record_error)?;

        validate_revision(record.revision).map_err(map_record_error)?;

        validate_timestamp(record.created_at).map_err(map_record_error)?;

        validate_timestamp(record.updated_at).map_err(map_record_error)?;

        validate_master_envelope(&record.master_envelope, vault_id).map_err(map_record_error)?;

        if record.updated_at < record.created_at {
            return Err(StorageError::InvalidRecord(
                "Invalid vault record timestamps",
            ));
        }

        Ok(Self {
            account_id: record.account_id,
            vault_id,
            generation_id,
            revision: record.revision,
            master_envelope: record.master_envelope,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }
}

impl From<&VaultRecord> for StoredVaultRecord {
    fn from(record: &VaultRecord) -> Self {
        Self {
            schema_version: RECORD_SCHEMA_VERSION,
            account_id: record.account_id.clone(),
            vault_id: record.vault_id.to_string(),
            generation_id: record.generation_id.to_string(),
            revision: record.revision,
            master_envelope: record.master_envelope.clone(),
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

impl VaultRecord {
    /// Return the persistent record schema version.
    pub const fn schema_version(&self) -> u32 {
        RECORD_SCHEMA_VERSION
    }

    /// Return the application account identifier.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Return the permanent cryptographic vault identity.
    pub const fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    /// Return the local vault generation identifier.
    pub const fn generation_id(&self) -> Uuid {
        self.generation_id
    }

    /// Return the current record revision.
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Return the encrypted master key envelope.
    pub fn master_envelope(&self) -> &str {
        &self.master_envelope
    }

    /// Return the record creation timestamp.
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Return the last modification timestamp.
    pub const fn updated_at(&self) -> u64 {
        self.updated_at
    }

    /// Parse and validate a serialized vault record.
    ///
    /// Rejects oversized input, unsupported schema versions
    /// and invalid record representations before constructing
    /// a validated record.
    pub fn from_json(json: &str) -> StorageResult<Self> {
        if json.is_empty() || json.len() > MAX_VAULT_RECORD_SIZE {
            return Err(StorageError::InvalidRecord(
                "Invalid serialized vault record size",
            ));
        }

        if !json.trim_start().starts_with('{') {
            return Err(StorageError::InvalidRecord(
                "Invalid serialized vault record",
            ));
        }

        let header: StoredVaultRecordHeader = serde_json::from_str(json)
            .map_err(|_| StorageError::InvalidRecord("Invalid serialized vault record"))?;

        if header.schema_version != RECORD_SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema(
                "Unsupported vault record schema",
            ));
        }

        let record: StoredVaultRecord = serde_json::from_str(json)
            .map_err(|_| StorageError::InvalidRecord("Invalid serialized vault record"))?;

        Self::try_from(record)
    }

    /// Serialize a validated vault record.
    pub fn to_json(&self) -> StorageResult<String> {
        let json = serde_json::to_string(&StoredVaultRecord::from(self))
            .map_err(|_| StorageError::StorageFailed("Unable to serialize vault record"))?;

        if json.len() > MAX_VAULT_RECORD_SIZE {
            return Err(StorageError::StorageFailed(
                "Serialized vault record size limit exceeded",
            ));
        }

        Ok(json)
    }

    /// Create an initial local vault record.
    ///
    /// Every newly constructed record receives an independent
    /// generation identifier and starts at revision 1.
    ///
    /// The timestamp is supplied by the caller in Unix
    /// milliseconds.
    pub fn create(
        account_id: &str,
        vault_id: Uuid,
        master_envelope: &str,
        timestamp: u64,
    ) -> StorageResult<Self> {
        validate_account_id(account_id)?;
        validate_master_envelope(master_envelope, vault_id)?;
        validate_timestamp(timestamp)?;

        Ok(Self {
            account_id: account_id.to_owned(),
            vault_id,
            generation_id: generate_generation_id()?,
            revision: 1,
            master_envelope: master_envelope.to_owned(),
            created_at: timestamp,
            updated_at: timestamp,
        })
    }

    /// Prepare an initial record for persistent creation.
    ///
    /// Every persistent creation must receive a fresh generation
    /// identifier, even when the caller reuses a previously
    /// constructed record.
    ///
    /// The original record remains unchanged.
    pub fn prepare_for_creation(&self) -> StorageResult<Self> {
        if self.revision != 1 {
            return Err(StorageError::InvalidArgument(
                "Initial vault revision must be 1",
            ));
        }

        Ok(Self {
            generation_id: generate_generation_id()?,
            ..self.clone()
        })
    }

    /// Construct the next revision of an existing vault record.
    ///
    /// Account, vault and generation identities remain unchanged.
    ///
    /// The original record is preserved. The modification
    /// timestamp never moves backwards.
    pub fn revise(&self, master_envelope: &str, timestamp: u64) -> StorageResult<Self> {
        validate_master_envelope(master_envelope, self.vault_id)?;

        validate_timestamp(timestamp)?;

        if self.revision == MAX_SAFE_INTEGER {
            return Err(StorageError::InvalidRecord("Vault revision limit exceeded"));
        }

        Ok(Self {
            account_id: self.account_id.clone(),
            vault_id: self.vault_id,
            generation_id: self.generation_id,
            revision: self.revision + 1,
            master_envelope: master_envelope.to_owned(),
            created_at: self.created_at,
            updated_at: timestamp.max(self.updated_at),
        })
    }

    /// Verify the expected vault installation and revision.
    ///
    /// All three values must match to permit an operation
    /// against an existing persistent record.
    pub fn assert_revision(
        &self,
        expected_vault_id: Uuid,
        expected_generation_id: Uuid,
        expected_revision: u64,
    ) -> StorageResult<()> {
        if expected_vault_id.is_nil() {
            return Err(StorageError::InvalidArgument("Invalid vault identifier"));
        }

        if expected_generation_id.is_nil() {
            return Err(StorageError::InvalidArgument(
                "Invalid vault generation identifier",
            ));
        }

        validate_revision(expected_revision)?;

        if self.vault_id != expected_vault_id
            || self.generation_id != expected_generation_id
            || self.revision != expected_revision
        {
            return Err(StorageError::VaultConflict);
        }

        Ok(())
    }

    /// Verify that the record belongs to the expected account.
    ///
    /// A record retrieved from persistent storage must match
    /// the account identifier used to retrieve it.
    pub fn assert_account(&self, expected_account_id: &str) -> StorageResult<()> {
        validate_account_id(expected_account_id)?;

        if self.account_id != expected_account_id {
            return Err(StorageError::InvalidRecord("Stored vault account mismatch"));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::OnceLock;

    use crypto_core::{
        context::VaultIdentity, envelope::MasterKeyEnvelope, key_derivation::KdfParameters,
        key_manager::MasterKey,
    };

    const ACCOUNT_ID: &str = "test-account-001";

    const VAULT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    const GENERATION_ID: &str = "550e8400-e29b-41d4-a716-446655440010";

    const OTHER_VAULT_ID: &str = "550e8400-e29b-41d4-a716-446655440001";

    const TIMESTAMP: u64 = 1_796_202_000_000;

    static MASTER_ENVELOPE: OnceLock<String> = OnceLock::new();

    fn make_envelope() -> String {
        MASTER_ENVELOPE
            .get_or_init(|| {
                let identity = VaultIdentity {
                    vault_id: Uuid::parse_str(VAULT_ID).unwrap(),
                };

                let master_key = MasterKey::generate().unwrap();

                MasterKeyEnvelope::create(
                    &identity,
                    &master_key,
                    b"storage-test-passphrase",
                    &KdfParameters::default(),
                )
                .unwrap()
                .to_json()
                .unwrap()
            })
            .clone()
    }

    fn make_stored_record() -> StoredVaultRecord {
        StoredVaultRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            account_id: ACCOUNT_ID.to_owned(),
            vault_id: VAULT_ID.to_owned(),
            generation_id: GENERATION_ID.to_owned(),
            revision: 1,
            master_envelope: make_envelope(),
            created_at: TIMESTAMP,
            updated_at: TIMESTAMP,
        }
    }

    fn expect_record_error(record: StoredVaultRecord, expected_code: &str) {
        let error = VaultRecord::try_from(record)
            .err()
            .expect("Expected record validation failure");

        assert_eq!(error.code(), expected_code);
    }

    static UPDATED_MASTER_ENVELOPE: OnceLock<String> = OnceLock::new();

    fn make_updated_envelope() -> String {
        UPDATED_MASTER_ENVELOPE
            .get_or_init(|| {
                let envelope = MasterKeyEnvelope::from_json(&make_envelope()).unwrap();

                crypto_core::backup::change_passphrase(
                    &envelope,
                    &envelope.identity(),
                    b"storage-test-passphrase",
                    b"updated-storage-test-passphrase",
                    &KdfParameters::default(),
                )
                .unwrap()
                .to_json()
                .unwrap()
            })
            .clone()
    }

    fn make_record() -> VaultRecord {
        VaultRecord::try_from(make_stored_record()).unwrap()
    }

    fn create_record() -> VaultRecord {
        VaultRecord::create(
            ACCOUNT_ID,
            Uuid::parse_str(VAULT_ID).unwrap(),
            &make_envelope(),
            TIMESTAMP,
        )
        .unwrap()
    }

    #[test]
    fn accepts_valid_master_envelope() {
        let vault_id = Uuid::parse_str(VAULT_ID).unwrap();

        assert!(validate_master_envelope(&make_envelope(), vault_id).is_ok());
    }

    #[test]
    fn rejects_empty_master_envelope() {
        let vault_id = Uuid::parse_str(VAULT_ID).unwrap();

        assert!(validate_master_envelope("", vault_id).is_err());
    }

    #[test]
    fn rejects_malformed_master_envelope() {
        let vault_id = Uuid::parse_str(VAULT_ID).unwrap();

        for envelope in ["{", "null", "[]", "{}"] {
            assert!(validate_master_envelope(envelope, vault_id).is_err());
        }
    }

    #[test]
    fn rejects_oversized_master_envelope() {
        let vault_id = Uuid::parse_str(VAULT_ID).unwrap();

        let envelope = "a".repeat(crypto_core::envelope::MAX_MASTER_ENVELOPE_SIZE + 1);

        assert!(validate_master_envelope(&envelope, vault_id).is_err());
    }

    #[test]
    fn rejects_nil_expected_vault_identity() {
        assert!(validate_master_envelope(&make_envelope(), Uuid::nil()).is_err());
    }

    #[test]
    fn rejects_mismatched_master_envelope_identity() {
        let other_id = Uuid::parse_str(OTHER_VAULT_ID).unwrap();

        assert_eq!(
            validate_master_envelope(&make_envelope(), other_id),
            Err(StorageError::InvalidArgument(
                "Master envelope identity mismatch"
            ))
        );
    }

    #[test]
    fn rejects_synthetic_master_envelope() {
        let envelope = serde_json::json!({
            "version": 1,
            "identity": {
                "vault_id": VAULT_ID
            }
        });

        let vault_id = Uuid::parse_str(VAULT_ID).unwrap();

        assert!(validate_master_envelope(&envelope.to_string(), vault_id).is_err());
    }

    #[test]
    fn accepts_valid_stored_record() {
        let record = VaultRecord::try_from(make_stored_record()).unwrap();

        assert_eq!(record.schema_version(), RECORD_SCHEMA_VERSION);

        assert_eq!(record.account_id(), ACCOUNT_ID);
        assert_eq!(record.vault_id().to_string(), VAULT_ID);

        assert_eq!(record.generation_id().to_string(), GENERATION_ID);

        assert_eq!(record.revision(), 1);
        assert_eq!(record.master_envelope(), make_envelope());
        assert_eq!(record.created_at(), TIMESTAMP);
        assert_eq!(record.updated_at(), TIMESTAMP);
    }

    #[test]
    fn rejects_unsupported_record_schema() {
        let mut record = make_stored_record();

        record.schema_version += 1;

        expect_record_error(record, "UNSUPPORTED_SCHEMA");
    }

    #[test]
    fn rejects_invalid_account_identifier() {
        let mut record = make_stored_record();

        record.account_id.clear();

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_invalid_vault_identifier() {
        let mut record = make_stored_record();

        record.vault_id = "invalid".to_owned();

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_noncanonical_vault_identifier() {
        let mut record = make_stored_record();

        record.vault_id = VAULT_ID.to_uppercase();

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_invalid_generation_identifier() {
        let mut record = make_stored_record();

        record.generation_id = Uuid::nil().to_string();

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_invalid_revision() {
        let mut record = make_stored_record();

        record.revision = 0;

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_unsafe_revision() {
        let mut record = make_stored_record();

        record.revision = crate::schema::MAX_SAFE_INTEGER + 1;

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_invalid_record_envelope() {
        let mut record = make_stored_record();

        record.master_envelope = "{}".to_owned();

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_record_envelope_identity_mismatch() {
        let mut record = make_stored_record();

        record.vault_id = OTHER_VAULT_ID.to_owned();

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_inconsistent_timestamps() {
        let mut record = make_stored_record();

        record.updated_at = record.created_at - 1;

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn rejects_unsafe_timestamp() {
        let mut record = make_stored_record();

        record.updated_at = crate::schema::MAX_SAFE_INTEGER + 1;

        expect_record_error(record, "INVALID_RECORD");
    }

    #[test]
    fn preserves_record_json_roundtrip() {
        let original = VaultRecord::try_from(make_stored_record()).unwrap();

        let json = original.to_json().unwrap();

        let restored = VaultRecord::from_json(&json).unwrap();

        assert!(original == restored);
    }

    #[test]
    fn preserves_serialized_record_format() {
        let record = VaultRecord::try_from(make_stored_record()).unwrap();

        let value: serde_json::Value = serde_json::from_str(&record.to_json().unwrap()).unwrap();

        assert_eq!(value.as_object().unwrap().len(), 8);

        assert_eq!(value["schema_version"], RECORD_SCHEMA_VERSION);
        assert_eq!(value["account_id"], ACCOUNT_ID);
        assert_eq!(value["vault_id"], VAULT_ID);
        assert_eq!(value["generation_id"], GENERATION_ID);
        assert_eq!(value["revision"], 1);
        assert_eq!(value["master_envelope"], make_envelope());
        assert_eq!(value["created_at"], TIMESTAMP);
        assert_eq!(value["updated_at"], TIMESTAMP);
    }

    #[test]
    fn rejects_missing_serialized_fields() {
        let mut value = serde_json::to_value(make_stored_record()).unwrap();

        value.as_object_mut().unwrap().remove("master_envelope");

        let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn rejects_additional_sensitive_fields() {
        for field in ["passphrase", "master_key", "resource_key", "plaintext"] {
            let mut value = serde_json::to_value(make_stored_record()).unwrap();

            value[field] = serde_json::json!("synthetic-sensitive-value");

            let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

            assert_eq!(error.code(), "INVALID_RECORD");
        }
    }

    #[test]
    fn rejects_invalid_serialized_record_types() {
        for json in ["null", "[]", "123", "\"record\"", "{}"] {
            let error = VaultRecord::from_json(json).err().unwrap();

            assert_eq!(error.code(), "INVALID_RECORD");
        }
    }

    #[test]
    fn rejects_invalid_serialized_numeric_values() {
        for revision in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("1"),
            serde_json::json!(null),
        ] {
            let mut value = serde_json::to_value(make_stored_record()).unwrap();

            value["revision"] = revision;

            let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

            assert_eq!(error.code(), "INVALID_RECORD");
        }
    }

    #[test]
    fn creates_initial_vault_record() {
        let record = create_record();

        assert_eq!(record.account_id(), ACCOUNT_ID);
        assert_eq!(record.vault_id().to_string(), VAULT_ID);
        assert!(!record.generation_id().is_nil());
        assert_eq!(record.generation_id().get_version_num(), 4);
        assert_eq!(record.revision(), 1);
        assert_eq!(record.master_envelope(), make_envelope());
        assert_eq!(record.created_at(), TIMESTAMP);
        assert_eq!(record.updated_at(), TIMESTAMP);
    }

    #[test]
    fn creates_independent_generation_identifiers() {
        let first = create_record();
        let second = create_record();

        assert_eq!(first.vault_id(), second.vault_id());
        assert_eq!(first.revision(), second.revision());

        assert_ne!(first.generation_id(), second.generation_id());
    }

    #[test]
    fn rejects_creation_with_invalid_account() {
        let result = VaultRecord::create(
            "",
            Uuid::parse_str(VAULT_ID).unwrap(),
            &make_envelope(),
            TIMESTAMP,
        );

        assert_eq!(result.err().unwrap().code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_creation_with_nil_vault_identity() {
        let result = VaultRecord::create(ACCOUNT_ID, Uuid::nil(), &make_envelope(), TIMESTAMP);

        assert_eq!(result.err().unwrap().code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_creation_with_mismatched_envelope() {
        let result = VaultRecord::create(
            ACCOUNT_ID,
            Uuid::parse_str(OTHER_VAULT_ID).unwrap(),
            &make_envelope(),
            TIMESTAMP,
        );

        assert_eq!(result.err().unwrap().code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_creation_with_invalid_timestamp() {
        let result = VaultRecord::create(
            ACCOUNT_ID,
            Uuid::parse_str(VAULT_ID).unwrap(),
            &make_envelope(),
            MAX_SAFE_INTEGER + 1,
        );

        assert_eq!(result.err().unwrap().code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn renews_generation_for_persistent_creation() {
        let original = create_record();

        let prepared = original.prepare_for_creation().unwrap();

        assert_ne!(original.generation_id(), prepared.generation_id());

        assert_eq!(original.account_id(), prepared.account_id());
        assert_eq!(original.vault_id(), prepared.vault_id());
        assert_eq!(original.revision(), prepared.revision());

        assert_eq!(original.master_envelope(), prepared.master_envelope());

        assert_eq!(original.created_at(), prepared.created_at());
        assert_eq!(original.updated_at(), prepared.updated_at());
    }

    #[test]
    fn renews_generation_when_creation_input_is_reused() {
        let original = create_record();

        let first = original.prepare_for_creation().unwrap();
        let second = original.prepare_for_creation().unwrap();

        assert_ne!(first.generation_id(), second.generation_id());

        assert_eq!(first.vault_id(), second.vault_id());
        assert_eq!(first.revision(), second.revision());
    }

    #[test]
    fn rejects_persistent_creation_with_noninitial_revision() {
        let original = create_record();

        let revised = original
            .revise(&make_updated_envelope(), TIMESTAMP + 1000)
            .unwrap();

        let error = revised.prepare_for_creation().err().unwrap();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn creates_next_vault_revision() {
        let original = make_record();
        let envelope = make_updated_envelope();

        let updated = original.revise(&envelope, TIMESTAMP + 1000).unwrap();

        assert_eq!(updated.revision(), 2);
        assert_eq!(updated.master_envelope(), envelope);
        assert_eq!(updated.account_id(), original.account_id());
        assert_eq!(updated.vault_id(), original.vault_id());

        assert_eq!(updated.generation_id(), original.generation_id());

        assert_eq!(updated.created_at(), TIMESTAMP);
        assert_eq!(updated.updated_at(), TIMESTAMP + 1000);
    }

    #[test]
    fn preserves_original_record_after_revision() {
        let original = make_record();
        let snapshot = original.clone();

        let updated = original
            .revise(&make_updated_envelope(), TIMESTAMP + 1000)
            .unwrap();

        assert!(original == snapshot);
        assert!(original != updated);
    }

    #[test]
    fn preserves_generation_across_multiple_revisions() {
        let original = make_record();

        let second = original
            .revise(&make_updated_envelope(), TIMESTAMP + 1000)
            .unwrap();

        let third = second.revise(&make_envelope(), TIMESTAMP + 2000).unwrap();

        assert_eq!(third.revision(), 3);

        assert_eq!(second.generation_id(), original.generation_id());

        assert_eq!(third.generation_id(), original.generation_id());
    }

    #[test]
    fn preserves_timestamp_when_clock_moves_backwards() {
        let original = make_record();

        let updated = original
            .revise(&make_updated_envelope(), TIMESTAMP - 1000)
            .unwrap();

        assert_eq!(updated.updated_at(), TIMESTAMP);
        assert_eq!(updated.revision(), 2);
    }

    #[test]
    fn preserves_latest_timestamp_across_revisions() {
        let original = make_record();

        let second = original
            .revise(&make_updated_envelope(), TIMESTAMP + 2000)
            .unwrap();

        let third = second.revise(&make_envelope(), TIMESTAMP + 1000).unwrap();

        assert_eq!(third.updated_at(), TIMESTAMP + 2000);
        assert_eq!(third.revision(), 3);
    }

    #[test]
    fn accepts_maximum_revision() {
        let mut stored = make_stored_record();
        stored.revision = MAX_SAFE_INTEGER - 1;

        let original = VaultRecord::try_from(stored).unwrap();

        let updated = original
            .revise(&make_updated_envelope(), TIMESTAMP + 1000)
            .unwrap();

        assert_eq!(updated.revision(), MAX_SAFE_INTEGER);
    }

    #[test]
    fn rejects_revision_overflow() {
        let mut stored = make_stored_record();
        stored.revision = MAX_SAFE_INTEGER;

        let original = VaultRecord::try_from(stored).unwrap();

        let error = original
            .revise(&make_updated_envelope(), TIMESTAMP + 1000)
            .err()
            .unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn rejects_revision_with_invalid_envelope() {
        let original = make_record();

        let error = original.revise("{}", TIMESTAMP + 1000).err().unwrap();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_revision_with_mismatched_envelope() {
        let original = make_record();

        let mut envelope: serde_json::Value = serde_json::from_str(&make_envelope()).unwrap();

        envelope["identity"]["vault_id"] = serde_json::json!(OTHER_VAULT_ID);

        let error = original
            .revise(&envelope.to_string(), TIMESTAMP + 1000)
            .err()
            .unwrap();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_revision_with_invalid_timestamp() {
        let original = make_record();

        let error = original
            .revise(&make_updated_envelope(), MAX_SAFE_INTEGER + 1)
            .err()
            .unwrap();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn preserves_record_after_failed_revision() {
        let original = make_record();
        let snapshot = original.clone();

        assert!(original.revise("{}", TIMESTAMP).is_err());

        assert!(original == snapshot);
    }

    #[test]
    fn accepts_matching_vault_revision() {
        let record = make_record();

        assert!(
            record
                .assert_revision(record.vault_id(), record.generation_id(), record.revision())
                .is_ok()
        );
    }

    #[test]
    fn rejects_stale_vault_revision() {
        let original = make_record();

        let updated = original
            .revise(&make_updated_envelope(), TIMESTAMP + 1000)
            .unwrap();

        let error = updated
            .assert_revision(
                original.vault_id(),
                original.generation_id(),
                original.revision(),
            )
            .unwrap_err();

        assert_eq!(error.code(), "VAULT_CONFLICT");
    }

    #[test]
    fn rejects_different_vault_identity() {
        let record = make_record();

        let error = record
            .assert_revision(
                Uuid::parse_str(OTHER_VAULT_ID).unwrap(),
                record.generation_id(),
                record.revision(),
            )
            .unwrap_err();

        assert_eq!(error.code(), "VAULT_CONFLICT");
    }

    #[test]
    fn rejects_stale_generation_after_restoration() {
        let proposed = create_record();

        let original = proposed.prepare_for_creation().unwrap();
        let restored = proposed.prepare_for_creation().unwrap();

        assert_eq!(original.vault_id(), restored.vault_id());
        assert_eq!(original.revision(), restored.revision());

        let error = restored
            .assert_revision(
                original.vault_id(),
                original.generation_id(),
                original.revision(),
            )
            .unwrap_err();

        assert_eq!(error.code(), "VAULT_CONFLICT");
    }

    #[test]
    fn accepts_current_generation_after_restoration() {
        let proposed = create_record();
        let restored = proposed.prepare_for_creation().unwrap();

        assert!(
            restored
                .assert_revision(
                    restored.vault_id(),
                    restored.generation_id(),
                    restored.revision(),
                )
                .is_ok()
        );
    }

    #[test]
    fn rejects_nil_vault_identity_in_revision_check() {
        let record = make_record();

        let error = record
            .assert_revision(Uuid::nil(), record.generation_id(), record.revision())
            .unwrap_err();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_nil_expected_generation_identity() {
        let record = make_record();

        let error = record
            .assert_revision(record.vault_id(), Uuid::nil(), record.revision())
            .unwrap_err();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_invalid_expected_revision() {
        let record = make_record();

        for revision in [0, MAX_SAFE_INTEGER + 1] {
            let error = record
                .assert_revision(record.vault_id(), record.generation_id(), revision)
                .unwrap_err();

            assert_eq!(error.code(), "INVALID_ARGUMENT");
        }
    }

    #[test]
    fn accepts_matching_account_identifier() {
        let record = make_record();

        assert!(record.assert_account(ACCOUNT_ID).is_ok());
    }

    #[test]
    fn rejects_mismatched_account_identifier() {
        let record = make_record();

        let error = record.assert_account("another-account").unwrap_err();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn rejects_invalid_expected_account_identifier() {
        let record = make_record();

        let error = record.assert_account("").unwrap_err();

        assert_eq!(error.code(), "INVALID_ARGUMENT");
    }

    #[test]
    fn rejects_empty_serialized_record() {
        let error = VaultRecord::from_json("").err().unwrap();

        assert_eq!(
            error,
            StorageError::InvalidRecord("Invalid serialized vault record size"),
        );
    }

    #[test]
    fn rejects_oversized_serialized_record() {
        let mut json = make_record().to_json().unwrap();

        json.push_str(&" ".repeat(MAX_VAULT_RECORD_SIZE));

        let error = VaultRecord::from_json(&json).err().unwrap();

        assert_eq!(
            error,
            StorageError::InvalidRecord("Invalid serialized vault record size"),
        );
    }

    #[test]
    fn accepts_maximum_serialized_record_size() {
        let original = make_record();
        let mut json = original.to_json().unwrap();

        json.push_str(&" ".repeat(MAX_VAULT_RECORD_SIZE - json.len()));

        assert_eq!(json.len(), MAX_VAULT_RECORD_SIZE);

        let restored = VaultRecord::from_json(&json).unwrap();

        assert!(original == restored);
    }

    #[test]
    fn rejects_positional_serialized_record() {
        let record = make_stored_record();

        let value = serde_json::json!([
            record.schema_version,
            record.account_id,
            record.vault_id,
            record.generation_id,
            record.revision,
            record.master_envelope,
            record.created_at,
            record.updated_at,
        ]);

        let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn accepts_serialized_record_with_whitespace() {
        let original = make_record();

        let json = format!(" \n\t{}\n ", original.to_json().unwrap());

        let restored = VaultRecord::from_json(&json).unwrap();

        assert!(original == restored);
    }

    #[test]
    fn rejects_trailing_serialized_record_data() {
        let json = format!("{} {{}}", make_record().to_json().unwrap());

        let error = VaultRecord::from_json(&json).err().unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn rejects_unsupported_serialized_record_schema() {
        let mut record = make_stored_record();

        record.schema_version = RECORD_SCHEMA_VERSION + 1;

        let json = serde_json::to_string(&record).unwrap();

        let error = VaultRecord::from_json(&json).err().unwrap();

        assert_eq!(error.code(), "UNSUPPORTED_SCHEMA");
    }

    #[test]
    fn identifies_future_schema_with_additional_fields() {
        let mut value = serde_json::to_value(make_stored_record()).unwrap();

        value["schema_version"] = serde_json::json!(RECORD_SCHEMA_VERSION + 1);

        value["future_metadata"] = serde_json::json!({"version": 2});

        let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

        assert_eq!(error.code(), "UNSUPPORTED_SCHEMA");
    }

    #[test]
    fn rejects_missing_serialized_schema_version() {
        let mut value = serde_json::to_value(make_stored_record()).unwrap();

        value.as_object_mut().unwrap().remove("schema_version");

        let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn rejects_invalid_serialized_schema_version() {
        for version in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("1"),
            serde_json::json!(null),
        ] {
            let mut value = serde_json::to_value(make_stored_record()).unwrap();

            value["schema_version"] = version;

            let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

            assert_eq!(error.code(), "INVALID_RECORD");
        }
    }

    #[test]
    fn rejects_duplicate_serialized_record_fields() {
        let value = serde_json::to_value(make_stored_record()).unwrap();

        let json = value.to_string();

        for field in [
            "schema_version",
            "account_id",
            "vault_id",
            "generation_id",
            "revision",
            "master_envelope",
            "created_at",
            "updated_at",
        ] {
            let duplicate = format!("{{\"{}\":{},{}", field, value[field], &json[1..]);

            let error = VaultRecord::from_json(&duplicate).err().unwrap();

            assert_eq!(error.code(), "INVALID_RECORD", "Duplicate field: {field}");
        }
    }

    #[test]
    fn rejects_conflicting_serialized_schema_versions() {
        let json = make_record().to_json().unwrap();

        let duplicate = format!("{{\"schema_version\":2,{}", &json[1..]);

        let error = VaultRecord::from_json(&duplicate).err().unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[test]
    fn rejects_unknown_current_schema_fields() {
        let mut value = serde_json::to_value(make_stored_record()).unwrap();

        value["unknown_metadata"] = serde_json::json!("unexpected");

        let error = VaultRecord::from_json(&value.to_string()).err().unwrap();

        assert_eq!(error.code(), "INVALID_RECORD");
    }
}
