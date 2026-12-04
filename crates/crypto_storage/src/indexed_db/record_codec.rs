//! Conversion between validated vault records and IndexedDB objects.
//!
//! Converts validated vault records to and from IndexedDB objects.
//! Values retrieved from IndexedDB remain untrusted until validated.

use js_sys::{Array, JSON, Object, Reflect};
use wasm_bindgen::{JsCast, JsValue};

use crate::{
    error::{StorageError, StorageResult},
    record::VaultRecord,
    schema::{MAX_SAFE_INTEGER, MAX_VAULT_RECORD_SIZE, RECORD_SCHEMA_VERSION},
};

const RECORD_FIELDS: [&str; 8] = [
    "schema_version",
    "account_id",
    "vault_id",
    "generation_id",
    "revision",
    "master_envelope",
    "created_at",
    "updated_at",
];

/// Construct an invalid record error.
fn invalid_record() -> StorageError {
    StorageError::InvalidRecord("Invalid IndexedDB vault record")
}

/// Read an enumerable own data property.
///
/// Accessor properties are rejected without invoking their getters.
fn read_field(object: &Object, field: &str) -> StorageResult<JsValue> {
    let descriptor = Reflect::get_own_property_descriptor(object, &JsValue::from_str(field))
        .map_err(|_| invalid_record())?;

    if descriptor.is_undefined() {
        return Err(invalid_record());
    }

    let descriptor: Object = descriptor.dyn_into().map_err(|_| invalid_record())?;

    let enumerable = Reflect::get(&descriptor, &JsValue::from_str("enumerable"))
        .map_err(|_| invalid_record())?;

    let keys = Reflect::own_keys(&descriptor).map_err(|_| invalid_record())?;

    let has_value = keys
        .iter()
        .any(|key| key.as_string().as_deref() == Some("value"));

    if enumerable.as_bool() != Some(true) || !has_value {
        return Err(invalid_record());
    }

    Reflect::get(&descriptor, &JsValue::from_str("value")).map_err(|_| invalid_record())
}

/// Validate the JavaScript object representation.
///
/// Accept ordinary objects and objects with a null prototype.
/// Reject arrays, primitive values and custom prototypes.
fn validate_object(value: &JsValue) -> StorageResult<&Object> {
    if value.is_null() || !value.is_object() || Array::is_array(value) {
        return Err(invalid_record());
    }

    // The value has already been checked as a JavaScript object.
    // A checked Object cast would reject null-prototype objects.
    let object: &Object = value.unchecked_ref();

    let prototype = Reflect::get_prototype_of(object).map_err(|_| invalid_record())?;

    let plain_object = Object::new();

    let plain_prototype = Reflect::get_prototype_of(&plain_object).map_err(|_| invalid_record())?;

    if !prototype.is_null() && !Object::is(&prototype, &plain_prototype) {
        return Err(invalid_record());
    }

    Ok(object)
}

/// Validate the complete set of own property keys.
fn validate_fields(object: &Object) -> StorageResult<()> {
    let keys = Reflect::own_keys(object).map_err(|_| invalid_record())?;

    if keys.length() as usize != RECORD_FIELDS.len() {
        return Err(invalid_record());
    }

    for key in keys.iter() {
        let field = key.as_string().ok_or_else(invalid_record)?;

        if !RECORD_FIELDS.contains(&field.as_str()) {
            return Err(invalid_record());
        }
    }

    Ok(())
}

/// Read a JavaScript string without accepting lossy conversion.
///
/// JavaScript strings containing unpaired UTF-16 surrogates
/// cannot be represented faithfully as Rust strings.
fn read_string(value: &JsValue) -> StorageResult<String> {
    let string = value.as_string().ok_or_else(invalid_record)?;

    if !Object::is(value, &JsValue::from_str(&string)) {
        return Err(invalid_record());
    }

    if string.len() > MAX_VAULT_RECORD_SIZE {
        return Err(invalid_record());
    }

    Ok(string)
}

/// Read a non-negative JavaScript safe integer.
///
/// Numeric strings, BigInt, fractional values, NaN and
/// infinity are rejected without coercion.
fn read_integer(value: &JsValue) -> StorageResult<u64> {
    let number = value.as_f64().ok_or_else(invalid_record)?;

    if !number.is_finite()
        || number < 0.0
        || number.fract() != 0.0
        || number > MAX_SAFE_INTEGER as f64
    {
        return Err(invalid_record());
    }

    Ok(number as u64)
}

/// Encode a validated vault record as an IndexedDB object.
///
/// JSON parsing is applied only to trusted Rust-generated
/// serialization. Numeric fields remain JavaScript Numbers.
pub fn encode_record(record: &VaultRecord) -> StorageResult<JsValue> {
    let json = record.to_json()?;

    JSON::parse(&json)
        .map_err(|_| StorageError::StorageFailed("Unable to encode IndexedDB vault record"))
}

/// Decode and validate an untrusted IndexedDB record.
///
/// Only expected enumerable own data properties are accepted.
/// Semantic validation remains the responsibility of VaultRecord.
pub fn decode_record(value: &JsValue) -> StorageResult<VaultRecord> {
    let object = validate_object(value)?;

    let version = read_integer(&read_field(object, "schema_version")?)?;

    let version = u32::try_from(version).map_err(|_| invalid_record())?;

    if version != RECORD_SCHEMA_VERSION {
        return Err(StorageError::UnsupportedSchema(
            "Unsupported vault record schema",
        ));
    }

    validate_fields(object)?;

    let mut fields = serde_json::Map::new();

    for field in RECORD_FIELDS {
        let value = read_field(object, field)?;

        let value = match field {
            "schema_version" | "revision" | "created_at" | "updated_at" => {
                serde_json::Value::from(read_integer(&value)?)
            }

            _ => serde_json::Value::from(read_string(&value)?),
        };

        fields.insert(field.to_owned(), value);
    }

    let json = serde_json::Value::Object(fields).to_string();

    VaultRecord::from_json(&json)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::OnceCell;

    use crypto_core::{
        context::VaultIdentity, envelope::MasterKeyEnvelope, key_derivation::KdfParameters,
        key_manager::MasterKey,
    };

    use uuid::Uuid;
    use wasm_bindgen_test::wasm_bindgen_test;

    const ACCOUNT_ID: &str = "test-account-001";

    const VAULT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    const TIMESTAMP: u64 = 1_796_202_000_000;

    thread_local! {
        static TEST_RECORD: OnceCell<VaultRecord> =
            const { OnceCell::new() };
    }

    /// Reuse an encrypted test envelope across tests.
    fn make_record() -> VaultRecord {
        TEST_RECORD.with(|record| {
            record
                .get_or_init(|| {
                    let vault_id = Uuid::parse_str(VAULT_ID).unwrap();

                    let identity = VaultIdentity { vault_id };

                    let master_key = MasterKey::generate().unwrap();

                    let envelope = MasterKeyEnvelope::create(
                        &identity,
                        &master_key,
                        b"record-codec-test-passphrase",
                        &KdfParameters::default(),
                    )
                    .unwrap()
                    .to_json()
                    .unwrap();

                    VaultRecord::create(ACCOUNT_ID, vault_id, &envelope, TIMESTAMP).unwrap()
                })
                .clone()
        })
    }

    fn make_object() -> JsValue {
        encode_record(&make_record()).unwrap()
    }

    fn set_field(object: &JsValue, field: &str, value: &JsValue) {
        assert!(Reflect::set(object, &JsValue::from_str(field), value).unwrap());
    }

    fn expect_invalid(value: &JsValue) {
        let error = decode_record(value).err().expect("Expected invalid record");

        assert_eq!(error.code(), "INVALID_RECORD");
    }

    #[wasm_bindgen_test]
    fn preserves_record_roundtrip() {
        let original = make_record();

        let encoded = encode_record(&original).unwrap();

        let restored = decode_record(&encoded).unwrap();

        assert!(original == restored);
    }

    #[wasm_bindgen_test]
    fn preserves_record_fields() {
        let encoded = make_object();

        let keys = Reflect::own_keys(&encoded).unwrap();

        assert_eq!(keys.length() as usize, RECORD_FIELDS.len());

        for field in RECORD_FIELDS {
            assert!(
                keys.iter()
                    .any(|key| { key.as_string().as_deref() == Some(field) })
            );
        }
    }

    #[wasm_bindgen_test]
    fn preserves_javascript_numeric_types() {
        let encoded = make_object();

        for field in ["schema_version", "revision", "created_at", "updated_at"] {
            let value = Reflect::get(&encoded, &JsValue::from_str(field)).unwrap();

            assert!(value.as_f64().is_some());
        }
    }

    #[wasm_bindgen_test]
    fn preserves_maximum_safe_integer() {
        let encoded = make_object();

        set_field(
            &encoded,
            "revision",
            &JsValue::from_f64(MAX_SAFE_INTEGER as f64),
        );

        set_field(
            &encoded,
            "updated_at",
            &JsValue::from_f64(MAX_SAFE_INTEGER as f64),
        );

        let record = decode_record(&encoded).unwrap();

        assert_eq!(record.revision(), MAX_SAFE_INTEGER);

        assert_eq!(record.updated_at(), MAX_SAFE_INTEGER);

        let restored = decode_record(&encode_record(&record).unwrap()).unwrap();

        assert!(record == restored);
    }

    #[wasm_bindgen_test]
    fn preserves_unicode_account_identifier() {
        let original = make_record();

        let account_id = "account-\u{00E9}-\u{1F600}";

        let record = VaultRecord::create(
            account_id,
            original.vault_id(),
            original.master_envelope(),
            TIMESTAMP,
        )
        .unwrap();

        let restored = decode_record(&encode_record(&record).unwrap()).unwrap();

        assert!(record == restored);

        assert_eq!(restored.account_id(), account_id);
    }

    #[wasm_bindgen_test]
    fn rejects_nonobject_records() {
        for value in [
            JsValue::NULL,
            JsValue::UNDEFINED,
            JsValue::from_str("record"),
            JsValue::from_f64(1.0),
            JsValue::TRUE,
            Array::new().into(),
        ] {
            expect_invalid(&value);
        }
    }

    #[wasm_bindgen_test]
    fn rejects_missing_record_fields() {
        for field in RECORD_FIELDS {
            let encoded = make_object();

            let object: &Object = encoded.unchecked_ref();

            assert!(Reflect::delete_property(object, &JsValue::from_str(field)).unwrap());

            expect_invalid(&encoded);
        }
    }

    #[wasm_bindgen_test]
    fn rejects_additional_record_fields() {
        for field in [
            "passphrase",
            "master_key",
            "resource_key",
            "plaintext",
            "unknown_metadata",
        ] {
            let encoded = make_object();

            set_field(&encoded, field, &JsValue::from_str("unexpected"));

            expect_invalid(&encoded);
        }
    }

    #[wasm_bindgen_test]
    fn rejects_invalid_numeric_values() {
        for value in [
            JsValue::from_f64(-1.0),
            JsValue::from_f64(1.5),
            JsValue::from_f64(f64::NAN),
            JsValue::from_f64(f64::INFINITY),
            JsValue::from_f64((MAX_SAFE_INTEGER + 1) as f64),
            JsValue::from_str("1"),
            JsValue::NULL,
            JsValue::UNDEFINED,
            JsValue::TRUE,
        ] {
            let encoded = make_object();

            set_field(&encoded, "revision", &value);

            expect_invalid(&encoded);
        }
    }

    #[wasm_bindgen_test]
    fn rejects_invalid_string_values() {
        for value in [
            JsValue::NULL,
            JsValue::UNDEFINED,
            JsValue::from_f64(1.0),
            JsValue::TRUE,
            Object::new().into(),
        ] {
            let encoded = make_object();

            set_field(&encoded, "account_id", &value);

            expect_invalid(&encoded);
        }
    }

    #[wasm_bindgen_test]
    fn rejects_unsupported_record_schema() {
        let encoded = make_object();

        set_field(
            &encoded,
            "schema_version",
            &JsValue::from_f64(f64::from(RECORD_SCHEMA_VERSION + 1)),
        );

        let error = decode_record(&encoded).err().unwrap();

        assert_eq!(error.code(), "UNSUPPORTED_SCHEMA");
    }

    #[wasm_bindgen_test]
    fn identifies_future_schema_with_additional_fields() {
        let encoded = make_object();

        set_field(
            &encoded,
            "schema_version",
            &JsValue::from_f64(f64::from(RECORD_SCHEMA_VERSION + 1)),
        );

        set_field(&encoded, "future_metadata", &Object::new().into());

        let error = decode_record(&encoded).err().unwrap();

        assert_eq!(error.code(), "UNSUPPORTED_SCHEMA");
    }

    #[wasm_bindgen_test]
    fn rejects_invalid_master_envelope() {
        let encoded = make_object();

        set_field(&encoded, "master_envelope", &JsValue::from_str("{}"));

        expect_invalid(&encoded);
    }

    #[wasm_bindgen_test]
    fn rejects_inconsistent_timestamps() {
        let encoded = make_object();

        set_field(&encoded, "updated_at", &JsValue::from_f64(0.0));

        expect_invalid(&encoded);
    }

    #[wasm_bindgen_test]
    fn rejects_zero_revision() {
        let encoded = make_object();

        set_field(&encoded, "revision", &JsValue::from_f64(0.0));

        expect_invalid(&encoded);
    }

    #[wasm_bindgen_test]
    fn rejects_lossy_string_conversion() {
        let encoded = make_object();

        let invalid = JSON::parse(r#""\ud800""#).unwrap();

        set_field(&encoded, "account_id", &invalid);

        expect_invalid(&encoded);
    }

    #[wasm_bindgen_test]
    fn preserves_independent_encoded_objects() {
        let original = make_record();

        let first = encode_record(&original).unwrap();
        let second = encode_record(&original).unwrap();

        assert!(!Object::is(&first, &second));

        set_field(&first, "account_id", &JsValue::from_str("modified-account"));

        assert!(original == decode_record(&second).unwrap());
    }

    /// Reject accessor properties without invoking their getters.
    #[wasm_bindgen_test]
    fn rejects_accessor_properties() {
        use std::{cell::Cell, rc::Rc};
        use wasm_bindgen::closure::Closure;

        let encoded = make_object();

        let invoked = Rc::new(Cell::new(false));

        let getter = {
            let invoked = Rc::clone(&invoked);

            Closure::<dyn FnMut() -> JsValue>::new(move || {
                invoked.set(true);

                JsValue::from_str(ACCOUNT_ID)
            })
        };

        let descriptor = Object::new();

        set_field(descriptor.as_ref(), "get", getter.as_ref());

        set_field(descriptor.as_ref(), "enumerable", &JsValue::TRUE);

        assert!(
            Reflect::define_property(
                encoded.unchecked_ref::<Object>(),
                &JsValue::from_str("account_id"),
                &descriptor,
            )
            .unwrap()
        );

        expect_invalid(&encoded);

        assert!(!invoked.get());
    }

    /// Reject non-enumerable record fields.
    #[wasm_bindgen_test]
    fn rejects_non_enumerable_properties() {
        let encoded = make_object();

        let descriptor = Object::new();

        set_field(descriptor.as_ref(), "enumerable", &JsValue::FALSE);

        assert!(
            Reflect::define_property(
                encoded.unchecked_ref::<Object>(),
                &JsValue::from_str("account_id"),
                &descriptor,
            )
            .unwrap()
        );

        expect_invalid(&encoded);
    }

    /// Reject additional symbol-keyed properties.
    #[wasm_bindgen_test]
    fn rejects_symbol_properties() {
        let encoded = make_object();

        let symbol = js_sys::Symbol::for_("unexpected");

        assert!(Reflect::set(&encoded, symbol.as_ref(), &JsValue::from_str("unexpected")).unwrap());

        expect_invalid(&encoded);
    }

    /// Reject records with a custom prototype.
    #[wasm_bindgen_test]
    fn rejects_custom_prototype() {
        let encoded = make_object();

        let prototype = Object::new();

        assert!(Reflect::set_prototype_of(encoded.unchecked_ref::<Object>(), &prototype).unwrap());

        expect_invalid(&encoded);
    }

    /// Accept plain records without a prototype.
    #[wasm_bindgen_test]
    fn accepts_null_prototype() {
        let original = make_record();

        let encoded = encode_record(&original).unwrap();

        assert!(
            Reflect::set_prototype_of(
                encoded.unchecked_ref::<Object>(),
                JsValue::NULL.unchecked_ref::<Object>(),
            )
            .unwrap()
        );

        let restored = decode_record(&encoded).unwrap();

        assert!(original == restored);
    }

    /// Reject BigInt values instead of coercing them.
    #[wasm_bindgen_test]
    fn rejects_bigint_values() {
        let encoded = make_object();

        let value = JsValue::from(1_u64);

        assert!(value.is_bigint());

        set_field(&encoded, "revision", &value);

        expect_invalid(&encoded);
    }

    /// Reject oversized string values.
    #[wasm_bindgen_test]
    fn rejects_oversized_string_values() {
        let encoded = make_object();

        let oversized = "a".repeat(MAX_VAULT_RECORD_SIZE + 1);

        set_field(&encoded, "master_envelope", &JsValue::from_str(&oversized));

        expect_invalid(&encoded);
    }
}
