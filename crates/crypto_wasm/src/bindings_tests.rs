use super::*;

#[cfg(test)]
mod passphrase_tests {
    use super::*;

    const PASSPHRASE: &[u8] = b"wasm-test-passphrase";

    #[test]
    fn accepts_valid_passphrase() {
        assert!(validate_passphrase(PASSPHRASE).is_ok());
    }

    #[test]
    fn rejects_empty_passphrase() {
        assert!(validate_passphrase(b"").is_err());
    }

    #[test]
    fn accepts_maximum_passphrase_size() {
        let passphrase = vec![b'a'; MAX_PASSPHRASE_SIZE];

        assert!(validate_passphrase(&passphrase).is_ok());
    }

    #[test]
    fn rejects_oversized_passphrase() {
        let passphrase = vec![b'a'; MAX_PASSPHRASE_SIZE + 1];

        assert!(validate_passphrase(&passphrase).is_err());
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    const VALID_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    #[test]
    fn parses_chat_resource_type() {
        assert!(matches!(
            parse_resource_type("chat"),
            Ok(ResourceType::Chat)
        ));
    }

    #[test]
    fn parses_note_resource_type() {
        assert!(matches!(
            parse_resource_type("note"),
            Ok(ResourceType::Note)
        ));
    }

    #[test]
    fn parses_file_resource_type() {
        assert!(matches!(
            parse_resource_type("file"),
            Ok(ResourceType::File)
        ));
    }

    #[test]
    fn rejects_unknown_resource_type() {
        assert!(matches!(
            parse_resource_type("unknown"),
            Err(VaultError::InvalidResourceType)
        ));
    }

    #[test]
    fn rejects_empty_resource_type() {
        assert!(matches!(
            parse_resource_type(""),
            Err(VaultError::InvalidResourceType)
        ));
    }

    #[test]
    fn rejects_noncanonical_resource_type() {
        assert!(matches!(
            parse_resource_type("Chat"),
            Err(VaultError::InvalidResourceType)
        ));
    }

    #[test]
    fn parses_valid_resource_id() -> Result<(), VaultError> {
        let id = parse_resource_id(VALID_ID)?;

        assert_eq!(id.to_string(), VALID_ID);

        Ok(())
    }

    #[test]
    fn rejects_invalid_resource_id() {
        assert!(matches!(
            parse_resource_id("invalid-id"),
            Err(VaultError::InvalidResourceId)
        ));
    }

    #[test]
    fn rejects_nil_resource_id() {
        assert!(matches!(
            parse_resource_id("00000000-0000-0000-0000-000000000000"),
            Err(VaultError::InvalidResourceId)
        ));
    }

    #[test]
    fn rejects_noncanonical_resource_id() {
        assert!(matches!(
            parse_resource_id("550E8400-E29B-41D4-A716-446655440000"),
            Err(VaultError::InvalidResourceId)
        ));
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod persistent_tests {
    use super::super::WasmPersistentVault;
    use crypto_core::context::generate_id;
    use crypto_storage::VaultStorage;
    use wasm_bindgen::JsValue;
    use wasm_bindgen_test::wasm_bindgen_test;

    const DATABASE: &str = "resource_encryption_bindings_tests";
    const PASSPHRASE: &[u8] = b"binding-test-passphrase";

    fn error_code(error: &JsValue) -> String {
        js_sys::Reflect::get(error, &JsValue::from_str("code"))
            .unwrap()
            .as_string()
            .unwrap()
    }

    #[wasm_bindgen_test]
    async fn persistent_binding_lifecycle() {
        let account = generate_id().unwrap().to_string();
        let mut vault = WasmPersistentVault::new(&account, Some(DATABASE.to_owned())).unwrap();
        assert_eq!(vault.status(), "uninitialized");
        assert!(vault.vault_id().is_none());
        vault.initialize().await.unwrap();
        assert_eq!(vault.status(), "empty");
        vault.create(PASSPHRASE.to_vec()).await.unwrap();
        assert_eq!(vault.status(), "unlocked");
        let id = vault.vault_id().unwrap();
        vault.lock();
        assert_eq!(vault.status(), "locked");
        vault.close();
        assert_eq!(vault.status(), "uninitialized");
        vault.initialize().await.unwrap();
        assert_eq!(vault.status(), "locked");
        assert_eq!(vault.vault_id().unwrap(), id);
        vault.unlock(PASSPHRASE.to_vec()).await.unwrap();
        assert_eq!(vault.status(), "unlocked");
        vault.close();
        let storage = VaultStorage::new(DATABASE).unwrap();
        storage.open().await.unwrap();
        let record = storage.get(&account).await.unwrap().unwrap();
        storage
            .remove(
                &account,
                record.vault_id(),
                record.generation_id(),
                record.revision(),
            )
            .await
            .unwrap();
        storage.close();
    }

    #[wasm_bindgen_test]
    async fn propagates_lifecycle_and_validation_errors() {
        let account = generate_id().unwrap().to_string();
        let mut vault = WasmPersistentVault::new(&account, Some(DATABASE.to_owned())).unwrap();
        let error = vault.unlock(PASSPHRASE.to_vec()).await.unwrap_err();
        assert_eq!(error_code(&error), "VAULT_NOT_INITIALIZED");
        let error = vault.create(Vec::new()).await.unwrap_err();
        assert_eq!(error_code(&error), "EMPTY_PASSPHRASE");
        vault.initialize().await.unwrap();
        let error = vault.export_backup().await.unwrap_err();
        assert_eq!(error_code(&error), "VAULT_NOT_CONFIGURED");
        vault.close();
    }

    #[wasm_bindgen_test]
    fn propagates_constructor_error() {
        let error = WasmPersistentVault::new("", None).err().unwrap();
        assert_eq!(error_code(&error), "INVALID_ARGUMENT");
    }
}
