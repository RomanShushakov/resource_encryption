//! Browser-facing persistent vault bindings.

#![cfg(any(test, all(target_arch = "wasm32", target_os = "unknown")))]

use crate::error::VaultError;
use crypto_core::context::ResourceType;
use uuid::Uuid;

/// Maximum accepted passphrase size in bytes.
const MAX_PASSPHRASE_SIZE: usize = 4096;

/// Validate passphrase input at the WASM boundary.
fn validate_passphrase(passphrase: &[u8]) -> Result<(), VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::Crypto(
            crypto_core::error::CryptoError::EmptyPassphrase,
        ));
    }

    if passphrase.len() > MAX_PASSPHRASE_SIZE {
        return Err(VaultError::InvalidArgument(
            "Passphrase exceeds the supported size",
        ));
    }

    Ok(())
}

/// Convert a browser-facing resource type into a core type.
fn parse_resource_type(resource_type: &str) -> Result<ResourceType, VaultError> {
    match resource_type {
        "chat" => Ok(ResourceType::Chat),
        "note" => Ok(ResourceType::Note),
        "file" => Ok(ResourceType::File),

        _ => Err(VaultError::InvalidResourceType),
    }
}

/// Parse a canonical, non-nil resource UUID.
fn parse_resource_id(resource_id: &str) -> Result<Uuid, VaultError> {
    let id = Uuid::parse_str(resource_id).map_err(|_| VaultError::InvalidResourceId)?;

    if id.is_nil() || id.to_string() != resource_id {
        return Err(VaultError::InvalidResourceId);
    }

    Ok(id)
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod browser {
    use super::*;
    use crate::persistent_vault::{PersistentVault, PersistentVaultStatus};
    use crypto_core::key_derivation::KdfParameters;
    use crypto_storage::schema::{DATABASE_NAME, MAX_SAFE_INTEGER};
    use wasm_bindgen::prelude::*;
    use zeroize::Zeroizing;

    fn to_js_error(error: VaultError) -> JsValue {
        let value = js_sys::Error::new(&error.to_string());
        let _ = js_sys::Reflect::set(
            value.as_ref(),
            &JsValue::from_str("code"),
            &JsValue::from_str(error.code()),
        );
        value.into()
    }

    fn timestamp() -> Result<u64, JsValue> {
        let value = js_sys::Date::now();
        if !value.is_finite()
            || value < 0.0
            || value.fract() != 0.0
            || value > MAX_SAFE_INTEGER as f64
        {
            return Err(to_js_error(VaultError::InvalidArgument(
                "Invalid timestamp",
            )));
        }
        Ok(value as u64)
    }

    /// Browser-facing persistent vault manager.
    #[wasm_bindgen(js_name = PersistentVault)]
    pub struct WasmPersistentVault {
        inner: PersistentVault,
    }

    #[wasm_bindgen(js_class = PersistentVault)]
    impl WasmPersistentVault {
        #[wasm_bindgen(constructor)]
        pub fn new(
            account_id: &str,
            database_name: Option<String>,
        ) -> Result<WasmPersistentVault, JsValue> {
            let inner = PersistentVault::new(
                account_id,
                database_name.as_deref().unwrap_or(DATABASE_NAME),
            )
            .map_err(to_js_error)?;
            Ok(Self { inner })
        }

        pub fn status(&self) -> String {
            match self.inner.status() {
                PersistentVaultStatus::Uninitialized => "uninitialized",
                PersistentVaultStatus::Empty => "empty",
                PersistentVaultStatus::Locked => "locked",
                PersistentVaultStatus::Unlocked => "unlocked",
            }
            .to_owned()
        }

        pub fn vault_id(&self) -> Option<String> {
            self.inner.vault_id().map(|id| id.to_string())
        }

        pub async fn initialize(&mut self) -> Result<(), JsValue> {
            self.inner.initialize().await.map_err(to_js_error)
        }

        pub async fn create(&mut self, passphrase: Vec<u8>) -> Result<(), JsValue> {
            let passphrase = Zeroizing::new(passphrase);
            validate_passphrase(&passphrase).map_err(to_js_error)?;
            self.inner
                .create(&passphrase, &KdfParameters::default(), timestamp()?)
                .await
                .map_err(to_js_error)
        }

        pub async fn unlock(&mut self, passphrase: Vec<u8>) -> Result<(), JsValue> {
            let passphrase = Zeroizing::new(passphrase);
            validate_passphrase(&passphrase).map_err(to_js_error)?;
            self.inner.unlock(&passphrase).await.map_err(to_js_error)
        }

        pub fn lock(&mut self) {
            self.inner.lock();
        }

        pub async fn remove_local_vault(&mut self) -> Result<(), JsValue> {
            self.inner.remove_local_vault().await.map_err(to_js_error)
        }

        pub fn close(&mut self) {
            self.inner.close();
        }

        pub async fn encrypt_resource(
            &mut self,
            resource_type: String,
            plaintext: Vec<u8>,
        ) -> Result<String, JsValue> {
            let plaintext = Zeroizing::new(plaintext);
            let resource_type = parse_resource_type(&resource_type).map_err(to_js_error)?;
            self.inner
                .encrypt_resource(resource_type, &plaintext)
                .await
                .map_err(to_js_error)
        }

        pub async fn decrypt_resource(
            &mut self,
            resource_type: String,
            resource_id: String,
            envelope: String,
        ) -> Result<Vec<u8>, JsValue> {
            let resource_type = parse_resource_type(&resource_type).map_err(to_js_error)?;
            let resource_id = parse_resource_id(&resource_id).map_err(to_js_error)?;
            self.inner
                .decrypt_resource(resource_type, resource_id, &envelope)
                .await
                .map_err(to_js_error)
        }

        pub async fn update_resource(
            &mut self,
            resource_type: String,
            resource_id: String,
            envelope: String,
            plaintext: Vec<u8>,
        ) -> Result<String, JsValue> {
            let plaintext = Zeroizing::new(plaintext);
            let resource_type = parse_resource_type(&resource_type).map_err(to_js_error)?;
            let resource_id = parse_resource_id(&resource_id).map_err(to_js_error)?;
            self.inner
                .update_resource(resource_type, resource_id, &envelope, &plaintext)
                .await
                .map_err(to_js_error)
        }

        pub async fn export_backup(&mut self) -> Result<String, JsValue> {
            self.inner.export_backup().await.map_err(to_js_error)
        }

        pub async fn import_backup(
            &mut self,
            backup: String,
            passphrase: Vec<u8>,
        ) -> Result<(), JsValue> {
            let passphrase = Zeroizing::new(passphrase);
            validate_passphrase(&passphrase).map_err(to_js_error)?;
            self.inner
                .import_backup(&backup, &passphrase, timestamp()?)
                .await
                .map_err(to_js_error)
        }

        pub async fn change_passphrase(
            &mut self,
            current_passphrase: Vec<u8>,
            new_passphrase: Vec<u8>,
        ) -> Result<(), JsValue> {
            let current_passphrase = Zeroizing::new(current_passphrase);
            let new_passphrase = Zeroizing::new(new_passphrase);
            validate_passphrase(&current_passphrase).map_err(to_js_error)?;
            validate_passphrase(&new_passphrase).map_err(to_js_error)?;
            self.inner
                .change_passphrase(
                    &current_passphrase,
                    &new_passphrase,
                    &KdfParameters::default(),
                    timestamp()?,
                )
                .await
                .map_err(to_js_error)
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use browser::WasmPersistentVault;

#[cfg(test)]
#[path = "bindings_tests.rs"]
mod tests;
