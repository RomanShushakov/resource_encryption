//! Canonical identities and authenticated encryption contexts.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{CryptoError, CryptoResult},
    random::random_bytes,
};

pub const FORMAT_VERSION: u16 = 1;

pub const VAULT_CONTEXT_SIZE: usize = 19;
pub const RESOURCE_CONTEXT_SIZE: usize = 36;

/// Supported encrypted resource types.
///
/// Numeric identifiers are part of the V1 format contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ResourceType {
    Chat = 1,
    Note = 2,
    File = 3,
}

/// Cryptographic operation identifiers.
///
/// These values must remain stable within the format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ContextPurpose {
    MasterKeyWrapping = 1,
    ResourceKeyWrapping = 2,
    ResourceContent = 3,
}

/// Generate a random UUID using our secure random source.
pub fn generate_id() -> CryptoResult<Uuid> {
    let mut bytes = random_bytes::<16>()?;

    // Set UUID version 4.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;

    // Set the RFC UUID variant.
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    Ok(Uuid::from_bytes(bytes))
}

/// Validate a supported encryption format version.
pub fn validate_version(version: u16) -> CryptoResult<()> {
    if version != FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormatVersion);
    }

    Ok(())
}

/// Validate an encryption identifier.
fn validate_id(id: &Uuid) -> CryptoResult<()> {
    if id.is_nil() {
        return Err(CryptoError::InvalidIdentifier);
    }

    Ok(())
}

/// Identity of a user's encryption vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultIdentity {
    pub vault_id: Uuid,
}

impl VaultIdentity {
    /// Generate a new encryption vault identity.
    pub fn generate() -> CryptoResult<Self> {
        Ok(Self {
            vault_id: generate_id()?,
        })
    }

    /// Validate the vault identity.
    pub fn validate(&self) -> CryptoResult<()> {
        validate_id(&self.vault_id)
    }

    /// Construct the canonical master key wrapping context.
    pub fn wrapping_context(&self) -> CryptoResult<[u8; VAULT_CONTEXT_SIZE]> {
        self.validate()?;

        let mut context = [0u8; VAULT_CONTEXT_SIZE];

        context[0..2].copy_from_slice(&FORMAT_VERSION.to_be_bytes());

        context[2] = ContextPurpose::MasterKeyWrapping as u8;

        context[3..19].copy_from_slice(self.vault_id.as_bytes());

        Ok(context)
    }
}

/// Identity of an individual encrypted resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceIdentity {
    pub vault_id: Uuid,
    pub resource_type: ResourceType,
    pub resource_id: Uuid,
}

impl ResourceIdentity {
    /// Generate a resource identity within an existing vault.
    pub fn generate(vault: &VaultIdentity, resource_type: ResourceType) -> CryptoResult<Self> {
        vault.validate()?;

        Ok(Self {
            vault_id: vault.vault_id,
            resource_type,
            resource_id: generate_id()?,
        })
    }

    /// Validate all resource identifiers.
    pub fn validate(&self) -> CryptoResult<()> {
        validate_id(&self.vault_id)?;
        validate_id(&self.resource_id)?;

        Ok(())
    }

    /// Verify that this identity matches the expected resource.
    pub fn validate_expected(&self, expected: &Self) -> CryptoResult<()> {
        self.validate()?;
        expected.validate()?;

        if self != expected {
            return Err(CryptoError::ResourceIdentityMismatch);
        }

        Ok(())
    }

    /// Construct the canonical resource key wrapping context.
    pub fn wrapping_context(&self) -> CryptoResult<[u8; RESOURCE_CONTEXT_SIZE]> {
        self.context(ContextPurpose::ResourceKeyWrapping)
    }

    /// Construct the canonical resource content context.
    pub fn content_context(&self) -> CryptoResult<[u8; RESOURCE_CONTEXT_SIZE]> {
        self.context(ContextPurpose::ResourceContent)
    }

    /// Construct a fixed binary authenticated context.
    fn context(&self, purpose: ContextPurpose) -> CryptoResult<[u8; RESOURCE_CONTEXT_SIZE]> {
        self.validate()?;

        let mut context = [0u8; RESOURCE_CONTEXT_SIZE];

        context[0..2].copy_from_slice(&FORMAT_VERSION.to_be_bytes());

        context[2] = purpose as u8;

        context[3..19].copy_from_slice(self.vault_id.as_bytes());

        context[19] = self.resource_type as u8;

        context[20..36].copy_from_slice(self.resource_id.as_bytes());

        Ok(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_uuid() -> CryptoResult<()> {
        let id = generate_id()?;
        let bytes = id.as_bytes();

        assert!(!id.is_nil());
        assert_eq!(bytes[6] >> 4, 4);
        assert_eq!(bytes[8] >> 6, 2);

        Ok(())
    }

    #[test]
    fn generates_independent_ids() -> CryptoResult<()> {
        assert_ne!(generate_id()?, generate_id()?);

        Ok(())
    }

    #[test]
    fn generates_vault_identity() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        vault.validate()?;

        Ok(())
    }

    #[test]
    fn generates_resource_identity() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let resource = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        assert_eq!(resource.vault_id, vault.vault_id);
        assert_eq!(resource.resource_type, ResourceType::Chat);

        resource.validate()
    }

    #[test]
    fn generates_deterministic_context() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let resource = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        assert_eq!(resource.content_context()?, resource.content_context()?);

        Ok(())
    }

    #[test]
    fn separates_operation_purposes() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let resource = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        assert_ne!(resource.wrapping_context()?, resource.content_context()?);

        Ok(())
    }

    #[test]
    fn separates_resource_types() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let chat = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let note = ResourceIdentity {
            resource_type: ResourceType::Note,
            ..chat
        };

        assert_ne!(chat.content_context()?, note.content_context()?);

        Ok(())
    }

    #[test]
    fn separates_resource_ids() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let first = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let second = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        assert_ne!(first.content_context()?, second.content_context()?);

        Ok(())
    }

    #[test]
    fn separates_vault_ids() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let first = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let second = ResourceIdentity {
            vault_id: generate_id()?,
            ..first
        };

        assert_ne!(first.content_context()?, second.content_context()?);

        Ok(())
    }

    #[test]
    fn rejects_nil_vault_id() {
        let vault = VaultIdentity {
            vault_id: Uuid::nil(),
        };

        assert!(matches!(
            vault.validate(),
            Err(CryptoError::InvalidIdentifier)
        ));
    }

    #[test]
    fn rejects_nil_resource_id() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let resource = ResourceIdentity {
            vault_id: vault.vault_id,
            resource_type: ResourceType::Chat,
            resource_id: Uuid::nil(),
        };

        assert!(matches!(
            resource.validate(),
            Err(CryptoError::InvalidIdentifier)
        ));

        Ok(())
    }

    #[test]
    fn rejects_unexpected_resource_identity() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let first = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let second = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        assert!(matches!(
            first.validate_expected(&second),
            Err(CryptoError::ResourceIdentityMismatch)
        ));

        Ok(())
    }

    #[test]
    fn validates_format_version() -> CryptoResult<()> {
        validate_version(FORMAT_VERSION)?;

        assert!(matches!(
            validate_version(2),
            Err(CryptoError::UnsupportedFormatVersion)
        ));

        Ok(())
    }

    #[test]
    fn matches_canonical_binary_layout() -> CryptoResult<()> {
        let identity = ResourceIdentity {
            vault_id: Uuid::from_bytes([0x11; 16]),
            resource_type: ResourceType::Chat,
            resource_id: Uuid::from_bytes([0x22; 16]),
        };

        let expected = [
            0x00, 0x01, 0x03, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x01, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        ];

        assert_eq!(identity.content_context()?, expected);

        Ok(())
    }

    #[test]
    fn serializes_and_restores_identity() -> CryptoResult<()> {
        let vault = VaultIdentity::generate()?;

        let original = ResourceIdentity::generate(&vault, ResourceType::Chat)?;

        let json =
            serde_json::to_string(&original).expect("Resource identity serialization failed");

        let restored: ResourceIdentity =
            serde_json::from_str(&json).expect("Resource identity deserialization failed");

        assert_eq!(original, restored);

        assert_eq!(original.content_context()?, restored.content_context()?);

        Ok(())
    }
}
