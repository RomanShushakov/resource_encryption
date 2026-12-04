//! Platform-independent cryptographic primitives for
//! client-side resource encryption.

#![forbid(unsafe_code)]

pub mod backup;
pub mod cipher;
pub mod context;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod key_derivation;
pub mod key_manager;
pub mod key_wrapping;
pub mod random;
