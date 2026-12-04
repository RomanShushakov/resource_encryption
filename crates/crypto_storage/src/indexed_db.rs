//! Browser-specific IndexedDB persistence.
//!
//! This module is available only when compiling for
//! the wasm32-unknown-unknown target.
//!
//! Both browser windows and Web Workers are supported.

mod completion;
mod connection;
mod connection_manager;
mod connection_state;
mod database;
mod error;
mod event_listener;
mod factory;
mod open_events;
mod open_request;
mod open_state;
mod opening_waiters;
mod record_codec;
mod schema;
mod transaction;
mod transaction_events;
mod transaction_state;
mod vault_storage;

#[cfg(test)]
mod connection_tests;
#[cfg(test)]
mod transaction_tests;
#[cfg(test)]
mod vault_storage_tests;

pub use completion::{Completion, receive_completion};
pub use connection::{open_database, request_database_open};
pub use connection_manager::{ConnectionManager, OpeningIdentity};
pub use connection_state::ConnectionState;
pub use database::Database;
pub use event_listener::EventListener;
pub use factory::indexed_db_factory;
pub use open_events::register_open_events;
pub use open_request::{handle_open_error, handle_open_success, handle_open_upgrade};
pub use open_state::OpenState;
pub use record_codec::{decode_record, encode_record};
pub use schema::{create_vault_store, validate_database_schema};
pub use vault_storage::VaultStorage;
