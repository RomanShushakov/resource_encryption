//! IndexedDB connection management.
//!
//! Provides asynchronous database opening and
//! connection lifecycle management.

use wasm_bindgen_futures::spawn_local;
use web_sys::IdbOpenDbRequest;

use crate::{
    error::StorageResult,
    schema::{DATABASE_VERSION, validate_database_name},
};

use super::{
    completion::{Completion, receive_completion},
    database::Database,
    error::map_open_error,
    factory::indexed_db_factory,
    open_events::register_open_events,
    open_state::OpenState,
};

/// Initiate an IndexedDB database opening request.
///
/// Validates the database name before accessing
/// the browser persistence infrastructure.
///
/// The returned request represents an asynchronous
/// operation, not an established database connection.
pub fn request_database_open(database_name: &str) -> StorageResult<IdbOpenDbRequest> {
    validate_database_name(database_name)?;

    let factory = indexed_db_factory()?;

    factory
        .open_with_u32(database_name, DATABASE_VERSION)
        .map_err(|error| map_open_error(&error))
}

/// Open and validate an IndexedDB database.
///
/// The browser opening operation remains active
/// until a terminal request event is delivered,
/// even if the caller stops awaiting its result.
pub async fn open_database(database_name: &str) -> StorageResult<Database> {
    let request = request_database_open(database_name)?;

    let state = OpenState::new();

    let (completion, receiver) = Completion::new();
    let (terminal, terminal_receiver) = Completion::new();

    let listeners = register_open_events(&request, &state, &completion, &terminal)?;

    // Only the registered callbacks should retain
    // the completion senders.
    drop(completion);
    drop(terminal);

    // Keep the request and its listeners alive
    // independently of the caller's future.
    spawn_local(async move {
        let _ = receive_completion(terminal_receiver).await;

        drop(listeners);
        drop(request);
    });

    receive_completion(receiver).await
}
