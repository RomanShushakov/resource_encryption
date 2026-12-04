//! IndexedDB database opening event listeners.
//!
//! Connects browser request events to operation state
//! and asynchronous result delivery.

use wasm_bindgen::JsCast;
use web_sys::{EventTarget, IdbOpenDbRequest};

use crate::error::{StorageError, StorageResult};

use super::{
    completion::Completion,
    database::Database,
    event_listener::EventListener,
    open_request::{handle_open_error, handle_open_success, handle_open_upgrade},
    open_state::OpenState,
};

/// Register the event listeners for a database
/// opening operation.
///
/// The returned listeners must remain alive until
/// the browser delivers a terminal request event.
pub fn register_open_events(
    request: &IdbOpenDbRequest,
    state: &OpenState,
    completion: &Completion<Database>,
    terminal: &Completion<()>,
) -> StorageResult<Vec<EventListener>> {
    let target: &EventTarget = request.unchecked_ref();

    let mut listeners = Vec::with_capacity(4);

    // Successful database opening.
    {
        let request = request.clone();
        let state = state.clone();
        let completion = completion.clone();
        let terminal = terminal.clone();

        listeners.push(EventListener::new(target, "success", move |_| {
            let result = handle_open_success(&request);

            let result = match state.failure() {
                Some(error) => {
                    drop(result);

                    Err(error)
                }

                None => result,
            };

            let _ = completion.complete(result);
            let _ = terminal.complete(Ok(()));
        })?);
    }

    // Terminal database opening failure.
    {
        let request = request.clone();
        let state = state.clone();
        let completion = completion.clone();
        let terminal = terminal.clone();

        listeners.push(EventListener::new(target, "error", move |_| {
            let error = state
                .failure()
                .unwrap_or_else(|| handle_open_error(&request));

            let _ = completion.complete(Err(error));
            let _ = terminal.complete(Ok(()));
        })?);
    }

    // Database schema initialization.
    {
        let request = request.clone();
        let state = state.clone();
        let completion = completion.clone();

        listeners.push(EventListener::new(target, "upgradeneeded", move |_| {
            if state.has_failed() || !completion.is_receiver_available() {
                if let Some(transaction) = request.transaction() {
                    let _ = transaction.abort();
                }

                return;
            }

            if let Err(error) = handle_open_upgrade(&request) {
                state.fail(error);
            }
        })?);
    }

    // Database opening is blocked by another connection.
    //
    // This event is not terminal. The browser request
    // may subsequently succeed or fail.
    {
        let state = state.clone();
        let completion = completion.clone();

        listeners.push(EventListener::new(target, "blocked", move |_| {
            state.fail(StorageError::StorageBlocked(
                "IndexedDB database opening is blocked",
            ));

            if let Some(error) = state.failure() {
                let _ = completion.complete(Err(error));
            }
        })?);
    }

    Ok(listeners)
}
