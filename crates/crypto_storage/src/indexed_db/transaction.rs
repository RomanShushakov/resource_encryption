//! Execute vault store operations within a single IndexedDB transaction.

use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::spawn_local;
use web_sys::{EventTarget, IdbObjectStore, IdbRequest, IdbTransactionMode};

use crate::{error::StorageResult, schema::VAULT_STORE_NAME};

use super::{
    completion::{Completion, receive_completion},
    connection_manager::ConnectionManager,
    error::map_transaction_error,
    event_listener::EventListener,
    transaction_events::register_transaction_events,
    transaction_state::TransactionState,
};

/// Schedule a request callback while its transaction remains active.
/// Dependent requests must be scheduled synchronously in this callback.
pub(super) fn on_request_success<T: 'static>(
    request: IdbRequest,
    state: &TransactionState<T>,
    callback: impl FnOnce(JsValue, &TransactionState<T>) -> StorageResult<()> + 'static,
) -> StorageResult<()> {
    let target: EventTarget = request.clone().unchecked_into();
    let callback_state = state.clone();
    let mut callback = Some(callback);
    let listener = EventListener::new(&target, "success", move |_| {
        if let Some(callback) = callback.take() {
            let result = request
                .result()
                .map_err(|error| map_transaction_error(&error))
                .and_then(|value| callback(value, &callback_state));
            if let Err(error) = result {
                callback_state.fail(error);
            }
        }
    })?;
    state.retain_listener(listener);
    Ok(())
}

/// Execute an operation and return its result only after transaction completion.
/// Dropping the caller does not cancel an already submitted transaction.
pub(super) async fn execute_transaction<T: 'static>(
    manager: &ConnectionManager,
    mode: IdbTransactionMode,
    operation: impl FnOnce(IdbObjectStore, &TransactionState<T>) -> StorageResult<()>,
) -> StorageResult<T> {
    let transaction = manager.with_database(|database| {
        database
            .as_database()
            .transaction_with_str_and_mode(VAULT_STORE_NAME, mode)
            .map_err(|error| map_transaction_error(&error))
    })?;
    let state = TransactionState::new(transaction.clone());
    let (completion, receiver) = Completion::new();
    let listeners = match register_transaction_events(&transaction, &state, &completion) {
        Ok(listeners) => listeners,
        Err(error) => {
            let _ = transaction.abort();
            return Err(error);
        }
    };
    let result = transaction
        .object_store(VAULT_STORE_NAME)
        .map_err(|error| map_transaction_error(&error))
        .and_then(|store| operation(store, &state));
    if let Err(error) = result {
        state.fail(error);
    }
    drop(completion);
    // Keep callbacks alive independently of the caller until a terminal event.
    let (delivery, output) = Completion::new();
    spawn_local(async move {
        let result = receive_completion(receiver).await;
        state.clear_listeners();
        drop(listeners);
        drop(transaction);
        let _ = delivery.complete(result);
    });
    receive_completion(output).await
}
