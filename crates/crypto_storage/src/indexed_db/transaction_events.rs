//! Transaction terminal events and request error propagation.

use wasm_bindgen::JsCast;
use web_sys::{EventTarget, IdbRequest, IdbTransaction};

use crate::error::StorageResult;

use super::{
    completion::Completion, error::map_transaction_error, event_listener::EventListener,
    transaction_state::TransactionState,
};

pub(super) fn register_transaction_events<T: 'static>(
    transaction: &IdbTransaction,
    state: &TransactionState<T>,
    completion: &Completion<T>,
) -> StorageResult<Vec<EventListener>> {
    let target: &EventTarget = transaction.unchecked_ref();
    let mut listeners = Vec::with_capacity(3);
    {
        let state = state.clone();
        let completion = completion.clone();
        listeners.push(EventListener::new(target, "complete", move |_| {
            let _ = completion.complete(state.finish(false));
        })?);
    }
    {
        let state = state.clone();
        let completion = completion.clone();
        let transaction = transaction.clone();
        listeners.push(EventListener::new(target, "abort", move |_| {
            if let Some(error) = transaction.error() {
                state.remember_failure(map_transaction_error(error.as_ref()));
            }
            let _ = completion.complete(state.finish(true));
        })?);
    }
    {
        let state = state.clone();
        listeners.push(EventListener::new(target, "error", move |event| {
            if let Some(request) = event
                .target()
                .and_then(|target| target.dyn_into::<IdbRequest>().ok())
                && let Ok(Some(error)) = request.error()
            {
                state.remember_failure(map_transaction_error(error.as_ref()));
            }
            // Preserve the browser's default transaction abort.
        })?);
    }
    Ok(listeners)
}
