//! Shared transaction result and callback ownership.

use std::{cell::RefCell, rc::Rc};

use web_sys::IdbTransaction;

use crate::error::{StorageError, StorageResult};

use super::event_listener::EventListener;

struct State<T> {
    result: Option<T>,
    failure: Option<StorageError>,
    listeners: Vec<EventListener>,
}

/// Context shared by the transaction and its request callbacks.
pub(super) struct TransactionState<T> {
    transaction: IdbTransaction,
    state: Rc<RefCell<State<T>>>,
}

impl<T> Clone for TransactionState<T> {
    fn clone(&self) -> Self {
        Self {
            transaction: self.transaction.clone(),
            state: Rc::clone(&self.state),
        }
    }
}

impl<T> TransactionState<T> {
    pub(super) fn new(transaction: IdbTransaction) -> Self {
        Self {
            transaction,
            state: Rc::new(RefCell::new(State {
                result: None,
                failure: None,
                listeners: Vec::new(),
            })),
        }
    }

    pub(super) fn set_result(&self, result: T) {
        self.state.borrow_mut().result = Some(result);
    }

    pub(super) fn remember_failure(&self, error: StorageError) {
        let mut state = self.state.borrow_mut();
        if state.failure.is_none() {
            state.failure = Some(error);
        }
    }

    pub(super) fn fail(&self, error: StorageError) {
        self.remember_failure(error);
        let _ = self.transaction.abort();
    }

    pub(super) fn retain_listener(&self, listener: EventListener) {
        self.state.borrow_mut().listeners.push(listener);
    }

    pub(super) fn finish(&self, aborted: bool) -> StorageResult<T> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = state.failure.take() {
            return Err(error);
        }
        if aborted {
            return Err(StorageError::StorageFailed("IndexedDB transaction aborted"));
        }
        state.result.take().ok_or(StorageError::StorageFailed(
            "IndexedDB transaction completed without a result",
        ))
    }

    pub(super) fn clear_listeners(&self) {
        let listeners = std::mem::take(&mut self.state.borrow_mut().listeners);
        drop(listeners);
    }
}
