//! IndexedDB database opening operation state.
//!
//! Preserves opening failures until the browser
//! delivers the terminal request event.

use std::{cell::RefCell, rc::Rc};

use crate::error::StorageError;

/// Shared state of an IndexedDB opening operation.
///
/// Preserves the first operation failure so that
/// subsequent browser errors cannot overwrite it.
#[derive(Clone, Default)]
pub struct OpenState {
    failure: Rc<RefCell<Option<StorageError>>>,
}

impl OpenState {
    /// Create an opening operation state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Preserve the first operation failure.
    ///
    /// Subsequent failures do not replace the
    /// original error.
    pub fn fail(&self, error: StorageError) {
        let mut failure = self.failure.borrow_mut();

        if failure.is_none() {
            *failure = Some(error);
        }
    }

    /// Obtain the preserved operation failure.
    pub fn failure(&self) -> Option<StorageError> {
        self.failure.borrow().clone()
    }

    /// Determine whether the operation has failed.
    pub fn has_failed(&self) -> bool {
        self.failure.borrow().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn creates_state_without_failure() {
        let state = OpenState::new();

        assert!(!state.has_failed());
        assert_eq!(state.failure(), None);
    }

    #[wasm_bindgen_test]
    fn preserves_operation_failure() {
        let state = OpenState::new();

        let error = StorageError::StorageFailed("Database initialization failed");

        state.fail(error.clone());

        assert!(state.has_failed());
        assert_eq!(state.failure(), Some(error));
    }

    #[wasm_bindgen_test]
    fn preserves_first_operation_failure() {
        let state = OpenState::new();

        let first = StorageError::UnsupportedSchema("Unsupported database schema");

        let second = StorageError::StorageFailed("Database opening was aborted");

        state.fail(first.clone());
        state.fail(second);

        assert_eq!(state.failure(), Some(first));
    }

    #[wasm_bindgen_test]
    fn shares_failure_between_state_owners() {
        let state = OpenState::new();
        let other = state.clone();

        let error = StorageError::StorageFailed("Database initialization failed");

        other.fail(error.clone());

        assert!(state.has_failed());
        assert_eq!(state.failure(), Some(error));
    }

    #[wasm_bindgen_test]
    fn keeps_independent_operation_states() {
        let first = OpenState::new();
        let second = OpenState::new();

        first.fail(StorageError::StorageFailed(
            "Database initialization failed",
        ));

        assert!(first.has_failed());
        assert!(!second.has_failed());
    }

    #[wasm_bindgen_test]
    fn reading_failure_does_not_consume_it() {
        let state = OpenState::new();

        let error = StorageError::StorageFailed("Database initialization failed");

        state.fail(error.clone());

        assert_eq!(state.failure(), Some(error.clone()));
        assert_eq!(state.failure(), Some(error));
    }
}
