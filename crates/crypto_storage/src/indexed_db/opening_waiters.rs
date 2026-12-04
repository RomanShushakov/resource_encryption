//! Shared IndexedDB opening result delivery.
//!
//! Maintains independent completion receivers for
//! callers waiting for the same opening operation.

use futures_channel::oneshot;

use crate::error::StorageResult;

use super::completion::Completion;

/// Callers waiting for a shared database opening operation.
#[derive(Default)]
pub(super) struct OpeningWaiters {
    waiters: Vec<Completion<()>>,
}

impl OpeningWaiters {
    /// Create an empty collection of opening waiters.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Register an independent opening result receiver.
    ///
    /// Cancelled receivers are removed before registering
    /// a new caller.
    pub(super) fn subscribe(&mut self) -> oneshot::Receiver<StorageResult<()>> {
        self.waiters.retain(Completion::is_receiver_available);

        let (completion, receiver) = Completion::new();

        self.waiters.push(completion);

        receiver
    }

    /// Deliver the same result to all registered callers.
    ///
    /// Cancelled receivers do not affect result delivery
    /// to other callers.
    pub(super) fn complete(self, result: StorageResult<()>) {
        for waiter in self.waiters {
            let _ = waiter.complete(result.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::StorageError;
    use crate::indexed_db::completion::receive_completion;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn creates_empty_waiters() {
        let waiters = OpeningWaiters::new();

        assert!(waiters.waiters.is_empty());
    }

    #[wasm_bindgen_test]
    fn registers_independent_waiters() {
        let mut waiters = OpeningWaiters::new();

        let _first = waiters.subscribe();
        let _second = waiters.subscribe();
        let _third = waiters.subscribe();

        assert_eq!(waiters.waiters.len(), 3);
    }

    #[wasm_bindgen_test]
    async fn delivers_success_to_single_waiter() {
        let mut waiters = OpeningWaiters::new();

        let receiver = waiters.subscribe();

        waiters.complete(Ok(()));

        assert_eq!(receive_completion(receiver).await, Ok(()));
    }

    #[wasm_bindgen_test]
    async fn distributes_success_to_all_waiters() {
        let mut waiters = OpeningWaiters::new();

        let first = waiters.subscribe();
        let second = waiters.subscribe();
        let third = waiters.subscribe();

        waiters.complete(Ok(()));

        assert_eq!(receive_completion(first).await, Ok(()));
        assert_eq!(receive_completion(second).await, Ok(()));
        assert_eq!(receive_completion(third).await, Ok(()));
    }

    #[wasm_bindgen_test]
    async fn distributes_failure_to_all_waiters() {
        let mut waiters = OpeningWaiters::new();

        let first = waiters.subscribe();
        let second = waiters.subscribe();
        let third = waiters.subscribe();

        let error = StorageError::StorageFailed("Database opening failed");

        waiters.complete(Err(error.clone()));

        assert_eq!(receive_completion(first).await, Err(error.clone()));

        assert_eq!(receive_completion(second).await, Err(error.clone()));

        assert_eq!(receive_completion(third).await, Err(error));
    }

    #[wasm_bindgen_test]
    async fn ignores_cancelled_waiter_during_completion() {
        let mut waiters = OpeningWaiters::new();

        let first = waiters.subscribe();
        let second = waiters.subscribe();
        let third = waiters.subscribe();

        drop(second);

        waiters.complete(Ok(()));

        assert_eq!(receive_completion(first).await, Ok(()));
        assert_eq!(receive_completion(third).await, Ok(()));
    }

    #[wasm_bindgen_test]
    async fn removes_cancelled_waiters_on_subscription() {
        let mut waiters = OpeningWaiters::new();

        let first = waiters.subscribe();
        let second = waiters.subscribe();

        drop(first);

        let third = waiters.subscribe();

        assert_eq!(waiters.waiters.len(), 2);

        waiters.complete(Ok(()));

        assert_eq!(receive_completion(second).await, Ok(()));
        assert_eq!(receive_completion(third).await, Ok(()));
    }

    #[wasm_bindgen_test]
    fn completes_without_waiters() {
        let waiters = OpeningWaiters::new();

        waiters.complete(Ok(()));
    }

    #[wasm_bindgen_test]
    fn completes_with_all_waiters_cancelled() {
        let mut waiters = OpeningWaiters::new();

        let first = waiters.subscribe();
        let second = waiters.subscribe();

        drop(first);
        drop(second);

        waiters.complete(Ok(()));
    }

    #[wasm_bindgen_test]
    async fn reports_dropped_waiter_collection() {
        let mut waiters = OpeningWaiters::new();

        let receiver = waiters.subscribe();

        drop(waiters);

        assert_eq!(
            receive_completion(receiver).await,
            Err(StorageError::StorageFailed(
                "IndexedDB operation completion was cancelled",
            )),
        );
    }
}
