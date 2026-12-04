//! Asynchronous IndexedDB operation completion.
//!
//! Allows browser callbacks to deliver a single result
//! to an asynchronous Rust operation.

use std::{cell::RefCell, rc::Rc};

use futures_channel::oneshot;

use crate::error::{StorageError, StorageResult};

/// Shared completion handle for an asynchronous operation.
///
/// Multiple callbacks may own a completion handle,
/// but only one result can be delivered.
pub struct Completion<T> {
    sender: Rc<RefCell<Option<oneshot::Sender<StorageResult<T>>>>>,
}

impl<T> Clone for Completion<T> {
    fn clone(&self) -> Self {
        Self {
            sender: Rc::clone(&self.sender),
        }
    }
}

impl<T> Completion<T> {
    /// Create a completion handle and its corresponding receiver.
    pub fn new() -> (Self, oneshot::Receiver<StorageResult<T>>) {
        let (sender, receiver) = oneshot::channel();

        let completion = Self {
            sender: Rc::new(RefCell::new(Some(sender))),
        };

        (completion, receiver)
    }

    /// Deliver the operation result.
    ///
    /// Returns the original result if the operation has
    /// already completed or its receiver is unavailable.
    pub fn complete(&self, result: StorageResult<T>) -> Result<(), StorageResult<T>> {
        let sender = self.sender.borrow_mut().take();

        match sender {
            Some(sender) => sender.send(result),
            None => Err(result),
        }
    }

    /// Determine whether a result can still be submitted.
    ///
    /// This does not guarantee that the receiver
    /// is still available.
    pub fn is_pending(&self) -> bool {
        self.sender.borrow().is_some()
    }

    /// Determine whether the result receiver is still
    /// available and a result has not yet been submitted.
    pub fn is_receiver_available(&self) -> bool {
        self.sender
            .borrow()
            .as_ref()
            .is_some_and(|sender| !sender.is_canceled())
    }
}

/// Wait for an asynchronous operation result.
pub async fn receive_completion<T>(
    receiver: oneshot::Receiver<StorageResult<T>>,
) -> StorageResult<T> {
    receiver
        .await
        .map_err(|_| StorageError::StorageFailed("IndexedDB operation completion was cancelled"))?
}
