//! Persistent IndexedDB connection management.
//!
//! Owns the database connection and coordinates
//! its asynchronous lifecycle.

use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    rc::{Rc, Weak},
    task::Poll,
};

use futures_channel::oneshot;
use wasm_bindgen_futures::spawn_local;

use crate::{
    error::{StorageError, StorageResult},
    schema::validate_database_name,
};

use super::{
    completion::receive_completion, connection::open_database, connection_state::ConnectionState,
    database::Database, opening_waiters::OpeningWaiters,
};

/// Identity of an individual database opening operation.
///
/// Allocation identity distinguishes opening attempts
/// without requiring a persistent identifier or counter.
#[derive(Clone)]
pub struct OpeningIdentity {
    identity: Rc<()>,
}

impl OpeningIdentity {
    /// Create an independent opening operation identity.
    pub fn new() -> Self {
        Self {
            identity: Rc::new(()),
        }
    }

    /// Determine whether two identities refer to
    /// the same opening operation.
    pub fn matches(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.identity, &other.identity)
    }
}

impl Default for OpeningIdentity {
    fn default() -> Self {
        Self::new()
    }
}

/// Internal resource-owning connection state.
enum ManagedConnection {
    Closed,
    Opening {
        identity: OpeningIdentity,
        waiters: OpeningWaiters,
        cancellation: oneshot::Sender<()>,
    },
    Open(Database),
}

impl ManagedConnection {
    /// Obtain the externally observable lifecycle state.
    fn state(&self) -> ConnectionState {
        match self {
            Self::Closed => ConnectionState::Closed,

            Self::Opening { .. } => ConnectionState::Opening,

            Self::Open(database) if database.is_valid() => ConnectionState::Open,

            Self::Open(_) => ConnectionState::Closed,
        }
    }

    /// Begin an opening operation from the closed state.
    fn begin_opening(&mut self) -> Option<(OpeningIdentity, oneshot::Receiver<()>)> {
        if !self.state().is_closed() {
            return None;
        }

        let identity = OpeningIdentity::new();
        let (cancellation, receiver) = oneshot::channel();

        *self = Self::Opening {
            identity: identity.clone(),
            waiters: OpeningWaiters::new(),
            cancellation,
        };

        Some((identity, receiver))
    }

    /// Subscribe to the current opening operation.
    fn subscribe(&mut self) -> Option<oneshot::Receiver<StorageResult<()>>> {
        match self {
            Self::Opening { waiters, .. } => Some(waiters.subscribe()),

            _ => None,
        }
    }

    /// Determine whether an opening identity is current.
    fn is_current_opening(&self, identity: &OpeningIdentity) -> bool {
        matches!(
            self,
            Self::Opening {
                identity: current,
                ..
            } if current.matches(identity)
        )
    }

    /// Replace the current opening state with its result.
    ///
    /// Returns the waiters and their corresponding result
    /// for delivery outside the connection state borrow.
    fn finish_opening(
        &mut self,
        identity: &OpeningIdentity,
        result: StorageResult<Database>,
    ) -> Option<(OpeningWaiters, StorageResult<()>)> {
        if !self.is_current_opening(identity) {
            return None;
        }

        let (next_state, result) = match result {
            Ok(database) if database.is_valid() => (Self::Open(database), Ok(())),

            Ok(_) => (
                Self::Closed,
                Err(StorageError::StorageNotOpen(
                    "IndexedDB connection was invalidated during opening",
                )),
            ),

            Err(error) => (Self::Closed, Err(error)),
        };

        let previous = std::mem::replace(self, next_state);

        match previous {
            Self::Opening { waiters, .. } => Some((waiters, result)),
            _ => unreachable!("Expected current opening operation"),
        }
    }
}

/// Await an operation until its cancellation sender is dropped or signalled.
///
/// Cancellation takes priority when both futures are ready.
/// Dropping the operation releases its result receiver.
async fn until_cancelled<T>(
    operation: impl Future<Output = T>,
    mut cancellation: oneshot::Receiver<()>,
) -> Option<T> {
    let mut operation = std::pin::pin!(operation);

    poll_fn(|context| {
        if std::pin::Pin::new(&mut cancellation)
            .poll(context)
            .is_ready()
        {
            return Poll::Ready(None);
        }

        operation.as_mut().poll(context).map(Some)
    })
    .await
}

/// Execute a shared database opening operation.
///
/// The background operation does not retain ownership
/// of the managed connection state.
async fn execute_opening(
    connection: Weak<RefCell<ManagedConnection>>,
    database_name: String,
    identity: OpeningIdentity,
    cancellation: oneshot::Receiver<()>,
) {
    // Avoid starting an operation that has already
    // become obsolete before background execution.
    let is_current = connection
        .upgrade()
        .is_some_and(|connection| connection.borrow().is_current_opening(&identity));

    if !is_current {
        return;
    }

    let Some(result) = until_cancelled(open_database(&database_name), cancellation).await else {
        return;
    };

    let Some(connection) = connection.upgrade() else {
        return;
    };

    let completion = connection.borrow_mut().finish_opening(&identity, result);

    if let Some((waiters, result)) = completion {
        waiters.complete(result);
    }
}

/// Persistent IndexedDB connection manager.
///
/// Owns the connection lifecycle for a single
/// validated database name.
pub struct ConnectionManager {
    database_name: String,
    connection: Rc<RefCell<ManagedConnection>>,
}

impl ConnectionManager {
    /// Create a closed connection manager.
    ///
    /// Does not access IndexedDB or initiate
    /// a database opening operation.
    pub fn new(database_name: &str) -> StorageResult<Self> {
        validate_database_name(database_name)?;

        Ok(Self {
            database_name: database_name.to_owned(),
            connection: Rc::new(RefCell::new(ManagedConnection::Closed)),
        })
    }

    /// Obtain the configured database name.
    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    /// Obtain the current connection lifecycle state.
    pub fn state(&self) -> ConnectionState {
        self.connection.borrow().state()
    }

    /// Determine whether the connection is open.
    pub fn is_open(&self) -> bool {
        self.state().is_open()
    }

    /// Open and validate the managed database connection.
    ///
    /// Concurrent callers share the current opening
    /// operation and receive independent result receivers.
    ///
    /// Cancelling an individual caller does not cancel
    /// the shared opening operation.
    pub async fn open(&self) -> StorageResult<()> {
        let (receiver, identity) = {
            let mut connection = self.connection.borrow_mut();

            if connection.state().is_open() {
                return Ok(());
            }

            let identity = connection.begin_opening();

            let receiver = connection.subscribe().ok_or(StorageError::StorageFailed(
                "Unable to subscribe to IndexedDB opening",
            ))?;

            (receiver, identity)
        };

        if let Some((identity, cancellation)) = identity {
            spawn_local(execute_opening(
                Rc::downgrade(&self.connection),
                self.database_name.clone(),
                identity,
                cancellation,
            ));
        }

        receive_completion(receiver).await
    }

    /// Close the managed database connection.
    ///
    /// Pending opening callers receive a cancellation error.
    /// Any outstanding opening identity becomes obsolete.
    pub fn close(&self) {
        let previous = {
            let mut connection = self.connection.borrow_mut();

            std::mem::replace(&mut *connection, ManagedConnection::Closed)
        };

        if let ManagedConnection::Opening {
            waiters,
            cancellation,
            ..
        } = previous
        {
            let _ = cancellation.send(());
            waiters.complete(Err(StorageError::StorageNotOpen(
                "IndexedDB connection opening was cancelled",
            )));
        }
    }

    /// Access the currently opened database synchronously.
    ///
    /// The database reference cannot outlive this callback.
    pub fn with_database<T>(
        &self,
        operation: impl FnOnce(&Database) -> StorageResult<T>,
    ) -> StorageResult<T> {
        let connection = self.connection.borrow();

        match &*connection {
            ManagedConnection::Open(database) if database.is_valid() => operation(database),

            _ => Err(StorageError::StorageNotOpen(
                "IndexedDB connection is not open",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    fn begin_opening(manager: &ConnectionManager) -> Option<OpeningIdentity> {
        manager
            .connection
            .borrow_mut()
            .begin_opening()
            .map(|(identity, _)| identity)
    }

    fn fail_opening(manager: &ConnectionManager, identity: &OpeningIdentity) -> bool {
        let completion = manager.connection.borrow_mut().finish_opening(
            identity,
            Err(StorageError::StorageFailed("Test opening failure")),
        );

        match completion {
            Some((waiters, result)) => {
                waiters.complete(result);
                true
            }

            None => false,
        }
    }

    #[wasm_bindgen_test]
    fn creates_independent_opening_identities() {
        let first = OpeningIdentity::new();
        let second = OpeningIdentity::new();

        assert!(!first.matches(&second));
    }

    #[wasm_bindgen_test]
    fn preserves_cloned_opening_identity() {
        let identity = OpeningIdentity::new();
        let cloned = identity.clone();

        assert!(identity.matches(&cloned));
    }

    #[wasm_bindgen_test]
    fn creates_closed_connection_manager() {
        let manager = ConnectionManager::new("test_database").unwrap();

        assert_eq!(manager.database_name(), "test_database");

        assert_eq!(manager.state(), ConnectionState::Closed);

        assert!(!manager.is_open());
    }

    #[wasm_bindgen_test]
    fn rejects_invalid_database_name() {
        assert!(ConnectionManager::new("").is_err());
        assert!(ConnectionManager::new(" database").is_err());
    }

    #[wasm_bindgen_test]
    fn begins_opening_from_closed_state() {
        let manager = ConnectionManager::new("test_database").unwrap();

        assert!(begin_opening(&manager).is_some());

        assert_eq!(manager.state(), ConnectionState::Opening);
    }

    #[wasm_bindgen_test]
    fn prevents_duplicate_opening_identity() {
        let manager = ConnectionManager::new("test_database").unwrap();

        assert!(begin_opening(&manager).is_some());
        assert!(begin_opening(&manager).is_none());
    }

    #[wasm_bindgen_test]
    fn closes_pending_opening_operation() {
        let manager = ConnectionManager::new("test_database").unwrap();

        begin_opening(&manager).unwrap();
        manager.close();

        assert_eq!(manager.state(), ConnectionState::Closed);
    }

    #[wasm_bindgen_test]
    fn supports_repeated_closure() {
        let manager = ConnectionManager::new("test_database").unwrap();

        manager.close();
        manager.close();

        assert!(manager.state().is_closed());
    }

    #[wasm_bindgen_test]
    fn creates_new_identity_after_closure() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let first = begin_opening(&manager).unwrap();

        manager.close();

        let second = begin_opening(&manager).unwrap();

        assert!(!first.matches(&second));
    }

    #[wasm_bindgen_test]
    fn rejects_database_access_while_closed() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let result = manager.with_database(|_| Ok(()));

        assert!(matches!(
            result,
            Err(crate::error::StorageError::StorageNotOpen(_))
        ));
    }

    #[wasm_bindgen_test]
    fn rejects_database_access_while_opening() {
        let manager = ConnectionManager::new("test_database").unwrap();

        begin_opening(&manager).unwrap();

        let result = manager.with_database(|_| Ok(()));

        assert!(matches!(
            result,
            Err(crate::error::StorageError::StorageNotOpen(_))
        ));
    }

    #[wasm_bindgen_test]
    fn resets_current_failed_opening() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let identity = begin_opening(&manager).unwrap();

        assert!(fail_opening(&manager, &identity));
        assert!(manager.state().is_closed());
    }

    #[wasm_bindgen_test]
    fn rejects_obsolete_opening_failure() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let first = begin_opening(&manager).unwrap();

        manager.close();

        let second = begin_opening(&manager).unwrap();

        assert!(!fail_opening(&manager, &first));
        assert!(manager.state().is_opening());

        assert!(fail_opening(&manager, &second));
        assert!(manager.state().is_closed());
    }

    #[wasm_bindgen_test]
    fn rejects_failure_after_closure() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let identity = begin_opening(&manager).unwrap();

        manager.close();

        assert!(!fail_opening(&manager, &identity));
        assert!(manager.state().is_closed());
    }

    #[wasm_bindgen_test]
    fn supports_reopening_after_failure() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let first = begin_opening(&manager).unwrap();

        assert!(fail_opening(&manager, &first));

        let second = begin_opening(&manager).unwrap();

        assert!(!first.matches(&second));
        assert!(manager.state().is_opening());
    }

    #[wasm_bindgen_test]
    async fn subscribes_multiple_callers_to_current_opening() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let identity = begin_opening(&manager).unwrap();

        let first = manager.connection.borrow_mut().subscribe().unwrap();

        let second = manager.connection.borrow_mut().subscribe().unwrap();

        assert!(begin_opening(&manager).is_none());
        assert!(fail_opening(&manager, &identity));

        let expected = Err(StorageError::StorageFailed("Test opening failure"));

        assert_eq!(receive_completion(first).await, expected);

        assert_eq!(receive_completion(second).await, expected);
    }

    #[wasm_bindgen_test]
    async fn cancelled_caller_preserves_shared_opening() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let identity = begin_opening(&manager).unwrap();

        let first = manager.connection.borrow_mut().subscribe().unwrap();

        let second = manager.connection.borrow_mut().subscribe().unwrap();

        drop(first);

        assert!(manager.state().is_opening());
        assert!(fail_opening(&manager, &identity));

        assert_eq!(
            receive_completion(second).await,
            Err(StorageError::StorageFailed("Test opening failure")),
        );
    }

    #[wasm_bindgen_test]
    async fn closing_notifies_all_opening_callers() {
        let manager = ConnectionManager::new("test_database").unwrap();

        begin_opening(&manager).unwrap();

        let first = manager.connection.borrow_mut().subscribe().unwrap();

        let second = manager.connection.borrow_mut().subscribe().unwrap();

        manager.close();

        let expected = Err(StorageError::StorageNotOpen(
            "IndexedDB connection opening was cancelled",
        ));

        assert!(manager.state().is_closed());

        assert_eq!(receive_completion(first).await, expected);

        assert_eq!(receive_completion(second).await, expected);
    }

    #[wasm_bindgen_test]
    async fn obsolete_failure_preserves_new_waiters() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let first = begin_opening(&manager).unwrap();

        manager.close();

        let second = begin_opening(&manager).unwrap();

        let receiver = manager.connection.borrow_mut().subscribe().unwrap();

        assert!(!fail_opening(&manager, &first));
        assert!(manager.state().is_opening());

        assert!(fail_opening(&manager, &second));

        assert_eq!(
            receive_completion(receiver).await,
            Err(StorageError::StorageFailed("Test opening failure")),
        );
    }

    #[wasm_bindgen_test]
    fn weak_reference_does_not_retain_manager_state() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let connection = Rc::downgrade(&manager.connection);

        assert!(connection.upgrade().is_some());

        drop(manager);

        assert!(connection.upgrade().is_none());
    }

    #[wasm_bindgen_test]
    async fn obsolete_background_operation_does_not_start() {
        let manager = ConnectionManager::new("test_database").unwrap();

        let (first, cancellation) = manager.connection.borrow_mut().begin_opening().unwrap();

        manager.close();

        let second = begin_opening(&manager).unwrap();

        execute_opening(
            Rc::downgrade(&manager.connection),
            manager.database_name().to_owned(),
            first,
            cancellation,
        )
        .await;

        assert!(manager.state().is_opening());
        assert!(fail_opening(&manager, &second));
    }

    #[wasm_bindgen_test]
    async fn cancellation_signal_stops_operation() {
        let (sender, receiver) = oneshot::channel();
        sender.send(()).unwrap();

        assert_eq!(
            until_cancelled(std::future::pending::<()>(), receiver).await,
            None
        );
    }

    #[wasm_bindgen_test]
    async fn dropped_sender_stops_operation() {
        let (sender, receiver) = oneshot::channel();
        drop(sender);

        assert_eq!(
            until_cancelled(std::future::pending::<()>(), receiver).await,
            None
        );
    }

    #[wasm_bindgen_test]
    async fn cancellation_takes_priority_over_ready_result() {
        let (sender, receiver) = oneshot::channel();
        sender.send(()).unwrap();

        assert_eq!(
            until_cancelled(std::future::ready(42), receiver).await,
            None
        );
    }

    #[wasm_bindgen_test]
    async fn delivers_result_without_cancellation() {
        let (sender, receiver) = oneshot::channel();

        assert_eq!(
            until_cancelled(std::future::ready(42), receiver).await,
            Some(42)
        );
        drop(sender);
    }

    #[wasm_bindgen_test]
    async fn closing_signals_background_cancellation() {
        let manager = ConnectionManager::new("test_database").unwrap();
        let (_, receiver) = manager.connection.borrow_mut().begin_opening().unwrap();

        manager.close();

        assert_eq!(receiver.await, Ok(()));
    }

    #[wasm_bindgen_test]
    async fn dropping_manager_signals_background_cancellation() {
        let manager = ConnectionManager::new("test_database").unwrap();
        let (_, receiver) = manager.connection.borrow_mut().begin_opening().unwrap();

        drop(manager);

        assert!(receiver.await.is_err());
    }
}
