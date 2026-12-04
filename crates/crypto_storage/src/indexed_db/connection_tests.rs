//! IndexedDB connection lifecycle integration tests.
//!
//! Exercises real browser database connections,
//! asynchronous opening and connection ownership.

use std::{
    cell::Cell,
    future::Future,
    task::{Context, Poll, Waker},
};

use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;
use web_sys::{EventTarget, IdbDatabase, IdbObjectStoreParameters, IdbTransactionMode};

use crate::{
    error::{StorageError, StorageResult},
    schema::{DATABASE_VERSION, VAULT_STORE_KEY_PATH, VAULT_STORE_NAME},
};

use super::{
    completion::{Completion, receive_completion},
    connection::open_database,
    connection_manager::ConnectionManager,
    event_listener::EventListener,
    factory::indexed_db_factory,
};

thread_local! {
    static DATABASE_SEQUENCE: Cell<u64> = const {
        Cell::new(0)
    };
}

/// Generate an independent temporary database name.
pub(super) fn temporary_database_name() -> String {
    let sequence = DATABASE_SEQUENCE.with(|sequence| {
        let next = sequence.get() + 1;
        sequence.set(next);
        next
    });

    format!(
        "resource_encryption_test_{}_{}_{}",
        js_sys::Date::now(),
        js_sys::Math::random(),
        sequence,
    )
}

/// Delete a temporary database and await its removal.
///
/// A blocked deletion indicates that a database
/// connection may not have been closed correctly.
pub(super) async fn delete_database(database_name: &str) -> StorageResult<()> {
    let factory = indexed_db_factory()?;

    let request = factory
        .delete_database(database_name)
        .map_err(|_| StorageError::StorageFailed("Unable to request test database deletion"))?;

    let target: &EventTarget = request.unchecked_ref();

    let (completion, receiver) = Completion::new();

    let success = {
        let completion = completion.clone();

        EventListener::new(target, "success", move |_| {
            let _ = completion.complete(Ok(()));
        })?
    };

    let error = {
        let completion = completion.clone();

        EventListener::new(target, "error", move |_| {
            let _ = completion.complete(Err(StorageError::StorageFailed(
                "Test database deletion failed",
            )));
        })?
    };

    let blocked = {
        let completion = completion.clone();

        EventListener::new(target, "blocked", move |_| {
            let _ = completion.complete(Err(StorageError::StorageBlocked(
                "Test database deletion is blocked",
            )));
        })?
    };

    drop(completion);

    let result = receive_completion(receiver).await;

    drop(blocked);
    drop(error);
    drop(success);
    drop(request);

    result
}

/// Create and validate a real IndexedDB database.
#[wasm_bindgen_test]
async fn creates_database_with_expected_schema() {
    let name = temporary_database_name();

    let database = open_database(&name).await.unwrap();

    assert_eq!(database.as_database().name(), name);

    assert_eq!(
        database.as_database().version(),
        f64::from(DATABASE_VERSION),
    );

    assert!(
        database
            .as_database()
            .object_store_names()
            .contains(VAULT_STORE_NAME)
    );

    database.close();

    delete_database(&name).await.unwrap();
}

/// Dropping the Rust database owner closes
/// the underlying browser connection.
#[wasm_bindgen_test]
async fn dropping_database_owner_closes_connection() {
    let name = temporary_database_name();

    let database = open_database(&name).await.unwrap();

    let handle = database.as_database().clone();

    drop(database);

    assert!(
        handle
            .transaction_with_str_and_mode(VAULT_STORE_NAME, IdbTransactionMode::Readonly)
            .is_err()
    );

    drop(handle);

    delete_database(&name).await.unwrap();
}

/// Repeated opening reuses the established connection.
#[wasm_bindgen_test]
async fn reuses_open_connection() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    manager.open().await.unwrap();

    assert!(manager.is_open());

    let first = manager
        .with_database(|database| Ok(database.as_database().clone()))
        .unwrap();

    manager.open().await.unwrap();

    let second = manager
        .with_database(|database| Ok(database.as_database().clone()))
        .unwrap();

    assert!(js_sys::Object::is(first.as_ref(), second.as_ref()));

    manager.close();

    assert!(manager.state().is_closed());

    drop(first);
    drop(second);

    delete_database(&name).await.unwrap();
}

/// Concurrent callers receive the result of the
/// same managed database opening operation.
#[wasm_bindgen_test]
async fn shares_concurrent_database_opening() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    let mut first = Box::pin(manager.open());
    let mut second = Box::pin(manager.open());

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));

        assert!(manager.state().is_opening());

        assert!(matches!(second.as_mut().poll(&mut context), Poll::Pending));
    }

    first.await.unwrap();
    second.await.unwrap();

    assert!(manager.is_open());

    manager.close();

    delete_database(&name).await.unwrap();
}

/// Cancelling the first caller does not cancel
/// the shared database opening operation.
#[wasm_bindgen_test]
async fn dropping_first_caller_preserves_opening() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    let mut first = Box::pin(manager.open());
    let mut second = Box::pin(manager.open());

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));

        assert!(matches!(second.as_mut().poll(&mut context), Poll::Pending));
    }

    drop(first);

    assert!(manager.state().is_opening());

    second.await.unwrap();

    assert!(manager.is_open());

    manager.close();

    delete_database(&name).await.unwrap();
}

/// Closing the manager notifies pending callers
/// without waiting for the browser opening operation.
#[wasm_bindgen_test]
async fn closing_cancels_pending_opening_callers() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    let mut first = Box::pin(manager.open());
    let mut second = Box::pin(manager.open());

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));

        assert!(matches!(second.as_mut().poll(&mut context), Poll::Pending));
    }

    manager.close();

    assert!(manager.state().is_closed());

    let expected = Err(StorageError::StorageNotOpen(
        "IndexedDB connection opening was cancelled",
    ));

    assert_eq!(first.await, expected);
    assert_eq!(second.await, expected);

    delete_database(&name).await.unwrap();
}

/// A new opening operation is independent of
/// a previously cancelled opening operation.
#[wasm_bindgen_test]
async fn reopens_after_cancelled_opening() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    let mut first = Box::pin(manager.open());

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(first.as_mut().poll(&mut context), Poll::Pending));
    }

    manager.close();

    assert!(manager.state().is_closed());

    assert_eq!(
        first.await,
        Err(StorageError::StorageNotOpen(
            "IndexedDB connection opening was cancelled",
        )),
    );

    manager.open().await.unwrap();

    assert!(manager.is_open());

    manager.close();

    delete_database(&name).await.unwrap();
}

/// Cancelling an already started opening operation
/// must not leave an owned database connection behind.
#[wasm_bindgen_test]
async fn cancels_started_database_opening() {
    let name = temporary_database_name();

    let mut opening = Box::pin(open_database(&name));

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(opening.as_mut().poll(&mut context), Poll::Pending));
    }

    // The browser request has already been initiated.
    drop(opening);

    // Deletion must not remain blocked by an
    // abandoned database connection.
    delete_database(&name).await.unwrap();

    // A subsequent opening must remain possible.
    let database = open_database(&name).await.unwrap();

    database.close();

    delete_database(&name).await.unwrap();
}

/// An abandoned opening result for an existing
/// database must not retain an open connection.
#[wasm_bindgen_test]
async fn closes_unclaimed_database_connection() {
    let name = temporary_database_name();

    // Initialize the physical database schema.
    let database = open_database(&name).await.unwrap();

    database.close();

    // Opening an existing database does not require
    // a schema initialization transaction.
    let mut opening = Box::pin(open_database(&name));

    {
        let mut context = Context::from_waker(Waker::noop());

        assert!(matches!(opening.as_mut().poll(&mut context), Poll::Pending));
    }

    // Abandon the result before the browser
    // delivers the successful opening event.
    drop(opening);

    delete_database(&name).await.unwrap();
}

/// A blocked opening reports its failure immediately
/// while retaining listeners until terminal completion.
#[wasm_bindgen_test]
async fn cleans_up_blocked_opening_request() {
    use super::{open_events::register_open_events, open_state::OpenState};

    let name = temporary_database_name();

    // Initialize the physical database schema.
    let database = open_database(&name).await.unwrap();

    database.close();

    let factory = indexed_db_factory().unwrap();

    // Open an unmanaged browser connection without
    // automatic version-change handling.
    let blocking_request = factory.open_with_u32(&name, DATABASE_VERSION).unwrap();

    let target: &EventTarget = blocking_request.unchecked_ref();

    let (completion, receiver) = Completion::new();

    let success_listener = {
        let request = blocking_request.clone();
        let completion = completion.clone();

        EventListener::new(target, "success", move |_| {
            let result = request
                .result()
                .map_err(|_| StorageError::StorageFailed("Unable to obtain blocking database"))
                .and_then(|value| {
                    value
                        .dyn_into::<web_sys::IdbDatabase>()
                        .map_err(|_| StorageError::StorageFailed("Invalid blocking database"))
                });

            let _ = completion.complete(result);
        })
        .unwrap()
    };

    let error_listener = {
        let completion = completion.clone();

        EventListener::new(target, "error", move |_| {
            let _ = completion.complete(Err(StorageError::StorageFailed(
                "Unable to open blocking database",
            )));
        })
        .unwrap()
    };

    drop(completion);

    let blocking_database = receive_completion(receiver).await.unwrap();

    drop(success_listener);
    drop(error_listener);
    drop(blocking_request);

    // Request a version upgrade while the unmanaged
    // connection deliberately remains open.
    let request = factory.open_with_u32(&name, DATABASE_VERSION + 1).unwrap();

    let state = OpenState::new();

    let (completion, receiver) = Completion::new();
    let (terminal, terminal_receiver) = Completion::new();

    let listeners = register_open_events(&request, &state, &completion, &terminal).unwrap();

    drop(completion);
    drop(terminal);

    let result = receive_completion(receiver).await;

    // Release the blocking connection before assertions
    // so the pending browser request can continue.
    blocking_database.close();

    assert!(matches!(result, Err(StorageError::StorageBlocked(_))));

    assert!(state.has_failed());

    // The failed request must still reach a terminal
    // browser event and release its listeners.
    receive_completion(terminal_receiver).await.unwrap();

    drop(listeners);
    drop(request);

    // Verify that the aborted upgrade preserved
    // the original physical database version.
    let database = open_database(&name).await.unwrap();

    assert_eq!(
        database.as_database().version(),
        f64::from(DATABASE_VERSION),
    );

    database.close();

    delete_database(&name).await.unwrap();
}

/// An external database deletion invalidates
/// the existing managed connection.
#[wasm_bindgen_test]
async fn invalidates_connection_on_database_deletion() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    manager.open().await.unwrap();

    assert!(manager.is_open());

    // IndexedDB delivers a versionchange event
    // to the existing database connection.
    delete_database(&name).await.unwrap();

    assert!(manager.state().is_closed());

    assert!(matches!(
        manager.with_database(|_| Ok(())),
        Err(StorageError::StorageNotOpen(_)),
    ));

    manager.close();
}

/// An invalidated connection can be replaced
/// by a newly opened database connection.
#[wasm_bindgen_test]
async fn reopens_after_external_invalidation() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    manager.open().await.unwrap();

    let previous = manager
        .with_database(|database| Ok(database.as_database().clone()))
        .unwrap();

    delete_database(&name).await.unwrap();

    assert!(manager.state().is_closed());

    manager.open().await.unwrap();

    assert!(manager.is_open());

    let current = manager
        .with_database(|database| Ok(database.as_database().clone()))
        .unwrap();

    assert!(!js_sys::Object::is(previous.as_ref(), current.as_ref()));

    manager.close();

    drop(previous);
    drop(current);

    delete_database(&name).await.unwrap();
}

/// A browser closure event invalidates
/// the managed database connection.
#[wasm_bindgen_test]
async fn invalidates_connection_on_close_event() {
    let name = temporary_database_name();

    let manager = ConnectionManager::new(&name).unwrap();

    manager.open().await.unwrap();

    let database = manager
        .with_database(|database| Ok(database.as_database().clone()))
        .unwrap();

    let target: &EventTarget = database.unchecked_ref();

    // Simulate the browser's unexpected closure
    // notification after closing the connection.
    database.close();

    let event = web_sys::Event::new("close").unwrap();

    target.dispatch_event(&event).unwrap();

    assert!(manager.state().is_closed());

    assert!(matches!(
        manager.with_database(|_| Ok(())),
        Err(StorageError::StorageNotOpen(_)),
    ));

    manager.close();

    drop(database);

    delete_database(&name).await.unwrap();
}

/// Open a raw database without applying the production schema policy.
async fn open_raw_database(
    name: &str,
    version: u32,
    store_schema: Option<(&str, bool)>,
) -> IdbDatabase {
    let request = indexed_db_factory()
        .unwrap()
        .open_with_u32(name, version)
        .unwrap();
    let target: &EventTarget = request.unchecked_ref();
    let (completion, receiver) = Completion::new();

    let upgrade = {
        let request = request.clone();
        let store_schema = store_schema.map(|(key, auto)| (key.to_owned(), auto));
        EventListener::new(target, "upgradeneeded", move |_| {
            if let Some((key, auto)) = &store_schema {
                let database = request.result().unwrap().dyn_into::<IdbDatabase>().unwrap();
                let parameters = IdbObjectStoreParameters::new();
                parameters.set_key_path(&JsValue::from_str(key));
                parameters.set_auto_increment(*auto);
                database
                    .create_object_store_with_optional_parameters(VAULT_STORE_NAME, &parameters)
                    .unwrap();
            }
        })
        .unwrap()
    };
    let success = {
        let request = request.clone();
        let completion = completion.clone();
        EventListener::new(target, "success", move |_| {
            let database = request.result().unwrap().dyn_into::<IdbDatabase>().unwrap();
            if let Err(Ok(database)) = completion.complete(Ok(database)) {
                database.close();
            }
        })
        .unwrap()
    };
    let error = {
        let completion = completion.clone();
        EventListener::new(target, "error", move |_| {
            let _ = completion.complete(Err(StorageError::StorageFailed(
                "Raw database opening failed",
            )));
        })
        .unwrap()
    };
    let blocked = {
        let completion = completion.clone();
        EventListener::new(target, "blocked", move |_| {
            let _ = completion.complete(Err(StorageError::StorageBlocked(
                "Raw database opening blocked",
            )));
        })
        .unwrap()
    };
    drop(completion);
    let result = receive_completion(receiver).await;
    drop((upgrade, success, error, blocked));
    result.unwrap()
}

#[wasm_bindgen_test]
async fn rejects_unsupported_database_version() {
    let name = temporary_database_name();
    let raw = open_raw_database(
        &name,
        DATABASE_VERSION + 1,
        Some((VAULT_STORE_KEY_PATH, false)),
    )
    .await;
    raw.close();
    let manager = ConnectionManager::new(&name).unwrap();
    assert!(matches!(
        manager.open().await,
        Err(StorageError::UnsupportedSchema(_))
    ));
    assert!(manager.state().is_closed());
    let raw = open_raw_database(&name, DATABASE_VERSION + 1, None).await;
    assert_eq!(raw.version(), f64::from(DATABASE_VERSION + 1));
    assert!(raw.object_store_names().contains(VAULT_STORE_NAME));
    raw.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn rejects_unsupported_object_store_schema() {
    for schema in [
        None,
        Some(("wrong_key", false)),
        Some((VAULT_STORE_KEY_PATH, true)),
    ] {
        let name = temporary_database_name();
        let raw = open_raw_database(&name, DATABASE_VERSION, schema).await;
        raw.close();
        let manager = ConnectionManager::new(&name).unwrap();
        assert!(matches!(
            manager.open().await,
            Err(StorageError::UnsupportedSchema(_))
        ));
        assert!(manager.state().is_closed());
        let raw = open_raw_database(&name, DATABASE_VERSION, None).await;
        assert_eq!(
            raw.object_store_names().contains(VAULT_STORE_NAME),
            schema.is_some()
        );
        if let Some((key, auto)) = schema {
            let transaction = raw
                .transaction_with_str_and_mode(VAULT_STORE_NAME, IdbTransactionMode::Readonly)
                .unwrap();
            let store = transaction.object_store(VAULT_STORE_NAME).unwrap();
            assert_eq!(store.key_path().unwrap().as_string().as_deref(), Some(key));
            assert_eq!(store.auto_increment(), auto);
        }
        raw.close();
        delete_database(&name).await.unwrap();
    }
}

#[wasm_bindgen_test]
async fn invalidates_connection_on_version_upgrade() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    let previous = manager
        .with_database(|database| Ok(database.as_database().clone()))
        .unwrap();
    let raw = open_raw_database(&name, DATABASE_VERSION + 1, None).await;
    assert_eq!(raw.version(), f64::from(DATABASE_VERSION + 1));
    assert!(manager.state().is_closed());
    assert!(matches!(
        manager.with_database(|_| Ok(())),
        Err(StorageError::StorageNotOpen(_))
    ));
    assert!(
        previous
            .transaction_with_str_and_mode(VAULT_STORE_NAME, IdbTransactionMode::Readonly)
            .is_err()
    );
    raw.close();
    assert!(matches!(
        manager.open().await,
        Err(StorageError::UnsupportedSchema(_))
    ));
    assert!(manager.state().is_closed());
    manager.close();
    delete_database(&name).await.unwrap();
}
