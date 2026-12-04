//! Real IndexedDB transaction integration tests.

use std::{
    future::Future,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;
use web_sys::IdbTransactionMode;

use crate::error::StorageError;

use super::{
    connection_manager::ConnectionManager,
    connection_tests::{delete_database, temporary_database_name},
    error::map_transaction_error,
    transaction::{execute_transaction, on_request_success},
};

#[wasm_bindgen_test]
async fn rejects_closed_connection() {
    let manager = ConnectionManager::new(&temporary_database_name()).unwrap();
    let result = execute_transaction(&manager, IdbTransactionMode::Readonly, |_, state| {
        state.set_result(());
        Ok(())
    })
    .await;
    assert!(matches!(result, Err(StorageError::StorageNotOpen(_))));
}

#[wasm_bindgen_test]
async fn returns_result_after_completion() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    let result = execute_transaction(&manager, IdbTransactionMode::Readonly, |store, state| {
        let request = store
            .get(&JsValue::from_str("missing"))
            .map_err(|e| map_transaction_error(&e))?;
        on_request_success(request, state, |value, state| {
            state.set_result(value.is_undefined());
            Ok(())
        })
    })
    .await
    .unwrap();
    assert!(result);
    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn rejects_missing_result() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    let result =
        execute_transaction::<()>(&manager, IdbTransactionMode::Readonly, |_, _| Ok(())).await;
    assert!(matches!(result, Err(StorageError::StorageFailed(_))));
    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn preserves_first_failure() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    let result = execute_transaction::<()>(&manager, IdbTransactionMode::Readwrite, |_, state| {
        state.fail(StorageError::VaultConflict);
        state.fail(StorageError::VaultNotFound);
        Ok(())
    })
    .await;
    assert_eq!(result, Err(StorageError::VaultConflict));
    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn rolls_back_successful_request_on_failure() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    let result =
        execute_transaction::<()>(&manager, IdbTransactionMode::Readwrite, |store, state| {
            let value = js_sys::JSON::parse(r#"{"account_id":"test"}"#).unwrap();
            let request = store.add(&value).map_err(|e| map_transaction_error(&e))?;
            on_request_success(request, state, |_, state| {
                state.set_result(());
                Err(StorageError::VaultConflict)
            })
        })
        .await;
    assert_eq!(result, Err(StorageError::VaultConflict));
    let absent = execute_transaction(&manager, IdbTransactionMode::Readonly, |store, state| {
        let request = store
            .get(&JsValue::from_str("test"))
            .map_err(|e| map_transaction_error(&e))?;
        on_request_success(request, state, |value, state| {
            state.set_result(value.is_undefined());
            Ok(())
        })
    })
    .await
    .unwrap();
    assert!(absent);
    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn schedules_dependent_requests() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    execute_transaction(&manager, IdbTransactionMode::Readwrite, |store, state| {
        let value = js_sys::JSON::parse(r#"{"account_id":"test"}"#).unwrap();
        let request = store.add(&value).map_err(|e| map_transaction_error(&e))?;
        on_request_success(request, state, move |_, state| {
            let request = store
                .get(&JsValue::from_str("test"))
                .map_err(|e| map_transaction_error(&e))?;
            on_request_success(request, state, |value, state| {
                state.set_result(!value.is_undefined());
                Ok(())
            })
        })
    })
    .await
    .map(|present| assert!(present))
    .unwrap();
    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn maps_duplicate_request_error() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    persist_test_record(&manager, "untouched", 1).await;

    let original = read_test_record(&manager, "untouched").await.unwrap();

    let result =
        execute_transaction::<()>(&manager, IdbTransactionMode::Readwrite, |store, state| {
            let value = js_sys::JSON::parse(r#"{"account_id":"test","revision":1}"#).unwrap();

            let request = store
                .add(&value)
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, move |_, state| {
                // The first creation has succeeded.
                // A duplicate request must abort the transaction.
                store
                    .add(&value)
                    .map_err(|error| map_transaction_error(&error))?;

                state.set_result(());
                Ok(())
            })
        })
        .await;

    assert_eq!(result, Err(StorageError::VaultAlreadyExists));

    // The browser must roll back the first successful creation.
    assert!(!record_exists(&manager).await);

    assert_eq!(
        read_test_record(&manager, "untouched").await,
        Some(original)
    );

    // The connection must remain usable after the browser abort.
    persist_test_record(&manager, "test", 1).await;

    assert_eq!(
        read_test_record(&manager, "test").await,
        Some(serde_json::json!({
            "account_id": "test",
            "revision": 1,
        }))
    );

    manager.close();
    delete_database(&name).await.unwrap();
}

// A subsequent transaction observes the terminal outcome of earlier writes.
async fn record_exists(manager: &ConnectionManager) -> bool {
    execute_transaction(manager, IdbTransactionMode::Readonly, |store, state| {
        let request = store
            .get(&JsValue::from_str("test"))
            .map_err(|e| map_transaction_error(&e))?;
        on_request_success(request, state, |value, state| {
            state.set_result(!value.is_undefined());
            Ok(())
        })
    })
    .await
    .unwrap()
}

#[wasm_bindgen_test]
async fn dropping_unpolled_transaction_preserves_storage() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    let operation = execute_transaction(&manager, IdbTransactionMode::Readwrite, |store, state| {
        let value = js_sys::JSON::parse(r#"{"account_id":"test"}"#).unwrap();
        let request = store.add(&value).map_err(|e| map_transaction_error(&e))?;
        on_request_success(request, state, |_, state| {
            state.set_result(());
            Ok(())
        })
    });
    drop(operation);

    assert!(!record_exists(&manager).await);
    manager.close();
    delete_database(&name).await.unwrap();
}

async fn verify_abandoned_transaction(abort: bool) {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    let marker = Rc::new(());
    let weak = Rc::downgrade(&marker);
    let mut operation = Box::pin(execute_transaction(
        &manager,
        IdbTransactionMode::Readwrite,
        move |store, state| {
            let value = js_sys::JSON::parse(r#"{"account_id":"test"}"#).unwrap();
            let request = store.add(&value).map_err(|e| map_transaction_error(&e))?;
            on_request_success(request, state, move |_, state| {
                // On abort, the result remains in the shared state until cleanup.
                // On commit, the abandoned result must be released by delivery.
                state.set_result(marker);
                if abort {
                    return Err(StorageError::VaultConflict);
                }
                Ok(())
            })
        },
    ));

    {
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            operation.as_mut().poll(&mut context),
            Poll::Pending
        ));
    }
    drop(operation);
    assert!(weak.upgrade().is_some());

    assert_eq!(record_exists(&manager).await, !abort);
    assert!(weak.upgrade().is_none());

    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn dropping_submitted_transaction_preserves_commit() {
    verify_abandoned_transaction(false).await;
}

#[wasm_bindgen_test]
async fn dropping_submitted_transaction_preserves_rollback() {
    verify_abandoned_transaction(true).await;
}

/// Persist a test record and wait for transaction completion.
async fn persist_test_record(manager: &ConnectionManager, account_id: &str, revision: u32) {
    let json = serde_json::json!({
        "account_id": account_id,
        "revision": revision,
    });

    let value = js_sys::JSON::parse(&json.to_string()).unwrap();

    execute_transaction(
        manager,
        IdbTransactionMode::Readwrite,
        move |store, state| {
            let request = store
                .put(&value)
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, |_, state| {
                state.set_result(());
                Ok(())
            })
        },
    )
    .await
    .unwrap();
}

/// Retrieve the complete persisted representation of a test record.
async fn read_test_record(
    manager: &ConnectionManager,
    account_id: &str,
) -> Option<serde_json::Value> {
    let account_id = account_id.to_owned();

    execute_transaction(
        manager,
        IdbTransactionMode::Readonly,
        move |store, state| {
            let request = store
                .get(&JsValue::from_str(&account_id))
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, |value, state| {
                let record = if value.is_undefined() {
                    None
                } else {
                    let json = js_sys::JSON::stringify(&value)
                        .unwrap()
                        .as_string()
                        .unwrap();

                    Some(serde_json::from_str(&json).unwrap())
                };

                state.set_result(record);
                Ok(())
            })
        },
    )
    .await
    .unwrap()
}

#[wasm_bindgen_test]
async fn rolls_back_successful_update_on_failure() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    persist_test_record(&manager, "test", 1).await;

    let original = read_test_record(&manager, "test")
        .await
        .expect("Expected original record");

    let result =
        execute_transaction::<()>(&manager, IdbTransactionMode::Readwrite, |store, state| {
            let value = js_sys::JSON::parse(r#"{"account_id":"test","revision":2}"#).unwrap();

            let request = store
                .put(&value)
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, |_, state| {
                state.set_result(());
                Err(StorageError::VaultConflict)
            })
        })
        .await;

    assert_eq!(result, Err(StorageError::VaultConflict));

    assert_eq!(
        read_test_record(&manager, "test").await,
        Some(original.clone())
    );

    // The rollback must remain effective after reopening.
    manager.close();
    manager.open().await.unwrap();

    assert_eq!(read_test_record(&manager, "test").await, Some(original));

    // A subsequent valid update must succeed.
    persist_test_record(&manager, "test", 2).await;

    assert_eq!(
        read_test_record(&manager, "test").await,
        Some(serde_json::json!({
            "account_id": "test",
            "revision": 2,
        }))
    );

    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn rolls_back_successful_removal_on_failure() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    persist_test_record(&manager, "test", 1).await;

    let original = read_test_record(&manager, "test")
        .await
        .expect("Expected original record");

    let result =
        execute_transaction::<()>(&manager, IdbTransactionMode::Readwrite, |store, state| {
            let request = store
                .delete(&JsValue::from_str("test"))
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, |_, state| {
                state.set_result(());
                Err(StorageError::VaultConflict)
            })
        })
        .await;

    assert_eq!(result, Err(StorageError::VaultConflict));

    assert_eq!(
        read_test_record(&manager, "test").await,
        Some(original.clone())
    );

    // The restored record must survive connection reopening.
    manager.close();
    manager.open().await.unwrap();

    assert_eq!(read_test_record(&manager, "test").await, Some(original));

    // A subsequent valid removal must succeed.
    execute_transaction(&manager, IdbTransactionMode::Readwrite, |store, state| {
        let request = store
            .delete(&JsValue::from_str("test"))
            .map_err(|error| map_transaction_error(&error))?;

        on_request_success(request, state, |_, state| {
            state.set_result(());
            Ok(())
        })
    })
    .await
    .unwrap();

    assert!(read_test_record(&manager, "test").await.is_none());

    manager.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn rolls_back_multiple_successful_requests() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    persist_test_record(&manager, "update", 1).await;
    persist_test_record(&manager, "remove", 1).await;
    persist_test_record(&manager, "untouched", 1).await;

    let original_update = read_test_record(&manager, "update").await.unwrap();

    let original_remove = read_test_record(&manager, "remove").await.unwrap();

    let original_untouched = read_test_record(&manager, "untouched").await.unwrap();

    assert!(read_test_record(&manager, "create").await.is_none());

    let result =
        execute_transaction::<()>(&manager, IdbTransactionMode::Readwrite, |store, state| {
            let updated = js_sys::JSON::parse(r#"{"account_id":"update","revision":2}"#).unwrap();

            let request = store
                .put(&updated)
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, move |_, state| {
                let request = store
                    .delete(&JsValue::from_str("remove"))
                    .map_err(|error| map_transaction_error(&error))?;

                on_request_success(request, state, move |_, state| {
                    let created =
                        js_sys::JSON::parse(r#"{"account_id":"create","revision":1}"#).unwrap();

                    let request = store
                        .add(&created)
                        .map_err(|error| map_transaction_error(&error))?;

                    on_request_success(request, state, |_, state| {
                        state.set_result(());
                        Err(StorageError::VaultConflict)
                    })
                })
            })
        })
        .await;

    assert_eq!(result, Err(StorageError::VaultConflict));

    // Every successful request must be rolled back.
    assert_eq!(
        read_test_record(&manager, "update").await,
        Some(original_update.clone())
    );

    assert_eq!(
        read_test_record(&manager, "remove").await,
        Some(original_remove.clone())
    );

    assert!(read_test_record(&manager, "create").await.is_none());

    assert_eq!(
        read_test_record(&manager, "untouched").await,
        Some(original_untouched.clone())
    );

    // Verify the same persisted state after reopening.
    manager.close();
    manager.open().await.unwrap();

    assert_eq!(
        read_test_record(&manager, "update").await,
        Some(original_update)
    );

    assert_eq!(
        read_test_record(&manager, "remove").await,
        Some(original_remove)
    );

    assert!(read_test_record(&manager, "create").await.is_none());

    assert_eq!(
        read_test_record(&manager, "untouched").await,
        Some(original_untouched)
    );

    // Subsequent transactions must remain operational.
    persist_test_record(&manager, "create", 1).await;

    assert_eq!(
        read_test_record(&manager, "create").await,
        Some(serde_json::json!({
            "account_id": "create",
            "revision": 1,
        }))
    );

    manager.close();
    delete_database(&name).await.unwrap();
}

/// Verify that IndexedDB snapshots values when a write request is submitted.
#[wasm_bindgen_test]
async fn isolation_snapshots_submitted_objects() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();

    for (revision, create) in [(1, true), (2, false)] {
        let json = serde_json::json!({"account_id": "test", "revision": revision});
        let value = js_sys::JSON::parse(&json.to_string()).unwrap();

        execute_transaction(&manager, IdbTransactionMode::Readwrite, |store, state| {
            let request = if create {
                store.add(&value)
            } else {
                store.put(&value)
            }
            .map_err(|error| map_transaction_error(&error))?;

            // Mutate the same object before the browser delivers request success.
            assert!(
                js_sys::Reflect::set(
                    &value,
                    &JsValue::from_str("revision"),
                    &JsValue::from_f64(99.0),
                )
                .unwrap()
            );
            assert!(
                js_sys::Reflect::set(
                    &value,
                    &JsValue::from_str("account_id"),
                    &JsValue::from_str("modified"),
                )
                .unwrap()
            );

            on_request_success(request, state, |_, state| {
                state.set_result(());
                Ok(())
            })
        })
        .await
        .unwrap();

        assert_eq!(read_test_record(&manager, "test").await, Some(json));
        assert!(read_test_record(&manager, "modified").await.is_none());
    }

    manager.close();
    delete_database(&name).await.unwrap();
}

/// Verify that retrieved objects cannot mutate stored data by reference.
#[wasm_bindgen_test]
async fn isolation_detaches_retrieved_objects() {
    let name = temporary_database_name();
    let manager = ConnectionManager::new(&name).unwrap();
    manager.open().await.unwrap();
    persist_test_record(&manager, "test", 1).await;
    let original = read_test_record(&manager, "test").await.unwrap();

    let retrieved = execute_transaction(&manager, IdbTransactionMode::Readwrite, |store, state| {
        let request = store
            .get(&JsValue::from_str("test"))
            .map_err(|error| map_transaction_error(&error))?;

        on_request_success(request, state, move |value, state| {
            assert!(
                js_sys::Reflect::set(
                    &value,
                    &JsValue::from_str("revision"),
                    &JsValue::from_f64(99.0),
                )
                .unwrap()
            );

            let request = store
                .get(&JsValue::from_str("test"))
                .map_err(|error| map_transaction_error(&error))?;

            on_request_success(request, state, move |second, state| {
                assert!(!js_sys::Object::is(&value, &second));
                assert_eq!(
                    js_sys::Reflect::get(&second, &JsValue::from_str("revision"))
                        .unwrap()
                        .as_f64(),
                    Some(1.0)
                );
                state.set_result(second);
                Ok(())
            })
        })
    })
    .await
    .unwrap();

    // Mutating a returned object after completion must also be harmless.
    assert!(
        js_sys::Reflect::set(
            &retrieved,
            &JsValue::from_str("revision"),
            &JsValue::from_f64(100.0),
        )
        .unwrap()
    );
    assert_eq!(
        read_test_record(&manager, "test").await,
        Some(original.clone())
    );

    manager.close();
    manager.open().await.unwrap();
    assert_eq!(read_test_record(&manager, "test").await, Some(original));
    manager.close();
    delete_database(&name).await.unwrap();
}

/// Submit a reader while a conflicting writer is still pending.
async fn verify_overlapping_read_visibility(abort: bool) {
    let name = temporary_database_name();
    let writer = ConnectionManager::new(&name).unwrap();
    let reader = ConnectionManager::new(&name).unwrap();
    writer.open().await.unwrap();
    reader.open().await.unwrap();
    persist_test_record(&writer, "test", 1).await;

    let mut write = Box::pin(execute_transaction(
        &writer,
        IdbTransactionMode::Readwrite,
        |store, state| {
            let value = js_sys::JSON::parse(r#"{"account_id":"test","revision":2}"#).unwrap();
            let request = store
                .put(&value)
                .map_err(|error| map_transaction_error(&error))?;
            on_request_success(request, state, move |_, state| {
                state.set_result(());
                if abort {
                    return Err(StorageError::VaultConflict);
                }
                Ok(())
            })
        },
    ));
    let mut read = Box::pin(read_test_record(&reader, "test"));

    {
        let mut context = Context::from_waker(Waker::noop());
        assert!(write.as_mut().poll(&mut context).is_pending());
        assert!(read.as_mut().poll(&mut context).is_pending());
    }

    // Await the reader first; IndexedDB must resolve the earlier writer.
    let observed = read.await;
    let result = write.await;
    let expected = Some(serde_json::json!({
        "account_id": "test",
        "revision": if abort { 1 } else { 2 },
    }));

    if abort {
        assert_eq!(result, Err(StorageError::VaultConflict));
    } else {
        assert_eq!(result, Ok(()));
    }
    assert_eq!(observed, expected);
    assert_eq!(read_test_record(&writer, "test").await, expected);
    assert_eq!(read_test_record(&reader, "test").await, expected);

    reader.close();
    writer.close();
    delete_database(&name).await.unwrap();
}

#[wasm_bindgen_test]
async fn isolation_overlapping_read_after_commit() {
    verify_overlapping_read_visibility(false).await;
}

#[wasm_bindgen_test]
async fn isolation_overlapping_read_after_abort() {
    verify_overlapping_read_visibility(true).await;
}
