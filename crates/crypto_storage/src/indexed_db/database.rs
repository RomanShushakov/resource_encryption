//! Owned IndexedDB database connection.
//!
//! Ensures that a database connection is closed
//! when its Rust owner is dropped.
//!
//! Tracks external connection invalidation and
//! releases connections during version changes.

use std::{cell::Cell, rc::Rc};

use wasm_bindgen::JsCast;
use web_sys::{EventTarget, IdbDatabase};

use crate::error::StorageResult;

use super::event_listener::EventListener;

/// Owns an opened IndexedDB database connection.
///
/// Dropping the owner requests closure of the
/// underlying browser database connection.
#[must_use = "Dropping the database owner closes its connection"]
pub struct Database {
    database: IdbDatabase,
    valid: Rc<Cell<bool>>,
    listeners: Vec<EventListener>,
}

impl Database {
    /// Take ownership of an opened database connection.
    ///
    /// Registers listeners for external connection
    /// invalidation before exposing the connection.
    pub(super) fn new(database: IdbDatabase) -> StorageResult<Self> {
        let mut owner = Self {
            database,
            valid: Rc::new(Cell::new(true)),
            listeners: Vec::with_capacity(2),
        };

        owner.register_lifecycle_events()?;

        Ok(owner)
    }

    /// Register browser connection lifecycle events.
    fn register_lifecycle_events(&mut self) -> StorageResult<()> {
        let target: &EventTarget = self.database.unchecked_ref();

        // Another browser context requests a database
        // upgrade or deletion.
        {
            let database = self.database.clone();
            let valid = Rc::clone(&self.valid);

            self.listeners
                .push(EventListener::new(target, "versionchange", move |_| {
                    valid.set(false);
                    database.close();
                })?);
        }

        // The browser unexpectedly closes the connection.
        {
            let valid = Rc::clone(&self.valid);

            self.listeners
                .push(EventListener::new(target, "close", move |_| {
                    valid.set(false);
                })?);
        }

        Ok(())
    }

    /// Determine whether the connection remains valid.
    pub fn is_valid(&self) -> bool {
        self.valid.get()
    }

    /// Borrow the underlying browser database connection.
    pub fn as_database(&self) -> &IdbDatabase {
        &self.database
    }

    /// Explicitly close the database connection.
    ///
    /// Consumes the owner and closes the connection
    /// through its Drop implementation.
    pub fn close(self) {
        drop(self);
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        self.valid.set(false);

        self.listeners.clear();

        self.database.close();
    }
}
