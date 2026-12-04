//! Owned browser event listeners.
//!
//! Keeps Rust callbacks alive while registered with
//! browser event targets and removes them when dropped.

use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{Event, EventTarget};

use crate::error::{StorageError, StorageResult};

/// Owns a registered browser event listener.
///
/// The callback remains valid for the lifetime of this
/// object. Dropping the listener unregisters the callback
/// from its event target.
#[must_use = "Dropping the listener unregisters its callback"]
pub struct EventListener {
    target: EventTarget,
    event_type: String,
    callback: Closure<dyn FnMut(Event)>,
}

impl EventListener {
    /// Register an event listener and take ownership
    /// of its callback.
    pub fn new<F>(target: &EventTarget, event_type: &str, callback: F) -> StorageResult<Self>
    where
        F: FnMut(Event) + 'static,
    {
        if event_type.is_empty() {
            return Err(StorageError::InvalidArgument("Invalid browser event type"));
        }

        let callback = Closure::wrap(Box::new(callback) as Box<dyn FnMut(Event)>);

        target
            .add_event_listener_with_callback(event_type, callback.as_ref().unchecked_ref())
            .map_err(|_| {
                StorageError::StorageFailed("Unable to register browser event listener")
            })?;

        Ok(Self {
            target: target.clone(),
            event_type: event_type.to_owned(),
            callback,
        })
    }
}

impl Drop for EventListener {
    fn drop(&mut self) {
        let _ = self.target.remove_event_listener_with_callback(
            &self.event_type,
            self.callback.as_ref().unchecked_ref(),
        );
    }
}
