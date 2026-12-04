//! IndexedDB connection lifecycle state.
//!
//! Represents the externally observable state
//! of a managed database connection.

/// Current state of a managed database connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionState {
    /// No active database connection.
    #[default]
    Closed,

    /// An asynchronous opening operation is active.
    Opening,

    /// A validated database connection is available.
    Open,
}

impl ConnectionState {
    /// Determine whether the connection is closed.
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    /// Determine whether the connection is opening.
    pub const fn is_opening(self) -> bool {
        matches!(self, Self::Opening)
    }

    /// Determine whether the connection is open.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn defaults_to_closed() {
        assert_eq!(ConnectionState::default(), ConnectionState::Closed);
    }

    #[wasm_bindgen_test]
    fn identifies_closed_state() {
        let state = ConnectionState::Closed;

        assert!(state.is_closed());
        assert!(!state.is_opening());
        assert!(!state.is_open());
    }

    #[wasm_bindgen_test]
    fn identifies_opening_state() {
        let state = ConnectionState::Opening;

        assert!(!state.is_closed());
        assert!(state.is_opening());
        assert!(!state.is_open());
    }

    #[wasm_bindgen_test]
    fn identifies_open_state() {
        let state = ConnectionState::Open;

        assert!(!state.is_closed());
        assert!(!state.is_opening());
        assert!(state.is_open());
    }

    #[wasm_bindgen_test]
    fn supports_state_copying() {
        let state = ConnectionState::Opening;
        let copied = state;

        assert_eq!(state, copied);
    }

    #[wasm_bindgen_test]
    fn distinguishes_connection_states() {
        assert_ne!(ConnectionState::Closed, ConnectionState::Opening);

        assert_ne!(ConnectionState::Opening, ConnectionState::Open);

        assert_ne!(ConnectionState::Open, ConnectionState::Closed);
    }
}
