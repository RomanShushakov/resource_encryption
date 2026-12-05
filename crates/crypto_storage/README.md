# crypto_storage

Persistent browser storage for encrypted resource vaults. This crate separates the validated persistence model from the IndexedDB implementation and depends on `crypto_core` for master envelope validation and secure identifier generation.

This document describes the v0.1.2 storage crate, whose implementation is unchanged from v0.1.0 at commit `b2e5d2b`.

## Responsibilities and boundaries

- Store encrypted master key envelopes and local persistence metadata.
- Validate records, database schemas and caller expectations.
- Manage asynchronous IndexedDB connections and transaction completion.
- Prevent accidental overwrites and stale concurrent modifications.

The crate does not derive passphrase keys, unlock vaults or encrypt resource content. Plaintext keys, passphrases and resource content are not part of its record schema. The application stores resource envelopes separately. Account identifiers are storage selectors, not authentication or cryptographic authorization.

The crate forbids unsafe Rust. The record, schema and error modules are target-independent; IndexedDB support is gated to `wasm32-unknown-unknown`. Factory discovery supports Window and WorkerGlobalScope. Automated browser tests run in a dedicated Worker.

## Module structure

| Module | Responsibility |
| --- | --- |
| `lib.rs` | Public crate exports and target gating |
| `error.rs` | StorageError, StorageResult and stable error codes |
| `schema.rs` | Constants and portable validation |
| `record.rs` | Validated VaultRecord and serialized representation |
| `indexed_db.rs` | Browser storage module and exports |
| `indexed_db/vault_storage.rs` | CRUD facade owning ConnectionManager |
| `indexed_db/connection_manager.rs` | Shared opening, cancellation and connection ownership |
| `indexed_db/connection_state.rs` | Observable Closed, Opening and Open states |
| `indexed_db/connection.rs` | Database opening orchestration |
| `indexed_db/database.rs` | Owned database handle and invalidation listeners |
| `indexed_db/factory.rs` | Browser IndexedDB factory discovery |
| `indexed_db/schema.rs` | Physical object store creation and validation |
| `indexed_db/open_events.rs` | Opening event registration |
| `indexed_db/open_request.rs` | Upgrade, success and error handlers |
| `indexed_db/open_state.rs` | Opening request state |
| `indexed_db/opening_waiters.rs` | Independent shared-opening result receivers |
| `indexed_db/completion.rs` | One-shot result delivery |
| `indexed_db/event_listener.rs` | Event listener ownership and cleanup |
| `indexed_db/error.rs` | Browser error mapping |
| `indexed_db/record_codec.rs` | IndexedDB object encoding and validation |
| `indexed_db/transaction.rs` | Transaction execution and dependent request callbacks |
| `indexed_db/transaction_events.rs` | Transaction completion, abort and error handlers |
| `indexed_db/transaction_state.rs` | Shared result, failure and callback ownership |

## Persistent schema

| Property | Value |
| --- | --- |
| Default database name | `resource_encryption` |
| Database version | 1 |
| Object store | `vaults` |
| Key path | `account_id` |
| Auto increment | Disabled |
| Record schema version | 1 |
| Maximum serialized record size | 128 KiB |
| Maximum account ID / database name | 256 UTF-16 code units each |
| Maximum safe numeric value | 9007199254740991 |

The implementation creates the required store on initial database creation and validates the database version, store presence, key path and auto-increment setting. It does not automatically migrate unsupported schemas or replace existing stores.

### Record representation

`VaultRecord` has seven private fields. Its schema version is returned by `schema_version()` rather than stored as an eighth field. The serialized `StoredVaultRecord` and IndexedDB object contain eight fields:

| Field | Validated type | Meaning |
| --- | --- | --- |
| schema_version | u32 (constant accessor) | Persistence format version |
| account_id | String | Application account selector |
| vault_id | Uuid | Cryptographic vault identity |
| generation_id | Uuid | Local installation identity |
| revision | u64 | Positive concurrency version |
| master_envelope | String | Encrypted master key envelope |
| created_at | u64 | Unix milliseconds |
| updated_at | u64 | Unix milliseconds |

UUIDs serialize as canonical lowercase hyphenated strings and must be non-nil. Numeric fields must fit the JavaScript safe integer range. The modification timestamp cannot precede creation. The master envelope must be structurally valid and match the vault identity; this validation does not authenticate the envelope with a secret key.

JSON parsing checks input size and schema version before full conversion, rejecting unknown fields. The IndexedDB codec checks object shape, own enumerable data properties, exact field names and field values before constructing a validated record. Accessor properties are rejected without invoking their getters. Ordinary and null-prototype objects are supported.

## Connection lifecycle

`VaultStorage` owns a `ConnectionManager`. The manager coordinates a resource-owning `ManagedConnection` through shared local state (`Rc<RefCell<...>>`). Its observable states are:

```text
Closed -- open --> Opening -- success --> Open
                      |                   |
                      +-- failure ------> Closed
                      +-- close --------> Closed
                                          ^
Open -- close / external invalidation ----+
```

Concurrent calls to open on the same manager subscribe to one opening operation through `OpeningWaiters`. Each caller receives an independent completion receiver. Dropping one receiver does not cancel other callers. `OpeningIdentity` uses allocation identity to distinguish attempts, preventing obsolete results from installing a connection after cancellation or replacement. The background opening operation holds a weak reference to the managed state and observes a cancellation channel.

`Database` owns the browser handle and lifecycle listeners. A versionchange event marks the connection invalid and requests closure; an unexpected close also marks it invalid. Dropping the owner removes listeners and closes the handle. Invalid connections are exposed as closed. Opening and transaction errors are reported through typed storage errors.

## Storage operations

| VaultStorage method | Behavior |
| --- | --- |
| new(database_name) | Validate name and construct closed storage |
| open() | Open or join a shared opening operation |
| close() | Close or cancel the managed connection |
| state(), is_open(), database_name() | Inspect connection metadata |
| get(account_id) | Read and validate a record, or return None |
| create(record) | Add an initial record without replacement |
| update(account_id, vault_id, generation_id, revision, envelope, timestamp) | Compare expectations and replace envelope in one write transaction |
| remove(account_id, vault_id, generation_id, revision) | Compare expectations and delete in one write transaction |

The CRUD methods are asynchronous. `get` uses a readonly transaction; create, update and remove use readwrite transactions. Since v0.1.2, the public SDK exposes local vault removal through the persistent runtime, which delegates to `VaultStorage::remove`. Lifecycle validation and runtime state transitions remain responsibilities of the higher-level runtime.

### Transaction execution

`execute_transaction` obtains a transaction from the managed connection, registers terminal event listeners and invokes the initial operation. `on_request_success` schedules dependent requests synchronously inside the active request callback. This avoids awaiting unrelated asynchronous work between dependent IndexedDB requests.

`TransactionState<T>` retains the provisional result, first failure and request listeners. Request success is not transaction success: the result is delivered only after transaction completion. Validation or callback failures request an abort. Browser request errors preserve the default abort behavior. A spawned local task retains callbacks until a terminal event and releases them afterward, even if the original caller drops its future.

Dropping the caller does not cancel an already submitted transaction. Worker termination or interrupted delivery must not be interpreted as proof that a write rolled back. Reload and inspect persistent state before retrying an ambiguous operation.

## Concurrency and installation identity

A new record starts at revision 1. `prepare_for_creation` generates a fresh generation ID for each persistent creation, even when the input record is reused. `add` prevents replacement of an existing account record.

Update and remove read the current record and compare the expected vault ID, generation ID and revision inside the same readwrite transaction as the mutation. A missing record produces VaultNotFound; a mismatched expectation produces VaultConflict. Revision updates preserve account, vault and generation identity, increment the revision and keep the modification timestamp monotonic even if the supplied clock moves backwards. Revision overflow is rejected.

The generation ID distinguishes a restored installation from a previously removed installation with the same cryptographic vault ID and revision. This prevents a stale cooperative writer from accidentally modifying a replacement record. It is not a cryptographic anti-rollback mechanism.

## Error model

`StorageError` exposes stable codes: INVALID_ARGUMENT, INVALID_RECORD, UNSUPPORTED_SCHEMA, STORAGE_UNAVAILABLE, STORAGE_NOT_OPEN, STORAGE_BLOCKED, STORAGE_FAILED, VAULT_ALREADY_EXISTS, VAULT_NOT_FOUND and VAULT_CONFLICT. Higher layers decide how to invalidate or recover runtime vault state after failures.

## Verification

Source inventory at the documented baseline:

| Test module | Native | WASM-specific |
| --- | ---: | ---: |
| error | 8 | 0 |
| schema | 21 | 0 |
| record | 69 | 0 |
| connection_state | 0 | 6 |
| open_state | 0 | 6 |
| opening_waiters | 0 | 10 |
| connection_manager | 0 | 27 |
| connection_tests | 0 | 16 |
| record_codec | 0 | 24 |
| transaction_tests | 0 | 17 |
| vault_storage_tests | 0 | 41 |
| Total | 98 | 147 |

Run from the workspace root:

```bash
cargo test -p crypto_storage --locked
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked
```

See [workspace commands](../../commands.md) for browser runner configuration. Counts are source inventory, consistent with previously reported regression runs, not a fresh execution for this documentation review.

## Limitations

- Browser origin and profile boundaries determine storage availability; clearing site data can remove the vault record.
- Account scoping does not isolate hostile scripts running in the same origin.
- Storage metadata is not cryptographically authenticated as a whole; revision checks do not prevent malicious rollback or database replacement.
- Transactions protect record mutations, not application resource updates or operations spanning multiple databases.
- No automatic schema migration, remote synchronization or resource persistence is implemented here.
- Dedicated Worker tests do not establish equivalent test coverage for Window execution.

See [crypto_core](../crypto_core/README.md) for cryptographic primitives and [crypto_wasm](../crypto_wasm/README.md) for runtime vault orchestration.
