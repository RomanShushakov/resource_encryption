# Browser Resource Encryption Runtime

## Architecture

The browser runtime provides an asynchronous interface to the persistent Rust vault. It consists of three ES modules:

| Module | Responsibility |
| --- | --- |
| `protocol.js` | Versioned messages, argument and result validation, limits and error codes |
| `resource_encryption.client.js` | Public client, request correlation, admission control, Worker lifecycle and state subscriptions |
| `resource_encryption.worker.js` | WASM initialization, persistent vault ownership and sequential execution |

The client creates a dedicated module Worker using a URL relative to `import.meta.url`. The Worker owns one WASM `PersistentVault` and serializes all operations, including synchronous bindings. Expensive cryptographic operations execute outside the application main thread.

The development Worker imports generated bindings from `../target/browser/resource_encryption.js`. The npm assembly script copies the browser modules into `runtime/` and rewrites that import to `./wasm/resource_encryption.js`. The published package exposes its public API through `index.js` and `index.d.ts`, without requiring consumers to compile Rust.

See the [WASM runtime](../crates/crypto_wasm/README.md), [storage crate](../crates/crypto_storage/README.md) and [npm consumer guide](../npm_pkg/README.md) for related contracts.

## Configuration and lifecycle

The constructor requires `accountId`. Optional `databaseName` defaults to `resource_encryption`. Both identifiers are nonblank, well-formed Unicode strings of at most 256 UTF-16 code units. The configuration is immutable for the lifetime of a Worker. Account identifiers scope local records; they do not authenticate users or authorize access.

Optional `initializationTimeout` and `operationTimeout` default to 30000 and 60000 milliseconds respectively. Both must be finite positive numbers.

Client state (`initializing`, `ready`, `failed`, `terminated`) is independent of vault status (`uninitialized`, `empty`, `locked`, `unlocked`). `ready()` waits for WASM initialization and vault construction, not database opening. Call `initialize()` explicitly to open storage and inspect the persisted record. Initialization discards any previous unlocked state and loads an existing vault as locked, or reports an empty vault.

## Client runtime state subscriptions

The v0.1.1 client exposes `subscribeState(listener)` on the application main thread. The listener receives the current client state synchronously during registration, followed by subsequent runtime state transitions. No new Worker messages or vault operations are introduced.

The client can transition from `initializing` to `ready`, `failed` or `terminated`, and from `ready` to `failed` or `terminated`. Both terminal states are permanent.

- Each registration is independent, even when the same callback is registered multiple times.
- The returned unsubscribe function removes only that registration and is idempotent. A non-function listener throws TypeError.
- Terminal notifications are delivered after internal shutdown cleanup. Active registrations are cleared after terminal notification. Subscribing to an already terminal client delivers its current state once without retaining a registration.
- During notification, removed registrations are skipped. New registrations receive the current state immediately. If a callback causes a reentrant state transition, delivery of the obsolete state stops.
- Listeners must be synchronous. Synchronous callback exceptions are isolated; rejected promises from asynchronous listeners are not handled.

Readiness notifications follow the internal ready transition. A callback can terminate the client during notification, so consumers must not assume readiness remains valid after an asynchronous boundary. Runtime notifications report only transitions detected by the client; they do not provide a heartbeat or guarantee detection of silent Worker failures. Vault status changes and recoverable operation errors do not themselves trigger runtime state notifications.

## Client API

All methods except `subscribeState()` and `terminate()` return Promises. The `state` property is read-only.

| Method | Resolved result |
| --- | --- |
| subscribeState(listener) | Synchronous, idempotent unsubscribe function |
| ready() | undefined |
| formatVersion() | number |
| libraryVersion() | string |
| status() | uninitialized, empty, locked or unlocked |
| vaultId() | UUID string or null |
| initialize() | null |
| create(passphrase) | null |
| unlock(passphrase) | null |
| lock() | null |
| removeLocalVault() | null |
| close() | null |
| encryptResource(type, content) | Resource envelope string |
| decryptResource(type, id, envelope) | Uint8Array |
| updateResource(type, id, envelope, content) | Resource envelope string |
| exportBackup() | Master envelope string |
| importBackup(backup, passphrase) | null |
| changePassphrase(current, replacement) | null |
| terminate() | Synchronous, permanent shutdown |

Resource types are `chat`, `note` and `file`. Resource IDs are canonical lowercase non-nil UUID strings. Binary inputs are ordinary ArrayBuffer-backed Uint8Array values. See the npm consumer guide for complete usage examples and TypeScript signatures.

## Protocol version 2

The message protocol version (2), cryptographic format version (1), storage schema version (1) and library version (0.1.2 target release) are independent.

The client sends a configuration event before any operation:

```javascript
{
  version: 2,
  event: "configure",
  accountId: "example-account",
  databaseName: "resource_encryption"
}
```

The Worker validates configuration, initializes WASM, constructs the persistent vault and emits a ready event. Duplicate configuration and requests before readiness are fatal.

| Message | Fields |
| --- | --- |
| Request | `version, id, operation, args` |
| Success | `version, id, ok: true, result` |
| Error | `version, id, ok: false, error: {code, message}` |
| Ready | `version, event: "ready"` |
| Fatal | `version, event: "fatal", error: {code, message}` |

Request IDs are positive safe integers. Operation names use snake_case. The explicit allowlist comprises `format_version`, `library_version`, `status`, `vault_id`, `initialize`, `create`, `unlock`, `lock`, `remove_local_vault`, `close`, `encrypt_resource`, `decrypt_resource`, `update_resource`, `export_backup`, `import_backup` and `change_passphrase`.

The client validates arguments, snapshots binary inputs, waits for readiness, assigns an ID and submits a request. The Worker validates requests and admission limits, queues accepted operations and executes one at a time. The client correlates responses with its pending request map and validates successful results. Void operations are normalized to null. Envelope shape and length checks do not authenticate ciphertext; Rust performs cryptographic validation.

## Admission and binary ownership

| Limit | Value |
| --- | --- |
| Outstanding requests | 32 per client and independently per Worker |
| Estimated outstanding input bytes | 64 MiB per client and independently per Worker |
| Passphrase | 1-4096 bytes |
| Plaintext | 0-16 MiB |
| Master envelope | 16 KiB (JavaScript string length check) |
| Resource envelope | ceil((16 MiB + 16)/3)*4 + 16 KiB (JavaScript string length check) |

The client reserves admission capacity before copying binary inputs, including while waiting for readiness. Strings count as two bytes per UTF-16 code unit; binary inputs count by byte length. Reservations are released after settlement or submission failure. The Worker counts active and queued requests. These budgets exclude WASM memory, returned envelopes and runtime overhead; they are not total memory caps.

Shared and detached buffers are rejected. Partial views are copied by their visible range. The client snapshots inputs synchronously before its first await and transfers dedicated copies, preserving caller-owned buffers. The Worker requires full, non-shared backing buffers, clears received binary inputs on normal cleanup paths and transfers decrypted output buffers back to the caller. Caller cleanup remains necessary. Neither termination nor garbage collection guarantees secure erasure.

## Errors and termination

`ProtocolError` represents validation or protocol errors. `ResourceEncryptionError` represents errors returned by the client or Worker. Inspect the stable `code` property rather than matching message text. Invalid constructor timeouts throw RangeError. Input validation precedes terminal-state checking.

| Code | Meaning |
| --- | --- |
| INVALID_REQUEST / INVALID_ARGUMENTS | Malformed request or invalid input |
| UNSUPPORTED_VERSION / UNKNOWN_OPERATION | Unsupported protocol or operation |
| RESOURCE_LIMIT_EXCEEDED | Admission limit reached |
| INITIALIZATION_FAILED | Initialization failure or timeout |
| INVALID_RESPONSE | Invalid Worker response; terminal failure |
| WORKER_FAILED | Worker failure, submission failure or operation timeout |
| WORKER_TERMINATED | Explicit client termination |

The complete error vocabulary is defined in `protocol.js` and exposed through the package's `ErrorCode`. Recognized Rust runtime errors and protocol operation errors are recoverable at the communication layer, but may invalidate vault state. Unexpected runtime failures, WASM traps, invalid or duplicate pending request IDs, invalid responses and fatal events terminate the affected runtime. The Worker avoids freeing a vault while an asynchronous Rust borrow is active.

The operation timer starts at submission after readiness and includes queue time. Terminal shutdown rejects outstanding requests and readiness waiters, clears timers and terminates the Worker. Repeated termination preserves the original terminal state. Terminal state notifications follow shutdown cleanup, not completion of consumer Promise rejection handlers. No automatic retries occur.

## Persistence and recovery

IndexedDB stores the encrypted master envelope and record metadata, scoped by account and database. Creation, backup restoration and passphrase changes persist the master envelope automatically. Local vault removal transactionally deletes the expected record. Resource envelopes are returned to the application, which must persist them separately with their expected resource type and ID. The SDK does not implement application resource transactions or revision ordering.

`lock()` drops the unlocked master key. `close()` discards the local vault configuration and closes storage without deleting the record. After close, initialize again before using the vault. After termination or failure, create a new client with the same configuration, await readiness, initialize and unlock the persisted vault.

`removeLocalVault()` requires a locked vault and no arguments or passphrase. It verifies the committed record and removes it using the expected account, vault identity, generation and revision. Successful removal returns null, leaves the vault empty with no identity and keeps storage open. It does not change client runtime state or emit a runtime state notification. Uninitialized, empty and unlocked vaults are rejected. Failed or interrupted persistence requires reinitialization; recreate the client first if terminal. Resource envelopes and exported backups are unaffected.

Concurrent record changes can invalidate stale state. Reinitialize and inspect status before retrying. Timeout or termination does not guarantee rollback of a submitted IndexedDB transaction. Backup restoration requires an empty vault. Old backups remain usable after passphrase changes; the master key is not rotated.

## Integration and security boundaries

The package requires browser support for module Workers, WebAssembly and IndexedDB. Instantiate the client in a browser context, not during server-side rendering. Vite development dependency optimization can relocate the SDK module and break its relative Worker URL; see the npm consumer guide for the verified Open WebUI workaround.

Worker isolation is an execution boundary, not a security boundary against malicious same-origin code. The application remains responsible for authorization, plaintext handling, resource persistence and transport security. The SDK does not guarantee rollback protection, secure erasure of every memory copy, immediate cross-context key revocation or protection from compromised browser code.

See [verification](../tests/README.md) for the test suites. The initial Open WebUI development-mode runtime initialization has been verified; full application lifecycle integration and production bundling remain pending.
