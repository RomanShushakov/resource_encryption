# Browser Resource Encryption Runtime

## Architecture

`resource_encryption.client.js` exposes ResourceEncryptionClient. `protocol.js` defines version 1 messages, argument and result validation. `resource_encryption.worker.js` owns the WASM instance and one vault, imports generated bindings from ../target/browser/resource_encryption.js and dispatches an explicit operation allowlist. Synchronous worker operations execute sequentially.

## Client API

All methods except terminate() and the state getter return Promises. The constructor accepts optional initializationTimeout (default 30000 ms) and operationTimeout (default 60000 ms), both finite positive numbers.

| Method | Resolved result |
|---|---|
| ready() | undefined |
| formatVersion() | number |
| libraryVersion() | string |
| status() | empty, locked or unlocked |
| vaultId() | UUID string or null |
| create(passphrase) | Master envelope string |
| load(envelope) | null |
| unlock(passphrase) | null |
| lock() | null |
| reset() | null |
| exportEnvelope() | Master envelope string |
| encryptResource(type, content) | Resource envelope string |
| decryptResource(type, id, envelope) | Uint8Array |
| updateResource(type, id, envelope, content) | Resource envelope string |
| exportBackup() | Master envelope string |
| importBackup(backup, passphrase) | null |
| changePassphrase(current, replacement) | Master envelope string |
| terminate() | Synchronous, permanent shutdown |

Vault preconditions and cryptographic semantics are described in [WASM bindings](../crates/crypto_wasm/README.md). Client state (initializing, ready, failed, terminated) is distinct from vault status.

## Example

```javascript
import { ResourceEncryptionClient } from "./browser/resource_encryption.client.js";
const client = new ResourceEncryptionClient();
const pass = new TextEncoder().encode("synthetic-test-only");
const content = new TextEncoder().encode("example chat");
try {
    await client.ready();
    const master = await client.create(pass);
    const envelope = await client.encryptResource("chat", content);
    const id = JSON.parse(envelope).identity.resource_id;
    const plaintext = await client.decryptResource("chat", id, envelope);
    plaintext.fill(0);
    // Preserve master and envelope in the application storage layer.
    await client.lock();
} finally {
    pass.fill(0);
    content.fill(0);
    client.terminate();
}
```

## Protocol

Requests: `{version, id, operation, args}`. IDs are positive safe integers. Successful responses: `{version, id, ok: true, result}`. Failed responses: `{version, id, ok: false, error: {code, message}}`. Lifecycle events: `{version, event: "ready"}` or `{version, event: "fatal", error: {code, message}}`.

Operation names use snake_case, matching the WASM methods. The client correlates responses with pending operations and validates successful result types and sizes. Void operations are normalized to null. Envelope shape checks do not authenticate ciphertext; Rust performs cryptographic validation. Unexpected IDs, invalid responses and fatal events shut down the client.

## Admission and binary ownership

| Limit | Value |
|---|---|
| Outstanding requests per client | 32 |
| Estimated outstanding input bytes per client | 64 MiB |
| Passphrase | 1-4096 bytes |
| Plaintext | 0-16 MiB |
| Master envelope | 16 KiB (JS string length check) |
| Resource envelope | ceil((16 MiB + 16)/3)*4 + 16 KiB (JS string length check) |

Admission happens before binary copying, including before readiness. Strings count as two bytes per UTF-16 code unit; binary inputs count by byte length. Reservations are released in finally blocks after settlement or submission failure. The budget excludes WASM memory, returned envelopes and runtime overhead; it is not a process-wide memory cap.

Binary arguments must be Uint8Array backed by ordinary ArrayBuffer. Shared and detached inputs are rejected. Partial views are copied by their visible range. The client snapshots inputs synchronously before its first await and transfers only dedicated copies. Caller-owned buffers are preserved. The worker clears received binary inputs on normal cleanup paths and transfers decrypted output buffers back to the caller. Caller cleanup remains necessary; termination and garbage collection do not guarantee zeroization.

## Errors and lifecycle

| Code | Meaning |
|---|---|
| INVALID_REQUEST / INVALID_ARGUMENTS | Malformed request or invalid input |
| UNSUPPORTED_VERSION / UNKNOWN_OPERATION | Unsupported protocol or operation |
| RESOURCE_LIMIT_EXCEEDED | Admission limit reached |
| OPERATION_FAILED | Worker operation rejected; client normally remains usable |
| INITIALIZATION_FAILED | Initialization failure or timeout |
| INVALID_RESPONSE | Invalid worker response; terminal failure |
| WORKER_FAILED | Worker failure, submission failure or operation timeout |
| WORKER_TERMINATED | Explicit client termination |

Errors may be ProtocolError or ResourceEncryptionError; inspect code rather than relying on message text. Invalid constructor timeouts throw RangeError. Input validation precedes terminal-state checking, so invalid inputs may be rejected before the terminal error is returned.

The operation timer starts at submission after readiness and includes worker queue time. Terminal shutdown rejects outstanding requests and readiness waiters, clears timers and terminates the worker. Repeated termination preserves the original terminal state. No automatic retries occur. Ordinary operation errors are recoverable; unexpected ordinary JavaScript errors may also be classified as recoverable by the current worker. Error sanitization and tighter failure classification remain future hardening tasks.

## Recreation and persistence contract

Create a new client after termination or failure. Load the last preserved master envelope, unlock with the passphrase and decrypt preserved resource envelopes. Persist returned envelopes explicitly; the runtime does not write IndexedDB or server storage. Preserve the previous committed revision until replacement succeeds. Interrupted updates can be resubmitted explicitly after recovery. Passphrase changes require preserving the replacement master envelope; old backups are not revoked.

A worker isolates execution from the main thread, not from malicious same-origin code. Transactional IndexedDB persistence is implemented independently in crypto_storage. Integration with the vault runtime, multi-tab coordination, production artifact packaging and Open WebUI integration are pending. See [verification](../tests/README.md).
