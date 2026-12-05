# Resource Encryption

Browser-side resource encryption SDK powered by Rust and WebAssembly. Encrypt application resources before sending them to a persistence service, while keeping the vault's master key on the client.

Version 0.1.2 adds explicit local vault removal to the existing SDK, including the runtime state subscriptions introduced in v0.1.1. The SDK supports chats, notes and files, persistent local vaults, encrypted backups and passphrase changes. Cryptographic operations run asynchronously in a dedicated Web Worker. The package includes its compiled WASM runtime and TypeScript declarations and has no npm runtime dependencies.

## Installation

```sh
npm install --save-exact resource-encryption@0.1.2
```

This guide targets v0.1.2; the installation command requires that release to be published.

The SDK uses native ES modules and requires a modern browser with WebAssembly, module Workers, IndexedDB and secure random generation. Serve the application over HTTPS (localhost is suitable for development). TypeScript 5.9.3 is the verified compiler baseline. JavaScript consumers do not need TypeScript, Rust or wasm-bindgen.

The package's Worker, JavaScript glue and WASM binary must be served as accessible assets with appropriate MIME types (including `application/wasm`). Production bundling and SSR integration have not yet been verified for this release. Construct the client only in a browser context, not during server-side rendering. Importing the module alone does not start a Worker.

## Vite and SvelteKit integration

Instantiate `ResourceEncryptionClient` only in the browser, not during server-side rendering. The SDK uses a dedicated module Worker and a relative Worker URL resolved against `import.meta.url`.

In Vite development mode, dependency prebundling can relocate the SDK module into the optimized dependency directory without preserving the relative Worker asset path. If this causes Worker initialization to fail, exclude the SDK from dependency optimization. Merge the following setting into the existing Vite configuration:

```typescript
optimizeDeps: {
  exclude: ["resource-encryption"]
}
```

Preserve existing exclusions and other configuration options. Restart the Vite development server with `--force` to regenerate its dependency cache, then refresh the browser.

This workaround was verified with `resource-encryption@0.1.0` in Open WebUI v0.13.5 using Vite 5.4.21, SvelteKit 2.70.3 and Node.js 22.23.5. Client construction, Worker/WASM readiness, version queries and explicit initialization of an empty persistent vault succeeded. Full Open WebUI resource lifecycle integration and production build compatibility have not yet been verified. This is a development integration note, not a general bundler compatibility guarantee.

## Quick start

The following example uses synthetic data. In an application, obtain the account identifier from the authenticated session and the passphrase from user input. Do not hard-code or persist real passphrases.

```javascript
import { ResourceEncryptionClient } from "resource-encryption";

const client = new ResourceEncryptionClient({
  accountId: "example-account"
});

const passphrase = new TextEncoder().encode("synthetic-test-only");
const content = new TextEncoder().encode("Example note");

try {
  await client.ready();
  await client.initialize();

  const status = await client.status();

  if (status === "empty") {
    await client.create(passphrase);
  } else if (status === "locked") {
    await client.unlock(passphrase);
  }

  const envelope = await client.encryptResource("note", content);
  const resourceId = JSON.parse(envelope).identity.resource_id;

  // Persist the envelope and its resource identifier in your application.
  // On subsequent reads, supply the independently expected identifier.
  const plaintext = await client.decryptResource(
    "note", resourceId, envelope
  );

  try {
    // Consume plaintext in the application here.
  } finally {
    plaintext.fill(0);
  }

  await client.lock();
} finally {
  passphrase.fill(0);
  content.fill(0);
  client.terminate();
}
```

## Persistence and ownership

```text
Application
    |-- ResourceEncryptionClient
    |       |-- Dedicated Worker / WASM
    |               |-- IndexedDB: encrypted master envelope
    |               |-- Unlocked master key in memory
    |
    |-- Application storage: encrypted resource envelopes
```

The SDK manages the local vault record in IndexedDB. It does not store resource envelopes, upload data, authenticate users or provide a backend API. The application must preserve encrypted resource envelopes and enforce authenticated ownership, authorization and resource revision control.

Use a stable account identifier for each authenticated account. Vault records are scoped by browser origin, database name and account identifier. This is storage isolation, not an authentication or authorization boundary. Browser storage can be cleared or lost; keep encrypted backups separately.

## Client configuration

```typescript
import { ResourceEncryptionClient } from "resource-encryption";
import type { ResourceEncryptionClientOptions } from "resource-encryption";

const options: ResourceEncryptionClientOptions = {
  accountId: "example-account",
  databaseName: "resource_encryption",
  initializationTimeout: 30000,
  operationTimeout: 60000
};

const client = new ResourceEncryptionClient(options);
```

| Option | Default | Description |
| --- | --- | --- |
| accountId | Required | Stable local account lookup identifier |
| databaseName | resource_encryption | IndexedDB database name |
| initializationTimeout | 30000 | Worker initialization timeout in milliseconds |
| operationTimeout | 60000 | Submitted operation timeout in milliseconds, including Worker queue time |

Identifiers must be nonempty, trimmed, well-formed Unicode strings of at most 256 UTF-16 code units. Timeouts must be finite positive numbers.

## Vault lifecycle

Client state (`client.state`) and vault status (`await client.status()`) are separate.

| Client state | Meaning |
| --- | --- |
| initializing | Worker initialization in progress |
| ready | Worker available for operations |
| failed | Terminal client failure |
| terminated | Client explicitly terminated |

| Vault status | Meaning |
| --- | --- |
| uninitialized | Local vault has not been loaded or has been closed/invalidated |
| empty | No persisted vault exists for the configured account |
| locked | Vault exists, but its master key is not unlocked |
| unlocked | Vault is available for cryptographic operations |

Call `ready()` and then `initialize()` before using the vault. Initialization loads an existing vault in the locked state or reports an empty vault. Reinitializing discards the unlocked state. Creation and backup import require an empty vault and leave it unlocked. Neither overwrites an existing vault.

`lock()` discards the unlocked key without deleting the local record. `close()` closes local storage and returns the vault to the uninitialized state; call `initialize()` again to reopen it. `terminate()` permanently shuts down the client and its Worker. Create a new client with the same account and database configuration to recover a persisted vault, then initialize and unlock it.

## Client runtime state subscriptions

Since v0.1.1, applications can observe the client runtime without polling its `state` property. The subscription API is synchronous and independent of vault operations.

```typescript
import type { ClientState, ClientStateListener } from "resource-encryption";

// client is the ResourceEncryptionClient owned by the application.
const listener: ClientStateListener = (state: ClientState) => {
  // Update application runtime state synchronously.
  if (state === "failed" || state === "terminated") {
    // Invalidate access to resources and discard decrypted UI state.
  }
};

const unsubscribe = client.subscribeState(listener);

// When this observer is no longer needed:
unsubscribe();
```

The listener receives the current state before `subscribeState()` returns. Register each observer independently; registering the same function twice creates two subscriptions. The returned function removes only its own registration and can be called repeatedly. Passing a non-function listener throws `TypeError`.

The runtime starts in `initializing`, can become `ready`, and can enter `failed` or `terminated` from either nonterminal state. Terminal states cannot change. Terminal notifications follow internal shutdown cleanup, and the client clears registered subscriptions after notification. A subscription created after shutdown receives the terminal state immediately without being retained.

Callbacks can subscribe, unsubscribe or terminate the client during notification. Removed registrations are skipped, new registrations receive the current state immediately, and obsolete notifications stop if a callback causes another state transition. Listeners must be synchronous. Synchronous exceptions are isolated from the runtime; rejected promises returned by asynchronous listeners are not handled.

Runtime readiness does not imply an unlocked or initialized vault. Locking, unlocking, closing and other vault operations do not themselves produce runtime state notifications. Recoverable errors can invalidate vault state while the client remains ready. Inspect operation errors and vault status separately.

Notifications report runtime transitions detected by the SDK, not every possible silent Worker failure. Applications must manage their own authenticated session, invalidate resource access on terminal states or account changes, and revalidate access after asynchronous operations before using returned plaintext. Unsubscribing does not terminate the client, and terminating the client does not erase application-owned plaintext.

## Public API

All methods except `subscribeState()` and `terminate()` return Promises. Binary inputs are `Uint8Array<ArrayBuffer>` in TypeScript. `ResourceType` is `"chat" | "note" | "file"`.

| Method or property | Result | Purpose |
| --- | --- | --- |
| state | ClientState | Read-only client state |
| subscribeState(listener) | () => void | Subscribe synchronously; return an unsubscribe function |
| ready() | Promise<void> | Wait for runtime initialization |
| formatVersion() | Promise<number> | Encryption format version (currently 1) |
| libraryVersion() | Promise<string> | Library version |
| status() | Promise<VaultStatus> | Current vault status |
| vaultId() | Promise<string or null> | Vault UUID, if configured |
| initialize() | Promise<null> | Open storage and load vault state |
| create(passphrase) | Promise<null> | Create a persistent vault |
| unlock(passphrase) | Promise<null> | Unlock a persisted vault |
| lock() | Promise<null> | Lock the vault |
| removeLocalVault() | Promise<null> | Remove the locked local vault record |
| close() | Promise<null> | Close local storage |
| encryptResource(type, content) | Promise<string> | Create an encrypted resource envelope |
| decryptResource(type, id, envelope) | Promise<Uint8Array<ArrayBuffer>> | Authenticate and decrypt a resource |
| updateResource(type, id, envelope, content) | Promise<string> | Create a new encrypted revision |
| exportBackup() | Promise<string> | Export the encrypted master envelope |
| importBackup(backup, passphrase) | Promise<null> | Restore into an empty vault |
| changePassphrase(current, replacement) | Promise<null> | Rewrap the master key and persist the change |
| terminate() | void | Permanently shut down the client |

The package also exports `ProtocolError`, `ResourceEncryptionError`, `ErrorCode` and the constants listed under Limits. TypeScript declarations expose `ResourceEncryptionClientOptions`, `ClientState`, `ClientStateListener`, `VaultStatus`, `ResourceType` and the `ErrorCode` union type.

## Resource operations

Resources are represented as bytes, not application-specific objects. Encode text or serialized JSON with `TextEncoder`; obtain file bytes using `File.arrayBuffer()` and `Uint8Array`. Decode text with `TextDecoder` when needed.

An unlocked vault is required for encryption, decryption and updates. Encryption creates a JSON envelope with a new resource UUID. Persist the returned envelope and `JSON.parse(envelope).identity.resource_id` together with the application record. Resource identifiers are canonical lowercase, non-nil UUID strings.

When reading an existing resource, supply its independently expected type and identifier from the application record, rather than trusting identity fields from an untrusted incoming envelope. The SDK authenticates the resource against the expected identity and vault.

```javascript
// client is initialized and unlocked; record is an existing application record.
const replacement = new TextEncoder().encode("Updated note");
try {
  const updatedEnvelope = await client.updateResource(
    "note", record.resourceId, record.envelope, replacement
  );
  // Persist updatedEnvelope using application-level revision checks.
} finally {
  replacement.fill(0);
}
```

Updates preserve the resource identity and generate fresh encryption material. The SDK does not implement server-side revision ordering or prevent replay of an older valid resource envelope.

## Backup and recovery

Export an encrypted master envelope from a configured vault, whether locked or unlocked:

```javascript
const backup = await client.exportBackup();
// Save backup in a separate, durable location.
```

The backup does not include resource content. Preserve resource envelopes separately. To restore on another browser or after storage loss, initialize a client whose local vault is empty:

```javascript
await recoveryClient.ready();
await recoveryClient.initialize();
await recoveryClient.importBackup(backup, passphrase);
```

The original vault identity and master key are restored. Existing resource envelopes can be decrypted with the restored vault. Verify the intended account and backup identity at the application boundary before importing. The SDK does not provide automatic synchronization.

To change the passphrase, unlock the vault and call:

```javascript
await client.changePassphrase(currentPassphrase, newPassphrase);
const replacementBackup = await client.exportBackup();
// Preserve the replacement backup securely.
```

Clear caller-owned passphrase buffers when no longer needed. Passphrase changes preserve the master key and do not require re-encrypting resources. Previously exported backups remain usable with their original passphrases; changing a passphrase is not master-key rotation or revocation.

## Local vault removal

`removeLocalVault()` requires an initialized, configured and locked vault. It takes no arguments and does not require the vault passphrase. It verifies the committed record and removes it transactionally. On success, the vault is empty, `vaultId()` returns null and storage remains open. Client runtime state is unchanged.

Applications must obtain explicit informed confirmation, invalidate resource access and clear application-owned plaintext before removal. Never remove a vault automatically after a failed unlock. Export a backup if needed and ensure a usable recovery path before removing the only local configuration.

```javascript
// Only after explicit user confirmation and application cleanup.
// client is initialized and locked.
await client.removeLocalVault();
const status = await client.status();
const vaultId = await client.vaultId();
// Expect empty and null respectively.
```

After successful removal, restore a usable backup with `importBackup()` or create an independent vault with `create()`. A replacement vault cannot decrypt resources belonging to the original vault. Removal does not delete resource envelopes or exported backups, rotate keys, revoke other installations or guarantee physical erasure. Loss of the last usable master envelope or its passphrase can make existing resources permanently inaccessible.

## Error handling and recovery

```javascript
import { ErrorCode, ProtocolError, ResourceEncryptionError } from "resource-encryption";

try {
  await client.unlock(passphrase);
} catch (error) {
  if (error instanceof ProtocolError || error instanceof ResourceEncryptionError) {
    if (error.code === ErrorCode.DECRYPTION_FAILED) {
      // Report authentication failure without exposing secrets.
    } else {
      throw error;
    }
  } else {
    throw error;
  }
}
```

Use stable error codes rather than matching message text. Invalid constructor timeouts throw `RangeError`.

| Example code | Meaning or action |
| --- | --- |
| INVALID_ARGUMENTS | Correct the supplied arguments |
| VAULT_NOT_INITIALIZED | Initialize the vault |
| VAULT_LOCKED | Unlock before resource operations |
| VAULT_NOT_CONFIGURED | No configured vault for removal or backup export |
| VAULT_ALREADY_UNLOCKED | Lock the vault before removal |
| DECRYPTION_FAILED | Authentication failed; check passphrase or encrypted data |
| RESOURCE_IDENTITY_MISMATCH | Expected resource identity does not match |
| VAULT_ALREADY_EXISTS | Persistent vault already exists; do not overwrite |
| VAULT_CONFLICT | Local persisted state changed; initialize again and inspect state |
| STORAGE_BLOCKED | Storage opening is blocked; resolve conflicting connections |
| RESOURCE_LIMIT_EXCEEDED | Wait for outstanding operations or reduce input size |
| INITIALIZATION_FAILED | Initialization failed; create a new client after resolving the cause |
| INVALID_RESPONSE / WORKER_FAILED | Terminal communication failure; recreate the client |
| WORKER_TERMINATED | Client was terminated; create a new client |

The complete error-code set is available through `ErrorCode` and the TypeScript declarations. Ordinary operation errors need not terminate the client. Check its state and vault status before recovery. Operations are not automatically retried.

Local vault mutations use transactional persistence and revision checks. Concurrent contexts can invalidate stale vault state. These checks are cooperative and do not guarantee immediate revocation of keys in other contexts. A timeout or Worker termination does not guarantee rollback of an already submitted storage transaction. Reinitialize a new client and inspect the persisted state before retrying a mutation.

## Limits and binary ownership

| Limit | Value |
| --- | --- |
| DEFAULT_DATABASE_NAME | resource_encryption |
| MAX_ACCOUNT_ID_LENGTH | 256 UTF-16 code units |
| MAX_DATABASE_NAME_LENGTH | 256 UTF-16 code units |
| MAX_PASSPHRASE_SIZE | 4096 bytes (minimum 1) |
| MAX_RESOURCE_CONTENT_SIZE | 16 MiB (empty content allowed) |
| MAX_MASTER_ENVELOPE_SIZE | 16 KiB |
| MAX_RESOURCE_ENVELOPE_SIZE | ceil((16 MiB + 16) / 3) * 4 + 16 KiB |
| Outstanding requests per client | 32 |
| Estimated outstanding input budget per client | 64 MiB |

The first seven entries are exported constants. JavaScript envelope length checks use UTF-16 code units; the Rust layer also validates serialized envelopes. The input budget counts strings at two bytes per UTF-16 code unit and binary inputs by byte length; it is not a total memory limit. Base64 and JSON increase envelope size, so application storage and transport limits must account for that overhead.

Use ordinary ArrayBuffer-backed Uint8Array inputs. Shared or detached buffers are not supported. Partial views are copied by their visible range. The client snapshots inputs before its first await and transfers dedicated copies, preserving caller-owned buffers. Decrypted outputs are owned by the caller. Clear sensitive byte arrays when no longer needed. JavaScript strings, browser garbage collection and Worker termination do not guarantee secure erasure.

## Security model and limitations

The SDK uses AES-256-GCM authenticated encryption, Argon2id passphrase-based key derivation, a random master key and fresh per-resource-revision keys. Authenticated context binds encryption to the vault, resource type and resource identity. The persisted master envelope contains the wrapped master key, not the plaintext key or passphrase.

The intended protection is confidentiality and integrity of encrypted resource content at rest, including when a storage service does not possess the vault key. Resource envelope metadata, including identities and resource type, is not confidential.

The SDK does not protect against compromised browser code, XSS, malicious application delivery, compromised devices or authorized components that receive plaintext. If an application sends decrypted content to a server, inference service or other integration, that component can access it. Applications must independently manage authentication, authorization, TLS, logging, caching and plaintext handling.

Use strong passphrases: stolen encrypted backups or vault records can be subjected to offline guessing. Local revision checks do not provide cryptographic rollback protection. Multi-device synchronization, shared vaults, master-key rotation and streaming encryption of large files are outside the current API.

The SDK supports runtime state subscriptions and explicit local vault removal. The implementation has automated Rust, browser, Worker and SDK tests, but has not undergone an independent security audit. Evaluate the threat model and integration before using it for sensitive production data.

## License

MIT. See the accompanying LICENSE file.
