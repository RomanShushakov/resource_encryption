# Resource Encryption - Technical Architecture

## 1. Baseline and design principles

This document describes the SDK 0.1.2 architecture, extending v0.1.1 with explicit local persistent vault removal. Protocol version 2, cryptographic format version 1, IndexedDB database version 1 and record schema version 1 are independent contracts.

The design separates cryptography, persistence, lifecycle orchestration, browser execution and application integration. The SDK has no application authentication or server dependency. Its purpose is encrypted resource persistence, not confidential remote computation. See [security model](../SECURITY.md).

## 2. Component and dependency architecture

| Component | Owns | Depends on |
|---|---|---|
| crypto_core | Key types, authenticated contexts, envelopes, backup operations | Cryptographic and serialization libraries |
| crypto_storage | VaultRecord, schema validation, IndexedDB connection and transaction management | crypto_core; browser APIs on WASM |
| crypto_wasm | Vault, PersistentVault, WASM bindings | crypto_core; crypto_storage on WASM |
| browser protocol | Message shapes, validation, stable codes and limits | JavaScript platform |
| browser client | Worker instance, pending promises, admission, timeout handling and runtime state subscriptions | Protocol, module Worker API |
| browser Worker | FIFO dispatcher, persistent WASM vault | Protocol, generated WASM bindings |
| npm package | Public entry point and declarations | Packaged client, protocol and runtime assets |
| Consuming application | User session, plaintext UI, encrypted resource storage, runtime observation and access invalidation | Public SDK |

The Rust workspace uses edition 2024 and forbids unsafe code in its own crates. Native tests exercise the core, record validation and in-memory vault. Browser-specific storage and persistent runtime are compiled for wasm32-unknown-unknown. This restriction does not establish that dependencies contain no unsafe code.

## 3. Rust structural model

### Cryptographic core

KeyEncryptionKey, MasterKey and ResourceKey are separate secret types with private 32-byte arrays and ZeroizeOnDrop. KdfParameters validates the Argon2 configuration. VaultIdentity contains a vault UUID; ResourceIdentity contains vault UUID, ResourceType and resource UUID. ResourceType supports Chat, Note and File.

MasterKeyEnvelope and ResourceEnvelope are versioned serialized representations, not plaintext key owners. The former creates and unlocks a wrapped master key; the latter creates, decrypts and updates encrypted resource content. The backup module orchestrates master envelope export, restoration and passphrase changes. CryptoError and CryptoResult provide typed failures.

### Persistent storage

VaultStorage exposes connection lifecycle and account-scoped CRUD. ConnectionManager coordinates Closed, Opening and Open states, shared opening results and obsolete request protection. Database owns the validated connection and associated lifecycle listeners. Connection, open request, open events, opening waiters and completion modules support asynchronous opening. Record codec converts between validated Rust records and IndexedDB values. Transaction, transaction state and transaction events coordinate completion and callback lifetime.

VaultRecord contains seven private fields: account_id, vault_id, generation_id, revision, master_envelope, created_at and updated_at. Its serialized representation adds schema_version. The record validates identifiers, timestamps, revisions and the embedded master envelope identity. StorageError provides stable codes.

### Runtime ownership

WasmPersistentVault owns a PersistentVault. PersistentVault owns its account ID, VaultStorage and PersistentState. PersistentState is Uninitialized, Empty or Configured with Box<Vault> and a committed VaultRecord snapshot. Vault owns VaultState, which is Empty, Locked with MasterKeyEnvelope, or Unlocked with MasterKeyEnvelope and MasterKey. The four public persistent statuses are derived from these states; locked and unlocked are not separate persistent configurations.

Vault performs cryptographic operations without database access. PersistentVault verifies persistence and coordinates state transitions. The binding layer converts JavaScript arguments, timestamps and errors and exposes the class as PersistentVault. VaultError wraps core and storage failures and adds lifecycle errors.

## 4. Cryptographic design and data flow

| Parameter | Value |
|---|---|
| Cipher | AES-256-GCM |
| Key / nonce / tag | 32 / 12 / 16 bytes |
| KDF | Argon2id v0x13 |
| Salt | 16 bytes |
| Default memory / time / parallelism | 65536 KiB / 3 / 1 |
| Accepted memory / time / parallelism | 65536-262144 KiB / 3-10 / 1 |
| Identifiers | Random UUID v4 for generated identities |
| Serialization | Versioned JSON, standard canonical Base64 |

Creation derives a key encryption key from the passphrase and fresh salt. A separately generated random master key is wrapped under that derived key. Each resource is encrypted under a fresh random resource key, itself wrapped under the master key. Updating a resource authenticates its previous content and generates a new resource key while retaining the resource identity.

Canonical AAD binds format version, purpose and vault UUID (19-byte vault context). Master envelope authentication additionally binds KDF version, parameters and salt (51-byte context). Resource wrapping and content contexts bind vault UUID, resource type and resource UUID (36 bytes), using distinct purpose values. Key wrapping adds domain separation. Validation rejects unsupported versions, algorithms, malformed identifiers, unexpected fields and invalid lengths. Expected resource identity must be supplied independently by the application on reads and updates.

MasterKeyEnvelope contains the public KDF configuration, salt, vault identity and wrapped master key with nonce. ResourceEnvelope contains public resource identity, wrapped resource key and encrypted content with their nonces. The encrypted master envelope is persisted locally and can be exported as a backup. Resource envelopes are returned to the application, not persisted by the SDK.

## 5. Persistent lifecycle

| Operation | State and effect |
|---|---|
| initialize | Discard current state, open storage, load record; become Empty or Locked |
| create | Empty only; prepare candidate, persist, activate Unlocked |
| unlock | Locked; verify current record and authenticate passphrase |
| lock | Drop master key if unlocked; retain encrypted configuration |
| removeLocalVault | Locked only; verify record, invalidate local state, remove expected record transactionally, become Empty |
| close | Discard configuration, close storage; Uninitialized |
| importBackup | Empty only; authenticate candidate, create new installation, activate Unlocked |
| changePassphrase | Unlocked; verify record, prepare new envelope, commit revision, install |
| exportBackup | Configured; verify record, export encrypted master envelope |
| encrypt/decrypt/update | Unlocked; verify current record before cryptographic operation |

Worker readiness is distinct from vault initialization. Reinitialization always drops prior unlocked state. Creation, import, passphrase change and local vault removal invalidate local state before awaiting persistent mutation, then activate the resulting state only after successful transaction completion. Preparation failures can preserve the previous state; failed or interrupted persistence may require reinitialization. An incorrect passphrase does not itself destroy the persisted vault.

### Local vault removal

Local vault removal requires an initialized, configured and locked vault. No passphrase is required. The runtime verifies the complete committed snapshot, invalidates local configuration and removes the expected account record using vault identity, installation generation and revision in one write transaction. Successful completion leaves the vault Empty, with no vault identity and an open storage connection. Failed or interrupted persistence requires reinitialization; use a new client after terminal runtime failure. Removal does not delete resource envelopes, exported backups or other installations.

## 6. IndexedDB and concurrency

Default database resource_encryption, version 1, object store vaults, key path account_id, no automatic key generation. Scope is browser origin, database name and account ID. Record schema version is 1. Serialized record limit is 128 KiB, master envelope limit 16 KiB. Timestamps and positive revisions are bounded by JavaScript safe integer rules.

Connection opening is shared among callers. Cancellation and external version changes invalidate obsolete connection results. Transaction callbacks remain alive through terminal events; request success alone is not transaction success. Mutations validate expected vault identity, installation generation and revision inside the readwrite transaction. Generation changes on a new installation, including restoration, so a stale writer cannot match a recreated record merely by revision.

PersistentVault compares the complete committed snapshot before sensitive operations. A missing, changed or unreadable record can invalidate local configuration. This is cooperative stale-state detection, not atomic revocation: another context can change storage after verification. Resource updates require independent application-level concurrency control. Neither layer provides cryptographic rollback protection.

## 7. Browser execution and protocol

The client constructs a dedicated module Worker using a URL relative to import.meta.url. A one-time configure event establishes accountId and databaseName. The Worker initializes WASM and its persistent vault, then emits ready. initialize is a separate request to load local storage.

Protocol v2 uses positive safe integer request IDs, validated operation arguments and correlated success/error responses. The Worker serializes all operations through a FIFO queue, including synchronous WASM methods. The client tracks pending promises and runtime state. Both sides enforce 32 outstanding requests and an estimated 64 MiB outstanding input budget. This is not a total memory cap. Default initialization and operation timeouts are 30 and 60 seconds respectively; queued Worker execution contributes to the operation timeout after submission.

Binary inputs use ordinary ArrayBuffer-backed Uint8Array values. The client reserves capacity and copies input before awaiting readiness, then transfers dedicated buffers rather than detaching caller buffers. The Worker validates ownership and clears temporary binary inputs on normal cleanup. Decrypted outputs are transferred back to the caller. WASM bindings use zeroizing input containers where applicable. These measures do not guarantee complete memory erasure.

Recoverable protocol and runtime errors use stable codes. Fatal errors, malformed responses, timeouts and termination invalidate the client and reject pending requests. A recoverable vault conflict can leave the client ready but the vault uninitialized. Applications must inspect both states and create a new client after terminal failure. Termination does not prove that a submitted transaction rolled back.

### Client runtime lifecycle subscriptions

The main-thread client owns the runtime state and its registered subscriptions. The initial state is initializing. Successful Worker readiness changes it to ready. Detected fatal failures transition initializing or ready to failed; explicit termination transitions either nonterminal state to terminated. Both terminal states are permanent for that client instance.

subscribeState(listener) delivers the current state synchronously and returns an idempotent unsubscribe function. Each registration is independent, including repeated registration of the same callback. Subsequent notifications follow internal state transitions. Terminal shutdown completes Worker and pending-request cleanup before notification, and registered subscriptions are cleared after terminal delivery. A subscription made in a terminal state receives that state immediately without being registered.

Notification dispatch uses a snapshot of registered subscriptions and checks whether each registration is still active. Subscriptions added during dispatch receive the current state through subscribeState. If a callback causes a reentrant state transition, dispatch stops delivering the obsolete state. Synchronous callback exceptions are isolated; listeners must be synchronous because rejected promises are not handled by this mechanism.

Notifications are local main-thread callbacks, not new protocol messages. They do not report persistent vault status or guarantee detection of silent Worker failures. Vault status must be reconciled separately, particularly after storage conflicts and other recoverable failures.

## 8. Public SDK and distribution

ResourceEncryptionClient is the public application-facing class. Its operations are grouped into readiness/termination, runtime state subscriptions, library information, vault status and identity, initialize/create/unlock/lock/removeLocalVault/close, encryptResource/decryptResource/updateResource, exportBackup/importBackup/changePassphrase. See [public API](../npm_pkg/README.md) for signatures and examples.

The package exposes the client, ResourceEncryptionError, ProtocolError, ErrorCode and seven public constants. Generated runtime assets include the protocol, client, Worker, WASM glue, binary and declarations. The build script copies browser modules, rewrites the development WASM import for packaged assets and generates bindings with the pinned CLI. TypeScript declarations include ClientState and ClientStateListener; the latter is a type-only export. No npm runtime dependencies are required. Generated artifacts are not tracked.

Limits include 16 MiB plaintext per resource, 4096-byte passphrase, 256 UTF-16 code units for account and database identifiers, and bounded serialized envelopes. Resource envelope capacity accounts for Base64 expansion plus authentication and metadata overhead. The SDK is not a streaming file encryption implementation.

## 9. Backup and failure recovery

A backup is an encrypted master envelope, not a complete application backup. Import requires an empty persistent vault and the correct passphrase; it preserves cryptographic vault identity but creates a fresh installation generation. Keep resource envelopes separately. Passphrase change rewraps the same master key with fresh salt and nonce. Older backups remain usable under their original passphrases.

Local removal allows restoration of a usable backup or creation of an independent replacement vault. Restoration preserves the original master key and vault identity; replacement generates a new identity and master key and cannot decrypt original resources. Removal is not passphrase recovery, rotation, revocation or guaranteed physical erasure. Recovery requires the original master key through usable recovery material or another usable installation.

On stale state or ambiguous persistence failure, reload the committed record and inspect status before retrying. Do not automatically create a replacement vault when existing resources may require the original master key. On terminal Worker failure, terminate/discard the client and initialize a new one. See [test coverage](../tests/README.md) for previously verified recovery scenarios and their limitations.

## 10. Application integration contract

The application owns authentication, authorization, account selection, resource IDs, encrypted envelope persistence, resource revision control, UI plaintext and session lifecycle. It must not infer ownership solely from envelope metadata or local account scoping. It must preserve the independent expected resource ID when retrieving an envelope.

Applications can subscribe to client runtime transitions to invalidate access when a client fails or terminates. They must manage subscription lifetime, reject obsolete client/session results, clear application-owned plaintext and independently verify vault status and authorization before consuming asynchronous results. Runtime notifications do not replace these checks.

Applications must obtain informed confirmation before local removal, invalidate resource access and clear application-owned plaintext. Explain that encrypted resources remain but access may be lost. Never automatically remove or replace a vault after authentication failure. Reconcile status and identity before creation or restoration.

Open WebUI 0.13.5 development initialization with the published SDK was verified using Vite 5.4.21 and SvelteKit 2.70.3. Excluding resource-encryption from Vite dependency optimization preserves the Worker-relative asset path in development. Full lifecycle, reload/recovery and production bundling are pending. The synthetic test route is not a production feature.

A proposed encrypted OWUI persistence path would store opaque resource envelopes on the server while retaining the encrypted master envelope locally. This is a proposed integration, not implemented SDK behavior. Remote inference requires plaintext context unless a separate confidential computation architecture is used. Before deployment, verify all temporary state, streaming, logs, caches, MCP calls, files, indexes and backups for unintended plaintext persistence.

## 11. Verification and limitations

The v0.1.1 development regression passed 298 native Rust, 204 WASM-specific and 43 protocol tests (545 total), all 11 source-level browser integration suites including 154 concurrency checks and 38 lifecycle notification tests, 22 packaged SDK smoke checks, strict TypeScript compilation with 32 negative cases, and seven runtime artifact comparisons. See [verification](../tests/README.md) for commands, measurements and scope. Final release archive reproducibility and installation verification are separate release preparation steps.

During v0.1.2 development, all 61 WASM runtime tests passed, including four new removal tests. The extended Worker backup and recovery suite passed removal, restoration and replacement isolation checks. All 43 protocol tests and strict TypeScript compilation with 34 negative cases passed. Full release regression and package verification remain pending.

The SDK does not implement sharing, master key rotation, automatic device synchronization, streaming encryption, malicious rollback prevention or confidential inference. Security assumptions and operational requirements are maintained in [SECURITY.md](../SECURITY.md).

## 12. Architecture diagrams

The following diagrams are complementary views of the same architecture, not separate implementations. The SDK component and Rust structural SVG diagrams describe v0.1.2, including local vault removal. The encryption data flow diagram remains applicable to the unchanged cryptographic design from v0.1.0; local removal is described in section 5.

### 12.1. SDK component architecture

The execution boundaries, runtime communication, crate dependencies and separation between browser vault storage and application-managed resource persistence.

![SDK component architecture](diagrams/sdk_architecture.svg)

### 12.2. Rust structural architecture

Selected Rust types, fields, methods, ownership relationships and dependencies across crypto_wasm, crypto_storage and crypto_core. Method signatures are abbreviated; this is not an exhaustive API specification.

![Rust structural architecture](diagrams/rust_structural_architecture.svg)

### 12.3. Encryption and data flow

The cryptographic key hierarchy, authenticated resource encryption and decryption, passphrase changes, backup recovery and key lifetime. The diagram distinguishes transient secrets from encrypted persistent records.

![Encryption and data flow](diagrams/encryption_data_flow.png)

Update the architecture diagrams alongside relevant implementation changes.
