# Resource Encryption

## Overview

An independent browser-side resource encryption SDK powered by Rust and WebAssembly. Open WebUI is the initial integration target.

The objective is to allow users to encrypt resources before sending them to server-side persistence layers, while retaining control over their encryption keys.

The initial target is encrypted AI chat persistence. The architecture also supports future integration with Notes and files.

This implementation is independent of the existing OpenMLS-based encrypted channels functionality.

## Project Structure

```text
resource_encryption/
    .cargo/config.toml      # WASM test runner configuration
    Cargo.toml
    Cargo.lock
    rust-toolchain.toml
    README.md
    commands.md
    LICENSE
    THIRD_PARTY_LICENSES.txt
    npm_pkg/                # Public SDK and generated distribution runtime
    scripts/                # Package assembly and license generation
    crates/
        crypto_core/        # Cryptographic primitives and envelopes
        crypto_storage/     # Vault records and IndexedDB persistence
        crypto_wasm/        # Vault state and WASM bindings
    browser/                # Protocol, worker and client
    tests/                  # Browser and worker protocol tests
    target/                 # Generated artifacts (ignored)
```

### crypto_core

Platform-independent cryptographic operations and encrypted persistence formats.

| Module | Responsibility |
|---|---|
| error | Cryptographic error definitions |
| random | Secure random generation |
| cipher | Authenticated encryption and decryption |
| key_manager | Master and resource key management |
| key_derivation | Passphrase-based key derivation |
| key_wrapping | Authenticated key wrapping and restoration |
| encoding | Bounded Base64 encoding and decoding |
| context | Canonical authenticated resource identities |
| envelope | Versioned encrypted persistence formats |
| backup | Encrypted key backup, recovery and passphrase changes |

The core has no dependency on Open WebUI frontend or backend components.

### crypto_storage

Platform-independent vault record validation and browser-specific IndexedDB persistence. Depends on crypto_core for encrypted master envelope validation and secure identifier generation.

| Module | Responsibility |
|---|---|
| error | Stable storage error codes |
| schema | Storage constants and validation |
| record | Typed vault records, serialization and revision checks |
| indexed_db | WASM-only browser persistence infrastructure |

The IndexedDB module currently includes:

| Module | Responsibility |
|---|---|
| factory, error | Browser factory discovery and error translation |
| schema | Physical database schema creation and validation |
| event_listener, completion | Owned browser callbacks and asynchronous result delivery |
| open_request, open_events, open_state | Opening events and failure preservation |
| database | RAII connection ownership and external invalidation |
| connection | Asynchronous database opening |
| connection_state, connection_manager | Shared opening, cancellation and persistent connection lifecycle |
| opening_waiters | Independent callers and shared opening result delivery |
| record_codec | Validated conversion between Rust records and IndexedDB objects |
| transaction, transaction_events, transaction_state | Transaction execution, terminal events, result delivery and callback ownership |
| vault_storage | Persistent vault CRUD and connection lifecycle interface |
| connection_tests, transaction_tests, vault_storage_tests | IndexedDB integration tests (test-only modules) |

The browser-specific module supports factory discovery in windows and Web Workers. Lifecycle unit tests and actual IndexedDB integration tests have passed in headless Firefox in both Window and dedicated Worker configurations. Transactional vault record persistence is implemented and verified in both execution configurations. The storage layer is integrated into the persistent WASM vault runtime.

### crypto_wasm

Owns the in-memory vault state and persistent vault lifecycle, exposing an asynchronous browser-compatible API. See [WASM bindings](crates/crypto_wasm/README.md).

### browser

Provides a dedicated module worker and asynchronous application-facing client. See [browser runtime](browser/README.md).

## Cryptographic Design

| Component | Algorithm or format |
|---|---|
| Authenticated encryption | AES-256-GCM |
| Key derivation | Argon2id |
| Key size | 256 bits |
| Encryption nonce | 96 bits |
| Authentication tag | 128 bits |
| KDF salt | 128 bits |
| Resource identifiers | Random UUID v4 |
| Binary encoding | Standard Base64 |
| Persistence format | Versioned JSON |
| Current format version | 1 |

Random values are generated using the operating system's secure random source on native platforms and the browser-compatible random source on the WASM target.

Secret key structures use zeroization on drop. Temporary plaintext key buffers are protected using zeroizing containers where applicable.

## Key Hierarchy

The implementation uses envelope encryption with three levels of keys.

```text
User passphrase
    |
    | Argon2id + random salt
    |
    v
Key Encryption Key (KEK)
    |
    | Authenticated key wrapping
    |
    v
Master Key
    |
    | Authenticated key wrapping
    |
    +-- Resource Key A
    |       |
    |       +-- Encrypted resource A
    |
    +-- Resource Key B
            |
            +-- Encrypted resource B
```

### Key Encryption Key

Derived from the user's passphrase using Argon2id.

Default parameters:

- Memory cost: 65536 KiB (64 MiB)
- Time cost: 3
- Parallelism: 1
- Output size: 32 bytes
- Argon2 version: 19

Accepted parameters are bounded to prevent untrusted envelopes from requesting excessive computational resources.

### Master Key

A randomly generated 256-bit key associated with an encryption vault.

The master key is protected by the passphrase-derived Key Encryption Key and can be restored from an encrypted master key envelope.

Changing the passphrase does not require changing the master key or re-encrypting existing resources.

### Resource Key

A randomly generated 256-bit key used to encrypt an individual resource revision.

Each new resource and each updated resource revision receives a fresh resource key.

Resource keys are wrapped using the master key.

## Authenticated Context

Encryption and key wrapping use Additional Authenticated Data (AAD) to bind cryptographic operations to their intended context.

The canonical binary context includes:

- Encryption format version.
- Cryptographic operation purpose.
- Vault identifier.
- Resource type, where applicable.
- Resource identifier, where applicable.

Master key envelope authentication additionally binds the key derivation parameters and salt.

Separate operation identifiers and key wrapping domains prevent substitution between different cryptographic purposes.

Resource restoration requires an expected resource identity supplied by the caller.

## Persistence Format

Two primary encrypted persistence representations are implemented.

### MasterKeyEnvelope

Contains the information required to restore an encryption vault:

- Format version.
- Vault identity.
- Cipher identifier.
- Key derivation algorithm and parameters.
- Random salt.
- Wrapped master key.
- Encryption nonce.

The envelope does not contain the plaintext master key or user passphrase.

The SDK persists this envelope in client-side IndexedDB storage. The same envelope can be exported as an encrypted backup.

### ResourceEnvelope

Contains the information required to restore an encrypted resource:

- Format version.
- Vault and resource identity.
- Resource type.
- Cipher identifier.
- Wrapped resource key.
- Encrypted resource content.
- Associated encryption nonces.

The application owns resource envelope persistence, typically in server-side storage.

The server does not require access to the plaintext master key or resource key to store the envelope.

### Validation

The supported parsing and validation operations enforce:

- Supported format versions and algorithms.
- Bounded envelope and content sizes.
- Canonical Base64 encoding.
- Expected nonce and wrapped key lengths.
- Valid resource identities.
- Rejection of unknown JSON fields.
- Bounded key derivation parameters.

Current limits:

| Item | Limit |
|---|---|
| Master key envelope | 16 KiB |
| Resource plaintext | 16 MiB |

Large-file streaming encryption is outside the current implementation scope.

### VaultRecord

The local vault record contains the encrypted master envelope and storage metadata. It does not contain plaintext keys or passphrases.

| Field | Responsibility |
|---|---|
| schema_version | Local record format version |
| account_id | Local account lookup key |
| vault_id | Permanent cryptographic vault identity |
| generation_id | Local installation identity, renewed on persistent creation |
| revision | Positive, monotonically increasing envelope revision |
| master_envelope | Serialized encrypted master key envelope |
| created_at, updated_at | Record timestamps |

The database is named resource_encryption by default, with database version 1 and a vaults object store keyed by account_id without automatic key generation. The record schema version is 1.

The Rust model validates canonical identifiers, account ownership, envelope identity, timestamps and revisions. Serialized records are limited to 128 KiB and master envelopes to 16 KiB. Revisions and timestamps are bounded by the JavaScript safe integer range.

Generation and revision checks protect against stale updates and removal after vault recreation when applied within a transaction. They do not provide cryptographic rollback protection. The Rust transactional CRUD implementation applies these checks atomically to persisted records. Concurrent mutations, storage recreation, transaction integrity and failure recovery have been verified.

## Backup and Recovery

The core supports:

- Exporting an encrypted master key envelope.
- Importing and authenticating an encrypted backup.
- Restoring resources using the recovered master key.
- Changing the vault passphrase.

A passphrase change generates a fresh salt and encryption nonce while preserving the original master key and vault identity.

Previously exported backups remain protected by their original passphrases. Changing a passphrase does not revoke existing backup copies.

A master key backup does not contain encrypted resource content. Resource envelopes must remain available separately.

## Client-Side Architecture

```text
Application
    +-- ResourceEncryptionClient
    |       +-- Versioned worker protocol
    |               +-- Dedicated Web Worker
    |                       +-- crypto_wasm (persistent vault)
    |                               +-- crypto_core
    |                               +-- crypto_storage
    |                                       +-- IndexedDB
    +-- Application persistence (encrypted resource envelopes)
```

The Worker owns the WASM instance and unlocked vault. The SDK persists encrypted master envelopes in IndexedDB. A new client initializes its account-specific vault and unlocks it using the passphrase. The application stores resource envelopes separately.

The asynchronous client validates requests and responses, bounds outstanding inputs, transfers dedicated binary copies and terminates on fatal failures. The Worker executes operations sequentially. Persistent recovery, backup restoration, passphrase changes and concurrent client access have been tested independently of Open WebUI.

The future backend must enforce authenticated resource ownership. Account identifiers in local storage are not an authentication mechanism.

### Rust storage architecture

The crypto_wasm crate integrates crypto_storage and crypto_core. The storage crate provides transactional IndexedDB persistence, including generation and revision checks. Persistent vault operations verify the current stored record and invalidate stale state on conflicts. These checks do not provide atomic revocation across execution contexts or cryptographic rollback protection.

The connection manager owns a validated database connection and exposes Closed, Opening and Open states. Concurrent opening callers share one background operation and receive independent completion results. Dropping an individual caller does not cancel the shared opening. Opening identities prevent obsolete results from modifying newer connection states.

The manager owns the cancellation sender for each opening operation. Explicit closure notifies waiting callers and signals cancellation; destruction of the manager also cancels the background operation. Cancellation takes priority over a simultaneously ready opening result. Owned database handles request closure on drop.

Browser opening requests cannot be forcibly cancelled through the IndexedDB API. Low-level listeners remain alive until a terminal browser event, even after cancellation or a blocked error has been reported. Abandoned successful connections are closed and cancelled or failed upgrade transactions are aborted where applicable.

Each database owner tracks its own validity. A versionchange event invalidates and closes the affected connection; an unexpected close event invalidates it. The manager reports invalidated connections as Closed, rejects database access and permits reopening. An invalidated owner is released on explicit closure, replacement or destruction. Connection-local validity prevents obsolete events from invalidating newer connections.

Known connection limitations:

- Permanently blocked browser requests can retain pending request listeners until terminal completion or execution-context destruction.
- Exceptional failures during opening-event listener registration are not exhaustively covered.
- Unexpected browser closure was verified using a synthetic close event, not an induced browser storage failure.
- Dedicated Worker storage tests exercise the Rust storage layer; separate SDK suites cover integration with the application Worker protocol.

### Transactional vault persistence

VaultStorage exposes new, open, close, state, is_open, database_name, get, create, update and remove. The database name is supplied explicitly to the Rust constructor. The record codec encodes and decodes the IndexedDB object representation and validates retrieved records before use. Unsupported record versions and malformed records are rejected; structural validation does not authenticate the encrypted master envelope with a passphrase.

| Operation | Transaction behavior |
|---|---|
| get | Read-only lookup, returning None for an absent account |
| create | Add an initial record with a fresh generation identifier; reject duplicates |
| update | Read, validate account and expected vault/generation/revision, revise and put atomically |
| remove | Read, validate account and expected vault/generation/revision, then delete atomically |

Update accepts an explicit timestamp and preserves monotonic updated_at values. Dependent requests are scheduled synchronously in request success callbacks while the transaction is active. Results are delivered only after transaction completion. The first operation failure is preserved and failed transactions are aborted; browser request errors retain their default abort behavior.

Dropping an unpolled operation does not submit a transaction. Dropping a caller after submission does not cancel the transaction: a background task retains callback ownership until a terminal event and releases callbacks before delivering the result. Tests verify commit, rollback and release of captured resources after caller cancellation. This is not a comprehensive browser memory-leak analysis.

### Concurrency and generation protection

Concurrency and generation tests use independent IndexedDB connections. Concurrent operations are submitted before yielding to the browser; overlapping read-write transactions are serialized by IndexedDB.

| Scenario | Verified behavior |
|---|---|
| Concurrent creation | One successful installation per account; duplicates rejected without overwriting |
| Concurrent updates | One successful revision update; competing stale updates return VaultConflict |
| Conflict recovery | Refreshing the persisted snapshot permits a subsequent valid update |
| Update before removal | Stale removal returns VaultConflict; updated record is preserved |
| Removal before update | Update returns VaultNotFound; deleted record is not recreated |
| Concurrent removal | One successful removal; competing removal returns VaultNotFound |
| Different accounts | Mutations preserve unrelated records |
| Vault recreation | Fresh generation even when vault identity, envelope and revision are unchanged |
| Reused creation input | Each successful installation receives a fresh generation without modifying caller input |
| Stale and current generations | Stale updates and removals return VaultConflict without preventing current mutations |

Generation checks prevent the ABA scenario in which a deleted vault is recreated with the same vault_id and revision. The generation identifier distinguishes local installations; it is not cryptographic rollback protection. Repeated creation tests check observed generation uniqueness, not mathematical uniqueness.

Concurrency tests reuse valid encrypted envelope fixtures generated with the default KDF parameters to reduce repeated Argon2id work. The retry test verifies storage-level conflict recovery using a valid replacement envelope; end-to-end cryptographic recovery is covered separately by persistent vault tests.

Tests exercise multiple connections within one execution context, separately in Window and dedicated Worker configurations. Separate SDK concurrency tests cover independent Workers; cross-tab behavior is not established by the storage-only tests. Storage recreation from a valid record is not end-to-end cryptographic backup restoration.

### Transaction integrity and failure recovery

Integration tests exercise invalid persisted records, rollback, object ownership and transaction isolation.

| Scenario | Verified behavior |
|---|---|
| Malformed records and invalid envelopes | Read, update and removal reject invalid persisted data without modifying it |
| Unsupported record versions | Future-schema records are rejected and preserved across reopening |
| Duplicate creation | Existing records, including invalid records, are not overwritten |
| Corrupted account isolation | Healthy accounts remain usable; test-only repair permits subsequent valid operations |
| Transaction rollback | Successful creation, update, removal and multiple requests are rolled back after failure |
| Browser constraint failure | Duplicate requests abort the transaction and preserve prior committed state |
| Submitted object ownership | IndexedDB add and put preserve submitted snapshots despite subsequent JS object mutation |
| Retrieved object ownership | Mutating a retrieved object does not affect subsequent reads or persisted data |
| Overlapping reads | Independent connections observe committed state after success and original state after abort |

Corrupted-record tests use valid encrypted envelope fixtures and raw IndexedDB writes to inject invalid records. Raw record comparisons cover JSON-compatible fixtures. Rollback and ownership tests use lightweight raw records to exercise actual browser transaction semantics independently of cryptographic operations. No automatic repair or deletion of corrupted records is implemented. Structural envelope validation is not cryptographic authentication.

Failure recovery is covered by existing tests for rejected mutations, transaction failures, connection reopening, caller cancellation and subsequent valid operations. Physical storage failures and browser crashes are not explicitly verified by these storage tests.

The storage suite also verifies rejection of unsupported database versions and incompatible object store schemas, external version upgrade invalidation, and stale mutation rejection after replacement with a different cryptographic vault identity.

## Security Model and Limitations

The intended protection is confidentiality and integrity of persisted resource content against parties that can access server-side storage but do not possess the user's encryption keys.

The current implementation does not provide:

- Protection against compromised browser code or malicious frontend modifications.
- Protection against an attacker with access to an unlocked encryption vault.
- Guaranteed removal of all secret copies from process or browser memory.
- Protection against offline passphrase guessing beyond the configured KDF.
- Protection against replay or rollback to a previously valid resource envelope.
- Master key rotation or an enforced master key usage limit.
- Resource sharing or multi-user key distribution.
- End-to-end encryption of requests processed by remote AI inference services.

Resource identities, ciphertext sizes and other public envelope metadata are not confidential.

Client-side encrypted AI chat persistence must additionally address plaintext inference requests, temporary response buffers, logs, caches and other processing paths.

This implementation is an experimental cryptographic foundation and has not undergone an independent security audit.

## Build and Testing

The independent workspace uses Rust 1.100.1, edition 2024, wasm32-unknown-unknown and wasm-bindgen 0.2.130. The WASM test runner is configured in .cargo/config.toml. The storage crate uses wasm-bindgen-test 0.3.80 as a WASM-specific development dependency. Native tests use the standard Rust test harness; WASM lifecycle, record codec and transactional persistence tests run in headless Firefox without an npm testing framework. Generated browser bindings are not committed. See [commands](commands.md) for reproducible builds and [verification](tests/README.md) for test coverage and measurements.

## npm SDK Distribution

The package `resource-encryption` version 0.1.0 is prepared for initial publication. It contains an ES module entry point, TypeScript declarations, JavaScript client and Worker, generated WASM bindings and the compiled WASM binary. Consumers do not need a Rust toolchain or npm runtime dependencies.

The manually maintained package interface and consumer documentation live in `npm_pkg/`. The `npm_pkg/runtime/` directory is generated from the Rust and browser sources and is ignored by Git. Release archives are stored in `target/npm/`.

```bash
python3 scripts/generate_third_party_licenses.py
cp LICENSE npm_pkg/LICENSE
./scripts/build_npm_package.sh
mkdir -p target/npm
(cd npm_pkg && npm pack --pack-destination ../target/npm)
```

See [package documentation](npm_pkg/README.md) for the public API and [commands](commands.md) for verification and publication instructions. The project uses MIT licensing; third-party notices are maintained separately. Publication requires confirmation of distribution rights and applicable third-party obligations.

## Verification Status

The persistent vault lifecycle and browser SDK have completed native, WASM and browser regression testing. The distribution-specific verification on 2026-12-04 includes:

| Test | Result |
|---|---|
| Public SDK exports | 11 verified |
| TypeScript consumer checks | Passed with TypeScript 5.9.3 |
| Standalone SDK browser smoke tests | 14/14 passed (601.93 ms) |
| Runtime file checksums | 7/7 identical after repeated assembly |
| npm archive comparison | Byte-identical before documentation and license additions |
| Third-party crate notice generation | 66 packages |

Repeated assembly was verified with the same compiled Rust artifact and toolchain, not independent clean-machine builds. The final documented archive must be regenerated and checked before publication. Independent bundler compatibility is deferred to the actual Open WebUI integration PoC.

See [verification](tests/README.md) for earlier development results and [commands](commands.md) for test execution. Detailed test inventory reconciliation and architecture documentation are deferred until after the integration PoC.

## Development Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Independent cryptographic core | Implemented and tested |
| 2 | WASM bindings and Worker runtime | Implemented and tested |
| 3A | Rust IndexedDB vault persistence | Implemented and tested |
| 3B | Persistent vault lifecycle | Implemented and tested |
| 3C | Browser SDK and npm assembly | Implemented and tested |
| 3D | Package documentation, licensing and initial publication | Release preparation |
| 4 | Personal laptop Open WebUI integration PoC | Planned |
| 4 follow-up | Development documentation, architecture.md and editable SVG diagrams | Planned after PoC |
| 5 | Work laptop integration and incremental SDK improvements | Planned |

Before inference integration, verify temporary chat handling, plaintext response buffers, logs, caches, files and other persistence paths. Remote inference still requires plaintext unless a separate confidential inference architecture is introduced.
