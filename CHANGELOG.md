# Changelog

## 0.1.2 - 2026-12-05

Published to npm at 2026-12-05T15:59:31.484Z (UTC).
Package source commit: `2cd206c01371a61103c4739c5c739e38aca85912`.

### Added

- Public `ResourceEncryptionClient.removeLocalVault()` API for removing a
  locked local vault without its passphrase.
- Transactional removal using the expected vault identity, generation and
  revision, with reinitialization required after ambiguous failures.
- Four persistent WASM runtime tests and browser coverage for removal,
  restoration and independent replacement vaults.

### Changed

- Expanded packaged SDK smoke coverage from 22 to 28 checks and negative
  TypeScript cases from 32 to 34.
- Updated public API, architecture, security and verification documentation
  and the component and Rust structural architecture diagrams.

### Compatibility and verification

- Worker protocol version 2 gains an additive operation; deploy matching
  client, Worker and WASM assets together. Cryptographic format, IndexedDB
  schema, vault record schema and runtime dependencies remain unchanged.
- Removal does not delete resource envelopes or exported backups and is not
  secure erasure or cross-context key revocation.
- All 11 source-level browser suites and 28 packaged SDK smoke checks passed.
- Package assembly verified 11 public exports and 13 archive files.
- Final automated regression, strict TypeScript rerun, archive repeatability,
  and isolated consumer verification remain pending confirmation in the release record.
- Registry publication and package metadata are confirmed.

## 0.1.1 - 2026-12-04

Published to npm at 2026-12-04T22:04:09.881Z (UTC).
Package source commit: `d12e106d4ce1332ad3d7fead4d72f588e54aa70b`.

### Added

- Public `ResourceEncryptionClient.subscribeState(listener)` API and
  `ClientStateListener` TypeScript type.
- Synchronous initial runtime state delivery and subsequent notifications for
  initializing, ready, failed and terminated states, as applicable.
- Independent subscriptions, idempotent unsubscription, terminal cleanup,
  reentrant transition handling and synchronous listener exception isolation.
- Dedicated lifecycle notification browser suite (38 checks).

### Changed

- Expanded packaged SDK smoke coverage from 14 to 22 checks and negative
  TypeScript cases from 24 to 32.
- Updated public API, architecture, security and verification documentation.
- Updated SDK component architecture diagram.

### Compatibility and verification

- No changes to Rust cryptography, IndexedDB schema, resource envelope format,
  Worker protocol or runtime dependencies.
- All 545 automated regression tests and 11 source-level browser suites passed.
- Fresh package assembly, 22 SDK smoke checks, strict TypeScript compilation
  and seven runtime artifact comparisons passed.
- Final 0.1.1 archive repeatability verified: seven runtime checksums and
  byte-identical archives from repeated assembly.
- Isolated archive installation matched all 13 files; public exports, strict
  TypeScript compilation and all 22 installed browser smoke checks passed.
- Published archive matched the verified local archive byte-for-byte; SHA-1,
  SHA-256 and npm SHA-512 integrity matched. Public registry installation
  and public API verification passed.

## 0.1.0

Initial published npm release (source tag `v0.1.0`).

- Browser ESM SDK with dedicated module Worker and Rust/WASM runtime.
- AES-256-GCM resource encryption and Argon2id passphrase-based key derivation.
- Account-scoped persistent vaults in IndexedDB, encrypted master envelopes,
  backup restoration and passphrase changes.
- Resource encryption, decryption and update for chats, notes and files.
- Typed public API, structured errors, bounded request admission and timeouts.
- Transactional persistence, generation and revision checks, and recovery.
- Zero npm runtime dependencies.
- 545 automated regression tests, 14 packaged SDK smoke checks and strict
  TypeScript consumer verification.

See `tests/README.md` for verification details and limitations.
