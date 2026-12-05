# Resource Encryption

An independent browser-side resource encryption SDK powered by Rust and WebAssembly. It encrypts application resources before persistence while keeping the vault master key on the client. Open WebUI is the initial integration target; this SDK is independent of its OpenMLS encrypted channels.

## Current status

Version 0.1.1 is published as [resource-encryption](https://www.npmjs.com/package/resource-encryption) and introduces client runtime state subscriptions. The published archive is byte-identical to the verified release candidate. The lifecycle extension and the complete standalone SDK regression suite have passed verification. Initial development-mode initialization in Open WebUI 0.13.5 has succeeded; full application integration and production bundling remain pending.

The v0.1.2 development branch adds explicit local vault removal. Focused Rust and Worker integration tests have passed; full release verification and publication remain pending.

This is an experimental cryptographic foundation, not an independently audited security product. See [SECURITY.md](SECURITY.md) for the threat model.

## Capabilities

- AES-256-GCM envelope encryption with independent random resource keys.
- Argon2id passphrase-derived protection of a random vault master key.
- Authenticated vault and resource identities, versioned JSON envelopes.
- Persistent account-scoped vault records in IndexedDB.
- Transactional creation, restoration, passphrase changes and local vault removal, with stale-record detection.
- Asynchronous dedicated Worker execution and a typed JavaScript API.
- Client runtime state subscriptions with synchronous notifications and explicit unsubscription (v0.1.1).
- Chat, note and file resource types, with a 16 MiB plaintext limit per resource.
- Encrypted master key backup and recovery; application-owned resource persistence.

## Installation

```bash
npm install --save-exact resource-encryption@0.1.1
```

The installation command above selects the currently published release. The lifecycle subscription API described below requires v0.1.1.

The package includes the compiled WASM runtime and TypeScript declarations, with no npm runtime dependencies. Consumers require a modern browser supporting module Workers, WASM, IndexedDB and secure randomness. Construct the client in a browser context. See the [consumer guide](npm_pkg/README.md) for the complete API, examples and Vite configuration.

## Client runtime notifications

Version 0.1.1 introduces `subscribeState(listener)`, which synchronously delivers the current client state and returns an idempotent unsubscribe function. Applications can observe readiness, detected runtime failures and explicit termination without polling. Client runtime state is independent of persistent vault status; applications must still check vault status and manage resource access and plaintext cleanup. See the [consumer guide](npm_pkg/README.md) for the subscription contract and usage.

## Local vault removal

Since v0.1.2, `removeLocalVault()` removes the selected locked local vault record without requiring its passphrase. Successful removal leaves an empty vault. Resource envelopes and exported backups remain unchanged. Restore a usable backup to recover the original vault identity, or create an independent replacement vault. Applications must obtain explicit confirmation and explain the risk of losing access to existing resources.

## Architecture

```text
Application
    |-- ResourceEncryptionClient (main thread)
    |       |-- Dedicated Worker (protocol v2)
    |               |-- WASM PersistentVault
    |                       |-- crypto_core
    |                       |-- crypto_storage -> IndexedDB
    |-- Application persistence: encrypted resource envelopes
```

IndexedDB stores only the encrypted master envelope and vault metadata. The application stores resource envelopes and independently expected resource identities. The unlocked master key resides in the vault runtime; the application must still handle plaintext safely during editing, display and inference.

![SDK component architecture](docs/diagrams/sdk_architecture.png)

See [technical architecture](docs/architecture.md) for ownership, lifecycle, cryptographic design and integration boundaries. Detailed diagrams: [Rust structural architecture](docs/diagrams/rust_structural_architecture.png) and [encryption and data flow](docs/diagrams/encryption_data_flow.png).

## Repository guide

| Path | Responsibility |
|---|---|
| [crates/crypto_core](crates/crypto_core/README.md) | Cryptographic primitives and envelopes |
| [crates/crypto_storage](crates/crypto_storage/README.md) | Vault records and IndexedDB transactions |
| [crates/crypto_wasm](crates/crypto_wasm/README.md) | Vault lifecycle and WASM bindings |
| [browser](browser/README.md) | Worker protocol and asynchronous client |
| [npm_pkg](npm_pkg/README.md) | Public SDK interface and consumer guide |
| [tests](tests/README.md) | Verification results and performance |
| [commands.md](commands.md) | Build, test and release commands |
| [docs/architecture.md](docs/architecture.md) | Technical architecture |
| [SECURITY.md](SECURITY.md) | Security boundaries and limitations |
| scripts/ | Package assembly and license generation |

Generated artifacts in target/ and npm_pkg/runtime/ are excluded from Git.

## Development and verification

The workspace pins Rust 1.100.1, edition 2024, and wasm-bindgen 0.2.130. Follow [commands.md](commands.md) for the full toolchain and browser setup.

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
./scripts/build_npm_package.sh
```

The v0.1.1 development cycle passed 298 native Rust tests, 204 WASM-specific tests and 43 JavaScript protocol tests (545 automated tests). All 11 source-level browser integration suites passed, including 154 concurrency checks and 38 client lifecycle notification checks. The freshly assembled SDK passed 22 smoke checks, and TypeScript 5.9.3 strict consumer compilation passed with 32 negative compilation cases. All seven generated runtime files matched their development counterparts after normalizing the Worker WASM import path.

For v0.1.0, repeated assembly produced identical runtime files and archives with unchanged inputs on the same toolchain; this is not independent reproducible compilation. For v0.1.1, repeated assembly also produced seven identical runtime artifacts and byte-identical archives. Installation from the verified archive in an isolated consumer project passed strict TypeScript compilation and all 22 browser smoke checks. The published archive matched the local archive byte-for-byte, and isolated installation from the public registry passed public API verification. See [release verification](tests/README.md#011-release-preparation) for measurements and hashes.

## Roadmap

| Scope | Status |
|---|---|
| Cryptographic core, IndexedDB and persistent vault | Implemented and tested |
| Browser SDK and npm distribution | Published v0.1.1 |
| OWUI development initialization | Verified |
| Client runtime state subscriptions | Implemented and tested for v0.1.1 |
| Local vault removal | Implemented and focused tests passed for v0.1.2 |
| Technical documentation and diagrams | v0.1.2 update in progress |
| SDK v0.1.1 distribution | Published and verified |
| OWUI vault/resource operations and recovery | Pending |
| OWUI production build | Pending |
| Encrypted application persistence and inference integration | Pending |
| Deployment-specific integration | Pending |

Future extensions may include large-file streaming, multi-device synchronization, sharing and master key rotation. These are not current capabilities.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). The collected dependency notices are not a complete independent license audit.
