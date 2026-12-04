# Resource Encryption

An independent browser-side resource encryption SDK powered by Rust and WebAssembly. It encrypts application resources before persistence while keeping the vault master key on the client. Open WebUI is the initial integration target; this SDK is independent of its OpenMLS encrypted channels.

## Current status

Version 0.1.0 is published as [resource-encryption](https://www.npmjs.com/package/resource-encryption). The standalone persistent vault and SDK have completed regression testing. Initial development-mode initialization in Open WebUI 0.13.5 has succeeded; full application integration and production bundling remain pending.

This is an experimental cryptographic foundation, not an independently audited security product. See [SECURITY.md](SECURITY.md) for the threat model.

## Capabilities

- AES-256-GCM envelope encryption with independent random resource keys.
- Argon2id passphrase-derived protection of a random vault master key.
- Authenticated vault and resource identities, versioned JSON envelopes.
- Persistent account-scoped vault records in IndexedDB.
- Transactional creation, restoration and passphrase changes, with stale-record detection.
- Asynchronous dedicated Worker execution and a typed JavaScript API.
- Chat, note and file resource types, with a 16 MiB plaintext limit per resource.
- Encrypted master key backup and recovery; application-owned resource persistence.

## Installation

```bash
npm install --save-exact resource-encryption@0.1.0
```

The package includes the compiled WASM runtime and TypeScript declarations, with no npm runtime dependencies. Consumers require a modern browser supporting module Workers, WASM, IndexedDB and secure randomness. Construct the client in a browser context. See the [consumer guide](npm_pkg/README.md) for the complete API, examples and Vite configuration.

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

Previously reported verification: 298 native Rust tests, 204 WASM-specific tests and 43 JavaScript protocol tests passed. Additional browser suites include 154 concurrency checks and 14 packaged SDK smoke checks. TypeScript 5.9.3 strict consumer compilation passed. Repeated assembly produced identical runtime files and archives with unchanged inputs on the same toolchain; this is not independent reproducible compilation.

## Roadmap

| Scope | Status |
|---|---|
| Cryptographic core, IndexedDB and persistent vault | Implemented and tested |
| Browser SDK and npm distribution | Published v0.1.0 |
| OWUI development initialization | Verified |
| Technical documentation and diagrams | Completed for v0.1.0 |
| OWUI vault/resource operations and recovery | Pending |
| OWUI production build | Pending |
| Encrypted application persistence and inference integration | Pending |
| Deployment-specific integration | Pending |

Future extensions may include large-file streaming, multi-device synchronization, sharing and master key rotation. These are not current capabilities.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). The collected dependency notices are not a complete independent license audit.
