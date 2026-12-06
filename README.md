# Resource Encryption

An independent browser-side resource encryption SDK powered by Rust and WebAssembly. It encrypts application resources before persistence while keeping the vault master key on the client.

## Current status

The current release is **v0.1.2**, available on npm as [resource-encryption](https://www.npmjs.com/package/resource-encryption).

This is an experimental cryptographic foundation, not an independently audited security product. See [SECURITY.md](SECURITY.md) for the threat model.

## Capabilities

- AES-256-GCM envelope encryption with independent random resource keys.
- Argon2id passphrase-derived protection of a random vault master key.
- Authenticated vault and resource identities, versioned JSON envelopes.
- Persistent account-scoped vault records in IndexedDB.
- Transactional creation, restoration, passphrase changes and local vault removal, with stale-record detection.
- Asynchronous dedicated Worker execution and a typed JavaScript API.
- Client runtime state subscriptions with synchronous notifications and explicit unsubscription.
- Chat, note and file resource types, with a 16 MiB plaintext limit per resource.
- Encrypted master key backup and recovery; application-owned resource persistence.

## Installation

```bash
npm install --save-exact resource-encryption@0.1.2
```

The package includes the compiled WASM runtime and TypeScript declarations, with no npm runtime dependencies. Consumers require a modern browser supporting module Workers, WASM, IndexedDB and secure randomness. Construct the client in a browser context. See the [consumer guide](npm_pkg/README.md) for the complete API, examples and Vite configuration.

## Usage and lifecycle

The public entry point is `ResourceEncryptionClient`. See the [consumer guide](npm_pkg/README.md) for initialization, vault operations, resource encryption and decryption, and integration examples.

Client runtime state is independent of persistent vault status. Applications must manage authorization, resource access and plaintext cleanup. The `subscribeState(listener)` API reports runtime transitions and returns an idempotent unsubscribe function.

Local vault removal through `removeLocalVault()` requires a locked vault but not its passphrase. It does not delete resource envelopes or exported backups, and is not secure erasure or cross-context key revocation. Applications must obtain explicit confirmation and explain the risk of losing access to existing resources.

## Architecture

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

The workspace uses Rust edition 2024. Follow [commands.md](commands.md) for the full toolchain and browser setup.

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
./scripts/build_npm_package.sh
```

Verification covers native Rust tests, WASM tests, JavaScript protocol tests, browser integration, packaged SDK smoke checks and strict TypeScript consumer compilation. The v0.1.2 release includes 11 source-level browser integration suites and 28 packaged SDK smoke checks.

See [tests/README.md](tests/README.md) for detailed results, performance measurements and release verification procedures.

## Security

The SDK protects persisted resource content under the assumptions described in [SECURITY.md](SECURITY.md). It does not protect against compromised application code, browsers or access to unlocked plaintext. Account scoping does not replace application authentication or authorization. Remote plaintext processing is outside the SDK's protection.

Recovery requires both a usable encrypted master envelope and the corresponding encrypted resources. A vault backup alone does not recover deleted resources.

## Roadmap

Future extensions may include large-file streaming, multi-device synchronization, sharing and master key rotation. These are not current capabilities.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). The collected dependency notices are not a complete independent license audit.
