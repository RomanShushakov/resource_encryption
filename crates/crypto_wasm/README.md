# WASM Resource Encryption

Independent bindings for crypto_core. The crate builds as cdylib and rlib and uses wasm-bindgen 0.2.130. It does not depend on Open WebUI or its MLS runtime.

## Modules

| Module | Responsibility |
|---|---|
| lib.rs | Public exports and version functions |
| error.rs | Vault errors |
| vault.rs | Vault state and cryptographic operations |
| bindings.rs | JavaScript API, input validation and error conversion |

## Vault lifecycle

```text
empty -- create(passphrase) ------------> unlocked
empty -- load(envelope) ----------------> locked
empty -- import_backup(backup, pass) ---> unlocked
locked -- unlock(passphrase) -----------> unlocked
unlocked -- lock() ---------------------> locked
any state -- reset() -------------------> empty
```

Creation, load and import require an empty vault. Unlock requires a locked vault. Lock is idempotent. Reset only clears in-memory state, not persistent data. Failed authentication does not replace the current vault state. The master key is held only in the unlocked state and uses zeroization on drop.

## JavaScript API

Initialize the generated web module with its default async init function before constructing `new Vault()`. The following operations are synchronous after initialization; use the worker client for UI integration.

| Function / method | Result | Requirement / effect |
|---|---|---|
| format_version() | number | Envelope format version (1) |
| library_version() | string | Library version (0.1.0) |
| status() | string | empty, locked or unlocked |
| vault_id() | string or undefined | Configured vault UUID, if any |
| create(passphrase) | string | Empty; creates unlocked vault and returns master envelope |
| load(envelope) | void | Empty; loads locked vault |
| unlock(passphrase) | void | Locked; authenticates envelope |
| lock() | void | Drops unlocked key |
| reset() | void | Clears vault configuration |
| export_envelope() | string | Configured vault, locked or unlocked |
| encrypt_resource(type, plaintext) | string | Unlocked; generates resource identity and envelope |
| decrypt_resource(type, id, envelope) | Uint8Array | Unlocked; authenticates expected identity |
| update_resource(type, id, envelope, plaintext) | string | Unlocked; authenticates old revision, creates fresh resource key |
| export_backup() | string | Configured vault; encrypted master envelope |
| import_backup(backup, passphrase) | void | Empty; authenticates and restores unlocked vault |
| change_passphrase(current, replacement) | string | Unlocked; authenticates current passphrase and returns replacement master envelope |
| free() | void | Releases generated WASM object |

Passphrases and plaintext are binary inputs (use Uint8Array); passphrases must contain 1 to 4096 bytes. Plaintext may be empty and is limited to 16 MiB. Types are exactly chat, note and file. Resource IDs must be canonical lowercase hyphenated non-nil UUIDs. Envelope inputs and outputs are JSON strings. Errors are exposed as JavaScript errors.

## Direct usage

```javascript
import init, { Vault } from "./target/browser/resource_encryption.js";
await init();
const vault = new Vault();
const passphrase = new TextEncoder().encode("synthetic-test-only");
try {
    const masterEnvelope = vault.create(passphrase);
    // Preserve masterEnvelope outside the vault before relying on it.
    vault.lock();
} finally {
    passphrase.fill(0);
    vault.free();
}
```

The path assumes a module located at the workspace root. Rust uses zeroizing containers for passphrase and plaintext inputs where applicable. JavaScript callers remain responsible for their own buffers and decrypted outputs. WASM memory and JavaScript copies are not guaranteed to be erased. Direct calls can block the main thread; the dedicated worker is the intended runtime.

## Recovery and limitations

The encrypted master envelope is sufficient to restore the same vault with the correct passphrase. Resource envelopes are separate. Changing the passphrase rewraps the same master key; previous backups remain usable. No persistence, sharing, key rotation or rollback prevention is provided here.

See [build commands](../../commands.md), [browser runtime](../../browser/README.md) and [verification](../../tests/README.md).
