# WASM Resource Encryption

`crypto_wasm` is the runtime integration crate of resource-encryption 0.1.2. It combines the cryptographic core with account-scoped persistent vault storage and exposes browser bindings through wasm-bindgen 0.2.130. It builds as `cdylib` and `rlib`, forbids unsafe code in this crate, and has no application-specific dependencies.

## Modules and target boundaries

| Module | Responsibility |
|---|---|
| `lib.rs` | Public exports and library/format versions |
| `vault.rs` | In-memory vault lifecycle and cryptographic operations |
| `persistent_vault.rs` | Persistent lifecycle and committed record verification |
| `bindings.rs` | JavaScript bindings, input validation and error conversion |
| `error.rs` | VaultError, VaultResult and stable error codes |
| `bindings_tests.rs` | Boundary validation and browser binding tests |
| `persistent_vault_tests.rs` | Persistent lifecycle, concurrency and recovery tests |

The in-memory vault is available on native targets. PersistentVault and the browser bindings require `wasm32-unknown-unknown`; binding validation helpers are also compiled for native tests. The browser-specific dependencies include crypto_storage, js-sys and wasm-bindgen-futures.

## Structural architecture

```text
WasmPersistentVault (JavaScript name: PersistentVault)
    owns inner: PersistentVault
        owns account_id: String
        owns storage: VaultStorage
        owns state: PersistentState
            Uninitialized
            Empty
            Configured
                owns vault: Box<Vault>
                    owns state: VaultState
                        Empty
                        Locked { envelope: MasterKeyEnvelope }
                        Unlocked { envelope: MasterKeyEnvelope,
                                   master_key: MasterKey }
                owns record: VaultRecord
```

`Vault` delegates cryptographic operations to crypto_core. It has no database access. `PersistentVault` coordinates that vault with crypto_storage. `WasmPersistentVault` adapts the runtime to JavaScript. Only the unlocked VaultState owns the active plaintext master key; temporary key material may also exist during cryptographic operations. The committed record contains encrypted key material and persistence metadata, never the plaintext master key.

### In-memory vault

`VaultStatus` exposes Empty, Locked and Unlocked. `create`, `load` and `import_backup` require an empty vault. Creation and authenticated import produce an unlocked vault; load produces a locked vault. Unlock authenticates the master envelope. Lock drops the active master key and retains the envelope. Reset discards in-memory configuration only.

The internal Rust API includes `identity`, `export_envelope`, `encrypt_resource`, `decrypt_resource`, `update_resource`, `export_backup`, `import_backup` and `change_passphrase`. The crate-internal `prepare_passphrase_change` and `install_passphrase_change` separate preparation from installation so the persistent runtime can commit the new envelope first. Load, reset and export_envelope are not public browser operations.

## Persistent lifecycle

`PersistentVault::new(account_id, database_name)` validates identifiers without opening the database. The account and database are fixed for the lifetime of the instance. `PersistentState` has three variants; `PersistentVaultStatus` has four because Configured delegates its locked/unlocked status to Vault.

```text
Uninitialized -- initialize (no record) ------> Empty
Uninitialized -- initialize (record exists) --> Locked
Empty --------- create / import_backup ------> Unlocked
Locked -------- unlock ----------------------> Unlocked
Unlocked ------ lock ------------------------> Locked
Locked -------- remove_local_vault ----------> Empty
Any state ----- close -----------------------> Uninitialized
```

Initialize may also be called from an existing configuration: it discards the old state first and reloads the committed record. A failed or interrupted initialization leaves the instance uninitialized. Lock is harmless when repeated or when no vault is configured. Close closes storage and discards local configuration without deleting persistent records. Status and vault_id describe local state, not a fresh database read.

### Creation and restoration

1. Require initialized Empty state and an open storage connection.
2. Prepare a candidate cryptographic vault and validated VaultRecord.
3. Set local state to Uninitialized before awaiting persistent creation.
4. Install the candidate and committed record only after transaction success.

Restoration authenticates the backup and preserves the cryptographic vault identity, but creates a new local generation and initial revision. It cannot overwrite an existing account record. Preparation errors do not activate a candidate. Failed or interrupted persistence requires reinitialization.

### Record verification and concurrency

`verify_current_record` reads the current account record and compares it with the complete committed snapshot. A missing or changed record produces a storage VaultConflict; a read error is propagated. Both invalidate local configuration and drop the active vault. Unlock, backup export, passphrase change, local vault removal and all resource operations verify the record before proceeding. Resource operations additionally require an unlocked vault via `unlocked_vault`.

The check is not an atomic lock spanning cryptography and external application persistence. Another context may modify the record after verification. Local status is not a cross-worker revocation signal. Account identifiers provide storage namespacing, not authentication or authorization.

### Passphrase change

1. Require Unlocked state and verify the committed snapshot.
2. Authenticate the current passphrase and prepare a replacement master envelope without modifying the active vault.
3. Validate the proposed record revision.
4. Move the previous configuration out of local state, leaving Uninitialized.
5. Update storage using the expected vault ID, generation ID and revision.
6. After commit, install the replacement envelope and committed record.

Preparation failures preserve the existing configuration if verification succeeded. Persistence failures or cancellation after invalidation require initialize and unlock again. A submitted transaction may commit even if its awaiting future is dropped. Reload storage to establish the outcome rather than assuming rollback.

The master key and resource identities are preserved. Previously exported backups remain usable with their original passphrases; changing a passphrase is not master key rotation or revocation.

### Local vault removal

Local vault removal requires an initialized, configured and locked vault. No passphrase is required. The runtime verifies the complete committed snapshot, invalidates local configuration and removes the expected account record using vault identity, installation generation and revision in one write transaction. Successful completion leaves the vault Empty, with no vault identity and an open storage connection. Failed or interrupted persistence requires reinitialization; use a new client after terminal runtime failure. Removal does not delete resource envelopes, exported backups or other installations.

Removal from Uninitialized, Empty or Unlocked is rejected. Restoring a usable backup preserves the original vault identity and creates a fresh installation generation; creating a new vault generates an independent identity and master key.

## Browser-facing WASM API

Initialize the generated module with its default async init function before constructing `new PersistentVault(accountId, databaseName)`. The optional database name defaults to `resource_encryption`. The following table describes the direct generated WASM interface, not the camelCase Worker SDK.

| Function / method | Result | Requirement / effect |
|---|---|---|
| `format_version()` | number | Format version 1 |
| `library_version()` | string | Crate version 0.1.2 |
| `status()` | string | uninitialized, empty, locked, unlocked |
| `vault_id()` | string or undefined | Configured vault UUID, if any |
| `initialize()` | Promise<void> | Open and load persistent state |
| `create(passphrase)` | Promise<void> | Empty; persist and unlock new vault |
| `unlock(passphrase)` | Promise<void> | Locked; verify and authenticate |
| `lock()` | void | Release active master key |
| `remove_local_vault()` | Promise<void> | Locked; transactionally remove local record and become Empty |
| `close()` | void | Release configuration and close storage |
| `encrypt_resource(type, plaintext)` | Promise<string> | Unlocked; generate resource identity and envelope |
| `decrypt_resource(type, id, envelope)` | Promise<Uint8Array> | Unlocked; authenticate expected identity and decrypt |
| `update_resource(type, id, envelope, plaintext)` | Promise<string> | Unlocked; authenticate previous content and encrypt with fresh resource key |
| `export_backup()` | Promise<string> | Locked or unlocked; verify and export encrypted master envelope |
| `import_backup(backup, passphrase)` | Promise<void> | Empty; authenticate and persist restored vault |
| `change_passphrase(current, replacement)` | Promise<void> | Unlocked; persist replacement envelope |
| `free()` | void | Release generated WASM object after operations settle |

Passphrases and plaintext use Uint8Array. Passphrases must contain 1 to 4096 bytes; resource content may be empty and is limited to 16 MiB. Resource types are exactly chat, note and file. Resource IDs must be canonical lowercase hyphenated non-nil UUIDs. Envelopes and backups are JSON strings. Encryption generates the resource UUID internally. Decryption and update require an independently supplied expected resource type and ID; the expected vault ID comes from the active vault.

The bindings use default KdfParameters for creation and passphrase change, and validated JavaScript Date.now() timestamps for persistent writes. Passphrase and plaintext input vectors are wrapped in Zeroizing. Decrypted outputs are returned to JavaScript, which is responsible for their lifetime. Neither zeroization nor freeing the object guarantees erasure of every browser or WASM memory copy.

### Direct usage

This example assumes a module at the workspace root, a generated development WASM module and a dedicated synthetic test account. It is illustrative; it was not executed as part of this documentation review.

```javascript
import init, { PersistentVault } from "./target/browser/resource_encryption.js";

await init();
const vault = new PersistentVault("wasm-doc-test", "resource_encryption_doc_test");
const passphrase = new TextEncoder().encode("synthetic-test-only");
try {
    await vault.initialize();
    if (vault.status() === "empty") {
        await vault.create(passphrase);
    } else if (vault.status() === "locked") {
        await vault.unlock(passphrase);
    }
    const backup = await vault.export_backup();
    // Preserve the encrypted backup separately if recovery is needed.
    vault.lock();
} finally {
    passphrase.fill(0);
    vault.close();
    vault.free();
}
```

Direct calls can block the main thread during cryptographic computation despite returning promises. Serialize operations and wait for pending calls before freeing the object. The dedicated Worker and ResourceEncryptionClient are the intended application interface; they manage ordering, request correlation and lifecycle handling.

## Errors

VaultError wraps CryptoError and, on WASM, StorageError, preserving their stable codes. Vault-specific codes are VAULT_ALREADY_CONFIGURED, VAULT_NOT_CONFIGURED, VAULT_LOCKED, VAULT_ALREADY_UNLOCKED, INVALID_ARGUMENT, INVALID_RESOURCE_TYPE, INVALID_RESOURCE_ID and VAULT_NOT_INITIALIZED. The bindings translate errors to JavaScript Error objects with a code property. Consumers should use codes rather than parsing messages. After persistent invalidation, initialize again and unlock if a record exists.

## Verification

The release source contains 72 native tests (56 in-memory vault, 14 binding validation, 2 version functions) and 61 WASM-specific tests (58 persistent vault, 3 browser bindings). WASM tests are configured for a dedicated Worker. All 61 WASM-specific tests passed during removal development, including four new persistent lifecycle tests. Native test counts are unchanged from v0.1.1. See the verification document for release evidence.

From the workspace root:

```bash
cargo test -p crypto_wasm --locked
export GECKODRIVER=/snap/bin/firefox.geckodriver
export MOZ_HEADLESS=1
export WASM_BINDGEN_TEST_TIMEOUT=240
cargo test -p crypto_wasm --lib --target wasm32-unknown-unknown --locked
cargo build -p crypto_wasm --release --target wasm32-unknown-unknown --locked
wasm-bindgen --target web --out-dir target/browser \
    --out-name resource_encryption \
    target/wasm32-unknown-unknown/release/crypto_wasm.wasm
```

## Security boundaries and limitations

- IndexedDB persists the encrypted master envelope and record metadata, not resource content. The application must persist resource envelopes and their expected identities separately.
- Local removal is not guaranteed physical erasure or immediate revocation of other runtime contexts. Applications must obtain informed confirmation and explain the risk of losing access.
- Backups restore the master key, not deleted or missing resource envelopes.
- No automatic multi-device synchronization, resource sharing, master key rotation or malicious rollback protection is provided.
- The runtime cannot protect plaintext from compromised application JavaScript, browser extensions or a compromised execution environment. Worker isolation is not a security boundary against malicious same-origin code.
- The application must enforce authorization, resource revision concurrency, safe plaintext handling and recovery policy. Inference and other external plaintext processing are outside this crate.
- This implementation has not undergone an independent cryptographic security audit.

See [crypto_core](../crypto_core/README.md), [crypto_storage](../crypto_storage/README.md), [build commands](../../commands.md), [browser runtime](../../browser/README.md), [npm SDK](../../npm_pkg/README.md) and [verification](../../tests/README.md).
