# crypto_core

Platform-independent cryptographic primitives and versioned encrypted envelopes for resource-encryption 0.1.1.

## Responsibilities

The crate implements authenticated encryption, key generation, passphrase-based key derivation, key wrapping, resource identities, envelope serialization and encrypted master key recovery. It does not manage vault lifecycle, browser storage, account authentication or application resource persistence. The crate forbids unsafe code in its own implementation.

## Modules

| Module | Responsibility | Native unit tests |
| --- | --- | ---: |
| `random` | Platform secure randomness via getrandom | 4 |
| `cipher` | AES-256-GCM encryption and authentication | 10 |
| `key_derivation` | Argon2id and KeyEncryptionKey | 13 |
| `key_manager` | MasterKey and ResourceKey | 6 |
| `key_wrapping` | Authenticated key wrapping and unwrapping | 10 |
| `context` | VaultIdentity, ResourceIdentity and canonical AAD | 15 |
| `encoding` | Canonical padded Base64 and bounded decoding | 10 |
| `envelope` | MasterKeyEnvelope and ResourceEnvelope | 46 |
| `backup` | Export, authenticated import and passphrase change | 14 |
| `error` | CryptoError, CryptoResult and stable error codes | 0 |
| Total | | 128 |

## Cryptographic parameters

- AES-256-GCM: 32-byte key, fresh random 12-byte nonce per encryption, 16-byte authentication tag appended to ciphertext.
- Argon2id version 0x13: 16-byte random salt, 32-byte output, default memory 65536 KiB, time cost 3 and parallelism 1. Accepted memory range is 65536-262144 KiB, time cost 3-10, parallelism exactly 1.
- Format version: 1. Supported resource types: Chat (1), Note (2), File (3).
- Resource plaintext limit: 16 MiB. Master envelope JSON limit: 16 KiB. Resource envelope JSON limit: `ceil((16 MiB + 16) / 3) * 4 + 16 KiB` bytes.

The core rejects empty passphrases; the browser protocol imposes additional input limits. The envelope limits are not general limits on the lower-level cipher functions.

## Key hierarchy

The passphrase and salt derive a KeyEncryptionKey (KEK). The KEK wraps a randomly generated MasterKey. The master key wraps independent randomly generated ResourceKeys. Each resource key encrypts its resource content. The master key and resource keys are not derived from one another.

All three secret key types contain private 32-byte arrays and derive ZeroizeOnDrop. Unwrapped key plaintext is held in Zeroizing buffers. This reduces secret lifetime but does not guarantee removal of all copies from compiler temporaries, browser memory or external callers.

## Authenticated contexts

The canonical vault context is 19 bytes: big-endian u16 format version, one-byte purpose (1), and 16-byte vault UUID. Master envelope wrapping extends this context with four big-endian u32 values (KDF version, memory cost, time cost, parallelism) and the 16-byte salt.

The canonical resource context is 36 bytes: big-endian u16 format version, one-byte purpose, 16-byte vault UUID, one-byte resource type and 16-byte resource UUID. Purpose 2 identifies resource key wrapping; purpose 3 identifies resource content encryption.

Key wrapping prepends the corresponding ASCII domain (`resource-encryption:v1:master-key` or `resource-encryption:v1:resource-key`) and a zero separator to the supplied context. Resource content encryption uses its canonical content context directly. AAD is authenticated, not encrypted. Generated identities are random UUIDv4; identity validation rejects nil UUIDs.

## Envelopes and operations

`MasterKeyEnvelope` contains version, identity, cipher, KDF metadata and wrapped key. `ResourceEnvelope` contains version, identity, cipher, wrapped key and encrypted content. Binary fields are canonical padded Base64. Both envelope types reject unknown fields and validate supported versions, algorithms, lengths and bounded JSON input. Structural validation is not cryptographic authentication.

- `MasterKeyEnvelope::create` generates a salt, derives the KEK and wraps the supplied master key.
- `MasterKeyEnvelope::unlock` checks the expected vault identity, derives the KEK and authenticates the wrapped key.
- `ResourceEnvelope::create` generates a fresh resource key, wraps it and encrypts the content.
- `ResourceEnvelope::decrypt` checks the expected resource identity, unwraps the resource key and authenticates content.
- `ResourceEnvelope::update` authenticates the previous content, drops its zeroizing plaintext buffer, then creates a replacement envelope with the same identity and a fresh resource key and nonces. This does not implement a revision counter or rollback protection.
- `backup::export_backup` serializes the master key envelope only; resource ciphertext is not included.
- `backup::import_backup` parses and authenticates the envelope using its embedded identity. The caller must approve the imported vault identity.
- `backup::change_passphrase` authenticates the current passphrase and rewraps the same master key with a fresh salt and nonce. Old backups remain usable with their original passphrases.

## Testing

From the workspace root:

```sh
cargo test -p crypto_core --locked
cargo check -p crypto_core --locked --target wasm32-unknown-unknown
```

The 128 native unit tests passed during both the v0.1.0 release regression and the v0.1.1 development regression. The WASM target uses getrandom with the wasm_js feature; browser execution is exercised through the higher-level runtime tests.

## Security boundaries

The crate provides cryptographic building blocks, not an independently audited security product. It does not provide authorization, resource revision coordination, rollback protection, secure frontend delivery, protection against a compromised runtime, or application-level plaintext handling. Public envelope metadata and approximate content size are visible. Losing the passphrase and all usable recovery material can make resources unrecoverable.

See the [workspace README](../../README.md) and [development commands](../../commands.md) for integration and build information.
