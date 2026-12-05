# Security Model

## Scope and status

Resource Encryption is an experimental client-side encryption SDK. It has undergone functional regression testing, not an independent cryptographic or penetration-testing audit. Do not treat successful tests as certification for production or regulated workloads.

## Threat model

The intended protection is confidentiality and authenticated integrity of persisted resource content against a party with access to encrypted storage but without the relevant secret keys. This assumes trusted application code, browser, runtime and cryptographic dependencies, secure randomness and a sufficiently strong passphrase.

| Threat | Protection or limitation |
|---|---|
| Read-only access to resource ciphertext | Content protected by envelope encryption under the stated assumptions |
| Modified ciphertext or authenticated identity | Authentication or validation rejects invalid envelopes |
| Cross-resource substitution | Expected vault, type and resource identity are checked; application must supply the independently expected ID |
| Stolen encrypted master envelope | Offline passphrase guessing remains possible; Argon2id raises its cost |
| Cooperative stale writer | Transactional generation and revision checks detect stale mutations |
| Replay of an older valid envelope | Not prevented cryptographically |
| Malicious frontend, XSS, compromised browser or extension | Not protected |
| Access to unlocked client or plaintext application buffers | Not protected |
| Resource deletion or storage loss | Not prevented; backups and application retention required |
| Remote inference or tool execution | Plaintext processing is outside SDK protection |

Account IDs, resource IDs, types, timestamps, ciphertext sizes and access patterns are not guaranteed confidential. Account scoping is not authentication or authorization. A Worker is an execution boundary, not a security sandbox against malicious same-origin application code.

## Key handling

AES-256-GCM uses random 96-bit nonces and 128-bit authentication tags. Argon2id v0x13 derives a 32-byte key encryption key with a random 16-byte salt (default 64 MiB memory, time cost 3, parallelism 1). Random master and resource keys are independent of the passphrase. Each resource update generates a fresh resource key. Master key wrapping and resource operations bind canonical authenticated contexts.

Use a strong unique passphrase. The SDK cannot enforce entropy. The application must never log or persist the passphrase or plaintext keys. Secret Rust types and selected temporary buffers use zeroization, but JS strings, browser internals, allocator copies, WASM memory and abrupt termination prevent guarantees of complete erasure. Clear caller-owned byte arrays when no longer needed and avoid unnecessary plaintext copies.

Locking drops the runtime master key; closing also discards configuration. Neither clears application-owned plaintext. Other already-unlocked clients are not synchronously revoked. There is no enforced master key usage limit or master key rotation in this release.

## Persistence and recovery

IndexedDB holds an encrypted master envelope and metadata. Encrypted resource envelopes are stored separately by the application. Export and retain both kinds of data for recovery. A vault backup alone does not recover deleted resources. Loss of all usable master envelopes or their passphrases can make data permanently inaccessible.

Passphrase changes preserve the master key and vault identity. Older backups remain usable with their original passphrases and can recover resources encrypted under that master key. A passphrase change is not key revocation. Protect backup copies and verify restoration using synthetic data before relying on recovery procedures.

Local vault removal requires a locked vault but does not authenticate a passphrase. It deletes only the selected persistent record using transactional identity, generation and revision checks. It is not a resource deletion, key rotation, revocation or guaranteed physical erasure mechanism. Exported backups and other installations remain unaffected. A replacement vault has an independent master key and identity and cannot decrypt original resources. Applications must obtain explicit informed confirmation, invalidate resource access and clear owned plaintext before removal. Never remove a vault automatically after authentication failure. Loss of the last usable master envelope or its passphrase can permanently prevent recovery.

Generation and revision checks are cooperative concurrency controls, not authenticated freshness proofs. Record verification before resource operations is not atomic with external changes or application persistence. Dropping a future, terminating a Worker or encountering a timeout does not guarantee rollback. Reload committed state before retrying ambiguous mutations.

## Runtime lifecycle notifications

The client exposes synchronous runtime state notifications through subscribeState(listener). The states initializing, ready, failed and terminated describe the client runtime, not the persistent vault. A ready client may have an uninitialized or locked vault. Notifications report transitions detected by the SDK; they do not guarantee detection of silent Worker failures or external storage changes.

On failed or terminated, the client shuts down its Worker, rejects outstanding requests and removes registered subscriptions after terminal notification. Applications must invalidate resource access and discard application-owned plaintext on terminal transitions. A replacement client requires independent initialization and authorization. Recoverable vault errors can invalidate vault state without changing the client runtime state.

Listeners must be synchronous. Synchronous listener exceptions are isolated from the SDK, so a failed application callback must not be relied on to enforce access restrictions. Revalidate session identity, vault status and application authorization before using asynchronous results; discard obsolete plaintext results and clear owned byte arrays where possible. Notifications are not an authentication, authorization or key revocation mechanism.

## Application integration requirements

- Authenticate accounts and enforce resource ownership and authorization on the backend.
- Preserve expected resource identities independently of untrusted envelope contents, and implement application-level revision control.
- Serve trusted application and SDK assets over HTTPS; review dependency integrity, deployment permissions and frontend code delivery.
- Keep plaintext out of unintended persistence paths, logs, telemetry, caches, exports, search indexes and backups.
- Explicitly assess plaintext inference, MCP calls, temporary chat state, streaming and remote processing. TLS protects transport, not data from the processing service.
- Lock or terminate clients on appropriate session transitions; clear application plaintext and handle account changes explicitly.
- Handle storage errors, conflicts and runtime termination without silently replacing a vault or overwriting resources.
- Observe runtime transitions, invalidate obsolete access and unsubscribe when replacing or disposing of clients. Independently reconcile vault state after relevant operation failures.

## Known limitations and reporting

No multi-user key distribution, automatic multi-device synchronization, large-file streaming, cryptographic rollback protection or independent security audit is provided. The 16 MiB resource limit and bounded KDF parameters constrain individual operations, not total browser memory use or all denial-of-service risks.

Report suspected vulnerabilities privately to the repository maintainer through an established private contact channel. Do not include real passphrases, keys or confidential resource content in reports. No dedicated security contact or response SLA has been established in this document.
