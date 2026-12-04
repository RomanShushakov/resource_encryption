# Resource Encryption Verification

## Baseline and status

This document records the reported local verification of resource-encryption
0.1.0, with source baseline b2e5d2b and subsequent OWUI development-mode
initialization. Results are historical local executions, not a fresh regression
performed during documentation preparation. All test data is synthetic.

## Automated regression

| Component | Native | WASM-specific |
|---|---:|---:|
| crypto_core | 128 | - |
| crypto_storage | 98 | 147 |
| crypto_wasm | 72 | 57 |
| Total | 298 | 204 |

The reported regression passed 502 Rust tests and 43 JavaScript protocol tests
(545 total). Formatting, native and WASM checks, Clippy, release compilation
and JavaScript syntax checks also passed. Browser integration checks and
TypeScript compilation are separate and are not included in this total.

The final automated WASM regression used a dedicated Worker. Earlier storage
revisions were tested in Window and Worker contexts; this does not establish
full Window-context coverage for the final revision.

## Browser integration suites

| Entry point | Coverage | Reported checks |
|---|---|---:|
| browser/index.html | Direct persistent WASM lifecycle, resources, recovery and performance | 5 groups |
| worker/index.html | Configuration, FIFO, transfers, admission and fatal protocol errors | 13 |
| worker/client.html | Async API, correlation, ownership and lifecycle | 17 |
| worker/lifecycle.html | Vault/resource lifecycle, identity binding and tampering | 44 |
| worker/backup.html | Restoration, passphrase changes and revisions | 32 |
| worker/buffers.html | Snapshots, shared/detached buffers, transfer and size limits | 22 |
| worker/responsiveness.html | Timer/frame scheduling and admission cleanup | 17 |
| worker/termination.html | Termination, timeout and malformed responses | 28 |
| worker/recovery.html | Worker recreation and persistent recovery | 22 |
| worker/concurrency.html | Shared access, conflicts, installation and recovery | 154 |
| sdk/index.html | Packaged SDK public exports and persistent lifecycle | 14 |

Counts describe reported checks or groups, not necessarily individual assertions.
All listed suites passed in the reported local runs. See [commands.md](../commands.md)
for build and execution commands. Build the browser WASM artifact before running
source-level browser suites and assemble the npm runtime before the SDK suite.
The local server binds to loopback port 8765 and enables cross-origin isolation
for shared-buffer rejection testing. Keep benchmark tabs visible and hard reload
if cached JavaScript is stale.

## Persistent concurrency

The final concurrency run reported 154 passing checks across 16 groups in
approximately 11.66 seconds.

| Area | Checks |
|---|---:|
| Shared access and account isolation | 27 |
| Stale state and passphrase changes | 49 |
| Concurrent installation and restoration | 44 |
| Persistent failures and recovery | 34 |

Coverage includes independent workers, account isolation, stale locked and
unlocked configurations, stale backup export, concurrent passphrase changes,
concurrent creation and restoration, mixed installation races, external record
removal/replacement, storage invalidation and interrupted persistent writes.
Generation identifiers prevent stale installations from matching a restored
record merely because its revision and vault identity match.

The mixed create/restore race observed restoration winning; both possible
outcomes were not independently demonstrated. Interruption tests observed an
empty record after interrupted creation/restoration and the original revision
after interrupted passphrase change. They do not prove cancellation after a
write has been submitted or after commit. Reload committed state after an
ambiguous interruption.

## Performance observations

Reported persistent-vault release-build medians in milliseconds (five
iterations per size, 30 iterations per pipeline). These replace the earlier
nonpersistent pipeline measurements as the current reference.

| Plaintext | Direct encrypt | Direct decrypt | Direct update | Worker encrypt | Worker decrypt | Worker update |
|---|---:|---:|---:|---:|---:|---:|
| 1 KiB | 0.35 | 0.38 | 0.53 | 0.43 | 0.56 | 0.65 |
| 100 KiB | 2.83 | 3.50 | 4.91 | 2.75 | 2.72 | 5.20 |
| 1 MiB | 18.38 | 26.79 | 42.96 | 19.33 | 20.74 | 39.41 |
| 5 MiB | 81.23 | 128.59 | 209.97 | 86.19 | 92.85 | 177.79 |
| 10 MiB | 166.84 | 260.19 | 423.60 | 177.70 | 192.42 | 363.87 |
| 16 MiB | 269.01 | 419.79 | 678.40 | 285.02 | 314.23 | 581.51 |

| Plaintext | Envelope bytes | Overhead |
|---|---:|---:|
| 1 KiB | 1741 | 70.02% |
| 100 KiB | 136909 | 33.70% |
| 1 MiB | 1398477 | 33.37% |
| 5 MiB | 6990881 | 33.34% |
| 10 MiB | 13981389 | 33.34% |
| 16 MiB | 22369997 | 33.34% |

Direct WASM initialization took 5.13 ms, creation 164.86 ms and unlock
158.76 ms in the reported run. WASM linear memory capacity reached 169.31 MiB
after maximum-size operations and did not shrink after lock/free. Capacity is
not live allocation size or proof of a leak. Worker termination allows browser
resource reclamation but does not prove physical erasure.

## Responsiveness

Reported single observations in a visible, cross-origin isolated browser tab,
with timer monitoring and animation frame callbacks. Values are milliseconds.

| Operation | Latency | Synchronous submission | Max timer delay | P95 frame interval |
|---|---:|---:|---:|---:|
| Idle | 1000.66 | 0.02 | 7.90 | 8.82 |
| Create | 203.20 | 0.28 | 1.64 | 8.43 |
| Unlock | 211.97 | 0.16 | 1.72 | 8.39 |
| 16 MiB encrypt | 316.38 | 3.26 | 1.06 | 8.41 |
| 16 MiB decrypt | 325.05 | 0.23 | 1.84 | 8.45 |
| 16 MiB update | 621.36 | 2.50 | 6.92 | 8.45 |

The observed scheduling remained responsive during these operations. These
measurements do not establish actual paint latency or application-wide
responsiveness. Admission checks cover the 32-request and estimated 64 MiB
input budgets, including reservation cleanup. The input budget is not a total
runtime memory limit.

## Termination and recovery

The termination suite reported 28 checks in 1.09 seconds; recovery reported
22 checks in 2.94 seconds. Explicit termination settled outstanding creation
and resource operations in approximately 0.30 and 0.17 ms respectively. A
simulated operation timeout settled in 115.84 ms. Timeout and malformed-result
cases use a controlled Worker test double; explicit termination uses real workers.
Recovery unlock took 136.56 ms. Recovery covers repeated Worker recreation,
chat/note/file round trips, interrupted operations and changed passphrases.
Resource envelopes remain application-owned; IndexedDB persists the master
envelope and vault metadata only.

## SDK and release verification

- Public npm package: resource-encryption@0.1.0.
- Packaged SDK smoke: 14 checks passed.
- TypeScript 5.9.3 strict consumer compilation passed, including 24 negative
  cases. TypeScript 5.7.3 did not satisfy the shared-buffer negative test.
- Package assembly produced 13 files; repeated assembly with unchanged inputs
  produced identical runtime hashes and byte-identical npm archives.
- Published archive SHA-1: `98e75d58b94b8139880fa347db8a34cbdfda9638`.
- Locally verified archive SHA-256:
  `4048c3ec1075589e214ab972809782e4fce3a37f3247dd0c744b380b18fc7164`.

Repeatability with cached compilation is not clean-machine reproducibility.
The hashes refer to the original release, not archives rebuilt after README
changes. Independent retrieval and comparison of the registry archive is not
established by these results.

## OWUI integration status

The published SDK was installed in Open WebUI 0.13.5 using Node.js 22.23.5,
Vite 5.4.21 and SvelteKit 2.70.3. Development-mode client creation, Worker/WASM
initialization, version queries and empty persistent vault initialization
succeeded after excluding resource-encryption from Vite dependency optimization.
Full vault/resource lifecycle tests, persistence/recovery inside OWUI and
production bundling remain pending. No actual encrypted OWUI resource storage
or inference integration is claimed.

## Limitations

- No independent cryptographic or application security audit has been completed.
- Performance results are machine/browser-specific, not controlled comparative
  benchmarks or guarantees for other environments.
- Timing-based interruption tests do not identify the exact instruction or
  transaction phase at termination; physical storage failure and browser crash
  recovery are not established.
- Buffer cleanup and promise settlement do not prove complete physical erasure.
- Output transfer is implemented and received bytes are verified; sender
  detachment is not directly observed by tests.
- Cooperative stale-state detection is not malicious rollback protection or
  atomic revocation across browser contexts.
- Application authorization, resource revision control, plaintext inference
  paths, logging, caching and backend persistence require separate integration
  verification.
- Large-file streaming beyond the 16 MiB resource limit is out of scope.
