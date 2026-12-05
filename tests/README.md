# Resource Encryption Verification

## Baseline and status

This document records ongoing 0.1.2 release preparation, the local regression and publication verification of the resource-encryption
0.1.1 release, completed on 2026-12-04, and historical verification of 0.1.0
(source baseline b2e5d2b). Historical performance measurements and published
archive hashes are retained separately. All test data is synthetic.

## Automated regression

The following baseline describes the completed 0.1.1 release. See the 0.1.2 release preparation section for current results.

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
| worker/state_notifications.html | Runtime subscriptions, failure, termination and reentrancy | 38 |
| sdk/index.html | Packaged SDK public exports, runtime notifications and persistent lifecycle | 22 |

Counts describe reported checks or groups, not necessarily individual assertions.
All 11 source-level browser suites and the separate packaged SDK suite passed
in the 0.1.1 development regression. See [commands.md](../commands.md)
for build and execution commands. Build the browser WASM artifact before running
source-level browser suites and assemble the npm runtime before the SDK suite.
The local server binds to loopback port 8765 and enables cross-origin isolation
for shared-buffer rejection testing. Keep benchmark tabs visible and hard reload
if cached JavaScript is stale.

## Client runtime state notifications

The new state notification suite passed 38 checks, using real dedicated
Workers and controlled Worker test doubles.

| Area | Checks |
|---|---:|
| Subscription | 6 |
| Unsubscription | 6 |
| Termination | 4 |
| Runtime failure | 7 |
| Recoverable operation error | 1 |
| Reentrancy | 8 |
| Synchronous listener exception isolation | 6 |
| Total | 38 |

Coverage includes immediate synchronous state delivery, independent registrations,
late subscriptions, idempotent unsubscription, initialization and operation
timeouts, invalid responses, terminal cleanup and suppression of obsolete
notifications during reentrant transitions. Recoverable vault errors and vault
state changes do not themselves change the client runtime state.

The suite does not establish detection of every silent Worker failure, physical
memory reclamation or handling of rejected promises from asynchronous listeners.
Listeners must be synchronous. The 38 checks are part of the browser integration
suites, not additional automated regression tests.

## Persistent concurrency

The historical 0.1.0 concurrency run reported 154 passing checks across 16 groups in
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

Historical 0.1.0 persistent-vault release-build medians in milliseconds (five
iterations per size, 30 iterations per pipeline). These are retained as a reference, not new 0.1.1 measurements.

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

Historical 0.1.0 single observations in a visible, cross-origin isolated browser tab,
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

In the historical 0.1.0 measurements, the termination suite reported 28 checks in 1.09 seconds; recovery reported
22 checks in 2.94 seconds. Explicit termination settled outstanding creation
and resource operations in approximately 0.30 and 0.17 ms respectively. A
simulated operation timeout settled in 115.84 ms. Timeout and malformed-result
cases use a controlled Worker test double; explicit termination uses real workers.
Recovery unlock took 136.56 ms. Recovery covers repeated Worker recreation,
chat/note/file round trips, interrupted operations and changed passphrases.
Resource envelopes remain application-owned; IndexedDB persists the master
envelope and vault metadata only.

## SDK and release verification

### 0.1.2 release preparation

The version increment and packaged smoke tests are committed at `c4493d2`.
The final release source commit will be recorded after release preparation.

| Verification | Expected | Confirmed result |
|---|---:|---|
| Native Rust | 298 | Pending final confirmation |
| WASM storage | 147 | Pending final confirmation |
| WASM runtime | 61 | Pending final confirmation |
| JavaScript protocol | 43 | Pending final confirmation |
| Automated regression total | 549 | Pending final confirmation |
| Source-level browser suites | 11 | 11/11 passed |
| Packaged SDK smoke checks | 28 | 28/28 passed |
| TypeScript negative cases | 34 | Pending final strict compilation confirmation |
| Public exports | 11 | 11/11 verified |
| Archive files | 13 | 13 in package dry run |

Local vault removal adds four persistent WASM tests covering successful
removal, unavailable states, stale records and restoration of existing
resources. The Worker backup suite additionally covers persistent removal,
restoration and independent replacement vaults. The packaged SDK adds six
checks for method availability, removal, persistence, backup restoration,
resource recovery and unchanged runtime notifications.

The assembled 0.1.2 SDK reported library version 0.1.2 and format 1. Its
28 smoke checks passed in 732.18 ms in one local run, not a benchmark.
The provisional package dry run reported 187.2 kB compressed and 805.0 kB
unpacked. Final hashes and archive sizes will be recorded after assembly
and isolated consumer verification. Publication has not yet been verified.

### 0.1.1 release preparation

- Complete automated regression: 545 tests passed (298 native, 204 WASM,
  43 JavaScript protocol).
- All 11 source-level browser suites passed, including 38 notification checks.
- Packaged SDK smoke: 22 checks passed after fresh runtime assembly.
- TypeScript 5.9.3 strict compilation passed, including 32 negative cases.
- JavaScript syntax: 16 source/test files and five packaged files passed.
- All seven generated runtime comparisons passed, with the expected Worker
  WASM import path normalization.
- Package assembly verified 11 public runtime exports and 13 archive files.
- Rust implementation, locked dependencies and protocol remain unchanged.

The regression above was performed before the version increment, using a development archive labeled 0.1.0. That archive must not be published. The final 0.1.1 runtime and archive were subsequently regenerated and verified.

#### Final 0.1.1 release candidate

| Property | Result |
|---|---|
| Archive | resource-encryption-0.1.1.tgz |
| Compressed size | 182.9 kB |
| Unpacked size | 778.9 kB |
| Archive files | 13 |
| Runtime dependencies | 0 |
| Public runtime exports | 11 |
| Runtime comparisons and repeated checksums | 7/7 |
| Archive-to-package file comparisons | 13/13 |
| Repeated archive assembly | Byte-identical |
| Installed package integrity | 13/13 files matched |
| Installed runtime checksums | 7/7 |
| Installed TypeScript contract | Strict compilation; 32 negative cases |
| Installed browser smoke checks | 22/22 |
| Observed smoke execution time | 532.10 ms |
| Reported library / envelope format | 0.1.1 / 1 |
| Rust / Cargo | 1.100.1 / 1.100.1 |
| wasm-bindgen | 0.2.130 |
| Node.js / npm | 26.13.0 / 11.20.0 |
| TypeScript | 5.9.3 |

- SHA-1: `185f70dff97d9761153c9c4ff60a021b39920196`.
- SHA-256: `174b12754b90bde66202f9516553202a28b1abc6a056d68c4700ebec6ce016cf`.

The archive was installed outside the source repository with installation
scripts disabled. Node resolved the installed public entry point, and the
browser loaded the client, Worker and WASM from the installed package on
loopback port 8766. The smoke suite reported successful lifecycle notifications,
vault operations, resource round trips, backup export, replacement Worker
recovery and database cleanup. The observed execution time is not a benchmark
or guarantee. Repeatability used the same environment and existing
Cargo cache, not independent clean compilation.

#### Published 0.1.1 release

- Published: 2026-12-04T22:04:09.881Z (UTC).
- Package source commit: `d12e106d4ce1332ad3d7fead4d72f588e54aa70b`.
- Registry: https://registry.npmjs.org/; latest tag: 0.1.1 at verification.
- Published archive: https://registry.npmjs.org/resource-encryption/-/resource-encryption-0.1.1.tgz
- Registry unpacked size: 778938 bytes; 13 files.
- SHA-1 and SHA-256 matched the final release candidate above.
- npm SHA-512 integrity:
  `sha512-RSK1q7sxMxhbMO0CZblNg4HYVWnYcLpNbW5C1odKAX/7YduLiI/TxzI7rfup9KpUdLvRIUkveE12P6JK8t34oQ==`.
- Direct registry download and binary comparison passed: byte-identical archives.
- Isolated public registry installation added one package, with no runtime
  dependencies; all 11 public exports, subscribeState and installed module
  resolution were verified.

The browser and TypeScript suites were run against the identical local archive,
not repeated after registry installation. Registry signatures were not
independently verified.

### Historical 0.1.0 release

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
The subsequent OWUI adapter development has not yet integrated the 0.1.1
lifecycle API. Full browser vault/resource lifecycle tests, persistence/recovery
inside OWUI and production bundling remain pending. No actual encrypted OWUI resource storage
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
