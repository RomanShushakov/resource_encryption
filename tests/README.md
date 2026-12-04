# Resource Encryption Verification

## Coverage and status

Latest reported local verification as of 2026-12-03: 304 native Rust tests passed at Phase 3A.7 (128 core, 98 storage, 78 WASM runtime). The current WASM storage suite passed 147 tests in 20.39 s, with no failures or ignored tests. Its inventory includes 65 connection-related tests, 24 record codec tests, 17 transaction tests and 41 vault storage integration tests. The previous 143-test suite passed in both Window and dedicated Worker configurations. The current inventory totals 451 distinct Rust tests; a fresh final regression in both modes is pending.

Phase 2 verification on 2026-12-02 passed 34 worker protocol tests, direct WASM browser tests and all eight worker suites. Results and measurements below are reported local executions, not independently reproduced during documentation preparation.

| Suite | Coverage |
|---|---|
| crypto_core | Known-answer tests, key hierarchy, authenticated context, tampering, bounds, backup and recovery |
| crypto_storage (native) | Storage errors, schema, typed records and revision validation |
| crypto_storage (WASM) | IndexedDB lifecycle, schema compatibility, record codec, transactional CRUD, concurrency, generation protection, rollback and corrupted-record isolation |
| crypto_wasm | Vault state transitions, bindings and resource operations |
| worker/protocol.test.mjs | Request, response, argument and operation result validation |
| browser/index.html | Direct WASM smoke, security, lifecycle, backup and performance |
| worker/index.html | Raw worker initialization, transfer and lifecycle |
| worker/client.html | Async API, correlation and caller ownership |
| worker/lifecycle.html | Vault and resource operations, wrong identities, tampering and locked state |
| worker/backup.html | Backup restoration, passphrase changes and old backup compatibility |
| worker/buffers.html | Snapshots, partial views, detached/shared inputs, transfers and size benchmarks |
| worker/responsiveness.html | Timer/frame scheduling, request and byte limits, reservation cleanup |
| worker/termination.html | Real worker termination, simulated timeouts and malformed result handling |
| worker/recovery.html | Recreation, three repeated cycles, interrupted update and passphrase revision recovery |

Run commands are in [commands.md](../commands.md). All test data is synthetic. The test server uses cross-origin isolation to enable shared-buffer rejection testing.

## Performance observations

Native Rust release test durations from Phase 1 (approximate, not isolated benchmarks): Argon2id 250 ms, master envelope lifecycle 490 ms, vault restoration 460 ms, passphrase change 800 ms, 16 MiB resource lifecycle 240 ms.

Browser envelope pipeline medians (five iterations per size, milliseconds):

| Plaintext | Direct encrypt | Direct decrypt | Direct update | Worker encrypt | Worker decrypt | Worker update |
|---|---:|---:|---:|---:|---:|---:|
| 1 KiB | 0.10 | 0.10 | 0.20 | 0.29 | 0.28 | 0.34 |
| 100 KiB | 5.90 | 6.40 | 12.20 | 7.38 | 7.53 | 13.70 |
| 1 MiB | 59.60 | 63.90 | 124.50 | 63.89 | 67.31 | 130.45 |
| 5 MiB | 298.50 | 326.40 | 628.10 | 317.46 | 334.27 | 642.73 |
| 10 MiB | 607.30 | 652.70 | 1263.50 | 634.96 | 698.00 | 1287.83 |
| 16 MiB | 957.40 | 1049.80 | 2359.30 | 1041.39 | 1677.57 | 2702.00 |

A 16 MiB resource produced a 22,369,997-byte ASCII JSON envelope (about 33.34% overhead). Direct WASM memory capacity reached approximately 169.31 MiB after maximum-size operations and did not shrink after lock/free. Linear memory capacity is not live allocation size or proof of a leak. Large-file streaming remains out of scope.

## Responsiveness run

Visible, cross-origin isolated browser tab; single observations, with 10 ms timer monitoring and animation frame callbacks. Frame cadence suggests approximately 120 Hz. The monitoring window includes a short post-operation observation period.

| Operation | Latency (ms) | Synchronous submission (ms) | Max timer delay (ms) | P95 frame interval (ms) |
|---|---:|---:|---:|---:|
| Idle | 1000.78 | 0.03 | 1.67 | 8.71 |
| Create | 195.34 | 0.45 | 1.16 | 8.43 |
| Unlock | 162.95 | 0.10 | 1.03 | 8.40 |
| 16 MiB encrypt | 301.60 | 2.18 | 1.48 | 8.49 |
| 16 MiB decrypt | 346.42 | 0.26 | 1.34 | 8.41 |
| 16 MiB update | 651.38 | 3.05 | 1.67 | 8.43 |

No meaningful degradation in frame scheduling was observed relative to idle in this run. These single observations are not directly comparable with the earlier medians and do not establish a performance improvement caused by client changes.

Admission tests rejected the 33rd request before and after initialization, rejected the fourth simultaneous 16 MiB encryption request (including string overhead), restored capacity and verified continued operation after 40 worker-side failures and 40 detached-buffer rejections.

## Termination and recovery

All seven termination groups passed (750.35 ms total). Promise settlement after explicit termination: 0.28 ms for outstanding Argon2id creation and 0.14 ms for outstanding resource encryption. Simulated operation timeout configured at 100 ms settled in 110.47 ms. Timeout and malformed-result tests used a controlled Worker test double; explicit termination used real workers.

All four recovery groups passed (2853.76 ms total). Recovery unlock took 149.52 ms. Chat, note and binary file recovery, three recreation cycles, interrupted update recovery and updated passphrase recovery succeeded. Envelopes were preserved in application memory, not IndexedDB.

## Limitations

- Measurements are machine/browser-specific and not formal controlled benchmarks.
- Animation callbacks measure scheduling, not actual paint or full application responsiveness.
- Timing-based interruption tests establish outstanding operations, not the exact worker instruction at termination.
- Promise settlement and memory capacity measurements do not prove physical erasure.
- Worker output transfer is implemented and received bytes verified; sender detachment is not directly observed by the tests.
- Shared-buffer rejection is tested at the client boundary; raw worker shared-buffer rejection is not independently exercised.
- Integrated vault reload recovery, simultaneous access across distinct tabs or workers, physical storage failure and browser crash recovery, backend authorization, inference plaintext paths and independent security audit remain pending. IndexedDB transaction completion and rollback are verified independently of the worker runtime.
