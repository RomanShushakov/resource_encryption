import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";

import {
  ClientEvent,
  ErrorCode,
  validateConfiguration,
  MAX_RESOURCE_CONTENT_SIZE,
  createReadyEvent,
  createSuccessResponse
} from "../../browser/protocol.js";


const output = document.getElementById("output");
const button = document.getElementById("run");

const encoder = new TextEncoder();


function createConfiguration() {
  return {
    accountId: "test-account",
    databaseName: `resource_encryption_test_${crypto.randomUUID()}`
  };
}


async function deleteDatabase(databaseName) {
  await withDeadline(new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(databaseName);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  }));
}


function log(message) {
  output.textContent += `${message}\n`;
}


function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}


function delay(milliseconds) {
  return new Promise(
    resolve => setTimeout(resolve, milliseconds)
  );
}


async function withBytes(value, operation) {
  const bytes = encoder.encode(value);

  try {
    return await operation(bytes);
  } finally {
    bytes.fill(0);
  }
}


async function expectError(label, code, operation) {
  try {
    await operation();
  } catch (error) {
    assert(
      error.code === code,
      `${label}: unexpected error code ${error.code}`
    );

    log(`[PASS] ${label}: ${error.code}`);

    return;
  }

  throw new Error(
    `${label}: expected operation failure`
  );
}


function assertRejectedResults(results, code) {
  for (const result of results) {
    assert(
      result.status === "rejected",
      "Expected rejected operation"
    );

    assert(
      result.reason.code === code,
      `Unexpected error: ${result.reason.code}`
    );
  }
}


/**
 * Prevent a broken lifecycle implementation from
 * leaving the test suite waiting indefinitely.
 */
async function withDeadline(
  promise,
  milliseconds = 10000
) {
  let timer;

  try {
    return await Promise.race([
      promise,

      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(
            new Error(
              "Test completion deadline exceeded"
            )
          ),
          milliseconds
        );
      })
    ]);

  } finally {
    clearTimeout(timer);
  }
}

async function runInitializationTerminationTests() {
  log("");
  log("INITIALIZATION TERMINATION TESTS");
  log("");

  const configuration = createConfiguration();
  const client = new ResourceEncryptionClient(configuration);

  try {
    const operations = [
      client.ready(),
      client.status(),
      client.formatVersion(),
      client.libraryVersion(),
      client.vaultId()
    ];

    const completion = Promise.allSettled(
      operations
    );

    client.terminate();

    const results = await withDeadline(
      completion
    );

    assertRejectedResults(
      results,
      ErrorCode.WORKER_TERMINATED
    );

    log("[PASS] All initialization requests rejected");

    assert(
      client.state === "terminated",
      "Unexpected terminal state"
    );

    log("[PASS] Client entered terminated state");

    await expectError(
      "Reject readiness after termination",
      ErrorCode.WORKER_TERMINATED,
      () => client.ready()
    );

    await expectError(
      "Reject operation after termination",
      ErrorCode.WORKER_TERMINATED,
      () => client.status()
    );

    client.terminate();
    client.terminate();

    assert(
      client.state === "terminated",
      "Repeated termination changed state"
    );

    log("[PASS] Repeated termination is safe");

    log("");
    log("ALL INITIALIZATION TERMINATION TESTS PASSED");

  } finally {
    client.terminate();
    await deleteDatabase(configuration.databaseName);
  }
}

async function runIdleTerminationTests() {
  log("");
  log("IDLE WORKER TERMINATION TESTS");
  log("");

  const configuration = createConfiguration();
  const client = new ResourceEncryptionClient(configuration);

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      "idle-termination-passphrase",
      bytes => client.create(bytes)
    );

    assert(
      await client.status() === "unlocked",
      "Expected unlocked vault"
    );

    client.terminate();

    assert(
      client.state === "terminated",
      "Unexpected terminal state"
    );

    log("[PASS] Unlocked idle worker terminated");

    await expectError(
      "Reject status after termination",
      ErrorCode.WORKER_TERMINATED,
      () => client.status()
    );

    await expectError(
      "Reject backup export after termination",
      ErrorCode.WORKER_TERMINATED,
      () => client.exportBackup()
    );

    await expectError(
      "Reject lock after termination",
      ErrorCode.WORKER_TERMINATED,
      () => client.lock()
    );

    log("");
    log("ALL IDLE TERMINATION TESTS PASSED");

  } finally {
    client.terminate();
    await deleteDatabase(configuration.databaseName);
  }
}

async function runArgon2TerminationTests() {
  log("");
  log("ARGON2ID TERMINATION TESTS");
  log("");

  const configuration = createConfiguration();
  const client = new ResourceEncryptionClient(configuration);

  const passphrase = encoder.encode(
    "argon2-termination-passphrase"
  );

  try {
    await client.ready();
    await client.initialize();

    let settled = false;

    const creation = client.create(passphrase);

    creation.then(
      () => { settled = true; },
      () => { settled = true; }
    );

    const operations = [
      creation,
      client.status(),
      client.vaultId(),
      client.exportBackup()
    ];

    const completion = Promise.allSettled(
      operations
    );

    // Give the worker an opportunity to start
    // the expensive key derivation operation.
    await delay(20);

    assert(
      !settled,
      "Vault creation completed before termination"
    );

    const started = performance.now();

    client.terminate();

    const results = await withDeadline(
      completion
    );

    const elapsed = performance.now() - started;

    assertRejectedResults(
      results,
      ErrorCode.WORKER_TERMINATED
    );

    log("[PASS] Outstanding vault creation rejected");
    log("[PASS] All queued operations rejected");

    log(
      `Termination settlement latency: ${elapsed.toFixed(2)
      } ms`
    );

    assert(
      client.state === "terminated",
      "Unexpected terminal state"
    );

    log("[PASS] Client entered terminated state");

    log("");
    log("ALL ARGON2ID TERMINATION TESTS PASSED");

  } finally {
    passphrase.fill(0);
    client.terminate();
    await deleteDatabase(configuration.databaseName);
  }
}

async function runResourceTerminationTests() {
  log("");
  log("RESOURCE TERMINATION TESTS");
  log("");

  const configuration = createConfiguration();
  const client = new ResourceEncryptionClient(configuration);

  const data = new Uint8Array(
    MAX_RESOURCE_CONTENT_SIZE
  );

  data.fill(42);

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      "resource-termination-passphrase",
      bytes => client.create(bytes)
    );

    let settled = false;

    const encryption = client.encryptResource(
      "file",
      data
    );

    encryption.then(
      () => { settled = true; },
      () => { settled = true; }
    );

    const operations = [
      encryption,

      client.encryptResource(
        "file",
        data
      ),

      client.status(),
      client.lock()
    ];

    const completion = Promise.allSettled(
      operations
    );

    await delay(20);

    assert(
      !settled,
      "Encryption completed before termination"
    );

    const started = performance.now();

    client.terminate();

    const results = await withDeadline(
      completion
    );

    const elapsed = performance.now() - started;

    assertRejectedResults(
      results,
      ErrorCode.WORKER_TERMINATED
    );

    log("[PASS] Outstanding resource encryption rejected");
    log("[PASS] All queued operations rejected");

    log(
      `Termination settlement latency: ${elapsed.toFixed(2)
      } ms`
    );

    assert(
      data.byteLength ===
      MAX_RESOURCE_CONTENT_SIZE,
      "Caller-owned buffer detached"
    );

    assert(
      data.every(value => value === 42),
      "Caller-owned buffer modified"
    );

    log("[PASS] Caller-owned resource buffer preserved");

    await expectError(
      "Reject encryption after termination",
      ErrorCode.WORKER_TERMINATED,
      () => client.encryptResource(
        "file",
        data
      )
    );

    log("");
    log("ALL RESOURCE TERMINATION TESTS PASSED");

  } finally {
    data.fill(0);
    client.terminate();
    await deleteDatabase(configuration.databaseName);
  }
}

/**
 * Minimal Worker-compatible test double.
 *
 * Used exclusively for deterministic client
 * lifecycle and protocol failure tests.
 */
class TestWorker extends EventTarget {
  static mode = "silent";

  static instances = [];

  terminated = false;

  constructor() {
    super();

    this.mode = TestWorker.mode;

    TestWorker.instances.push(this);


  }


  emit(response) {
    if (this.terminated) {
      return;
    }

    this.dispatchEvent(
      new MessageEvent("message", {
        data: response
      })
    );
  }


  postMessage(request, transfers = []) {
    if (this.terminated) {
      throw new Error("Worker terminated");
    }

    // Simulate structured cloning and ownership
    // transfer performed by a real Worker.
    const received = structuredClone(
      request,
      {
        transfer: transfers
      }
    );

    if (received.event === ClientEvent.CONFIGURE) {
      validateConfiguration(received);

      if (this.mode !== "silent") {
        queueMicrotask(() => this.emit(createReadyEvent()));
      }

      return;
    }

    // No real cryptographic processing occurs.
    for (const argument of received.args) {
      if (argument instanceof Uint8Array) {
        argument.fill(0);
      }
    }

    if (this.mode === "invalid-result") {
      queueMicrotask(() => {
        this.emit(
          createSuccessResponse(
            received.id,
            12345
          )
        );
      });
    }

    // In non-responsive mode, deliberately
    // do not send an operation response.
  }


  terminate() {
    this.terminated = true;
  }
}


/**
 * Temporarily substitute the browser Worker
 * constructor for one isolated test.
 */
async function withTestWorker(mode, operation) {
  const originalWorker = globalThis.Worker;

  TestWorker.mode = mode;
  TestWorker.instances = [];

  try {
    globalThis.Worker = TestWorker;

    return await operation();

  } finally {
    globalThis.Worker = originalWorker;

    for (const worker of TestWorker.instances) {
      worker.terminate();
    }

    TestWorker.instances = [];
  }
}

async function runInitializationTimeoutTests() {
  log("");
  log("INITIALIZATION TIMEOUT TESTS");
  log("");

  await withTestWorker("silent", async () => {
    const client = new ResourceEncryptionClient({
      ...createConfiguration(),
      initializationTimeout: 100
    });

    try {
      const operations = [
        client.ready(),
        client.status(),
        client.formatVersion()
      ];

      const results = await withDeadline(
        Promise.allSettled(operations)
      );

      assertRejectedResults(
        results,
        ErrorCode.INITIALIZATION_FAILED
      );

      log("[PASS] All initialization requests rejected");

      assert(
        client.state === "failed",
        "Expected failed client state"
      );

      assert(
        TestWorker.instances[0].terminated,
        "Timed-out worker was not terminated"
      );

      log("[PASS] Initialization timeout terminated worker");

      await expectError(
        "Reject operation after initialization failure",
        ErrorCode.INITIALIZATION_FAILED,
        () => client.status()
      );

      client.terminate();

      assert(
        client.state === "failed",
        "Termination replaced original failure state"
      );

      log("[PASS] Original failure state preserved");

    } finally {
      client.terminate();
    }
  });

  log("");
  log("ALL INITIALIZATION TIMEOUT TESTS PASSED");
}

async function runOperationTimeoutTests() {
  log("");
  log("OPERATION TIMEOUT TESTS");
  log("");

  await withTestWorker("non-responsive", async () => {
    const client = new ResourceEncryptionClient({
      ...createConfiguration(),
      operationTimeout: 100
    });

    try {
      await client.ready();

      const operations = [
        client.status(),
        client.formatVersion(),
        client.vaultId()
      ];

      const started = performance.now();

      const results = await withDeadline(
        Promise.allSettled(operations)
      );

      const elapsed =
        performance.now() - started;

      assertRejectedResults(
        results,
        ErrorCode.WORKER_FAILED
      );

      log("[PASS] All outstanding operations rejected");

      log(
        `Timeout settlement latency: ${elapsed.toFixed(2)
        } ms`
      );

      assert(
        client.state === "failed",
        "Expected failed client state"
      );

      assert(
        TestWorker.instances[0].terminated,
        "Timed-out worker was not terminated"
      );

      log("[PASS] Operation timeout terminated worker");

      await expectError(
        "Reject operation after timeout",
        ErrorCode.WORKER_FAILED,
        () => client.status()
      );

      await expectError(
        "Reject readiness after timeout",
        ErrorCode.WORKER_FAILED,
        () => client.ready()
      );

    } finally {
      client.terminate();
    }
  });

  log("");
  log("ALL OPERATION TIMEOUT TESTS PASSED");
}

async function runInvalidResponseTests() {
  log("");
  log("INVALID WORKER RESPONSE TESTS");
  log("");

  await withTestWorker("invalid-result", async () => {
    const client = new ResourceEncryptionClient(createConfiguration());

    try {
      await client.ready();

      const operations = [
        client.status(),
        client.vaultId(),
        client.libraryVersion()
      ];

      const results = await withDeadline(
        Promise.allSettled(operations)
      );

      assertRejectedResults(
        results,
        ErrorCode.INVALID_RESPONSE
      );

      log("[PASS] Invalid operation result rejected");
      log("[PASS] All outstanding operations rejected");

      assert(
        client.state === "failed",
        "Expected failed client state"
      );

      assert(
        TestWorker.instances[0].terminated,
        "Invalid response did not terminate worker"
      );

      log("[PASS] Invalid response terminated worker");

      await expectError(
        "Reject operation after protocol failure",
        ErrorCode.INVALID_RESPONSE,
        () => client.status()
      );

    } finally {
      client.terminate();
    }
  });

  log("");
  log("ALL INVALID WORKER RESPONSE TESTS PASSED");
}

async function runTests() {
  output.textContent = "";
  button.disabled = true;

  const started = performance.now();

  try {
    assert(
      document.visibilityState === "visible",
      "Keep the test page visible"
    );

    await runInitializationTerminationTests();

    await runIdleTerminationTests();

    await runArgon2TerminationTests();

    await runResourceTerminationTests();

    await runInitializationTimeoutTests();

    await runOperationTimeoutTests();

    await runInvalidResponseTests();

    log("");
    log("ALL WORKER TERMINATION AND TIMEOUT TESTS PASSED");

    log(
      `Total execution time: ${(performance.now() - started).toFixed(2)
      } ms`
    );

  } catch (error) {
    log(`[FAIL] ${error.message}`);

  } finally {
    button.disabled = false;
  }
}


button.addEventListener("click", runTests);
