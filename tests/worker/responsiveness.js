import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";

import {
  ErrorCode,
  MAX_RESOURCE_CONTENT_SIZE
} from "../../browser/protocol.js";


const output = document.getElementById("output");
const button = document.getElementById("run");

const heartbeat = document.getElementById("heartbeat");
const activity = document.getElementById("activity");

const encoder = new TextEncoder();


function deleteDatabase(databaseName) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(databaseName);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("Test database deletion blocked"));
  });
}


function log(message) {
  output.textContent += `${message}\n`;
}


function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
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


async function withBytes(value, operation) {
  const bytes = encoder.encode(value);

  try {
    return await operation(bytes);
  } finally {
    bytes.fill(0);
  }
}


function generateData(size) {
  const data = new Uint8Array(size);

  for (let offset = 0; offset < size; offset += 65536) {
    crypto.getRandomValues(
      data.subarray(
        offset,
        Math.min(offset + 65536, size)
      )
    );
  }

  return data;
}


function assertBytesEqual(actual, expected) {
  assert(
    actual instanceof Uint8Array,
    "Expected Uint8Array"
  );

  assert(
    actual.length === expected.length,
    "Binary length mismatch"
  );

  for (let i = 0; i < actual.length; i++) {
    if (actual[i] !== expected[i]) {
      throw new Error(
        `Binary mismatch at byte ${i}`
      );
    }
  }
}


function delay(milliseconds) {
  return new Promise(
    resolve => setTimeout(resolve, milliseconds)
  );
}

function startResponsivenessMonitor() {
  const interval = 10;

  const timerDelays = [];
  const frameIntervals = [];

  let ticks = 0;
  let frames = 0;

  let previousTick = performance.now();
  let previousFrame = performance.now();

  let animationId = null;
  let running = true;

  heartbeat.textContent = "0";
  activity.value = 0;

  const timerId = setInterval(() => {
    const now = performance.now();

    timerDelays.push(
      Math.max(
        0,
        now - previousTick - interval
      )
    );

    previousTick = now;

    ticks++;

    heartbeat.textContent = String(ticks);
    activity.value = ticks % 100;

  }, interval);

  function onFrame(now) {
    if (!running) {
      return;
    }

    frameIntervals.push(
      Math.max(0, now - previousFrame)
    );

    previousFrame = now;

    frames++;

    animationId = requestAnimationFrame(onFrame);
  }

  animationId = requestAnimationFrame(onFrame);

  return {
    stop() {
      running = false;

      clearInterval(timerId);

      if (animationId !== null) {
        cancelAnimationFrame(animationId);
      }

      return {
        ticks,
        frames,
        timerDelays,
        frameIntervals
      };
    }
  };
}


function percentile(values, fraction) {
  if (values.length === 0) {
    return 0;
  }

  const sorted = [...values].sort(
    (a, b) => a - b
  );

  const index = Math.max(
    0,
    Math.ceil(sorted.length * fraction) - 1
  );

  return sorted[index];
}


async function measureResponsiveness(
  label,
  operation
) {
  // Allow previous rendering work to complete.
  await delay(50);

  const monitor = startResponsivenessMonitor();

  const started = performance.now();

  let result;
  let elapsed;
  let synchronousTime;
  let metrics;

  try {
    const pending = operation();

    synchronousTime =
      performance.now() - started;

    result = await pending;

    elapsed = performance.now() - started;

    // Allow delayed timer callbacks to be observed.
    await delay(20);

  } finally {
    metrics = monitor.stop();
  }

  log("");
  log(label);

  log(
    `Operation latency: ${elapsed.toFixed(2)
    } ms`
  );

  log(
    `Synchronous submission: ${synchronousTime.toFixed(2)
    } ms`
  );

  log(`Timer callbacks: ${metrics.ticks}`);
  log(`Animation frames: ${metrics.frames}`);

  log(
    `Maximum timer delay: ${Math.max(
      0,
      ...metrics.timerDelays
    ).toFixed(2)
    } ms`
  );

  log(
    `P95 timer delay: ${percentile(
      metrics.timerDelays,
      0.95
    ).toFixed(2)
    } ms`
  );

  log(
    `Maximum frame interval: ${Math.max(
      0,
      ...metrics.frameIntervals
    ).toFixed(2)
    } ms`
  );

  log(
    `P95 frame interval: ${percentile(
      metrics.frameIntervals,
      0.95
    ).toFixed(2)
    } ms`
  );

  return result;
}

async function runResponsivenessTests() {
  log("");
  log("MAIN-THREAD RESPONSIVENESS TESTS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  try {
    await client.ready();
    await client.initialize();

    // Establish an idle scheduling baseline.
    await measureResponsiveness(
      "IDLE BASELINE",
      () => delay(1000)
    );

    await withBytes(
      "responsiveness-test-passphrase",
      bytes => measureResponsiveness(
        "ARGON2ID VAULT CREATION",
        () => client.create(bytes)
      )
    );

    await client.lock();

    await withBytes(
      "responsiveness-test-passphrase",
      bytes => measureResponsiveness(
        "ARGON2ID VAULT UNLOCK",
        () => client.unlock(bytes)
      )
    );

    const data = generateData(
      MAX_RESOURCE_CONTENT_SIZE
    );

    try {
      const envelope =
        await measureResponsiveness(
          "16 MiB RESOURCE ENCRYPTION",
          () => client.encryptResource(
            "file",
            data
          )
        );

      const resourceId = JSON.parse(
        envelope
      ).identity.resource_id;

      const decrypted =
        await measureResponsiveness(
          "16 MiB RESOURCE DECRYPTION",
          () => client.decryptResource(
            "file",
            resourceId,
            envelope
          )
        );

      try {
        assertBytesEqual(decrypted, data);

        log("[PASS] Decrypted content verified");

      } finally {
        decrypted.fill(0);
      }

      data[0] ^= 1;

      const updated =
        await measureResponsiveness(
          "16 MiB RESOURCE UPDATE",
          () => client.updateResource(
            "file",
            resourceId,
            envelope,
            data
          )
        );

      const updatedContent =
        await client.decryptResource(
          "file",
          resourceId,
          updated
        );

      try {
        assertBytesEqual(
          updatedContent,
          data
        );

        log("[PASS] Updated content verified");

      } finally {
        updatedContent.fill(0);
      }

    } finally {
      data.fill(0);
    }

    assert(
      client.state === "ready",
      "Client no longer operational"
    );

    log("");
    log("ALL RESPONSIVENESS MEASUREMENTS COMPLETED");

  } finally {
    client.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runRequestLimitTests() {
  log("");
  log("REQUEST COUNT ADMISSION TESTS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  try {
    // Submit requests before awaiting initialization.
    const requests = Array.from(
      { length: 32 },
      () => client.status()
    );

    const completion = Promise.allSettled(
      requests
    );

    await expectError(
      "Reject 33rd outstanding request",
      ErrorCode.RESOURCE_LIMIT_EXCEEDED,
      () => client.status()
    );

    const results = await completion;

    assert(
      results.every(
        result =>
          result.status === "fulfilled" &&
          result.value === "uninitialized"
      ),
      "An admitted request failed"
    );

    log("[PASS] All 32 admitted requests completed");

    assert(
      await client.status() === "uninitialized",
      "Request capacity was not restored"
    );

    log("[PASS] Request capacity restored");

    await client.ready();
    await client.initialize();

    // Repeat with an initialized worker.
    const readyRequests = Array.from(
      { length: 32 },
      () => client.status()
    );

    const readyCompletion =
      Promise.allSettled(readyRequests);

    await expectError(
      "Reject 33rd request after initialization",
      ErrorCode.RESOURCE_LIMIT_EXCEEDED,
      () => client.status()
    );

    const readyResults = await readyCompletion;

    assert(
      readyResults.every(
        result =>
          result.status === "fulfilled" &&
          result.value === "empty"
      ),
      "An admitted ready-state request failed"
    );

    log("[PASS] Ready-state request limit enforced");

    assert(
      await client.status() === "empty",
      "Request capacity was not restored"
    );

    log("[PASS] Request capacity restored again");

    log("");
    log("ALL REQUEST COUNT ADMISSION TESTS PASSED");

  } finally {
    client.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runInputBudgetTests() {
  log("");
  log("INPUT MEMORY BUDGET TESTS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  const data = generateData(
    MAX_RESOURCE_CONTENT_SIZE
  );

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      "input-budget-test-passphrase",
      bytes => client.create(bytes)
    );

    const requests = Array.from(
      { length: 3 },
      () => client.encryptResource(
        "file",
        data
      )
    );

    const completion = Promise.allSettled(
      requests
    );

    await expectError(
      "Reject request exceeding input budget",
      ErrorCode.RESOURCE_LIMIT_EXCEEDED,
      () => client.encryptResource(
        "file",
        data
      )
    );

    const results = await completion;

    assert(
      results.every(
        result =>
          result.status === "fulfilled" &&
          typeof result.value === "string"
      ),
      "An admitted encryption request failed"
    );

    log("[PASS] All admitted encryption requests completed");

    // Verify that the returned envelopes represent
    // independent resources.
    const resourceIds = results.map(
      result => JSON.parse(
        result.value
      ).identity.resource_id
    );

    assert(
      new Set(resourceIds).size === 3,
      "Resource identifiers are not unique"
    );

    log("[PASS] Independent resource identities");

    const envelope = await client.encryptResource(
      "file",
      data
    );

    log("[PASS] Input budget restored after completion");

    const resourceId = JSON.parse(
      envelope
    ).identity.resource_id;

    const decrypted = await client.decryptResource(
      "file",
      resourceId,
      envelope
    );

    try {
      assertBytesEqual(decrypted, data);

      log("[PASS] Resource content verified");

    } finally {
      decrypted.fill(0);
    }

    log("");
    log("ALL INPUT MEMORY BUDGET TESTS PASSED");

  } finally {
    data.fill(0);
    client.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runReservationReleaseTests() {
  log("");
  log("RESERVATION RELEASE TESTS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  const content = encoder.encode(
    "RESERVATION_RELEASE_TEST"
  );

  try {
    await client.ready();
    await client.initialize();

    // Submit valid protocol requests that fail
    // because the vault is not configured.
    for (let i = 0; i < 40; i++) {
      try {
        await client.encryptResource(
          "chat",
          content
        );

        throw new Error(
          "Expected encryption failure"
        );

      } catch (error) {
        assert(
          error.code ===
          ErrorCode.VAULT_NOT_CONFIGURED,
          `Unexpected error: ${error.code}`
        );
      }
    }

    log("[PASS] 40 rejected operations completed");

    assert(
      await client.status() === "empty",
      "Request reservations were not released"
    );

    log("[PASS] Request capacity restored after failures");

    // Detached buffers fail during snapshot creation.
    // Their reservations must also be released.
    for (let i = 0; i < 40; i++) {
      const detached = new Uint8Array([1, 2, 3]);

      structuredClone(
        detached.buffer,
        {
          transfer: [detached.buffer]
        }
      );

      try {
        await client.encryptResource(
          "file",
          detached
        );

        throw new Error(
          "Expected detached buffer rejection"
        );

      } catch (error) {
        assert(
          error.code ===
          ErrorCode.INVALID_ARGUMENTS,
          `Unexpected error: ${error.code}`
        );
      }
    }

    log("[PASS] 40 detached buffer rejections completed");

    await withBytes(
      "reservation-release-passphrase",
      bytes => client.create(bytes)
    );

    const envelope = await client.encryptResource(
      "chat",
      content
    );

    const resourceId = JSON.parse(
      envelope
    ).identity.resource_id;

    const decrypted = await client.decryptResource(
      "chat",
      resourceId,
      envelope
    );

    try {
      assertBytesEqual(decrypted, content);

      log("[PASS] Successful operation after repeated failures");

    } finally {
      decrypted.fill(0);
    }

    assert(
      client.state === "ready",
      "Client no longer operational"
    );

    log("");
    log("ALL RESERVATION RELEASE TESTS PASSED");

  } finally {
    content.fill(0);
    client.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runTests() {
  output.textContent = "";
  button.disabled = true;

  const started = performance.now();

  try {
    log(
      `Cross-origin isolated: ${globalThis.crossOriginIsolated
      }`
    );

    log(
      `Document visibility: ${document.visibilityState
      }`
    );

    assert(
      document.visibilityState === "visible",
      "Keep the test page visible"
    );

    await runResponsivenessTests();

    await runRequestLimitTests();

    await runInputBudgetTests();

    await runReservationReleaseTests();

    log("");
    log("ALL RESPONSIVENESS AND ADMISSION TESTS PASSED");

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
