import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";

import {
  Operation,
  ErrorCode,
  WorkerEvent,
  MAX_RESOURCE_CONTENT_SIZE,

  createConfiguration,
  createRequest,
  validateResponse
} from "../../browser/protocol.js";


const output = document.getElementById("output");
const button = document.getElementById("run");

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


function assertBytesEqual(actual, expected, message) {
  assert(
    actual instanceof Uint8Array,
    `${message}: expected Uint8Array`
  );

  assert(
    actual.length === expected.length,
    `${message}: length mismatch`
  );

  for (let i = 0; i < actual.length; i++) {
    if (actual[i] !== expected[i]) {
      throw new Error(
        `${message}: mismatch at byte ${i}`
      );
    }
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


async function verifyResource(
  client,
  resourceType,
  envelope,
  expected
) {
  const resourceId = JSON.parse(
    envelope
  ).identity.resource_id;

  const decrypted = await client.decryptResource(
    resourceType,
    resourceId,
    envelope
  );

  try {
    assertBytesEqual(
      decrypted,
      expected,
      "Resource verification"
    );
  } finally {
    decrypted.fill(0);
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


async function benchmark(operation) {
  const started = performance.now();

  const result = await operation();

  return {
    result,
    elapsed: performance.now() - started
  };
}


function median(values) {
  const sorted = [...values].sort(
    (a, b) => a - b
  );

  return sorted[
    Math.floor(sorted.length / 2)
  ];
}

async function runOwnershipTests() {
  log("");
  log("BUFFER OWNERSHIP TESTS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      "worker-buffer-passphrase",
      bytes => client.create(bytes)
    );

    const original = generateData(1024);
    const expected = new Uint8Array(original);

    try {
      const envelope = await client.encryptResource(
        "file",
        original
      );

      assertBytesEqual(
        original,
        expected,
        "Caller-owned buffer changed"
      );

      log("[PASS] Caller-owned buffer preserved");

      await verifyResource(
        client,
        "file",
        envelope,
        expected
      );

      log("[PASS] Original binary content recovered");

      // Verify synchronous input snapshot.
      const pending = client.encryptResource(
        "file",
        original
      );

      original.fill(0);

      const snapshotEnvelope = await pending;

      await verifyResource(
        client,
        "file",
        snapshotEnvelope,
        expected
      );

      log("[PASS] Input snapshot survives caller modification");

    } finally {
      original.fill(0);
      expected.fill(0);
    }

    // Verify partial views of larger backing buffers.
    const backing = Uint8Array.from(
      { length: 256 },
      (_, index) => index
    );

    const view = backing.subarray(32, 96);

    const expectedView = new Uint8Array(view);
    const expectedBacking = new Uint8Array(backing);

    try {
      const envelope = await client.encryptResource(
        "file",
        view
      );

      await verifyResource(
        client,
        "file",
        envelope,
        expectedView
      );

      assertBytesEqual(
        backing,
        expectedBacking,
        "Backing buffer changed"
      );

      log("[PASS] Partial array view encrypted correctly");
      log("[PASS] Complete backing buffer preserved");

    } finally {
      backing.fill(0);
      expectedView.fill(0);
      expectedBacking.fill(0);
    }

    // Verify detached input rejection.
    const detached = new Uint8Array([1, 2, 3]);

    structuredClone(
      detached.buffer,
      {
        transfer: [detached.buffer]
      }
    );

    assert(
      detached.byteLength === 0,
      "Test buffer was not detached"
    );

    await expectError(
      "Reject detached resource buffer",
      ErrorCode.INVALID_ARGUMENTS,
      () => client.encryptResource(
        "file",
        detached
      )
    );

    assert(
      client.state === "ready",
      "Invalid input terminated worker"
    );

    log("[PASS] Client survives detached buffer rejection");

    log("");
    log("ALL BUFFER OWNERSHIP TESTS PASSED");

  } finally {
    client.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runSharedBufferTests() {
  log("");
  log("SHARED BUFFER TESTS");
  log("");

  if (typeof SharedArrayBuffer === "undefined") {
    log(
      "[SKIP] SharedArrayBuffer unavailable " +
      "in this browser context"
    );

    return;
  }

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      "shared-buffer-test-passphrase",
      bytes => client.create(bytes)
    );

    const shared = new Uint8Array(
      new SharedArrayBuffer(32)
    );

    shared.fill(42);

    const expected = new Uint8Array(shared);

    try {
      await expectError(
        "Reject shared resource buffer",
        ErrorCode.INVALID_ARGUMENTS,
        () => client.encryptResource(
          "file",
          shared
        )
      );

      assertBytesEqual(
        shared,
        expected,
        "Rejected shared buffer was modified"
      );

      log("[PASS] Rejected shared buffer preserved");

      await client.lock();

      await expectError(
        "Reject shared passphrase buffer",
        ErrorCode.INVALID_ARGUMENTS,
        () => client.unlock(shared)
      );

      assert(
        await client.status() === "locked",
        "Rejected shared passphrase changed vault"
      );

      log("[PASS] Vault state preserved");

    } finally {
      shared.fill(0);
      expected.fill(0);
    }

    log("");
    log("ALL SHARED BUFFER TESTS PASSED");

  } finally {
    client.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runTransferTests() {
  log("");
  log("DIRECT WORKER TRANSFER TESTS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const worker = new Worker(
    new URL(
      "../../browser/resource_encryption.worker.js",
      import.meta.url
    ),
    {
      type: "module"
    }
  );

  let nextId = 1;

  function exchange(request = null, transfers = []) {
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(
        () => finish(
          new Error("Worker exchange timed out")
        ),
        30000
      );

      function finish(error, response) {
        clearTimeout(timeout);

        worker.removeEventListener(
          "message",
          onMessage
        );

        worker.removeEventListener(
          "error",
          onError
        );

        worker.removeEventListener(
          "messageerror",
          onError
        );

        if (error) {
          reject(error);
        } else {
          resolve(response);
        }
      }

      function onError(event) {
        event.preventDefault();

        finish(
          new Error("Worker exchange failed")
        );
      }

      function onMessage(event) {
        try {
          const response = validateResponse(
            event.data
          );

          if (
            response.event === WorkerEvent.FATAL
          ) {
            throw new Error(
              response.error.message
            );
          }

          if (request === null) {
            assert(
              response.event === WorkerEvent.READY,
              "Expected ready event"
            );
          } else {
            assert(
              response.id === request.id,
              "Response identifier mismatch"
            );

            assert(
              response.ok === true,
              "Worker operation failed"
            );
          }

          finish(null, response);

        } catch (error) {
          finish(error);
        }
      }

      worker.addEventListener(
        "message",
        onMessage
      );

      worker.addEventListener(
        "error",
        onError
      );

      worker.addEventListener(
        "messageerror",
        onError
      );

      if (request === null) {
        try {
          worker.postMessage(createConfiguration("test-account", databaseName));
        } catch (error) {
          finish(error);
        }
      } else {
        try {
          worker.postMessage(
            request,
            transfers
          );
        } catch (error) {
          finish(error);
        }
      }
    });
  }

  try {
    await exchange();
    await exchange(createRequest(nextId++, Operation.INITIALIZE, []));

    const passphrase = encoder.encode(
      "direct-transfer-passphrase"
    );

    try {
      const pending = exchange(
        createRequest(
          nextId++,
          Operation.CREATE,
          [passphrase]
        ),
        [passphrase.buffer]
      );

      assert(
        passphrase.byteLength === 0,
        "Passphrase buffer was not detached"
      );

      await pending;

      log("[PASS] Passphrase ownership transferred");

    } finally {
      if (passphrase.byteLength > 0) {
        passphrase.fill(0);
      }
    }

    const content = generateData(1024 * 1024);
    const expected = new Uint8Array(content);

    try {
      const pending = exchange(
        createRequest(
          nextId++,
          Operation.ENCRYPT_RESOURCE,
          ["file", content]
        ),
        [content.buffer]
      );

      assert(
        content.byteLength === 0,
        "Content buffer was not detached"
      );

      log("[PASS] Resource ownership transferred");

      const encrypted = await pending;

      const envelope = encrypted.result;

      const resourceId = JSON.parse(
        envelope
      ).identity.resource_id;

      const response = await exchange(
        createRequest(
          nextId++,
          Operation.DECRYPT_RESOURCE,
          ["file", resourceId, envelope]
        )
      );

      const decrypted = response.result;

      try {
        assertBytesEqual(
          decrypted,
          expected,
          "Transferred resource verification"
        );

        assert(
          decrypted.buffer instanceof ArrayBuffer,
          "Expected ordinary ArrayBuffer"
        );

        log("[PASS] Decrypted binary response recovered");

      } finally {
        decrypted.fill(0);
      }

    } finally {
      if (content.byteLength > 0) {
        content.fill(0);
      }

      expected.fill(0);
    }

    log("");
    log("ALL DIRECT WORKER TRANSFER TESTS PASSED");

  } finally {
    worker.terminate();
    await deleteDatabase(databaseName);
  }
}

async function runLargeResourceTests() {
  log("");
  log("LARGE RESOURCE BENCHMARKS");
  log("");

  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });

  const sizes = [
    1024,
    100 * 1024,
    1024 * 1024,
    5 * 1024 * 1024,
    10 * 1024 * 1024,
    MAX_RESOURCE_CONTENT_SIZE
  ];

  const iterations = 5;

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      "worker-benchmark-passphrase",
      bytes => client.create(bytes)
    );

    log(`Iterations per size: ${iterations}`);

    for (const size of sizes) {
      const data = generateData(size);

      const encryptionTimes = [];
      const decryptionTimes = [];
      const updateTimes = [];

      let envelopeSize = 0;

      try {
        for (let i = 0; i < iterations; i++) {
          const encrypted = await benchmark(
            () => client.encryptResource(
              "file",
              data
            )
          );

          encryptionTimes.push(
            encrypted.elapsed
          );

          const envelope = encrypted.result;

          envelopeSize = envelope.length;

          const resourceId = JSON.parse(
            envelope
          ).identity.resource_id;

          const decrypted = await benchmark(
            () => client.decryptResource(
              "file",
              resourceId,
              envelope
            )
          );

          decryptionTimes.push(
            decrypted.elapsed
          );

          try {
            assertBytesEqual(
              decrypted.result,
              data,
              "Large resource roundtrip"
            );
          } finally {
            decrypted.result.fill(0);
          }

          data[0] ^= 1;

          const updated = await benchmark(
            () => client.updateResource(
              "file",
              resourceId,
              envelope,
              data
            )
          );

          updateTimes.push(
            updated.elapsed
          );

          await verifyResource(
            client,
            "file",
            updated.result,
            data
          );
        }

        const sizeLabel = size < 1024 * 1024
          ? `${size / 1024} KiB`
          : `${size / (1024 * 1024)} MiB`;

        log("");
        log(`RESOURCE SIZE: ${sizeLabel}`);

        log(
          `Encryption median: ${median(encryptionTimes).toFixed(2)
          } ms`
        );

        log(
          `Decryption median: ${median(decryptionTimes).toFixed(2)
          } ms`
        );

        log(
          `Update median: ${median(updateTimes).toFixed(2)
          } ms`
        );

        log(
          `Envelope size: ${envelopeSize} bytes`
        );

        log(
          `Storage overhead: ${(
            (envelopeSize - size) /
            size * 100
          ).toFixed(2)
          }%`
        );

        log("[PASS] All roundtrips and updates");

      } finally {
        data.fill(0);
      }
    }

    const oversized = new Uint8Array(
      MAX_RESOURCE_CONTENT_SIZE + 1
    );

    try {
      await expectError(
        "Reject resource larger than 16 MiB",
        ErrorCode.INVALID_ARGUMENTS,
        () => client.encryptResource(
          "file",
          oversized
        )
      );

    } finally {
      oversized.fill(0);
    }

    assert(
      await client.status() === "unlocked",
      "Benchmark changed vault state"
    );

    log("[PASS] Vault remains operational");

    log("");
    log("ALL LARGE RESOURCE BENCHMARKS PASSED");

  } finally {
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

    await runOwnershipTests();

    await runSharedBufferTests();

    await runTransferTests();

    await runLargeResourceTests();

    log("");
    log("ALL WORKER BINARY BUFFER TESTS PASSED");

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
