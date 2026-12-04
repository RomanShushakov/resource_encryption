import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";

import {
  ErrorCode,
  MAX_RESOURCE_CONTENT_SIZE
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


function getResourceId(envelope) {
  return JSON.parse(
    envelope
  ).identity.resource_id;
}


async function verifyResource(
  client,
  resourceType,
  envelope,
  expected
) {
  const decrypted = await client.decryptResource(
    resourceType,
    getResourceId(envelope),
    envelope
  );

  try {
    assertBytesEqual(decrypted, expected);
  } finally {
    decrypted.fill(0);
  }
}

async function runWorkerRecreationTests() {
  log("");
  log("WORKER RECREATION TESTS");
  log("");

  const passphrase =
    "worker-recreation-passphrase";

  const configuration = createConfiguration();
  const original = new ResourceEncryptionClient(configuration);

  let recovered = null;

  const resources = [
    {
      type: "chat",
      content: encoder.encode(
        "RECOVERY_CHAT_001"
      )
    },
    {
      type: "note",
      content: encoder.encode(
        "RECOVERY_NOTE_001"
      )
    },
    {
      type: "file",
      content: Uint8Array.from(
        { length: 256 },
        (_, index) => index
      )
    }
  ];

  try {
    await original.ready();
    await original.initialize();

    await withBytes(
      passphrase,
      bytes => original.create(bytes)
    );

    const vaultId = await original.vaultId();
    const originalBackup = await original.exportBackup();

    for (const resource of resources) {
      resource.envelope =
        await original.encryptResource(
          resource.type,
          resource.content
        );
    }

    log("[PASS] Original vault and resources created");

    original.terminate();

    assert(
      original.state === "terminated",
      "Original worker not terminated"
    );

    log("[PASS] Original worker terminated");

    recovered = new ResourceEncryptionClient(configuration);

    await recovered.ready();

    assert(
      await recovered.status() === "uninitialized",
      "New worker should start uninitialized"
    );

    assert(
      await recovered.vaultId() === null,
      "New worker unexpectedly contains an identity"
    );

    log("[PASS] New worker starts uninitialized");

    await expectError(
      "Reject resource access before initialization",
      ErrorCode.VAULT_NOT_INITIALIZED,
      () => recovered.decryptResource(
        resources[0].type,
        getResourceId(resources[0].envelope),
        resources[0].envelope
      )
    );

    await recovered.initialize();

    assert(
      await recovered.status() === "locked",
      "Recovered vault should be locked"
    );

    assert(
      await recovered.vaultId() === vaultId,
      "Recovered vault identity mismatch"
    );

    log("[PASS] Original vault identity restored");

    await expectError(
      "Reject resource access before unlock",
      ErrorCode.VAULT_LOCKED,
      () => recovered.decryptResource(
        resources[0].type,
        getResourceId(resources[0].envelope),
        resources[0].envelope
      )
    );

    await withBytes(
      "incorrect-recovery-passphrase",
      bytes => expectError(
        "Reject incorrect recovery passphrase",
        ErrorCode.DECRYPTION_FAILED,
        () => recovered.unlock(bytes)
      )
    );

    assert(
      await recovered.status() === "locked",
      "Incorrect passphrase changed vault state"
    );

    const started = performance.now();

    await withBytes(
      passphrase,
      bytes => recovered.unlock(bytes)
    );

    log(
      `Vault recovery unlock latency: ${(performance.now() - started).toFixed(2)
      } ms`
    );

    assert(
      await recovered.status() === "unlocked",
      "Recovered vault not unlocked"
    );

    for (const resource of resources) {
      await verifyResource(
        recovered,
        resource.type,
        resource.envelope,
        resource.content
      );

      log(
        `[PASS] Original ${resource.type} recovered`
      );
    }

    assert(
      await recovered.exportBackup() ===
      originalBackup,
      "Master envelope unexpectedly changed"
    );

    log("[PASS] Original encrypted backup preserved");

    log("");
    log("ALL WORKER RECREATION TESTS PASSED");

  } finally {
    original.terminate();
    recovered?.terminate();
    for (const resource of resources) {
      resource.content.fill(0);
    }

    await deleteDatabase(configuration.databaseName);
  }
}

async function runRepeatedRecreationTests() {
  log("");
  log("REPEATED WORKER RECREATION TESTS");
  log("");

  const passphrase =
    "repeated-recreation-passphrase";

  const content = encoder.encode(
    "REPEATED_RECOVERY_RESOURCE_001"
  );

  const configuration = createConfiguration();
  let client = new ResourceEncryptionClient(configuration);

  try {
    await client.ready();
    await client.initialize();

    await withBytes(
      passphrase,
      bytes => client.create(bytes)
    );

    const vaultId = await client.vaultId();

    let resourceEnvelope =
      await client.encryptResource(
        "chat",
        content
      );

    const resourceId = getResourceId(
      resourceEnvelope
    );

    for (let cycle = 1; cycle <= 3; cycle++) {
      client.terminate();

      client = new ResourceEncryptionClient(configuration);

      await client.ready();

      assert(
        await client.status() === "uninitialized",
        "New worker should start uninitialized"
      );

      await client.initialize();

      await withBytes(
        passphrase,
        bytes => client.unlock(bytes)
      );

      assert(
        await client.vaultId() === vaultId,
        "Vault identity changed"
      );

      await verifyResource(
        client,
        "chat",
        resourceEnvelope,
        content
      );

      // Modify the resource during each
      // worker lifecycle.
      content[0] ^= cycle;

      resourceEnvelope =
        await client.updateResource(
          "chat",
          resourceId,
          resourceEnvelope,
          content
        );

      assert(
        getResourceId(resourceEnvelope) ===
        resourceId,
        "Resource identity changed"
      );

      await verifyResource(
        client,
        "chat",
        resourceEnvelope,
        content
      );

      log(
        `[PASS] Recovery cycle ${cycle}: ` +
        "vault and resource continuity verified"
      );
    }

    log("");
    log("ALL REPEATED RECREATION TESTS PASSED");

  } finally {
    content.fill(0);
    client.terminate();
    await deleteDatabase(configuration.databaseName);
  }
}

async function runInterruptedRecoveryTests() {
  log("");
  log("INTERRUPTED OPERATION RECOVERY TESTS");
  log("");

  const passphrase =
    "interrupted-recovery-passphrase";

  const originalContent = encoder.encode(
    "PRESERVED_RESOURCE_REVISION_001"
  );

  const replacementContent = new Uint8Array(
    MAX_RESOURCE_CONTENT_SIZE
  );

  replacementContent.fill(42);

  const configuration = createConfiguration();
  const original = new ResourceEncryptionClient(configuration);

  let recovered = null;

  try {
    await original.ready();
    await original.initialize();

    await withBytes(
      passphrase,
      bytes => original.create(bytes)
    );

    const vaultId = await original.vaultId();

    const preservedEnvelope =
      await original.encryptResource(
        "file",
        originalContent
      );

    const resourceId = getResourceId(
      preservedEnvelope
    );

    log("[PASS] Original resource revision preserved");

    let settled = false;

    const update = original.updateResource(
      "file",
      resourceId,
      preservedEnvelope,
      replacementContent
    );

    update.then(
      () => { settled = true; },
      () => { settled = true; }
    );

    const completion = Promise.allSettled([
      update,
      original.status()
    ]);

    await delay(20);

    assert(
      !settled,
      "Update completed before interruption"
    );

    original.terminate();

    const results = await withDeadline(
      completion
    );

    assert(
      results.every(
        result =>
          result.status === "rejected" &&
          result.reason.code ===
          ErrorCode.WORKER_TERMINATED
      ),
      "Outstanding operations not rejected"
    );

    log("[PASS] Outstanding resource update interrupted");

    recovered = new ResourceEncryptionClient(configuration);

    await recovered.ready();

    await recovered.initialize();

    await withBytes(
      passphrase,
      bytes => recovered.unlock(bytes)
    );

    assert(
      await recovered.vaultId() === vaultId,
      "Recovered vault identity mismatch"
    );

    await verifyResource(
      recovered,
      "file",
      preservedEnvelope,
      originalContent
    );

    log("[PASS] Last preserved resource revision recovered");

    const updatedEnvelope =
      await recovered.updateResource(
        "file",
        resourceId,
        preservedEnvelope,
        replacementContent
      );

    await verifyResource(
      recovered,
      "file",
      updatedEnvelope,
      replacementContent
    );

    assert(
      getResourceId(updatedEnvelope) ===
      resourceId,
      "Resource identity changed"
    );

    log("[PASS] Explicit update after recovery succeeded");

    log("");
    log("ALL INTERRUPTED RECOVERY TESTS PASSED");

  } finally {
    originalContent.fill(0);
    replacementContent.fill(0);

    original.terminate();
    recovered?.terminate();
    await deleteDatabase(configuration.databaseName);
  }
}

async function runPassphraseRecoveryTests() {
  log("");
  log("PASSPHRASE REVISION RECOVERY TESTS");
  log("");

  const oldPassphrase =
    "original-recovery-passphrase";

  const newPassphrase =
    "updated-recovery-passphrase";

  const content = encoder.encode(
    "PASSPHRASE_RECOVERY_RESOURCE_001"
  );

  const configuration = createConfiguration();
  const original = new ResourceEncryptionClient(configuration);

  let recovered = null;

  try {
    await original.ready();
    await original.initialize();

    await withBytes(
      oldPassphrase,
      bytes => original.create(bytes)
    );

    const vaultId = await original.vaultId();
    const originalEnvelope = await original.exportBackup();

    const resourceEnvelope =
      await original.encryptResource(
        "note",
        content
      );

    await withBytes(
      oldPassphrase,
      current => withBytes(
        newPassphrase,
        replacement =>
          original.changePassphrase(
            current,
            replacement
          )
      )
    );

    const updatedEnvelope = await original.exportBackup();

    assert(
      updatedEnvelope !== originalEnvelope,
      "Master envelope was not updated"
    );

    assert(
      await original.vaultId() === vaultId,
      "Vault identity changed"
    );

    log("[PASS] Updated master envelope preserved");

    original.terminate();

    recovered = new ResourceEncryptionClient(configuration);

    await recovered.ready();

    await recovered.initialize();

    assert(
      await recovered.exportBackup() === updatedEnvelope,
      "Committed backup not recovered"
    );

    await withBytes(
      oldPassphrase,
      bytes => expectError(
        "Reject previous passphrase",
        ErrorCode.DECRYPTION_FAILED,
        () => recovered.unlock(bytes)
      )
    );

    assert(
      await recovered.status() === "locked",
      "Incorrect passphrase changed state"
    );

    await withBytes(
      newPassphrase,
      bytes => recovered.unlock(bytes)
    );

    assert(
      await recovered.vaultId() === vaultId,
      "Recovered vault identity mismatch"
    );

    log("[PASS] Updated passphrase unlocks recovered vault");

    await verifyResource(
      recovered,
      "note",
      resourceEnvelope,
      content
    );

    log("[PASS] Resource created before passphrase change recovered");

    log("");
    log("ALL PASSPHRASE RECOVERY TESTS PASSED");

  } finally {
    content.fill(0);

    original.terminate();
    recovered?.terminate();
    await deleteDatabase(configuration.databaseName);
  }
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

    await runWorkerRecreationTests();

    await runRepeatedRecreationTests();

    await runInterruptedRecoveryTests();

    await runPassphraseRecoveryTests();

    log("");
    log("ALL WORKER RECREATION AND RECOVERY TESTS PASSED");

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
