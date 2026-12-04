import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";


const output = document.getElementById("output");
const button = document.getElementById("run");

const encoder = new TextEncoder();
const decoder = new TextDecoder();


function log(message) {
  output.textContent += `${message}\n`;
}


function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}


async function measure(label, operation) {
  const started = performance.now();

  const result = await operation();

  log(
    `[PASS] ${label}: ${(performance.now() - started).toFixed(2)
    } ms`
  );

  return result;
}


async function expectError(label, operation) {
  try {
    await operation();
  } catch (error) {
    log(`[PASS] ${label}: ${error.code}`);

    return error;
  }

  throw new Error(
    `Expected operation failure: ${label}`
  );
}


async function runTests() {
  output.textContent = "";
  button.disabled = true;

  const databaseName = `resource_encryption_client_test_${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "client-test",
    databaseName
  });

  const passphrase = encoder.encode(
    "async-client-test-passphrase"
  );

  const content = encoder.encode(
    "ASYNC_CLIENT_TEST_RESOURCE_001"
  );

  try {
    await measure(
      "Initialize asynchronous client",
      () => client.ready()
    );

    assert(
      client.state === "ready",
      "Client is not ready"
    );

    assert(
      await client.status() === "uninitialized",
      "Worker readiness must not initialize storage"
    );

    await measure("Initialize persistent vault", () => client.initialize());

    const version = await client.libraryVersion();

    const format = await client.formatVersion();

    log(`Library version: ${version}`);
    log(`Format version: ${format}`);

    assert(
      await client.status() === "empty",
      "Expected empty vault"
    );

    log("[PASS] Empty vault");

    const createResult = await measure(
      "Create vault",
      () => client.create(passphrase)
    );

    assert(createResult === null, "Expected null create result");

    const masterEnvelope = await client.exportBackup();

    assert(
      passphrase.byteLength > 0,
      "Caller passphrase buffer was detached"
    );

    log("[PASS] Caller passphrase buffer preserved");

    assert(
      await client.status() === "unlocked",
      "Expected unlocked vault"
    );

    const vaultId = await client.vaultId();

    const envelope = await measure(
      "Encrypt resource",
      () => client.encryptResource(
        "chat",
        content
      )
    );

    assert(
      content.byteLength > 0,
      "Caller content buffer was detached"
    );

    log("[PASS] Caller content buffer preserved");

    const resourceId = JSON.parse(
      envelope
    ).identity.resource_id;

    const decrypted = await measure(
      "Decrypt resource",
      () => client.decryptResource(
        "chat",
        resourceId,
        envelope
      )
    );

    try {
      assert(
        decoder.decode(decrypted) ===
        decoder.decode(content),
        "Decrypted content mismatch"
      );
    } finally {
      decrypted.fill(0);
    }

    log("[PASS] Resource content verified");

    await measure(
      "Lock vault",
      () => client.lock()
    );

    const error = await expectError(
      "Reject decryption with locked vault",
      () => client.decryptResource(
        "chat",
        resourceId,
        envelope
      )
    );

    assert(
      error.code === "VAULT_LOCKED",
      "Unexpected operation error code"
    );

    assert(
      client.state === "ready",
      "Recoverable error terminated worker"
    );

    log("[PASS] Client survives recoverable error");

    await measure(
      "Unlock vault",
      () => client.unlock(passphrase)
    );

    assert(
      await client.vaultId() === vaultId,
      "Vault identity changed"
    );

    assert(
      await client.exportBackup() ===
      masterEnvelope,
      "Master envelope changed"
    );

    // Verify multiple outstanding requests.
    const results = await Promise.all([
      client.status(),
      client.vaultId(),
      client.formatVersion(),
      client.libraryVersion()
    ]);

    assert(
      results[0] === "unlocked" &&
      results[1] === vaultId &&
      results[2] === format &&
      results[3] === version,
      "Concurrent request results mismatch"
    );

    log("[PASS] Concurrent request correlation");

    await client.close();
    assert(await client.status() === "uninitialized", "Expected closed vault");
    assert(client.state === "ready", "Close terminated client");
    await client.initialize();
    assert(await client.status() === "locked", "Expected persisted locked vault");
    assert(await client.vaultId() === vaultId, "Persisted identity changed");
    await client.unlock(passphrase);
    const reopened = await client.decryptResource("chat", resourceId, envelope);
    try {
      assert(decoder.decode(reopened) === decoder.decode(content), "Reopened content mismatch");
    } finally {
      reopened.fill(0);
    }
    log("[PASS] Close and reopen persistent vault");
    await client.close();

    client.terminate();

    assert(
      client.state === "terminated",
      "Client termination failed"
    );

    log("[PASS] Client terminated");

    const terminatedError = await expectError(
      "Reject request after termination",
      () => client.status()
    );

    assert(
      terminatedError.code ===
      "WORKER_TERMINATED",
      "Unexpected termination error code"
    );

    log("");
    log("ALL ASYNCHRONOUS CLIENT TESTS PASSED");

  } catch (error) {
    log(`[FAIL] ${error.message}`);

  } finally {
    passphrase.fill(0);
    content.fill(0);

    client.terminate();

    try {
      await new Promise((resolve, reject) => {
        const request = indexedDB.deleteDatabase(databaseName);
        request.onsuccess = () => resolve();
        request.onerror = () => reject(request.error);
        request.onblocked = () => reject(new Error("Test database deletion blocked"));
      });
    } catch (error) {
      log(`[FAIL] Database cleanup: ${error.message}`);
    } finally {
      button.disabled = false;
    }
  }
}


button.addEventListener("click", runTests);
