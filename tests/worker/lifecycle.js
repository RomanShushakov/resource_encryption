import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";

import {
  ErrorCode
} from "../../browser/protocol.js";


const output = document.getElementById("output");
const button = document.getElementById("run");

const encoder = new TextEncoder();


const databases = new Set();

function createClient() {
  const databaseName = `resource-encryption-test-${crypto.randomUUID()}`;
  const client = new ResourceEncryptionClient({
    accountId: "test-account",
    databaseName
  });
  databases.add(databaseName);
  return client;
}

async function initializeClient(client) {
  await client.ready();
  await client.initialize();
}

async function cleanupDatabases() {
  for (const name of databases) {
    await new Promise((resolve, reject) => {
      const request = indexedDB.deleteDatabase(name);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error("Test database deletion blocked"));
    });
    databases.delete(name);
  }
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


async function measure(label, operation) {
  const started = performance.now();

  const result = await operation();

  log(
    `[PASS] ${label}: ${(performance.now() - started).toFixed(2)
    } ms`
  );

  return result;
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
  resourceId,
  envelope,
  expected
) {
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

async function runVaultTests() {
  log("");
  log("VAULT LIFECYCLE TESTS");
  log("");

  const client = createClient();

  try {
    await client.ready();
    assert(await client.status() === "uninitialized", "Ready must not initialize vault");
    await client.initialize();

    assert(
      await client.status() === "empty",
      "Expected empty vault"
    );

    assert(
      await client.vaultId() === null,
      "Empty vault has an identifier"
    );

    log("[PASS] Initial empty vault state");

    await expectError(
      "Reject unlock of empty vault",
      ErrorCode.VAULT_NOT_CONFIGURED,
      () => withBytes(
        "test-passphrase",
        bytes => client.unlock(bytes)
      )
    );

    await expectError(
      "Reject empty passphrase",
      ErrorCode.INVALID_ARGUMENTS,
      () => client.create(new Uint8Array())
    );

    const created = await measure(
      "Create vault",
      () => withBytes(
        "worker-lifecycle-passphrase",
        bytes => client.create(bytes)
      )
    );

    assert(created === null, "Create must return null");
    const envelope = await client.exportBackup();
    const vaultId = await client.vaultId();

    assert(
      typeof vaultId === "string",
      "Missing vault identifier"
    );

    assert(
      await client.status() === "unlocked",
      "Expected unlocked vault"
    );

    await expectError(
      "Reject duplicate vault creation",
      ErrorCode.VAULT_ALREADY_CONFIGURED,
      () => withBytes(
        "another-passphrase",
        bytes => client.create(bytes)
      )
    );

    await expectError(
      "Reject unlock of unlocked vault",
      ErrorCode.VAULT_ALREADY_UNLOCKED,
      () => withBytes(
        "worker-lifecycle-passphrase",
        bytes => client.unlock(bytes)
      )
    );

    await client.lock();
    await client.lock();

    assert(
      await client.status() === "locked",
      "Expected locked vault"
    );

    log("[PASS] Lock operation is idempotent");

    assert(
      await client.exportBackup() === envelope,
      "Locked vault envelope changed"
    );

    log("[PASS] Export backup from locked vault");

    await expectError(
      "Reject incorrect passphrase",
      ErrorCode.DECRYPTION_FAILED,
      () => withBytes(
        "incorrect-passphrase",
        bytes => client.unlock(bytes)
      )
    );

    assert(
      await client.status() === "locked",
      "Failed unlock changed vault state"
    );

    assert(
      await client.exportBackup() === envelope,
      "Failed unlock changed envelope"
    );

    log("[PASS] Failed unlock preserves vault state");

    await measure(
      "Unlock vault",
      () => withBytes(
        "worker-lifecycle-passphrase",
        bytes => client.unlock(bytes)
      )
    );

    await client.close();
    await client.close();
    assert(await client.status() === "uninitialized", "Close did not invalidate vault");
    assert(await client.vaultId() === null, "Closed vault exposes identity");
    log("[PASS] Close is idempotent");

    await expectError(
      "Reject unlock before initialization",
      ErrorCode.VAULT_NOT_INITIALIZED,
      () => withBytes("worker-lifecycle-passphrase", bytes => client.unlock(bytes))
    );

    await client.initialize();
    assert(await client.status() === "locked", "Reopened vault must be locked");
    assert(await client.vaultId() === vaultId, "Reopened vault identity mismatch");
    assert(await client.exportBackup() === envelope, "Reopened backup mismatch");
    log("[PASS] Restore locked persistent vault");

    await expectError(
      "Reject replacing configured vault",
      ErrorCode.VAULT_ALREADY_CONFIGURED,
      () => withBytes("another-passphrase", bytes => client.create(bytes))
    );
    await withBytes("worker-lifecycle-passphrase", bytes => client.unlock(bytes));
    await client.initialize();
    assert(await client.status() === "locked", "Reload must drop active key");
    await client.close();
    await client.initialize();
    assert(await client.status() === "locked", "Close lost persistent vault");
    log("[PASS] Reload and close preserve persistent vault");

    assert(
      client.state === "ready",
      "Recoverable errors affected client lifecycle"
    );

    log("[PASS] Client remains operational");

    log("");
    log("ALL VAULT LIFECYCLE TESTS PASSED");

  } finally {
    client.terminate();
  }
}

async function runResourceTests() {
  log("");
  log("RESOURCE LIFECYCLE TESTS");
  log("");

  const client = createClient();

  try {
    await initializeClient(client);

    await withBytes(
      "worker-resource-passphrase",
      bytes => client.create(bytes)
    );

    for (const resourceType of [
      "chat",
      "note",
      "file"
    ]) {
      await withBytes(
        `WORKER_RESOURCE_${resourceType}_001`,
        async content => {
          const envelope = await measure(
            `Encrypt ${resourceType} resource`,
            () => client.encryptResource(
              resourceType,
              content
            )
          );

          const resourceId = JSON.parse(
            envelope
          ).identity.resource_id;

          await verifyResource(
            client,
            resourceType,
            resourceId,
            envelope,
            content
          );

          log(
            `[PASS] Recover ${resourceType} resource`
          );
        }
      );
    }

    // Verify all possible byte values.
    const binary = Uint8Array.from(
      { length: 256 },
      (_, index) => index
    );

    try {
      const envelope = await client.encryptResource(
        "file",
        binary
      );

      const resourceId = JSON.parse(
        envelope
      ).identity.resource_id;

      await verifyResource(
        client,
        "file",
        resourceId,
        envelope,
        binary
      );

      log("[PASS] All 256 byte values preserved");

    } finally {
      binary.fill(0);
    }

    // Verify empty resource support.
    const empty = new Uint8Array();

    const emptyEnvelope = await client.encryptResource(
      "note",
      empty
    );

    await verifyResource(
      client,
      "note",
      JSON.parse(emptyEnvelope).identity.resource_id,
      emptyEnvelope,
      empty
    );

    log("[PASS] Empty resource supported");

    // Verify independent resource revisions.
    await withBytes(
      "ORIGINAL_RESOURCE_CONTENT",
      async original => {
        await withBytes(
          "UPDATED_RESOURCE_CONTENT",
          async updated => {
            const envelope =
              await client.encryptResource(
                "chat",
                original
              );

            const before = JSON.parse(envelope);

            const resourceId =
              before.identity.resource_id;

            const updatedEnvelope =
              await measure(
                "Update encrypted resource",
                () => client.updateResource(
                  "chat",
                  resourceId,
                  envelope,
                  updated
                )
              );

            const after = JSON.parse(
              updatedEnvelope
            );

            assert(
              before.identity.resource_id ===
              after.identity.resource_id,
              "Resource identity changed"
            );

            assert(
              before.identity.vault_id ===
              after.identity.vault_id,
              "Vault identity changed"
            );

            log("[PASS] Resource identity preserved");

            assert(
              before.wrapped_key.ciphertext !==
              after.wrapped_key.ciphertext,
              "Wrapped resource key unchanged"
            );

            assert(
              before.wrapped_key.nonce !==
              after.wrapped_key.nonce,
              "Wrapping nonce unchanged"
            );

            assert(
              before.content.nonce !==
              after.content.nonce,
              "Content nonce unchanged"
            );

            log("[PASS] Fresh wrapped key and nonces");

            await verifyResource(
              client,
              "chat",
              resourceId,
              updatedEnvelope,
              updated
            );

            log("[PASS] Updated content recovered");

            await verifyResource(
              client,
              "chat",
              resourceId,
              envelope,
              original
            );

            log("[PASS] Previous revision recoverable");

            const mixed = JSON.stringify({
              ...after,
              wrapped_key: before.wrapped_key
            });

            await expectError(
              "Reject mixed resource revisions",
              ErrorCode.DECRYPTION_FAILED,
              () => client.decryptResource(
                "chat",
                resourceId,
                mixed
              )
            );
          }
        );
      }
    );

    log("");
    log("ALL RESOURCE LIFECYCLE TESTS PASSED");

  } finally {
    client.terminate();
  }
}

async function runSecurityTests() {
  log("");
  log("RESOURCE SECURITY TESTS");
  log("");

  const client = createClient();
  const foreignClient = createClient();

  const content = encoder.encode(
    "WORKER_SECURITY_TEST_RESOURCE_001"
  );

  try {
    await Promise.all([
      initializeClient(client),
      initializeClient(foreignClient)
    ]);

    await expectError(
      "Reject encryption with empty vault",
      ErrorCode.VAULT_NOT_CONFIGURED,
      () => client.encryptResource(
        "chat",
        content
      )
    );

    await withBytes(
      "worker-security-passphrase",
      bytes => client.create(bytes)
    );

    await withBytes(
      "foreign-vault-passphrase",
      bytes => foreignClient.create(bytes)
    );

    const envelope = await client.encryptResource(
      "chat",
      content
    );

    const resourceId = JSON.parse(
      envelope
    ).identity.resource_id;

    await expectError(
      "Reject incorrect resource type",
      ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => client.decryptResource(
        "note",
        resourceId,
        envelope
      )
    );

    await expectError(
      "Reject incorrect resource identifier",
      ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => client.decryptResource(
        "chat",
        crypto.randomUUID(),
        envelope
      )
    );

    await expectError(
      "Reject malformed resource identifier",
      ErrorCode.INVALID_ARGUMENTS,
      () => client.decryptResource(
        "chat",
        "invalid-id",
        envelope
      )
    );

    await expectError(
      "Reject unsupported resource type",
      ErrorCode.INVALID_ARGUMENTS,
      () => client.encryptResource(
        "unsupported",
        content
      )
    );

    const modified = JSON.parse(envelope);

    const ciphertext = modified.content.ciphertext;

    modified.content.ciphertext =
      (ciphertext[0] === "A" ? "B" : "A") +
      ciphertext.slice(1);

    const modifiedEnvelope = JSON.stringify(
      modified
    );

    await expectError(
      "Reject modified ciphertext",
      ErrorCode.DECRYPTION_FAILED,
      () => client.decryptResource(
        "chat",
        resourceId,
        modifiedEnvelope
      )
    );

    await expectError(
      "Reject update of modified ciphertext",
      ErrorCode.DECRYPTION_FAILED,
      () => client.updateResource(
        "chat",
        resourceId,
        modifiedEnvelope,
        content
      )
    );

    await expectError(
      "Reject resource from another vault",
      ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => foreignClient.decryptResource(
        "chat",
        resourceId,
        envelope
      )
    );

    await client.lock();

    await expectError(
      "Reject decryption with locked vault",
      ErrorCode.VAULT_LOCKED,
      () => client.decryptResource(
        "chat",
        resourceId,
        envelope
      )
    );

    await expectError(
      "Reject encryption with locked vault",
      ErrorCode.VAULT_LOCKED,
      () => client.encryptResource(
        "chat",
        content
      )
    );

    await expectError(
      "Reject update with locked vault",
      ErrorCode.VAULT_LOCKED,
      () => client.updateResource(
        "chat",
        resourceId,
        envelope,
        content
      )
    );

    await withBytes(
      "worker-security-passphrase",
      bytes => client.unlock(bytes)
    );

    await verifyResource(
      client,
      "chat",
      resourceId,
      envelope,
      content
    );

    log("[PASS] Resource intact after rejected operations");

    assert(
      client.state === "ready" &&
      foreignClient.state === "ready",
      "Recoverable errors terminated a worker"
    );

    log("[PASS] Both workers remain operational");

    log("");
    log("ALL RESOURCE SECURITY TESTS PASSED");

  } finally {
    content.fill(0);

    client.terminate();
    foreignClient.terminate();
  }
}

async function runTests() {
  output.textContent = "";
  button.disabled = true;

  const started = performance.now();

  try {
    await runVaultTests();

    await runResourceTests();

    await runSecurityTests();

    log("");
    log("ALL WORKER LIFECYCLE TESTS PASSED");

    log(
      `Total execution time: ${(performance.now() - started).toFixed(2)
      } ms`
    );

  } catch (error) {
    log(`[FAIL] ${error.message}`);

  } finally {
    try {
      await cleanupDatabases();
    } catch (error) {
      log(`[FAIL] Database cleanup: ${error.message}`);
    } finally {
      button.disabled = false;
    }
  }
}


button.addEventListener("click", runTests);
