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

async function runBackupTests() {
  log("");
  log("BACKUP EXPORT AND IMPORT TESTS");
  log("");

  const original = createClient();
  const restored = createClient();

  const passphrase =
    "worker-backup-test-passphrase";

  const marker =
    "WORKER_BACKUP_RESOURCE_001";

  const content = encoder.encode(marker);

  try {
    await Promise.all([
      initializeClient(original),
      initializeClient(restored)
    ]);

    await expectError(
      "Reject backup export from empty vault",
      ErrorCode.VAULT_NOT_CONFIGURED,
      () => original.exportBackup()
    );

    const created = await measure(
      "Create original vault",
      () => withBytes(
        passphrase,
        bytes => original.create(bytes)
      )
    );

    const vaultId = await original.vaultId();

    const resourceEnvelope =
      await original.encryptResource(
        "chat",
        content
      );

    const resourceId = JSON.parse(
      resourceEnvelope
    ).identity.resource_id;

    const backup = await measure(
      "Export encrypted backup",
      () => original.exportBackup()
    );

    assert(
      created === null,
      "Create must return null"
    );

    assert(
      !backup.includes(passphrase),
      "Backup contains literal passphrase"
    );

    assert(
      !backup.includes(marker),
      "Backup contains literal resource content"
    );

    log("[PASS] Backup contains no literal test secrets");

    await expectError(
      "Reject import into configured vault",
      ErrorCode.VAULT_ALREADY_CONFIGURED,
      () => withBytes(
        passphrase,
        bytes => original.importBackup(
          backup,
          bytes
        )
      )
    );

    await original.lock();

    assert(
      await original.exportBackup() === backup,
      "Locked vault backup differs"
    );

    log("[PASS] Export backup from locked vault");

    await expectError(
      "Reject malformed backup",
      ErrorCode.INVALID_ENVELOPE,
      () => withBytes(
        passphrase,
        bytes => restored.importBackup(
          "{}",
          bytes
        )
      )
    );

    await expectError(
      "Reject incorrect backup passphrase",
      ErrorCode.DECRYPTION_FAILED,
      () => withBytes(
        "incorrect-passphrase",
        bytes => restored.importBackup(
          backup,
          bytes
        )
      )
    );

    assert(
      await restored.status() === "empty",
      "Failed import changed vault state"
    );

    assert(
      await restored.vaultId() === null,
      "Failed import configured vault identity"
    );

    log("[PASS] Failed import preserves empty state");

    await measure(
      "Import backup into independent worker",
      () => withBytes(
        passphrase,
        bytes => restored.importBackup(
          backup,
          bytes
        )
      )
    );

    assert(
      await restored.status() === "unlocked",
      "Imported vault is not unlocked"
    );

    assert(
      await restored.vaultId() === vaultId,
      "Restored vault identity mismatch"
    );

    assert(
      await restored.exportBackup() ===
      backup,
      "Restored master envelope mismatch"
    );

    log("[PASS] Original vault identity restored");

    await verifyResource(
      restored,
      "chat",
      resourceId,
      resourceEnvelope,
      content
    );

    log("[PASS] Original resource recovered");

    assert(
      await original.status() === "locked",
      "Import affected original worker"
    );

    log("[PASS] Worker vault states remain independent");

    log("");
    log("ALL BACKUP EXPORT AND IMPORT TESTS PASSED");

  } finally {
    content.fill(0);

    original.terminate();
    restored.terminate();
  }
}

async function runPassphraseTests() {
  log("");
  log("PASSPHRASE CHANGE TESTS");
  log("");

  const client = createClient();

  const oldPassphrase =
    "original-worker-passphrase";

  const newPassphrase =
    "updated-worker-passphrase";

  const content = encoder.encode(
    "WORKER_PASSPHRASE_RESOURCE_001"
  );

  try {
    await initializeClient(client);

    const created = await withBytes(
      oldPassphrase,
      bytes => client.create(bytes)
    );

    assert(created === null, "Create must return null");
    const originalEnvelope = await client.exportBackup();
    const vaultId = await client.vaultId();

    const resourceEnvelope =
      await client.encryptResource(
        "note",
        content
      );

    const resourceId = JSON.parse(
      resourceEnvelope
    ).identity.resource_id;

    await expectError(
      "Reject incorrect current passphrase",
      ErrorCode.DECRYPTION_FAILED,
      () => withBytes(
        "incorrect-passphrase",
        current => withBytes(
          newPassphrase,
          next => client.changePassphrase(
            current,
            next
          )
        )
      )
    );

    assert(
      await client.status() === "unlocked",
      "Failed change altered vault state"
    );

    assert(
      await client.exportBackup() ===
      originalEnvelope,
      "Failed change altered master envelope"
    );

    log("[PASS] Failed change preserves vault state");

    await expectError(
      "Reject empty new passphrase",
      ErrorCode.INVALID_ARGUMENTS,
      () => withBytes(
        oldPassphrase,
        current => client.changePassphrase(
          current,
          new Uint8Array()
        )
      )
    );

    await client.lock();

    await expectError(
      "Reject passphrase change with locked vault",
      ErrorCode.VAULT_LOCKED,
      () => withBytes(
        oldPassphrase,
        current => withBytes(
          newPassphrase,
          next => client.changePassphrase(
            current,
            next
          )
        )
      )
    );

    await withBytes(
      oldPassphrase,
      bytes => client.unlock(bytes)
    );

    const changed = await measure(
      "Change vault passphrase",
      () => withBytes(
        oldPassphrase,
        current => withBytes(
          newPassphrase,
          next => client.changePassphrase(
            current,
            next
          )
        )
      )
    );

    assert(changed === null, "Change must return null");
    const updatedEnvelope = await client.exportBackup();
    const before = JSON.parse(
      originalEnvelope
    );

    const after = JSON.parse(
      updatedEnvelope
    );

    assert(
      before.kdf.salt !== after.kdf.salt,
      "KDF salt was not changed"
    );

    assert(
      before.wrapped_key.nonce !==
      after.wrapped_key.nonce,
      "Wrapping nonce was not changed"
    );

    assert(
      before.wrapped_key.ciphertext !==
      after.wrapped_key.ciphertext,
      "Wrapped master key was not changed"
    );

    log("[PASS] Fresh master key wrapping parameters");

    assert(
      await client.vaultId() === vaultId,
      "Passphrase change altered vault identity"
    );

    assert(
      await client.status() === "unlocked",
      "Passphrase change locked vault"
    );

    assert(
      await client.exportBackup() ===
      updatedEnvelope,
      "Updated envelope was not retained"
    );

    log("[PASS] Vault identity and state preserved");

    await verifyResource(
      client,
      "note",
      resourceId,
      resourceEnvelope,
      content
    );

    log("[PASS] Existing resource remains decryptable");

    await client.close();
    await client.initialize();
    assert(await client.status() === "locked", "Reopened vault must be locked");
    assert(await client.exportBackup() === updatedEnvelope, "Committed backup lost");

    await expectError(
      "Reject old passphrase after change",
      ErrorCode.DECRYPTION_FAILED,
      () => withBytes(
        oldPassphrase,
        bytes => client.unlock(bytes)
      )
    );

    await measure(
      "Unlock with new passphrase",
      () => withBytes(
        newPassphrase,
        bytes => client.unlock(bytes)
      )
    );

    await verifyResource(
      client,
      "note",
      resourceId,
      resourceEnvelope,
      content
    );

    log("[PASS] Existing resource recovered after unlock");

    log("");
    log("ALL PASSPHRASE CHANGE TESTS PASSED");

  } finally {
    content.fill(0);

    client.terminate();
  }
}

async function runBackupRevisionTests() {
  log("");
  log("BACKUP REVISION RECOVERY TESTS");
  log("");

  const original = createClient();
  const previous = createClient();
  const updated = createClient();

  const oldPassphrase =
    "previous-backup-passphrase";

  const newPassphrase =
    "updated-backup-passphrase";

  const content = encoder.encode(
    "WORKER_BACKUP_REVISION_RESOURCE_001"
  );

  try {
    await Promise.all([
      initializeClient(original),
      initializeClient(previous),
      initializeClient(updated)
    ]);

    await withBytes(
      oldPassphrase,
      bytes => original.create(bytes)
    );

    const vaultId = await original.vaultId();

    const previousBackup =
      await original.exportBackup();

    await withBytes(
      oldPassphrase,
      current => withBytes(
        newPassphrase,
        next => original.changePassphrase(
          current,
          next
        )
      )
    );

    const updatedBackup =
      await original.exportBackup();

    assert(
      previousBackup !== updatedBackup,
      "Backup did not change"
    );

    log("[PASS] Updated backup differs from previous backup");

    // Create the resource after changing the passphrase.
    const resourceEnvelope =
      await original.encryptResource(
        "file",
        content
      );

    const resourceId = JSON.parse(
      resourceEnvelope
    ).identity.resource_id;

    await expectError(
      "Reject old passphrase for updated backup",
      ErrorCode.DECRYPTION_FAILED,
      () => withBytes(
        oldPassphrase,
        bytes => updated.importBackup(
          updatedBackup,
          bytes
        )
      )
    );

    await expectError(
      "Reject new passphrase for previous backup",
      ErrorCode.DECRYPTION_FAILED,
      () => withBytes(
        newPassphrase,
        bytes => previous.importBackup(
          previousBackup,
          bytes
        )
      )
    );

    await measure(
      "Restore updated backup",
      () => withBytes(
        newPassphrase,
        bytes => updated.importBackup(
          updatedBackup,
          bytes
        )
      )
    );

    assert(
      await updated.vaultId() === vaultId,
      "Updated backup identity mismatch"
    );

    await verifyResource(
      updated,
      "file",
      resourceId,
      resourceEnvelope,
      content
    );

    log("[PASS] Resource recovered from updated backup");

    await measure(
      "Restore previous backup",
      () => withBytes(
        oldPassphrase,
        bytes => previous.importBackup(
          previousBackup,
          bytes
        )
      )
    );

    assert(
      await previous.vaultId() === vaultId,
      "Previous backup identity mismatch"
    );

    await verifyResource(
      previous,
      "file",
      resourceId,
      resourceEnvelope,
      content
    );

    log("[PASS] Previous backup recovers newer resource");

    log("[PASS] Both backup revisions remain recoverable");

    log("");
    log("ALL BACKUP REVISION RECOVERY TESTS PASSED");

  } finally {
    content.fill(0);

    original.terminate();
    previous.terminate();
    updated.terminate();
  }
}

async function runLocalVaultRemovalTests() {
  log("");
  log("LOCAL VAULT REMOVAL TESTS");
  log("");

  const client = createClient();

  const passphrase =
    "local-vault-removal-passphrase";

  const content = encoder.encode(
    "LOCAL_VAULT_REMOVAL_RESOURCE_001"
  );

  try {
    await initializeClient(client);

    await expectError(
      "Reject removal from empty vault",
      ErrorCode.VAULT_NOT_CONFIGURED,
      () => client.removeLocalVault()
    );

    await withBytes(
      passphrase,
      bytes => client.create(bytes)
    );

    const vaultId = await client.vaultId();

    const resourceEnvelope =
      await client.encryptResource(
        "chat",
        content
      );

    const resourceId = JSON.parse(
      resourceEnvelope
    ).identity.resource_id;

    await expectError(
      "Reject removal from unlocked vault",
      ErrorCode.VAULT_ALREADY_UNLOCKED,
      () => client.removeLocalVault()
    );

    assert(
      await client.status() === "unlocked",
      "Rejected removal changed vault state"
    );

    await client.lock();

    const backup = await client.exportBackup();

    const removed = await measure(
      "Remove locked local vault",
      () => client.removeLocalVault()
    );

    assert(
      removed === null,
      "Removal must return null"
    );

    assert(
      await client.status() === "empty",
      "Removed vault must be empty"
    );

    assert(
      await client.vaultId() === null,
      "Removed vault retains an identity"
    );

    assert(
      client.state === "ready",
      "Removal changed client runtime state"
    );

    log("[PASS] Local vault configuration removed");

    await client.close();
    await client.initialize();

    assert(
      await client.status() === "empty",
      "Removed vault recovered from storage"
    );

    assert(
      await client.vaultId() === null,
      "Reinitialized vault retains an identity"
    );

    log("[PASS] Persistent removal verified");

    await measure(
      "Restore removed vault from backup",
      () => withBytes(
        passphrase,
        bytes => client.importBackup(
          backup,
          bytes
        )
      )
    );

    assert(
      await client.status() === "unlocked",
      "Restored vault is not unlocked"
    );

    assert(
      await client.vaultId() === vaultId,
      "Restored vault identity mismatch"
    );

    log("[PASS] Original vault identity restored");

    await verifyResource(
      client,
      "chat",
      resourceId,
      resourceEnvelope,
      content
    );

    log("[PASS] Original encrypted resource recovered");

    // Remove the restored vault and create
    // an independent vault in the same storage.
    await client.lock();
    await client.removeLocalVault();

    await withBytes(
      "replacement-vault-passphrase",
      bytes => client.create(bytes)
    );

    assert(
      await client.status() === "unlocked",
      "Replacement vault is not unlocked"
    );

    assert(
      await client.vaultId() !== vaultId,
      "Replacement vault reused original identity"
    );

    await expectError(
      "Reject original resource in replacement vault",
      ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => client.decryptResource(
        "chat",
        resourceId,
        resourceEnvelope
      )
    );

    log("[PASS] Independent replacement vault created");

    log("");
    log("ALL LOCAL VAULT REMOVAL TESTS PASSED");

  } finally {
    content.fill(0);

    client.terminate();
  }
}

async function runTests() {
  output.textContent = "";
  button.disabled = true;

  const started = performance.now();

  try {
    await runBackupTests();

    await runPassphraseTests();

    await runBackupRevisionTests();

    await runLocalVaultRemovalTests();

    log("");
    log("ALL WORKER BACKUP AND RECOVERY TESTS PASSED");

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
