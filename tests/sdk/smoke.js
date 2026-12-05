
import * as sdk from "../../npm_pkg/index.js";

const {
  ResourceEncryptionClient,
  ResourceEncryptionError,
  ProtocolError,
  ErrorCode
} = sdk;

const output = document.getElementById("output");
const button = document.getElementById("run");
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function log(message) {
  output.textContent += `${message}\n`;
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertStates(actual, expected) {
  assert(
    actual.length === expected.length &&
    actual.every((state, index) => state === expected[index]),
    `Expected states [${expected.join(", ")}], received [${actual.join(", ")}]`
  );
}

async function expectError(operation, type, code) {
  try {
    await operation();
  } catch (error) {
    assert(error instanceof type, `Unexpected error type: ${error}`);
    assert(error.code === code, `Unexpected error code: ${error.code}`);
    return;
  }
  throw new Error(`Expected error: ${code}`);
}

async function verifyContent(client, id, envelope, expected) {
  const content = await client.decryptResource("chat", id, envelope);
  try {
    assert(decoder.decode(content) === expected, "Resource content mismatch");
  } finally {
    content.fill(0);
  }
}

async function deleteDatabase(name) {
  await new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("Database deletion blocked"));
  });
}

async function runTests() {
  button.disabled = true;
  output.textContent = "";
  const started = performance.now();
  const configuration = {
    accountId: "sdk-test",
    databaseName: `resource_encryption_sdk_test_${crypto.randomUUID()}`
  };
  const passphrase = encoder.encode("synthetic-sdk-passphrase");
  const original = encoder.encode("SDK_TEST_RESOURCE_001");
  const updated = encoder.encode("SDK_TEST_RESOURCE_002");
  let client;
  let passed = false;

  try {
    const expectedExports = [
      "DEFAULT_DATABASE_NAME", "ErrorCode", "MAX_ACCOUNT_ID_LENGTH",
      "MAX_DATABASE_NAME_LENGTH", "MAX_MASTER_ENVELOPE_SIZE",
      "MAX_PASSPHRASE_SIZE", "MAX_RESOURCE_CONTENT_SIZE",
      "MAX_RESOURCE_ENVELOPE_SIZE", "ProtocolError",
      "ResourceEncryptionClient", "ResourceEncryptionError"
    ];
    assert(JSON.stringify(Object.keys(sdk).sort()) ===
      JSON.stringify(expectedExports), "Public exports mismatch");
    log("[PASS] Public exports (11)");

    client = new ResourceEncryptionClient(configuration);

    assert(
      typeof client.removeLocalVault === "function",
      "Missing local vault removal method"
    );

    log("[PASS] Public local vault removal method");

    const states = [];

    const unsubscribe = client.subscribeState(
      state => states.push(state)
    );

    assert(typeof unsubscribe === "function", "Missing unsubscribe function");
    assertStates(states, ["initializing"]);
    log("[PASS] Synchronous initial state notification");

    const independentStates = [];

    const listener = state => independentStates.push(state);

    const unsubscribeFirst = client.subscribeState(listener);
    const unsubscribeSecond = client.subscribeState(listener);

    assertStates(independentStates, ["initializing", "initializing"]);

    unsubscribeFirst();
    unsubscribeFirst();

    await client.ready();
    assert(client.state === "ready", "Client not ready");
    assert(await client.status() === "uninitialized", "Unexpected initial state");
    log("[PASS] Packaged Worker and WASM initialized");

    assertStates(states, ["initializing", "ready"]);
    log("[PASS] Client readiness notification");

    assertStates(independentStates, ["initializing", "initializing", "ready"]);

    unsubscribeSecond();

    log("[PASS] Independent subscriptions and unsubscription");

    const lateStates = [];

    const unsubscribeLate = client.subscribeState(
      state => lateStates.push(state)
    );

    assertStates(lateStates, ["ready"]);
    log("[PASS] Late readiness subscription");

    const version = await client.libraryVersion();
    const format = await client.formatVersion();
    assert(typeof version === "string" && version.length > 0, "Invalid library version");
    assert(Number.isInteger(format) && format > 0, "Invalid format version");
    log(`[PASS] Library ${version}, format ${format}`);

    await client.initialize();
    assert(await client.status() === "empty", "Expected empty vault");
    await client.create(passphrase);
    assert(await client.status() === "unlocked", "Expected unlocked vault");
    const vaultId = await client.vaultId();
    assert(typeof vaultId === "string" && vaultId.length > 0, "Missing vault identity");
    log("[PASS] Persistent vault created");

    const envelope = await client.encryptResource("chat", original);
    const id = JSON.parse(envelope).identity.resource_id;
    await verifyContent(client, id, envelope, decoder.decode(original));
    log("[PASS] Resource encryption and decryption");
    const revision = await client.updateResource("chat", id, envelope, updated);
    assert(JSON.parse(revision).identity.resource_id === id, "Resource identity changed");
    await verifyContent(client, id, revision, decoder.decode(updated));
    log("[PASS] Resource update");

    await expectError(() => client.encryptResource("chat", "invalid"),
      ProtocolError, ErrorCode.INVALID_ARGUMENTS);
    log("[PASS] Public protocol error");
    await client.lock();
    assert(await client.status() === "locked", "Expected locked vault");
    await expectError(() => client.decryptResource("chat", id, revision),
      ResourceEncryptionError, ErrorCode.VAULT_LOCKED);
    assert(client.state === "ready", "Recoverable error terminated client");
    log("[PASS] Public runtime error");
    await client.unlock(passphrase);
    await verifyContent(client, id, revision, decoder.decode(updated));
    log("[PASS] Unlock and resource recovery");
    const backup = await client.exportBackup();
    assert(typeof backup === "string" && backup.length > 0, "Missing backup");
    log("[PASS] Backup export");

    assertStates(states, ["initializing", "ready"]);
    assertStates(lateStates, ["ready"]);
    assertStates(independentStates, ["initializing", "initializing", "ready"]);
    log("[PASS] Runtime state preserved during vault operations and recoverable errors");

    client.terminate();
    await expectError(() => client.status(), ResourceEncryptionError,
      ErrorCode.WORKER_TERMINATED);
    log("[PASS] Client termination");

    client.terminate();

    assert(client.state === "terminated", "Expected terminated client");
    assertStates(states, ["initializing", "ready", "terminated"]);
    assertStates(lateStates, ["ready", "terminated"]);
    assertStates(independentStates, ["initializing", "initializing", "ready"]);
    log("[PASS] Terminal notification and duplicate suppression");

    unsubscribe();
    unsubscribeLate();

    const terminalStates = [];

    const unsubscribeTerminal = client.subscribeState(
      state => terminalStates.push(state)
    );

    assert(typeof unsubscribeTerminal === "function", "Missing terminal unsubscribe function");
    assertStates(terminalStates, ["terminated"]);

    client.terminate();

    unsubscribeTerminal();
    unsubscribeTerminal();

    assertStates(terminalStates, ["terminated"]);
    log("[PASS] Late terminal subscription");

    client = new ResourceEncryptionClient(configuration);

    const recoveryStates = [];

    const unsubscribeRecovery = client.subscribeState(
      state => recoveryStates.push(state)
    );

    assertStates(recoveryStates, ["initializing"]);

    await client.ready();
    await client.initialize();

    assert(await client.status() === "locked", "Expected persisted locked vault");
    assert(await client.vaultId() === vaultId, "Vault identity changed");

    await client.unlock(passphrase);

    assert(await client.exportBackup() === backup, "Backup changed");

    await verifyContent(client, id, revision, decoder.decode(updated));
    log("[PASS] Persistent recovery in new Worker");

    await client.lock();

    assert(
      await client.status() === "locked",
      "Expected locked vault before removal"
    );

    assert(
      await client.removeLocalVault() === null,
      "Unexpected removal result"
    );

    assert(
      await client.status() === "empty",
      "Expected empty vault after removal"
    );

    assert(
      await client.vaultId() === null,
      "Removed vault retains an identity"
    );

    log("[PASS] Local vault removal");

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

    log("[PASS] Persistent local vault removal");

    await client.importBackup(backup, passphrase);

    assert(
      await client.status() === "unlocked",
      "Expected unlocked restored vault"
    );

    assert(
      await client.vaultId() === vaultId,
      "Restored vault identity mismatch"
    );

    log("[PASS] Backup restoration after removal");

    await verifyContent(
      client,
      id,
      revision,
      decoder.decode(updated)
    );

    log("[PASS] Resource recovery after local vault removal");

    assert(client.state === "ready", "Client not ready");

    assertStates(
      recoveryStates,
      ["initializing", "ready"]
    );

    log("[PASS] Runtime state preserved during removal and restoration");

    await client.close();

    assert(await client.status() === "uninitialized", "Expected closed vault");
    log("[PASS] Close vault");

    assertStates(recoveryStates, ["initializing", "ready"]);

    client.terminate();

    assertStates(recoveryStates, ["initializing", "ready", "terminated"]);
    assertStates(states, ["initializing", "ready", "terminated"]);
    assertStates(lateStates, ["ready", "terminated"]);
    assertStates(terminalStates, ["terminated"]);
    assertStates(independentStates, ["initializing", "initializing", "ready"]);

    unsubscribeRecovery();

    log("[PASS] Independent lifecycle of replacement client");

    passed = true;
  } catch (error) {
    log(`[FAIL] ${error.stack ?? error.message}`);
  } finally {
    client?.terminate();
    passphrase.fill(0);
    original.fill(0);
    updated.fill(0);
    try {
      await deleteDatabase(configuration.databaseName);
      log("[PASS] Test database removed");
    } catch (error) {
      passed = false;
      log(`[FAIL] Database cleanup: ${error.message}`);
    }
    if (passed) log("ALL STANDALONE SDK TESTS PASSED");
    log(`Total execution time: ${(performance.now() - started).toFixed(2)} ms`);
    button.disabled = false;
  }
}

button.addEventListener("click", runTests);
