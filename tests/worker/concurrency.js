import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";

import {
  ErrorCode
} from "../../browser/protocol.js";


const output = document.getElementById("output");
const button = document.getElementById("run");

const encoder = new TextEncoder();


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

async function withClients(operation) {
  const databaseName = `resource_encryption_test_${crypto.randomUUID()}`;
  const clients = [];

  function createClient(accountId = "test-account") {
    const client = new ResourceEncryptionClient({ accountId, databaseName });
    clients.push(client);
    return client;
  }

  try {
    await operation(createClient, databaseName);
  } finally {
    for (const client of clients) {
      client.terminate();
    }

    await deleteDatabase(databaseName);
    log("[PASS] Test database removed");
  }
}


async function check(label, condition) {
  assert(await condition, label);
  log(`[PASS] ${label}`);
}


async function verifyResource(client, type, envelope, content) {
  await withBytes(content, async expected => {
    const actual = await client.decryptResource(
      type, getResourceId(envelope), envelope
    );

    try {
      assertBytesEqual(actual, expected);
    } finally {
      actual.fill(0);
    }
  });
}


async function createSharedVault(createClient) {
  const a = createClient();
  const b = createClient();

  await Promise.all([a.ready(), b.ready()]);
  await a.initialize();
  await withBytes("shared-passphrase", bytes => a.create(bytes));
  await b.initialize();

  return { a, b };
}


async function testSharedVault() {
  log("SHARED VAULT ACCESS TESTS");

  await withClients(async createClient => {
    const { a, b } = await createSharedVault(createClient);
    const id = await a.vaultId();

    await check("Shared vault identity", id !== null && id === await b.vaultId());
    await check("Second client starts locked", await b.status() === "locked");
    await expectError("Reject incorrect passphrase", ErrorCode.DECRYPTION_FAILED,
      () => withBytes("wrong-passphrase", bytes => b.unlock(bytes)));
    await withBytes("shared-passphrase", bytes => b.unlock(bytes));
    await check("Both clients unlocked",
      (await Promise.all([a.status(), b.status()])).every(status => status === "unlocked"));

    const [chat, note] = await Promise.all([
      withBytes("shared chat", bytes => a.encryptResource("chat", bytes)),
      withBytes("shared note", bytes => b.encryptResource("note", bytes))
    ]);
    await Promise.all([
      verifyResource(b, "chat", chat, "shared chat"),
      verifyResource(a, "note", note, "shared note")
    ]);
    log("[PASS] Concurrent encryption and bidirectional resource access");

    const updated = await withBytes("updated chat", bytes =>
      b.updateResource("chat", getResourceId(chat), chat, bytes));
    await check("Cross-client update preserves identity", getResourceId(updated) === getResourceId(chat));
    await verifyResource(a, "chat", updated, "updated chat");
    await verifyResource(a, "chat", chat, "shared chat");
    log("[PASS] Updated and previous resource revisions recovered");
    await check("Shared backup snapshot", await a.exportBackup() === await b.exportBackup());
  });

  log("ALL SHARED VAULT ACCESS TESTS PASSED\n");
}


async function testIndependentLifecycle() {
  log("INDEPENDENT CLIENT LIFECYCLE TESTS");

  await withClients(async createClient => {
    const { a, b } = await createSharedVault(createClient);
    await withBytes("shared-passphrase", bytes => b.unlock(bytes));
    const envelope = await withBytes("persistent note", bytes => a.encryptResource("note", bytes));
    const id = await a.vaultId();

    await a.lock();
    await check("First client locked", await a.status() === "locked");
    await expectError("Locked client cannot decrypt", ErrorCode.VAULT_LOCKED,
      () => a.decryptResource("note", getResourceId(envelope), envelope));
    await verifyResource(b, "note", envelope, "persistent note");
    await check("Second client remains unlocked", await b.status() === "unlocked");

    await a.close();
    await check("Closed client uninitialized", await a.status() === "uninitialized");
    await expectError("Closed client cannot decrypt", ErrorCode.VAULT_NOT_INITIALIZED,
      () => a.decryptResource("note", getResourceId(envelope), envelope));
    await verifyResource(b, "note", envelope, "persistent note");
    log("[PASS] Closing first client preserves second client access");

    await a.initialize();
    await check("Reinitialized client locked with original identity",
      await a.status() === "locked" && await a.vaultId() === id);
    await withBytes("shared-passphrase", bytes => a.unlock(bytes));
    await verifyResource(a, "note", envelope, "persistent note");
    log("[PASS] Reinitialized client recovers original resource");

    a.terminate();
    await verifyResource(b, "note", envelope, "persistent note");
    log("[PASS] Terminating first client preserves second client access");
  });

  log("ALL INDEPENDENT CLIENT LIFECYCLE TESTS PASSED\n");
}


async function testAccountIsolation() {
  log("ACCOUNT ISOLATION TESTS");

  await withClients(async createClient => {
    const a = createClient("account-a");
    const b = createClient("account-b");
    await Promise.all([a.ready(), b.ready()]);
    await a.initialize();
    await withBytes("same-passphrase", bytes => a.create(bytes));
    await b.initialize();
    await check("Other account remains empty", await b.status() === "empty");
    await withBytes("same-passphrase", bytes => b.create(bytes));
    const idA = await a.vaultId();
    const idB = await b.vaultId();
    await check("Distinct vault identities", idA !== null && idB !== null && idA !== idB);

    const [first, second] = await Promise.all([
      withBytes("account a content", bytes => a.encryptResource("chat", bytes)),
      withBytes("account b content", bytes => b.encryptResource("chat", bytes))
    ]);
    await verifyResource(a, "chat", first, "account a content");
    await verifyResource(b, "chat", second, "account b content");
    log("[PASS] Both accounts recover their own resources");
    await expectError("Account A rejects account B resource", ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => a.decryptResource("chat", getResourceId(second), second));
    await expectError("Account B rejects account A resource", ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => b.decryptResource("chat", getResourceId(first), first));

    await a.close();
    await b.close();
    await Promise.all([a.initialize(), b.initialize()]);
    await check("Both accounts restore their own identities",
      await a.vaultId() === idA && await b.vaultId() === idB);
    await Promise.all([
      withBytes("same-passphrase", bytes => a.unlock(bytes)),
      withBytes("same-passphrase", bytes => b.unlock(bytes))
    ]);
    await verifyResource(a, "chat", first, "account a content");
    await verifyResource(b, "chat", second, "account b content");
    log("[PASS] Both accounts recover resources after reopening");
  });

  log("ALL ACCOUNT ISOLATION TESTS PASSED\n");
}


async function changePassphrase(client, next) {
  await withBytes("shared-passphrase", current =>
    withBytes(next, bytes => client.changePassphrase(current, bytes)));
}


async function recoverChangedVault(client, id, passphrase, envelope) {
  await check("Conflicting vault invalidated",
    await client.status() === "uninitialized" && await client.vaultId() === null);
  await client.initialize();
  await check("Original vault identity recovered",
    await client.status() === "locked" && await client.vaultId() === id);
  await expectError("Reject previous passphrase", ErrorCode.DECRYPTION_FAILED,
    () => withBytes("shared-passphrase", bytes => client.unlock(bytes)));
  await withBytes(passphrase, bytes => client.unlock(bytes));
  await verifyResource(client, "note", envelope, "original note");
  log("[PASS] Committed passphrase and original resource recovered");
}


async function testStaleLockedClient() {
  log("STALE LOCKED CLIENT TESTS");

  await withClients(async createClient => {
    const { a, b } = await createSharedVault(createClient);
    const id = await a.vaultId();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    await changePassphrase(a, "updated-passphrase");
    await check("Second client retains locked snapshot", await b.status() === "locked");
    await expectError("Reject stale unlock", ErrorCode.VAULT_CONFLICT,
      () => withBytes("shared-passphrase", bytes => b.unlock(bytes)));
    await recoverChangedVault(b, id, "updated-passphrase", envelope);
  });

  log("ALL STALE LOCKED CLIENT TESTS PASSED\n");
}


async function testStaleUnlockedClient() {
  log("STALE UNLOCKED CLIENT TESTS");

  await withClients(async createClient => {
    const { a, b } = await createSharedVault(createClient);
    const id = await a.vaultId();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    const c = createClient();
    const d = createClient();
    await Promise.all([c.ready(), d.ready()]);
    await Promise.all([c.initialize(), d.initialize()]);
    await Promise.all([b, c, d].map(client =>
      withBytes("shared-passphrase", bytes => client.unlock(bytes))));
    await changePassphrase(a, "updated-passphrase");
    await expectError("Reject stale decryption", ErrorCode.VAULT_CONFLICT,
      () => b.decryptResource("note", getResourceId(envelope), envelope));
    await expectError("Reject stale encryption", ErrorCode.VAULT_CONFLICT,
      () => withBytes("new note", bytes => c.encryptResource("note", bytes)));
    await expectError("Reject stale update", ErrorCode.VAULT_CONFLICT,
      () => withBytes("updated note", bytes => d.updateResource("note", getResourceId(envelope), envelope, bytes)));
    for (const client of [b, c, d]) {
      await recoverChangedVault(client, id, "updated-passphrase", envelope);
    }
    await verifyResource(a, "note", envelope, "original note");
    log("[PASS] Winning client remains operational");
  });

  log("ALL STALE UNLOCKED CLIENT TESTS PASSED\n");
}


async function testStaleBackupExport() {
  log("STALE BACKUP EXPORT TESTS");

  await withClients(async createClient => {
    const { a, b } = await createSharedVault(createClient);
    const c = createClient();
    await c.ready();
    await c.initialize();
    await withBytes("shared-passphrase", bytes => c.unlock(bytes));
    const id = await a.vaultId();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    const original = await a.exportBackup();
    await changePassphrase(a, "updated-passphrase");
    const committed = await a.exportBackup();
    await check("Committed backup changed", original !== committed);
    await expectError("Reject stale locked backup export", ErrorCode.VAULT_CONFLICT,
      () => b.exportBackup());
    await expectError("Reject stale unlocked backup export", ErrorCode.VAULT_CONFLICT,
      () => c.exportBackup());
    for (const client of [b, c]) {
      await recoverChangedVault(client, id, "updated-passphrase", envelope);
      await check("Recovered backup matches committed backup", await client.exportBackup() === committed);
    }
  });

  log("ALL STALE BACKUP EXPORT TESTS PASSED\n");
}


async function testConcurrentPassphraseChanges() {
  log("CONCURRENT PASSPHRASE CHANGE TESTS");

  await withClients(async createClient => {
    const { a, b } = await createSharedVault(createClient);
    await withBytes("shared-passphrase", bytes => b.unlock(bytes));
    const id = await a.vaultId();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    const clients = [a, b];
    const passphrases = ["first-new-passphrase", "second-new-passphrase"];
    const results = await Promise.allSettled(clients.map((client, i) =>
      changePassphrase(client, passphrases[i])));
    const winnerIndex = results.findIndex(result => result.status === "fulfilled");
    await check("Exactly one passphrase change succeeds",
      results.filter(result => result.status === "fulfilled").length === 1);
    const loserIndex = 1 - winnerIndex;
    const winner = clients[winnerIndex];
    const loser = clients[loserIndex];
    await check("Losing change reports vault conflict",
      results[loserIndex].status === "rejected" && results[loserIndex].reason.code === ErrorCode.VAULT_CONFLICT);
    await check("Winning vault remains unlocked", await winner.status() === "unlocked");
    const committed = await winner.exportBackup();
    await recoverChangedVault(loser, id, passphrases[winnerIndex], envelope);
    await check("Both clients agree on committed backup", await loser.exportBackup() === committed);
    await loser.lock();
    await expectError("Reject losing candidate passphrase", ErrorCode.DECRYPTION_FAILED,
      () => withBytes(passphrases[loserIndex], bytes => loser.unlock(bytes)));
    await withBytes(passphrases[winnerIndex], bytes => loser.unlock(bytes));
    await verifyResource(winner, "note", envelope, "original note");
    await verifyResource(loser, "note", envelope, "original note");
    log("[PASS] Both clients recover original resource with winning passphrase");
  });

  log("ALL CONCURRENT PASSPHRASE CHANGE TESTS PASSED\n");
}


async function prepareBackup(createClient, accountId, passphrase, content) {
  const source = createClient(accountId);
  await source.ready();
  await source.initialize();
  await withBytes(passphrase, bytes => source.create(bytes));
  const id = await source.vaultId();
  const envelope = await withBytes(content, bytes => source.encryptResource("note", bytes));
  const backup = await source.exportBackup();
  await source.close();
  return { id, envelope, backup, content };
}


async function verifyConcurrentInstallation(createClient, modes) {
  const clients = [createClient(), createClient()];
  const passphrases = ["first-installation-passphrase", "second-installation-passphrase"];
  const candidates = [null, null];

  for (let i = 0; i < modes.length; i++) {
    if (modes[i] === "restore") {
      candidates[i] = await prepareBackup(
        createClient, `source-${i}`, passphrases[i], `source note ${i}`
      );
    }
  }

  await Promise.all(clients.map(client => client.ready()));
  await Promise.all(clients.map(client => client.initialize()));
  await check("Both clients start empty",
    (await Promise.all(clients.map(client => client.status()))).every(status => status === "empty"));

  const results = await Promise.allSettled(clients.map((client, i) =>
    withBytes(passphrases[i], bytes => modes[i] === "restore"
      ? client.importBackup(candidates[i].backup, bytes)
      : client.create(bytes))));

  await check("Exactly one installation succeeds",
    results.filter(result => result.status === "fulfilled").length === 1);
  const winnerIndex = results.findIndex(result => result.status === "fulfilled");
  const loserIndex = 1 - winnerIndex;
  const winner = clients[winnerIndex];
  const loser = clients[loserIndex];
  await check("Losing installation reports existing vault",
    results[loserIndex].status === "rejected" &&
    results[loserIndex].reason.code === ErrorCode.VAULT_ALREADY_EXISTS);
  await check("Losing vault invalidated",
    await loser.status() === "uninitialized" && await loser.vaultId() === null);
  await check("Winning vault remains unlocked", await winner.status() === "unlocked");

  const id = await winner.vaultId();
  const committed = await winner.exportBackup();
  const candidate = candidates[winnerIndex];
  if (candidate) {
    await check("Restored identity and backup preserved",
      id === candidate.id && committed === candidate.backup);
    await verifyResource(winner, "note", candidate.envelope, candidate.content);
    log("[PASS] Original backup resource recovered");
  } else {
    await check("New vault identity assigned", id !== null);
  }

  const envelope = await withBytes("winning note", bytes => winner.encryptResource("note", bytes));
  await loser.initialize();
  await check("Losing client recovers winning identity",
    await loser.status() === "locked" && await loser.vaultId() === id);
  await expectError("Reject losing installation passphrase", ErrorCode.DECRYPTION_FAILED,
    () => withBytes(passphrases[loserIndex], bytes => loser.unlock(bytes)));
  await withBytes(passphrases[winnerIndex], bytes => loser.unlock(bytes));
  await verifyResource(loser, "note", envelope, "winning note");
  log("[PASS] Losing client recovers winning resource");
  if (candidate) {
    await verifyResource(loser, "note", candidate.envelope, candidate.content);
    log("[PASS] Losing client recovers original backup resource");
  }
  if (candidates[loserIndex]) {
    const rejected = candidates[loserIndex].envelope;
    await expectError("Reject losing backup resource", ErrorCode.RESOURCE_IDENTITY_MISMATCH,
      () => loser.decryptResource("note", getResourceId(rejected), rejected));
  }

  await winner.close();
  await loser.close();
  await Promise.all(clients.map(client => client.initialize()));
  await check("Both clients recover committed identity",
    (await Promise.all(clients.map(client => client.vaultId()))).every(value => value === id));
  await check("Committed backup unchanged after reopening",
    (await Promise.all(clients.map(client => client.exportBackup()))).every(value => value === committed));
  await Promise.all(clients.map(client =>
    withBytes(passphrases[winnerIndex], bytes => client.unlock(bytes))));
  await Promise.all(clients.map(client => verifyResource(client, "note", envelope, "winning note")));
  log("[PASS] Both clients recover winning resource after reopening");
}


async function testConcurrentCreation() {
  log("CONCURRENT VAULT CREATION TESTS");
  await withClients(createClient => verifyConcurrentInstallation(createClient, ["create", "create"]));
  log("ALL CONCURRENT VAULT CREATION TESTS PASSED\n");
}


async function testConcurrentRestoration() {
  log("CONCURRENT BACKUP RESTORATION TESTS");
  await withClients(createClient => verifyConcurrentInstallation(createClient, ["restore", "restore"]));
  log("ALL CONCURRENT BACKUP RESTORATION TESTS PASSED\n");
}


async function testMixedInstallation() {
  log("MIXED VAULT INSTALLATION TESTS");
  await withClients(createClient => verifyConcurrentInstallation(createClient, ["create", "restore"]));
  log("ALL MIXED VAULT INSTALLATION TESTS PASSED\n");
}



async function openTestDatabase(name) {
  return withDeadline(new Promise((resolve, reject) => {
    const request = indexedDB.open(name);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  }));
}


async function editRecord(name, edit) {
  const db = await openTestDatabase(name);
  try {
    await withDeadline(new Promise((resolve, reject) => {
      const tx = db.transaction("vaults", "readwrite");
      tx.oncomplete = resolve;
      tx.onabort = () => reject(tx.error || new Error("Transaction aborted"));
      const store = tx.objectStore("vaults");
      const request = store.get("test-account");
      request.onsuccess = () => {
        try {
          assert(request.result, "Expected existing record");
          edit(store, request.result);
        } catch (error) {
          tx.abort();
          reject(error);
        }
      };
    }));
  } finally {
    db.close();
  }
}


async function testExternalRemoval() {
  log("EXTERNAL VAULT REMOVAL TESTS");
  await withClients(async (createClient, name) => {
    const { a, b } = await createSharedVault(createClient);
    const backup = await a.exportBackup();
    const id = await a.vaultId();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    await editRecord(name, store => store.delete("test-account"));
    await expectError("Reject removed vault resource access", ErrorCode.VAULT_CONFLICT,
      () => a.decryptResource("note", getResourceId(envelope), envelope));
    await expectError("Reject removed vault unlock", ErrorCode.VAULT_CONFLICT,
      () => withBytes("shared-passphrase", bytes => b.unlock(bytes)));
    await check("Both removed vault snapshots invalidated",
      await a.status() === "uninitialized" && await b.status() === "uninitialized");
    await a.initialize();
    await check("Removed vault recovers as empty", await a.status() === "empty");
    await withBytes("shared-passphrase", bytes => a.importBackup(backup, bytes));
    await check("Backup restores original identity", await a.vaultId() === id);
    await verifyResource(a, "note", envelope, "original note");
    log("[PASS] Original resource recovered from backup");
  });
  log("ALL EXTERNAL VAULT REMOVAL TESTS PASSED\n");
}


async function testExternalReplacement() {
  log("EXTERNAL VAULT REPLACEMENT TESTS");
  await withClients(async (createClient, name) => {
    const { a, b } = await createSharedVault(createClient);
    const id = await a.vaultId();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    await editRecord(name, (store, record) => {
      record.generation_id = crypto.randomUUID();
      store.put(record);
    });
    await expectError("Reject replaced generation", ErrorCode.VAULT_CONFLICT, () => a.exportBackup());
    await expectError("Reject replaced generation unlock", ErrorCode.VAULT_CONFLICT,
      () => withBytes("shared-passphrase", bytes => b.unlock(bytes)));
    await check("Both replaced snapshots invalidated",
      await a.status() === "uninitialized" && await b.status() === "uninitialized");
    for (const client of [a, b]) {
      await client.initialize();
      await check("Replacement preserves cryptographic identity", await client.vaultId() === id);
      await withBytes("shared-passphrase", bytes => client.unlock(bytes));
      await verifyResource(client, "note", envelope, "original note");
    }
    log("[PASS] Both clients recover replacement generation");
  });
  log("ALL EXTERNAL VAULT REPLACEMENT TESTS PASSED\n");
}


async function testStorageInvalidation() {
  log("STORAGE INVALIDATION TESTS");
  await withClients(async (createClient, name) => {
    const { a, b } = await createSharedVault(createClient);
    const backup = await a.exportBackup();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    await deleteDatabase(name);
    await expectError("Reject access after database deletion", ErrorCode.STORAGE_NOT_OPEN,
      () => a.exportBackup());
    await expectError("Reject unlock after database deletion", ErrorCode.STORAGE_NOT_OPEN,
      () => withBytes("shared-passphrase", bytes => b.unlock(bytes)));
    await check("Both invalidated clients uninitialized",
      await a.status() === "uninitialized" && await b.status() === "uninitialized");
    await a.initialize();
    await check("Recreated database empty", await a.status() === "empty");
    await withBytes("shared-passphrase", bytes => a.importBackup(backup, bytes));
    await verifyResource(a, "note", envelope, "original note");
    log("[PASS] Resource recovered after database recreation");
  });
  log("ALL STORAGE INVALIDATION TESTS PASSED\n");
}


async function holdStorage(name) {
  const db = await openTestDatabase(name);
  const tx = db.transaction("vaults", "readwrite");
  let released = false;
  const done = new Promise((resolve, reject) => {
    tx.oncomplete = resolve;
    tx.onabort = () => reject(tx.error || new Error("Barrier aborted"));
  });
  done.catch(() => {});
  try {
    await withDeadline(new Promise((resolve, reject) => {
      const store = tx.objectStore("vaults");
      function hold() {
        if (released) return;
        const request = store.get("test-account");
        request.onsuccess = () => { resolve(); hold(); };
        request.onerror = () => reject(request.error);
      }
      hold();
    }));
  } catch (error) {
    released = true;
    db.close();
    throw error;
  }
  return async () => {
    released = true;
    try { await withDeadline(done); } finally { db.close(); }
  };
}


async function interruptOperation(client, name, operation) {
  const release = await holdStorage(name);
  try {
    const pending = operation();
    const rejected = expectError("Interrupted request rejected", ErrorCode.WORKER_TERMINATED, () => pending);
    // Give the Worker an opportunity to dispatch the request. The barrier,
    // not this delay, prevents storage completion. Dispatch is not proven.
    await new Promise(resolve => setTimeout(resolve, 50));
    client.terminate();
    await rejected;
  } finally {
    client.terminate();
    await release();
  }
}


async function testInterruptedInstallation(mode) {
  log(`INTERRUPTED ${mode.toUpperCase()} TESTS`);
  await withClients(async (createClient, name) => {
    const candidate = mode === "restoration"
      ? await prepareBackup(createClient, "source", "install-passphrase", "source note") : null;
    const a = createClient();
    await a.ready();
    await a.initialize();
    await interruptOperation(a, name, () => withBytes("install-passphrase", bytes =>
      candidate ? a.importBackup(candidate.backup, bytes) : a.create(bytes)));
    const b = createClient();
    await b.ready();
    await b.initialize();
    const status = await b.status();
    await check("Recovered installation is empty or locked", status === "empty" || status === "locked");
    log(`Recovered state: ${status}`);
    if (status === "empty") {
      await withBytes("install-passphrase", bytes => candidate
        ? b.importBackup(candidate.backup, bytes) : b.create(bytes));
    } else {
      await withBytes("install-passphrase", bytes => b.unlock(bytes));
    }
    if (candidate) {
      await check("Restored backup identity preserved", await b.vaultId() === candidate.id);
      await verifyResource(b, "note", candidate.envelope, candidate.content);
    }
    const envelope = await withBytes("recovered note", bytes => b.encryptResource("note", bytes));
    await verifyResource(b, "note", envelope, "recovered note");
    log("[PASS] Recovered installation operational");
  });
  log(`ALL INTERRUPTED ${mode.toUpperCase()} TESTS PASSED\n`);
}


async function testInterruptedPassphraseChange() {
  log("INTERRUPTED PASSPHRASE CHANGE TESTS");
  await withClients(async (createClient, name) => {
    const { a, b } = await createSharedVault(createClient);
    const id = await a.vaultId();
    const original = await a.exportBackup();
    const envelope = await withBytes("original note", bytes => a.encryptResource("note", bytes));
    await interruptOperation(a, name, () => changePassphrase(a, "updated-passphrase"));
    await b.initialize();
    await check("Recovered vault identity preserved", await b.vaultId() === id && await b.status() === "locked");
    const committed = await b.exportBackup();
    const unchanged = committed === original;
    log(`Recovered revision: ${unchanged ? "original" : "updated"}`);
    await expectError("Reject noncommitted passphrase", ErrorCode.DECRYPTION_FAILED,
      () => withBytes(unchanged ? "updated-passphrase" : "shared-passphrase", bytes => b.unlock(bytes)));
    await withBytes(unchanged ? "shared-passphrase" : "updated-passphrase", bytes => b.unlock(bytes));
    await verifyResource(b, "note", envelope, "original note");
    log("[PASS] Committed passphrase recovers original resource");
  });
  log("ALL INTERRUPTED PASSPHRASE CHANGE TESTS PASSED\n");
}


async function runTests() {
  button.disabled = true;
  output.textContent = "";
  const start = performance.now();

  try {
    await testSharedVault();
    await testIndependentLifecycle();
    await testAccountIsolation();
    await testStaleLockedClient();
    await testStaleUnlockedClient();
    await testStaleBackupExport();
    await testConcurrentPassphraseChanges();
    await testConcurrentCreation();
    await testConcurrentRestoration();
    await testMixedInstallation();
    await testExternalRemoval();
    await testExternalReplacement();
    await testStorageInvalidation();
    await testInterruptedInstallation("creation");
    await testInterruptedPassphraseChange();
    await testInterruptedInstallation("restoration");
    log("ALL WORKER CONCURRENCY TESTS PASSED");
  } catch (error) {
    log(`[FAIL] ${error.stack || error.message || error}`);
    console.error(error);
  } finally {
    log(`Total execution time: ${(performance.now() - start).toFixed(2)} ms`);
    button.disabled = false;
  }
}

button.addEventListener("click", runTests);
