import {
  Operation as Op,
  ErrorCode as Code,
  WorkerEvent,
  MAX_RESOURCE_CONTENT_SIZE,
  createConfiguration,
  createRequest,
  validateResponse,
  validateOperationResult
} from "../../browser/protocol.js";

const output = document.getElementById("output");
const button = document.getElementById("run");
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const password = () => encoder.encode("worker-test-passphrase");
const newPassword = () => encoder.encode("worker-test-new-passphrase");
const TIMEOUT = 120000;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function equal(actual, expected) {
  assert(actual === expected, `Expected ${expected}, received ${actual}`);
}

// Keep a mailbox so responses arriving before a waiter are not lost.
function connect() {
  const worker = new Worker(new URL(
    "../../browser/resource_encryption.worker.js", import.meta.url
  ), { type: "module" });
  const inbox = [];
  let waiter = null;
  let failure = null;
  let nextId = 1;

  function fail(error) {
    failure = error;
    waiter?.reject(error);
  }

  worker.addEventListener("message", event => {
    try {
      validateResponse(event.data);
      if (waiter) waiter.resolve(event.data);
      else inbox.push(event.data);
    } catch (error) {
      fail(error);
    }
  });
  worker.addEventListener("error", event => {
    event.preventDefault();
    fail(new Error(event.message || "Worker runtime error"));
  });
  worker.addEventListener("messageerror", () => fail(new Error("Message error")));

  function receive() {
    if (failure) return Promise.reject(failure);
    if (inbox.length) return Promise.resolve(inbox.shift());
    assert(!waiter, "Only one mailbox reader is supported");
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => finish(reject, new Error("Worker response timed out")), TIMEOUT);
      function finish(callback, value) {
        clearTimeout(timer);
        waiter = null;
        callback(value);
      }
      waiter = {
        resolve: value => finish(resolve, value),
        reject: error => finish(reject, error)
      };
    });
  }

  function send(operation, args = []) {
    const request = createRequest(nextId++, operation, args);
    worker.postMessage(request, args.filter(arg => arg instanceof Uint8Array).map(arg => arg.buffer));
    return request;
  }

  async function result(request, expectedError) {
    const response = await receive();
    equal(response.id, request.id);
    if (expectedError) {
      equal(response.ok, false);
      equal(response.error.code, expectedError);
      return;
    }
    assert(response.ok, `Operation ${request.operation} failed: ${response.error?.code}`);
    validateOperationResult(request.operation, response.result);
    return response.result;
  }

  return {
    worker, receive, send, result,
    call: (operation, args, error) => result(send(operation, args), error),
    async configure(database, account = "test-account") {
      worker.postMessage(createConfiguration(account, database));
      equal((await receive()).event, WorkerEvent.READY);
    },
    terminate() {
      worker.terminate();
      waiter?.reject(new Error("Worker terminated"));
    }
  };
}

function deleteDatabase(name) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    const timer = setTimeout(() => reject(new Error("Database cleanup timed out")), 15000);
    request.onsuccess = () => { clearTimeout(timer); resolve(); };
    request.onerror = () => { clearTimeout(timer); reject(request.error); };
  });
}

// Hold a conflicting IndexedDB transaction until admission checks finish.
async function blockInitialization(database) {
  const connection = await new Promise((resolve, reject) => {
    const request = indexedDB.open(database, 1);
    request.onupgradeneeded = () => request.result.createObjectStore("vaults", { keyPath: "account_id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  // A readwrite transaction with a continuous request chain blocks subsequent
  // readonly transactions on the same store until released.
  const transaction = connection.transaction("vaults", "readwrite");
  let released = false;
  const store = transaction.objectStore("vaults");
  function hold() {
    if (!released) store.get("test-account").onsuccess = hold;
  }
  hold();
  return () => { released = true; connection.close(); };
}

const tests = [
  ["Configuration and explicit initialization", async (c, db) => {
    await c.configure(db);
    equal(await c.call(Op.STATUS), "uninitialized");
    equal(await c.call(Op.VAULT_ID), null);
    assert(await c.call(Op.FORMAT_VERSION) > 0, "Invalid format version");
    assert((await c.call(Op.LIBRARY_VERSION)).length > 0, "Missing library version");
    await c.call(Op.CREATE, [password()], Code.VAULT_NOT_INITIALIZED);
    await c.call(Op.INITIALIZE);
    equal(await c.call(Op.STATUS), "empty");
  }],
  ["Invalid configuration", async (c, db) => {
    c.worker.postMessage({ ...createConfiguration("test-account", db), accountId: "" });
    const response = await c.receive();
    equal(response.event, WorkerEvent.FATAL);
    equal(response.error.code, Code.INVALID_ARGUMENTS);
  }],
  ["Duplicate configuration", async (c, db) => {
    await c.configure(db);
    c.worker.postMessage(createConfiguration("other-account", db));
    const response = await c.receive();
    equal(response.event, WorkerEvent.FATAL);
    equal(response.error.code, Code.INVALID_REQUEST);
  }],
  ["Request before configuration", async c => {
    c.send(Op.STATUS);
    const response = await c.receive();
    equal(response.event, WorkerEvent.FATAL);
    equal(response.error.code, Code.WORKER_FAILED);
  }],
  ["FIFO lifecycle and recoverable errors", async (c, db) => {
    await c.configure(db);
    const requests = [c.send(Op.INITIALIZE), c.send(Op.CREATE, [password()]), c.send(Op.LOCK),
    c.send(Op.UNLOCK, [encoder.encode("wrong")]), c.send(Op.STATUS), c.send(Op.UNLOCK, [password()]), c.send(Op.STATUS)];
    for (let i = 0; i < 3; i++) await c.result(requests[i]);
    await c.result(requests[3], Code.DECRYPTION_FAILED);
    equal(await c.result(requests[4]), "locked");
    await c.result(requests[5]);
    equal(await c.result(requests[6]), "unlocked");
    const id = await c.call(Op.VAULT_ID);
    await c.call(Op.CLOSE);
    equal(await c.call(Op.STATUS), "uninitialized");
    await c.call(Op.INITIALIZE);
    equal(await c.call(Op.STATUS), "locked");
    equal(await c.call(Op.VAULT_ID), id);
  }],
  ["Resource round trip and transferable buffers", async (c, db) => {
    await c.configure(db);
    await c.call(Op.INITIALIZE);
    await c.call(Op.CREATE, [password()]);
    const input = encoder.encode("synthetic plaintext");
    const request = c.send(Op.ENCRYPT_RESOURCE, ["chat", input]);
    equal(input.byteLength, 0);
    const envelope = await c.result(request);
    const id = JSON.parse(envelope).identity.resource_id;
    const plaintext = await c.call(Op.DECRYPT_RESOURCE, ["chat", id, envelope]);
    try { equal(decoder.decode(plaintext), "synthetic plaintext"); } finally { plaintext.fill(0); }
    const updated = await c.call(Op.UPDATE_RESOURCE, ["chat", id, envelope, encoder.encode("updated")]);
    const decoded = await c.call(Op.DECRYPT_RESOURCE, ["chat", id, updated]);
    try { equal(decoder.decode(decoded), "updated"); } finally { decoded.fill(0); }
    await c.call(Op.LOCK);
    await c.call(Op.DECRYPT_RESOURCE, ["chat", id, updated], Code.VAULT_LOCKED);
  }],
  ["Passphrase change and Worker recreation", async (c, db, spawn) => {
    await c.configure(db);
    await c.call(Op.INITIALIZE);
    await c.call(Op.CREATE, [password()]);
    const id = await c.call(Op.VAULT_ID);
    await c.call(Op.CHANGE_PASSPHRASE, [password(), newPassword()]);
    await c.call(Op.CLOSE);
    c.terminate();
    const other = spawn();
    await other.configure(db);
    await other.call(Op.INITIALIZE);
    equal(await other.call(Op.STATUS), "locked");
    equal(await other.call(Op.VAULT_ID), id);
    await other.call(Op.UNLOCK, [password()], Code.DECRYPTION_FAILED);
    await other.call(Op.UNLOCK, [newPassword()]);
    equal(await other.call(Op.STATUS), "unlocked");
  }],
  ["Backup restoration and account isolation", async (c, db, spawn) => {
    await c.configure(db);
    await c.call(Op.INITIALIZE);
    await c.call(Op.CREATE, [password()]);
    const id = await c.call(Op.VAULT_ID);
    const backup = await c.call(Op.EXPORT_BACKUP);
    const other = spawn();
    await other.configure(db, "other-account");
    await other.call(Op.INITIALIZE);
    equal(await other.call(Op.STATUS), "empty");
    await other.call(Op.IMPORT_BACKUP, [backup, password()]);
    equal(await other.call(Op.VAULT_ID), id);
    equal(await other.call(Op.STATUS), "unlocked");
    await other.call(Op.IMPORT_BACKUP, [backup, password()], Code.VAULT_ALREADY_CONFIGURED);
  }],
  ["Invalid binary ownership and malformed request recovery", async (c, db) => {
    await c.configure(db);
    const partial = new Uint8Array(32).subarray(1);
    await c.result(c.send(Op.CREATE, [partial]), Code.INVALID_ARGUMENTS);
    if (typeof SharedArrayBuffer !== "undefined") {
      const shared = new Uint8Array(new SharedArrayBuffer(16));
      c.worker.postMessage(createRequest(100, Op.CREATE, [shared]));
      await c.result({ id: 100 }, Code.INVALID_ARGUMENTS);
    }
    c.worker.postMessage({ ...createRequest(101, Op.STATUS), operation: "unknown" });
    await c.result({ id: 101 }, Code.UNKNOWN_OPERATION);
    equal(await c.call(Op.STATUS), "uninitialized");
  }],
  ["Request count admission limit", async (c, db) => {
    await c.configure(db);
    const release = await blockInitialization(db);
    try {
      const first = c.send(Op.INITIALIZE);
      const queued = Array.from({ length: 31 }, () => c.send(Op.STATUS));
      const overflow = c.send(Op.STATUS);
      await c.result(overflow, Code.RESOURCE_LIMIT_EXCEEDED);
      release();
      await c.result(first);
      for (const request of queued) equal(await c.result(request), "empty");
      equal(await c.call(Op.STATUS), "empty");
    } finally { release(); }
  }],
  ["Input byte admission limit", async (c, db) => {
    await c.configure(db);
    const release = await blockInitialization(db);
    try {
      const first = c.send(Op.INITIALIZE);
      const queued = Array.from({ length: 3 }, () => c.send(Op.ENCRYPT_RESOURCE, ["chat", new Uint8Array(MAX_RESOURCE_CONTENT_SIZE)]));
      const overflow = c.send(Op.ENCRYPT_RESOURCE, ["chat", new Uint8Array(MAX_RESOURCE_CONTENT_SIZE)]);
      await c.result(overflow, Code.RESOURCE_LIMIT_EXCEEDED);
      release();
      await c.result(first);
      for (const request of queued) await c.result(request, Code.VAULT_NOT_CONFIGURED);
      equal(await c.call(Op.STATUS), "empty");
    } finally { release(); }
  }],
  ["Duplicate pending request ID is fatal", async (c, db) => {
    await c.configure(db);
    const release = await blockInitialization(db);
    try {
      const first = c.send(Op.INITIALIZE);
      c.worker.postMessage(first);
      const response = await c.receive();
      equal(response.event, WorkerEvent.FATAL);
      equal(response.error.code, Code.INVALID_REQUEST);
    } finally { release(); }
  }],
  ["Invalid request ID is fatal", async (c, db) => {
    await c.configure(db);
    c.worker.postMessage({ ...createRequest(1, Op.STATUS), id: 0 });
    const response = await c.receive();
    equal(response.event, WorkerEvent.FATAL);
    equal(response.error.code, Code.INVALID_REQUEST);
  }]
];

async function runTests() {
  button.disabled = true;
  output.textContent = "";
  let passed = 0;
  const started = performance.now();
  try {
    for (const [name, test] of tests) {
      const database = `worker-runtime-${crypto.randomUUID()}`;
      const connections = [];
      const spawn = () => {
        const connection = connect();
        connections.push(connection);
        return connection;
      };
      const start = performance.now();
      let failure;
      try { await test(spawn(), database, spawn); } catch (error) { failure = error; }
      finally {
        for (const connection of connections) connection.terminate();
        try { await deleteDatabase(database); } catch (error) { failure ??= error; }
      }
      if (failure) output.textContent += `[FAIL] ${name}: ${failure.message}\n`;
      else {
        passed++;
        output.textContent += `[PASS] ${name} (${(performance.now() - start).toFixed(2)} ms)\n`;
      }
    }
    output.textContent += `\n${passed}/${tests.length} passed (${((performance.now() - started) / 1000).toFixed(2)} s)\n`;
  } finally { button.disabled = false; }
}

button.addEventListener("click", runTests);
