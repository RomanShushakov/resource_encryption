
import {
  ResourceEncryptionClient
} from "../../browser/resource_encryption.client.js";


import {
  ClientEvent,
  ErrorCode,
  validateConfiguration,
  createReadyEvent,
  createSuccessResponse
} from "../../browser/protocol.js";


const output = document.getElementById("output");
const button = document.getElementById("run");


function createConfiguration() {
  return {
    accountId: "state-notification-test",
    databaseName: `resource_encryption_test_${crypto.randomUUID()}`
  };
}


function log(message) {
  output.textContent += `${message}\n`;
}


function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}


function assertStates(actual, expected) {
  assert(
    actual.length === expected.length &&
    actual.every((state, index) => state === expected[index]),
    `Expected states [${expected.join(", ")}], received [${actual.join(", ")}]`
  );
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


async function deleteDatabase(databaseName) {
  await withDeadline(new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(databaseName);

    request.onsuccess = () => resolve();

    request.onerror = () => reject(request.error);

    request.onblocked = () => reject(
      new Error("Test database deletion blocked")
    );
  }));
}


/**
 * Execute an isolated test using a dedicated client.
 */
async function withClient(operation) {
  const configuration = createConfiguration();

  const client = new ResourceEncryptionClient(configuration);

  try {
    await withDeadline(
      operation(client)
    );

  } finally {
    client.terminate();

    await deleteDatabase(configuration.databaseName);
  }
}


/**
 * Execute and report an individual test.
 */
async function runTest(label, operation) {
  await withClient(operation);

  log(`[PASS] ${label}`);
}


// Basic state subscription tests.

async function runSubscriptionTests() {
  log("");
  log("CLIENT STATE SUBSCRIPTION TESTS");
  log("");

  await runTest(
    "Deliver initial state synchronously",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      assert(
        typeof unsubscribe === "function",
        "Expected unsubscribe function"
      );

      assertStates(states, ["initializing"]);

      unsubscribe();
    }
  );


  await runTest(
    "Notify subscriber when client becomes ready",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      assertStates(
        states,
        ["initializing", "ready"]
      );

      assert(
        client.state === "ready",
        "Expected ready client"
      );

      unsubscribe();
    }
  );


  await runTest(
    "Deliver current state to a late subscriber",
    async client => {
      await client.ready();

      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      assertStates(states, ["ready"]);

      unsubscribe();
    }
  );


  await runTest(
    "Notify multiple independent subscribers",
    async client => {
      const first = [];
      const second = [];

      const unsubscribeFirst = client.subscribeState(
        state => first.push(state)
      );

      const unsubscribeSecond = client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      assertStates(
        first,
        ["initializing", "ready"]
      );

      assertStates(
        second,
        ["initializing", "ready"]
      );

      unsubscribeFirst();
      unsubscribeSecond();
    }
  );


  await runTest(
    "Reject invalid state listeners",
    async client => {
      const invalidListeners = [
        undefined,
        null,
        false,
        42,
        "listener",
        {},
        []
      ];

      for (const listener of invalidListeners) {
        let rejected = false;

        try {
          client.subscribeState(listener);

        } catch (error) {
          assert(
            error instanceof TypeError,
            "Expected TypeError for invalid listener"
          );

          rejected = true;
        }

        assert(
          rejected,
          "Invalid listener was accepted"
        );
      }

      await client.ready();

      assert(
        client.state === "ready",
        "Invalid listener affected client readiness"
      );
    }
  );


  await runTest(
    "Keep runtime state unchanged during vault operations",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      await client.initialize();

      assert(
        await client.status() === "empty",
        "Expected empty vault"
      );

      await client.close();

      assert(
        await client.status() === "uninitialized",
        "Expected closed vault"
      );

      assertStates(
        states,
        ["initializing", "ready"]
      );

      unsubscribe();
    }
  );

  log("");
  log("ALL CLIENT STATE SUBSCRIPTION TESTS PASSED");
}


// Subscription removal tests.

async function runUnsubscriptionTests() {
  log("");
  log("CLIENT STATE UNSUBSCRIPTION TESTS");
  log("");

  await runTest(
    "Unsubscribe before client readiness",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      unsubscribe();

      await client.ready();

      assertStates(states, ["initializing"]);
    }
  );


  await runTest(
    "Unsubscribe after client readiness",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      unsubscribe();

      client.terminate();

      assertStates(
        states,
        ["initializing", "ready"]
      );
    }
  );


  await runTest(
    "Support repeated unsubscription",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      unsubscribe();
      unsubscribe();
      unsubscribe();

      await client.ready();

      client.terminate();

      unsubscribe();

      assertStates(states, ["initializing"]);
    }
  );


  await runTest(
    "Unsubscribe without affecting other subscribers",
    async client => {
      const first = [];
      const second = [];

      const unsubscribeFirst = client.subscribeState(
        state => first.push(state)
      );

      const unsubscribeSecond = client.subscribeState(
        state => second.push(state)
      );

      unsubscribeFirst();

      await client.ready();

      assertStates(first, ["initializing"]);

      assertStates(
        second,
        ["initializing", "ready"]
      );

      unsubscribeSecond();
    }
  );


  await runTest(
    "Register the same listener independently",
    async client => {
      const states = [];

      const listener = state => states.push(state);

      const unsubscribeFirst = client.subscribeState(
        listener
      );

      const unsubscribeSecond = client.subscribeState(
        listener
      );

      assertStates(
        states,
        ["initializing", "initializing"]
      );

      await client.ready();

      assertStates(
        states,
        [
          "initializing",
          "initializing",
          "ready",
          "ready"
        ]
      );

      unsubscribeFirst();

      client.terminate();

      assertStates(
        states,
        [
          "initializing",
          "initializing",
          "ready",
          "ready",
          "terminated"
        ]
      );

      unsubscribeSecond();
    }
  );


  await runTest(
    "Resubscribe after removing a previous subscription",
    async client => {
      const states = [];

      const listener = state => states.push(state);

      const unsubscribeFirst = client.subscribeState(
        listener
      );

      unsubscribeFirst();

      await client.ready();

      assertStates(states, ["initializing"]);

      const unsubscribeSecond = client.subscribeState(
        listener
      );

      assertStates(
        states,
        ["initializing", "ready"]
      );

      // An obsolete unsubscribe function must not
      // remove a newly registered subscription.
      unsubscribeFirst();

      client.terminate();

      assertStates(
        states,
        ["initializing", "ready", "terminated"]
      );

      unsubscribeSecond();
    }
  );

  log("");
  log("ALL CLIENT STATE UNSUBSCRIPTION TESTS PASSED");
}




// Simulated Worker infrastructure.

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


  emitError() {
    if (this.terminated) {
      return;
    }

    this.dispatchEvent(
      new ErrorEvent("error", {
        message: "Simulated Worker failure"
      })
    );
  }


  postMessage(request, transfers = []) {
    if (this.terminated) {
      throw new Error("Worker terminated");
    }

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

    // Non-responsive Workers deliberately do not
    // return operation responses.
  }


  terminate() {
    this.terminated = true;
  }
}


/**
 * Execute an isolated test with a simulated Worker.
 */
async function withTestWorker(
  mode,
  operation,
  options = {}
) {
  const originalWorker = globalThis.Worker;

  TestWorker.mode = mode;
  TestWorker.instances = [];

  let client;

  try {
    globalThis.Worker = TestWorker;

    client = new ResourceEncryptionClient({
      ...createConfiguration(),
      ...options
    });

    await withDeadline(
      operation(client, TestWorker.instances[0])
    );

  } finally {
    try {
      client?.terminate();

    } finally {
      globalThis.Worker = originalWorker;

      for (const worker of TestWorker.instances) {
        worker.terminate();
      }

      TestWorker.instances = [];
    }
  }
}


/**
 * Verify that an operation rejects with the
 * expected SDK error code.
 */
async function expectError(code, operation) {
  try {
    await operation();

  } catch (error) {
    assert(
      error.code === code,
      `Expected error ${code}, received ${error.code}`
    );

    return;
  }

  throw new Error(
    `Expected operation failure: ${code}`
  );
}


/**
 * Verify all outstanding operations were rejected
 * with the expected terminal error.
 */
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
 * Execute and report an isolated simulated Worker test.
 */
async function runSimulatedTest(
  label,
  mode,
  operation,
  options = {}
) {
  await withTestWorker(
    mode,
    operation,
    options
  );

  log(`[PASS] ${label}`);
}



// Terminal state notification tests.

async function runTerminalNotificationTests() {
  log("");
  log("CLIENT TERMINAL STATE NOTIFICATION TESTS");
  log("");

  await runTest(
    "Notify termination before client readiness",
    async client => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      const completion = Promise.allSettled([
        client.ready(),
        client.status()
      ]);

      client.terminate();

      assertStates(
        states,
        ["initializing", "terminated"]
      );

      assert(
        client.state === "terminated",
        "Expected terminated client"
      );

      assertRejectedResults(
        await completion,
        ErrorCode.WORKER_TERMINATED
      );
    }
  );


  await runTest(
    "Notify termination after client readiness",
    async client => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      client.terminate();

      assertStates(
        states,
        ["initializing", "ready", "terminated"]
      );

      await expectError(
        ErrorCode.WORKER_TERMINATED,
        () => client.status()
      );
    }
  );


  await runTest(
    "Suppress duplicate terminal notifications",
    async client => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      client.terminate();
      client.terminate();
      client.terminate();

      assertStates(
        states,
        ["initializing", "ready", "terminated"]
      );
    }
  );


  await runTest(
    "Deliver terminal state to a late subscriber",
    async client => {
      await client.ready();

      client.terminate();

      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      assertStates(states, ["terminated"]);

      client.terminate();

      unsubscribe();
      unsubscribe();

      assertStates(states, ["terminated"]);
    }
  );

  log("");
  log("ALL CLIENT TERMINAL STATE NOTIFICATION TESTS PASSED");
}



// Runtime failure notification tests.

async function runFailureNotificationTests() {
  log("");
  log("CLIENT FAILURE NOTIFICATION TESTS");
  log("");

  await runSimulatedTest(
    "Notify Worker failure during initialization",
    "silent",
    async (client, worker) => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      const completion = Promise.allSettled([
        client.ready(),
        client.status()
      ]);

      worker.emitError();

      assertStates(
        states,
        ["initializing", "failed"]
      );

      assert(
        client.state === "failed",
        "Expected failed client"
      );

      assert(
        worker.terminated,
        "Failed Worker was not terminated"
      );

      assertRejectedResults(
        await completion,
        ErrorCode.WORKER_FAILED
      );
    }
  );


  await runSimulatedTest(
    "Notify Worker failure after readiness",
    "non-responsive",
    async (client, worker) => {
      const states = [];

      let terminatedDuringNotification = false;

      client.subscribeState(state => {
        states.push(state);

        if (state === "failed") {
          terminatedDuringNotification =
            worker.terminated;
        }
      });

      await client.ready();

      const completion = Promise.allSettled([
        client.status(),
        client.formatVersion()
      ]);

      worker.emitError();

      assertStates(
        states,
        ["initializing", "ready", "failed"]
      );

      assert(
        terminatedDuringNotification,
        "Notification occurred before Worker termination"
      );

      assertRejectedResults(
        await completion,
        ErrorCode.WORKER_FAILED
      );
    }
  );


  await runSimulatedTest(
    "Notify initialization timeout",
    "silent",
    async (client, worker) => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      const results = await Promise.allSettled([
        client.ready(),
        client.status(),
        client.formatVersion()
      ]);

      assertRejectedResults(
        results,
        ErrorCode.INITIALIZATION_FAILED
      );

      assertStates(
        states,
        ["initializing", "failed"]
      );

      assert(
        worker.terminated,
        "Timed-out Worker was not terminated"
      );
    },
    {
      initializationTimeout: 100
    }
  );


  await runSimulatedTest(
    "Notify operation timeout",
    "non-responsive",
    async (client, worker) => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      const results = await Promise.allSettled([
        client.status(),
        client.formatVersion(),
        client.vaultId()
      ]);

      assertRejectedResults(
        results,
        ErrorCode.WORKER_FAILED
      );

      assertStates(
        states,
        ["initializing", "ready", "failed"]
      );

      assert(
        worker.terminated,
        "Timed-out Worker was not terminated"
      );
    },
    {
      operationTimeout: 100
    }
  );


  await runSimulatedTest(
    "Deliver failed state to a late subscriber",
    "non-responsive",
    async (client, worker) => {
      await client.ready();

      worker.emitError();

      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      assertStates(states, ["failed"]);

      unsubscribe();
      unsubscribe();

      client.terminate();

      assertStates(states, ["failed"]);
    }
  );


  await runSimulatedTest(
    "Preserve failure state after explicit termination",
    "non-responsive",
    async (client, worker) => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      worker.emitError();

      client.terminate();
      client.terminate();

      assertStates(
        states,
        ["initializing", "ready", "failed"]
      );

      assert(
        client.state === "failed",
        "Termination replaced original failure state"
      );

      await expectError(
        ErrorCode.WORKER_FAILED,
        () => client.status()
      );
    }
  );


  await runSimulatedTest(
    "Notify invalid Worker response failure",
    "invalid-result",
    async (client, worker) => {
      const states = [];

      client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      await expectError(
        ErrorCode.INVALID_RESPONSE,
        () => client.status()
      );

      assertStates(
        states,
        ["initializing", "ready", "failed"]
      );

      assert(
        worker.terminated,
        "Invalid response did not terminate Worker"
      );
    }
  );

  log("");
  log("ALL CLIENT FAILURE NOTIFICATION TESTS PASSED");
}



// Recoverable operation error notification tests.

async function runRecoverableErrorTests() {
  log("");
  log("RECOVERABLE OPERATION ERROR TESTS");
  log("");

  await runTest(
    "Do not notify terminal state for recoverable operation errors",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(
        state => states.push(state)
      );

      await client.ready();

      const passphrase = new TextEncoder().encode(
        "synthetic-test-passphrase"
      );

      try {
        await expectError(
          ErrorCode.VAULT_NOT_INITIALIZED,
          () => client.unlock(passphrase)
        );

        assert(
          client.state === "ready",
          "Recoverable error changed runtime state"
        );

        assertStates(
          states,
          ["initializing", "ready"]
        );

        await client.initialize();

        assert(
          await client.status() === "empty",
          "Client could not continue after recoverable error"
        );

        assertStates(
          states,
          ["initializing", "ready"]
        );

      } finally {
        passphrase.fill(0);

        unsubscribe();
      }
    }
  );

  log("");
  log("ALL RECOVERABLE OPERATION ERROR TESTS PASSED");
}



// Reentrant state notification tests.

async function runReentrancyTests() {
  log("");
  log("CLIENT STATE REENTRANCY TESTS");
  log("");

  await runTest(
    "Terminate client during initial notification",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(state => {
        states.push(state);

        if (state === "initializing") {
          client.terminate();
        }
      });

      assertStates(
        states,
        ["initializing", "terminated"]
      );

      assert(
        client.state === "terminated",
        "Expected terminated client"
      );

      await expectError(
        ErrorCode.WORKER_TERMINATED,
        () => client.ready()
      );

      unsubscribe();
    }
  );


  await runTest(
    "Suppress obsolete ready notification after reentrant termination",
    async client => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        if (state === "ready") {
          client.terminate();
        }
      });

      client.subscribeState(
        state => second.push(state)
      );

      await expectError(
        ErrorCode.WORKER_TERMINATED,
        () => client.ready()
      );

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["initializing", "terminated"]
      );

      assert(
        client.state === "terminated",
        "Expected terminated client"
      );
    }
  );


  await runTest(
    "Unsubscribe another listener during notification",
    async client => {
      const first = [];
      const second = [];

      let unsubscribeSecond;

      client.subscribeState(state => {
        first.push(state);

        if (state === "ready") {
          unsubscribeSecond();
        }
      });

      unsubscribeSecond = client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      client.terminate();

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["initializing"]
      );
    }
  );


  await runTest(
    "Unsubscribe current listener during notification",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(state => {
        states.push(state);

        if (state === "ready") {
          unsubscribe();
        }
      });

      await client.ready();

      client.terminate();

      assertStates(
        states,
        ["initializing", "ready"]
      );
    }
  );


  await runTest(
    "Subscribe another listener during ready notification",
    async client => {
      const first = [];
      const second = [];

      let unsubscribeSecond;

      client.subscribeState(state => {
        first.push(state);

        if (state === "ready") {
          unsubscribeSecond = client.subscribeState(
            currentState => second.push(currentState)
          );
        }
      });

      await client.ready();

      assertStates(
        second,
        ["ready"]
      );

      client.terminate();

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["ready", "terminated"]
      );

      unsubscribeSecond();
    }
  );


  await runTest(
    "Subscribe another listener during terminal notification",
    async client => {
      const first = [];
      const second = [];

      let unsubscribeSecond;

      client.subscribeState(state => {
        first.push(state);

        if (state === "terminated") {
          unsubscribeSecond = client.subscribeState(
            currentState => second.push(currentState)
          );
        }
      });

      await client.ready();

      client.terminate();
      client.terminate();

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["terminated"]
      );

      unsubscribeSecond();
      unsubscribeSecond();
    }
  );


  await runTest(
    "Support repeated termination inside terminal notification",
    async client => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        if (state === "terminated") {
          client.terminate();
          client.terminate();
        }
      });

      client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      client.terminate();

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["initializing", "ready", "terminated"]
      );
    }
  );


  await runSimulatedTest(
    "Preserve failed state during reentrant termination",
    "non-responsive",
    async (client, worker) => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        if (state === "failed") {
          client.terminate();
        }
      });

      client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      worker.emitError();

      assertStates(
        first,
        ["initializing", "ready", "failed"]
      );

      assertStates(
        second,
        ["initializing", "ready", "failed"]
      );

      assert(
        client.state === "failed",
        "Reentrant termination replaced failure state"
      );

      await expectError(
        ErrorCode.WORKER_FAILED,
        () => client.status()
      );
    }
  );

  log("");
  log("ALL CLIENT STATE REENTRANCY TESTS PASSED");
}



// State listener exception isolation tests.

async function runListenerExceptionTests() {
  log("");
  log("CLIENT STATE LISTENER EXCEPTION TESTS");
  log("");

  await runTest(
    "Isolate listener exception during initial notification",
    async client => {
      const states = [];

      const unsubscribe = client.subscribeState(state => {
        states.push(state);

        if (state === "initializing") {
          throw new Error("Synthetic listener exception");
        }
      });

      assert(
        typeof unsubscribe === "function",
        "Listener exception prevented subscription"
      );

      await client.ready();

      assertStates(
        states,
        ["initializing", "ready"]
      );

      unsubscribe();
    }
  );


  await runTest(
    "Isolate listener exception during ready notification",
    async client => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        if (state === "ready") {
          throw new Error("Synthetic listener exception");
        }
      });

      client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      assertStates(
        first,
        ["initializing", "ready"]
      );

      assertStates(
        second,
        ["initializing", "ready"]
      );

      await client.initialize();

      assert(
        await client.status() === "empty",
        "Listener exception affected vault operations"
      );

      assert(
        client.state === "ready",
        "Listener exception changed runtime state"
      );
    }
  );


  await runTest(
    "Isolate listener exception during terminal notification",
    async client => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        if (state === "terminated") {
          throw new Error("Synthetic listener exception");
        }
      });

      client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      client.terminate();

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["initializing", "ready", "terminated"]
      );

      await expectError(
        ErrorCode.WORKER_TERMINATED,
        () => client.status()
      );
    }
  );


  await runSimulatedTest(
    "Isolate listener exception during failure notification",
    "non-responsive",
    async (client, worker) => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        if (state === "failed") {
          throw new Error("Synthetic listener exception");
        }
      });

      client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      const completion = Promise.allSettled([
        client.status(),
        client.formatVersion()
      ]);

      worker.emitError();

      assertStates(
        first,
        ["initializing", "ready", "failed"]
      );

      assertStates(
        second,
        ["initializing", "ready", "failed"]
      );

      assert(
        worker.terminated,
        "Listener exception interrupted Worker shutdown"
      );

      assertRejectedResults(
        await completion,
        ErrorCode.WORKER_FAILED
      );
    }
  );


  await runTest(
    "Isolate exception from late terminal subscriber",
    async client => {
      await client.ready();

      client.terminate();

      const states = [];

      const unsubscribe = client.subscribeState(state => {
        states.push(state);

        throw new Error("Synthetic listener exception");
      });

      assert(
        typeof unsubscribe === "function",
        "Terminal listener exception escaped subscription"
      );

      assertStates(
        states,
        ["terminated"]
      );

      unsubscribe();
      unsubscribe();

      assert(
        client.state === "terminated",
        "Terminal listener exception changed runtime state"
      );
    }
  );


  await runTest(
    "Isolate listener exceptions across all state transitions",
    async client => {
      const first = [];
      const second = [];

      client.subscribeState(state => {
        first.push(state);

        throw new Error("Synthetic listener exception");
      });

      client.subscribeState(
        state => second.push(state)
      );

      await client.ready();

      await client.initialize();

      assert(
        await client.status() === "empty",
        "Listener exceptions affected vault operations"
      );

      client.terminate();

      assertStates(
        first,
        ["initializing", "ready", "terminated"]
      );

      assertStates(
        second,
        ["initializing", "ready", "terminated"]
      );
    }
  );

  log("");
  log("ALL CLIENT STATE LISTENER EXCEPTION TESTS PASSED");
}


// Execute the complete state notification test suite.

async function runTests() {
  output.textContent = "";
  button.disabled = true;

  const started = performance.now();

  try {
    assert(
      document.visibilityState === "visible",
      "Keep the test page visible"
    );

    await runSubscriptionTests();

    await runUnsubscriptionTests();

    await runTerminalNotificationTests();

    await runFailureNotificationTests();

    await runRecoverableErrorTests();

    await runReentrancyTests();

    await runListenerExceptionTests();

    log("");
    log("ALL CLIENT STATE NOTIFICATION TESTS PASSED");

    log(
      `Total execution time: ${(performance.now() - started).toFixed(2)} ms`
    );

  } catch (error) {
    log(`[FAIL] ${error.message}`);

  } finally {
    button.disabled = false;
  }
}


button.addEventListener("click", runTests);
