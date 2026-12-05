/**
 * Asynchronous resource encryption client.
 *
 * Manages communication with the dedicated encryption
 * worker without exposing the underlying WASM runtime.
 */

import {
  Operation,
  ErrorCode,
  WorkerEvent,
  ProtocolError,

  createConfiguration,
  createRequest,
  validateResponse,
  validateOperationResult
} from "./protocol.js";


const DEFAULT_INITIALIZATION_TIMEOUT = 30000;

const DEFAULT_OPERATION_TIMEOUT = 60000;

const MAX_PENDING_REQUESTS = 32;

const MAX_PENDING_INPUT_BYTES =
  64 * 1024 * 1024;

/**
 * Error returned by the encryption client or worker.
 */
export class ResourceEncryptionError extends Error {
  constructor(code, message) {
    super(message);

    this.name = "ResourceEncryptionError";
    this.code = code;
  }
}

export class ResourceEncryptionClient {
  #worker = null;

  #state = "initializing";

  #stateListeners = new Set();

  #nextRequestId = 1;

  #pending = new Map();

  #admittedRequests = 0;

  #admittedInputBytes = 0;

  #readyPromise;

  #resolveReady;

  #rejectReady;

  #initializationTimer;

  #operationTimeout;

  #terminalError = null;


  constructor({
    accountId,
    databaseName,

    initializationTimeout =
    DEFAULT_INITIALIZATION_TIMEOUT,

    operationTimeout =
    DEFAULT_OPERATION_TIMEOUT
  } = {}) {
    if (
      !Number.isFinite(initializationTimeout) ||
      initializationTimeout <= 0 ||
      !Number.isFinite(operationTimeout) ||
      operationTimeout <= 0
    ) {
      throw new RangeError(
        "Invalid worker timeout"
      );
    }

    const configuration = createConfiguration(
      accountId,
      databaseName
    );

    this.#operationTimeout = operationTimeout;

    this.#readyPromise = new Promise(
      (resolve, reject) => {
        this.#resolveReady = resolve;
        this.#rejectReady = reject;
      }
    );

    // Initialization may fail before ready() is called.
    this.#readyPromise.catch(() => { });

    try {
      this.#worker = new Worker(
        new URL(
          "./resource_encryption.worker.js",
          import.meta.url
        ),
        {
          type: "module"
        }
      );

      this.#worker.addEventListener(
        "message",
        event => this.#handleMessage(event)
      );

      this.#worker.addEventListener(
        "error",
        event => {
          event.preventDefault();

          this.#fail(
            new ResourceEncryptionError(
              ErrorCode.WORKER_FAILED,
              "Encryption worker failed"
            )
          );
        }
      );

      this.#worker.addEventListener(
        "messageerror",
        () => this.#fail(
          new ResourceEncryptionError(
            ErrorCode.WORKER_FAILED,
            "Worker message deserialization failed"
          )
        )
      );

      this.#initializationTimer = setTimeout(
        () => this.#fail(
          new ResourceEncryptionError(
            ErrorCode.INITIALIZATION_FAILED,
            "Worker initialization timed out"
          )
        ),
        initializationTimeout
      );

      this.#worker.postMessage(configuration);

    } catch {
      this.#fail(
        new ResourceEncryptionError(
          ErrorCode.INITIALIZATION_FAILED,
          "Unable to create encryption worker"
        )
      );
    }
  }


  get state() {
    return this.#state;
  }


  /**
   * Subscribe to client runtime state changes.
   *
   * The current state is delivered immediately.
   * Each subscription is registered independently.
   *
   * Terminal states are delivered once without
   * retaining the subscription.
   *
   * Returns an idempotent unsubscribe function.
   */
  subscribeState(listener) {
    if (typeof listener !== "function") {
      throw new TypeError(
        "Invalid client state listener"
      );
    }

    const state = this.#state;

    if (
      state === "failed" ||
      state === "terminated"
    ) {
      this.#invokeStateListener(listener, state);

      return () => { };
    }

    const subscription = { listener };

    this.#stateListeners.add(subscription);

    this.#invokeStateListener(listener, state);

    return () => {
      this.#stateListeners.delete(subscription);
    };
  }


  /**
   * Deliver a runtime state notification without
   * allowing listener exceptions to affect the client.
   */
  #invokeStateListener(listener, state) {
    try {
      listener(state);
    } catch {
      // Listener failures must not affect the runtime.
    }
  }


  /**
   * Notify active subscriptions of a state transition.
   *
   * Subscriptions created during notification receive
   * the current state through subscribeState().
   *
   * Stop delivering obsolete notifications if a
   * listener causes a reentrant state transition.
   */
  #notifyState() {
    const state = this.#state;

    const subscriptions = [
      ...this.#stateListeners
    ];

    try {
      for (const subscription of subscriptions) {
        if (this.#state !== state) {
          break;
        }

        if (!this.#stateListeners.has(subscription)) {
          continue;
        }

        this.#invokeStateListener(
          subscription.listener,
          state
        );
      }
    } finally {
      if (
        state === "failed" ||
        state === "terminated"
      ) {
        this.#stateListeners.clear();
      }
    }
  }


  async ready() {
    await this.#readyPromise;

    this.#ensureReady();
  }


  #ensureReady() {
    if (this.#state !== "ready") {
      throw this.#terminalError ??
      new ResourceEncryptionError(
        ErrorCode.WORKER_FAILED,
        "Encryption worker is not ready"
      );
    }
  }


  /**
   * Release the worker and reject outstanding requests.
   *
   * Notify subscribers only after terminal state
   * and internal shutdown cleanup are established.
   */
  #shutdown(error, state) {
    if (
      this.#state === "failed" ||
      this.#state === "terminated"
    ) {
      return;
    }

    this.#state = state;
    this.#terminalError = error;

    clearTimeout(this.#initializationTimer);

    this.#worker?.terminate();
    this.#worker = null;

    this.#rejectReady(error);

    for (const pending of this.#pending.values()) {
      clearTimeout(pending.timer);

      pending.reject(error);
    }

    this.#pending.clear();

    this.#notifyState();
  }


  #fail(error) {
    this.#shutdown(error, "failed");
  }


  /**
   * Permanently terminate this client instance.
   */
  terminate() {
    this.#shutdown(
      new ResourceEncryptionError(
        ErrorCode.WORKER_TERMINATED,
        "Encryption worker terminated"
      ),
      "terminated"
    );
  }

  /**
   * Process worker responses and lifecycle events.
   */
  #handleMessage(event) {
    const data = event.data;

    try {
      const response = validateResponse(data);

      if (response.event === WorkerEvent.FATAL) {
        this.#fail(
          new ResourceEncryptionError(
            response.error.code,
            response.error.message
          )
        );

        return;
      }

      if (response.event === WorkerEvent.READY) {
        if (this.#state !== "initializing") {
          throw new ProtocolError(
            ErrorCode.INVALID_RESPONSE,
            "Unexpected worker ready event"
          );
        }

        clearTimeout(
          this.#initializationTimer
        );

        this.#state = "ready";

        this.#resolveReady();

        this.#notifyState();

        return;
      }

      this.#ensureReady();

      const pending = this.#pending.get(
        response.id
      );

      if (!pending) {
        throw new ProtocolError(
          ErrorCode.INVALID_RESPONSE,
          "Unknown response identifier"
        );
      }

      if (response.ok) {
        validateOperationResult(
          pending.operation,
          response.result
        );
      }

      clearTimeout(pending.timer);

      this.#pending.delete(response.id);

      if (response.ok) {
        pending.resolve(response.result);
      } else {
        pending.reject(
          new ResourceEncryptionError(
            response.error.code,
            response.error.message
          )
        );
      }

    } catch {
      // Clear unexpected plaintext binary responses.
      if (
        data?.result instanceof Uint8Array &&
        data.result.buffer instanceof ArrayBuffer
      ) {
        try {
          data.result.fill(0);
        } catch {
          // Best-effort cleanup.
        }
      }

      this.#fail(
        new ResourceEncryptionError(
          ErrorCode.INVALID_RESPONSE,
          "Invalid encryption worker response"
        )
      );
    }
  }

  /**
   * Submit a validated operation to the worker.
   *
   * Admission is performed before allocating copies.
   * Binary arguments are copied synchronously before
   * waiting for worker readiness.
   *
   * Caller-owned buffers are never transferred.
   * Temporary copies are transferred to the worker
   * or cleared if submission fails.
   *
   * Admission capacity is released when the
   * operation settles.
   */
  async #request(operation, args = []) {
    createRequest(1, operation, args);

    if (
      this.#state === "failed" ||
      this.#state === "terminated"
    ) {
      throw this.#terminalError;
    }

    const inputBytes = this.#admitRequest(args);

    const preparedArgs = [];
    const transferList = [];
    const temporaryBuffers = [];

    try {
      for (const argument of args) {
        if (argument instanceof Uint8Array) {
          if (
            !(argument.buffer instanceof ArrayBuffer)
          ) {
            throw new ProtocolError(
              ErrorCode.INVALID_ARGUMENTS,
              "Shared binary buffers are not supported"
            );
          }

          let copy;

          try {
            copy = new Uint8Array(argument);
          } catch {
            throw new ProtocolError(
              ErrorCode.INVALID_ARGUMENTS,
              "Invalid or detached binary buffer"
            );
          }

          temporaryBuffers.push(copy);
          preparedArgs.push(copy);
          transferList.push(copy.buffer);

        } else {
          preparedArgs.push(argument);
        }
      }

      await this.ready();

      this.#ensureReady();

      if (
        !Number.isSafeInteger(
          this.#nextRequestId
        )
      ) {
        this.#fail(
          new ResourceEncryptionError(
            ErrorCode.WORKER_FAILED,
            "Request identifier limit reached"
          )
        );

        throw this.#terminalError;
      }

      const id = this.#nextRequestId++;

      const request = createRequest(
        id,
        operation,
        preparedArgs
      );

      return await new Promise(
        (resolve, reject) => {
          const timer = setTimeout(
            () => this.#fail(
              new ResourceEncryptionError(
                ErrorCode.WORKER_FAILED,
                "Encryption operation timed out"
              )
            ),
            this.#operationTimeout
          );

          this.#pending.set(id, {
            operation,
            resolve,
            reject,
            timer
          });

          try {
            this.#worker.postMessage(
              request,
              transferList
            );

          } catch {
            this.#fail(
              new ResourceEncryptionError(
                ErrorCode.WORKER_FAILED,
                "Unable to submit encryption request"
              )
            );
          }
        }
      );

    } finally {
      try {
        for (const buffer of temporaryBuffers) {
          if (buffer.byteLength > 0) {
            buffer.fill(0);
          }
        }
      } finally {
        this.#releaseRequest(inputBytes);
      }
    }
  }

  /**
   * Estimate the size of request arguments.
   *
   * Strings are conservatively counted as two bytes
   * per UTF-16 code unit.
   *
   * This is an admission estimate, not a measurement
   * of actual browser memory consumption.
   */
  #estimateInputBytes(args) {
    let total = 0;

    for (const argument of args) {
      if (argument instanceof Uint8Array) {
        total += argument.byteLength;

      } else if (typeof argument === "string") {
        total += argument.length * 2;
      }
    }

    return total;
  }


  /**
   * Reserve capacity before allocating input copies.
   */
  #admitRequest(args) {
    const inputBytes =
      this.#estimateInputBytes(args);

    if (
      this.#admittedRequests >=
      MAX_PENDING_REQUESTS
    ) {
      throw new ResourceEncryptionError(
        ErrorCode.RESOURCE_LIMIT_EXCEEDED,
        "Too many outstanding encryption requests"
      );
    }

    if (
      this.#admittedInputBytes + inputBytes >
      MAX_PENDING_INPUT_BYTES
    ) {
      throw new ResourceEncryptionError(
        ErrorCode.RESOURCE_LIMIT_EXCEEDED,
        "Encryption request input budget exceeded"
      );
    }

    this.#admittedRequests++;
    this.#admittedInputBytes += inputBytes;

    return inputBytes;
  }


  /**
   * Release a previously admitted request.
   */
  #releaseRequest(inputBytes) {
    this.#admittedRequests--;
    this.#admittedInputBytes -= inputBytes;
  }

  // Library information.

  formatVersion() {
    return this.#request(
      Operation.FORMAT_VERSION
    );
  }

  libraryVersion() {
    return this.#request(
      Operation.LIBRARY_VERSION
    );
  }


  // Vault information.

  status() {
    return this.#request(
      Operation.STATUS
    );
  }

  vaultId() {
    return this.#request(
      Operation.VAULT_ID
    );
  }


  // Vault lifecycle.

  initialize() {
    return this.#request(
      Operation.INITIALIZE
    );
  }

  create(passphrase) {
    return this.#request(
      Operation.CREATE,
      [passphrase]
    );
  }

  unlock(passphrase) {
    return this.#request(
      Operation.UNLOCK,
      [passphrase]
    );
  }

  lock() {
    return this.#request(
      Operation.LOCK
    );
  }

  /**
   * Remove the current locked vault from local storage.
   *
   * Does not remove encrypted resources or exported backups.
   * Successful removal leaves the vault empty.
   */
  removeLocalVault() {
    return this.#request(
      Operation.REMOVE_LOCAL_VAULT
    );
  }

  close() {
    return this.#request(
      Operation.CLOSE
    );
  }


  // Resource encryption.

  encryptResource(resourceType, content) {
    return this.#request(
      Operation.ENCRYPT_RESOURCE,
      [resourceType, content]
    );
  }

  decryptResource(
    resourceType,
    resourceId,
    envelope
  ) {
    return this.#request(
      Operation.DECRYPT_RESOURCE,
      [resourceType, resourceId, envelope]
    );
  }

  updateResource(
    resourceType,
    resourceId,
    envelope,
    content
  ) {
    return this.#request(
      Operation.UPDATE_RESOURCE,
      [
        resourceType,
        resourceId,
        envelope,
        content
      ]
    );
  }


  // Backup and recovery.

  exportBackup() {
    return this.#request(
      Operation.EXPORT_BACKUP
    );
  }

  importBackup(backup, passphrase) {
    return this.#request(
      Operation.IMPORT_BACKUP,
      [backup, passphrase]
    );
  }

  changePassphrase(
    currentPassphrase,
    newPassphrase
  ) {
    return this.#request(
      Operation.CHANGE_PASSPHRASE,
      [
        currentPassphrase,
        newPassphrase
      ]
    );
  }
}
