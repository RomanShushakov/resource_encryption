/**
 * Dedicated resource encryption worker.
 * Owns one persistent vault and serializes all access to it.
 */
import init, {
  PersistentVault,
  format_version,
  library_version
} from "../target/browser/resource_encryption.js";

import {
  ClientEvent,
  Operation,
  ErrorCode,
  ProtocolError,
  validateConfiguration,
  validateRequest,
  validateOperationResult,
  isRuntimeErrorCode,
  createSuccessResponse,
  createErrorResponse,
  createReadyEvent,
  createFatalEvent
} from "./protocol.js";

const MAX_PENDING_REQUESTS = 32;
const MAX_PENDING_INPUT_BYTES = 64 * 1024 * 1024;

let vault = null;
let configured = false;
let ready = false;
let failed = false;
let active = false;
let pendingBytes = 0;
const queue = [];
const pendingIds = new Set();

function clearArguments(args) {
  if (!Array.isArray(args)) return;

  for (const argument of args) {
    if (argument instanceof Uint8Array && argument.buffer instanceof ArrayBuffer) {
      try {
        new Uint8Array(argument.buffer).fill(0);
      } catch {
        // Buffer may already be detached.
      }
    }
  }
}

function inputSize(args) {
  let bytes = 0;
  for (const argument of args) {
    if (argument instanceof Uint8Array) {
      if (!(argument.buffer instanceof ArrayBuffer) ||
        argument.byteOffset !== 0 ||
        argument.byteLength !== argument.buffer.byteLength) {
        throw new ProtocolError(ErrorCode.INVALID_ARGUMENTS, "Binary input must own its entire non-shared buffer");
      }
      bytes += argument.buffer.byteLength;
    } else if (typeof argument === "string") {
      bytes += argument.length * 2;
    }
  }
  return bytes;
}

async function executeOperation(operation, args) {
  switch (operation) {
    case Operation.FORMAT_VERSION: return format_version();
    case Operation.LIBRARY_VERSION: return library_version();
    case Operation.STATUS: return vault.status();
    case Operation.VAULT_ID: return vault.vault_id() ?? null;
    case Operation.INITIALIZE: await vault.initialize(); return null;
    case Operation.CREATE: await vault.create(args[0]); return null;
    case Operation.UNLOCK: await vault.unlock(args[0]); return null;
    case Operation.LOCK: vault.lock(); return null;
    case Operation.REMOVE_LOCAL_VAULT: await vault.remove_local_vault(); return null;
    case Operation.CLOSE: vault.close(); return null;
    case Operation.ENCRYPT_RESOURCE: return await vault.encrypt_resource(args[0], args[1]);
    case Operation.DECRYPT_RESOURCE: return await vault.decrypt_resource(args[0], args[1], args[2]);
    case Operation.UPDATE_RESOURCE: return await vault.update_resource(args[0], args[1], args[2], args[3]);
    case Operation.EXPORT_BACKUP: return await vault.export_backup();
    case Operation.IMPORT_BACKUP: await vault.import_backup(args[0], args[1]); return null;
    case Operation.CHANGE_PASSPHRASE: await vault.change_passphrase(args[0], args[1]); return null;
    default: throw new ProtocolError(ErrorCode.UNKNOWN_OPERATION, "Unsupported operation");
  }
}

function sendError(id, error) {
  self.postMessage(createErrorResponse(id, error.code, error.message));
}

function disposeVault() {
  if (active || vault === null) return;
  try { vault.close(); } catch { /* Runtime may be unusable. */ }
  try { vault.free(); } catch { /* Continue termination. */ }
  vault = null;
}

function failWorker(code, message) {
  if (failed) return;
  failed = true;
  ready = false;
  for (const entry of queue) clearArguments(entry.request.args);
  queue.length = 0;
  pendingIds.clear();
  // Never free a vault while an asynchronous Rust borrow is active.
  disposeVault();
  try {
    self.postMessage(createFatalEvent(code, message));
  } finally {
    self.close();
  }
}

async function drainQueue() {
  if (active || failed) return;
  active = true;
  try {
    while (!failed && queue.length > 0) {
      const { request, bytes } = queue.shift();
      let result;
      try {
        try {
          result = await executeOperation(request.operation, request.args);
        } catch (error) {
          if (failed) break;
          if (error instanceof ProtocolError ||
            (error instanceof Error && !(error instanceof WebAssembly.RuntimeError) && isRuntimeErrorCode(error.code))) {
            sendError(request.id, error);
            continue;
          }
          throw error;
        }
        if (failed) break;
        validateOperationResult(request.operation, result);
        const response = createSuccessResponse(request.id, result);
        if (result instanceof Uint8Array) {
          self.postMessage(response, [result.buffer]);
        } else {
          self.postMessage(response);
        }
      } finally {
        clearArguments(request.args);
        clearArguments([result]);
        pendingIds.delete(request.id);
        pendingBytes -= bytes;
      }
    }
  } catch {
    failWorker(ErrorCode.WORKER_FAILED, "Encryption runtime or response processing failed");
  } finally {
    active = false;
    if (failed) disposeVault();
  }
}

async function configure(message) {
  configured = true;
  try {
    validateConfiguration(message);
    await init();
    if (failed) return;
    vault = new PersistentVault(message.accountId, message.databaseName);
    ready = true;
    self.postMessage(createReadyEvent());
  } catch (error) {
    const code = error instanceof ProtocolError ||
      (error instanceof Error && isRuntimeErrorCode(error.code))
      ? error.code : ErrorCode.INITIALIZATION_FAILED;
    failWorker(code, "Encryption worker configuration failed");
  }
}

function handleMessage(event) {
  const request = event.data;
  let admitted = false;
  try {
    if (failed) return;
    if (request?.event === ClientEvent.CONFIGURE) {
      if (configured) {
        failWorker(ErrorCode.INVALID_REQUEST, "Worker configuration cannot be changed");
      } else {
        void configure(request);
      }
      return;
    }
    if (!ready) {
      failWorker(ErrorCode.WORKER_FAILED, "Encryption worker is not ready");
      return;
    }
    const id = request?.id;
    if (!Number.isSafeInteger(id) || id <= 0 || pendingIds.has(id)) {
      failWorker(ErrorCode.INVALID_REQUEST, "Invalid or duplicate request identifier");
      return;
    }
    let bytes;
    try {
      validateRequest(request);
      bytes = inputSize(request.args);
      if (pendingIds.size >= MAX_PENDING_REQUESTS || pendingBytes + bytes > MAX_PENDING_INPUT_BYTES) {
        throw new ProtocolError(ErrorCode.RESOURCE_LIMIT_EXCEEDED, "Worker admission limit exceeded");
      }
    } catch (error) {
      if (!(error instanceof ProtocolError)) throw error;
      sendError(id, error);
      return;
    }
    pendingIds.add(id);
    pendingBytes += bytes;
    queue.push({ request, bytes });
    admitted = true;
    void drainQueue();
  } catch {
    failWorker(ErrorCode.WORKER_FAILED, "Worker request processing failed");
  } finally {
    if (!admitted) clearArguments(request?.args);
  }
}

self.addEventListener("message", handleMessage);
self.addEventListener("messageerror", () => {
  failWorker(ErrorCode.WORKER_FAILED, "Worker message deserialization failed");
});
