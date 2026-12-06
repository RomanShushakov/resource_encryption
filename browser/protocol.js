/**
 * Communication protocol for the resource encryption worker.
 *
 * Independent of application and frontend frameworks.
 */

export const PROTOCOL_VERSION = 2;

export const DEFAULT_DATABASE_NAME = "resource_encryption";
export const MAX_ACCOUNT_ID_LENGTH = 256;
export const MAX_DATABASE_NAME_LENGTH = 256;

export const MAX_PASSPHRASE_SIZE = 4096;

export const MAX_RESOURCE_CONTENT_SIZE =
  16 * 1024 * 1024;

export const MAX_MASTER_ENVELOPE_SIZE =
  16 * 1024;

export const MAX_RESOURCE_ENVELOPE_SIZE =
  Math.ceil(
    (MAX_RESOURCE_CONTENT_SIZE + 16) / 3
  ) * 4 + 16 * 1024;


export const Operation = Object.freeze({
  FORMAT_VERSION: "format_version",
  LIBRARY_VERSION: "library_version",

  STATUS: "status",
  VAULT_ID: "vault_id",

  INITIALIZE: "initialize",
  CREATE: "create",
  UNLOCK: "unlock",
  LOCK: "lock",
  REMOVE_LOCAL_VAULT: "remove_local_vault",
  CLOSE: "close",

  ENCRYPT_RESOURCE: "encrypt_resource",
  DECRYPT_RESOURCE: "decrypt_resource",
  UPDATE_RESOURCE: "update_resource",

  EXPORT_BACKUP: "export_backup",
  IMPORT_BACKUP: "import_backup",
  CHANGE_PASSPHRASE: "change_passphrase"
});


export const ErrorCode = Object.freeze({
  INVALID_REQUEST: "INVALID_REQUEST",
  INVALID_ARGUMENTS: "INVALID_ARGUMENTS",
  UNSUPPORTED_VERSION: "UNSUPPORTED_VERSION",
  UNKNOWN_OPERATION: "UNKNOWN_OPERATION",

  OPERATION_FAILED: "OPERATION_FAILED",
  INITIALIZATION_FAILED: "INITIALIZATION_FAILED",

  INVALID_RESPONSE: "INVALID_RESPONSE",
  WORKER_FAILED: "WORKER_FAILED",
  WORKER_TERMINATED: "WORKER_TERMINATED",

  RESOURCE_LIMIT_EXCEEDED: "RESOURCE_LIMIT_EXCEEDED",

  RANDOM_GENERATION_FAILED: "RANDOM_GENERATION_FAILED",
  ENCRYPTION_FAILED: "ENCRYPTION_FAILED",
  DECRYPTION_FAILED: "DECRYPTION_FAILED",
  EMPTY_PASSPHRASE: "EMPTY_PASSPHRASE",
  INVALID_KDF_PARAMETERS: "INVALID_KDF_PARAMETERS",
  KEY_DERIVATION_FAILED: "KEY_DERIVATION_FAILED",
  INVALID_KEY_LENGTH: "INVALID_KEY_LENGTH",
  INVALID_WRAPPING_CONTEXT: "INVALID_WRAPPING_CONTEXT",
  INVALID_ENCODING: "INVALID_ENCODING",
  INVALID_DECODED_LENGTH: "INVALID_DECODED_LENGTH",
  ENCODING_SIZE_LIMIT_EXCEEDED: "ENCODING_SIZE_LIMIT_EXCEEDED",
  INVALID_IDENTIFIER: "INVALID_IDENTIFIER",
  UNSUPPORTED_FORMAT_VERSION: "UNSUPPORTED_FORMAT_VERSION",
  RESOURCE_IDENTITY_MISMATCH: "RESOURCE_IDENTITY_MISMATCH",
  SERIALIZATION_FAILED: "SERIALIZATION_FAILED",
  INVALID_ENVELOPE: "INVALID_ENVELOPE",
  ENVELOPE_SIZE_LIMIT_EXCEEDED: "ENVELOPE_SIZE_LIMIT_EXCEEDED",
  UNSUPPORTED_ALGORITHM: "UNSUPPORTED_ALGORITHM",
  VAULT_IDENTITY_MISMATCH: "VAULT_IDENTITY_MISMATCH",
  RESOURCE_SIZE_LIMIT_EXCEEDED: "RESOURCE_SIZE_LIMIT_EXCEEDED",
  INVALID_ARGUMENT: "INVALID_ARGUMENT",
  INVALID_RECORD: "INVALID_RECORD",
  UNSUPPORTED_SCHEMA: "UNSUPPORTED_SCHEMA",
  STORAGE_UNAVAILABLE: "STORAGE_UNAVAILABLE",
  STORAGE_NOT_OPEN: "STORAGE_NOT_OPEN",
  STORAGE_BLOCKED: "STORAGE_BLOCKED",
  STORAGE_FAILED: "STORAGE_FAILED",
  VAULT_ALREADY_EXISTS: "VAULT_ALREADY_EXISTS",
  VAULT_NOT_FOUND: "VAULT_NOT_FOUND",
  VAULT_CONFLICT: "VAULT_CONFLICT",
  VAULT_ALREADY_CONFIGURED: "VAULT_ALREADY_CONFIGURED",
  VAULT_NOT_CONFIGURED: "VAULT_NOT_CONFIGURED",
  VAULT_LOCKED: "VAULT_LOCKED",
  VAULT_ALREADY_UNLOCKED: "VAULT_ALREADY_UNLOCKED",
  INVALID_RESOURCE_TYPE: "INVALID_RESOURCE_TYPE",
  INVALID_RESOURCE_ID: "INVALID_RESOURCE_ID",
  VAULT_NOT_INITIALIZED: "VAULT_NOT_INITIALIZED"
});


export const ClientEvent = Object.freeze({
  CONFIGURE: "configure"
});


export const WorkerEvent = Object.freeze({
  READY: "ready",
  FATAL: "fatal"
});


const SUPPORTED_OPERATIONS = new Set(
  Object.values(Operation)
);

const RESOURCE_TYPES = new Set([
  "chat",
  "note",
  "file"
]);

/**
 * Error associated with the worker communication protocol.
 */
export class ProtocolError extends Error {
  constructor(code, message) {
    super(message);

    this.name = "ProtocolError";
    this.code = code;
  }
}

function invalidArguments(message) {
  throw new ProtocolError(
    ErrorCode.INVALID_ARGUMENTS,
    message
  );
}


function validateArgumentCount(args, expected) {
  if (args.length !== expected) {
    invalidArguments(
      `Expected ${expected} arguments`
    );
  }
}


function validatePassphrase(value) {
  if (!(value instanceof Uint8Array)) {
    invalidArguments(
      "Passphrase must be a Uint8Array"
    );
  }

  if (
    value.byteLength === 0 ||
    value.byteLength > MAX_PASSPHRASE_SIZE
  ) {
    invalidArguments(
      "Invalid passphrase size"
    );
  }
}


function validateContent(value) {
  if (!(value instanceof Uint8Array)) {
    invalidArguments(
      "Resource content must be a Uint8Array"
    );
  }

  if (
    value.byteLength >
    MAX_RESOURCE_CONTENT_SIZE
  ) {
    invalidArguments(
      "Resource content exceeds supported size"
    );
  }
}


function validateEnvelope(value, maximumSize) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maximumSize
  ) {
    invalidArguments(
      "Invalid envelope"
    );
  }
}


function validateResourceType(value) {
  if (!RESOURCE_TYPES.has(value)) {
    invalidArguments(
      "Unsupported resource type"
    );
  }
}


function validateResourceId(value) {
  if (
    typeof value !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) ||
    value === "00000000-0000-0000-0000-000000000000"
  ) {
    invalidArguments(
      "Invalid resource identifier"
    );
  }
}


/**
 * Validate arguments for a supported operation.
 */
export function validateOperationArguments(
  operation,
  args
) {
  if (!Array.isArray(args)) {
    invalidArguments(
      "Operation arguments must be an array"
    );
  }

  switch (operation) {
    case Operation.FORMAT_VERSION:
    case Operation.LIBRARY_VERSION:
    case Operation.STATUS:
    case Operation.VAULT_ID:
    case Operation.LOCK:
    case Operation.REMOVE_LOCAL_VAULT:
    case Operation.CLOSE:
    case Operation.INITIALIZE:
    case Operation.EXPORT_BACKUP:
      validateArgumentCount(args, 0);
      break;

    case Operation.CREATE:
    case Operation.UNLOCK:
      validateArgumentCount(args, 1);
      validatePassphrase(args[0]);
      break;

    case Operation.ENCRYPT_RESOURCE:
      validateArgumentCount(args, 2);

      validateResourceType(args[0]);
      validateContent(args[1]);

      break;

    case Operation.DECRYPT_RESOURCE:
      validateArgumentCount(args, 3);

      validateResourceType(args[0]);
      validateResourceId(args[1]);

      validateEnvelope(
        args[2],
        MAX_RESOURCE_ENVELOPE_SIZE
      );

      break;

    case Operation.UPDATE_RESOURCE:
      validateArgumentCount(args, 4);

      validateResourceType(args[0]);
      validateResourceId(args[1]);

      validateEnvelope(
        args[2],
        MAX_RESOURCE_ENVELOPE_SIZE
      );

      validateContent(args[3]);

      break;

    case Operation.IMPORT_BACKUP:
      validateArgumentCount(args, 2);

      validateEnvelope(
        args[0],
        MAX_MASTER_ENVELOPE_SIZE
      );

      validatePassphrase(args[1]);

      break;

    case Operation.CHANGE_PASSPHRASE:
      validateArgumentCount(args, 2);

      validatePassphrase(args[0]);
      validatePassphrase(args[1]);

      break;

    default:
      throw new ProtocolError(
        ErrorCode.UNKNOWN_OPERATION,
        "Unsupported operation"
      );
  }
}


function isRecord(value) {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}


function isValidRequestId(value) {
  return (
    Number.isSafeInteger(value) &&
    value > 0
  );
}


/** Validate a one-time Worker configuration message. */
export function validateConfiguration(message) {
  if (!isRecord(message) || message.event !== ClientEvent.CONFIGURE) {
    throw new ProtocolError(ErrorCode.INVALID_REQUEST, "Invalid configuration message");
  }

  if (message.version !== PROTOCOL_VERSION) {
    throw new ProtocolError(ErrorCode.UNSUPPORTED_VERSION, "Unsupported protocol version");
  }

  validateIdentifier(message.accountId, MAX_ACCOUNT_ID_LENGTH, "account identifier");
  validateIdentifier(message.databaseName, MAX_DATABASE_NAME_LENGTH, "database name");

  return message;
}


function validateIdentifier(value, maximumLength, name) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maximumLength ||
    value.trim() !== value ||
    /[\uD800-\uDFFF]/u.test(value)
  ) {
    invalidArguments(`Invalid ${name}`);
  }
}


export function createConfiguration(accountId, databaseName = DEFAULT_DATABASE_NAME) {
  return validateConfiguration({
    version: PROTOCOL_VERSION,
    event: ClientEvent.CONFIGURE,
    accountId,
    databaseName
  });
}


const RUNTIME_ERROR_CODES = new Set([
  ErrorCode.RANDOM_GENERATION_FAILED,
  ErrorCode.ENCRYPTION_FAILED,
  ErrorCode.DECRYPTION_FAILED,
  ErrorCode.EMPTY_PASSPHRASE,
  ErrorCode.INVALID_KDF_PARAMETERS,
  ErrorCode.KEY_DERIVATION_FAILED,
  ErrorCode.INVALID_KEY_LENGTH,
  ErrorCode.INVALID_WRAPPING_CONTEXT,
  ErrorCode.INVALID_ENCODING,
  ErrorCode.INVALID_DECODED_LENGTH,
  ErrorCode.ENCODING_SIZE_LIMIT_EXCEEDED,
  ErrorCode.INVALID_IDENTIFIER,
  ErrorCode.UNSUPPORTED_FORMAT_VERSION,
  ErrorCode.RESOURCE_IDENTITY_MISMATCH,
  ErrorCode.SERIALIZATION_FAILED,
  ErrorCode.INVALID_ENVELOPE,
  ErrorCode.ENVELOPE_SIZE_LIMIT_EXCEEDED,
  ErrorCode.UNSUPPORTED_ALGORITHM,
  ErrorCode.VAULT_IDENTITY_MISMATCH,
  ErrorCode.RESOURCE_SIZE_LIMIT_EXCEEDED,
  ErrorCode.INVALID_ARGUMENT,
  ErrorCode.INVALID_RECORD,
  ErrorCode.UNSUPPORTED_SCHEMA,
  ErrorCode.STORAGE_UNAVAILABLE,
  ErrorCode.STORAGE_NOT_OPEN,
  ErrorCode.STORAGE_BLOCKED,
  ErrorCode.STORAGE_FAILED,
  ErrorCode.VAULT_ALREADY_EXISTS,
  ErrorCode.VAULT_NOT_FOUND,
  ErrorCode.VAULT_CONFLICT,
  ErrorCode.VAULT_ALREADY_CONFIGURED,
  ErrorCode.VAULT_NOT_CONFIGURED,
  ErrorCode.VAULT_LOCKED,
  ErrorCode.VAULT_ALREADY_UNLOCKED,
  ErrorCode.INVALID_RESOURCE_TYPE,
  ErrorCode.INVALID_RESOURCE_ID,
  ErrorCode.VAULT_NOT_INITIALIZED
]);


/** Identify structured errors emitted by the Rust runtime. */
export function isRuntimeErrorCode(code) {
  return RUNTIME_ERROR_CODES.has(code);
}


/**
 * Validate an incoming worker request.
 */
export function validateRequest(request) {
  if (!isRecord(request)) {
    throw new ProtocolError(
      ErrorCode.INVALID_REQUEST,
      "Request must be an object"
    );
  }

  if (request.version !== PROTOCOL_VERSION) {
    throw new ProtocolError(
      ErrorCode.UNSUPPORTED_VERSION,
      "Unsupported protocol version"
    );
  }

  if (!isValidRequestId(request.id)) {
    throw new ProtocolError(
      ErrorCode.INVALID_REQUEST,
      "Invalid request identifier"
    );
  }

  if (
    !SUPPORTED_OPERATIONS.has(
      request.operation
    )
  ) {
    throw new ProtocolError(
      ErrorCode.UNKNOWN_OPERATION,
      "Unsupported operation"
    );
  }

  validateOperationArguments(
    request.operation,
    request.args
  );

  return request;
}


/**
 * Create and validate an outgoing worker request.
 */
export function createRequest(
  id,
  operation,
  args = []
) {
  return validateRequest({
    version: PROTOCOL_VERSION,
    id,
    operation,
    args
  });
}

/**
 * Create a successful operation response.
 */
export function createSuccessResponse(
  id,
  result = null
) {
  return {
    version: PROTOCOL_VERSION,
    id,
    ok: true,
    result
  };
}


/**
 * Create a failed operation response.
 */
export function createErrorResponse(
  id,
  code,
  message
) {
  return {
    version: PROTOCOL_VERSION,
    id,
    ok: false,
    error: {
      code,
      message
    }
  };
}


/**
 * Create a worker initialization event.
 */
export function createReadyEvent() {
  return {
    version: PROTOCOL_VERSION,
    event: WorkerEvent.READY
  };
}


/**
 * Create a fatal worker lifecycle event.
 */
export function createFatalEvent(code, message) {
  return {
    version: PROTOCOL_VERSION,
    event: WorkerEvent.FATAL,
    error: {
      code,
      message
    }
  };
}

function isValidError(value) {
  return (
    isRecord(value) &&
    typeof value.code === "string" &&
    typeof value.message === "string"
  );
}


/**
 * Validate an incoming worker response or event.
 */
export function validateResponse(response) {
  if (!isRecord(response)) {
    throw new ProtocolError(
      ErrorCode.INVALID_RESPONSE,
      "Response must be an object"
    );
  }

  if (response.version !== PROTOCOL_VERSION) {
    throw new ProtocolError(
      ErrorCode.UNSUPPORTED_VERSION,
      "Unsupported response protocol version"
    );
  }

  if ("event" in response) {
    if (response.event === WorkerEvent.READY) {
      return response;
    }

    if (
      response.event === WorkerEvent.FATAL &&
      isValidError(response.error)
    ) {
      return response;
    }

    throw new ProtocolError(
      ErrorCode.INVALID_RESPONSE,
      "Invalid worker event"
    );
  }

  if (!isValidRequestId(response.id)) {
    throw new ProtocolError(
      ErrorCode.INVALID_RESPONSE,
      "Invalid response identifier"
    );
  }

  if (response.ok === true) {
    if ("result" in response) {
      return response;
    }
  }

  if (
    response.ok === false &&
    isValidError(response.error)
  ) {
    return response;
  }

  throw new ProtocolError(
    ErrorCode.INVALID_RESPONSE,
    "Invalid operation response"
  );
}

function invalidResult() {
  throw new ProtocolError(
    ErrorCode.INVALID_RESPONSE,
    "Invalid operation result"
  );
}


/**
 * Validate the result of a successful operation.
 *
 * Cryptographic envelope validation remains in Rust.
 */
export function validateOperationResult(
  operation,
  result
) {
  switch (operation) {
    case Operation.FORMAT_VERSION:
      if (
        !Number.isSafeInteger(result) ||
        result <= 0 ||
        result > 65535
      ) {
        invalidResult();
      }

      break;

    case Operation.LIBRARY_VERSION:
      if (
        typeof result !== "string" ||
        result.length === 0 ||
        result.length > 128
      ) {
        invalidResult();
      }

      break;

    case Operation.STATUS:
      if (
        result !== "uninitialized" &&
        result !== "empty" &&
        result !== "locked" &&
        result !== "unlocked"
      ) {
        invalidResult();
      }

      break;

    case Operation.VAULT_ID:
      if (
        result !== null &&
        (
          typeof result !== "string" ||
          !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(result) ||
          result ===
          "00000000-0000-0000-0000-000000000000"
        )
      ) {
        invalidResult();
      }

      break;

    case Operation.INITIALIZE:
    case Operation.CREATE:
    case Operation.CHANGE_PASSPHRASE:
    case Operation.UNLOCK:
    case Operation.LOCK:
    case Operation.REMOVE_LOCAL_VAULT:
    case Operation.CLOSE:
    case Operation.IMPORT_BACKUP:
      if (result !== null) {
        invalidResult();
      }

      break;

    case Operation.EXPORT_BACKUP:
      if (
        typeof result !== "string" ||
        result.length === 0 ||
        result.length >
        MAX_MASTER_ENVELOPE_SIZE
      ) {
        invalidResult();
      }

      break;

    case Operation.ENCRYPT_RESOURCE:
    case Operation.UPDATE_RESOURCE:
      if (
        typeof result !== "string" ||
        result.length === 0 ||
        result.length >
        MAX_RESOURCE_ENVELOPE_SIZE
      ) {
        invalidResult();
      }

      break;

    case Operation.DECRYPT_RESOURCE:
      if (
        !(result instanceof Uint8Array) ||
        !(result.buffer instanceof ArrayBuffer) ||
        result.byteOffset !== 0 ||
        result.byteLength !== result.buffer.byteLength ||
        result.byteLength >
        MAX_RESOURCE_CONTENT_SIZE
      ) {
        invalidResult();
      }

      break;

    default:
      invalidResult();
  }

  return result;
}
