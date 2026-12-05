import test from "node:test";
import assert from "node:assert/strict";

import {
  PROTOCOL_VERSION,
  MAX_PASSPHRASE_SIZE,
  MAX_RESOURCE_CONTENT_SIZE,

  Operation,
  ErrorCode,
  ProtocolError,

  createConfiguration,
  validateConfiguration,
  isRuntimeErrorCode,
  createRequest,
  validateRequest,

  createSuccessResponse,
  createErrorResponse,
  createReadyEvent,
  createFatalEvent,
  validateResponse,
  validateOperationResult
} from "../../browser/protocol.js";


function expectProtocolError(operation, code) {
  assert.throws(
    operation,
    error =>
      error instanceof ProtocolError &&
      error.code === code
  );
}


test("creates a valid request", () => {
  const request = createRequest(
    1,
    Operation.STATUS
  );

  assert.deepEqual(request, {
    version: PROTOCOL_VERSION,
    id: 1,
    operation: "status",
    args: []
  });
});


test("rejects unsupported protocol version", () => {
  expectProtocolError(
    () => validateRequest({
      version: 999,
      id: 1,
      operation: Operation.STATUS,
      args: []
    }),
    ErrorCode.UNSUPPORTED_VERSION
  );
});


test("rejects invalid request identifiers", () => {
  for (const id of [
    0,
    -1,
    1.5,
    "1",
    NaN,
    Infinity
  ]) {
    expectProtocolError(
      () => createRequest(
        id,
        Operation.STATUS
      ),
      ErrorCode.INVALID_REQUEST
    );
  }
});


test("rejects unknown operations", () => {
  expectProtocolError(
    () => createRequest(1, "free"),
    ErrorCode.UNKNOWN_OPERATION
  );
});


test("rejects invalid argument count", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.STATUS,
      ["unexpected"]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("accepts binary passphrase", () => {
  const request = createRequest(
    1,
    Operation.CREATE,
    [new Uint8Array([1, 2, 3])]
  );

  assert.equal(request.args[0].length, 3);
});


test("rejects string passphrase", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.CREATE,
      ["passphrase"]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("rejects empty passphrase", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.UNLOCK,
      [new Uint8Array()]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("rejects oversized passphrase", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.CREATE,
      [
        new Uint8Array(
          MAX_PASSPHRASE_SIZE + 1
        )
      ]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("accepts empty resource content", () => {
  const request = createRequest(
    1,
    Operation.ENCRYPT_RESOURCE,
    ["note", new Uint8Array()]
  );

  assert.equal(request.args[1].length, 0);
});


test("rejects unsupported resource type", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.ENCRYPT_RESOURCE,
      ["unknown", new Uint8Array()]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("rejects oversized resource content", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.ENCRYPT_RESOURCE,
      [
        "file",
        new Uint8Array(
          MAX_RESOURCE_CONTENT_SIZE + 1
        )
      ]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("rejects malformed resource identifier", () => {
  expectProtocolError(
    () => createRequest(
      1,
      Operation.DECRYPT_RESOURCE,
      ["chat", "invalid-id", "{}"]
    ),
    ErrorCode.INVALID_ARGUMENTS
  );
});


test("validates successful response", () => {
  const response = createSuccessResponse(
    1,
    "unlocked"
  );

  assert.deepEqual(
    validateResponse(response),
    response
  );
});


test("validates failed response", () => {
  const response = createErrorResponse(
    1,
    ErrorCode.OPERATION_FAILED,
    "The vault is locked"
  );

  assert.deepEqual(
    validateResponse(response),
    response
  );
});


test("validates ready event", () => {
  const event = createReadyEvent();

  assert.deepEqual(
    validateResponse(event),
    event
  );
});


test("validates fatal event", () => {
  const event = createFatalEvent(
    ErrorCode.INITIALIZATION_FAILED,
    "WASM initialization failed"
  );

  assert.deepEqual(
    validateResponse(event),
    event
  );
});


test("rejects malformed successful response", () => {
  expectProtocolError(
    () => validateResponse({
      version: PROTOCOL_VERSION,
      id: 1,
      ok: true
    }),
    ErrorCode.INVALID_RESPONSE
  );
});


test("rejects malformed error response", () => {
  expectProtocolError(
    () => validateResponse({
      version: PROTOCOL_VERSION,
      id: 1,
      ok: false
    }),
    ErrorCode.INVALID_RESPONSE
  );
});


test("rejects unknown worker event", () => {
  expectProtocolError(
    () => validateResponse({
      version: PROTOCOL_VERSION,
      event: "unknown"
    }),
    ErrorCode.INVALID_RESPONSE
  );
});

test("validates vault status results", () => {
  for (const status of [
    "uninitialized",
    "empty",
    "locked",
    "unlocked"
  ]) {
    assert.equal(
      validateOperationResult(
        Operation.STATUS,
        status
      ),
      status
    );
  }
});


test("rejects invalid vault status results", () => {
  for (const result of [
    null,
    123,
    "unknown",
    {}
  ]) {
    expectProtocolError(
      () => validateOperationResult(
        Operation.STATUS,
        result
      ),
      ErrorCode.INVALID_RESPONSE
    );
  }
});


test("validates format version results", () => {
  assert.equal(
    validateOperationResult(
      Operation.FORMAT_VERSION,
      1
    ),
    1
  );

  for (const result of [
    0,
    -1,
    1.5,
    "1",
    65536
  ]) {
    expectProtocolError(
      () => validateOperationResult(
        Operation.FORMAT_VERSION,
        result
      ),
      ErrorCode.INVALID_RESPONSE
    );
  }
});


test("validates library version results", () => {
  assert.equal(
    validateOperationResult(
      Operation.LIBRARY_VERSION,
      "0.1.0"
    ),
    "0.1.0"
  );

  expectProtocolError(
    () => validateOperationResult(
      Operation.LIBRARY_VERSION,
      ""
    ),
    ErrorCode.INVALID_RESPONSE
  );
});


test("validates vault identity results", () => {
  const id =
    "12345678-1234-4234-8234-123456789abc";

  assert.equal(
    validateOperationResult(
      Operation.VAULT_ID,
      id
    ),
    id
  );

  assert.equal(
    validateOperationResult(
      Operation.VAULT_ID,
      null
    ),
    null
  );

  for (const result of [
    "invalid",
    "00000000-0000-0000-0000-000000000000"
  ]) {
    expectProtocolError(
      () => validateOperationResult(
        Operation.VAULT_ID,
        result
      ),
      ErrorCode.INVALID_RESPONSE
    );
  }
});


test("validates void operation results", () => {
  for (const operation of [
    Operation.INITIALIZE,
    Operation.CREATE,
    Operation.CHANGE_PASSPHRASE,
    Operation.UNLOCK,
    Operation.LOCK,
    Operation.REMOVE_LOCAL_VAULT,
    Operation.CLOSE,
    Operation.IMPORT_BACKUP
  ]) {
    assert.equal(
      validateOperationResult(
        operation,
        null
      ),
      null
    );

    expectProtocolError(
      () => validateOperationResult(
        operation,
        "unexpected"
      ),
      ErrorCode.INVALID_RESPONSE
    );
  }
});


test("validates master envelope result types", () => {
  for (const operation of [
    Operation.EXPORT_BACKUP
  ]) {
    assert.equal(
      validateOperationResult(
        operation,
        "{}"
      ),
      "{}"
    );

    expectProtocolError(
      () => validateOperationResult(
        operation,
        new Uint8Array()
      ),
      ErrorCode.INVALID_RESPONSE
    );
  }
});


test("validates resource envelope result types", () => {
  for (const operation of [
    Operation.ENCRYPT_RESOURCE,
    Operation.UPDATE_RESOURCE
  ]) {
    assert.equal(
      validateOperationResult(
        operation,
        "{}"
      ),
      "{}"
    );

    expectProtocolError(
      () => validateOperationResult(
        operation,
        null
      ),
      ErrorCode.INVALID_RESPONSE
    );
  }
});


test("validates decrypted binary results", () => {
  const result = new Uint8Array([1, 2, 3]);

  assert.equal(
    validateOperationResult(
      Operation.DECRYPT_RESOURCE,
      result
    ),
    result
  );
});


test("accepts empty decrypted binary results", () => {
  const result = new Uint8Array();

  assert.equal(
    validateOperationResult(
      Operation.DECRYPT_RESOURCE,
      result
    ),
    result
  );
});


test("rejects partial binary response views", () => {
  const result = new Uint8Array(32).subarray(4, 8);

  expectProtocolError(
    () => validateOperationResult(
      Operation.DECRYPT_RESOURCE,
      result
    ),
    ErrorCode.INVALID_RESPONSE
  );
});


test("rejects oversized binary responses", () => {
  const result = new Uint8Array(
    MAX_RESOURCE_CONTENT_SIZE + 1
  );

  expectProtocolError(
    () => validateOperationResult(
      Operation.DECRYPT_RESOURCE,
      result
    ),
    ErrorCode.INVALID_RESPONSE
  );
});


test("rejects non-binary decrypted results", () => {
  expectProtocolError(
    () => validateOperationResult(
      Operation.DECRYPT_RESOURCE,
      "plaintext"
    ),
    ErrorCode.INVALID_RESPONSE
  );
});


test("rejects unknown operation result validation", () => {
  expectProtocolError(
    () => validateOperationResult(
      "unknown",
      null
    ),
    ErrorCode.INVALID_RESPONSE
  );
});


test("uses protocol version two", () => {
  assert.equal(PROTOCOL_VERSION, 2);
});

test("creates default and custom configuration", () => {
  assert.deepEqual(createConfiguration("account-1"), {
    version: 2, event: "configure", accountId: "account-1",
    databaseName: "resource_encryption"
  });
  const custom = createConfiguration("account-2", "custom-db");
  assert.equal(validateConfiguration(custom), custom);
});

test("rejects invalid configuration identifiers", () => {
  for (const value of [null, 1, "", " a", "a ", "a".repeat(257), "\ud800"]) {
    expectProtocolError(() => createConfiguration(value), ErrorCode.INVALID_ARGUMENTS);
    expectProtocolError(() => createConfiguration("account", value), ErrorCode.INVALID_ARGUMENTS);
  }
});

test("accepts valid UTF-16 identifier boundaries", () => {
  assert.equal(createConfiguration("\u{1F600}".repeat(128)).accountId.length, 256);
  expectProtocolError(() => createConfiguration("\u{1F600}".repeat(129)), ErrorCode.INVALID_ARGUMENTS);
});

test("rejects malformed or outdated configuration", () => {
  expectProtocolError(() => validateConfiguration(null), ErrorCode.INVALID_REQUEST);
  expectProtocolError(() => validateConfiguration({ ...createConfiguration("a"), version: 1 }), ErrorCode.UNSUPPORTED_VERSION);
  expectProtocolError(() => validateConfiguration({ ...createConfiguration("a"), event: "ready" }), ErrorCode.INVALID_REQUEST);
});

test("rejects removed operations", () => {
  for (const operation of ["load", "reset", "export_envelope"]) {
    expectProtocolError(() => createRequest(1, operation), ErrorCode.UNKNOWN_OPERATION);
  }
});

test("validates persistent lifecycle requests", () => {
  for (const operation of [
    Operation.INITIALIZE,
    Operation.REMOVE_LOCAL_VAULT,
    Operation.CLOSE
  ]) {
    assert.deepEqual(createRequest(1, operation).args, []);
    expectProtocolError(() => createRequest(1, operation, ["account"]), ErrorCode.INVALID_ARGUMENTS);
  }
});

test("rejects noncanonical and nil resource identifiers", () => {
  for (const id of ["550E8400-E29B-41D4-A716-446655440000", "00000000-0000-0000-0000-000000000000"]) {
    expectProtocolError(() => createRequest(1, Operation.DECRYPT_RESOURCE, ["chat", id, "{}"]), ErrorCode.INVALID_ARGUMENTS);
  }
});

test("recognizes structured Rust error codes", () => {
  assert.equal(isRuntimeErrorCode(ErrorCode.RANDOM_GENERATION_FAILED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.ENCRYPTION_FAILED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.DECRYPTION_FAILED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.EMPTY_PASSPHRASE), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_KDF_PARAMETERS), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.KEY_DERIVATION_FAILED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_KEY_LENGTH), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_WRAPPING_CONTEXT), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_ENCODING), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_DECODED_LENGTH), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.ENCODING_SIZE_LIMIT_EXCEEDED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_IDENTIFIER), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.UNSUPPORTED_FORMAT_VERSION), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.RESOURCE_IDENTITY_MISMATCH), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.SERIALIZATION_FAILED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_ENVELOPE), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.ENVELOPE_SIZE_LIMIT_EXCEEDED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.UNSUPPORTED_ALGORITHM), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_IDENTITY_MISMATCH), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.RESOURCE_SIZE_LIMIT_EXCEEDED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_ARGUMENT), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_RECORD), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.UNSUPPORTED_SCHEMA), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.STORAGE_UNAVAILABLE), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.STORAGE_NOT_OPEN), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.STORAGE_BLOCKED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.STORAGE_FAILED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_ALREADY_EXISTS), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_NOT_FOUND), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_CONFLICT), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_ALREADY_CONFIGURED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_NOT_CONFIGURED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_LOCKED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_ALREADY_UNLOCKED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_RESOURCE_TYPE), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.INVALID_RESOURCE_ID), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.VAULT_NOT_INITIALIZED), true);
  assert.equal(isRuntimeErrorCode(ErrorCode.WORKER_FAILED), false);
  assert.equal(isRuntimeErrorCode("unknown"), false);
});
