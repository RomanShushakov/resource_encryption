/**
 * Public entry point for the resource encryption SDK.
 */

export {
  ResourceEncryptionClient,
  ResourceEncryptionError
} from "./runtime/resource_encryption.client.js";

export {
  ProtocolError,
  ErrorCode,

  DEFAULT_DATABASE_NAME,
  MAX_ACCOUNT_ID_LENGTH,
  MAX_DATABASE_NAME_LENGTH,

  MAX_PASSPHRASE_SIZE,
  MAX_RESOURCE_CONTENT_SIZE,
  MAX_MASTER_ENVELOPE_SIZE,
  MAX_RESOURCE_ENVELOPE_SIZE
} from "./runtime/protocol.js";
