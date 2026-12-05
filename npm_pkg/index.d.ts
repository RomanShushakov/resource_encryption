/**
 * Public TypeScript declarations for the resource encryption SDK.
 */


// Public constants.

export const DEFAULT_DATABASE_NAME: "resource_encryption";

export const MAX_ACCOUNT_ID_LENGTH: 256;
export const MAX_DATABASE_NAME_LENGTH: 256;

export const MAX_PASSPHRASE_SIZE: 4096;
export const MAX_RESOURCE_CONTENT_SIZE: number;
export const MAX_MASTER_ENVELOPE_SIZE: number;
export const MAX_RESOURCE_ENVELOPE_SIZE: number;


// Public types.

export type ClientState =
  | "initializing"
  | "ready"
  | "failed"
  | "terminated";

export type ClientStateListener = (
  state: ClientState
) => void;

export type VaultStatus =
  | "uninitialized"
  | "empty"
  | "locked"
  | "unlocked";

export type ResourceType =
  | "chat"
  | "note"
  | "file";


// Client configuration.

export interface ResourceEncryptionClientOptions {
  accountId: string;

  databaseName?: string;

  initializationTimeout?: number;
  operationTimeout?: number;
}


// Public error codes.

export const ErrorCode: {
  readonly INVALID_REQUEST: "INVALID_REQUEST";
  readonly INVALID_ARGUMENTS: "INVALID_ARGUMENTS";
  readonly UNSUPPORTED_VERSION: "UNSUPPORTED_VERSION";
  readonly UNKNOWN_OPERATION: "UNKNOWN_OPERATION";

  readonly OPERATION_FAILED: "OPERATION_FAILED";
  readonly INITIALIZATION_FAILED: "INITIALIZATION_FAILED";

  readonly INVALID_RESPONSE: "INVALID_RESPONSE";
  readonly WORKER_FAILED: "WORKER_FAILED";
  readonly WORKER_TERMINATED: "WORKER_TERMINATED";

  readonly RESOURCE_LIMIT_EXCEEDED: "RESOURCE_LIMIT_EXCEEDED";

  readonly RANDOM_GENERATION_FAILED: "RANDOM_GENERATION_FAILED";
  readonly ENCRYPTION_FAILED: "ENCRYPTION_FAILED";
  readonly DECRYPTION_FAILED: "DECRYPTION_FAILED";
  readonly EMPTY_PASSPHRASE: "EMPTY_PASSPHRASE";
  readonly INVALID_KDF_PARAMETERS: "INVALID_KDF_PARAMETERS";
  readonly KEY_DERIVATION_FAILED: "KEY_DERIVATION_FAILED";
  readonly INVALID_KEY_LENGTH: "INVALID_KEY_LENGTH";
  readonly INVALID_WRAPPING_CONTEXT: "INVALID_WRAPPING_CONTEXT";
  readonly INVALID_ENCODING: "INVALID_ENCODING";
  readonly INVALID_DECODED_LENGTH: "INVALID_DECODED_LENGTH";
  readonly ENCODING_SIZE_LIMIT_EXCEEDED: "ENCODING_SIZE_LIMIT_EXCEEDED";
  readonly INVALID_IDENTIFIER: "INVALID_IDENTIFIER";
  readonly UNSUPPORTED_FORMAT_VERSION: "UNSUPPORTED_FORMAT_VERSION";
  readonly RESOURCE_IDENTITY_MISMATCH: "RESOURCE_IDENTITY_MISMATCH";
  readonly SERIALIZATION_FAILED: "SERIALIZATION_FAILED";
  readonly INVALID_ENVELOPE: "INVALID_ENVELOPE";
  readonly ENVELOPE_SIZE_LIMIT_EXCEEDED: "ENVELOPE_SIZE_LIMIT_EXCEEDED";
  readonly UNSUPPORTED_ALGORITHM: "UNSUPPORTED_ALGORITHM";
  readonly VAULT_IDENTITY_MISMATCH: "VAULT_IDENTITY_MISMATCH";
  readonly RESOURCE_SIZE_LIMIT_EXCEEDED: "RESOURCE_SIZE_LIMIT_EXCEEDED";

  readonly INVALID_ARGUMENT: "INVALID_ARGUMENT";
  readonly INVALID_RECORD: "INVALID_RECORD";
  readonly UNSUPPORTED_SCHEMA: "UNSUPPORTED_SCHEMA";
  readonly STORAGE_UNAVAILABLE: "STORAGE_UNAVAILABLE";
  readonly STORAGE_NOT_OPEN: "STORAGE_NOT_OPEN";
  readonly STORAGE_BLOCKED: "STORAGE_BLOCKED";
  readonly STORAGE_FAILED: "STORAGE_FAILED";
  readonly VAULT_ALREADY_EXISTS: "VAULT_ALREADY_EXISTS";
  readonly VAULT_NOT_FOUND: "VAULT_NOT_FOUND";
  readonly VAULT_CONFLICT: "VAULT_CONFLICT";

  readonly VAULT_ALREADY_CONFIGURED: "VAULT_ALREADY_CONFIGURED";
  readonly VAULT_NOT_CONFIGURED: "VAULT_NOT_CONFIGURED";
  readonly VAULT_LOCKED: "VAULT_LOCKED";
  readonly VAULT_ALREADY_UNLOCKED: "VAULT_ALREADY_UNLOCKED";
  readonly INVALID_RESOURCE_TYPE: "INVALID_RESOURCE_TYPE";
  readonly INVALID_RESOURCE_ID: "INVALID_RESOURCE_ID";
  readonly VAULT_NOT_INITIALIZED: "VAULT_NOT_INITIALIZED";
};

export type ErrorCode =
  (typeof ErrorCode)[keyof typeof ErrorCode];


// Public error classes.

/**
 * Error associated with SDK argument validation or communication protocol.
 */
export class ProtocolError extends Error {
  code: ErrorCode;

  constructor(code: ErrorCode, message: string);
}


/**
 * Error returned by the encryption client or worker.
 */
export class ResourceEncryptionError extends Error {
  code: ErrorCode;

  constructor(code: ErrorCode, message: string);
}


// Public encryption client.

/**
 * Asynchronous resource encryption client backed by a dedicated Web Worker.
 */
export class ResourceEncryptionClient {
  constructor(options: ResourceEncryptionClientOptions);

  readonly state: ClientState;

  /**
   * Subscribe to client runtime state changes.
   *
   * The current state is delivered synchronously upon subscription.
   * Subsequent notifications are delivered after internal state transitions.
   *
   * Each subscription is independent. Terminal states are delivered
   * once without retaining the subscription.
   *
   * Listeners must be synchronous. Synchronous listener exceptions
   * do not affect the client runtime.
   *
   * Returns an idempotent unsubscribe function.
   */
  subscribeState(
    listener: ClientStateListener
  ): () => void;

  /**
   * Wait until the Worker and WASM runtime are ready.
   */
  ready(): Promise<void>;

  /**
   * Permanently terminate this client instance.
   */
  terminate(): void;


  // Library information.

  formatVersion(): Promise<number>;

  libraryVersion(): Promise<string>;


  // Vault information.

  status(): Promise<VaultStatus>;

  vaultId(): Promise<string | null>;


  // Vault lifecycle.

  initialize(): Promise<null>;

  create(
    passphrase: Uint8Array<ArrayBuffer>
  ): Promise<null>;

  unlock(
    passphrase: Uint8Array<ArrayBuffer>
  ): Promise<null>;

  lock(): Promise<null>;

  /**
   * Remove the current locked vault from local storage.
   *
   * Does not require the vault passphrase.
   * Does not remove encrypted resources or exported backups.
   * Successful removal leaves the vault empty.
   *
   * After an interrupted removal, reinitialize the vault
   * to determine its persisted state.
   */
  removeLocalVault(): Promise<null>;

  close(): Promise<null>;


  // Resource encryption.

  encryptResource(
    resourceType: ResourceType,
    content: Uint8Array<ArrayBuffer>
  ): Promise<string>;

  decryptResource(
    resourceType: ResourceType,
    resourceId: string,
    envelope: string
  ): Promise<Uint8Array<ArrayBuffer>>;

  updateResource(
    resourceType: ResourceType,
    resourceId: string,
    envelope: string,
    content: Uint8Array<ArrayBuffer>
  ): Promise<string>;


  // Backup and recovery.

  exportBackup(): Promise<string>;

  importBackup(
    backup: string,
    passphrase: Uint8Array<ArrayBuffer>
  ): Promise<null>;

  changePassphrase(
    currentPassphrase: Uint8Array<ArrayBuffer>,
    newPassphrase: Uint8Array<ArrayBuffer>
  ): Promise<null>;
}
