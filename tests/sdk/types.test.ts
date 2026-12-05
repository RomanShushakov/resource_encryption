/**
 * Compile-time verification of the public resource encryption SDK.
 *
 * This file must be checked with TypeScript using --noEmit.
 * It is not intended for runtime execution.
 */

import {
  ResourceEncryptionClient,
  ResourceEncryptionError,
  ProtocolError,
  ErrorCode,

  DEFAULT_DATABASE_NAME,
  MAX_ACCOUNT_ID_LENGTH,
  MAX_DATABASE_NAME_LENGTH,

  MAX_PASSPHRASE_SIZE,
  MAX_RESOURCE_CONTENT_SIZE,
  MAX_MASTER_ENVELOPE_SIZE,
  MAX_RESOURCE_ENVELOPE_SIZE
} from "../../npm_pkg/index.js";

import type {
  ResourceEncryptionClientOptions,
  ClientState,
  ClientStateListener,
  VaultStatus,
  ResourceType
} from "../../npm_pkg/index.js";


// Public constants.

const databaseName: "resource_encryption" = DEFAULT_DATABASE_NAME;

const limits: number[] = [
  MAX_ACCOUNT_ID_LENGTH,
  MAX_DATABASE_NAME_LENGTH,
  MAX_PASSPHRASE_SIZE,
  MAX_RESOURCE_CONTENT_SIZE,
  MAX_MASTER_ENVELOPE_SIZE,
  MAX_RESOURCE_ENVELOPE_SIZE
];


// Client configuration.

const options: ResourceEncryptionClientOptions = {
  accountId: "test-account",
  databaseName,
  initializationTimeout: 30000,
  operationTimeout: 60000
};

const client = new ResourceEncryptionClient(options);

const minimalClient = new ResourceEncryptionClient({
  accountId: "minimal-account"
});

const state: ClientState = client.state;


// Valid public API usage.

async function verifyPublicApi(): Promise<void> {
  const passphrase = new TextEncoder().encode("test-passphrase");
  const newPassphrase = new TextEncoder().encode("new-passphrase");
  const content = new TextEncoder().encode("test-content");

  const resourceType: ResourceType = "note";
  const resourceId = "550e8400-e29b-41d4-a716-446655440000";

  const ready: void = await client.ready();

  const formatVersion: number = await client.formatVersion();
  const libraryVersion: string = await client.libraryVersion();

  const initialized: null = await client.initialize();

  const status: VaultStatus = await client.status();
  const vaultId: string | null = await client.vaultId();

  const created: null = await client.create(passphrase);

  const envelope: string = await client.encryptResource(
    resourceType,
    content
  );

  const decrypted: Uint8Array<ArrayBuffer> =
    await client.decryptResource(
      resourceType,
      resourceId,
      envelope
    );

  const updatedEnvelope: string = await client.updateResource(
    resourceType,
    resourceId,
    envelope,
    content
  );

  const locked: null = await client.lock();
  const unlocked: null = await client.unlock(passphrase);

  const backup: string = await client.exportBackup();

  const changed: null = await client.changePassphrase(
    passphrase,
    newPassphrase
  );

  await client.lock();

  const removed: null = await client.removeLocalVault();

  const closed: null = await client.close();

  const terminated: void = client.terminate();

  await minimalClient.ready();
  await minimalClient.initialize();

  const imported: null = await minimalClient.importBackup(
    backup,
    passphrase
  );

  minimalClient.terminate();
}


// Public client lifecycle notifications.

function verifyStateNotifications(): void {
  const states: ClientState[] = [];

  const listener: ClientStateListener = state => {
    states.push(state);
  };

  const unsubscribe: () => void =
    client.subscribeState(listener);

  const unsubscribeInline: () => void =
    client.subscribeState(state => {
      const currentState: ClientState = state;

      states.push(currentState);
    });

  const unsubscribed: void = unsubscribe();

  unsubscribe();
  unsubscribeInline();

  const supportedStates: ClientState[] = [
    "initializing",
    "ready",
    "failed",
    "terminated"
  ];

  for (const state of supportedStates) {
    listener(state);
  }
}


// Public resource types.

const resourceTypes: ResourceType[] = [
  "chat",
  "note",
  "file"
];


// Public error handling.

function verifyErrorHandling(error: unknown): ErrorCode | null {
  if (error instanceof ProtocolError) {
    const code: ErrorCode = error.code;
    const message: string = error.message;

    return code;
  }

  if (error instanceof ResourceEncryptionError) {
    const code: ErrorCode = error.code;
    const message: string = error.message;

    return code;
  }

  return null;
}

const protocolError = new ProtocolError(
  ErrorCode.INVALID_ARGUMENTS,
  "Invalid arguments"
);

const runtimeError = new ResourceEncryptionError(
  ErrorCode.VAULT_LOCKED,
  "Vault is locked"
);

const errorCode: ErrorCode = ErrorCode.VAULT_LOCKED;


// Invalid public API usage.

function verifyInvalidUsage(): void {
  // @ts-expect-error Missing required configuration.
  new ResourceEncryptionClient();

  // @ts-expect-error Missing required account identifier.
  new ResourceEncryptionClient({});

  // @ts-expect-error Account identifier must be a string.
  new ResourceEncryptionClient({ accountId: 123 });

  // @ts-expect-error Database name must be a string.
  new ResourceEncryptionClient({ accountId: "test", databaseName: 123 });

  // @ts-expect-error Timeout must be a number.
  new ResourceEncryptionClient({ accountId: "test", operationTimeout: "60000" });

  // @ts-expect-error Client state is read-only.
  client.state = "ready";

  // @ts-expect-error Unsupported client state.
  const invalidState: ClientState = "connected";

  // @ts-expect-error State listener is required.
  client.subscribeState();

  // @ts-expect-error State listener must be a function.
  client.subscribeState("listener");

  // @ts-expect-error Null is not a valid listener.
  client.subscribeState(null);

  // @ts-expect-error Listener must accept a client state.
  client.subscribeState((state: number) => { });

  // @ts-expect-error Listener must accept all client states.
  client.subscribeState((state: "ready") => { });

  // @ts-expect-error Unsupported state passed to listener.
  const invalidListener: ClientStateListener = (state: "connected") => { };

  // @ts-expect-error Unsubscribe function accepts no arguments.
  client.subscribeState(() => { })(true);

  // @ts-expect-error Subscription does not return a promise.
  const subscriptionPromise: Promise<void> =
    client.subscribeState(() => { });

  // @ts-expect-error Unsupported vault status.
  const invalidStatus: VaultStatus = "ready";

  // @ts-expect-error Unsupported resource type.
  const invalidResourceType: ResourceType = "document";

  // @ts-expect-error Unsupported error code.
  const invalidErrorCode: ErrorCode = "UNKNOWN_ERROR";

  // @ts-expect-error Error codes are read-only.
  ErrorCode.VAULT_LOCKED = "VAULT_LOCKED";

  // @ts-expect-error Passphrase must be binary data.
  client.create("passphrase");

  // @ts-expect-error Passphrase is required.
  client.unlock();

  // @ts-expect-error Unsupported resource type.
  client.encryptResource("document", new Uint8Array(16));

  // @ts-expect-error Content must be binary data.
  client.encryptResource("note", "content");

  // @ts-expect-error Shared buffers are not supported.
  client.encryptResource("note", new Uint8Array(new SharedArrayBuffer(16)));

  // @ts-expect-error Resource identifier must be a string.
  client.decryptResource("note", 123, "envelope");

  // @ts-expect-error Envelope is required.
  client.decryptResource("note", "resource-id");

  // @ts-expect-error Updated content is required.
  client.updateResource("note", "resource-id", "envelope");

  // @ts-expect-error Backup must be a string.
  client.importBackup(new Uint8Array(16), new Uint8Array(16));

  // @ts-expect-error New passphrase is required.
  client.changePassphrase(new Uint8Array(16));

  // @ts-expect-error Lifecycle operations return null.
  const created: Promise<string> = client.create(new Uint8Array(16));

  // @ts-expect-error Decryption returns binary data.
  const decrypted: Promise<string> =
    client.decryptResource("note", "resource-id", "envelope");

  // @ts-expect-error Vault identifier may be null.
  const vaultId: Promise<string> = client.vaultId();

  // @ts-expect-error Local vault removal accepts no arguments.
  client.removeLocalVault("account-id");

  // @ts-expect-error Local vault removal returns null.
  const removed: Promise<string> = client.removeLocalVault();
}
