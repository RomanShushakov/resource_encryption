import init, {
  PersistentVault,
  format_version,
  library_version
} from "../../target/browser/resource_encryption.js";

const output = document.getElementById("output");
const button = document.getElementById("run");

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let wasmRuntime;
let databaseName;

function newVault(accountId = crypto.randomUUID()) {
  return new PersistentVault(accountId, databaseName);
}

function deleteDatabase(name) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("Database cleanup blocked"));
  });
}

function log(message) {
  output.textContent += `${message}\n`;
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function assertBytesEqual(actual, expected, message) {
  assert(
    actual.length === expected.length,
    `${message}: length mismatch`
  );

  for (let i = 0; i < actual.length; i++) {
    assert(
      actual[i] === expected[i],
      `${message}: mismatch at byte ${i}`
    );
  }
}

async function expectError(name, operation) {
  const start = performance.now();

  let rejected = false;

  try {
    await operation();
  } catch (error) {
    rejected = true;

    assert(
      error instanceof Error,
      `${name}: unexpected error type`
    );
  }

  assert(
    rejected,
    `${name}: operation unexpectedly succeeded`
  );

  const elapsed = performance.now() - start;

  log(
    `[PASS] ${name}: ${elapsed.toFixed(2)} ms`
  );
}

async function measure(name, operation) {
  const start = performance.now();

  const result = await operation();

  const elapsed = performance.now() - start;

  log(`[PASS] ${name}: ${elapsed.toFixed(2)} ms`);

  return result;
}

async function withBytes(value, operation) {
  const bytes = encoder.encode(value);

  try {
    return await operation(bytes);
  } finally {
    bytes.fill(0);
  }
}

async function runSecurityTests() {
  log("");
  log("SECURITY TESTS");
  log("");

  const vault = newVault();
  const foreign = newVault();

  const passphrase = "security-test-passphrase";
  const content = "BROWSER_SECURITY_TEST_001";

  try {
    await vault.initialize();
    await foreign.initialize();

    // Empty vault must reject resource operations.
    await expectError(
      "Reject encryption with empty vault",
      () => withBytes(
        content,
        bytes => vault.encrypt_resource(
          "chat",
          bytes
        )
      )
    );

    await expectError(
      "Reject empty passphrase",
      () => vault.create(new Uint8Array())
    );

    await measure(
      "Create security test vault",
      () => withBytes(
        passphrase,
        bytes => vault.create(bytes)
      )
    );

    await expectError(
      "Reject duplicate vault creation",
      () => withBytes(
        passphrase,
        bytes => vault.create(bytes)
      )
    );

    const masterEnvelope = await vault.export_backup();

    const envelope = await withBytes(
      content,
      bytes => vault.encrypt_resource(
        "chat",
        bytes
      )
    );

    const resourceId =
      JSON.parse(envelope).identity.resource_id;

    // Resource identity validation.
    await expectError(
      "Reject incorrect resource type",
      () => vault.decrypt_resource(
        "note",
        resourceId,
        envelope
      )
    );

    await expectError(
      "Reject incorrect resource ID",
      () => vault.decrypt_resource(
        "chat",
        "550e8400-e29b-41d4-a716-446655440000",
        envelope
      )
    );

    await expectError(
      "Reject unsupported resource type",
      () => withBytes(
        content,
        bytes => vault.encrypt_resource(
          "unknown",
          bytes
        )
      )
    );

    await expectError(
      "Reject malformed resource ID",
      () => vault.decrypt_resource(
        "chat",
        "invalid-id",
        envelope
      )
    );

    // Modify ciphertext while preserving its encoding.
    const tampered = JSON.parse(envelope);

    const ciphertext = atob(
      tampered.content.ciphertext
    );

    const modified = String.fromCharCode(
      ciphertext.charCodeAt(0) ^ 1
    ) + ciphertext.slice(1);

    tampered.content.ciphertext = btoa(modified);

    await expectError(
      "Reject modified ciphertext",
      () => vault.decrypt_resource(
        "chat",
        resourceId,
        JSON.stringify(tampered)
      )
    );

    await expectError(
      "Reject update of modified ciphertext",
      () => withBytes(
        content,
        bytes => vault.update_resource(
          "chat",
          resourceId,
          JSON.stringify(tampered),
          bytes
        )
      )
    );

    // Cross-vault isolation.
    await withBytes(
      "foreign-vault-passphrase",
      bytes => foreign.create(bytes)
    );

    await expectError(
      "Reject resource from another vault",
      () => foreign.decrypt_resource(
        "chat",
        resourceId,
        envelope
      )
    );

    // Locked vault must reject resource operations.
    vault.lock();

    await expectError(
      "Reject decryption with locked vault",
      () => vault.decrypt_resource(
        "chat",
        resourceId,
        envelope
      )
    );

    await expectError(
      "Reject encryption with locked vault",
      () => withBytes(
        content,
        bytes => vault.encrypt_resource(
          "chat",
          bytes
        )
      )
    );

    await expectError(
      "Reject incorrect passphrase",
      () => withBytes(
        "incorrect-passphrase",
        bytes => vault.unlock(bytes)
      )
    );

    assert(
      vault.status() === "locked",
      "Failed unlock changed vault state"
    );

    assert(
      await vault.export_backup() === masterEnvelope,
      "Failed unlock modified master envelope"
    );

    log("[PASS] Failed unlock preserves vault state");

    await measure(
      "Unlock with correct passphrase",
      () => withBytes(
        passphrase,
        bytes => vault.unlock(bytes)
      )
    );

    const recovered = await vault.decrypt_resource(
      "chat",
      resourceId,
      envelope
    );

    try {
      assert(
        decoder.decode(recovered) === content,
        "Resource recovery failed"
      );
    } finally {
      recovered.fill(0);
    }

    log("[PASS] Resource intact after rejected operations");

    log("");
    log("ALL SECURITY TESTS PASSED");

  } finally {
    vault.close();

    vault.free();

    foreign.close();


    foreign.free();
  }
}

async function runResourceTests() {
  log("");
  log("RESOURCE LIFECYCLE TESTS");
  log("");

  const vault = newVault();

  try {
    await vault.initialize();

    await withBytes(
      "resource-test-passphrase",
      bytes => vault.create(bytes)
    );

    // Verify all supported resource types.
    for (const resourceType of ["chat", "note", "file"]) {
      const content =
        `BROWSER_RESOURCE_TEST_${resourceType}`;

      const envelope = await measure(
        `Encrypt ${resourceType} resource`,
        () => withBytes(
          content,
          bytes => vault.encrypt_resource(
            resourceType,
            bytes
          )
        )
      );

      const identity = JSON.parse(envelope).identity;

      assert(
        identity.resource_type === resourceType,
        "Resource type mismatch"
      );

      assert(
        identity.vault_id === vault.vault_id(),
        "Vault identity mismatch"
      );

      const plaintext = await measure(
        `Decrypt ${resourceType} resource`,
        () => vault.decrypt_resource(
          resourceType,
          identity.resource_id,
          envelope
        )
      );

      try {
        assert(
          decoder.decode(plaintext) === content,
          "Resource content mismatch"
        );
      } finally {
        plaintext.fill(0);
      }
    }

    // Verify resource updates.
    const original = await withBytes(
      "Original confidential content",
      bytes => vault.encrypt_resource(
        "chat",
        bytes
      )
    );

    const originalData = JSON.parse(original);
    const resourceId =
      originalData.identity.resource_id;

    const updated = await measure(
      "Update encrypted resource",
      () => withBytes(
        "Updated confidential content",
        bytes => vault.update_resource(
          "chat",
          resourceId,
          original,
          bytes
        )
      )
    );

    const updatedData = JSON.parse(updated);

    assert(
      updatedData.identity.resource_id === resourceId,
      "Resource ID changed during update"
    );

    assert(
      updatedData.identity.vault_id ===
      originalData.identity.vault_id,
      "Vault ID changed during update"
    );

    assert(
      updatedData.identity.resource_type ===
      originalData.identity.resource_type,
      "Resource type changed during update"
    );

    log("[PASS] Resource identity preserved");

    assert(
      originalData.wrapped_key.ciphertext !==
      updatedData.wrapped_key.ciphertext,
      "Wrapped resource key did not change"
    );

    assert(
      originalData.wrapped_key.nonce !==
      updatedData.wrapped_key.nonce,
      "Key wrapping nonce did not change"
    );

    assert(
      originalData.content.nonce !==
      updatedData.content.nonce,
      "Content nonce did not change"
    );

    log("[PASS] Wrapped key and nonces changed");

    const updatedPlaintext = await vault.decrypt_resource(
      "chat",
      resourceId,
      updated
    );

    try {
      assert(
        decoder.decode(updatedPlaintext) ===
        "Updated confidential content",
        "Updated content mismatch"
      );
    } finally {
      updatedPlaintext.fill(0);
    }

    log("[PASS] Updated content recovered");

    // Previous valid revisions remain decryptable.
    const originalPlaintext = await vault.decrypt_resource(
      "chat",
      resourceId,
      original
    );

    try {
      assert(
        decoder.decode(originalPlaintext) ===
        "Original confidential content",
        "Original content mismatch"
      );
    } finally {
      originalPlaintext.fill(0);
    }

    log("[PASS] Previous revision remains recoverable");

    // Mix encrypted content and wrapped keys
    // from different revisions.
    const mixed = JSON.parse(updated);

    mixed.wrapped_key = originalData.wrapped_key;

    await expectError(
      "Reject mixed encrypted revisions",
      () => vault.decrypt_resource(
        "chat",
        resourceId,
        JSON.stringify(mixed)
      )
    );

    // Verify arbitrary binary content.
    const binary = new Uint8Array(256);

    for (let i = 0; i < binary.length; i++) {
      binary[i] = i;
    }

    try {
      const binaryEnvelope = await measure(
        "Encrypt binary resource",
        () => vault.encrypt_resource(
          "file",
          binary
        )
      );

      const binaryId = JSON.parse(
        binaryEnvelope
      ).identity.resource_id;

      const recoveredBinary = await measure(
        "Decrypt binary resource",
        () => vault.decrypt_resource(
          "file",
          binaryId,
          binaryEnvelope
        )
      );

      try {
        assertBytesEqual(
          recoveredBinary,
          binary,
          "Binary resource"
        );
      } finally {
        recoveredBinary.fill(0);
      }

      log("[PASS] All 256 byte values preserved");

    } finally {
      binary.fill(0);
    }

    // Verify empty resource content.
    const emptyEnvelope = await vault.encrypt_resource(
      "note",
      new Uint8Array()
    );

    const emptyId = JSON.parse(
      emptyEnvelope
    ).identity.resource_id;

    const emptyPlaintext = await vault.decrypt_resource(
      "note",
      emptyId,
      emptyEnvelope
    );

    try {
      assert(
        emptyPlaintext.length === 0,
        "Empty resource content mismatch"
      );
    } finally {
      emptyPlaintext.fill(0);
    }

    log("[PASS] Empty resource supported");

    log("");
    log("ALL RESOURCE LIFECYCLE TESTS PASSED");

  } finally {
    vault.close();

    vault.free();
  }
}

async function runBackupTests() {
  log("");
  log("BACKUP AND RECOVERY TESTS");
  log("");

  const original = newVault();
  const restored = newVault();
  const previous = newVault();
  const updatedRestore = newVault();

  const passphrase = "original-test-passphrase";
  const newPassphrase = "updated-test-passphrase";

  const content = "BROWSER_BACKUP_TEST_001";

  try {
    await original.initialize();
    await restored.initialize();
    await previous.initialize();
    await updatedRestore.initialize();

    await measure(
      "Create backup test vault",
      () => withBytes(
        passphrase,
        bytes => original.create(bytes)
      )
    );

    const vaultId = original.vault_id();

    const resourceEnvelope = await withBytes(
      content,
      bytes => original.encrypt_resource(
        "chat",
        bytes
      )
    );

    const resourceId = JSON.parse(
      resourceEnvelope
    ).identity.resource_id;

    // Export encrypted backup.
    const backup = await measure(
      "Export encrypted backup",
      () => original.export_backup()
    );

    assert(
      await original.export_backup() === backup,
      "Repeated backup export mismatch"
    );

    assert(
      !backup.includes(passphrase),
      "Plaintext passphrase found in backup"
    );

    assert(
      !backup.includes(content),
      "Plaintext resource found in backup"
    );

    log("[PASS] Backup contains no test plaintext");

    // Backup export must work while locked.
    original.lock();

    assert(
      await original.export_backup() === backup,
      "Locked vault backup mismatch"
    );

    log("[PASS] Backup export from locked vault");

    // Reject backup import into configured vault.
    await expectError(
      "Reject import into configured vault",
      () => withBytes(
        passphrase,
        bytes => original.import_backup(
          backup,
          bytes
        )
      )
    );

    // Reject malformed backup.
    await expectError(
      "Reject malformed backup",
      () => withBytes(
        passphrase,
        bytes => restored.import_backup(
          "invalid-json",
          bytes
        )
      )
    );

    assert(
      restored.status() === "empty",
      "Malformed backup modified vault state"
    );

    // Reject incorrect backup passphrase.
    await expectError(
      "Reject incorrect backup passphrase",
      () => withBytes(
        "incorrect-passphrase",
        bytes => restored.import_backup(
          backup,
          bytes
        )
      )
    );

    assert(
      restored.status() === "empty",
      "Failed import modified vault state"
    );

    log("[PASS] Failed import preserves empty state");

    // Restore backup into an independent vault.
    await measure(
      "Import encrypted backup",
      () => withBytes(
        passphrase,
        bytes => restored.import_backup(
          backup,
          bytes
        )
      )
    );

    assert(
      restored.status() === "unlocked",
      "Imported vault must be unlocked"
    );

    assert(
      restored.vault_id() === vaultId,
      "Restored vault identity mismatch"
    );

    log("[PASS] Vault identity restored");

    const recovered = await measure(
      "Recover resource after backup import",
      () => restored.decrypt_resource(
        "chat",
        resourceId,
        resourceEnvelope
      )
    );

    try {
      assert(
        decoder.decode(recovered) === content,
        "Recovered resource mismatch"
      );
    } finally {
      recovered.fill(0);
    }

    // Reject passphrase change with wrong credentials.
    await expectError(
      "Reject incorrect current passphrase",
      () => withBytes(
        "incorrect-passphrase",
        current => withBytes(
          newPassphrase,
          next => restored.change_passphrase(
            current,
            next
          )
        )
      )
    );

    assert(
      await restored.export_backup() === backup,
      "Failed change modified master envelope"
    );

    assert(
      restored.status() === "unlocked",
      "Failed change modified vault state"
    );

    log("[PASS] Failed change preserves vault state");

    // Reject empty new passphrase.
    await expectError(
      "Reject empty new passphrase",
      () => withBytes(
        passphrase,
        current => restored.change_passphrase(
          current,
          new Uint8Array()
        )
      )
    );

    // Change the passphrase.
    await measure(
      "Change vault passphrase",
      () => withBytes(
        passphrase,
        current => withBytes(
          newPassphrase,
          next => restored.change_passphrase(
            current,
            next
          )
        )
      )
    );

    const updatedEnvelope = await restored.export_backup();

    assert(
      updatedEnvelope !== backup,
      "Master key envelope did not change"
    );

    assert(
      restored.vault_id() === vaultId,
      "Vault identity changed"
    );

    assert(
      await restored.export_backup() === updatedEnvelope,
      "Updated backup mismatch"
    );

    const originalData = JSON.parse(backup);
    const updatedData = JSON.parse(updatedEnvelope);

    assert(
      originalData.kdf.salt !== updatedData.kdf.salt,
      "KDF salt did not change"
    );

    assert(
      originalData.wrapped_key.nonce !==
      updatedData.wrapped_key.nonce,
      "Master key wrapping nonce did not change"
    );

    log("[PASS] Fresh salt and wrapping nonce");
    log("[PASS] Vault identity preserved");

    // Verify new credentials.
    restored.lock();

    await expectError(
      "Reject old passphrase after change",
      () => withBytes(
        passphrase,
        bytes => restored.unlock(bytes)
      )
    );

    await measure(
      "Unlock with new passphrase",
      () => withBytes(
        newPassphrase,
        bytes => restored.unlock(bytes)
      )
    );

    // Existing resources must remain decryptable.
    const unchanged = await restored.decrypt_resource(
      "chat",
      resourceId,
      resourceEnvelope
    );

    try {
      assert(
        decoder.decode(unchanged) === content,
        "Resource lost after passphrase change"
      );
    } finally {
      unchanged.fill(0);
    }

    log("[PASS] Existing resource remains decryptable");

    // Restore the updated backup into a new instance.
    restored.close();
    await restored.initialize();
    assert(restored.status() === "locked", "Expected locked vault");
    assert(await restored.export_backup() === updatedEnvelope,
      "Committed backup mismatch");

    assert(updatedRestore.status() === "empty", "Expected empty restore target");

    await measure(
      "Restore updated backup",
      () => withBytes(
        newPassphrase,
        bytes => updatedRestore.import_backup(
          updatedEnvelope,
          bytes
        )
      )
    );

    const recoveredAgain = await updatedRestore.decrypt_resource(
      "chat",
      resourceId,
      resourceEnvelope
    );

    try {
      assert(
        decoder.decode(recoveredAgain) === content,
        "Updated backup recovery failed"
      );
    } finally {
      recoveredAgain.fill(0);
    }

    log("[PASS] Resource recovered from updated backup");

    // Previous backups remain valid.
    await measure(
      "Restore previous backup",
      () => withBytes(
        passphrase,
        bytes => previous.import_backup(
          backup,
          bytes
        )
      )
    );

    const previousContent = await previous.decrypt_resource(
      "chat",
      resourceId,
      resourceEnvelope
    );

    try {
      assert(
        decoder.decode(previousContent) === content,
        "Previous backup recovery failed"
      );
    } finally {
      previousContent.fill(0);
    }

    log("[PASS] Previous backup remains recoverable");

    log("");
    log("ALL BACKUP AND RECOVERY TESTS PASSED");

  } finally {
    original.close();

    original.free();

    restored.close();


    restored.free();

    previous.close();
    previous.free();

    updatedRestore.close();
    updatedRestore.free();
  }
}

function wasmMemoryMiB() {
  return wasmRuntime.memory.buffer.byteLength /
    (1024 * 1024);
}

function formatMiB(bytes) {
  return (bytes / (1024 * 1024)).toFixed(2);
}

async function benchmark(operation) {
  const start = performance.now();

  const result = await operation();

  return {
    result,
    elapsed: performance.now() - start
  };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);

  const middle = Math.floor(sorted.length / 2);

  if (sorted.length % 2 === 0) {
    return (
      sorted[middle - 1] + sorted[middle]
    ) / 2;
  }

  return sorted[middle];
}

function generateBenchmarkData(size) {
  const data = new Uint8Array(size);

  for (let i = 0; i < size; i += 65536) {
    const end = Math.min(
      i + 65536,
      size
    );

    crypto.getRandomValues(
      data.subarray(i, end)
    );
  }

  return data;
}

async function runPerformanceTests() {
  log("");
  log("PERFORMANCE AND MEMORY BENCHMARKS");
  log("");

  const KiB = 1024;
  const MiB = 1024 * KiB;

  const iterations = 5;

  const sizes = [
    { name: "1 KiB", bytes: KiB },
    { name: "100 KiB", bytes: 100 * KiB },
    { name: "1 MiB", bytes: MiB },
    { name: "5 MiB", bytes: 5 * MiB },
    { name: "10 MiB", bytes: 10 * MiB },
    { name: "16 MiB", bytes: 16 * MiB }
  ];

  const vault = newVault();

  try {
    await vault.initialize();

    log(
      `Initial WASM memory: ${wasmMemoryMiB().toFixed(2)
      } MiB`
    );

    const creation = await benchmark(
      () => withBytes(
        "benchmark-test-passphrase",
        bytes => vault.create(bytes)
      )
    );

    log(
      `Vault creation: ${creation.elapsed.toFixed(2)
      } ms`
    );

    log(
      `WASM memory after vault creation: ${wasmMemoryMiB().toFixed(2)
      } MiB`
    );

    log(`Iterations per size: ${iterations}`);

    for (const size of sizes) {
      log("");
      log(`RESOURCE SIZE: ${size.name}`);

      const data = generateBenchmarkData(
        size.bytes
      );

      const encryptionTimes = [];
      const decryptionTimes = [];
      const updateTimes = [];

      let envelopeSize = 0;

      const memoryBefore = wasmMemoryMiB();

      try {
        for (let i = 0; i < iterations; i++) {
          const encrypted = await benchmark(
            () => vault.encrypt_resource(
              "file",
              data
            )
          );

          encryptionTimes.push(
            encrypted.elapsed
          );

          const envelope = encrypted.result;

          // Envelopes contain ASCII JSON and Base64.
          envelopeSize = envelope.length;

          const resourceId = JSON.parse(
            envelope
          ).identity.resource_id;

          const decrypted = await benchmark(
            () => vault.decrypt_resource(
              "file",
              resourceId,
              envelope
            )
          );

          decryptionTimes.push(
            decrypted.elapsed
          );

          try {
            assertBytesEqual(
              decrypted.result,
              data,
              "Benchmark roundtrip"
            );
          } finally {
            decrypted.result.fill(0);
          }

          // Modify one byte to simulate a revision.
          data[0] ^= 1;

          const updated = await benchmark(
            () => vault.update_resource(
              "file",
              resourceId,
              envelope,
              data
            )
          );

          updateTimes.push(
            updated.elapsed
          );

          const recovered =
            await vault.decrypt_resource(
              "file",
              resourceId,
              updated.result
            );

          try {
            assertBytesEqual(
              recovered,
              data,
              "Benchmark update"
            );
          } finally {
            recovered.fill(0);
          }
        }

        const encryptMedian =
          median(encryptionTimes);

        const decryptMedian =
          median(decryptionTimes);

        const updateMedian =
          median(updateTimes);

        log(
          `Encryption median: ${encryptMedian.toFixed(2)
          } ms`
        );

        log(
          `Decryption median: ${decryptMedian.toFixed(2)
          } ms`
        );

        log(
          `Update median: ${updateMedian.toFixed(2)
          } ms`
        );

        log(
          `Envelope size: ${formatMiB(envelopeSize)
          } MiB (${envelopeSize} bytes)`
        );

        log(
          `Storage overhead: ${(
            envelopeSize /
            size.bytes * 100 - 100
          ).toFixed(2)
          }%`
        );

        log(
          `WASM memory before: ${memoryBefore.toFixed(2)
          } MiB`
        );

        log(
          `WASM memory after: ${wasmMemoryMiB().toFixed(2)
          } MiB`
        );

        log(
          "[PASS] All roundtrips and updates"
        );

      } finally {
        data.fill(0);
      }
    }

    // Verify the maximum resource size restriction.
    const oversized = new Uint8Array(
      16 * MiB + 1
    );

    try {
      await expectError(
        "Reject resource larger than 16 MiB",
        () => vault.encrypt_resource(
          "file",
          oversized
        )
      );
    } finally {
      oversized.fill(0);
    }

    log("");
    log(
      `WASM memory before locking: ${wasmMemoryMiB().toFixed(2)
      } MiB`
    );

    vault.lock();

    log(
      `WASM memory after locking: ${wasmMemoryMiB().toFixed(2)
      } MiB`
    );

    log("");
    log("ALL PERFORMANCE TESTS PASSED");

  } finally {
    vault.close();

    vault.free();

    log(
      `WASM memory after vault release: ${wasmMemoryMiB().toFixed(2)
      } MiB`
    );
  }
}

async function runTests() {
  output.textContent = "";
  button.disabled = true;
  databaseName = `resource_encryption_browser_tests_${crypto.randomUUID()}`;

  let vault;
  let restored;

  try {
    const start = performance.now();

    wasmRuntime = await init();

    log(
      `[PASS] WASM initialization: ${(performance.now() - start).toFixed(2)
      } ms`
    );

    log(`Library version: ${library_version()}`);
    log(`Format version: ${format_version()}`);
    log(`Secure context: ${window.isSecureContext}`);
    log("");

    assert(
      format_version() === 1,
      "Unexpected format version"
    );

    const accountId = crypto.randomUUID();
    vault = newVault(accountId);
    assert(vault.status() === "uninitialized", "Expected uninitialized vault");
    await vault.initialize();

    assert(
      vault.status() === "empty",
      "Expected empty vault"
    );

    log("[PASS] Empty vault created");

    await measure(
      "Create vault",
      () => withBytes(
        "browser-test-passphrase",
        bytes => vault.create(bytes)
      )
    );

    assert(
      vault.status() === "unlocked",
      "Expected unlocked vault"
    );

    const vaultId = vault.vault_id();

    assert(
      typeof vaultId === "string",
      "Missing vault identifier"
    );

    const resourceEnvelope = await measure(
      "Encrypt chat resource",
      () => withBytes(
        "BROWSER_ENCRYPTION_TEST_001",
        bytes => vault.encrypt_resource(
          "chat",
          bytes
        )
      )
    );

    const resourceId = JSON.parse(
      resourceEnvelope
    ).identity.resource_id;

    assert(
      !resourceEnvelope.includes(
        "BROWSER_ENCRYPTION_TEST_001"
      ),
      "Plaintext found in encrypted envelope"
    );

    const plaintext = await measure(
      "Decrypt chat resource",
      () => vault.decrypt_resource(
        "chat",
        resourceId,
        resourceEnvelope
      )
    );

    try {
      assert(
        decoder.decode(plaintext) ===
        "BROWSER_ENCRYPTION_TEST_001",
        "Decrypted content mismatch"
      );
    } finally {
      plaintext.fill(0);
    }

    await measure(
      "Lock vault",
      () => vault.lock()
    );

    assert(
      vault.status() === "locked",
      "Expected locked vault"
    );

    vault.close();
    vault.free();
    vault = undefined;

    log("[PASS] Original vault released");

    restored = newVault(accountId);

    await measure(
      "Initialize persistent vault",
      () => restored.initialize()
    );

    assert(
      restored.status() === "locked",
      "Restored vault must initially be locked"
    );

    await measure(
      "Unlock restored vault",
      () => withBytes(
        "browser-test-passphrase",
        bytes => restored.unlock(bytes)
      )
    );

    assert(
      restored.vault_id() === vaultId,
      "Restored vault identity mismatch"
    );

    const recovered = await measure(
      "Recover encrypted resource",
      () => restored.decrypt_resource(
        "chat",
        resourceId,
        resourceEnvelope
      )
    );

    try {
      assert(
        decoder.decode(recovered) ===
        "BROWSER_ENCRYPTION_TEST_001",
        "Recovered content mismatch"
      );
    } finally {
      recovered.fill(0);
    }

    log("");
    log("ALL SMOKE TESTS PASSED");

    await runSecurityTests();
    await runResourceTests();
    await runBackupTests();
    await runPerformanceTests();

  } catch (error) {
    log("");
    log(`[FAIL] ${error.message}`);

  } finally {
    if (vault) {
      vault.close();

      vault.free();
    }

    if (restored) {
      restored.close();

      restored.free();
    }

    try {
      await deleteDatabase(databaseName);
      log("[PASS] Test database removed");
    } catch (error) {
      log(`[FAIL] Database cleanup: ${error.message}`);
    } finally {
      button.disabled = false;
    }
  }
}

button.addEventListener("click", runTests);
