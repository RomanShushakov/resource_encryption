# Build and Verification Commands

Run from the standalone `resource_encryption` repository root.

## Toolchain

```bash
rustc --version
cargo --version
wasm-bindgen --version
command -v wasm-bindgen-test-runner
node --version
npm --version
python3 --version
```

The pinned Rust toolchain is 1.100.1. If the matching WASM CLI is missing:

```bash
cargo install wasm-bindgen-cli --version 0.2.130 --locked
```

## WASM browser test setup

The workspace pins wasm-bindgen-test 0.3.80 as a WASM-specific development dependency of crypto_storage. The matching test runner is installed by wasm-bindgen-cli 0.2.130.

The repository contains .cargo/config.toml:

```toml
[target.wasm32-unknown-unknown]
runner = "wasm-bindgen-test-runner"
```

On Ubuntu 24.04.5 LTS (x86_64), the following Firefox Snap setup was verified:

```bash
sudo snap install firefox
firefox --version
/snap/bin/firefox.geckodriver --version
```

Verified versions: Firefox 161.0.1 and GeckoDriver 0.37.1. The Snap provides the matching driver. Configure the current terminal before running WASM tests:

```bash
export GECKODRIVER=/snap/bin/firefox.geckodriver
export MOZ_HEADLESS=1
export WASM_BINDGEN_TEST_TIMEOUT=240
```

Keep machine-specific driver paths outside the repository configuration. Other platforms require a compatible browser and WebDriver installation.

## Native and WASM verification

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check --workspace --all-targets --locked
cargo check --workspace --all-targets --locked --target wasm32-unknown-unknown
cargo check -p crypto_storage --tests --target wasm32-unknown-unknown --locked
cargo clippy --workspace --all-targets --target wasm32-unknown-unknown --locked -- -D warnings
cargo build --package crypto_wasm --locked --release --target wasm32-unknown-unknown
```

## Rust storage tests

```bash
cargo test -p crypto_storage --locked
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked
```

Historical storage-phase results (reconcile counts during the later documentation review):

- Native storage tests: 98 passed.
- WASM storage tests: 147 passed (65 connection-related tests, 24 record codec tests, 17 transaction tests and 41 vault storage tests).
- Full native workspace: 304 passed (128 core, 98 storage, 78 WASM runtime).

The WASM command executes tests annotated with wasm_bindgen_test. The existing native test annotations are unchanged. A successful cargo check with --tests only verifies compilation, not execution.

Troubleshooting:

- Exec format error: verify that Cargo loads .cargo/config.toml and that wasm-bindgen-test-runner is on PATH.
- Missing WebDriver: verify GECKODRIVER and run the driver with --version.
- Zero WASM tests: verify source paths, module registration, test annotations and the browser test configuration in crates/crypto_storage/src/lib.rs. If the compiled artifact appears stale, run cargo clean -p crypto_storage --target wasm32-unknown-unknown and repeat the test command.
- A missing webdriver.json message is informational when default browser capabilities work.

### Dedicated Worker verification

For Window-mode testing, the configuration in crates/crypto_storage/src/lib.rs is:

```rust
#[cfg(all(test, target_arch = "wasm32", target_os = "unknown"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);
```

Temporarily replace run_in_browser with run_in_dedicated_worker in that macro. Run the same suite:

```bash
cargo fmt --all
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked
```

Expected: 147 passed in the dedicated Worker configuration. Restore the original checked-in configuration after testing. To verify Window execution, use run_in_browser and repeat the command. Check the source diff before committing:

```bash
git diff -- crates/crypto_storage/src/lib.rs
```

Both configurations were verified with 143 tests on 2026-12-03. Repeat both with the current 147-test suite. The runner output does not explicitly identify the execution mode; verify the macro configuration for each run. Permanent automation of both modes is deferred to SDK testing.

### Targeted connection regression

```bash
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- connection_manager
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- opening_waiters
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- connection_tests
```

Expected: 27 connection manager, 10 opening waiter and 16 IndexedDB integration tests respectively. The full WASM suite also includes six opening state and six connection state tests.

### Targeted transactional persistence regression

```bash
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- record_codec
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- transaction_tests
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- vault_storage_tests
```

Expected: 24 record codec, 17 transaction and 41 vault storage tests respectively. Transaction tests include caller cancellation before submission and after submission, with commit, rollback and captured-resource cleanup checks.

### Targeted concurrency and generation regression

```bash
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- vault_storage_tests::concurrent_
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- vault_storage_tests::generation_
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- vault_storage_tests
```

Expected: 12 concurrent mutation tests, five generation tests and 41 vault storage integration tests respectively. Valid encrypted replacement envelopes are cached in test fixtures to reduce repeated Argon2id operations without weakening the production KDF parameters.

If WebDriver execution times out, run targeted tests independently and then repeat the complete suite. Individual passing tests do not replace a successful combined regression. Set WASM_BINDGEN_TEST_TIMEOUT=120 before repeating the complete suite. A successful rerun with this setting was observed; the exact cause of the earlier runner termination was not established.

### Targeted transaction integrity regression

```bash
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- vault_storage_tests::integrity_
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- transaction_tests::rolls_back_
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- transaction_tests::maps_duplicate_request_error
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- transaction_tests::isolation_
```

Expected: four corrupted-record integrity tests, four rollback tests (including one existing test), one browser constraint failure test and four ownership/isolation tests respectively.

### Targeted storage compatibility regression

```bash
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- connection_tests::rejects_unsupported_
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- connection_tests::invalidates_connection_on_version_upgrade
cargo test -p crypto_storage --lib --target wasm32-unknown-unknown --locked -- vault_storage_tests::generation_different_vault_replacement
```

Expected: two unsupported-schema tests, one external upgrade test and one different-vault replacement test.

## WASM vault runtime tests

```bash
cargo test -p crypto_wasm --lib --target wasm32-unknown-unknown --locked
```

## Generate browser bindings

```bash
rm -rf target/browser
wasm-bindgen --target web \
    --out-dir target/browser \
    --out-name resource_encryption \
    target/wasm32-unknown-unknown/release/crypto_wasm.wasm
```

The target directory is ignored. The generated module is a development artifact, not yet integrated into the Open WebUI build.

## JavaScript verification

```bash
for file in browser/*.js tests/browser/*.js tests/worker/*.js tests/worker/*.mjs; do
    node --check "$file" || break
done
node --test tests/worker/protocol.test.mjs
```

## Browser verification

```bash
python3 tests/serve.py
```

Open the following URLs and run each suite with the tab visible. The server binds to loopback port 8765 and sets COOP/COEP headers for cross-origin isolation.

- http://localhost:8765/tests/browser/
- http://localhost:8765/tests/worker/
- http://localhost:8765/tests/worker/client.html
- http://localhost:8765/tests/worker/lifecycle.html
- http://localhost:8765/tests/worker/backup.html
- http://localhost:8765/tests/worker/buffers.html
- http://localhost:8765/tests/worker/responsiveness.html
- http://localhost:8765/tests/worker/termination.html
- http://localhost:8765/tests/worker/recovery.html
- http://localhost:8765/tests/worker/concurrency.html

Clear the browser cache or use a hard reload if modified JavaScript appears stale.

Stop the server with Ctrl+C. See [test coverage](tests/README.md) for expected results.

## npm package assembly

Use the matching wasm-bindgen CLI (0.2.130), Node.js, npm, Python 3 and Bash. The assembly script targets Linux and uses the locked Cargo dependencies. The runtime is generated; do not edit files in `npm_pkg/runtime/` directly.

```bash
wasm-bindgen --version
chmod +x scripts/build_npm_package.sh
bash -n scripts/build_npm_package.sh
python3 scripts/generate_third_party_licenses.py
cp LICENSE npm_pkg/LICENSE
cmp LICENSE npm_pkg/LICENSE
cmp THIRD_PARTY_LICENSES.txt npm_pkg/THIRD_PARTY_LICENSES.txt
./scripts/build_npm_package.sh
```

The generator collects top-level notices for the target-filtered Cargo inventory, including build and development dependencies. Review additional toolchain and embedded notices as applicable. It is not a complete license audit. The package metadata must explicitly include `THIRD_PARTY_LICENSES.txt` in `files`.

### SDK verification

```bash
npm exec --yes --package=typescript@5.9.3 -- tsc \
    --noEmit --strict --target ES2022 --module ESNext \
    --moduleResolution Bundler --lib ES2022,DOM \
    tests/sdk/types.test.ts
python3 tests/serve.py
```

Open http://127.0.0.1:8765/tests/sdk/ and run the 14 smoke checks. Stop the server with Ctrl+C. Actual bundler integration is verified separately in Open WebUI.

### Archive creation and inspection

```bash
mkdir -p target/npm
(cd npm_pkg && npm pack --dry-run)
(cd npm_pkg && npm pack --pack-destination ../target/npm)
tar -tzf target/npm/resource-encryption-0.1.0.tgz
sha256sum target/npm/resource-encryption-0.1.0.tgz
```

The initial documented package is expected to contain 13 files: seven generated runtime files, two public entry files, package.json, README.md, LICENSE and THIRD_PARTY_LICENSES.txt. The dry run does not create an archive. Regenerate the archive after any change to package contents.

### Repeated assembly verification

```bash
mkdir -p target/npm/reproducibility
cp target/npm/resource-encryption-0.1.0.tgz target/npm/reproducibility/original.tgz
find npm_pkg/runtime -type f -print0 | sort -z | xargs -0 sha256sum \
    > target/npm/reproducibility/runtime_before.sha256
./scripts/build_npm_package.sh
sha256sum --check target/npm/reproducibility/runtime_before.sha256
(cd npm_pkg && npm pack --pack-destination ../target/npm)
cmp target/npm/reproducibility/original.tgz target/npm/resource-encryption-0.1.0.tgz
```

This checks repeatability with unchanged package inputs and the same compiled artifact and toolchain. It is not a clean-machine reproducible compilation test.

### npm authentication and release

```bash
npm login --registry=https://registry.npmjs.org/
npm whoami --registry=https://registry.npmjs.org/
npm view resource-encryption name version --registry=https://registry.npmjs.org/
```

An E404 does not reserve the package name. Do not commit credentials. Before publication, confirm distribution rights, review licenses, verify the final archive, complete Git review and commit the intended source files.

After explicit release approval, publish the verified archive (interactive authentication and 2FA may be required):

```bash
npm publish ./target/npm/resource-encryption-0.1.0.tgz \
    --access public --registry=https://registry.npmjs.org/
npm view resource-encryption@0.1.0 version dist.integrity \
    --registry=https://registry.npmjs.org/
```

Tag the corresponding release commit after successful publication. Future fixes require a new version; deprecate defective versions when appropriate rather than routinely unpublishing them.

## Final Git review

```bash
git status --short
git diff --stat
git diff --check
git ls-files .
```

After reviewing the files and completing regression verification, stage only the intended workspace changes:

```bash
git add -- .gitignore README.md commands.md LICENSE THIRD_PARTY_LICENSES.txt npm_pkg scripts tests/sdk
git diff --cached --stat
git diff --cached --check
git diff --cached
git commit -m "prepare resource encryption npm sdk v0.1.0"
git push
git status
git log -1 --oneline
```

Verify the current branch and staged changes before committing. Do not stage generated artifacts, secrets or unrelated changes.
