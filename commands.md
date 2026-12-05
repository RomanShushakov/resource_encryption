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
Snap mount namespace warnings were observed during the 0.1.1 regression, but
both dedicated Worker WASM suites passed without system configuration changes.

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

Reported current regression baseline:

- Native storage tests: 98 passed.
- WASM storage tests: 147 passed (65 connection-related tests, 24 record codec tests, 17 transaction tests and 41 vault storage tests).
- Full native workspace: 298 passed (128 core, 98 storage, 72 WASM runtime).

The WASM command executes tests annotated with wasm_bindgen_test. The existing native test annotations are unchanged. A successful cargo check with --tests only verifies compilation, not execution.

Troubleshooting:

- Exec format error: verify that Cargo loads .cargo/config.toml and that wasm-bindgen-test-runner is on PATH.
- Missing WebDriver: verify GECKODRIVER and run the driver with --version.
- Zero WASM tests: verify source paths, module registration, test annotations and the browser test configuration in crates/crypto_storage/src/lib.rs. If the compiled artifact appears stale, run cargo clean -p crypto_storage --target wasm32-unknown-unknown and repeat the test command.
- A missing webdriver.json message is informational when default browser capabilities work.

### Dedicated Worker verification

The checked-in configuration in both crypto_storage and crypto_wasm uses `run_in_dedicated_worker`. Run the full WASM suites without modifying the source. Window execution was previously verified with 143 storage tests; the current 147-test Window suite has not been independently rerun. If needed, temporarily change the storage macro to `run_in_browser`, run the suite, and restore the checked-in configuration. Verify the source diff before committing.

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

If WebDriver execution times out, run targeted tests independently and then repeat the complete suite. Individual passing tests do not replace a successful combined regression. The current setup above uses WASM_BINDGEN_TEST_TIMEOUT=240; an earlier rerun used 120. A successful earlier rerun was observed; the exact cause of the earlier runner termination was not established.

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

Expected 0.1.2 runtime suite: 61 WASM tests, including four local vault removal tests.
The full automated regression target is 549 tests (298 native, 208 WASM and 43 protocol).

## Generate browser bindings

```bash
rm -rf target/browser
wasm-bindgen --target web \
    --out-dir target/browser \
    --out-name resource_encryption \
    target/wasm32-unknown-unknown/release/crypto_wasm.wasm
```

The target directory is ignored. The generated module is a development artifact, separate from the published npm runtime used in the Open WebUI development PoC.

## JavaScript verification

```bash
for file in browser/*.js tests/browser/*.js tests/worker/*.js tests/worker/*.mjs tests/sdk/*.js; do
    node --check "$file" || break
    printf '[PASS] %s\n' "$file"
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
- http://localhost:8765/tests/worker/state_notifications.html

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

### Runtime consistency verification

After assembly, compare the generated runtime with the source and development
WASM bindings (generate `target/browser` first using the command above).
The Worker import path is intentionally different in the packaged runtime.

```bash
for file in protocol.js resource_encryption.client.js; do
    cmp "browser/$file" "npm_pkg/runtime/$file" || break
    printf '[PASS] %s\n' "$file"
done

sed 's|"../target/browser/resource_encryption.js"|"./wasm/resource_encryption.js"|' \
    browser/resource_encryption.worker.js \
    | cmp - npm_pkg/runtime/resource_encryption.worker.js

for file in target/browser/*; do
    name=$(basename "$file")
    cmp "$file" "npm_pkg/runtime/wasm/$name" || break
    printf '[PASS] %s\n' "$name"
done

for file in npm_pkg/index.js npm_pkg/runtime/*.js npm_pkg/runtime/wasm/*.js; do
    node --check "$file" || break
    printf '[PASS] %s\n' "$file"
done
```

Require all seven runtime comparisons and all five syntax checks to succeed.
A loop stopping early is a failed verification.

### SDK verification

```bash
npm exec --yes --package=typescript@5.9.3 -- tsc \
    --noEmit --strict --target ES2022 --module ESNext \
    --moduleResolution Bundler --lib ES2022,DOM \
    tests/sdk/types.test.ts
grep -c '@ts-expect-error' tests/sdk/types.test.ts
python3 tests/serve.py
```

Open http://127.0.0.1:8765/tests/sdk/ and run the 28 smoke checks. Expected TypeScript negative case count: 34, with successful strict compilation. Stop the server with Ctrl+C. Initial Vite development-mode initialization was verified separately in Open WebUI; production bundling remains pending.

### Archive creation and inspection

```bash
version=$(node -p "require('./npm_pkg/package.json').version")
mkdir -p target/npm
(cd npm_pkg && npm pack --dry-run)
(cd npm_pkg && npm pack --pack-destination ../target/npm)
tar -tzf "target/npm/resource-encryption-${version}.tgz"
sha256sum "target/npm/resource-encryption-${version}.tgz"
```

The package is expected to contain 13 files: seven generated runtime files, two public entry files, package.json, README.md, LICENSE and THIRD_PARTY_LICENSES.txt. The dry run does not create an archive. Regenerate the archive after any change to package contents. Do not publish
a development archive under an already published version.

### Repeated assembly verification

```bash
version=$(node -p "require('./npm_pkg/package.json').version")
repeat_dir="target/npm/reproducibility/v${version}"
mkdir -p "$repeat_dir"
cp "target/npm/resource-encryption-${version}.tgz" "$repeat_dir/first-build.tgz"
sha256sum npm_pkg/runtime/*.js npm_pkg/runtime/wasm/* > "$repeat_dir/runtime.sha256"
./scripts/build_npm_package.sh
npm pack ./npm_pkg --pack-destination "$PWD/target/npm"
cp "target/npm/resource-encryption-${version}.tgz" "$repeat_dir/second-build.tgz"
sha256sum --check "$repeat_dir/runtime.sha256"
sha256sum "$repeat_dir/first-build.tgz" "$repeat_dir/second-build.tgz"
cmp "$repeat_dir/first-build.tgz" "$repeat_dir/second-build.tgz"
```

Require all seven checksums and the archive comparison to succeed. This checks
repeatability with unchanged inputs and cached compilation, not independent
clean-machine reproducibility.

### Isolated archive consumer verification

Run from the SDK repository. Keep the temporary directory until verification
is complete.

```bash
SDK_ROOT="$PWD"
version=$(node -p "require('./npm_pkg/package.json').version")
SDK_ARCHIVE="$SDK_ROOT/target/npm/resource-encryption-${version}.tgz"
SDK_CONSUMER=$(mktemp -d /tmp/resource-encryption-consumer.XXXXXX)
cd "$SDK_CONSUMER"
npm init -y
npm pkg set type=module
npm install --save-exact --ignore-scripts --no-audit --no-fund "$SDK_ARCHIVE"
npm ls --all
node --input-type=module -e 'console.log(import.meta.resolve("resource-encryption"))'
node --input-type=module -e '
import * as sdk from "resource-encryption";
if (Object.keys(sdk).length !== 11 ||
    typeof sdk.ResourceEncryptionClient.prototype.subscribeState !== "function" ||
    typeof sdk.ResourceEncryptionClient.prototype.removeLocalVault !== "function") {
    throw new Error("Unexpected public SDK contract");
}
console.log("[PASS] Public SDK contract");
'
```

Compare the installed files and runtime checksums:

```bash
(
    set -euo pipefail
    archive_dir=$(mktemp -d)
    trap 'rm -rf -- "$archive_dir"' EXIT
    tar -xzf "$SDK_ARCHIVE" -C "$archive_dir"
    diff -qr "$archive_dir/package" node_modules/resource-encryption
)
sed 's|npm_pkg/runtime/|node_modules/resource-encryption/runtime/|' \
    "$SDK_ROOT/target/npm/reproducibility/v${version}/runtime.sha256" \
    | sha256sum --check
```

Reuse the TypeScript contract and browser smoke test with installed imports:

```bash
sed 's|\.\./\.\./npm_pkg/index\.js|resource-encryption|g' \
    "$SDK_ROOT/tests/sdk/types.test.ts" > types.test.ts
grep -n 'resource-encryption' types.test.ts
grep -c '@ts-expect-error' types.test.ts
npx --yes --package typescript@5.9.3 tsc --noEmit --strict \
    --target ES2022 --module ESNext --moduleResolution bundler types.test.ts
cp "$SDK_ROOT/tests/sdk/index.html" ./index.html
sed 's|\.\./\.\./npm_pkg/index\.js|./node_modules/resource-encryption/index.js|g' \
    "$SDK_ROOT/tests/sdk/smoke.js" > smoke.js
grep -n 'import' smoke.js
node --check smoke.js
python3 -m http.server 8766 --bind 127.0.0.1
```

Open http://127.0.0.1:8766/ and require all 28 smoke checks to pass. Confirm the
reported library version matches the release and the format is 1. Check that
runtime requests load from node_modules/resource-encryption. Stop the server
with Ctrl+C and return to the repository with `cd "$SDK_ROOT"`.

### npm authentication and release

```bash
npm login --registry=https://registry.npmjs.org/
npm whoami --registry=https://registry.npmjs.org/
npm view resource-encryption name version --registry=https://registry.npmjs.org/
```

An E404 does not reserve the package name. Do not commit credentials. Before publication, confirm distribution rights, review licenses, verify the final archive, complete Git review and commit the intended source files.

Versions 0.1.0 and 0.1.1 have already been published. The following records
the planned 0.1.2 release procedure; do not repeat publication for an existing version.
For a future release, update the version and archive path, verify the new archive
and obtain explicit release approval (interactive authentication and 2FA may
be required).

```bash
npm publish target/npm/resource-encryption-0.1.2.tgz --access public --dry-run
npm publish target/npm/resource-encryption-0.1.2.tgz --access public
npm view resource-encryption@0.1.2 dist --json
npm dist-tag ls resource-encryption
npm view resource-encryption time --json
```

Allow registry processing to complete before checking availability again. Do
not republish merely because an immediate metadata query returns E404.

### Published archive verification

Run from the repository root:

```bash
(
    set -euo pipefail
    local_archive=target/npm/resource-encryption-0.1.2.tgz
    published_dir=target/npm/published/v0.1.2
    published_archive="$published_dir/resource-encryption-0.1.2.tgz"
    mkdir -p "$published_dir"
    curl --fail --location --show-error \
        https://registry.npmjs.org/resource-encryption/-/resource-encryption-0.1.2.tgz \
        --output "$published_archive"
    sha1sum "$local_archive" "$published_archive"
    sha256sum "$local_archive" "$published_archive"
    expected=$(npm view resource-encryption@0.1.2 dist.integrity)
    actual="sha512-$(openssl dgst -sha512 -binary "$published_archive" | openssl base64 -A)"
    test "$expected" = "$actual"
    cmp "$local_archive" "$published_archive"
    echo "Published archive integrity: OK"
)
```

Compare the printed hashes with the recorded values in tests/README.md.
Verify installation from the public registry in a separate consumer:

```bash
(
    set -euo pipefail
    consumer=$(mktemp -d /tmp/resource-encryption-published-0.1.2.XXXXXX)
    cd "$consumer"
    npm init -y
    npm pkg set type=module
    npm install --save-exact --ignore-scripts --no-audit --no-fund \
        --registry=https://registry.npmjs.org/ --prefer-online \
        resource-encryption@0.1.2
    npm ls --all
    node --input-type=module -e '
import * as sdk from "resource-encryption";
if (Object.keys(sdk).length !== 11 ||
    typeof sdk.ResourceEncryptionClient.prototype.subscribeState !== "function" ||
    typeof sdk.ResourceEncryptionClient.prototype.removeLocalVault !== "function") {
    throw new Error("Unexpected public SDK contract");
}
console.log(import.meta.resolve("resource-encryption"));
console.log("[PASS] Public SDK contract");
'
)
```

Tag the corresponding package source commit after successful publication and
archive verification. Keep subsequent publication documentation commits on main.
Future fixes require a new version; deprecate defective versions when
appropriate rather than routinely unpublishing them.

## Final Git review

```bash
git status --short
git diff --stat
git diff --check
git ls-files .
```

Stage only intended changes after reviewing them. Include the intended Markdown, diagram and test files after review. Check staged changes (including newly added files):

```bash
git diff --cached --stat
git diff --cached --check
git diff --cached
```

Commit and push after review. Do not stage generated artifacts, secrets or unrelated changes. Documentation-only updates do not require republishing immutable published packages. Changes to distributed package contents require a new release version.
