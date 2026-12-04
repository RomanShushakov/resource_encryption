#!/usr/bin/env bash

# Build and assemble the distributable resource encryption SDK.

set -euo pipefail


# Resolve repository paths.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PACKAGE_DIR="$ROOT_DIR/npm_pkg"
BROWSER_DIR="$ROOT_DIR/browser"

WASM_INPUT="$ROOT_DIR/target/wasm32-unknown-unknown/release/crypto_wasm.wasm"

cd "$ROOT_DIR"


# Verify required tools.

for tool in cargo wasm-bindgen node npm; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Required tool not found: %s\n' "$tool" >&2
        exit 1
    fi
done


# Verify manually maintained package files.

for file in package.json index.js index.d.ts; do
    if [[ ! -f "$PACKAGE_DIR/$file" ]]; then
        printf 'Required package file not found: %s\n' "$file" >&2
        exit 1
    fi
done


# Build the Rust WASM library.

printf '\nBuilding Rust WASM library...\n'

cargo build \
    --package crypto_wasm \
    --locked \
    --release \
    --target wasm32-unknown-unknown


# Prepare a temporary runtime directory.

RUNTIME_DIR="$(mktemp -d "$PACKAGE_DIR/.runtime-build.XXXXXX")"

trap 'rm -rf -- "$RUNTIME_DIR"' EXIT

mkdir -p "$RUNTIME_DIR/wasm"


# Copy the JavaScript runtime.

printf '\nAssembling JavaScript runtime...\n'

cp \
    "$BROWSER_DIR/protocol.js" \
    "$BROWSER_DIR/resource_encryption.client.js" \
    "$BROWSER_DIR/resource_encryption.worker.js" \
    "$RUNTIME_DIR/"


# Adjust the Worker WASM import for the package layout.

WORKER_FILE="$RUNTIME_DIR/resource_encryption.worker.js"

if ! grep -Fq '../target/browser/resource_encryption.js' "$WORKER_FILE"; then
    printf 'Expected development WASM import not found\n' >&2
    exit 1
fi

sed -i \
    's|\.\./target/browser/resource_encryption\.js|./wasm/resource_encryption.js|g' \
    "$WORKER_FILE"


# Generate the distributable WASM bindings.

printf '\nGenerating WASM bindings...\n'

wasm-bindgen \
    --target web \
    --out-dir "$RUNTIME_DIR/wasm" \
    --out-name resource_encryption \
    "$WASM_INPUT"


# Verify generated runtime files.

printf '\nVerifying generated runtime...\n'

for file in \
    protocol.js \
    resource_encryption.client.js \
    resource_encryption.worker.js \
    wasm/resource_encryption.js \
    wasm/resource_encryption.d.ts \
    wasm/resource_encryption_bg.wasm \
    wasm/resource_encryption_bg.wasm.d.ts; do

    if [[ ! -s "$RUNTIME_DIR/$file" ]]; then
        printf 'Required runtime file missing or empty: %s\n' "$file" >&2
        exit 1
    fi
done

for file in "$RUNTIME_DIR"/*.js "$RUNTIME_DIR"/wasm/*.js; do
    node --check "$file"
done

node --check "$PACKAGE_DIR/index.js"


# Replace the previous generated runtime.

printf '\nInstalling generated runtime...\n'

rm -rf -- "$PACKAGE_DIR/runtime"

mv "$RUNTIME_DIR" "$PACKAGE_DIR/runtime"


# Verify the public SDK entry point.

printf '\nVerifying public SDK exports...\n'

node --input-type=module -e '
import * as sdk from "./npm_pkg/index.js";
console.log(Object.keys(sdk).sort());
'


# Report package contents.

printf '\nVerifying npm package contents...\n'

(
    cd "$PACKAGE_DIR"
    npm pack --dry-run
)

printf '\nResource encryption SDK build completed successfully.\n'
