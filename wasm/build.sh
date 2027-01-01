#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# Isolate the Wasm FFI and package manifest from native library users.
mkdir -p target
rm -rf target/rego
cp -R ../pkg/rego target/rego
cp engine.blood abi.c package.blood target/rego/
echo 'Workspace { members: ["rego"], toolchain: "0.0.28" }' > target/workspace.blood
cd target
blood check
blood lint
BLOOD_CPU=-mno-simd128 blood build rego.bridge --emit cdylib --target wasm32-unknown-unknown \
    --opt z --wasm-stack-size 4194304 -o engine.wasm
