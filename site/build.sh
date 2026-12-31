#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# Blood requires real member directories inside the workspace. Refresh the
# package from this checkout so the playground always runs the code under test.
mkdir -p target
rm -rf target/rego
cp -R ../pkg/rego target/rego
blood pkg fetch
blood --frozen check
blood --frozen lint
blood --frozen test --engine native
blood --frozen build playground.bw_call --emit cdylib --target wasm32-unknown-unknown \
  --opt z --wasm-stack-size 4194304 -o target/playground.wasm
blood --frozen run generator.main
