#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# Separate workspaces keep the bundler's compiler export and FFI out of
# deployed modules. Both targets use the same Rego types and plan version.
mkdir -p target/compiler
build_target() (
    local directory=$1 entry=$2 output=$3 manifest=$4
    shift 4
    rm -rf "$directory/rego"
    cp -R ../pkg/rego "$directory/rego"
    cp "$@" "$directory/rego/"
    cp "$manifest" "$directory/rego/package.blood"
    cd "$directory"
    echo 'Workspace { members: ["rego"], toolchain: "0.0.30" }' > workspace.blood
    blood check
    blood lint
    BLOOD_CPU=-mno-simd128 blood build "rego.$entry" --emit cdylib --target wasm32-unknown-unknown \
        --opt z --wasm-stack-size 1048576 -o "$output"
)
if [[ "${1:-}" != "--engine-only" ]]; then
    build_target target/compiler compile_policy ../compiler.wasm compiler-package.blood compiler.blood
fi
build_target target bridge engine.wasm package.blood engine.blood direct.blood loader.blood abi.c
