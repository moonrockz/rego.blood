# Security Policy

## Reporting a Vulnerability

Please report security issues privately through GitHub's security advisory form:

<https://github.com/moonrockz/rego.blood/security/advisories/new>

Do not open public issues for suspected security vulnerabilities. Include the
affected component (`pkg/rego`, `cli`, `wasm`, or `pkg/rego_openssl`), Blood
toolchain version, reproduction policy or input, and expected versus actual
behavior.

## Scope and Security Notes

- **Core evaluator (`pkg/rego`)**: Pure Blood with no external package
  dependencies, no FFI, and no host capabilities (`caps: []`). Evaluation is
  bounded by configurable step budgets (`Options.budget`) and collection/nesting
  limits.
- **Cryptographic built-ins (`crypto.*`, `io.jwt.*`, `providers.aws.sign_req`)**:
  Implemented on Blood's `std.crypto`, which Blood's own security policy notes
  has not undergone an independent security audit. Treat cryptographic built-ins
  as experimental and do not rely on them for production authentication or
  secret protection.
- **Native / FFI boundaries**:
  - `pkg/rego_openssl` provides an optional OpenSSL-backed adapter for RSA and
    ECDSA verification (`ffi`).
  - `wasm` links a minimal C adapter (`abi.c`) to expose OPA Wasm ABI 1.3 memory
    and pointer exports.
  - `site/playground` declares the `bw_call` bridge required by `blood-web` for
    browser WebAssembly execution.
- **CLI process execution (`cli`)**: `rego-blood build --rebuild-engine` invokes
  the local `wasm/build.sh` script with the fixed flag `--engine-only` to
  rebuild `engine.wasm` from source. Normal CLI operations (`check`, `eval`,
  `inspect`, `alias`, and `build` with a prebuilt `engine.wasm`) do not spawn
  child processes.
