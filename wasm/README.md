# OPA Wasm policies

Build a standalone `policy.wasm` that runs Rego compiled by Blood and exposes
[OPA Wasm ABI 1.3](https://www.openpolicyagent.org/docs/wasm). The SDK supplies
memory and any external built-ins. The module needs no filesystem, WASI, network
access or OPA binary.

> Looking for the formatted web version? Read the [OPA Wasm guide](https://moonrockz.github.io/rego.blood/wasm/) on the website.

## Quick start

### 1. Install the native Blood CLI

Prebuilt `rego-blood` releases bundle the native CLI and `engine.wasm` for
Linux (`x86_64`, `arm64`), macOS (`arm64`) and Windows (`x86_64`)—no Blood
toolchain, Node.js or OpenSSL required.

**With [mise](https://mise.jdx.dev/):**

```sh
mise use -g github:moonrockz/rego.blood
```

**With the installer script** (downloads the release archive, verifies
SHA-256 and installs both `rego-blood` and `engine.wasm`):

```sh
# macOS / Linux (pass --alias rego to also create a 'rego' symlink)
curl -fsSL https://moonrockz.github.io/rego.blood/install.sh -o install.sh
sh install.sh
```

```powershell
# Windows (PowerShell)
irm https://moonrockz.github.io/rego.blood/install.ps1 -OutFile install.ps1
.\install.ps1
```

**Or build from source** (requires Blood 0.0.30, Clang and `wasm-ld`):

```sh
blood build rego_cli.main --release -o rego-blood
wasm/build.sh --engine-only
```

The binary is named `rego-blood` to avoid clashing with other Rego CLI tools.
To add a shorter alias safely (without overwriting unrelated binaries), run:

```sh
rego-blood alias rego                 # symlink on Unix, rego.cmd on Windows
rego-blood alias --shell rego         # print a shell alias (follows mise upgrades)
rego-blood alias --remove rego        # remove a rego-blood alias
```

Inside a checkout, `rego-blood build` builds `wasm/target/engine.wasm`
automatically on first use. For manual installs, keep `engine.wasm` beside
`rego-blood` (or in `../share/rego-blood/`) or set `REGO_WASM_ENGINE`.

### 2. Bundle a policy

Pass one or more `.rego` files (including imported modules) and list each
decision with `-e` using slash-separated paths without `data/`:

```sh
rego-blood build \
  -e workload/allow \
  -e workload/missing \
  -o policy.wasm \
  examples/workload.rego
```

- The first `-e` entrypoint has ID `0`.
- The bundler validates the policy before writing `policy.wasm`. A rejected
  policy leaves any existing output file untouched.
- Run `rego-blood inspect policy.wasm` to view the ABI version, imports,
  exports and direct-compiled entrypoint count.
- **Deploy only `policy.wasm`.** Startup loads the precompiled policy without
  parsing or compiling Rego source.
- For Node.js pipelines, `wasm/build.sh` followed by `node wasm/bundle.mjs ...`
  accepts the same policy flags and emits byte-for-byte identical output.

### 3. Run with an OPA SDK

#### JavaScript / Node.js

Load `policy.wasm` with `@open-policy-agent/opa-wasm` (tested with `1.10.0`):

```js
import { readFileSync } from "node:fs";
import sdk from "@open-policy-agent/opa-wasm";

const policy = await sdk.loadPolicy(readFileSync("policy.wasm"));
const input = JSON.parse(readFileSync("examples/workload.json", "utf8"));

console.log(policy.evaluate(input, "workload/allow"));   // [{ result: true }]
console.log(policy.evaluate(input, "workload/missing")); // [{ result: [] }]
```

- Use `policy.setData(document)` to supply or replace base data.
- A defined rule returns one row (`[{ result: ... }]`), even for `false`,
  `null` and empty collections. An undefined rule returns `[]`.
- An evaluation error aborts the call. Handle that error separately from a
  policy decision.
- Reuse the loaded `policy` instance across requests. Switching entrypoints,
  replacing data and resetting the heap all reuse the precompiled module.

#### Java

The same `policy.wasm` works with `org.openpolicyagent:opa-java-wasm:2.1.1` in
both compiler and interpreter modes:

```java
import java.nio.file.Path;
import org.openpolicyagent.wasm.OpaPolicy;

var policy = OpaPolicy.builder()
    .withPolicy(Path.of("policy.wasm"))
    .build()
    .data("{\"roles\":{\"ana\":[\"publish\"]}}");

policy.entrypoint("deploy/allow");
String result = policy.evaluate("{\"user\":\"ana\"}");
// [{"result":true}]
```

See [PolicyTest.java](tests/PolicyTest.java) for a full Java example including
host callbacks.

## Host functions

When referenced by a policy, the module delegates five standard built-ins to
the host: `http.send`, `net.lookup_ip_addr`, `time.now_ns`, `rand.intn` and
`uuid.rfc4122`. (The test-only `test.sleep` also requires a mock or host
implementation in Wasm.)

Register additional callbacks with `--builtin name=arity` for arities `0`
through `4` (mapping to `env.opa_builtin0` .. `env.opa_builtin4`):

```sh
rego-blood build -e app/allow --builtin inventory.lookup=1 \
  -o policy.wasm app.rego
```

```js
const policy = await sdk.loadPolicy(bytes, 5, {
  "inventory.lookup": (key) => ({ key, available: true }),
});
```

Only referenced callbacks appear in `builtins()`. The SDK can call back into
the value APIs to read arguments and return results (at the raw ABI, address `0`
means undefined). Grant only the callbacks the policy needs; host functions
control their own side effects and any caching of time or randomness.

## Bundler options

| Option | Default | Description |
| --- | --- | --- |
| `-e, --entrypoint <path>` | *(required)* | Slash-separated document or rule path without `data/`. Repeatable; first entrypoint has ID `0`. |
| `-o, --output <file>` | `policy.wasm` | Output file path. Untouched if compilation fails. |
| `--builtin <name=arity>` | — | Register a custom host callback with arity `0` to `4`. Repeatable. |
| `--budget <steps>` | `10000000` | Maximum evaluation steps per decision. |
| `--heap-size <MiB>` | `2` | SDK heap size in whole MiB (`1` to `256`). Raise for large base data, inputs or results. |
| `--engine <path>` | *(auto)* | Path to prebuilt `engine.wasm` (or set `REGO_WASM_ENGINE`). |
| `--rebuild-engine` | `false` | Rebuild `wasm/target/engine.wasm` via `wasm/build.sh` before bundling. |
| `--explain` | `false` | Print whether each entrypoint compiled to direct `wasm` or uses the compiled `plan`. |
| `--plan-only` | `false` | Disable direct Wasm code generation and run all entrypoints on the compiled plan. |

## How compilation works

Each `policy.wasm` combines ahead-of-time plan compilation with direct Wasm code
generation in the same module. Pass `--explain` to see which path the compiler
selected for each entrypoint:

```sh
rego-blood build --explain -e shipping/charge -e shipping/tags \
  -e shipping/conflict -e shipping/range \
  -o policy.wasm wasm/tests/direct.rego
# shipping/charge wasm
# shipping/tags wasm
# shipping/conflict wasm
# shipping/range wasm
```

### Ahead-of-time plan

The bundler runs [the Blood Wasm compiler](../pkg/rego/wasm_bundle.blood) to parse, link, type-check
and validate variable safety, then encodes validated rules, ordered body steps,
host IDs and document indexes into a versioned binary plan. At runtime, the
start function [loads the plan](loader.blood) outside the SDK heap so each
decision starts with fresh bindings, rule caches and a step budget.

Source files and ordinary comments are omitted, though names, literals, line
numbers and rule metadata can still appear in the artifact—keep secrets out of
policy source.

### Direct Wasm generation

For eligible entrypoints, [the code generator](../pkg/rego/wasm_codegen.blood) emits a private
Wasm function backed by [shared Blood helpers](direct.blood):

- **Control flow & bindings:** Wasm locals, guards, negation, independent
  complete clauses with conflict detection, `else` chains, `default` rules and
  inlined simple calls.
- **Fast small-integer math:** Signed integers from −16,384 to 16,383 use
  inline Wasm comparisons, `+`, `-` and `*`, falling back to exact-number
  helpers outside that range.
- **Iteration & collections:** Wasm loops for `some`, unbound indexes, `every`
  and nested comprehensions; array, set and object literals; multi-clause
  partial rules with deduplication and reusable temporary slots.
- **Nested rule trees:** Static and dynamic paths (e.g.,
  `teams[team].members contains name` combined with
  `teams.ops.roles.read := true`), base-data merging and subdocument
  entrypoints. See [tests/trees.rego](tests/trees.rego).
- **Overrides & host callbacks:** Scoped `with` replacements (input, data,
  virtual documents and callables; see [tests/dispatch.rego](tests/dispatch.rego))
  and standard `opa_builtin0`–`opa_builtin4` imports with per-scope document
  caching and no callback replay after errors.
- **Built-in functions:** Recognizes the library's built-in signatures, calling
  inline ops or shared Blood helpers (`numbers.range`, `array.slice`,
  `json.patch`, `walk`, `time.add_date`, `graphql.parse_and_verify`, etc.).

The repository examples ([workload](../examples/workload.rego),
[gate](../examples/gate.rego) and [reviews](../examples/reviews.rego)) all
compile directly to Wasm.

Entrypoints that exceed compiler size/inlining bounds, use very tight budgets or
receive typed Rego input metadata automatically run on the compiled plan. Entry
IDs and SDK calls are identical either way. Use `--plan-only` to build a
reference artifact for debugging (note that both builds embed the execution
plan, so direct code generation can increase file size).

## Interface and limits

- **Evaluation APIs:** Supports both the context API (`opa_eval_ctx_new` /
  `eval`) and one-shot `opa_eval` (format `0` for JSON, `1` for Rego). The
  one-shot path reads input directly and writes only the requested format.
- **Typed values:** `opa_value_parse` and `opa_value_dump` preserve sets and
  non-string keys; JSON represents sets as arrays. Use semantic comparisons since
  object/set order, number spelling and error text can differ. Input parsing
  rejects malformed or trailing content that OPA may accept.
- **Memory & SDK heap:** Supply fresh, growable Wasm memory with bulk memory
  support. The default build uses a 1 MiB stack and a 2 MiB SDK heap (the
  two-module test fixture fits within 4 MiB total, including startup). Use
  `--heap-size` (`1`–`256` MiB) if base data, inputs, callback arguments or
  results need more space. Larger policies and intermediates can grow Blood's
  private allocator; a fixed five-page maximum cannot load this engine.
- **Raw ABI heap lifecycle:** Save a checkpoint after loading base data and
  reset it before each evaluation; pointers above the reset point expire. Rewind
  the heap after an allocation failure, and discard the instance after a Wasm
  trap or an exception escaping a host callback.
- **Path updates:** Take a nonempty array of string keys (up to 48 segments) and
  copy the inserted value. Status `0` = success, `2` = non-object parent,
  `3` = invalid path.
- **Size & security limits:** Build-time configuration (including all source
  modules) must fit in 3 MiB of JSON, and the
  [library limits](../README.md#supported-rego-subset) apply. Bound input sizes
  in the host before writing to memory and load trusted Wasm artifacts only.
  The browser playground uses its own interface.

## Verify

Run `wasm/test.sh` with OPA 1.23.0, npm, a JDK (tested with JDK 27), `curl`,
`tar` and `sha256sum` on `PATH`. The script installs the locked npm SDK and
verifies Java jars against [jars.sha256](tests/jars.sha256):

- **ABI & SDK parity:** Builds the same policy with Blood and OPA, verifies all
  26 exports, imports, version globals and discovery tables, and runs both
  through the raw ABI, npm SDK and Java SDK (compiler and interpreter modes).
- **Plan & determinism:** Checks deterministic builds, rejection of malformed
  plans, custom callback arities, undefined host results, conflicts, invalid
  policies and budget exhaustion.
- **Direct codegen:** Compares generated functions against OPA and plan-only
  builds across [tests/direct.rego](tests/direct.rego) (including proof that
  small-integer arithmetic runs without helper calls),
  [tests/collections.test.mjs](tests/collections.test.mjs) (nested loops,
  computed keys, repository examples, budget boundaries),
  [tests/dispatch.test.mjs](tests/dispatch.test.mjs) (independent clauses,
  scoped overrides, callback counts/ordering),
  [tests/trees.test.mjs](tests/trees.test.mjs) (overlapping paths, base data,
  cross-module contributions) and
  [tests/builtins.test.mjs](tests/builtins.test.mjs) (every registered built-in
  signature compiled and linked, plus runtime comparisons against OPA).

## Measure startup and repeated evaluations

After `wasm/test.sh`, run `node wasm/bench.mjs` from the repository root (pass
one or more paths to builds of the two-module test fixture to compare them):

- `bytes` — Wasm file size on disk.
- `medianLoadUs` — Median startup across 101 fresh npm SDK instances (after 10
  warm-ups) from the same `WebAssembly.Module`, including memory allocation,
  start function and SDK discovery.
- `medianMs` — Median time for five batches of 10,000 alternating allow/deny
  decisions (after 1,000 warm-ups) on one instance.
- `initial`, `warm`, `final` — Wasm linear memory in bytes, excluding host and
  machine code.
