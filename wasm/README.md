# OPA Wasm policies

Build a standalone `policy.wasm` that runs Rego with the Blood evaluator
and exposes the [OPA Wasm ABI 1.3](https://www.openpolicyagent.org/docs/wasm).
The SDK supplies memory and any external built-ins. The module needs no
filesystem, WASI, network access or OPA binary.

## Build and run

From the repository root, with Blood 0.0.28, Clang, `wasm-ld` and Node.js 22+
on the path, run the following commands.

```sh
wasm/build.sh
node wasm/bundle.mjs -e workload/allow -e workload/missing \
  -o policy.wasm examples/workload.rego
```

The first step builds the shared engine. Repeat it when the Blood library
or adapter changes. The second step embeds the modules, entrypoints and host function signatures,
then instantiates the result to validate it. Repeat it for each policy. Pass all
imported modules as additional file arguments. Use a slash-separated
document path without `data/` for each `-e`. The first entrypoint has ID 0.
Pass `--budget 250000` to change the default 100,000 evaluation steps.

**Reuse the loaded instance.** Its start function compiles and validates
the embedded Rego source once, resolves every entrypoint and releases the
temporary source buffer. The compiled policy and discovery tables live
outside the SDK heap. Switching entrypoints, replacing base data and
resetting the heap all reuse that policy. Each evaluation starts with
fresh bindings, rule caches and a fresh step budget.

For example, in a Node project with `@open-policy-agent/opa-wasm@1.10.0`
installed, load the output with the official npm SDK.

```js
import { readFileSync } from "node:fs";
import sdk from "@open-policy-agent/opa-wasm";

const policy = await sdk.loadPolicy(readFileSync("policy.wasm"));
const input = JSON.parse(readFileSync("examples/workload.json", "utf8"));
console.log(policy.evaluate(input, "workload/allow"));   // [{ result: true }]
console.log(policy.evaluate(input, "workload/missing")); // [{ result: [] }]
```

Use `policy.setData(document)` to supply base data. A defined rule returns
one row, even for `false`, `null` and empty collections. An undefined rule
returns no rows. An evaluation error aborts the call. Handle that error
separately from a policy decision.

The Java SDK accepts the same module. See [PolicyTest.java](tests/PolicyTest.java)
for loading data, choosing an entrypoint and supplying a callback with
`org.openpolicyagent:opa-java-wasm:2.1.1`.

## Host functions

The module delegates `http.send`, `net.lookup_ip_addr`, `time.now_ns`,
`rand.intn` and `uuid.rfc4122` to the host when called. Register additional
callbacks with `--builtin name=arity`, for example `--builtin inventory.lookup=1`.
An arity from zero through four selects the matching `env.opa_builtinN`
import. Register a matching function with the SDK.

```js
const policy = await sdk.loadPolicy(bytes, 5, {
  "inventory.lookup": key => ({ key, available: true }),
});
```

Only referenced callbacks appear in `builtins()`. The SDK can call back into
the value APIs to read arguments and return results. At the raw ABI, address
zero means undefined. Host functions control their own effects and any
caching of time or randomness. Grant only the callbacks the policy needs.

## Interface and limits

- Both the context API (`opa_eval_ctx_new` and `eval`) and the one-shot
  `opa_eval` API are supported. The latter accepts input bytes, the address
  after those bytes and a result format. Use 0 for JSON or 1 for Rego.
- `opa_value_parse` and `opa_value_dump` preserve sets and non-string keys.
  JSON represents sets as arrays. Use semantic comparisons since object
  and set order, number spelling and error text can differ. Input parsing
  rejects malformed or trailing content that OPA may accept.
- Supply fresh, growable Wasm memory with bulk memory support. The default
  build has a 1 MiB stack and a 2 MiB SDK heap. The two-module test policy
  runs within 4 MiB of linear memory, including startup. Larger policies,
  inputs and intermediate values can grow Blood's private allocator. A
  fixed five-page maximum cannot load this engine.
- **The default SDK heap has changed from 16 MiB to 2 MiB.** Use
  `--heap-size 16` to restore the previous capacity or choose a whole
  number of MiB from 1 to 256 when bundling. SDK allocations share this
  space, including base data, input, callback arguments and results.
  The one-shot path reads input directly and writes only the requested
  output format. Bound input sizes in the host before writing to memory.
- Raw hosts should save a checkpoint after loading data and reset it
  before each evaluation. Pointers above the reset point expire. After
  an SDK heap allocation failure, rewind the heap before retrying.
  Discard the instance after a Wasm trap or an exception escaping a host
  callback.
- Path updates take a nonempty array of string keys and copy the inserted
  value. Status 0 means success, 2 means a non-object parent, and 3 means
  an invalid path. Maximum path length is 48.
- The module embeds readable source. The serialized configuration must
  fit in 3 MiB. Compilation occurs at startup outside the evaluation step
  budget. The [library limits](../README.md#supported-rego-subset) also
  apply. Use trusted policies. The browser playground uses its own interface.

## Verify

Run `wasm/test.sh` with OPA 1.23.0, npm, a JDK (tested with JDK 27),
`curl`, `tar` and `sha256sum` available. The test installs the locked npm
SDK and checks Java dependencies against [jars.sha256](tests/jars.sha256).
It builds the same policy using Blood and OPA, checks their 26 exports,
imports, version globals and discovery tables, then exercises both through
the raw ABI, the npm SDK and the Java SDK in compiler and interpreter modes.
Additional Blood tests cover custom callback arities, undefined host results,
overrides, invalid policies, conflicts and budget exhaustion.

## Measure repeated evaluations

After `wasm/test.sh`, run `node wasm/bench.mjs` from the repository root
with the paths to one or more copies of the test fixture. By default the
script uses the current build. It checks alternating allow and deny
decisions with the npm SDK and prints the initial, warm and final Wasm
linear memory sizes in bytes. Timing is the median of five batches of
10,000 decisions after warming up with 1,000 calls. It excludes module
loading and compilation. The memory figures exclude the JavaScript host
and compiled machine code. CI checks memory bounds and decision accuracy
without a machine-dependent timing threshold.
