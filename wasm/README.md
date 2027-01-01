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
or adapter changes. The second step validates and embeds the modules,
entrypoints and host function table. Repeat it for each policy. Pass all
imported modules as additional file arguments. Use a slash-separated
document path without `data/` for each `-e`. The first entrypoint has ID 0.
Pass `--budget 250000` to change the default 100,000 evaluation steps.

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
- The host must supply fresh, growable Wasm memory with bulk memory support.
  The module grows it at startup to about 24 MiB with this toolchain, including
  a 4 MiB stack and a 16 MiB arena for SDK allocations. Allow additional
  growth for Blood's private allocator. A fixed five-page maximum cannot
  load this engine. Save a heap checkpoint after loading data and reset
  before each evaluation. Pointers allocated after a reset point expire.
  Parse, dump and result buffers all count toward the arena.
- Path updates take a nonempty array of string keys and copy the inserted
  value. Status 0 means success, 2 means a non-object parent, and 3 means
  an invalid path. Maximum path length is 48.
- The module embeds readable policy source and links it on each evaluation.
  Account for this work separately from the step budget. The serialized
  configuration and discovery tables must fit in 3 MiB. The [library
  limits](../README.md#supported-rego-subset) also apply. Bound request sizes
  and use trusted policies. The browser playground uses its own interface.

## Verify

Run `wasm/test.sh` with OPA 1.23.0, npm, a JDK (tested with JDK 27),
`curl`, `tar` and `sha256sum` available. The test installs the locked npm
SDK and checks Java dependencies against [jars.sha256](tests/jars.sha256).
It builds the same policy using Blood and OPA, checks their 26 exports,
imports, version globals and discovery tables, then exercises both through
the raw ABI, the npm SDK and the Java SDK in compiler and interpreter modes.
Additional Blood tests cover custom callback arities, undefined host results,
overrides, invalid policies, conflicts and budget exhaustion.
