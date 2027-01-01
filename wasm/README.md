# OPA Wasm policies

Build a standalone `policy.wasm` that runs Rego compiled by Blood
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

Run the first command after installing or updating rego.blood. It builds
the Blood compiler and runtime together. Run the second command for each
policy. Pass imported modules as additional files and use slash-separated
document paths without `data/` for each `-e`. The first entrypoint has ID 0.
Pass `--budget 250000` to change the default 100,000 evaluation steps.

### Ahead-of-time compilation

The bundler runs [the Blood compiler](compiler.blood) to parse, link and
type-check the modules, check variable safety and resolve the entrypoints.
It writes a binary plan containing validated rules, expressions, ordered
body steps, host IDs and document indexes. The bundler checks that the
runtime can load the plan before writing the output. A rejected policy
leaves the existing output file untouched.

**Deploy only `policy.wasm`.** The start function [loads the plan](loader.blood)
without parsing or compiling Rego source. Each entrypoint can run as a
generated function or use the Blood evaluator. The plan and discovery
tables live outside the SDK heap.
Switching entrypoints, replacing data and resetting the heap reuse the
plan. Every decision gets fresh bindings, rule caches and a step budget.

Source files and ordinary comments are omitted. Names, literal values,
line numbers and metadata used by rules can still be visible in the
artifact. Keep secrets out of policy source. The plan format is internal
and versioned. Rebuild the compiler and runtime together with `wasm/build.sh`
before bundling with a newer checkout.

### Direct Wasm generation

Use `--explain` to print the compilation choice for each entrypoint. For
example, bundle four decisions from the [shipping fixture](tests/direct.rego).

```sh
node wasm/bundle.mjs --explain -e shipping/charge -e shipping/tags \
  -e shipping/conflict -e shipping/range \
  -o policy.wasm wasm/tests/direct.rego
# shipping/charge wasm
# shipping/tags wasm
# shipping/conflict wasm
# shipping/range wasm
```

The [code generator](codegen.blood) emits a private Wasm function for
each eligible decision. It uses locals for bindings, branches for guards,
negation, `else` and `default`, and inlines simple rule and function calls.
Signed integers from −16,384 to 16,383 use Wasm comparisons, addition,
subtraction and multiplication. A result outside that range takes the
exact-number path. [Blood helpers](direct.blood) handle dynamic lookups,
membership, built-in calls, decimals and structured values.

The compiler emits Wasm loops for `some`, unbound indexes, `every` and
nested comprehensions. Guards skip failed rows. Arrays preserve order and
duplicates, sets deduplicate by Rego value, and objects check computed keys
for conflicts. Multiple `contains` or keyed clauses can contribute to one
collection. The runtime keeps nested sets distinct from arrays and reuses
temporary value slots between rows.

Nested rule heads can mix static and dynamic paths. For example,
`teams[team].members contains name` and `teams.ops.roles.read := true`
contribute to the same object. Generated functions collect typed paths,
deduplicate identical rows and reject conflicts before evaluating later
rows. Dotted parents include matching base data. A subdocument such as
`fleet/teams/ops/roles` can also be an entrypoint. See the
[tree fixture](tests/trees.rego).

The compiler recognizes the library's built-in signatures. It emits
arithmetic and comparisons inline where possible and passes typed operands
to shared Blood helpers for operations such as `numbers.range`,
`array.slice`, `json.patch`, `walk`, `time.add_date` and
`graphql.parse_and_verify`. Compiling a call does not supply host services.
The [host functions](#host-functions) still need callbacks. The test-only
`test.sleep` also needs a mock or a host implementation in Wasm.

For example, [the workload policy](../examples/workload.rego) builds a set
of present labels, checks each container and sums CPU requests. Both
`workload/allow` and `workload/missing` compile directly. The compiler
also handles the [gate](../examples/gate.rego) and [review](../examples/reviews.rego)
examples.

Independent clauses of complete rules and functions can produce the same
value. Different defined values raise a conflict. Each `else` chain stops
at its first defined head, including `false` and `null`. A `default` applies
only when every chain is undefined.

A `with` expression can replace input, a data path, a virtual document or
a callable. Replacements read the outer scope. The wrapped expression gets
its own document cache, and the original bindings are available again
afterward. See the [dispatch fixture](tests/dispatch.rego) for nested
overrides, constant mocks and function redirects.

Generated calls to [host functions](#host-functions) use the standard OPA
imports. The compiler meters the executed steps of host-backed decisions
and caches document results, including undefined, within each scope.
A missing operand skips later arguments. Once a callback runs, errors
propagate directly so the runtime cannot replay its side effects.

The compiler bounds inlining and code size. An entrypoint that exceeds
these limits or has too small a step budget can still use the plan. Typed
Rego input or base data requiring collection metadata also uses the plan.
For pure decisions, conservative loop charges can trigger a plan retry for
precise metering. Entry IDs and SDK calls are the same either way.

Use `--plan-only` to build a reference artifact for debugging. Both builds
include the execution plan, so direct generation can increase file size.

### Using the SDKs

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
- The build-time configuration, including all source modules, must fit
  in 3 MiB of JSON. The [library limits](../README.md#supported-rego-subset)
  also apply. Load trusted Wasm artifacts only. The browser playground
  uses its own interface.

## Verify

Run `wasm/test.sh` with OPA 1.23.0, npm, a JDK (tested with JDK 27),
`curl`, `tar` and `sha256sum` available. The test installs the locked npm
SDK and checks Java dependencies against [jars.sha256](tests/jars.sha256).
It builds the same policy using Blood and OPA, checks their 26 exports,
imports, version globals and discovery tables, then exercises both through
the raw ABI, the npm SDK and the Java SDK in compiler and interpreter modes.
Additional Blood tests cover custom callback arities, undefined host results,
overrides, invalid policies, conflicts and budget exhaustion. A second
fixture compares compiled metadata, functions, comprehensions, nested
entrypoints and overrides against OPA in fresh instances. The suite also
checks deterministic output and rejection of malformed plans. The shipping
fixture exercises generated and plan-backed entrypoints together. Its npm
tests compare thirteen generated functions against OPA and a plan-only build
and verify that small integer arithmetic executes without a runtime call.
The [collection tests](tests/collections.test.mjs) disable fallback for
successful decisions, exercise nested loops and computed keys, and compare
the repository examples with native OPA. They also check budget boundaries,
conflicting values and a scan longer than the value handle range. The
[dispatch tests](tests/dispatch.test.mjs) compare independent clauses
and scoped overrides with OPA and check callback arguments, order and
counts against the plan at different step budgets. The
[tree tests](tests/trees.test.mjs) check overlapping paths, cross-module
contributions, base data and repeated reads. The
[built-in tests](tests/builtins.test.mjs) compile and link one call per
registered signature, then compare selected decisions with native OPA and
the plan evaluator.

## Measure startup and repeated evaluations

After `wasm/test.sh`, run `node wasm/bench.mjs` from the repository root.
Pass one or more paths to builds of the two-module test fixture to
compare them. The default is the current build.

- `bytes` measures the Wasm file on disk. `medianLoadUs` measures 101 fresh
  npm SDK instances after 10 warm-ups using the same WebAssembly.Module.
  It includes memory allocation, module startup and SDK discovery. It
  excludes reading the file and compiling Wasm to machine code.
- `medianMs` measures five batches of 10,000 alternating allow and deny
  decisions after 1,000 warm-up calls on a single instance.
- `initial`, `warm` and `final` report Wasm linear memory in bytes, excluding
  the JavaScript host and machine code. CI checks memory bounds and
  decisions without a machine-dependent timing threshold.
