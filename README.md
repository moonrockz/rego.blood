# rego.blood

<p align="center">
  <a href="https://moonrockz.github.io/rego.blood/">
    <img src="docs/assets/brand/rego-blood-badge.png" width="340" alt="rego.blood — the Moonrockz astronaut with a crimson check-mark shield">
  </a>
</p>

<p align="center">
  <a href="https://moonrockz.github.io/rego.blood/">Website</a> ·
  <a href="https://moonrockz.github.io/rego.blood/start/">Quickstart</a> ·
  <a href="https://moonrockz.github.io/rego.blood/#playground">Playground</a> ·
  <a href="https://moonrockz.github.io/rego.blood/cli/">CLI</a> ·
  <a href="https://moonrockz.github.io/rego.blood/wasm/">Wasm guide</a> ·
  <a href="https://moonrockz.github.io/rego.blood/reference/">API reference</a> ·
  <a href="https://moonrockz.github.io/rego.blood/reference/builtins/">Rego built-ins</a> ·
  <a href="docs/assets/brand/">Brand kit</a>
</p>

[![Blood and OPA](https://github.com/moonrockz/rego.blood/actions/workflows/ci.yml/badge.svg)](https://github.com/moonrockz/rego.blood/actions/workflows/ci.yml)
[![Blood Web site](https://github.com/moonrockz/rego.blood/actions/workflows/site.yml/badge.svg)](https://github.com/moonrockz/rego.blood/actions/workflows/site.yml)

Evaluate a [subset of OPA Rego v1](#supported-rego-subset) in Blood. Compile a
module once and run Rego queries with JSON or literal Rego inputs. The [library](pkg/rego)
has no package dependencies or host capabilities. It never starts OPA or reads
files. The [example CLI](examples/eval) reads files, samples the clock and requests a fresh random seed once per evaluation.

This is an early implementation. Check a policy against OPA before relying on
it. The examples target [Moon-Lander](https://github.com/moonrockz/moon-lander-blood)
request authorization and [Mission Control](https://github.com/moonrockz/mission-control-blood)
document checks. Both applications can adopt the library independently.
See the [OPA conformance report](conformance/) for measured coverage and remaining gaps.

## Try the examples

The example CLI requires Blood 0.0.30, a native build toolchain and the
OpenSSL 3 or 4 development headers and libcrypto. On Ubuntu install
`libssl-dev`. The standalone `rego` package needs no OpenSSL installation.
With mise, prefix each command
with `mise x github:anomalyco/blood@0.0.30 --` if Blood is absent from your PATH.
Run from the repository root.

```sh
blood run eval.main -- examples/gate.rego data.host.gate.allow examples/request.json examples/permissions.json
# true
blood run eval.main -- examples/reviews.rego data.kb.review.deny examples/documents.json
# [{"path":"one.md","message":"Found 1 reviews, need 2."}]
```

The [gate](examples/gate.rego) checks each role against external permissions.
Remove the analyst role from a copy of the request and the decision becomes
`false`. The [review policy](examples/reviews.rego) collects findings. Give
both documents two reviews and the result becomes `[]`.

The [release example](examples/release.rego) checks a size limit on each artifact.
It uses a function to classify sizes, a comprehension to collect labels and
a keyed rule to build an index by service name.

The [publish gate](examples/publish/gate.rego) imports [shared checks](examples/publish/checks.rego)
for document paths and versions. The preview evaluates the decision before,
during and after a temporary change to the minimum supported version.

```sh
dir=examples/publish
blood run eval.main -- "$dir/gate.rego" data.publish.preview "$dir/request.json" "$dir/data.json" "$dir/checks.rego"
# [true,false,true]
```

The [access policy](examples/access.rego) checks a client network, a
time-limited grant and inherited roles. Change the IP in a copy of
[the request](examples/access.json) to `198.51.100.1`. The real decision
becomes false. The preview replaces only the network check and stays true.

```sh
blood run eval.main -- examples/access.rego data.access.allow examples/access.json
# true
blood run eval.main -- examples/access.rego data.access examples/access.json
# All defined documents, including allow, preview and the filtered audit record
```

The [workload policy](examples/workload.rego) reads an artifact URI, matches
the path against a release pattern and reports missing labels. The [example
input](examples/workload.json) requests exactly 1.5 CPU cores. Change
`750m` to `751m` to exceed the limit.

```sh
blood run eval.main -- examples/workload.rego data.workload.allow examples/workload.json
# true
```

The [GraphQL gateway](examples/graphql.rego) validates a request against a
release schema and allows only read operations. Add a named mutation to
[the request](examples/graphql.json) alongside the query to see the policy
deny the whole document.

```sh
blood run eval.main -- examples/graphql.rego data.gateway.allow examples/graphql.json
# true
```

The [release token example](examples/token/) checks a signed release name,
issuer, audience and permission. It uses a disposable Ed25519 fixture, a
public key and a fixed timestamp. Change the release to `lander-v2` or set
`trust.now_ns` to `1750000060000000000` to see the decision become false.

```sh
dir=examples/token
blood run eval.main -- "$dir/gate.rego" data.launch.allow "$dir/request.json" "$dir/data.json"
# true
```

> [!WARNING]
> The cryptographic built-ins are experimental. [Blood 0.0.30](https://github.com/anomalyco/blood/blob/v0.0.30/pkg/jwt/README.md)
> documents its unaudited cryptography. Use test data only and keep real keys
> and tokens out of the playground. Do not use these built-ins for production authentication.

The CLI accepts `POLICY.rego QUERY INPUT.json [DATA.json [MORE.rego ...]]`.
Query `data` for the entire document, including base data. A package path such as `data.access` returns its defined documents and omits functions.
Supply a file containing `{}` for empty base data when passing extra modules.
Place `--strict-builtin-errors` before the first policy path to report supported
built-in failures. Use `--merge-base-data` to combine trusted base data and linked packages.
Use `--input-term` before the policy path to read a literal Rego value from
the input file. JSON remains the default. Pass `--no-input` in place of the input file to leave input undefined. Exit 0
means evaluation succeeded, including a false decision or the unquoted word
`undefined`. Exit 1 reports errors on stderr. Exit 2 indicates incorrect usage.

## Query expressions

Every evaluator accepts a Rego expression or body in the query argument. Use
fully qualified names for policy documents and functions. Query variables are
local to the query. Keep query text trusted and pass request values as input.

```sh
blood run eval.main -- examples/access.rego \
  'data.access.trusted(input.ip)' examples/access.json
# true

blood run eval.main -- --query-results examples/gate.rego \
  'some role in input.roles; input.command in data.permissions[role]' \
  examples/request.json examples/permissions.json
# [{"expressions":[true,true],"bindings":{"role":"analyst"}}]
```

A single expression returns its value, including `false` or `null`. No match
returns `undefined`. A dotted decision path still reports `UnknownRule` for
an undeclared rule. A query with multiple expressions, visible bindings or
an index scan returns all solutions as an array. Use `--query-results` or
`rego.Options { query_results: true }` to get this shape for every query,
including `[]` when a document is missing.

- `expressions` holds values in evaluation order. A successful assignment,
  unification or negation contributes `true`. In a conjunction or scan, a
  false expression filters out the row.
- `bindings` contains the variables bound by that solution. Wildcards and
  comprehension locals are private. Duplicate solutions are preserved.
- A strict error in the query itself uses `query:LINE` in the CLI and module
  index 64 in the library. Module errors keep their original file and line.

### Source locations

Use `--query-metadata`, `rego.Options { query_metadata: true }` or the
playground's **Source locations** button to see which expression produced
each value. This mode returns the array from OPA's `result` field and uses
`[]` for no matches. It takes precedence over `query_results`.

```sh
blood run eval.main -- --query-metadata examples/gate.rego \
  '  input.roles[1]' examples/request.json
```

```json
[{
  "expressions": [
    {"value": "analyst", "text": "input.roles[1]", "location": {"row": 1, "col": 3}}
  ]
}]
```

Rows and columns start at 1 in the original query. Columns count Unicode
code points, including one per tab. Each expression keeps its own location
even if a later binding must run first. The text spans the first through
last token, preserving internal whitespace and comments. Empty `bindings`
are omitted in this mode. The default formats stay unchanged.

## Native CLI & OPA Wasm policies

Install the prebuilt `rego-blood` CLI (Linux x86_64/arm64, macOS arm64,
Windows x86_64—each archive bundles `rego-blood` and `engine.wasm`, with no
Blood toolchain, Node.js or OpenSSL required):

```sh
# With mise
mise use -g github:moonrockz/rego.blood

# Or with the installer script (macOS / Linux)
curl -fsSL https://moonrockz.github.io/rego.blood/install.sh -o install.sh
sh install.sh
```

```powershell
# Windows (PowerShell)
irm https://moonrockz.github.io/rego.blood/install.ps1 -OutFile install.ps1
.\install.ps1
```

Or build from source with Blood 0.0.30, Clang and `wasm-ld`:

```sh
blood build rego_cli.main --release -o rego-blood
```

Then check policies, evaluate queries, run Rego unit tests or compile OPA Wasm modules:

```sh
rego-blood check examples/publish/
rego-blood eval -i examples/workload.json data.workload.allow examples/workload.rego
echo '{"roles":["analyst"],"command":"compare"}' | \
  rego-blood eval -i - -d examples/permissions.json data.host.gate.allow examples/gate.rego
rego-blood test -v policies/
rego-blood build -e workload/allow -e workload/missing -o policy.wasm examples/workload.rego
rego-blood inspect policy.wasm
```

The binary is named `rego-blood` so it won't clash with other Rego tools. If
you want a shorter command, create a safe alias (it won't overwrite unrelated
files without `--force`) or print a shell alias snippet (recommended with
`mise` so it follows version upgrades):

```sh
rego-blood alias rego           # symlink on Unix, rego.cmd on Windows
rego-blood alias --shell rego   # print a shell alias snippet instead
```

`rego-blood build` compiles Rego ahead of time into a standalone `policy.wasm`
compatible with OPA Wasm ABI 1.3 (automatically building `wasm/target/engine.wasm`
on first use inside a checkout). Load `policy.wasm` in an OPA Wasm
SDK. The compiler generates Wasm functions for eligible entrypoints,
including both workload decisions above. It emits loops for iteration
and comprehensions and builds arrays, sets and objects. Generated functions
also support nested rule trees, independent clauses, scoped `with` overrides,
built-in functions and host callbacks.
Other entrypoints use the compiled plan in the same module. Add
`--explain` to see the choice for each entrypoint or `--plan-only` to disable
code generation. Reuse the loaded policy for successive decisions. The default SDK
heap is 2 MiB. Pass `--heap-size 16` to keep the previous capacity. No OPA
installation is needed to build or run it.
See the [Wasm guide](https://moonrockz.github.io/rego.blood/wasm/) (or
[wasm/README.md](wasm/)) for SDK examples, host built-ins, bundler flags, memory
limits and the ABI 1.3 compatibility tests.

## Use from another Blood package

Run this command in a Blood 0.0.30 package. Commit the generated dependency
and lock file.

```sh
blood pkg add https://github.com/moonrockz/rego.blood.git --tag v0.1.3 --path pkg/rego
```

For a package named `shipping`, save this as `gate_tests.blood` and run
`blood --frozen test`.

```blood
namespace shipping

test "only reviewers may approve" {
    let policy = rego.compile(r#"package shipping
        default allow := false
        allow if "reviewer" in input.roles
    "#)?
    let input = std.json.Value.parse(r#"{"roles":["reviewer"]}"#)?
    let decision = rego.query(policy, "data.shipping.allow", input)?
    assert decision is .Some(.Bool { value: true })
}
```

- `rego.compile(source)` returns a validated `rego.Policy`. Syntax errors and
  unsafe names identify a one-based source line. Body diagnostics use the
  statement line and rule head diagnostics use the head line.
- `rego.compile_modules(sources)` accepts a `Vec<str>` of module source texts.
  A module can import another package with `import data.shared.checks as checks`
  or use a fully qualified reference. Files in the same package share rules.
  Import aliases are local to their file. Use a full query path for any package.
  The policy's `package_name` identifies the first module. Reserve all package
  roots when supplying base data.
- `rego.query(policy, path, input)` uses empty base data and 100,000 steps.
  `rego.evaluate(policy, path, input, data, budget)` accepts a JSON object
  for base data and a fresh step budget. Reserve the first package segment
  for the policy. For example, a module named `host.gate` can read
  `data.permissions`, and external data containing a `host` key is rejected.
- `rego.evaluate_optional(policy, path, input, data, budget)` accepts
  `.None` for absent input or `.Some(value)` for a supplied document.
  Use `.Some(.Null)` for an explicit JSON null.
- `rego.evaluate_with_options(policy, path, input, data, options)` takes the same
  optional input as `evaluate_optional`. The default `rego.Options {}` uses
  100,000 steps. Supply `now_ns: .Some(instant)` for a fixed Unix timestamp
  in nanoseconds. Pass `random_seed: .Some(seed)` with a 16-byte array for
  random built-ins. Set `strict_builtin_errors: true` to surface supported built-in
  failures as `rego.Error.Evaluation` instead of treating them as undefined.
  Set `detailed_conflicts: true` for OPA-style conflict diagnostics. Both flags
  default to false. Existing entry points retain `Conflict(name)`.
- To share a root between trusted base data and policy documents, link the
  sources with `compile_modules` and set `merge_base_data: true`. This defaults
  to false. Package reads recursively combine objects and enumerate shared keys
  once. Avoid defining a rule and a base value at the same path. In this mode,
  package reads favor the base value on a collision, while a direct reference
  to a declared rule reads the rule. The upstream evaluator fixture covers
  this package behavior. The standalone OPA CLI can reject such a collision
  during compilation.
- `rego.evaluate_with_input_term(policy, query, input_term, data, options)`
  accepts a single literal Rego value as text, including sets, arrays,
  string-keyed objects, and trailing commas. For example, the Rego input
  `{"teams":{"ops","qa"}}` supports `input.teams["qa"]` and `is_set(input.teams)`.
  Calls, references, operators and comprehensions are rejected. Term input is
  limited to 64 KiB and shares the step budget with evaluation.
- All five evaluators return `Option<std.json.Value>` and can fail with `rego.Error`. A
  declared complete rule with no matching definition or default returns
  `.None`. JSON null returns `.Some(.Null)`. A partial set yields an array of
  distinct values, including an empty array when no clause matches. Treat
  its order as unspecified.
- Unknown rules, conflicting results, unsupported numbers, invalid base data,
  formatting errors and exhausted limits are errors. For an authorization
  gate, proceed only on an explicit boolean true. Handle failures separately.

The CLI requests detailed conflicts. An `Evaluation` error includes a code,
message, zero-based module index and one-based line (0 when unavailable).
Strict mode checks evaluated calls, including overrides. A missing operand
remains undefined. The supported diagnostics cover a subset of OPA. Some
unsupported calls still return undefined or a library-specific error.

### Compile-time checks

Both compilers check every rule before evaluation, including negated calls
and unreachable statements. For example, `not startswith(1, "a")` fails
compilation with `Error.Invalid` and a `rego_type_error` message. For
`startswith(input.name, "a")`, the type of `input.name` is unknown until
evaluation. Use `is_string(input.name)` to require a string before a negated
check. Strict built-in errors apply only at runtime.

```rego
package release

default allow := false
allow if {
    is_string(user)
    not startswith(user, "bot-")
    user = input.user
}
```

Here the compiler moves the unification that binds `user` ahead of its
uses. A negated expression cannot supply a binding. Changing the last
line to `user := input.user` would be a `rego_compile_error` because
assignment must precede any use in that scope. Removing it leaves an
unsafe variable and produces `rego_unsafe_var_error`. The compiler limits
each rule to 4,096 deferred attempts across statements, patterns and nested scopes.

Unification can bind variables on both sides of nested arrays and objects.
Here the second pair binds `requested` to `input.release`. The first pair
then supplies the same value to `selected`, regardless of field order.

```rego
package deploy
import input.release as release

target := selected if {
    {"id": selected, "version": requested} = {"version": release, "id": requested}
}
```

With `{"release":"v2"}`, `data.deploy.target` is `"v2"`. Repeated variables
must agree. An ungrounded cycle such as `[x,y] = [y,x]` is unsafe.
Use an index or `some` to enumerate set members. Set equality compares
complete values and cannot bind a free member.

The checker uses [signatures](pkg/rego/signatures.blood) derived from OPA
1.23.0, literal field and index types, local bindings and rule dependencies.
It infers simple function parameter constraints. Mixed rule alternatives,
dynamic keys and some nested collection types can remain unknown. As in
the pinned OPA version, `every` checks its domain statically and evaluates
the body with runtime values. Variable safety applies inside the body.

## Supported Rego subset

| Area | Supported forms |
| --- | --- |
| Modules | Dotted and bracketed package paths, `input` and `data` imports and aliases, optional `import rego.v1`, ASCII identifiers, `#` comments |
| Rules | Complete values, dotted and nested reference heads, defaults, multiple clauses, `if` with independent chained bodies, ordered `else`, `contains` partial sets, keyed object rules, functions with named, wildcard, literal or structural parameters |
| Bodies | Ordered `:=` bindings, `=` and `eq` with two-way name, array and object patterns, function output operands, `some i` declarations, `some` and `every` over values or key/value pairs, `not`, comparisons and `in` |
| Logic | Import `future.keywords.and` or `future.keywords.or` for logical conditions. Blocks have local bindings. `and` binds more tightly than `or` |
| Comprehensions | Arrays, sets and objects with computed keys, including nested queries over outer variables |
| Values | JSON null, booleans, strings, integers and decimals with optional exponents, arrays, objects with quoted or computed keys, set literals and `set()` |
| References | `input`, external `data.name`, sibling rules by name or dotted path, field and bracket access, composite key patterns such as `items[[id, 2]]`, `input.items[i]` and `input.items[_]` iteration in positive body expressions |
| Overrides | `with input as value`, dotted and quoted input and base-data fields, leaf documents and set replacements, and scoped function replacements with a value or a function of matching arity |
| Arithmetic | `to_number`, `round`, `ceil`, `floor`, checked `+`, `-`, `*`, `/`, `%`, `abs`, `sum`, `product`, `numbers.range`, `numbers.range_step` |
| Quantities | `units.parse` and `units.parse_bytes` for decimal and binary prefixes, including fractional amounts |
| Bitwise operations | `bits.and`, `bits.or`, `bits.xor`, `bits.negate`, `bits.lsh`, `bits.rsh` |
| Sets | Difference (`-`), intersection (`&`), union (`&#124;`), `intersection` and `union` on sets of sets from literals, rules, functions or comprehensions |
| Traversal | `walk(document, [path, value])` over JSON documents and Rego sets, key-value membership with `key, value in collection` |
| Collections | `count`, `sort`, `min`, `max`, `object.get` with a key or path, `array.concat`, `array.slice`, `array.reverse`, `array.flatten` |
| Objects | `object.keys`, `object.union`, `object.union_n`, `object.filter`, `object.remove`, `object.subset` |
| Networks | `net.lookup_ip_addr`, `net.cidr_is_valid`, `net.cidr_contains`, `net.cidr_intersects`, `net.cidr_contains_matches`, `net.cidr_merge` and `net.cidr_expand` for IPv4 and IPv6 |
| JSON | `json.match_schema`, `json.verify_schema`, `json.filter`, `json.remove`, `json.patch`, `json.is_valid`, `json.marshal`, `json.marshal_with_options`, `json.unmarshal` |
| YAML | `yaml.is_valid`, `yaml.unmarshal` and `yaml.marshal` |
| Module inspection | `rego.parse_module(filename, source)` |
| Annotations | `rego.metadata.rule()` and `rego.metadata.chain()` |
| GraphQL | `graphql.parse_query`, `graphql.parse_schema`, `graphql.parse`, `graphql.is_valid`, `graphql.schema_is_valid` and `graphql.parse_and_verify` |
| Graphs | `graph.reachable` and `graph.reachable_paths` with string vertices |
| AWS | `providers.aws.sign_req(request, config, time_ns)` for offline Signature Version 4 request signing |
| ECDSA verification | `io.jwt.verify_es256`, `io.jwt.verify_es384`, `io.jwt.verify_es512` |
| RSA verification | `io.jwt.verify_rs256`, `io.jwt.verify_rs384`, `io.jwt.verify_rs512`, `io.jwt.verify_ps256`, `io.jwt.verify_ps384`, `io.jwt.verify_ps512` |
| Tokens | `io.jwt.decode`, `io.jwt.decode_verify`, `io.jwt.verify_hs256`, `io.jwt.verify_hs384`, `io.jwt.verify_hs512`, `io.jwt.verify_eddsa`, `io.jwt.encode_sign`, `io.jwt.encode_sign_raw` |
| Private keys | `crypto.parse_private_keys`, `crypto.x509.parse_rsa_private_key` and `crypto.x509.parse_keypair` |
| Chain verification | `crypto.x509.parse_and_verify_certificates` and `crypto.x509.parse_and_verify_certificates_with_options` |
| X.509 | `crypto.x509.parse_certificates` and `crypto.x509.parse_certificate_request` |
| Digests | `crypto.md5`, `crypto.sha1`, `crypto.sha256`, `crypto.hmac.md5`, `crypto.hmac.sha1`, `crypto.hmac.sha256`, `crypto.hmac.sha512`, `crypto.hmac.equal` |
| Time | `time.now_ns`, `time.date`, `time.clock`, `time.weekday`, `time.diff`, `time.add_date`, `time.parse_duration_ns`, `time.parse_rfc3339_ns`, `time.parse_ns` and `time.format` |
| Regular expressions | `regex.globs_match`, `regex.match`, `regex.is_valid`, `regex.find_n`, `regex.find_all_string_submatch_n`, `regex.split`, `regex.replace`, `regex.template_match` |
| Random values | `rand.intn(key, n)` and `uuid.rfc4122(key)` with a host-provided seed |
| Identifiers | `uuid.parse` for canonical, compact, wrapped and URN input. Versions 1 and 2 expose time, node and clock details |
| URIs | `uri.parse` and `uri.is_valid` for absolute and relative references |
| Matching | `glob.quote_meta`, `glob.match` with delimiters, wildcards, alternatives and character classes, `semver.is_valid`, `semver.compare` |
| Encodings | `base64`, `base64url` and `hex` encode/decode, `base64.is_valid`, `base64url.encode_no_pad`, `json.pointer_escape`, `urlquery` string and object encode/decode |
| Strings | `startswith`, `endswith`, `contains`, `concat`, `upper`, `lower`, `substring`, `indexof`, `indexof_n`, `replace`, `strings.replace_n`, `split`, trim functions, `strings.count`, `strings.reverse`, `strings.split_n`, `strings.any_prefix_match`, `strings.any_suffix_match` |
| Formatting | `strings.render_template`, quoted and raw multiline strings, interpolation such as `$"Hello {input.name}"`, `format_int`, `sprintf` with %s, %d, %x, %X, %v, %f, %%, width and selected precision formats |
| Types | `type_name`, `is_string`, `is_number`, `is_boolean`, `is_array`, `is_object`, `is_null`, `is_set` on JSON values |

### Nested reference heads

```rego
package teams

roles[team].members contains user if {
    some team, users in input
    some user in users
}

roles.ops.members contains "Ada"
```

For `{"ops":["Ada","Sue"],"qa":["Ali"]}`, `data.teams.roles.ops.members`
returns `["Ada","Sue"]`. Query `data.teams.roles.ops.members.Sue` for
membership by value. Static and dynamic heads can contribute to the same
document. Unequal values at one path and attempts to extend a complete
leaf raise conflicts. Dynamic rule trees retain nested sets and typed
keys when assigned to locals or passed to collection operations.

`object.union` and `object.union_n` merge by Rego key and preserve the
type of the winning value. For example, if `blocked := {"bob"}`, then
`object.union({}, {"users": blocked}).users["bob"]` returns `"bob"`.
Array concatenation, slicing, reversal and flattening also preserve nested
sets. Flattening removes one array level and leaves a set as one element.
JSON export represents sets as arrays.

Free indexes in a rule head enumerate results. For example, `answer := input[_]`
returns undefined for an empty array and raises a conflict for different answers.
Direct indexing and key enumeration of keyed rules preserve numeric and boolean
keys. JSON export converts these keys to strings and rejects collisions. You can
store computed keys in locals and comprehensions, pass them to `object.get`,
`object.filter` and `object.remove`, and enumerate them with `object.keys`.
Array, object and set keys retain their Rego types in aliases, patterns and
nested rules. For example, a policy can look up both `[1]` and `{1}` in one
object. Returning that whole object as JSON raises `Conflict("[1]")`.
Select the values first or export an array of key/value pairs with type tags.

The following policy computes one set per team. The union contains every
available role and the intersection contains roles shared by all teams.
The computed key in `{key: roles} = permissions` matches the entire one-entry
object and binds its value. For a single lookup in a larger object use
`permissions[key]`.

```rego
package access

groups := {{role | some role in row} | some row in input.teams}
common := intersection(groups)
available := union(groups)
permissions := {["ops", "prod"]: available}

result := [sort(roles), sort(common)] if {
  key := [input.team, input.stage]
  {key: roles} = permissions
}
```

With `{"teams":[["read","deploy"],["read"]],"team":"ops","stage":"prod"}`,
`data.access.result` returns `[["deploy","read"],["read"]]`. The two sets
can be nested inside further sets, arrays or objects within the evaluator's
depth and step limits. When both sides of `=` are object patterns, match
the key expressions structurally. A free key cannot enumerate an object.
Use `some k, v in obj` for that.


A query can select a field below a declared document. Missing fields give
undefined and an unknown top-level rule still raises `UnknownRule`.

A single fresh name on either side of `=` binds to the other expression.
Two bound operands are compared. Reusing an index name joins on the same key.
Each `[_]` scans independently. Use sets for membership, indexing by value,
equality, iteration and aggregates. Sets are distinct from arrays during
evaluation and become arrays on JSON export. Functions accept JSON values
and sets. A set member appears as its own key in `walk` paths. Functions
used as mocks call the original built-ins within their bodies.
Missing input fields and most dynamic built-in type mismatches yield undefined.

Use `rego.parse_module(filename, source)` to inspect a Rego v1 module
without loading its imports or executing its rules. The filename labels
comments and diagnostics. Both arguments are strings. For example,
this policy returns `["shipping", "allow"]`.

```rego
package demo

tree := rego.parse_module("gate.rego", "package shipping\nallow if input.ready")
result := [tree["package"].path[1].value, tree.rules[0].head.name]
```

The tree retains source references, calls, imports, rule bodies and comments.
A parse error yields undefined by default and a diagnostic in strict mode.
Parsing alone does not establish that the module will compile. Support is
available for chained rule bodies and logical operands introduced by future
keywords. Some combinations of future keywords and diagnostics still differ.
Source and filename each have a 64 KiB limit. Parsing costs one step per
token and comment, plus byte charges for strings and repeated filenames.
The combined token and comment charge is capped at 16,384. The usual
document depth limit applies to the result.

Place a `# METADATA` block before a package or rule. Inside a rule,
`rego.metadata.rule()` returns its annotation or an empty object.
`rego.metadata.chain()` lists the rule, then any matching document,
package and subpackages annotations across all compiled modules.
Each entry has a path and may have annotations. For example:

```rego
package release

# METADATA
# title: Release gate
# custom:
#   owner: flight
owner := rego.metadata.rule().custom.owner
```

The compiler accepts dotted schema references and inline definitions as
metadata. They do not enforce input validation. Each metadata call counts
its full encoded chain toward a shared 1 MiB expansion limit.

The YAML reader supports block and flow collections, quoted and plain
scalars, literal and folded text, anchors (`&name`), aliases (`*name`)
and merge keys (`<<`). It checks the entire document stream
and returns the first document. Unsupported constructs such as tags and
directives raise `UnsupportedYaml`. This also applies to
`yaml.is_valid`. The reader and writer limit depth to 48 and size to
1 MiB, and alias expansion charges the evaluation budget. Some multiline
forms and diagnostics differ from OPA.

`json.patch(document, operations)` applies `add`, `remove`, `replace`,
`move`, `copy` and `test` in order, leaving the original document intact.
Supply JSON Pointer strings or arrays of path segments. Use `-` to append
to an array. When adding a set member, the key must equal the new value.
An invalid operation makes the call undefined by default. Strict mode
reports an error. See the [known differences](conformance/#known-json-patch-differences)
for root removal and testing after an array deletion.

`json.verify_schema(schema)` returns `[true, null]` or `[false, message]`.
`json.match_schema(document, schema)` returns `[valid, errors]`. Each issue
contains `field`, `type`, `desc` and `error`. Pass objects or JSON text.
The offline subset supports types, properties, `patternProperties`,
`propertyNames`, required fields, `dependencies`/`dependentRequired`/
`dependentSchemas`, additional properties, homogeneous array items,
`contains`, uniqueness, numeric and size bounds, `multipleOf`, patterns,
enums, constants, local JSON Pointer `$ref` (with `$defs`/`definitions`),
`allOf`/`anyOf`/`oneOf`/`not`, and `if`/`then`/`else`. It checks up to 48
levels of nested schemas. Remote `$ref` URIs, `format` and other
unsupported keywords raise `UnsupportedSchema`. No external schemas
are fetched.

`strings.render_template(pattern, variables)` supports Go text templates
with field paths, `$` for the root, pipelines (`|`), variables (`$x := ...`),
`range` with optional index and value variables, `if`, `else if`, `with`,
`else`, built-in functions (`len`, `index`, `slice`, `print`, `printf`,
`println`, `and`, `or`, `not`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `html`,
`js`, `urlquery`), comments and whitespace trimming. Missing fields render
as `<undefined>`. Named templates (`define`/`template`/`block`) raise
`UnsupportedTemplate`. Templates have limits of 32 nested blocks, 4,096
instructions and 1 MiB each for source and output.

`net.lookup_ip_addr(host)` returns a set of normalized IP literals.
`localhost` resolves to both `127.0.0.1` and `::1` on every platform. Other
hostnames raise `UnmockedBuiltin` unless the policy supplies a result,
for example `with net.lookup_ip_addr as {"192.0.2.4"}`. No DNS requests
leave the evaluator.

Numeric comparisons, addition, subtraction and multiplication use exact decimal digits and Blood big
integers. For example, `0.1 + 0.2 == 0.3` succeeds. A value supports up to
4,096 significant digits and a normalized decimal exponent from −32,768 to
32,768. Aligning operands can add up to 4,096 zeros. Division by zero is
undefined. Division keeps exact results through 128 extra decimal places.
For repeating or longer quotients, it rounds the operands and quotient
to 64 significant binary bits, as in OPA 1.23. For example, `1 / 3`
returns `0.33333333333333333334`. This fallback accepts normalized
operand exponents from −4,096 to 4,096. Chained calculations and very
precise terminating quotients can still differ from OPA. The `%f` formatter
uses binary64 rounding and supports up to 18 decimal places.

GraphQL parsing returns OPA-style syntax trees. Pass query text when using
fragment spreads or inline fragments. As in OPA 1.23, supplying an already
parsed query object treats selections as fields. Validation covers type
references, arguments, variables, fragments and directives. Introspection
beyond `__typename`, some field-merging rules and some diagnostics remain
incomplete. The evaluator charges one step per source byte plus validation
work. Parsing permits 24 levels of nesting below a root selection, type or
value. Exhausting a limit raises `Limit` even for the validity predicates.

Regex patterns support Unicode literals, ranges, anchors, alternation,
numbered and named (`(?P<name>...)`) captures (with `$name`/`${name}`
replacements), greedy and lazy repetitions, inline flags (`i`, `m`, `s`, `U`
and `-` negation), all 14 POSIX character classes (`[[:alpha:]]`, ...),
`\xNN`/`\x{...}`/octal/`\Q...\E` escapes, and common Unicode properties
(`\p{L}`, `\p{Lu}`, `\p{Ll}`, `\p{Nd}`, `\p{P}`, `\p{S}`, `\p{Z}`, `\p{C}`,
scripts). The matcher charges the evaluation budget. Patterns are limited to
4,096 bytes and 32 captures. Unrecognized Unicode scripts and lookarounds
raise `UnsupportedRegex` and invalid patterns generally yield undefined, or
false for `regex.is_valid`.
`regex.globs_match(a, b)` checks overlap between two restricted patterns.
Use a dot for any scalar, bracketed sets and ranges, backslash escapes,
and postfix `*` or `+`. A question mark is literal.

`crypto.x509.parse_certificates(text)` returns certificates in input order.
`crypto.x509.parse_certificate_request(text)` reads one PKCS #10 request.
Supply PEM text, base64 PEM or base64 DER. Each object exposes the subject,
public key, raw fields, extensions and alternative names. Certificates also
include issuer, validity dates, key usages and `URIStrings`.

**Parsing does not establish trust.** These functions decode untrusted
metadata. They do not verify signatures, validate EC points, build trust
chains or decide whether a certificate is valid. The supported key formats
are RSA, uncompressed NIST EC and Ed25519. Name constraints, policy
mappings and constraints, RSA-PSS parameters and unsupported key types
raise `UnsupportedX509`. Some malformed inputs produce less specific
diagnostics than OPA. Input is limited to 1 MiB, 64 certificates and
65,535 bytes per DER field. Callers matching every `rego.Error` variant
must handle both `UnsupportedTemplate` and `UnsupportedX509`.

**Experimental chain verification.** Use test data only. For
`crypto.x509.parse_and_verify_certificates(bundle)`, supply a trusted
root first, any intermediates next and the leaf last. The result is
`[true, chain]` in leaf-to-root order or `[false, []]` on failed
verification. The caller chooses the trust anchor. Never let an untrusted
request choose its own root. The evaluator uses no system trust store
and performs no network access or revocation checks.

`crypto.x509.parse_and_verify_certificates_with_options(bundle, options)`
accepts `CurrentTime` in Unix nanoseconds, `DNSName` for DNS or IP subject
alternative names and `KeyUsages` such as `["KeyUsageClientAuth"]`.
The default purpose is server authentication. A requested purpose must
be allowed along the entire path. Supply `Options.now_ns` when embedding
unless you pass `CurrentTime`. The CLI supplies the current time. As in
OPA 1.23, only the one-argument variant adds `URIStrings`.
`MaxConstraintComparisons` is type-checked. Certificates with name
constraints raise `UnsupportedX509`.

The verifier checks validity dates, raw issuer and subject names,
signatures, CA status, signing usage, path length and unhandled critical
extensions. It supports Ed25519, RSA PKCS #1 v1.5 and ECDSA on P-256,
P-384 or P-521. RSA and ECDSA support SHA-256, SHA-384 and SHA-512. The usual evaluation budget applies, with up to 100 signature
attempts. This is a subset of OPA’s certificate verification behavior.

**Use disposable test keys only.** Private-key parsing exposes secret
components in the result. Keep real keys out of policies, logs and the
playground. Parsing is experimental and uses variable-time arithmetic.

- `crypto.parse_private_keys(text)` reads a PEM or base64 PEM bundle.
  It returns key records in input order, `[]` when no keys are present
  and `null` for empty input.
- `crypto.x509.parse_rsa_private_key(text)` returns the first private
  key as a JWK. It also handles Ed25519. Empty input is a built-in error.
- `crypto.x509.parse_keypair(cert, key)` also accepts base64 DER per
  argument. It checks that the first private key matches the first
  certificate and returns the encoded certificate list, parsed leaf,
  private key and TLS metadata. A match does not establish trust.

Supported inputs are unencrypted two-prime RSA (PKCS #1 and PKCS #8)
and Ed25519 (PKCS #8). RSA parsing checks the supplied components for
consistency and does not test primality. Each input is limited to 1 MiB
and 64 PEM blocks. RSA components are limited to 1,024 bytes. EC private
keys and multi-prime RSA raise `UnsupportedX509`.

`io.jwt.decode` reads unverified data. The `verify_*` functions check signatures
only. For claim checks use `io.jwt.decode_verify` and require a true first
element. Pin `alg`, `iss` and `aud` using trusted policy data. Use `secret` for
HS256, HS384 or HS512. For Ed25519, ECDSA and RSA, supply `cert` as a string
containing a PEM public key, JWK or JWK set. A rejected signature or claim returns
`[false, {}, {}]`. Require `exp` in the policy if the token must expire.
The evaluator checks up to eight token layers.

RS256, RS384 and RS512 use PKCS#1 v1.5. PS256, PS384 and PS512 use PSS.
The standalone PSS checks detect the salt length automatically, while
`decode_verify` requires a salt the same length as the digest. The evaluator
accepts 1,024–4,096 bit RSA moduli and odd public exponents from 3 through
2,147,483,647. Each modular product consumes evaluation budget.

ES256, ES384 and ES512 use P-256, P-384 and P-521 respectively. The verifier
checks fixed-width JWS signatures and validates both coordinates of each
EC public key. Use uncompressed points in PEM public keys or certificates.
For JWKs, supply `kty: "EC"`, `crv` and base64url-encoded `x` and `y`.
A verification attempt costs 8,192, 18,432 or 34,848 evaluation steps
respectively, plus parsing costs. Large key sets may exhaust the budget.

A PEM X.509 certificate can supply an RSA or ECDSA public key for JWT
verification. Callers must establish trust separately. The JWT built-ins
do not validate chains, dates, extensions or certificate signatures.

The core library and playground sign with octet or Ed25519 JWKs. The
native CLI also supports RS256, RS384 and RS512 through the optional
[OpenSSL package](pkg/rego_openssl). ECDSA signing, PSS signing and
encrypted tokens remain unsupported. MD5 and SHA-1 are for legacy compatibility only.

**RSA signing is opt-in for embedded callers.** Use disposable keys only.
The supplied policy can read its input and key. Never expose real secrets
to untrusted policies. The adapter clears temporary private components,
but the original JSON and policy data can remain in memory.

For a native application, add both `pkg/rego` and `pkg/rego_openssl` from
the same revision. Grant `--allow-ffi` only to the second package. In a
Blood entry point or test, supply the signing layer for one evaluation.

```blood
let result = provide { rego_openssl.Crypto, rego_openssl.Live } {
    rego.evaluate_with_signer(policy, path, .Some(input), data, rego.Options {})?
}
```

Use `evaluate_term_with_signer` for literal Rego inputs. Both functions
accept a host-provided `rego.RsaSigner`. Other evaluation entry points
continue to return `UnsupportedJwt` for RSA signing. The OpenSSL layer
requires a complete two-prime RSA private JWK with a 2,048–4,096 bit
modulus and unpadded base64url integers `n`, `e`, `d`, `p`, `q`, `dp`, `dq` and
`qi`. If present, `alg` must match the header, `use` must be `sig` and
`key_ops` must permit signing. The evaluator charges 16,384, 36,864 or
65,536 steps for a key of up to 2,048, 3,072 or 4,096 bits respectively.
`io.jwt.encode_sign` serializes sorted JSON objects. The raw variant
preserves the supplied header and payload bytes.

`providers.aws.sign_req` takes an HTTP request object, an AWS configuration
object and a Unix timestamp in nanoseconds. Supply `method` and `url` on
the request. The configuration requires `aws_access_key`, `aws_secret_access_key`,
`aws_service` and `aws_region`. Optional fields include `aws_session_token`
and `disable_payload_signing`. The result contains the signed headers.
`raw_body` takes precedence over `body`. The evaluator sends no request and
reads no credentials from the host. Use disposable test values only.

Calendar operations take Unix nanoseconds in UTC or `[ns, zone]`. For
example, `time.format([0, "America/New_York", "RFC3339"])` yields
`"1969-12-31T19:00:00-05:00"`. The default layout is `RFC3339Nano`.
`time.parse_ns` and `time.format` recognize OPA's ten named formats
and common Go reference-time layouts. Prefer numeric offsets when parsing
because abbreviations alone do not identify a zone. Calendar shifts use
local civil time across daylight-saving changes. `time.diff` uses the
first operand's zone. OPA 1.23.0 declares a numeric first operand for
`time.add_date`. A literal array there fails compilation. A zoned timestamp
supplied through dynamic input still works at runtime.

The [zone generator](tools/generate_zones.py) embeds 598 names and aliases
from public-domain IANA tzdata 2026f. Native and WebAssembly builds use the
same data without filesystem access. The host-specific `Local` zone is
unavailable. Regenerate with `python3 tools/generate_zones.py /path/to/tzdata.zi`
using the pinned `posix_only` input and `zic`. Cross-check all names with
`python3 tools/check_zones.py /path/to/eval /path/to/tzdata.zi`. Timezone histories and future
rules can differ from OPA builds using another tzdata release.

Random values are stable for the same arguments within one query, including
comprehensions and `with` overrides. `rand.intn(key, n)` uses the absolute
value of a signed 64-bit bound, excludes the upper endpoint and returns
zero for a zero bound. `uuid.rfc4122(key)` returns a version 4 UUID.
The CLI supplies fresh entropy. Embedded callers can pass a fresh
`Options.random_seed` or repeat a seed to replay a decision. The playground
uses a fixed all-zero seed for reproducible examples. Without a seed,
calls that need randomness raise `UnmockedBuiltin` unless replaced with
`with`. Matching OPA means the same range, format and consistency rules.
Individual draws can differ between engines.

The library reads `time.now_ns()` from
`Options.now_ns` unless a scoped `with` replaces the call. JWT validation
uses the explicit `time` constraint or the same host timestamp for `exp`
and `nbf`. These claims are in seconds, both time sources in nanoseconds.
The embedded runtime exposes no host metadata, so `opa.runtime()` returns
`{}`. It can be replaced with `with`. Missing required time and unmocked
HTTP requests raise `UnmockedBuiltin`. Strict mode checks for missing or
unknown request keys before reporting unavailable HTTP access. The example CLI provides the current timestamp.
Unsupported zones and layouts raise `UnsupportedTimeZone` and `UnsupportedTimeLayout`. Network
expansion is limited to 65,536 addresses and the remaining evaluation budget.

The CLI's opt-in `--test-sleep` flag enables the OPA test runner's
`test.sleep(duration)` helper. The host waits and replays the query with
the same inputs, seed and timestamp. The CLI limits a query to 16 waits
and 100 ms total requested delay. The library never sleeps. By default
it reports `UnmockedBuiltin`. Hosts opting into this test protocol use
`Options.completed_test_sleeps` and handle `Error.TestSleep(u64)`.
Callers exhaustively matching `rego.Error` must include this new variant.

Queries use the supported Rego subset and accept up to 64 KiB of source.
Quantity strings can contain a decimal or exponent. Only `units.parse_bytes` truncates fractional results. The parser
and built-in diagnostics can differ from OPA.
A policy can have up to 64 modules of 64 KiB each, 1 MiB of combined source
and 64 statements per body. Nesting limits
apply to parsing, evaluation and JSON. Steps charge rule branches, expression
visits, range elements and result deduplication. Collection scans, allocation and built-in
work can cost more than one step implies. Use trusted policies and bound
input sizes in the host.

## Verify

```sh
blood check
blood lint
blood test --engine native
blood test --release
blood build eval.main --release -o /tmp/rego-eval
python3 tools/generate_signatures.py --check
python3 conformance/compiler.py /tmp/rego-eval
python3 conformance/unification.py /tmp/rego-eval
python3 conformance/compare.py /tmp/rego-eval
python3 conformance/typed_values.py /tmp/rego-eval
python3 conformance/nested_sets.py /tmp/rego-eval
python3 conformance/queries.py /tmp/rego-eval
```

The comparison commands need Python 3 and OPA 1.23.0 on PATH. The
[compiler suite](conformance/compiler.py) checks 64 rejections against
`opa check` and 31 accepted decisions against `opa eval`. The [comparison
suite](conformance/compare.py) runs the same policies and documents through
both CLIs. It compares JSON types, ignores set order and distinguishes
undefined from null. The [typed value suite](conformance/typed_values.py)
checks 105 decisions, including authorization after merges and array
operations. The [unification and parser suite](conformance/unification.py)
checks 73 structural matches, 38 grammar decisions, 10 complete syntax
trees and 24 rejected policies. The [nested collection suite](conformance/nested_sets.py)
compares 159 decisions, 10 strict diagnostics and 15 rejected policies for
computed keys and set algebra. The [query suite](conformance/queries.py)
compares 315 result sets in both compact and metadata formats, 147 scalar
decisions, 8 strict diagnostics and 42 rejections. Passing these cases establishes compatibility for the
tested decisions only. CI also checks the [pinned upstream Rego v1 cases](conformance/)
using the original query text and fails on lost passes or unexpected decisions. The native CLI matches
all 2,538 pinned cases in OPA 1.23.0, including 2,270 decisions and
268 expected errors. Two cases use the optional OpenSSL signer. The runner skips none.

## Website

The [Blood Web site](site/) runs this package in the browser through WebAssembly.
Use `site/build.sh` to run the site tests and regenerate the pages. See the
[site guide](site/README.md) for prerequisites and local preview instructions.

## License

[Apache-2.0](LICENSE).
