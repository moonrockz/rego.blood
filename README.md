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
  <a href="https://moonrockz.github.io/rego.blood/reference/">API reference</a> ·
  <a href="docs/assets/brand/">Brand kit</a>
</p>

[![Blood and OPA](https://github.com/moonrockz/rego.blood/actions/workflows/ci.yml/badge.svg)](https://github.com/moonrockz/rego.blood/actions/workflows/ci.yml)
[![Blood Web site](https://github.com/moonrockz/rego.blood/actions/workflows/site.yml/badge.svg)](https://github.com/moonrockz/rego.blood/actions/workflows/site.yml)

Evaluate a [subset of OPA Rego v1](#supported-rego-subset) in Blood. Compile a
module once and query its rules with different JSON inputs. The [library](pkg/rego)
has no package dependencies or host capabilities. It never starts OPA or reads
files. The [example CLI](examples/eval) owns file access.

This is an early implementation. Check a policy against OPA before relying on
it. The examples target [Moon-Lander](https://github.com/moonrockz/moon-lander-blood)
request authorization and [Mission Control](https://github.com/moonrockz/mission-control-blood)
document checks. Both applications can adopt the library independently.
See the [OPA conformance report](conformance/) for measured coverage and remaining gaps.

## Try the examples

Use Blood 0.0.28 and a native build toolchain. With mise, prefix each command
with `mise x github:anomalyco/blood@0.0.28 --` if Blood is absent from your PATH.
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

The CLI accepts `POLICY.rego data.package.rule INPUT.json [DATA.json [MORE.rego ...]]`.
A package path such as `data.access` returns its defined documents and omits functions.
Supply a file containing `{}` for empty base data when passing extra modules.
Pass `--no-input` in place of the input file to leave input undefined. Exit 0
means evaluation succeeded, including a false decision or the unquoted word
`undefined`. Exit 1 reports errors on stderr. Exit 2 indicates incorrect usage.

## Use from another Blood package

Run these commands in a Blood 0.0.28 package. Review and pin the revision you
want to use. Commit the generated dependency and lock file.

```sh
repo=https://github.com/moonrockz/rego.blood.git
rev=$(git ls-remote "$repo" refs/heads/main | cut -f1)
blood pkg add "$repo" --rev "$rev" --path pkg/rego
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
  unsafe names identify a one-based source line. Rule checks use the head line.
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
- All three evaluators return `Option<std.json.Value>` and can fail with `rego.Error`. A
  declared complete rule with no matching definition or default returns
  `.None`. JSON null returns `.Some(.Null)`. A partial set yields an array of
  distinct values, including an empty array when no clause matches. Treat
  its order as unspecified.
- Unknown rules, conflicting results, unsupported numbers, invalid base data,
  formatting errors and exhausted limits are errors. For an authorization
  gate, proceed only on an explicit boolean true. Handle failures separately.

## Supported Rego subset

| Area | Supported forms |
| --- | --- |
| Modules | Dotted packages, `import data` paths and aliases, optional `import rego.v1`, ASCII identifiers, `#` comments |
| Rules | Complete values, dotted heads, defaults, multiple clauses, `if`, ordered `else`, `contains` partial sets, keyed object rules, functions with named, wildcard, literal or structural parameters |
| Bodies | Ordered `:=` bindings, `=` with name, array and object patterns, function output operands, `some` and `every` over values or key/value pairs, `not`, comparisons and `in` |
| Logic | Import `future.keywords.and` or `future.keywords.or` for logical conditions. Blocks have local bindings. `and` binds more tightly than `or` |
| Comprehensions | Arrays, sets and objects with string keys, including nested queries over outer variables |
| Values | JSON null, booleans, strings, signed 64-bit integers, arrays, objects with quoted string keys, set literals and `set()` |
| References | `input`, external `data.name`, sibling rules by name or dotted path, field and bracket access, `input.items[i]` and `input.items[_]` iteration in positive body expressions |
| Overrides | `with input as value`, dotted input and base-data fields, matching leaf documents, and scoped function replacements with a value or a function of matching arity |
| Arithmetic | Integer `to_number`, checked `+`, `-`, `*`, exact `/`, `%`, `abs`, `sum`, `product`, `numbers.range`, `numbers.range_step` |
| Quantities | `units.parse` and `units.parse_bytes` for decimal and binary prefixes with checked integer intermediates |
| Collections | `count`, `sort`, `min`, `max`, `object.get` with a key or path, `array.concat`, `array.slice`, `array.reverse`, `array.flatten` |
| Objects | `object.keys`, `object.union`, `object.union_n`, `object.filter`, `object.remove`, `object.subset` |
| Networks | `net.cidr_is_valid`, `net.cidr_contains`, `net.cidr_intersects`, `net.cidr_contains_matches`, `net.cidr_merge` and `net.cidr_expand` for IPv4 and IPv6 |
| JSON | `json.filter`, `json.remove`, `json.is_valid`, `json.marshal`, `json.marshal_with_options`, `json.unmarshal` |
| Graphs | `graph.reachable` and `graph.reachable_paths` with string vertices |
| Time | `time.date`, `time.clock`, `time.weekday`, `time.diff`, `time.add_date`, `time.parse_duration_ns`, `time.parse_rfc3339_ns` and RFC 3339 layouts for `time.parse_ns` |
| Matching | `glob.match` with delimiters, wildcards, alternatives and character classes, `semver.is_valid`, `semver.compare` |
| Encodings | `base64`, `base64url` and `hex` encode/decode, `base64.is_valid`, `base64url.encode_no_pad`, `json.pointer_escape`, `urlquery` string and object encode/decode |
| Strings | `startswith`, `endswith`, `contains`, `concat`, `upper`, `lower`, `substring`, `indexof`, `indexof_n`, `replace`, `strings.replace_n`, `split`, trim functions, `strings.count`, `strings.reverse`, `strings.split_n`, `strings.any_prefix_match`, `strings.any_suffix_match` |
| Formatting | Quoted and raw multiline strings, interpolation such as `$"Hello {input.name}"`, `format_int`, `sprintf` with %s, %d, %x, %X, %v, %% and zero-padded integers |
| Types | `type_name`, `is_string`, `is_number`, `is_boolean`, `is_array`, `is_object`, `is_null`, `is_set` on JSON values |

A single fresh name on either side of `=` binds to the other expression.
Two bound operands are compared. Reusing an index name joins on the same key.
Each `[_]` scans independently. Use sets for membership, indexing by value,
equality, iteration and aggregates. Sets are distinct from arrays during
evaluation and become arrays on JSON export. Functions accept JSON values.
Use dotted references to read set fields directly. Missing references and most built-in type
mismatches yield undefined. Numeric inputs with fractions or exponents are
rejected even in unused fields. Overflow and fractional quotients raise
`UnsupportedNumber`. Division by zero is undefined. Metadata comments are ignored.

Calendar operations use UTC. Supply an instant through input, or use
`with time.now_ns as instant` for a scoped replacement. Unmocked calls to
`time.now_ns` and `http.send` raise `UnmockedBuiltin`. Unsupported zones and
layouts raise `UnsupportedTimeZone` and `UnsupportedTimeLayout`. Network
expansion is limited to 65,536 addresses and the remaining evaluation budget.

The engine does not yet support arbitrary query expressions,
statement reordering, general two-way unification, arbitrary nested
sets, regex or the OPA Wasm ABI. Numeric values and intermediate
calculations must fit signed 64-bit integers. Quantity strings can contain a
decimal or exponent. Only `units.parse_bytes` truncates fractional results. The parser and built-in diagnostics can differ from OPA.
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
python3 conformance/compare.py /tmp/rego-eval
```

The last command needs Python 3 and OPA 1.23.0 on PATH. The [comparison
suite](conformance/compare.py) runs the same policies and documents through
both CLIs. It compares JSON types, ignores set order and distinguishes
undefined from null. Passing these cases establishes compatibility for the
tested decisions only. CI also checks the [pinned upstream Rego v1 cases](conformance/)
and fails on lost passes or unexpected decisions. The baseline matches
1,504 of 2,538 cases in OPA 1.23.0. Another 708 return errors and 326
are outside the adapter.

## Website

The [Blood Web site](site/) runs this package in the browser through WebAssembly.
Use `site/build.sh` to run the site tests and regenerate the pages. See the
[site guide](site/README.md) for prerequisites and local preview instructions.

## License

[Apache-2.0](LICENSE).
