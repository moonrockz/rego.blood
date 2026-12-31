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

## Try two decisions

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

The CLI accepts `POLICY.rego data.package.rule INPUT.json [DATA.json]`. Exit 0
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
- `rego.query(policy, path, input)` uses empty base data and 100,000 steps.
  `rego.evaluate(policy, path, input, data, budget)` accepts a JSON object
  for base data and a fresh step budget. Reserve the first package segment
  for the policy. For example, a module named `host.gate` can read
  `data.permissions`, and external data containing a `host` key is rejected.
- Both return `Option<std.json.Value>` and can fail with `rego.Error`. A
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
| Modules | One dotted package, optional `import rego.v1`, ASCII identifiers, `#` comments |
| Rules | Complete values, constant defaults, multiple clauses, `if` with a single expression or a block, `contains` partial sets |
| Bodies | Ordered `:=` bindings, simple `=` unification, built-in output operands, `some x in collection`, `not`, comparisons and `in` including literal sets |
| Values | JSON null, booleans, strings, signed 64-bit integers, arrays, objects with quoted string keys |
| References | `input`, external `data.name`, sibling rules by name or dotted path, field and bracket access, `input.items[i]` and `input.items[_]` iteration in positive body expressions |
| Arithmetic | Checked `+`, `-`, `*`, exact `/`, `%`, `abs`, `sum`, `product`, `numbers.range`, `numbers.range_step` |
| Collections | `count`, `sort`, `min`, `max`, `object.get` with a key or path, `array.concat`, `array.slice`, `array.reverse`, `array.flatten` |
| Strings | `startswith`, `endswith`, `contains`, `concat`, `upper`, `lower`, `substring`, `indexof`, `replace`, `split`, trim functions, `strings.count`, `strings.reverse`, `strings.split_n`, `strings.any_prefix_match`, `strings.any_suffix_match` |
| Formatting | `sprintf` with %s for strings, %d for integers, %v for scalars and %% |
| Types | `type_name`, `is_string`, `is_number`, `is_boolean`, `is_array`, `is_object`, `is_null`, `is_set` on JSON values |

A single fresh name on either side of `=` binds to the other expression.
Two bound operands are compared. Reusing an index name joins on the same key.
Each `[_]` scans independently. Read partial sets directly as queries, or use
them with `count`, `in` and `some`. Missing references and most built-in type
mismatches yield undefined. Numeric inputs with fractions or exponents are
rejected even in unused fields. Overflow and fractional quotients raise
`UnsupportedNumber`. Division by zero is undefined. Metadata comments are ignored.

There is no general query parser, multi-module linking, structural unification,
statement reordering, comprehensions, user functions, `else`, `with`, regex,
or Wasm ABI. The parser and built-in diagnostics can differ from OPA.
Policies are limited to 64 KiB and 64 statements per body. Nesting limits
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
and fails on lost passes or unexpected decisions.

## Website

The [Blood Web site](site/) runs this package in the browser through WebAssembly.
Use `site/build.sh` to run the site tests and regenerate the pages. See the
[site guide](site/README.md) for prerequisites and local preview instructions.

## License

[Apache-2.0](LICENSE).
