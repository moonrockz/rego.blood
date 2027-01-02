# OPA Rego v1 conformance

The [Blood and OPA workflow](https://github.com/moonrockz/rego.blood/actions/workflows/ci.yml)
runs six checks against the public example CLI. The Blood library itself needs
neither OPA nor Python.

The separate [Wasm suite](../wasm/test.sh) builds the same two-module
policy with Blood and `opa build -t wasm`. It compares the ABI and evaluates
both artifacts in the npm and Java SDKs. The [ABI tests](../wasm/tests/abi.test.mjs)
also exercise host callbacks, heap resets and typed values directly.
The [ahead-of-time compilation tests](../wasm/tests/plan.test.mjs) compare a
second policy with OPA across fresh instances and check reproducible
output, source removal, compile errors and malformed plans. The
[code generation tests](../wasm/tests/direct.test.mjs) compare generated
functions with both the plan evaluator and OPA, verify mixed dispatch
and run integer arithmetic in isolation with a trapping helper.
The [collection tests](../wasm/tests/collections.test.mjs) exercise nested
iteration, array, object and set comprehensions, multi-clause partial rules,
conflicts and step budgets. They verify direct execution by disabling the
fallback and check the gate, review and workload decisions against native OPA.
The [dispatch tests](../wasm/tests/dispatch.test.mjs) compare independent
clauses and scoped overrides with OPA. They also compare host callback
traces against the execution plan through conflicts and budget exhaustion.
The [tree tests](../wasm/tests/trees.test.mjs) compare nested rule heads,
subdocument entrypoints, conflicts and base data merges. The
[built-in tests](../wasm/tests/builtins.test.mjs) check compilation and
linking for every registered signature and compare selected runtime
results, including the access, release and GraphQL examples, against OPA.
These checks are separate from the native case totals below.

- [compare.py](compare.py) runs 1,440 decisions through both the Blood CLI and
  OPA 1.23.0. They cover role permissions, document checks, undefined results,
  iteration, arithmetic, collections and a [release policy](../examples/release.rego)
  that combines functions, comprehensions, resource units and logical conditions.
  The [publish gate](../examples/publish/) checks imports, version comparisons,
  path matching, interpolation and isolation of temporary data overrides.
  The [access policy](../examples/access.rego) exercises network membership,
  role inheritance, expiration boundaries, function mocks and JSON selection.
  The [workload policy](../examples/workload.rego) checks decimal resource
  limits, URIs and label sets. The suite also compares mixed-family CIDR
  merging and 28 regex patterns applied to 11 texts each, checking captures,
  splitting and replacement. It checks UUID parsing, glob escaping, virtual
  documents, nested reference heads, merged package data and 84 invalid operations
  in both default and strict modes. The suite compares 1,800 quotients
  in 45 batches, including signed fractions and scaled operands. YAML
  checks cover document streams, ambiguous scalars and round trips.
  Metadata tests check scope ordering across files, functions and nested
  rule heads. Module inspection checks 20 complete syntax trees, including
  comment locations, imports, generated bodies, references, operators,
  comprehensions and calls that must remain unevaluated. Ten additional
  cases compare invalid arguments and syntax in default and strict modes.
  The [GraphQL gateway](../examples/graphql.rego) checks read-only requests,
  including documents with mixed operations. The suite compares complete
  query and schema trees, validation from text and parsed objects, fragment
  cycles, invalid inputs and recursive types.
  The [token gate](../examples/token/) uses an independently signed Ed25519
  fixture. The comparison checks PEM and JWK inputs, validity boundaries,
  a changed signature and a mismatched release. It also compares HMAC JWTs,
  digests, Unicode input and long keys.
  The [RSA fixtures](rsa.json) contain only public keys, a self-signed
  certificate and tokens signed with a disposable 2,048-bit OpenSSL key.
  The 91 RSA comparisons check RS256/384/512 and PS256/384/512 with PEM,
  JWK and JWKS inputs, key selection, invalid keys, signature length and
  range, changed payloads, expiration and PSS salt length. Each comparison
  checks both signature schemes and the complete `decode_verify` result.
  Another 12 comparisons sign with a freshly generated RSA key. They
  compare entire RS256, RS384 and RS512 tokens for structured and raw
  inputs, including JWK sets, and verify each signature with OpenSSL.
  Separate negative tests check key rejection and diagnostic redaction.
  The [ECDSA fixtures](ecdsa.json) contain public keys, certificates and
  test tokens generated with disposable OpenSSL keys. The 150 comparisons
  cover ES256, ES384 and ES512, including key selection, off-curve points,
  malformed signatures, changed payloads and claim checks. Each case runs
  the standalone verifier and `decode_verify` in separate evaluations.
  The signing checks compare complete requests for S3, Glacier and API Gateway
  with example credentials, escaped URLs, signed and unsigned payloads,
  raw bodies and session tokens. They run offline. Collection cases exercise
  mixed arrays and sets, computed object keys, nested subsets, function
  arguments, scoped overrides and set traversal. JSON Patch checks include
  all six operations, escaped pointers, array paths and set members.
  Calendar checks exercise named layouts, signed timestamp boundaries,
  non-hour offsets, leap days and calendar arithmetic across clock changes.
  Glob checks cover escapes, Unicode and repetition, including 100 decisions
  with 50 reproducible pattern pairs each. JSON
  Schema checks compare nested diagnostics as well as validation results.
  The [X.509 fixtures](x509.json) are public certificates and signing
  requests generated with disposable P-256 and Ed25519 keys. Tests compare
  entire parsed records, including the public keys, raw fields, requested
  extensions and alternative names. They also cover mixed bundles with
  the RSA fixture, CRLF line endings, base64 PEM and concatenated DER.
  The [chain fixtures](chains.json) contain public certificates generated
  with disposable OpenSSL keys. The verifier comparisons check complete
  chains, alternate issuers, a wrong root with the same name, changed
  signatures, CA and path constraints, unknown critical extensions,
  server and client purposes, DNS and IP names, and validity boundaries
  down to one nanosecond. The fixtures include an EC issuer using SHA-384
  with P-256, an Ed25519 intermediate and a separate RSA signer.
  Private-key tests generate disposable RSA and Ed25519 keys with OpenSSL
  in a temporary directory. They compare complete key lists, JWKs and TLS
  records, including PEM bundles, DER inputs, mismatched pairs and damaged
  RSA components. Comparison failures redact the generated key material.
  Template checks include nested scopes, empty ranges, missing keys and
  whitespace trimming. Address comparisons use numeric literals and
  scoped replacements so they never require external DNS.
  The strict checks compare the full error code, source line and message.
- [compiler.py](compiler.py) checks 64 invalid policies against `opa check`.
  Blood must fail compilation with the expected diagnostic category on the
  same line. Undefined results, evaluation errors and generic rejections
  fail the test. Another 31 policies must compile and produce the same
  decisions as `opa eval`. These cover forward bindings, nested scopes,
  dynamic operands, negation and function calls. CI also checks all 180
  registered OPA built-in signatures against `opa capabilities --current`.
  The generated table captures outer types and simple element constraints.
  To refresh it, run `python3 tools/generate_signatures.py` with the pinned
  OPA binary. The library and playground use the checked-in Blood source.
- [unification.py](unification.py) compares 73 unification decisions,
  including all 48 orders and orientations of three linked variable pairs,
  nested patterns, typed values, scans, repeated parameters and conflicts
  within a pattern. It adds 38 decisions for imports, bracketed references,
  chained rules and operators, plus 10 complete module syntax trees.
  Fourteen unsafe cases must agree on error category
  and source line. Another 10 malformed policies must fail compilation in
  both engines. Exact parser message text is outside this check.
- [nested_sets.py](nested_sets.py) compares 159 decisions involving computed
  keys, structural assignments, rule trees and nested sets. The same set
  operations run against literals, comprehensions, partial rules and
  function results. Tests check types and counts inside Rego so arrays
  and sets with identical JSON remain distinguishable. Ten dynamic errors
  must also match OPA in strict mode. Fifteen unsafe or ill-typed modules
  must fail compilation with the same category and source line.
- [typed_values.py](typed_values.py) compares 105 decisions outside the
  pinned corpus. It checks access for a blocked user and an allowed user
  after collection transformations, including a dynamic rule tree. The
  same transformations also run with sets, empty sets, arrays, nested
  collections and objects with numeric and boolean keys. Probes call
  `type_name`, compare values and perform lookups inside Rego because the
  JSON output of both `{1}` and `[1]` is `[1]`. The runner reports each
  failing case with its policy. [Blood tests](../pkg/rego/typed_collections_tests.blood)
  independently pin the access decisions and type checks without OPA.
- [queries.py](queries.py) compares 315 complete result sets with `opa eval`.
  Each runs in both compact and metadata modes. The latter compares every
  expression object, including its original text and one-based row and column,
  directly against OPA. Cases cover Unicode, tabs, CRLF, raw and interpolated
  strings, comments inside expressions, reordered expressions and duplicate solutions
  across single and linked modules. A further 147 calls check the default
  scalar decision interface. Eight strict errors must match by query line,
  code and message. Both parsers or compilers must reject 42 invalid queries.
- [upstream.py](upstream.py) checks the original modules and expected results
  from the [OPA v1.23.0 corpus](https://github.com/open-policy-agent/opa/tree/7c0ba9de299900febb624e46c8255fdf97847b12/v1/test/cases/testdata/v1).
  It verifies a digest of the paths and file contents before testing.

## Coverage

| Status | Cases | Meaning |
| --- | ---: | --- |
| Pass | 2,538 | 2,270 decisions and 268 expected errors matched. |
| Mismatch | 0 | Blood returned a different decision. Any mismatch fails CI. |
| Rejected | 0 | All pinned operations completed. |
| Outside the adapter | 0 | CI fails if any case is skipped. |
| Total | 2,538 | All cases in the pinned v1 directory. |

These results use the native CLI. The two RS256 signing cases exercise
the optional OpenSSL layer. The core library requires an explicit signing
service for those operations. RSA signing is unavailable in the playground.

These numbers measure specific test cases. They do not imply full Rego
support. The runner passes every original query directly to the CLI with
`--query-results`. Each module goes into its own file unchanged. A case
without modules gets an empty package. The runner compares all bindings
from every row, preserving duplicate matches and ignoring row order. Ground
success has one empty binding object. No solutions means an empty array.
Missing input uses the CLI's
`--no-input` option so it remains distinct from explicit JSON null.
For base data, a missing or null map selects an empty store, matching
[OPA’s test runner](https://github.com/open-policy-agent/opa/blob/7c0ba9de299900febb624e46c8255fdf97847b12/v1/topdown/exported_test.go#L160-L164).
When a case supplies a nonempty data map, the adapter enables
`--merge-base-data` so package and base documents can share roots.
The example CLI supplies one wall-clock timestamp and a fresh random seed
per evaluation. Randomized comparisons check integer ranges, UUID structure
and the consistency of repeated calls in comprehensions and overrides.
Separate CLI processes also check that a new query gets a fresh UUID.

The adapter passes `--test-sleep` for the same test helper registered in
[OPA's topdown test runner](https://github.com/open-policy-agent/opa/blob/7c0ba9de299900febb624e46c8255fdf97847b12/v1/topdown/topdown_test.go#L35-L50).
The Blood CLI waits for the requested duration, then replays the pure query
with its original timestamp, random seed and inputs. It allows at most 16
positive waits totaling at most 100 ms per query. The CLI checks for actual
elapsed time, default refusal and both bounds run separately from the
OPA decision count.

Cases marked `strict_error` run with `--strict-builtin-errors`, including
cases that should succeed through short-circuiting. For expected errors
the CLI must exit with status 1 and produce a structured evaluation
diagnostic. The runner checks every supplied error code and message
substring, including any requested filename and line. Only the temporary
directory prefix is stripped. A generic rejection cannot pass. A successful
decision in place of an error or a mismatched diagnostic fails the run.

The adapter passes `input_term` text to Blood unchanged, preserving number
spelling. For the 11 terms that contain sets or trailing commas it uses
`--input-term`. Blood parses these as data and retains the distinction
between arrays and sets during lookup.

Each case runs in its own CLI process. The runners compare JSON numbers by exact decimal value, so
`3.0` equals `3` and `true` differs from `1`. No comparison rounds a number
through a binary float. Array order matters. When a case requests
`sort_bindings`, only the top-level binding array is compared without order.
Each CI run saves the per-case status and diagnostic in the
`opa-conformance` artifact. IDs in [passing.txt](passing.txt) are relative
YAML paths followed by a one-based case number.

## Known JSON Patch differences

The pinned fixture suite does not cover every sequence of edits. For
example, start with `["a","b","c"]`, remove index 0 and test index 0.
Blood tests the updated value `"b"`. In an independent check OPA 1.23.0
tested `"a"` and returned `["a","c"]` when that test succeeded. The Blood
regression test in [patch_tests.blood](../pkg/rego/patch_tests.blood)
requires sequential edits. Removing the root yields undefined in Blood
or a diagnostic in strict mode. The pinned OPA CLI panicked when tested
with this operation.

## Run locally

Use Blood 0.0.30, OPA 1.23.0, Python 3.10+ with venv, OpenSSL 3 or 4 with development headers, and Git. From the repository root run

```sh
work=$(mktemp -d)
blood build eval.main --release -o "$work/eval"
python3 conformance/test_decisions.py
python3 tools/generate_signatures.py --check
python3 conformance/compiler.py "$work/eval"
python3 conformance/unification.py "$work/eval"
python3 conformance/compare.py "$work/eval"
python3 conformance/typed_values.py "$work/eval"
python3 conformance/nested_sets.py "$work/eval"
python3 conformance/queries.py "$work/eval"

git clone --depth 1 --filter=blob:none --sparse --branch v1.23.0 \
  https://github.com/open-policy-agent/opa.git "$work/opa"
git -C "$work/opa" sparse-checkout set v1/test/cases/testdata/v1
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install PyYAML==6.0.3
"$work/venv/bin/python" conformance/upstream.py "$work/eval" "$work/opa" \
  --report "$work/report.json"
```

## Extend coverage

For behavior outside the pinned suite, add a comparison against OPA and a
focused Blood test. Rebuild the CLI and rerun all four suites. A new pass prompts review.
After checking the report, repeat the last command with `--record` and commit
the additional IDs with the implementation. Update the coverage counts here
and in the site reference.

The runner fails on lost passes, wrong answers, crashes and timeouts.
`--record` cannot remove a required case or accept a wrong answer. When
updating OPA, review the upstream test changes before changing the pinned
commit, digest and baseline.
