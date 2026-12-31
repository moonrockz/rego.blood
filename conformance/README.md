# OPA Rego v1 conformance

The [Blood and OPA workflow](https://github.com/moonrockz/rego.blood/actions/workflows/ci.yml)
runs two checks against the public example CLI. The Blood library itself needs
neither OPA nor Python.

- [compare.py](compare.py) runs 63 decisions through both the Blood CLI and
  OPA 1.23.0. They cover role permissions, document checks, undefined results,
  iteration, arithmetic and collection operations.
- [upstream.py](upstream.py) checks the original modules and expected results
  from the [OPA v1.23.0 corpus](https://github.com/open-policy-agent/opa/tree/7c0ba9de299900febb624e46c8255fdf97847b12/v1/test/cases/testdata/v1).
  It verifies a digest of the paths and file contents before testing.

## Coverage

| Status | Cases | Meaning |
| --- | ---: | --- |
| Pass | 391 | Blood returned the expected result. |
| Mismatch | 0 | Blood returned a different decision. Any mismatch fails CI. |
| Rejected | 1,576 | Blood reported an error for a case expecting a result. |
| Outside the adapter | 571 | The CLI or test adapter cannot express this case yet. |
| Total | 2,538 | All cases in the pinned v1 directory. |

These numbers measure specific test cases. They do not imply full Rego
support. The adapter currently accepts a single module, a query of the form
`data.package.rule = x` and JSON documents. In order of classification it
excludes 283 error cases, 150 cases without exactly one module, 54 Rego input
terms, 43 policies referencing an absent input and 41 other queries. Missing
input and explicit JSON null have different semantics.

Each eligible case runs in its own CLI process. An empty result set means
undefined. JSON types and array order matter. When a case requests
`sort_bindings`, only the top-level binding array is compared without order.
Each CI run saves the per-case status and diagnostic in the
`opa-conformance` artifact. IDs in [passing.txt](passing.txt) are relative
YAML paths followed by a one-based case number.

## Run locally

Use Blood 0.0.28, OPA 1.23.0, Python 3 with venv and Git. From the repository root run

```sh
work=$(mktemp -d)
blood build eval.main --release -o "$work/eval"
python3 conformance/compare.py "$work/eval"

git clone --depth 1 --filter=blob:none --sparse --branch v1.23.0 \
  https://github.com/open-policy-agent/opa.git "$work/opa"
git -C "$work/opa" sparse-checkout set v1/test/cases/testdata/v1
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install PyYAML==6.0.3
"$work/venv/bin/python" conformance/upstream.py "$work/eval" "$work/opa" \
  --report "$work/report.json"
```

## Extend coverage

Pick a rejection from the report, implement the feature and add a focused
Blood test. Rebuild the CLI and rerun both suites. A new pass prompts review.
After checking the report, repeat the last command with `--record` and commit
the additional IDs with the implementation. Update the coverage counts here
and in the site reference.

The runner fails on lost passes, wrong answers, crashes and timeouts.
`--record` cannot remove a required case or accept a wrong answer. When
updating OPA, review the upstream test changes before changing the pinned
commit, digest and baseline.
