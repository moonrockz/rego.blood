"""Check compile failures against opa check and accepted decisions against opa eval."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare import compare


TYPE_ERRORS = [
    'not startswith(1, "a")',
    'false; startswith(1, "a")',
    'n := 1; alias := n; not startswith(alias, "a")',
    'endswith(lower("abc"), false)',
    'count(1)',
    'v := {"id":1}; not startswith(v.id, "a")',
    'v := [1, "a"]; not startswith(v[0], "a")',
    'v := {"nested":{"value":false}}; alias := v; lower(alias.nested.value)',
    'not {"id":1}.missing',
    'a := [1]; a[4]',
    '1 + "a"',
    'true * 2',
    '1 == "a"',
    'x = 1; x = "a"',
    'not 1 == "a"',
    'x := 1; x.key',
    '[1]["a"]',
    'array.concat([1], 2)',
    'array.slice([], "bad", 1)',
    'object.union({}, [])',
    'object.get([], "a", 1)',
    'sum([1, "a"])',
    'sum({"a"})',
    'concat(",", [1, 2])',
    'some x in [1]; startswith(x, "a")',
    'every x in count(1) { x > 0 }',
    'a := [lower(x) | some x in [1]]',
    'regex.match(false, input.name)',
    'is_string(count(1))',
    'count("abc", n); lower(n)',
    'json.match_schema(1, {})',
    'time.add_date([0, "UTC"], 0, 0, 1)',
    'startswith(1, "a") with input as {}',
]

UNSAFE = [
    'not missing',
    'not input.rows[i]',
    'not input.rows[_]',
    'not x = 1',
    'not startswith(x, "a")',
    'x = y',
    'x = y; y = x',
    'some x; x == 1',
    'false; x > 0',
    'xs := [x | true]',
    'xs := [x | some x in input.rows]; x > 0',
    'every x in input.rows { x > 0 }; x > 0',
    'input.rows[k] == missing',
]

DECLARATIONS = [
    'some x; true',
    'some x; some x; input[x]',
    'some x; x := 1',
    'some x; some x in input.rows',
    'x > 0; x := input.n',
    'x = y; y := 2',
    'not x = 1; x := 1',
    'not x == 1; some x in input.rows',
    'x := x',
    'x := 1; x := 2',
    'x := 1; [x, y] := input.rows',
    '[x, x] := [1, 2]',
    'x := 1; some x, y in input.rows',
    'every x in input.rows { true }',
]

ACCEPTED = [
    'result if { x > 0; x = input.n }',
    'result if { x > 9; x = input.n }',
    'result := x if { x = y; y = z; z = input.n }',
    'result := y if { x = y; x = 1 }',
    'result := x if { x := y; x = 1; y = 1 }',
    'result := x if { x := y; x = 1; y = 2 }',
    'result := [x, ys] if { x := 1; ys := [x | x := x + 1] }',
    'result := n if { n := x + 1; x = input.n }',
    'result if { not startswith(x, "b"); x = input.name }',
    'result if { not input.rows[i]; i = 8 }',
    'result if { not x = 1; x = input.n }',
    'result if { some x; x > 0; x = input.n }',
    'result if { x > 1; count(input.rows, x) }',
    'result := [x | x > 0; x = input.rows[_]]',
    'result := [input.rows[i] | some i; i > 0]',
    'result := input.rows[k] if { k == 1 }',
    'result := [x, y] if { [x, y] := input.rows }',
    'result if { [x, x] = [2, 2] }',
    'result if { every _, x in input.rows { x > 0 } }',
    'result if { every x in [1] { startswith(x, "a") } }',
    'result if { x := 1; every x in input.rows { x > 0 }; x == 1 }',
    'result := [x, ys] if { x := 1; ys := [x | some x in input.rows] }',
    'result if { n := input.n; not startswith(n, "a") }',
    'result := startswith(input.n, "a")',
    'result := 1 != "a"',
    'result := true > 1',
    'result := sum([])',
    'result := time.add_date(input.stamp, 0, 0, 1)',
    'result := lower(value)\nvalue := input.name',
    'result := f(input.name)\nf(x) := startswith(x, "a")',
    'result := is_string(value)\nvalue := 1 if input.flag else := "a"',
]


def rejected():
    for code, bodies in [("rego_type_error", TYPE_ERRORS), ("rego_unsafe_var_error", UNSAFE),
                         ("rego_compile_error", DECLARATIONS)]:
        for body in bodies:
            yield code, "result if {\n    " + body + "\n}"
    for source in [
        'result := startswith(n, "x")\nn := 1',
        'result := f(1)\nf(x) := startswith(x, "x")',
        'result := lower(f(input))\nf(x) := count(x)',
        'result := true\nunused := count(1)',
    ]:
        yield "rego_type_error", source


def check_rejection(binary, policy, code):
    opa = subprocess.run(["opa", "check", "--format=json", policy], text=True, capture_output=True, timeout=5)
    errors = json.loads(opa.stderr or opa.stdout or "{}").get("errors", [])
    rows = {e["location"]["row"] for e in errors if e["code"] == code}
    if not opa.returncode or not rows:
        raise AssertionError(f"expected {code} from OPA, got {errors}")
    blood = subprocess.run([binary, policy, "data.checks.result", "--no-input"],
                           text=True, capture_output=True, timeout=5)
    if blood.returncode != 1 or blood.stdout or not any(
        blood.stderr.startswith(f"Error.Invalid {{ line: {row}, message: {code}:") for row in rows
    ):
        raise AssertionError(f"expected {code} on {sorted(rows)}, got {blood.stderr or blood.stdout}")


def main(binary, root):
    policy = root / "check.rego"
    path = root / "input.json"
    path.write_text(json.dumps(dict(n=2, rows=[1, 2], name="alice", stamp=[0, "UTC"])))
    failures = []
    invalid = list(rejected())
    for code, source in invalid + [(None, body) for body in ACCEPTED]:
        policy.write_text("package checks\n" + source + "\n")
        try:
            if code:
                check_rejection(binary, policy, code)
            else:
                compare(binary, policy, "data.checks.result", path)
        except (AssertionError, subprocess.CalledProcessError) as error:
            failures.append(f"{source}\n{error}")
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"{len(invalid)} compiler rejections and {len(ACCEPTED)} decisions matched OPA")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
