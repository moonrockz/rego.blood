"""Compare compact and source-located queries with every OPA result row."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from decisions import canonical, decode


MODULE = """package app.auth
allow := input.ok
double(x) := x * 2
inc(x) := x + 1
roles := {"ops", "admin"}
obj := {"tags": roles, "name": "Ada"}
missing := input.missing
deny contains n if { some n in input.nums; n > 1 }
"""

REQUEST = {"ok": False, "nums": [0, 1, 2, 2], "flags": [False, True, None],
           "rows": [{"name": "Ada"}, {"name": "Lin"}], "name": "Ada"}

# These also exercise the default scalar decision interface.
VALUES = [
    'true', 'false', 'null', '0', '1 + 2 * 3', '"query"', '{}', 'set()',
    '1 == 2', '1 = 2', '1 = 1', 'not false', 'not true', 'not input.absent',
    'input', 'input.ok', 'input["ok"]', 'input.nums[2]', 'input.nums[9]',
    'input.flags[2]', 'input.name == "Lin"', 'input.ok == false',
    'data.config.absent', 'input.missing', 'input.missing == false', 'input.nums[0] in {1, 2}',
    'count(input.nums)', 'sum(input.nums) + 10', 'upper(input.name)',
    'startswith(input.name, "B")', '1 / 0', 'data.config.limit + 1',
    'data.app.auth.double(3)', 'data.app.auth.double(input.nums[1]) == 2',
    'data["app"].auth["obj"].name', 'data.app.auth.roles["ops"]',
    'data.app.auth.allow == true', 'not data.app.auth.absent',
    'data.app.auth.missing', 'is_set(data.app.auth.obj.tags)',
    'count(data.app.auth.roles & {"ops"})', 'is_set(data.app.auth.deny)',
    'is_object(data.app.auth)', 'type_name(data.app.auth)', 'object.keys(data)', 'object.keys(data.app)', 'object.keys(data.app.auth.obj)',
    '[data.app.auth.allow, input.flags[2], data.config.limit]',
    '{"allow": data.app.auth.allow, "roles": data.app.auth.roles}',
    '[(n * 2) | some n in input.nums; n > 0]', '{n | some n in input.nums}',
    '{i: row.name | some i, row in input.rows}',
    'every n in input.nums { n >= 0 }', 'every n in input.nums { n > 0 }',
    'data.app.auth.allow with input.ok as true',
    'data.app.auth.allow with data.app.auth.allow as true',
    'data.app.auth.double(2) with data.app.auth.double as data.app.auth.inc',
    'data.app.auth.double(2) with data.app.auth.double as 9',
    'data.config.limit with data.config.limit as 9', '_ := input.name',
    'data.app.auth.allow with data as {}', 'data.config.limit with data as {}',
    'data.app.auth.allow with data.app.auth as {"allow": true}',
    'data.app.auth.double(2) with data.app.auth as {}',
    'data.app.auth.absent with data.app.auth.absent as 3',
    'data.app.auth with data.app.auth.absent as 3',
    'is_set(data.app.auth.roles) with data.app.auth as {"roles": {1}}',
    'input.name with input as {"name": "Max"}', '  input.name # comment',
    'count([x | x := input.nums[_]; x > data.config.limit])',
]

ROWS = [
    'data', 'data.app', 'data.app.auth', 'data.app.auth.absent', 'data.absent',
    'data.app.auth.allow', 'data.config.limit', 'data.app.auth.roles',
    'input.nums[i]', 'input.nums[_]', 'input.flags[i]', 'input.flags[_]',
    'input.nums[i] > 1', 'input.nums[_] == 1', 'input.rows[i].name',
    'some n in input.nums', 'some i, n in input.nums; n > 1',
    'some i; input.nums[i]', 'some x; x = 1; x + 1',
    'x := input.nums[_]; x > 1', 'x := false', 'x := false; x',
    'false; true', 'true false', 'x=1 y=2 x+y', 'x+1; x=1; x+2', 'null; true', 'input.name; input.name == "Ada"',
    'n > 1; n = input.nums[_]; n + 10', 'x = y; y = 2; x',
    'x := 1\n# comment\ny := x + 2\n[x,y]', 'x = input.flags[_]',
    'some i, row in input.rows; name := row.name', 'input.rows[_].name = name',
    'some {"name": name} in input.rows', '[a, b] := [input.name, 2]',
    '{"name": n} = input.rows[_]', 'k = "name"; {k: n} = input.rows[_]',
    'some x in data.app.auth.roles; x != "ops"', 'data.app.auth.roles[r]',
    'x := data.app.auth.roles; is_set(x)', 'roles := 2; is_set(data.app.auth.roles)',
    'data.app.auth.double(4, y)', 'count(input.nums, c)', 'plus(2, 3, n)',
    'eq(x, 1)', 'walk(input.flags)', 'walk(input.rows, [path, v]); is_string(v)',
    'input.name with input.name as "Max"; input.name',
    'x := input.name with input.name as "Max"; x == "Max"',
    'x := [n | some n in input.nums]; count(x)',
    'x := 2; [x | some x in input.nums]', 'some x in [1, 2]; [x, x + 1]',
    'data[k]', 'data.app.auth[k]', 'p = "app"; is_set(data[p].auth.roles)',
    'some k, v in data.app.auth.obj; [k, type_name(v)]',
    'input.nums[i] = input.nums[j]; i < j', 'input.nums[_]; input.rows[_].name',
]

# Compare original spans, not regenerated text. Include Unicode before a
# later statement, multiline literals, nested comments and reordered terms.
LOCATIONS = [
    '  # first\n\t x := "café 🚀";   x  # trailing',
    '  "🧑‍🚀";    "two";  3',
    'x := "e\\u0301";\ty := "é"; [x, y]',
    'a := `line one\nline two`; a',
    '   `raw # ; "quotes"` ; true  ',
    '  $"hello {input.name}"; 4',
    '   $`hello {input.name}`; 4',
    'name := "Ada"; $"{name}: {count(input.rows)}" # end',
    ' # lead\r\n  a := 1\r\n\ta + 2  \r\n',
    '  [1,\n  # inside\n  2] ; 4',
    '\n  [x | some x in input.nums\n   x > 0] # end',
    'some i;   input.nums[i];  input.nums[i]',
    '   x + 1; x = 2; (x + 2)  ',
    'x + 10 # deferred\n  x = input.nums[_]\n  x > 0',
    '   not input.missing  with input as {"name": "Lin"}',
    'every n in input.nums {\n  n >= 0\n}  ; true',
    ' ((1 + 2))   ;  (true)  ',
    'x := 1    y := 2    [x, y]',
    'x := "semi; # text"; x # tail\n ; x',
    '  1.00e+2; 0.25; -5',
    'a := [1,2]; a [0]; a[0]',
    'data.app.auth.obj ["name"]; data.app.auth.obj["name"]',
    'data.config.limit (2); input.nums (3)',
    'x := input.name; x   (42)',
    'x := 1; x  +   1; (x+1)',
]

STRICT = ['false; 1/0', 'true\n1 % 0', '1 / 0 with input as 1', 'n := input.nums[_]\n10 / n']

REJECT = [
    'object.keys(data.app.auth)', 'pkg := data.app.auth; count(pkg)', 'data.no.such.fn(3)',
    'data.app.auth.obj with data.app.auth.obj.name as "Max"',
    'x', 'allow', 'double(2)', 'x = y', 'x := 1; x := 2', 'some x',
    'data.app.auth.double("bad")', 'count(1)', 'data.app.auth.double',
    '1 +', '1;', '1;; 2', 'package other', 'import data.app.auth',
    'true } injected := true', 'input[', 'data.app.auth.allow; x > 1',
]


def command(*args):
    return subprocess.run(args, text=True, capture_output=True, timeout=10)


def compare(binary, module, request, data, extra, query, *, scalar=False, reject=False, strict=False):
    opa = ['opa', 'eval', '-f', 'json', '-d', module, '-d', data]
    blood = [module, query, request or '--no-input', data]
    if request:
        opa.extend(['-i', request])
    if extra:
        opa.extend(['-d', extra])
        blood.append(extra)
    if strict:
        opa.append('--strict-builtin-errors')
        blood.insert(0, '--strict-builtin-errors')
    ref = command(*opa, '--', query)
    actual = command(binary, '--query-results', *blood)
    if strict:
        assert ref.returncode and actual.returncode == 1, (query, ref, actual)
        error = decode(ref.stdout)['errors'][0]
        want = f"query:{error['location']['row']}: {error['code']}: {error['message']}"
        assert actual.stderr.strip() == want, (query, want, actual.stderr)
        return
    if reject:
        assert ref.returncode and decode(ref.stdout).get('errors'), (query, ref)
        assert actual.returncode == 1 and 'Error.Invalid' in actual.stderr, (query, actual)
        return
    assert ref.returncode == 0, (query, ref.stdout, ref.stderr)
    assert actual.returncode == 0, (query, actual.stderr)
    rows = decode(ref.stdout).get('result', [])
    located = command(binary, '--query-metadata', *blood)
    assert located.returncode == 0, (query, located.stderr)
    assert canonical(rows, True) == canonical(decode(located.stdout), True), (
        query, canonical(rows), located.stdout)
    expected = [{'expressions': [e['value'] for e in row['expressions']],
                 'bindings': row.get('bindings', {})}
                for row in rows]
    # Solutions are unordered. Expression order, array order and multiplicity matter.
    assert canonical(expected, True) == canonical(decode(actual.stdout), True), (
        query, canonical(expected), actual.stdout)
    if scalar:
        value = command(binary, *blood)
        assert value.returncode == 0, (query, value.stderr)
        want = canonical(expected[0]['expressions'][0]) if expected else 'undefined'
        got = 'undefined' if value.stdout.strip() == 'undefined' else canonical(decode(value.stdout))
        assert got == want, (query, want, got)


def main(binary, root):
    module = root / 'auth.rego'
    module.write_text(MODULE)
    extra = root / 'other.rego'
    extra.write_text('package other\nlimit := data.app.auth.double(data.config.limit)\n')
    request = root / 'request.json'
    request.write_text(json.dumps(REQUEST))
    data = root / 'data.json'
    data.write_text('{"config":{"limit":1}}')
    for linked in [None, extra]:
        for query in VALUES + ROWS + LOCATIONS:
            compare(binary, module, request, data, linked, query, scalar=query in VALUES)
        for query in STRICT:
            compare(binary, module, request, data, linked, query, strict=True)
        for query in REJECT:
            compare(binary, module, request, data, linked, query, reject=True)
        for query in ['input', 'not input', 'input with input as null']:
            compare(binary, module, None, data, linked, query, scalar=True)
    compare(binary, module, request, data, extra, 'data.other.limit + 1', scalar=True)
    print(f'{2 * (len(VALUES) + len(ROWS) + len(LOCATIONS) + 3) + 1} OPA query result sets in both formats, '
          f'{2 * (len(VALUES) + 3) + 1} scalar decisions, '
          f'{2 * len(STRICT)} strict diagnostics and {2 * len(REJECT)} rejections matched')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        main(sys.argv[1], Path(folder))
