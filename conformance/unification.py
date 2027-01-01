"""Compare structural matching, Rego v1 grammar and syntax trees with pinned OPA."""

from itertools import permutations
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare import compare
from compiler import check_rejection


def equations():
    # Every order and orientation must propagate the same ground value.
    for pairs in permutations([("x", "y"), ("y", "z"), ("z", "input.n")]):
        for mask in range(8):
            left, right = zip(*(pair[::-1] if mask & (1 << i) else pair
                                for i, pair in enumerate(pairs)))
            yield ("result := [x,y,z] if { [" + ",".join(left) +
                   "] = [" + ",".join(right) + "] }")


MATCHES = [
    *equations(),
    'result := [x,y] if { [x,1] = [y,y] }',
    'result := [x,y] if { [[x],y] = [y,[1]] }',
    'result := [x,y] if { [x,y] = [[y],1] }',
    'result := [x,y] if { [x,y] = [{"key":y},1] }',
    'result := [x,y] if { {"a":x,"b":y} = {"b":2,"a":y} }',
    'result := [x,y] if { {1:x,2:y} = {2:1,1:y} }',
    'result := [x,y] if { k:=1; {k:x,2:y} = {2:1,k:y} }',
    'result := [x,y] if { [{"a":x}, y] = [y, {"a":input.n}] }',
    'result := [x,y] if { [x,y] = [y,z]; z = input.n }',
    'result := [x,y] if { [x,1] = [y,y]; y = 2 }',
    'result := [x,y] if { [x,1] = [y,y]; [x,2] = [y,y] }',
    'result := [x,y] if { [x,y] = [y,input.missing] }',
    'result := [x,y] if { [x,y] = [y,input.n] with input.n as 7 }',
    'result := [type_name(x), type_name(y), x == y] if { [x,y] = [y,{2,1}] }',
    'result := [x,y] if { [x,y] = [y,null] }',
    'result := [x,y] if { [x,y] = [y,false] }',
    'result := [x,y] if { [x,y] = [y,_]; y = 2 }',
    'result := [[i,x,y] | [x,y] = [y,input.rows[i]]]',
    'result contains [x,y] if { [x,y] = [y,input.rows[_]] }',
    'result := x if { eq([x,y],[y,1]) }',
    'result := x if { eq(x,input.n); not eq(x,3) }',
    'result := same(2,2)\nsame(x,x) := x',
    'result := same(2,3)\nsame(x,x) := x',
    'result := same([1,2],[1,2])\nsame([x,y],[x,y]) := [x,y]',
    'result := pick({1,2})\npick({2,1}) := 3',
]

GRAMMAR = [
    'import input["x.y"] as a\nresult := [x,a] if { x := a with a as 4 }',
    'result := x if { x := input["x.y"] with input["x.y"] as {1,2} }',
    'result := x if { x := data.base["x.y"] with data.base["x.y"] as 7 }',
    'import future.keywords.not\nresult if {not eq(1,2)}',
    'import future.keywords.or\nresult if {eq(1,1) or false}',
    'import input\nresult := input.n',
    'import input as req\nresult := req.obj.key',
    'import input.obj as cfg\nresult := cfg.key',
    'import input.n\nresult := n',
    'import input["x.y"] as value\nresult := value',
    'import input[`x.y`] as value\nresult := value',
    'import input.obj as cfg\nresult := x if { x := cfg.key with cfg.key as 4 }',
    'import input.n\nresult := n if { n := 4 }',
    'import input.n\nresult := n if { some n; n = 4 }',
    'import input.n\nresult := n if { [n] := [4] }',
    'import input.n\nresult := n if { n = 4 }',
    'import input.n\nresult := [n, [n | some n in input.rows]]',
    'import data as d\nx := 3\nresult := d.checks.x',
    'import data["base"]["x.y"] as value\nresult := value',
    'import data.base as b\nresult := [b["x.y"], data["base"].n]',
    'value := 1\nresult := data["checks"]["value"]',
    'value := {"a.b":1}\nresult := data["checks"].value["a.b"]',
    'result := 1 if { false } { true }',
    'result if false { false } { true }',
    'result if {}',
    'result contains x if { x := 2 } { x := 1 }',
    'result[k] := v if { k := "a"; v := 1 } { k := "b"; v := 2 }',
    'f([x,x]) := x if { false } { true }\nresult := f([2,2])',
    'f([x,x]) := x if { false } { true }\nresult := f([2,3])',
    'result := [plus(2,3),minus(4,1),mul(2,3),div(6,2),rem(7,2)]',
    'result := [and({1,2},{2,3}),or({1,2},{2,3}),minus({1,2},{1})]',
    'result := [or({1,2},{3}) & {2}, and({1,2},{1}) - {1}]',
    'result := n if { plus(input.n,2,n) }',
    'plus(x,y) := x\nresult := plus(3,4)',
    'import future.keywords\nresult if { input.n = 2 or input.n = 3 }',
    'import future.keywords\nresult if { not input.n = 2 and true }',
    'import future.keywords\nresult if { {false} }',
    'import future.keywords\nresult if { {false} or {x:=2; x==2} }',
]

TREES = [
    'result := 1 if {false} {true}',
    'result contains x if {x=1} {x=2}',
    'f([x,x]) := x if false {true}',
    'import input["x.y"] as cfg\nresult := cfg',
    'import future.keywords\nresult if {input.n = 2 or input.n = 3}',
    'import future.keywords\nresult if {true; input.a and input.b or not input.c}',
    'import future.keywords.or\nresult if {not input.a or input.b or input.c}',
    'import future.keywords\nresult if { {false} or {x:=2; x==2} }',
    'import future.keywords.not\nresult if {not {x=1}}',
    'import rego.v2\nresult if {not input.a = 2 with input as {}}',
]

UNSAFE = [
    '[x,y] = [y,x]', '[x,y] = [[y],x]', 'x=y; y=[x]', '{x} = {1}',
    '[x,y] = [1,x+1]', '[x,y] = [y+1,1]', '[x,y] = [1,z]; [y,z] = [x,1]',
    '[x,y] = [1,2,3]', '{"x":x} = {"x":1,"y":2}', 'not [x,1] = [1,1]',
    '[x,y] = [{"k":1},x.k]', '[x,y] = [{"k":1},x["k"]]',
    'k=1; {k:x} = {1:2}', '[x,y] = [1,[i | i=x]]',
]

INVALID = [
    'result := 2 {true}', 'result if {true} {}', 'result if {false} {true} else := 1',
    'result if false else if true {false}', 'result if {false} if {true}',
    'result if {true;}', 'result if false else', 'import input[1] as a\nresult := a',
    'import input as data\nresult := true', 'import input as a\nimport input.n as a\nresult := a',
]


def invalid_syntax(binary, policy):
    opa = subprocess.run(["opa", "check", "--format=json", policy],
                         capture_output=True, text=True, timeout=5)
    errors = json.loads(opa.stderr or opa.stdout or "{}").get("errors", [])
    blood = subprocess.run([binary, policy, "data.checks.result", "--no-input"],
                           capture_output=True, text=True, timeout=5)
    if not opa.returncode or not any(e["code"] in ("rego_parse_error", "rego_compile_error") for e in errors):
        raise AssertionError(f"expected OPA parser rejection, got {errors}")
    if blood.returncode != 1 or blood.stdout or not blood.stderr.startswith("Error.Invalid {"):
        raise AssertionError(f"expected Blood rejection, got {blood.stderr or blood.stdout}")


def main(binary, root):
    policy = root / "policy.rego"
    path = root / "input.json"
    data = root / "data.json"
    path.write_text(json.dumps(dict(n=2, rows=[1, 2], obj={"key": 7}, **{"x.y": 42})))
    data.write_text(json.dumps({"base": {"x.y": 17, "n": 5}}))
    failures = []
    decisions = MATCHES + GRAMMAR + [
        'result := rego.parse_module("example.rego", ' + json.dumps("package gate\n" + source) + ')'
        for source in TREES
    ]
    cases = [("decision", source) for source in decisions]
    cases.extend(("unsafe", "result if { " + body + " }") for body in UNSAFE)
    cases.extend(("syntax", source) for source in INVALID)
    for kind, source in cases:
        policy.write_text("package checks\n" + source + "\n")
        try:
            if kind == "decision":
                compare(binary, policy, "data.checks.result", path, data)
            elif kind == "unsafe":
                check_rejection(binary, policy, "rego_unsafe_var_error")
            else:
                invalid_syntax(binary, policy)
        except (AssertionError, subprocess.CalledProcessError) as error:
            failures.append(f"{source}\n{error}")
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"{len(MATCHES)} unifications, {len(GRAMMAR)} grammar decisions, "
          f"{len(TREES)} syntax trees and {len(UNSAFE) + len(INVALID)} rejections matched OPA")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
