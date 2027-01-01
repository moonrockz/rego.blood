"""Exercise Rego key identity and set operations before the lossy JSON boundary."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare import compare, compare_strict
from compiler import check_rejection


REQUEST = {"rows": [1, 2], "n": 1, "key": "id", "obj": {"id": 3}}
QUERY = "data.checks.result"

# The two members export identically. Check the type of each inside Rego.
GROUPS = [
    'groups := {{{1},[1]}, {{1},{2}}}',
    'groups := {s | some s in [{{1},[1]}, {{1},{2}}]}',
    'groups contains {{1},[1]}\ngroups contains {{1},{2}}',
    'groups := {s | some s in [{{input.n},[input.n]}, {{1},{2}}]}',
    'make(x) := {{x,[1]}, {x,{2}}}\ngroups := make({1})',
    'groups := object.get({"g": {{{1},[1]}, {{1},{2}}}}, "g", set())',
    'groups := union({{{{1},[1]}}, {{{1},{2}}}})',
    'groups := intersection({{{{1},[1]}, {{1},{2}}}})',
]
OBSERVATIONS = [
    'count(groups)',
    'count(union(groups))',
    'count(intersection(groups))',
    'sort([type_name(x) | some x in union(groups)])',
    '[[1] in intersection(groups), {1} in intersection(groups)]',
    'count(union(groups) - intersection(groups))',
    'union(groups) == ({{1}, [1]} | {{2}})',
    'intersection(groups) == ({{1}, [1]} & {{1}, {2}})',
]

KEYS = [
    '1', 'false', 'null', '[1,2]', '{"id":1}', '{1,2}', '{{1},[1]}',
    '[{1},[1]]', '{"tags":{1,2}}', 'input.n', '[input.n]', '{input.n,2}',
]

PATTERNS = [
    'result := x if { {input.obj.id:x} = {input.obj["id"]:3} }',
    'result := x if { {{2,1}:x} = {{1,2}:3} }',
    'result := x if { {{"a":2,"b":1}:x} = {{"b":1,"a":2}:3} }',
    'result := x if { {[k]:x} = {[k]:3}; k=1 }',
    'result := x if { {[x]:x} = {[x]:2} }',
    'result := [x,y] if { {{1}:x,[1]:y} = {[1]:2,{1}:y} }',
    'result := x if { obj := {2:4}; {input.n+1:x} = obj }',
    'result := x if { {lower("ID"):x} = input.obj }',
    'result := x if { {k:x}:=input.obj; k = "id" }',
    'result := x if { {k:x}=input.obj; k = "id" }',
    'result := x if { k:=input.key; {k:x}=input.obj }',
    'result := x if { obj := {{1}:3}; {k:x}=obj; k={1} }',
    'result := x if { obj := {{1}:3}; {[1]:x}=obj }',
    'result := x if { obj := {[1]:3}; {{1}:x}=obj }',
    'result := [x | some k,v in {1:3,2:4}; {k:x}={k:v}]',
    'result := [x | d := {{1:2}, {1:3}}; d[{1:x}]]',
    'result := [x | d := {{1:2}, {1:3}}; k=1; d[{k:x}]]',
    'result := [x | d := {{[1]:2}, {[1]:3}}; d[{[1]:x}]]',
]

TYPED = [
    'default result := set()',
    'default result := {1:{1}}',
    'default groups := {{{1}, [1]}, {{1}}}\nresult := count(union(groups))',
    'default obj := {{1}:3}\nresult := object.get(obj,{1},0)',
    'default result := {{1:2}, {3:4}}',
    'result := [o[1],o["1"],count(o)] if { o:={1:"a","1":"b"} }',
    'result := [type_name(k) | some k in object.keys({{1}:2,[1]:3})]',
    'result := [type_name(k) | some k,v in {{1}:2,[1]:3}]',
    'result := [type_name(k) | some k in object.keys(doc)]\ndoc[k] := type_name(k) if some k in {[1],{1}}',
    'result := [type_name(k) | some k in object.keys(doc)]\ndoc[k].v := type_name(k) if some k in {[1],{1}}',
    'result := [is_set(doc.a[k]) | some k in doc.a]\ndoc[k] contains v if {k="a"; some v in {[1],{1}}}',
    'result := [object.get(o,{1},0), object.get(o,[[1]],0)] if { o:={{1}:2,[1]:3} }',
    'result := [object.get(o,[{1}],0), object.get(o,[[1]],0)] if { o:=object.union({{1}:2},{[1]:3}) }',
    'result := is_set(object.keys(object.filter({{1}:2,[1]:3},{{1}}))[_])',
    'result := is_array(object.keys(object.remove({{1}:2,[1]:3},{{1}}))[_])',
    'result := [type_name(k) | walk({{1}:2,[1]:3},[[k],v]); is_number(v)]',
    'result := [type_name(k.v) | some k in object.keys({{"v":{1}}:2,{"v":[1]}:3})]',
    'result := {{1}:true} != {[1]:true}',
    'result := [count({{{1}:1},{[1]:1}}), object.subset({{1}:1},{[1]:1})]',
    'result := [union(set()), intersection(set()), union({set(),{1}})]',
    'result := is_set(union({{x} | some x in input.rows}))',
    'result := f({{1}}, {[1]})\nf(a,b) := [count(a|b), count(a&b), count(a-b)]',
    'result := x if { x:=union({{1},input.g}) with input.g as {2} }',
    'result := [type_name(x) | some x in union({{{{1}}},{{[1]}}})]',
]

UNSAFE = [
    '{k:x}=input.obj', '{[k]:x}={[1]:2}', 'k:=1; {k:x}:={k:2}',
    'k:="id"; {k:x}:=input.obj', 'k:="id"; {k:x}={"id":3}',
    '{input.key:x}={"id":3}', '{1+1:x}={1+1:3}', '{x}={1}',
]
BAD_TYPES = [
    'union([set()])', 'union({1,2})', 'intersection({{1},[2]})',
    '{1} & [1]', '[1] | {1}', '{{1}:2}[{1}]', '{1:2}["1"]',
]
STRICT = [
    'union(input.rows)', 'intersection(input.rows)', 'union({input.rows,{1}})',
    'intersection({input.n,{1}})', 'input.rows | {1}', '{1} & input.rows',
    'input.rows - {1}', '{1} - input.rows', 'input.n - {1}', '{1} - input.n',
]


def decisions():
    # Force dynamic construction, then inspect both the outer and inner sets.
    for depth in (2, 4, 8, 16, 24, 32, 46):
        nested = "{" * depth + "input.n" + "}" * depth
        yield f"s := {nested}\nresult := [is_set(s), count(s), is_set(s[_])]"
    for group in GROUPS:
        for observation in OBSERVATIONS:
            yield group + "\nresult := " + observation
    for key in KEYS:
        for op in ("=", ":="):
            yield f'result := x if {{ {{{key}:x}} {op} {{{key}:3}} }}'
        yield f'result := x if {{ obj := {{{key}:3}}; {{{key}:x}} = obj }}'
    yield from PATTERNS
    yield from TYPED


def main(binary, root):
    policy = root / "collections.rego"
    path = root / "input.json"
    path.write_text(json.dumps(REQUEST))
    cases = [("decision", source) for source in decisions()]
    cases.extend(("strict", "result := " + expression) for expression in STRICT)
    cases.extend(("rego_unsafe_var_error", "result := x if { " + body + " }") for body in UNSAFE)
    cases.extend(("rego_type_error", "result := " + expression) for expression in BAD_TYPES)
    failures = []
    for kind, source in cases:
        policy.write_text("package checks\n" + source + "\n")
        try:
            if kind.startswith("rego_"):
                check_rejection(binary, policy, kind)
            else:
                compare(binary, policy, QUERY, path)
                if kind == "strict":
                    compare_strict(binary, policy, QUERY, path)
        except (AssertionError, subprocess.CalledProcessError) as exc:
            failures.append(f"{source}\n{exc}")
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"{len(cases) - len(UNSAFE) - len(BAD_TYPES)} decisions, {len(STRICT)} strict diagnostics "
          f"and {len(UNSAFE) + len(BAD_TYPES)} rejections matched OPA")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
