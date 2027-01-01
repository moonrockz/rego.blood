"""Exercise Rego types before JSON export can hide a change of representation."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare import compare


# Each expression should wrap the original set in a different way. Checking
# both positive and negative decisions catches denied users becoming allowed.
GATES = {
    "direct": '{"blocked": blocked}',
    "merge_left": 'object.union({"blocked": blocked}, {})',
    "merge_right": 'object.union({}, {"blocked": blocked})',
    "merge_many": 'object.union_n([{}, {"blocked": blocked}, {"other": 1}])',
    "concat": 'array.concat([], [{"blocked": blocked}])[0]',
    "slice": 'array.slice([null, {"blocked": blocked}], 1, 9)[0]',
    "reverse": 'array.reverse([null, {"blocked": blocked}])[0]',
    "flatten": 'array.flatten([[{"blocked": blocked}]])[0]',
}

# Observe types, lookups and equality inside Rego. In JSON, {1} and [1]
# both look like [1], and keys 1 and "1" both look like "1".
TRANSFORMS = {
    "concat_left": "array.concat([item], [null])[0]",
    "concat_right": "array.concat([null], [item])[1]",
    "reverse": "array.reverse([item, null])[1]",
    "slice": "array.slice([item, null], -2, 1)[0]",
    "flatten": "array.flatten([[item]])[0]",
    "union_left": 'object.union({"k": item}, {"extra": 1}).k',
    "union_right": 'object.union({"extra": 1}, {"k": item}).k',
    "union_n": 'object.union_n([{"k": null}, {"k": item}, {}]).k',
    "filter": 'object.filter({"k": item}, ["k"]).k',
    "remove": 'object.remove({"k": item}, ["other"]).k',
    "get": 'object.get({"k": item}, "k", null)',
    "fallback": 'object.get({}, "k", item)',
}

PROBES = {
    "set": ('{x | some x in input.ids}', '[type_name(v), v == item, v != [1, 2], v[2]]'),
    "empty_set": ('set()', '[is_set(v), is_array(v), v == []]'),
    "array": ('[1, 2]', '[is_array(v), v == item, v != {1, 2}, v[0]]'),
    "nested": ('{"roles": [{1}, [1]]}', '[v == item, is_set(v.roles[0]), is_array(v.roles[1])]'),
    "keys": ('{1: {2}, false: "flag"}',
             '[sort(object.keys(v)), is_set(v[1]), v[false], object.get(v, "1", null)]'),
}

EXPRESSIONS = {
    "flatten_one_level": 'type_name(array.flatten([{1, 2}, [[3]]])[0])',
    "flatten_empty_set": 'count(array.flatten([set(), [], [1]]))',
    "slice_empty": 'array.slice([{1}, [1]], 2, 1)',
    "recursive": 'object.union({"a": {1: {2}}}, {"a": {2: [2]}}).a == {1: {2}, 2: [2]}',
    "replace_set": 'type_name(object.union({"k": {1}}, {"k": [1]}).k)',
    "replace_array": 'type_name(object.union({"k": [1]}, {"k": {1}}).k)',
    "numeric_alias": 'object.union({}, {1: "one"})["1"]',
    "bool_alias": 'object.union_n([{true: "yes"}])["true"]',
    "filter_keys": 'is_set(object.filter({1: {1}, 2: [2]}, {1: true})[1])',
    "filter_alias": 'object.filter({"1": [1]}, {1: true})',
    "remove_keys": 'object.remove({1: {1}}, {1: true})',
    "use_default": 'type_name(object.get({1: [1]}, 2, {1}))',
    "ignore_default": 'type_name(object.get({1: [1]}, 1, {1}))',
    "path_default": 'type_name(object.get({"a": [1]}, ["a", 3], {1}))',
    "invalid_array": 'array.concat([], object.union({}, {"k": {1}}).k)',
    "invalid_union_n": 'object.union_n(object.union({}, {"k": {{"x": 1}}}).k)',
    "minimum": 'type_name(min([{1}, [1]]))',
    "maximum": 'type_name(max([[1], {1}]))',
    "union": 'count({{1}} | {[1]})',
    "intersection": 'count({{1}} & {[1]})',
    "difference": 'count({{1}} - {[1]})',
    "many_union": 'count(union({{{1}}, {[1]}}))',
    "many_intersection": 'count(intersection({{{1}}, {[1]}}))',
    "member": '{"k": {1}} in input.items',
    "subset": 'object.subset([{1}], [[1]])',
}


def cases():
    for name, config in GATES.items():
        for user in ["bob", "alice"]:
            yield f"gate/{name}/{user}", f"""default result := false
blocked := {{"bob"}}
result if {{
    config := {config}
    not config.blocked[input.user]
}}""", {"user": user}
    for user in ["bob", "alice"]:
        yield f"gate/dynamic/{user}", """default result := false
teams[k].blocked contains "bob" if k := "ops"
result if {
    config := object.union({}, teams)
    not config.ops.blocked[input.user]
}""", {"user": user}
    yield "tree/sorted_rows", """teams[k].tags := {1} if k := "qa"
teams[k].tags := [1] if k := "dev"
copy := object.union({}, teams)
result := [is_set(copy.qa.tags), is_array(copy.dev.tags), is_set(object.get(teams, ["qa", "tags"], []))]""", {}
    yield "tree/set_leaf", """teams.ops.blocked contains "bob"
result := type_name(object.get(teams, ["ops", "blocked"], []))""", {}
    for name, transform in TRANSFORMS.items():
        for kind, (item, probe) in PROBES.items():
            yield f"{name}/{kind}", f"item := {item}\nv := {transform}\nresult := {probe}", {"ids": [2, 1, 2]}
    for name, expression in EXPRESSIONS.items():
        yield name, "result := " + expression, {"items": [{"k": [1]}]}


def main(binary, root):
    policy = root / "typed.rego"
    path = root / "input.json"
    failures = []
    count = 0
    for name, body, request in cases():
        policy.write_text("package typed\n" + body + "\n")
        path.write_text(json.dumps(request))
        count += 1
        try:
            compare(binary, policy, "data.typed.result", path)
        except (AssertionError, subprocess.CalledProcessError) as error:
            failures.append(f"{name}: {error}\n{body}")
    if failures:
        raise SystemExit("\n".join(failures + [f"{len(failures)} of {count} typed decisions differed"]))
    print(f"{count} typed decisions matched OPA")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
