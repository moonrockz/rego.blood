"""Run OPA's pinned v1 decision cases through the public Blood CLI."""

import argparse
from collections import Counter
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

import yaml

from decisions import EVAL_ERROR, UNDEFINED, canonical, decode, matches_error

REVISION = "7c0ba9de299900febb624e46c8255fdf97847b12"
BASELINE = Path(__file__).with_name("passing.txt")
QUERY = re.compile(r"(data(?:\.\w+)*)\s*=\s*(\w+)")
# Capture variables from the query itself, independently of expected rows.
INDEX_QUERY = re.compile(r"data(?:\.\w+)+\[(\w+)\](?:\.\w+)*\s*=\s*(\w+)")
GROUND_CALL = re.compile(r"data(?:\.\w+)+\(([^()]*)\)")
ASSIGNMENT = re.compile(r"([a-zA-Z_]\w*)\s*=\s*[^=;][^;]*")
FUNCTION_QUERY = re.compile(r"(data(?:\.\w+)+\([^;]*\))\s*=\s*(\w+)")
OUTPUT_CALL = re.compile(r"[\w.]+\(.*?,\s*([a-zA-Z_]\w*)\)")


class Loader(yaml.SafeLoader):
    """Keep timestamps and YAML 1.1 words such as 'on' as JSON strings."""


Loader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in rules if not tag.endswith((":timestamp", ":bool"))]
    for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(true|false)$"), list("tf"))
Loader.add_constructor("tag:yaml.org,2002:float", lambda loader, node: Decimal(node.value))


def inventory(checkout):
    source = checkout / "v1/test/cases/testdata/v1"
    digest = hashlib.sha256()
    cases = {}
    for path in sorted(source.rglob("*.yaml")):
        name = path.relative_to(source).as_posix()
        raw = path.read_bytes()
        digest.update(f"{name}\0".encode() + hashlib.sha256(raw).digest())
        for n, case in enumerate(yaml.load(raw, Loader=Loader)["cases"], 1):
            cases[f"{name}#{n}"] = case
    if digest.hexdigest() != "34297a0fcd16be09ae19cea61c6187c1c675b75f3bb32d65043e121d9643b05b":
        raise SystemExit(f"Expected OPA {REVISION} v1 corpus, got {digest.hexdigest()}")
    return cases


def bindings(query):
    """Return all outputs for the additional query forms we can project."""
    index = INDEX_QUERY.fullmatch(query)
    if index and index[1] not in {"true", "false", "null"} and index[1].isidentifier():
        return [index[1], index[2]]
    call = GROUND_CALL.fullmatch(query)
    if call:
        try:
            json.loads(f"[{call[1]}]")
        except ValueError:
            return None
        return []
    interpolation = re.fullmatch(r'(\w+)\s*=\s*\$".*"', query)
    if interpolation:
        return [interpolation[1]]
    names = []
    for clause in query.split(";"):
        if match := QUERY.fullmatch(clause.strip()):
            name = match[2]
        elif match := ASSIGNMENT.fullmatch(clause.strip()):
            name = match[1]
        else:
            return None
        if not name.isidentifier() or name in {"data", "input", "_", "true", "false", "null"}:
            return None
        names.append(name)
    return sorted(set(names)) if len(names) > 1 else None


def evaluate(binary, root, case):
    error = "want_error" in case or "want_error_code" in case
    if not error and "want_result" not in case:
        return "outside: error contract", ""
    term = False
    if "input_term" in case:
        # Send the original bytes to Blood. Use the literal Rego reader
        # when JSON cannot represent the term (sets and trailing commas).
        try:
            json.loads(case["input_term"])
        except json.JSONDecodeError:
            term = True
    result_set = False
    match = QUERY.fullmatch(case["query"])
    rows = case.get("want_result", [])
    modules = case.get("modules") or ["package conformance\n"]
    module = modules[0]
    if match:
        path, binding = match.groups()
    else:
        # Evaluate simple assignments and relation-style output calls in
        # Blood. A module-free case gets an otherwise empty package.
        query = case["query"]
        projection = ASSIGNMENT.fullmatch(query) or OUTPUT_CALL.fullmatch(query)
        package = re.search(r"(?m)^package\s+([\w.]+)", module)
        call = FUNCTION_QUERY.fullmatch(query)
        if not package or "__conformance_result" in module:
            return "outside: query", ""
        indexed = re.fullmatch(r"(data(?:\.\w+)+\[(.+)\])\s*=\s*(\w+)", query)
        if indexed:
            try:
                json.loads(indexed[2])
            except ValueError:
                indexed = None
        if indexed:
            binding = indexed[3]
            module += f"\n__conformance_result := {indexed[1]}\n"
        elif call:
            binding = call[2]
            module += f"\n__conformance_result := {call[1]}\n"
        elif projection and projection[1] not in {"input", "data"}:
            binding = projection[1]
            module += f"\n__conformance_result := {binding} if {{ {query} }}\n"
        elif (names := bindings(query.strip())) is not None:
            fields = ", ".join(f'"{name}": {name}' for name in names)
            module += f"\n__conformance_result := [{{{fields}}} | {query.strip()}]\n"
            result_set = True
        elif error and not case.get("modules") and ";" not in query:
            binding = "__result"
            module += f"\n__conformance_result := {query}\n"
        else:
            return "outside: query", ""
        path = f"data.{package[1]}.__conformance_result"
    if result_set:
        expected = rows
    elif binding == "input" or binding.isdecimal():
        # A ground equality produces a success row with no variable bindings.
        # Run the equality in Blood, including any nested path dereferences.
        package = re.search(r"(?m)^package\s+([\w.]+)", module)
        if not package or rows not in ([], [{}]) or "__conformance_check" in module:
            return "outside: bindings", ""
        module += f"\n__conformance_check if {{ {case['query']} }}\n"
        path = f"data.{package[1]}.__conformance_check"
        expected = True if rows else UNDEFINED
    else:
        if rows and (len(rows) != 1 or set(rows[0]) != {binding}):
            return "outside: bindings", ""
        expected = rows[0][binding] if rows else UNDEFINED
    policy = root / "test-0.rego"
    policy.write_text(module)
    # Mirror OPA's topdown test runner, which registers test.sleep for
    # all tests. The CLI bounds the wait and reuses one timestamp.
    args = [binary, "--test-sleep"]
    if term:
        args.append("--input-term")
    if case.get("data"):
        args.append("--merge-base-data")
    if case.get("strict_error"):
        args.append("--strict-builtin-errors")
    args.extend([policy, path])
    for key, default in (("input", None), ("data", {})):
        doc = root / f"{key}.json"
        if key == "input" and "input_term" in case:
            doc.write_text(case["input_term"])
            args.append(doc)
            continue
        if key == "input" and key not in case:
            args.append("--no-input")
            continue
        # OPA's optional data map uses an empty store for both null and
        # absent data. Explicit null input remains a real input value.
        value = case.get(key, default)
        if key == "data" and value is None:
            value = {}
        doc.write_text(canonical(value, source=True))
        args.append(doc)
    for index, extra in enumerate(modules[1:], 1):
        path = root / f"test-{index}.rego"
        path.write_text(extra)
        args.append(path)
    result = subprocess.run(args, capture_output=True, text=True, timeout=5)
    if result.returncode == 1 and result.stderr.startswith("Error."):
        return "rejected", result.stderr.strip()
    if result.returncode == 1:
        diagnostic = result.stderr.strip().removeprefix(str(root) + "/")
        if not EVAL_ERROR.match(diagnostic):
            result.check_returncode()
        if not error:
            return "rejected", diagnostic
        code = case.get("want_error_code")
        message = case.get("want_error", "")
        if matches_error(diagnostic, code, message):
            return "pass", diagnostic
        return "mismatch", f"expected {code} / {message!r}, got {diagnostic}"
    result.check_returncode()
    if error:
        return "mismatch", f"expected an error, got {result.stdout.strip()}"
    actual = UNDEFINED if result.stdout.strip() == "undefined" else decode(result.stdout)
    sort = result_set or case.get("sort_bindings", False)
    if canonical(actual, sort) != canonical(expected, sort):
        return "mismatch", f"expected {canonical(expected, sort)}, got {canonical(actual, sort)}"
    return "pass", ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("checkout", type=Path, help=f"OPA checkout at {REVISION}")
    parser.add_argument("--report", type=Path, help="write per-case JSON results")
    parser.add_argument("--record", action="store_true", help="add newly passing IDs to the baseline")
    args = parser.parse_args()
    cases = inventory(args.checkout)
    records = {}
    with tempfile.TemporaryDirectory() as directory:
        for key, case in cases.items():
            status, detail = evaluate(args.binary.resolve(), Path(directory), case)
            expectation = "error" if "want_error_code" in case or "want_error" in case else "decision"
            records[key] = dict(note=case["note"], expectation=expectation, status=status, detail=detail)
    if args.report:
        args.report.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
    print(f"OPA {REVISION} · {len(cases)} cases")
    for status, count in Counter(r["status"] for r in records.values()).most_common():
        print(f"  {status}: {count}")
    passed = {key for key, record in records.items() if record["status"] == "pass"}
    for kind in ("decision", "error"):
        print(f"  {kind} passes: {sum(records[key]['expectation'] == kind for key in passed)}")
    skipped = [key for key, record in records.items() if record["status"].startswith("outside:")]
    if skipped:
        for key in skipped:
            print(f"{key}: {records[key]['status']}")
        raise SystemExit(f"{len(skipped)} upstream cases skipped")
    required = BASELINE.read_text().splitlines()
    if not required or len(required) != len(set(required)):
        raise SystemExit("Empty or duplicate baseline")
    lost = set(required) - passed
    if lost:
        for key in sorted(lost):
            print(f"{key}: {records.get(key, 'missing')}")
        raise SystemExit(f"{len(lost)} upstream regressions")
    mismatches = [key for key, record in records.items() if record["status"] == "mismatch"]
    if mismatches:
        for key in mismatches:
            print(f"{key}: {records[key]}")
        raise SystemExit(f"{len(mismatches)} unexpected decisions")
    if args.record:
        BASELINE.write_text("".join(key + "\n" for key in sorted(passed)))
    elif passed - set(required):
        raise SystemExit("New passes found. Review the report and run with --record.")


if __name__ == "__main__":
    main()
