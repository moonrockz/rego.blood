import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { helperIndex, link } from "../link.mjs";
import { generatedOnly } from "./generated.mjs";

const engine = readFileSync("target/engine.wasm");
const read = name => readFileSync(name, "utf8");

function compare(files, entrypoints, inputs) {
  const settings = { modules: files.map(read), entrypoints, hosts: {}, budget: 100000 };
  const direct = generatedOnly(settings);
  const plan = sdk.loadPolicySync(link(engine, compile(settings), 2 << 20));
  // Native OPA implements built-ins that its Wasm SDK sends to the host.
  // Wrap each decision so undefined remains distinct from false and null.
  const query = "[" + entrypoints.map(key => "[v | v := data." + key.replaceAll("/", ".") + "]").join(",") + "]";
  for (const input of inputs) {
    const reference = JSON.parse(execFileSync("opa", ["eval", "--stdin-input", "--format=raw",
      ...files.flatMap(path => ["-d", path]), query], { input: JSON.stringify(input) }));
    for (const [i, key] of entrypoints.entries()) {
      const value = direct.evaluate(input, key);
      assert.deepEqual(value, plan.evaluate(input, key), key + " versus plan");
      assert.deepEqual(value, reference[i].map(result => ({ result })), key + " versus OPA");
    }
  }
}

test("generated built-in calls use typed operands, including walk and four-argument calls", () => {
  const paths = ["math", "text", "encoding", "pattern", "objects", "series", "patch",
    "structured", "paths", "clock", "missing"].map(name => "tools/" + name);
  compare(["tests/builtins.rego"], paths, [
    { name: "A 123", path: "api.ship", items: [1, { k: 2 }] },
    { name: "B 12 C 34", path: "cli", items: [] }, {},
  ]);
});

test("access, release and GraphQL decisions run without a plan retry", () => {
  const files = ["access", "release", "graphql"].map(name => "../examples/" + name + ".rego");
  const paths = ["access/allow", "access/preview", "access/audit", "gateway/allow",
    "release/allow", "release/labels", "release/distinct", "release/by_name", "release/values", "release/matched"];
  const base = { ...JSON.parse(read("../examples/access.json")), ...JSON.parse(read("../examples/graphql.json")),
    ready: true, sizes: ["12", "2MiB"], resources: { dev: "128", qa: "1MiB" }, pair: [1, { id: 1 }] };
  compare(files, paths, [base, { ...base, blocked: true, ip: "203.0.113.1", query: "mutation { publish(name: \"x\") }" },
    { ...base, admin: true, blocked: true, sizes: ["4MiB"], pair: [1, { id: 2 }] }]);
});

test("short-circuiting skips unreachable callbacks and interpolation preserves undefined", () => {
  const src = `package flags
import future.keywords.and
import future.keywords.or
default ok := false
ok if input.admin or input.enabled and not test.denied(input.user)
label := $"name {input.name}, missing {input.missing}, roles {{2, 1}}"
runtime := opa.runtime()
`;
  const calls = [];
  const policy = generatedOnly({ modules: [src], entrypoints: ["flags/ok", "flags/label", "flags/runtime"],
    hosts: { "test.denied": 1 }, budget: 1000 },
    { "test.denied": name => { calls.push(name); return name === "guest"; } });
  for (const [doc, value] of [[{ admin: true, user: "skip" }, true], [{ enabled: false, user: "skip" }, false],
    [{ enabled: true, user: "guest" }, false], [{ enabled: true, user: "dev" }, true]]) {
    assert.deepEqual(policy.evaluate(doc, "flags/ok"), [{ result: value }]);
  }
  assert.deepEqual(calls, ["guest", "dev"]);
  assert.deepEqual(policy.evaluate({ name: "Ada" }, "flags/label"),
    [{ result: "name Ada, missing <undefined>, roles {1, 2}" }]);
  assert.deepEqual(policy.evaluate({}, "flags/runtime"), [{ result: {} }]);
});

test("every registered signature emits a valid function in one Wasm module", () => {
  // Follow the library's arity table, including grouped match arms. This
  // checks lowering and linking only. Real decisions are tested above.
  const registry = read("../pkg/rego/builtins.blood").split("fn builtin_arity(")[1].split("_ => .None")[0];
  const signatures = new Map();
  for (const [, group, n] of registry.matchAll(/((?:"[\w.]+"[\s|]*)+)=> \.Some\((\d+)\)/g)) {
    for (const [, name] of group.matchAll(/"([\w.]+)"/g)) signatures.set(name, Number(n));
  }
  assert.equal(signatures.size, [...registry.matchAll(/"[\w.]+"/g)].length);
  assert.ok(signatures.size > 0);
  const rules = [...signatures].map(([name, n], i) => {
    if (name === "walk") return "p" + i + " := [r | walk(input, r)]";
    const args = Array.from({ length: n }, (_, j) => "input.a" + j).join(", ");
    return "p" + i + " := " + name + "(" + args + ")";
  });
  const entrypoints = rules.map((_, i) => "allcalls/p" + i);
  const hosts = { "http.send": 1, "net.lookup_ip_addr": 1, "time.now_ns": 0, "rand.intn": 2, "uuid.rfc4122": 1 };
  const code = new Map();
  const plan = compile({ modules: ["package allcalls\n" + rules.join("\n")], entrypoints, hosts, budget: 100000 },
    helperIndex(engine), code);
  for (const [i, name] of [...signatures.keys()].entries()) assert.ok(code.has(i), name);
  assert.ok(WebAssembly.validate(link(engine, plan, 2 << 20, code)));
});
