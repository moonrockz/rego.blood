import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { helperIndex, link } from "../link.mjs";

const bytes = name => readFileSync("target/" + name + ".wasm");
const engine = bytes("engine");
const source = readFileSync("tests/collections.rego", "utf8");
const reference = sdk.loadPolicySync(bytes("collections-opa"));
const entrypoints = Object.keys(reference.entrypoints).sort((a, b) => reference.entrypoints[a] - reference.entrypoints[b]);
const config = { modules: [source], entrypoints, hosts: {}, budget: 100000 };

// Give the plan evaluator a nonexistent rule at each entrypoint. A retry
// now throws, so a match proves the generated function finished the job.
function generatedOnly(settings) {
  const code = new Map();
  const plan = compile(settings, helperIndex(engine), code);
  for (const [id, path] of settings.entrypoints.entries()) {
    assert.ok(code.has(id), path + " did not compile");
    const name = "@" + path.replaceAll("/", ".");
    const offset = plan.lastIndexOf(name);
    assert.ok(offset > 5);
    assert.equal(plan[offset - 5], 2); // Qualified
    plan[offset + 1] = 0x21;
  }
  return sdk.loadPolicySync(link(engine, plan, 2 << 20, code));
}

const rows = [
  { name: "a", active: true, roles: ["guest", "ops", "ops"] },
  { name: "b", active: false, roles: [] },
  { name: "c", active: true, roles: ["admin"] },
];
const data = { allowed: ["admin", "ops"] };
const base = { rows, items: [2, 1, 1, 0], limits: { east: 1, west: 2 }, value: false, key: "k" };

// OPA dumps sets in hash order. Normalize only known set positions and
// the array projected from an unordered set, preserving multiplicity.
function normalize(path, rows) {
  const order = (a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b));
  for (const { result } of rows) {
    if (["collections/unique", "collections/active", "collections/filtered"].includes(path)) result.sort(order);
    if (path === "collections/built") result[2].sort(order);
    if (path === "collections/report") result.roles.forEach(items => items.sort(order));
  }
  return rows;
}

test("generated loops and collection projections agree with the plan and OPA", () => {
  const direct = generatedOnly(config);
  const plan = sdk.loadPolicySync(link(engine, compile(config), 2 << 20));
  for (const policy of [direct, plan, reference]) policy.setData(data);
  for (const input of [
    base, {}, { ...base, extra: ["a", "d", "d"] }, { ...base, items: [], rows: [], limits: {} },
    { ...base, items: [1, 2], rows: rows.slice(1), limits: { a: -1 }, value: null, key: 2 },
    { ...base, items: [3, 3], rows: [rows[0], rows[2]], limits: null, value: [1, 2] },
    { ...base, items: [-4, 0, 2.5], rows: [rows[1]], limits: [1, 2], key: [1] },
    { ...base, items: [null, false, true, "x", 3], rows: [{}, ...rows], value: { nested: 1 } },
    { ...base, items: [{ x: 1 }, { x: 1 }, [1]], rows: [rows[1], rows[0]], key: false },
  ]) {
    for (const path of entrypoints) {
      // Multiple distinct values are an error, tested separately below.
      if (path === "collections/single" && new Set(input.items?.map(v => JSON.stringify(v))).size > 1) continue;
      const actual = direct.evaluate(input, path);
      const message = path + " " + JSON.stringify(input);
      assert.deepEqual(actual, plan.evaluate(input, path), "plan " + message);
      assert.deepEqual(normalize(path, actual), normalize(path, reference.evaluate(input, path)), "OPA " + message);
    }
  }
});

test("conflicting heads, object keys and exhausted budgets preserve errors and recovery", () => {
  const policy = sdk.loadPolicySync(bytes("collections"));
  assert.throws(() => policy.evaluate({ items: [1, 2] }, "collections/single"), /conflict/);
  assert.deepEqual(policy.evaluate({ items: [false, false] }, "collections/single"), [{ result: false }]);
  const conflict = [{ name: "a", active: true }, { name: "a", active: false }];
  assert.throws(() => policy.evaluate({ rows: conflict }, "collections/by_name"), /conflict/);
  assert.throws(() => policy.evaluate({ rows, extra: ["b"] }, "collections/by_name"), /conflict/);
  assert.deepEqual(policy.evaluate({ rows: [] }, "collections/by_name"), [{ result: {} }]);
  const code = new Map();
  const settings = { ...config, entrypoints: ["collections/even"], budget: 60 };
  const plan = compile(settings, helperIndex(engine), code);
  assert.ok(code.has(0));
  for (const p of [sdk.loadPolicySync(link(engine, plan, 2 << 20, code)),
                   sdk.loadPolicySync(link(engine, compile(settings), 2 << 20))]) {
    assert.throws(() => p.evaluate({ items: Array(40).fill(2) }), /step budget/);
    assert.deepEqual(p.evaluate({ items: [1, 2] }), [{ result: [4] }]);
  }
});

test("gate, reviews and workload finish in generated Wasm and match native OPA", () => {
  const files = ["gate", "reviews", "workload"].map(name => "../examples/" + name + ".rego");
  const docs = name => JSON.parse(readFileSync("../examples/" + name + ".json"));
  const paths = ["host/gate/allow", "kb/review/deny", "kb/review/valid", "workload/allow", "workload/missing"];
  const direct = generatedOnly({ ...config, modules: files.map(path => readFileSync(path, "utf8")), entrypoints: paths });
  direct.setData(docs("permissions"));
  const input = { ...docs("request"), ...docs("documents"), ...docs("workload") };
  // OPA's Wasm SDK delegates uri.parse to the host. Use native OPA for all five.
  for (const doc of [input, { ...input, roles: ["reader"], documents: [], labels: {}, containers: [{ cpu: "2" }] },
                     { ...input, disabled: true, containers: [{ cpu: "0" }] }]) {
    const result = JSON.parse(execFileSync("opa", ["eval", "--stdin-input", "--format=raw",
      ...[...files, "../examples/permissions.json"].flatMap(path => ["-d", path]),
      "[" + paths.map(p => "data." + p.replaceAll("/", ".")).join(",") + "]"], { input: JSON.stringify(doc) }));
    for (const [i, path] of paths.entries()) assert.deepEqual(direct.evaluate(doc, path), [{ result: result[i] }], path);
  }
});

test("long scans reuse temporary value handles across the integer tag boundary", () => {
  const policy = generatedOnly({
    ...config, budget: 500000, entrypoints: ["scan/found"],
    modules: ['package scan\ndefault found := false\nfound if { some s in input; s == "last" }\n'],
  });
  // More string values than untagged slots. A leaked slot would force a
  // retry or be misread as a small integer before we reached the last row.
  const items = Array(65537).fill("x");
  items.push("last");
  assert.deepEqual(policy.evaluate(items), [{ result: true }]);
  assert.deepEqual(policy.evaluate(["other"]), [{ result: false }]);
});

test("sets and aggregates include static and input-dependent step charges", () => {
  for (const [expr, minimum] of [['{"x"}', 6], ["set()", 4], ["sum(input)", 7]]) {
    for (const budget of [minimum - 1, minimum]) {
      const settings = { ...config, modules: ["package b\nresult := " + expr], entrypoints: ["b/result"], budget };
      const code = new Map();
      const plan = compile(settings, helperIndex(engine), code);
      assert.ok(code.has(0));
      for (const p of [sdk.loadPolicySync(link(engine, plan, 2 << 20, code)),
                       sdk.loadPolicySync(link(engine, compile(settings), 2 << 20))]) {
        if (budget === minimum) assert.equal(p.evaluate([1, 2, 3]).length, 1, expr);
        else assert.throws(() => p.evaluate([1, 2, 3]), /step budget/, expr);
      }
    }
  }
});
