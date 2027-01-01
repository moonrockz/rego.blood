import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { link } from "../link.mjs";
import { generatedOnly } from "./generated.mjs";

const bytes = name => readFileSync("target/" + name + ".wasm");
const engine = bytes("engine");
const settings = (module, entrypoints, hosts = {}, budget = 100000) =>
  ({ modules: [module], entrypoints, hosts, budget });
const interpreted = (config, callbacks = {}) =>
  sdk.loadPolicySync(link(engine, compile(config), 2 << 20), 5, callbacks);

test("independent chains, defaults, functions and lexical with scopes agree with OPA", () => {
  const opa = sdk.loadPolicySync(bytes("dispatch-opa"));
  const config = settings(readFileSync("tests/dispatch.rego", "utf8"), Object.keys(opa.entrypoints));
  const direct = generatedOnly(config);
  const plan = interpreted(config);
  for (const p of [opa, direct, plan]) p.setData({ config: { region: "north" } });
  const base = { name: "Ana", profile: { "team.id": "pilot" }, active: true, recover: true, backup: 3 };
  for (const input of [
    {}, base, { ...base, active: false }, { ...base, first: "pilot" },
    { ...base, other: true, first: false, second: false },
    { ...base, other: true, first: null, second: null },
    { ...base, other: true, first: { a: [1] }, second: { a: [1] } },
    { ...base, active: false, other: true, second: 3, first: 5, absent: "ok" },
  ]) {
    for (const path of config.entrypoints) {
      const value = direct.evaluate(input, path);
      assert.deepEqual(value, plan.evaluate(input, path), path + " versus plan");
      assert.deepEqual(value, opa.evaluate(input, path), path + " versus OPA");
    }
  }
  for (const key of ["dispatch/winner", "dispatch/selected"]) {
    const conflict = { ...base, first: 1, other: true, second: 2 };
    for (const p of [direct, plan, opa]) assert.throws(() => p.evaluate(conflict, key), /conflict/i);
    assert.deepEqual(direct.evaluate({ ...base, first: 1 }, key), [{ result: 1 }]);
  }
});

test("package replacements shadow omitted leaves, including across nested scopes", () => {
  const src = `package demo
x := 1
y := 3
changed := result if result := x with data.demo as {"x": 2}
hidden := result if result := y with data.demo as {"x": 2}
after := [x, changed, y]
`;
  const direct = generatedOnly(settings(src, ["demo/after", "demo/hidden"]));
  assert.deepEqual(direct.evaluate({}, "demo/after"), [{ result: [1, 2, 3] }]);
  assert.deepEqual(direct.evaluate({}, "demo/hidden"), []);
});

test("all callback arities and constant and redirected mocks compile", () => {
  const hosts = { "test.zero": 0, "test.one": 1, "test.two": 2, "test.three": 3, "test.four": 4, "test.redirect": 1 };
  const entries = ["calls", "fallback", "empty", "redirected"].map(name => "host/" + name);
  const calls = [];
  const callbacks = Object.fromEntries(Object.keys(hosts).map(name => [name, (...args) => {
    calls.push(name);
    return args;
  }]));
  const policy = generatedOnly(settings(readFileSync("tests/host.rego", "utf8"), entries, hosts), callbacks);
  assert.deepEqual(policy.evaluate({ x: 1 }, "host/calls"),
    [{ result: [[], [[1, 2]], ["a", 2], [true, null, { x: 1 }], [[], {}, 0, "é"]] }]);
  assert.deepEqual(policy.evaluate({}, "host/fallback"), [{ result: "mock" }]);
  assert.deepEqual(policy.evaluate({}, "host/redirected"), [{ result: ["replacement"] }]);
  assert.deepEqual(calls, Object.keys(hosts));
});

const hostSource = `package external
remote := test.one(input.id)
repeated := [remote, remote]
scoped := [before, inside, remote] if {
    before := remote
    inside := remote with input.id as "inner"
}
scanned := [remote | some n in input.items; n > 0]
unused := test.two(input.missing, test.one("never"))
absent if {
    not remote
    not remote
}
clash := test.one("different")
clash := 1
ordered := [test.one("before"), clash, test.one("after")]
series := [test.one(1), test.one(2), test.one(3)]
`;

test("host calls cache defined and undefined documents and stop on undefined or conflict", () => {
  const paths = ["repeated", "scoped", "scanned", "unused", "absent", "ordered"].map(x => "external/" + x);
  const config = settings(hostSource, paths, { "test.one": 1, "test.two": 2 });
  for (const load of [generatedOnly, interpreted]) {
    const calls = [];
    const policy = load(config, { "test.one": arg => { calls.push(arg); return arg === "absent" ? undefined : arg; },
      "test.two": () => assert.fail("undefined first argument") });
    const input = { id: "outer", items: [1, 2, 3] };
    assert.deepEqual(policy.evaluate(input, "external/repeated"), [{ result: ["outer", "outer"] }]);
    assert.deepEqual(policy.evaluate(input, "external/scoped"), [{ result: ["outer", "inner", "outer"] }]);
    assert.deepEqual(policy.evaluate(input, "external/scanned"), [{ result: ["outer", "outer", "outer"] }]);
    assert.deepEqual(policy.evaluate(input, "external/unused"), []);
    assert.deepEqual(policy.evaluate({ id: "absent" }, "external/absent"), [{ result: true }]);
    assert.throws(() => policy.evaluate(input, "external/ordered"), /conflict/);
    assert.deepEqual(calls, ["outer", "outer", "inner", "outer", "absent", "before", "different"]);
    assert.deepEqual(policy.evaluate(input, "external/repeated"), [{ result: ["outer", "outer"] }]);
  }
});

test("metering never replays a callback or invokes a later operand after exhaustion", () => {
  for (const budget of [5, 6, 7, 8, 9]) {
    const config = settings(hostSource, ["external/series"], { "test.one": 1, "test.two": 2 }, budget);
    for (const load of [generatedOnly, interpreted]) {
      const calls = [];
      const policy = load(config, { "test.one": arg => { calls.push(arg); return arg; } });
      if (budget < 9) assert.throws(() => policy.evaluate({}), /step budget/);
      else assert.deepEqual(policy.evaluate({}), [{ result: [1, 2, 3] }]);
      assert.deepEqual(calls, [1, 2, 3].slice(0, Math.floor((budget - 3) / 2)));
    }
  }
});

test("host traces match the plan across loop, comparison, cache and conflict budget boundaries", () => {
  const module = `package trace
remote := test.one(input.id)
combined := [test.one(0), test.one(2), remote]
overridden := [remote, inside, remote] if inside := remote with input.id as test.one(2)
checked if every n in input.items { test.one(n) }
filtered := [n | some n in input.items; test.one(n) > 1; test.one(n) < 4]
keyed[k] := test.one(v) if { some row in input.values; k := row.k; v := row.v }
`;
  const paths = ["combined", "overridden", "checked", "filtered", "keyed"].map(k => "trace/" + k);
  const input = { id: 4, items: [1, 2, 3], values: [{ k: "x", v: 1 }, { k: "x", v: 2 }, { k: "after", v: 3 }] };
  for (const budget of [1, 5, 10, 12, 13, 14, 16, 20, 26, 27, 30, 35, 40, 50, 60]) {
    const config = settings(module, paths, { "test.one": 1 }, budget);
    const run = load => {
      const calls = [];
      const p = load(config, { "test.one": x => { calls.push(x); return x; } });
      return paths.map(path => {
        calls.length = 0;
        try { return { result: p.evaluate(input, path), calls: [...calls] }; }
        catch (error) {
          assert.match(String(error), /step budget|conflict/);
          return { error: String(error), calls: [...calls] };
        }
      });
    };
    const trace = run(generatedOnly);
    assert.deepEqual(trace, run(interpreted), "budget " + budget);
    if (budget === 60) assert.deepEqual(trace.at(-1).calls, [1, 2]);
  }
});

test("a complete-rule conflict requires enough budget to compare both heads", () => {
  for (const budget of [5, 6]) {
    const config = settings("package b\na := 1\na := 2", ["b/a"], {}, budget);
    for (const load of [generatedOnly, interpreted]) {
      const p = load(config);
      assert.throws(() => p.evaluate({}), budget === 5 ? /step budget/ : /conflict/);
    }
  }
});
