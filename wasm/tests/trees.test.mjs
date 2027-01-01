import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { link } from "../link.mjs";
import { generatedOnly } from "./generated.mjs";

const bytes = name => readFileSync("target/" + name + ".wasm");
const source = path => readFileSync(path, "utf8");
const engine = bytes("engine");
const config = (modules, entrypoints, budget = 100000, hosts = {}) => ({ modules, entrypoints, hosts, budget });
const interpreted = (settings, hosts = {}) =>
  sdk.loadPolicySync(link(engine, compile(settings), 2 << 20), 5, hosts);
const fleet = source("tests/trees.rego");
const input = { name: " ada ", items: [1, 2, 3], version: "1.2", authors: ["Ada"],
  teams: { ops: ["write", "read"], qa: ["test"] }, members: { ops: ["A", "A"], qa: ["B"] } };

test("generated tree rows and dotted parents match OPA through base data changes", () => {
  const reference = sdk.loadPolicySync(bytes("trees-opa"));
  const settings = config([fleet], Object.keys(reference.entrypoints));
  const direct = generatedOnly(settings);
  const plan = interpreted(settings);
  for (const data of [{}, { fleet: { catalog: { extra: 1, release: { channel: "dev" } } } }, {}]) {
    for (const policy of [direct, plan, reference]) policy.setData(data);
    for (const doc of [input, { ...input, teams: {}, members: {}, authors: [] },
                       { ...input, version: false, teams: { ops: ["read", "read"] } }, {}]) {
      for (const path of settings.entrypoints) {
        const actual = direct.evaluate(doc, path);
        assert.deepEqual(actual, plan.evaluate(doc, path), path + " versus plan");
        assert.deepEqual(actual, reference.evaluate(doc, path), path + " versus OPA");
      }
    }
  }
});

test("subdocument entrypoints and typed leaves work across modules", () => {
  const extra = `package fleet
teams.ops.members contains "C"
teams.ops.details := {"region": "west"}
catalog.release.revision := 42
copy := object.union({}, teams)
probe := [is_set(copy.ops.members), is_array(copy.ops.members), count(copy.ops.members)]
`;
  const entries = ["fleet/teams/ops/roles", "fleet/teams/unknown", "fleet/teams/ops/details",
    "fleet/catalog/release", "fleet/probe"];
  for (const modules of [[fleet, extra], [extra, fleet]]) {
    const settings = config(modules, entries);
    const direct = generatedOnly(settings);
    const plan = interpreted(settings);
    for (const key of entries) assert.deepEqual(direct.evaluate(input, key), plan.evaluate(input, key));
    assert.deepEqual(direct.evaluate(input, entries[0]), [{ result: { read: true, write: true } }]);
    assert.deepEqual(direct.evaluate(input, entries[1]), []);
    assert.deepEqual(direct.evaluate(input, entries[4]), [{ result: [true, false, 2] }]);
  }
});

test("equal leaves deduplicate and conflicts stop before a later callback", () => {
  const dynamic = 'package routes\npaths[input.key].value := {"a": true}';
  for (const definition of ['paths.ops.value.a := true', 'paths.ops.value := false', 'paths.ops.value contains 1']) {
    const sibling = "package routes\n" + definition;
    for (const modules of [[dynamic, sibling], [sibling, dynamic]]) {
      const settings = config(modules, ["routes/paths"]);
      for (const load of [generatedOnly, interpreted]) {
        const policy = load(settings);
        assert.throws(() => policy.evaluate({ key: "ops" }), /conflict/);
        assert.deepEqual(policy.evaluate({ key: "dev" })[0].result.dev, { value: { a: true } });
      }
    }
  }
  const src = `package routes
paths[row.key].active := test.check(row.active) if some row in input
`;
  const settings = config([src], ["routes/paths"], 1000, { "test.check": 1 });
  for (const load of [generatedOnly, interpreted]) {
    const calls = [];
    const p = load(settings, { "test.check": value => { calls.push(value); return value; } });
    assert.throws(() => p.evaluate([true, true, false, true].map(active => ({ key: "ops", active }))), /conflict/);
    assert.deepEqual(calls, [true, true, false]);
  }
});

test("step limits match for path projection, merging and range generation", () => {
  const entries = ["fleet/teams", "fleet/catalog", "fleet/report"];
  const data = { fleet: { catalog: { region: "east" } } };
  const results = (policy, path) => {
    try { return policy.evaluate(input, path); }
    catch (error) { assert.match(String(error), /step budget/); return "limit"; }
  };
  for (const budget of [50, 64, 80, 100, 128, 160, 200, 300]) {
    const settings = config([fleet], entries, budget);
    const plan = interpreted(settings);
    const direct = generatedOnly(settings);
    for (const p of [plan, direct]) p.setData(data);
    for (const key of entries) assert.deepEqual(results(direct, key), results(plan, key), key + " budget " + budget);
  }
});

test("cached parents retain typed rows and charge for repeated projections", () => {
  const src = `package scopes
catalog.ops.roles contains 1
catalog.ops.env := "prod"
branch := [catalog, catalog]
`;
  const data = { scopes: { catalog: { ext: { e: 1, g: 2 }, z: 0 } } };
  for (const budget of [45, 55, 56]) {
    const settings = config([src], ["scopes/branch"], budget);
    for (const load of [generatedOnly, interpreted]) {
      const policy = load(settings);
      policy.setData(data);
      if (budget < 56) assert.throws(() => policy.evaluate({}), /step budget/);
      else {
        const catalog = { ops: { roles: [1], env: "prod" }, ...data.scopes.catalog };
        assert.deepEqual(policy.evaluate({}), [{ result: [catalog, catalog] }]);
      }
    }
  }
});
