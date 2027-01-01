import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { link } from "../link.mjs";

const source = readFileSync("tests/plan.rego", "utf8");
const policy = readFileSync("target/plan.wasm");
const engine = readFileSync("target/engine.wasm");

test("deployed modules exclude the compiler entrypoint and ordinary source comments", () => {
  const exports = buf => WebAssembly.Module.exports(new WebAssembly.Module(buf)).map(e => e.name);
  assert.ok(exports(readFileSync("target/compiler.wasm")).includes("compile_policy"));
  assert.ok(!exports(engine).includes("compile_policy"));
  assert.ok(!policy.includes("SOURCE_MARKER"));
  assert.ok(!policy.includes("package plan"));
  assert.ok(!policy.includes("default level :="));
  // Change almost an entire module's worth of text but keep the line numbers.
  writeFileSync("target/comment.rego", source.replace("SOURCE_MARKER", "x".repeat(60000)));
  const run = spawnSync(process.execPath, ["bundle.mjs", "-e", "plan/summary",
    "-e", "plan/by_id/dev", "-e", "plan/level", "-o", "target/comment.wasm",
    "target/comment.rego"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.ok(policy.equals(readFileSync("target/comment.wasm")));
});

test("compiled rules, metadata, exact literals and nested entrypoints agree with opa build", () => {
  const reference = sdk.loadPolicySync(readFileSync("target/plan-opa.wasm"));
  const input = { score: 45, items: [2, 3], tags: ["x", "y", "x"],
                  labels: { dev: "user" }, pair: ["é", "é"] };
  for (const doc of [input, { ...input, blocked: true }, { ...input, score: 90 },
                     { ...input, pair: ["a", "b"] }, { ...input, items: [-1] }, {}]) {
    // Start a fresh instance for every request, from the final bytes alone.
    const loaded = sdk.loadPolicySync(policy);
    for (const key of ["plan/summary", "plan/by_id/dev", "plan/level"]) {
      assert.deepEqual(loaded.evaluate(doc, key), reference.evaluate(doc, key));
    }
  }
});

test("compile errors prevent publication and preserve any previous bundle", () => {
  const path = "target/existing.wasm";
  writeFileSync(path, policy);
  writeFileSync("target/unsafe.rego", "package plan\nbad := unbound\n");
  const run = spawnSync(process.execPath, ["bundle.mjs", "-e", "plan/bad",
    "-o", path, "target/unsafe.rego"], { encoding: "utf8" });
  assert.notEqual(run.status, 0);
  assert.match(run.stderr, /unbound/);
  assert.ok(policy.equals(readFileSync(path)));
});

test("the loader rejects incompatible, truncated and trailing plan bytes", () => {
  const plan = compile({ modules: [source], entrypoints: ["plan/summary"], hosts: {}, budget: 1000 });
  const wrongVersion = Buffer.from(plan);
  wrongVersion[3]++;
  const load = data => {
    const memory = new WebAssembly.Memory({ initial: 5 });
    const env = { memory, opa_abort(ptr) {
      const bytes = new Uint8Array(memory.buffer);
      throw Error(new TextDecoder().decode(bytes.subarray(ptr, bytes.indexOf(0, ptr))));
    } };
    for (let n = 0; n <= 4; n++) env["opa_builtin" + n] = () => assert.fail("unexpected callback");
    return new WebAssembly.Instance(new WebAssembly.Module(link(engine, data, 1 << 20)), { env });
  };
  assert.doesNotThrow(() => load(plan));
  for (const bad of [wrongVersion, plan.subarray(0, 12), plan.subarray(0, -1),
                     Buffer.concat([plan, Buffer.from([1])])]) {
    assert.throws(() => load(bad), /invalid compiled policy plan/);
  }
});
