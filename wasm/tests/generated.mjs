import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { helperIndex, link } from "../link.mjs";

const engine = readFileSync("target/engine.wasm");

// Give the plan evaluator a nonexistent rule at each entrypoint. A retry
// now throws, so a match proves the generated function finished the job.
export function generatedOnly(settings, hosts = {}) {
  const code = new Map();
  const plan = compile(settings, helperIndex(engine), code);
  for (const [id, path] of settings.entrypoints.entries()) {
    assert.ok(code.has(id), path + " did not compile");
    const label = Buffer.alloc(4 + Buffer.byteLength(path));
    label.writeUInt32LE(label.length - 4);
    label.write(path, 4);
    const start = plan.lastIndexOf(label);
    assert.ok(start >= 0, path);
    let offset = start + label.length;
    // A subdocument entry wraps the qualified root in index calls.
    while (plan[offset] === 3) {
      const size = plan.readUInt32LE(offset + 1);
      assert.equal(plan.toString("utf8", offset + 5, offset + 5 + size), "index");
      assert.equal(plan.readUInt32LE(offset + 5 + size), 2);
      offset += 9 + size;
    }
    assert.equal(plan[offset], 2, path);
    assert.equal(plan[offset + 5], 0x40);
    plan[offset + 6] = 0x21;
  }
  return sdk.loadPolicySync(link(engine, plan, 2 << 20, code), 5, hosts);
}
