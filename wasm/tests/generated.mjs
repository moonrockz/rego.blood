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
    const name = "@" + path.replaceAll("/", ".");
    const qualified = Buffer.alloc(5);
    qualified[0] = 2;
    qualified.writeUInt32LE(Buffer.byteLength(name), 1);
    const offset = plan.lastIndexOf(Buffer.concat([qualified, Buffer.from(name)]));
    assert.ok(offset >= 0);
    plan[offset + 6] = 0x21;
  }
  return sdk.loadPolicySync(link(engine, plan, 2 << 20, code), 5, hosts);
}
