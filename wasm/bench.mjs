// Measure steady-state SDK calls separately from instantiation and warm-up.
// Each file must implement the fixture built by test.sh.
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import sdk from "@open-policy-agent/opa-wasm";

const paths = process.argv.slice(2);
const iterations = 10000;
for (const path of paths.length ? paths : [fileURLToPath(new URL("target/policy.wasm", import.meta.url))]) {
  const policy = sdk.loadPolicySync(readFileSync(path), 5, { "http.send": req => req });
  const memory = policy.wasmInstance.exports.memory;
  const initial = memory.buffer.byteLength;
  policy.setData({ roles: { ana: ["publish"], ben: ["read"] } });
  const users = [{ user: "ana" }, { user: "ben" }];
  function run(count) {
    let allowed = 0;
    const start = performance.now();
    for (let i = 0; i < count; i++) {
      if (policy.evaluate(users[i % 2])[0].result) allowed++;
    }
    const elapsed = performance.now() - start;
    assert.equal(allowed, count / 2);
    return elapsed;
  }
  run(1000);
  const warm = memory.buffer.byteLength;
  const times = Array.from({ length: 5 }, () => run(iterations)).sort((a, b) => a - b);
  console.log({ path, initial, warm, final: memory.buffer.byteLength,
                iterations, medianMs: Math.round(times[2]) });
}
