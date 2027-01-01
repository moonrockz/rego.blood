import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";
import { compile } from "../compile.mjs";
import { helperIndex, link } from "../link.mjs";

const bytes = name => readFileSync("target/" + name + ".wasm");
const engine = bytes("engine");
const modules = [readFileSync("tests/direct.rego", "utf8")];
const direct = ["allow", "class", "charge", "same", "different", "less", "ratio", "selected", "name", "size", "tags", "conflict", "range"];
const entrypoints = direct.map(key => "shipping/" + key);
const args = entrypoints.flatMap(key => ["-e", key]);
const data = { roles: ["pilot", "dev"], limits: { west: 100, east: 1 } };

function bundle(name, ...options) {
  return execFileSync(process.execPath, ["bundle.mjs", "--explain", ...args, ...options,
    "-o", "target/" + name + ".wasm", "tests/direct.rego"], { encoding: "utf8" }).trim().split("\n");
}

test("entrypoints select Wasm independently, with plan-only and metered fallbacks", () => {
  assert.deepEqual(bundle("explained"),
    entrypoints.map(key => key + " wasm"));
  assert.ok(bytes("explained").equals(bytes("direct")));
  const mixed = bundle("mixed", "--budget", "6");
  assert.ok(mixed.includes("shipping/size wasm"));
  assert.ok(mixed.includes("shipping/allow plan"));
  const loaded = sdk.loadPolicySync(bytes("mixed"));
  assert.deepEqual(loaded.evaluate({ items: [1, 2] }, "shipping/size"), [{ result: 2 }]);
  assert.throws(() => loaded.evaluate({}, "shipping/allow"), /step budget/);
  assert.deepEqual(bundle("slow", "--plan-only"), entrypoints.map(key => key + " plan"));
  assert.deepEqual(bundle("metered", "--budget", "1"), entrypoints.map(key => key + " plan"));
  assert.throws(() => sdk.loadPolicySync(bytes("metered")).evaluate({}), /step budget/);
});

test("the linked entrypoint executes its generated body", () => {
  const code = new Map();
  const plan = compile({ modules, entrypoints, hosts: {}, budget: 100000 }, helperIndex(engine), code);
  assert.deepEqual([...code.keys()], direct.map((_, i) => i));
  // Instrument just the generated charge function. The trap proves that
  // the linked call reaches its body even though a valid fallback exists.
  const id = direct.indexOf("charge");
  code.set(id, Buffer.from([0, 0, 0x0b])); // no locals; unreachable; end
  const policy = sdk.loadPolicySync(link(engine, plan, 2 << 20, code));
  assert.deepEqual(policy.evaluate({}, "shipping/range"), [{ result: [1, 2, 3] }]);
  assert.deepEqual(policy.evaluate({ a: 42 }, "shipping/conflict"), [{ result: 42 }]);
  assert.deepEqual(policy.evaluate({ items: ["x", "x"] }, "shipping/tags"), [{ result: ["x"] }]);
  assert.deepEqual(policy.evaluate({ units: 50 }, "shipping/class"), [{ result: "regular" }]);
  assert.throws(() => policy.evaluate({}, id), WebAssembly.RuntimeError);
});

test("generated conditions, inlined functions and arithmetic agree with OPA and the plan", () => {
  const generated = sdk.loadPolicySync(bytes("direct"));
  const reference = sdk.loadPolicySync(bytes("direct-opa"));
  const plan = compile({ modules, entrypoints, hosts: {}, budget: 100000 });
  const interpreted = sdk.loadPolicySync(link(engine, plan, 2 << 20));
  const base = { units: 3, rate: 7, fee: 1, discount: 2, region: "west", role: "pilot",
                 items: [false, null, "x"], pos: 0, name: "école" };
  for (const policy of [generated, reference, interpreted]) policy.setData(data);
  for (const changes of [
    { blocked: false }, { blocked: true }, { blocked: null }, { region: "east" },
    { role: "guest" }, { role: "dev", region: "missing" }, { pos: 1 }, { pos: 3 },
    { items: { key: "value" }, pos: "key" }, { items: "é😀" }, { name: "test" },
    { units: 101 }, { units: 100 }, { units: 0 }, { units: 1, rate: 0 },
    { units: -16384, rate: -16384 }, { units: 16383, rate: 1, fee: 1 },
    { units: 16384, rate: -16385 }, { units: -16385, rate: 2 }, { units: 0.1, rate: 0.2 },
    { units: 0.3, rate: 0.1 }, { units: false }, { units: null }, { units: "100" },
    { units: [1], rate: [1] }, { units: {}, rate: {} }, { units: undefined },
    { rate: undefined }, { units: 9007199254740991, rate: 1 },
  ]) {
    const input = { ...base, ...changes };
    for (const name of direct) {
      const key = "shipping/" + name;
      const result = generated.evaluate(input, key);
      assert.deepEqual(result, interpreted.evaluate(input, key), key + " versus plan " + JSON.stringify(changes));
      assert.deepEqual(result, reference.evaluate(input, key), key + " versus OPA " + JSON.stringify(changes));
    }
  }
});

test("small integer expressions run without calling the Blood numeric helper", () => {
  const code = new Map();
  compile({ modules: ["package arithmetic\ncalc := input * 2 + 7 - 1\n"],
    entrypoints: ["arithmetic/calc"], hosts: {}, budget: 100000 }, 1, code);
  // Link just the generated body and a trapping stand-in for helper #1.
  const sized = bytes => {
    assert.ok(bytes.length < 16384);
    return bytes.length < 128 ? [bytes.length, ...bytes]
      : [128 | (bytes.length & 127), bytes.length >> 7, ...bytes];
  };
  const mini = new WebAssembly.Module(Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    1, ...sized([2, 0x60, 2, 0x7e, 0x7f, 1, 0x7f, 0x60, 4, 0x7e, 0x7f, 0x7f, 0x7f, 1, 0x7f]),
    3, ...sized([2, 0, 1]),
    7, ...sized([1, 1, 120, 0, 0]), // export "x" = function #0
    10, ...sized([2, ...sized(code.get(0)), ...sized([0, 0, 0x0b])]),
  ]));
  const { x } = new WebAssembly.Instance(mini).exports;
  const zero = 81920; // INT_ZERO in plan.blood
  for (const n of [-8192, -3, 0, 17, 8188]) assert.equal(x(0n, zero + n), zero + n * 2 + 6);
  assert.throws(() => x(0n, zero + 8192), WebAssembly.RuntimeError); // product needs exact math
  assert.throws(() => x(0n, 1), WebAssembly.RuntimeError); // boolean
});


test("a host override compiles alongside a pure sibling", () => {
  const code = new Map();
  const plan = compile({ modules: ["package limits\nsize := count(input)\nval := input\n"],
    entrypoints: ["limits/size", "limits/val"], hosts: { count: 1 }, budget: 100000 },
    helperIndex(engine), code);
  assert.deepEqual([...code.keys()], [0, 1]);
  let calls = 0;
  const policy = sdk.loadPolicySync(link(engine, plan, 2 << 20, code), 5,
    { count: items => { calls++; return items.length + 10; } });
  assert.deepEqual(policy.evaluate([1, 2], "limits/size"), [{ result: 12 }]);
  // The npm SDK treats a bare false argument as an absent input.
  assert.deepEqual(policy.evaluate(new TextEncoder().encode("false").buffer, "limits/val"), [{ result: false }]);
  assert.equal(calls, 1);
});
