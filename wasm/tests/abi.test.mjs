import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";

const bytes = name => readFileSync("target/" + name + ".wasm");
const moduleOf = name => new WebAssembly.Module(bytes(name));
const data = { roles: { ana: ["publish"], ben: ["read"] } };

function host(name, callback) {
  const memory = new WebAssembly.Memory({ initial: 5 });
  const view = () => new Uint8Array(memory.buffer);
  function text(ptr) {
    return new TextDecoder().decode(view().subarray(ptr, view().indexOf(0, ptr)));
  }
  function write(s) {
    const buf = new TextEncoder().encode(s);
    const ptr = x.opa_malloc(buf.length);
    view().set(buf, ptr);
    return [ptr, buf.length];
  }
  const json = v => x.opa_json_parse(...write(JSON.stringify(v)));
  const term = s => x.opa_value_parse(...write(s));
  const read = ptr => JSON.parse(text(x.opa_json_dump(ptr)));
  const dump = ptr => text(x.opa_value_dump(ptr));
  const env = { memory, opa_abort: ptr => { throw Error(text(ptr)); } };
  for (let n = 0; n <= 4; n++) {
    env["opa_builtin" + n] = (id, ctx, ...args) => {
      assert.equal(ctx, 0);
      assert.equal(args.length, n);
      return callback(names[id], args, { read, dump, json, term });
    };
  }
  const x = new WebAssembly.Instance(moduleOf(name), { env }).exports;
  const names = Object.fromEntries(Object.entries(read(x.builtins())).map(([k, v]) => [v, k]));
  const ids = read(x.entrypoints());
  function evaluate(key, input = 0, base = 0) {
    const ctx = x.opa_eval_ctx_new();
    assert.equal(x.opa_eval_ctx_get_result(ctx), 0);
    x.opa_eval_ctx_set_input(ctx, input);
    x.opa_eval_ctx_set_data(ctx, base);
    x.opa_eval_ctx_set_entrypoint(ctx, ids[key]);
    assert.equal(x.eval(ctx), 0);
    return x.opa_eval_ctx_get_result(ctx);
  }
  function fast(key, input, format = 0, base = 0) {
    const [ptr, len] = write(input);
    return text(x.opa_eval(0, ids[key], base, ptr, len, x.opa_heap_ptr_get(), format));
  }
  return { x, names, ids, json, read, term, dump, evaluate, fast, write };
}

test("imports, exports, signatures and version match opa build", () => {
  const describe = name => {
    const module = moduleOf(name);
    const { x, names, ids } = host(name);
    const surface = Object.entries(x).map(([key, v]) =>
      [key, typeof v === "function" ? v.length : v.value]).sort();
    const imports = WebAssembly.Module.imports(module).map(i => [i.module, i.kind, i.name]).sort();
    const exports = WebAssembly.Module.exports(module).map(e => [e.kind, e.name]).sort();
    return { surface, imports, exports, ids, names };
  };
  assert.deepEqual(describe("policy"), describe("opa"));
});

for (const name of ["opa", "policy"]) {
  test(name + " in the npm SDK with data replacement and reentrant callbacks", async () => {
    const policy = await sdk.loadPolicy(bytes(name), 5, { "http.send": request => request.url });
    policy.setData(data);
    assert.deepEqual(policy.evaluate({ user: "ana" }), [{ result: true }]);
    assert.deepEqual(policy.evaluate({ user: "ben" }), [{ result: false }]);
    assert.deepEqual(policy.evaluate({}, "deploy/missing"), []);
    assert.deepEqual(policy.evaluate({ url: "é😀" }, "deploy/response"), [{ result: "é😀" }]);
    policy.setData({ roles: {} });
    assert.deepEqual(policy.evaluate({ user: "ana" }), [{ result: false }]);
  });

  test(name + " context and one-shot evaluation preserve typed values", () => {
    const { x, json, read, term, dump, evaluate, fast } = host(name);
    const base = json(data);
    assert.equal(dump(evaluate("deploy/echo", term("{[1]: {2}}"))), '{{"result": {[1]: {2}}}}');
    assert.deepEqual(read(evaluate("deploy/echo", json(null))), [{ result: null }]);
    assert.equal(fast("deploy/missing", "{}", 1), "set()");
    assert.equal(fast("deploy/echo", "{1}", 1), '{{"result": {1}}}');
    assert.equal(fast("deploy/echo", "{1: set()}", 1), '{{"result": {1: set()}}}');
    assert.equal(fast("deploy/roles", '{"user":"ana"}', 1, base), '{{"result": {"publish"}}}');
    assert.equal(fast("deploy/echo", "false"), '[{"result":false}]');
    assert.equal(x.opa_json_dump(0), 0);
    assert.equal(x.opa_value_dump(0), 0);
    assert.equal(term("f(1)"), 0);
    assert.equal(x.opa_json_parse(0, 0), 0);
  });

  test(name + " path edits and heap checkpoints", () => {
    const { x, json, read, term, dump, evaluate } = host(name);
    const doc = json({});
    const path = json(["roles", "ana"]);
    assert.equal(x.opa_value_add_path(doc, path, term('{"publish"}')), 0);
    assert.equal(dump(doc), '{"roles": {"ana": {"publish"}}}');
    assert.equal(x.opa_value_add_path(doc, json([]), json(1)), 3);
    assert.equal(x.opa_value_add_path(doc, json(["roles", "ana", "x"]), json(1)), 2);
    const tmp = x.opa_malloc(0);
    x.opa_free(tmp);
    x.opa_value_free(json("temporary"));
    x.opa_heap_blocks_stash();
    const heap = x.opa_heap_ptr_get();
    read(evaluate("deploy/allow", json({ user: "ana" }), doc)); // warm up the private runtime
    const size = x.memory.buffer.byteLength;
    for (let i = 0; i < 1000; i++) {
      x.opa_heap_ptr_set(heap);
      assert.deepEqual(read(evaluate("deploy/allow", json({ user: "ana" }), doc)), [{ result: true }]);
    }
    assert.equal(x.memory.buffer.byteLength, size);
    x.opa_heap_blocks_restore();
    x.opa_heap_stash_clear();
    assert.equal(x.opa_value_remove_path(doc, path), 0);
    assert.deepEqual(read(doc), { roles: {} });
  });
}

test("host arities 0–4, Rego callbacks, undefined, overrides and budget recovery", () => {
  const calls = [];
  const h = host("host", (name, args, { read, dump, json, term }) => {
    calls.push(name);
    if (name === "test.one") return term(dump(args[0]));
    if (name === "test.zero" && calls.length > 5) return 0;
    return json(args.map(read));
  });
  assert.deepEqual(h.read(h.evaluate("host/calls", h.json(false))), [
    { result: [[], [1, 2], ["a", 2], [true, null, false], [[], {}, 0, "é"]] },
  ]);
  assert.deepEqual(calls, ["test.zero", "test.one", "test.two", "test.three", "test.four"]);
  assert.deepEqual(h.read(h.evaluate("host/empty")), []);
  assert.deepEqual(h.read(h.evaluate("host/typed")), [{ result: true }]);
  assert.throws(() => h.evaluate("host/long"), /step budget of 1000/);
  assert.deepEqual(h.read(h.evaluate("host/fallback")), [{ result: "mock" }]);
  assert.equal(calls.length, 7);
  assert.deepEqual(h.read(h.evaluate("host/redirected")), [{ result: ["replacement"] }]);
  assert.equal(calls.at(-1), "test.redirect");
});

test("bad arguments, invalid handles and evaluation errors are recoverable", () => {
  const { x, read, json, fast, evaluate } = host("policy");
  const heap = x.opa_heap_ptr_get();
  const value = json({});
  x.opa_value_free(value);
  assert.throws(() => read(value), /no value at address/);
  const other = json(true);
  x.opa_heap_ptr_set(heap);
  assert.throws(() => read(other), /no value at address/);
  assert.throws(() => x.opa_malloc(-1), /failed/);
  assert.throws(() => x.opa_eval(1, 0, 0, 0, 0, heap, 0), /reserved/);
  assert.throws(() => x.opa_eval(0, 999, 0, 0, 0, heap, 0), /entrypoint/);
  assert.throws(() => evaluate("deploy/decision", json({ other: 2 })), /conflict/);
  assert.equal(fast("deploy/decision", "{}"), '[{"result":1}]');
});

test("reject unknown entrypoints, bad arities and invalid policies before writing", () => {
  for (const args of [
    ["-e", "deploy/oops"], ["-e", "helpers/allowed"], ["-e", "deploy/allow", "--builtin", "http.send=2"],
    ["-e", "deploy/allow", "--builtin", "test.foo=5"], ["-e", "deploy/allow", "tests/host.rego"],
  ]) {
    const run = spawnSync(process.execPath, ["bundle.mjs", "-o", "target/invalid.wasm",
      ...args, "tests/helpers.rego", "tests/policy.rego"], { encoding: "utf8" });
    assert.notEqual(run.status, 0, run.stderr);
  }
});
