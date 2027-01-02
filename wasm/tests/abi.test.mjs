import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import sdk from "@open-policy-agent/opa-wasm";

const bytes = name => readFileSync("target/" + name + ".wasm");
const moduleOf = name => new WebAssembly.Module(bytes(name));
const data = { roles: { ana: ["publish"], ben: ["read"] } };

function host(name, callback, maximum) {
  const memory = new WebAssembly.Memory({ initial: 5, maximum });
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
  return { x, names, ids, json, read, term, dump, evaluate, fast, write, text };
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

test("prepared instances fit in 4 MiB and survive mixed calls and SDK resets", () => {
  // The module gets five initial pages. Enforce a real cap during start
  // and evaluation, including any temporary memory used for compilation.
  const h = host("policy", (name, [request], { read, json }) => {
    assert.equal(name, "http.send");
    assert.deepEqual(read(h.x.entrypoints()), h.ids);
    assert.deepEqual(read(h.x.builtins()), { "http.send": 0 });
    return json(read(request).url);
  }, 64);
  const base = h.x.opa_heap_ptr_get();
  const moduleSize = h.x.memory.buffer.byteLength;
  for (let i = 0; i < 100; i++) {
    h.x.opa_heap_ptr_set(base);
    const doc = h.json(i % 2 ? { roles: {} } : data);
    const expected = [{ result: i % 2 === 0 }];
    assert.deepEqual(h.read(h.evaluate("deploy/allow", h.json({ user: "ana" }), doc)), expected);
    assert.deepEqual(JSON.parse(h.fast("deploy/allow", '{"user":"ana"}', 0, doc)), expected);
    assert.equal(h.fast("deploy/response", '{"url":"ok"}'), '[{"result":"ok"}]');
    assert.equal(h.fast("deploy/echo", "{bad"), "[]");
  }
  assert.ok(moduleSize <= 4 * 1024 * 1024);
});

test("one-shot evaluation copies only the requested format onto the SDK heap", () => {
  const h = host("policy");
  const value = "x".repeat(128 * 1024);
  for (const format of [0, 1]) {
    const start = h.x.opa_heap_ptr_get();
    const text = h.fast("deploy/echo", JSON.stringify(value), format);
    assert.equal(text, format ? '{{"result": "' + value + '"}}' : '[{"result":"' + value + '"}]');
    // One raw input and one output, plus headers, punctuation and alignment.
    assert.ok(h.x.opa_heap_ptr_get() - start < 2 * value.length + 128);
    h.x.opa_heap_ptr_set(start);
  }
});

test("custom SDK heap and callback argument exhaustion leave the program reusable", () => {
  const run = spawnSync(process.execPath, ["bundle.mjs", "--heap-size", "1",
    "-e", "deploy/response", "-o", "target/small.wasm", "tests/helpers.rego", "tests/policy.rego"],
    { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const h = host("small", (_, [request], { read, json }) => json(read(request).url));
  const heap = h.x.opa_heap_ptr_get();
  assert.throws(() => h.x.opa_malloc(1024 * 1024), /opa_malloc/);
  // Exhaust the arena while Blood is preparing a callback, then rewind.
  h.x.opa_malloc(1024 * 1024 - 2048);
  assert.throws(() => h.fast("deploy/response", JSON.stringify({ url: "x".repeat(1024) })), /opa_malloc/);
  h.x.opa_heap_ptr_set(heap);
  assert.equal(h.fast("deploy/response", '{"url":"recovered"}'), '[{"result":"recovered"}]');
});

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
    ["-e", "deploy/allow", "--heap-size", "0"], ["-e", "deploy/allow", "--heap-size", "257"],
    ["-e", "deploy/oops"], ["-e", "helpers/allowed"], ["-e", "deploy/allow", "--builtin", "http.send=2"],
    ["-e", "deploy/allow", "--builtin", "test.foo=5"], ["-e", "deploy/allow", "tests/host.rego"],
  ]) {
    const run = spawnSync(process.execPath, ["bundle.mjs", "-o", "target/invalid.wasm",
      ...args, "tests/helpers.rego", "tests/policy.rego"], { encoding: "utf8" });
    assert.notEqual(run.status, 0, run.stderr);
  }
});

test("generated collections retain nested set and computed key types in both ABI paths", () => {
  const h = host("collections");
  const input = { key: [1], value: false };
  const expected = '{{"result": [false, {"sub": false}, {false, 42}, {[1]: false}]}}';
  const result = h.evaluate("collections/built", h.json(input));
  assert.equal(h.dump(result), expected);
  assert.equal(h.fast("collections/built", JSON.stringify(input), 1), expected);
  assert.equal(h.fast("collections/unique", '{"items":[2,1,2]}', 1), '{{"result": {1, 2}}}');
  assert.equal(h.fast("collections/unique", '{"items":[]}', 1), '{{"result": set()}}');
});

test("insufficient linear memory reports opa_abort cleanly instead of trapping out of bounds", () => {
  const bytes = readFileSync("target/policy.wasm");
  const memory = new WebAssembly.Memory({ initial: 5, maximum: 5 });
  const dec = new TextDecoder();
  const env = {
    memory,
    opa_abort(ptr) {
      const view = new Uint8Array(memory.buffer);
      throw new Error("abort: " + dec.decode(view.subarray(ptr, view.indexOf(0, ptr))));
    },
  };
  for (let i = 0; i <= 4; i++) env["opa_builtin" + i] = () => 0;
  assert.throws(
    () => new WebAssembly.Instance(new WebAssembly.Module(bytes), { env }),
    /abort: insufficient linear memory/,
  );
});

test("deeply nested JSON does not overflow the host stack and leaves the instance reusable", () => {
  const h = host("policy");
  const heap = h.x.opa_heap_ptr_get();
  const deep = "[".repeat(200_000) + "]".repeat(200_000);
  assert.equal(h.fast("deploy/echo", deep), "[]");
  h.x.opa_heap_ptr_set(heap);
  assert.equal(h.fast("deploy/echo", "[1]"), '[{"result":[1]}]');
});

test("default Wasm step budget supports 200,000-element ranges, exact number spelling and UTF-8 ordering", () => {
  const src = `package compat
large := count(numbers.range(1, 200000))
order := sort(["\\uffee", "😀"])
`;
  const tmp = "target/compat-test.rego";
  writeFileSync(tmp, src);
  const run = spawnSync(process.execPath, ["bundle.mjs", "-e", "compat/large", "-e", "compat/order",
    "-o", "target/compat-test.wasm", tmp], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const h = host("compat-test");
  assert.deepEqual(h.read(h.evaluate("compat/large", h.json({}))), [{ result: 200000 }]);
  assert.deepEqual(h.read(h.evaluate("compat/order", h.json({}))), [{ result: ["￮", "😀"] }]);
  assert.equal(h.text(h.x.opa_json_dump(h.term("1.0"))), "1.0");
  assert.equal(h.text(h.x.opa_json_dump(h.term("1e3"))), "1e3");
});
