// Adapt wasm-ld's single, exported memory to the small memory supplied by
// OPA SDKs. Grow it in start() before initializing Blood's data segments.
// No existing function, global, data or type index changes.
import assert from "node:assert/strict";

function leb(n, signed = false) {
  const bytes = [];
  while (n >= (signed ? 64 : 128)) {
    bytes.push(128 | (n & 127));
    n >>>= 7;
  }
  return Buffer.from([...bytes, n]);
}

const concat = (...parts) => Buffer.concat(parts.map(p => Buffer.isBuffer(p) ? p : Buffer.from(p)));
const sized = bytes => concat(leb(bytes.length), bytes);
const name = s => sized(Buffer.from(s));
const constant = n => concat([0x41], leb(n, true));

class Reader {
  constructor(bytes) { this.bytes = bytes; this.pos = 0; }
  byte() {
    assert(this.pos < this.bytes.length, "unexpected end of Wasm section");
    return this.bytes[this.pos++];
  }
  uint() {
    let n = 0, shift = 0, b;
    do {
      b = this.byte();
      n |= (b & 127) << shift;
      shift += 7;
    } while (b & 128);
    return n >>> 0;
  }
  vector() {
    const n = this.uint();
    const start = this.pos;
    this.pos += n;
    return this.bytes.subarray(start, this.pos);
  }
  rest() { return this.bytes.subarray(this.pos); }
}

function readSections(engine) {
  const file = new Reader(engine.subarray(8));
  const sections = new Map();
  while (file.rest().length) {
    const id = file.byte(), bytes = file.vector();
    if (id) sections.set(id, bytes);
  }
  assert.deepEqual([...sections.keys()], [1,2,3,4,5,6,7,9,10,11], "unexpected Blood module layout");
  return sections;
}

function readExports(sections) {
  const r = new Reader(sections.get(7)), visible = [];
  const functions = new Map();
  for (let n = r.uint(); n; --n) {
    const key = r.vector().toString(), kind = r.byte(), index = r.uint();
    if (kind === 0) functions.set(key, index);
    if (/^(memory|entrypoints|builtins|eval|opa_.*)$/.test(key))
      visible.push(concat(name(key), [kind], leb(index)));
  }
  return { functions, visible };
}

export function helperIndex(engine) {
  const { functions } = readExports(readSections(engine));
  assert(functions.has("direct_value"), "rebuild the Wasm engine");
  return functions.get("direct_value");
}

// Replace the private C stub in place so its caller and the SDK ABI keep
// their existing indices. New (i64 frame, i32 input) -> i32 functions follow
// start(). A miss returns -1 and lets the caller use the execution plan.
function installCode(sections, append, stub, start, code) {
  const type = append(1, [0x60, 2, 0x7e, 0x7f, 1, 0x7f]);
  const r = new Reader(sections.get(10));
  const bodies = Array.from({ length: r.uint() }, () => sized(r.vector()));
  assert(stub >= 0 && stub < bodies.length - 1);
  const dispatch = [[0]]; // no locals
  let target = start + 1;
  for (const [id, body] of code) {
    dispatch.push([0x20, 2], constant(id), [0x46, 0x04, 0x40], // if id == entrypoint
                  [0x20, 0, 0x20, 1, 0x10], leb(target++), [0x0f, 0x0b]);
    bodies.push(sized(body));
  }
  bodies[stub] = sized(concat(...dispatch, [0x41, 0x7f, 0x0b]));
  append(3, ...Array.from(code, () => leb(type)));
  sections.set(10, Buffer.concat([leb(bodies.length), ...bodies]));
}

function findAbortImport(sections) {
  const r = new Reader(sections.get(2));
  let funcIdx = 0;
  for (let n = r.uint(); n; --n) {
    const mod = r.vector().toString(), field = r.vector().toString(), kind = r.byte();
    if (kind === 0) {
      r.uint();
      if (mod === "env" && field === "opa_abort") return funcIdx;
      funcIdx++;
    } else if (kind === 1) { r.byte(); const f = r.byte(); r.uint(); if (f & 1) r.uint(); }
    else if (kind === 2) { const f = r.byte(); r.uint(); if (f & 1) r.uint(); }
    else if (kind === 3) { r.byte(); r.byte(); }
    else assert.fail("unknown Wasm import kind");
  }
  assert.fail("missing env.opa_abort import");
}

export function link(engine, plan, heapSize, code = new Map()) {
  const sections = readSections(engine);
  const abortIdx = findAbortImport(sections);
  function append(id, ...entries) {
    const section = new Reader(sections.get(id)), count = section.uint();
    sections.set(id, concat(leb(count + entries.length), section.rest(), ...entries));
    return count;
  }

  const memory = new Reader(sections.get(5));
  assert.equal(memory.uint(), 1);
  assert.equal(memory.byte(), 0);
  const pages = memory.uint();
  const imports = append(2, concat(name("env"), name("memory"), [2, 0, 1]));
  const signature = append(1, [0x60, 0, 0]);
  const start = imports + append(3, leb(signature));
  sections.set(8, leb(start));

  const version = n => [0x7f, 0, 0x41, n, 0x0b];
  const global = append(6, version(1), version(3));
  const { functions, visible } = readExports(sections);
  assert.equal(visible.length, 24);
  function call(key) {
    assert(functions.has(key), "missing engine export " + key);
    return concat([0x10], leb(functions.get(key)));
  }
  visible.push(concat(name("opa_wasm_abi_version"), [3], leb(global)),
               concat(name("opa_wasm_abi_minor_version"), [3], leb(global + 1)));
  sections.set(7, concat(leb(visible.length), ...visible));

  const oom = Buffer.from("insufficient linear memory\0");
  const segments = [concat([1], sized(oom))];
  const body = [
    [1, 1, 0x7f], // one local for the temporary plan pointer
    [0x3f, 0], constant(pages), [0x49, 0x04, 0x40], // if memory.size < pages
    constant(pages), [0x3f, 0, 0x6b, 0x40, 0, 0x41, 0x7f, 0x46, 0x04, 0x40], // if grow == -1
    constant(0), constant(0), constant(oom.length), [0xfc, 8, 0, 0, 0xfc, 9, 0],
    constant(0), [0x10], leb(abortIdx), [0x00, 0x0b, 0x0b, 0xfc, 9, 0],
  ];
  const data = new Reader(sections.get(11));
  function initialize(destination, bytes) {
    const id = leb(segments.length);
    segments.push(concat([1], sized(bytes)));
    body.push(destination, constant(0), constant(bytes.length),
              [0xfc, 8], id, [0, 0xfc, 9], id); // memory.init, data.drop
  }
  for (let n = data.uint(); n; --n) {
    assert.equal(data.uint(), 0);
    assert.equal(data.byte(), 0x41);
    const offset = data.uint();
    assert.equal(data.byte(), 0x0b);
    initialize(constant(offset), data.vector());
  }
  // Allocate only the actual payload size. initialize() loads the plan
  // once and releases this temporary buffer before reserving SDK storage.
  body.push(call("__wasm_call_ctors"), constant(plan.length), constant(16),
            call("blood_alloc"), [0x21, 0], // local.set 0
            [0x20, 0, 0x45, 0x04, 0x40, 0x00, 0x0b]); // trap on null
  initialize([0x20, 0], plan);
  body.push([0x20, 0], constant(plan.length), constant(heapSize), call("initialize"));
  sections.set(12, leb(segments.length));
  sections.set(11, concat(leb(segments.length), ...segments));
  append(10, sized(concat(...body, [0x0b])));
  if (code.size) installCode(sections, append, functions.get("policy_execute") - imports, start, code);
  const order = [1,2,3,4,6,7,8,9,12,10,11];
  return concat(engine.subarray(0, 8), ...order.map(id => concat([id], sized(sections.get(id)))));
}
