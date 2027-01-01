import { readFileSync } from "node:fs";

// Run the Blood policy compiler only in the build process. The output
// buffer belongs to Blood and must be copied before emit() returns.
export function compile(config, helper = 0, code = new Map()) {
  const source = Buffer.from(JSON.stringify({ ...config, helper }));
  if (source.length > (3 << 20)) throw Error("policy configuration exceeds 3 MiB");
  const compiler = new WebAssembly.Module(readFileSync(new URL("target/compiler.wasm", import.meta.url)));
  let plan;
  const x = new WebAssembly.Instance(compiler, { env: {
    code(id, ptr, len) { code.set(id, Buffer.from(new Uint8Array(x.memory.buffer, ptr, len))); },
    emit(ptr, len) { plan = Buffer.from(new Uint8Array(x.memory.buffer, ptr, len)); },
    reject(ptr, len) { throw Error(new TextDecoder().decode(new Uint8Array(x.memory.buffer, ptr, len))); },
  } }).exports;
  x.__wasm_call_ctors();
  const ptr = x.blood_alloc(source.length, 16);
  if (!ptr) throw Error("unable to allocate policy configuration");
  new Uint8Array(x.memory.buffer, ptr, source.length).set(source);
  x.compile_policy(ptr, source.length);
  if (!plan?.length) throw Error("compiler produced no policy plan");
  return plan;
}
