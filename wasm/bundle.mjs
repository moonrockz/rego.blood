#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { link } from "./link.mjs";

const { values, positionals } = parseArgs({ allowPositionals: true, options: {
  entrypoint: { type: "string", short: "e", multiple: true, default: [] },
  output: { type: "string", short: "o", default: "policy.wasm" },
  builtin: { type: "string", multiple: true, default: [] },
  budget: { type: "string", default: "100000" },
}});
const entrypoints = values.entrypoint;
if (!positionals.length || !entrypoints.length)
  throw Error("usage: node wasm/bundle.mjs -e package/rule [-e ...] [--builtin name=arity] [--budget steps] [-o policy.wasm] file.rego ...");
if (new Set(entrypoints).size !== entrypoints.length || entrypoints.some(e => !/^[^./\s]+(\/[^./\s]+)*$/u.test(e)))
  throw Error("expected distinct slash-separated entrypoints");
const budget = Number(values.budget);
if (!Number.isSafeInteger(budget) || budget < 1) throw Error("expected a positive step budget");
const hosts = Object.assign(Object.create(null), {
  "http.send": 1, "net.lookup_ip_addr": 1, "time.now_ns": 0, "rand.intn": 2, "uuid.rfc4122": 1,
});
for (const spec of values.builtin) {
  const match = /^([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*)=([0-4])$/.exec(spec);
  if (!match) throw Error("expected --builtin name=arity (0 to 4)");
  hosts[match[1]] = Number(match[2]);
}
const decoder = new TextDecoder("utf-8", { fatal: true });
const modules = positionals.map(path => decoder.decode(readFileSync(path)));
const config = Buffer.from(JSON.stringify({ modules, entrypoints, hosts, budget }) + "\0");
const engine = readFileSync(new URL("target/engine.wasm", import.meta.url));
const raw = new WebAssembly.Module(engine);
function read(ptr) {
  const bytes = new Uint8Array(x.memory.buffer);
  return decoder.decode(bytes.subarray(ptr, bytes.indexOf(0, ptr)));
}
const env = { opa_abort: ptr => { throw Error(read(ptr)); } };
for (let i = 0; i <= 4; i++) env["opa_builtin" + i] = () => { throw Error("unexpected host call"); };
const x = new WebAssembly.Instance(raw, { env }).exports;
x.__wasm_call_ctors();
const address = x.config_addr();
const limit = 3 << 20;
if (config.length > limit) throw Error("policy configuration exceeds 3 MiB");
new Uint8Array(x.memory.buffer).set(config, address);
const builtins = read(x.check());
const ids = Object.fromEntries(entrypoints.map((key, id) => [key, id]));
const payload = Buffer.concat([config, Buffer.from(builtins + "\0" + JSON.stringify(ids) + "\0")]);
if (payload.length > limit) throw Error("policy configuration exceeds 3 MiB");
const wasm = link(engine, address, payload);
if (!WebAssembly.validate(wasm)) throw Error("invalid linked module");
writeFileSync(values.output, wasm);
