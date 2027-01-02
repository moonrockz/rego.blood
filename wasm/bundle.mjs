#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { compile } from "./compile.mjs";
import { helperIndex, link } from "./link.mjs";

const { values, positionals } = parseArgs({ allowPositionals: true, options: {
  "plan-only": { type: "boolean" },
  explain: { type: "boolean" },
  entrypoint: { type: "string", short: "e", multiple: true, default: [] },
  output: { type: "string", short: "o", default: "policy.wasm" },
  builtin: { type: "string", multiple: true, default: [] },
  "heap-size": { type: "string", default: "2" },
  budget: { type: "string", default: "10000000" },
}});
const entrypoints = values.entrypoint;
if (!positionals.length || !entrypoints.length)
  throw Error("usage: node wasm/bundle.mjs -e package/rule [-e ...] [--builtin name=arity] [--budget steps] [--plan-only] [--explain] [--heap-size MiB] [-o policy.wasm] file.rego ...");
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
const heapMiB = Number(values["heap-size"]);
if (!Number.isInteger(heapMiB) || heapMiB < 1 || heapMiB > 256)
  throw Error("expected an SDK heap size of 1 to 256 MiB");
const engine = readFileSync(new URL("target/engine.wasm", import.meta.url));
const code = new Map();
const helper = values["plan-only"] ? 0 : helperIndex(engine);
const plan = compile({ modules, entrypoints, hosts, budget }, helper, code);
const wasm = link(engine, plan, heapMiB * 1024 * 1024, code);

// Check the final module and loader against the emitted plan
// before writing, without ever evaluating a rule or invoking a host builtin.
const memory = new WebAssembly.Memory({ initial: 1 });
const env = { memory, opa_abort(ptr) {
  const bytes = new Uint8Array(memory.buffer);
  throw Error(decoder.decode(bytes.subarray(ptr, bytes.indexOf(0, ptr))));
} };
for (let i = 0; i <= 4; i++) env["opa_builtin" + i] = () => { throw Error("unexpected host call"); };
new WebAssembly.Instance(new WebAssembly.Module(wasm), { env });
writeFileSync(values.output, wasm);
if (values.explain) {
  for (const [id, path] of entrypoints.entries())
    console.log(path, code.has(id) ? "wasm" : "plan");
}
