// Runs a module that has no system: node run.js FILE.wasm.
const fs = require('fs');
const m = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
let memory, out = '';
const bytes = () => new Uint8Array(memory.buffer);
const line = x => { out += x + '\n'; };
const copy = (d, s, n) => { bytes().copyWithin(d >>> 0, s >>> 0, (s >>> 0) + (n >>> 0)); return d; };
const env = {
  put_i32: line,
  put_i64: line,
  put_f64: line,
  put_text: p => { const b = bytes(); let e = p; while (b[e]) e++; line(Buffer.from(b.slice(p, e)).toString()); },
  memcpy: copy,
  memmove: copy,
  memset: (d, c, n) => { bytes().fill(c, d >>> 0, (d >>> 0) + (n >>> 0)); return d; },
};
const e = new WebAssembly.Instance(m, { env, host: { half: x => x / 2 | 0 } }).exports;
memory = e.memory;
let result;
try { result = e.main(); } catch (x) { result = x instanceof WebAssembly.RuntimeError ? 'a trap' : String(x); }
process.stdout.write(out + result + '\n');
