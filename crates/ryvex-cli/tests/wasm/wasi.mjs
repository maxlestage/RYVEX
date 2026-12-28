// Runs a program of WASI, whose root is the current directory:
// node wasi.mjs FILE.wasm ARGUMENTS...
import { WASI } from 'node:wasi';
import fs from 'node:fs';
const wasi = new WASI({ version: 'preview1', args: process.argv.slice(2), env: {}, preopens: { '/': '.' } });
const { instance } = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), wasi.getImportObject());
process.exitCode = wasi.start(instance);
