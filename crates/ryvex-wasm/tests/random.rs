//! Random programs (from the generator of the optimizer's tests), compiled to
//! WebAssembly and run with Node.js: they must print and return what the
//! interpreter gives. Skipped, with a message, when `node` cannot be found.

#[path = "../../ryvex-opt/tests/common/mod.rs"]
mod common;

use ryvex_codegen::wasm::{Interface, scoped};
use ryvex_ir::{Inst, Module, Type, interp};
use std::path::PathBuf;
use std::process::Command;

/// Runs `main` and prints its 64-bit result after what the program wrote.
const HARNESS: &str = r#"'use strict';
const fs = require('fs');
const bytes = fs.readFileSync(process.argv[2]);
const chunks = [];
let memory = null;
const env = {
  write(fd, ptr, len) {
    const n = Number(len);
    if (fd === 1) chunks.push(Buffer.from(new Uint8Array(memory.buffer, ptr >>> 0, n)));
    return BigInt(n);
  },
  exit(code) { throw new Error('exit ' + code); },
};
const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), { env });
memory = instance.exports.memory;
const r = instance.exports.main();
const out = Buffer.concat(chunks);
let off = 0;
while (off < out.length) off += fs.writeSync(1, out, off);
fs.writeSync(2, String(r));
"#;

/// Seeds to try; `RYVEX_WASM_SEEDS` sets another number (for long runs).
fn seeds() -> u64 {
    std::env::var("RYVEX_WASM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(300)
}

fn node() -> Option<PathBuf> {
    ["node", "/opt/node22/bin/node"]
        .into_iter()
        .find(|c| Command::new(c).arg("--version").output().is_ok_and(|o| o.status.success()))
        .map(PathBuf::from)
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a module in Node.js: its stdout, and what `main` returned, which are
/// the same when it is compiled for the C convention, whose bodies are
/// written again with few locals.
fn run_wasm(node: &PathBuf, dir: &TempDir, m: &Module) -> Result<(Vec<u8>, i64), String> {
    let own = run_as(node, dir, m, false)?;
    let of_c = run_as(node, dir, &with_zeros(m), true)?;
    if own != of_c {
        return Err(format!("for the C convention: {of_c:?}, and {own:?}"));
    }
    Ok(own)
}

/// The module with zeros written in each slot it makes, which those of the C
/// convention do not start with.
fn with_zeros(m: &Module) -> Module {
    let mut m = m.clone();
    for f in &mut m.functions {
        for b in 0..f.blocks.len() {
            let mut insts = vec![];
            for v in std::mem::take(&mut f.blocks[b].insts) {
                insts.push(v);
                if let Inst::Slot { size, .. } = *f.inst(v) {
                    let zero = f.add_inst(Inst::Iconst(0), Some(Type::I8));
                    insts.push(zero);
                    insts.extend((0..size as i32).map(|at| f.add_inst(Inst::Store(zero, v, at), None)));
                }
            }
            f.blocks[b].insts = insts;
        }
    }
    m
}

fn run_as(node: &PathBuf, dir: &TempDir, m: &Module, c: bool) -> Result<(Vec<u8>, i64), String> {
    let _c = scoped(Interface { c, ..Interface::default() });
    let wasm = ryvex_wasm::compile_module(m).map_err(|e| e.to_string())?;
    let file = dir.0.join("program.wasm");
    std::fs::write(&file, wasm).unwrap();
    let out = Command::new(node).arg(dir.0.join("harness.js")).arg(&file).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(err);
    }
    let code = err.trim().parse().map_err(|_| err.clone())?;
    Ok((out.stdout, code))
}

#[test]
fn random_programs_run_as_interpreted() {
    let Some(node) = node() else {
        eprintln!("node is not installed: skipped");
        return;
    };
    let dir = TempDir(std::env::temp_dir().join(format!("ryvex-wasm-random-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::write(dir.0.join("harness.js"), HARNESS).unwrap();
    let all: Vec<(u64, Module)> = (0..seeds()).map(|s| (s, common::module(s))).collect();
    for batch in all.chunks(50) {
        let combined = common::combine(&batch.iter().map(|p| &p.1).collect::<Vec<_>>());
        let want = interp::run(&combined, "main", &[], 50_000_000).expect("the generated programs run");
        match run_wasm(&node, &dir, &combined) {
            Ok((stdout, code)) if stdout == want.stdout && code == want.code => continue,
            together => {
                // Find the program that differs.
                for (seed, m) in batch {
                    let want = interp::run(m, "main", &[], 50_000_000).unwrap();
                    let got = run_wasm(&node, &dir, m);
                    assert_eq!(got, Ok((want.stdout.clone(), want.code)), "seed {seed}\n{m}");
                }
                panic!("the programs differ together but not alone: {together:?}");
            }
        }
    }
}

/// A function over a random control-flow graph, often irreducible: `n` nodes,
/// each a head block (phis of a hash and a fuel counter, from every
/// predecessor; the hash mixed; the run stopped when the fuel is out) and a
/// tail block that jumps, branches or switches to random heads, or returns.
fn random_cfg_function(rng: &mut common::Rng, name: &str) -> String {
    let n = 1 + rng.below(12) as usize;
    let head = |i: usize| 1 + 2 * i;
    let tail = |i: usize| 2 + 2 * i;
    let exit = 1 + 2 * n;
    let mut succs: Vec<Vec<usize>> = vec![];
    let mut terms = vec![];
    for _ in 0..n {
        let choice = rng.below(10);
        let mut pick = || rng.below(n as u64) as usize;
        let (kind, s) = match choice {
            0 => (0, vec![]),
            1..=3 => (1, vec![pick()]),
            4..=7 => (2, vec![pick(), pick()]),
            _ => (3, vec![pick(), pick(), pick(), pick()]),
        };
        terms.push(kind);
        succs.push(s);
    }
    let mut preds: Vec<Vec<usize>> = vec![vec![]; n];
    preds[0].push(0);
    for (i, s) in succs.iter().enumerate() {
        for &t in s {
            if !preds[t].contains(&tail(i)) {
                preds[t].push(tail(i));
            }
        }
    }
    // Values: v0 the hash, v1 the fuel, v2 0, v3 1, v4 4, v5 a slot; then
    // twelve per node: h, c, the mixed hash, its copy through memory, the fuel
    // left and whether it is out, and the values of the tail.
    let base = |i: usize| 10 + 12 * i as u32;
    let mut t = format!(
        "fn @{name}(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst {}\n  v2:i64 = iconst 0\n  v3:i64 = iconst 1\n  v4:i64 = iconst 4\n  v5:ptr = slot 8, 8\n  v6:i64 = iconst 6364136223846793005\n  jump b{}\n",
        50 + rng.below(200),
        head(0)
    );
    for i in 0..n {
        let v = base(i);
        t += &format!("b{}:\n", head(i));
        if preds[i].is_empty() {
            t += &format!("  v{v}:i64 = copy v0\n  v{}:i64 = copy v1\n", v + 1);
        } else {
            let incoming = |which: u32| {
                preds[i]
                    .iter()
                    .map(|&p| {
                        if p == 0 {
                            format!("[b0: v{which}]")
                        } else {
                            format!("[b{p}: v{}]", base((p - 2) / 2) + 2 + which * 3)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            t += &format!("  v{v}:i64 = phi {}\n  v{}:i64 = phi {}\n", incoming(0), v + 1, incoming(1));
        }
        t += &format!(
            "  v{}:i64 = mul v{v}, v6\n  v{}:i64 = iconst {i}\n  v{}:i64 = add v{}, v{}\n  store v{}, v5\n  v{}:i64 = load v5\n  v{}:i64 = sub v{}, v3\n  v{}:i8 = icmp eq v{}, v2\n  br v{}, b{exit}, b{}\n",
            v + 7,
            v + 8,
            v + 2,
            v + 7,
            v + 8,
            v + 2,
            v + 6,
            v + 5,
            v + 1,
            v + 9,
            v + 5,
            v + 9,
            tail(i)
        );
        t += &format!("b{}:\n", tail(i));
        let s = &succs[i];
        let h = v + 6;
        t += &match terms[i] {
            0 => format!("  ret v{h}\n"),
            1 => format!("  jump b{}\n", head(s[0])),
            2 => format!(
                "  v{}:i64 = iconst {}\n  v{}:i64 = lshr v{h}, v{}\n  v{}:i64 = and v{}, v3\n  br v{}, b{}, b{}\n",
                v + 3,
                1 + rng.below(60),
                v + 4,
                v + 3,
                v + 10,
                v + 4,
                v + 10,
                head(s[0]),
                head(s[1])
            ),
            _ => format!(
                "  v{}:i64 = urem v{h}, v4\n  switch v{}, [0: b{}, 1: b{}, 2: b{}], b{}\n",
                v + 3,
                v + 3,
                head(s[0]),
                head(s[1]),
                head(s[2]),
                head(s[3])
            ),
        };
    }
    // Leaving with the fuel out: the hash from every head.
    let incoming: Vec<String> = (0..n).map(|i| format!("[b{}: v{}]", head(i), base(i) + 2)).collect();
    t += &format!("b{exit}:\n  v9:i64 = phi {}\n  ret v9\n}}\n", incoming.join(", "));
    t
}

/// Random control flow, reducible or not, with phis on every edge.
#[test]
fn random_control_flow_runs_as_interpreted() {
    let Some(node) = node() else {
        eprintln!("node is not installed: skipped");
        return;
    };
    let dir = TempDir(std::env::temp_dir().join(format!("ryvex-wasm-cfg-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::write(dir.0.join("harness.js"), HARNESS).unwrap();
    let (mut irreducible, mut loops) = (0, 0);
    for seed in 0..seeds() / 20 {
        let mut rng = common::Rng::new(seed);
        let mut text = String::new();
        let mut main = "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 0\n".to_string();
        for k in 0..20 {
            text += &random_cfg_function(&mut rng, &format!("g{k}"));
            main += &format!(
                "  v{}:i64 = iconst {}\n  v{}:i64 = call @g{k}(v{})\n  v{}:i64 = xor v{}, v{}\n",
                3 * k + 1,
                rng.next() >> 1,
                3 * k + 2,
                3 * k + 1,
                3 * k + 3,
                3 * k,
                3 * k + 2
            );
        }
        main += "  ret v60\n}\n";
        text += &main;
        let m = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
        for f in &m.functions {
            let cfg = ryvex_ir::analysis::Cfg::new(f);
            let dom = ryvex_ir::analysis::DomTree::new(&cfg);
            let retreating: Vec<(ryvex_ir::Block, ryvex_ir::Block)> = cfg
                .rpo
                .iter()
                .flat_map(|&b| cfg.succs[b.index()].iter().map(move |&s| (b, s)))
                .filter(|&(b, s)| cfg.order[s.index()] <= cfg.order[b.index()])
                .collect();
            loops += !retreating.is_empty() as u32;
            irreducible += retreating.iter().any(|&(b, s)| !dom.dominates(s, b)) as u32;
        }
        let want = interp::run(&m, "main", &[], 50_000_000).unwrap();
        assert_eq!(run_wasm(&node, &dir, &m), Ok((want.stdout.clone(), want.code)), "seed {seed}\n{text}");
    }
    eprintln!("{loops} functions with loops, {irreducible} of them irreducible");
    assert!(irreducible > 0 && loops > irreducible);
}
