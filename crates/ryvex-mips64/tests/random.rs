//! Random programs (from the generator of the optimizer's tests), compiled to
//! executables for both byte orders of the architecture, as they are and
//! optimized at O2, and run under `qemu-mips64el` and `qemu-mips64`: they
//! must print and return what the interpreter of the byte order gives.
//! Skipped, with a message, when qemu cannot be found.

#[path = "../../ryvex-opt/tests/common/mod.rs"]
mod common;

use ryvex_ir::{ByteOrder, Module, interp};
use ryvex_opt::Level;
use std::path::PathBuf;
use std::process::Command;

/// The two targets: the byte order and the emulator of each.
type Target = (ByteOrder, &'static str);

const TARGETS: [Target; 2] = [(ByteOrder::Little, "qemu-mips64el"), (ByteOrder::Big, "qemu-mips64")];

/// Seeds to try; `RYVEX_MIPS64_SEEDS` sets another number (for long runs).
fn seeds() -> u64 {
    std::env::var("RYVEX_MIPS64_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(300)
}

fn have_qemu((_, qemu): Target) -> bool {
    let ok = Command::new(qemu).arg("-version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {qemu}: skipped");
    }
    ok
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-mips64-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a module under qemu, optimized at `level`: its stdout, and the low
/// byte of what `main` returned.
fn run_native((order, qemu): Target, dir: &TempDir, m: &Module, level: Level) -> Result<(Vec<u8>, i64), String> {
    let mut m = m.clone();
    ryvex_opt::optimize_for(&mut m, level, order);
    ryvex_ir::verify::module(&m).map_err(|e| e.to_string())?;
    let exe = ryvex_mips64::compile_executable_in(order, &m).map_err(|e| e.to_string())?;
    let file = dir.0.join("program");
    std::fs::write(&file, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    let out = loop {
        match Command::new(qemu).arg(&file).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    };
    match out.status.code() {
        Some(code) => Ok((out.stdout, code as i64)),
        None => Err(format!("{:?}: {}", out.status, String::from_utf8_lossy(&out.stderr))),
    }
}

/// What the interpreter gives, as `run_native` reports a run.
fn interpreted((order, _): Target, m: &Module) -> Result<(Vec<u8>, i64), String> {
    let want = interp::run_in(order, m, "main", &[], 50_000_000).expect("the generated programs run");
    Ok((want.stdout, want.code & 0xff))
}

const LEVELS: [Level; 2] = [Level::O0, Level::O2];

#[test]
fn random_programs_run_as_interpreted() {
    let dir = TempDir::new("random");
    let all: Vec<(u64, Module)> = (0..seeds()).map(|s| (s, common::module(s))).collect();
    for t in TARGETS {
        if !have_qemu(t) {
            continue;
        }
        for batch in all.chunks(50) {
            let combined = common::combine(&batch.iter().map(|p| &p.1).collect::<Vec<_>>());
            let want = interpreted(t, &combined);
            for level in LEVELS {
                let together = run_native(t, &dir, &combined, level);
                if together == want {
                    continue;
                }
                // Find the program that differs.
                for (seed, m) in batch {
                    let on = t.1;
                    assert_eq!(run_native(t, &dir, m, level), interpreted(t, m), "seed {seed} at {level:?}, {on}\n{m}");
                }
                panic!("the programs differ together but not alone at {level:?}, {}: {together:?}", t.1);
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
    let targets: Vec<Target> = TARGETS.into_iter().filter(|&t| have_qemu(t)).collect();
    let dir = TempDir::new("cfg");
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
        // The whole result on stdout: the exit status only has its low byte.
        main += "  v61:ptr = slot 8, 8\n  store v60, v61\n  v62:i32 = iconst 1\n  v63:i64 = iconst 8\n";
        main += "  v64:i64 = sys write(v62, v61, v63)\n  ret v60\n}\n";
        text += &main;
        let m = ryvex_ir::parse::module(&text).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
        ryvex_ir::verify::module(&m).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
        for &t in &targets {
            for level in LEVELS {
                let on = t.1;
                assert_eq!(
                    run_native(t, &dir, &m, level),
                    interpreted(t, &m),
                    "seed {seed} at {level:?}, {on}\n{text}"
                );
            }
        }
    }
}
