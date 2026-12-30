//! `ryvex ir tune`: a small program tuned on x86-64 with a tiny budget; the
//! pipeline it writes rebuilds, with `ryvex ir build --passes`, a program
//! that writes and returns what the interpreter does, and `ryvex ir opt
//! --passes` reads it too. Skipped where x86-64 Linux executables do not run.

use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tune-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes "tuned\n" and returns the sum of i * 3 mod 5 for i below 300 000,
/// modulo 256, through a slot in memory (work for mem2reg) and a helper to
/// inline.
const PROGRAM: &str = "\
data @text align 1 = \"tuned\\n\"

fn @step(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 3
  v2:i64 = mul v0, v1
  v3:i64 = iconst 5
  v4:i64 = urem v2, v3
  ret v4
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst 0
  store v1, v0
  v2:i64 = iconst 300000
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b2: v8]
  v5:i8 = icmp slt v4, v2
  br v5, b2, b3
b2:
  v6:i64 = call @step(v4)
  v9:i64 = load v0
  v10:i64 = add v9, v6
  store v10, v0
  v8:i64 = add v4, v3
  jump b1
b3:
  v11:ptr = addr @text
  v12:i32 = iconst 1
  v13:i64 = iconst 6
  v14:i64 = sys write(v12, v11, v13)
  v15:i64 = load v0
  ret v15
}
";

fn ryvex() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ryvex"));
    c.env("RYVEX_CACHE", "off");
    c
}

fn x86_64_linux() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

#[test]
fn a_tuned_pipeline_rebuilds_the_same_program() {
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let dir = TempDir::new("rebuild");
    let src = dir.0.join("prog.ry-ir");
    std::fs::write(&src, PROGRAM).unwrap();
    let passes = dir.0.join("prog.passes");

    // What the interpreter makes of it.
    let run = ryvex().args(["ir", "run"]).arg(&src).output().unwrap();
    assert_eq!(run.stdout, b"tuned\n", "{}", String::from_utf8_lossy(&run.stderr));
    let expected = run.status.code();

    let tune = ryvex()
        .args(["ir", "tune"])
        .arg(&src)
        .args(["--target", "x86_64", "--budget", "4", "--runs", "2", "--seed", "3", "-o"])
        .arg(&passes)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&tune.stdout);
    assert!(tune.status.success(), "{text}\n{}", String::from_utf8_lossy(&tune.stderr));
    assert!(text.contains("-O1") && text.contains("-O2") && text.contains("vs -O2"), "{text}");
    let written = std::fs::read_to_string(&passes).unwrap();
    assert!(written.starts_with("# ryvex ir tune") && written.contains("\npasses "), "{written}");

    let exe = dir.0.join("prog");
    let build =
        ryvex().args(["ir", "build"]).arg(&src).arg("--passes").arg(&passes).arg("-o").arg(&exe).output().unwrap();
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
    let out = Command::new(&exe).output().unwrap();
    assert_eq!(out.stdout, b"tuned\n");
    assert_eq!(out.status.code(), expected);

    // ryvex ir opt reads it as well, and the module it prints runs the same.
    let opt = ryvex().args(["ir", "opt"]).arg(&src).arg("--passes").arg(&passes).output().unwrap();
    assert!(opt.status.success(), "{}", String::from_utf8_lossy(&opt.stderr));
    let optimized = dir.0.join("opt.ry-ir");
    std::fs::write(&optimized, &opt.stdout).unwrap();
    let again = ryvex().args(["ir", "run"]).arg(&optimized).output().unwrap();
    assert_eq!((again.stdout, again.status.code()), (b"tuned\n".to_vec(), expected));
}

#[test]
fn bad_pipelines_and_options_are_refused() {
    let dir = TempDir::new("refused");
    let src = dir.0.join("prog.ry-ir");
    std::fs::write(&src, PROGRAM).unwrap();
    let bad = dir.0.join("bad.passes");
    std::fs::write(&bad, "rounds 2\npasses fold reassociate\n").unwrap();
    let build = ryvex().args(["ir", "build"]).arg(&src).arg("--passes").arg(&bad).output().unwrap();
    let err = String::from_utf8_lossy(&build.stderr);
    assert!(!build.status.success() && err.contains("unknown pass \"reassociate\""), "{err}");
    let tune = ryvex().args(["ir", "tune"]).arg(&src).args(["--budget", "2", "--time", "1"]).output().unwrap();
    assert!(!tune.status.success() && String::from_utf8_lossy(&tune.stderr).contains("choose one"));
    let tune = ryvex().args(["ir", "tune"]).arg(&src).args(["--target", "x86_64-windows"]).output().unwrap();
    assert!(!tune.status.success() && String::from_utf8_lossy(&tune.stderr).contains("Linux executables"));
}

/// @hot loops over its parameter; @cold, called once and never inlined,
/// has a loop of 8 trips that -O2 unrolls: more code for nothing.
const PER_FUNCTION: &str = "\
fn @hot(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 13
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b2: v8]
  v5:i64 = phi [b0: v1], [b2: v7]
  v6:i8 = icmp slt v4, v0
  br v6, b2, b3
b2:
  v9:i64 = mul v4, v3
  v10:i64 = urem v9, v3
  v7:i64 = add v5, v10
  v8:i64 = add v4, v2
  jump b1
b3:
  ret v5
}

fn @cold(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  v3:i64 = iconst 8
  v11:i64 = iconst 2654435761
  v12:i64 = iconst 3
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b2: v8]
  v5:i64 = phi [b0: v0], [b2: v7]
  v6:i8 = icmp slt v4, v3
  br v6, b2, b3
b2:
  v13:i64 = lshr v5, v12
  v14:i64 = xor v5, v13
  v15:i64 = mul v14, v11
  v7:i64 = add v15, v4
  v8:i64 = add v4, v2
  jump b1
b3:
  ret v5
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 200000
  v1:i64 = call @hot(v0)
  v2:i64 = call @cold(v1)
  v3:i64 = iconst 255
  v4:i64 = and v2, v3
  ret v4
}
";

/// The text of one function in a module as `ryvex ir opt` prints it.
fn function_text<'a>(module: &'a str, name: &str) -> &'a str {
    let start = module.find(&format!("@{name}(")).unwrap_or_else(|| panic!("no @{name} in\n{module}"));
    let end = module[start..].find("\n}\n").map_or(module.len(), |e| start + e);
    &module[start..end]
}

/// A plan written by hand: @main left without passes keeps its slot, the
/// others are optimized; the build runs as the interpreter does, and a
/// name the module does not have is said.
#[test]
fn a_pipeline_per_function_is_applied() {
    let dir = TempDir::new("plan");
    let src = dir.0.join("prog.ry-ir");
    std::fs::write(&src, PROGRAM).unwrap();
    let plan = dir.0.join("prog.passes");
    std::fs::write(
        &plan,
        "# the module: no inlining\nrounds 4\npasses constload sroa mem2reg fold dce simplify_cfg\n\n\
         function @main\npasses\n\nfunction @absent\nrounds 2\npasses fold\n",
    )
    .unwrap();
    let opt = ryvex().args(["ir", "opt"]).arg(&src).arg("--passes").arg(&plan).output().unwrap();
    let text = String::from_utf8_lossy(&opt.stdout);
    let err = String::from_utf8_lossy(&opt.stderr);
    assert!(opt.status.success(), "{err}");
    assert!(err.contains("no function @absent"), "{err}");
    assert!(function_text(&text, "main").contains("slot"), "@main keeps its slot:\n{text}");
    // Without the section, mem2reg takes the slot of @main away.
    std::fs::write(&plan, "rounds 4\npasses constload sroa mem2reg fold dce simplify_cfg\n").unwrap();
    let opt = ryvex().args(["ir", "opt"]).arg(&src).arg("--passes").arg(&plan).output().unwrap();
    let text = String::from_utf8_lossy(&opt.stdout);
    assert!(!function_text(&text, "main").contains("slot"), "{text}");

    // A section that names a module pass is refused.
    std::fs::write(&plan, "passes fold\nfunction @main\npasses fold inline\n").unwrap();
    let build = ryvex().args(["ir", "build"]).arg(&src).arg("--passes").arg(&plan).output().unwrap();
    let err = String::from_utf8_lossy(&build.stderr);
    assert!(!build.status.success() && err.contains("inline works on the whole module"), "{err}");
}

/// Many functions, enough for the threads of the optimizer: the same
/// executable with one thread or four, by a plan that names some of them.
#[test]
fn a_plan_builds_the_same_whatever_the_threads() {
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let dir = TempDir::new("threads");
    let mut program = String::new();
    let mut main = String::from("export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 0\n");
    for i in 0..150 {
        program.push_str(&PER_FUNCTION[..PER_FUNCTION.find("fn @cold").unwrap()].replace("@hot", &format!("@f{i}")));
        main.push_str(&format!(
            "  v{}:i64 = iconst {}\n  v{}:i64 = call @f{i}(v{})\n",
            2 * i + 1,
            i % 7 + 3,
            2 * i + 2,
            2 * i + 1
        ));
    }
    main.push_str("  ret v300\n}\n");
    program.push_str(&main);
    let src = dir.0.join("many.ry-ir");
    std::fs::write(&src, &program).unwrap();
    let check = ryvex().args(["ir", "check"]).arg(&src).output().unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
    let plan = dir.0.join("many.passes");
    let o2 = "rounds 4\nmodule-rounds 6\npasses merge constload simplify_cfg copies memops sroa mem2reg sccp simplify_cfg unroll\n\
              passes fold gvn licm bounds fold narrow dce simplify_cfg rotate inline\npasses globaldce\n";
    std::fs::write(
        &plan,
        format!(
            "{o2}function @f3\nrounds 1\npasses\nfunction @f70\npasses sroa mem2reg fold\n\
             function @f149\nrounds 6\npasses simplify_cfg mem2reg sccp unroll unroll fold licm dce\n"
        ),
    )
    .unwrap();
    let mut built = vec![];
    for jobs in ["1", "4"] {
        let exe = dir.0.join(format!("many{jobs}"));
        let build = ryvex()
            .args(["ir", "build"])
            .arg(&src)
            .arg("--passes")
            .arg(&plan)
            .args(["--jobs", jobs, "-o"])
            .arg(&exe)
            .output()
            .unwrap();
        assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
        built.push(std::fs::read(&exe).unwrap());
    }
    assert!(built[0] == built[1], "one thread and four differ");
    let run = ryvex().args(["ir", "run"]).arg(&src).output().unwrap();
    let out = Command::new(dir.0.join("many1")).output().unwrap();
    assert_eq!(out.status.code(), run.status.code());
}

/// --functions with --size: the largest functions one after the other.
/// For @cold, the function passes of -O1 (no unrolling) give less code
/// than -O2: the plan written keeps its loop, and the program is smaller.
#[test]
fn the_search_finds_a_better_pipeline_for_one_function() {
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let dir = TempDir::new("per-function");
    let src = dir.0.join("perfn.ry-ir");
    std::fs::write(&src, PER_FUNCTION).unwrap();
    let passes = dir.0.join("perfn.passes");
    let tune = ryvex()
        .args(["ir", "tune"])
        .arg(&src)
        .args(["--target", "x86_64", "--size", "--functions", "3", "--budget", "10", "--runs", "1", "--seed", "4"])
        .arg("-o")
        .arg(&passes)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&tune.stdout);
    assert!(tune.status.success(), "{text}\n{}", String::from_utf8_lossy(&tune.stderr));
    assert!(text.contains("the largest functions at -O2: @") && text.contains("@cold -O1"), "{text}");
    let written = std::fs::read_to_string(&passes).unwrap();
    assert!(written.contains("# tuned one at a time:") && written.contains("\nfunction @cold\n"), "{written}");

    let opt = ryvex().args(["ir", "opt"]).arg(&src).arg("--passes").arg(&passes).output().unwrap();
    let module = String::from_utf8_lossy(&opt.stdout);
    assert!(function_text(&module, "cold").contains("phi"), "the loop of @cold stays a loop:\n{module}");
    let o2 = ryvex().args(["ir", "opt"]).arg(&src).output().unwrap();
    assert!(!function_text(&String::from_utf8_lossy(&o2.stdout), "cold").contains("phi"), "-O2 unrolls it");

    let size = |args: &[&str], name: &str| {
        let exe = dir.0.join(name);
        let b = ryvex().args(["ir", "build"]).arg(&src).args(args).arg("-o").arg(&exe).output().unwrap();
        assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
        let run = Command::new(&exe).output().unwrap();
        (std::fs::metadata(&exe).unwrap().len(), run.status.code())
    };
    let (tuned, status) = size(&["--passes", passes.to_str().unwrap()], "tuned");
    let (plain, expected) = size(&[], "o2");
    assert_eq!(status, expected);
    assert!(tuned < plain, "{tuned} bytes tuned, {plain} at -O2");
}

/// A counter is used where it is available, and the output says which
/// measure was used, and why another when it is.
#[test]
fn the_measure_used_is_said() {
    if !x86_64_linux() {
        eprintln!("skipped: x86-64 Linux executables do not run on this machine");
        return;
    }
    let dir = TempDir::new("measure");
    let src = dir.0.join("prog.ry-ir");
    std::fs::write(&src, PROGRAM).unwrap();
    let passes = dir.0.join("prog.passes");
    let tune = ryvex()
        .args(["ir", "tune"])
        .arg(&src)
        .args(["--measure", "instructions", "--budget", "2", "--runs", "1", "-o"])
        .arg(&passes)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&tune.stdout);
    assert!(tune.status.success(), "{text}\n{}", String::from_utf8_lossy(&tune.stderr));
    let line = text.lines().find(|l| l.trim_start().starts_with("measure: ")).unwrap_or_else(|| panic!("{text}"));
    let used = line.trim_start()["measure: ".len()..].split(',').next().unwrap();
    match used {
        "instructions" => assert!(text.contains("median Minsns"), "{text}"),
        "cpu" | "time" => assert!(line.contains("instructions asked, not available: instructions: "), "{line}"),
        _ => panic!("{line}"),
    }
    let written = std::fs::read_to_string(&passes).unwrap();
    assert!(written.contains(&format!("# measure: {used}, ")), "{written}");
    let bad = ryvex().args(["ir", "tune"]).arg(&src).args(["--measure", "wall"]).output().unwrap();
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--measure takes time, cpu, cycles or instructions"));
}
