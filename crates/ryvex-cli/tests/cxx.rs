//! `ryvex ir build` on the LLVM IR of a C++ program: the executable is
//! linked by the C++ compiler, for its runtime, and its exceptions unwind.

use std::path::Path;
use std::process::Command;

fn works(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn run(cmd: &mut Command) -> (String, String, Option<i32>) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

#[test]
fn builds_a_cpp_program_with_exceptions() {
    let unwinds = cfg!(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"));
    if !cfg!(target_os = "linux") || !unwinds {
        eprintln!("unwinding is not compiled for this host: skipped");
        return;
    }
    if !works("clang++") || !works("c++") {
        eprintln!("clang++ or c++ is missing: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ryvex-cli-cxx-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/cpp/exceptions/stdlib.cpp");
    let (ll, theirs, ours) = (dir.join("stdlib.ll"), dir.join("stdlib-clang"), dir.join("stdlib"));
    for level in ["-O0", "-O2"] {
        let (_, e, code) = run(Command::new("clang++").args([level, "-S", "-emit-llvm", "-o"]).arg(&ll).arg(&source));
        assert_eq!(code, Some(0), "clang++ {level}: {e}");
        let (_, e, code) = run(Command::new("clang++").arg(level).arg("-o").arg(&theirs).arg(&source));
        assert_eq!(code, Some(0), "clang++ {level}: {e}");
        let want = run(&mut Command::new(&theirs));
        for opt in ["-O0", "-O2"] {
            let (_, said, code) = run(Command::new(env!("CARGO_BIN_EXE_ryvex"))
                .args(["ir", "build"])
                .arg(&ll)
                .arg(opt)
                .arg("-o")
                .arg(&ours));
            assert_eq!(code, Some(0), "{level} {opt}: {said}");
            assert!(said.contains("linked by c++"), "{level} {opt}: {said}");
            let got = run(&mut Command::new(&ours));
            assert_eq!((&got.0, got.2), (&want.0, want.2), "{level} {opt}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
