//! What the processor has, asked by a program at run time
//! (`__builtin_cpu_supports`, `__builtin_cpu_is` and `__builtin_cpu_init` on
//! x86): the programs of `ryvex cc` say of this processor, and of those QEMU
//! imitates, what those of gcc and clang say, on x86-64, i686 and Windows
//! (under Wine), linked by the C compiler or by RYVEX alone.
//!
//! `tests/simd/cpu.c` makes the answers of the processor itself: that a
//! system that does not keep the registers of AVX hides it.

mod cross;

use cross::{Cross, HOST, I686, TempDir, works};
use std::process::Command;

/// Names that every version of gcc and clang still used knows.
const SUPPORTS: &str = "cmov mmx popcnt sse sse2 sse3 ssse3 sse4.1 sse4.2 avx avx2 sse4a fma4 xop fma avx512f bmi bmi2 \
                        aes pclmul avx512vl avx512bw avx512dq avx512cd avx512vbmi avx512ifma avx512vpopcntdq \
                        avx512vbmi2 gfni vpclmulqdq avx512vnni avx512bitalg";
const IS: &str = "intel amd atom slm core2 corei7 nehalem westmere sandybridge ivybridge haswell broadwell skylake \
                  skylake-avx512 cannonlake icelake-client icelake-server cascadelake tigerlake cooperlake \
                  sapphirerapids alderlake amdfam17h znver1 znver2 znver3";

/// A program that prints those of the names that are there.
fn program(supports: &[&str], is: &[&str]) -> String {
    let mut out = String::from("int printf(const char *, ...);\nint main(void) {\n    __builtin_cpu_init();\n");
    for (ask, names) in [("supports", supports), ("is", is)] {
        for name in names {
            out += &format!("    if (__builtin_cpu_{ask}(\"{name}\")) printf(\"{ask} {name}\\n\");\n");
        }
    }
    out + "    return 0;\n}\n"
}

fn builds(dir: &TempDir, args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn refused(dir: &TempDir, target: &str, code: &str, why: &str) {
    std::fs::write(dir.0.join("r.c"), code).unwrap();
    let args = ["cc", "--target", target, "-c", "r.c", "-o", "r.o"];
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(&dir.0).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains(why), "{code}\n{why}: {said}");
}

/// What a program prints, by this processor or by one of QEMU.
fn printed(dir: &TempDir, program: &str, cpu: Option<&str>) -> String {
    let path = dir.0.join(program);
    let mut run = match cpu {
        Some(cpu) => {
            let mut qemu = Command::new("qemu-x86_64");
            qemu.args(["-cpu", cpu]).arg(path);
            qemu
        }
        None => Command::new(path),
    };
    let out = run.output().unwrap();
    assert!(out.status.success(), "{program} {cpu:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn the_processors_of_gcc_and_clang() {
    let dir = TempDir::new("cpu");
    let Some(host) = Cross::find(&HOST, &dir) else { return };
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        return;
    }
    let (supports, is): (Vec<&str>, Vec<&str>) = (SUPPORTS.split(' ').collect(), IS.split(' ').collect());
    let (all_supports, all_is) = ryvex_c::cpuid::names();
    assert!(supports.iter().all(|n| all_supports.contains(n)) && is.iter().all(|n| all_is.contains(n)));
    std::fs::write(dir.0.join("p.c"), program(&supports, &is)).unwrap();
    std::fs::write(dir.0.join("all.c"), program(&all_supports, &all_is)).unwrap();
    for level in ["-O0", "-O2"] {
        builds(&dir, &["--target", "x86_64", level, "p.c", "-o", &format!("ryvex{level}")]);
        builds(&dir, &["--target", "x86_64", level, "-static", "all.c", "-o", &format!("all{level}")]);
    }
    let mut others = vec![];
    for (compiler, options) in [("gcc", &["-w"][..]), ("clang", &["-w", "--rtlib=libgcc"])] {
        let mut command = Command::new(compiler);
        let command = command.args(options).args(["p.c", "-o", compiler]).current_dir(&dir.0);
        if works(compiler, &["--version"]) && command.output().unwrap().status.success() {
            others.push(compiler);
        } else {
            eprintln!("{compiler}: skipped: not here");
        }
    }
    let mut processors = vec![None];
    if works("qemu-x86_64", &["--version"]) {
        // (Those of `Penryn` and before have no `popcnt`, `max` no `fma4`.)
        processors.extend(
            ["qemu64", "Conroe", "Penryn", "Nehalem", "SandyBridge", "Haswell", "Skylake-Client", "EPYC", "max"]
                .map(Some),
        );
        // The C library of a system may be made for later processors than
        // those (Ubuntu has one for x86-64-v3): no program that is linked to
        // it runs on them, whatever compiler made it.
        std::fs::write(dir.0.join("empty.c"), "int main(void) { return 0; }\n").unwrap();
        host.clang(&dir, &["empty.c", "-o", "empty"]);
        let empty = dir.0.join("empty");
        processors.retain(|cpu| {
            let Some(cpu) = cpu else { return true };
            let runs = Command::new("qemu-x86_64").args(["-cpu", cpu]).arg(&empty).output().unwrap().status.success();
            if !runs {
                eprintln!("{cpu}: skipped: the C library of this system does not run on it");
            }
            runs
        });
        assert!(processors.contains(&Some("max")), "nothing runs on the processor of QEMU that has everything");
    }
    for cpu in processors {
        let ours = printed(&dir, "ryvex-O2", cpu);
        assert_eq!(printed(&dir, "ryvex-O0", cpu), ours, "{cpu:?}");
        assert!(ours.contains("supports sse2\n"), "{cpu:?}: {ours}");
        for other in &others {
            assert_eq!(ours, printed(&dir, other, cpu), "{cpu:?}: against {other}");
        }
        let all = printed(&dir, "all-O2", cpu);
        assert_eq!(printed(&dir, "all-O0", cpu), all);
        assert!(ours.lines().all(|l| all.contains(&format!("{l}\n"))), "{cpu:?}: {ours}{all}");
    }
}

/// The same answers on i686 and on Windows, where no library has them.
#[test]
fn i686_and_windows() {
    let dir = TempDir::new("cpu-others");
    if Cross::find(&HOST, &dir).is_none() || !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        return;
    }
    let (supports, is) = ryvex_c::cpuid::names();
    std::fs::write(dir.0.join("all.c"), program(&supports, &is)).unwrap();
    builds(&dir, &["--target", "x86_64", "-O2", "all.c", "-o", "all"]);
    let wanted = printed(&dir, "all", None);
    let i686 = Cross::find(&I686, &dir);
    let wine = ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]));
    for level in ["-O0", "-O2"] {
        if let Some(c) = &i686 {
            for place in ["-fPIC", "-fno-pic"] {
                builds(&dir, &["--target", "i686", level, place, "-static", "all.c", "-o", "all32"]);
                // By the processor itself if the kernel runs programs of
                // i686: QEMU has a processor of its own.
                match Command::new(dir.0.join("all32")).output() {
                    Ok(o) if o.status.success() => {
                        assert_eq!(String::from_utf8_lossy(&o.stdout), wanted, "i686 {level} {place}");
                    }
                    _ => {
                        let (status, out) = c.run(&dir, "all32");
                        assert!(status == Some(0) && out.contains("supports sse2\n"), "i686 {level}: {out}");
                    }
                }
            }
        }
        builds(&dir, &["--target", "x86_64-windows", level, "all.c", "-o", "all.exe"]);
        let Some(wine) = wine else { continue };
        // (Wine itself fails now and then on a busy machine.)
        let done = (0..3).any(|_| {
            let file = std::fs::File::create(dir.0.join("printed")).unwrap();
            let mut run = Command::new(wine);
            run.arg("all.exe").env("WINEDEBUG", "-all").env_remove("TMPDIR").current_dir(&dir.0);
            run.stdout(file).stderr(std::process::Stdio::null()).status().unwrap().success()
        });
        assert!(done, "Windows {level}");
        let got = std::fs::read_to_string(dir.0.join("printed")).unwrap().replace('\r', "");
        assert_eq!(got, wanted, "Windows {level}");
    }
}

/// A system that does not keep the registers of an extension hides it.
#[test]
fn what_the_system_keeps() {
    let dir = TempDir::new("cpu-system");
    if Cross::find(&HOST, &dir).is_none() || !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        return;
    }
    std::fs::write(dir.0.join("cpu.c"), include_str!("simd/cpu.c")).unwrap();
    for level in ["-O0", "-O2"] {
        builds(&dir, &["--target", "x86_64", level, "cpu.c", "-o", "cpu"]);
        let out = Command::new(dir.0.join("cpu")).output().unwrap();
        if out.status.code() == Some(77) {
            eprintln!("skipped: 'cpuid' cannot be refused to a program here");
            return;
        }
        assert_eq!(String::from_utf8_lossy(&out.stdout), "0 bad\n", "{level}");
        assert!(out.status.success(), "{level}");
    }
}

#[test]
fn what_is_refused() {
    let dir = TempDir::new("cpu-refused");
    let ask = |what: &str| format!("int f(const char *s) {{ return __builtin_cpu_{what}; }}\n");
    refused(&dir, "x86_64", &ask("supports(\"avx3\")"), "\"avx3\" is not an extension of x86");
    refused(&dir, "x86_64", &ask("supports(\"haswell\")"), "\"haswell\" is not an extension of x86");
    refused(&dir, "x86_64", &ask("is(\"avx2\")"), "\"avx2\" is not a processor of x86");
    refused(&dir, "i686", &ask("is(\"\")"), "\"\" is not a processor of x86");
    refused(&dir, "x86_64", &ask("supports(s)"), "is a string literal");
    refused(&dir, "x86_64", &ask("init(1)"), "expected ')'");
    for target in ["aarch64", "riscv64"] {
        refused(&dir, target, &ask("supports(\"sve\")"), "is there on x86 only");
    }
}
