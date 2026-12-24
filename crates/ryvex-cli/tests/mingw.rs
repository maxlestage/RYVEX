//! Windows with the conventions of MinGW-w64, linked by RYVEX alone:
//! `ryvex ir build` of the IR clang++ writes for the C++ programs that
//! throw (`tests/cpp` of ryvex-llvm), and `ryvex cc --target
//! x86_64-w64-mingw32` of C programs, with the run-time of a toolchain of
//! MinGW-w64.
//!
//! - x86-64: GCC's MinGW-w64 (Ubuntu's `g++-mingw-w64-x86-64-win32` and
//!   `mingw-w64-x86-64-dev`), under `$RYVEX_CROSS_ROOT/usr` or `/usr`. Each
//!   program built by RYVEX runs under wine and prints and ends as the one
//!   clang++ compiles and links with the same libraries (by the `ld` of
//!   `binutils-mingw-w64-x86-64`).
//! - ARM64: the libc++ of MSYS2's `clangarm64`, under
//!   `$RYVEX_CROSS_ROOT/usr/aarch64-w64-mingw32`. Nothing here runs Windows
//!   on ARM64: the executable of `ryvex ir build` is compared with the image
//!   `lld-link` links from the object of `ryvex ir build --object` and the
//!   same libraries (the same sections, directories and imports, as many
//!   functions in `.pdata`).
//!
//! A test whose tools or toolchain are missing says so and is skipped,
//! unless `CI` is set: there it fails. `RYVEX_LLVM_ONLY=name` builds only
//! the programs whose file name contains `name`.

#[path = "../../ryvex-codegen/tests/common/pe_summary.rs"]
mod pe_summary;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cli-mingw-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether the tests run in continuous integration, where every tool must
/// be there.
fn in_ci() -> bool {
    std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
}

/// A test that cannot run: skipped with a message, or failed in CI.
fn skip(test: &str, why: &str) {
    if in_ci() {
        panic!("{test}: {why} (CI is set: every tool must be there)");
    }
    eprintln!("{test}: {why}: skipped");
}

fn works(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd).args(args).output().is_ok_and(|o| o.status.success())
}

fn wine() -> Option<&'static str> {
    ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]))
}

/// Runs a command that must succeed; its standard error.
fn run(cmd: &mut Command) -> Result<String, String> {
    let o = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    if !o.status.success() {
        return Err(format!("{cmd:?}: {}\n{stderr}", o.status));
    }
    Ok(stderr)
}

fn ryvex(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ryvex")).args(args).current_dir(dir).output().unwrap()
}

/// Runs `ryvex` with arguments that must succeed; what it says.
fn ryvex_ok(dir: &Path, args: &[&str]) -> Result<String, String> {
    let o = ryvex(dir, args);
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    if o.status.success() { Ok(stderr) } else { Err(format!("ryvex {args:?}: {stderr}")) }
}

/// What `ryvex` says when it refuses.
fn refused(dir: &Path, args: &[&str]) -> String {
    let o = ryvex(dir, args);
    assert!(!o.status.success(), "ryvex {args:?} is accepted");
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Runs a Windows executable under wine, in its directory: what it prints
/// (to a file: the server wine starts keeps the pipes it is given open) and
/// its status. Killed after two minutes. A run that wine itself fails (`wine
/// client error`, when the machine is loaded) is run again, up to two times.
fn run_wine(wine: &str, exe: &Path) -> Result<(String, Option<i32>), String> {
    let mut outcome = run_wine_once(wine, exe)?;
    for _ in 0..2 {
        let errors = std::fs::read(exe.with_extension("stderr")).map_err(|e| e.to_string())?;
        if !String::from_utf8_lossy(&errors).contains("wine client error") {
            break;
        }
        outcome = run_wine_once(wine, exe)?;
    }
    Ok(outcome)
}

fn run_wine_once(wine: &str, exe: &Path) -> Result<(String, Option<i32>), String> {
    let out = exe.with_extension("stdout");
    let file = |p: &Path| std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()));
    // Wine 9 stops at once when TMPDIR is set.
    let mut child = Command::new(wine)
        .arg(exe)
        .current_dir(exe.parent().unwrap())
        .stdin(std::process::Stdio::null())
        .stdout(file(&out)?)
        .stderr(file(&exe.with_extension("stderr"))?)
        .env("WINEDEBUG", "-all")
        .env_remove("TMPDIR")
        .spawn()
        .map_err(|e| format!("{wine}: {e}"))?;
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if start.elapsed() > std::time::Duration::from_secs(120) {
            child.kill().map_err(|e| e.to_string())?;
            break child.wait().map_err(|e| e.to_string())?;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let stdout = String::from_utf8_lossy(&std::fs::read(&out).map_err(|e| e.to_string())?).into_owned();
    Ok((stdout, status.code()))
}

fn usr() -> PathBuf {
    Path::new(&std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into())).join("usr")
}

/// The C++ programs of ryvex-llvm's tests, and the flags of their first
/// line (`// flags: -std=c++14`).
fn programs() -> Vec<(PathBuf, Vec<String>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-llvm/tests/cpp");
    let only = std::env::var("RYVEX_LLVM_ONLY").unwrap_or_default();
    let mut out: Vec<PathBuf> = [root.join("exceptions"), root]
        .iter()
        .flat_map(|d| std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()))
        .filter(|p| p.extension().is_some_and(|e| e == "cpp"))
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(&only))
        .collect();
    out.sort();
    out.into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            let first = text.lines().next().unwrap_or("");
            let flags = first.strip_prefix("// flags:").map(|f| f.split_whitespace().map(String::from).collect());
            (p, flags.unwrap_or_default())
        })
        .collect()
}

/// `alloca.h`, which MinGW-w64 does not have: its `alloca` is in
/// `<malloc.h>`.
fn alloca_header(dir: &TempDir) -> PathBuf {
    let include = dir.path("include");
    std::fs::create_dir_all(&include).unwrap();
    std::fs::write(include.join("alloca.h"), "#include <malloc.h>\n").unwrap();
    include
}

/// GCC's MinGW-w64 for x86-64 under the root, and its `ld`; what is
/// missing.
fn gcc_mingw() -> Result<(PathBuf, PathBuf), String> {
    let usr = usr();
    let lib = usr.join("x86_64-w64-mingw32/lib");
    let has_gcc = std::fs::read_dir(usr.join("lib/gcc/x86_64-w64-mingw32"))
        .is_ok_and(|mut d| d.any(|e| e.unwrap().path().join("libstdc++.a").exists()));
    let ld = usr.join("bin/x86_64-w64-mingw32-ld");
    if !has_gcc || !lib.join("crt2.o").exists() || !ld.exists() {
        return Err(format!(
            "no MinGW-w64 of GCC under {} (g++-mingw-w64-x86-64-win32, mingw-w64-x86-64-dev, \
             binutils-mingw-w64-x86-64, or RYVEX_CROSS_ROOT)",
            usr.display()
        ));
    }
    Ok((usr, ld))
}

/// The environment of an `ld` unpacked under `RYVEX_CROSS_ROOT` rather
/// than installed: the libraries it was built with.
fn ld_env(usr: &Path) -> Vec<(String, String)> {
    let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
    if std::env::var_os("RYVEX_CROSS_ROOT").is_none() || !libs.is_dir() {
        return vec![];
    }
    let mut path = libs.display().to_string();
    if let Ok(old) = std::env::var("LD_LIBRARY_PATH") {
        path = format!("{path}:{old}");
    }
    vec![("LD_LIBRARY_PATH".into(), path)]
}

#[test]
fn cpp_programs_built_by_ryvex_ir_build_run_under_wine() {
    let test = "C++ of MinGW-w64 built by ryvex ir build";
    let Some(wine) = wine() else { return skip(test, "no wine") };
    if !works("clang++", &["--version"]) {
        return skip(test, "no clang++");
    }
    let (usr, ld) = match gcc_mingw() {
        Ok(found) => found,
        Err(why) => return skip(test, &why),
    };
    let dir = TempDir::new("x64");
    let include = alloca_header(&dir);
    let env = ld_env(&usr);
    let clang = || {
        let mut cmd = Command::new("clang++");
        cmd.arg("--target=x86_64-w64-mingw32").arg(format!("--sysroot={}", usr.display()));
        cmd.arg(format!("-I{}", include.display())).arg("-fno-stack-protector");
        cmd.envs(env.iter().map(|(k, v)| (k, v)));
        cmd
    };
    let mut failures = vec![];
    let mut ran = 0;
    for (src, flags) in programs() {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let mut check = || -> Result<(), String> {
                let (ll, reference, ours) = (
                    dir.path(&format!("{name}{level}.ll")),
                    dir.path(&format!("{name}{level}-clang.exe")),
                    dir.path(&format!("{name}{level}.exe")),
                );
                run(clang().args(&flags).arg(level).args(["-S", "-emit-llvm"]).arg(&src).arg("-o").arg(&ll))?;
                // The reference: clang++ alone, linked by GNU ld with the
                // same libraries, a stack of 8 MiB as RYVEX gives.
                let mut cmd = clang();
                cmd.args(&flags).arg(level).arg(&src).arg("-static").arg(format!("--ld-path={}", ld.display()));
                run(cmd.arg("-Wl,--stack,8388608").arg("-o").arg(&reference))?;
                let said = ryvex_ok(&dir.0, &["ir", "build", ll.to_str().unwrap(), "-o", ours.to_str().unwrap()])?;
                if !said.contains("linked by RYVEX, with the MinGW-w64 of") {
                    return Err(format!("ryvex ir build says: {said}"));
                }
                let want = run_wine(wine, &reference)?;
                let got = run_wine(wine, &ours)?;
                ran += 1;
                if got != want {
                    return Err(format!("built by RYVEX: {got:?}; by clang++: {want:?}"));
                }
                Ok(())
            };
            match check() {
                Ok(()) => eprintln!("ok   {name}.cpp {level}"),
                Err(e) => {
                    eprintln!("FAIL {name}.cpp {level}: {e}");
                    failures.push(format!("{name}.cpp {level}: {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    assert!(ran > 0);
    eprintln!("{ran} programs built by ryvex ir build ran under wine as those of clang++");
}

/// The libc++ of MSYS2's `clangarm64`: its root and the builtins of
/// compiler-rt.
fn libcxx_arm64() -> Result<(PathBuf, PathBuf), String> {
    let root = usr().join("aarch64-w64-mingw32");
    let need = ["include/c++/v1/exception", "lib/libc++.a", "lib/libunwind.a", "lib/crt2.o", "lib/libmingwex.a"];
    if let Some(missing) = need.iter().find(|f| !root.join(f).exists()) {
        return Err(format!(
            "no {} (the libc++ of MSYS2's clangarm64, or RYVEX_CROSS_ROOT)",
            root.join(missing).display()
        ));
    }
    let builtins = std::fs::read_dir(root.join("lib/clang"))
        .ok()
        .and_then(|d| {
            d.map(|e| e.unwrap().path().join("lib/windows/libclang_rt.builtins-aarch64.a")).find(|p| p.exists())
        })
        .ok_or("no libclang_rt.builtins-aarch64.a under lib/clang")?;
    Ok((root, builtins))
}

#[test]
fn cpp_programs_built_by_ryvex_ir_build_for_arm64_link_as_with_lld_link() {
    let test = "C++ of MinGW-w64 on ARM64 built by ryvex ir build";
    for tool in ["clang++", "lld-link"] {
        if !works(tool, &["--version"]) {
            return skip(test, &format!("no {tool}"));
        }
    }
    let (root, builtins) = match libcxx_arm64() {
        Ok(found) => found,
        Err(why) => return skip(test, &why),
    };
    let dir = TempDir::new("arm64");
    let include = alloca_header(&dir);
    let lib = root.join("lib");
    let mut failures = vec![];
    let mut compared = 0;
    for (src, flags) in programs() {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let mut check = || -> Result<(), String> {
                let ll = dir.path(&format!("{name}{level}.ll"));
                let mut cmd = Command::new("clang++");
                cmd.args(["--target=aarch64-w64-mingw32", "-fno-stack-protector", "-stdlib=libc++", "-Wno-#warnings"]);
                cmd.arg(format!("--sysroot={}", root.display())).arg(format!("-I{}", include.display()));
                run(cmd.args(&flags).arg(level).args(["-S", "-emit-llvm"]).arg(&src).arg("-o").arg(&ll))?;
                let (obj, ours, lld) = (
                    dir.path(&format!("{name}{level}.obj")),
                    dir.path(&format!("{name}{level}.exe")),
                    dir.path(&format!("{name}{level}-lld.exe")),
                );
                let ll = ll.to_str().unwrap();
                ryvex_ok(&dir.0, &["ir", "build", ll, "--object", "-o", obj.to_str().unwrap()])?;
                let said = ryvex_ok(&dir.0, &["ir", "build", ll, "-o", ours.to_str().unwrap()])?;
                if !said.contains("linked by RYVEX, with the MinGW-w64 of") {
                    return Err(format!("ryvex ir build says: {said}"));
                }
                // As clang++'s driver of MinGW runs lld-link.
                let mut files = vec![lib.join("crt2.o"), lib.join("crtbegin.o"), obj.clone()];
                files.extend([
                    lib.join("libc++.a"),
                    lib.join("libmingw32.a"),
                    builtins.clone(),
                    lib.join("libunwind.a"),
                ]);
                for l in ["moldname", "mingwex", "msvcrt", "advapi32", "shell32", "user32", "kernel32"] {
                    files.push(lib.join(format!("lib{l}.a")));
                }
                files.push(lib.join("crtend.o"));
                let mut cmd = Command::new("lld-link");
                cmd.args([
                    "-lldmingw",
                    "-machine:arm64",
                    "-subsystem:console",
                    "-auto-import",
                    "-runtime-pseudo-reloc",
                ]);
                cmd.args(["-alternatename:__image_base__=__ImageBase", "-nologo"]);
                run(cmd.arg(format!("-out:{}", lld.display())).args(&files))?;
                let got = pe_summary::summary(&std::fs::read(&ours).unwrap());
                let want = pe_summary::summary(&std::fs::read(&lld).unwrap());
                if got != want {
                    return Err(format!("by RYVEX {got:?}\nby lld-link {want:?}"));
                }
                compared += 1;
                Ok(())
            };
            match check() {
                Ok(()) => eprintln!("ok   {name}.cpp {level}"),
                Err(e) => {
                    eprintln!("FAIL {name}.cpp {level}: {e}");
                    failures.push(format!("{name}.cpp {level}: {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    assert!(compared > 0);
    eprintln!("{compared} executables of ryvex ir build for ARM64 compared with those of lld-link");
}

const MAIN_C: &str = r#"
#include <stdio.h>
#include <stdlib.h>
double half_up(double);
int twice(int);
extern int counter;
int main(int argc, char **argv) {
    counter += twice(argc);
    printf("%s %d %.1f\n", argc > 1 ? argv[1] : "none", counter, half_up(2.5));
    return counter;
}
"#;

const PART_C: &str = r#"
int counter = 40;
int twice(int x) { return 2 * x; }
"#;

/// `round` of C99, which msvcrt.dll does not have: `ryvex cc` rounds in
/// place (libmingwex gives it with `-fno-builtin`).
const ROUND_C: &str = r#"
double round(double);
double half_up(double x) { return round(x); }
"#;

#[test]
fn c_programs_of_ryvex_cc_for_mingw() {
    let test = "ryvex cc for MinGW-w64";
    let dir = TempDir::new("cc");
    for (name, text) in [("main.c", MAIN_C), ("part.c", PART_C), ("round.c", ROUND_C)] {
        dir.write(name, text);
    }
    // Refused whatever is installed.
    let e = refused(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", "--mingw", "/nowhere", "main.c"]);
    assert!(e.contains("no MinGW-w64 toolchain for x86_64-w64-mingw32: no crt2.o in /nowhere"), "{e}");
    let e = refused(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", "main.c", "-shared"]);
    assert!(e.contains("-shared: RYVEX makes position-independent code for Linux and FreeBSD"), "{e}");
    let e = refused(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", "main.c", "--import", "ucrtbase.dll:round"]);
    assert!(e.contains("name the import library of the DLL (-lNAME)"), "{e}");
    let e = refused(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", "main.c", "-Wl,--whole-archive"]);
    assert!(e.contains("-Wl,--whole-archive: not an option RYVEX's linker for MinGW reads"), "{e}");
    let out = ryvex(&dir.0, &["cc", "--target", "x86_64-pc-windows-gnu", "-dumpmachine"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "x86_64-w64-mingw32\n");

    let (usr, _) = match gcc_mingw() {
        Ok(found) => found,
        Err(why) => return skip(test, &why),
    };
    // Objects of the C files: COFF, linked with an archive of one of them
    // and a library of the toolchain.
    ryvex_ok(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", "-c", "part.c", "round.c"]).unwrap();
    let ar = ["llvm-ar", "ar"].into_iter().find(|a| works(a, &["--version"]));
    let archive = match ar {
        Some(ar) => {
            run(Command::new(ar).current_dir(&dir.0).args(["rcs", "libround.a", "round.obj"])).unwrap();
            vec!["-L.", "-lround"]
        }
        None => vec!["round.obj"],
    };
    let mut args = vec!["cc", "--target", "x86_64-w64-mingw32", "main.c", "part.obj"];
    args.extend(&archive);
    args.extend(["-lws2_32", "-Wl,--stack,0x800000", "-o", "linked.exe", "-O2"]);
    ryvex_ok(&dir.0, &args).unwrap();
    // Several C files at once, the toolchain named.
    let root = usr.display().to_string();
    let args =
        ["cc", "--target=x86_64-pc-windows-gnu", "--mingw", &root, "main.c", "part.c", "round.c", "-o", "all.exe"];
    ryvex_ok(&dir.0, &args).unwrap();
    // One C file: crt2.o calls its main, as for any program of MinGW.
    dir.write("one.c", "#include <stdio.h>\nint main(void) { puts(\"one\"); return 3; }\n");
    ryvex_ok(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", "one.c"]).unwrap();
    for exe in ["linked.exe", "all.exe", "a.exe"] {
        let image = std::fs::read(dir.path(exe)).unwrap();
        assert_eq!(pe_summary::summary(&image).machine, 0x8664, "{exe}");
    }
    let Some(wine) = wine() else { return skip(test, "no wine: the programs are linked, not run") };
    // The standard output of the C run-time of MinGW is in the text mode
    // of msvcrt.dll, as for the programs of GCC and clang: "\r\n".
    for exe in ["linked.exe", "all.exe"] {
        assert_eq!(run_wine(wine, &dir.path(exe)).unwrap(), ("none 42 3.0\r\n".to_string(), Some(42)), "{exe}");
    }
    assert_eq!(run_wine(wine, &dir.path("a.exe")).unwrap(), ("one\r\n".to_string(), Some(3)));
}

/// The trigonometric and hyperbolic functions of `<complex.h>` and their
/// inverses, on the three types, by their names and by `<tgmath.h>`: those
/// of libmingwex, with the values of the mathematical functions at 0.6 -
/// 1.3i (computed apart, by Python).
const COMPLEX_C: &str = r#"
#include <complex.h>
#include <stdio.h>
#include <tgmath.h>
static double far(double _Complex a, double _Complex b) { return cabs(a - b); }
#define SHOW(name) { \
    double _Complex r = (name)(z); \
    float _Complex f = name##f(CMPLXF(0.6f, -1.3f)); \
    long double _Complex l = name##l(CMPLXL(0.6, -1.3)); \
    printf(#name " %.9f %.9f\n", creal(r), cimag(r)); \
    if (far(r, f) > 1e-5 || far(r, l) > 1e-14) printf("another value on another type\n"); }
int main(void) {
    volatile double re = 0.6, im = -1.3;
    double _Complex z = CMPLX(re, im);
    SHOW(csin)
    SHOW(ccos)
    SHOW(ctan)
    SHOW(casin)
    SHOW(cacos)
    SHOW(catan)
    SHOW(csinh)
    SHOW(ccosh)
    SHOW(ctanh)
    SHOW(casinh)
    SHOW(cacosh)
    SHOW(catanh)
    if ((sin(z)) != (csin)(z) || (atanh(z)) != (catanh)(z)) printf("not the function on complex numbers\n");
    return 0;
}
"#;

const COMPLEX_VALUES: &str = "\
csin 1.112861886 -1.401735513
ccos 1.626665708 0.958978860
ctan 0.130695775 -0.938773093
casin 0.358321549 -1.131084927
cacos 1.212474778 1.131084927
catan 1.144813163 -0.632540810
csinh 0.170304087 -1.142264715
ccosh 0.317110557 -0.613452770
ctanh 1.582631450 -0.540489944
casinh 0.983497945 -1.021852770
cacosh 1.131084927 -1.212474778
catanh 0.207933336 -0.977306975
";

/// They are not in msvcrt.dll: a program that calls one is refused without
/// the libraries of MinGW-w64, with the reason, for both processors; one
/// that only includes the headers is linked.
#[test]
fn the_functions_on_complex_numbers_of_mingw() {
    let test = "<complex.h> with the libraries of MinGW-w64";
    let dir = TempDir::new("complex");
    dir.write("complex.c", COMPLEX_C);
    dir.write("none.c", "#include <complex.h>\n#include <tgmath.h>\nint main(void) { return (int)sqrt(1764.0); }\n");
    for target in ["x86_64-windows", "aarch64-windows"] {
        let e = refused(&dir.0, &["cc", "--target", target, "complex.c", "-o", "refused.exe"]);
        assert!(e.contains(": msvcrt.dll does not have it, which has no function on complex numbers"), "{e}");
        assert!(e.contains("undefined symbol c") && e.contains("--mingw ROOT"), "{e}");
        assert!(!dir.path("refused.exe").exists());
        ryvex_ok(&dir.0, &["cc", "--target", target, "none.c", "-o", "none.exe"]).unwrap();
    }
    if let Err(why) = gcc_mingw() {
        return skip(test, &why);
    }
    for level in ["-O0", "-O2"] {
        let exe = format!("complex{level}.exe");
        ryvex_ok(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", level, "complex.c", "-o", &exe]).unwrap();
        let Some(wine) = wine() else { return skip(test, "no wine: the program is linked, not run") };
        let want = COMPLEX_VALUES.replace('\n', "\r\n");
        assert_eq!(run_wine(wine, &dir.path(&exe)).unwrap(), (want, Some(0)), "{level}");
    }
}

/// The functions the loader calls for each thread, those of a C program in
/// its sections `.CRT$XL...` among those of the run-time of MinGW: the
/// table and the directory are those of its library.
#[test]
fn functions_the_loader_calls_beside_those_of_mingw() {
    let test = "functions of the threads with MinGW-w64";
    if let Err(why) = gcc_mingw() {
        return skip(test, &why);
    }
    let dir = TempDir::new("calls");
    dir.write("calls.c", include_str!("../../ryvex-c/tests/windows/thread_calls.c"));
    for level in ["-O0", "-O2"] {
        let exe = format!("calls{level}.exe");
        ryvex_ok(&dir.0, &["cc", "--target", "x86_64-w64-mingw32", level, "calls.c", "-o", &exe]).unwrap();
        let Some(wine) = wine() else { return skip(test, "no wine: the program is linked, not run") };
        let want = "b1 c1 d1 main 1\nb2 c2 d2 thread 5\nb3:105 c3 d3 b2 c2 d2 thread 6\n\
                    b3:106 c3 d3 ends\n";
        let (printed, status) = run_wine(wine, &dir.path(&exe)).unwrap();
        // The last calls, at the end of the program: Windows makes them,
        // Wine 9 does not, for an executable.
        let printed = printed.strip_suffix("b0:0 c0 d0 \n").unwrap_or(&printed);
        assert_eq!((printed, status), (want, Some(0)), "{level}");
    }
}

#[test]
fn c_programs_of_ryvex_cc_for_mingw_on_arm64() {
    let test = "ryvex cc for MinGW-w64 on ARM64";
    if let Err(why) = libcxx_arm64() {
        return skip(test, &why);
    }
    let dir = TempDir::new("cc-arm64");
    for (name, text) in [("main.c", MAIN_C), ("part.c", PART_C), ("round.c", ROUND_C)] {
        dir.write(name, text);
    }
    ryvex_ok(&dir.0, &["cc", "--target", "aarch64-w64-mingw32", "main.c", "part.c", "round.c", "-o", "p.exe"]).unwrap();
    let s = pe_summary::summary(&std::fs::read(dir.path("p.exe")).unwrap());
    assert_eq!(s.machine, 0xaa64);
    // printf from the C library of the toolchain: msvcrt.dll, or the
    // UCRT (`api-ms-win-crt-stdio-l1-1-0.dll`) whose libmsvcrt.a MSYS2 has.
    let printf = s.imports.iter().any(|(dll, f)| dll.ends_with(".dll") && f.iter().any(|f| f.contains("printf")));
    assert!(printf, "{:?}", s.imports);
}

#[test]
fn what_the_link_with_mingw_refuses() {
    let dir = TempDir::new("refused");
    let ll = dir.write(
        "throws.ll",
        "target triple = \"x86_64-w64-windows-gnu\"\n\
         declare i32 @__gxx_personality_seh0(...)\n\
         declare void @may_throw()\n\
         define i32 @main() personality ptr @__gxx_personality_seh0 {\n\
         entry:\n  invoke void @may_throw() to label %done unwind label %pad\n\
         pad:\n  %lp = landingpad { ptr, i32 } cleanup\n  resume { ptr, i32 } %lp\n\
         done:\n  ret i32 0\n}\n",
    );
    let ll = ll.to_str().unwrap();
    let e = refused(&dir.0, &["ir", "build", ll, "--mingw", "/nowhere"]);
    assert!(e.contains("no MinGW-w64 toolchain for x86_64-w64-mingw32: no crt2.o in /nowhere"), "{e}");
    let e = refused(&dir.0, &["ir", "build", ll, "--mingw", "/nowhere", "--object"]);
    assert!(e.contains("--mingw names the toolchain a Windows executable of LLVM IR is linked with"), "{e}");
    let e = refused(&dir.0, &["ir", "build", ll, "--mingw", "/nowhere", "--target", "x86_64-linux"]);
    assert!(e.contains("not for x86_64-linux"), "{e}");
    // The object needs no toolchain.
    ryvex_ok(&dir.0, &["ir", "build", ll, "--object", "-o", "throws.obj"]).unwrap();
}
