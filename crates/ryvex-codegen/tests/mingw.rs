//! The linker of MinGW-w64 conventions ([`ryvex_codegen::mingw`]) with the
//! toolchains of MinGW: C++ programs that throw (`tests/cpp` of ryvex-llvm)
//! compiled by clang++, then linked by RYVEX with the C run-time, the C++
//! library and the import libraries of the toolchain.
//!
//! - x86-64: libstdc++ and libgcc of GCC's MinGW-w64 (Ubuntu's
//!   `g++-mingw-w64-x86-64-win32`, `mingw-w64-x86-64-dev`, and the `ld` of
//!   `binutils-mingw-w64-x86-64`), under `usr/lib/gcc/x86_64-w64-mingw32`
//!   and `usr/x86_64-w64-mingw32`. Each program, at `-O0` and `-O2`, is
//!   linked by GNU ld and by RYVEX, and both run under wine: they print the
//!   same and end the same, with the imports of GNU ld (or of ld.lld, whose
//!   rule for archives RYVEX follows, where the two differ). So does a C program that reads variables of
//!   `msvcrt.dll` without `__declspec(dllimport)` (auto-import: through
//!   `.refptr`, and through addresses in its data that the run-time
//!   relocates) and with it.
//! - ARM64: libc++, libunwind and the C run-time of MSYS2's `clangarm64`
//!   (as `tests/windows_arm64.rs` of ryvex-llvm finds them), under
//!   `usr/aarch64-w64-mingw32`. Nothing here runs Windows on ARM64: each
//!   program is linked by `lld-link` and by RYVEX, and the two images are
//!   compared: the same imports from the same libraries, as many functions
//!   in `.pdata`, the same sections, the same directories. Linked with the
//!   DLL of libc++ (`libc++.dll.a`), the variables RYVEX auto-imports are
//!   those `lld-link -verbose` names.
//!
//! The toolchains are found under `$RYVEX_CROSS_ROOT/usr`, or `/usr`. A test
//! whose tools are missing says so and is skipped, unless `CI` is set: there
//! it fails. `RYVEX_LLVM_ONLY=name` builds only the programs whose file name
//! contains `name`.

#[path = "common/pe_summary.rs"]
mod pe_summary;

use pe_summary::summary;
use ryvex_codegen::mingw::{self, Input, Linked, Options};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-mingw-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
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

/// Runs a command; its standard error, or what failed.
fn run(cmd: &mut Command) -> Result<String, String> {
    let o = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    if !o.status.success() {
        return Err(format!("{cmd:?}: {}\n{stderr}", o.status));
    }
    Ok(stderr)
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

/// Links files with RYVEX.
fn link(files: &[PathBuf], exe: &Path) -> Result<Linked, String> {
    let bytes: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(f).map_err(|e| format!("{}: {e}", f.display())))
        .collect::<Result<_, _>>()?;
    let names: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
    let inputs: Vec<Input> = names.iter().zip(&bytes).map(|(name, bytes)| Input { name, bytes }).collect();
    let linked = mingw::link(&inputs, &Options::default()).map_err(|e| format!("RYVEX: {}", e.0))?;
    std::fs::write(exe, &linked.image).unwrap();
    Ok(linked)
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

/// GCC's MinGW-w64 for x86-64: the files a static link of C++ needs, in the
/// order of GNU ld's command, and the flags of clang++ for the root.
struct Gcc {
    usr: PathBuf,
    files: Vec<PathBuf>,
    ld: PathBuf,
    /// The environment of an `ld` unpacked rather than installed.
    env: Vec<(String, String)>,
    include: PathBuf,
}

impl Gcc {
    fn find(dir: &TempDir) -> Result<Gcc, String> {
        let usr = usr();
        let lib = usr.join("x86_64-w64-mingw32/lib");
        let gcc = std::fs::read_dir(usr.join("lib/gcc/x86_64-w64-mingw32"))
            .ok()
            .and_then(|d| d.map(|e| e.unwrap().path()).find(|p| p.join("libstdc++.a").exists()))
            .ok_or(format!(
                "no libstdc++ of MinGW-w64 under {} (g++-mingw-w64-x86-64-win32, or RYVEX_CROSS_ROOT)",
                usr.display()
            ))?;
        let ld = usr.join("bin/x86_64-w64-mingw32-ld");
        if !ld.exists() || !lib.join("crt2.o").exists() {
            return Err(format!(
                "no {} or {} (binutils-mingw-w64-x86-64, mingw-w64-x86-64-dev)",
                ld.display(),
                lib.display()
            ));
        }
        let mut files = vec![lib.join("crt2.o"), gcc.join("crtbegin.o")];
        files.push(gcc.join("libstdc++.a"));
        files.push(lib.join("libmingw32.a"));
        files.extend([gcc.join("libgcc.a"), gcc.join("libgcc_eh.a")]);
        for l in ["moldname", "mingwex", "msvcrt", "advapi32", "shell32", "user32", "kernel32"] {
            files.push(lib.join(format!("lib{l}.a")));
        }
        files.push(gcc.join("crtend.o"));
        let mut env = vec![];
        let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
        if std::env::var_os("RYVEX_CROSS_ROOT").is_some() && libs.is_dir() {
            let mut path = libs.into_os_string().into_string().unwrap();
            if let Ok(old) = std::env::var("LD_LIBRARY_PATH") {
                path = format!("{path}:{old}");
            }
            env.push(("LD_LIBRARY_PATH".to_string(), path));
        }
        let include = dir.path("include");
        std::fs::create_dir_all(&include).unwrap();
        std::fs::write(include.join("alloca.h"), "#include <malloc.h>\n").unwrap();
        Ok(Gcc { usr, files, ld, env, include })
    }

    fn clang(&self, driver: &str) -> Command {
        let mut cmd = Command::new(driver);
        cmd.arg("--target=x86_64-w64-mingw32").arg(format!("--sysroot={}", self.usr.display()));
        cmd.arg(format!("-I{}", self.include.display())).arg("-fno-stack-protector");
        cmd.envs(self.env.iter().map(|(k, v)| (k, v)));
        cmd
    }

    /// The reference: linked by GNU ld, through clang++'s driver, with a
    /// stack of 8 MiB as RYVEX gives.
    fn link_gnu(&self, object: &Path, exe: &Path) -> Result<(), String> {
        let mut cmd = self.clang("clang++");
        cmd.arg("-static").arg(format!("--ld-path={}", self.ld.display())).arg(object);
        cmd.arg("-o").arg(exe).arg("-Wl,--stack,8388608");
        run(&mut cmd).map(|_| ())
    }

    /// The same link by ld.lld, whose rule for archives RYVEX follows: the
    /// first archive that names a symbol gives it, where GNU ld takes a
    /// symbol a member needs from the archive of that member when it names
    /// it (`ldexp`, which `pow.o` of the `libmsvcrt.a` of mingw-w64 13
    /// calls: GNU ld imports it from `msvcrt.dll`, ld.lld and RYVEX take it
    /// from `libmingwex.a`).
    fn link_lld(&self, object: &Path, exe: &Path) -> Result<(), String> {
        let mut cmd = self.clang("clang++");
        cmd.arg("-static").arg("-fuse-ld=lld").arg(object);
        cmd.arg("-o").arg(exe).arg("-Wl,--stack,8388608");
        run(&mut cmd).map(|_| ())
    }

    fn link_ryvex(&self, object: &Path, exe: &Path) -> Result<Linked, String> {
        let mut files = vec![self.files[0].clone(), self.files[1].clone(), object.to_path_buf()];
        files.extend(self.files[2..].iter().cloned());
        link(&files, exe)
    }
}

fn wine() -> Option<&'static str> {
    ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w, &["--version"]))
}

/// Variables of `msvcrt.dll`: read through `.refptr` and with their
/// addresses in the data (auto-import), and through `__imp_`.
const DATA_IMPORTS: &str = r#"
#include <stdio.h>
extern int _daylight;
extern long _timezone;
extern char *_tzname[2];
extern char **_environ;
void _tzset(void);
extern __declspec(dllimport) int _fmode;
long *tz_address = &_timezone;
char ***environ_address = &_environ;
struct { int *daylight; char **names; } table = { &_daylight, _tzname };

int main(void) {
    _tzset();
    printf("%d %d %d %d\n", tz_address == &_timezone, environ_address == &_environ,
           table.daylight == &_daylight, table.names == _tzname);
    printf("%ld %d %d\n", *tz_address, *table.daylight, table.names[0] != 0);
    printf("%d %d\n", _environ != 0 && _environ[0] != 0, _fmode);
    return 0;
}
"#;

#[test]
fn x86_64_programs_linked_by_ryvex_run_as_those_of_gnu_ld() {
    let test = "x86-64 MinGW linked by RYVEX";
    let Some(wine) = wine() else { return skip(test, "no wine") };
    if !works("clang++", &["--version"]) {
        return skip(test, "no clang++");
    }
    let dir = TempDir::new("x64");
    let gcc = match Gcc::find(&dir) {
        Ok(g) => g,
        Err(why) => return skip(test, &why),
    };
    // The files `ryvex ir build` and `ryvex cc` link a program of MinGW
    // with are these, in this order.
    let toolchain = mingw::sysroot::Sysroot::find(ryvex_codegen::Arch::X86_64, Some(&gcc.usr)).unwrap();
    let program = dir.path("program.o");
    let mut files = vec![gcc.files[0].clone(), gcc.files[1].clone(), program.clone()];
    files.extend(gcc.files[2..].iter().cloned());
    assert_eq!(toolchain.link_files(std::slice::from_ref(&program), true).unwrap(), files);
    let mut failures = vec![];
    let mut ran = 0;
    let mut check = |name: &str, compile: &mut dyn FnMut(&Path) -> Result<(), String>| -> Result<Linked, String> {
        let o = dir.path(&format!("{name}.o"));
        compile(&o)?;
        let (gnu, ours) = (dir.path(&format!("{name}-gnu.exe")), dir.path(&format!("{name}.exe")));
        gcc.link_gnu(&o, &gnu)?;
        let linked = gcc.link_ryvex(&o, &ours)?;
        let want = run_wine(wine, &gnu)?;
        let got = run_wine(wine, &ours)?;
        ran += 1;
        if got != want {
            return Err(format!("linked by RYVEX: {got:?}; by GNU ld: {want:?}"));
        }
        let (s, gnu_s) = (summary(&linked.image), summary(&std::fs::read(&gnu).unwrap()));
        if s.imports != gnu_s.imports {
            let lld = dir.path(&format!("{name}-lld.exe"));
            gcc.link_lld(&o, &lld)?;
            let lld_s = summary(&std::fs::read(&lld).unwrap());
            if s.imports != lld_s.imports {
                return Err(format!(
                    "imports: {:?}; by GNU ld: {:?}; by ld.lld: {:?}",
                    s.imports, gnu_s.imports, lld_s.imports
                ));
            }
        }
        Ok(linked)
    };
    for (src, flags) in programs() {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let mut compile = |o: &Path| {
                run(gcc.clang("clang++").args(&flags).arg(level).arg("-c").arg(&src).arg("-o").arg(o)).map(|_| ())
            };
            match check(&format!("{name}{level}"), &mut compile) {
                Ok(_) => eprintln!("ok   {name}.cpp {level}"),
                Err(e) => {
                    eprintln!("FAIL {name}.cpp {level}: {e}");
                    failures.push(format!("{name}.cpp {level}: {e}"));
                }
            }
        }
    }
    let c = dir.path("data_imports.c");
    std::fs::write(&c, DATA_IMPORTS).unwrap();
    let mut compile = |o: &Path| run(gcc.clang("clang").arg("-O1").arg("-c").arg(&c).arg("-o").arg(o)).map(|_| ());
    match check("data_imports", &mut compile) {
        Ok(linked) => {
            assert_eq!(linked.auto_imported, ["_daylight", "_environ", "_timezone", "_tzname"]);
            assert_eq!(linked.pseudo_relocations, 4, "the addresses of the four in the data");
            eprintln!("ok   data_imports.c");
        }
        Err(e) => failures.push(format!("data_imports.c: {e}")),
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    assert!(ran > 0);
    eprintln!("{ran} programs linked by RYVEX ran under wine as those of GNU ld");
}

/// MSYS2's libc++ for ARM64 and the files of a link, as clang++'s driver of
/// MinGW gives them to `lld-link`.
struct Libcxx {
    root: PathBuf,
    builtins: PathBuf,
    include: PathBuf,
}

impl Libcxx {
    fn find(dir: &TempDir) -> Result<Libcxx, String> {
        let root = usr().join("aarch64-w64-mingw32");
        let need = ["include/c++/v1/exception", "lib/libc++.a", "lib/libc++.dll.a", "lib/crt2.o", "lib/libmingwex.a"];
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
        let include = dir.path("include");
        std::fs::create_dir_all(&include).unwrap();
        std::fs::write(include.join("alloca.h"), "#include <malloc.h>\n").unwrap();
        Ok(Libcxx { root, builtins, include })
    }

    /// The files of a link: the C run-time, the objects, the libraries,
    /// libc++ and libunwind static or from their DLLs.
    fn files(&self, objects: &[&Path], dll: bool) -> Vec<PathBuf> {
        let lib = self.root.join("lib");
        let mut files = vec![lib.join("crt2.o"), lib.join("crtbegin.o")];
        files.extend(objects.iter().map(|o| o.to_path_buf()));
        let (cxx, unwind) = if dll { ("libc++.dll.a", "libunwind.dll.a") } else { ("libc++.a", "libunwind.a") };
        files.extend([lib.join(cxx), lib.join("libmingw32.a"), self.builtins.clone(), lib.join(unwind)]);
        for l in ["moldname", "mingwex", "msvcrt", "advapi32", "shell32", "user32", "kernel32"] {
            files.push(lib.join(format!("lib{l}.a")));
        }
        files.push(lib.join("crtend.o"));
        files
    }

    /// Links with `lld-link`; what `-verbose` says.
    fn lld(&self, files: &[PathBuf], exe: &Path) -> Result<String, String> {
        let mut cmd = Command::new("lld-link");
        cmd.args(["-lldmingw", "-machine:arm64", "-subsystem:console", "-auto-import", "-runtime-pseudo-reloc"]);
        cmd.args(["-alternatename:__image_base__=__ImageBase", "-nologo", "-verbose"]);
        cmd.arg(format!("-out:{}", exe.display())).args(files);
        run(&mut cmd)
    }
}

#[test]
fn arm64_programs_linked_by_ryvex_as_lld_links_them() {
    let test = "ARM64 MinGW linked by RYVEX";
    for tool in ["clang++", "lld-link"] {
        if !works(tool, &["--version"]) {
            return skip(test, &format!("no {tool}"));
        }
    }
    let dir = TempDir::new("arm64");
    let cxx = match Libcxx::find(&dir) {
        Ok(c) => c,
        Err(why) => return skip(test, &why),
    };
    let mut failures = vec![];
    let mut compared = 0;
    let mut auto_imported = 0;
    for (src, flags) in programs() {
        let name = src.file_stem().unwrap().to_string_lossy().into_owned();
        for level in ["-O0", "-O2"] {
            let mut check = || -> Result<(), String> {
                let o = dir.path(&format!("{name}{level}.o"));
                let mut cmd = Command::new("clang++");
                cmd.args(["--target=aarch64-w64-mingw32", "-fno-stack-protector", "-stdlib=libc++", "-Wno-#warnings"]);
                cmd.arg(format!("--sysroot={}", cxx.root.display())).arg(format!("-I{}", cxx.include.display()));
                run(cmd.args(&flags).arg(level).arg("-c").arg(&src).arg("-o").arg(&o))?;
                for dll in [false, true] {
                    let what = if dll { "-dll" } else { "" };
                    let files = cxx.files(&[&o], dll);
                    let (lld, ours) = (
                        dir.path(&format!("{name}{level}{what}-lld.exe")),
                        dir.path(&format!("{name}{level}{what}.exe")),
                    );
                    let log = cxx.lld(&files, &lld)?;
                    let linked = link(&files, &ours)?;
                    let (s, want) = (summary(&linked.image), summary(&std::fs::read(&lld).unwrap()));
                    if s != want {
                        return Err(format!("{what}: by RYVEX {s:?}\nby lld-link {want:?}"));
                    }
                    // `Automatically importing NAME from DLL`.
                    let mut by_lld: Vec<&str> = log
                        .lines()
                        .filter_map(|l| l.split("Automatically importing ").nth(1))
                        .filter_map(|l| l.split(' ').next())
                        .collect();
                    by_lld.sort();
                    by_lld.dedup();
                    if linked.auto_imported != by_lld {
                        return Err(format!(
                            "{what}: auto-imported {:?}, by lld-link {by_lld:?}",
                            linked.auto_imported
                        ));
                    }
                    auto_imported += linked.auto_imported.len();
                    compared += 1;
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
    assert!(compared > 0);
    if std::env::var("RYVEX_LLVM_ONLY").is_err() {
        assert!(auto_imported > 0, "the vtables of the type information of libc++.dll are auto-imported");
    }
    eprintln!("{compared} images of RYVEX compared with those of lld-link ({auto_imported} variables auto-imported)");
}
