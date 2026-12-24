//! The exceptions of the Microsoft convention on x86-64 Windows, in LLVM IR:
//! `catchswitch`, `catchpad`, `cleanuppad`..., as clang writes them for
//! `x86_64-pc-windows-msvc` and rustc for its panics. The programs are in
//! `tests/mseh`; they are linked by `lld-link` with the functions of
//! `vcruntime140.dll` and `msvcrt.dll`, and run under wine, whose own
//! library of C++ reads the tables:
//!
//! - programs of C++ (every kind of handler, nested tries, what a catch
//!   throws, the ways out of one, large frames, the registers kept, the
//!   destructors) and of `__try` print what those of clang print, from the
//!   IR of clang without and with its optimizer, with and without that of
//!   RYVEX;
//! - the exceptions that go where they may not end the program the same way;
//! - one program in three modules, each by clang or by RYVEX, in the eight
//!   combinations: one throws, one has the cleanups, one catches;
//! - exceptions go through functions of C compiled by ryvex-c;
//! - the tables (`FuncInfo`) say what those of clang say: the states, the
//!   `try` blocks, their handlers;
//! - a program of Rust, linked with the standard library of rustc, where the
//!   target `x86_64-pc-windows-msvc` is installed, or in the sysroot that
//!   `RYVEX_MSVC_SYSROOT` names;
//! - what is refused, and how it is said, and the functions the import makes
//!   (these need no tool).
//!
//! No test runs on Windows itself. The tests that run programs are skipped,
//! with a message, without clang, `lld-link`, `llvm-dlltool` or wine.

use ryvex_codegen::{Arch, Backend, Os, Target, coff};
use ryvex_ir::funclets::To;
use ryvex_ir::{Module, verify};
use ryvex_x64::X64;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const WINDOWS: Target = Target::new(Arch::X86_64, Os::Windows);
const TRIPLE: &str = "x86_64-pc-windows-msvc";
const TOOLS: [&str; 3] = ["clang", "lld-link", "llvm-dlltool"];

/// The levels of clang, each with those of RYVEX after it.
const LEVELS: [(&str, ryvex_opt::Level); 4] = [
    ("-O0", ryvex_opt::Level::O0),
    ("-O0", ryvex_opt::Level::O2),
    ("-O2", ryvex_opt::Level::O0),
    ("-O2", ryvex_opt::Level::O2),
];

/// What the programs import: `ucrtbase.dll` and the files of an SDK are not
/// needed.
const DLLS: [(&str, &str); 4] = [
    (
        "vcruntime140.dll",
        "_CxxThrowException __CxxFrameHandler3 __C_specific_handler __std_terminate memcpy memmove memset memcmp",
    ),
    ("msvcrt.dll", "printf puts fflush exit malloc free atexit strlen wcslen"),
    ("kernel32.dll", "RaiseException ExitProcess"),
    ("ntdll.dll", "__chkstk"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-llvm-windows-eh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

/// Wine, if the tools named are there too; says which one is missing.
fn tools(test: &str, needed: &[&str]) -> Option<PathBuf> {
    if let Some(missing) = needed.iter().find(|t| !have(t)) {
        eprintln!("{test}: no {missing}: skipped");
        return None;
    }
    let wine = ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| have(w)).map(PathBuf::from);
    if wine.is_none() {
        eprintln!("{test}: no wine: skipped");
    }
    wine
}

fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// What a program prints, and its status.
type Outcome = (String, Option<i32>);

/// Runs a program, one at a time: the first run sets wine up. One that wine
/// itself fails (the machine is loaded) is run again.
fn run_wine(wine: &Path, exe: &Path) -> Outcome {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (stdout, stderr) = (exe.with_extension("stdout"), exe.with_extension("stderr"));
    let file = |path: &Path| std::fs::File::create(path).unwrap();
    for _ in 0..3 {
        // Wine 9 stops at once when TMPDIR is set.
        let status = Command::new(wine)
            .arg(exe)
            .current_dir(exe.parent().unwrap())
            .stdin(std::process::Stdio::null())
            .stdout(file(&stdout))
            .stderr(file(&stderr))
            .env("WINEDEBUG", "-all")
            // The debugger of wine writes in the output of a program that an
            // exception ends, and has it go on after the `throw`.
            .env("WINEDLLOVERRIDES", "winedbg.exe=d")
            .env_remove("TMPDIR")
            .status()
            .unwrap();
        let text = |path: &Path| String::from_utf8_lossy(&std::fs::read(path).unwrap()).replace('\r', "");
        if !text(&stderr).contains("wine client error") {
            return (text(&stdout), status.code());
        }
    }
    panic!("{}: wine fails", exe.display());
}

fn source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/mseh").join(name)
}

/// LLVM IR imported, optimized at a level, and written in an object.
fn compiled(text: &str, level: ryvex_opt::Level) -> Vec<u8> {
    let module = imported(text, level).unwrap_or_else(|e| panic!("{e}"));
    coff::write_object(&X64.compile_for(&module, Os::Windows).unwrap()).unwrap()
}

fn imported(text: &str, level: ryvex_opt::Level) -> Result<Module, String> {
    let mut module = ryvex_llvm::import_for(text, WINDOWS).map_err(|e| e.to_string())?.module;
    verify::module(&module).map_err(|e| format!("verify: {e}"))?;
    ryvex_opt::optimize(&mut module, level);
    verify::module(&module).map_err(|e| format!("verify after the optimizer: {e}"))?;
    Ok(module)
}

/// A directory with what the programs are linked with.
struct Build {
    dir: TempDir,
}

impl Build {
    fn new(name: &str) -> Build {
        let build = Build { dir: TempDir::new(name) };
        for (dll, functions) in DLLS {
            build.import_library(dll, functions.split(' '));
        }
        let start = build.clang(&source("start.cpp"), "start.obj", &["-O1", "-c"]);
        assert!(start.exists());
        build
    }

    fn import_library<'a>(&self, dll: &str, functions: impl Iterator<Item = &'a str>) {
        let def = functions.fold(format!("LIBRARY {dll}\nEXPORTS\n"), |all, f| all + f + "\n");
        let def = self.dir.write(&format!("{dll}.def"), def);
        let lib = self.dir.path(&dll.replace(".dll", ".lib"));
        run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(def).arg("-l").arg(lib));
    }

    fn clang(&self, source: &Path, out: &str, flags: &[&str]) -> PathBuf {
        let out = self.dir.path(out);
        let cpp = source.extension().is_some_and(|e| e == "cpp");
        let of_cpp: &[&str] = if cpp { &["-fexceptions", "-fcxx-exceptions"] } else { &["-fms-extensions"] };
        run(Command::new("clang")
            .args([&format!("--target={TRIPLE}"), "-w"])
            .args(of_cpp)
            .args(flags)
            .arg(source)
            .arg("-o")
            .arg(&out));
        out
    }

    /// The object of a file compiled by clang.
    fn by_clang(&self, file: &str, out: &str, flags: &[&str]) -> PathBuf {
        self.clang(&source(file), out, &[&["-c"], flags].concat())
    }

    /// And by RYVEX, from the IR of clang.
    fn by_ryvex(&self, file: &str, out: &str, flags: &[&str], level: ryvex_opt::Level) -> PathBuf {
        let ir = self.clang(&source(file), &format!("{out}.ll"), &[&["-S", "-emit-llvm"], flags].concat());
        self.dir.write(out, compiled(&std::fs::read_to_string(ir).unwrap(), level))
    }

    fn link(&self, objects: &[PathBuf], out: &str) -> PathBuf {
        let out = self.dir.path(out);
        let mut cmd = Command::new("lld-link");
        cmd.args(["/nologo", "/subsystem:console", "/entry:start", "/nodefaultlib"]);
        cmd.arg(format!("/out:{}", out.display())).args(objects).arg(self.dir.path("start.obj"));
        cmd.args(DLLS.map(|(dll, _)| self.dir.path(&dll.replace(".dll", ".lib"))));
        run(&mut cmd);
        out
    }
}

/// A program of one file: compiled from its IR at every level, it does what
/// the one of clang does, which prints `lines` lines at least.
fn same_as_clang(test: &str, file: &str, flags: &[&str], lines: usize) {
    let Some(wine) = tools(test, &TOOLS) else { return };
    let build = Build::new(test);
    let want = run_wine(&wine, &build.link(&[build.by_clang(file, "clang.obj", &[&["-O2"], flags].concat())], "c.exe"));
    assert!(want.0.lines().count() >= lines, "the program of clang prints {want:?}");
    for (of_clang, level) in LEVELS {
        let object = build.by_ryvex(file, "ryvex.obj", &[&[of_clang], flags].concat(), level);
        let got = run_wine(&wine, &build.link(&[object], "r.exe"));
        assert_eq!(got, want, "{file} {flags:?}: clang {of_clang}, then RYVEX {level:?}");
    }
}

#[test]
fn catches() {
    same_as_clang("catches", "catches.cpp", &[], 300);
}

#[test]
fn cleanups() {
    same_as_clang("cleanups", "cleanups.cpp", &[], 110);
}

#[test]
fn frames() {
    same_as_clang("frames", "frames.cpp", &[], 60);
}

/// Memory of the stack taken in the block of a `catch`. The function clang
/// makes of such a block adds a constant to rsp at its end, where it does
/// not find what it saved: what is expected is what the same program prints
/// on Linux.
#[test]
fn memory_taken_in_a_catch() {
    let Some(wine) = tools("memory in a catch", &TOOLS) else { return };
    let build = Build::new("catch-memory");
    for (of_clang, level) in LEVELS {
        let object = build.by_ryvex("catch_memory.cpp", "ryvex.obj", &[of_clang], level);
        let got = run_wine(&wine, &build.link(&[object], "r.exe"));
        assert_eq!(got, ("-1029675472\n".to_string(), Some(0)), "clang {of_clang}, then RYVEX {level:?}");
    }
}

/// On Windows an `alloca` of a size known when the program runs is memory of
/// the stack, on both processors: nothing calls `malloc`, whose block an
/// exception would leave behind. Elsewhere it is still a block of `malloc`.
#[test]
fn an_alloca_of_any_size_is_on_the_stack() {
    let text = "declare void @use(ptr)
declare ptr @llvm.stacksave.p0()
declare void @llvm.stackrestore.p0(ptr)
define void @f(i64 %n) {
  %s = call ptr @llvm.stacksave.p0()
  %a = alloca i32, i64 %n, align 64
  call void @use(ptr %a)
  call void @llvm.stackrestore.p0(ptr %s)
  %b = alloca i8, i64 %n, align 1
  call void @use(ptr %b)
  ret void
}";
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let import = |os| ryvex_llvm::import_for(text, Target::new(arch, os)).unwrap().module.to_string();
        let windows = import(Os::Windows);
        assert!(!windows.contains("malloc") && !windows.contains("__ryvex_alloca"), "{windows}");
        assert_eq!(windows.matches(" = alloca ").count(), 2, "{windows}");
        assert!(windows.contains(" = stacksave") && windows.contains("stackrestore "), "{windows}");
        assert!(import(Os::Linux).contains("call @malloc("));
        let wide = text.replace("align 64", "align 8192");
        let e = ryvex_llvm::import_for(&wide, Target::new(arch, Os::Windows)).map(|_| ()).unwrap_err().to_string();
        assert!(e.contains("an alloca aligned beyond 4096 bytes"), "{e}");
    }
}

/// `__try`, `__except`, `__finally`. Under wine, `_exception_code()` in the
/// block of an `__except` is 0 for clang too.
#[test]
fn seh() {
    same_as_clang("seh", "seh.c", &[], 13);
}

/// An exception out of a function that throws none, out of the program, out
/// of a copy. One out of a destructor that another exception runs (CASE 2)
/// ends a program on Windows; wine 9 runs that destructor again and again
/// until the stack is full, for clang's code too: it is not run here.
#[test]
fn exceptions_that_end_the_program() {
    for case in ["-DCASE=1", "-DCASE=3", "-DCASE=4"] {
        same_as_clang("terminates", "terminates.cpp", &[case], 2);
    }
}

#[test]
fn modules_of_clang_and_of_ryvex_throw_through_each_other() {
    let Some(wine) = tools("mixed modules", &TOOLS) else { return };
    let build = Build::new("mixed");
    let mut want: Option<Outcome> = None;
    for (of_clang, level) in [LEVELS[0], LEVELS[3]] {
        let parts: Vec<[PathBuf; 2]> = [1, 2, 3]
            .iter()
            .map(|n| {
                let part = format!("-DPART={n}");
                let flags = [of_clang, part.as_str()];
                [
                    build.by_clang("mixed.cpp", &format!("clang{n}.obj"), &flags),
                    build.by_ryvex("mixed.cpp", &format!("ryvex{n}.obj"), &flags, level),
                ]
            })
            .collect();
        for which in 0..8 {
            let objects: Vec<PathBuf> = parts.iter().enumerate().map(|(i, by)| by[which >> i & 1].clone()).collect();
            let got = run_wine(&wine, &build.link(&objects, "mixed.exe"));
            let want = want.get_or_insert_with(|| got.clone());
            assert!(want.1 == Some(0) && want.0.lines().count() > 200, "{want:?}");
            assert_eq!(&got, want, "{of_clang}: the modules of RYVEX: {which:03b}");
        }
    }
}

/// The linker of RYVEX: every module compiled by RYVEX, with an entry of
/// `.pdata` and its tables for each funclet.
#[test]
fn programs_linked_by_ryvex() {
    let Some(wine) = tools("linked by RYVEX", &TOOLS) else { return };
    let build = Build::new("linked");
    let object = |file: &str, flags: &[&str]| {
        let ir = build.clang(&source(file), "linked.ll", &[&["-S", "-emit-llvm", "-O2"], flags].concat());
        let module = imported(&std::fs::read_to_string(ir).unwrap(), ryvex_opt::Level::O2).unwrap();
        X64.compile_for(&module, Os::Windows).unwrap()
    };
    let functions = DLLS.map(|(_, functions)| functions.split(' ').collect::<Vec<&str>>());
    let libraries: Vec<ryvex_codegen::pe::Dll> =
        DLLS.iter().zip(&functions).map(|((name, _), functions)| ryvex_codegen::pe::Dll { name, functions }).collect();
    for (name, files) in [
        ("catches", &["catches.cpp"][..]),
        ("cleanups", &["cleanups.cpp"]),
        ("seh", &["seh.c"]),
        ("mixed", &["mixed.cpp", "mixed.cpp", "mixed.cpp"]),
    ] {
        let part = |i: usize| format!("-DPART={}", i + 1);
        let theirs: Vec<PathBuf> =
            files.iter().enumerate().map(|(i, f)| build.by_clang(f, &format!("{i}.obj"), &["-O2", &part(i)])).collect();
        let want = run_wine(&wine, &build.link(&theirs, "clang.exe"));
        let mut objects: Vec<_> = files.iter().enumerate().map(|(i, f)| object(f, &[&part(i)])).collect();
        objects.push(object("start.cpp", &[]));
        let exe = ryvex_codegen::pe::link_executable_with(&objects, "start", &libraries).unwrap();
        let got = run_wine(&wine, &build.dir.write(&format!("{name}.exe"), exe));
        assert_eq!(got, want, "{name}");
    }
}

/// Functions of C that ryvex-c compiles for Windows, on the way of
/// exceptions of clang and of RYVEX.
#[test]
fn exceptions_go_through_functions_of_c() {
    let Some(wine) = tools("through C", &TOOLS) else { return };
    let build = Build::new("through");
    let c = build.by_clang("through.c", "c.obj", &["-O2"]);
    let want = run_wine(&wine, &build.link(&[build.by_clang("through.cpp", "cpp.obj", &["-O2"]), c], "want.exe"));
    assert!(want.1 == Some(0) && want.0.lines().count() > 40, "{want:?}");
    for level in [ryvex_c::Level::O0, ryvex_c::Level::O2] {
        let options = ryvex_c::Options::for_target(WINDOWS, level);
        let module = ryvex_c::compile(&source("through.c"), &options).unwrap_or_else(|e| panic!("{e}"));
        let object = coff::write_object(&X64.compile_for(&module, Os::Windows).unwrap()).unwrap();
        let c = build.dir.write("ryvex-c.obj", object);
        for (of_clang, level) in [LEVELS[0], LEVELS[3]] {
            let by = [
                build.by_clang("through.cpp", "cpp.obj", &[of_clang]),
                build.by_ryvex("through.cpp", "ryvex.obj", &[of_clang], level),
            ];
            for cpp in by {
                let got = run_wine(&wine, &build.link(&[cpp.clone(), c.clone()], "through.exe"));
                assert_eq!(got, want, "{}", cpp.display());
            }
        }
    }
}

/// The tables of the handler of C++, read from an object.
mod tables {
    use std::collections::BTreeMap;

    struct Section {
        name: String,
        data: Vec<u8>,
        /// The symbol of each relocation, by where it is.
        relocs: BTreeMap<usize, usize>,
    }

    struct Object {
        sections: Vec<Section>,
        /// The name, the value and the section (from 1) of each record.
        symbols: Vec<(String, u32, usize)>,
    }

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn u16_at(b: &[u8], at: usize) -> usize {
        u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize
    }

    impl Object {
        fn read(b: &[u8]) -> Object {
            let (at, count) = (u32_at(b, 8) as usize, u32_at(b, 12) as usize);
            let strings = at + 18 * count;
            let text = |b: &[u8]| String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap()).into_owned();
            let symbols = (0..count).map(|i| {
                let r = &b[at + 18 * i..][..18];
                let long = u32_at(r, 0) == 0;
                let name = if long { text(&b[strings + u32_at(r, 4) as usize..]) } else { text(&r[..8]) };
                (name, u32_at(r, 8), u16_at(r, 12))
            });
            let sections = (0..u16_at(b, 2)).map(|i| {
                let h = &b[20 + 40 * i..][..40];
                let name = text(&h[..8]);
                let name = match name.strip_prefix('/') {
                    Some(n) => text(&b[strings + n.parse::<usize>().unwrap()..]),
                    None => name,
                };
                let (size, data, relocs) = (u32_at(h, 16) as usize, u32_at(h, 20) as usize, u32_at(h, 24) as usize);
                let relocs = (0..u16_at(h, 32)).map(|k| &b[relocs + 10 * k..][..10]);
                Section {
                    name,
                    data: if data == 0 { vec![] } else { b[data..data + size].to_vec() },
                    relocs: relocs.map(|r| (u32_at(r, 0) as usize, u32_at(r, 4) as usize)).collect(),
                }
            });
            Object { sections: sections.collect(), symbols: symbols.collect() }
        }

        /// Where the relocated word at `at` of a section points: a section,
        /// a place in it, and the symbol.
        fn follow(&self, section: usize, at: usize) -> (usize, usize, &str) {
            let s = &self.sections[section];
            let (name, value, of) = &self.symbols[s.relocs[&at]];
            (of.wrapping_sub(1), (value + u32_at(&s.data, at)) as usize, name)
        }
    }

    /// What the tables of each function say: its states (which one each
    /// goes to, whether it has a cleanup), its `try` blocks (`low`, `high`,
    /// `catch_high`, and for each handler its flags, its type and whether it
    /// has an object), and the states of its calls.
    pub fn of(bytes: &[u8]) -> BTreeMap<String, Vec<String>> {
        let object = Object::read(bytes);
        let mut out = BTreeMap::new();
        for (i, pdata) in object.sections.iter().enumerate().filter(|(_, s)| s.name.starts_with(".pdata")) {
            for entry in (0..pdata.data.len()).step_by(12) {
                let (code, start, _) = object.follow(i, entry);
                let (s, info, _) = object.follow(i, entry + 8);
                let data = &object.sections[s].data;
                if data[info] >> 3 == 0 {
                    continue;
                }
                let handler = info + 4 + 2 * (data[info + 2] as usize).next_multiple_of(2);
                if object.follow(s, handler).2 != "__CxxFrameHandler3" {
                    continue;
                }
                // The function: the last symbol before its code, but those
                // clang gives its funclets.
                let own = |n: &str| !n.starts_with(['.', '$']) && !n.starts_with("?catch$") && !n.starts_with("?dtor$");
                let of = object.symbols.iter().filter(|x| x.2 == code + 1 && x.1 as usize <= start && own(&x.0));
                let function = of.max_by_key(|x| x.1).unwrap().0.clone();
                let (s, info, _) = object.follow(s, handler + 4);
                let data = &object.sections[s].data;
                let word = |at: usize| u32_at(data, at) as i32;
                assert_eq!(word(info), 0x1993_0522, "{function}");
                assert!(word(info + 28) > 0 && word(info + 36) == 1, "{function}: no UnwindHelp, or other flags");
                let table = |at: usize, n: i32| if n == 0 { 0 } else { object.follow(s, at).1 };
                let mut lines = vec![];
                let at = table(info + 8, word(info + 4));
                for k in (0..word(info + 4) as usize).map(|k| at + 8 * k) {
                    let cleanup = object.sections[s].relocs.contains_key(&(k + 4));
                    lines.push(format!("state to {} cleanup {cleanup}", word(k)));
                }
                let at = table(info + 16, word(info + 12));
                for k in (0..word(info + 12) as usize).map(|k| at + 20 * k) {
                    lines.push(format!("try {} {} {}", word(k), word(k + 4), word(k + 8)));
                    let list = object.follow(s, k + 16).1;
                    for h in (0..word(k + 12) as usize).map(|h| list + 20 * h) {
                        let ty = object.sections[s].relocs.contains_key(&(h + 4));
                        let ty = if ty { object.follow(s, h + 4).2 } else { "..." };
                        assert!(word(h + 16) > 0, "{function}: no place for the frame of the parent");
                        lines.push(format!("catch {} {ty} object {}", word(h), word(h + 8) != 0));
                    }
                }
                let at = table(info + 24, word(info + 20));
                let mut states: Vec<i32> = (0..word(info + 20) as usize).map(|k| word(at + 8 * k + 4)).collect();
                states.sort_unstable();
                states.dedup();
                lines.push(format!("calls in {states:?}"));
                out.insert(function, lines);
            }
        }
        out
    }
}

/// The tables of RYVEX are those of clang, for the same IR: the states and
/// what they undo, the `try` blocks in the same order (the library looks for
/// the handlers of what a catch throws after the `try` of that catch), the
/// flags and the types of the handlers, the states the calls are in.
#[test]
fn the_tables_are_those_of_clang() {
    if let Some(missing) = ["clang"].iter().find(|t| !have(t)) {
        eprintln!("tables: no {missing}: skipped");
        return;
    }
    let dir = TempDir::new("tables");
    let mut functions = 0;
    for file in ["catches.cpp", "cleanups.cpp", "frames.cpp", "through.cpp"] {
        let ir = dir.path("program.ll");
        let target = format!("--target={TRIPLE}");
        run(Command::new("clang")
            .args([&target, "-w", "-fexceptions", "-fcxx-exceptions", "-O2", "-S", "-emit-llvm"])
            .arg(source(file))
            .arg("-o")
            .arg(&ir));
        // The backend of clang alone.
        let object = dir.path("clang.obj");
        run(Command::new("clang").args([&target, "-w", "-O2", "-c"]).arg(&ir).arg("-o").arg(&object));
        let want = tables::of(&std::fs::read(object).unwrap());
        let got = tables::of(&compiled(&std::fs::read_to_string(ir).unwrap(), ryvex_opt::Level::O0));
        assert_eq!(got, want, "{file}");
        functions += got.len();
    }
    assert!(functions >= 15, "{functions} functions with tables");
}

/// A program of Rust that panics, drops, and stops its panics: its module
/// compiled by RYVEX from the IR of rustc, the standard library as rustc's
/// developers compiled it.
#[test]
fn panics_of_rust() {
    let needed = [&TOOLS[..], &["rustc", "llvm-readobj"]].concat();
    let Some(wine) = tools("panics of Rust", &needed) else { return };
    let sysroot = std::env::var_os("RYVEX_MSVC_SYSROOT").map(|s| [std::ffi::OsString::from("--sysroot"), s]);
    let rustc = |args: &[&str]| {
        let mut cmd = Command::new("rustc");
        cmd.args(sysroot.iter().flatten()).args(["--target", TRIPLE, "--edition", "2024"]).args(args);
        cmd
    };
    let libraries = rustc(&["--print", "target-libdir"]).output().unwrap().stdout;
    let libraries = PathBuf::from(String::from_utf8(libraries).unwrap().trim());
    let std = std::fs::read_dir(&libraries).map(|d| d.count()).unwrap_or(0);
    if std == 0 {
        eprintln!("panics of Rust: no standard library for {TRIPLE}: skipped");
        return;
    }
    let build = Build::new("rust");
    // What the standard library imports: all that the libraries of wine have.
    let directory = wine_libraries(&wine);
    let mut system = vec![];
    for (lib, dll) in [
        ("kernel32.lib", "kernel32.dll"),
        ("ntdll.lib", "ntdll.dll"),
        ("ws2_32.lib", "ws2_32.dll"),
        ("userenv.lib", "userenv.dll"),
    ] {
        let out = Command::new("llvm-readobj").arg("--coff-exports").arg(directory.join(dll)).output().unwrap();
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        let names = out.lines().filter_map(|l| l.trim().strip_prefix("Name: ")).filter(|n| !n.is_empty());
        let def = names.fold(format!("LIBRARY {dll}\nEXPORTS\n"), |all, f| all + f + "\n");
        let def = build.dir.write(&format!("{dll}.def"), def);
        let (lib, out) = (lib, build.dir.path(lib));
        run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(def).arg("-l").arg(out));
        system.push(lib);
    }
    // A library of names, which wine has in no file.
    build.import_library(
        "api-ms-win-core-synch-l1-2-0.dll",
        ["WaitOnAddress", "WakeByAddressSingle", "WakeByAddressAll"].into_iter(),
    );
    system.push("api-ms-win-core-synch-l1-2-0.lib");
    build.clang(&source("start_rust.c"), "start.obj", &["-O1", "-c"]);
    let mut want: Option<Outcome> = None;
    for optimized in ["0", "2"] {
        let (ir, library) = (build.dir.path("panics.ll"), build.dir.path("panics.lib"));
        let mut cmd = rustc(&["--crate-type", "staticlib", "--crate-name", "panics", "-C", "codegen-units=1"]);
        cmd.args(["-C", &format!("opt-level={optimized}")]);
        cmd.arg(format!("--emit=llvm-ir={},link={}", ir.display(), library.display()));
        run(cmd.arg(source("panics.rs")));
        let link = |objects: &[&Path], out: &str| {
            let out = build.dir.path(out);
            let mut cmd = Command::new("lld-link");
            cmd.args(["/nologo", "/subsystem:console", "/entry:start", "/nodefaultlib"]);
            cmd.arg(format!("/out:{}", out.display())).args(objects).arg(&library);
            for lib in ["start.obj", "vcruntime140.lib", "msvcrt.lib"].iter().chain(&system) {
                cmd.arg(build.dir.path(lib));
            }
            run(&mut cmd);
            out
        };
        let theirs = run_wine(&wine, &link(&[], "theirs.exe"));
        let want = want.get_or_insert(theirs.clone());
        assert!(want.1 == Some(0) && want.0.lines().count() > 50, "{want:?}");
        assert_eq!(&theirs, want);
        for level in [ryvex_opt::Level::O0, ryvex_opt::Level::O2] {
            let object = compiled(&std::fs::read_to_string(&ir).unwrap(), level);
            // It defines all that the object of rustc does: the linker takes
            // nothing of that one, or says that it finds a function twice.
            let ours = build.dir.write("ours.obj", object);
            let got = run_wine(&wine, &link(&[&ours], "ours.exe"));
            assert_eq!(&got, want, "rustc -C opt-level={optimized}, then RYVEX {level:?}");
        }
    }
}

/// The directory of the libraries of wine.
fn wine_libraries(wine: &Path) -> PathBuf {
    let near = std::fs::canonicalize(wine).ok().and_then(|w| Some(w.parent()?.parent()?.to_path_buf()));
    let places = near.into_iter().map(|p| p.join("lib/wine/x86_64-windows"));
    let known = ["/usr/lib/x86_64-linux-gnu/wine/x86_64-windows", "/usr/lib/wine/x86_64-windows"].map(PathBuf::from);
    let all: Vec<PathBuf> = places.chain(known).collect();
    all.iter()
        .find(|p| p.join("kernel32.dll").exists())
        .unwrap_or_else(|| panic!("no library of wine: {all:?}"))
        .clone()
}

/// A module of LLVM IR with the declarations the functions of these tests
/// name.
fn module_of(functions: &str) -> String {
    format!(
        "target triple = \"{TRIPLE}\"\n\
         @type = external global ptr\n\
         declare i32 @__CxxFrameHandler3(...)\n\
         declare i32 @__C_specific_handler(...)\n\
         declare void @throws(i32)\n\
         declare i32 @gives(i32)\n\
         declare void @reads(ptr)\n\
         {functions}"
    )
}

/// A `try` with a cleanup in it, whose handler reads an argument, a
/// variable, and changes what the function gives.
const CATCH: &str = "
define i32 @f(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %e = alloca i32, align 4
  %v = alloca [40 x i8], align 8
  %y = add i32 %x, 7
  %r = invoke i32 @gives(i32 %y) to label %next unwind label %clean
next:
  invoke void @throws(i32 %r) to label %done unwind label %switch
clean:
  %c = cleanuppad within none []
  call void @reads(ptr %v) [ \"funclet\"(token %c) ]
  cleanupret from %c unwind label %switch
switch:
  %n = phi i32 [ 1, %clean ], [ %r, %next ]
  %s = catchswitch within none [label %int, label %all] unwind to caller
int:
  %p = catchpad within %s [ptr @type, i32 8, ptr %e]
  %i = load i32, ptr %e, align 4
  %sum = add i32 %i, %n
  invoke void @throws(i32 %x) [ \"funclet\"(token %p) ] to label %int.end unwind label %inner
int.end:
  catchret from %p to label %done
inner:
  %in = catchswitch within %p [label %inner.all] unwind to caller
inner.all:
  %q = catchpad within %in [ptr null, i32 64, ptr null]
  catchret from %q to label %int.end
all:
  %a = catchpad within %s [ptr null, i32 64, ptr null]
  catchret from %a to label %done
done:
  %out = phi i32 [ %y, %next ], [ %sum, %int.end ], [ -1, %all ]
  ret i32 %out
}
";

/// The functions the import makes of the pads, and what it says of them; as
/// text and in the binary form too, and after the optimizer.
#[test]
fn pads_become_functions_that_the_tables_name() {
    let text = module_of(CATCH);
    for level in [ryvex_opt::Level::O0, ryvex_opt::Level::O2] {
        let module = imported(&text, level).unwrap();
        let f = module.function("f").unwrap();
        let all = f.funclets.as_deref().unwrap();
        let states: Vec<(Option<u32>, bool)> = all.states.iter().map(|s| (s.to, s.cleanup.is_some())).collect();
        // The try, the cleanup in it, the handlers, and the try in one.
        assert_eq!(states, [(None, false), (Some(0), true), (None, false), (Some(2), false), (Some(2), false)]);
        let tries: Vec<_> = all.tries.iter().map(|t| (t.low, t.high, t.catch_high, t.handlers.len())).collect();
        assert_eq!(tries, [(0, 1, 4, 2), (3, 3, 4, 1)]);
        let int = &all.tries[0].handlers[0];
        assert_eq!((int.flags, int.ty.as_deref(), int.object.is_some()), (8, Some("type"), true));
        let within = |t: usize| {
            let To::Funclet(name) = &all.tries[t].handlers[0].to else { panic!("{:?}", all.tries[t]) };
            let funclet = module.function(name).unwrap().funclet.clone().unwrap();
            assert_eq!(funclet.parent, "f");
            (name.clone(), funclet.within.unwrap())
        };
        let (outer, inner) = (within(0), within(1));
        assert_eq!((outer.1.as_str(), &inner.1), ("f", &outer.0));
        let read = ryvex_ir::parse::module(&module.to_string()).unwrap();
        assert_eq!(read.to_string(), module.to_string());
        assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&module)).unwrap(), module);
    }
}

/// What no table says, or what no backend but that of Windows on x86-64
/// writes, is refused.
#[test]
fn what_is_refused() {
    let cleanup = |rest: &str| {
        format!(
            "define void @f(i32 %x, ...) personality ptr @__CxxFrameHandler3 {{\n  %v = alloca i32, align 32\n  \
             invoke void @throws(i32 1) to label %ok unwind label %c\nok:\n  ret void\n{rest}}}\n"
        )
    };
    for (functions, what) in [
        (
            cleanup(
                "c:\n  %p = cleanuppad within none []\n  invoke void @throws(i32 2) [\"funclet\"(token %p)] to label %e \
                 unwind label %s\ne:\n  cleanupret from %p unwind to caller\ns:\n  %q = catchswitch within %p [label %h] \
                 unwind to caller\nh:\n  %r = catchpad within %q [ptr null, i32 64, ptr null]\n  catchret from %r to \
                 label %e\n",
            ),
            "@f: a `catchswitch` in a cleanup",
        ),
        (
            cleanup(
                "c:\n  %s = catchswitch within none [label %h] unwind to caller\nh:\n  %p = catchpad within %s \
                 [ptr @type, i32 0, ptr %v]\n  catchret from %p to label %ok\n",
            ),
            "aligned beyond 16 bytes",
        ),
        (
            cleanup(
                "c:\n  %p = cleanuppad within none []\n  call void @llvm.va_start.p0(ptr %v)\n  cleanupret from %p \
                 unwind to caller\n",
            )
            .replace("align 32", "align 16")
                + "declare void @llvm.va_start.p0(ptr)\n",
            "`llvm.va_start.p0` in a catch or a cleanup",
        ),
        (
            cleanup("c:\n  %p = cleanuppad within none []\n  cleanupret from %p unwind to caller\n")
                .replace("@__CxxFrameHandler3", "@gives"),
            "funclets of the personality @gives",
        ),
        (cleanup("c:\n  %p = cleanuppad within none []\n  ret void\n"), "a funclet that returns from its function"),
    ] {
        let e = imported(&module_of(&functions), ryvex_opt::Level::O0).unwrap_err();
        assert!(e.contains(what), "{e}\ninstead of {what}");
    }
    // ARM64: the same IR, whose tables are not written.
    let text = module_of(CATCH).replace("x86_64", "aarch64");
    let e = ryvex_llvm::import_for(&text, Target::new(Arch::Aarch64, Os::Windows)).unwrap_err().to_string();
    assert!(e.contains("are compiled for x86-64 Windows only, not for aarch64-windows"), "{e}");
}

/// A cleanup that only the calls of a cleanup unwind to never runs: the
/// library of Microsoft ends the program before. LLVM leaves it out too.
#[test]
fn a_cleanup_in_a_cleanup_is_left_out() {
    let text = module_of(
        "define void @f() personality ptr @__CxxFrameHandler3 {
  invoke void @throws(i32 1) to label %ok unwind label %c
ok:
  ret void
c:
  %p = cleanuppad within none []
  %r = invoke i32 @gives(i32 2) [\"funclet\"(token %p)] to label %e unwind label %d
e:
  call void @throws(i32 %r) [\"funclet\"(token %p)]
  cleanupret from %p unwind to caller
d:
  %q = cleanuppad within %p []
  call void @reads(ptr null) [\"funclet\"(token %q)]
  cleanupret from %q unwind to caller
}\n",
    );
    let module = imported(&text, ryvex_opt::Level::O0).unwrap();
    let all = module.function("f").unwrap().funclets.clone().unwrap();
    assert_eq!((all.states.len(), all.names().len()), (1, 1));
    assert!(!module.to_string().contains("call @reads"), "{module}");
}

/// Only the backend of Windows on x86-64 takes a function with funclets.
#[test]
fn the_other_backends_refuse_funclets() {
    let module = imported(&module_of(CATCH), ryvex_opt::Level::O0).unwrap();
    assert!(X64.compile_for(&module, Os::Windows).is_ok());
    let backends: [(&dyn Backend, Os); 14] = [
        (&X64, Os::Linux),
        (&X64, Os::Macos),
        (&ryvex_a64::A64, Os::Linux),
        (&ryvex_a64::A64, Os::Macos),
        (&ryvex_a64::A64, Os::Windows),
        (&ryvex_rv64::Rv64, Os::Linux),
        (&ryvex_la64::La64, Os::Linux),
        (&ryvex_ppc64::Ppc64, Os::Linux),
        (&ryvex_mips64::Mips64, Os::Linux),
        (&ryvex_s390x::S390x, Os::Linux),
        (&ryvex_sparc64::Sparc64, Os::Linux),
        (&ryvex_x86::I686, Os::Linux),
        (&ryvex_rv32::Rv32, Os::Linux),
        (&ryvex_armv7::Armv7, Os::Linux),
    ];
    for (backend, os) in backends {
        let e = backend.compile_for(&module, os).map(|_| ()).unwrap_err();
        // That of Windows on ARM64 looks at the personality first.
        let personality = "the personality @__CxxFrameHandler3 is not a handler";
        assert!(e.0.contains("funclet") || e.0.contains(personality), "{} {os:?}: {}", backend.arch().name(), e.0);
    }
}
