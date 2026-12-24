//! Windows on ARM64. No machine runs it here, and wine runs no ARM64 code,
//! so:
//!
//! - programs of the IR compiled with the convention and the frames of
//!   Windows run under `qemu-aarch64`, on Linux, and print and return what
//!   the interpreter gives: the code is that of Windows, its requests to
//!   the system calls to `kernel32.dll` as on Windows; only its container
//!   changes (an ELF object, without the unwinding information), and the
//!   functions of `kernel32.dll` it calls are those of a program of Linux,
//!   whose convention is the same for them. The frames over a page are
//!   probed there, the large ones with their offsets out of reach of an
//!   immediate;
//! - the same programs, as COFF objects and as executables linked by RYVEX,
//!   are read by `llvm-readobj` and `llvm-objdump`, and the objects linked
//!   by `lld-link` with an entry compiled by clang;
//! - every function of these programs, and of a module whose calls unwind
//!   to landing blocks (with the handler of MinGW), is unwound at each of
//!   its instructions by a simulator of the unwinder of the system, which
//!   needs no tool: the frame comes back as it was at the entry.
//!
//! The tests are skipped, with a message, when a tool is missing.

#[path = "../../ryvex-codegen/tests/common/windows_arm64.rs"]
mod unwinding;

use ryvex_codegen::{Arch, Backend, Object, Os, coff, elf, windows};
use ryvex_ir::{interp, parse, verify};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-a64-windows-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether the tools are there; says which one is missing. `llvm-dlltool`
/// knows no `--version`.
fn tools(test: &str, needed: &[&str]) -> bool {
    match needed.iter().find(|t| Command::new(t).arg("--version").output().is_err()) {
        Some(missing) => {
            eprintln!("{test}: no {missing}: skipped");
            false
        }
        None => true,
    }
}

/// Runs a command that must succeed; what it printed.
fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The function that prints a signed integer and a new line, from arith.
fn with_print(text: &str) -> String {
    let arith = include_str!("../../ryvex-x64/tests/arith.ry-ir");
    let start = arith.find("data @nl").expect("print in arith");
    let end = arith.find("fn @many").expect("print in arith");
    format!("{}\n{text}", &arith[start..end])
}

/// A frame of 3 MiB, one of 70 KiB and one of 5000 bytes, each written at
/// both ends: the probes of each page run before the stack pointer moves.
const LARGE: &str = r#"
fn @fill(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = slot 3145728, 16
  v3:i64 = bitcast v2
  v4:i64 = add v3, v1
  v5:ptr = bitcast v4
  store v0, v2
  store v0, v5
  v6:i64 = load v5
  v7:i64 = load v2
  v8:i64 = add v6, v7
  ret v8
}

fn @medium(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 71680, 16
  v2:i64 = bitcast v1
  v3:i64 = iconst 71672
  v4:i64 = add v2, v3
  v5:ptr = bitcast v4
  store v0, v5
  v6:i64 = iconst 3145720
  v7:i64 = call @fill(v0, v6)
  v8:i64 = load v5
  v9:i64 = add v7, v8
  ret v9
}

fn @small(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 5000, 8
  store v0, v1
  v2:i64 = call @medium(v0)
  v3:i64 = load v1
  v4:i64 = add v2, v3
  ret v4
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 7
  v1:i64 = call @small(v0)
  call @print(v1)
  v2:i32 = trunc v1
  ret v2
}
"#;

/// Memory of the stack taken while a function runs, more than a page of it
/// at a time, in a loop, below values kept over calls and a slot: the frame
/// is found from x29, and every piece keeps what is written at its ends.
const MOVING: &str = r#"
fn @ends(ptr, i64, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = param 2
  v7:i64 = bitcast v0
  v8:i64 = add v7, v1
  v3:ptr = bitcast v8
  store v2, v0
  store v2, v3-8
  v4:i64 = load v0
  v5:i64 = load v3-8
  v6:i64 = add v4, v5
  ret v6
}

fn @moving(i64, f64) -> i64 {
b0:
  v0:i64 = param 0
  v1:f64 = param 1
  v2:ptr = slot 200, 16
  store v0, v2+192
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  v5:i64 = iconst 2700
  jump b1
b1:
  v6:i64 = phi [b0: v3], [b1: v17]
  v7:i64 = phi [b0: v3], [b1: v16]
  v8:i64 = mul v6, v5
  v9:i64 = iconst 16
  v10:i64 = add v8, v9
  v11:ptr = alloca v10, 16
  v12:i64 = add v6, v0
  v13:i64 = call @ends(v11, v10, v12)
  v14:i64 = add v7, v13
  v15:i64 = load v11
  v16:i64 = add v14, v15
  v17:i64 = add v6, v4
  v18:i64 = iconst 6
  v19:i8 = icmp slt v17, v18
  br v19, b1, b2
b2:
  v20:i64 = load v2+192
  v21:i64 = add v16, v20
  v22:i64 = fptosi v1
  v23:i64 = add v21, v22
  ret v23
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 1000
  v1:f64 = fconst 7.5
  v2:i64 = call @moving(v0, v1)
  call @print(v2)
  v3:i32 = iconst 0
  ret v3
}
"#;

/// The programs, by name.
fn programs() -> Vec<(&'static str, String)> {
    vec![
        ("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir").to_string()),
        ("frames", with_print(include_str!("frames.ry-ir"))),
        ("stackargs", with_print(include_str!("stackargs.ry-ir"))),
        ("floats", with_print(include_str!("floats.ry-ir"))),
        ("recursion", with_print(include_str!("recursion.ry-ir"))),
        ("narrow", with_print(include_str!("narrow.ry-ir"))),
        ("large", with_print(LARGE)),
        ("moving", with_print(MOVING)),
    ]
}

/// The functions of `kernel32.dll` the programs call, for Linux: a handle
/// is the number of the file. Exported, so that the code of Windows finds
/// them, with the entry, which calls `main` and leaves with its result.
fn kernel32_for_linux() -> Vec<u8> {
    let m = parse::module(
        r#"
export fn @GetStdHandle(i32) -> ptr {
b0:
  v0:i32 = param 0
  v1:i32 = iconst -10
  v2:i32 = sub v1, v0
  v3:i64 = sext v2
  v4:ptr = bitcast v3
  ret v4
}

export fn @WriteFile(ptr, ptr, i32, ptr, ptr) -> i32 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i32 = param 2
  v3:ptr = param 3
  v4:i64 = bitcast v0
  v5:i32 = trunc v4
  v6:i64 = zext v2
  v7:i64 = sys write(v5, v1, v6)
  v8:i32 = trunc v7
  store v8, v3
  v9:i32 = iconst 1
  ret v9
}

export fn @ExitProcess(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  trap
}
"#,
    )
    .unwrap();
    let mut obj = ryvex_a64::A64.compile(&m).unwrap();
    obj.functions.insert(0, ryvex_a64::start(true));
    elf::write_object(&obj).unwrap()
}

/// The code of Windows on ARM64 in an ELF object: the same functions and
/// data, without the unwinding information.
fn as_elf(mut obj: Object) -> Vec<u8> {
    assert!(obj.data.iter().any(coff::is_unwind), "no unwinding information");
    obj.data.retain(|d| !coff::is_unwind(d));
    obj.os = Os::Linux;
    elf::write_object(&obj).unwrap()
}

fn object(m: &ryvex_ir::Module) -> Object {
    let obj = ryvex_a64::A64.compile_for(m, Os::Windows).unwrap();
    assert_eq!((obj.arch, obj.os), (Arch::Aarch64, Os::Windows));
    obj
}

/// What the interpreter gives for `main`.
fn expected(name: &str, m: &ryvex_ir::Module) -> interp::Outcome {
    verify::module(m).unwrap_or_else(|e| panic!("{name}: {e}"));
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, || interp::run(m, "main", &[], 200_000_000))
            .unwrap()
            .join()
            .unwrap()
    })
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The code of Windows, executed: what each program prints and returns.
#[test]
fn programs_run_with_the_convention_and_frames_of_windows() {
    if !tools("code of Windows under qemu", &["ld.lld", "qemu-aarch64"]) {
        return;
    }
    let dir = TempDir::new("qemu");
    let kernel32 = dir.write("kernel32.o", kernel32_for_linux());
    for (name, text) in programs() {
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = expected(name, &m);
        let program = dir.0.join(name);
        run(Command::new("ld.lld")
            .arg(&kernel32)
            .arg(dir.write(&format!("{name}.o"), as_elf(object(&m))))
            .arg("-o")
            .arg(&program));
        let out = Command::new("qemu-aarch64").arg(&program).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
        assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: status");
    }
}

/// Reads a file of Windows on ARM64 with `llvm-readobj` and `llvm-objdump`,
/// which must find nothing wrong in it. What `llvm-readobj` printed.
fn read(file: &Path) -> String {
    let out =
        Command::new("llvm-readobj").args(["--file-headers", "--coff-imports", "--unwind"]).arg(file).output().unwrap();
    let (printed, errors) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && errors.is_empty(), "llvm-readobj {}: {errors}", file.display());
    assert!(printed.contains("IMAGE_FILE_MACHINE_ARM64 (0xAA64)"), "{}: {printed}", file.display());
    let out = Command::new("llvm-objdump").arg("-d").arg(file).output().unwrap();
    let (code, errors) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && errors.is_empty(), "llvm-objdump {}: {errors}", file.display());
    assert!(!code.contains("<unknown>"), "{}: an instruction llvm-objdump does not know", file.display());
    printed.into_owned()
}

/// The functions of a file and their unwinding information, as
/// `llvm-readobj` reads it: packed, or in `.xdata`.
fn unwinding(printed: &str) -> (usize, usize) {
    let packed = printed.matches("FrameSize:").count();
    let xdata = printed.matches("ExceptionData {").count();
    (packed, xdata)
}

/// An entry for `lld-link`, compiled by clang: it calls `main` and leaves
/// with its result.
const ENTRY: &str = "
int main(void);
__declspec(dllimport) void ExitProcess(unsigned);
void entry(void) { ExitProcess((unsigned)main()); }
";

/// The objects and executables of the programs, read by the tools of LLVM;
/// the objects linked by `lld-link` with the entry of clang.
#[test]
fn objects_and_executables_are_read_and_linked_by_llvm() {
    if !tools("COFF for ARM64", &["clang", "lld-link", "llvm-dlltool", "llvm-readobj", "llvm-objdump"]) {
        return;
    }
    let dir = TempDir::new("llvm");
    for (dll, functions) in
        [(windows::KERNEL32, &windows::KERNEL32_FUNCTIONS[..]), (windows::BCRYPT, &windows::BCRYPT_FUNCTIONS)]
    {
        let stem = dll.trim_end_matches(".dll");
        let def = dir.write(&format!("{stem}.def"), format!("LIBRARY {dll}\nEXPORTS\n{}\n", functions.join("\n")));
        run(Command::new("llvm-dlltool")
            .args(["-m", "arm64", "-d"])
            .arg(def)
            .arg("-l")
            .arg(dir.0.join(format!("{stem}.lib"))));
    }
    let entry = dir.write("entry.c", ENTRY);
    run(Command::new("clang")
        .args(["--target=aarch64-pc-windows-msvc", "-O1", "-c"])
        .arg(entry)
        .arg("-o")
        .arg(dir.0.join("entry.obj")));
    let mut seen = (0, 0);
    for (name, text) in programs() {
        let m = parse::module(&text).unwrap();
        let obj = dir.write(&format!("{name}.obj"), ryvex_codegen::write_object(&object(&m)).unwrap());
        let printed = read(&obj);
        let functions = m.functions.len();
        let (packed, xdata) = unwinding(&printed);
        assert!(packed + xdata >= functions, "{name}: {packed} + {xdata} for {functions} functions:\n{printed}");
        seen = (seen.0 + packed, seen.1 + xdata);
        let exe = dir.write(&format!("{name}.exe"), ryvex_a64::windows::compile_executable(&m).unwrap());
        let printed = read(&exe);
        assert!(printed.contains("Name: kernel32.dll"), "{name}: {printed}");
        run(Command::new("lld-link")
            .args(["/nologo", "/machine:arm64", "/subsystem:console", "/entry:entry", "/nodefaultlib"])
            .arg(format!("/out:{}", dir.0.join(format!("{name}-lld.exe")).display()))
            .arg(&obj)
            .args(["entry.obj", "kernel32.lib", "bcrypt.lib"].map(|f| dir.0.join(f))));
        read(&dir.0.join(format!("{name}-lld.exe")));
    }
    // Both kinds of information are written.
    assert!(seen.0 > 0 && seen.1 > 0, "{seen:?}");
}

/// Every function of the programs, its frame unwound at each of its
/// instructions by the simulator: from the prologue, the body (where it
/// calls) and the epilogue, sp, x19 to x30 and d8 to d15 come back as they
/// were at the entry. The frames of a page and more, whose prologue probes
/// the pages first, are among them, those that save the registers of the
/// arguments, and one that takes memory of the stack while it runs.
#[test]
fn every_frame_unwinds_at_every_instruction() {
    let (mut functions, mut instructions, mut packed) = (0, 0, 0);
    for (name, text) in programs() {
        let m = parse::module(&text).unwrap();
        let file = ryvex_codegen::write_object(&object(&m)).unwrap();
        let all = unwinding::functions(&file);
        assert_eq!(all.len(), m.functions.len() + 1, "{name}: an entry per function, and the runtime");
        for f in &all {
            let walked = unwinding::walk(f).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(f.handler().is_none(), "{name}: {} has a handler", f.name);
            functions += 1;
            instructions += walked.instructions;
            packed += matches!(f.info, unwinding::Info::Packed(_)) as usize;
        }
    }
    assert!(packed > 0 && packed < functions, "{packed} of {functions} packed");
    eprintln!("{functions} functions unwound at each of their {instructions} instructions");
}

/// Calls that unwind to landing blocks, with the personality of MinGW: the
/// functions with landing pads have a record in `.xdata` with the handler
/// (`X`), the others may stay packed; the language-specific data after the
/// handler gives each call its landing pad and the clauses of each, and
/// every frame unwinds at each instruction, the handler given in the body
/// alone. The personality of DWARF is refused.
#[test]
fn landing_pads_have_a_handler_and_its_data() {
    let text = include_str!("../../ryvex-ir/tests/unwind.ry-ir");
    let m = parse::module(text).unwrap();
    let e = ryvex_a64::windows::compile(&m, &ryvex_a64::windows::variadic()).map(|_| ()).unwrap_err();
    assert!(e.0.contains("the personality @__gxx_personality_v0 is not a handler of the exceptions of Windows"), "{e}");
    let m = parse::module(&text.replace("__gxx_personality_v0", "__gxx_personality_seh0")).unwrap();
    verify::module(&m).unwrap();
    let obj = object(&m);
    let file = ryvex_codegen::write_object(&obj).unwrap();
    let all = unwinding::functions(&file);
    let handled: Vec<&str> = all.iter().filter(|f| f.handler().is_some()).map(|f| f.name.as_str()).collect();
    assert_eq!(handled, ["guarded", "main"]);
    for f in &all {
        let walked = unwinding::walk(f).unwrap_or_else(|e| panic!("{e}"));
        let unwinding::Info::Full(record) = &f.info else {
            assert!(f.handler().is_none());
            continue;
        };
        let Some(handler) = &record.handler else { continue };
        assert_eq!(handler, "__gxx_personality_seh0");
        assert!(walked.calls >= 2, "{}: {walked:?}", f.name);
        let lsda = unwinding::lsda(record).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        assert_eq!(lsda.encodings, (0xff, if f.name == "main" { 0xff } else { 0 }, 1), "{}", f.name);
        assert!(unwinding::uncovered_calls(f, &lsda).is_empty(), "{}: {lsda:?}", f.name);
        let pads: Vec<Vec<&str>> = lsda.pads.iter().map(|p| p.iter().map(String::as_str).collect()).collect();
        if f.name == "guarded" {
            assert_eq!(lsda.types, [Some("_ZTIi".to_string()), None, Some("_ZTId".to_string())]);
            assert_eq!(
                pads,
                [
                    vec!["catch _ZTId", "filter [_ZTIi, _ZTId]", "filter []", "cleanup"],
                    vec!["catch _ZTIi", "catch ..."],
                ]
            );
        } else {
            assert_eq!(pads, [vec!["cleanup"]]);
        }
    }
    // The same object for the tools of LLVM, and for `lld-link`: the handler
    // is a symbol of another object.
    if tools("landing pads for llvm-readobj", &["llvm-readobj", "llvm-objdump"]) {
        let dir = TempDir::new("handler");
        let printed = read(&dir.write("unwind.obj", &file));
        assert_eq!(printed.matches("Routine: __gxx_personality_seh0").count(), 2, "{printed}");
    }
}

/// The simulator finds codes that do not say what the prologue does: each
/// code of each record of `.xdata` changed in turn (another register,
/// another offset, another size) makes some instruction unwind wrong, and
/// so does a packed entry that says another frame.
#[test]
fn the_simulator_finds_wrong_codes() {
    let m = parse::module(&with_print(include_str!("frames.ry-ir"))).unwrap();
    let file = ryvex_codegen::write_object(&object(&m)).unwrap();
    let (mut changed, mut found) = (0, 0);
    for f in unwinding::functions(&file) {
        match &f.info {
            unwinding::Info::Full(record) => {
                for at in 0..record.codes.len() {
                    if record.codes[at] == 0xe4 {
                        break;
                    }
                    for bit in [0, 1, 6] {
                        let mut wrong = f.clone();
                        let unwinding::Info::Full(r) = &mut wrong.info else { unreachable!() };
                        r.codes[at] ^= 1 << bit;
                        changed += 1;
                        found += unwinding::walk(&wrong).is_err() as usize;
                    }
                }
            }
            unwinding::Info::Packed(word) => {
                // Another number of registers, another size of the frame.
                for bit in [16, 23, 24] {
                    let mut wrong = f.clone();
                    wrong.info = unwinding::Info::Packed(word ^ 1 << bit);
                    changed += 1;
                    found += unwinding::walk(&wrong).is_err() as usize;
                }
            }
        }
    }
    eprintln!("{found} of {changed} changes found");
    assert!(changed > 20 && found * 10 >= changed * 9, "{found} of {changed} changes found");
}
