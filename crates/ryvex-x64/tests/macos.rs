//! Code for macOS on x86-64. No test runs a program on macOS (this machine
//! has none); they check the Mach-O objects, read by the tools of LLVM,
//! compared with clang's and linked by `ld64.lld` with objects of clang (see
//! `support`), and run the code generated for macOS in an ELF file linked by
//! RYVEX, where `write` and `exit` make the system calls of Linux: the
//! calling convention is the one of Linux, already run by the other tests.

#[path = "../../ryvex-codegen/tests/common/macos.rs"]
mod support;

use ryvex_codegen::macho;
use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Os, RelocKind, elf};
use ryvex_ir::{interp, parse, verify};
use ryvex_x64::{X64, darwin};
use std::process::Command;
use support::{TempDir, have};

fn function<'a>(obj: &'a Object, name: &str) -> &'a CompiledFunction {
    obj.functions.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}"))
}

/// Whether the code has the two bytes of `syscall` (0f 05): an immediate may
/// hold them too, which no program of these tests does.
fn has_syscall(code: &[u8]) -> bool {
    code.windows(2).any(|w| w == [0x0f, 0x05])
}

/// Links an object that follows the conventions of macOS into an ELF
/// executable for Linux and runs it: `write` and `exit`, which the code
/// expects from libSystem, are functions that make the system calls of
/// Linux, and the entry of RYVEX's Linux executables calls `main`.
fn run_on_linux(name: &str, obj: Object) -> Option<std::process::Output> {
    run_objects_on_linux(name, vec![obj])
}

/// As [`run_on_linux`], with other objects for what the code expects from
/// libSystem.
fn run_objects_on_linux(name: &str, objects: Vec<Object>) -> Option<std::process::Output> {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        eprintln!("not x86-64 Linux: the code is not run");
        return None;
    }
    let system = parse::module(
        r#"
export fn @write(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = sys write(v0, v1, v2)
  ret v3
}

export fn @exit(i32) {
b0:
  v0:i32 = param 0
  sys exit(v0)
  trap
}
"#,
    )
    .unwrap();
    let mut first = X64.compile(&system).unwrap();
    first.functions.insert(0, ryvex_x64::start(true));
    let mut all = vec![first];
    all.extend(objects);
    let exe = elf::link_executable(&all, "_start").unwrap_or_else(|e| panic!("{name}: {e}"));
    let dir = TempDir::new(name);
    let path = dir.0.join(name);
    std::fs::write(&path, exe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Another test may fork while this file is still open for writing:
    // running it then fails with ETXTBSY for a moment.
    let mut tries = 0;
    loop {
        match Command::new(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break Some(r.unwrap()),
        }
    }
}

/// Compiles a program of the IR for macOS: its code makes no system call,
/// disassembles, links for macOS with every address right, and gives what
/// the interpreter gives when it runs as [`run_on_linux`] has it run.
fn check(name: &str, text: &str) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let obj = X64.compile_for(&m, Os::Macos).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(obj.os, Os::Macos);
    for f in &obj.functions {
        assert!(!has_syscall(&f.code), "{name}: @{} has a syscall", f.name);
        // push rbp; mov rbp, rsp
        assert_eq!(f.code[..4], [0x55, 0x48, 0x89, 0xe5], "{name}: @{}", f.name);
    }
    let file = ryvex_codegen::write_object(&obj).unwrap();
    if have("llvm-objdump") {
        let dir = TempDir::new(&format!("{name}-dis"));
        let listing = support::disassemble(&dir, "program.o", &file);
        assert!(!listing.contains("syscall"), "{name}");
    }
    // Each function unwinds by the entry of `__compact_unwind` the object
    // gives it, and by `__unwind_info` once linked.
    support::check_object_unwinding(Arch::X86_64, &obj, &file, None);
    if support::have_linker() {
        let exe = support::Linked::new(darwin::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}")));
        let relocs: usize = obj.functions.iter().map(|f| f.relocs.len()).sum();
        assert_eq!(exe.check_code(&obj), relocs, "{name}");
        support::check_object_unwinding(Arch::X86_64, &obj, &file, Some(&exe));
        let needs: Vec<&str> = exe.info.undefined().filter(|s| *s != "dyld_stub_binder").collect();
        assert!(needs.iter().all(|s| ["_write", "_exit"].contains(s)), "{name}: {needs:?}");
    }
    let want = interp::run(&m, "main", &[], 50_000_000).unwrap_or_else(|e| panic!("{name}: {e}"));
    if let Some(out) = run_on_linux(name, obj) {
        assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
        assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: exit status ({:?})", out.status);
    }
}

#[test]
fn programs_for_macos() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
    check("arith", include_str!("arith.ry-ir"));
    check(
        "status",
        r#"
data @msg align 1 = "leaving\n"
export fn @main() {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 8
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = trunc v3
  v5:i32 = iconst 3
  v6:i32 = add v4, v5
  sys exit(v6)
  trap
}
"#,
    );
}

/// The requests to the system besides `write` and `exit`, the zeros no file
/// holds and the relative addresses in data: the object and the executable
/// hold them as Mach-O wants, and the code, run on Linux with a libSystem
/// made of system calls, gives what the interpreter gives.
#[test]
fn the_other_requests_reserved_zeros_and_relative_addresses() {
    // A section is named as the tools of macOS name it.
    let plain = parse::module(include_str!("../../ryvex-ir/tests/system.ry-ir")).unwrap();
    let e = ryvex_codegen::write_object(&X64.compile_for(&plain, Os::Macos).unwrap()).unwrap_err();
    assert!(e.0.contains("\"segment,section\"") && e.0.contains("relative_pointers"), "{e}");

    let text = support::system_program();
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let obj = X64.compile_for(&m, Os::Macos).unwrap();
    assert!(obj.functions.iter().all(|f| !has_syscall(&f.code)));
    let calls = |name: &str| -> Vec<&str> {
        let relocs = function(&obj, name).relocs.iter();
        relocs.filter(|r| r.kind == RelocKind::Call32).map(|r| r.symbol.as_str()).collect()
    };
    assert_eq!(calls("__ryvex_read"), ["read", "__ryvex_errno"]);
    assert_eq!(calls("__ryvex_clock"), ["clock_gettime", "__ryvex_errno"]);
    assert_eq!(calls("__ryvex_sleep"), ["nanosleep", "__ryvex_errno"]);
    assert_eq!(calls("__ryvex_random"), ["arc4random_buf"]);
    assert_eq!(calls("__ryvex_errno"), ["__error"]);
    let exe = support::have_linker().then(|| darwin::compile_executable(&m).unwrap());
    support::check_system_object(&obj, exe);
    let libsystem = || X64.compile(&parse::module(support::LIBSYSTEM_ON_LINUX).unwrap()).unwrap();
    let want = interp::run(&m, "main", &[], 50_000_000).unwrap();
    if let Some(out) = run_objects_on_linux("system", vec![libsystem(), obj]) {
        assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout));
        assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{:?}", out.status);
    }
    // The answers themselves, which the interpreter does not give.
    let checks = parse::module(support::SYSTEM_CHECKS).unwrap();
    verify::module(&checks).unwrap();
    let objects = vec![libsystem(), X64.compile_for(&checks, Os::Macos).unwrap()];
    if let Some(out) = run_objects_on_linux("system-checks", objects) {
        assert_eq!(out.status.code(), Some(0), "the check that fails: {:?}", out.status);
    }
}

/// The Swift convention is compiled for x86-64 Linux only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = X64.compile_for(&m, Os::Macos).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 Linux only, not for macOS"), "{}", e.0);
    assert!(darwin::compile_executable(&m).is_err());
}

/// So is that of Windows, function by function: not on macOS.
#[test]
fn convention_of_windows_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/convs.ry-ir")).unwrap();
    let e = X64.compile_for(&m, Os::Macos).unwrap_err();
    let why = "the convention of Windows (win64) is compiled for x86-64 Linux, FreeBSD and Windows only, not for macOS";
    assert!(e.0.contains(why), "{}", e.0);
}

/// A symbol the module defines is reached from rip by the instructions
/// that read or write it (`mov rax, [rip + here]`); the address of any
/// other is read from the global offset table (`mov`).
#[test]
fn addresses_of_symbols_of_other_images() {
    let m = parse::module(
        r#"
data mut @here align 8 = zeroes 8
export fn @both() -> i64 {
b0:
  v0:ptr = addr @here
  v1:ptr = addr @environ
  v2:ptr = addr @both
  v3:ptr = addr @puts
  v4:i64 = load v0
  v5:i64 = load v1
  v6:i64 = add v4, v5
  store v6, v2
  store v6, v3
  ret v6
}
"#,
    )
    .unwrap();
    let obj = X64.compile_for(&m, Os::Macos).unwrap();
    let f = function(&obj, "both");
    // REX.W, the opcode, and a ModRM byte that says rip + 32 bits.
    let found: Vec<(RelocKind, &str, u8, i64)> = f
        .relocs
        .iter()
        .map(|r| {
            let at = r.offset as usize;
            assert_eq!(f.code[at - 3] & 0xfb, 0x48, "REX.W");
            assert_eq!(f.code[at - 1] & 0xc7, 0x05, "rip + disp32");
            assert_eq!(f.code[at..at + 4], [0; 4]);
            (r.kind, r.symbol.as_str(), f.code[at - 2], r.addend)
        })
        .collect();
    const MOV: u8 = 0x8b;
    const STORE: u8 = 0x89;
    use RelocKind::*;
    assert_eq!(
        found,
        [
            (GotPcRel32, "environ", MOV, -4),
            (GotPcRel32, "puts", MOV, -4),
            (PcRel32, "here", MOV, -4),
            (PcRel32, "both", STORE, -4)
        ]
    );
    // On Linux every symbol is reached from rip; the linker copies the
    // variables of libraries into the executable, and the addition reads
    // one of them in place (`add rax, [rip + environ]`).
    const ADD: u8 = 0x03;
    let linux = X64.compile(&m).unwrap();
    let linux = function(&linux, "both");
    assert!(
        linux
            .relocs
            .iter()
            .all(|r| r.kind == PcRel32 && [MOV, STORE, ADD].contains(&linux.code[r.offset as usize - 2]))
    );
    // The Mach-O object: X86_64_RELOC_GOT_LOAD for the two, X86_64_RELOC_SIGNED
    // for the others.
    let info = macho::read(&ryvex_codegen::write_object(&obj).unwrap()).unwrap();
    let mut kinds: Vec<(u8, &str)> =
        info.sections[0].relocs.iter().map(|r| (r.kind, info.symbols[r.symbol as usize].name.as_str())).collect();
    kinds.sort();
    use macho::{X86_64_RELOC_GOT_LOAD as GOT, X86_64_RELOC_SIGNED as SIGNED};
    assert_eq!(kinds, [(SIGNED, "_both"), (SIGNED, "_here"), (GOT, "_environ"), (GOT, "_puts")]);
    // An ELF object writes them as R_X86_64_REX_GOTPCRELX, as for code
    // independent of its position; the function is R_X86_64_PLT32. The
    // unwinding tables of macOS are left out: they are not for ELF.
    let mut obj = obj;
    obj.data.retain(|d| !ryvex_codegen::unwind::is_table(d));
    let elf = elf::write_object(&obj).unwrap();
    let mut kinds = elf_relocs(&elf);
    kinds.sort();
    assert_eq!(kinds, [(2, "here".into()), (4, "both".into()), (42, "environ".into()), (42, "puts".into())]);
}

/// The relocations of an ELF object of 64 bits: their type and the name of
/// their symbol.
fn elf_relocs(file: &[u8]) -> Vec<(u32, String)> {
    let u16_at = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap()) as usize;
    let (shoff, shnum) = (u64_at(0x28), u16_at(0x3c));
    let section = |i: usize| shoff + i * 64;
    let mut found = Vec::new();
    for i in 0..shnum {
        let sh = section(i);
        if u32_at(sh + 4) != 4 {
            continue;
        }
        let symtab = section(u32_at(sh + 40) as usize);
        let strtab = section(u32_at(symtab + 40) as usize);
        let (syms, strs) = (u64_at(symtab + 24), u64_at(strtab + 24));
        let (at, size) = (u64_at(sh + 24), u64_at(sh + 32));
        for rela in (at..at + size).step_by(24) {
            let info = u64_at(rela + 8);
            let name = strs + u32_at(syms + (info >> 32) * 24) as usize;
            let end = name + file[name..].iter().position(|&b| b == 0).unwrap();
            found.push((info as u32, String::from_utf8_lossy(&file[name..end]).into_owned()));
        }
    }
    found
}

/// `sys write` and `sys exit` call libSystem; a `main` without a result
/// returns 0 to the C runtime, which calls it as `_main`.
#[test]
fn system_operations_call_libsystem() {
    let m = parse::module(
        r#"
data @msg align 1 = "hi\n"
export fn @main() {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 3
  v3:i64 = sys write(v1, v0, v2)
  v4:i8 = icmp eq v3, v2
  br v4, b1, b2
b1:
  ret
b2:
  v5:i32 = iconst 1
  sys exit(v5)
  trap
}
"#,
    )
    .unwrap();
    let obj = X64.compile_for(&m, Os::Macos).unwrap();
    let main = function(&obj, "main");
    assert!(!has_syscall(&main.code), "{:02x?}", main.code);
    let calls: Vec<&str> =
        main.relocs.iter().filter(|r| r.kind == RelocKind::Call32).map(|r| r.symbol.as_str()).collect();
    assert_eq!(calls, ["write", "exit"]);
    for r in main.relocs.iter().filter(|r| r.kind == RelocKind::Call32) {
        // xor eax, eax before the call: no vector register holds an
        // argument, if the function takes variable arguments.
        assert_eq!(main.code[r.offset as usize - 3..r.offset as usize], [0x31, 0xc0, 0xe8]);
    }
    let info = macho::read(&ryvex_codegen::write_object(&obj).unwrap()).unwrap();
    let names: Vec<(&str, bool)> = info.symbols.iter().map(|s| (s.name.as_str(), s.is_defined())).collect();
    assert_eq!(names, [("_msg", true), ("_main", true), ("_exit", false), ("_write", false)]);
    // The Linux code of the same module makes the system calls itself.
    let linux = X64.compile(&m).unwrap();
    assert!(has_syscall(&function(&linux, "main").code));
    assert!(function(&linux, "main").relocs.iter().all(|r| r.kind != RelocKind::Call32));
}

/// The object of RYVEX and the object of clang for the same program hold
/// the same things, as `llvm-readobj` reads them.
#[test]
fn object_matches_the_one_of_clang() {
    let m = parse::module(support::STRUCTURE_IR).unwrap();
    verify::module(&m).unwrap();
    let object = ryvex_codegen::write_object(&X64.compile_for(&m, Os::Macos).unwrap()).unwrap();
    support::compare_with_clang(Arch::X86_64, &object);
}

/// `ld64.lld` links the object of RYVEX with an object of clang that uses
/// its symbols and defines those it needs; every address is checked in the
/// executable.
#[test]
fn links_with_an_object_of_clang() {
    let m = parse::module(support::STRUCTURE_IR).unwrap();
    support::link_with_clang(Arch::X86_64, &X64.compile_for(&m, Os::Macos).unwrap());
}

/// A whole program for macOS: `ld64.lld` makes the executable, which the
/// tools of LLVM read; it is bound to libSystem for `write`.
#[test]
fn executable_for_macos() {
    if !support::have_linker() {
        return;
    }
    let m = parse::module(include_str!("arith.ry-ir")).unwrap();
    let exe = darwin::compile_executable(&m).unwrap();
    let linked = support::Linked::new(exe.clone());
    assert_eq!((linked.info.filetype, linked.info.cputype), (2, macho::CPU_TYPE_X86_64));
    assert_eq!(linked.info.build_version, Some((1, macho::MIN_MACOS)));
    // LC_MAIN and LC_LOAD_DYLIB.
    for command in [0x8000_0028, 0xc] {
        assert!(linked.info.commands.contains(&command), "{command:#x}");
    }
    let undefined: Vec<&str> = linked.info.undefined().collect();
    assert_eq!(undefined, ["_write", "dyld_stub_binder"]);
    if have("llvm-objdump") && have("llvm-readobj") {
        let dir = TempDir::new("executable");
        std::fs::write(dir.0.join("arith"), &exe).unwrap();
        let run = |tool: &str, args: &[&str]| {
            let out = Command::new(tool).args(args).arg(dir.0.join("arith")).output().unwrap();
            assert!(out.status.success() && out.stderr.is_empty(), "{tool}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let headers = run("llvm-readobj", &["--file-headers", "--macho-segment", "--macho-version-min"]);
        assert!(headers.contains("FileType: Executable") && headers.contains("Arch: x86_64"), "{headers}");
        assert!(headers.contains("Platform: macos") && headers.contains("Version: 11.0"), "{headers}");
        let binds = run("llvm-objdump", &["--macho", "--lazy-bind"]);
        assert!(binds.lines().any(|l| l.contains("libSystem") && l.ends_with("_write")), "{binds}");
        let code = run("llvm-objdump", &["--macho", "-d"]);
        assert!(code.contains("symbol stub for: _write"), "no call of write");
        assert!(!code.contains("syscall") && !code.contains("unknown"));
    }
    // Without main there is no program.
    let no_main = parse::module("export fn @f() {\nb0:\n  ret\n}\n").unwrap();
    assert!(darwin::compile_executable(&no_main).is_err());
}

/// `ryvex-ir/tests/unwind.ry-ir` for macOS: the tables of C++ exceptions as
/// clang writes them, linked by `ld64.lld` into `__unwind_info`; every
/// function unwinds by its encoding.
#[test]
fn exceptions_for_macos() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/unwind.ry-ir")).unwrap();
    let obj = X64.compile_for(&m, Os::Macos).unwrap();
    let file = ryvex_codegen::write_object(&obj).unwrap();
    let exe = support::have_linker().then(|| support::Linked::new(darwin::compile_executable(&m).unwrap()));
    support::check_object_unwinding(Arch::X86_64, &obj, &file, exe.as_ref());
    support::check_exceptions(Arch::X86_64, &file, exe.as_ref());
    // The personality of Rust, as rustc names it in its IR, by its symbol.
    let rust = include_str!("../../ryvex-ir/tests/unwind.ry-ir").replace("__gxx_personality_v0", "rust_eh_personality");
    let obj = X64.compile_for(&parse::module(&rust).unwrap(), Os::Macos).unwrap();
    let file = ryvex_codegen::write_object(&obj).unwrap();
    let found = support::exceptions(&file);
    assert_eq!(found.personalities.into_iter().collect::<Vec<_>>(), ["_rust_eh_personality"]);
    assert_eq!(found.guarded.len(), 2);
    support::check_object_unwinding(Arch::X86_64, &obj, &file, None);
}
