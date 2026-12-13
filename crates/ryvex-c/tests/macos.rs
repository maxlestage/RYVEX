//! C for macOS. No test runs a program on macOS (this machine has none);
//! they check:
//!
//! - the calling convention of Apple Silicon at work: the two sides of
//!   `abi/abi.c`, compiled by ryvex-c and by clang for macOS in the four
//!   combinations, call each other in an ELF file linked by RYVEX that runs
//!   under `qemu-aarch64` (the convention does not depend on the system;
//!   only `write` and `exit` do, which the test provides). Whatever compiles
//!   a side, the program prints the same;
//! - the Mach-O objects of a C program, for both architectures: what
//!   `llvm-readobj` reads in them is what it reads in clang's for the same
//!   source, and `ld64.lld` links them with objects of clang, in both
//!   orders, without a warning (see the support file of ryvex-codegen);
//! - the C library through the headers RYVEX has for libSystem: the
//!   programs of `tests/libc`, compiled with no directory of headers, link
//!   for both architectures, and need from the library the symbols the same
//!   programs compiled by clang with the same headers need. Whether
//!   libSystem has each of them is only known on macOS.
//!
//! The tests are skipped, with a message, when the tools are missing.

#[path = "../../ryvex-codegen/tests/common/macos.rs"]
mod support;

use ryvex_a64::darwin::{self, Variadic};
use ryvex_c::{Arch, Level, Options, Os, Target};
use ryvex_codegen::macho;
use ryvex_codegen::{Backend, CodeReloc, CompiledFunction, Object, RelocKind, elf};
use ryvex_ir::{Linkage, parse};
use std::path::{Path, PathBuf};
use std::process::Command;
use support::{TempDir, have};

const QEMU: &str = "qemu-aarch64";

fn source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/abi").join(name)
}

/// A C file compiled by ryvex-c for macOS.
fn compiled(path: &Path, arch: Arch, level: Level, defines: &[&str]) -> ryvex_c::Compiled {
    let mut options = Options::for_target(Target::new(arch, Os::Macos), level);
    for d in defines {
        options.define(d);
    }
    ryvex_c::compile_unit(path, &options).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Its object: on Apple Silicon the backend is told which calls take
/// variable arguments, as `ryvex cc` tells it.
fn object(c: &ryvex_c::Compiled, arch: Arch) -> Object {
    if arch == Arch::Aarch64 {
        let mut variadic = Variadic::new();
        for (name, named) in &c.variadic {
            variadic.add(name, *named);
        }
        darwin::compile(&c.module, &variadic).unwrap()
    } else {
        ryvex_x64::X64.compile_for(&c.module, Os::Macos).unwrap()
    }
}

/// A C file compiled by clang for macOS on Apple Silicon. Neither a guard
/// of the stack nor a table of jumps: the code must need no data.
fn clang(dir: &TempDir, name: &str, path: &Path, defines: &[&str]) -> Vec<u8> {
    let o = dir.0.join(format!("{name}.o"));
    let out = Command::new("clang")
        .args(["--target=arm64-apple-macos11", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector"])
        .args(["-fno-jump-tables", "-w", "-c"])
        .args(defines.iter().map(|d| format!("-D{d}")))
        .arg(path)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(&o).unwrap()
}

fn word(code: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(code[at..at + 4].try_into().unwrap())
}

/// `ldr xd, [xn]`, which reads an address from the global offset table,
/// becomes `add xd, xn, #0`, which computes it: what a linker does when the
/// symbol is in the same image, and the ELF linker of RYVEX builds no table.
fn without_table(code: &mut [u8], at: usize, what: &str) {
    let w = word(code, at);
    assert_eq!(w & 0xffc0_0000, 0xf940_0000, "{what}: not a load from the table");
    code[at..at + 4].copy_from_slice(&(0x9100_0000 | (w & 0x3ff)).to_le_bytes());
}

/// The code of a Mach-O object of clang as an object of RYVEX, to link it
/// with RYVEX's own linker. The code must only name symbols: in calls, and
/// to take the address of a function.
fn import_clang(file: &[u8]) -> Object {
    let info = macho::read(file).unwrap();
    let index = info.sections.iter().position(|s| s.name == "__text").unwrap();
    let text = &info.sections[index];
    let code = info.contents(file, text);
    let mut symbols: Vec<_> =
        info.symbols.iter().filter(|s| s.section as usize == index + 1 && s.name.starts_with('_')).collect();
    symbols.sort_by_key(|s| s.value);
    let ends = symbols.iter().skip(1).map(|s| s.value).chain([text.addr + text.size]);
    let mut functions = vec![];
    for (s, end) in symbols.iter().zip(ends) {
        let name = s.name[1..].to_string();
        let (at, end) = ((s.value - text.addr) as usize, (end - text.addr) as usize);
        let mut code = code[at..end].to_vec();
        let mut relocs = vec![];
        for r in text.relocs.iter().filter(|r| (at..end).contains(&(r.address as usize))) {
            let offset = r.address - at as u32;
            assert!(r.external, "{name} + {offset:#x}: clang's code needs data ({r:?})");
            let symbol = info.symbols[r.symbol as usize].name[1..].to_string();
            let what = format!("{name} + {offset:#x}: {symbol}");
            let kind = match r.kind {
                macho::ARM64_RELOC_BRANCH26 => RelocKind::A64Call26,
                macho::ARM64_RELOC_PAGE21 | macho::ARM64_RELOC_GOT_LOAD_PAGE21 => RelocKind::A64AdrPage21,
                macho::ARM64_RELOC_PAGEOFF12 => {
                    assert_eq!(word(&code, offset as usize) & 0xffc0_0000, 0x9100_0000, "{what}: not an add");
                    RelocKind::A64AddLo12
                }
                macho::ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                    without_table(&mut code, offset as usize, &what);
                    RelocKind::A64AddLo12
                }
                k => panic!("{what}: relocation {k}"),
            };
            relocs.push(CodeReloc { offset, kind, symbol, addend: 0 });
        }
        let linkage = if s.is_external() { Linkage::Export } else { Linkage::Local };
        functions.push(CompiledFunction { name, linkage, code, relocs, align: 4 });
    }
    Object { arch: Arch::Aarch64, os: Os::Macos, functions, data: vec![] }
}

/// An object of RYVEX for macOS without its reads of the global offset
/// table, for the same linker.
fn for_elf(mut obj: Object) -> Object {
    for f in &mut obj.functions {
        for r in &mut f.relocs {
            match r.kind {
                RelocKind::A64GotPage21 => r.kind = RelocKind::A64AdrPage21,
                RelocKind::A64GotLo12 => {
                    without_table(&mut f.code, r.offset as usize, &f.name);
                    r.kind = RelocKind::A64AddLo12;
                }
                _ => {}
            }
        }
    }
    obj
}

/// Links objects that follow the convention of macOS into an ELF executable
/// for Linux and runs it under qemu: `write` and `exit`, which the code
/// expects from libSystem, make the system calls of Linux, and the entry of
/// RYVEX's Linux executables calls `main`. What it printed and its status.
fn run_on_linux(name: &str, objects: Vec<Object>) -> (String, Option<i32>) {
    let mut system = parse::module(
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
    // `memcpy` and the like, which a compiler may call for a structure.
    ryvex_codegen::runtime::link_into(&mut system).unwrap();
    let mut first = ryvex_a64::A64.compile(&system).unwrap();
    for f in &mut first.functions {
        f.linkage = Linkage::Export;
    }
    first.functions.insert(0, ryvex_a64::start(true));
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
    let out = loop {
        match Command::new(QEMU).arg(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    };
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

/// The convention of Apple Silicon between ryvex-c and clang, in both
/// directions and at both levels: structures of every size and kind as
/// arguments and results, scalars of every type in registers and on the
/// stack (where they take their own size), variable arguments, lists of
/// arguments, calls through addresses.
#[test]
fn ryvex_c_and_clang_call_each_other_with_the_convention_of_macos() {
    if !have("clang") || !have(QEMU) {
        return;
    }
    let (abi, sides, wanted) = both_ways("abi.c", 600);
    // Without the table of the functions with variable arguments, which the
    // front-end gives for the backend, their calls are those of Linux, and
    // do not agree with the code of clang for macOS: the test sees it.
    let dir = TempDir::new("c-abi-plain-clang");
    let support = for_elf(object(&compiled(&source("bare_support.c"), Arch::Aarch64, Level::O2, &[]), Arch::Aarch64));
    let b = import_clang(&clang(&dir, "b", &abi, sides[1]));
    let plain = darwin::compile(&compiled(&abi, Arch::Aarch64, Level::O2, sides[0]).module, &Variadic::new()).unwrap();
    let (got, _) = run_on_linux("c-abi-plain", vec![support, for_elf(plain), b]);
    assert_ne!(got, wanted);
}

/// `__int128` with the convention of Apple Silicon: in any pair of
/// registers, at a multiple of 16 bytes on the stack, named and variable.
#[test]
fn ryvex_c_and_clang_pass_int128_with_the_convention_of_macos() {
    if !have("clang") || !have(QEMU) {
        return;
    }
    both_ways("int128.c", 120);
}

/// The two sides of a file of `abi`, compiled by ryvex-c and by clang for
/// macOS in the four combinations: the file, the defines of the sides and
/// what the program prints.
fn both_ways(file: &str, least: usize) -> (PathBuf, [&'static [&'static str]; 2], String) {
    let stem = file.trim_end_matches(".c");
    let dir = TempDir::new(&format!("c-{stem}"));
    let path = source(file);
    let sides: [&[&str]; 2] = [&["SIDE_A"][..], &[]];
    let by_clang: Vec<Object> =
        ["a", "b"].iter().zip(sides).map(|(name, defines)| import_clang(&clang(&dir, name, &path, defines))).collect();
    let support =
        |level| for_elf(object(&compiled(&source("bare_support.c"), Arch::Aarch64, level, &[]), Arch::Aarch64));
    // Both sides by clang: what the others must print.
    let (wanted, status) =
        run_on_linux(&format!("c-{stem}-clang"), vec![support(Level::O0), by_clang[0].clone(), by_clang[1].clone()]);
    let lines = wanted.lines().count();
    assert!(lines > least, "{file}: {lines} lines:\n{wanted}");
    assert_eq!(status, Some((lines % 100 + 1) as i32));
    for level in [Level::O0, Level::O2] {
        let by_ryvex: Vec<Object> = sides
            .iter()
            .map(|defines| for_elf(object(&compiled(&path, Arch::Aarch64, level, defines), Arch::Aarch64)))
            .collect();
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
            let name = format!("c-{stem}-{level:?}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let (got, code) = run_on_linux(&name, vec![support(level), pick(a, 0), pick(b, 1)]);
            assert_eq!(got, wanted, "{name}: side A by {}, side B by {}", who(a), who(b));
            assert_eq!(code, status, "{name}");
        }
    }
    eprintln!("macOS: {lines} checks of {file}, each in both directions at -O0 and -O2");
    (path, sides, wanted)
}

fn who(ryvex: bool) -> &'static str {
    if ryvex { "ryvex-c" } else { "clang" }
}

const STRUCTURE: &str = include_str!("abi/macho.c");
const PARTNER: &str = include_str!("abi/macho_partner.c");

/// The program of `abi/macho.c`, compiled by ryvex-c.
fn structure(arch: Arch, level: Level) -> Object {
    let options = Options::for_target(Target::new(arch, Os::Macos), level);
    let c = ryvex_c::compile_str_unit("macho.c", STRUCTURE, &options).unwrap_or_else(|e| panic!("{e}"));
    object(&c, arch)
}

/// The object of a C program holds what the object clang writes for the
/// same source holds, as `llvm-readobj` reads them: header, load commands,
/// sections, symbols with their leading underscore, kinds of relocations;
/// and the same data at the same places.
#[test]
fn objects_hold_what_those_of_clang_hold() {
    if !have("clang") || !have("llvm-readobj") {
        return;
    }
    for arch in [Arch::Aarch64, Arch::X86_64] {
        let dir = TempDir::new(&format!("c-structure-{}", arch.name()));
        let reference = support::clang(&dir, arch, "clang", STRUCTURE);
        let read = |name: &str, level: Level| {
            let mut summary = support::readobj(&dir.0.join(name));
            if level == Level::O2 {
                // ryvex-c then calls `local_fn` in line, and has no symbol
                // for it: the comparison is of the rest.
                summary.local_symbols.retain(|s| !s.starts_with("_local_fn "));
                summary.relocations.get_mut("__text").unwrap().retain(|r| !r.ends_with(" _local_fn"));
            }
            summary
        };
        let clangs = macho::read(&reference).unwrap();
        for level in [Level::O0, Level::O2] {
            let what = format!("{} at {level:?}", arch.name());
            let object = ryvex_codegen::write_object(&structure(arch, level)).unwrap();
            std::fs::write(dir.0.join("ryvex.o"), &object).unwrap();
            let (ours, theirs) = (read("ryvex.o", level), read("clang.o", level));
            assert_eq!(ours, theirs, "{what}: what llvm-readobj reads in the object of ryvex-c and in clang's");
            // The fields the summary holds were all found.
            assert_eq!(ours.header.len(), 5);
            // __text, __data and __compact_unwind, as clang writes them.
            assert_eq!(ours.sections.len(), 3, "{:?}", ours.sections);
            let locals = if level == Level::O0 { 2 } else { 1 };
            assert_eq!((ours.local_symbols.len(), ours.other_symbols.len()), (locals, 13));
            assert!(ours.relocations["__text"].len() >= 9, "{:?}", ours.relocations);
            assert_eq!(ours.dysymtab.len(), 17);
            // The data: the same bytes at the same places, the addends of
            // the addresses included, and relocations at the same places.
            let mine = macho::read(&object).unwrap();
            let data = |i: &macho::Info| i.sections.iter().position(|s| s.name == "__data").unwrap();
            let (section, same) = (&mine.sections[data(&mine)], &clangs.sections[data(&clangs)]);
            assert_eq!(mine.contents(&object, section), clangs.contents(&reference, same), "{what}");
            assert_eq!(section.align, same.align, "{what}");
            let places = |i: &macho::Info, s: &macho::SectionInfo| -> Vec<(u32, String)> {
                s.relocs.iter().map(|r| (r.address, i.symbols[r.symbol as usize].name.clone())).collect()
            };
            assert_eq!(places(&mine, section), places(&clangs, same), "{what}");
            let offsets = |i: &macho::Info| -> Vec<(String, u64)> {
                let at = &i.sections[data(i)];
                let inside = i.symbols.iter().filter(|s| s.is_defined() && s.section as usize == data(i) + 1);
                let mut all: Vec<(String, u64)> = inside.map(|s| (s.name.clone(), s.value - at.addr)).collect();
                all.retain(|(name, _)| !name.starts_with("ltmp"));
                all.sort();
                all
            };
            assert_eq!(offsets(&mine), offsets(&clangs), "{what}");
            assert_eq!(offsets(&mine).len(), 7);
            // clang adds hints for the linker on arm64 (LC_LINKER_OPTIMIZATION_HINT).
            let commands =
                |i: &macho::Info| -> Vec<u32> { i.commands.iter().copied().filter(|&c| c != 0x2e).collect() };
            assert_eq!(commands(&mine), commands(&clangs), "{what}");
        }
    }
}

/// `ld64.lld` links the object of a C program with an object of clang that
/// uses its symbols and defines those it needs, in both orders and without
/// a warning (the linker is run so that a warning is an error); every
/// address the linker wrote for the code of RYVEX is checked in the
/// executable.
#[test]
fn objects_link_with_objects_of_clang() {
    if !have("clang") || !support::have_linker() {
        return;
    }
    for arch in [Arch::Aarch64, Arch::X86_64] {
        let dir = TempDir::new(&format!("c-link-{}", arch.name()));
        let partner = support::clang(&dir, arch, "partner", PARTNER);
        for level in [Level::O0, Level::O2] {
            let what = format!("{} at {level:?}", arch.name());
            let obj = structure(arch, level);
            let object = ryvex_codegen::write_object(&obj).unwrap();
            for objects in [[object.clone(), partner.clone()], [partner.clone(), object]] {
                let exe =
                    ryvex_codegen::ld64::link_executable(arch, &objects).unwrap_or_else(|e| panic!("{what}: {e}"));
                let exe = support::Linked::new(exe);
                assert_eq!(exe.info.filetype, 2, "MH_EXECUTE");
                let relocs: usize = obj.functions.iter().map(|f| f.relocs.len()).sum();
                assert_eq!(exe.check_code(&obj), relocs, "{what}");
                assert!(relocs >= 9, "{what}");
                // What the program needs from libSystem is bound to it; the
                // rest is defined, by ryvex-c or by clang.
                let undefined: Vec<&str> = exe.info.undefined().collect();
                assert_eq!(undefined, ["_exit", "_printf", "_write", "dyld_stub_binder"], "{what}");
                let at = |name: &str| exe.address(name).unwrap_or_else(|| panic!("{what}: no {name}"));
                for name in ["bump", "main", "hidden", "ext_fn", "partner"] {
                    at(name);
                }
                assert_eq!(exe.bytes(at("msg"), 6), b"hello\0");
                assert_eq!((exe.u64(at("counter")), exe.u64(at("hidden")), exe.u64(at("ext_var"))), (5, 7, 11));
                assert_eq!(exe.bytes(at("narrow"), 2), (-2i16).to_le_bytes());
                assert_eq!(exe.u64(at("real")), 1.5f64.to_bits());
                if exe.plain_pointers() {
                    assert_eq!(exe.u64(at("ptr_to_counter")), at("counter") + 8);
                    assert_eq!((exe.u64(at("table")), exe.u64(at("table") + 8)), (at("counter"), at("ext_var")));
                }
            }
        }
    }
}

/// The programs of `tests/libc`, one for each header of the C library.
fn library_programs() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/libc");
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    found.sort();
    found
}

/// The symbols an object needs from other files, sorted.
fn needs(object: &[u8]) -> Vec<String> {
    let info = macho::read(object).unwrap();
    let mut all: Vec<String> = info.undefined().map(str::to_string).collect();
    all.sort();
    all
}

/// The programs that use the C library through the headers of RYVEX for
/// macOS, found with no directory given, link for both architectures at
/// both levels: `ld64.lld` binds to libSystem what they do not define.
/// Nothing runs them here.
#[test]
fn programs_of_the_c_library_link() {
    if !support::have_linker() {
        return;
    }
    let mut links = 0;
    for arch in [Arch::Aarch64, Arch::X86_64] {
        for path in library_programs() {
            for level in [Level::O0, Level::O2] {
                let what = format!("{} for {} at {level:?}", path.display(), arch.name());
                let object = ryvex_codegen::write_object(&object(&compiled(&path, arch, level, &[]), arch)).unwrap();
                let needed = needs(&object);
                let exe =
                    ryvex_codegen::ld64::link_executable(arch, &[object]).unwrap_or_else(|e| panic!("{what}: {e}"));
                let exe = support::Linked::new(exe);
                assert_eq!(exe.info.filetype, 2, "{what}: MH_EXECUTE");
                assert!(exe.address("main").is_some(), "{what}: no main");
                // What the object needed is still asked of the library.
                let bound: Vec<&str> = exe.info.undefined().collect();
                assert!(needed.iter().all(|n| bound.contains(&n.as_str())), "{what}: {needed:?} and {bound:?}");
                assert!(needed.iter().any(|n| n == "_printf"), "{what}: {needed:?}");
                links += 1;
            }
        }
    }
    assert!(links >= 2 * 17 * 2, "{links} links");
}

/// What clang's own code calls and the code of ryvex-c does not: copies of
/// structures.
const ONLY_CLANG: [&str; 1] = ["_memcpy"];

/// With the same headers, written to a directory for clang, the programs
/// need the same symbols of libSystem whichever compiler reads them: the
/// headers hold nothing only ryvex-c understands. Without optimization, so
/// that neither compiler replaces a call.
#[test]
fn programs_of_the_c_library_need_what_those_of_clang_need() {
    if !have("clang") {
        return;
    }
    let dir = TempDir::new("c-libc");
    for (name, text) in ryvex_c::builtin_headers(Os::Macos) {
        std::fs::write(dir.0.join(name), text).unwrap();
    }
    let mut compared = 0;
    for arch in [Arch::Aarch64, Arch::X86_64] {
        for path in library_programs() {
            let what = format!("{} for {}", path.display(), arch.name());
            let o = dir.0.join("clang.o");
            let out = Command::new("clang")
                .arg(format!("--target={}-apple-macos11", support::clang_arch(arch)))
                .args(["-O0", "-fno-builtin", "-fno-stack-protector", "-w", "-c", "-nostdinc", "-I"])
                .arg(&dir.0)
                .arg(&path)
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap();
            assert!(out.status.success(), "clang, {what}: {}", String::from_utf8_lossy(&out.stderr));
            let mut theirs = needs(&std::fs::read(&o).unwrap());
            let ours =
                needs(&ryvex_codegen::write_object(&object(&compiled(&path, arch, Level::O0, &[]), arch)).unwrap());
            theirs.retain(|s| ours.contains(s) || !ONLY_CLANG.contains(&s.as_str()));
            assert_eq!(ours, theirs, "{what}");
            compared += 1;
        }
    }
    assert!(compared >= 2 * 17, "{compared} programs");
}
