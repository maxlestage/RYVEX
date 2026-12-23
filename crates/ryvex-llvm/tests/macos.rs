//! LLVM IR for macOS. No test runs a program on macOS (this machine has
//! none): what is built for macOS here is linked, never run. The tests check:
//!
//! - the calling convention of Apple Silicon at work: the two sides of
//!   `abi.c` and of `many_variable.c` (40 and 100 variable arguments of
//!   mixed types; files of the tests of ryvex-c), one imported from the IR
//!   clang writes for `arm64-apple-macos` and compiled by RYVEX for macOS,
//!   the other compiled by clang for macOS, in the four combinations, call
//!   each other in an ELF file linked by RYVEX that runs under
//!   `qemu-aarch64`. The convention does not depend on the system; only
//!   `write` and `exit` do, which the test provides. Whatever compiles a
//!   side, the program prints the same. This runs the code generated for
//!   macOS, on Linux;
//! - the programs of the C library (`tests/libc` of ryvex-c), compiled by
//!   clang with the headers RYVEX has for macOS, imported and compiled for
//!   both architectures, link with libSystem by `ld64.lld`. Without
//!   optimization their objects need the symbols the objects ryvex-c writes
//!   for the same sources need, and the importer names to the backend the
//!   functions with variable arguments ryvex-c names, with the same number
//!   of named arguments: the calls to them are laid out from that table.
//!   Whether libSystem has each symbol is only known on macOS;
//! - thread-local variables (`linked/thread_locals.c`): the objects have the
//!   sections, the symbols and the relocations those of clang have, and link
//!   with them by `ld64.lld`. The code of these executables, for both
//!   architectures, is executed on Linux by a program
//!   (`linked/macos_threads.c`) that places their segments and gives each
//!   variable an address for each of its threads; the function of the
//!   loader of macOS that does it there is not at work here.
//!
//! The convention of x86-64 for macOS is the one of Linux, which the tests
//! of `programs.rs` run. The tests are skipped, with a message, when the
//! tools are missing.

#[path = "../../ryvex-codegen/tests/common/macos.rs"]
mod support;

use ryvex_a64::darwin::{self, Variadic};
use ryvex_codegen::macho;
use ryvex_codegen::{Arch, Backend, CodeReloc, CompiledFunction, Object, Os, RelocKind, Target, elf};
use ryvex_ir::{Linkage, Module, parse, verify};
use ryvex_llvm::Imported;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::{TempDir, have};

const QEMU: &str = "qemu-aarch64";

/// The tests of ryvex-c, whose C programs these tests compile too.
fn c_tests() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests")
}

/// Runs clang for macOS on a C file: the bytes of what it writes.
fn clang(dir: &TempDir, arch: Arch, out: &str, path: &Path, flags: &[&str]) -> Vec<u8> {
    let o = dir.0.join(out);
    let run = Command::new("clang")
        .arg(format!("--target={}-apple-macos11", support::clang_arch(arch)))
        .args(["-fno-builtin", "-fno-stack-protector", "-w"])
        .args(flags)
        .arg(path)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(run.status.success(), "clang {out}: {}", String::from_utf8_lossy(&run.stderr));
    std::fs::read(&o).unwrap()
}

/// The LLVM IR clang writes for a C file, imported for macOS; optimized by
/// RYVEX with `optimize`.
fn imported(text: &[u8], arch: Arch, optimize: bool) -> Result<Imported, String> {
    let text = String::from_utf8_lossy(text);
    let mut imported = ryvex_llvm::import_for(&text, Target::new(arch, Os::Macos)).map_err(|e| e.to_string())?;
    verify::module(&imported.module).map_err(|e| format!("verify: {e}"))?;
    if optimize {
        ryvex_opt::optimize(&mut imported.module, ryvex_opt::Level::O2);
        verify::module(&imported.module).map_err(|e| format!("verify after the optimizer: {e}"))?;
    }
    Ok(imported)
}

/// The object of a module for macOS: on Apple Silicon the backend is told
/// which calls take variable arguments, as `ryvex ir build` tells it.
fn object(module: &Module, variadic: &[(String, usize)], arch: Arch) -> Object {
    if arch == Arch::Aarch64 {
        let mut table = Variadic::new();
        for (name, named) in variadic {
            table.add(name, *named);
        }
        darwin::compile(module, &table).unwrap()
    } else {
        ryvex_x64::X64.compile_for(module, Os::Macos).unwrap()
    }
}

fn word(code: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(code[at..at + 4].try_into().unwrap())
}

/// `ldr xd, [xn]`, which reads an address from the global offset table,
/// becomes `add xd, xn, #0`, which computes it: what a linker does when the
/// symbol is in the same image. The ELF linker of RYVEX builds no table.
fn without_table(code: &mut [u8], at: usize, what: &str) {
    let w = word(code, at);
    assert_eq!(w & 0xffc0_0000, 0xf940_0000, "{what}: not a load from the table");
    code[at..at + 4].copy_from_slice(&(0x9100_0000 | (w & 0x3ff)).to_le_bytes());
}

/// The code of a Mach-O object of clang as an object of RYVEX, for RYVEX's
/// own linker. The code must only name symbols: in calls, to take the
/// address of a function, and to read a constant of its own (`__const`),
/// whose bytes are kept.
fn from_clang(file: &[u8]) -> Object {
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
            assert!(r.external, "{name} + {offset:#x}: the code of clang needs data ({r:?})");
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
        functions.push(CompiledFunction { name, linkage, code, relocs, align: 4, thumb: false });
    }
    let mut data = vec![];
    if let Some(index) = info.sections.iter().position(|s| s.name == "__const" && s.segment == "__TEXT") {
        let section = &info.sections[index];
        assert!(section.relocs.is_empty(), "constants with addresses in them: {:?}", section.relocs);
        let bytes = info.contents(file, section);
        let mut symbols: Vec<_> =
            info.symbols.iter().filter(|s| s.section as usize == index + 1 && s.name.starts_with('_')).collect();
        symbols.sort_by_key(|s| s.value);
        let ends = symbols.iter().skip(1).map(|s| s.value).chain([section.addr + section.size]);
        for (s, end) in symbols.iter().zip(ends) {
            data.push(ryvex_ir::Data {
                name: s.name[1..].to_string(),
                linkage: if s.is_external() { Linkage::Export } else { Linkage::Local },
                writable: false,
                align: section.align,
                bytes: bytes[(s.value - section.addr) as usize..(end - section.addr) as usize].to_vec(),
                zeros: 0,
                section: None,
                relocs: vec![],
            });
        }
    }
    Object { arch: Arch::Aarch64, os: Os::Macos, functions, data, symbols: Default::default() }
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
    for mut f in ryvex_codegen::runtime::module().functions {
        f.linkage = Linkage::Export;
        system.functions.push(f);
    }
    let mut first = ryvex_a64::A64.compile(&system).unwrap();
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

/// A C file compiled by ryvex-c for macOS, with `-fno-builtin` as clang
/// is given it here: the calls of the C library stay calls.
fn by_ryvex_c(path: &Path, arch: Arch, level: ryvex_c::Level) -> ryvex_c::Compiled {
    let mut options = ryvex_c::Options::for_target(Target::new(arch, Os::Macos), level);
    options.builtins = false;
    ryvex_c::compile_unit(path, &options).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The convention of Apple Silicon between the importer and clang, in both
/// directions: structures of every size and kind as arguments and results,
/// scalars of every type in registers and on the stack (where they take
/// their own size), variable arguments (on the stack), lists of arguments,
/// calls through addresses. The code is the one generated for macOS; it runs
/// on Linux, under qemu.
#[test]
fn the_importer_and_clang_call_each_other_with_the_convention_of_macos() {
    if !have("clang") || !have(QEMU) {
        return;
    }
    // The functions with variable arguments of the other side were named.
    let told = both_ways("abi.c", 600);
    assert!(told >= 6, "{told} functions with variable arguments");
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types (`long`, `int`, `double`, structures of 8 and 16 bytes, `long
/// double`, a `double` on Apple Silicon), all on the stack, after named
/// parameters some of which are on the stack too, each of its own size
/// there: the two sides of `abi/many_variable.c`, which call each other,
/// their own side and through pointers, between the importer and clang in
/// both directions. The code is the one generated for macOS; it runs on
/// Linux, under qemu.
#[test]
fn the_importer_and_clang_pass_many_variable_arguments_with_the_convention_of_macos() {
    if !have("clang") || !have(QEMU) {
        return;
    }
    let told = both_ways("many_variable.c", 51);
    assert!(told >= 3, "{told} functions with variable arguments");
}

/// The two sides of `abi/{file}` of ryvex-c, one imported from the IR clang
/// writes for macOS and compiled by RYVEX for macOS, the other compiled by
/// clang for macOS, in the four combinations, with the program around them
/// by ryvex-c, run on Linux under qemu: what each prints, more than `least`
/// lines, must be the same. The number of functions with variable
/// arguments of other modules the importer named to the backend.
fn both_ways(file: &str, least: usize) -> usize {
    let stem = file.trim_end_matches(".c");
    let dir = TempDir::new(&format!("llvm-{stem}"));
    let abi = c_tests().join("abi").join(file);
    let sides = [&["-DSIDE_A"][..], &[]];
    let code = ["-O1", "-ffreestanding", "-fno-jump-tables", "-c"];
    let by_clang: Vec<Object> = (0..2)
        .map(|i| from_clang(&clang(&dir, Arch::Aarch64, &format!("{i}.o"), &abi, &[&code[..], sides[i]].concat())))
        .collect();
    // The program around the two sides, which needs data: by ryvex-c.
    let around = || {
        let c = by_ryvex_c(&c_tests().join("abi/bare_support.c"), Arch::Aarch64, ryvex_c::Level::O0);
        for_elf(object(&c.module, &c.variadic, Arch::Aarch64))
    };
    // Both sides by clang: what the others must print.
    let (wanted, status) =
        run_on_linux(&format!("llvm-{stem}-clang"), vec![around(), by_clang[0].clone(), by_clang[1].clone()]);
    let lines = wanted.lines().count();
    assert!(lines > least, "{file}: {lines} lines:\n{wanted}");
    assert_eq!(status, Some((lines % 100 + 1) as i32));
    let mut told = 0;
    for (level, optimize) in [("-O0", false), ("-O2", false), ("-O2", true)] {
        let by_ryvex: Vec<Object> = (0..2)
            .map(|i| {
                let flags = [&[level, "-ffreestanding", "-S", "-emit-llvm"][..], sides[i]].concat();
                let ir = clang(&dir, Arch::Aarch64, &format!("{i}{level}.ll"), &abi, &flags);
                let m = imported(&ir, Arch::Aarch64, optimize).unwrap_or_else(|e| panic!("side {i} at {level}: {e}"));
                told += m.variadic.len();
                for_elf(object(&m.module, &m.variadic, Arch::Aarch64))
            })
            .collect();
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { by_ryvex[side].clone() } else { by_clang[side].clone() };
            let name = format!(
                "llvm-{stem}{level}{}-{}{}",
                optimize as u8,
                if a { 'r' } else { 'c' },
                if b { 'r' } else { 'c' }
            );
            let (got, code) = run_on_linux(&name, vec![around(), pick(a, 0), pick(b, 1)]);
            let who = |ryvex: bool| if ryvex { "RYVEX" } else { "clang" };
            assert!(
                got == wanted && code == status,
                "{name}: side A by {}, side B by {}: status {code:?}, {}",
                who(a),
                who(b),
                first_difference(&got, &wanted)
            );
        }
    }
    told
}

/// Integers of 128 bits, which start at an even register or at a multiple
/// of 16 bytes of the stack, and a structure that finds one register left
/// before variable arguments: `linked/wide.c`. The program is imported; its
/// functions are those of clang for macOS, or imported too, and it prints
/// the same, which is what the program of the C compiler of this host
/// prints. The code is the one generated for macOS; it runs on Linux, under
/// qemu, with the small C library of the tests imported for macOS as well.
/// The variable integers of 128 bits start at a multiple of 16 bytes of
/// the stack too.
#[test]
fn wide_integers_with_the_convention_of_macos() {
    if !have("clang") || !have(QEMU) {
        return;
    }
    let dir = TempDir::new("llvm-wide");
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let wide = tests.join("linked/wide.c");
    let by_importer = |path: &Path, out: &str, flags: &[&str]| {
        let flags = [&["-ffreestanding", "-S", "-emit-llvm"][..], flags].concat();
        let ir = clang(&dir, Arch::Aarch64, out, path, &flags);
        let m = imported(&ir, Arch::Aarch64, true).unwrap_or_else(|e| panic!("{out}: {e}"));
        for_elf(object(&m.module, &m.variadic, Arch::Aarch64))
    };
    let library = || by_importer(&tests.join("freestanding/libc.c"), "libc.ll", &["-O0", "-fno-math-errno"]);
    let functions = from_clang(&clang(&dir, Arch::Aarch64, "b.o", &wide, &["-O1", "-ffreestanding", "-c"]));
    let mut outputs = vec![];
    for level in ["-O0", "-O2"] {
        let program = || by_importer(&wide, "a.ll", &[level, "-DSIDE_A", "-Dmain=test_main"]);
        let (with_clang, status) =
            run_on_linux(&format!("llvm-wide{level}-rc"), vec![library(), program(), functions.clone()]);
        assert_eq!(status, Some(0), "{level}: {with_clang}");
        assert_eq!(with_clang.lines().count(), 10, "{level}: {with_clang}");
        let both = run_on_linux(
            &format!("llvm-wide{level}-rr"),
            vec![library(), program(), by_importer(&wide, "b.ll", &[level])],
        );
        assert_eq!(both, (with_clang.clone(), Some(0)), "{level}: the functions imported too");
        outputs.push(with_clang);
    }
    assert_eq!(outputs[0], outputs[1]);
    // The program of the C compiler of this host, when it has one, without
    // the line only AArch64 prints.
    let host = |defines: &[&str], out: &str| {
        let out = dir.0.join(out);
        let mut cc = Command::new("cc");
        cc.args(["-w", "-O1", "-c"]).args(defines).arg(&wide).arg("-o").arg(&out);
        cc.status().is_ok_and(|s| s.success()).then_some(out)
    };
    let (Some(a), Some(b)) = (host(&["-DSIDE_A"], "host-a.o"), host(&[], "host-b.o")) else {
        eprintln!("no cc: the output is not compared with the one of this host");
        return;
    };
    let exe = dir.0.join("host");
    assert!(Command::new("cc").args([&a, &b]).arg("-o").arg(&exe).status().unwrap().success());
    let wanted = String::from_utf8(Command::new(&exe).output().unwrap().stdout).unwrap();
    let common = |text: &str| -> Vec<String> {
        text.lines().filter(|l| !l.starts_with("late real")).map(str::to_string).collect()
    };
    assert_eq!(common(&outputs[0]), common(&wanted));
}

/// The first line two outputs differ at.
fn first_difference(got: &str, want: &str) -> String {
    let (g, w): (Vec<&str>, Vec<&str>) = (got.lines().collect(), want.lines().collect());
    match (0..g.len().max(w.len())).find(|&i| g.get(i) != w.get(i)) {
        Some(at) => {
            format!("line {}: got {:?}, want {:?} ({} and {} lines)", at + 1, g.get(at), w.get(at), g.len(), w.len())
        }
        None => "the same lines".into(),
    }
}

/// The programs of `tests/libc`, one for each header of the C library.
fn library_programs() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(c_tests().join("libc"))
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

/// The memory functions: the importer copies and fills in line where
/// ryvex-c calls them, and calls them where clang copied a structure.
const MEMORY: [&str; 3] = ["_memcpy", "_memmove", "_memset"];

/// The programs that use the C library, compiled by clang with the headers
/// RYVEX has for macOS and imported, link for both architectures: `ld64.lld`
/// binds to libSystem what they do not define. Nothing runs them: they are
/// linked, never run. Without optimization the importer and ryvex-c need
/// the same symbols for a program and name the same functions with variable
/// arguments. The `long double` of x86-64 has 80 bits: the programs that
/// compute with it are refused there, and say so.
#[test]
fn programs_of_the_c_library_link_for_macos() {
    if !have("clang") || !support::have_linker() {
        return;
    }
    let dir = TempDir::new("llvm-libc");
    let include = dir.0.join("include");
    std::fs::create_dir(&include).unwrap();
    for (name, text) in ryvex_c::builtin_headers(Os::Macos) {
        std::fs::write(include.join(name), text).unwrap();
    }
    let (mut links, mut refused, mut compared) = (0, vec![], 0);
    for arch in [Arch::Aarch64, Arch::X86_64] {
        for path in library_programs() {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            for (level, optimize) in [("-O0", false), ("-O2", true)] {
                let what = format!("{name} for {} at {level}", arch.name());
                let flags = [level, "-S", "-emit-llvm", "-nostdinc", "-I", include.to_str().unwrap()];
                let ir = clang(&dir, arch, "program.ll", &path, &flags);
                let m = match imported(&ir, arch, optimize) {
                    Ok(m) => m,
                    Err(e) if arch == Arch::X86_64 && e.contains("x86_fp80 (the `long double` of C") => {
                        refused.push(what);
                        continue;
                    }
                    Err(e) => panic!("{what}: {e}"),
                };
                let bytes = ryvex_codegen::write_object(&object(&m.module, &m.variadic, arch)).unwrap();
                let needed = needs(&bytes);
                let exe =
                    ryvex_codegen::ld64::link_executable(arch, &[bytes]).unwrap_or_else(|e| panic!("{what}: {e}"));
                let exe = support::Linked::new(exe);
                assert_eq!(exe.info.filetype, 2, "{what}: MH_EXECUTE");
                assert!(exe.address("main").is_some(), "{what}: no main");
                let bound: Vec<&str> = exe.info.undefined().collect();
                assert!(needed.iter().all(|n| bound.contains(&n.as_str())), "{what}: {needed:?} and {bound:?}");
                assert!(needed.iter().any(|n| n == "_printf"), "{what}: {needed:?}");
                links += 1;
                if optimize {
                    continue;
                }
                // The same source through ryvex-c.
                let c = by_ryvex_c(&path, arch, ryvex_c::Level::O0);
                let theirs = needs(&ryvex_codegen::write_object(&object(&c.module, &c.variadic, arch)).unwrap());
                let other = |s: &String| !MEMORY.contains(&s.as_str());
                let (ours, theirs): (Vec<_>, Vec<_>) =
                    (needed.iter().filter(|s| other(s)).collect(), theirs.iter().filter(|s| other(s)).collect());
                assert_eq!(ours, theirs, "{what}: the symbols needed");
                if arch == Arch::Aarch64 {
                    assert_eq!(m.variadic, c.variadic, "{what}: the functions with variable arguments");
                }
                compared += 1;
            }
        }
    }
    for what in &refused {
        eprintln!("refused: {what} (long double of 80 bits)");
    }
    assert!(
        links >= 17 * 2 + 20 && compared >= 17 + 10,
        "{links} links, {compared} compared, {} refused",
        refused.len()
    );
}

/// `tests/cpp/exceptions/noheader.cpp` (classes thrown and caught,
/// destructors on the way, `noexcept`) for macOS on both architectures:
/// the IR of clang++ imported and compiled by RYVEX, without and with its
/// optimizer. The object has the tables clang++ writes for the same file:
/// the same functions have language-specific data, with the same
/// personality, and the types they catch are reached through the global
/// offset table; every function unwinds by its compact encoding. Linked by
/// `ld64.lld`, `__unwind_info` names the personality once, by an entry of
/// `__got`, and gives every function with data the place of its data. No
/// exception is thrown: nothing runs on macOS here.
#[test]
fn cpp_exception_tables_for_macos() {
    if !have("clang++") || !have("llvm-objdump") {
        return;
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cpp/exceptions/noheader.cpp");
    let dir = TempDir::new("cpp-exceptions");
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for level in ["-O0", "-O2"] {
            let name = format!("{}{level}", arch.name());
            let (ll, theirs) = (dir.0.join(format!("{name}.ll")), dir.0.join(format!("{name}-clang.o")));
            let target = format!("--target={}-apple-macos13", support::clang_arch(arch));
            for (flags, out) in [(&["-S", "-emit-llvm"][..], &ll), (&["-c"][..], &theirs)] {
                let run = Command::new("clang++")
                    .args([target.as_str(), level, "-fno-stack-protector"])
                    .args(flags)
                    .arg(&src)
                    .arg("-o")
                    .arg(out)
                    .output()
                    .unwrap();
                assert!(run.status.success(), "clang++ {name}: {}", String::from_utf8_lossy(&run.stderr));
            }
            let theirs = support::exceptions(&std::fs::read(&theirs).unwrap());
            for optimize in [false, true] {
                let m = imported(&std::fs::read(&ll).unwrap(), arch, optimize)
                    .unwrap_or_else(|e| panic!("{name} (optimized: {optimize}): {e}"));
                let obj = object(&m.module, &m.variadic, arch);
                let file = ryvex_codegen::write_object(&obj).unwrap();
                let ours = support::exceptions(&file);
                assert_eq!(ours.personalities, theirs.personalities, "{name}");
                assert_eq!(ours.type_relocs, theirs.type_relocs, "{name}");
                assert_eq!(ours.sections, theirs.sections, "{name}");
                // The functions of clang++ are those of the module as imported.
                if !optimize {
                    assert_eq!(ours.guarded, theirs.guarded, "{name}");
                }
                let exe = support::have_linker().then(|| {
                    support::Linked::new(
                        ryvex_codegen::ld64::link_executable(arch, std::slice::from_ref(&file)).unwrap(),
                    )
                });
                support::check_object_unwinding(arch, &obj, &file, exe.as_ref());
                let Some(exe) = exe else { continue };
                let unwind = exe.unwind_info();
                assert_eq!(unwind.personalities.len(), 1, "{name}");
                assert_eq!(exe.section_of(exe.image_base() + unwind.personalities[0] as u64), Some("__got"));
                assert_eq!(unwind.lsdas.len(), ours.guarded.len(), "{name}");
            }
        }
    }
}

/// The functions an object has in `__DATA,__mod_init_func`, in their order:
/// the section must have its type, and an `UNSIGNED` relocation of 8 bytes
/// for each address.
fn init_table(file: &[u8]) -> Vec<String> {
    let info = macho::read(file).unwrap();
    let section = info.sections.iter().find(|s| s.name == "__mod_init_func").expect("__mod_init_func");
    assert_eq!((section.segment.as_str(), section.flags), ("__DATA", macho::S_MOD_INIT_FUNC_POINTERS));
    let mut relocs = section.relocs.clone();
    relocs.sort_by_key(|r| r.address);
    assert_eq!(section.size, 8 * relocs.len() as u64);
    relocs
        .iter()
        .enumerate()
        .map(|(i, r)| {
            assert_eq!((r.address, r.length, r.pcrel, r.external), (8 * i as u32, 3, false, true));
            info.symbols[r.symbol as usize].name.clone()
        })
        .collect()
}

/// Constructors and destructors of C for macOS, on both architectures:
/// clang gives the destructors of each priority to `__cxa_atexit` from a
/// constructor of that priority (`__GLOBAL_init_N`); the IR it writes,
/// imported and compiled by RYVEX with and without its optimizer, has in
/// `__mod_init_func` the functions clang's object has, in the same order,
/// and links with libSystem. Nothing runs it.
#[test]
fn static_constructors_for_macos() {
    if !have("clang") {
        return;
    }
    let dir = TempDir::new("structors");
    let source = dir.0.join("structors.c");
    std::fs::write(
        &source,
        "int printf(const char *, ...);
int steps;
__attribute__((constructor)) static void c_default(void) { steps += printf(\"default\\n\"); }
__attribute__((constructor(150))) static void c_150(void) { steps += printf(\"150\\n\"); }
__attribute__((constructor(400))) static void c_400(void) { steps += printf(\"400\\n\"); }
__attribute__((constructor(101))) void c_101(void) { steps += printf(\"101\\n\"); }
__attribute__((destructor(300))) static void d_300(void) { printf(\"end 300\\n\"); }
__attribute__((destructor)) static void d_default(void) { printf(\"end %d\\n\", steps); }
__attribute__((destructor)) static void d_too(void) { printf(\"end too\\n\"); }
int main(void) { return steps; }
",
    )
    .unwrap();
    for arch in [Arch::Aarch64, Arch::X86_64] {
        let theirs = init_table(&clang(&dir, arch, &format!("{}.o", arch.name()), &source, &["-O1", "-c"]));
        let want = ["_c_101", "_c_150", "___GLOBAL_init_300", "_c_400", "_c_default", "___GLOBAL_init_65535"];
        assert_eq!(theirs, want, "{}", arch.name());
        for level in ["-O0", "-O2"] {
            let ir = clang(&dir, arch, &format!("{}{level}.ll", arch.name()), &source, &[level, "-S", "-emit-llvm"]);
            for optimize in [false, true] {
                let what = format!("{} at {level} (optimized: {optimize})", arch.name());
                let m = imported(&ir, arch, optimize).unwrap_or_else(|e| panic!("{what}: {e}"));
                let file = ryvex_codegen::write_object(&object(&m.module, &m.variadic, arch)).unwrap();
                assert_eq!(init_table(&file), theirs, "{what}");
                if support::have_linker() {
                    let exe =
                        ryvex_codegen::ld64::link_executable(arch, &[file]).unwrap_or_else(|e| panic!("{what}: {e}"));
                    let exe = support::Linked::new(exe);
                    let bound: Vec<&str> = exe.info.undefined().collect();
                    assert!(bound.contains(&"___cxa_atexit") && !bound.contains(&"___dso_handle"), "{what}: {bound:?}");
                }
            }
        }
    }
}

/// What an object says of its thread-local variables: their sections, with
/// their types, alignments and sizes; the symbols there; the relocations of
/// the words that tell how to reach them; and the kinds of relocations of
/// the code that names them, by variable.
fn thread_locals(file: &[u8]) -> Vec<String> {
    let info = macho::read(file).unwrap();
    let mut out = vec![];
    for (i, s) in info.sections.iter().enumerate() {
        if s.name.starts_with("__thread") {
            // clang asks no alignment for the words, which it aligns as they
            // come.
            let align = if s.name == "__thread_vars" { 8 } else { s.align };
            out.push(format!("{},{} {:#x} aligned {align} {}", s.segment, s.name, s.flags, s.size));
            for y in info.symbols.iter().filter(|y| y.section as usize == i + 1 && y.name.starts_with('_')) {
                // The place of a value among the others is the compiler's.
                out.push(format!("{} in {} external {}", y.name, s.name, y.is_external()));
            }
        }
        for r in s.relocs.iter().filter(|r| r.external) {
            let name = &info.symbols[r.symbol as usize].name;
            // X86_64_RELOC_TLV is ARM64_RELOC_TLVP_LOAD_PAGEOFF12.
            let code = s.name == "__text"
                && (r.kind == macho::X86_64_RELOC_TLV
                    || (info.cputype == macho::CPU_TYPE_ARM64 && r.kind == macho::ARM64_RELOC_TLVP_LOAD_PAGE21));
            if s.name == "__thread_vars" || code {
                out.push(format!("{name} from {}: {} {} {}", s.name, r.kind, r.pcrel, r.length));
            }
        }
    }
    out.sort();
    // The code names a variable once or many times.
    out.dedup();
    out
}

/// Thread-local variables, defined and reached by both sides: compared with
/// those of clang, linked with them, and executed on Linux.
#[test]
fn thread_local_variables_are_those_of_clang() {
    if !have("clang") || !support::have_linker() || !have("ld.lld") {
        return;
    }
    let linked = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linked");
    let path = linked.join("thread_locals.c");
    let dir = TempDir::new("thread-locals");
    for (arch, triple, qemu) in
        [(Arch::Aarch64, "aarch64-linux-gnu", Some(QEMU)), (Arch::X86_64, "x86_64-linux-gnu", None)]
    {
        let loader = dir.0.join(format!("loader-{triple}"));
        let made = Command::new("clang")
            .arg(format!("--target={triple}"))
            .args(["-O1", "-ffreestanding", "-nostdlib", "-static", "-fno-stack-protector", "-fuse-ld=lld", "-w"])
            .arg(linked.join("macos_threads.c"))
            .arg("-o")
            .arg(&loader)
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let runs = match qemu {
            Some(qemu) => have(qemu),
            None => cfg!(all(target_os = "linux", target_arch = "x86_64")),
        };
        let execute = |objects: &[Vec<u8>], what: &str| {
            let exe = ryvex_codegen::ld64::link_executable(arch, objects).unwrap_or_else(|e| panic!("{what}: {e}"));
            let info = macho::read(&exe).unwrap();
            assert!(info.undefined().any(|s| s == "__tlv_bootstrap"), "{what}");
            let file = dir.0.join("program");
            std::fs::write(&file, exe).unwrap();
            if !runs {
                return None;
            }
            let mut command = Command::new(qemu.map_or(loader.as_path(), Path::new));
            command.args(qemu.map(|_| &loader)).stdin(std::fs::File::open(&file).unwrap());
            let out = command.output().unwrap();
            assert!(out.status.success(), "{what}: {:?}", out.status);
            Some(String::from_utf8(out.stdout).unwrap())
        };
        let sides = [&["-DBARE", "-DSIDE_A"][..], &["-DBARE"]];
        let by_clang = [0, 1].map(|i| clang(&dir, arch, "side.o", &path, &[&["-O1", "-c"], sides[i]].concat()));
        let want = execute(&by_clang, "clang");
        if let Some(want) = &want {
            assert_eq!(want.lines().collect::<std::collections::HashSet<_>>().len(), 4, "{want}");
        }
        for (level, optimize) in [("-O0", false), ("-O2", true)] {
            let what = format!("{} at {level}", arch.name());
            // By the importer, then by ryvex-c.
            for importer in [true, false] {
                let by_ryvex = [0, 1].map(|i| {
                    if !importer {
                        let level = if optimize { ryvex_c::Level::O2 } else { ryvex_c::Level::O0 };
                        let mut options = ryvex_c::Options::for_target(Target::new(arch, Os::Macos), level);
                        sides[i].iter().for_each(|d| options.define(&d[2..]));
                        let c =
                            ryvex_c::compile_unit(&path, &options).unwrap_or_else(|e| panic!("side {i}, {what}: {e}"));
                        return ryvex_codegen::write_object(&object(&c.module, &c.variadic, arch)).unwrap();
                    }
                    let ir = clang(&dir, arch, "side.ll", &path, &[&[level, "-S", "-emit-llvm"], sides[i]].concat());
                    let m = imported(&ir, arch, optimize).unwrap_or_else(|e| panic!("side {i}, {what}: {e}"));
                    ryvex_codegen::write_object(&object(&m.module, &m.variadic, arch)).unwrap()
                });
                // ryvex-c gives other names to those of a function.
                for i in (0..2).filter(|_| importer) {
                    assert_eq!(thread_locals(&by_ryvex[i]), thread_locals(&by_clang[i]), "side {i}, {what}");
                }
                for (a, b) in [(&by_ryvex, &by_clang), (&by_clang, &by_ryvex), (&by_ryvex, &by_ryvex)] {
                    assert_eq!(execute(&[a[0].clone(), b[1].clone()], &what), want, "{what}");
                }
            }
        }
    }
}
