//! Code for macOS on Apple Silicon. No test runs a program on macOS (this
//! machine has none); they check:
//!
//! - the bytes of the calling convention, against what the convention says
//!   and against the code clang writes for the same calls;
//! - the convention at work: the code RYVEX generates for macOS and the code
//!   clang generates for macOS call each other, in an ELF file linked by
//!   RYVEX that runs under `qemu-aarch64` (the convention does not depend
//!   on the system, only `write` and `exit` do, which the test provides);
//! - the Mach-O objects: read by the tools of LLVM, compared with clang's,
//!   and linked by `ld64.lld` with objects of clang, see `support`.

#[path = "../../ryvex-codegen/tests/common/macos.rs"]
mod support;

use ryvex_a64::A64;
use ryvex_a64::darwin::{self, Variadic};
use ryvex_codegen::macho::{self, Info};
use ryvex_codegen::{Arch, Backend, CodeReloc, CompiledFunction, Object, Os, RelocKind, elf};
use ryvex_ir::{BinOp, Builder, CastOp, Function, Inst, Linkage, Module, Type, Value, interp, parse, verify};
use std::collections::BTreeSet;
use std::process::{Command, Output};
use support::{TempDir, have};

const QEMU: &str = "qemu-aarch64";

fn words(code: &[u8]) -> Vec<u32> {
    code.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect()
}

fn function<'a>(obj: &'a Object, name: &str) -> &'a CompiledFunction {
    obj.functions.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}"))
}

/// The function that prints a signed integer and a new line, from arith.
fn with_print(text: &str) -> String {
    let arith = include_str!("../../ryvex-x64/tests/arith.ry-ir");
    let start = arith.find("data @nl").expect("print in arith");
    let end = arith.find("fn @many").expect("print in arith");
    format!("{}\n{text}", &arith[start..end])
}

/// A function of the IR, built by `body`, which gives its result.
fn build(
    name: &str,
    params: &[Type],
    ret: Option<Type>,
    body: impl FnOnce(&mut Builder, &[Value]) -> Option<Value>,
) -> Function {
    let mut f = Function::new(name, params.to_vec(), ret);
    let mut b = Builder::new(&mut f);
    let params = b.params();
    let result = body(&mut b, &params);
    b.ret(result);
    f
}

const LONG: Type = Type::I64;
const DOUBLE: Type = Type::F64;

/// The parameters of `take` in the C files: eight integers and eight
/// doubles for the registers, and six arguments of every size for the stack.
fn take_params() -> Vec<Type> {
    let mut p = vec![LONG; 8];
    p.extend([Type::I8, Type::I16, Type::I32, LONG]);
    p.extend([DOUBLE; 8]);
    p.extend([Type::F32, DOUBLE]);
    p
}

/// Where the convention of macOS puts the last six: (bytes, offset).
const TAKE_STACK: [(u32, u32); 6] = [(1, 0), (2, 2), (4, 4), (8, 8), (4, 16), (8, 24)];

/// The loads (true) and stores (false) of code at `[base, #offset]`, with
/// the bytes they move: `ldr`, `str` and their narrow forms, `ldp`, `stp`.
fn accesses(code: &[u32], base: u32) -> Vec<(bool, u32, u32)> {
    let mut found = vec![];
    for &w in code {
        if (w >> 5) & 31 != base {
            continue;
        }
        let (float, opc) = (w >> 26 & 1 == 1, w >> 22 & 3);
        if w & 0x3b00_0000 == 0x3900_0000 && !(float && opc >= 2) {
            // size:2 111 V 01 opc:2 imm12 rn rt, the offset in units of the size.
            let bytes = 1 << (w >> 30);
            found.push((opc != 0, bytes, (w >> 10 & 0xfff) * bytes));
        } else if w & 0x3b80_0000 == 0x2900_0000 {
            // opc:2 101 V 010 L imm7 rt2 rn rt, a pair.
            let bytes = if float { 4 << (w >> 30) } else { 4 << (w >> 31) };
            let offset = ((w >> 15 & 0x7f) ^ 0x40).wrapping_sub(0x40).wrapping_mul(bytes);
            found.push((opc & 1 != 0, bytes, offset));
            found.push((opc & 1 != 0, bytes, offset + bytes));
        }
    }
    found
}

/// The (bytes, offset) of the arguments a function stores for its calls, in
/// the `area` bytes at the top of the stack that hold nothing else.
fn outgoing(code: &[u32], area: u32) -> BTreeSet<(u32, u32)> {
    accesses(code, 31).into_iter().filter(|&(load, _, off)| !load && off < area).map(|a| (a.1, a.2)).collect()
}

/// The functions of a Mach-O object of clang, by name: their code.
fn clang_functions(file: &[u8]) -> Vec<(String, Linkage, u64, Vec<u8>)> {
    let info: Info = macho::read(file).unwrap();
    let text = info.sections.iter().position(|s| s.name == "__text").unwrap();
    let section = &info.sections[text];
    let mut symbols: Vec<_> =
        info.symbols.iter().filter(|s| s.section as usize == text + 1 && s.name.starts_with('_')).collect();
    symbols.sort_by_key(|s| s.value);
    let code = info.contents(file, section);
    let ends = symbols.iter().skip(1).map(|s| s.value).chain([section.addr + section.size]);
    symbols
        .iter()
        .zip(ends)
        .map(|(s, end)| {
            let linkage = if s.is_external() { Linkage::Export } else { Linkage::Local };
            let bytes = code[(s.value - section.addr) as usize..(end - section.addr) as usize].to_vec();
            (s.name[1..].to_string(), linkage, s.value - section.addr, bytes)
        })
        .collect()
}

fn clang_words(file: &[u8], name: &str) -> Vec<u32> {
    let functions = clang_functions(file);
    words(&functions.iter().find(|f| f.0 == name).unwrap_or_else(|| panic!("no {name} in the object of clang")).3)
}

/// The code of a Mach-O object of clang as an object of RYVEX, to link it
/// with RYVEX's own linker. Only calls may need a symbol.
fn import_clang(file: &[u8]) -> Object {
    let info = macho::read(file).unwrap();
    let text = info.sections.iter().find(|s| s.name == "__text").unwrap();
    let functions = clang_functions(file)
        .into_iter()
        .map(|(name, linkage, at, code)| {
            let inside = |r: &&macho::RelocInfo| (at..at + code.len() as u64).contains(&(r.address as u64));
            let relocs = text
                .relocs
                .iter()
                .filter(inside)
                .map(|r| {
                    assert!(r.kind == macho::ARM64_RELOC_BRANCH26 && r.external, "{name}: {r:?}");
                    let symbol = info.symbols[r.symbol as usize].name[1..].to_string();
                    CodeReloc { offset: r.address - at as u32, kind: RelocKind::A64Call26, symbol, addend: 0 }
                })
                .collect();
            CompiledFunction { name, linkage, code, relocs, align: 4, thumb: false }
        })
        .collect();
    Object { arch: Arch::Aarch64, os: Os::Macos, functions, data: vec![], symbols: Default::default() }
}

fn have_qemu() -> bool {
    have(QEMU)
}

/// Links objects that follow the convention of macOS into an ELF executable
/// for Linux and runs it under qemu: `write` and `exit`, which the code
/// expects from libSystem, are functions that make the system calls of
/// Linux, and the entry of RYVEX's Linux executables calls `main`.
fn run_on_linux(name: &str, objects: Vec<Object>) -> Output {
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
    let mut first = A64.compile(&system).unwrap();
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
    loop {
        match Command::new(QEMU).arg(&path).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap(),
        }
    }
}

/// Compiles a program of the IR for macOS, runs its code as [`run_on_linux`]
/// does, and compares with the interpreter. Also links it for macOS, when a
/// linker is there, and has the tools of LLVM read the result.
fn check(name: &str, text: &str) {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let obj = A64.compile_for(&m, Os::Macos).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(obj.os, Os::Macos);
    let mut frames = 0;
    for f in &obj.functions {
        let code = words(&f.code);
        // stp x29, x30, [sp, #-16]!; mov x29, sp: x29 points to the frame,
        // but in a function that calls nothing and keeps all in registers,
        // which leaves sp, x29 and x30 as they are.
        if code.starts_with(&[0xa9bf_7bfd, 0x9100_03fd]) {
            frames += 1;
        } else {
            let calls = |w: u32| w >> 26 == 0b100101 || w & 0xffff_fc1f == 0xd63f_0000;
            // A store there, or a move of sp.
            let of_sp =
                |w: u32| w >> 25 & 5 == 4 && w >> 22 & 1 == 0 && w >> 5 & 31 == 31 || w & 0x3f80_001f == 0x1100_001f;
            assert!(!code.iter().any(|&w| calls(w) || of_sp(w)), "{name}: @{}: {code:08x?}", f.name);
        }
        // No system call: macOS has no stable ones.
        assert!(!code.contains(&0xd400_0001), "{name}: @{} has an svc", f.name);
    }
    let file = ryvex_codegen::write_object(&obj).unwrap();
    if have("llvm-objdump") {
        let dir = TempDir::new(&format!("{name}-dis"));
        let listing = support::disassemble(&dir, "program.o", &file);
        // x18 is the system's.
        for line in listing.lines() {
            let operands = line.split('\t').skip(2).collect::<Vec<_>>().join(" ");
            let uses = |r: &str| operands.split(|c: char| !c.is_alphanumeric()).any(|t| t == r);
            assert!(!uses("x18") && !uses("w18"), "{name}: {line}");
        }
        assert!(listing.lines().filter(|l| l.ends_with("stp\tx29, x30, [sp, #-0x10]!")).count() == frames);
    }
    // Each function unwinds by the entry of `__compact_unwind` the object
    // gives it, and by `__unwind_info` once linked.
    support::check_object_unwinding(Arch::Aarch64, &obj, &file, None);
    if support::have_linker() {
        let exe = support::Linked::new(darwin::compile_executable(&m).unwrap_or_else(|e| panic!("{name}: {e}")));
        let relocs: usize = obj.functions.iter().map(|f| f.relocs.len()).sum();
        assert_eq!(exe.check_code(&obj), relocs, "{name}");
        support::check_object_unwinding(Arch::Aarch64, &obj, &file, Some(&exe));
        let needs: Vec<&str> = exe.info.undefined().filter(|s| *s != "dyld_stub_binder").collect();
        assert!(needs.iter().all(|s| ["_write", "_exit"].contains(s)), "{name}: {needs:?}");
    }
    if !have_qemu() {
        return;
    }
    // Deep recursion needs more stack than a test thread has.
    let want = std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, || interp::run(&m, "main", &[], 200_000_000))
            .unwrap()
            .join()
            .unwrap()
    })
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    let out = run_on_linux(name, vec![obj]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout), "{name}: stdout");
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{name}: exit status ({:?})", out.status);
}

/// The programs the Linux tests run, with the convention of macOS: stack
/// arguments of every size between functions of RYVEX, calls through
/// pointers, large frames, floats, recursion.
#[test]
fn programs_with_the_convention_of_macos() {
    check("sample", include_str!("../../ryvex-ir/tests/sample.ry-ir"));
    check("arith", include_str!("../../ryvex-x64/tests/arith.ry-ir"));
    check("narrow", &with_print(include_str!("narrow.ry-ir")));
    check("frames", &with_print(include_str!("frames.ry-ir")));
    check("stackargs", &with_print(include_str!("stackargs.ry-ir")));
    check("floats", &with_print(include_str!("floats.ry-ir")));
    check("recursion", &with_print(include_str!("recursion.ry-ir")));
}

/// The requests to the system besides `write` and `exit`, the zeros no file
/// holds and the relative addresses in data: the object and the executable
/// hold them as Mach-O wants, and the code, run on Linux with a libSystem
/// made of system calls, gives what the interpreter gives.
#[test]
fn the_other_requests_reserved_zeros_and_relative_addresses() {
    // A section is named as the tools of macOS name it.
    let plain = parse::module(include_str!("../../ryvex-ir/tests/system.ry-ir")).unwrap();
    let e = ryvex_codegen::write_object(&A64.compile_for(&plain, Os::Macos).unwrap()).unwrap_err();
    assert!(e.0.contains("\"segment,section\"") && e.0.contains("relative_pointers"), "{e}");

    let text = support::system_program();
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let obj = A64.compile_for(&m, Os::Macos).unwrap();
    for f in &obj.functions {
        assert!(!words(&f.code).contains(&0xd400_0001), "@{} has an svc", f.name);
    }
    let calls = |name: &str| -> Vec<&str> {
        let relocs = function(&obj, name).relocs.iter();
        relocs.filter(|r| r.kind == RelocKind::A64Call26).map(|r| r.symbol.as_str()).collect()
    };
    assert_eq!(calls("__ryvex_read"), ["read", "__ryvex_errno"]);
    assert_eq!(calls("__ryvex_clock"), ["clock_gettime", "__ryvex_errno"]);
    assert_eq!(calls("__ryvex_sleep"), ["nanosleep", "__ryvex_errno"]);
    assert_eq!(calls("__ryvex_random"), ["arc4random_buf"]);
    assert_eq!(calls("__ryvex_errno"), ["__error"]);
    let exe = support::have_linker().then(|| darwin::compile_executable(&m).unwrap());
    support::check_system_object(&obj, exe);
    if !have_qemu() {
        return;
    }
    let libsystem = || A64.compile(&parse::module(support::LIBSYSTEM_ON_LINUX).unwrap()).unwrap();
    let want = interp::run(&m, "main", &[], 50_000_000).unwrap();
    let out = run_on_linux("system", vec![libsystem(), obj]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&want.stdout));
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32), "{:?}", out.status);
    // The answers themselves, which the interpreter does not give.
    let checks = parse::module(support::SYSTEM_CHECKS).unwrap();
    verify::module(&checks).unwrap();
    let out = run_on_linux("system-checks", vec![libsystem(), A64.compile_for(&checks, Os::Macos).unwrap()]);
    assert_eq!(out.status.code(), Some(0), "the check that fails: {:?}", out.status);
}

/// The Swift convention is compiled for x86-64 Linux only.
#[test]
fn swift_convention_is_refused() {
    let m = parse::module(include_str!("../../ryvex-ir/tests/swift.ry-ir")).unwrap();
    let e = A64.compile_for(&m, Os::Macos).unwrap_err();
    assert!(e.0.contains("the Swift convention is compiled for x86-64 only"), "{}", e.0);
    assert!(darwin::compile_executable(&m).is_err());
}

/// A call with the arguments of `take`: the first eight values of each kind
/// are parameter 0 and 1 of the caller, converted.
fn call_with_stack_arguments(callee: &str, types: &[Type], sret: bool, ret: Option<Type>) -> Function {
    build("give", &[LONG, DOUBLE], ret.filter(|_| !sret), |b, p| {
        let args = types
            .iter()
            .map(|&t| match t {
                Type::I64 => p[0],
                Type::F64 => p[1],
                Type::F32 => b.cast(CastOp::FTrunc, p[1], t),
                _ => b.cast(CastOp::Trunc, p[0], t),
            })
            .collect();
        let v = b.push(Inst::Call(callee.into(), args, sret), ret.filter(|_| !sret));
        ret.filter(|_| !sret).map(|_| v)
    })
}

fn module(functions: Vec<Function>) -> Module {
    let m = Module { functions, data: vec![], ..Default::default() };
    verify::module(&m).unwrap();
    m
}

/// The C of the calls whose stack is compared, compiled by clang; `None`
/// (with a message) without clang.
fn clang_stack() -> Option<Vec<u8>> {
    have("clang").then(|| {
        let dir = TempDir::new("stack");
        support::clang(&dir, Arch::Aarch64, "stack", include_str!("macos/stack.c"))
    })
}

/// More arguments than registers: on macOS each takes its own size on the
/// stack, aligned to it; on Linux 8 bytes.
#[test]
fn stack_arguments_take_their_own_size() {
    let m = module(vec![call_with_stack_arguments("take", &take_params(), false, Some(LONG))]);
    let give = |os| words(&function(&A64.compile_for(&m, os).unwrap(), "give").code);
    let macos = give(Os::Macos);
    assert_eq!(outgoing(&macos, 32), BTreeSet::from(TAKE_STACK));
    // The six arguments and nothing else: 32 bytes, where Linux needs 48.
    assert_eq!(accesses(&macos, 31).iter().filter(|a| !a.0).count(), 6);
    // sub sp, sp, #32
    assert!(macos.contains(&0xd100_83ff), "{macos:08x?}");
    let linux = give(Os::Linux);
    assert_eq!(outgoing(&linux, 48), (0..6).map(|k| (8, 8 * k)).collect());
    // sub sp, sp, #64: x29 and x30 are above them.
    assert!(linux.contains(&0xd101_03ff), "{linux:08x?}");
    // The exact stores: strb, strh, str w, str x, str s, str d at [sp, #off].
    let stores: Vec<u32> = macos.iter().map(|w| w & 0xffff_ffe0).filter(|w| w & 0x3bc0_03e0 == 0x3900_03e0).collect();
    let mut sorted = stores.clone();
    sorted.sort();
    assert_eq!(sorted, [0x3900_03e0, 0x7900_07e0, 0xb900_07e0, 0xbd00_13e0, 0xf900_07e0, 0xfd00_0fe0]);
    if let Some(reference) = clang_stack() {
        assert_eq!(outgoing(&clang_words(&reference, "give"), 32), outgoing(&macos, 32));
    }
}

/// The callee reads its stack arguments where the caller put them: from sp
/// in a function that has no frame, each with its size.
#[test]
fn stack_parameters_are_read_with_their_size() {
    let taken = build("taken", &take_params(), Some(LONG), |b, p| {
        let mut total = b.iconst(LONG, 0);
        for &v in p {
            let wide = match b.ty(v) {
                Type::I64 => v,
                Type::F64 | Type::F32 => b.cast(CastOp::FToSI, v, LONG),
                _ => b.cast(CastOp::Sext, v, LONG),
            };
            total = b.bin(BinOp::Add, total, wide);
        }
        Some(total)
    });
    let m = module(vec![taken]);
    let code = |os| words(&function(&A64.compile_for(&m, os).unwrap(), "taken").code);
    let loads = |code: &[u32], base: u32, above: u32| -> BTreeSet<(u32, u32)> {
        accesses(code, base).into_iter().filter(|a| a.0).map(|a| (a.1, a.2 - above)).collect()
    };
    let macos = code(Os::Macos);
    assert_eq!(loads(&macos, 31, 0), BTreeSet::from(TAKE_STACK));
    // ldrb, ldrh, ldr w, ldr x, ldr s, ldr d at [sp, #off].
    let mut words: Vec<u32> =
        macos.iter().map(|w| w & 0xffff_ffe0).filter(|w| w & 0x3b00_03e0 == 0x3900_03e0).collect();
    words.sort();
    assert_eq!(words, [0x3940_03e0, 0x7940_07e0, 0xb940_07e0, 0xbd40_13e0, 0xf940_07e0, 0xfd40_0fe0]);
    assert_eq!(loads(&code(Os::Linux), 31, 0), (0..6).map(|k| (8, 8 * k)).collect());
    // As clang's function.
    if let Some(reference) = clang_stack() {
        assert_eq!(loads(&clang_words(&reference, "taken"), 31, 0), loads(&macos, 31, 0));
    }
}

/// `printf(format, int, double, pointer, long)`: on macOS the arguments
/// after the format all go on the stack, 8 bytes each, floats included; on
/// Linux they go in registers like any others.
#[test]
fn variable_arguments_go_on_the_stack() {
    let show = build("show", &[Type::Ptr, Type::I32, DOUBLE, Type::Ptr, LONG], Some(Type::I32), |b, p| {
        Some(b.call("printf", p.to_vec(), Some(Type::I32)))
    });
    let m = module(vec![show]);
    let macos = words(&function(&A64.compile_for(&m, Os::Macos).unwrap(), "show").code);
    assert_eq!(outgoing(&macos, 32), (0..4).map(|k| (8, 8 * k)).collect());
    // str x, [sp]; str d, [sp, #8]; str x, [sp, #16]; str x, [sp, #24]
    let stores: Vec<u32> = macos.iter().map(|w| w & 0xffff_ffe0).filter(|w| w & 0x3bc0_03e0 == 0x3900_03e0).collect();
    assert_eq!(stores, [0xf900_03e0, 0xfd00_07e0, 0xf900_0be0, 0xf900_0fe0]);
    let linux = words(&function(&A64.compile_for(&m, Os::Linux).unwrap(), "show").code);
    assert!(accesses(&linux, 31).is_empty(), "{linux:08x?}");
    let reference = clang_stack();
    if let Some(reference) = &reference {
        assert_eq!(outgoing(&clang_words(reference, "show"), 32), outgoing(&macos, 32));
    }

    // Named parameters that already reach the stack keep their own sizes, 4
    // bytes here; the variable arguments follow from the next multiple of 8.
    let mut types = vec![LONG; 8];
    types.extend([Type::I8, Type::I16, Type::I32, DOUBLE, LONG]);
    let m = module(vec![call_with_stack_arguments("after", &types, false, Some(LONG))]);
    let mut variadic = Variadic::new();
    variadic.add("after", 10);
    let give = words(&function(&darwin::compile(&m, &variadic).unwrap(), "give").code);
    let expected = BTreeSet::from([(1, 0), (2, 2), (8, 8), (8, 16), (8, 24)]);
    assert_eq!(outgoing(&give, 32), expected);
    if let Some(reference) = &reference {
        assert_eq!(outgoing(&clang_words(reference, "give_after"), 32), expected);
    }
    // Without the declaration, they are arguments like the others.
    let plain = words(&function(&darwin::compile(&m, &Variadic::new()).unwrap(), "give").code);
    assert_eq!(outgoing(&plain, 32), BTreeSet::from([(1, 0), (2, 2), (4, 4), (8, 8)]));

    // A function of the module named like one of the C library is called
    // as the IR declares it.
    let own = build("printf", &[Type::Ptr, LONG], None, |_, _| None);
    let caller = build("caller", &[Type::Ptr, LONG], None, |b, p| {
        b.call("printf", p.to_vec(), None);
        None
    });
    let obj = A64.compile_for(&module(vec![own, caller]), Os::Macos).unwrap();
    assert!(accesses(&words(&function(&obj, "caller").code), 31).is_empty());
}

#[test]
fn the_variable_arguments_of_the_c_library_are_known() {
    let libc = Variadic::libc();
    assert_eq!((libc.named("printf"), libc.named("snprintf"), libc.named("open")), (Some(1), Some(3), Some(2)));
    assert_eq!(libc.named("puts"), None);
    assert_eq!(Variadic::new().named("printf"), None);
}

/// The places of arguments, as the convention gives them.
#[test]
fn classification() {
    use ryvex_a64::inst::Mem;
    use ryvex_a64::lower::{ArgLoc, classify, classify_darwin};
    let stack = |off, m| ArgLoc::Stack { off, m };
    // Nine integers and nine floats: one of each on the stack.
    let mut types = vec![Type::I32; 9];
    types.extend([Type::F32; 9]);
    let (linux, bytes) = classify(&types, false);
    assert_eq!((linux[8], linux[17], bytes), (stack(0, Mem::X), stack(8, Mem::D), 16));
    let (macos, bytes) = classify_darwin(&types, false, None);
    assert_eq!((macos[8], macos[17], bytes), (stack(0, Mem::W), stack(4, Mem::S), 8));
    assert_eq!(macos[..8], linux[..8]);
    // i8, i64, i8, i16, f64, f32 on the stack: each aligned to its size.
    let mut types = vec![LONG; 8];
    types.extend([Type::I8, LONG, Type::I8, Type::I16, DOUBLE, Type::F32, Type::Ptr]);
    let (macos, bytes) = classify_darwin(&types, false, None);
    assert_eq!(
        macos[8..],
        [
            stack(0, Mem::B),
            stack(8, Mem::X),
            stack(16, Mem::B),
            stack(18, Mem::H),
            ArgLoc::Reg(32),
            ArgLoc::Reg(33),
            stack(24, Mem::X)
        ]
    );
    assert_eq!(bytes, 32);
    // Variable arguments: after one named parameter, with or without the
    // address of a result in x8.
    let types = [Type::Ptr, Type::Ptr, Type::I32, DOUBLE, Type::F32, Type::I8];
    let (locs, bytes) = classify_darwin(&types[1..], false, Some(1));
    let variable = [stack(0, Mem::X), stack(8, Mem::D), stack(16, Mem::S), stack(24, Mem::X)];
    assert_eq!((locs[0], &locs[1..], bytes), (ArgLoc::Reg(0), &variable[..], 32));
    let (locs, bytes) = classify_darwin(&types, true, Some(1));
    assert_eq!((locs[0], locs[1], &locs[2..], bytes), (ArgLoc::Reg(8), ArgLoc::Reg(0), &variable[..], 32));
    // No named parameter at all.
    assert_eq!(classify_darwin(&[LONG], false, Some(0)), (vec![stack(0, Mem::X)], 8));
    // A named parameter of one byte on the stack: the variable arguments
    // start 8 bytes in.
    let mut types = vec![LONG; 8];
    types.extend([Type::I8, Type::I32]);
    let (locs, bytes) = classify_darwin(&types, false, Some(9));
    assert_eq!((locs[8], locs[9], bytes), (stack(0, Mem::B), stack(8, Mem::X), 16));
}

/// A result too large for registers: its address travels in x8, on macOS as
/// on Linux, and the arguments keep x0 and the following.
#[test]
fn results_in_memory_through_x8() {
    let mut make = build("make", &[Type::Ptr, LONG, LONG], None, |b, p| {
        let sum = b.bin(BinOp::Add, p[1], p[2]);
        b.store(sum, p[0], 0);
        b.store(p[2], p[0], 16);
        None
    });
    make.sret = true;
    let caller = build("caller", &[LONG], Some(LONG), |b, p| {
        let result = b.slot(24, 8);
        b.push(Inst::Call("make".into(), vec![result, p[0], p[0]], true), None);
        b.push(Inst::Call("extern_make".into(), vec![result, p[0], p[0]], true), None);
        Some(b.load(LONG, result, 16))
    });
    let obj = A64.compile_for(&module(vec![make, caller]), Os::Macos).unwrap();
    // The callee stores through x8 or a copy of it (`mov xN, x8`), and reads
    // its arguments in x0 and x1 (`add xN, x0, x1`).
    let make = words(&function(&obj, "make").code);
    assert!(make.iter().any(|w| w & 0xffff_ffe0 == 0xaa08_03e0 || w & 0xffc0_03e0 == 0xf900_0100), "{make:08x?}");
    assert!(make.iter().any(|w| w & 0xffff_ffe0 == 0x8b01_0000), "{make:08x?}");
    // The caller sets x8 before each call (`mov x8, xN`), and x0, x1: its
    // own argument is in x0 still at the first.
    let caller = words(&function(&obj, "caller").code);
    let sets = |r: u32| caller.iter().filter(|&&w| w & 0xffe0_ffff == 0xaa00_03e0 | r).count();
    assert!(sets(8) == 2 && sets(0) >= 1 && sets(1) >= 2, "{caller:08x?}");
}

/// The address of a symbol the module defines is computed; the address of
/// any other is read from the global offset table.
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
    let obj = A64.compile_for(&m, Os::Macos).unwrap();
    let f = function(&obj, "both");
    let code = words(&f.code);
    let kinds: Vec<(RelocKind, &str, u32)> =
        f.relocs.iter().map(|r| (r.kind, r.symbol.as_str(), code[r.offset as usize / 4] & 0xffc0_0000)).collect();
    // adrp + add for the module's own, adrp + ldr for the others.
    use RelocKind::*;
    const ADD: u32 = 0x9100_0000;
    const LDR: u32 = 0xf940_0000;
    let adrp = |w: u32| w & 0x9f00_0000;
    assert_eq!(kinds.len(), 8);
    for (pair, (symbol, page, low, second)) in kinds.chunks(2).zip([
        ("here", A64AdrPage21, A64AddLo12, ADD),
        ("environ", A64GotPage21, A64GotLo12, LDR),
        ("both", A64AdrPage21, A64AddLo12, ADD),
        ("puts", A64GotPage21, A64GotLo12, LDR),
    ]) {
        assert_eq!((pair[0].0, pair[0].1, adrp(pair[0].2)), (page, symbol, 0x9000_0000));
        assert_eq!(pair[1], (low, symbol, second));
    }
    // On Linux, none goes through a table.
    let linux = A64.compile(&m).unwrap();
    assert!(function(&linux, "both").relocs.iter().all(|r| matches!(r.kind, A64AdrPage21 | A64AddLo12)));
    // The Mach-O object names the relocations so.
    let info = macho::read(&ryvex_codegen::write_object(&obj).unwrap()).unwrap();
    let mut got: Vec<&str> = info.sections[0]
        .relocs
        .iter()
        .filter(|r| [macho::ARM64_RELOC_GOT_LOAD_PAGE21, macho::ARM64_RELOC_GOT_LOAD_PAGEOFF12].contains(&r.kind))
        .map(|r| info.symbols[r.symbol as usize].name.as_str())
        .collect();
    got.sort();
    assert_eq!(got, ["_environ", "_environ", "_puts", "_puts"]);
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
    let obj = A64.compile_for(&m, Os::Macos).unwrap();
    let main = function(&obj, "main");
    let code = words(&main.code);
    assert!(!code.contains(&0xd400_0001), "an svc: {code:08x?}");
    let calls: Vec<&str> =
        main.relocs.iter().filter(|r| r.kind == RelocKind::A64Call26).map(|r| r.symbol.as_str()).collect();
    assert_eq!(calls, ["write", "exit"]);
    for r in main.relocs.iter().filter(|r| r.kind == RelocKind::A64Call26) {
        assert_eq!(code[r.offset as usize / 4], 0x9400_0000, "bl");
    }
    // mov w0, #0 before the epilogue of the block that returns.
    let ret = code.iter().position(|&w| w == 0xd65f_03c0).unwrap();
    assert!(code[..ret].iter().any(|w| w & 0xffff_ffe0 == 0x5280_0000), "{code:08x?}");
    let info = macho::read(&ryvex_codegen::write_object(&obj).unwrap()).unwrap();
    let names: Vec<(&str, bool)> = info.symbols.iter().map(|s| (s.name.as_str(), s.is_defined())).collect();
    assert_eq!(names, [("_msg", true), ("_main", true), ("_exit", false), ("_write", false)]);
    // The Linux code of the same module makes the system calls itself.
    let linux = A64.compile(&m).unwrap();
    assert_eq!(words(&function(&linux, "main").code).iter().filter(|&&w| w == 0xd400_0001).count(), 2);
}

/// The object of RYVEX and the object of clang for the same program hold
/// the same things, as `llvm-readobj` reads them.
#[test]
fn object_matches_the_one_of_clang() {
    let m = parse::module(support::STRUCTURE_IR).unwrap();
    verify::module(&m).unwrap();
    let object = ryvex_codegen::write_object(&A64.compile_for(&m, Os::Macos).unwrap()).unwrap();
    support::compare_with_clang(Arch::Aarch64, &object);
}

/// `ld64.lld` links the object of RYVEX with an object of clang that uses
/// its symbols and defines those it needs; every address is checked in the
/// executable.
#[test]
fn links_with_an_object_of_clang() {
    let m = parse::module(support::STRUCTURE_IR).unwrap();
    support::link_with_clang(Arch::Aarch64, &A64.compile_for(&m, Os::Macos).unwrap());
}

/// What `c_take` and `r_take` of the convention test compute.
#[allow(clippy::too_many_arguments)]
fn take(a: [i64; 8], b: i8, s: i16, i: i32, l: i64, d: [f64; 8], f: f32, x: f64) -> i64 {
    let weighted: i64 = a.iter().zip(1..).map(|(v, k)| k * v).sum();
    let ints = weighted + 9 * b as i64 + 10 * s as i64 + 11 * i as i64 + 12 * l;
    let floats: f64 = d.iter().zip(1..).map(|(v, k)| k as f64 * v).sum::<f64>() + 9.0 * f as f64 + 10.0 * x;
    ints + floats as i64
}

/// The module of the convention test: functions clang calls, and a `main`
/// that calls the functions of `macos/conventions.c` and prints what they give.
fn conventions() -> Module {
    let mut m = parse::module(&with_print("")).unwrap();
    let int = |b: &mut Builder, v: Value| match b.ty(v) {
        Type::I64 => v,
        _ => b.cast(CastOp::Sext, v, LONG),
    };
    let weighted = |b: &mut Builder, values: &[Value], float: bool| {
        let mut total = if float { b.fconst(DOUBLE, 0.0) } else { b.iconst(LONG, 0) };
        for (&v, k) in values.iter().zip(1..) {
            let weight = if float { b.fconst(DOUBLE, k as f64) } else { b.iconst(LONG, k) };
            let product = b.bin(if float { BinOp::FMul } else { BinOp::Mul }, v, weight);
            total = b.bin(if float { BinOp::FAdd } else { BinOp::Add }, total, product);
        }
        total
    };
    m.functions.push(build("r_take", &take_params(), Some(LONG), |b, p| {
        let ints: Vec<Value> = p[..12].iter().map(|&v| int(b, v)).collect();
        let mut floats = p[12..20].to_vec();
        floats.push(b.cast(CastOp::FExt, p[20], DOUBLE));
        floats.push(p[21]);
        let (ints, floats) = (weighted(b, &ints, false), weighted(b, &floats, true));
        let floats = b.cast(CastOp::FToSI, floats, LONG);
        Some(b.bin(BinOp::Add, ints, floats))
    }));
    let mut make = build("r_make", &[Type::Ptr, LONG, LONG], None, |b, p| {
        for (k, op) in [BinOp::Add, BinOp::Sub, BinOp::Mul].into_iter().enumerate() {
            let v = b.bin(op, p[1], p[2]);
            b.store(v, p[0], 8 * k as i32);
        }
        None
    });
    make.sret = true;
    m.functions.push(make);
    // Ten floats and ten characters in turn, then a short: two floats, two
    // characters and the short on the stack, in 16 bytes.
    let mut mixed = [Type::F32, Type::I8].repeat(10);
    mixed.push(Type::I16);
    m.functions.push(build("r_mixed", &mixed, Some(LONG), |b, p| {
        let pairs: Vec<Value> = p[..20]
            .chunks(2)
            .map(|pair| {
                let (f, c) = (b.cast(CastOp::FToSI, pair[0], LONG), b.cast(CastOp::Zext, pair[1], LONG));
                b.bin(BinOp::Add, f, c)
            })
            .collect();
        let (total, s) = (weighted(b, &pairs, false), int(b, p[20]));
        Some(b.bin(BinOp::Add, total, s))
    }));
    m.functions.push(build("main", &[], Some(Type::I32), |b, _| {
        let print = |b: &mut Builder, v: Value| {
            b.call("print", vec![v], None);
        };
        let longs = |b: &mut Builder, xs: &[i64]| xs.iter().map(|&x| b.iconst(LONG, x)).collect::<Vec<_>>();
        let doubles = |b: &mut Builder, xs: &[f64]| xs.iter().map(|&x| b.fconst(DOUBLE, x)).collect::<Vec<_>>();
        // The arguments of take: see `expected`.
        let take_args = |b: &mut Builder| {
            let mut args = longs(b, &[1, 2, 3, 4, 5, 6, 7, 8]);
            args.extend([b.iconst(Type::I8, -3), b.iconst(Type::I16, -300), b.iconst(Type::I32, -70000)]);
            args.push(b.iconst(LONG, 1 << 40));
            args.extend(doubles(b, &[1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]));
            args.extend([b.fconst(Type::F32, 0.5), b.fconst(DOUBLE, 2.25)]);
            args
        };
        let args = take_args(b);
        let v = b.call("c_take", args, Some(LONG));
        print(b, v);
        // c_sum(4, 10, 2.5, 20, 1.25): a long and a double, twice.
        let mut args = vec![b.iconst(Type::I32, 4)];
        args.extend([b.iconst(LONG, 10), b.fconst(DOUBLE, 2.5), b.iconst(LONG, 20), b.fconst(DOUBLE, 1.25)]);
        let v = b.call("c_sum", args, Some(LONG));
        print(b, v);
        // c_sum_after(1, ..., 8, -2, 3, 5, 6, 7): three ints after ten
        // named parameters, two of them on the stack.
        let mut args = longs(b, &[1, 2, 3, 4, 5, 6, 7, 8]);
        args.extend([b.iconst(Type::I8, -2), b.iconst(Type::I16, 3)]);
        args.extend([5, 6, 7].map(|x| b.iconst(Type::I32, x)));
        let v = b.call("c_sum_after", args, Some(LONG));
        print(b, v);
        // c_make(9, 4), its result in a slot.
        let result = b.slot(24, 8);
        let args = vec![result, b.iconst(LONG, 9), b.iconst(LONG, 4)];
        b.push(Inst::Call("c_make".into(), args, true), None);
        for k in 0..3 {
            let v = b.load(LONG, result, 8 * k);
            print(b, v);
        }
        // clang calls r_make, r_take and r_mixed.
        let args = vec![b.iconst(LONG, 7), b.fconst(DOUBLE, 2.0)];
        let v = b.call("c_calls", args, Some(LONG));
        print(b, v);
        // RYVEX calls its own function.
        let args = take_args(b);
        let v = b.call("r_take", args, Some(LONG));
        print(b, v);
        Some(b.iconst(Type::I32, 42))
    }));
    verify::module(&m).unwrap();
    m
}

/// What the program of [`conventions`] prints, computed here.
fn expected() -> String {
    let taken =
        take([1, 2, 3, 4, 5, 6, 7, 8], -3, -300, -70000, 1 << 40, [1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0], 0.5, 2.25);
    // total = total * 3 + long, then total += (long)(double * 2), twice.
    let sum = ((10 + 5) * 3 + 20) + 2;
    let after = [5, 6, 7].iter().fold(36 + 100 * -2, |total: i64, x| total * 2 + x);
    let (k, x) = (7i64, 2.0f64);
    let made = (k + 3) + 10 * (k - 3) + 100 * (k * 3);
    let from_clang = take(
        [k, 2, 3, 4, 5, 6, 7, 8],
        (k - 100) as i8,
        (k * 1000) as i16,
        (k * -100000) as i32,
        k << 40,
        [x, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0],
        x as f32 / 4.0,
        x * 3.0,
    );
    let floats = [1, 2, 3, 4, 5, 6, 7, 8, x as i64, 10];
    let chars = [b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', k as u8, b'j'];
    let mixed: i64 = floats.iter().zip(chars).zip(1..).map(|((f, c), n)| n * (f + c as i64)).sum::<i64>() - k;
    let lines = [taken, sum, after, 9 + 4, 9 - 4, 9 * 4, made + from_clang + mixed, taken];
    lines.iter().map(|v| format!("{v}\n")).collect()
}

/// The convention of macOS at work, in both directions, between the code of
/// RYVEX and the code clang generates for macOS: arguments of every size on
/// the stack, variable arguments, a structure returned in memory.
#[test]
fn calls_between_ryvex_and_clang_with_the_convention_of_macos() {
    let m = conventions();
    let mut variadic = Variadic::libc();
    variadic.add("c_sum", 1).add("c_sum_after", 10);
    let obj = darwin::compile(&m, &variadic).unwrap();
    // main stores what the convention says for its three kinds of calls.
    let main = words(&function(&obj, "main").code);
    let stores: BTreeSet<(u32, u32)> =
        accesses(&main, 31).into_iter().filter(|a| !a.0 && a.2 < 32).map(|a| (a.1, a.2)).collect();
    let mut wanted = BTreeSet::from(TAKE_STACK);
    wanted.extend((0..4).map(|k| (8, 8 * k)));
    wanted.extend([(1, 0), (2, 2), (8, 8), (8, 16), (8, 24)]);
    assert_eq!(stores, wanted);
    if !have("clang") || !have_qemu() {
        return;
    }
    let dir = TempDir::new("conventions");
    let reference = support::clang(&dir, Arch::Aarch64, "conventions", include_str!("macos/conventions.c"));
    let out = run_on_linux("conventions", vec![obj, import_clang(&reference)]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected());
    assert_eq!(out.status.code(), Some(42), "{:?}", out.status);

    // The same module with the convention of Linux does not agree with the
    // code of clang for macOS: the test would see a wrong convention.
    let out = run_on_linux("conventions-linux", vec![A64.compile(&m).unwrap(), import_clang(&reference)]);
    assert_ne!(String::from_utf8_lossy(&out.stdout), expected());
}

/// A whole program for macOS: `ld64.lld` makes the executable, which the
/// tools of LLVM read; it is bound to libSystem for `write`.
#[test]
fn executable_for_macos() {
    if !support::have_linker() {
        return;
    }
    let m = parse::module(include_str!("../../ryvex-x64/tests/arith.ry-ir")).unwrap();
    let exe = darwin::compile_executable(&m).unwrap();
    let linked = support::Linked::new(exe.clone());
    assert_eq!((linked.info.filetype, linked.info.cputype), (2, macho::CPU_TYPE_ARM64));
    assert_eq!(linked.info.build_version, Some((1, macho::MIN_MACOS)));
    // LC_MAIN, LC_LOAD_DYLIB, LC_CODE_SIGNATURE: Apple Silicon only runs
    // signed code.
    for command in [0x8000_0028, 0xc, 0x1d] {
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
        assert!(headers.contains("FileType: Executable") && headers.contains("Arch: aarch64"), "{headers}");
        assert!(headers.contains("Platform: macos") && headers.contains("Version: 11.0"), "{headers}");
        let binds = run("llvm-objdump", &["--macho", "--lazy-bind"]);
        assert!(binds.lines().any(|l| l.contains("libSystem") && l.ends_with("_write")), "{binds}");
        let code = run("llvm-objdump", &["--macho", "-d"]);
        assert!(code.contains("symbol stub for: _write"), "no call of write");
        assert!(!code.contains("svc") && !code.contains("unknown"));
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
    let obj = A64.compile_for(&m, Os::Macos).unwrap();
    let file = ryvex_codegen::write_object(&obj).unwrap();
    let exe = support::have_linker().then(|| support::Linked::new(darwin::compile_executable(&m).unwrap()));
    support::check_object_unwinding(Arch::Aarch64, &obj, &file, exe.as_ref());
    support::check_exceptions(Arch::Aarch64, &file, exe.as_ref());
    // The personality of Rust, as rustc names it in its IR, by its symbol.
    let rust = include_str!("../../ryvex-ir/tests/unwind.ry-ir").replace("__gxx_personality_v0", "rust_eh_personality");
    let obj = A64.compile_for(&parse::module(&rust).unwrap(), Os::Macos).unwrap();
    let file = ryvex_codegen::write_object(&obj).unwrap();
    let found = support::exceptions(&file);
    assert_eq!(found.personalities.into_iter().collect::<Vec<_>>(), ["_rust_eh_personality"]);
    assert_eq!(found.guarded.len(), 2);
    support::check_object_unwinding(Arch::Aarch64, &obj, &file, None);
}
