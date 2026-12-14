//! What the tests of FreeBSD share, in the crates that include this file:
//! a reader of what they check in an ELF executable, and the comparison of
//! an executable of RYVEX with clang's of the same program. Nothing runs a
//! program of FreeBSD here: the executables are read, not run.

#![allow(dead_code)]

use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, Os, elf, freebsd};
use ryvex_ir::{Linkage, parse};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The version of FreeBSD the tests compile for, as clang's triple names it.
pub const VERSION: &str = "15.1";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Link {
    Dynamic,
    Static,
}

/// What the tests read of an ELF executable of 64 bits, little-endian.
#[derive(Debug, Default)]
pub struct Elf {
    pub osabi: u8,
    pub interpreter: Option<String>,
    /// The notes: owner, type and, for the ABI tag, the version.
    pub notes: BTreeSet<(String, u32, u32)>,
    /// The kinds of the relocations left to the dynamic linker.
    pub dynamic_relocations: BTreeSet<u32>,
    /// The symbols the dynamic linker must find, and the undefined symbols
    /// of the table of symbols, but the weak ones.
    pub imports: BTreeSet<String>,
    pub undefined: BTreeSet<String>,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> usize {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize
}

fn c_string(b: &[u8], at: usize) -> String {
    let end = b[at..].iter().position(|&c| c == 0).map_or(b.len(), |n| at + n);
    String::from_utf8_lossy(&b[at..end]).into_owned()
}

impl Elf {
    pub fn read(b: &[u8]) -> Elf {
        assert_eq!(&b[..6], b"\x7fELF\x02\x01", "an ELF file of 64 bits, little-endian");
        let mut elf = Elf { osabi: b[7], ..Elf::default() };
        let (phoff, phentsize, phnum) = (u64_at(b, 0x20), u16_at(b, 0x36) as usize, u16_at(b, 0x38) as usize);
        for i in 0..phnum {
            let ph = phoff + i * phentsize;
            let (kind, offset, size) = (u32_at(b, ph), u64_at(b, ph + 8), u64_at(b, ph + 0x20));
            match kind {
                3 => elf.interpreter = Some(c_string(b, offset)),
                4 => {
                    let mut at = offset;
                    while at + 12 <= offset + size {
                        let (namesz, descsz, kind) =
                            (u32_at(b, at) as usize, u32_at(b, at + 4) as usize, u32_at(b, at + 8));
                        let name = c_string(b, at + 12);
                        let desc = at + 12 + namesz.next_multiple_of(4);
                        let version = if name == "FreeBSD" && kind == 1 { u32_at(b, desc) } else { 0 };
                        elf.notes.insert((name, kind, version));
                        at = desc + descsz.next_multiple_of(4);
                    }
                }
                _ => {}
            }
        }
        let (shoff, shentsize, shnum) = (u64_at(b, 0x28), u16_at(b, 0x3a) as usize, u16_at(b, 0x3c) as usize);
        let section = |i: usize| shoff + i * shentsize;
        for i in 0..shnum {
            let sh = section(i);
            let (kind, flags, offset, size) =
                (u32_at(b, sh + 4), u64_at(b, sh + 8), u64_at(b, sh + 0x18), u64_at(b, sh + 0x20));
            match kind {
                // SHT_RELA, allocated: for the dynamic linker.
                4 if flags & 2 != 0 => {
                    for r in (offset..offset + size).step_by(24) {
                        elf.dynamic_relocations.insert(u32_at(b, r + 8));
                    }
                }
                // SHT_SYMTAB, SHT_DYNSYM.
                2 | 11 => {
                    let strtab = u64_at(b, section(u32_at(b, sh + 0x28) as usize) + 0x18);
                    for s in (offset + 24..offset + size).step_by(24) {
                        let (name, info, shndx) = (u32_at(b, s) as usize, b[s + 4], u16_at(b, s + 6));
                        let name = c_string(b, strtab + name);
                        if shndx != 0 || name.is_empty() {
                            continue;
                        }
                        if kind == 11 {
                            elf.imports.insert(name);
                        } else if info >> 4 != 2 {
                            elf.undefined.insert(name);
                        }
                    }
                }
                _ => {}
            }
        }
        elf
    }
}

/// What a FreeBSD executable must have, as clang's of the same program
/// (`wanted`) has it: the header, the interpreter and the notes of
/// FreeBSD, no other relocation for the dynamic linker, and, linked
/// statically, nothing undefined that clang's has defined.
pub fn compare(got: &Elf, wanted: &Elf, link: Link) -> Result<(), String> {
    if got.osabi != freebsd::ELFOSABI_FREEBSD || wanted.osabi != freebsd::ELFOSABI_FREEBSD {
        return Err(format!("OS/ABI {} (clang's {})", got.osabi, wanted.osabi));
    }
    let interpreter = (link == Link::Dynamic).then(|| freebsd::INTERPRETER.to_string());
    if got.interpreter != interpreter || wanted.interpreter != interpreter {
        return Err(format!("interpreter {:?} (clang's {:?})", got.interpreter, wanted.interpreter));
    }
    if got.notes != wanted.notes || !got.notes.iter().any(|n| n.0 == "FreeBSD" && n.1 == 1 && n.2 >= 1_500_000) {
        return Err(format!("notes {:?} (clang's {:?})", got.notes, wanted.notes));
    }
    // The kinds of the dynamic relocations of FreeBSD: relative, of the
    // global offset table, of the procedure linkage table, absolute, and
    // copies. Those of thread-local variables are not among them.
    let known: &[u32] = if wanted.dynamic_relocations.iter().any(|&k| k > 1000) {
        &[257, 1024, 1025, 1026, 1027, 1032]
    } else {
        &[1, 5, 6, 7, 8, 37]
    };
    if let Some(k) =
        got.dynamic_relocations.iter().find(|k| !known.contains(k) && !wanted.dynamic_relocations.contains(k))
    {
        return Err(format!("a dynamic relocation of kind {k} (clang's {:?})", wanted.dynamic_relocations));
    }
    // The start files of FreeBSD for x86-64 leave the bounds of `.ctors`
    // and `.dtors` undefined in clang's static executables too.
    if link == Link::Static && (!got.undefined.is_subset(&wanted.undefined) || !got.imports.is_empty()) {
        return Err(format!(
            "undefined in a static executable: {:?} {:?} (clang's {:?})",
            got.undefined, got.imports, wanted.undefined
        ));
    }
    Ok(())
}

/// The program for Linux around the sides: its entry, which calls `main`
/// and gives its status, `write` and `exit` as requests to Linux, and the
/// functions of the runtime of RYVEX (`memcpy` and the like), which the
/// code of clang may call.
pub fn linux_system(arch: Arch) -> Vec<u8> {
    let mut system = parse::module(
        "export fn @write(i32, ptr, i64) -> i64 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
         v2:i64 = param 2\n  v3:i64 = sys write(v0, v1, v2)\n  ret v3\n}\n\
         export fn @exit(i32) {\nb0:\n  v0:i32 = param 0\n  sys exit(v0)\n  trap\n}\n",
    )
    .unwrap();
    for f in ryvex_codegen::runtime::module().functions {
        if !system.defines(&f.name) {
            system.functions.push(f);
        }
    }
    let mut obj = backend(arch, &system, Os::Linux).unwrap();
    for f in &mut obj.functions {
        f.linkage = Linkage::Export;
    }
    let start: CompiledFunction = match arch {
        Arch::X86_64 => ryvex_x64::start(true),
        Arch::Aarch64 => ryvex_a64::start(true),
        _ => ryvex_rv64::start(true),
    };
    obj.functions.insert(0, start);
    elf::write_object(&obj).unwrap()
}

/// Links objects with `ld.lld`, statically, with `libgcc.a` of the base
/// system `root` when there is one, in `dir`, and runs the program here:
/// natively, or under qemu. What it printed and its status.
pub fn run_on_linux(
    arch: Arch,
    root: Option<&Path>,
    dir: &Path,
    name: &str,
    objects: &[&[u8]],
) -> (String, Option<i32>) {
    let mut lld = Command::new("ld.lld");
    lld.current_dir(dir);
    for (i, o) in objects.iter().enumerate() {
        let file = format!("{name}.{i}.o");
        std::fs::write(dir.join(&file), o).unwrap();
        lld.arg(file);
    }
    if let Some(root) = root {
        // compiler-rt: the arithmetic of the binary128 `long double`, and
        // the conversions of the 80-bit one with `__int128`.
        lld.arg(root.join("usr/lib/libgcc.a"));
    }
    let out = lld.args(["-static", "-o"]).arg(name).output().unwrap();
    assert!(out.status.success(), "{} {name}: ld.lld: {}", arch.name(), String::from_utf8_lossy(&out.stderr));
    let program = dir.join(name);
    let out = match qemu(arch) {
        Some(q) => Command::new(q).arg(&program).output().unwrap(),
        None => Command::new(&program).output().unwrap(),
    };
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

/// The emulator that runs the programs for Linux of an architecture here;
/// none for x86-64 on an x86-64 Linux host.
pub fn qemu(arch: Arch) -> Option<&'static str> {
    match arch {
        Arch::X86_64 if cfg!(all(target_arch = "x86_64", target_os = "linux")) => None,
        Arch::Aarch64 => Some("qemu-aarch64"),
        Arch::Riscv64 => Some("qemu-riscv64"),
        _ => Some("qemu-x86_64"),
    }
}

/// Whether a tool answers `--version`.
pub fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// The backend of an architecture, for a system.
pub fn backend(arch: Arch, m: &ryvex_ir::Module, os: Os) -> ryvex_codegen::Result<Object> {
    match arch {
        Arch::X86_64 => ryvex_x64::X64.compile_for(m, os),
        Arch::Aarch64 => ryvex_a64::A64.compile_for(m, os),
        _ => ryvex_rv64::Rv64.compile_for(m, os),
    }
}
