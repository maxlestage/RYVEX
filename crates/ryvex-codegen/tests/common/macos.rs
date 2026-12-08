//! What the tests of the macOS targets share, in the backends that include
//! this file: the tools they need and skip without, the comparison of an
//! object of RYVEX with the object clang writes for the same program, and
//! the check of what the linker made of the relocations of RYVEX.
//!
//! No test runs a program for macOS: this machine has no macOS. They check
//! what the tools of LLVM read in the files, and how the linker resolved them.

#![allow(dead_code)]

use ryvex_codegen::macho::{self, Info};
use ryvex_codegen::{Arch, Object, RelocKind};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// The program compared with clang's, see the files.
pub const STRUCTURE_IR: &str = include_str!("macos_structure.ry-ir");
pub const STRUCTURE_C: &str = include_str!("macos_structure.c");
/// Linked with it.
pub const PARTNER_C: &str = include_str!("macos_partner.c");

pub struct TempDir(pub PathBuf);

impl TempDir {
    /// A new directory, of this call alone: tests run at the same time.
    pub fn new(name: &str) -> TempDir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let p = std::env::temp_dir().join(format!("ryvex-macos-{name}-{unique}"));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether a tool is installed; says that the test is skipped when not.
pub fn have(tool: &str) -> bool {
    let ok = Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no {tool}: skipped");
    }
    ok
}

/// Whether a linker for macOS is installed.
pub fn have_linker() -> bool {
    let found = ryvex_codegen::ld64::linker().is_some();
    if !found {
        eprintln!("no ld64.lld that links for macOS: skipped");
    }
    found
}

/// The name of an architecture in the targets of clang.
pub fn clang_arch(arch: Arch) -> &'static str {
    if arch == Arch::Aarch64 { "arm64" } else { "x86_64" }
}

/// Compiles C for macOS with clang (which must be installed, see [`have`]):
/// the bytes of the object.
pub fn clang(dir: &TempDir, arch: Arch, name: &str, source: &str) -> Vec<u8> {
    let (c, o) = (dir.0.join(format!("{name}.c")), dir.0.join(format!("{name}.o")));
    std::fs::write(&c, source).unwrap();
    let target = format!("--target={}-apple-macos11", clang_arch(arch));
    let out = Command::new("clang")
        .args([target.as_str(), "-O1", "-fno-stack-protector", "-Wno-format", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang {name}.c: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(&o).unwrap()
}

/// What `llvm-readobj` reads in a Mach-O object, without what depends on the
/// code generated (addresses, sizes, offsets) or on the assembler of clang
/// (its `ltmp` labels, its unwinding and literal sections).
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    /// Magic, CPU, type of file and flags.
    pub header: Vec<String>,
    /// Segment, name, type and attributes of each section.
    pub sections: BTreeSet<String>,
    /// Per section, the relocations that name a symbol: relative or not,
    /// length, type, symbol. Each kind once.
    pub relocations: BTreeMap<String, BTreeSet<String>>,
    /// Name, whether other objects see it, type and section; the local ones
    /// sorted, the others in the order of the file.
    pub local_symbols: BTreeSet<String>,
    pub other_symbols: Vec<String>,
    /// The rights and flags of the segment.
    pub segment: Vec<String>,
    /// Platform, version, SDK.
    pub version: Vec<String>,
    /// Where each group of symbols starts, relative to the group before, and
    /// the counts of the last two; then every other field, all zero.
    pub dysymtab: Vec<String>,
}

/// The sections only clang writes.
const ONLY_CLANG: [&str; 4] = ["__compact_unwind", "__eh_frame", "__literal8", "__literal4"];

/// Runs `llvm-readobj` (which must be installed) on an object.
pub fn readobj(path: &Path) -> Summary {
    let out = Command::new("llvm-readobj")
        .args(["--file-headers", "--sections", "--symbols", "--relocations"])
        .args(["--macho-segment", "--macho-dysymtab", "--macho-version-min"])
        .arg(path)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && out.stderr.is_empty(), "llvm-readobj: {}", String::from_utf8_lossy(&out.stderr));
    let mut s = Summary {
        header: vec![],
        sections: BTreeSet::new(),
        relocations: BTreeMap::new(),
        local_symbols: BTreeSet::new(),
        other_symbols: vec![],
        segment: vec![],
        version: vec![],
        dysymtab: vec![],
    };
    // The value of `Key: value (number)`, without the number.
    let value = |line: &str| line.split_once(": ").map(|x| x.1.split(" (").next().unwrap().to_string());
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let mut block: Vec<&str> = vec![];
    let mut fields: BTreeMap<&str, String> = BTreeMap::new();
    let mut listed: Vec<&str> = vec![];
    let mut relocs_of = String::new();
    let mut locals = 0;
    for line in lines {
        let top = block.first().copied().unwrap_or("");
        let key = line.split(':').next().unwrap();
        if line.ends_with('{') || line.ends_with('[') || line.ends_with(") [") || line.contains(" [ (") {
            let name = line.split([' ', '{', '[']).next().unwrap();
            if top == "Relocations" && name == "Section" {
                relocs_of = line.split_whitespace().nth(1).unwrap().to_string();
            }
            if block.is_empty() || matches!(name, "Section" | "Symbol") {
                fields.clear();
                listed.clear();
            }
            block.push(name);
        } else if line == "}" || line == "]" {
            let closed = block.pop().unwrap();
            let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
            match (top, closed) {
                ("MachHeader", "MachHeader") => {
                    for k in ["Magic", "CpuType", "CpuSubType", "FileType"] {
                        s.header.push(format!("{k}: {}", get(k)));
                    }
                    s.header.push(format!("Flags: {}", listed.join(" ")));
                }
                ("Sections", "Section") if !ONLY_CLANG.contains(&get("Name").as_str()) => {
                    let what = format!("{},{} {} [{}]", get("Segment"), get("Name"), get("Type"), listed.join(" "));
                    s.sections.insert(what);
                }
                ("Symbols", "Symbol") => {
                    let name = get("Name");
                    let external = listed.contains(&"Extern");
                    let what = format!("{name} {} {}", get("Type"), get("Section"));
                    match (external, name.starts_with("ltmp")) {
                        (true, _) => s.other_symbols.push(what),
                        (false, false) => drop(s.local_symbols.insert(what)),
                        (false, true) => {}
                    }
                    locals += !external as u32;
                }
                ("Segment", "Segment") => {
                    for k in ["Cmd", "Name", "maxprot", "initprot", "flags"] {
                        s.segment.push(format!("{k}: {}", get(k)));
                    }
                }
                ("MinVersion", "MinVersion") => {
                    for k in ["Cmd", "Platform", "Version", "SDK"] {
                        s.version.push(format!("{k}: {}", get(k)));
                    }
                }
                ("Dysymtab", "Dysymtab") => {
                    let n = |k: &str| get(k).parse::<u32>().unwrap();
                    assert_eq!(n("nlocalsym"), locals, "nlocalsym");
                    s.dysymtab.push(format!("ilocalsym: {}", n("ilocalsym")));
                    s.dysymtab.push(format!("iextdefsym - nlocalsym: {}", n("iextdefsym") - n("nlocalsym")));
                    s.dysymtab.push(format!("nextdefsym: {}", n("nextdefsym")));
                    s.dysymtab.push(format!("iundefsym - iextdefsym: {}", n("iundefsym") - n("iextdefsym")));
                    s.dysymtab.push(format!("nundefsym: {}", n("nundefsym")));
                    for (k, v) in &fields {
                        if !["ilocalsym", "nlocalsym", "iextdefsym", "nextdefsym", "iundefsym", "nundefsym"].contains(k)
                        {
                            s.dysymtab.push(format!("{k}: {v}"));
                        }
                    }
                }
                _ => {}
            }
        } else if top == "Relocations" && block.len() == 2 {
            // 0xA4 1 2 1 ARM64_RELOC_BRANCH26 0 _printf
            let w: Vec<&str> = line.split_whitespace().collect();
            if w[3] == "1" && !ONLY_CLANG.contains(&relocs_of.as_str()) {
                let what = format!("pcrel={} length={} {} {}", w[1], w[2], w[4], w[6]);
                s.relocations.entry(relocs_of.clone()).or_default().insert(what);
            }
        } else if let Some(v) = value(line) {
            fields.insert(key, v);
        } else if !line.is_empty() {
            // An attribute or a flag: `Extern`, `PureInstructions (0x800000)`.
            listed.push(line.split(" (").next().unwrap());
        }
    }
    s
}

/// Checks that an object of RYVEX for the program [`STRUCTURE_IR`] holds
/// what the object clang writes for [`STRUCTURE_C`] holds: the same header,
/// load commands, sections and their data, symbols, kinds of relocations.
/// Skips, with a message, without clang or `llvm-readobj`.
pub fn compare_with_clang(arch: Arch, object: &[u8]) {
    if !have("clang") || !have("llvm-readobj") {
        return;
    }
    let dir = TempDir::new(&format!("structure-{}", arch.name()));
    let reference = clang(&dir, arch, "clang", STRUCTURE_C);
    std::fs::write(dir.0.join("ryvex.o"), object).unwrap();
    let (ours, theirs) = (readobj(&dir.0.join("ryvex.o")), readobj(&dir.0.join("clang.o")));
    assert_eq!(ours, theirs, "what llvm-readobj reads in the object of RYVEX and in the object of clang");
    // The fields the summary holds were all found.
    assert_eq!(ours.header.len(), 5);
    assert_eq!(ours.sections.len(), 4, "{:?}", ours.sections);
    assert_eq!((ours.local_symbols.len(), ours.other_symbols.len()), (2, 11));
    assert!(ours.relocations["__text"].len() >= 9, "{:?}", ours.relocations);
    assert_eq!(ours.dysymtab.len(), 17);

    // The data: the same bytes at the same places of the same sections, the
    // addends of the addresses included.
    let (mine, clangs) = (macho::read(object).unwrap(), macho::read(&reference).unwrap());
    for section in mine.sections.iter().filter(|s| s.name != "__text") {
        let same = clangs.sections.iter().find(|s| (&s.segment, &s.name) == (&section.segment, &section.name)).unwrap();
        let name = format!("{},{}", section.segment, section.name);
        assert_eq!(mine.contents(object, section), clangs.contents(&reference, same), "{name}");
        assert_eq!(section.align, same.align, "{name}");
        // Relocations at the same places.
        let places = |i: &Info, s: &macho::SectionInfo| -> Vec<(u32, String)> {
            s.relocs.iter().map(|r| (r.address, i.symbols[r.symbol as usize].name.clone())).collect()
        };
        assert_eq!(places(&mine, section), places(&clangs, same), "{name}");
    }
    // Each data symbol at the same place of its section.
    let offsets = |i: &Info| -> BTreeMap<String, (String, u64)> {
        let data = i.symbols.iter().filter(|s| s.is_defined() && !s.name.starts_with("ltmp"));
        data.map(|s| {
            let section = &i.sections[s.section as usize - 1];
            (s.name.clone(), (format!("{},{}", section.segment, section.name), s.value - section.addr))
        })
        .filter(|(_, (section, _))| section != "__TEXT,__text")
        .collect()
    };
    assert_eq!(offsets(&mine), offsets(&clangs));
    assert_eq!(mine.commands.iter().filter(|&&c| c != 0x2e).count(), 4);
    // clang adds hints for the linker on arm64 (LC_LINKER_OPTIMIZATION_HINT).
    let theirs: Vec<u32> = clangs.commands.iter().copied().filter(|&c| c != 0x2e).collect();
    assert_eq!(mine.commands, theirs);
}

/// An executable linked for macOS, and where its symbols are.
pub struct Linked {
    pub file: Vec<u8>,
    pub info: Info,
}

impl Linked {
    pub fn new(file: Vec<u8>) -> Linked {
        let info = macho::read(&file).unwrap();
        Linked { file, info }
    }

    /// The address of a symbol of the IR, if the executable defines it.
    pub fn address(&self, name: &str) -> Option<u64> {
        let name = macho::symbol_name(name);
        self.info.symbols.iter().find(|s| s.name == name && s.is_defined()).map(|s| s.value)
    }

    /// The name of the section that holds an address.
    pub fn section_of(&self, addr: u64) -> Option<&str> {
        self.info.sections.iter().find(|s| (s.addr..s.addr + s.size).contains(&addr)).map(|s| s.name.as_str())
    }

    pub fn bytes(&self, addr: u64, len: usize) -> &[u8] {
        let s = self.info.sections.iter().find(|s| (s.addr..s.addr + s.size).contains(&addr)).expect("an address");
        &self.file[(s.offset as u64 + addr - s.addr) as usize..][..len]
    }

    pub fn u32(&self, addr: u64) -> u32 {
        u32::from_le_bytes(self.bytes(addr, 4).try_into().unwrap())
    }

    pub fn u64(&self, addr: u64) -> u64 {
        u64::from_le_bytes(self.bytes(addr, 8).try_into().unwrap())
    }

    /// Whether addresses are kept as they are in data (the older format of
    /// executables), not in the chains newer loaders read.
    pub fn plain_pointers(&self) -> bool {
        !self.info.commands.contains(&0x8000_0034)
    }

    /// Checks every relocation of the code of an object of RYVEX in the
    /// executable: the instruction reaches the symbol it names (or the stub
    /// the linker made to call it in libSystem). Gives how many were checked.
    pub fn check_code(&self, obj: &Object) -> usize {
        let mut checked = 0;
        for f in &obj.functions {
            let start = self.address(&f.name).unwrap_or_else(|| panic!("{} is not in the executable", f.name));
            assert_eq!(self.bytes(start, f.code.len()).len(), f.code.len());
            for r in &f.relocs {
                let place = start + r.offset as u64;
                let what = format!("{} + {:#x}: {:?} {}", f.name, r.offset, r.kind, r.symbol);
                let wanted = self.address(&r.symbol);
                let sext = |x: u64, bits: u32| ((x << (64 - bits)) as i64) >> (64 - bits);
                // The page an `adrp` gives.
                let page = |at: u64| {
                    let w = self.u32(at) as u64;
                    assert_eq!(w & 0x9f00_0000, 0x9000_0000, "{what}: not an adrp");
                    let imm = sext((w >> 29 & 3) | (w >> 5 & 0x7ffff) << 2, 21);
                    (at & !0xfff).wrapping_add((imm << 12) as u64)
                };
                // The address an `add` gives after its `adrp`.
                let added = |at: u64| {
                    let w = self.u32(at) as u64;
                    assert_eq!(w & 0xffc0_0000, 0x9100_0000, "{what}: not an add");
                    page(at - 4) + (w >> 10 & 0xfff)
                };
                // Where a call arrives: the function, or a stub for a
                // function of libSystem.
                let call = |target: u64| match wanted {
                    Some(a) => assert_eq!(target, a, "{what}"),
                    None => assert_eq!(self.section_of(target), Some("__stubs"), "{what}"),
                };
                // An address read from the table: the linker may have
                // changed the read into the computation of the address.
                let from_table = |slot: u64| {
                    assert_eq!(self.section_of(slot), Some("__got"), "{what}");
                    if let (Some(a), true) = (wanted, self.plain_pointers()) {
                        assert_eq!(self.u64(slot), a, "{what}");
                    }
                };
                match r.kind {
                    RelocKind::A64Call26 => {
                        let w = self.u32(place) as u64;
                        assert_eq!(w & 0xfc00_0000, 0x9400_0000, "{what}: not a bl");
                        call(place.wrapping_add((sext(w & 0x03ff_ffff, 26) << 2) as u64));
                    }
                    RelocKind::A64AdrPage21 => {
                        let a = wanted.expect("defined").wrapping_add(r.addend as u64);
                        assert_eq!(page(place), a & !0xfff, "{what}")
                    }
                    RelocKind::A64AddLo12 => {
                        assert_eq!(added(place), wanted.expect("defined").wrapping_add(r.addend as u64), "{what}")
                    }
                    RelocKind::A64GotPage21 => {
                        page(place);
                    }
                    RelocKind::A64GotLo12 => {
                        let w = self.u32(place) as u64;
                        if w & 0xffc0_0000 == 0xf940_0000 {
                            from_table(page(place - 4) + (w >> 10 & 0xfff) * 8)
                        } else {
                            assert_eq!(Some(added(place)), wanted, "{what}")
                        }
                    }
                    RelocKind::Call32 | RelocKind::PcRel32 | RelocKind::GotPcRel32 => {
                        let field = i32::from_le_bytes(self.bytes(place, 4).try_into().unwrap());
                        let target = (place + 4).wrapping_add(field as i64 as u64);
                        match r.kind {
                            RelocKind::Call32 => call(target),
                            RelocKind::PcRel32 => {
                                assert_eq!(Some(target.wrapping_sub((r.addend + 4) as u64)), wanted, "{what}")
                            }
                            // `mov` from the table, or `lea` of the symbol.
                            _ if self.bytes(place - 2, 1)[0] == 0x8b => from_table(target),
                            _ => {
                                assert_eq!(self.bytes(place - 2, 1)[0], 0x8d, "{what}");
                                assert_eq!(Some(target), wanted, "{what}")
                            }
                        }
                    }
                    k => panic!("{what}: {k:?} in an object for macOS"),
                }
                checked += 1;
            }
        }
        checked
    }
}

/// Links the object of [`STRUCTURE_IR`] with the object clang writes for
/// [`PARTNER_C`], and checks in the executable every address the linker
/// wrote for the object of RYVEX, in code and in data. Skips, with a
/// message, without clang or a linker.
pub fn link_with_clang(arch: Arch, obj: &Object) {
    if !have("clang") || !have_linker() {
        return;
    }
    let dir = TempDir::new(&format!("link-{}", arch.name()));
    let object = ryvex_codegen::write_object(obj).unwrap();
    let partner = clang(&dir, arch, "partner", PARTNER_C);
    // Both orders: no object relies on being the first.
    for objects in [[object.clone(), partner.clone()], [partner, object]] {
        // The linker fails on a warning as on an error.
        let exe = Linked::new(ryvex_codegen::ld64::link_executable(arch, &objects).unwrap());
        assert_eq!(exe.info.filetype, 2, "MH_EXECUTE");
        let relocs: usize = obj.functions.iter().map(|f| f.relocs.len()).sum();
        assert_eq!(exe.check_code(obj), relocs);
        assert!(relocs >= 9);
        // What the object needs from libSystem is bound to it; the rest is
        // defined, by RYVEX or by clang.
        let undefined: Vec<&str> = exe.info.undefined().collect();
        assert_eq!(undefined, ["_exit", "_printf", "_write", "dyld_stub_binder"]);
        for name in ["local_fn", "bump", "main", "hidden", "counter", "msg", "table", "ext_var", "ext_fn", "partner"] {
            assert!(exe.address(name).is_some(), "{name}");
        }
        // The data: read-only data without addresses stays in __TEXT; the
        // addresses the linker wrote are those of the symbols, addend included.
        let at = |name: &str| exe.address(name).unwrap();
        assert_eq!(exe.bytes(at("msg"), 6), b"hello\0");
        assert_eq!(exe.info.sections.iter().find(|s| s.name == "__const" && s.segment == "__TEXT").unwrap().size, 6);
        assert_eq!((exe.u64(at("counter")), exe.u64(at("hidden")), exe.u64(at("ext_var"))), (5, 7, 11));
        if exe.plain_pointers() {
            assert_eq!(exe.u64(at("ptr_to_counter")), at("counter") + 8);
            assert_eq!((exe.u64(at("table")), exe.u64(at("table") + 8)), (at("counter"), at("ext_var")));
        }
        // The entry of the program is main.
        if have("llvm-objdump") {
            std::fs::write(dir.0.join("program"), &exe.file).unwrap();
            let dump = |args: &[&str]| {
                let out = Command::new("llvm-objdump").args(args).arg(dir.0.join("program")).output().unwrap();
                assert!(out.status.success() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
            let headers = dump(&["--macho", "--private-headers"]);
            let entry = headers.lines().find_map(|l| l.trim().strip_prefix("entryoff ")).expect("LC_MAIN");
            let text = exe.info.sections.iter().find(|s| s.name == "__text").unwrap();
            assert_eq!(entry.parse::<u64>().unwrap(), at("main") - text.addr + text.offset as u64);
            assert!(headers.contains("/usr/lib/libSystem.B.dylib"), "{headers}");
            // The three functions of libSystem are bound when first called.
            let binds = dump(&["--macho", "--lazy-bind"]);
            for name in ["_exit", "_printf", "_write"] {
                assert!(binds.lines().any(|l| l.contains("libSystem") && l.ends_with(name)), "{name}:\n{binds}");
            }
            // The code of both compilers disassembles to the end.
            let code = dump(&["--macho", "-d"]);
            for name in ["_local_fn:", "_bump:", "_main:", "_ext_fn:", "_partner:"] {
                assert!(code.lines().any(|l| l == name), "{name}\n{code}");
            }
            assert!(!code.contains("unknown") && !code.contains("invalid"), "{code}");
        }
    }
}

/// Disassembles an object with `llvm-objdump` (which must be installed):
/// every instruction is one it knows.
pub fn disassemble(dir: &TempDir, name: &str, object: &[u8]) -> String {
    let path = dir.0.join(name);
    std::fs::write(&path, object).unwrap();
    let out = Command::new("llvm-objdump").args(["--macho", "-d", "-r"]).arg(&path).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    for line in text.lines() {
        assert!(!line.contains("unknown") && !line.contains("invalid") && !line.contains(".long"), "{line}");
    }
    text
}

/// The program of the IR that makes every request to the system, keeps
/// zeros no file holds and relative addresses in data
/// (`ryvex-ir/tests/system.ry-ir`), its section named as Mach-O names them.
pub fn system_program() -> String {
    let text = include_str!("../../../ryvex-ir/tests/system.ry-ir");
    assert!(text.contains("section \"relative_pointers\""));
    text.replace("section \"relative_pointers\"", "section \"__DATA,__relptr\"")
}

/// What the functions added for `sys read`, `clock`, `sleep` and `random`
/// expect of libSystem, made of the system calls of Linux so that the code
/// compiled for macOS runs here: a failure is -1 (or not 0) and the number
/// of the error where `__error()` says. `clock_gettime` takes the numbers
/// macOS gives the clocks (0, 6, 12, 16) and refuses the others.
pub const LIBSYSTEM_ON_LINUX: &str = r#"
data mut @errno align 4 = zeroes 4

export fn @__error() -> ptr {
b0:
  v0:ptr = addr @errno
  ret v0
}

fn @fail(i64) -> i32 {
b0:
  v0:i64 = param 0
  v1:i64 = neg v0
  v2:i32 = trunc v1
  v3:ptr = addr @errno
  store v2, v3
  v4:i32 = iconst -1
  ret v4
}

export fn @read(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = sys read(v0, v1, v2)
  v4:i64 = iconst 0
  v5:i8 = icmp slt v3, v4
  br v5, b1, b2
b1:
  v6:i32 = call @fail(v3)
  v7:i64 = sext v6
  ret v7
b2:
  ret v3
}

export fn @clock_gettime(i32, ptr) -> i32 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i32 = iconst 0
  v3:i8 = icmp eq v0, v2
  v4:i32 = iconst 6
  v5:i8 = icmp eq v0, v4
  v6:i32 = iconst 12
  v7:i8 = icmp eq v0, v6
  v8:i32 = iconst 16
  v9:i8 = icmp eq v0, v8
  v10:i32 = iconst 1
  v11:i32 = iconst 2
  v12:i32 = iconst 3
  v13:i32 = iconst 99
  v14:i32 = select v9, v12, v13
  v15:i32 = select v7, v11, v14
  v16:i32 = select v5, v10, v15
  v17:i32 = select v3, v2, v16
  v18:i64 = sys clock(v17, v1)
  v19:i64 = iconst 0
  v20:i8 = icmp slt v18, v19
  br v20, b1, b2
b1:
  v21:i32 = call @fail(v18)
  ret v21
b2:
  ret v2
}

export fn @nanosleep(ptr, ptr) -> i32 {
b0:
  v0:ptr = param 0
  v1:i64 = sys sleep(v0)
  v2:i64 = iconst 0
  v3:i8 = icmp slt v1, v2
  br v3, b1, b2
b1:
  v4:i32 = call @fail(v1)
  ret v4
b2:
  v5:i32 = iconst 0
  ret v5
}

export fn @arc4random_buf(ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = sys random(v0, v1)
  ret
}
"#;

/// A program that checks the answers of the requests to the system, see
/// the file.
pub const SYSTEM_CHECKS: &str = include_str!("system_checks.ry-ir");

/// Checks what the object of [`system_program`] for macOS holds, and the
/// executable `ld64.lld` makes of it when there is one: the zeros no file
/// holds, the section the program names, the relative addresses in it.
pub fn check_system_object(obj: &Object, exe: Option<Vec<u8>>) {
    let file = ryvex_codegen::write_object(obj).unwrap();
    let info = macho::read(&file).unwrap();
    let section = |segment: &str, name: &str| {
        let found = info.sections.iter().find(|s| s.segment == segment && s.name == name);
        found.unwrap_or_else(|| panic!("no {segment},{name} in {:?}", info.sections))
    };
    // `@heap` (1 MiB) is zeros only: in no file. `@big` has bytes before
    // its 64 MiB of zeros, which an object writes out.
    let bss = section("__DATA", "__bss");
    assert_eq!((bss.flags, bss.offset, bss.size), (macho::S_ZEROFILL, 0, 1 << 20));
    assert_eq!(bss.align, 4096);
    assert_eq!(info.sections.last().unwrap().name, "__bss", "the zeros end the segment");
    assert!(section("__DATA", "__data").size > 64 << 20);
    assert!(file.len() > 64 << 20 && file.len() < 66 << 20, "{} bytes", file.len());
    // The two relative addresses: each a pair, the object that holds the
    // field subtracted from the target.
    let relptr = section("__DATA", "__relptr");
    assert_eq!(relptr.size, 8);
    let (subtractor, unsigned) = if obj.arch == Arch::Aarch64 {
        (macho::ARM64_RELOC_SUBTRACTOR, macho::ARM64_RELOC_UNSIGNED)
    } else {
        (macho::X86_64_RELOC_SUBTRACTOR, macho::X86_64_RELOC_UNSIGNED)
    };
    let pairs: Vec<(u32, u8, &str, bool, u8)> = relptr
        .relocs
        .iter()
        .map(|r| (r.address, r.kind, info.symbols[r.symbol as usize].name.as_str(), r.pcrel, r.length))
        .collect();
    assert_eq!(
        pairs,
        [
            (4, subtractor, "_near", false, 2),
            (4, unsigned, "_near", false, 2),
            (0, subtractor, "_near", false, 2),
            (0, unsigned, "_digits", false, 2),
        ]
    );
    // What is left to add: `+7`, and for each field where it is in `@near`.
    let fields = info.contents(&file, relptr);
    assert_eq!(fields, [7, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff]);
    let needs: Vec<&str> = info.undefined().collect();
    let libsystem = ["___error", "_arc4random_buf", "_clock_gettime", "_exit", "_nanosleep", "_read", "_write"];
    assert!(libsystem.iter().all(|s| needs.contains(s)) || !needs.contains(&"_exit"), "{needs:?}");
    assert!(needs.iter().all(|s| libsystem.contains(s)), "{needs:?}");
    let Some(exe) = exe else { return };
    // As the object, the executable holds the zeros of `@big`, not `@heap`.
    assert!(exe.len() > 64 << 20 && exe.len() < 66 << 20, "an executable of {} bytes", exe.len());
    let linked = Linked::new(exe);
    let relocs: usize = obj.functions.iter().map(|f| f.relocs.len()).sum();
    assert_eq!(linked.check_code(obj), relocs);
    let address = |name: &str| linked.address(name).unwrap_or_else(|| panic!("no {name} in the executable"));
    let (near, digits) = (address("near"), address("digits"));
    assert_eq!(linked.section_of(near), Some("__relptr"));
    assert_eq!(linked.u32(near) as i32 as i64, digits as i64 + 7 - near as i64);
    assert_eq!(linked.u32(near + 4) as i32, -4);
    assert_eq!(linked.section_of(address("heap")), Some("__bss"));
}
