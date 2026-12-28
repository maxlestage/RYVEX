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
/// (its `ltmp` labels, its call frame information and literal sections).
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
const ONLY_CLANG: [&str; 3] = ["__eh_frame", "__literal8", "__literal4"];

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
    assert_eq!(ours.sections.len(), 5, "{:?}", ours.sections);
    assert_eq!((ours.local_symbols.len(), ours.other_symbols.len()), (2, 11));
    assert!(ours.relocations["__text"].len() >= 9, "{:?}", ours.relocations);
    assert_eq!(ours.dysymtab.len(), 17);

    // The data: the same bytes at the same places of the same sections, the
    // addends of the addresses included.
    let (mine, clangs) = (macho::read(object).unwrap(), macho::read(&reference).unwrap());
    for section in mine.sections.iter().filter(|s| s.name != "__text") {
        let same = clangs.sections.iter().find(|s| (&s.segment, &s.name) == (&section.segment, &section.name)).unwrap();
        let name = format!("{},{}", section.segment, section.name);
        if section.name == "__compact_unwind" {
            // An entry per function, its address relative to `__text`; the
            // encodings are those of each compiler's frames.
            let (ours, theirs) = (compact_entries(object), compact_entries(&reference));
            let names = |e: &[CompactEntry]| e.iter().map(|e| e.function.clone()).collect::<BTreeSet<_>>();
            assert_eq!(names(&ours), names(&theirs), "{name}");
            assert!(ours.iter().all(|e| e.personality.is_none() && e.lsda.is_none()));
            assert_eq!((section.align, section.flags), (same.align, same.flags), "{name}");
            continue;
        }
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

/// An entry of `__LD,__compact_unwind` in an object, as the linker reads
/// it: the function (its symbol, its address), its length, its encoding,
/// its personality (the symbol) and its language-specific data (the
/// address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactEntry {
    pub function: String,
    pub start: u64,
    pub length: u32,
    pub encoding: u32,
    pub personality: Option<String>,
    pub lsda: Option<u64>,
}

/// The entries of `__LD,__compact_unwind` of an object, with the
/// relocations that complete them: the addresses of the functions and of
/// the data relative to their sections, the personality by its symbol.
pub fn compact_entries(file: &[u8]) -> Vec<CompactEntry> {
    let info = macho::read(file).unwrap();
    let Some(section) =
        info.sections.iter().find(|s| (s.segment.as_str(), s.name.as_str()) == ("__LD", "__compact_unwind"))
    else {
        return vec![];
    };
    assert_eq!((section.flags, section.align), (macho::S_ATTR_DEBUG, 8));
    let bytes = info.contents(file, section);
    assert_eq!(bytes.len() % 32, 0);
    let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut entries = vec![];
    for at in (0..bytes.len()).step_by(32) {
        let reloc = |field: usize| section.relocs.iter().find(|r| r.address as usize == at + field);
        let start = reloc(0).expect("a relocation for the function");
        assert!(!start.external && start.length == 3 && !start.pcrel, "{start:?}");
        let function = info
            .symbols
            .iter()
            .filter(|s| {
                s.is_defined() && s.value == u64_at(at) && info.sections[s.section as usize - 1].name == "__text"
            })
            // The section label of clang (`ltmp0`) shares the address of the
            // first function.
            .min_by_key(|s| s.name.starts_with("ltmp"))
            .map(|s| s.name.clone())
            .expect("a function at the address of the entry");
        let personality = reloc(16).map(|r| {
            assert!(r.external && r.length == 3);
            info.symbols[r.symbol as usize].name.clone()
        });
        let lsda = reloc(24).map(|r| {
            assert!(!r.external && r.length == 3);
            u64_at(at + 24)
        });
        entries.push(CompactEntry {
            function,
            start: u64_at(at),
            length: u32_at(at + 8),
            encoding: u32_at(at + 12),
            personality,
            lsda,
        });
    }
    entries
}

/// What `__TEXT,__unwind_info` of an executable says of each function, as
/// the unwinder looks a function up: its offset from the start of the image,
/// its encoding (the personality, from 1, in its bits 28 and 29), the
/// offset of its language-specific data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnwindInfo {
    pub common: Vec<u32>,
    /// The offsets of the entries of the global offset table that hold the
    /// personalities.
    pub personalities: Vec<u32>,
    /// (offset of the function, encoding), in the order of the addresses.
    pub functions: Vec<(u32, u32)>,
    /// (offset of the function, offset of its data).
    pub lsdas: Vec<(u32, u32)>,
    /// The offset where the functions end, from the last entry of the index.
    pub end: u32,
}

impl UnwindInfo {
    /// Reads the section: the header, the common encodings, the
    /// personalities, the index of the first level and its pages of the
    /// second (regular, or compressed with encodings of their own).
    pub fn read(bytes: &[u8]) -> UnwindInfo {
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let u16_at = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
        assert_eq!(u32_at(0), 1, "the version of __unwind_info");
        let (common_at, ncommon) = (u32_at(4) as usize, u32_at(8) as usize);
        let (personality_at, npersonality) = (u32_at(12) as usize, u32_at(16) as usize);
        let (index_at, nindex) = (u32_at(20) as usize, u32_at(24) as usize);
        let common: Vec<u32> = (0..ncommon).map(|i| u32_at(common_at + 4 * i)).collect();
        let personalities = (0..npersonality).map(|i| u32_at(personality_at + 4 * i)).collect();
        let mut functions = vec![];
        let mut lsdas = vec![];
        assert!(nindex >= 2, "an index ends with an entry of its own");
        for i in 0..nindex {
            let entry = index_at + 12 * i;
            let (first, page) = (u32_at(entry), u32_at(entry + 4) as usize);
            if i == nindex - 1 {
                assert_eq!(page, 0, "the last entry of the index has no page");
                let lsda_end = u32_at(entry + 8) as usize;
                let lsda_start = u32_at(index_at + 8) as usize;
                for at in (lsda_start..lsda_end).step_by(8) {
                    lsdas.push((u32_at(at), u32_at(at + 4)));
                }
                return UnwindInfo { common, personalities, functions, lsdas, end: first };
            }
            match u32_at(page) {
                // Regular: (function, encoding) pairs.
                2 => {
                    let (at, count) = (page + u16_at(page + 4), u16_at(page + 6));
                    for k in 0..count {
                        functions.push((u32_at(at + 8 * k), u32_at(at + 8 * k + 4)));
                    }
                }
                // Compressed: 24 bits of offset from the first function of
                // the page, 8 of the number of the encoding.
                3 => {
                    let (at, count) = (page + u16_at(page + 4), u16_at(page + 6));
                    let encodings = page + u16_at(page + 8);
                    for k in 0..count {
                        let word = u32_at(at + 4 * k);
                        let n = (word >> 24) as usize;
                        let encoding =
                            if n < common.len() { common[n] } else { u32_at(encodings + 4 * (n - common.len())) };
                        functions.push((first + (word & 0x00ff_ffff), encoding));
                    }
                }
                kind => panic!("a page of kind {kind}"),
            }
        }
        unreachable!()
    }

    /// The encoding of the function at an offset of the image, as the
    /// unwinder finds it: the entry of the highest offset not above it.
    pub fn encoding(&self, offset: u32) -> u32 {
        assert!(offset < self.end);
        self.functions.iter().rev().find(|f| f.0 <= offset).expect("a function").1
    }
}

impl Linked {
    /// The start of the image: what `__unwind_info` counts from.
    pub fn image_base(&self) -> u64 {
        let text = self.info.sections.iter().find(|s| s.name == "__text").unwrap();
        text.addr - text.offset as u64
    }

    /// `__TEXT,__unwind_info`, read.
    pub fn unwind_info(&self) -> UnwindInfo {
        let s = self.info.sections.iter().find(|s| s.name == "__unwind_info").expect("__unwind_info");
        UnwindInfo::read(self.info.contents(&self.file, s))
    }
}

/// The registers and the memory of a thread, for an unwinder that walks one
/// frame: registers by their DWARF numbers, the stack in 8-byte words.
#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub regs: BTreeMap<u16, u64>,
    pub memory: BTreeMap<u64, u64>,
    pub pc: u64,
}

impl Machine {
    fn reg(&self, r: u16) -> u64 {
        *self.regs.get(&r).unwrap_or_else(|| panic!("register {r} has no value"))
    }

    fn load(&self, at: u64) -> u64 {
        *self.memory.get(&at).unwrap_or_else(|| panic!("nothing was written at {at:#x}"))
    }

    fn store(&mut self, at: u64, value: u64) {
        assert_eq!(at % 8, 0, "{at:#x}");
        self.memory.insert(at, value);
    }
}

/// The registers a function saves for its caller: rbx, rbp, r12 to r15 on
/// x86-64; x19 to x29 and d8 to d15 (64 to 95 for the vector registers) on
/// arm64. By their DWARF numbers.
pub fn callee_saved(arch: Arch) -> Vec<u16> {
    match arch {
        Arch::X86_64 => vec![3, 6, 12, 13, 14, 15],
        _ => (19..=29).chain(72..=79).collect(),
    }
}

/// The stack pointer (DWARF number) of an architecture.
fn sp(arch: Arch) -> u16 {
    if arch == Arch::X86_64 { 7 } else { 31 }
}

/// A thread as a call of a function finds it: every register its caller
/// keeps a value of its own, the return address on the stack (x86-64) or
/// in x30 (arm64).
pub fn at_entry(arch: Arch) -> Machine {
    let mut m = Machine::default();
    for r in callee_saved(arch) {
        m.regs.insert(r, 0x5a5a_0000_0000 + r as u64);
    }
    let return_address = 0x1_0000_4321;
    let stack = 0x7ff0_0000_0000;
    if arch == Arch::X86_64 {
        m.store(stack, return_address);
        m.regs.insert(7, stack);
    } else {
        m.regs.insert(30, return_address);
        m.regs.insert(31, stack);
    }
    m
}

/// Runs the prologue of a function of RYVEX on `m`, from its first
/// instruction to the first that is not of a prologue: on x86-64 `push rbp`,
/// `mov rbp, rsp`, `sub rsp, n`, the stores of registers below rbp; on arm64
/// `stp x29, x30, [sp, #-16]!`, `mov x29, sp`, `sub sp, sp, n` (n in one or
/// two instructions, or in x15), the stores of registers from sp. Gives the
/// registers it stored, and how many bytes it ran.
pub fn run_prologue(arch: Arch, code: &[u8], m: &mut Machine) -> (Vec<u16>, usize) {
    let mut stored = vec![];
    let mut at = 0;
    if arch == Arch::X86_64 {
        // The DWARF number of the register of a ModRM field.
        const DWARF: [u16; 16] = [0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15];
        // Zeros after the code: no instruction of a prologue.
        let padded = [code, &[0; 8]].concat();
        loop {
            let c = &padded[at..];
            if c[0] == 0x55 {
                let rsp = m.reg(7) - 8;
                m.store(rsp, m.reg(6));
                m.regs.insert(7, rsp);
                at += 1;
            } else if c[..3] == [0x48, 0x89, 0xe5] {
                m.regs.insert(6, m.reg(7));
                at += 3;
            } else if c[..3] == [0x48, 0x83, 0xec] {
                m.regs.insert(7, m.reg(7) - c[3] as u64);
                at += 4;
            } else if c[..3] == [0x48, 0x81, 0xec] {
                m.regs.insert(7, m.reg(7) - u32::from_le_bytes(c[3..7].try_into().unwrap()) as u64);
                at += 7;
            } else if c[0] & 0xfb == 0x48
                && c[1] == 0x89
                && c[2] & 0x07 == 0x05
                && matches!(c[2] >> 6, 1 | 2)
                && callee_saved(arch).contains(&DWARF[((c[0] >> 2 & 1) << 3 | (c[2] >> 3 & 7)) as usize])
            {
                // mov [rbp + disp], reg: a register of the caller, not an
                // argument the body keeps in its frame.
                let reg = DWARF[((c[0] >> 2 & 1) << 3 | (c[2] >> 3 & 7)) as usize];
                let (disp, len) = if c[2] >> 6 == 1 {
                    (c[3] as i8 as i64, 4)
                } else {
                    (i32::from_le_bytes(c[3..7].try_into().unwrap()) as i64, 7)
                };
                m.store(m.reg(6).wrapping_add(disp as u64), m.reg(reg));
                stored.push(reg);
                at += len;
            } else {
                return (stored, at);
            }
        }
    }
    loop {
        let Some(word) = code.get(at..at + 4).map(|w| u32::from_le_bytes(w.try_into().unwrap())) else {
            return (stored, at);
        };
        let (rt, rn) = ((word & 31) as u16, (word >> 5 & 31) as u16);
        let reg = |m: &Machine, r: u16| if r == 31 { m.reg(31) } else { m.reg(r) };
        // The register a store reads: x0 to x30, or d0 to d31 (64 to 95).
        let source = |float: bool| if float { 64 + rt } else { rt };
        // A store of what is not a register of the caller ends the prologue.
        let callers =
            (word >> 26 & 1 == 0 && (19..=28).contains(&rt)) || (word >> 26 & 1 == 1 && (8..=15).contains(&rt));
        if word == 0xa9bf_7bfd {
            let sp = m.reg(31) - 16;
            m.store(sp, m.reg(29));
            m.store(sp + 8, m.reg(30));
            m.regs.insert(31, sp);
        } else if word == 0x9100_03fd {
            m.regs.insert(29, m.reg(31));
        } else if word & 0xff80_0000 == 0xd100_0000 && rt == 31 && rn == 31 {
            // sub sp, sp, #imm{, lsl #12}
            let imm = ((word >> 10 & 0xfff) as u64) << if word >> 22 & 1 == 1 { 12 } else { 0 };
            m.regs.insert(31, m.reg(31) - imm);
        } else if matches!(word & 0x7f80_0000, 0x5280_0000 | 0x1280_0000 | 0x7280_0000) {
            // movz, movn, movk, of 64 or 32 bits (the upper half then zero)
            let (imm, hw) = ((word >> 5 & 0xffff) as u64, word >> 21 & 3);
            let shifted = imm << (16 * hw);
            let value = match word >> 29 & 3 {
                2 => shifted,
                0 => !shifted,
                _ => (m.regs.get(&rt).copied().unwrap_or(0) & !(0xffff << (16 * hw))) | shifted,
            };
            m.regs.insert(rt, if word >> 31 == 1 { value } else { value & 0xffff_ffff });
        } else if word & 0xffe0_fc00 == 0xcb20_6000 && rt == 31 && rn == 31 {
            // sub sp, sp, xm, uxtx
            let rm = (word >> 16 & 31) as u16;
            m.regs.insert(31, m.reg(31) - m.reg(rm));
        } else if (word & 0xffc0_0000 == 0xf900_0000 || word & 0xffc0_0000 == 0xfd00_0000) && rn == 31 && callers {
            // str xt / dt, [sp, #imm * 8]
            let float = word >> 26 & 1 == 1;
            m.store(reg(m, 31) + 8 * (word >> 10 & 0xfff) as u64, m.reg(source(float)));
            stored.push(source(float));
        } else if (word & 0xffc0_0000 == 0xa900_0000 || word & 0xffc0_0000 == 0x6d00_0000) && rn == 31 && callers {
            // stp xt, xt2 / dt, dt2, [sp, #imm7 * 8]
            let float = word >> 26 & 1 == 1;
            let imm = (((word >> 15 & 0x7f) as i64) << 57 >> 57) * 8;
            let second = (word >> 10 & 31) as u16;
            let second = if float { 64 + second } else { second };
            let at = reg(m, 31).wrapping_add(imm as u64);
            m.store(at, m.reg(source(float)));
            m.store(at + 8, m.reg(second));
            stored.extend([source(float), second]);
        } else if (word & 0xffe0_0c00 == 0xf800_0000 || word & 0xffe0_0c00 == 0xfc00_0000) && rn == 31 && callers {
            // stur xt / dt, [sp, #imm9]
            let float = word >> 26 & 1 == 1;
            let imm = ((word >> 12 & 0x1ff) as i64) << 55 >> 55;
            m.store(reg(m, 31).wrapping_add(imm as u64), m.reg(source(float)));
            stored.push(source(float));
        } else if (word & 0xffe0_fc00 == 0xf820_6800 || word & 0xffe0_fc00 == 0xfc20_6800) && rn == 31 && callers {
            // str xt / dt, [sp, xm]
            let float = word >> 26 & 1 == 1;
            let rm = (word >> 16 & 31) as u16;
            m.store(reg(m, 31).wrapping_add(m.reg(rm)), m.reg(source(float)));
            stored.push(source(float));
        } else {
            return (stored, at);
        }
        at += 4;
    }
}

/// One step of the unwinder of macOS from a frame, by its compact encoding,
/// as libunwind takes it (`CompactUnwinder_x86_64`, `CompactUnwinder_arm64`):
/// the registers of the caller read back from where the encoding says they
/// are, the stack pointer and the return address of the caller. Written
/// from Apple's description of the encodings, apart from what RYVEX writes.
pub fn step(arch: Arch, encoding: u32, m: &mut Machine) {
    let mode = encoding & 0x0f00_0000;
    match (arch, mode) {
        (Arch::X86_64, 0x0100_0000) => {
            // RBP_FRAME: the registers from rbp - 8 * offset up, 3 bits each:
            // 1 rbx, 2 r12, 3 r13, 4 r14, 5 r15.
            const REGS: [u16; 6] = [0, 3, 12, 13, 14, 15];
            let rbp = m.reg(6);
            let mut at = rbp - 8 * (encoding >> 16 & 0xff) as u64;
            for slot in 0..5 {
                let number = (encoding >> (3 * slot) & 7) as usize;
                assert!(number <= 5, "{encoding:#x}");
                if number != 0 {
                    m.regs.insert(REGS[number], m.load(at));
                }
                at += 8;
            }
            m.pc = m.load(rbp + 8);
            m.regs.insert(6, m.load(rbp));
            m.regs.insert(7, rbp + 16);
        }
        (Arch::X86_64, 0x0200_0000) => {
            // STACK_IMMD without registers: the return address at the top.
            assert_eq!(encoding & 0xfc00, 0, "{encoding:#x}: registers");
            let size = 8 * (encoding >> 16 & 0xff) as u64;
            let rsp = m.reg(7);
            m.pc = m.load(rsp + size - 8);
            m.regs.insert(7, rsp + size);
        }
        (Arch::Aarch64, 0x0400_0000) => {
            // FRAME: the pairs below x29, x19-x20 first.
            let fp = m.reg(29);
            let mut at = fp - 8;
            let pairs: [(u16, u16, u32); 9] = [
                (19, 20, 1),
                (21, 22, 2),
                (23, 24, 4),
                (25, 26, 8),
                (27, 28, 0x10),
                (72, 73, 0x100),
                (74, 75, 0x200),
                (76, 77, 0x400),
                (78, 79, 0x800),
            ];
            for (first, second, bit) in pairs {
                if encoding & bit != 0 {
                    m.regs.insert(first, m.load(at));
                    m.regs.insert(second, m.load(at - 8));
                    at -= 16;
                }
            }
            m.regs.insert(29, m.load(fp));
            m.pc = m.load(fp + 8);
            m.regs.insert(31, fp + 16);
        }
        (Arch::Aarch64, 0x0200_0000) => {
            // FRAMELESS without registers: the return address in x30.
            assert_eq!(encoding & 0xfff, 0, "{encoding:#x}: registers");
            let size = 16 * (encoding >> 12 & 0xfff) as u64;
            m.regs.insert(31, m.reg(31) + size);
            m.pc = m.reg(30);
        }
        _ => panic!("{encoding:#010x}: not a compact encoding of {} this unwinder reads", arch.name()),
    }
}

/// Unwinds one frame of a function of RYVEX with its encoding: its prologue
/// runs on a thread at its entry, the body then changes every register the
/// prologue saved, and one step of the unwinder from there must give the
/// caller back exactly: the same registers kept, the stack pointer of before
/// the call, the return address. Gives the registers the prologue saved.
pub fn check_unwinding(arch: Arch, name: &str, code: &[u8], encoding: u32) -> Vec<u16> {
    let entry = at_entry(arch);
    let mut m = entry.clone();
    let (stored, len) = run_prologue(arch, code, &mut m);
    // A leaf of arm64 without a frame: FRAMELESS, of no byte.
    let frameless = arch == Arch::Aarch64 && encoding == 0x0200_0000;
    assert!(frameless || len >= if arch == Arch::X86_64 { 4 } else { 8 }, "{name}: no prologue");
    for &r in &stored {
        m.regs.insert(r, 0xdead_0000 + r as u64);
    }
    let stepped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step(arch, encoding, &mut m)));
    if let Err(e) = stepped {
        let why = e.downcast_ref::<String>().cloned().unwrap_or_default();
        let next = &code[len..code.len().min(len + 16)];
        panic!("{name}: {encoding:#010x}, the prologue ({len} bytes) saved {stored:?}, then {next:02x?}: {why}");
    }
    let return_address = if arch == Arch::X86_64 { entry.load(entry.reg(7)) } else { entry.reg(30) };
    assert_eq!(m.pc, return_address, "{name}: the return address ({encoding:#010x})");
    let caller_sp = entry.reg(sp(arch)) + if arch == Arch::X86_64 { 8 } else { 0 };
    assert_eq!(m.reg(sp(arch)), caller_sp, "{name}: the stack pointer of the caller ({encoding:#010x})");
    for r in callee_saved(arch) {
        assert_eq!(m.reg(r), entry.reg(r), "{name}: register {r} of the caller ({encoding:#010x})");
    }
    stored
}

/// Every function of an object of RYVEX has the entry of `__compact_unwind`
/// that covers it, and its encoding unwinds it exactly
/// ([`check_unwinding`]); in the executable, `__unwind_info` gives each
/// function the same encoding from its first byte to its last. Gives how
/// many registers the prologues saved.
pub fn check_object_unwinding(arch: Arch, obj: &Object, file: &[u8], exe: Option<&Linked>) -> usize {
    let entries = compact_entries(file);
    assert_eq!(entries.len(), obj.functions.len(), "an entry per function");
    let linked = exe.map(|exe| (exe, exe.unwind_info(), exe.image_base()));
    let mut saved = 0;
    for f in &obj.functions {
        let symbol = macho::symbol_name(&f.name);
        let entry = entries.iter().find(|e| e.function == symbol).unwrap_or_else(|| panic!("no entry for {symbol}"));
        assert_eq!(entry.length as usize, f.code.len(), "{symbol}");
        assert_eq!(entry.personality.is_some(), entry.lsda.is_some(), "{symbol}");
        saved += check_unwinding(arch, &f.name, &f.code, entry.encoding).len();
        if let Some((exe, info, base)) = &linked {
            let offset = (exe.address(&f.name).unwrap() - base) as u32;
            let personality = 0x3000_0000;
            for at in [offset, offset + f.code.len() as u32 - 1] {
                assert_eq!(info.encoding(at) & !personality, entry.encoding, "{symbol} in __unwind_info");
            }
        }
    }
    saved
}

/// C++ whose functions catch exceptions: a catch of `int`, a catch of all
/// (`catcher`), a cleanup (`cleanup`), and functions without landing pads.
pub const EXCEPTIONS_CPP: &str = "extern void g(int);
int leaf(int a) { return a + 1; }
int catcher(int a) { try { g(a); } catch (int e) { return e; } catch (...) { return -1; } return 0; }
struct D { ~D(); };
void cleanup(int a) { D d; g(a); }
";

/// Compiles C++ for macOS with clang: the bytes of the object.
pub fn clang_cxx(dir: &TempDir, arch: Arch, name: &str, source: &str) -> Vec<u8> {
    let (cpp, o) = (dir.0.join(format!("{name}.cpp")), dir.0.join(format!("{name}.o")));
    std::fs::write(&cpp, source).unwrap();
    let target = format!("--target={}-apple-macos13", clang_arch(arch));
    let out = Command::new("clang").args([target.as_str(), "-O1", "-c"]).arg(&cpp).arg("-o").arg(&o).output().unwrap();
    assert!(out.status.success(), "clang {name}.cpp: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(&o).unwrap()
}

/// What the tables of exceptions of an object hold, as the linker reads
/// them: the functions with language-specific data and their personality,
/// the relocations of `__gcc_except_tab` (its kinds and symbols), and the
/// flags and alignment of that section and of `__compact_unwind`.
#[derive(Debug, PartialEq, Eq)]
pub struct Exceptions {
    pub guarded: BTreeSet<String>,
    pub personalities: BTreeSet<String>,
    pub type_relocs: BTreeSet<(u8, bool, bool, u8)>,
    pub sections: Vec<(String, u32, u32)>,
}

pub fn exceptions(file: &[u8]) -> Exceptions {
    let info = macho::read(file).unwrap();
    let entries = compact_entries(file);
    let table = info.sections.iter().find(|s| s.name == "__gcc_except_tab").expect("__gcc_except_tab");
    for e in &entries {
        // The data of a function is in the section, as its bit says.
        assert_eq!(e.encoding & 0x4000_0000 != 0, e.lsda.is_some(), "{}", e.function);
        if let Some(lsda) = e.lsda {
            assert!((table.addr..table.addr + table.size).contains(&lsda), "{}", e.function);
        }
    }
    Exceptions {
        guarded: entries.iter().filter(|e| e.lsda.is_some()).map(|e| e.function.clone()).collect(),
        personalities: entries.iter().filter_map(|e| e.personality.clone()).collect(),
        type_relocs: table.relocs.iter().map(|r| (r.kind, r.pcrel, r.external, r.length)).collect(),
        sections: info
            .sections
            .iter()
            .filter(|s| ["__gcc_except_tab", "__compact_unwind"].contains(&s.name.as_str()))
            .map(|s| (format!("{},{}", s.segment, s.name), s.flags, s.align))
            .collect(),
    }
}

/// The exceptions of an object of RYVEX compiled from
/// `ryvex-ir/tests/unwind.ry-ir`: `@guarded` and `@main` have landing pads
/// and the personality of C++, `@write_all` a personality it does not need;
/// the types are reached through the global offset table, as clang reaches
/// them for [`EXCEPTIONS_CPP`]. Linked, `__unwind_info` names the
/// personality once, by an entry of `__got` the loader binds, and gives each
/// function with data the place of its data.
pub fn check_exceptions(arch: Arch, file: &[u8], exe: Option<&Linked>) {
    let ours = exceptions(file);
    let names = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    assert_eq!(ours.guarded, names(&["_guarded", "_main"]));
    assert_eq!(ours.personalities, names(&["___gxx_personality_v0"]));
    let info = macho::read(file).unwrap();
    let table = info.sections.iter().find(|s| s.name == "__gcc_except_tab").unwrap();
    let types: BTreeSet<String> = table.relocs.iter().map(|r| info.symbols[r.symbol as usize].name.clone()).collect();
    assert_eq!(types, names(&["__ZTIi", "__ZTId"]));
    if have("clang") {
        let dir = TempDir::new(&format!("exceptions-{}", arch.name()));
        let theirs = exceptions(&clang_cxx(&dir, arch, "exceptions", EXCEPTIONS_CPP));
        assert_eq!(theirs.guarded, names(&["__Z7catcheri", "__Z7cleanupi"]));
        assert_eq!(ours.personalities, theirs.personalities);
        assert_eq!(ours.type_relocs, theirs.type_relocs);
        assert_eq!(ours.sections, theirs.sections);
    }
    let Some(exe) = exe else { return };
    let unwind = exe.unwind_info();
    let base = exe.image_base();
    assert_eq!(unwind.personalities.len(), 1, "{unwind:?}");
    assert_eq!(exe.section_of(base + unwind.personalities[0] as u64), Some("__got"));
    let table_in_exe = exe.info.sections.iter().find(|s| s.name == "__gcc_except_tab").unwrap().addr;
    let mut found = vec![];
    for e in compact_entries(file) {
        let name = e.function.strip_prefix('_').unwrap().to_string();
        let name = name.as_str();
        let offset = (exe.address(name).unwrap() - base) as u32;
        let encoding = unwind.encoding(offset);
        assert_eq!(encoding & 0xcfff_ffff, e.encoding, "{name}");
        match e.lsda {
            Some(lsda) => {
                assert_eq!(encoding & 0x3000_0000, 0x1000_0000, "{name}: the first personality");
                let at = (table_in_exe + (lsda - table.addr) - base) as u32;
                assert!(unwind.lsdas.contains(&(offset, at)), "{name}: {:?}", unwind.lsdas);
                found.push(name.to_string());
            }
            None => assert_eq!(encoding & 0x3000_0000, 0, "{name}"),
        }
    }
    assert_eq!(unwind.lsdas.len(), found.len());
    if have("llvm-objdump") {
        let dir = TempDir::new(&format!("bind-{}", arch.name()));
        std::fs::write(dir.0.join("a.out"), &exe.file).unwrap();
        let out = Command::new("llvm-objdump").args(["--macho", "--bind"]).arg(dir.0.join("a.out")).output().unwrap();
        let binds = String::from_utf8_lossy(&out.stdout);
        // From libc++, which re-exports libc++abi: libSystem has none of them.
        for symbol in ["___gxx_personality_v0", "__ZTIi", "__ZTId"] {
            assert!(
                binds.lines().any(|l| l.contains("__got") && l.contains(" libc++ ") && l.ends_with(symbol)),
                "{symbol}: {binds}"
            );
        }
    }
}
