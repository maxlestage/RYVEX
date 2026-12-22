//! `ryvex cc -S` for the targets of ELF: the assembly of the object `-c`
//! writes, which clang assembles (`clang -c x.s`) into the same object.
//!
//! - For each architecture whose objects the listing gives (x86-64,
//!   AArch64, i686, ARMv7 in A32 and Thumb-2, RISC-V 64 and 32, PowerPC64
//!   in ELFv2 and ELFv1, s390x, LoongArch64, SPARC64), C programs of
//!   `ryvex-c/tests/c` and one of constructors and destructors, weak,
//!   hidden and static functions, `.bss` and addresses in data, at `-O2`
//!   and at `-O0 -g -fPIC`, and for Android on five of them one of the
//!   thread-local variables of ELF: the sections of the two objects have the
//!   same bytes, flags, types and alignments; their symbols the same name,
//!   binding, type, visibility, size, section and value; their relocations
//!   the same place, type, symbol and addend. What an assembler adds of its
//!   own is left out: the symbols of the sections and the mapping symbols,
//!   the attributes of RISC-V, the strings of the debugging information
//!   marked for merging; the temporary labels of RYVEX (`.L...`) it
//!   keeps only where relocations name them. A relocation names the same
//!   address in both: a local symbol, or the section at its place (where
//!   the records have no addend, i686 and ARMv7, with the addend in the
//!   bytes). The architectures that the clang of this machine does not
//!   assemble for are skipped, with a message.
//! - Programs built through the listing (`-S`, `clang -c`, linked) print
//!   what those built through `-c` print, and end the same (at `-O0`,
//!   `-O2`, and `-O1 -g`, whose debugging information `llvm-dwarfdump
//!   --verify` accepts once linked): on x86-64,
//!   linked with the C library and run here; on AArch64 under QEMU, linked
//!   by `ld.lld` with a start of their own (the programs that need no C
//!   library), and with the C library of the target where
//!   `RYVEX_CROSS_ROOT` has it; on i686 and ARMv7, whose addends are in the
//!   bytes, with the C library of `RYVEX_CROSS_ROOT` under QEMU.

use ryvex_codegen::listing::{self, Elf};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const RYVEX: &str = env!("CARGO_BIN_EXE_ryvex");

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("asm-{name}-{}", std::process::id()));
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

/// The C programs of the front-end's tests.
fn program(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/c").join(name)
}

/// Constructors and destructors, weak, hidden and static functions, a
/// pointer to one, `.bss`, addresses in data, and `_Thread_local` where C
/// has it on Linux.
const FEATURES: &str = r#"#include <stdio.h>
#if defined __x86_64__ || defined __i386__ || defined __aarch64__ || defined __arm__ || \
    (defined __riscv && __riscv_xlen == 64)
#define EACH_THREAD _Thread_local
#else
#define EACH_THREAD
#endif
EACH_THREAD int tcount = 3;
EACH_THREAD int tzero;
static int counter;
int big[1000];
const char *names[] = {"alpha", "beta", "gamma"};
static int (*fp)(int);
__attribute__((weak)) int maybe(int x) { return x + 1; }
__attribute__((visibility("hidden"))) int helper(int x) { return x * 2; }
static int twice(int x) { return 2 * x; }
__attribute__((constructor)) static void setup(void) { counter = 5; fp = twice; }
__attribute__((destructor)) static void done(void) { counter = 0; }
int main(int argc, char **argv) {
    tcount += argc;
    tzero += 2;
    big[999] = 7;
    printf("%s %d %d %d %d %d %d\n", names[argc % 3], counter, tcount, tzero, maybe(1), helper(3), fp(big[999]));
    return argc + 2;
}
"#;

/// The thread-local variables of ELF, for Android from API level 29 on,
/// without the C library: their sections `.tdata` and `.tbss`, their
/// symbols and the relocations of their models.
const THREAD_LOCALS: &str = r#"_Thread_local int tl = 4;
_Thread_local int tz;
static const char *msg[] = {"a", "bb", "ccc"};
int counter;
__attribute__((constructor)) static void init(void) { counter = 3; }
int pick(int i) { tz += i; return (int)__builtin_strlen(msg[i % 3]) + tl + tz + counter; }
int main(int argc, char **argv) { return pick(argc); }
"#;

/// Runs `ryvex cc` in `dir`; its output when it succeeds.
fn ryvex(dir: &TempDir, args: &[&str]) -> Result<Output, String> {
    let out = Command::new(RYVEX).arg("cc").args(args).current_dir(&dir.0).output().unwrap();
    if out.status.success() {
        Ok(out)
    } else {
        Err(format!("ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr)))
    }
}

fn works(tool: &str, args: &[&str]) -> bool {
    Command::new(tool).args(args).output().is_ok_and(|o| o.status.success())
}

/// The clangs to try, newest first.
const CLANGS: &[&str] = &["clang", "clang-21", "clang-20", "clang-19", "clang-18"];

/// The clangs here that assemble for `triple`, each version once: the
/// listing is assembled by each (clang 18 and later ones relocate
/// differently against local symbols).
fn assemblers(dir: &TempDir, triple: &str) -> Vec<&'static str> {
    let probe = dir.path("probe.s");
    std::fs::write(&probe, "\t.text\n\t.byte 0\n").unwrap();
    let mut versions = BTreeSet::new();
    let mut found = vec![];
    for clang in CLANGS {
        let assembles = Command::new(clang)
            .arg(format!("--target={triple}"))
            .arg("-c")
            .arg(&probe)
            .arg("-o")
            .arg(dir.path("probe.o"))
            .output()
            .is_ok_and(|o| o.status.success());
        let version = Command::new(clang).arg("--version").output().map(|o| o.stdout).unwrap_or_default();
        if assembles && versions.insert(version) {
            found.push(*clang);
        }
    }
    if found.is_empty() {
        eprintln!("{triple}: no clang here assembles for it: not compared");
    }
    found
}

/// Assembles `source` with `clang` for `triple`.
fn assemble(dir: &TempDir, clang: &str, triple: &str, source: &str, object: &str) -> Result<(), String> {
    let out = Command::new(clang)
        .arg(format!("--target={triple}"))
        .args(["-c", source, "-o", object])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{clang} --target={triple} -c {source}: {}", String::from_utf8_lossy(&out.stderr)))
    }
}

/// A section, as compared.
#[derive(Debug, PartialEq, Eq)]
struct Section {
    kind: u32,
    flags: u64,
    align: u64,
    size: u64,
    bytes: Vec<u8>,
}

/// A symbol, as compared: name, binding, type, visibility, size, section,
/// value.
type Symbol = (String, u8, u8, u8, u64, String, u64);

/// A relocation, as compared: its place, its type, what it names (a
/// symbol, or a section at the place of a local symbol in it) and the
/// address there.
type Reloc = (u64, u32, String, i64);

/// What the comparison reads of an object.
struct Normal {
    flags: u32,
    osabi: u8,
    sections: BTreeMap<String, Section>,
    symbols: BTreeSet<Symbol>,
    relocs: BTreeMap<String, Vec<Reloc>>,
}

/// Whether the addend of a relocation without an addend in its record is a
/// word of the bytes it patches (the other relocations of ARM keep their
/// symbol, and their addend stays in the bytes compared).
fn word_addend(machine: u16, kind: u32) -> bool {
    machine == listing::EM_386 || (machine == listing::EM_ARM && matches!(kind, 2 | 3 | 42))
}

fn normalize(elf: &Elf) -> Normal {
    let is_mapping = |name: &str| name.starts_with('$') && name.len() >= 2;
    let mut sections = BTreeMap::new();
    let mut relocs = BTreeMap::new();
    for sec in elf.sections.iter().skip(1) {
        if matches!(sec.kind, listing::SHT_SYMTAB | listing::SHT_STRTAB | listing::SHT_REL | listing::SHT_RELA) {
            continue;
        }
        let mut bytes = sec.data.clone();
        let mut list = vec![];
        for r in &sec.relocs {
            let mut addend = r.addend.unwrap_or(0);
            if r.addend.is_none() && word_addend(elf.machine, r.kind) {
                // The addend in the bytes, which are compared without it.
                let at = r.offset as usize;
                let field: [u8; 4] = bytes[at..at + 4].try_into().unwrap();
                let word = if elf.big { u32::from_be_bytes(field) } else { u32::from_le_bytes(field) };
                let (value, kept) = if elf.machine == listing::EM_ARM && r.kind == 42 {
                    (((word << 1) as i32 >> 1) as i64, word & 0x8000_0000)
                } else {
                    (word as i32 as i64, 0)
                };
                addend = value;
                let kept = if elf.big { kept.to_be_bytes() } else { kept.to_le_bytes() };
                bytes[at..at + 4].copy_from_slice(&kept);
            }
            let s = &elf.symbols[r.symbol as usize];
            let local = s.bind == listing::STB_LOCAL && elf.place(r.symbol).is_some();
            let name = match elf.place(r.symbol) {
                _ if r.symbol == 0 => String::new(),
                Some((section, value)) if local || s.kind == listing::STT_SECTION => {
                    addend += value as i64;
                    format!("section {section}")
                }
                _ => s.name.clone(),
            };
            list.push((r.offset, r.kind, name, addend));
        }
        list.sort();
        if !list.is_empty() {
            relocs.insert(sec.name.clone(), list);
        }
        let section = Section { kind: sec.kind, flags: sec.flags, align: sec.align.max(1), size: sec.size, bytes };
        sections.insert(sec.name.clone(), section);
    }
    let mut symbols = BTreeSet::new();
    for s in elf.symbols.iter().skip(1) {
        if matches!(s.kind, listing::STT_SECTION | listing::STT_FILE) || is_mapping(&s.name) {
            continue;
        }
        let section = match elf.sections.get(s.shndx as usize) {
            Some(sec) if s.shndx != 0 && s.shndx < 0xff00 => sec.name.clone(),
            _ => format!("{:#x}", s.shndx),
        };
        symbols.insert((s.name.clone(), s.bind, s.kind, s.visibility, s.size, section, s.value));
    }
    Normal { flags: elf.flags, osabi: elf.osabi, sections, symbols, relocs }
}

/// The differences between the object `-c` writes (`c`) and the one
/// assembled from the listing (`s`), none when they are the same.
fn differences(c: &[u8], s: &[u8]) -> Vec<String> {
    let (ce, se) = (Elf::parse(c).unwrap(), Elf::parse(s).unwrap());
    let (c, s) = (normalize(&ce), normalize(&se));
    let machine = ce.machine;
    let mut out = vec![];
    // The flags an assembler takes from its command line or its version,
    // not from the file: those of the floats of ARM, of the compressed
    // instructions of RISC-V, and EF_SPARC_SUN_US1, which the SPARC
    // assembler of clang 21 sets for the UltraSPARC extensions and that of
    // clang 18 does not.
    let ignored = match machine {
        listing::EM_ARM => 0x400,
        listing::EM_RISCV => 1,
        listing::EM_SPARCV9 => 0x200,
        _ => 0,
    };
    if (c.flags | ignored) != (s.flags | ignored) || c.osabi != s.osabi {
        out.push(format!("e_flags {:#x} and {:#x}, OS/ABI {} and {}", c.flags, s.flags, c.osabi, s.osabi));
    }
    for (name, a) in &c.sections {
        let Some(b) = s.sections.get(name) else {
            out.push(format!("{name}: not assembled"));
            continue;
        };
        if machine == listing::EM_ARM && a.kind == listing::SHT_ARM_ATTRIBUTES {
            // The attributes of RYVEX, those clang gives of its own being
            // zeros (none).
            let given = |bytes: &[u8]| -> BTreeSet<(u64, listing::Attribute)> {
                let list = listing::build_attributes(bytes, ce.big).unwrap();
                list.into_iter().filter(|(_, v)| *v != listing::Attribute::Int(0)).collect()
            };
            if given(&a.bytes) != given(&b.bytes) {
                out.push(format!("{name}: other attributes: {:?} and {:?}", given(&a.bytes), given(&b.bytes)));
            }
            continue;
        }
        // LLVM types `.eh_frame` of x86-64 SHT_X86_64_UNWIND; the code of
        // ARM is aligned on 4 bytes at least in its default `.text`.
        let unwind = machine == listing::EM_X86_64 && name == ".eh_frame" && b.kind == listing::SHT_X86_64_UNWIND;
        let aligned = a.align == b.align || (name == ".text" && b.align >= a.align && b.align <= 4);
        // The strings assemblers merge, whatever the object says.
        let merged = listing::MERGED_STRINGS.contains(&name.as_str())
            && a.flags == 0
            && b.flags == listing::SHF_MERGE | listing::SHF_STRINGS;
        if (a.kind != b.kind && !unwind) || (a.flags != b.flags && !merged) || !aligned || a.size != b.size {
            out.push(format!(
                "{name}: type {:#x} flags {:#x} align {} size {} and type {:#x} flags {:#x} align {} size {}",
                a.kind, a.flags, a.align, a.size, b.kind, b.flags, b.align, b.size
            ));
        }
        if a.bytes != b.bytes {
            let at = a.bytes.iter().zip(&b.bytes).position(|(x, y)| x != y).unwrap_or(0);
            out.push(format!("{name}: other bytes, from {at:#x}"));
        }
    }
    for (name, b) in &s.sections {
        if !c.sections.contains_key(name) && b.size != 0 && name != ".riscv.attributes" {
            out.push(format!("{name}: only in the assembled object"));
        }
    }
    // The temporary labels: in the assembled object, as in the other or
    // not at all.
    let temporary = |s: &Symbol| s.0.starts_with(".L");
    let keep = |set: &BTreeSet<Symbol>| set.iter().filter(|s| !temporary(s)).cloned().collect::<BTreeSet<_>>();
    for x in keep(&c.symbols).symmetric_difference(&keep(&s.symbols)) {
        let which = if c.symbols.contains(x) { "-c" } else { "the listing" };
        out.push(format!("symbol only in the object of {which}: {x:?}"));
    }
    for x in s.symbols.iter().filter(|s| temporary(s) && !c.symbols.contains(*s)) {
        out.push(format!("temporary label not in the object of -c: {x:?}"));
    }
    for name in c.relocs.keys().chain(s.relocs.keys()).collect::<BTreeSet<_>>() {
        let (a, b) = (c.relocs.get(name.as_str()), s.relocs.get(name.as_str()));
        if a != b {
            let (a, b) = (a.cloned().unwrap_or_default(), b.cloned().unwrap_or_default());
            let first = a.iter().zip(&b).find(|(x, y)| x != y);
            out.push(format!("{name}: relocations {} and {}, first apart: {first:?}", a.len(), b.len()));
        }
    }
    out
}

/// A target whose objects the listing gives.
struct Target {
    triple: &'static str,
    /// The options of the builds, beyond those compared for all.
    extra: &'static [&'static str],
}

const TARGETS: &[Target] = &[
    Target { triple: "x86_64-linux-gnu", extra: &[] },
    Target { triple: "aarch64-linux-gnu", extra: &[] },
    Target { triple: "i686-linux-gnu", extra: &[] },
    Target { triple: "arm-linux-gnueabihf", extra: &[] },
    Target { triple: "armv7-linux-gnueabihf", extra: &["-mthumb"] },
    Target { triple: "riscv64-linux-gnu", extra: &[] },
    Target { triple: "riscv32-linux-gnu", extra: &[] },
    Target { triple: "powerpc64le-linux-gnu", extra: &[] },
    Target { triple: "powerpc64-linux-gnu", extra: &[] },
    Target { triple: "s390x-linux-gnu", extra: &[] },
    Target { triple: "loongarch64-linux-gnu", extra: &[] },
    Target { triple: "sparc64-linux-gnu", extra: &[] },
];

/// The targets of Android whose objects have the thread-local variables of
/// ELF.
const ANDROID: &[&str] = &[
    "aarch64-linux-android35",
    "x86_64-linux-android35",
    "armv7a-linux-androideabi35",
    "i686-linux-android35",
    "riscv64-linux-android35",
];

/// The programs compared on every target.
const PROGRAMS: &[&str] = &["sorting.c", "strings.c", "structs.c", "varargs.c", "floats.c", "globals.c", "simd.c"];

/// The object of `ryvex cc -c` and the one assembled from `ryvex cc -S`, for
/// a C file with options.
fn both(
    dir: &TempDir,
    clang: &str,
    triple: &str,
    file: &Path,
    options: &[&str],
    name: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let target = format!("--target={triple}");
    let file = file.to_str().unwrap();
    let (c, s, o) = (format!("{name}.c.o"), format!("{name}.s"), format!("{name}.s.o"));
    let mut args = vec![target.as_str(), "-c", file, "-o", &c];
    args.extend(options);
    ryvex(dir, &args)?;
    let mut args = vec![target.as_str(), "-S", file, "-o", &s];
    args.extend(options);
    ryvex(dir, &args)?;
    assemble(dir, clang, triple, &s, &o)?;
    Ok((std::fs::read(dir.path(&c)).unwrap(), std::fs::read(dir.path(&o)).unwrap()))
}

#[test]
fn the_listing_assembles_into_the_object() {
    let dir = TempDir::new("objects");
    let features = dir.path("features.c");
    std::fs::write(&features, FEATURES).unwrap();
    let thread_locals = dir.path("thread_locals.c");
    std::fs::write(&thread_locals, THREAD_LOCALS).unwrap();
    let mut failures = vec![];
    let mut compared = 0;
    let android = ANDROID.iter().map(|&triple| (Target { triple, extra: &[] }, true));
    for (t, android) in TARGETS.iter().map(|t| (Target { triple: t.triple, extra: t.extra }, false)).chain(android) {
        let files: Vec<PathBuf> = match android {
            true => vec![thread_locals.clone()],
            false => PROGRAMS.iter().map(|p| program(p)).chain([features.clone()]).collect(),
        };
        for (clang, options) in
            assemblers(&dir, t.triple).into_iter().flat_map(|c| [(c, &["-O2"][..]), (c, &["-O0", "-g", "-fPIC"])])
        {
            for file in &files {
                let options: Vec<&str> = options.iter().chain(t.extra).copied().collect();
                let stem = file.file_stem().unwrap().to_str().unwrap();
                let name = format!("{stem}-{}-{clang}", t.triple);
                let what = format!("{} {options:?} {stem}.c ({clang})", t.triple);
                match both(&dir, clang, t.triple, file, &options, &name) {
                    Err(e) => failures.push(format!("{what}: {e}")),
                    Ok((c, s)) => {
                        compared += 1;
                        let d = differences(&c, &s);
                        if !d.is_empty() {
                            failures.push(format!("{what}:\n    {}", d.join("\n    ")));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} of {compared}:\n{}", failures.len(), failures.join("\n"));
    eprintln!("{compared} objects compared");
}

/// `-S -o -` writes the listing to the standard output; for macOS and
/// Windows, whose objects are not of ELF, for 64-bit MIPS, and with
/// `-emit-ir`, the module of the IR.
#[test]
fn the_listing_goes_where_it_is_asked() {
    let dir = TempDir::new("output");
    let file = program("recursion.c");
    let file = file.to_str().unwrap();
    let out = ryvex(&dir, &["--target=aarch64-linux-gnu", "-S", "-O1", file, "-o", "-"]).unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("\t.section\t.text,\"ax\",@progbits\n") && text.contains("\t.inst\t0x"), "{text}");
    assert!(text.contains("\t.globl\tmain\n\t.type\tmain,@function\n"), "{text}");
    ryvex(&dir, &["--target=armv7-linux-gnueabihf", "-mthumb", "-S", file]).unwrap();
    let text = std::fs::read_to_string(dir.path("recursion.s")).unwrap();
    assert!(text.contains("\t.thumb_func\n") && text.contains("\t.inst.w\t0x"), "{text}");
    assert!(text.contains("\t.eabi_attribute\t") && !text.contains(".section\t.ARM.attributes"), "{text}");
    for (target, ir) in [
        ("mips64el-linux-gnuabi64", None),
        ("x86_64-windows-msvc", None),
        ("aarch64-apple-darwin", None),
        ("x86_64-linux-gnu", Some("-emit-ir")),
    ] {
        let mut args = vec![format!("--target={target}"), "-S".into(), file.into(), "-o".into(), "-".into()];
        args.extend(ir.map(String::from));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = ryvex(&dir, &args).unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.starts_with("; recursion.c, for") || text.contains("fn @main"), "{target}: {text}");
    }
}

/// What a program prints and how it ends.
fn ran(out: Output) -> (Option<i32>, String) {
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs an executable under QEMU, with the libraries of `root` (`-L`).
fn qemu(dir: &TempDir, qemu: &str, root: Option<&Path>, exe: &str) -> (Option<i32>, String) {
    let mut command = Command::new(qemu);
    if let Some(root) = root {
        command.arg("-L").arg(root);
    }
    ran(command.arg(dir.path(exe)).args(["one", "two"]).current_dir(&dir.0).output().unwrap())
}

/// `llvm-dwarfdump --verify` on an executable, when it is installed: the
/// debugging information of the listing, its strings merged by the linker,
/// reads as that of the object.
fn verify(exe: &Path) -> Result<(), String> {
    if !works("llvm-dwarfdump", &["--version"]) {
        return Ok(());
    }
    let out = Command::new("llvm-dwarfdump").arg("--verify").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && text.contains("No errors.") {
        Ok(())
    } else {
        Err(format!("llvm-dwarfdump --verify {}: {text}", exe.display()))
    }
}

/// The start of an AArch64 program without a C library: `main(argc, argv)`,
/// then `exit_group` with its result.
const A64_START: &str = "\t.text\n\t.globl _start\n_start:\n\tldr x0, [sp]\n\tadd x1, sp, #8\n\tbl main\n\
                         \tmov x8, #94\n\tsvc #0\n";

/// The root of the C library of a triple under `RYVEX_CROSS_ROOT`, if it is
/// there.
fn cross_library(triple: &str) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("RYVEX_CROSS_ROOT").unwrap_or_else(|| "/".into()));
    let dir = root.join("usr").join(triple);
    dir.join("lib").join("crti.o").is_file().then_some(dir)
}

#[test]
fn programs_built_through_the_listing_run_the_same() {
    let dir = TempDir::new("programs");
    std::fs::write(dir.path("features.c"), FEATURES).unwrap();
    std::fs::write(dir.path("start.s"), A64_START).unwrap();
    let mut programs: Vec<PathBuf> =
        ["sorting.c", "strings.c", "structs.c", "varargs.c", "recursion.c", "hashtable.c", "matmul.c", "calc.c"]
            .iter()
            .map(|p| program(p))
            .collect();
    programs.push(dir.path("features.c"));
    let host = cfg!(target_os = "linux") && std::env::consts::ARCH == "x86_64";
    let mut ran_some = vec![];
    // (triple, QEMU, how it is linked: "cc" by ryvex cc with the C library,
    // "start" by ld.lld with `A64_START`).
    let mut ways: Vec<(&str, Option<&str>, &str)> = vec![];
    if host && works("cc", &["--version"]) {
        ways.push(("x86_64-linux-gnu", None, "cc"));
    } else {
        eprintln!("x86-64: not this machine, or no system C compiler: not run");
    }
    let has = |qemu: &str| {
        let found = works(qemu, &["--version"]);
        if !found {
            eprintln!("no {qemu}: its programs are not run");
        }
        found
    };
    if has("qemu-aarch64") {
        if works("ld.lld", &["--version"]) {
            ways.push(("aarch64-linux-gnu", Some("qemu-aarch64"), "start"));
        }
        if cross_library("aarch64-linux-gnu").is_some() {
            ways.push(("aarch64-linux-gnu", Some("qemu-aarch64"), "cc"));
        } else {
            eprintln!("aarch64-linux-gnu: no C library under RYVEX_CROSS_ROOT: its programs that need it are not run");
        }
    }
    for (triple, emulator) in [("i686-linux-gnu", "qemu-i386"), ("arm-linux-gnueabihf", "qemu-arm")] {
        if !has(emulator) {
            continue;
        }
        if cross_library(triple).is_some() {
            ways.push((triple, Some(emulator), "cc"));
        } else {
            eprintln!("{triple}: no C library under RYVEX_CROSS_ROOT: its programs are not run");
        }
    }
    let mut failures = vec![];
    for (triple, emulator, link) in ways {
        let target = format!("--target={triple}");
        for clang in assemblers(&dir, triple) {
            if link == "start" {
                assemble(&dir, clang, triple, "start.s", "start.o").unwrap();
            }
            for file in &programs {
                for options in [&["-O0"][..], &["-O2"], &["-O1", "-g"]] {
                    let stem = file.file_stem().unwrap().to_str().unwrap();
                    let level = options.join("");
                    let name = format!("{stem}-{triple}{level}-{link}-{clang}");
                    let what = format!("{triple} {options:?} {stem}.c, assembled by {clang}, linked by {link}");
                    let built = (|| -> Result<Vec<(Option<i32>, String)>, String> {
                        let (c, _) = both(&dir, clang, triple, file, options, &name)?;
                        let undefined =
                            Elf::parse(&c).unwrap().symbols.iter().any(|s| s.shndx == 0 && !s.name.is_empty());
                        if link == "start" && undefined {
                            // It needs the C library.
                            return Ok(vec![]);
                        }
                        let mut results = vec![];
                        for from in ["c", "s"] {
                            let exe = format!("{name}.{from}");
                            let object = format!("{name}.{from}.o");
                            if link == "start" {
                                let out = Command::new("ld.lld")
                                    .args(["-static", "start.o", &object, "-o", &exe])
                                    .current_dir(&dir.0)
                                    .output()
                                    .unwrap();
                                if !out.status.success() {
                                    return Err(format!("ld.lld: {}", String::from_utf8_lossy(&out.stderr)));
                                }
                            } else {
                                ryvex(&dir, &[&target, &object, "-o", &exe])?;
                            }
                            if options.contains(&"-g") {
                                verify(&dir.path(&exe))?;
                            }
                            results.push(match emulator {
                                None => ran(Command::new(dir.path(&exe)).args(["one", "two"]).output().unwrap()),
                                Some(q) => qemu(&dir, q, cross_library(triple).as_deref(), &exe),
                            });
                        }
                        Ok(results)
                    })();
                    match built {
                        Err(e) => failures.push(format!("{what}: {e}")),
                        Ok(results) if results.is_empty() => {}
                        Ok(results) => {
                            let (c, s) = (&results[0], &results[1]);
                            if c != s || c.0.is_none() || c.1.is_empty() {
                                failures.push(format!("{what}: -c gives {c:?}, -S gives {s:?}"));
                            } else {
                                ran_some.push(what);
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    eprintln!("{} programs ran the same:\n  {}", ran_some.len(), ran_some.join("\n  "));
}
