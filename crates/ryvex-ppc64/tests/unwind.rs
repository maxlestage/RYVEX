//! The unwinding tables of PowerPC64 objects, of both byte orders.
//! `llvm-dwarfdump` reads the rules of every function back from
//! `.eh_frame`: at each instruction they must say what the code of the
//! prologue and of the epilogues has done, as the instructions themselves
//! are decoded here. Then a program whose panics cross frames of RYVEX is
//! linked by rustc with the standard library for little-endian PowerPC64,
//! whose unwinder and personality read the tables, and runs under
//! qemu-ppc64le. A test is skipped, with a message, when a tool is missing.

use ryvex_codegen::Backend;
use ryvex_ir::{ByteOrder, Module, parse, verify};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const QEMU: &str = "qemu-ppc64le";
const TARGET: &str = "powerpc64le-unknown-linux-musl";

const R0: u8 = 0;
const SP: u8 = 1;
const TOC: u8 = 2;
const FP: u8 = 31;
/// The link register, by its DWARF number.
const LR: u8 = 65;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-ppc64-eh-{name}-{}", std::process::id()));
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

fn works(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd).args(args).output().is_ok_and(|o| o.status.success())
}

fn tool(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap_or_else(|e| panic!("{cmd}: {e}"));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{cmd} {}:\n{text}{}", args.join(" "), String::from_utf8_lossy(&out.stderr));
    text
}

/// The entry of a function in `.eh_frame`, as `llvm-dwarfdump --eh-frame`
/// reads it: where the function starts and ends, whether it has a table of
/// landing pads, and the rules from each address on.
struct Entry {
    start: u64,
    end: u64,
    lsda: bool,
    rows: Vec<(u64, String)>,
}

fn entries(object: &Path) -> Vec<Entry> {
    let text = tool("llvm-dwarfdump", &["--eh-frame", object.to_str().unwrap()]);
    let mut out: Vec<Entry> = vec![];
    let mut in_fde = false;
    for line in text.lines() {
        if let Some(at) = line.find(" FDE cie=") {
            let range = line[at..].split("pc=").nth(1).expect("a range");
            let (start, end) = range.split_once("...").expect("a range");
            let hex = |s: &str| u64::from_str_radix(s.trim(), 16).unwrap();
            out.push(Entry { start: hex(start), end: hex(end), lsda: false, rows: vec![] });
            in_fde = true;
        } else if line.contains(" CIE") && !line.starts_with(' ') {
            in_fde = false;
        } else if in_fde && line.trim_start().starts_with("LSDA Address:") {
            out.last_mut().unwrap().lsda = true;
        } else if in_fde && let Some(row) = line.strip_prefix("  0x") {
            let (at, rule) = row.split_once(": ").expect("a row");
            out.last_mut().unwrap().rows.push((u64::from_str_radix(at, 16).unwrap(), rule.to_string()));
        }
    }
    out
}

/// The name `llvm-dwarfdump` gives a register of PowerPC64.
fn name(reg: u8) -> String {
    match reg {
        0..32 => format!("X{reg}"),
        LR => "LR8".to_string(),
        _ => format!("F{}", reg - 32),
    }
}

/// A row of rules as `llvm-dwarfdump` prints it.
fn row(cfa: u8, saved: &BTreeMap<u8, i64>) -> String {
    let mut s = format!("CFA={}", name(cfa));
    let regs: Vec<String> = saved.iter().map(|(&r, &at)| format!("{}=[CFA{at:+}]", name(r))).collect();
    if !regs.is_empty() {
        s += ": ";
        s += &regs.join(", ");
    }
    s
}

/// A D-form instruction, its fields: the opcode (with the two low bits of a
/// DS form), the register, the base, the offset.
fn d_form(w: u32) -> (u32, u8, u8, i64) {
    let (op, t, a) = (w >> 26, ((w >> 21) & 31) as u8, ((w >> 16) & 31) as u8);
    let imm = (w & 0xffff) as u16 as i16 as i64;
    match op {
        // ld, std, stdu: the two low bits say which.
        58 | 62 => ((op << 2) | (w & 3), t, a, imm & !3),
        _ => (op << 2, t, a, imm),
    }
}

const LD: u32 = 58 << 2;
const STD: u32 = 62 << 2;
const STDU: u32 = (62 << 2) | 1;
const LFD: u32 = 50 << 2;
const STFD: u32 = 54 << 2;
const ADDI: u32 = 14 << 2;
const ADDIS: u32 = 15 << 2;
const ORI: u32 = 24 << 2;

const MFLR_R0: u32 = 0x7c08_02a6;
const MTLR_R0: u32 = 0x7c08_03a6;
const BLR: u32 = 0x4e80_0020;
/// `stdux r1, r1, r0`.
const STDUX: u32 = 0x7c21_016a;

fn enc(op: u32, t: u8, a: u8, imm: i64) -> u32 {
    ((op >> 2) << 26) | (op & 3) | ((t as u32) << 21) | ((a as u32) << 16) | (imm as u32 & 0xffff)
}

/// `mr rd, rs`, which is `or rd, rs, rs`.
fn mr(rd: u8, rs: u8) -> u32 {
    0x7c00_0378 | ((rs as u32) << 21) | ((rd as u32) << 16) | ((rs as u32) << 11)
}

/// The end of every epilogue: `mr r1, r31; ld r0, 16(r1); ld r31, -8(r1);
/// mtlr r0; blr`.
fn tail() -> [u32; 5] {
    [mr(SP, FP), enc(LD, R0, SP, 16), enc(LD, FP, SP, -8), MTLR_R0, BLR]
}

/// The rules each instruction of a function must have, from what its code
/// does: the prologue (`mflr r0; std r0, 16(r1); std r31, -8(r1);
/// mr r31, r1`, the frame by `stdu` or `stdux`, r2 below r31 when the
/// function calls others, then a store of each register it saves below
/// r31), the body, and the epilogues (a load of each register saved, of r2,
/// then [`tail`]). One that needs no frame has none, and no rule but those
/// of its entry.
fn expected(order: ByteOrder, code: &[u8]) -> Vec<String> {
    let words: Vec<u32> = code.chunks(4).map(|c| order.read(c) as u32).collect();
    if !words.contains(&MFLR_R0) {
        // Neither the link register, the stack pointer nor r31 is written.
        let moved = |w: &u32| {
            *w == MTLR_R0 || *w == STDUX || w & 3 == 1 && w >> 26 == 18 || {
                matches!(d_form(*w), (STDU | ADDI, SP, ..) | (STD | STFD | LD | LFD, _, SP | FP, _))
            }
        };
        assert!(!words.iter().any(moved), "{words:x?}");
        return vec![row(SP, &BTreeMap::new()); words.len()];
    }
    assert_eq!(words[..4], [MFLR_R0, enc(STD, R0, SP, 16), enc(STD, FP, SP, -8), mr(FP, SP)]);
    let mut out = vec![];
    let mut saved = BTreeMap::new();
    out.push(row(SP, &saved));
    out.push(row(SP, &saved));
    saved.insert(LR, 16);
    out.push(row(SP, &saved));
    saved.insert(FP, -8);
    out.push(row(SP, &saved));
    // The frame: its size in `stdu`, or in r0 for `stdux`.
    let mut i = 4;
    loop {
        out.push(row(FP, &saved));
        let w = words[i];
        i += 1;
        match d_form(w) {
            (STDU, SP, SP, _) => break,
            (ADDI, R0, 0, _) | (ADDIS, R0, 0, _) | (ORI, R0, R0, _) => {}
            _ if w == STDUX => break,
            _ => panic!("{w:#010x} in the prologue at {:#x}", 4 * (i - 1)),
        }
    }
    // Not in the header of the frame, where the unwinder of libgcc writes.
    let slot = match d_form(words[i]) {
        (STD, TOC, FP, slot) => Some(slot),
        _ => None,
    };
    if let Some(slot) = slot {
        out.push(row(FP, &saved));
        saved.insert(TOC, slot);
        i += 1;
    }
    while let (op @ (STD | STFD), r, FP, off) = d_form(words[i]) {
        out.push(row(FP, &saved));
        saved.insert(if op == STFD { r + 32 } else { r }, off);
        i += 1;
    }
    let body = saved.clone();
    let mut regs: Vec<(u8, i64)> =
        body.iter().map(|(&r, &o)| (r, o)).filter(|r| ![LR, FP, TOC].contains(&r.0)).collect();
    regs.sort_by_key(|r| -r.1);
    while i < words.len() {
        let toc = slot.filter(|&s| words[i] == enc(LD, TOC, FP, s) && words[i + 1..].starts_with(&tail()));
        if toc.is_some() || words[i..].starts_with(&tail()) {
            // The registers saved come back just before.
            let loads: Vec<(u8, i64)> = words[i - regs.len()..i]
                .iter()
                .map(|&w| match d_form(w) {
                    (LD, r, FP, off) => (r, off),
                    (LFD, r, FP, off) => (r + 32, off),
                    _ => panic!("{w:#010x} before an epilogue at {:#x}", 4 * i),
                })
                .collect();
            assert_eq!(loads, regs);
            assert_eq!(toc, slot, "the TOC pointer at {:#x}", 4 * i);
            let mut state = BTreeMap::from([(LR, 16), (FP, -8)]);
            if let Some(slot) = toc {
                state.insert(TOC, slot);
                out.push(row(FP, &state));
                state.remove(&TOC);
                i += 1;
            }
            out.push(row(FP, &state));
            out.push(row(SP, &state));
            out.push(row(SP, &state));
            state.remove(&FP);
            out.push(row(SP, &state));
            state.remove(&LR);
            out.push(row(SP, &state));
            i += 5;
        } else {
            out.push(row(FP, &body));
            i += 1;
        }
    }
    out
}

/// Writes the object of a module, reads its tables back and checks the
/// rules of every function against its code; the relocations of the tables
/// are those of the psABI for data relative to the place.
fn check_rules(order: ByteOrder, m: &Module, dir: &TempDir, name: &str) {
    let backend: &dyn Backend = if order == ByteOrder::Big { &ryvex_ppc64::Ppc64be } else { &ryvex_ppc64::Ppc64 };
    let obj = backend.compile(m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let path = dir.path(&format!("{name}.o"));
    std::fs::write(&path, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    let found = entries(&path);
    assert_eq!(found.len(), obj.functions.len(), "{name}: an entry per function");
    let mut checked = 0;
    for (f, e) in obj.functions.iter().zip(&found) {
        assert_eq!(e.end - e.start, f.code.len() as u64, "{name}: the range of @{}", f.name);
        let personality = m.function(&f.name).unwrap().uses_unwind();
        assert_eq!(e.lsda, personality, "{name}: the landing pads of @{}", f.name);
        for (i, want) in expected(order, &f.code).iter().enumerate() {
            let at = e.start + 4 * i as u64;
            let have = e.rows.iter().rev().find(|r| r.0 <= at).map(|r| r.1.as_str());
            assert_eq!(have, Some(want.as_str()), "{name}: @{} at {:#x}", f.name, at - e.start);
            checked += 1;
        }
    }
    assert!(checked > 0);
    let relocs = tool("llvm-readelf", &["-r", path.to_str().unwrap()]);
    let mut section = "";
    for line in relocs.lines() {
        if let Some(rest) = line.strip_prefix("Relocation section '") {
            section = rest.split('\'').next().unwrap();
        } else if line.starts_with("0000") {
            let ty = line.split_whitespace().nth(2).unwrap();
            match section {
                ".rela.eh_frame" | ".rela.gcc_except_table" => assert_eq!(ty, "R_PPC64_REL32", "{name}: {line}"),
                ".rela.data" => assert_eq!(ty, "R_PPC64_ADDR64", "{name}: {line}"),
                _ => {}
            }
        }
    }
    assert!(relocs.contains(".rela.eh_frame"), "{name}: {relocs}");
}

fn tables_tools() -> bool {
    let ok = works("llvm-dwarfdump", &["--version"]) && works("llvm-readelf", &["--version"]);
    if !ok {
        eprintln!("llvm-dwarfdump or llvm-readelf is missing: skipped");
    }
    ok
}

/// A function that keeps floats and integers across calls, one with a
/// frame too large for the immediate of `stdu`, one that calls nothing (no
/// TOC pointer to save), and the programs with landing pads, as they are
/// and optimized, for both byte orders.
#[test]
fn the_rules_say_what_the_code_does() {
    if !tables_tools() {
        return;
    }
    let dir = TempDir::new("rules");
    let large = "export fn @large(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 70000, 16
  store v0, v1
  v2:i64 = call @large(v0)
  v3:i64 = load v1
  v4:i64 = add v2, v3
  ret v4
}";
    let programs = [
        ("unwind", include_str!("../../ryvex-ir/tests/unwind.ry-ir").to_string()),
        ("panics", include_str!("../../ryvex-la64/tests/unwind/panics.ry-ir").to_string()),
        ("large", large.to_string()),
        (
            "leaf",
            "export fn @leaf(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = add v0, v0\n  ret v1\n}".to_string(),
        ),
    ];
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for (name, text) in &programs {
            let name = format!("{name}-{order:?}");
            let mut m = parse::module(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            verify::module(&m).unwrap();
            check_rules(order, &m, &dir, &name);
            ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
            verify::module(&m).unwrap();
            check_rules(order, &m, &dir, &format!("{name}-O2"));
        }
    }
}

/// `panics.ry-ir` with `panics.rs` (in `ryvex-la64/tests/unwind`): rustc
/// links the object of RYVEX with the standard library for little-endian
/// PowerPC64, statically, and the program runs under QEMU. Each panic runs
/// the landing block of RYVEX, which finds its values as they were, and is
/// caught by `catch_unwind`.
#[test]
fn rust_panics_through_frames_of_ryvex() {
    let installed = Command::new("rustc").args(["--print", "target-libdir", "--target", TARGET]).output();
    let libdir = installed.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if libdir.is_empty() || !Path::new(&libdir).is_dir() {
        eprintln!("the Rust target {TARGET} is not installed: skipped");
        return;
    }
    if !works(QEMU, &["-version"]) {
        eprintln!("{QEMU} is missing: skipped");
        return;
    }
    let dir = TempDir::new("panics");
    let main = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-la64/tests/unwind/panics.rs");
    let plain = parse::module(include_str!("../../ryvex-la64/tests/unwind/panics.ry-ir")).unwrap();
    verify::module(&plain).unwrap();
    let mut opt = plain.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    verify::module(&opt).unwrap();
    let want = "0: 1385\npanic: odd: 1\ncleanup: 1001 1 1.5\n1: caught\n2: 1503\n\
                panic: odd: 3\ncleanup: 1003 9 3.5\n3: caught\n4: 1621\n";
    for (what, m) in [("plain", &plain), ("O2", &opt)] {
        let obj = ryvex_ppc64::Ppc64.compile(m).unwrap();
        let o = dir.path(&format!("panics-{what}.o"));
        std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
        let exe = dir.path(&format!("panics-{what}"));
        let arg = format!("link-arg={}", o.display());
        let mut args = vec!["--edition", "2024", "--target", TARGET, "-C", "linker=rust-lld", "-C", "panic=unwind"];
        // The code of RYVEX has no TOC pointer: what the linker puts between
        // it and the C library must run on processors before POWER10.
        args.extend(["-C", "link-arg=--no-power10-stubs", "-C", &arg, main.to_str().unwrap()]);
        args.extend(["-o", exe.to_str().unwrap()]);
        tool("rustc", &args);
        let out = Command::new(QEMU).arg(&exe).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{what}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "{what}");
    }
}
