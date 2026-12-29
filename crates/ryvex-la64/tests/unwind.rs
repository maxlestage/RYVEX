//! The unwinding tables of LoongArch objects. `llvm-dwarfdump` reads the
//! rules of every function back from `.eh_frame`: at each instruction they
//! must say what the code of the prologue and of the epilogues has done, as
//! the instructions themselves are decoded here. Then a program whose panics
//! cross frames of RYVEX is linked by rustc with the standard library, whose
//! unwinder and personality read the tables, and runs under
//! qemu-loongarch64. A test is skipped, with a message, when a tool is
//! missing.

use ryvex_codegen::Backend;
use ryvex_ir::{Module, parse, verify};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

const QEMU: &str = "qemu-loongarch64";
const TARGET: &str = "loongarch64-unknown-linux-musl";

const RA: u8 = 1;
const SP: u8 = 3;
const T7: u8 = 19;
const FP: u8 = 22;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-la64-eh-{name}-{}", std::process::id()));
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

/// The name `llvm-dwarfdump` gives a register of LoongArch.
fn name(reg: u8) -> String {
    if reg < 32 { format!("R{reg}") } else { format!("F{}_64", reg - 32) }
}

/// `op rd, rj, si12`, its fields.
fn i12(w: u32) -> (u32, u8, u8, i64) {
    (w >> 22, (w & 31) as u8, ((w >> 5) & 31) as u8, (((w >> 10) & 0xfff) as i64) << 52 >> 52)
}

const ADDI_D: u32 = 0x00b;
const LD_D: u32 = 0x0a3;
const ST_D: u32 = 0x0a7;
const FLD_D: u32 = 0x0ae;
const FST_D: u32 = 0x0af;

/// What the code of a function did so far, as offsets from the address of
/// its frame, the stack pointer at its entry: where sp, fp and t7 point (or
/// what t7 is, a constant), what the stack holds of the registers of the
/// caller, and which of these have the value they had.
#[derive(Clone)]
struct Machine {
    at: BTreeMap<u8, i64>,
    t7: i64,
    memory: BTreeMap<i64, u8>,
    kept: BTreeSet<u8>,
}

impl Machine {
    fn at_entry() -> Machine {
        let kept = [RA, FP].into_iter().chain(23..32).chain(32 + 24..64).collect();
        Machine { at: BTreeMap::from([(SP, 0)]), t7: 0, memory: BTreeMap::new(), kept }
    }

    /// Checks a row of `llvm-dwarfdump`: it finds the frame, and each
    /// register of the caller, in its place or where it is.
    fn check(&self, row: &str, what: &str) {
        let (cfa, saved) = row.split_once(": ").unwrap_or((row, ""));
        let cfa = cfa.strip_prefix("CFA=").unwrap();
        let (reg, off) = cfa.split_once('+').unwrap_or((cfa, "0"));
        let found = self.at.iter().find(|r| name(*r.0) == reg).map(|r| r.1 + off.parse::<i64>().unwrap());
        assert_eq!(found, Some(0), "{what}: {row}");
        let mut listed = BTreeSet::new();
        for rule in saved.split(", ").filter(|r| !r.is_empty()) {
            let (reg, at) = rule.split_once("=[CFA").unwrap();
            let r =
                *self.memory.get(&at.trim_end_matches(']').parse().unwrap()).unwrap_or_else(|| panic!("{what}: {row}"));
            assert_eq!(name(r), reg, "{what}: {row}");
            listed.insert(r);
        }
        for r in Machine::at_entry().kept {
            assert!(listed.contains(&r) || self.kept.contains(&r), "{what}: {} in {row}", name(r));
        }
    }

    /// Runs an instruction, of those that touch the frame.
    fn step(&mut self, w: u32, body: &mut Option<Machine>) {
        let (op, rd, rj, imm) = i12(w);
        let place = self.at.get(&SP).map(|sp| sp + imm).filter(|_| rj == SP);
        match op {
            _ if w == 0x4c00_0000 | u32::from(RA) << 5 || w >> 26 == 0x14 => {
                // The return, and `b`, a jump: after a return, the state of
                // the body again.
                if let Some(b) = body.take() {
                    *self = b;
                }
            }
            _ if w >> 26 == 0x15 || w >> 26 == 0x13 && rd == RA => {
                self.kept.remove(&RA);
            }
            ADDI_D if rd == SP || rd == FP && rj == SP && self.memory.values().any(|&r| r == FP) => {
                let to = self.at.get(&rj).map(|a| a + imm);
                if rd == SP && to > self.at.get(&SP).copied() {
                    body.get_or_insert(self.clone());
                }
                self.kept.remove(&rd);
                match to {
                    Some(to) => self.at.insert(rd, to),
                    None => self.at.remove(&rd),
                };
            }
            // `lu12i.w` and `ori` of t7, then a sum or a difference with sp.
            _ if w >> 25 == 0x0a && rd == T7 => self.t7 = i64::from(((w << 7) as i32 >> 12) << 12),
            0x00e if rd == T7 => self.t7 = (if rj == T7 { self.t7 } else { 0 }) | imm & 0xfff,
            _ if matches!(w, SUB_SP | ADD_SP) => {
                if w == ADD_SP {
                    body.get_or_insert(self.clone());
                }
                let by = if w == ADD_SP { self.t7 } else { -self.t7 };
                *self.at.get_mut(&SP).unwrap() += by;
            }
            // `or sp, rj, zero`, a stack pointer that the program kept.
            _ if w & !(31 << 5) == 0x0015_0000 | u32::from(SP) => {
                self.at.remove(&SP);
            }
            ST_D | FST_D if let Some(at) = place => {
                let r = if op == FST_D { rd + 32 } else { rd };
                if self.kept.contains(&r) && body.is_none() && !self.memory.contains_key(&at) {
                    self.memory.insert(at, r);
                }
            }
            LD_D | FLD_D if let Some(at) = place => {
                let r = if op == FLD_D { rd + 32 } else { rd };
                if self.memory.get(&at) == Some(&r) {
                    body.get_or_insert(self.clone());
                    self.kept.insert(r);
                }
            }
            _ => {}
        }
    }
}

/// `sub.d sp, sp, t7` and `add.d sp, sp, t7`.
const SUB_SP: u32 = 0x0011_8000 | ADD_SP & 0x7fff;
const ADD_SP: u32 = 0x0010_8000 | (T7 as u32) << 10 | (SP as u32) << 5 | SP as u32;

/// Writes the object of a module, reads its tables back and checks the
/// rules of every function against its code; the relocations of the tables
/// are those of the psABI for data relative to the place.
fn check_rules(m: &Module, dir: &TempDir, name: &str) {
    let obj = ryvex_la64::La64.compile(m).unwrap_or_else(|e| panic!("{name}: {e}"));
    let path = dir.path(&format!("{name}.o"));
    std::fs::write(&path, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
    let found = entries(&path);
    assert_eq!(found.len(), obj.functions.len(), "{name}: an entry per function");
    let mut checked = 0;
    for (f, e) in obj.functions.iter().zip(&found) {
        assert_eq!(e.end - e.start, f.code.len() as u64, "{name}: the range of @{}", f.name);
        let personality = m.function(&f.name).unwrap().uses_unwind();
        assert_eq!(e.lsda, personality, "{name}: the landing pads of @{}", f.name);
        let (mut machine, mut body) = (Machine::at_entry(), None);
        for (i, w) in f.code.chunks(4).enumerate() {
            let at = e.start + 4 * i as u64;
            let have = &e.rows.iter().rev().find(|r| r.0 <= at).expect("a rule from the entry").1;
            machine.check(have, &format!("{name}: @{} at {:#x}", f.name, at - e.start));
            machine.step(u32::from_le_bytes(w.try_into().unwrap()), &mut body);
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
                ".rela.eh_frame" | ".rela.gcc_except_table" => assert_eq!(ty, "R_LARCH_32_PCREL", "{name}: {line}"),
                ".rela.data" => assert_eq!(ty, "R_LARCH_64", "{name}: {line}"),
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
/// frame too large for the immediate of `addi.d`, and the programs with
/// landing pads, as they are and optimized.
#[test]
fn the_rules_say_what_the_code_does() {
    if !tables_tools() {
        return;
    }
    let dir = TempDir::new("rules");
    let large = "export fn @large(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 8192, 16
  store v0, v1
  v2:i64 = call @large(v0)
  v3:i64 = load v1
  v4:i64 = add v2, v3
  ret v4
}";
    let programs = [
        ("unwind", include_str!("../../ryvex-ir/tests/unwind.ry-ir").to_string()),
        ("panics", include_str!("unwind/panics.ry-ir").to_string()),
        ("large", large.to_string()),
    ];
    for (name, text) in programs {
        let mut m = parse::module(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        verify::module(&m).unwrap();
        check_rules(&m, &dir, name);
        ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
        verify::module(&m).unwrap();
        check_rules(&m, &dir, &format!("{name}-O2"));
    }
}

/// `unwind/panics.ry-ir` with `unwind/panics.rs`: rustc links the object of
/// RYVEX with the standard library for LoongArch, statically, and the
/// program runs under QEMU. Each panic runs the landing block of RYVEX,
/// which finds its values as they were, and is caught by `catch_unwind`.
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
    let main = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/unwind/panics.rs");
    let plain = parse::module(include_str!("unwind/panics.ry-ir")).unwrap();
    verify::module(&plain).unwrap();
    let mut opt = plain.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    verify::module(&opt).unwrap();
    let want = "0: 1385\npanic: odd: 1\ncleanup: 1001 1 1.5\n1: caught\n2: 1503\n\
                panic: odd: 3\ncleanup: 1003 9 3.5\n3: caught\n4: 1621\n";
    for (what, m) in [("plain", &plain), ("O2", &opt)] {
        let obj = ryvex_la64::La64.compile(m).unwrap();
        let o = dir.path(&format!("panics-{what}.o"));
        std::fs::write(&o, ryvex_codegen::elf::write_object(&obj).unwrap()).unwrap();
        let exe = dir.path(&format!("panics-{what}"));
        let arg = format!("link-arg={}", o.display());
        let mut args = vec!["--edition", "2024", "--target", TARGET, "-C", "linker=rust-lld", "-C", "panic=unwind"];
        args.extend(["-C", "target-feature=+crt-static", "-C", &arg, main.to_str().unwrap()]);
        args.extend(["-o", exe.to_str().unwrap()]);
        tool("rustc", &args);
        let out = Command::new(QEMU).arg(&exe).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{what}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "{what}");
    }
}
