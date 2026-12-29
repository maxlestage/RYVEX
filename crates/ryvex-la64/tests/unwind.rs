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
use std::collections::BTreeMap;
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

/// A row of rules as `llvm-dwarfdump` prints it.
fn row(cfa: (u8, i64), saved: &BTreeMap<u8, i64>) -> String {
    let mut s = format!("CFA={}", name(cfa.0));
    if cfa.1 != 0 {
        s += &format!("{:+}", cfa.1);
    }
    let regs: Vec<String> = saved.iter().map(|(&r, &at)| format!("{}=[CFA{at:+}]", name(r))).collect();
    if !regs.is_empty() {
        s += ": ";
        s += &regs.join(", ");
    }
    s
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

fn enc(op: u32, rd: u8, rj: u8, imm: i64) -> u32 {
    (op << 22) | (((imm as u32) & 0xfff) << 10) | ((rj as u32) << 5) | rd as u32
}

/// `or rd, rj, zero`.
fn mv(rd: u8, rj: u8) -> u32 {
    0x0015_0000 | ((rj as u32) << 5) | rd as u32
}

/// The end of every epilogue: `ld.d ra, fp, -8; or t7, fp, zero;
/// ld.d fp, t7, -16; or sp, t7, zero; jirl zero, ra, 0`.
fn tail() -> [u32; 5] {
    [enc(LD_D, RA, FP, -8), mv(T7, FP), enc(LD_D, FP, T7, -16), mv(SP, T7), 0x4c00_0000 | ((RA as u32) << 5)]
}

/// The rules each instruction of a function must have, from what its code
/// does: the prologue (`addi.d sp, sp, -16; st.d ra, sp, 8; st.d fp, sp, 0;
/// addi.d fp, sp, 16`, the frame, then a store of each register the
/// function saves), the body, and the epilogues (a load of each register
/// saved, then [`tail`]). One that needs no frame has none, and no rule but
/// those of its entry.
fn expected(code: &[u8]) -> Vec<String> {
    let words: Vec<u32> = code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    if words.iter().all(|w| i12(*w) != (ADDI_D, SP, SP, -16)) {
        let moved = |w: &u32| matches!(i12(*w), (ADDI_D, SP, ..) | (ST_D | FST_D | LD_D | FLD_D, _, SP | FP, _));
        assert!(!words.iter().any(moved), "{words:x?}");
        return vec![row((SP, 0), &BTreeMap::new()); words.len()];
    }
    assert_eq!(
        words[..4],
        [enc(ADDI_D, SP, SP, -16), enc(ST_D, RA, SP, 8), enc(ST_D, FP, SP, 0), enc(ADDI_D, FP, SP, 16)]
    );
    let mut out = vec![];
    let mut cfa = (SP, 0);
    let mut saved = BTreeMap::new();
    out.push(row(cfa, &saved));
    cfa.1 = 16;
    out.push(row(cfa, &saved));
    saved.insert(RA, -8);
    out.push(row(cfa, &saved));
    saved.insert(FP, -16);
    out.push(row(cfa, &saved));
    cfa = (FP, 0);
    // The frame: sp moves (through t7 when the size takes more than 12
    // bits), which changes nothing; then the registers saved below fp.
    let sub_sp = 0x0011_8000 | ((T7 as u32) << 10) | ((SP as u32) << 5) | SP as u32;
    let mut i = 4;
    loop {
        let (op, rd, rj, _) = i12(words[i]);
        let moves = (op == ADDI_D && rd == SP && rj == SP) || words[i] == sub_sp;
        if !moves && (rd != T7 || matches!(op, ST_D | FST_D)) {
            break;
        }
        out.push(row(cfa, &saved));
        i += 1;
    }
    while let (op @ (ST_D | FST_D), r, FP, off) = i12(words[i]) {
        out.push(row(cfa, &saved));
        saved.insert(if op == FST_D { r + 32 } else { r }, off);
        i += 1;
    }
    let body = saved.clone();
    let mut regs: Vec<(u8, i64)> = body.iter().map(|(&r, &o)| (r, o)).filter(|r| r.0 != RA && r.0 != FP).collect();
    regs.sort_by_key(|r| -r.1);
    while i < words.len() {
        if words[i..].starts_with(&tail()) {
            // The registers saved come back just before.
            let loads: Vec<(u8, i64)> = words[i - regs.len()..i]
                .iter()
                .map(|&w| match i12(w) {
                    (LD_D, r, FP, off) => (r, off),
                    (FLD_D, r, FP, off) => (r + 32, off),
                    _ => panic!("{w:#010x} before an epilogue at {:#x}", 4 * i),
                })
                .collect();
            assert_eq!(loads, regs);
            let mut state = BTreeMap::from([(RA, -8), (FP, -16)]);
            out.push(row((FP, 0), &state));
            state.remove(&RA);
            out.push(row((FP, 0), &state));
            out.push(row((T7, 0), &state));
            state.remove(&FP);
            out.push(row((T7, 0), &state));
            out.push(row((SP, 0), &state));
            i += 5;
        } else {
            out.push(row(cfa, &body));
            i += 1;
        }
    }
    out
}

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
        for (i, want) in expected(&f.code).iter().enumerate() {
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
