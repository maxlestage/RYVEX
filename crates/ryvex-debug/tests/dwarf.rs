//! DWARF line information: the encoding read back, the sections read by
//! binutils when they are installed, the executables still run, and gdb
//! shows the lines of the `.ry-ir` file when it is installed.

use ryvex_debug::dwarf::{Row, Subprogram, Unit, decode_lines};
use ryvex_debug::{LineMap, elf, native};
use ryvex_ir::{Value, parse};
use std::path::{Path, PathBuf};
use std::process::Command;

const SAMPLE: &str = include_str!("../../ryvex-ir/tests/sample.ry-ir");

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-debug-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tool(name: &str) -> bool {
    Command::new(name).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Runs a program; another test may fork while its file is still open for
/// writing, which fails with ETXTBSY for a moment.
fn run(path: &Path, args: &[&str]) -> std::process::Output {
    let mut tries = 0;
    loop {
        match Command::new(path).args(args).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r.unwrap(),
        }
    }
}

fn write_exe(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn synthetic() -> Unit {
    Unit {
        file: "prog.ry-ir".into(),
        dir: "/src".into(),
        producer: "RYVEX test".into(),
        functions: vec![
            Subprogram {
                name: "f".into(),
                external: false,
                line: 3,
                low_pc: 0x1000,
                high_pc: 0x1040,
                rows: vec![
                    Row { address: 0x1000, line: 3 },
                    Row { address: 0x1004, line: 5 },
                    // The same address twice: the last wins.
                    Row { address: 0x1010, line: 6 },
                    Row { address: 0x1010, line: 7 },
                    // The same line again: no new row.
                    Row { address: 0x1020, line: 7 },
                    // Backwards, as a loop.
                    Row { address: 0x1030, line: 4 },
                    // Out of the function: dropped.
                    Row { address: 0x2000, line: 9 },
                ],
            },
            Subprogram {
                name: "main".into(),
                external: true,
                line: 400,
                low_pc: 0x1040,
                high_pc: 0x1100,
                rows: vec![Row { address: 0x1040, line: 400 }, Row { address: 0x10c0, line: 1000 }],
            },
        ],
    }
}

#[test]
fn line_table_reads_back() {
    let s = synthetic().write();
    let rows = decode_lines(&s.line).unwrap();
    assert_eq!(
        rows,
        vec![
            (0x1000, 3, false),
            (0x1004, 5, false),
            (0x1010, 7, false),
            (0x1030, 4, false),
            (0x1040, 4, true),
            (0x1040, 400, false),
            (0x10c0, 1000, false),
            (0x1100, 1000, true),
        ]
    );
    // The lengths of the units are those of the sections.
    assert_eq!(u32::from_le_bytes(s.info[..4].try_into().unwrap()) as usize + 4, s.info.len());
    assert_eq!(u32::from_le_bytes(s.line[..4].try_into().unwrap()) as usize + 4, s.line.len());
    assert!(s.str.starts_with(b"RYVEX test\0"));
    assert!(s.line_str.starts_with(b"prog.ry-ir\0/src\0"));
    assert_eq!(*s.abbrev.last().unwrap(), 0);
}

#[test]
fn leb128() {
    let enc = |x: i64, signed: bool| {
        let mut v = vec![];
        if signed {
            ryvex_debug::dwarf::sleb(&mut v, x)
        } else {
            ryvex_debug::dwarf::uleb(&mut v, x as u64)
        }
        v
    };
    assert_eq!(enc(2, false), [2]);
    assert_eq!(enc(127, false), [0x7f]);
    assert_eq!(enc(128, false), [0x80, 1]);
    assert_eq!(enc(624485, false), [0xe5, 0x8e, 0x26]);
    assert_eq!(enc(-1, true), [0x7f]);
    assert_eq!(enc(63, true), [0x3f]);
    assert_eq!(enc(64, true), [0xc0, 0]);
    assert_eq!(enc(-128, true), [0x80, 0x7f]);
    assert_eq!(enc(-123456, true), [0xc0, 0xbb, 0x78]);
}

/// The sections of a synthetic table added to an executable of RYVEX, read by
/// readelf: the writer alone, without the map of the code.
#[test]
fn synthetic_sections_in_an_executable() {
    let m = parse::module(SAMPLE).unwrap();
    let exe = ryvex_x64::compile_executable(&m).unwrap();
    let symbols = elf::symbols(&exe).unwrap();
    let mut unit = synthetic();
    unit.functions.clear();
    for s in symbols.iter().filter(|s| s.is_func && s.name != "_start") {
        let rows = vec![Row { address: s.value, line: 10 }, Row { address: s.value + 4, line: 11 }];
        unit.functions.push(Subprogram {
            name: s.name.clone(),
            external: s.global,
            line: 10,
            low_pc: s.value,
            high_pc: s.value + s.size,
            rows,
        });
    }
    let out = elf::add_sections(&exe, &unit.write().named()).unwrap();
    let names: Vec<String> = elf::sections(&out).unwrap().into_iter().map(|s| s.name).collect();
    for want in [".text", ".symtab", ".debug_info", ".debug_line", ".debug_line_str", ".shstrtab"] {
        assert!(names.iter().any(|n| n == want), "{want} in {names:?}");
    }
    // What was there stays.
    assert_eq!(elf::symbols(&out).unwrap(), symbols);
    let line = elf::sections(&out).unwrap().into_iter().find(|s| s.name == ".debug_line").unwrap();
    let rows = decode_lines(elf::section_data(&out, &line).unwrap()).unwrap();
    assert_eq!(rows.iter().filter(|r| r.2).count(), unit.functions.len());
    if !tool("readelf") {
        eprintln!("readelf is not installed: the sections are not read by binutils");
        return;
    }
    let dir = TempDir::new("synthetic");
    let path = dir.0.join("sample");
    std::fs::write(&path, &out).unwrap();
    let o = Command::new("readelf").arg("--debug-dump=info,line").arg(&path).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.trim().is_empty(), "readelf: {err}");
    for want in ["DW_TAG_compile_unit", "DW_TAG_subprogram", "fact", "main", "prog.ry-ir", "Advance Line by 9 to 10"] {
        assert!(text.contains(want), "readelf printed no {want:?}:\n{text}");
    }
}

/// The map of the code follows the backend for every function, the runtime included.
#[test]
fn code_maps_follow_the_backend() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut m = parse::module(SAMPLE).unwrap();
    let arith = parse::module(&std::fs::read_to_string(crates.join("ryvex-x64/tests/arith.ry-ir")).unwrap()).unwrap();
    m.functions.extend(arith.functions.into_iter().filter(|f| f.name != "main"));
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    m.functions.extend(ryvex_codegen::runtime::module().functions);
    let defined = ryvex_x64::defined_symbols(&m);
    let defined = |name: &str| defined.contains(name);
    for f in &m.functions {
        let cm = native::code_map(f, &defined).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cm.code, ryvex_x64::compile_function_in(f, &defined).unwrap().code, "@{}", f.name);
        // Alone, the function calls every other symbol as another module's.
        let cm = native::code_map(f, &|name| name == f.name).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cm.code, ryvex_x64::compile_function(f).unwrap().code, "@{}", f.name);
        assert_eq!(cm.places[0], (0, ryvex_debug::lines::Place::Header));
        assert!(cm.places.windows(2).all(|w| w[0].0 <= w[1].0), "@{}", f.name);
        assert!(cm.places.iter().all(|p| (p.0 as usize) < cm.code.len()), "@{}", f.name);
    }
}

/// The lines of the sample in its executable, and the executable still runs.
#[test]
fn executable_with_lines() {
    let m = parse::module(SAMPLE).unwrap();
    let exe = native::executable(&m, SAMPLE, "sample.ry-ir", "/src").unwrap();
    let plain = ryvex_x64::compile_executable(&m).unwrap();
    let text_of = |b: &[u8]| {
        let s = elf::sections(b).unwrap().into_iter().find(|s| s.name == ".text").unwrap();
        elf::section_data(b, &s).unwrap().to_vec()
    };
    assert_eq!(text_of(&exe), text_of(&plain));
    let map = LineMap::scan(SAMPLE).unwrap();
    let symbols = elf::symbols(&exe).unwrap();
    let sym = |name: &str| symbols.iter().find(|s| s.name == name).unwrap().clone();
    let line = elf::sections(&exe).unwrap().into_iter().find(|s| s.name == ".debug_line").unwrap();
    let rows = decode_lines(elf::section_data(&exe, &line).unwrap()).unwrap();
    let line_at = |addr: u64| rows.iter().rfind(|r| !r.2 && r.0 <= addr).map(|r| r.1);
    // Each function starts at its `fn` line; its first block at the first instruction.
    for name in ["square", "fact", "fib", "classify", "main"] {
        let fl = map.function(name).unwrap();
        assert_eq!(line_at(sym(name).value), Some(fl.line), "@{name}");
        let after = rows.iter().find(|r| r.0 > sym(name).value).unwrap();
        assert_eq!(after.1, fl.value_line(Value(0)).unwrap(), "@{name}");
    }
    // The return address of the call of @fact in @main is on the line of the call.
    let main = map.function("main").unwrap();
    let call_line = main.value_line(Value(5)).unwrap();
    assert!(rows.iter().any(|r| r.1 == call_line && r.0 > sym("main").value), "no row for line {call_line}");

    let dir = TempDir::new("run");
    let path = dir.0.join("sample");
    write_exe(&path, &exe);
    let out = run(&path, &[]);
    let want = ryvex_ir::interp::run(&m, "main", &[], 1_000_000).unwrap();
    assert_eq!(out.stdout, want.stdout);
    assert_eq!(out.status.code(), Some((want.code & 0xff) as i32));
    if tool("objdump") {
        let o = Command::new("objdump").arg("--dwarf=decodedline").arg(&path).output().unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        let call = call_line.to_string();
        let found = text.lines().any(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.len() >= 3 && w[0] == "sample.ry-ir" && w[1] == call
        });
        assert!(found, "objdump shows no row for line {call}:\n{text}");
    }
}

/// gdb stops in @fact on its `fn` line, and its backtrace shows the line of
/// the call in @main.
#[test]
fn gdb_shows_the_lines() {
    if !tool("gdb") {
        eprintln!("gdb is not installed: skipped");
        return;
    }
    let m = parse::module(SAMPLE).unwrap();
    let dir = TempDir::new("gdb");
    std::fs::write(dir.0.join("sample.ry-ir"), SAMPLE).unwrap();
    let exe = native::executable(&m, SAMPLE, "sample.ry-ir", dir.0.to_str().unwrap()).unwrap();
    let path = dir.0.join("sample");
    write_exe(&path, &exe);
    let map = LineMap::scan(SAMPLE).unwrap();
    let fact = map.function("fact").unwrap();
    let call = map.function("main").unwrap().value_line(Value(5)).unwrap();
    let o = Command::new("gdb")
        .args(["-nx", "-batch", "-ex", "break fact", "-ex", "run", "-ex", "backtrace", "-ex", "next", "-ex", "finish"])
        .arg(&path)
        .current_dir(&dir.0)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    if text.contains("ptrace") || text.contains("Operation not permitted") || !text.contains("Breakpoint 1,") {
        eprintln!("gdb cannot run programs here: skipped\n{text}");
        return;
    }
    let first = fact.value_line(Value(0)).unwrap();
    for want in [
        format!("file sample.ry-ir, line {}.", fact.line),
        format!("fact () at sample.ry-ir:{}", fact.line),
        format!("in main () at sample.ry-ir:{call}"),
        format!("{first}\t  v0:i64 = param 0"),
        format!("{call}\t  v5:i64 = call @fact(v4)"),
    ] {
        assert!(text.contains(&want), "gdb printed no {want:?}:\n{text}");
    }
}
