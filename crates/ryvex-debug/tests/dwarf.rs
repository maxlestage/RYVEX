//! DWARF line information: the encoding read back, the sections read by
//! binutils when they are installed, the executables still run, and gdb
//! shows the lines of the `.ry-ir` file when it is installed.

use ryvex_debug::dwarf::{FrameCommon, FrameEntry, Row, Subprogram, Unit, decode_lines};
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
                variables: vec![],
            },
            Subprogram {
                name: "main".into(),
                external: true,
                line: 400,
                low_pc: 0x1040,
                high_pc: 0x1100,
                rows: vec![Row { address: 0x1040, line: 400 }, Row { address: 0x10c0, line: 1000 }],
                variables: vec![],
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

/// The same table in every class and byte order: the same rows, the
/// lengths in the byte order of the target, the addresses of its size.
#[test]
fn line_table_in_every_format() {
    use ryvex_debug::dwarf::Format;
    let unit = synthetic();
    let rows = decode_lines(&unit.write().line).unwrap();
    for format in [Format::LE64, Format::BE64, Format::LE32, Format { address_size: 4, big_endian: true }] {
        let s = unit.write_as(format);
        assert_eq!(decode_lines(&s.line).unwrap(), rows, "{format:?}");
        let len = |b: &[u8]| {
            let b: [u8; 4] = b[..4].try_into().unwrap();
            if format.big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
        };
        assert_eq!(len(&s.info) as usize + 4, s.info.len(), "{format:?}");
        assert_eq!(len(&s.line) as usize + 4, s.line.len(), "{format:?}");
        // Version 5 in the byte order of the target; a compile unit, and
        // the size of an address.
        let five = if format.big_endian { [0, 5] } else { [5, 0] };
        assert_eq!((&s.info[4..6], &s.line[4..6]), (&five[..], &five[..]), "{format:?}");
        assert_eq!(s.info[6..8], [1, format.address_size], "{format:?}");
        assert_eq!(s.line[6], format.address_size, "{format:?}");
        assert!(s.loclists.is_empty());
    }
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
            variables: vec![],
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

/// `.debug_frame` in the class and byte order of the target: the CIE
/// (id 0xffffffff, version 4, the size of addresses, the factors, the
/// register of the return address, the rules of the entry), then an FDE
/// per function that points at it, each padded to the size of an address.
#[test]
fn call_frame_information_in_two_formats() {
    use ryvex_debug::dwarf::{Format, debug_frame};
    // i686: CFA = esp + 4, the return address (8) at CFA - 4.
    let common = FrameCommon { factor: 4, return_register: 8, initial: vec![0x0c, 4, 4, 0x88, 1] };
    // At 1: CFA = esp + 8.
    let entry = FrameEntry { low_pc: 0x401000, high_pc: 0x401020, instructions: vec![0x41, 0x0e, 8] };
    #[rustfmt::skip]
    let want: &[u8] = &[
        16, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 4, 0, 4, 0, 1, 0x7c, 8, 0x0c, 4, 4, 0x88, 1,
        16, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x40, 0, 0x20, 0, 0, 0, 0x41, 0x0e, 8, 0,
    ];
    assert_eq!(debug_frame(Format::LE32, &common, std::slice::from_ref(&entry)), want);
    // 64-bit big-endian: 8-byte addresses, numbers most significant first.
    let be = debug_frame(Format::BE64, &common, &[entry]);
    assert_eq!(&be[..4], &[0, 0, 0, 20]);
    assert_eq!(be.len() % 8, 0);
    assert_eq!(&be[24..32], &[0, 0, 0, 28, 0, 0, 0, 0]);
    assert_eq!(&be[32..40], &0x401000u64.to_be_bytes());
    assert_eq!(&be[40..48], &0x20u64.to_be_bytes());
    assert!(
        debug_frame(Format::LE64, &FrameCommon { factor: 8, return_register: 16, initial: vec![] }, &[]).is_empty()
    );
}

/// Every backend gives the map of the code of every function it compiles,
/// the runtime included: one map per function, of the size of its code, its
/// places in order and inside it, the first of them a block, and the rules
/// of its frame.
#[test]
fn every_backend_maps_its_code() {
    use ryvex_codegen::Backend;
    use ryvex_codegen::srcmap::{self, Origin};
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut m = parse::module(SAMPLE).unwrap();
    let arith = parse::module(&std::fs::read_to_string(crates.join("ryvex-x64/tests/arith.ry-ir")).unwrap()).unwrap();
    m.functions.extend(arith.functions.into_iter().filter(|f| f.name != "main"));
    ryvex_codegen::runtime::link_into(&mut m).unwrap();
    m.functions.extend(ryvex_codegen::runtime::module().functions);
    let backends: [(&str, &dyn Backend); 13] = [
        ("x86-64", &ryvex_x64::X64),
        ("aarch64", &ryvex_a64::A64),
        ("riscv64", &ryvex_rv64::Rv64),
        ("loongarch64", &ryvex_la64::La64),
        ("ppc64le", &ryvex_ppc64::Ppc64),
        ("ppc64", &ryvex_ppc64::Ppc64be),
        ("mips64el", &ryvex_mips64::Mips64el),
        ("mips64", &ryvex_mips64::Mips64),
        ("s390x", &ryvex_s390x::S390x),
        ("sparc64", &ryvex_sparc64::Sparc64),
        ("i686", &ryvex_x86::I686),
        ("riscv32", &ryvex_rv32::Rv32),
        ("armv7", &ryvex_armv7::Armv7),
    ];
    for (name, backend) in backends {
        let (obj, maps) = srcmap::collect(|| backend.compile(&m));
        let obj = obj.unwrap_or_else(|e| panic!("{name}: {e}"));
        // Without collecting, nothing is kept.
        assert!(!srcmap::active());
        for f in &m.functions {
            let code = &obj.functions.iter().find(|c| c.name == f.name).unwrap().code;
            let fm: Vec<_> = maps.iter().filter(|x| x.name == f.name).collect();
            // One per function of the name (the sample and the other file
            // both have a @classify).
            let named = m.functions.iter().filter(|g| g.name == f.name).count();
            assert_eq!(fm.len(), named, "{name}: @{}", f.name);
            if named > 1 {
                continue;
            }
            let fm = fm[0];
            assert_eq!(fm.size as usize, code.len(), "{name}: @{}", f.name);
            assert!(matches!(fm.places.first(), Some((_, Origin::Block(_)))), "{name}: @{}", f.name);
            assert!(fm.places.windows(2).all(|w| w[0].0 <= w[1].0), "{name}: @{}", f.name);
            assert!(fm.places.iter().all(|p| (p.0 as usize) <= code.len()), "{name}: @{}", f.name);
            // Every instruction that is not a phi nor an argument has its mark.
            let marked = |v| fm.places.iter().any(|p| p.1 == Origin::Inst(v));
            for b in &f.blocks {
                for &v in &b.insts {
                    let free = matches!(f.inst(v), ryvex_ir::Inst::Phi(_) | ryvex_ir::Inst::Param(_));
                    let fused = name_fuses(f, v)
                        || name == "x86-64" && x86_64_fuses(f, v)
                        || name == "i686" && i686_fuses(f, v)
                        || name == "aarch64" && aarch64_fuses(f, v)
                        || truncation_stored(name, f, v)
                        || shift_of_a_field(name, f, v)
                        // One that the branch of a choice makes.
                        || name.starts_with("riscv")
                            && ryvex_rv64::lower::chosen(f, &b.insts, &f.use_counts()).contains(&v);
                    assert!(free || marked(v) || fused, "{name}: @{} {v:?}", f.name);
                }
            }
            // The places of the values are inside the code.
            assert!(fm.values.iter().all(|r| r.from < r.to && r.to as usize <= code.len()), "{name}: @{}", f.name);
            // The rules of its frame, for the architecture of the backend,
            // in order, inside the code.
            let frame = fm.frame.as_ref().unwrap_or_else(|| panic!("{name}: @{}: no frame", f.name));
            assert_eq!(frame.arch, backend.arch(), "{name}: @{}", f.name);
            // A function that calls has a frame of its own; a leaf may
            // keep the stack as its caller left it (no rule).
            let calls =
                f.insts.iter().any(|i| matches!(i.inst, ryvex_ir::Inst::Call(..) | ryvex_ir::Inst::CallInd(..)));
            assert!(!calls || !frame.rules.is_empty(), "{name}: @{}", f.name);
            assert!(frame.rules.windows(2).all(|w| w[0].0 <= w[1].0), "{name}: @{}", f.name);
            assert!(frame.rules.iter().all(|r| (r.0 as usize) < code.len()), "{name}: @{}", f.name);
            let places = native::places(f, fm);
            assert_eq!(places[0], (0, ryvex_debug::lines::Place::Header));
        }
    }
}

/// A comparison read only by the branch after it is compiled with the
/// branch: it has no code, nor mark, of its own.
fn name_fuses(f: &ryvex_ir::Function, v: Value) -> bool {
    f.blocks.iter().any(|b| matches!(b.term, ryvex_ir::Term::Br(c, ..) if c == v))
        && matches!(f.inst(v), ryvex_ir::Inst::Icmp(..))
}

/// On RISC-V, ARMv7 and SPARC64, a truncation read only by a store of its
/// block, which writes the low bytes of the register of the wider integer
/// ([`ryvex_codegen::unaligned::stored_truncations`]).
fn truncation_stored(name: &str, f: &ryvex_ir::Function, v: Value) -> bool {
    let bits = match name {
        "riscv64" | "sparc64" => 64,
        "riscv32" | "armv7" => 32,
        _ => return false,
    };
    let uses = f.use_counts();
    ryvex_codegen::unaligned::stored_truncations(f, &uses, bits).contains(&v)
}

/// On the processors that read or clear bits in a row with an instruction
/// or two, a shift of a value of which only such bits are read
/// ([`ryvex_codegen::fields`]).
fn shift_of_a_field(name: &str, f: &ryvex_ir::Function, v: Value) -> bool {
    use ryvex_ir::{BinOp, Inst};
    let has = ["riscv", "loongarch64", "ppc64", "mips64", "s390x", "sparc64"].iter().any(|n| name.starts_with(n));
    has && matches!(f.inst(v), Inst::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, ..))
        && users(f, v).iter().all(|&u| matches!(f.inst(u), Inst::Bin(BinOp::And, ..)))
}

/// On x86-64, instructions whose code is in the instruction that reads
/// them, which have no mark of their own: a load read once (`add rax,
/// [mem]`, `addsd xmm0, [mem]`, `add [mem], rax` with the store of its
/// operation), an operation of integers only stored where it read
/// (`add [mem], rax`), an `and` read once, by a comparison, a selection or a
/// branch (`test rax, 4`), a comparison read only by choices of its
/// block, which make it (`cmp`, `cmovl`), and an address read only by loads
/// and stores, or made a `ptr` for them (`[rbx + rcx * 8]`).
fn x86_64_fuses(f: &ryvex_ir::Function, v: Value) -> bool {
    use ryvex_ir::{BinOp, CastOp, Inst};
    let users = users(f, v);
    match *f.inst(v) {
        Inst::Load(..) => users.len() == 1,
        Inst::Bin(BinOp::Add, ..) | Inst::Cast(CastOp::Bitcast, _) if address_only(f, v, &users) => true,
        Inst::Bin(BinOp::And, ..) if bits_tested(f, v, &users) => true,
        Inst::Icmp(..) => {
            let home = f.blocks.iter().find(|b| b.insts.contains(&v));
            let chooses = |u: &Value| matches!(*f.inst(*u), Inst::Select(c, a, b) if c == v && a != v && b != v);
            !users.is_empty() && users.iter().all(|u| chooses(u) && home.is_some_and(|b| b.insts.contains(u)))
        }
        Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor, ..) => {
            matches!(users[..], [u] if matches!(*f.inst(u), Inst::Store(x, ..) if x == v))
        }
        _ => false,
    }
}

/// On i686, the `and` read once, by a comparison, a selection or a branch
/// (`test eax, 4`).
fn i686_fuses(f: &ryvex_ir::Function, v: Value) -> bool {
    matches!(f.inst(v), ryvex_ir::Inst::Bin(ryvex_ir::BinOp::And, ..)) && bits_tested(f, v, &users(f, v))
}

/// Whether a comparison with 0, a selection on it or a branch is all that
/// reads `v`: they may test its bits themselves.
fn bits_tested(f: &ryvex_ir::Function, v: Value, users: &[Value]) -> bool {
    use ryvex_ir::{Inst, Term};
    let branches = f.blocks.iter().filter(|b| matches!(b.term, Term::Br(c, ..) if c == v)).count();
    match *users {
        [] => branches == 1,
        [u] if branches == 0 => match *f.inst(u) {
            Inst::Icmp(_, a, z) => a == v && matches!(f.inst(z), Inst::Iconst(0)),
            Inst::Select(c, a, b) => c == v && a != v && b != v,
            _ => false,
        },
        _ => false,
    }
}

/// The instructions that read `v`.
fn users(f: &ryvex_ir::Function, v: Value) -> Vec<Value> {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .copied()
        .filter(|&u| {
            let mut reads = false;
            f.inst(u).for_each_arg(|x| reads |= x == v);
            reads
        })
        .collect()
}

/// Whether only loads and stores read `v` as their address, or as the
/// `ptr` it is made into for them.
fn address_only(f: &ryvex_ir::Function, v: Value, users: &[Value]) -> bool {
    use ryvex_ir::{CastOp, Inst};
    users.iter().all(|&u| match *f.inst(u) {
        Inst::Load(a, _) => a == v,
        Inst::Store(x, a, _) => a == v && x != v,
        Inst::Cast(CastOp::Bitcast, _) => f.blocks.iter().flat_map(|b| &b.insts).all(|&w| {
            let mut reads = false;
            f.inst(w).for_each_arg(|x| reads |= x == u);
            !reads || matches!(*f.inst(w), Inst::Load(a, _) | Inst::Store(_, a, _) if a == u)
        }),
        _ => false,
    })
}

/// On AArch64, instructions whose code is in the instruction that reads
/// them, which have no mark of their own: an address read only by loads
/// and stores, or made a `ptr` for them (`[x1, x2, lsl #3]`, `[x1, w2,
/// sxtw #2]`), a product read once by an addition or a subtraction
/// (`madd`, `msub`), a shift read once by an operation that shifts its
/// operand (`eor w0, w1, w2, lsr #8`) or keeps some of its bits (`ubfx`), an
/// extension or a mask read once by an addition or a subtraction (`add x0,
/// x1, w2, sxtw`), the `and` of a bit that a branch tests (`tbnz`), what
/// only the count of a shift reads (an `and` of the bits it takes, an
/// extension, a truncation), a comparison read by a branch or by
/// selections (`fcmp` and `b.cond`, `csel`), the `and` and the `or` of
/// comparisons (`ccmp`), and what a selection alone reads plus one,
/// inverted or negated (`csinc`, `csinv`, `csneg`).
fn aarch64_fuses(f: &ryvex_ir::Function, v: Value) -> bool {
    use ryvex_ir::{BinOp, CastOp, Inst, Term, UnOp};
    let users = users(f, v);
    let branched = f.blocks.iter().any(|b| matches!(b.term, Term::Br(c, ..) if c == v));
    let once = |p: &dyn Fn(&Inst) -> bool| matches!(users[..], [u] if p(f.inst(u)));
    // Read as conditions alone: by selections (`csel` on the flags) and by
    // the `and` and `or` of comparisons (`ccmp`).
    let conditions = !users.is_empty()
        && users.iter().all(|&u| matches!(f.inst(u), Inst::Select(..) | Inst::Bin(BinOp::And | BinOp::Or, ..)));
    let wide = matches!(f.ty(v), Some(ryvex_ir::Type::I32 | ryvex_ir::Type::I64));
    match *f.inst(v) {
        Inst::Bin(BinOp::Add, ..) | Inst::Cast(CastOp::Bitcast, _) if address_only(f, v, &users) => true,
        // `csinc`, `csinv` and `csneg` compute what they choose.
        Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::Xor, ..) | Inst::Unary(UnOp::Neg | UnOp::Not, _)
            if wide && once(&|u| matches!(u, Inst::Select(..))) =>
        {
            true
        }
        Inst::Bin(BinOp::And | BinOp::Or, ..) if branched || conditions => true,
        Inst::Bin(BinOp::Mul, ..) => once(&|u| matches!(u, Inst::Bin(BinOp::Add | BinOp::Sub, ..))),
        Inst::Bin(BinOp::And, ..) if branched && users.is_empty() => true,
        // Shifted, extended or masked by what reads it.
        Inst::Bin(BinOp::Shl | BinOp::LShr | BinOp::AShr, ..) => once(&|u| {
            matches!(u, Inst::Bin(BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor, ..))
                || matches!(u, Inst::Cast(CastOp::Trunc, _))
        }),
        Inst::Bin(BinOp::And, ..) | Inst::Cast(CastOp::Trunc | CastOp::Zext | CastOp::Sext, _) => once(&|u| {
            matches!(u, Inst::Icmp(..) | Inst::Bin(BinOp::And | BinOp::Shl | BinOp::LShr | BinOp::AShr, ..))
                || matches!(u, Inst::Bin(BinOp::Add | BinOp::Sub, ..))
                || matches!(u, Inst::Cast(CastOp::Zext | CastOp::Sext | CastOp::Trunc, _))
        }),
        Inst::Icmp(..) | Inst::Fcmp(..) => branched || conditions,
        _ => false,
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
    // Each function starts at its `fn` line; its first block at its first
    // instruction that is not an argument, or at a later one when the
    // constants before it are computed where they are read (as the
    // arguments of a call or of a system call).
    for f in &m.functions {
        let (name, fl) = (&f.name, map.function(&f.name).unwrap());
        // Its first row (a function without prologue has the next at the
        // same address).
        let start = rows.iter().position(|r| !r.2 && r.0 == sym(name).value).unwrap();
        assert_eq!(rows[start].1, fl.line, "@{name}");
        let after = &rows[start + 1];
        use ryvex_ir::Inst as I;
        let constant = |v| matches!(f.inst(v), I::Iconst(_) | I::Fconst(_) | I::Addr(_));
        let mut code = f.blocks[0].insts.iter().copied().filter(|&v| !matches!(f.inst(v), I::Param(_)));
        let mut lines = vec![];
        loop {
            match code.next() {
                Some(v) => {
                    lines.push(fl.value_line(v));
                    if !constant(v) {
                        break;
                    }
                }
                None => {
                    lines.push(fl.term_line(ryvex_ir::Block(0)));
                    break;
                }
            }
        }
        assert!(lines.contains(&Some(after.1)), "@{name}: line {} not among {lines:?}", after.1);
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

/// gdb stops in @fact on its first line of code, after the prologue (the
/// row of its `fn` line), and its backtrace shows the line of the call in
/// @main.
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
    // The breakpoint on the first instruction after the argument: the
    // constant, or the copies of the phis on `jump b1`, which compute it
    // when they are all that reads it; `next` goes to those copies, or to
    // the branch of b1; `finish` back to the instruction after the call: the
    // address of the slot, or the store to it, where the address is a part
    // of the store.
    let constant = fact.value_line(Value(1)).unwrap();
    let jump = fact.term_line(ryvex_ir::Block(0)).unwrap();
    let (first, source) = if text.contains(&format!("file sample.ry-ir, line {constant}.")) {
        (constant, "v1:i64 = iconst 1")
    } else {
        (jump, "jump b1")
    };
    let slot = map.function("main").unwrap().value_line(Value(6)).unwrap();
    let (after, then) = if text.contains(&format!("main () at sample.ry-ir:{slot}\n")) {
        (slot, "v6:ptr = slot 16, 8")
    } else {
        (slot + 1, "store v5, v6+8")
    };
    for want in [
        format!("file sample.ry-ir, line {first}."),
        format!("fact () at sample.ry-ir:{first}"),
        format!("{first}\t  {source}"),
        format!("in main () at sample.ry-ir:{call}"),
        format!("main () at sample.ry-ir:{after}"),
        format!("{after}\t  {then}"),
    ] {
        assert!(text.contains(&want), "gdb printed no {want:?}:\n{text}");
    }
    let br = fact.term_line(ryvex_ir::Block(1)).unwrap();
    let stepped = text.lines().any(|l| [jump, br].iter().any(|n| *n != first && l.starts_with(&format!("{n}\t"))));
    assert!(stepped, "gdb did not step to line {jump} or {br}:\n{text}");
}

/// gdb prints the values of the IR where they are, by their names in the
/// text, and says a value is not there before its instruction or after its
/// last use.
#[test]
fn gdb_prints_the_values() {
    if !tool("gdb") {
        eprintln!("gdb is not installed: skipped");
        return;
    }
    let m = parse::module(SAMPLE).unwrap();
    let dir = TempDir::new("gdb-values");
    std::fs::write(dir.0.join("sample.ry-ir"), SAMPLE).unwrap();
    let exe = native::executable(&m, SAMPLE, "sample.ry-ir", dir.0.to_str().unwrap()).unwrap();
    let path = dir.0.join("sample");
    write_exe(&path, &exe);
    let map = LineMap::scan(SAMPLE).unwrap();
    // In @fact, at `v5 = sub v2, v1` of the first turn: v2 is 5, v4 is 1 * 5.
    let sub = map.function("fact").unwrap().value_line(Value(5)).unwrap();
    // In @main, at `v12 = add v7, v11`: v7 is fact(5), v11 square(3).
    let add = map.function("main").unwrap().value_line(Value(12)).unwrap();
    let o = Command::new("gdb")
        .args(["-nx", "-batch"])
        .args(["-ex", &format!("break sample.ry-ir:{sub}"), "-ex", &format!("break sample.ry-ir:{add}"), "-ex", "run"])
        .args(["-ex", "print v2", "-ex", "print v4", "-ex", "print v5", "-ex", "info locals", "-ex", "delete 1"])
        .args(["-ex", "continue", "-ex", "print v7", "-ex", "print v11", "-ex", "print v12", "-ex", "ptype v7"])
        .arg(&path)
        .current_dir(&dir.0)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    if text.contains("ptrace") || text.contains("Operation not permitted") || !text.contains("Breakpoint 1,") {
        eprintln!("gdb cannot run programs here: skipped\n{text}");
        return;
    }
    for want in [
        "$1 = 5\n",
        "$2 = 5\n",
        "$3 = <optimized out>\n",
        "v2 = 5\n",
        "$4 = 120\n",
        "$5 = 9\n",
        "$6 = <optimized out>\n",
        "type = i64\n",
    ] {
        assert!(text.contains(want), "gdb printed no {want:?}:\n{text}");
    }
}

/// A slot aligned beyond its frame: its register plus its offset, rounded
/// down to its alignment; another, its register plus its offset.
#[test]
fn places_rounded_down() {
    use ryvex_debug::dwarf::{in_memory, in_memory_rounded};
    // DW_OP_breg6 -32, DW_OP_constu 63, DW_OP_not, DW_OP_and.
    assert_eq!(in_memory_rounded(6, -32, 64), [0x76, 0x60, 0x10, 0x3f, 0x20, 0x1a]);
    // DW_OP_bregx 33 8, DW_OP_constu 4095, DW_OP_not, DW_OP_and.
    assert_eq!(in_memory_rounded(33, 8, 4096), [0x92, 33, 8, 0x10, 0xff, 0x1f, 0x20, 0x1a]);
    assert_eq!(in_memory_rounded(6, -32, 0), in_memory(6, -32));
}
