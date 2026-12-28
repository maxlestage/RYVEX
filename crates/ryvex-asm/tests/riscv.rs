//! The assembler of RISC-V against clang: thousands of forms made here, and
//! files made of labels, jumps, data and directives, must give the bytes and
//! the relocations that clang gives. Without a clang that knows RISC-V there
//! is nothing to compare with.

use ryvex_asm::file::{self, Options};
use ryvex_asm::object::{Object, Place};
use ryvex_asm::{Machine, assemble};
use std::path::PathBuf;
use std::process::Command;

/// Numbers that look random, the same at each run.
struct Random(u64);

impl Random {
    fn next(&mut self, below: usize) -> usize {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (self.0 >> 33) as usize % below
    }

    fn of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.next(all.len())]
    }
}

/// The object clang makes of a text, or what it says; nothing without it.
fn clang(machine: Machine, name: &str, text: &str) -> Option<Result<Object, String>> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let (source, object) = (dir.join(format!("rv-{name}.s")), dir.join(format!("rv-{name}.o")));
    std::fs::write(&source, text).unwrap();
    let (target, arch) = if machine == Machine::Riscv64 {
        ("--target=riscv64-linux-gnu", "-march=rv64gc")
    } else {
        ("--target=riscv32-linux-gnu", "-march=rv32gc")
    };
    let out = Command::new("clang")
        .args([target, arch, "-c", "-x", "assembler"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .ok()?;
    if out.status.success() {
        return Some(Ok(Object::read(&std::fs::read(&object).unwrap(), machine).unwrap()));
    }
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    // One without the assembler of RISC-V.
    if said.contains("unknown target") || said.contains("unable to create target") {
        return None;
    }
    Some(Err(said))
}

fn ours(machine: Machine, text: &str) -> Result<Object, String> {
    file::assemble(machine, text, "x.s", &Options::default())
        .map_err(|f| f.iter().map(|f| f.to_string()).collect::<Vec<_>>().join("\n"))
}

/// What a relocation is to: the name of the symbol, or its place when the
/// name is one that an assembler chose.
fn target(o: &Object, symbol: Option<usize>) -> String {
    let Some(s) = symbol.map(|s| &o.symbols[s]) else { return "none".into() };
    match s.place {
        Place::Section(i) if s.name.starts_with(".L") || s.name.is_empty() => {
            format!("{}+{:#x}", o.sections[i].name, s.value)
        }
        _ => s.name.clone(),
    }
}

/// The relocations of a part of a section, counted from its start.
fn relocs(o: &Object, section: usize, from: u64, to: u64) -> Vec<(u64, u32, String, i64)> {
    let all = o.sections[section].relocs.iter().filter(|r| (from..to).contains(&r.offset));
    all.map(|r| (r.offset - from, r.kind, target(o, r.symbol), r.addend)).collect()
}

/// The bytes and the relocations of each line, that a label `F1` starts.
type Lines = Vec<(Vec<u8>, Vec<(u64, u32, String, i64)>)>;

fn lines_of(o: &Object, count: usize) -> Lines {
    let mut places = vec![0; count + 1];
    for s in &o.symbols {
        if let Some(n) = s.name.strip_prefix('F').and_then(|n| n.parse::<usize>().ok()) {
            places[n] = s.value;
        }
    }
    let text = o.sections.iter().position(|s| s.name == ".text").unwrap();
    places
        .windows(2)
        .map(|w| (o.sections[text].bytes[w[0] as usize..w[1] as usize].to_vec(), relocs(o, text, w[0], w[1])))
        .collect()
}

fn numbered(head: &str, lines: &[&str]) -> String {
    let mut text = head.to_string();
    for (i, line) in lines.iter().enumerate() {
        text += &format!("F{i}: {line}\n");
    }
    text + &format!("F{}:\n", lines.len())
}

/// The bytes of a line, and its relocations: their places in it, their kinds,
/// what they are to.
type Form = (Vec<u8>, Vec<(u64, u32, String, i64)>);

/// What clang makes of each line, nothing for those it refuses.
fn by_clang(machine: Machine, name: &str, head: &str, lines: &[&str]) -> Option<Vec<Option<Form>>> {
    let mut refused = vec![false; lines.len()];
    for _ in 0..8 {
        let kept: Vec<&str> = lines.iter().zip(&refused).map(|(l, r)| if *r { "" } else { l }).collect();
        match clang(machine, name, &numbered(head, &kept))? {
            Ok(o) => {
                let all = lines_of(&o, lines.len());
                return Some(all.into_iter().zip(refused).map(|(l, r)| (!r).then_some(l)).collect());
            }
            Err(said) => {
                let first = head.lines().count() + 1;
                let mut found = false;
                for line in said.lines().filter(|l| l.contains(" error: ")) {
                    let Some((_, rest)) = line.split_once(".s:") else { continue };
                    let n: Option<usize> = rest.split(':').next().and_then(|n| n.parse().ok());
                    if let Some(n) = n.filter(|n| *n >= first) {
                        found |= !std::mem::replace(&mut refused[n - first], true);
                    }
                }
                assert!(found, "{name}: {said}");
            }
        }
    }
    panic!("{name}: clang never ends");
}

/// Compares every line this assembler takes, in a file that starts with
/// `head`. With `inside`, in a statement of a function too.
fn compare(name: &str, machine: Machine, head: &str, lines: &[String], floor: usize, inside: bool) {
    let mut said = vec![None; lines.len()];
    // The errors have their line.
    let all: Vec<&str> = lines.iter().map(String::as_str).collect();
    let first = head.lines().count() + 1;
    let mut kept = all.clone();
    let own = loop {
        match ours(machine, &numbered(head, &kept)) {
            Ok(o) => break lines_of(&o, lines.len()),
            Err(e) => {
                for line in e.lines() {
                    let rest = line.strip_prefix("x.s:").expect("a place");
                    let (n, text) = rest.split_once(": ").expect("an error");
                    let n = n.parse::<usize>().unwrap() - first;
                    (kept[n], said[n]) = ("", Some(text.to_string()));
                }
            }
        }
    };
    let taken = said.iter().filter(|s| s.is_none()).count();
    eprintln!("{name}: {taken} forms taken, {} refused", lines.len() - taken);
    let show = std::env::var_os("RYVEX_ASM_REFUSED").is_some();
    let Some(theirs) = by_clang(machine, name, head, if show { &all } else { &kept }) else {
        eprintln!("{name}: no clang to compare with");
        return;
    };
    let mut bad = vec![];
    for ((line, said), (own, their)) in lines.iter().zip(&said).zip(own.iter().zip(&theirs)) {
        match (said, their) {
            (Some(said), Some(their)) if show => eprintln!("  clang takes {line}: {said} {their:02x?}"),
            (Some(_), _) => {}
            (None, None) => bad.push(format!("{line}: {own:02x?}, clang refuses it")),
            (None, Some(their)) if own != their => bad.push(format!("{line}:\n  {own:02x?}\n  {their:02x?}")),
            _ => {}
        }
        if inside && said.is_none() {
            let code = assemble(machine, false, &format!("{head}{line}"), 0);
            let code = code.unwrap_or_else(|e| panic!("{line}: {e} in a function"));
            assert_eq!(code.bytes, own.0, "{line} in a function");
        }
    }
    assert!(bad.is_empty(), "{name}: {} differ\n{}", bad.len(), bad[..bad.len().min(40)].join("\n"));
    assert!(taken >= floor, "{name}: only {taken} forms");
}

const INTS: [&str; 24] = [
    "a0", "a1", "a0", "s0", "s1", "a5", "sp", "sp", "zero", "x0", "ra", "t0", "t6", "s11", "gp", "tp", "x8", "x15",
    "x16", "x31", "fp", "a7", "s2", "x9",
];
const FLOATS: [&str; 14] =
    ["fa0", "fa1", "fs0", "fs1", "fa5", "ft0", "ft7", "ft8", "ft11", "fs2", "fs11", "f0", "f31", "f15"];
const NUMBERS: [&str; 36] = [
    "0", "1", "-1", "2", "4", "8", "12", "16", "-16", "31", "32", "-32", "-33", "48", "64", "96", "124", "128", "-128",
    "248", "252", "255", "256", "496", "504", "512", "-512", "1020", "1024", "2040", "2047", "-2048", "2048", "-2049",
    "0x7f", "(3+4)*8",
];

/// A line for a name and the shape of its operands, by letters: `d` an
/// integer register, `f` one of numbers with a point, `n` a number, `h` a
/// shift, `u` 20 bits, `m` memory, `0` memory without an offset, `r` a
/// rounding mode or none, `z` 5 bits, `c` a register of the system, `v` the
/// name of a variable, `y` the same with nothing added.
fn line(r: &mut Random, name: &str, shape: &str) -> String {
    let mut operands: Vec<String> = vec![];
    for letter in shape.chars() {
        // The same register again, often: the short forms ask for it.
        if letter == 'd'
            && r.next(3) == 0
            && let Some(last) = operands.last().filter(|l| INTS.contains(&&l[..]))
        {
            operands.push(last.clone());
            continue;
        }
        operands.push(match letter {
            'd' => r.of(&INTS).into(),
            'f' => r.of(&FLOATS).into(),
            'n' => r.of(&NUMBERS).into(),
            'h' => r.next(68).to_string(),
            'u' => r
                .of(&["0", "1", "31", "32", "0x12345", "0xfffff", "0xfffe0", "0xfffdf", "0x100000", "-1", "%hi(v)"])
                .into(),
            'm' => match r.next(8) {
                0 => format!("%lo(v+4)({})", r.of(&INTS)),
                1 => format!("({})", r.of(&INTS)),
                _ => format!("{}({})", r.of(&NUMBERS), r.of(&INTS)),
            },
            '0' => format!("{}({})", r.of(&["", "0"]), r.of(&INTS)),
            'r' => match r.of(&["", "", "rne", "rtz", "rdn", "rup", "rmm", "dyn", "bad"]) {
                "" => continue,
                mode => mode.into(),
            },
            'z' => r.next(34).to_string(),
            'c' => r.of(&["fcsr", "mstatus", "cycle", "0x123", "4095", "4096", "time", "sscratch", "pmpaddr12"]).into(),
            'v' => r.of(&["v", "v+4", "w-8"]).into(),
            // clang goes wrong with a number beside it for the short forms,
            // and does not take one in a call.
            'y' => "v".into(),
            _ => unreachable!(),
        });
    }
    format!("{name} {}", operands.join(", ")).trim().to_string()
}

fn lines(r: &mut Random, groups: &[(&str, &str)], each: usize) -> Vec<String> {
    let mut out = vec![];
    for (shapes, names) in groups {
        for shape in shapes.split('|') {
            for name in names.split_whitespace() {
                let count = if shape.is_empty() { 1 } else { each };
                out.extend((0..count).map(|_| line(r, name, shape)));
            }
        }
    }
    out
}

/// What every processor of Linux has.
const USUAL: &[(&str, &str)] = &[
    (
        "ddd|ddn",
        "add sub sll slt sltu xor srl sra or and addw subw sllw srlw sraw mul mulh mulhsu mulhu div divu rem remu",
    ),
    ("ddd", "mulw divw divuw remw remuw"),
    ("ddn", "addi slti sltiu xori ori andi addiw"),
    ("ddh", "slli srli srai slliw srliw sraiw sll srl sra sllw srlw sraw"),
    ("du", "lui"),
    ("dm|dv", "lb lh lw ld lbu lhu lwu"),
    ("dm|dvd", "sb sh sw sd"),
    ("fm|fvd", "flw fld fsw fsd"),
    ("dd", "mv move not neg negw sext.w sext.b sext.h zext.b zext.h zext.w seqz snez sltz sgtz"),
    ("ddd", "sgt sgtu"),
    ("|d|dd|ddn|dn|m|dm", "jalr"),
    ("d|m|dn", "jr"),
    ("", "nop ret ecall ebreak scall sbreak unimp fence fence.i fence.tso sret mret wfi sfence.vma dret"),
    ("d|dd", "sfence.vma fscsr fsrm fsflags"),
    ("z|dz", "fsrmi fsflagsi"),
    ("dcd|dcz", "csrrw csrrs csrrc"),
    ("dcz", "csrrwi csrrsi csrrci"),
    ("cd|cz", "csrw csrs csrc"),
    ("cz", "csrwi csrsi csrci"),
    ("dc", "csrr"),
    ("d", "rdcycle rdtime rdinstret rdcycleh rdtimeh rdinstreth frcsr frrm frflags"),
    ("d0", "lr.w lr.d lr.w.aq lr.d.rl lr.w.aqrl"),
    (
        "dd0",
        "sc.w sc.d sc.w.rl sc.d.aqrl amoswap.w amoadd.w amoxor.w amoand.w amoor.w amomin.w amomax.w amominu.w amomaxu.w \
         amoswap.d amoadd.d amoxor.d amoand.d amoor.d amomin.d amomax.d amominu.d amomaxu.d amoadd.w.aq amoor.d.rl \
         amoswap.w.aqrl amomaxu.d.aq",
    ),
    ("ffffr", "fmadd.s fmsub.s fnmadd.s fnmsub.s fmadd.d fmsub.d fnmadd.d fnmsub.d"),
    ("fffr", "fadd.s fsub.s fmul.s fdiv.s fadd.d fsub.d fmul.d fdiv.d"),
    ("ffr", "fsqrt.s fsqrt.d fcvt.s.d fcvt.d.s"),
    ("fff", "fsgnj.s fsgnjn.s fsgnjx.s fmin.s fmax.s fsgnj.d fsgnjn.d fsgnjx.d fmin.d fmax.d"),
    ("dff", "feq.s flt.s fle.s fgt.s fge.s feq.d flt.d fle.d fgt.d fge.d"),
    ("ff", "fmv.s fneg.s fabs.s fmv.d fneg.d fabs.d"),
    ("df", "fclass.s fclass.d fmv.x.w fmv.x.s fmv.x.d"),
    ("fd", "fmv.w.x fmv.s.x fmv.d.x"),
    ("dfr", "fcvt.w.s fcvt.wu.s fcvt.l.s fcvt.lu.s fcvt.w.d fcvt.wu.d fcvt.l.d fcvt.lu.d"),
    ("fdr", "fcvt.s.w fcvt.s.wu fcvt.s.l fcvt.s.lu fcvt.d.w fcvt.d.wu fcvt.d.l fcvt.d.lu"),
    ("dv", "la lla lga la.tls.ie la.tls.gd"),
    ("y|dy", "call"),
    ("v|dv", "jal"),
    ("y", "tail"),
    ("v", "j"),
    ("yd", "jump"),
    ("ddv", "beq bne blt bge bltu bgeu bgt ble bgtu bleu"),
    ("dv", "beqz bnez bltz bgez blez bgtz"),
    // The short forms, by their name.
    ("dd", "c.mv c.add c.sub c.xor c.or c.and c.subw c.addw"),
    ("dn", "c.li c.addi c.addiw c.andi c.addi16sp"),
    ("dh", "c.slli c.srli c.srai"),
    ("du|dn", "c.lui"),
    ("ddn", "c.addi4spn"),
    ("d", "c.jr c.jalr"),
    ("dm", "c.lw c.ld c.sw c.sd c.lwsp c.ldsp c.swsp c.sdsp"),
    ("fm", "c.fld c.fsd c.fldsp c.fsdsp c.flw c.fsw c.flwsp c.fswsp"),
    ("y", "c.j c.jal"),
    ("dy", "c.beqz c.bnez"),
    ("", "c.nop c.ebreak c.unimp"),
];

/// The forms that need extensions.
const MORE: &[(&str, &str)] = &[
    ("dd", "sext.b sext.h zext.h zext.w zext.b clz ctz cpop clzw ctzw cpopw orc.b rev8 brev8 zip unzip"),
    (
        "dd",
        "sha256sum0 sha256sum1 sha256sig0 sha256sig1 sha512sum0 sha512sum1 sha512sig0 sha512sig1 sm3p0 sm3p1 aes64im",
    ),
    (
        "ddd",
        "sh1add sh2add sh3add add.uw sh1add.uw sh2add.uw sh3add.uw andn orn xnor max maxu min minu rol ror rolw rorw \
         clmul clmulh clmulr bclr bext binv bset czero.eqz czero.nez pack packh packw xperm4 xperm8 aes64es aes64esm \
         aes64ds aes64dsm aes64ks2 sha512sum0r sha512sum1r sha512sig0l sha512sig1l sha512sig0h sha512sig1h",
    ),
    ("ddh", "slli.uw rori roriw bclri bexti binvi bseti ror rorw bclr bext binv bset aes64ks1i"),
    ("dddz", "aes32esi aes32esmi aes32dsi aes32dsmi sm4ed sm4ks"),
    ("0", "cbo.clean cbo.flush cbo.inval cbo.zero"),
    ("m", "prefetch.i prefetch.r prefetch.w"),
    ("", "pause wrs.nto wrs.sto ntl.p1 ntl.pall ntl.s1 ntl.all sfence.w.inval sfence.inval.ir hfence.vvma"),
    ("dd", "sinval.vma hfence.vvma hfence.gvma"),
    ("d0", "hlv.b hlv.bu hlv.h hlv.hu hlvx.hu hlv.w hlv.wu hlvx.wu hlv.d hsv.b hsv.h hsv.w hsv.d"),
    (
        "dd0",
        "amocas.w amocas.d amoadd.b amoswap.h amomaxu.b amoand.h.aqrl amoor.b.aq amomin.h amoxor.b amominu.h amomax.b",
    ),
    ("fm", "flh fsh"),
    ("ffffr", "fmadd.h fmsub.h fnmadd.h fnmsub.h"),
    ("fffr", "fadd.h fsub.h fmul.h fdiv.h"),
    ("ffr", "fsqrt.h fcvt.s.h fcvt.h.s"),
    ("fff", "fsgnj.h fsgnjn.h fsgnjx.h fmin.h fmax.h"),
    ("dff", "feq.h flt.h fle.h fgt.h fge.h"),
    ("ff", "fmv.h fneg.h fabs.h"),
    ("df", "fclass.h fmv.x.h"),
    ("fd", "fmv.h.x"),
    ("dfr", "fcvt.w.h fcvt.wu.h fcvt.l.h fcvt.lu.h"),
    ("fdr", "fcvt.h.w fcvt.h.wu fcvt.h.l fcvt.h.lu"),
    ("d", "c.not c.zext.b c.sext.b c.zext.h c.sext.h c.zext.w"),
    ("dd", "c.mul not zext.b sext.h zext.h zext.w"),
    ("dm", "c.lbu c.lhu c.lh c.sb c.sh lbu lhu lh sb sh"),
    ("ddd", "mul"),
];

const ALL: &str = ".option arch, +zba, +zbb, +zbc, +zbs, +zbkb, +zbkc, +zbkx, +zknd, +zkne, +zknh, +zksed, +zksh, \
                   +zicond, +zicbom, +zicbop, +zicboz, +zihintpause, +zihintntl, +zawrs, +zfh, +zacas, +zabha, +svinval, \
                   +h, +zcb\n";

#[test]
fn instructions() {
    let mut r = Random(1);
    let forms = lines(&mut r, USUAL, 45);
    compare("usual", Machine::Riscv64, "", &forms, 7000, false);
    let forms = lines(&mut r, USUAL, 25);
    compare("plain", Machine::Riscv64, ".option norvc\n.option norelax\n", &forms, 4000, false);
    // In a function: what names a symbol becomes another kind of
    // relocation.
    let numbers: Vec<_> = forms.into_iter().filter(|l| !l.contains(['v', 'w']) || l.starts_with("csr")).collect();
    compare("inside", Machine::Riscv64, ".option norvc\n.option norelax\n", &numbers, 900, true);
    compare("more", Machine::Riscv64, ALL, &lines(&mut r, MORE, 25), 2500, false);
}

#[test]
fn instructions_of_32_bits() {
    let mut r = Random(2);
    compare("usual32", Machine::Riscv32, "", &lines(&mut r, USUAL, 25), 3000, false);
    compare("more32", Machine::Riscv32, ALL, &lines(&mut r, MORE, 15), 1200, false);
}

/// `li` of numbers of every length: the same instructions as clang.
#[test]
fn numbers() {
    let mut r = Random(3);
    let mut forms = vec![];
    for k in 0..6000 {
        let n = (r.next(1 << 31) as u64) << 33 ^ (r.next(1 << 31) as u64) << 11 ^ r.next(1 << 20) as u64;
        let (a, b) = (r.next(64), r.next(64));
        let n = match k % 5 {
            0 => n >> a,
            1 => (n >> a) << b,
            2 => !((n >> a) << b),
            3 => (1u64 << a).wrapping_sub(1 << b),
            _ => ((n >> a & 0xfff) << b).wrapping_sub(r.next(4096) as u64),
        } as i64;
        forms.push(format!("li {}, {n}", r.of(&INTS)));
    }
    compare("numbers", Machine::Riscv64, "", &forms, 6000, false);
    compare("numbers-plain", Machine::Riscv64, ".option norvc\n", &forms, 6000, false);
    let short: Vec<_> = forms
        .iter()
        .map(|l| {
            let (start, n) = l.rsplit_once(' ').unwrap();
            format!("{start} {}", n.parse::<i64>().unwrap() as i32 as u32)
        })
        .collect();
    compare("numbers32", Machine::Riscv32, "", &short, 6000, false);
}

/// The registers of the system by their names, and the formats of `.insn`.
#[test]
fn names_and_formats() {
    let mut lines: Vec<String> =
        ["fflags frm fcsr cycle time instret sstatus sie stvec scounteren senvcfg sstateen0 sstateen1 sstateen2 \
         sstateen3 scountinhibit sscratch sepc scause stval sip stimecmp siselect sireg sireg2 sireg3 sireg4 sireg5 \
         sireg6 stopei satp scontext scountovf stopi vsstatus vsie vstvec vsscratch vsepc vscause vstval vsip \
         vstimecmp vsiselect vsireg vsireg2 vsireg3 vsireg4 vsireg5 vsireg6 vstopei vsatp vstopi hstatus hedeleg \
         hideleg hie htimedelta hcounteren hgeie hvien hvictl henvcfg hstateen0 hstateen1 hstateen2 hstateen3 htval \
         hip hvip hviprio1 hviprio2 htinst hgatp hcontext hgeip mvendorid marchid mimpid mhartid mconfigptr mstatus \
         misa medeleg mideleg mie mtvec mcounteren mvien mvip menvcfg mstateen0 mstateen1 mstateen2 mstateen3 \
         mcountinhibit mcyclecfg minstretcfg mscratch mepc mcause mtval mip mtinst mtval2 miselect mireg mireg2 mireg3 \
         mireg4 mireg5 mireg6 mtopei mtopi mnscratch mnepc mncause mnstatus mseccfg tselect tdata1 mcontrol tdata2 \
         tdata3 tinfo tcontrol mcontext mscontext dcsr dpc dscratch0 dscratch dscratch1 mcycle minstret cycleh timeh \
         instreth sieh siph stimecmph vsieh vsiph vstimecmph hedelegh hidelegh htimedeltah hvienh henvcfgh hvictlh \
         hviph hviprio1h hviprio2h mstatush medelegh midelegh mieh mvienh mviph menvcfgh miph mseccfgh mcycleh \
         minstreth sbadaddr mbadaddr sptbr mucounteren ssp seed jvt vstart vxsat vxrm vcsr vl vtype vlenb mstateen0h \
         mstateen3h hstateen1h"]
        .iter()
        .flat_map(|l| l.split_whitespace())
        .map(|n| format!("csrr a0, {n}"))
        .collect();
    for n in 0..66 {
        for name in [
            "hpmcounter#",
            "hpmcounter#h",
            "mhpmcounter#",
            "mhpmcounter#h",
            "mhpmevent#",
            "mhpmevent#h",
            "pmpcfg#",
            "pmpaddr#",
        ] {
            lines.push(format!("csrw {}, a1", name.replace('#', &n.to_string())));
        }
    }
    let formats = ".insn r 0x33, 0, 0, a0, a1, a2|.insn r OP, 7, 127, a0, a1, a2|.insn r CUSTOM_0, 1, 2, zero, s3, fa2|\
        .insn r MADD, 7, 1, fa0, fa1, fa2, fs3|.insn r4 0x43, 0, 3, fa0, fa1, fa2, fs3|.insn r 0x33, 8, 0, a0, a1, a2|\
        .insn i 0x13, 0, a0, a0, 5|.insn i OP_IMM, 7, a0, a1, -2048|.insn i 0x13, 0, a0, a1, 2048|\
        .insn i LOAD, 3, t0, 16(sp)|.insn i 0x3, 3, t0, %lo(v)(a5)|.insn i 0x13, 0, a0, a0, %lo(v)|\
        .insn s STORE, 2, a0, -4(sp)|.insn s 0x23, 2, a0, %lo(v)(a1)|.insn u LUI, a0, 0xfffff|.insn u 0x37, a0, 0x100000|\
        .insn 0x13|.insn 4, 0x00000013|.insn 2, 0x13|.insn 0x1|.insn 2, 0x0001|.insn 4, 1|.insn 0x9002|\
        .insn cr 2, 9, a0, a1|.insn ci 1, 2, a0, -3|.insn ci 1, 2, a0, 32|.insn ciw 0, 0, a0, 255|.insn css 2, 6, a0, 63|\
        .insn cl 0, 2, a0, 4(a1)|.insn cs 0, 6, a0, 0(s1)|.insn ca 1, 0x23, 3, a0, a1|.insn ciw 0, 0, t0, 4|\
        .insn cl 0, 2, a0, 4(sp)|.insn i 0x20, 0, a0, a1, 1|.insn r 0x33, 0, 128, a0, a1, a2|.insn b 0x63, 0, a0, a1|\
        fence r, w|fence rw, rw|fence iorw, iorw|fence io, o|fence wr, r|fence x, r|fence r|fence i, o|fence orw, w|\
        jalr zero, a0, 4|jalr -1(sp)|jr 8(ra)|jalr a0, %lo(v)(a1)|add a0, a0, tp, %tprel_add(t)|lui a5, %tprel_hi(t)|\
        addi a5, a5, %tprel_lo(t)|lw a5, %tprel_lo(t+4)(a5)|sw a5, %tprel_lo(t)(a5)|auipc a0, %tls_ie_pcrel_hi(t)|\
        auipc a0, %tls_gd_pcrel_hi(t)|auipc a0, %got_pcrel_hi(t)|auipc a0, %pcrel_hi(t+4)|auipc a0, %hi(t)|\
        lui a0, %pcrel_hi(t)|addi a0, a0, %hi(t)|lw a0, %tprel_hi(t)(a0)|add a0, a0, a1, %tprel_lo(t)|addi a0, a0, t|\
        auipc a0, %tlsdesc_hi(t)|lui a0, 0x12345|lui a0, t|li a0, t|lw a0, 5|sw a0, t|fld fa0, t|flw a0, 4(sp)|\
        call g@plt|tail g@plt|jal g|la a0, 5|lla a0, 0x12345|la a0, 0x123456789|beq a0, 5, g|bltz fa0, g|amoadd.w a0, a1, 4(a2)|\
        lr.w a0, a1, (a2)|csrw 0x1000, a0|csrwi mstatus, 32|csrr a0, nothing|slli a0, a0, 64|addi a0, a0|ret a0|add a0, a1|\
        frob a0|vadd.vv v0, v1, v2|vsetvli a0, a1, e8|clz a0, a1|pause|add A0, a1, a2|add x32, x1, x2|add x01, x1, x2|\
        c.lw a0, 128(a1)|c.lw t0, 0(a1)|c.addi16sp sp, 8|c.addi4spn a0, sp, 0|c.lui sp, 1|c.li a0, 32|c.jr zero|c.sub a0, t0";
    lines.extend(formats.split('|').map(|s| s.trim().to_string()));
    compare("names", Machine::Riscv64, "", &lines, 330, false);
    compare("names32", Machine::Riscv32, "", &lines, 420, false);
}

/// The whole of an object that counts: the sections with their bytes and
/// relocations, and the symbols that have a name in the text.
fn whole(o: &Object) -> Vec<String> {
    let mut out = vec![];
    let mut order: Vec<_> = o.sections.iter().enumerate().collect();
    order.sort_by_key(|(_, s)| &s.name);
    for (i, s) in order {
        if s.size == 0 || s.name == ".strtab" {
            continue;
        }
        // clang always has 2 for the code of a file, 1 in other sections.
        let align = if s.flags & 4 != 0 { s.align.max(4) } else { s.align };
        out.push(format!("{} kind {} flags {:#x} align {align}", s.name, s.kind, s.flags));
        let mut relocs = relocs(o, i, 0, u64::MAX).into_iter().peekable();
        for (n, line) in s.bytes.chunks(8).enumerate() {
            let hex: String = line.iter().map(|b| format!("{b:02x}")).collect();
            out.push(format!("  {:x}: {hex}", 8 * n));
            while let Some(r) = relocs.next_if(|r| r.0 < 8 * (n as u64 + 1)) {
                out.push(format!("  {:x} {} {} {:+}", r.0, r.1, r.2, r.3));
            }
        }
    }
    let named = o.symbols.iter().filter(|s| !s.name.is_empty() && !s.name.starts_with(['.', '$']));
    let mut symbols: Vec<_> = named
        .map(|s| {
            let place = match s.place {
                Place::Section(i) => o.sections[i].name.clone(),
                p => format!("{p:?}"),
            };
            format!(
                "{} {place} {:#x} size {} binding {} kind {} {}",
                s.name, s.value, s.size, s.binding, s.kind, s.other
            )
        })
        .collect();
    symbols.sort();
    out.extend(symbols);
    out.push(format!("flags {:#x}", o.flags));
    out
}

/// Compares the whole object of a text; what differs, if anything.
fn difference(name: &str, machine: Machine, text: &str) -> Option<String> {
    let theirs = clang(machine, name, text)?;
    let (own, theirs) = match (ours(machine, text), theirs) {
        (Err(e), Err(_)) => return Some(format!("{name}: refused by both: {e}")),
        (Ok(own), Ok(theirs)) => {
            // To look at when they differ.
            let own_file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("rv-{name}.own.o"));
            std::fs::write(own_file, own.write().unwrap()).unwrap();
            (whole(&own), whole(&theirs))
        }
        (Ok(_), Err(e)) => return Some(format!("{name}: clang refuses\n{e}")),
        (Err(e), Ok(_)) => return Some(format!("{name}: refused: {e}")),
    };
    if own == theirs {
        return None;
    }
    let at = own.iter().zip(&theirs).position(|(a, b)| a != b).unwrap_or(own.len().min(theirs.len()));
    let part = |l: &[String]| l[at.saturating_sub(3)..(at + 6).min(l.len())].join("\n");
    Some(format!("{name}, line {at}\nours\n{}\nclang\n{}\nin rv-{name}.s", part(&own), part(&theirs)))
}

fn same(texts: impl IntoIterator<Item = (String, Machine, String)>) {
    let found: Vec<_> = texts.into_iter().filter_map(|(name, m, text)| difference(&name, m, &text)).collect();
    assert!(found.is_empty(), "{} differ\n{}", found.len(), found.join("\n"));
}

/// A file of instructions, labels and data one after the other, chosen
/// here: the distances, near the limits of each form of a branch, and what
/// the linker may change between two places.
fn file_of(r: &mut Random, size: usize) -> String {
    let mut out = String::new();
    let labels = 14;
    let mut order: Vec<usize> = (0..labels).collect();
    for i in 0..labels {
        order.swap(i, r.next(labels));
    }
    let mut defined = 0;
    let label = |r: &mut Random| match r.next(7) {
        0 => r.of(&["g0", "g1", "w0", "ext", "other"]).to_string(),
        _ => format!(".La{}", r.next(labels)),
    };
    for n in 0..size {
        if defined < labels && (r.next(size / labels) == 0 || size - n <= labels - defined) {
            out += &format!(".La{}:\n", order[defined]);
            defined += 1;
        }
        let (a, b) = (label(r), label(r));
        let line = match r.next(26) {
            0 => format!("j {a}"),
            1 => format!("beqz {}, {a}", r.of(&["a0", "t0"])),
            2 => format!("bne {}, {}, {a}", r.of(&["a0", "zero"]), r.of(&["s1", "t6", "zero"])),
            3 => format!("call {a}"),
            4 => format!("lla a0, {a}"),
            5 => format!("la a1, {a}"),
            6 => format!("jal {a}"),
            7 => format!("lw a2, {a}"),
            // Large ones in a large file may make a branch longer for the
            // time of one turn, in another order here than in clang.
            8 => format!(".p2align {}", r.next(if size > 300 { 2 } else { 6 })),
            9 => format!(".skip {}", 2 * r.next(200)),
            10 => format!(".option {}", r.of(&["relax", "norelax", "relax", "rvc", "norvc"])),
            11 => "1:".into(),
            12 => "bltu a0, a1, 1f\n1:".into(),
            13 => format!("lui a0, %hi({a})\n addi a0, a0, %lo({a})"),
            14 => format!(".word {b}"),
            15 => format!(".quad {b} + 4"),
            16 => "1: auipc a0, %pcrel_hi(ext)\n sd a1, %pcrel_lo(1b)(a0)".into(),
            _ => r.of(&["nop", "add a0, a0, a1", "li a0, 0x12345678", "ret", "addi t0, t1, 100", "mv s1, a0"]).into(),
        };
        out += &format!(" {line}\n");
    }
    out + "g0: nop\ng1: call g0\n.weak w0\nw0: ret\n.globl g0, g1\n.data\n .quad .La1\n .word g1 - g0, .La3 - .La2, .La5 - .La4\n"
}

#[test]
fn files() {
    let mut r = Random(4);
    let mut all = vec![];
    for n in 0..60 {
        let size = [30, 120, 700, 60][n % 4];
        let text = file_of(&mut r, size);
        all.push((
            format!("fixed{n}"),
            Machine::Riscv64,
            format!(".option norelax\n{}", text.replace(".option relax", "")),
        ));
        all.push((format!("file32-{n}"), Machine::Riscv32, text.replace("sd a1", "sw a1").replace(".quad", ".word")));
        all.push((format!("file{n}"), Machine::Riscv64, text));
    }
    same(all);
}

/// Directives, distances and relocations, each in a small file of its own.
#[test]
fn pieces() {
    let texts = [
        // Frames, over code that the linker may change and over other code.
        "f: .cfi_startproc\n addi sp, sp, -16\n .cfi_def_cfa_offset 16\n sd ra, 8(sp)\n .cfi_offset ra, -8\n call g\n \
         .cfi_offset s0, -16\n nop\n .cfi_def_cfa s0, 0\n call g\n .cfi_restore ra\n .cfi_def_cfa sp, 16\n \
         addi sp, sp, 16\n .cfi_def_cfa_offset 0\n ret\n .cfi_endproc\n .size f, .-f\n",
        ".option norelax\nf: .cfi_startproc\n addi sp, sp, -16\n .cfi_def_cfa_offset 16\n .cfi_offset 1, -8\n call g\n \
         .cfi_offset fs0, -16\n .skip 300\n .cfi_def_cfa_register s0\n ret\n .cfi_endproc\n",
        "f: .cfi_startproc\n .cfi_personality 155, DW.ref.p\n .cfi_lsda 27, .Llsda\n .cfi_signal_frame\n nop\n .cfi_undefined ra\n \
         .cfi_remember_state\n nop\n .cfi_restore_state\n .cfi_return_column x5\n nop\n .cfi_endproc\n .section .gcc_except_table,\"a\"\n\
         .Llsda: .byte 0\n",
        "f: .cfi_startproc\n call g\n .skip 100\n call g\n .cfi_def_cfa_offset 32\n nop\n .cfi_endproc\nh: .cfi_startproc simple\n \
         nop\n .cfi_endproc\n",
        // Numbers of seven bits at each place, and lengths.
        "a: call g\nb: nop\nc:\n .section .d,\"a\"\n .uleb128 b - a\n .uleb128 c - b\n .uleb128 300\n .sleb128 -5\n .uleb128 c - a\n",
        "a: nop\nb: call g\nc:\n .section .d,\"a\"\n .uleb128 b - a\n .word b - a, c - a\n .quad c - a + 7\n .short c - a\n .byte c - b\n",
        // Alignments.
        "nop\n .balign 16\n call g\n .p2align 4,,7\n nop\n .balign 8, 0\n .p2align 3\n .data\n .byte 1\n .balign 8\n .byte 2\n",
        ".option norvc\n nop\n .balign 16\n nop\n .balign 4\n .balign 8\n nop\n",
        ".option norelax\n nop\n .balign 16\n nop\n .option relax\n .balign 16\n nop\n .option norelax\n .balign 32\n nop\n",
        // Names: of other names, weak, hidden, of a section.
        ".set y, x + 4\nx: nop\n nop\n call y\n j y\n beqz a0, y\n lla a0, y\n .quad y\n",
        ".weak w\nw: nop\n j w\n beqz a0, w\n beq a0, a1, w\n call w\n lla a0, w\n .hidden h\n .globl h\nh: j h\n call h\n",
        ".globl g\ng: nop\n .set l, g\n j l\n beqz a0, l\n jal ra, l\n .protected p\n .globl p\np: bnez a0, p\n",
        ".type f, @function\n .globl f\nf: ret\n .size f, .-f\n .variant_cc f\n .local z\n .comm z, 8, 8\n .comm y, 4, 4\n lla a0, z\n",
        ".section .text.a,\"ax\",@progbits\na: call b\n j b\n beqz a0, b\n .section .text.b,\"ax\",@progbits\nb: ret\n \
         .word a - b\n .quad b - a\n .text\n call a\n",
        // Tables of jumps and their users.
        "f: slli a0, a0, 2\n lla a1, .Lt\n add a0, a0, a1\n lw a0, 0(a0)\n add a0, a0, a1\n jr a0\n.Lc0: call x\n.Lc1: ret\n \
         .section .rodata,\"a\"\n .p2align 2\n.Lt: .word .Lc0 - .Lt, .Lc1 - .Lt\n .quad .Lc1\n .word .Lc1 - .\n",
        ".L1: auipc a0, 0\n .reloc .L1, R_RISCV_PCREL_HI20, x\n .reloc ., R_RISCV_PCREL_LO12_I, .L1\n lw a0, 0(a0)\n",
        // The instructions of an extension that are those of another.
        ".option arch, +zcb, +zbb, +zbkb\n zext.h s1, s1\n pack s1, s1, zero\n \
         .option arch, -zbb\n zext.h s1, s1\n zext.h a0, a1\n",
        ".option arch, +zcb, +zbkb\n pack s1, s1, zero\n zext.h s1, s1\n",
        // Another name of what is common in the file has its size.
        ".local d\n .comm d, 8, 8\n .weak a\na = d\n .globl b\nb = d + 4\n",
        // Numbers as C has them.
        ".byte 0x52U, 5L, 7ul, 010ULL\n li a0, 0x1234LL\n .if 5U != 5\n .error \"no\"\n .endif\n",
        // Threads.
        "lui a5, %tprel_hi(t)\n add a5, a5, tp, %tprel_add(t)\n lw a0, %tprel_lo(t)(a5)\n sw a0, %tprel_lo(t)(a5)\n la.tls.ie a0, t\n \
         la.tls.gd a0, t\n call __tls_get_addr@plt\n .section .tbss,\"awT\",@nobits\n .globl t\nt: .zero 4\n",
        ".Ld: auipc a0, %tlsdesc_hi(t)\n ld a1, %tlsdesc_load_lo(.Ld)(a0)\n addi a0, a0, %tlsdesc_add_lo(.Ld)\n \
         jalr t0, 0(a1), %tlsdesc_call(.Ld)\n",
        // The two halves of an address, written one by one.
        "1: auipc a0, %pcrel_hi(x)\n2: auipc a1, %got_pcrel_hi(y)\n ld a1, %pcrel_lo(2b)(a1)\n addi a0, a0, %pcrel_lo(1b)\n \
         sw a1, %pcrel_lo(1b)(a0)\n lui a2, %hi(x + 8)\n ld a2, %lo(x + 8)(a2)\n sd a2, %lo(x)(a2)\n",
        ".option norelax\n1: auipc a0, %pcrel_hi(1f)\n addi a0, a0, %pcrel_lo(1b)\n nop\n1: nop\n lui a0, %hi(0x12345678)\n \
         addi a0, a0, %lo(0x12345678)\n",
        // The state, kept and given back.
        ".option push\n .option norvc\n .option norelax\n add a0, a0, a1\n call g\n .option pop\n add a0, a0, a1\n call g\n \
         .option nopic\n la a0, x\n .option pic\n la a0, x\n",
        ".option arch, +zbb\n clz a0, a1\n .option arch, rv64gc_zba\n sh1add a0, a0, a1\n .option push\n .option arch, -c\n \
         add a0, a0, a1\n .option pop\n add a0, a0, a1\n",
        ".option norelax\n call g\n j 1f\n nop\n1: .option relax\n j 1f\n call g\n1: .option norelax\n j 1b\n beqz a0, 1b\n .word 1b - .\n",
        // Data and strings, macros and conditions.
        ".macro save r, n\n sd \\r, 8*\\n(sp)\n .endm\n .irp r, s0, s1, s2\n save \\r, 3\n .endr\n .rept 3\n nop\n .endr\n \
         .if 1 > 0\n li a0, 1\n .else\n li a0, 2\n .endif\n .equ SIZE, 64\n addi sp, sp, -SIZE\n li a1, SIZE * 3 + 1\n ld a0, SIZE - 8(sp)\n",
        ".section .rodata\n .string \"a\", \"b\"\n .half 5\n .hword 6\n .2byte 7\n .4byte 8\n .8byte 9\n .dword 10\n .word 1f - .\n1:\n .ascii \"xy\"\n",
        "ret # with words ; behind\n nop; nop /* and\n over lines */\n // no more\n.L1: li a0, 'a'\n lw a0, (1 << 3)(a1)\n lw a0, 4 + 4 (a1)\n",
        ".insn r 0x33, 0, 0, a0, a1, a2\n .insn i CUSTOM_1, 2, a0, 8(a1)\n .insn 0x0001\n .insn 0x00000013\n",
        ".attribute 5, \"rv64i2p1\"\n .attribute stack_align, 16\n nop\n",
        ".attribute arch, \"rv64gc\"\n .attribute unaligned_access, 1\n nop\n",
    ];
    // Those that have no instruction or data of 64 bits.
    let both: Vec<_> = texts
        .iter()
        .enumerate()
        .filter(|(_, t)| !["sd ", "ld ", "quad", "dword", "rv64"].iter().any(|w| t.contains(w)))
        .collect();
    assert!(both.len() > 12);
    same(both.iter().map(|(n, text)| (format!("piece32-{n}"), Machine::Riscv32, text.to_string())));
    same(texts.iter().enumerate().map(|(n, text)| (format!("piece{n}"), Machine::Riscv64, text.to_string())));
}

/// What is wrong, or not known here, is refused with its line and its
/// reason, never guessed.
#[test]
fn mistakes() {
    let of = |arch: &str, text: &str| {
        let e = ours(if arch == "32" { Machine::Riscv32 } else { Machine::Riscv64 }, &format!("nop\n{text}\nnop\n"));
        e.err().unwrap_or_else(|| "taken".into())
    };
    let mut others = vec![];
    for (text, reason) in [
        ("frob a0, a1", "is not known"),
        ("addi a0, a1, 2048", "2048"),
        ("addi a0, a1, -2049", "-2049"),
        ("lui a0, 0x100000", "0x100000"),
        ("slli a0, a0, 64", "64"),
        ("slliw a0, a0, 32", "32"),
        ("lw a0, 2048(a1)", "2048"),
        ("sw a0, 0(fa0)", "0(fa0)"),
        ("add a0, a1, fa2", "fa2"),
        ("fadd.d a0, fa1, fa2", "a0"),
        ("add a0, a1", "add"),
        ("add a0, a1, a2, a3", "add"),
        ("beq a0, a1, 8", "8"),
        ("j 0x1000", "0x1000"),
        ("li a0, undefined", "undefined"),
        ("li fa0, 1", "fa0"),
        ("csrr a0, nothing", "nothing"),
        ("csrwi mstatus, 32", "32"),
        ("amoadd.w a0, a1, 4(a2)", "4"),
        ("fence x, w", "x"),
        ("c.addi a0, 32", "32"),
        ("c.lw t0, 0(a1)", "c.lw"),
        ("vadd.vv v0, v1, v2", "vector"),
        ("vsetvli a0, a1, e8, m1, ta, ma", "vector"),
        ("sh1add a0, a0, a1", "zba"),
        ("clz a0, a1", "zbb"),
        (".option norvc\nc.nop", "c.nop"),
        (".option arch, +v", "v"),
        (".option arch, rv64gcxyz", "xyz"),
        (".option nothing", "nothing"),
        (".option pop", "pop"),
        ("la.tlsdesc a0, t", "la.tlsdesc"),
        ("addi a0, a0, %pcrel_lo(x", "%pcrel_lo"),
        ("addi a0, a0, %nothing(x)", "%nothing"),
        ("addi a0, a0, %hi(x)", "%hi"),
        ("auipc a0, %lo(x)", "%lo"),
        ("addi a0, a0, %pcrel_lo(x)", "x"),
        ("addi a0, a0, x", "x"),
        (".insn 4, 0x20", "0x20"),
        (".insn 2, 0x13", "0x13"),
        (".insn r 0x33, 8, 0, a0, a1, a2", "8"),
        (".dtprelword t", ".dtprelword"),
        (".word x - y - z", "addresses that are not in one section"),
        (".skip 1f - 0f\n0: call x\n1:", "may change"),
        (".half x", "x"),
    ] {
        let e = of("64", text);
        if !e.contains(reason) || !e.contains(":2:") && !e.contains(":3:") {
            others.push(format!("{text}: {e}"));
        }
    }
    for text in [
        "ld a0, 0(a1)",
        "addw a0, a0, a1",
        "slli a0, a0, 32",
        "fcvt.d.l fa0, a0",
        "li a0, 0x100000000",
        "c.ld a0, 0(a1)",
        ".quad x",
    ] {
        others.extend((of("32", text) == "taken").then(|| text.to_string()));
    }
    for text in ["rdcycleh a0", "c.jal x"] {
        others.extend((of("64", text) == "taken").then(|| text.to_string()));
    }
    assert!(others.is_empty(), "{}", others.join("\n"));
}
