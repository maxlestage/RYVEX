//! The names of RISC-V: registers, control and status registers, rounding
//! modes, extensions.

/// The names of the integer registers in the calls, by their numbers.
pub const INTEGERS: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2",
    "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
];

/// The integer register of a name: `x10` or `a0`.
pub fn integer(name: &str) -> Option<u32> {
    if name == "fp" {
        return Some(8);
    }
    numbered(name, "x", 31).or_else(|| INTEGERS.iter().position(|n| *n == name).map(|n| n as u32))
}

/// The register of numbers with a point: `f10` or `fa0`.
pub fn float(name: &str) -> Option<u32> {
    let temporary = |n: u32| if n < 8 { n } else { n + 20 };
    let saved = |n: u32| if n < 2 { n + 8 } else { n + 16 };
    None.or_else(|| numbered(name, "ft", 11).map(temporary))
        .or_else(|| numbered(name, "fs", 11).map(saved))
        .or_else(|| numbered(name, "fa", 7).map(|n| n + 10))
        .or_else(|| numbered(name, "f", 31))
}

/// The name of a register of numbers with a point: `fa0`.
pub fn of_float(n: u8) -> String {
    match n {
        0..8 => format!("ft{n}"),
        8..10 => format!("fs{}", n - 8),
        10..18 => format!("fa{}", n - 10),
        18..28 => format!("fs{}", n - 16),
        _ => format!("ft{}", n - 20),
    }
}

/// `n` of `x7`, up to `last`, written without a zero before it.
fn numbered(name: &str, start: &str, last: u32) -> Option<u32> {
    let digits = name.strip_prefix(start)?;
    if digits.is_empty() || digits.len() > 1 && digits.starts_with('0') || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|n| *n <= last)
}

/// The rounding modes, by their number.
pub fn rounding(name: &str) -> Option<u32> {
    let modes = ["rne", "rtz", "rdn", "rup", "rmm", "", "", "dyn"];
    modes.iter().position(|m| *m == name && !m.is_empty()).map(|m| m as u32)
}

/// The control and status registers with a name of their own.
const CSRS: [(&str, u16); 176] = [
    ("fflags", 0x001),
    ("frm", 0x002),
    ("fcsr", 0x003),
    ("vstart", 0x008),
    ("vxsat", 0x009),
    ("vxrm", 0x00a),
    ("vcsr", 0x00f),
    ("ssp", 0x011),
    ("seed", 0x015),
    ("jvt", 0x017),
    ("cycle", 0xc00),
    ("time", 0xc01),
    ("instret", 0xc02),
    ("vl", 0xc20),
    ("vtype", 0xc21),
    ("vlenb", 0xc22),
    ("sstatus", 0x100),
    ("sie", 0x104),
    ("stvec", 0x105),
    ("scounteren", 0x106),
    ("senvcfg", 0x10a),
    ("sstateen0", 0x10c),
    ("sstateen1", 0x10d),
    ("sstateen2", 0x10e),
    ("sstateen3", 0x10f),
    ("scountinhibit", 0x120),
    ("sscratch", 0x140),
    ("sepc", 0x141),
    ("scause", 0x142),
    ("stval", 0x143),
    ("sbadaddr", 0x143),
    ("sip", 0x144),
    ("stimecmp", 0x14d),
    ("siselect", 0x150),
    ("sireg", 0x151),
    ("sireg2", 0x152),
    ("sireg3", 0x153),
    ("sireg4", 0x155),
    ("sireg5", 0x156),
    ("sireg6", 0x157),
    ("stopei", 0x15c),
    ("satp", 0x180),
    ("sptbr", 0x180),
    ("scontext", 0x5a8),
    ("scountovf", 0xda0),
    ("stopi", 0xdb0),
    ("vsstatus", 0x200),
    ("vsie", 0x204),
    ("vstvec", 0x205),
    ("vsscratch", 0x240),
    ("vsepc", 0x241),
    ("vscause", 0x242),
    ("vstval", 0x243),
    ("vsip", 0x244),
    ("vstimecmp", 0x24d),
    ("vsiselect", 0x250),
    ("vsireg", 0x251),
    ("vsireg2", 0x252),
    ("vsireg3", 0x253),
    ("vsireg4", 0x255),
    ("vsireg5", 0x256),
    ("vsireg6", 0x257),
    ("vstopei", 0x25c),
    ("vsatp", 0x280),
    ("vstopi", 0xeb0),
    ("hstatus", 0x600),
    ("hedeleg", 0x602),
    ("hideleg", 0x603),
    ("hie", 0x604),
    ("htimedelta", 0x605),
    ("hcounteren", 0x606),
    ("hgeie", 0x607),
    ("hvien", 0x608),
    ("hvictl", 0x609),
    ("henvcfg", 0x60a),
    ("hstateen0", 0x60c),
    ("hstateen1", 0x60d),
    ("hstateen2", 0x60e),
    ("hstateen3", 0x60f),
    ("htval", 0x643),
    ("hip", 0x644),
    ("hvip", 0x645),
    ("hviprio1", 0x646),
    ("hviprio2", 0x647),
    ("htinst", 0x64a),
    ("hgatp", 0x680),
    ("hcontext", 0x6a8),
    ("hgeip", 0xe12),
    ("mvendorid", 0xf11),
    ("marchid", 0xf12),
    ("mimpid", 0xf13),
    ("mhartid", 0xf14),
    ("mconfigptr", 0xf15),
    ("mstatus", 0x300),
    ("misa", 0x301),
    ("medeleg", 0x302),
    ("mideleg", 0x303),
    ("mie", 0x304),
    ("mtvec", 0x305),
    ("mcounteren", 0x306),
    ("mvien", 0x308),
    ("mvip", 0x309),
    ("menvcfg", 0x30a),
    ("mstateen0", 0x30c),
    ("mstateen1", 0x30d),
    ("mstateen2", 0x30e),
    ("mstateen3", 0x30f),
    ("mcountinhibit", 0x320),
    ("mcyclecfg", 0x321),
    ("minstretcfg", 0x322),
    ("mscratch", 0x340),
    ("mepc", 0x341),
    ("mcause", 0x342),
    ("mtval", 0x343),
    ("mbadaddr", 0x343),
    ("mip", 0x344),
    ("mtinst", 0x34a),
    ("mtval2", 0x34b),
    ("miselect", 0x350),
    ("mireg", 0x351),
    ("mireg2", 0x352),
    ("mireg3", 0x353),
    ("mireg4", 0x355),
    ("mireg5", 0x356),
    ("mireg6", 0x357),
    ("mtopei", 0x35c),
    ("mtopi", 0xfb0),
    ("mnscratch", 0x740),
    ("mnepc", 0x741),
    ("mncause", 0x742),
    ("mnstatus", 0x744),
    ("mseccfg", 0x747),
    ("tselect", 0x7a0),
    ("tdata1", 0x7a1),
    ("mcontrol", 0x7a1),
    ("tdata2", 0x7a2),
    ("tdata3", 0x7a3),
    ("tinfo", 0x7a4),
    ("tcontrol", 0x7a5),
    ("mcontext", 0x7a8),
    ("mscontext", 0x7aa),
    ("dcsr", 0x7b0),
    ("dpc", 0x7b1),
    ("dscratch0", 0x7b2),
    ("dscratch", 0x7b2),
    ("dscratch1", 0x7b3),
    ("mcycle", 0xb00),
    ("minstret", 0xb02),
    // Those of the machines of 32 bits alone: from here on.
    ("cycleh", 0xc80),
    ("timeh", 0xc81),
    ("instreth", 0xc82),
    ("sieh", 0x114),
    ("siph", 0x154),
    ("stimecmph", 0x15d),
    ("vsieh", 0x214),
    ("vsiph", 0x254),
    ("vstimecmph", 0x25d),
    ("hedelegh", 0x612),
    ("hidelegh", 0x613),
    ("htimedeltah", 0x615),
    ("hvienh", 0x618),
    ("henvcfgh", 0x61a),
    ("hviph", 0x655),
    ("hviprio1h", 0x656),
    ("hviprio2h", 0x657),
    ("mstatush", 0x310),
    ("medelegh", 0x312),
    ("midelegh", 0x313),
    ("mieh", 0x314),
    ("mvienh", 0x318),
    ("mviph", 0x319),
    ("menvcfgh", 0x31a),
    ("miph", 0x354),
    ("mseccfgh", 0x757),
    ("mcycleh", 0xb80),
    ("minstreth", 0xb82),
];

/// The number of a control and status register.
pub fn csr(name: &str, rv32: bool) -> Option<u32> {
    if let Some(i) = CSRS.iter().position(|c| c.0 == name) {
        let first32 = CSRS.iter().position(|c| c.0 == "cycleh")?;
        return (rv32 || i < first32).then_some(CSRS[i].1.into());
    }
    // Those there are many of.
    let of = |start: &str, from: u32, last: u32, base: u32| {
        numbered(name, start, last).filter(|n| *n >= from).map(|n| base + n)
    };
    let high = |start: &str, from: u32, last: u32, base: u32| {
        let n = numbered(name.strip_suffix('h')?, start, last).filter(|n| rv32 && *n >= from)?;
        Some(base + n)
    };
    None.or_else(|| of("hpmcounter", 3, 31, 0xc00))
        .or_else(|| of("mhpmcounter", 3, 31, 0xb00))
        .or_else(|| of("mhpmevent", 3, 31, 0x320))
        .or_else(|| of("pmpcfg", 0, 15, 0x3a0).filter(|n| rv32 || n % 2 == 0))
        .or_else(|| of("pmpaddr", 0, 63, 0x3b0))
        .or_else(|| high("hpmcounter", 3, 31, 0xc80))
        .or_else(|| high("mhpmcounter", 3, 31, 0xb80))
        .or_else(|| high("mhpmevent", 3, 31, 0x720))
        .or_else(|| high("mstateen", 0, 3, 0x31c))
        .or_else(|| high("hstateen", 0, 3, 0x61c))
}

/// A set of extensions, a bit for each one of [`EXTENSIONS`].
pub type Set = u64;

macro_rules! extensions {
    ($($name:ident $text:literal $version:literal: $implied:expr,)*) => {
        #[allow(clippy::upper_case_acronyms)]
        #[derive(Clone, Copy)]
        enum Number { $($name,)* }
        $(#[allow(dead_code)]
        pub const $name: Set = 1 << Number::$name as u32;)*
        /// The name of each extension, its version, and those it brings.
        const EXTENSIONS: &[(&str, &str, Set)] = &[$(($text, $version, $implied),)*];
    };
}

// In the order `.riscv.attributes` has them.
extensions! {
    M "m" "2p0": ZMMUL,
    A "a" "2p1": ZAAMO | ZALRSC,
    F "f" "2p2": ZICSR,
    D "d" "2p2": F,
    C "c" "2p0": ZCA,
    H "h" "1p0": 0,
    ZICBOM "zicbom" "1p0": 0,
    ZICBOP "zicbop" "1p0": 0,
    ZICBOZ "zicboz" "1p0": 0,
    ZICNTR "zicntr" "2p0": ZICSR,
    ZICOND "zicond" "1p0": 0,
    ZICSR "zicsr" "2p0": 0,
    ZIFENCEI "zifencei" "2p0": 0,
    ZIHINTNTL "zihintntl" "1p0": 0,
    ZIHINTPAUSE "zihintpause" "2p0": 0,
    ZIHPM "zihpm" "2p0": ZICSR,
    ZMMUL "zmmul" "1p0": 0,
    ZAAMO "zaamo" "1p0": 0,
    ZABHA "zabha" "1p0": ZAAMO,
    ZACAS "zacas" "1p0": ZAAMO,
    ZALRSC "zalrsc" "1p0": 0,
    ZAWRS "zawrs" "1p0": 0,
    ZFH "zfh" "1p0": ZFHMIN,
    ZFHMIN "zfhmin" "1p0": F,
    ZCA "zca" "1p0": 0,
    ZCB "zcb" "1p0": ZCA,
    ZCD "zcd" "1p0": D | ZCA,
    ZCF "zcf" "1p0": F | ZCA,
    ZBA "zba" "1p0": 0,
    ZBB "zbb" "1p0": 0,
    ZBC "zbc" "1p0": 0,
    ZBKB "zbkb" "1p0": 0,
    ZBKC "zbkc" "1p0": 0,
    ZBKX "zbkx" "1p0": 0,
    ZBS "zbs" "1p0": 0,
    ZKND "zknd" "1p0": 0,
    ZKNE "zkne" "1p0": 0,
    ZKNH "zknh" "1p0": 0,
    ZKR "zkr" "1p0": ZICSR,
    ZKSED "zksed" "1p0": 0,
    ZKSH "zksh" "1p0": 0,
    ZKT "zkt" "1p0": 0,
    SVINVAL "svinval" "1p0": 0,
}

/// The names that stand for several extensions.
const GROUPS: [(&str, Set); 5] = [
    ("g", M | A | F | D | ZICSR | ZIFENCEI),
    ("b", ZBA | ZBB | ZBS),
    ("zkn", ZBKB | ZBKC | ZBKX | ZKND | ZKNE | ZKNH),
    ("zks", ZBKB | ZBKC | ZBKX | ZKSED | ZKSH),
    ("zk", ZBKB | ZBKC | ZBKX | ZKND | ZKNE | ZKNH | ZKR | ZKT),
];

/// What a processor of the default target of Linux has.
pub const USUAL: Set = M | A | F | D | C | ZICSR | ZIFENCEI;

/// [`USUAL`] with all that it brings.
pub fn usual(rv32: bool) -> Set {
    static SETS: std::sync::OnceLock<[Set; 2]> = std::sync::OnceLock::new();
    SETS.get_or_init(|| [closed(USUAL, false), closed(USUAL, true)])[usize::from(rv32)]
}

/// The set with all that it brings.
pub fn closed(mut set: Set, rv32: bool) -> Set {
    loop {
        let mut more = set;
        for (i, e) in EXTENSIONS.iter().enumerate() {
            if set & 1 << i != 0 {
                more |= e.2;
            }
        }
        if more & C != 0 && more & D != 0 {
            more |= ZCD;
        }
        if more & C != 0 && more & F != 0 && rv32 {
            more |= ZCF;
        }
        if more == set {
            return set;
        }
        set = more;
    }
}

/// `set` without `gone`, nor what needs it.
pub fn without(set: Set, mut gone: Set) -> Set {
    loop {
        let mut more = gone;
        for (i, e) in EXTENSIONS.iter().enumerate() {
            if e.2 & gone != 0 {
                more |= 1 << i;
            }
        }
        if more == gone {
            return set & !gone;
        }
        gone = more;
    }
}

/// The extension of a name, its version left out.
pub fn extension(name: &str) -> Option<Set> {
    let name = unversioned(name);
    if let Some(g) = GROUPS.iter().find(|g| g.0 == name) {
        return Some(g.1);
    }
    EXTENSIONS.iter().position(|e| e.0 == name).map(|i| 1 << i)
}

/// `zba` of `zba1p0`, `zba1`.
fn unversioned(name: &str) -> &str {
    let digits = |s: &str| s.len() - s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    let n = digits(name);
    let rest = &name[..name.len() - n];
    match rest.strip_suffix('p') {
        Some(r) if n > 0 && digits(r) > 0 => &r[..r.len() - digits(r)],
        // The number of `zvl128b` is not at the end.
        _ => rest,
    }
}

/// The names of the extensions of a set, the first ones first.
pub fn names(set: Set) -> impl Iterator<Item = &'static str> {
    EXTENSIONS.iter().enumerate().filter(move |(i, _)| set & 1 << i != 0).map(|(_, e)| e.0)
}

/// Reads the name of an architecture: `rv64gc_zba`.
pub fn architecture(text: &str, rv32: bool) -> Result<Set, String> {
    let text = text.to_ascii_lowercase();
    let base = if rv32 { "rv32" } else { "rv64" };
    let mut rest = text.strip_prefix(base).ok_or_else(|| format!("{text} is no name of an {base} processor"))?;
    let mut set = match rest.as_bytes().first() {
        Some(b'i') => 0,
        Some(b'g') => extension("g").expect("in the table"),
        _ => return Err(format!("{text}: i or g is wanted after {base}")),
    };
    rest = &rest[1..];
    let version = |s: &str| s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let skip = |s: &mut &str| {
        let n = version(s);
        *s = &s[n..];
        // `2p1`, and not the extension p.
        if n > 0
            && let Some(after) = s.strip_prefix('p')
            && version(after) > 0
        {
            *s = &after[version(after)..];
        }
    };
    skip(&mut rest);
    while let Some(c) = rest.chars().next() {
        if c == '_' {
            rest = &rest[1..];
            continue;
        }
        // Those of several letters go to the next `_`.
        let end = if matches!(c, 'z' | 's' | 'x') { rest.find('_').unwrap_or(rest.len()) } else { c.len_utf8() };
        let name = &rest[..end];
        set |= extension(name).ok_or_else(|| format!("the extension {name} of {text} is not known"))?;
        rest = &rest[end..];
        if end == 1 {
            skip(&mut rest);
        }
    }
    Ok(closed(set, rv32))
}

/// The name of an architecture as `.riscv.attributes` has it.
pub fn described(set: Set, rv32: bool) -> String {
    let mut out = String::from(if rv32 { "rv32i2p1" } else { "rv64i2p1" });
    for (i, (name, version, _)) in EXTENSIONS.iter().enumerate() {
        if set & 1 << i != 0 {
            out.push_str(&format!("_{name}{version}"));
        }
    }
    out
}
