//! The instructions of AArch64 for the system: barriers, hints, traps and
//! the system registers.

use super::{Op, Result, up_to, wrong, x};

/// The system registers: the fields of each (`op0`, `op1`, `CRn`, `CRm`,
/// `op2`), its name, and whether it is read and written.
const REGISTERS: &str = include_str!("registers.txt");

/// The operations on caches, on the memory of translations and on what the
/// processor foresees: `op1`, `CRn`, `CRm`, `op2`, the name, and whether a
/// register follows it.
const OPERATIONS: &str = include_str!("operations.txt");

/// The line of a table whose word after the `numbers` first ones is `name`:
/// these numbers, and what follows the name.
fn row<const N: usize>(table: &'static str, name: &str) -> Option<([u32; N], &'static str)> {
    table.lines().filter(|l| !l.starts_with('#')).find_map(|line| {
        let mut words = line.splitn(N + 1, ' ');
        let mut fields = [0; N];
        for f in &mut fields {
            *f = words.next()?.parse().ok()?;
        }
        let rest = words.next()?.strip_prefix(name)?;
        (rest.is_empty() || rest.starts_with(' ')).then_some((fields, rest.trim_start()))
    })
}

const HINTS: [(&str, u32); 23] = [
    ("nop", 0),
    ("yield", 1),
    ("wfe", 2),
    ("wfi", 3),
    ("sev", 4),
    ("sevl", 5),
    ("esb", 16),
    ("dgh", 6),
    ("csdb", 20),
    ("clrbhb", 22),
    ("xpaclri", 7),
    ("pacia1716", 8),
    ("pacib1716", 10),
    ("autia1716", 12),
    ("autib1716", 14),
    ("paciaz", 24),
    ("paciasp", 25),
    ("pacibz", 26),
    ("pacibsp", 27),
    ("autiaz", 28),
    ("autiasp", 29),
    ("autibz", 30),
    ("autibsp", 31),
];

const BARRIERS: [(&str, u32); 12] = [
    ("oshld", 1),
    ("oshst", 2),
    ("osh", 3),
    ("nshld", 5),
    ("nshst", 6),
    ("nsh", 7),
    ("ishld", 9),
    ("ishst", 10),
    ("ish", 11),
    ("ld", 13),
    ("st", 14),
    ("sy", 15),
];

/// The fields of a system register in the encodings, from bit 5.
fn register(name: &str, write: bool) -> Result<u32> {
    let name = name.to_ascii_lowercase();
    let fields = |[op0, op1, n, m, op2]: [u32; 5]| op0 << 19 | op1 << 16 | n << 12 | m << 8 | op2 << 5;
    if let Some((of, ways)) = row(REGISTERS, &name) {
        if !ways.contains(if write { 'w' } else { 'r' }) {
            return Err(format!("the register {name} is only {}", if write { "read" } else { "written" }));
        }
        return Ok(fields(of));
    }
    // `s3_3_c13_c0_2`: the fields themselves.
    let bad = || format!("the system register {name} is not known to the assembler of RYVEX");
    let parts: Vec<&str> = name.strip_prefix('s').ok_or_else(bad)?.split('_').collect();
    let [op0, op1, n, m, op2] = parts[..] else { return Err(bad()) };
    let of = |t: &str, max: u32| t.parse::<u32>().ok().filter(|n| *n <= max).ok_or_else(bad);
    let c = |t: &str| of(t.strip_prefix('c').unwrap_or(""), 15);
    Ok(fields([of(op0, 3)?, of(op1, 7)?, c(n)?, c(m)?, of(op2, 7)?]))
}

fn barrier(op: &Op) -> Result<u32> {
    match op {
        Op::Name(n) => {
            let n = n.to_ascii_lowercase();
            BARRIERS.iter().find(|b| b.0 == n).map(|b| b.1).ok_or_else(|| format!("no barrier {n}"))
        }
        op => up_to(op, 15),
    }
}

/// An instruction `sys` that has a name, with its operands but the name.
fn operation(([op1, n, m, op2], register): ([u32; 4], &str), rest: &[Op]) -> Result<u32> {
    let t = match rest {
        [t] if register == "x" => x(t)?,
        [] if register.is_empty() => 31,
        _ => return wrong(),
    };
    Ok(0xd508_0000 | op1 << 16 | n << 12 | m << 8 | op2 << 5 | t)
}

/// The fields of `sys` and `sysl` as they are written.
fn sys_fields(op1: &Op, n: &str, m: &str, op2: &Op) -> Result<u32> {
    let c = |t: &str| {
        let n = t.strip_prefix(['c', 'C']).and_then(|t| t.parse::<u32>().ok()).filter(|n| *n < 16);
        n.ok_or_else(|| format!("{t} is not from c0 to c15"))
    };
    Ok(up_to(op1, 7)? << 16 | c(n)? << 12 | c(m)? << 8 | up_to(op2, 7)? << 5)
}

pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    if let (Some(h), []) = (HINTS.iter().find(|h| h.0 == name), ops) {
        return Ok(Some(0xd503_201f | h.1 << 5));
    }
    Ok(Some(match (name, ops) {
        ("hint", [n]) => 0xd503_201f | up_to(n, 127)? << 5,
        ("psb", [Op::Name(n)]) if n.eq_ignore_ascii_case("csync") => 0xd503_223f,
        ("tsb", [Op::Name(n)]) if n.eq_ignore_ascii_case("csync") => 0xd503_225f,
        ("gcsb", [Op::Name(n)]) if n.eq_ignore_ascii_case("dsync") => 0xd503_227f,
        ("chkfeat", [t]) if x(t)? == 16 => 0xd503_251f,
        ("ssbb", []) => 0xd503_309f,
        ("pssbb", []) => 0xd503_349f,
        ("bti", []) => 0xd503_241f,
        ("bti", [Op::Name(n)]) => {
            0xd503_241f | (["", "c", "j", "jc"].iter().position(|x| x == n).ok_or("no bti")? as u32) << 6
        }
        ("clrex", []) => 0xd503_3f5f,
        ("clrex", [n]) => 0xd503_305f | up_to(n, 15)? << 8,
        ("isb", []) => 0xd503_3fdf,
        ("isb", [n]) => match barrier(n)? {
            m if matches!(n, Op::Imm(_)) || m == 15 => 0xd503_30df | m << 8,
            _ => return wrong(),
        },
        ("dmb", [n]) => 0xd503_30bf | barrier(n)? << 8,
        ("dsb", [Op::Name(n)]) if n.to_ascii_lowercase().ends_with("nxs") => {
            let kinds = ["oshnxs", "nshnxs", "ishnxs", "synxs"];
            let k = kinds.iter().position(|k| n.eq_ignore_ascii_case(k)).ok_or_else(|| format!("no barrier {n}"))?;
            0xd503_323f | (k as u32) << 10
        }
        ("dsb", [n]) => match barrier(n)? {
            // Those numbers are of other instructions.
            0 | 4 => return wrong(),
            m => 0xd503_309f | m << 8,
        },
        ("sb", []) => 0xd503_30ff,
        ("svc", [n]) => 0xd400_0001 | up_to(n, 0xffff)? << 5,
        ("hvc", [n]) => 0xd400_0002 | up_to(n, 0xffff)? << 5,
        ("smc", [n]) => 0xd400_0003 | up_to(n, 0xffff)? << 5,
        ("brk", [n]) => 0xd420_0000 | up_to(n, 0xffff)? << 5,
        ("hlt", [n]) => 0xd440_0000 | up_to(n, 0xffff)? << 5,
        ("udf", [n]) => up_to(n, 0xffff)?,
        ("eret", []) => 0xd69f_03e0,
        ("mrs", [t, Op::Name(r)]) => 0xd520_0000 | register(r, false)? | x(t)?,
        ("msr", [Op::Name(r), Op::Imm(_)]) => {
            let (op1, op2) = match r.to_ascii_lowercase().as_str() {
                "spsel" => (0, 5),
                "daifset" => (3, 6),
                "daifclr" => (3, 7),
                "uao" => (0, 3),
                "pan" => (0, 4),
                "allint" => return Ok(Some(0xd501_401f | up_to(&ops[1], 1)? << 8)),
                "ssbs" => (3, 1),
                "dit" => (3, 2),
                "tco" => (3, 4),
                _ => return wrong(),
            };
            let max = if op1 == 3 && op2 > 5 { 15 } else { 1 };
            0xd500_401f | op1 << 16 | up_to(&ops[1], max)? << 8 | op2 << 5
        }
        ("msr", [Op::Name(r), t]) => 0xd500_0000 | register(r, true)? | x(t)?,
        ("dc" | "ic" | "tlbi" | "at" | "cfp" | "dvp" | "cosp" | "cpp" | "brb", [Op::Name(what), rest @ ..]) => {
            let what = what.to_ascii_lowercase();
            let known = row(OPERATIONS, &format!("{name} {what}"));
            operation(known.ok_or_else(|| format!("{name} {what} is not known to the assembler of RYVEX"))?, rest)?
        }
        ("gcspushx" | "gcspopcx" | "gcspopx" | "trcit" | "gcspushm" | "gcsss1", rest) => {
            operation(row(OPERATIONS, name).expect("one"), rest)?
        }
        // The fields themselves: `sys #3, c7, c5, #1, x0`.
        ("sys", [op1, Op::Name(n), Op::Name(m), op2, rest @ ..]) => {
            0xd508_0000 | sys_fields(op1, n, m, op2)? | rest.first().map_or(Ok(31), x)?
        }
        ("sysl", [t, op1, Op::Name(n), Op::Name(m), op2]) => 0xd528_0000 | sys_fields(op1, n, m, op2)? | x(t)?,
        _ => return Ok(None),
    }))
}
