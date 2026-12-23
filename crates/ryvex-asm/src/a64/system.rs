//! The instructions of AArch64 for the system: barriers, hints, traps and
//! the system registers.

use super::{Op, Result, up_to, wrong, x};

/// System registers by their names: `op0`, `op1`, `CRn`, `CRm`, `op2`.
const REGISTERS: [(&str, [u32; 5]); 62] = [
    ("nzcv", [3, 3, 4, 2, 0]),
    ("daif", [3, 3, 4, 2, 1]),
    ("fpcr", [3, 3, 4, 4, 0]),
    ("fpsr", [3, 3, 4, 4, 1]),
    ("dit", [3, 3, 4, 2, 5]),
    ("ssbs", [3, 3, 4, 2, 6]),
    ("tpidr_el0", [3, 3, 13, 0, 2]),
    ("tpidrro_el0", [3, 3, 13, 0, 3]),
    ("tpidr_el1", [3, 0, 13, 0, 4]),
    ("tpidr_el2", [3, 4, 13, 0, 2]),
    ("cntfrq_el0", [3, 3, 14, 0, 0]),
    ("cntpct_el0", [3, 3, 14, 0, 1]),
    ("cntvct_el0", [3, 3, 14, 0, 2]),
    ("cntvctss_el0", [3, 3, 14, 0, 6]),
    ("cntp_tval_el0", [3, 3, 14, 2, 0]),
    ("cntp_ctl_el0", [3, 3, 14, 2, 1]),
    ("cntp_cval_el0", [3, 3, 14, 2, 2]),
    ("cntv_tval_el0", [3, 3, 14, 3, 0]),
    ("cntv_ctl_el0", [3, 3, 14, 3, 1]),
    ("cntv_cval_el0", [3, 3, 14, 3, 2]),
    ("ctr_el0", [3, 3, 0, 0, 1]),
    ("dczid_el0", [3, 3, 0, 0, 7]),
    ("pmccntr_el0", [3, 3, 9, 13, 0]),
    ("pmcr_el0", [3, 3, 9, 12, 0]),
    ("pmcntenset_el0", [3, 3, 9, 12, 1]),
    ("pmuserenr_el0", [3, 3, 9, 14, 0]),
    ("midr_el1", [3, 0, 0, 0, 0]),
    ("mpidr_el1", [3, 0, 0, 0, 5]),
    ("revidr_el1", [3, 0, 0, 0, 6]),
    ("id_aa64pfr0_el1", [3, 0, 0, 4, 0]),
    ("id_aa64pfr1_el1", [3, 0, 0, 4, 1]),
    ("id_aa64dfr0_el1", [3, 0, 0, 5, 0]),
    ("id_aa64isar0_el1", [3, 0, 0, 6, 0]),
    ("id_aa64isar1_el1", [3, 0, 0, 6, 1]),
    ("id_aa64isar2_el1", [3, 0, 0, 6, 2]),
    ("id_aa64mmfr0_el1", [3, 0, 0, 7, 0]),
    ("id_aa64mmfr1_el1", [3, 0, 0, 7, 1]),
    ("id_aa64mmfr2_el1", [3, 0, 0, 7, 2]),
    ("id_aa64zfr0_el1", [3, 0, 0, 4, 4]),
    ("sctlr_el1", [3, 0, 1, 0, 0]),
    ("actlr_el1", [3, 0, 1, 0, 1]),
    ("cpacr_el1", [3, 0, 1, 0, 2]),
    ("ttbr0_el1", [3, 0, 2, 0, 0]),
    ("ttbr1_el1", [3, 0, 2, 0, 1]),
    ("tcr_el1", [3, 0, 2, 0, 2]),
    ("spsr_el1", [3, 0, 4, 0, 0]),
    ("elr_el1", [3, 0, 4, 0, 1]),
    ("sp_el0", [3, 0, 4, 1, 0]),
    ("spsel", [3, 0, 4, 2, 0]),
    ("currentel", [3, 0, 4, 2, 2]),
    ("esr_el1", [3, 0, 5, 2, 0]),
    ("far_el1", [3, 0, 6, 0, 0]),
    ("par_el1", [3, 0, 7, 4, 0]),
    ("mair_el1", [3, 0, 10, 2, 0]),
    ("vbar_el1", [3, 0, 12, 0, 0]),
    ("contextidr_el1", [3, 0, 13, 0, 1]),
    ("cntkctl_el1", [3, 0, 14, 1, 0]),
    ("ccsidr_el1", [3, 1, 0, 0, 0]),
    ("clidr_el1", [3, 1, 0, 0, 1]),
    ("csselr_el1", [3, 2, 0, 0, 0]),
    ("rndr", [3, 3, 2, 4, 0]),
    ("rndrrs", [3, 3, 2, 4, 1]),
];

/// Those that are only read.
const READ_ONLY: [&str; 23] = [
    "cntpct_el0",
    "cntvct_el0",
    "cntvctss_el0",
    "ctr_el0",
    "dczid_el0",
    "midr_el1",
    "mpidr_el1",
    "revidr_el1",
    "id_aa64pfr0_el1",
    "id_aa64pfr1_el1",
    "id_aa64dfr0_el1",
    "id_aa64isar0_el1",
    "id_aa64isar1_el1",
    "id_aa64isar2_el1",
    "id_aa64mmfr0_el1",
    "id_aa64mmfr1_el1",
    "id_aa64mmfr2_el1",
    "id_aa64zfr0_el1",
    "currentel",
    "ccsidr_el1",
    "clidr_el1",
    "rndr",
    "rndrrs",
];

/// Operations on caches and on the memory of translations: `op1`, `CRn`,
/// `CRm`, `op2`, and whether they take a register.
const OPERATIONS: [(&str, &str, [u32; 4], bool); 17] = [
    ("dc", "zva", [3, 7, 4, 1], true),
    ("dc", "ivac", [0, 7, 6, 1], true),
    ("dc", "isw", [0, 7, 6, 2], true),
    ("dc", "cvac", [3, 7, 10, 1], true),
    ("dc", "csw", [0, 7, 10, 2], true),
    ("dc", "cvau", [3, 7, 11, 1], true),
    ("dc", "civac", [3, 7, 14, 1], true),
    ("dc", "cisw", [0, 7, 14, 2], true),
    ("ic", "ialluis", [0, 7, 1, 0], false),
    ("ic", "iallu", [0, 7, 5, 0], false),
    ("ic", "ivau", [3, 7, 5, 1], true),
    ("tlbi", "vmalle1is", [0, 8, 3, 0], false),
    ("tlbi", "vmalle1", [0, 8, 7, 0], false),
    ("tlbi", "vae1is", [0, 8, 3, 1], true),
    ("tlbi", "vae1", [0, 8, 7, 1], true),
    ("tlbi", "aside1is", [0, 8, 3, 2], true),
    ("tlbi", "vaae1is", [0, 8, 3, 3], true),
];

const HINTS: [(&str, u32); 20] = [
    ("nop", 0),
    ("yield", 1),
    ("wfe", 2),
    ("wfi", 3),
    ("sev", 4),
    ("sevl", 5),
    ("esb", 16),
    ("csdb", 20),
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
    let fields = |[op0, op1, n, m, op2]: [u32; 5]| (op0 & 1) << 19 | op1 << 16 | n << 12 | m << 8 | op2 << 5;
    if let Some(r) = REGISTERS.iter().find(|r| r.0 == name) {
        if write && READ_ONLY.contains(&r.0) {
            return Err(format!("the register {name} is only read"));
        }
        return Ok(fields(r.1));
    }
    // `s3_3_c13_c0_2`: the fields themselves.
    let bad = || format!("the system register {name} is not known to the assembler of RYVEX");
    let parts: Vec<&str> = name.strip_prefix('s').ok_or_else(bad)?.split('_').collect();
    let [op0, op1, n, m, op2] = parts[..] else { return Err(bad()) };
    let of = |t: &str, max: u32| t.parse::<u32>().ok().filter(|n| *n <= max).ok_or_else(bad);
    let op0 = of(op0, 3)?;
    if op0 < 2 {
        return Err(bad());
    }
    let c = |t: &str| of(t.strip_prefix('c').unwrap_or(""), 15);
    Ok(fields([op0, of(op1, 7)?, c(n)?, c(m)?, of(op2, 7)?]))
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

pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    if let (Some(h), []) = (HINTS.iter().find(|h| h.0 == name), ops) {
        return Ok(Some(0xd503_201f | h.1 << 5));
    }
    Ok(Some(match (name, ops) {
        ("hint", [n]) => 0xd503_201f | up_to(n, 127)? << 5,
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
        ("mrs", [t, Op::Name(r)]) => 0xd530_0000 | register(r, false)? | x(t)?,
        ("msr", [Op::Name(r), Op::Imm(_)]) => {
            let (op1, op2) = match r.to_ascii_lowercase().as_str() {
                "spsel" => (0, 5),
                "daifset" => (3, 6),
                "daifclr" => (3, 7),
                "uao" => (0, 3),
                "pan" => (0, 4),
                "dit" => (3, 2),
                _ => return wrong(),
            };
            let max = if op1 == 3 && op2 > 5 { 15 } else { 1 };
            0xd500_401f | op1 << 16 | up_to(&ops[1], max)? << 8 | op2 << 5
        }
        ("msr", [Op::Name(r), t]) => 0xd510_0000 | register(r, true)? | x(t)?,
        ("dc" | "ic" | "tlbi", [Op::Name(what), rest @ ..]) => {
            let what = what.to_ascii_lowercase();
            let Some(&(_, _, [op1, n, m, op2], takes)) = OPERATIONS.iter().find(|o| o.0 == name && o.1 == what) else {
                return Err(format!("{name} {what} is not known to the assembler of RYVEX"));
            };
            let t = match rest {
                [t] if takes => x(t)?,
                [] if !takes => 31,
                _ => return wrong(),
            };
            0xd508_0000 | op1 << 16 | n << 12 | m << 8 | op2 << 5 | t
        }
        _ => return Ok(None),
    }))
}
