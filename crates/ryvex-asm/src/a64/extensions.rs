//! The instructions of the extensions of AArch64 that a system uses: the
//! copies of memory of FEAT_MOPS, the accesses with the rights of the
//! programs of FEAT_LSUI, the tags of memory, the signatures of addresses,
//! and what saves the registers of SVE.

use super::{Index, Mode, Op, Reg, Result, Width, general, number, up_to, wrong, x};

pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    for t in [memory_copies, as_programs, tags, signatures, vectors, others] {
        if let Some(word) = t(name, ops)? {
            return Ok(Some(word));
        }
    }
    Ok(None)
}

/// The address in a register alone.
fn at(op: &Op) -> Result<u32> {
    match op {
        Op::Mem(b, Index::Number(0), Mode::Offset) => Ok(b.n),
        _ => Err("this instruction takes an address in a register alone".into()),
    }
}

/// An address the instruction moves on: `[x0]!`.
fn moved(op: &Op) -> Result<u32> {
    match op {
        Op::Mem(Reg { n, sp: false, .. }, Index::Number(0), Mode::Pre) => Ok(*n),
        _ => Err("this instruction takes an address it changes, `[x0]!`".into()),
    }
}

/// The count that these instructions change: `x2!`.
fn count(op: &Op) -> Result<u32> {
    let Op::Name(text) = op else { return wrong() };
    match text.strip_suffix('!').and_then(|t| super::register(t.trim_end())) {
        Some(Reg { width: Width::X, n, sp: false }) if n < 31 => Ok(n),
        _ => wrong(),
    }
}

/// `cpyp`, `cpym`, `cpye` and `setp`, `setm`, `sete`: the three steps of a
/// copy and of a fill.
fn memory_copies(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    const COPIES: [&str; 16] =
        ["", "wt", "rt", "t", "wn", "wtwn", "rtwn", "twn", "rn", "wtrn", "rtrn", "trn", "n", "wtn", "rtn", "tn"];
    let step = |rest: &str| -> Option<(u32, usize)> {
        let step = ["p", "m", "e"].iter().position(|s| rest.starts_with(s))?;
        Some((step as u32, 1))
    };
    if let Some(rest) = name.strip_prefix("cpy") {
        let (forward, rest) = rest.strip_prefix('f').map_or((false, rest), |r| (true, r));
        let Some((step, past)) = step(rest) else { return Ok(None) };
        let Some(how) = COPIES.iter().position(|s| *s == &rest[past..]) else { return Ok(None) };
        let [d, s, n] = ops else { return wrong() };
        let (d, s, n) = (moved(d)?, moved(s)?, count(n)?);
        if d == s || d == n || s == n {
            return Err("two of the registers this instruction changes are the same".into());
        }
        let code = if forward { 0x1900_0400 } else { 0x1d00_0400 };
        return Ok(Some(code | step << 22 | s << 16 | (how as u32) << 12 | n << 5 | d));
    }
    let Some(rest) = name.strip_prefix("set") else { return Ok(None) };
    let (tags, rest) = rest.strip_prefix('g').map_or((false, rest), |r| (true, r));
    let Some((step, past)) = step(rest) else { return Ok(None) };
    let Some(how) = ["", "t", "n", "tn"].iter().position(|s| *s == &rest[past..]) else { return Ok(None) };
    let [d, n, s] = ops else { return wrong() };
    let (d, n, s) = (moved(d)?, count(n)?, x(s)?);
    if d == s || d == n || s == n {
        return Err("two of the registers of this instruction are the same".into());
    }
    let code = if tags { 0x1dc0_0400 } else { 0x19c0_0400 };
    Ok(Some(code | s << 16 | step << 14 | (how as u32) << 12 | n << 5 | d))
}

/// The bits of `a` (acquire) and `l` (release) after a name.
fn order(text: &str) -> Option<(u32, u32)> {
    Some(match text {
        "" => (0, 0),
        "a" => (1, 0),
        "l" => (0, 1),
        "al" => (1, 1),
        _ => return None,
    })
}

/// FEAT_LSUI: `ldtadd`, `cast`, `ldtxr`... And the atomic operations on 16
/// bytes, `swpp`.
fn as_programs(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    const PROGRAMS: [(&str, u32); 4] =
        [("ldtadd", 0x1920_0400), ("ldtclr", 0x1920_1400), ("ldtset", 0x1920_3400), ("swpt", 0x1920_8400)];
    const PAIRS: [(&str, u32); 3] = [("ldclrp", 0x1920_1000), ("ldsetp", 0x1920_3000), ("swpp", 0x1920_8000)];
    let of = |list: &[(&str, u32)]| {
        list.iter().find_map(|(n, code)| name.strip_prefix(n).and_then(order).map(|o| (*code, o)))
    };
    if let Some((code, (a, l))) = of(&PROGRAMS) {
        let [s, t, m] = ops else { return wrong() };
        let ((s, sf), (t, sg)) = (general(s)?, general(t)?);
        if sf != sg {
            return wrong();
        }
        return Ok(Some(code | sf << 30 | a << 23 | l << 22 | s << 16 | at(m)? << 5 | t));
    }
    if let Some((code, (a, l))) = of(&PAIRS) {
        let [s, t, m] = ops else { return wrong() };
        let (s, t) = (x(s)?, x(t)?);
        if s == 31 || t == 31 || s == t {
            return wrong();
        }
        return Ok(Some(code | a << 23 | l << 22 | t << 16 | at(m)? << 5 | s));
    }
    let compared = ["casp", "cas"].iter().find_map(|n| {
        let how = name.strip_prefix(n)?;
        // `cast`, `casat`, `caslt`, `casalt`.
        order(how.strip_suffix('t')?).map(|o| (*n == "casp", o))
    });
    if let Some((pair, (a, l))) = compared {
        let order = a << 22 | l << 15;
        if pair {
            let [s, s2, t, t2, m] = ops else { return wrong() };
            let (s, s2, t, t2) = (x(s)?, x(s2)?, x(t)?, x(t2)?);
            if s % 2 != 0 || t % 2 != 0 || s2 != s + 1 || t2 != t + 1 {
                return wrong();
            }
            return Ok(Some(0x4980_7c00 | order | s << 16 | at(m)? << 5 | t));
        }
        let [s, t, m] = ops else { return wrong() };
        return Ok(Some(0xc980_7c00 | order | x(s)? << 16 | at(m)? << 5 | x(t)?));
    }
    Ok(Some(match (name, ops) {
        ("ldtxr" | "ldatxr", [t, m]) => {
            let (t, sf) = general(t)?;
            0x895f_7c00 | sf << 30 | u32::from(name == "ldatxr") << 15 | at(m)? << 5 | t
        }
        ("sttxr" | "stltxr", [s, t, m]) => {
            let ((s, state), (t, sf), b) = (general(s)?, general(t)?, at(m)?);
            if state != 0 || s == t || s == b && b != 31 {
                return wrong();
            }
            0x8900_7c00 | sf << 30 | s << 16 | u32::from(name == "stltxr") << 15 | b << 5 | t
        }
        _ => return Ok(None),
    }))
}

/// The tags of memory (FEAT_MTE).
fn tags(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    // A register that may be sp.
    let any = |op: &Op| match op {
        Op::Reg(r) if r.width == Width::X && (r.sp || r.n != 31) => Ok(r.n),
        _ => wrong(),
    };
    let sixteens = |n: i64, bits: u32| -> Result<u32> {
        let (units, most) = (n >> 4, 1 << (bits - 1));
        if n & 15 != 0 || !(-most..most).contains(&units) {
            return Err("an offset that does not fit the instruction".into());
        }
        Ok(units as u32 & ((1 << bits) - 1))
    };
    Ok(Some(match (name, ops) {
        ("irg", [d, n, rest @ ..]) if rest.len() < 2 => {
            0x9ac0_1000 | rest.first().map_or(Ok(31), x)? << 16 | any(n)? << 5 | any(d)?
        }
        ("gmi", [d, n, m]) => 0x9ac0_1400 | x(m)? << 16 | any(n)? << 5 | x(d)?,
        ("subp", [d, n, m]) => 0x9ac0_0000 | any(m)? << 16 | any(n)? << 5 | x(d)?,
        ("subps", [d, n, m]) => 0xbac0_0000 | any(m)? << 16 | any(n)? << 5 | x(d)?,
        ("cmpp", [n, m]) => 0xbac0_001f | any(m)? << 16 | any(n)? << 5,
        ("addg" | "subg", [d, n, by, tag]) => {
            let by = number(by)?;
            if by & 15 != 0 || !(0..64 * 16).contains(&by) {
                return Err("an offset that does not fit the instruction".into());
            }
            let code = if name == "addg" { 0x9180_0000 } else { 0xd180_0000 };
            code | (by as u32 >> 4) << 16 | up_to(tag, 15)? << 10 | any(n)? << 5 | any(d)?
        }
        ("ldgm" | "stgm" | "stzgm", [t, m]) => {
            let code = match name {
                "ldgm" => 0xd9e0_0000,
                "stgm" => 0xd9a0_0000,
                _ => 0xd920_0000,
            };
            code | at(m)? << 5 | x(t)?
        }
        ("ldg", [t, Op::Mem(b, Index::Number(n), Mode::Offset)]) => {
            0xd960_0000 | sixteens(*n, 9)? << 12 | b.n << 5 | x(t)?
        }
        ("stg" | "stzg" | "st2g" | "stz2g", [t, Op::Mem(b, Index::Number(n), mode), rest @ ..]) => {
            let (n, mode) = match (rest, mode) {
                ([], Mode::Offset) => (*n, 2),
                ([], Mode::Pre) => (*n, 3),
                ([by], Mode::Offset) if *n == 0 => (number(by)?, 1),
                _ => return wrong(),
            };
            let kind = ["stg", "stzg", "st2g", "stz2g"].iter().position(|k| *k == name).expect("one") as u32;
            0xd920_0000 | kind << 22 | sixteens(n, 9)? << 12 | mode << 10 | b.n << 5 | any(t)?
        }
        ("stgp", [t, u, Op::Mem(b, Index::Number(n), mode), rest @ ..]) => {
            let (n, mode) = match (rest, mode) {
                ([], Mode::Offset) => (*n, 2),
                ([], Mode::Pre) => (*n, 3),
                ([by], Mode::Offset) if *n == 0 => (number(by)?, 1),
                _ => return wrong(),
            };
            0x6800_0000 | mode << 23 | sixteens(n, 7)? << 15 | x(u)? << 10 | b.n << 5 | x(t)?
        }
        _ => return Ok(None),
    }))
}

/// The signatures of addresses (FEAT_PAuth), and the jumps that check them.
fn signatures(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    const KEYS: [&str; 4] = ["ia", "ib", "da", "db"];
    let any = |op: &Op| match op {
        Op::Reg(r) if r.width == Width::X && (r.sp || r.n != 31) => Ok(r.n),
        _ => wrong(),
    };
    // `pacia x0, x1`, `autdzb x0`.
    for (what, code) in [("pac", 0xdac1_0000u32), ("aut", 0xdac1_1000)] {
        let Some(rest) = name.strip_prefix(what) else { continue };
        if let Some(k) = KEYS.iter().position(|k| *k == rest)
            && let [d, n] = ops
        {
            return Ok(Some(code | (k as u32) << 10 | any(n)? << 5 | x(d)?));
        }
        let zero = |k: &str| rest.len() == 3 && rest[..1] == k[..1] && rest[1..2] == *"z" && rest[2..] == k[1..];
        if let Some(k) = KEYS.iter().position(|k| zero(k))
            && let [d] = ops
        {
            return Ok(Some(code | 0x23e0 | (k as u32) << 10 | x(d)?));
        }
    }
    let b = |name: &str| u32::from(name.ends_with('b') || name.ends_with("bz")) << 10;
    Ok(Some(match (name, ops) {
        ("pacga", [d, n, m]) => 0x9ac0_3000 | any(m)? << 16 | x(n)? << 5 | x(d)?,
        ("xpaci", [d]) => 0xdac1_43e0 | x(d)?,
        ("xpacd", [d]) => 0xdac1_47e0 | x(d)?,
        ("retaa" | "retab", []) => 0xd65f_0bff | b(name),
        ("eretaa" | "eretab", []) => 0xd69f_0bff | b(name),
        ("braa" | "brab", [n, m]) => 0xd71f_0800 | b(name) | x(n)? << 5 | any(m)?,
        ("blraa" | "blrab", [n, m]) => 0xd73f_0800 | b(name) | x(n)? << 5 | any(m)?,
        ("braaz" | "brabz", [n]) => 0xd61f_081f | b(name) | x(n)? << 5,
        ("blraaz" | "blrabz", [n]) => 0xd63f_081f | b(name) | x(n)? << 5,
        ("ldraa" | "ldrab", [t, Op::Mem(base, Index::Number(n), mode)]) => {
            if n & 7 != 0 || !(-4096..4096).contains(n) || *mode == Mode::Post {
                return Err("an offset that does not fit the instruction".into());
            }
            let n = (n >> 3) as u32 & 0x3ff;
            let pre = u32::from(*mode == Mode::Pre) << 11;
            0xf820_0400 | b(name) << 13 | (n >> 9) << 22 | (n & 0x1ff) << 12 | pre | base.n << 5 | x(t)?
        }
        _ => return Ok(None),
    }))
}

/// A register of SVE by its letter and its number, below `most`; the size
/// of its elements where it has one: `p3.b`.
fn scalable(op: &Op, letter: char, most: u32, elements: Option<&str>) -> Option<u32> {
    let Op::Name(text) = op else { return None };
    let text = text.to_ascii_lowercase();
    let rest = text.strip_prefix(letter)?;
    let digits = match elements {
        Some(e) => rest.strip_suffix(e)?.strip_suffix('.')?,
        None => rest,
    };
    digits.parse().ok().filter(|n| *n < most && !digits.starts_with('+'))
}

/// `za[w12, #0]`: the number of its register, from 12 to 15, and its row.
fn row_of_za(op: &Op) -> Result<Option<(u32, u32)>> {
    let Op::Name(text) = op else { return Ok(None) };
    let text = text.to_ascii_lowercase();
    let Some(inner) = text.strip_prefix("za[").and_then(|t| t.strip_suffix(']')) else { return Ok(None) };
    let (v, row) = inner.split_once(',').ok_or("a row of za is wanted, `za[w12, #0]`")?;
    let row = row.trim().trim_start_matches('#').parse::<u32>().ok().filter(|n| *n < 16);
    match (super::register(v.trim()), row) {
        (Some(Reg { width: Width::W, n: n @ 12..=15, .. }), Some(row)) => Ok(Some((n, row))),
        _ => wrong(),
    }
}

/// What a kernel does with the registers of SVE: it saves them, reads them
/// again and clears them.
fn vectors(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    let p_b = |op: &Op| scalable(op, 'p', 16, Some("b"));
    Ok(Some(match (name, ops) {
        ("ldr" | "str", [t, Op::Mem(b, index, Mode::Offset)])
            if scalable(t, 'z', 32, None).is_some() || scalable(t, 'p', 16, None).is_some() =>
        {
            let (code, t) = match (scalable(t, 'z', 32, None), scalable(t, 'p', 16, None)) {
                (Some(z), _) => (0x8580_4000, z),
                (_, Some(p)) => (0x8580_0000, p),
                _ => unreachable!("one of them"),
            };
            let n = match index {
                Index::Number(0) => 0,
                Index::Vectors(n) => *n,
                _ => return Err("an offset in vectors is wanted, `[x0, #1, mul vl]`".into()),
            };
            if !(-256..256).contains(&n) {
                return Err("an offset that does not fit the instruction".into());
            }
            let n = n as u32 & 0x1ff;
            code | (u32::from(name == "str") * 0x6000_0000) | (n >> 3) << 16 | (n & 7) << 10 | b.n << 5 | t
        }
        // A row of the array of SME: `ldr za[w12, #0], [x0]`.
        ("ldr" | "str", [t, Op::Mem(b, index, Mode::Offset)]) if let Some((v, row)) = row_of_za(t)? => {
            let same = match index {
                Index::Number(0) => row == 0,
                Index::Vectors(n) => *n == i64::from(row),
                _ => false,
            };
            if !same {
                return wrong();
            }
            0xe100_0000 | u32::from(name == "str") << 21 | (v - 12) << 13 | b.n << 5 | row
        }
        ("pfalse", [p]) if let Some(p) = p_b(p) => 0x2518_e400 | p,
        ("wrffr", [p]) if let Some(p) = p_b(p) => 0x2528_9000 | p << 5,
        ("rdffr", [p]) if let Some(p) = p_b(p) => 0x2519_f000 | p,
        ("setffr", []) => 0x252c_9000,
        ("ptrue", [p]) => {
            let sizes = ["b", "h", "s", "d"].iter().enumerate();
            let known = sizes.filter_map(|(k, s)| scalable(p, 'p', 16, Some(s)).map(|p| (k as u32, p))).next();
            let Some((size, p)) = known else { return wrong() };
            0x2518_e3e0 | size << 22 | p
        }
        // The length of the vectors of SVE, and of those of its streams.
        ("rdvl" | "rdsvl", [d, n]) => 0x04bf_5000 | u32::from(name == "rdsvl") << 11 | six(n)? << 5 | x(d)?,
        ("addvl" | "addpl", [Op::Reg(d), Op::Reg(n), k]) if d.width == Width::X && n.width == Width::X => {
            if [d, n].iter().any(|r| r.n == 31 && !r.sp) {
                return wrong();
            }
            0x0420_5000 | u32::from(name == "addpl") << 22 | n.n << 16 | six(k)? << 5 | d.n
        }
        ("smstart" | "smstop", what) => {
            let what = match what {
                [] => 3,
                [Op::Name(n)] if n.eq_ignore_ascii_case("sm") => 1,
                [Op::Name(n)] if n.eq_ignore_ascii_case("za") => 2,
                _ => return wrong(),
            };
            0xd503_407f | (what << 1 | u32::from(name == "smstart")) << 8
        }
        _ => return Ok(None),
    }))
}

/// A number of six bits with a sign.
fn six(op: &Op) -> Result<u32> {
    let n = number(op)?;
    if (-32..32).contains(&n) { Ok(n as u32 & 0x3f) } else { Err("a number from -32 to 31 is wanted".into()) }
}

fn others(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    Ok(Some(match (name, ops) {
        ("ld64b" | "st64b", [t, m]) => {
            let t = x(t)?;
            if t % 2 != 0 || t > 22 {
                return Err("the first of 8 registers is even, to x22".into());
            }
            (if name == "ld64b" { 0xf83f_d000 } else { 0xf83f_9000 }) | at(m)? << 5 | t
        }
        ("st64bv" | "st64bv0", [s, t, m]) => {
            let t = x(t)?;
            if t % 2 != 0 || t > 22 {
                return Err("the first of 8 registers is even, to x22".into());
            }
            (if name == "st64bv" { 0xf820_b000 } else { 0xf820_a000 }) | x(s)? << 16 | at(m)? << 5 | t
        }
        ("wfet", [t]) => 0xd503_1000 | x(t)?,
        ("wfit", [t]) => 0xd503_1020 | x(t)?,
        ("rmif", [n, by, mask]) => 0xba00_0400 | up_to(by, 63)? << 15 | x(n)? << 5 | up_to(mask, 15)?,
        ("setf8" | "setf16", [n]) => match general(n)? {
            (n, 0) => 0x3a00_080d | u32::from(name == "setf16") << 14 | n << 5,
            _ => return wrong(),
        },
        ("cfinv", []) => 0xd500_401f,
        ("xaflag", []) => 0xd500_403f,
        ("axflag", []) => 0xd500_405f,
        ("drps", []) => 0xd6bf_03e0,
        ("dcps1" | "dcps2" | "dcps3", rest) if rest.len() < 2 => {
            let n = rest.first().map_or(Ok(0), |n| up_to(n, 0xffff))?;
            0xd4a0_0000 | n << 5 | u32::from(name.as_bytes()[4] - b'0')
        }
        _ => return Ok(None),
    }))
}
