//! The loads and stores of AArch64: of one register, of two, exclusive, and
//! the atomic operations on memory.

use super::{Index, Mode, Op, Reg, Result, Width, general, up_to, w, wrong, x};

/// The size field and the bit of the vector registers of a width; for `q`
/// the size is that of `b`, with another bit elsewhere.
fn data(width: Width) -> (u32, u32) {
    match width {
        Width::W => (2, 0),
        Width::X => (3, 0),
        Width::B => (0, 1),
        Width::H => (1, 1),
        Width::S => (2, 1),
        Width::D => (3, 1),
        Width::Q => (0, 1),
    }
}

/// The base of an address that is nothing but a register.
fn plain(op: &Op) -> Result<u32> {
    match op {
        Op::Mem(b, Index::Number(0), Mode::Offset) => Ok(b.n),
        _ => Err("this instruction takes an address in a register alone".into()),
    }
}

/// The hints of `prfm`: `pldl1keep`, or their number.
fn hint(op: &Op) -> Result<u32> {
    let Op::Name(name) = op else { return up_to(op, 31) };
    let name = name.to_ascii_lowercase();
    let (kind, rest) = name.split_at_checked(3).ok_or("no prefetch")?;
    let (level, how) = rest.split_at_checked(2).ok_or("no prefetch")?;
    let of = |list: &[&str], x: &str| list.iter().position(|l| *l == x).map(|n| n as u32).ok_or("no prefetch");
    Ok(of(&["pld", "pli", "pst"], kind)? << 3 | of(&["l1", "l2", "l3"], level)? << 1 | of(&["keep", "strm"], how)?)
}

/// The loads and stores with the rights of the programs (`ldtr`): the names
/// of those whose offsets are not scaled, with these letters.
fn as_programs(name: &str) -> Option<String> {
    let rest = name.strip_prefix("ldtr").or(name.strip_prefix("sttr"))?;
    let known = matches!(rest, "" | "b" | "h") || name.starts_with('l') && matches!(rest, "sb" | "sh" | "sw");
    known.then(|| format!("{}ur{rest}", &name[..2]))
}

pub fn encode(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    if let Some(name) = as_programs(name) {
        return match encode(&name, ops)? {
            // Of the general registers alone.
            Some(w) if w >> 26 & 1 == 0 => Ok(Some(w | 2 << 10)),
            _ => wrong(),
        };
    }
    // (size of memory, opc) of the names of one register.
    let single = match name {
        "ldr" | "str" | "ldur" | "stur" => None,
        "ldrb" | "ldurb" => Some((0, 1)),
        "strb" | "sturb" => Some((0, 0)),
        "ldrh" | "ldurh" => Some((1, 1)),
        "strh" | "sturh" => Some((1, 0)),
        "ldrsb" | "ldursb" => Some((0, 2)),
        "ldrsh" | "ldursh" => Some((1, 2)),
        "ldrsw" | "ldursw" => Some((2, 2)),
        "prfm" | "prfum" => Some((3, 2)),
        _ => return other(name, ops),
    };
    let (rt, rest) = ops.split_first().ok_or("operands are missing")?;
    // The number of the register, its size field, opc, the bit of vectors
    // and the bytes the scaled offsets count.
    let (t, size, opc, v, scale) = match (single, rt) {
        (Some((3, 2)), _) if name.starts_with("prf") => (hint(rt)?, 3, 2, 0, 3),
        (None, Op::Reg(r)) if !r.sp => {
            let (size, v) = data(r.width);
            let q = (r.width == Width::Q) as u32;
            let load = name.starts_with('l') as u32;
            (r.n, size, load + 2 * q, v, if q == 1 { 4 } else { size })
        }
        (Some((size, opc)), _) => {
            let (t, sf) = general(rt)?;
            // A signed load says the size of its register in opc.
            let opc = match (opc, sf) {
                (2, 1) => 2,
                (2, 0) if size < 2 => 3,
                (0 | 1, 0) => opc,
                _ => return wrong(),
            };
            (t, size, opc, 0, size)
        }
        _ => return wrong(),
    };
    let base = size << 30 | v << 26 | opc << 22 | t;
    let unscaled = matches!(name, "ldur" | "stur" | "prfum") || name.starts_with("ldur") || name.starts_with("stur");
    let nine = |n: i64| {
        if (-256..256).contains(&n) {
            Ok((n as u32 & 0x1ff) << 12)
        } else {
            Err("an offset that does not fit the instruction".to_string())
        }
    };
    let post = |b: &Reg, n: i64, mode: u32| {
        if mode != 0 && v == 0 {
            written(b, &[t])?;
        }
        Ok(Some(base | 0x3800_0000 | nine(n)? | mode << 10 | b.n << 5))
    };
    match rest {
        [Op::Mem(b, Index::Number(0), Mode::Offset), Op::Imm(e)] if !unscaled && !name.starts_with("prf") => {
            post(b, e.constant().ok_or("a number is wanted")?, 1)
        }
        [Op::Mem(b, Index::Number(n), Mode::Pre)] if !unscaled && !name.starts_with("prf") => post(b, *n, 3),
        [Op::Mem(b, Index::Number(n), Mode::Offset)] => {
            if !unscaled && *n >= 0 && n & ((1 << scale) - 1) == 0 && n >> scale < 4096 {
                return Ok(Some(base | 0x3900_0000 | ((n >> scale) as u32) << 10 | b.n << 5));
            }
            if name == "prfm" {
                return Err("an offset that does not fit the instruction".into());
            }
            post(b, *n, 0)
        }
        [Op::Mem(b, Index::Reg(r, option, by), Mode::Offset)] if !unscaled => {
            let s = match by {
                None => 0,
                // Of one byte, a shift by nothing that is written is one.
                Some(0) if scale == 0 => 1,
                Some(0) => 0,
                Some(n) if *n == scale => 1,
                _ => return wrong(),
            };
            Ok(Some(base | 0x3820_0800 | r.n << 16 | option << 13 | s << 12 | b.n << 5))
        }
        _ => wrong(),
    }
}

/// Refuses an address that the instruction writes and that is one of the
/// registers `moved` too: what happens then is not defined. Two operands of
/// a statement without the `&` they need come to that.
fn written(base: &Reg, moved: &[u32]) -> Result<()> {
    if base.n != 31 && moved.contains(&base.n) {
        return Err("the address the instruction changes is one of its other registers".into());
    }
    Ok(())
}

/// Two registers, exclusive accesses, atomic operations.
fn other(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    if matches!(name, "ldp" | "stp" | "ldnp" | "stnp" | "ldpsw") {
        let [Op::Reg(a), Op::Reg(b), Op::Mem(base, Index::Number(n), mode), rest @ ..] = ops else { return wrong() };
        if a.width != b.width || a.sp || b.sp {
            return wrong();
        }
        let (n, mode) = match (rest, mode) {
            ([], mode) => (*n, *mode),
            ([Op::Imm(e)], Mode::Offset) if *n == 0 => (e.constant().ok_or("a number is wanted")?, Mode::Post),
            _ => return wrong(),
        };
        let (opc, v, scale) = match a.width {
            Width::X if name == "ldpsw" => (1, 0, 2),
            _ if name == "ldpsw" => return wrong(),
            Width::W => (0, 0, 2),
            Width::X => (2, 0, 3),
            Width::S => (0, 1, 2),
            Width::D => (1, 1, 3),
            Width::Q => (2, 1, 4),
            _ => return wrong(),
        };
        let mode = match mode {
            _ if name.ends_with("np") && mode == Mode::Offset => 0,
            _ if name.ends_with("np") => return wrong(),
            Mode::Post => 1,
            Mode::Offset => 2,
            Mode::Pre => 3,
        };
        if n & ((1 << scale) - 1) != 0 || !(-64..64).contains(&(n >> scale)) {
            return Err("an offset that does not fit the instruction".into());
        }
        let load = name.starts_with('l') as u32;
        if load == 1 && a.n == b.n {
            return Err("the two registers of a load are the same".into());
        }
        if v == 0 && matches!(mode, 1 | 3) {
            written(base, &[a.n, b.n])?;
        }
        let imm = ((n >> scale) as u32 & 0x7f) << 15;
        return Ok(Some(
            opc << 30 | 0x2800_0000 | v << 26 | mode << 23 | load << 22 | imm | b.n << 10 | base.n << 5 | a.n,
        ));
    }
    // The size of memory a last letter says, or the register does.
    let sized = |rest: &str, op: &Op| -> Result<(u32, u32)> {
        let (n, sf) = general(op)?;
        match rest {
            "" => Ok((n, 2 + sf)),
            "b" if sf == 0 => Ok((n, 0)),
            "h" if sf == 0 => Ok((n, 1)),
            _ => wrong(),
        }
    };
    let split = |bases: &[(&str, u32)]| {
        bases.iter().find_map(|(b, code)| {
            name.strip_prefix(b).filter(|r| matches!(*r, "" | "b" | "h")).map(|r| (*code, r.to_string()))
        })
    };
    if let Some((code, rest)) = split(&[
        ("ldxr", 0x085f_7c00),
        ("ldaxr", 0x085f_fc00),
        ("ldar", 0x08df_fc00),
        ("ldlar", 0x08df_7c00),
        ("stlr", 0x089f_fc00),
        ("stllr", 0x089f_7c00),
        ("ldapr", 0x38bf_c000),
    ]) {
        let [t, m] = ops else { return wrong() };
        let (t, size) = sized(&rest, t)?;
        return Ok(Some(code | size << 30 | plain(m)? << 5 | t));
    }
    if let Some((code, rest)) = split(&[("stxr", 0x0800_7c00), ("stlxr", 0x0800_fc00)]) {
        let [s, t, m] = ops else { return wrong() };
        let ((t, size), s, b) = (sized(&rest, t)?, w(s)?, plain(m)?);
        // The register of the state is neither that of the value nor that
        // of the address: the result is not defined. Number 31 is the zero
        // register for the first two, the stack pointer for the address.
        if s == t || s == b && b != 31 {
            return wrong();
        }
        return Ok(Some(code | size << 30 | s << 16 | b << 5 | t));
    }
    match name {
        "ldxp" | "ldaxp" => {
            let [a, b, m] = ops else { return wrong() };
            let ((a, sf), (b, sg)) = (general(a)?, general(b)?);
            if sf != sg || a == b {
                return wrong();
            }
            let order = ((name == "ldaxp") as u32) << 15;
            return Ok(Some(0x887f_0000 | sf << 30 | order | b << 10 | plain(m)? << 5 | a));
        }
        "stxp" | "stlxp" => {
            let [s, a, b, m] = ops else { return wrong() };
            let ((a, sf), (b, sg), s, m) = (general(a)?, general(b)?, w(s)?, plain(m)?);
            if sf != sg || s == a || s == b || s == m && m != 31 {
                return wrong();
            }
            let order = ((name == "stlxp") as u32) << 15;
            return Ok(Some(0x8820_0000 | sf << 30 | s << 16 | order | b << 10 | m << 5 | a));
        }
        "casp" | "caspa" | "caspl" | "caspal" => {
            let [a, a2, b, b2, m] = ops else { return wrong() };
            let ((a, sf), (a2, s2), (b, s3), (b2, s4)) = (general(a)?, general(a2)?, general(b)?, general(b2)?);
            if [s2, s3, s4] != [sf; 3] || a % 2 != 0 || b % 2 != 0 || a2 != a + 1 || b2 != b + 1 {
                return wrong();
            }
            let (acquire, release) = order(&name[4..])?;
            return Ok(Some(0x0820_7c00 | sf << 30 | acquire << 22 | a << 16 | release << 15 | plain(m)? << 5 | b));
        }
        _ => {}
    }
    atomic(name, ops)
}

/// `a`, `l`, `al` or nothing: acquire, release.
fn order(text: &str) -> Result<(u32, u32)> {
    match text {
        "" => Ok((0, 0)),
        "a" => Ok((1, 0)),
        "l" => Ok((0, 1)),
        "al" => Ok((1, 1)),
        _ => wrong(),
    }
}

/// `cas`, `swp`, `ldadd` and the others of one instruction.
fn atomic(name: &str, ops: &[Op]) -> Result<Option<u32>> {
    const OPS: [(&str, u32); 8] =
        [("add", 0), ("clr", 1), ("eor", 2), ("set", 3), ("smax", 4), ("smin", 5), ("umax", 6), ("umin", 7)];
    let (rest, code, store) = if let Some(rest) = name.strip_prefix("cas") {
        (rest, None, false)
    } else if let Some(rest) = name.strip_prefix("swp") {
        (rest, Some(0x8000), false)
    } else {
        let store = name.starts_with("st");
        let Some((rest, n)) = name
            .strip_prefix("ld")
            .or(name.strip_prefix("st"))
            .and_then(|r| OPS.iter().find_map(|(o, n)| r.strip_prefix(o).map(|r| (r, *n))))
        else {
            return Ok(None);
        };
        (rest, Some(n << 12), store)
    };
    let (how, size) = match rest.strip_suffix('b').or(rest.strip_suffix('h')) {
        Some(how) => (how, Some(rest.ends_with('h') as u32)),
        None => (rest, None),
    };
    if !matches!(how, "" | "a" | "l" | "al") {
        return Ok(None);
    }
    let (acquire, release) = order(how)?;
    if store && acquire == 1 {
        return Ok(None);
    }
    let (s, t, m) = match ops {
        [s, m] if store => (general(s)?, (31, general(s)?.1), m),
        [s, t, m] if !store => (general(s)?, general(t)?, m),
        _ => return wrong(),
    };
    if s.1 != t.1 || size.is_some() && s.1 == 1 {
        return wrong();
    }
    let size = size.unwrap_or(2 + s.1) << 30;
    let regs = s.0 << 16 | plain(m)? << 5 | t.0;
    Ok(Some(match code {
        None => size | 0x08a0_7c00 | acquire << 22 | release << 15 | regs,
        Some(code) => size | 0x3820_0000 | acquire << 23 | release << 22 | code | regs,
    }))
}

/// The registers of an address in a register alone, for the lists of
/// vectors.
pub fn list_address(ops: &[Op], bytes: u32) -> Result<(u32, Option<u32>)> {
    match ops {
        [m] => Ok((plain(m)?, None)),
        [m, Op::Imm(e)] if e.constant() == Some(i64::from(bytes)) => Ok((plain(m)?, Some(31))),
        [m, r @ Op::Reg(_)] => match x(r)? {
            31 => wrong(),
            n => Ok((plain(m)?, Some(n))),
        },
        _ => wrong(),
    }
}
