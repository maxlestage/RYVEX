//! The arithmetic of the x87 and its conditional moves: names made of an
//! operation and of the kind of the number in memory.

use super::{Class, MAP0, Op, Reg, Writer, code, wrong};
use crate::source::Result;

/// An operation between the top of the stack and another number.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Arithmetic {
    /// The digit of ModRM.
    digit: u8,
    /// The first byte with a number in memory; none, two registers.
    memory: Option<u8>,
    /// The top is taken away after it.
    pops: bool,
}

/// `fadd`, `fsubrp`, `fmuls` (a `float`), `fdivl` (a `double`), `fiadds`
/// (2 bytes), `fisubrl` (4 bytes).
fn arithmetic(name: &str) -> Option<Arithmetic> {
    const NAMES: [(&str, u8); 8] =
        [("add", 0), ("mul", 1), ("com", 2), ("comp", 3), ("sub", 4), ("subr", 5), ("div", 6), ("divr", 7)];
    let digit = |n: &str| NAMES.iter().find(|x| x.0 == n).map(|x| x.1);
    let name = name.strip_prefix('f')?;
    if let Some(d) = digit(name).filter(|d| *d != 2 && *d != 3) {
        return Some(Arithmetic { digit: d, memory: None, pops: false });
    }
    if let Some(d) = name.strip_suffix('p').and_then(digit).filter(|d| *d != 2 && *d != 3) {
        return Some(Arithmetic { digit: d, memory: None, pops: true });
    }
    let (integer, name) = name.strip_prefix('i').map_or((false, name), |n| (true, n));
    let (name, wide) = name.strip_suffix('s').map(|n| (n, false)).or(name.strip_suffix('l').map(|n| (n, true)))?;
    let first = match (integer, wide) {
        (false, false) => 0xd8,
        (false, true) => 0xdc,
        (true, false) => 0xde,
        (true, true) => 0xda,
    };
    Some(Arithmetic { digit: digit(name)?, memory: Some(first), pops: false })
}

/// `fcmovnbe`: the two bytes, the second for `st(0)`.
fn move_if(name: &str) -> Option<(u8, u8)> {
    let (first, cc) = match name.strip_prefix("fcmovn") {
        Some(cc) => (0xdb, cc),
        None => (0xda, name.strip_prefix("fcmov")?),
    };
    let n = ["b", "e", "be", "u"].iter().position(|c| *c == cc)?;
    Some((first, 0xc0 + 8 * n as u8))
}

pub fn known(name: &str) -> bool {
    arithmetic(name).is_some() || move_if(name).is_some()
}

/// Writes one of them, `ops` with the destination first. In the syntax of
/// AT&T, the two subtractions and the two divisions are each the other
/// where the destination is not the top: an old mistake that is kept.
pub fn encode(name: &str, intel: bool, ops: &[Op], w: &mut Writer) -> Result<()> {
    let st = |op: &Op| match op {
        Op::Reg(Reg { class: Class::St, n }) => Some(*n),
        _ => None,
    };
    if let Some((first, second)) = move_if(name) {
        let [d, s] = ops else { return wrong() };
        let (Some(0), Some(n)) = (st(d), st(s)) else { return wrong() };
        w.bytes.extend([first, second + n]);
        return Ok(());
    }
    let Some(a) = arithmetic(name) else { return wrong() };
    if let Some(first) = a.memory {
        let [m @ Op::Mem(_)] = ops else { return wrong() };
        return w.write(code(MAP0, first), a.digit, m, None, &[]);
    }
    let regs: Option<Vec<u8>> = ops.iter().map(st).collect();
    let regs = regs.ok_or("the registers of the x87 are wanted")?;
    let (first, n) = match (a.pops, &regs[..]) {
        (true, []) => (0xde, 1),
        (true, [n] | [n, 0]) => (0xde, *n),
        (false, [n] | [0, n]) => (0xd8, *n),
        (false, [n, 0]) => (0xdc, *n),
        _ => return wrong(),
    };
    let digit = if first != 0xd8 && a.digit >= 4 && intel { a.digit ^ 1 } else { a.digit };
    w.bytes.extend([first, 0xc0 + 8 * digit + n]);
    Ok(())
}
