//! What keeps a processor of x86 from running code that the program does
//! not go to, while it guesses where a jump by a register or a return goes:
//! the options `-mindirect-branch=`, `-mfunction-return=` and
//! `-mharden-sls=` of GCC, with which the kernel of Linux is built.
//!
//! * A call by a register becomes a call of a thunk, a small function that
//!   goes there by a `ret` whose address it wrote over that of a `call`: the
//!   processor guesses that it returns after that `call`, to a loop that
//!   does nothing. The thunk is one of the program (`thunk-extern`, for a
//!   kernel, which writes over it what suits the processor it starts on), one
//!   of each object (`thunk`), or is written in place (`thunk-inline`). No
//!   `switch` then goes through a table ([`crate::switches`]).
//! * A return is a jump to such a thunk, by the same three ways.
//! * `int3` after a `ret`, and after a jump by a register, stops what a
//!   processor would run past it.
//!
//! The setting is per thread ([`scoped`]), as that of
//! [`crate::branch_protection`] is; [`key`] is part of the key of the code
//! kept by an incremental build ([`crate::reuse`]).

use crate::{CodeReloc, CompiledFunction, RelocKind};
use ryvex_ir::Linkage;
use std::cell::Cell;
use std::collections::BTreeSet;

/// How a call by a register or a return is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Thunk {
    /// By the instruction of the processor.
    #[default]
    Keep,
    /// By a function of the object.
    Shared,
    /// By the same code in place.
    Inline,
    /// By a function that the program has.
    Extern,
}

impl Thunk {
    /// The thunk of a value of the options.
    pub fn named(name: &str) -> Option<Thunk> {
        Some(match name {
            "keep" => Thunk::Keep,
            "thunk" => Thunk::Shared,
            "thunk-inline" => Thunk::Inline,
            "thunk-extern" => Thunk::Extern,
            _ => return None,
        })
    }

    fn of(bits: u8) -> Thunk {
        [Thunk::Keep, Thunk::Shared, Thunk::Inline, Thunk::Extern][usize::from(bits & 3)]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Barriers {
    /// `-mindirect-branch=`
    pub calls: Thunk,
    /// `-mfunction-return=`
    pub returns: Thunk,
    /// `-mindirect-branch-cs-prefix`: a call of the thunk of r8 to r15 is
    /// as long as an `lfence` and the call by the register, which a kernel
    /// may write over it.
    pub cs_prefix: bool,
    /// `-mharden-sls=return`
    pub after_returns: bool,
    /// `-mharden-sls=indirect-jmp`
    pub after_jumps: bool,
}

impl Barriers {
    /// What they are in a byte: that of [`key`], and of a request to another
    /// machine.
    pub fn byte(self) -> u8 {
        self.calls as u8
            | (self.returns as u8) << 2
            | u8::from(self.cs_prefix) << 4
            | u8::from(self.after_returns) << 5
            | u8::from(self.after_jumps) << 6
    }

    pub fn from_byte(byte: u8) -> Option<Barriers> {
        (byte < 1 << 7).then(|| Barriers {
            calls: Thunk::of(byte),
            returns: Thunk::of(byte >> 2),
            cs_prefix: byte & 1 << 4 != 0,
            after_returns: byte & 1 << 5 != 0,
            after_jumps: byte & 1 << 6 != 0,
        })
    }

    /// Reads one of the options, if `option` is one.
    pub fn read(&mut self, option: &str) -> Option<Result<(), String>> {
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        let thunk = || Thunk::named(value).ok_or(format!("{option}: keep, thunk, thunk-inline or thunk-extern"));
        let read = match name {
            "-mindirect-branch" => thunk().map(|t| self.calls = t),
            "-mfunction-return" => thunk().map(|t| self.returns = t),
            // Every call by an address is by a register here.
            "-mindirect-branch-register" | "-mno-indirect-branch-register" => Ok(()),
            "-mindirect-branch-cs-prefix" | "-mno-indirect-branch-cs-prefix" => {
                self.cs_prefix = !name.starts_with("-mno");
                Ok(())
            }
            "-mharden-sls" => match value {
                "none" | "all" | "return" | "indirect-jmp" => {
                    self.after_returns = matches!(value, "all" | "return");
                    self.after_jumps = matches!(value, "all" | "indirect-jmp");
                    Ok(())
                }
                _ => Err(format!("{option}: none, all, return or indirect-jmp")),
            },
            _ => return None,
        };
        Some(read)
    }
}

thread_local! {
    static CURRENT: Cell<Barriers> = Cell::new(Barriers::default());
}

/// Those of the code compiled on this thread: none unless [`scoped`] says
/// otherwise.
pub fn current() -> Barriers {
    CURRENT.with(Cell::get)
}

/// `barriers` for the code compiled on this thread until the value returned
/// is dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(barriers: Barriers) -> Scope {
    Scope(CURRENT.with(|c| c.replace(barriers)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(Barriers);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none without the options.
pub fn key() -> Vec<u8> {
    match current().byte() {
        0 => vec![],
        byte => vec![byte],
    }
}

const CALL: u8 = 0xe8;
const JMP: u8 = 0xe9;
const RET: u8 = 0xc3;
const INT3: u8 = 0xcc;
/// The prefix `cs`.
const CS: u8 = 0x2e;

/// The start of the names of the thunks of calls: the register follows.
const OF_REGISTER: &str = "__x86_indirect_thunk_";
/// The thunk of the returns.
const OF_RETURNS: &str = "__x86_return_thunk";

const LOW: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];

fn thunk_of(reg: u8, long: bool) -> String {
    match reg {
        8.. => format!("{OF_REGISTER}r{reg}"),
        _ => format!("{OF_REGISTER}{}{}", if long { 'r' } else { 'e' }, LOW[usize::from(reg)]),
    }
}

/// `call` of what follows a loop that does nothing, which the processor
/// guesses that the `ret` at the end goes to; `over`: what makes it go
/// elsewhere.
fn body(over: &[u8]) -> Vec<u8> {
    // call 1f; 2: pause; lfence; jmp 2b; 1:
    let mut code = vec![CALL, 7, 0, 0, 0, 0xf3, 0x90, 0x0f, 0xae, 0xe8, 0xeb, 0xf9];
    code.extend(over);
    code.push(RET);
    if current().after_returns {
        code.push(INT3);
    }
    code
}

/// `mov [rsp], reg`
fn over_with(reg: u8, long: bool) -> Vec<u8> {
    let mut code = if long { vec![0x48 | (reg >> 3) << 2] } else { vec![] };
    code.extend([0x89, 0x04 | (reg & 7) << 3, 0x24]);
    code
}

/// `lea rsp, [rsp + 8]`: the address below that of the `call`.
fn over_with_none(long: bool) -> Vec<u8> {
    if long { vec![0x48, 0x8d, 0x64, 0x24, 8] } else { vec![0x8d, 0x64, 0x24, 4] }
}

/// Instructions, and what the linker writes in them.
pub type Code = (Vec<u8>, Vec<CodeReloc>);

fn to_symbol(mut code: Vec<u8>, symbol: String) -> Code {
    let offset = code.len() as u32;
    code.extend([0; 4]);
    (code, vec![CodeReloc { offset, kind: RelocKind::Call32, symbol, addend: -4 }])
}

/// A call (or a jump) to the address in a register, on x86-64 (`long`) or
/// on i686: `None` where the instruction of the processor makes it.
pub fn by_register(reg: u8, call: bool, long: bool) -> Option<Code> {
    let b = current();
    match b.calls {
        Thunk::Keep => None,
        Thunk::Inline => {
            let body = body(&over_with(reg, long));
            if !call {
                return Some((body, vec![]));
            }
            // jmp 2f; 1: ...; 2: call 1b
            let mut code = vec![0xeb, body.len() as u8];
            code.extend(&body);
            code.push(CALL);
            code.extend((-(body.len() as i32 + 5)).to_le_bytes());
            Some((code, vec![]))
        }
        Thunk::Shared | Thunk::Extern => {
            let mut code = if b.cs_prefix && reg >= 8 { vec![CS] } else { vec![] };
            code.push(if call { CALL } else { JMP });
            Some(to_symbol(code, thunk_of(reg, long)))
        }
    }
}

/// What follows a jump by a register.
pub fn after_jump() -> Option<u8> {
    current().after_jumps.then_some(INT3)
}

/// `ret`, which takes `pop` bytes of arguments off the stack on i686.
pub fn ret(pop: u16, long: bool) -> Code {
    let b = current();
    if b.returns == Thunk::Keep {
        let mut code = if pop > 0 { vec![0xc2, pop as u8, (pop >> 8) as u8] } else { vec![RET] };
        if b.after_returns {
            code.push(INT3);
        }
        return (code, vec![]);
    }
    let mut code = vec![];
    if pop > 0 {
        // pop ecx; add esp, pop; push ecx
        code.extend([0x59, 0x81, 0xc4]);
        code.extend(u32::from(pop).to_le_bytes());
        code.push(0x51);
    }
    if b.returns == Thunk::Inline {
        code.extend(body(&over_with_none(long)));
        return (code, vec![]);
    }
    code.push(JMP);
    to_symbol(code, OF_RETURNS.into())
}

/// The thunks of an object ([`Thunk::Shared`]) that its functions go to.
pub fn thunks(functions: &[CompiledFunction], long: bool) -> Vec<CompiledFunction> {
    let b = current();
    if b.calls != Thunk::Shared && b.returns != Thunk::Shared {
        return vec![];
    }
    let called: BTreeSet<&str> = functions.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.as_str()).collect();
    let mut out = vec![];
    let mut add = |name: String, over: Vec<u8>| {
        if called.contains(name.as_str()) {
            let code = body(&over);
            out.push(CompiledFunction { name, linkage: Linkage::Local, code, relocs: vec![], align: 16, thumb: false });
        }
    };
    if b.calls == Thunk::Shared {
        for reg in 0..if long { 16 } else { 8 } {
            add(thunk_of(reg, long), over_with(reg, long));
        }
    }
    if b.returns == Thunk::Shared {
        add(OF_RETURNS.into(), over_with_none(long));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options() {
        let mut b = Barriers::default();
        for option in [
            "-mindirect-branch=thunk-extern",
            "-mindirect-branch-cs-prefix",
            "-mharden-sls=all",
            "-mfunction-return=thunk",
        ] {
            assert_eq!(b.read(option), Some(Ok(())), "{option}");
        }
        assert_eq!((b.calls, b.returns), (Thunk::Extern, Thunk::Shared));
        assert!(b.cs_prefix && b.after_returns && b.after_jumps);
        assert_eq!(Barriers::from_byte(b.byte()), Some(b));
        assert_eq!(Barriers::from_byte(128), None);
        assert!(b.read("-mindirect-branch=some").is_some_and(|r| r.is_err()));
        assert!(b.read("-mharden-sls=some").is_some_and(|r| r.is_err()));
        assert_eq!(b.read("-mindirect"), None);
    }

    /// The bytes that GNU as gives for the code of GCC.
    #[test]
    fn the_code() {
        assert!(by_register(0, true, true).is_none() && key().is_empty());
        assert_eq!(ret(0, true).0, [RET]);
        assert_eq!(ret(4, false).0, [0xc2, 4, 0]);
        let set = |calls, returns| Barriers { calls, returns, cs_prefix: true, ..Barriers::default() };
        {
            let _scope = scoped(set(Thunk::Extern, Thunk::Extern));
            let (code, relocs) = by_register(11, true, true).unwrap();
            assert_eq!((&code[..], relocs[0].offset), (&[CS, CALL, 0, 0, 0, 0][..], 2));
            assert_eq!(relocs[0].symbol, "__x86_indirect_thunk_r11");
            assert_eq!(by_register(0, false, false).unwrap().1[0].symbol, "__x86_indirect_thunk_eax");
            assert_eq!(ret(8, false).0, [0x59, 0x81, 0xc4, 8, 0, 0, 0, 0x51, JMP, 0, 0, 0, 0]);
            assert!(thunks(&[], true).is_empty());
        }
        let _scope = scoped(set(Thunk::Inline, Thunk::Inline));
        let (code, _) = by_register(8, true, true).unwrap();
        #[rustfmt::skip]
        assert_eq!(code, [
            0xeb, 17, CALL, 7, 0, 0, 0, 0xf3, 0x90, 0x0f, 0xae, 0xe8, 0xeb, 0xf9, 0x4c, 0x89, 0x04, 0x24, RET,
            CALL, 0xea, 0xff, 0xff, 0xff,
        ]);
        assert_eq!(ret(0, true).0[12..], [0x48, 0x8d, 0x64, 0x24, 8, RET]);
        // An object has the thunks that it goes to.
        let _scope = scoped(set(Thunk::Shared, Thunk::Keep));
        let (code, relocs) = by_register(3, true, true).unwrap();
        let f = CompiledFunction { name: "f".into(), linkage: Linkage::Export, code, relocs, align: 16, thumb: false };
        let names: Vec<String> = thunks(&[f], true).into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["__x86_indirect_thunk_rbx"]);
    }
}
