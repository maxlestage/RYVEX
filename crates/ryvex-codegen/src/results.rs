//! The results of functions with several (the IR's `retx` and `result`).
//!
//! Each backend gives them registers, in an order of its own, never memory:
//! a caller knows the results of a call only from the `result`s that read
//! them, without gaps but possibly only the first ones, or none (see
//! `ryvex_opt::dce`). It could not leave room in its frame for the results it
//! does not read, and a callee writing them there would overwrite the frame
//! of its caller. A function whose results do not fit in the registers of its
//! target is refused, and so is one that reads more results of a call than
//! they hold.

use crate::{Error, Result};
use ryvex_ir::{Conv, Function, Inst, Type};

/// Refuses `f` when its own results, or those it reads of one of its calls,
/// do not fit in the registers of `target`: `fits` tells it of the types of
/// results in their order, with the convention of the function or of the
/// call ([`Inst::CallAs`] says its own).
pub fn refuse(f: &Function, target: &str, fits: impl Fn(&[Type], Conv) -> bool) -> Result<()> {
    let own: Vec<Type> = f.ret.iter().chain(&f.extra_rets).copied().collect();
    if !own.is_empty() && !fits(&own, f.conv) {
        return Err(Error(format!("@{}: more results than the registers of {target} hold", f.name)));
    }
    for b in &f.blocks {
        for (i, &v) in b.insts.iter().enumerate() {
            let inst = f.inst(v);
            let Some(t) = f.ty(v).filter(|_| inst.is_call()) else { continue };
            let mut types = vec![t];
            types.extend(b.insts[i + 1..].iter().map_while(|&x| match f.inst(x) {
                Inst::Result(c, _) if *c == v => f.ty(x),
                _ => None,
            }));
            let conv = if let Inst::CallAs(conv, ..) = inst { *conv } else { Conv::C };
            if !fits(&types, conv) {
                return Err(Error(format!("@{}: {v} reads more results than the registers of {target} hold", f.name)));
            }
        }
    }
    Ok(())
}

/// Refuses `f` when it has, or calls a function with, another convention
/// than the C one that `target` does not have: `has`, those it has.
pub fn refuse_convs(f: &Function, target: &str, has: &[Conv]) -> Result<()> {
    if !matches!(target, "x86-64" | "AArch64") {
        refuse_entry(f, target)?;
    }
    let Some(conv) = f.other_convs().find(|c| !has.contains(c)) else { return Ok(()) };
    let system = matches!(target, "Windows" | "macOS");
    let (what, system) = match conv {
        Conv::Swift => ("the Swift convention", if system { " Linux" } else { "" }),
        Conv::Win64 => ("the convention of Windows (win64)", if system { " Linux, FreeBSD and Windows" } else { "" }),
        Conv::Regparm(_) => {
            let f = &f.name;
            return Err(Error(format!("@{f}: arguments in registers (regparm) are compiled for i686 only")));
        }
        _ => ("the System V convention (sysv)", ""),
    };
    Err(Error(format!("@{}: {what} is compiled for x86-64{system} only, not for {target}", f.name)))
}

/// Refuses `f` when it has something at its start ([`ryvex_ir::Entry`]).
pub fn refuse_entry(f: &Function, target: &str) -> Result<()> {
    if f.entry == ryvex_ir::Entry::default() {
        return Ok(());
    }
    Err(Error(format!(
        "@{}: the instructions left at the start of a function, and the call of `__fentry__`, are not compiled for \
         {target}",
        f.name
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    #[test]
    fn own_results_and_those_read() {
        let at_most_two = |t: &[Type], _: Conv| t.len() <= 2;
        let m = parse::module(
            "fn @three() -> (i32, i32, i32) {
b0:
  v0:i32 = iconst 1
  retx 1, v0
  retx 2, v0
  ret v0
}

fn @first() -> i32 {
b0:
  v0:i32 = call @three()
  ret v0
}

fn @all() -> i32 {
b0:
  v0:i32 = call @three()
  v1:i32 = result v0, 1
  v2:i32 = result v0, 2
  ret v2
}
",
        )
        .unwrap();
        let e = refuse(&m.functions[0], "T", at_most_two).unwrap_err();
        assert_eq!(e.0, "@three: more results than the registers of T hold");
        refuse(&m.functions[1], "T", at_most_two).unwrap();
        let e = refuse(&m.functions[2], "T", at_most_two).unwrap_err();
        assert_eq!(e.0, "@all: v0 reads more results than the registers of T hold");
    }
}
