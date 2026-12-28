//! Calls through an address that is known become calls by name.
//!
//! `call_ind v(...)`, where `v` is `addr @f`, is what is left of a pointer
//! to a function once it is known: a comparison given to a sort that was
//! inlined, a row of a table of constants, `(&f)(x)` written by a macro. A
//! call by name costs less, and the inliner looks at nothing else.
//!
//! A function of the module is called by name only as it takes its
//! arguments ([`ryvex_ir::verify`]): a pointer of another type is called as
//! it was. So is a function of another module on WebAssembly
//! ([`DataLayout::typed_calls`]), where all its calls must have one type.
//! A function that returns twice is only known by its name to do so, and
//! what calls it by its address stays as it is.

use ryvex_ir::{Callee, Conv, DataLayout, Function, Inst, Module, RETURNS_TWICE, Type, Value};
use std::collections::{HashMap, HashSet};

/// How a function of the module takes a call.
#[derive(PartialEq)]
struct Shape {
    conv: Conv,
    sret: bool,
    params: Vec<Type>,
    ret: Option<Type>,
    extra: Vec<Type>,
}

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module, layout: DataLayout) -> bool {
    let through = |f: &Function| {
        let calls = |i: &Inst| matches!(i, Inst::CallInd(..) | Inst::CallAs(_, Callee::Value(_), ..));
        f.blocks.iter().flat_map(|b| &b.insts).any(|&v| calls(f.inst(v)))
    };
    if !m.functions.iter().any(through) {
        return false;
    }
    let shapes: HashMap<String, Shape> = m
        .functions
        .iter()
        .map(|f| {
            let (params, extra) = (f.params.clone(), f.extra_rets.clone());
            (f.name.clone(), Shape { conv: f.conv, sret: f.sret, params, ret: f.ret, extra })
        })
        .collect();
    // What has another definition, or is no function.
    let others: HashSet<String> =
        m.data.iter().map(|d| d.name.clone()).chain(m.aliases.iter().map(|a| a.name.clone())).collect();
    let mut changed = false;
    for f in m.functions.iter_mut().filter(|f| !crate::left_alone(f)) {
        for b in 0..f.blocks.len() {
            for i in 0..f.blocks[b].insts.len() {
                let v = f.blocks[b].insts[i];
                let (address, conv, args, sret) = match f.inst(v) {
                    Inst::CallInd(p, args, sret) => (*p, Conv::C, args, *sret),
                    Inst::CallAs(conv, Callee::Value(p), args, sret) => (*p, *conv, args, *sret),
                    _ => continue,
                };
                let Some(name) = named(f, address) else { continue };
                if RETURNS_TWICE.contains(&name) || others.contains(name) {
                    continue;
                }
                let own = || {
                    let results = f.blocks[b].insts[i + 1..].iter().map_while(|&r| match f.inst(r) {
                        Inst::Result(c, _) if *c == v => f.ty(r),
                        _ => None,
                    });
                    let params = args.iter().map(|&a| f.value_type(a)).collect();
                    Shape { conv, sret, params, ret: f.ty(v), extra: results.collect() }
                };
                let takes = match shapes.get(name) {
                    // (A result that nothing reads may not be there.)
                    Some(s) => {
                        let mut own = own();
                        if own.extra.is_empty() {
                            own.extra = s.extra.clone();
                        }
                        *s == own
                    }
                    None => !layout.typed_calls,
                };
                if !takes {
                    continue;
                }
                let (name, args) = (name.to_string(), args.clone());
                *f.inst_mut(v) = match conv {
                    Conv::C => Inst::Call(name, args, sret),
                    conv => Inst::CallAs(conv, Callee::Symbol(name), args, sret),
                };
                changed = true;
            }
        }
    }
    changed
}

/// The symbol an address is of.
fn named(f: &Function, mut v: Value) -> Option<&str> {
    for _ in 0..8 {
        match f.inst(v) {
            Inst::Addr(name) => return Some(name),
            Inst::Copy(x) => v = *x,
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{parse, verify};

    const TEXT: &str = "
        data mut @d align 8 = \"\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\"
        fn @f(i32) -> i32 { b0: v0:i32 = param 0 ret v0 }
        fn @g(i32) -> i32 {
        b0:
          v0:i32 = param 0
          v1:ptr = addr @f
          v2:i32 = call_ind v1(v0)
          v3:i64 = call_ind v1(v0)
          v4:ptr = addr @outside
          v5:i32 = call_ind v4(v2)
          v6:ptr = addr @d
          v7:i32 = call_ind v6(v5)
          v8:ptr = addr @setjmp
          v9:i32 = call_ind v8(v4)
          ret v9
        }";

    fn calls(layout: DataLayout) -> Vec<String> {
        let mut m = parse::module(TEXT).unwrap();
        assert!(run(&mut m, layout));
        assert!(!run(&mut m, layout));
        verify::module(&m).unwrap();
        let g = m.function("g").unwrap();
        let named = |&v: &Value| if let Inst::Call(name, ..) = g.inst(v) { Some(name.clone()) } else { None };
        g.blocks[0].insts.iter().filter_map(named).collect()
    }

    /// Not one of another type, nor data, nor a function that returns twice.
    #[test]
    fn as_the_function_takes_its_arguments() {
        assert_eq!(calls(DataLayout::LP64), ["f", "outside"]);
        assert_eq!(calls(DataLayout::ILP32.with_typed_calls(true)), ["f"]);
    }
}
