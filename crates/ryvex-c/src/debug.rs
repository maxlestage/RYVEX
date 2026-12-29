//! What a debugger needs of a unit besides its code (`cc -g`): the line of
//! the source each instruction of the IR comes from, and the variables of
//! each function, with their C types and the slots of the frame that hold
//! them. The code of a function is attributed to the lines of the file it
//! is defined in (its statements, and the macros they use); its parameters
//! are received on the line of its name.

use crate::types::{Qualifiers, Type, Types};
use ryvex_ir::{CastOp, Inst, Linkage, Value};
use std::path::PathBuf;

/// The debugging information of a unit.
#[derive(Clone, Debug)]
pub struct UnitDebug {
    /// The files the preprocessor read, by the index the functions and the
    /// variables give: the name diagnostics show, and the path it was read
    /// from (none for the standard input and the headers of RYVEX).
    pub files: Vec<(String, Option<PathBuf>)>,
    /// What `#line` says of the lines the rest gives.
    pub lines: crate::diag::Lines,
    /// The structures and unions the types name.
    pub types: Types,
    /// The functions defined, in the order of the unit.
    pub functions: Vec<FunctionDebug>,
    /// The variables with static storage defined in the unit, but those of
    /// functions (in [`FunctionDebug::vars`]).
    pub globals: Vec<GlobalDebug>,
}

/// A function defined in the unit.
#[derive(Clone, Debug)]
pub struct FunctionDebug {
    /// Its symbol, that of the function of the module.
    pub name: String,
    pub file: u32,
    pub line: u32,
    pub ret: Type,
    /// The qualifiers of what it returns.
    pub ret_quals: Qualifiers,
    pub external: bool,
    /// The lines of its code as lowered (before the optimizer).
    pub lines: crate::codegen::Lines,
    /// The calls of its code as lowered, in the order of its blocks: the
    /// function called (none through a pointer) and the line.
    pub calls: Vec<(Option<String>, u32)>,
    /// Its parameters, in order, then its other variables.
    pub vars: Vec<VarDebug>,
}

impl FunctionDebug {
    /// The name the source gives it: that of its symbol, but for the local
    /// copy of an inline definition, and the function that the entry of one
    /// that the processor calls calls.
    pub fn source_name(&self) -> &str {
        let name = self.name.strip_suffix(ryvex_asm::interrupt::SUFFIX).unwrap_or(&self.name);
        name.strip_suffix(".inline").unwrap_or(name)
    }
}

/// A variable of a function.
#[derive(Clone, Debug)]
pub struct VarDebug {
    pub name: String,
    pub ty: Type,
    pub quals: Qualifiers,
    pub line: u32,
    pub param: bool,
    /// Where it is: the value of its slot, of its symbol, or nowhere known.
    pub place: Place,
    /// For a parameter of a scalar type stored as received in its slot,
    /// never assigned again and whose address is not taken: the index of
    /// the parameter of the IR function (`param K`) whose value it keeps
    /// over the whole function. The optimizer keeps that instruction, so a
    /// debugger finds the variable where the backend put that value, after
    /// the optimizer too.
    pub steady: Option<u32>,
    /// The number of the variable in the marks for a debugger of the code
    /// ([`ryvex_ir::Inst::Debug`]): the index of its local; none for a
    /// variable with static storage.
    pub local: Option<u32>,
    /// The scope it is declared in ([`crate::codegen::Lines::parents`]).
    pub scope: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// The `slot` instruction of the IR whose memory holds it.
    Slot(Value),
    /// A variable with static storage, by its symbol.
    Symbol(String),
    /// Not known (a parameter received by the address of the caller's copy).
    Unknown,
}

/// A variable with static storage.
#[derive(Clone, Debug)]
pub struct GlobalDebug {
    /// Its symbol, that of the data object of the module.
    pub name: String,
    pub ty: Type,
    pub quals: Qualifiers,
    pub file: u32,
    pub line: u32,
    pub external: bool,
}

/// The debugging information of a unit lowered to `module`, with the lines
/// [`crate::codegen::generate_with_lines`] gave for each of its functions.
pub(crate) fn of_unit(
    unit: &crate::ast::Unit,
    map: &crate::diag::SourceMap,
    module: &ryvex_ir::Module,
    lines: Vec<crate::codegen::Lines>,
) -> UnitDebug {
    let files = map.files.iter().map(|f| (f.name.clone(), f.path.clone())).collect();
    let mut functions = vec![];
    // The variables `static` in a function: `f.name.N`.
    let static_local = |g: &crate::ast::GlobalVar, f: &str| -> Option<String> {
        let rest = g.name.strip_prefix(f)?.strip_prefix('.')?;
        // Of an inline definition, which had the symbol of its copy.
        let rest = rest.strip_prefix("inline.").filter(|r| r.contains('.')).unwrap_or(rest);
        let (name, n) = rest.rsplit_once('.')?;
        n.parse::<u32>().ok().map(|_| name.to_string())
    };
    for (def, lines) in unit.functions.iter().zip(lines) {
        let code = module.function(&def.name);
        let calls = code.map(|f| calls(f, &lines)).unwrap_or_default();
        let mut vars = vec![];
        let slots = lines.slots.clone();
        let ordered = def
            .params
            .iter()
            .map(|&i| (i, true))
            .chain((0..def.locals.len() as u32).filter(|i| !def.params.contains(i)).map(|i| (i, false)));
        for (i, param) in ordered {
            let l = &def.locals[i as usize];
            if l.name.is_empty() || l.name.starts_with('.') {
                continue;
            }
            let place = slots.get(i as usize).copied().flatten().map_or(Place::Unknown, Place::Slot);
            let steady = match (&place, code) {
                (Place::Slot(s), Some(f)) if param && l.ty.is_scalar() => steady(f, *s, unit.types.size(&l.ty)),
                _ => None,
            };
            vars.push(VarDebug {
                name: l.name.to_string(),
                // An array of variable length: its slot holds its address.
                ty: match &l.ty {
                    Type::Vla(e, _) => Type::Ptr(e.clone()),
                    t => t.clone(),
                },
                quals: if l.ty.is_vla() { l.quals.above() } else { l.quals },
                line: l.loc.line,
                param,
                place,
                steady,
                local: Some(i),
                scope: lines.local_scopes.get(i as usize).copied().unwrap_or(0),
            });
        }
        for g in &unit.globals {
            let symbol = def.name.strip_suffix(ryvex_asm::interrupt::SUFFIX).unwrap_or(&def.name);
            if let Some(name) = static_local(g, symbol) {
                let line = g.loc.line;
                vars.push(VarDebug {
                    name,
                    ty: g.ty.clone(),
                    quals: g.quals,
                    line,
                    param: false,
                    place: Place::Symbol(g.name.to_string()),
                    steady: None,
                    local: None,
                    scope: 0,
                });
            }
        }
        functions.push(FunctionDebug {
            name: def.name.to_string(),
            file: def.loc.file,
            line: def.loc.line,
            ret: def.ty.ret.clone(),
            ret_quals: def.ret_quals,
            external: def.linkage == Linkage::Export,
            lines,
            calls,
            vars,
        });
    }
    let globals = unit
        .globals
        .iter()
        .filter(|g| !g.name.contains('.') && module.data.iter().any(|d| *d.name == *g.name))
        .map(|g| GlobalDebug {
            name: g.name.to_string(),
            ty: g.ty.clone(),
            quals: g.quals,
            file: g.loc.file,
            line: g.loc.line,
            external: g.linkage == Linkage::Export,
        })
        .collect();
    UnitDebug { files, lines: map.lines.clone(), types: unit.types.clone(), functions, globals }
}

/// The parameter of `f` whose value the variable in `slot`, of `size`
/// bytes, keeps over the whole function: the slot is written once, at its
/// start, with that parameter as received (or its low bytes), and is
/// otherwise only read.
fn steady(f: &ryvex_ir::Function, slot: Value, size: u64) -> Option<u32> {
    let mut param = None;
    for b in &f.blocks {
        if b.term.arg() == Some(slot) {
            return None;
        }
        for &v in &b.insts {
            match f.inst(v) {
                Inst::Load(at, _) if *at == slot => {}
                Inst::Store(x, at, offset) if *at == slot && *x != slot => {
                    // As received, or the low bytes of the register (an
                    // `int` passed in 64 bits), or its bits as a pointer.
                    let received = match f.inst(*x) {
                        Inst::Cast(CastOp::Trunc | CastOp::Bitcast, p) if !f.value_type(*p).is_float() => *p,
                        _ => *x,
                    };
                    let Inst::Param(k) = f.inst(received) else { return None };
                    if *offset != 0 || param.is_some() || f.value_type(*x).bytes() as u64 != size {
                        return None;
                    }
                    param = Some(*k);
                }
                inst => {
                    let mut read = false;
                    inst.for_each_arg(|a| read |= a == slot);
                    if read {
                        return None;
                    }
                }
            }
        }
    }
    param
}

/// The calls of a function as lowered, with their lines.
fn calls(f: &ryvex_ir::Function, lines: &crate::codegen::Lines) -> Vec<(Option<String>, u32)> {
    let mut out = vec![];
    for b in &f.blocks {
        for &v in &b.insts {
            let callee = match f.inst(v) {
                Inst::Call(name, ..) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(name), ..) => Some(name.to_string()),
                Inst::CallInd(..) | Inst::CallAs(..) => None,
                _ => continue,
            };
            if let Some(&line) = lines.insts.get(v.index()).filter(|&&l| l > 0) {
                out.push((callee, line));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Options, lower_debug, preprocess_unit_str};

    #[test]
    fn lines_and_variables() {
        let src = "#define TWICE(x) ((x) + (x))\n\
                   int total;\n\
                   static int helper(int v)\n{\n    return TWICE(v);\n}\n\
                   int f(int a, double b)\n{\n    static int calls;\n    int s = 0;\n    \
                   for (int i = 0; i < a; i++)\n        s += helper(i);\n    \
                   calls++;\n    return s + (int)b + calls;\n}\n";
        let (c, info) = lower_debug(preprocess_unit_str("t.c", src, &Options::default()).unwrap()).unwrap();
        assert_eq!(info.files[0].0, "t.c");
        let f = info.functions.iter().find(|f| f.name == "f").unwrap();
        assert_eq!((f.file, f.line, f.external), (0, 7, true));
        let vars: Vec<(&str, u32, bool)> = f.vars.iter().map(|v| (v.name.as_str(), v.line, v.param)).collect();
        assert_eq!(vars, [("a", 7, true), ("b", 7, true), ("s", 10, false), ("i", 11, false), ("calls", 9, false)]);
        assert!(matches!(f.vars[0].place, Place::Slot(_)) && matches!(f.vars[2].place, Place::Slot(_)));
        assert!(matches!(&f.vars[4].place, Place::Symbol(s) if s.starts_with("f.calls.")));
        // a and b keep the values of the parameters 0 and 1 of the IR.
        let steady: Vec<Option<u32>> = f.vars.iter().map(|v| v.steady).collect();
        assert_eq!(steady, [Some(0), Some(1), None, None, None]);
        // The call of helper, on its line; the code, on the lines of f.
        assert_eq!(f.calls, [(Some("helper".to_string()), 12)]);
        let code = c.module.function("f").unwrap();
        let mut seen: Vec<u32> = f.lines.insts.iter().copied().filter(|&l| l > 0).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.first(), Some(&7));
        for line in [10, 11, 12, 13, 14] {
            assert!(seen.contains(&line), "{line}: {seen:?}");
        }
        assert_eq!(f.lines.terms.len(), code.blocks.len());
        // A macro: on the line of its use. What is after the last statement is
        // on the line of the brace.
        let helper = info.functions.iter().find(|f| f.name == "helper").unwrap();
        assert!(!helper.external && helper.lines.insts.iter().all(|&l| matches!(l, 0 | 3 | 5 | 6)));
        // The variables of the unit.
        assert_eq!(info.globals.iter().map(|g| (g.name.as_str(), g.line)).collect::<Vec<_>>(), [("total", 2)]);
    }

    /// A parameter assigned, or whose address is taken, does not keep the
    /// value it was received with.
    #[test]
    fn parameters_that_keep_their_value() {
        let src = "void g(int *p);
                   int f(int a, int b, int c, char d)
{
    b++;
    g(&c);
    return a + b + c + d;
}
";
        let (_, info) = lower_debug(preprocess_unit_str("t.c", src, &Options::default()).unwrap()).unwrap();
        let f = info.functions.iter().find(|f| f.name == "f").unwrap();
        let steady: Vec<(&str, Option<u32>)> = f.vars.iter().map(|v| (v.name.as_str(), v.steady)).collect();
        // d, a char, is the low byte of its register.
        assert_eq!(steady, [("a", Some(0)), ("b", None), ("c", None), ("d", Some(3))]);
    }

    /// The names of types stay with the declarations written with them:
    /// the name, where it stands in the type (pointers to it), and the
    /// qualifiers written with it; a name of a name keeps its own.
    #[test]
    fn names_of_types() {
        let src = "typedef char *cstr;
typedef const int cint;
typedef unsigned long size;
typedef size count;
int f(const cstr *names, cint k)
{
    count n = k;
    volatile size s = 1;
    cstr *p = (cstr *)names;
    return (int)(n + s) + (p != 0);
}
";
        let (_, info) = lower_debug(preprocess_unit_str("t.c", src, &Options::default()).unwrap()).unwrap();
        let typedefs: Vec<(&str, u32)> = info.types.typedefs.iter().map(|t| (&*t.name, t.line)).collect();
        assert_eq!(typedefs, [("cstr", 1), ("cint", 2), ("size", 3), ("count", 4)]);
        // count is size, by its name.
        let count = &info.types.typedefs[3];
        assert_eq!(count.quals.name, Some(crate::types::TypeName { id: 2, quals: 0 }));
        assert_eq!(info.types.typedefs[1].quals.constant, 1);
        let f = info.functions.iter().find(|f| f.name == "f").unwrap();
        // Each variable: the name of its type and the qualifiers written
        // with it, and the levels of its type around it.
        type Named<'a> = (&'a str, Option<(&'a str, u8)>, u32);
        let named: Vec<Named> = f
            .vars
            .iter()
            .map(|v| {
                let name = v.quals.name.map(|n| (&*info.types.typedefs[n.id as usize].name, n.quals));
                (v.name.as_str(), name, v.ty.depth())
            })
            .collect();
        assert_eq!(
            named,
            [
                ("names", Some(("cstr", 1)), 2),
                ("k", Some(("cint", 0)), 0),
                ("n", Some(("count", 0)), 0),
                ("s", Some(("size", 2)), 0),
                ("p", Some(("cstr", 0)), 2),
            ]
        );
    }
}
