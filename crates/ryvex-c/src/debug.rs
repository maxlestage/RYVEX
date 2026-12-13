//! What a debugger needs of a unit besides its code (`cc -g`): the line of
//! the source each instruction of the IR comes from, and the variables of
//! each function, with their C types and the slots of the frame that hold
//! them. The code of a function is attributed to the lines of the file it
//! is defined in (its statements, and the macros they use); its parameters
//! are received on the line of its name.

use crate::types::{Type, Types};
use ryvex_ir::{Inst, Linkage, Value};
use std::path::PathBuf;

/// The debugging information of a unit.
#[derive(Clone, Debug)]
pub struct UnitDebug {
    /// The files the preprocessor read, by the index the functions and the
    /// variables give: the name diagnostics show, and the path it was read
    /// from (none for the standard input and the headers of RYVEX).
    pub files: Vec<(String, Option<PathBuf>)>,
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
    pub external: bool,
    /// The lines of its code as lowered (before the optimizer).
    pub lines: crate::codegen::Lines,
    /// The calls of its code as lowered, in the order of its blocks: the
    /// function called (none through a pointer) and the line.
    pub calls: Vec<(Option<String>, u32)>,
    /// Its parameters, in order, then its other variables.
    pub vars: Vec<VarDebug>,
}

/// A variable of a function.
#[derive(Clone, Debug)]
pub struct VarDebug {
    pub name: String,
    pub ty: Type,
    pub line: u32,
    pub param: bool,
    /// Where it is: the value of its slot, of its symbol, or nowhere known.
    pub place: Place,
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
        let (name, n) = rest.rsplit_once('.')?;
        n.parse::<u32>().ok().map(|_| name.to_string())
    };
    for (def, lines) in unit.functions.iter().zip(lines) {
        let calls = module.function(&def.name).map(|f| calls(f, &lines)).unwrap_or_default();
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
            vars.push(VarDebug {
                name: l.name.to_string(),
                ty: l.ty.clone(),
                line: l.loc.line,
                param,
                place: slots.get(i as usize).copied().flatten().map_or(Place::Unknown, Place::Slot),
            });
        }
        for g in &unit.globals {
            if let Some(name) = static_local(g, &def.name) {
                let line = g.loc.line;
                vars.push(VarDebug {
                    name,
                    ty: g.ty.clone(),
                    line,
                    param: false,
                    place: Place::Symbol(g.name.to_string()),
                });
            }
        }
        functions.push(FunctionDebug {
            name: def.name.to_string(),
            file: def.loc.file,
            line: def.loc.line,
            ret: def.ty.ret.clone(),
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
            file: g.loc.file,
            line: g.loc.line,
            external: g.linkage == Linkage::Export,
        })
        .collect();
    UnitDebug { files, types: unit.types.clone(), functions, globals }
}

/// The calls of a function as lowered, with their lines.
fn calls(f: &ryvex_ir::Function, lines: &crate::codegen::Lines) -> Vec<(Option<String>, u32)> {
    let mut out = vec![];
    for b in &f.blocks {
        for &v in &b.insts {
            let callee = match f.inst(v) {
                Inst::Call(name, ..) => Some(name.to_string()),
                Inst::CallInd(..) => None,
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
        // A macro: on the line of its use.
        let helper = info.functions.iter().find(|f| f.name == "helper").unwrap();
        assert!(!helper.external && helper.lines.insts.iter().all(|&l| l == 0 || l == 3 || l == 5));
        // The variables of the unit.
        assert_eq!(info.globals.iter().map(|g| (g.name.as_str(), g.line)).collect::<Vec<_>>(), [("total", 2)]);
    }
}
