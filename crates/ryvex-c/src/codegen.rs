//! The lowering of the typed tree to the IR.
//!
//! Every local variable lives in a slot of the entry block, read and written
//! with loads and stores of its type: `mem2reg` turns the scalars into SSA
//! values. Temporaries of `?:`, `&&` and `||` are slots too. Integers keep
//! their width in values (`char` is an `i8`), pointers are `ptr`, and
//! arithmetic on pointers goes through `i64`. Structures are handled by
//! address and copied with loads and stores, or `memcpy` when large.
//!
//! An `__int128` is two `i64` values, its low and high words
//! ([`ryvex_codegen::int128`]): in memory the low one first, but on the
//! big-endian targets. Its divisions and its conversions from and to
//! floats call functions the module gets ([`Helper`], named
//! `int128.udivmod`...), so that no library of a compiler is needed. A
//! `_BitInt` of more than 64 bits is the same two words, extended again
//! from its bits after each operation.
//!
//! A `long double` of 128 bits (the binary128 of IEEE 754, see
//! [`Types::quad`]) is two `i64` values in the same way. Its sign and its
//! class (`isnan`, `isinf`...) are read in its bits; its arithmetic, its
//! comparisons and its conversions call the functions clang calls for them,
//! which the program is linked with as clang's: those of libgcc
//! (`__addtf3`, `__lttf2`, `__extenddftf2`, `__fixtfdi`, `__floattitf`...),
//! and on SPARC64 the `_Qp_` functions of the C library. libgcc has none
//! on s390x, whose processor computes with the type: there they are calls
//! of the functions the backend adds to the module
//! ([`ryvex_codegen::s390x_quad`]), but the conversions with `__int128`
//! (libgcc's `__fixtfti`...). Its constants are converted exactly
//! ([`crate::quad`]).
//!
//! The 80-bit `long double` of x87 (x86-64 and i686 Linux, [`Types::x87`])
//! is two values too: the significand and the sign with the exponent. Its
//! arithmetic, comparisons and conversions are calls of the functions of
//! x87 code the backend adds to the module ([`ryvex_codegen::x87`]), which
//! take the addresses of their operands; the conversions from and to
//! `__int128` those of libgcc (`__floattixf`, `__fixxfti`...), as clang
//! calls them. Its result is in st0: see [`abi::Class::X87`].
//!
//! A vector of GCC and clang (`__attribute__((vector_size(n)))`) is
//! handled by address, as a structure is: each operation reads its
//! operands and writes its result in a slot of the frame
//! ([`FnGen::expr_vector`]). Those of 16 bytes, and on x86-64 and AArch64
//! those of 8 bytes, are vectors of the IR ([`FnGen::ir_vector`]), read,
//! computed and written whole; one of 8 bytes is the low half of a vector
//! of the IR whose high half holds the same lanes, read and written as the
//! `f64` of its bits, the low half of a register of SSE or a `d` register
//! of NEON ([`FnGen::short_vector`]). The operations the IR does not have
//! (divisions, shifts by a vector), and every operation of the other
//! vectors, read the elements one by one; elements narrower than `int` are
//! computed in `int` and truncated, which wraps as the operation of their
//! width does.
//!
//! An access of a `volatile` object is a call of a small function of the
//! module that does it and is never inlined ([`Access`]): the optimizer
//! knows nothing of what a call reads and writes, so it neither removes one,
//! nor merges two, nor keeps the object anywhere but in memory.
//!
//! An atomic operation ([`ExprKind::Atomic`]) is a call of the functions the
//! backend adds to the object ([`ryvex_codegen::threads`]), which the
//! optimizer knows nothing of either: `__ryvex_atomic_add_4` and the like,
//! and a loop of compare-and-exchange for the operations they do not have
//! ([`FnGen::atomic`]). Those on `_Complex` numbers are in the module
//! `atomic`, some by the functions of libatomic.
//!
//! In a function where `#pragma STDC FENV_ACCESS` is `ON`, which the
//! optimizer leaves as it is ([`Function::strict_float`]), the result of
//! each floating operation is stored where it is computed
//! ([`FnGen::pin`]), so that a backend does it there, once, whether the
//! program reads the result or not.

pub(crate) mod asm;
mod atomic;
mod complex;
mod half;
mod neon;
mod sanitize;
mod simd;

use crate::FpContract;
use crate::abi::{self, Class, Conv, Pass, Slot};
use crate::ast::{self, *};
use crate::consteval::{self, Const, str_symbol};
use crate::diag::{Error, Loc, Result};
use crate::sanitize::Checks;
use crate::types::{BitUnit, FuncType, IntKind, Type, Types, promote};
use ryvex_codegen::cpu;
use ryvex_codegen::int128::{self, Emit, Helper, Pair};
use ryvex_codegen::s390x_quad::Op as S390xQuad;
use ryvex_codegen::stack_protector::Holds;
use ryvex_codegen::x87::Op as X87;
use ryvex_codegen::{Arch, Os, Target, android, tls};
use ryvex_ir::{
    Alias, BinOp as IrBin, Block, CastOp, Data, FCond, FmaOp, Function, ICond, Ifunc, Inline, Inst, Linkage, Module,
    Reloc, Scalar, SysOp, Term, Type as T, TypeTag, UnOp as IrUn, Used, Value, Wrap,
};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

fn err<X>(loc: Loc, msg: impl Into<String>) -> Result<X> {
    Err(Error::new(loc, msg))
}

/// Lowers a translation unit, for Linux on `arch`.
pub fn generate(unit: &Unit, arch: Arch) -> Result<Module> {
    let conv = Conv::of(Target::new(arch, Os::Linux)).expect("an architecture of the front-end");
    Ok(generate_for(unit, conv)?.0)
}

/// Lowers a translation unit with a calling convention. Also gives the
/// functions with variable arguments of other modules that are called by
/// name, with the number of values each call passes for the named
/// parameters (see [`crate::Compiled::variadic`]).
pub fn generate_for(unit: &Unit, conv: Conv) -> Result<(Module, Vec<(String, usize)>)> {
    generate_with_lines(unit, conv).map(|(m, v, ..)| (m, v))
}

/// The lines of the source of the code of a function as lowered: of each
/// instruction, by the index of its value, and of the terminator of each
/// block; 0 where none is known (the slots of the frame, the code no
/// statement made).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lines {
    pub insts: Vec<u32>,
    pub terms: Vec<u32>,
    /// The slot of the frame of each local of the definition (none for a
    /// parameter received by the address of the caller's copy).
    pub slots: Vec<Option<Value>>,
    /// The scope of the code of each instruction, by the index of its
    /// value, and of the terminator of each block: 0 is the body of the
    /// function, the others its compound statements and its `for`
    /// statements, which may declare variables.
    pub inst_scopes: Vec<u32>,
    pub term_scopes: Vec<u32>,
    /// The scope each scope is in (0 for 0 itself).
    pub parents: Vec<u32>,
    /// The scope each local is declared in.
    pub local_scopes: Vec<u32>,
    /// What the frame of the function keeps that the stack protector
    /// protects ([`frame_holds`]).
    pub holds: Holds,
    /// Whether all the code of the function is under `-ffp-contract=fast`
    /// ([`whole_fast`]): once optimized, its products may be contracted
    /// with the sums of other statements ([`crate::contract`]).
    pub fast_contract: bool,
}

/// What a local of type `ty` keeps in the frame that the stack protector
/// protects, as LLVM sees the type clang gives it: an array of `char` (an
/// array of `i8`) of 8 bytes or more, in a structure or a union too, or an
/// array of variable length, at every level; any other array only with
/// `-fstack-protector-strong`.
pub fn frame_holds(types: &Types, ty: &Type) -> Holds {
    match ty {
        Type::Array(elem, _) => {
            let bytes = matches!(**elem, Type::Int(crate::types::IntKind::Bool | crate::types::IntKind::Char, _, _));
            if bytes && types.size(ty) >= 8 { Holds::Buffers } else { Holds::Arrays }
        }
        Type::Vla(..) => Holds::Buffers,
        Type::Record(id) => {
            types.record(*id).fields.iter().map(|f| frame_holds(types, &f.ty)).max().unwrap_or(Holds::Nothing)
        }
        _ => Holds::Nothing,
    }
}

/// Whether an lvalue is (a member of) a local of the frame: taking its
/// address makes the function one `-fstack-protector-strong` protects.
fn in_frame(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Local(_) | ExprKind::CompoundLocal(..) => true,
        ExprKind::Member(x, _) => in_frame(x),
        _ => false,
    }
}

/// What [`generate_with_lines`] writes for a debugger in the code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugMarks(pub bool);

/// What [`generate_with_lines`] gives: the module, the calls of functions
/// with variable arguments, and the lines of each definition.
pub type Generated = (Module, Vec<(String, usize)>, Vec<Lines>, Vec<Rc<FuncDef>>);

/// [`generate_for`], with the [`Lines`] of the function of each definition of
/// the unit, in their order (the first functions of the module).
pub fn generate_with_lines(unit: &Unit, conv: Conv) -> Result<Generated> {
    generate_with_marks(unit, conv, DebugMarks(false))
}

/// [`generate_with_lines`], with marks for a debugger in the code when
/// `marks` says so: where each local is declared, the mark of its slot
/// ([`Inst::Debug`] of [`ryvex_ir::DebugValue::Addr`], numbered as the
/// local), which the optimizer follows to the values the variable holds,
/// and at the end of the scope that declares it, the mark that it is out
/// of scope. They make no code: without them the module is the same, but
/// for the numbers of the values.
pub fn generate_with_marks(unit: &Unit, conv: Conv, marks: DebugMarks) -> Result<Generated> {
    let no_sse = |cpu: cpu::Features| cpu.has(cpu::Features::NO_SSE);
    let _registers = abi::no_sse(no_sse(cpu::current()) && unit.targets.values().all(|&own| no_sse(own)));
    let mut module = Module::default();
    let mut lines = vec![];
    let mut variadic = BTreeMap::new();
    let mut named = BTreeMap::new();
    // Those whose code is the one that runs: another module may replace a
    // weak one, which is called as any function of another module.
    let weak = &unit.types.weak;
    let defined: HashSet<Rc<str>> =
        unit.functions.iter().filter(|f| !f.naked).map(|f| f.name.clone()).filter(|f| !weak.contains(f)).collect();
    let by_address = called_by_address(unit);
    for (i, s) in unit.strings.iter().enumerate() {
        module.data.push(Data {
            name: str_symbol(i as u32).to_string(),
            linkage: Linkage::Local,
            writable: false,
            align: s.elem,
            bytes: s.bytes.clone(),
            zeros: 0,
            section: None,
            relocs: vec![],
        });
    }
    for g in &unit.globals {
        let d = global_data(g, unit)?;
        if unit.emulated_tls && unit.thread_locals.contains(&g.name) {
            if let Some(section) = &d.section {
                return err(
                    g.loc,
                    format!("the thread-local variable '{}' cannot be placed in the section \"{section}\"", g.name),
                );
            }
            module.data.extend(android::emulated_tls(d, types_pointer(unit)));
        } else if unit.elf_tls && unit.thread_locals.contains(&g.name) {
            module.data.push(tls::define(d).or_else(|e| err(g.loc, e))?);
        } else {
            module.data.push(d);
        }
    }
    let mut extra = vec![];
    let mut accesses: Vec<Access> = vec![];
    let mut helpers: Vec<Helper> = vec![];
    // Those of the floats of 16 bits, and whether a function that reads the
    // environment of floats calls one.
    let (mut half_helpers, mut half_strict) = (vec![], false);
    // Whether an `i32` comes to a function with anything above it.
    let mut apart = false;
    // Those that functions that read the environment of floats call: they
    // compute in it too.
    let mut strict: Vec<Helper> = vec![];
    let packs = Packs {
        of: unit
            .functions
            .iter()
            .enumerate()
            .filter(|(_, f)| f.packs.is_some())
            .map(|(i, f)| (f.name.clone(), i))
            .collect(),
        copies: RefCell::new(vec![]),
    };
    let mut at = 0;
    loop {
        let copy;
        let f = match unit.functions.get(at) {
            Some(f) => f,
            None => {
                let next = packs.copies.borrow().get(at - unit.functions.len()).cloned();
                let Some(f) = next else { break };
                copy = f;
                &*copy
            }
        };
        at += 1;
        if f.packs.is_some() && f.pack.is_none() && f.linkage == Linkage::Local {
            // Its copies alone have code.
            lines.push(Lines::default());
            continue;
        }
        // The extensions it may use: where its vectors are passed too.
        let build = cpu::current();
        let _cpu = unit.targets.get(f.origin()).map(|&own| cpu::scoped(own));
        let mut fg = FnGen::new(unit, conv, f, (&defined, &by_address), &packs);
        fg.build = build;
        fg.marks = marks.0;
        fg.run()?;
        extra.append(&mut fg.extra_data);
        variadic.append(&mut fg.variadic);
        for (callee, fixed) in std::mem::take(&mut fg.fixed) {
            *named.entry(callee).or_insert(true) &= fixed;
        }
        for a in fg.accesses {
            if !accesses.contains(&a) {
                accesses.push(a);
            }
        }
        apart |= fg.apart;
        half_strict |= f.strict_float && !fg.half_helpers.is_empty();
        for h in fg.half_helpers {
            if !half_helpers.contains(&h) {
                half_helpers.push(h);
            }
        }
        for h in fg.helpers.iter().flat_map(|h| std::iter::once(h).chain(h.calls())) {
            if !helpers.contains(h) {
                helpers.push(*h);
            }
            if f.strict_float && h.has_floats() {
                strict.push(*h);
            }
        }
        let mut l = std::mem::take(&mut fg.lines);
        l.insts.resize(fg.func.insts.len(), 0);
        l.terms.resize(fg.func.blocks.len(), 0);
        l.inst_scopes.resize(fg.func.insts.len(), 0);
        l.term_scopes.resize(fg.func.blocks.len(), 0);
        l.local_scopes.resize(f.locals.len(), 0);
        for s in &mut l.local_scopes {
            if *s == u32::MAX {
                *s = 0;
            }
        }
        if l.parents.is_empty() {
            l.parents.push(0);
        }
        let f = &fg.func;
        l.slots = fg.locals.iter().map(|&v| matches!(f.inst(v), Inst::Slot { .. }).then_some(v)).collect();
        l.holds = fg.holds;
        l.fast_contract = fg.fast_kept;
        lines.push(l);
        // `-frounding-math` says it of every function: those without floats
        // are optimized as the others.
        fg.func.strict_float &= may_compute_floats(&fg.func);
        fg.func.section = unit.sections.get(fg.def.origin()).map(|s| s.to_string());
        if weak.contains(&fg.def.name) {
            fg.func.linkage = Linkage::Weak;
        }
        module.functions.push(fg.func);
    }
    // Those of the tests are the same in several functions.
    let mut known = HashSet::new();
    extra.retain(|d| known.insert(d.name.clone()));
    module.data.extend(extra);
    module.fixed =
        named.into_iter().filter(|(s, fixed)| *fixed && !defined.contains(s)).map(|(s, _)| s.to_string()).collect();
    symbols(unit, &mut module);
    structors(unit, &mut module);
    let packs = packs.copies.into_inner();
    only_called(unit, &module)?;
    versions(unit, &mut module);
    module.functions.extend(accesses.iter().map(|a| a.function()));
    module.functions.extend(helpers.iter().map(|h| {
        let mut f = h.function(&helper_name(*h), helper_name);
        f.strict_float = strict.contains(h);
        f
    }));
    module.functions.extend(half_helpers.iter().map(|h| h.function(half_strict)));
    if !unit.targets.is_empty() {
        // Those of every function said, so that the optimizer can compare
        // them where it inlines one in another.
        for f in &mut module.functions {
            let copied = packs.iter().find(|p| *p.name == *f.name).map_or(f.name.as_str(), |p| p.origin());
            f.cpu = Some(unit.targets.get(copied).copied().unwrap_or_else(cpu::current).names());
        }
    }
    if apart {
        // Nor does a function that ends with a call extend what that gives.
        for f in &mut module.functions {
            f.siblings = ryvex_ir::Siblings::Never;
        }
    }
    if apart && cpu::current().has(cpu::Features::EXTENDED_WORDS) {
        // All of them, so that one may still be inlined in another.
        for f in &mut module.functions {
            let own = f.cpu.as_deref().and_then(cpu::Features::parse_names).unwrap_or_else(cpu::current);
            f.cpu = Some(own.words_as_they_come().names());
        }
    }
    Ok((module, variadic.into_iter().collect(), lines, packs))
}

/// Whether a type is a `_BitInt` that travels as an `i32`: the convention
/// says nothing of the bits above it.
fn bit_word(t: &Type) -> bool {
    match t {
        Type::Atomic(t) => bit_word(t),
        Type::Int(IntKind::BitInt(n), ..) => (17..=32).contains(n),
        _ => false,
    }
}

/// Whether something of the function may be an operation on floats: a value
/// that is one or a vector, a comparison, inline assembly, or a function of
/// a library of the compiler (`__addtf3`, `_Qp_add`, those of
/// [`ryvex_codegen::x87`] and [`ryvex_codegen::half`]).
fn may_compute_floats(f: &Function) -> bool {
    let float = |t: &T| !t.is_int();
    f.params.iter().chain(&f.ret).chain(&f.extra_rets).any(float)
        || f.insts.iter().any(|d| {
            d.ty.as_ref().is_some_and(float)
                || match &d.inst {
                    Inst::Fcmp(..) | Inst::Asm(_) => true,
                    Inst::Call(name, ..) => name.starts_with('_'),
                    _ => false,
                }
        })
}

/// Refuses a function that uses its variable arguments as a whole
/// ([`FuncDef::packs`]) and is reached otherwise than by calls of its name:
/// it has no code for that. (GCC refuses one whose call it does not inline.)
fn only_called(unit: &Unit, module: &Module) -> Result<()> {
    let apart: Vec<&FuncDef> = unit.functions.iter().filter(|f| f.packs.is_some()).collect();
    if apart.is_empty() {
        return Ok(());
    }
    let of_code = module.functions.iter().flat_map(|f| f.insts.iter()).filter_map(|i| match &i.inst {
        Inst::Addr(s) | Inst::Call(s, ..) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(s), ..) => Some(s.as_str()),
        _ => None,
    });
    let of_data = module.data.iter().flat_map(|d| d.relocs.iter()).map(|r| r.symbol.as_str());
    let of_aliases = module.aliases.iter().map(|a| a.target.as_str());
    let used: HashSet<&str> = of_code.chain(of_data).chain(of_aliases).collect();
    match apart.iter().find(|f| used.contains(&*f.name)) {
        Some(f) => err(
            f.packs.expect("filtered"),
            format!(
                "'{}' uses its variable arguments as a whole: it can only be called, by its name",
                f.name.strip_suffix(".inline").unwrap_or(&f.name)
            ),
        ),
        None => Ok(()),
    }
}

/// What the unit says of its symbols besides their definitions: the other
/// names, the symbols that may be absent and those that are kept.
fn symbols(unit: &Unit, module: &mut Module) {
    let linkage = |a: &AliasDef| match a.local {
        true => Linkage::Local,
        false if unit.types.weak.contains(&a.name) => Linkage::Weak,
        false => Linkage::Export,
    };
    module.aliases.extend(unit.aliases.iter().map(|a| Alias {
        name: a.name.to_string(),
        linkage: linkage(a),
        target: a.target.to_string(),
        offset: 0,
    }));
    module.ifuncs.extend(unit.ifuncs.iter().map(|a| Ifunc {
        name: a.name.to_string(),
        linkage: linkage(a),
        resolver: a.target.to_string(),
    }));
    let ifuncs = module.ifuncs.iter().map(|i| i.name.as_str());
    let defined: HashSet<&str> = module.definitions().map(|(name, _)| name).chain(ifuncs).collect();
    let weak = unit.types.weak.iter().map(|s| s.to_string());
    // A thread-local variable that is emulated has another name, and that
    // of its bytes is reached from it.
    let absent = |s: &str| !defined.contains(s) && !unit.thread_locals.contains(s);
    let mut weak_refs: Vec<String> = weak.filter(|s| absent(s)).collect();
    let control = |s: &str| android::emutls_control(s);
    let names = unit.used.iter().map(|(s, &retain)| match unit.emulated_tls && unit.thread_locals.contains(s) {
        true => Used { symbol: control(s), retain },
        false => Used { symbol: s.to_string(), retain },
    });
    let mut used: Vec<Used> = names.filter(|u| defined.contains(u.symbol.as_str())).collect();
    for i in &module.ifuncs {
        if !used.iter().any(|u| u.symbol == i.resolver) {
            used.push(Used { symbol: i.resolver.clone(), retain: false });
        }
    }
    weak_refs.sort_unstable();
    used.sort_unstable_by(|a, b| a.symbol.cmp(&b.symbol));
    (module.weak_refs, module.used) = (weak_refs, used);
}

/// Names the symbols of other modules with the versions the unit asks for
/// ([`ast::Unit::versions`]).
fn versions(unit: &Unit, module: &mut Module) {
    if unit.versions.is_empty() {
        return;
    }
    let version = |s: &mut String| {
        if let Some(v) = unit.versions.get(s.as_str()) {
            *s = v.to_string();
        }
    };
    for f in &mut module.functions {
        for d in &mut f.insts {
            if let Inst::Call(s, ..) | Inst::Addr(s) | Inst::CallAs(_, ryvex_ir::Callee::Symbol(s), ..) = &mut d.inst {
                version(s);
            }
        }
    }
    for d in &mut module.data {
        d.relocs.iter_mut().for_each(|r| version(&mut r.symbol));
    }
    module.weak_refs.iter_mut().chain(&mut module.fixed).for_each(version);
}

/// The constructors and destructors of a unit: their addresses, in the
/// sections the C library of the system reads them from, as clang writes
/// them (see [`ast::Structor`]).
fn structors(unit: &Unit, module: &mut Module) {
    let pointer = unit.types.pointer_size();
    let address = |name: String, section: &str, symbol: &str| Data {
        name,
        linkage: Linkage::Local,
        // The loader writes the addresses (on Windows before the program
        // runs, in a section the image keeps read-only).
        writable: unit.os != Os::Windows,
        align: pointer as u32,
        bytes: vec![0; pointer as usize],
        zeros: 0,
        section: Some(section.to_string()),
        relocs: vec![Reloc {
            offset: 0,
            symbol: symbol.to_string(),
            addend: 0,
            form: if pointer == 8 { ryvex_ir::RelocForm::Abs64 } else { ryvex_ir::RelocForm::Abs32 },
        }],
    };
    match unit.os {
        Os::Linux | Os::Freebsd(_) => {
            for (i, init) in unit.inits.iter().enumerate() {
                let section = ryvex_codegen::elf::structor_section(init.fini, init.priority);
                module.data.push(address(format!("__ryvex_init.{i}"), &section, &init.symbol));
            }
        }
        Os::Windows => {
            for (i, init) in unit.inits.iter().enumerate() {
                let section = ryvex_codegen::coff::structor_section(init.fini, init.priority);
                module.data.push(address(format!("{section}.{i}"), &section, &init.symbol));
            }
        }
        Os::Macos => {
            // By priority, the constructors of one in their order, then a
            // function that gives its destructors to `__cxa_atexit` in
            // theirs: the C library calls them in the other order when
            // the program ends, after those of the higher priorities.
            let mut priorities: Vec<u16> = unit.inits.iter().map(|i| i.priority).collect();
            priorities.sort_unstable();
            priorities.dedup();
            let mut n = 0;
            let mut push = |module: &mut Module, symbol: &str| {
                module.data.push(address(format!("__ryvex_init.{n}"), ryvex_codegen::macho::MOD_INIT_FUNC, symbol));
                n += 1;
            };
            for priority in priorities {
                let of = |fini: bool| unit.inits.iter().filter(move |i| i.priority == priority && i.fini == fini);
                for init in of(false) {
                    push(module, &init.symbol);
                }
                if of(true).next().is_none() {
                    continue;
                }
                let name = format!("__ryvex_fini.{priority}");
                let mut f = Function::new(&name, vec![], None);
                f.linkage = Linkage::Local;
                let mut b = ryvex_ir::Builder::new(&mut f);
                for fini in of(true) {
                    let (function, null, image) =
                        (b.addr(fini.symbol.to_string()), b.iconst(T::I64, 0), b.addr("__dso_handle"));
                    let null = b.cast(CastOp::Bitcast, null, T::Ptr);
                    b.call("__cxa_atexit", vec![function, null, image], Some(T::I32));
                }
                b.ret(None);
                module.functions.push(f);
                push(module, &name);
            }
        }
    }
}

/// The `n` bytes of the low end of an integer in the memory of the target.
fn int_bytes(v: u128, n: usize, big: bool) -> Vec<u8> {
    if big { v.to_be_bytes()[16 - n..].to_vec() } else { v.to_le_bytes()[..n].to_vec() }
}

/// The integer that bytes of the memory of the target make.
fn int_of_bytes(bytes: &[u8], big: bool) -> u128 {
    let mut word = [0u8; 16];
    if big {
        word[16 - bytes.len()..].copy_from_slice(bytes);
        u128::from_be_bytes(word)
    } else {
        word[..bytes.len()].copy_from_slice(bytes);
        u128::from_le_bytes(word)
    }
}

/// The functions of the unit a call reaches through their address, though it
/// says their name. A definition with variable arguments takes every register
/// and stack word they may be in ([`abi::variadic_params`]), but a call puts
/// them where the C convention has them when the function may be that of
/// another module (the definition is weak) or has another name here (an
/// alias). So is an alias whose type is not that of its function, or has no
/// prototype.
fn called_by_address(unit: &Unit) -> HashSet<Rc<str>> {
    let types: HashMap<&str, &FuncType> = unit.functions.iter().map(|f| (&*f.name, &*f.ty)).collect();
    let weak = unit.functions.iter().filter(|f| f.ty.variadic && unit.types.weak.contains(&f.name));
    let aliases = unit.aliases.iter().filter(|a| {
        types.get(&*a.target).is_some_and(|of_target| {
            let ty = unit.func_types.get(&a.name);
            of_target.variadic || !of_target.prototyped || ty.is_none_or(|ty| **ty != **of_target)
        })
    });
    weak.map(|f| f.name.clone()).chain(aliases.map(|a| a.name.clone())).collect()
}

/// The bytes of a pointer of the target.
fn types_pointer(unit: &Unit) -> u32 {
    unit.types.pointer_size() as u32
}

/// An initializer with the constant `_Complex` numbers of it as their two
/// parts.
fn constant_parts<'i>(init: &'i Init, types: &Types) -> Cow<'i, Init> {
    if !init.items.iter().any(|item| matches!(&item.kind, InitKind::Copy(e) if e.ty.is_complex())) {
        return Cow::Borrowed(init);
    }
    let mut items = vec![];
    for item in &init.items {
        if let InitKind::Copy(e) = &item.kind
            && let Some(part) = e.ty.complex_part()
            && let Some(parts) = crate::complex::parts(e, types)
        {
            for (i, c) in parts.into_iter().enumerate() {
                let kind = match c {
                    Const::Int(v) => ExprKind::Int(v),
                    Const::Float(f) => ExprKind::Float(f),
                    Const::Quad(q, _) => ExprKind::Quad(q),
                    Const::Addr(..) => unreachable!("a number"),
                };
                let offset = item.offset + i as u64 * types.size(part);
                items.push(InitItem { offset, kind: InitKind::Scalar(Expr::new(kind, part.clone(), e.loc), None) });
            }
            continue;
        }
        items.push(item.clone());
    }
    Cow::Owned(Init { items })
}

/// The bytes and relocations of a variable with static storage.
fn global_data(g: &GlobalVar, unit: &Unit) -> Result<Data> {
    let types = &unit.types;
    let big = types.big_endian;
    let size = types.size(&g.ty);
    let size = g.init.as_ref().map_or(size, |init| init.extent(size, types)) as usize;
    let mut bytes = vec![0u8; size];
    let mut relocs: Vec<Reloc> = vec![];
    if let Some(init) = g.init.as_ref().map(|init| constant_parts(init, types)) {
        for item in &init.items {
            let off = item.offset as usize;
            match &item.kind {
                InitKind::Bytes(b) => {
                    let n = b.len().min(size.saturating_sub(off));
                    bytes[off..off + n].copy_from_slice(&b[..n]);
                }
                InitKind::Scalar(e, bits) => {
                    let Some(c) = consteval::eval(e, types) else {
                        return err(e.loc, "the initializer of an object with static storage is not constant");
                    };
                    let n = bits.map_or(types.size(&e.ty), |unit| unit.bytes.into()) as usize;
                    relocs.retain(|r| (r.offset as usize) < off || r.offset as usize >= off + n);
                    match c {
                        Const::Int(v) => match bits {
                            Some(BitUnit { low: b, width: w, .. }) => {
                                let mask = (1u128 << w) - 1;
                                let held = int_of_bytes(&bytes[off..off + n], big);
                                let unit = (held & !(mask << b)) | ((v & mask) << b);
                                bytes[off..off + n].copy_from_slice(&int_bytes(unit, n, big));
                            }
                            None => bytes[off..off + n].copy_from_slice(&int_bytes(v, n, big)),
                        },
                        // Of x87: its 10 bytes, zeros after them.
                        Const::Quad(q, f) => {
                            let q = crate::quad::memory(q, f);
                            bytes[off..off + n].copy_from_slice(&int_bytes(q, n, big));
                        }
                        Const::Float(f) => {
                            let (v, _) = consteval::float_bits(f, &e.ty);
                            bytes[off..off + n].copy_from_slice(&int_bytes(v, n, big));
                        }
                        Const::Addr(sym, addend) => {
                            if unit.thread_locals.contains(&sym) {
                                return err(
                                    e.loc,
                                    format!("the address of '{sym}', a thread-local variable, is not constant"),
                                );
                            }
                            if unit.dllimports.contains(&sym) {
                                return err(
                                    e.loc,
                                    format!("the address of '{sym}', a variable of a library, is not constant"),
                                );
                            }
                            if n as u64 != types.pointer_size() {
                                return err(e.loc, "an address in an object smaller than a pointer");
                            }
                            bytes[off..off + n].fill(0);
                            // A pointer of 4 bytes on the 32-bit targets.
                            let form = if n == 4 { ryvex_ir::RelocForm::Abs32 } else { ryvex_ir::RelocForm::Abs64 };
                            relocs.push(Reloc { offset: off as u32, symbol: sym.to_string(), addend, form });
                        }
                    }
                }
                InitKind::Copy(e) => {
                    return err(e.loc, "the initializer of an object with static storage is not constant");
                }
            }
        }
    }
    // An array of 16 bytes or more, aligned as the ABI of x86-64 has it,
    // unless the declaration says its alignment with an attribute (clang
    // does the same; the name of a type aligned below its type does not
    // stop it), which may lower it ([`GlobalVar::align`]).
    let named = unit.named_aligns.get(&g.name).copied().unwrap_or_default();
    let mut align = types.named_align(&g.ty, named).max(g.align).max(1);
    let asked = g.align > 1 || g.align == 1 && !named.is_none();
    if g.ty.unqualified().is_array() && size >= 16 && !asked {
        align = align.max(types.large_array_align);
    }
    // A variable without a value, with `-fcommon`: of a section the linker
    // gives room to, as another object may define it with one.
    let weak = unit.types.weak.contains(&g.name);
    let plain = g.init.is_none() && g.linkage == Linkage::Export && !weak && !unit.sections.contains_key(&g.name);
    if unit.common && plain && unit.os.elf() && !unit.thread_locals.contains(&g.name) {
        return Ok(Data {
            name: g.name.to_string(),
            linkage: Linkage::Weak,
            writable: true,
            align: align as u32,
            bytes: vec![],
            zeros: size as u64,
            section: Some(ryvex_codegen::elf::COMMON.into()),
            relocs: vec![],
        });
    }
    // A constant object goes to read-only data, as with GCC and clang, the
    // addresses it holds included: the linker writes them in a program
    // that is not position-independent (on Linux), the loader in
    // `__DATA_CONST` (macOS) and `.rdata` (Windows). But for one that an
    // atomic operation that reads would write.
    let written = unit.atomic_pair && types.holds_atomic_pair(&g.ty);
    let writable = !g.readonly || written;
    // One of zeros takes no room in the file.
    let clear = writable && relocs.is_empty() && bytes.iter().all(|&b| b == 0);
    let (bytes, zeros) = if clear { (vec![], size as u64) } else { (bytes, 0) };
    Ok(Data {
        name: g.name.to_string(),
        linkage: if weak { Linkage::Weak } else { g.linkage },
        writable,
        align: align as u32,
        bytes,
        zeros,
        section: unit.sections.get(&g.name).map(|s| s.to_string()),
        relocs,
    })
}

/// The name of a function of [`Helper`] in a module: one C cannot spell.
fn helper_name(h: Helper) -> String {
    let name = match h {
        Helper::UDivMod => "udivmod",
        Helper::SDivMod => "sdivmod",
        Helper::ToF64 => "to_f64",
        Helper::ToF32 => "to_f32",
        Helper::FromF64 => "from_f64",
    };
    format!("int128.{name}")
}

/// What is done when a scope is left ([`FnGen::scoped`]).
#[derive(Clone, Debug)]
enum Scoped {
    /// That of an array of variable length: the stack pointer before it,
    /// which gives its memory back.
    Array(Value),
    /// That of a variable with the attribute `cleanup`: the call to make,
    /// and the landing block of the calls it is the innermost one around,
    /// once there is one ([`FnGen::landing`]).
    Cleanup(Rc<Expr>, Option<Block>),
}

/// A value computed by an expression.
#[derive(Clone, Copy, Debug)]
enum RV {
    /// A scalar.
    Val(Value),
    /// An `__int128`. One may also be in memory ([`RV::Mem`]): the result
    /// of a call is.
    Wide(Pair),
    /// The address of a structure or union.
    Mem(Value),
    None,
}

/// A place in memory: an address, a constant offset (of the unit of a
/// bit-field, whose place in it is `bits`), whether the object is volatile, the type tag of
/// its loads and stores ([`FnGen::type_tag`]), and the alignment of `base +
/// off` when it is below that of the type of the object (a member of a
/// packed structure, [`FnGen::lv_align`]; 0 otherwise).
#[derive(Clone, Copy, Debug)]
struct LV {
    base: Value,
    off: i64,
    bits: Option<BitUnit>,
    volatile: bool,
    tag: TypeTag,
    align: u64,
}

/// Where an lvalue is in a structure, for its type tag.
#[derive(Clone, Copy, Debug)]
enum Path {
    /// Not a member: a variable, or what a pointer points to.
    Plain,
    /// Bytes `from..to` of the structure `record` (`to` `None`: to the end
    /// of memory); `exact` when they are the lvalue itself, not the array
    /// it is in.
    Member { record: u32, from: u64, to: Option<u64>, exact: bool },
    /// Through a member of a union: anything may read it as another type.
    Union,
}

/// One access of a volatile object: a function of the module, never
/// inlined, that reads a scalar at an address, writes one, or copies bytes.
/// A scalar of a packed structure has the alignment of its address (0: that
/// of its type).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Access {
    Load(T, u32),
    Store(T, u32),
    /// The size is a `size_t`, of the type given.
    Copy(T),
}

impl Access {
    /// The symbol of the function: a name C cannot spell.
    fn symbol(self) -> String {
        let align = |a: u32| if a == 0 { String::new() } else { format!(".align{a}") };
        match self {
            Access::Load(t, a) => format!("volatile.load.{t}{}", align(a)),
            Access::Store(t, a) => format!("volatile.store.{t}{}", align(a)),
            Access::Copy(_) => "volatile.copy".to_string(),
        }
    }

    /// `load(address)`, `store(value, address)` or
    /// `copy(to, from, bytes)`.
    fn function(self) -> Function {
        let (params, ret) = match self {
            Access::Load(t, _) => (vec![T::Ptr], Some(t)),
            Access::Store(t, _) => (vec![t, T::Ptr], None),
            Access::Copy(t) => (vec![T::Ptr, T::Ptr, t], None),
        };
        let mut f = Function::new(self.symbol(), params, ret);
        f.linkage = Linkage::Local;
        f.inline = Inline::Never;
        let entry = f.add_block();
        let mut insts = vec![];
        let args: Vec<Value> =
            f.params.clone().iter().enumerate().map(|(i, &t)| f.add_inst(Inst::Param(i as u32), Some(t))).collect();
        insts.extend(&args);
        let result = match self {
            Access::Load(t, align) => {
                let v = f.add_inst(Inst::Load(args[0], 0), Some(t));
                f.set_align(v, align);
                insts.push(v);
                Some(v)
            }
            Access::Store(_, align) => {
                let s = f.add_inst(Inst::Store(args[0], args[1], 0), None);
                f.set_align(s, align);
                insts.push(s);
                None
            }
            Access::Copy(_) => {
                insts.push(f.add_inst(Inst::Call("memcpy".into(), args, false), Some(T::Ptr)));
                None
            }
        };
        f.blocks[entry.index()].insts = insts;
        f.blocks[entry.index()].term = Term::Ret(result);
        f
    }
}

/// Where a function with variable arguments saved its argument registers.
struct VaSave {
    /// x86-64 and s390x: the register save area (integers then floats);
    /// AArch64: the integer registers.
    gpr: Value,
    /// AArch64: the float registers.
    fpr: Value,
    /// The arguments on the stack ([`Inst::StackArgs`]).
    stack: Value,
    fixed_gpr: usize,
    fixed_fpr: usize,
    fixed_stack: usize,
}

/// The error of a function that uses its variable arguments as a whole and
/// has code of its own.
const NOT_INLINED: &str = "'__builtin_va_arg_pack' is for a function every call of which is inlined: 'static', or 'extern inline' with \
     'gnu_inline'";

/// The functions that use their variable arguments as a whole
/// ([`FuncDef::packs`]), by their place in the unit, and the copies made of
/// them for the calls lowered so far.
struct Packs {
    of: HashMap<Rc<str>, usize>,
    copies: RefCell<Vec<Rc<FuncDef>>>,
}

struct FnGen<'a> {
    unit: &'a Unit,
    types: &'a Types,
    /// The convention of the target; while a call is lowered
    /// ([`FnGen::call_values`]), that of its callee.
    conv: Conv,
    /// The convention of the function.
    own: Conv,
    /// What the type of the callee says of its convention, while a call is
    /// lowered.
    callee: ryvex_ir::Conv,
    def: &'a FuncDef,
    /// The functions of the unit, but for those another module may replace.
    defined: &'a HashSet<Rc<str>>,
    /// Those a call reaches through their address ([`called_by_address`]).
    by_address: &'a HashSet<Rc<str>>,
    packs: &'a Packs,
    func: Function,
    /// The extensions of the processor of the command line (those of the
    /// function are the current ones, [`cpu::current`]).
    build: cpu::Features,
    /// An `i32` it receives has only its 32 bits right, where the convention
    /// extends the others ([`cpu::extended_words`]).
    apart: bool,
    cur: Block,
    locals: Vec<Value>,
    /// The locals declared without a value where the code may pass several
    /// times: the slot, the block, and the instruction before the
    /// declaration ([`FnGen::begin_locals`]).
    begun: Vec<(Value, Block, Option<Value>)>,
    breaks: Vec<Block>,
    conts: Vec<Block>,
    /// The scope of the locals around the statement of each of them.
    scope_of: HashMap<Block, u32>,
    /// The scopes a `goto` to each label is in.
    gotos: HashMap<Rc<str>, BTreeSet<u32>>,
    /// The scopes the current statement is in that something is done for when
    /// they are left, by their end or by a jump, outermost first.
    scoped: Vec<Scoped>,
    /// How many of them an exception has still to leave, where some are left
    /// already ([`FnGen::clean`]); all of them elsewhere.
    unleft: Option<usize>,
    /// How many of these scopes are around the end of each loop and
    /// `switch` around the statement (`break`), and the next turn of each
    /// loop (`continue`).
    break_scoped: Vec<usize>,
    cont_scoped: Vec<usize>,
    switches: Vec<(Vec<Block>, Option<Block>)>,
    labels: HashMap<Rc<str>, Block>,
    /// The switch the `goto *e` of the same scopes share ([`Label::number`]):
    /// its block, and the slot of the number it reads.
    dispatches: Vec<(Vec<Within>, Block, Value)>,
    sret: Option<Value>,
    /// Where the call that a `return` is of writes its structure: where the
    /// function returns its own, which no name of the program reaches.
    result_to: Option<Value>,
    ret_class: Class,
    va: Option<VaSave>,
    /// Where `va_list` is a pointer: the variable arguments the function
    /// received, 8-byte words (4-byte ones on i686, RISC-V 32 and ARMv7),
    /// those of the registers saved right below those of the stack: where
    /// `va_start` points.
    va_words: Option<Value>,
    /// The bytes right below its arguments on the stack where the function
    /// saves those words ([`abi::Words::below`]).
    below: u32,
    /// A function with variable arguments whose `va_list` is not a
    /// pointer: the address of its arguments on the stack
    /// ([`Inst::StackArgs`]).
    in_stack: Option<Value>,
    extra_data: Vec<Data>,
    /// The functions with variable arguments of other modules called by
    /// name, with their number of named values.
    variadic: BTreeMap<String, usize>,
    /// The functions called by their names, and whether every call gives
    /// the parameters of a prototype without variable ones
    /// ([`Module::fixed`]).
    fixed: BTreeMap<Rc<str>, bool>,
    /// The functions for volatile objects the function calls.
    accesses: Vec<Access>,
    /// The addresses of objects aligned below their types ([`FnGen::mem`]),
    /// with their alignment.
    misaligned_bases: HashMap<Value, u64>,
    /// The functions for `__int128` it calls.
    helpers: Vec<Helper>,
    /// The functions of [`ryvex_codegen::half`] it calls.
    half_helpers: Vec<ryvex_codegen::half::Helper>,
    /// The line of the statement being lowered, in the file of the
    /// function (0: none yet).
    line: u32,
    /// The lines of what was lowered.
    lines: Lines,
    /// The scope being lowered ([`Lines::parents`]).
    scope: u32,
    /// Whether the code gets marks for a debugger ([`DebugMarks`]).
    marks: bool,
    /// The place of the call of the source being lowered, once its
    /// arguments are: that of the marks of the calls of the IR it makes.
    call_at: Option<Loc>,
    /// What its frame keeps that the stack protector protects.
    holds: Holds,
    /// The contraction of products where the code being lowered is
    /// (`-ffp-contract=` and the pragmas around it: `Fast` or
    /// `FastHonorPragmas` for code under `fast`).
    contract: FpContract,
    /// Whether all the code of the function is under `fast`
    /// ([`whole_fast`]): its products are left to [`crate::contract`].
    whole_fast: bool,
    /// Where [`FnGen::pin`] stores the results of each type: a slot nothing
    /// reads.
    pins: HashMap<T, Value>,
    /// [`FnGen::whole_fast`], and no pragma met that says otherwise
    /// ([`Lines::fast_contract`]).
    fast_kept: bool,
    /// The tests the function gets ([`crate::sanitize`]).
    sanitize: crate::sanitize::Sanitize,
    /// What the place lowered next is reached for, where a test wants it.
    reach: Option<sanitize::Reach>,
}

impl Emit for FnGen<'_> {
    fn emit(&mut self, inst: Inst, ty: Option<T>) -> Value {
        self.push(inst, ty)
    }

    fn type_of(&self, v: Value) -> T {
        self.ty(v)
    }
}

/// The alignment of a temporary whose pieces a convention passes: that of
/// a word, or of a vector whole.
fn pieces_align(pieces: &[(T, u32)]) -> u64 {
    if pieces.iter().any(|p| p.0.is_vector()) { 16 } else { 8 }
}

fn icond(op: ast::BinOp, signed: bool) -> ICond {
    match (op, signed) {
        (ast::BinOp::Eq, _) => ICond::Eq,
        (ast::BinOp::Ne, _) => ICond::Ne,
        (ast::BinOp::Lt, true) => ICond::Slt,
        (ast::BinOp::Le, true) => ICond::Sle,
        (ast::BinOp::Gt, true) => ICond::Sgt,
        (ast::BinOp::Ge, true) => ICond::Sge,
        (ast::BinOp::Lt, false) => ICond::Ult,
        (ast::BinOp::Le, false) => ICond::Ule,
        (ast::BinOp::Gt, false) => ICond::Ugt,
        _ => ICond::Uge,
    }
}

fn fcond(op: ast::BinOp) -> FCond {
    match op {
        ast::BinOp::Eq => FCond::Eq,
        ast::BinOp::Ne => FCond::Ne,
        ast::BinOp::Lt => FCond::Lt,
        ast::BinOp::Le => FCond::Le,
        ast::BinOp::Gt => FCond::Gt,
        _ => FCond::Ge,
    }
}

/// Whether code under this contraction is under `fast`.
fn fast(c: FpContract) -> bool {
    matches!(c, FpContract::Fast | FpContract::FastHonorPragmas)
}

/// Whether all the code of a definition is under `-ffp-contract=fast`:
/// with `fast`, whatever the pragmas say (those that say `on` still have
/// their products contracted within expressions, as clang does), or with
/// `fast-honor-pragmas` (or a pragma that makes it `fast`, at file scope or
/// at the start of its body) and no pragma of its statements that says
/// otherwise. The front-end then leaves its products under `fast` to
/// [`crate::contract`], from -O1 on, as clang leaves them to LLVM.
fn whole_fast(unit: &Unit, def: &FuncDef) -> bool {
    let fast = |m: &Option<FpContract>| fast(m.unwrap_or(unit.fp_contract));
    if unit.fp_contract == FpContract::Fast {
        return true;
    }
    let body = match &def.body {
        Stmt::Block(v) => &v[..],
        s => std::slice::from_ref(s),
    };
    let (start, rest) = match body.split_first() {
        Some((Stmt::Contract(m), rest)) => (fast(m), rest),
        _ => (fast(&def.contract), body),
    };
    fn others(s: &Stmt, fast: &dyn Fn(&Option<FpContract>) -> bool) -> bool {
        match s {
            Stmt::Contract(m) => !fast(m),
            Stmt::Block(v) | Stmt::Seq(v) => v.iter().any(|s| others(s, fast)),
            Stmt::If(arms, b) => {
                arms.iter().any(|(_, a)| others(a, fast)) || b.as_ref().is_some_and(|b| others(b, fast))
            }
            Stmt::While(_, b) | Stmt::DoWhile(b, _) | Stmt::Switch(_, b, ..) => others(b, fast),
            Stmt::For(i, _, _, b) => i.as_ref().is_some_and(|i| others(i, fast)) || others(b, fast),
            _ => false,
        }
    }
    // Those of statement expressions are met as the code is lowered
    // ([`FnGen::fast_kept`]).
    start && !rest.iter().any(|s| others(s, &fast))
}

fn vt(t: &Type) -> T {
    abi::mem_type(t)
}

impl<'a> FnGen<'a> {
    fn new(
        unit: &'a Unit,
        conv: Conv,
        def: &'a FuncDef,
        (defined, by_address): (&'a HashSet<Rc<str>>, &'a HashSet<Rc<str>>),
        packs: &'a Packs,
    ) -> FnGen<'a> {
        FnGen {
            unit,
            types: &unit.types,
            conv,
            own: conv.of_function(def.ty.conv),
            callee: ryvex_ir::Conv::C,
            def,
            defined,
            by_address,
            packs,
            func: Function::new(def.name.to_string(), vec![], None),
            build: cpu::current(),
            apart: false,
            cur: Block(0),
            locals: vec![],
            begun: vec![],
            breaks: vec![],
            scope_of: HashMap::new(),
            gotos: HashMap::new(),
            conts: vec![],
            scoped: vec![],
            unleft: None,
            break_scoped: vec![],
            cont_scoped: vec![],
            switches: vec![],
            labels: HashMap::new(),
            dispatches: vec![],
            sret: None,
            result_to: None,
            ret_class: Class::Ignore,
            va: None,
            va_words: None,
            below: 0,
            in_stack: None,
            extra_data: vec![],
            variadic: BTreeMap::new(),
            fixed: BTreeMap::new(),
            accesses: vec![],
            misaligned_bases: HashMap::new(),
            helpers: vec![],
            half_helpers: vec![],
            line: 0,
            lines: Lines { parents: vec![0], ..Lines::default() },
            scope: 0,
            marks: false,
            call_at: None,
            holds: def.locals.iter().map(|l| frame_holds(&unit.types, &l.ty)).max().unwrap_or(Holds::Nothing),
            contract: def.contract.unwrap_or(unit.fp_contract),
            whole_fast: whole_fast(unit, def),
            fast_kept: whole_fast(unit, def),
            sanitize: {
                let less = unit.unsanitized.get(def.origin()).copied().unwrap_or_default();
                crate::sanitize::Sanitize { checks: unit.sanitize.checks.without(less), ..unit.sanitize }
            },
            reach: None,
            pins: HashMap::new(),
        }
    }

    /// Opens a scope inside the current one; [`FnGen::close_scope`] closes
    /// it with what this gives.
    fn open_scope(&mut self) -> u32 {
        let outer = self.scope;
        self.scope = self.lines.parents.len() as u32;
        self.lines.parents.push(outer);
        outer
    }

    /// Closes the current scope: its locals are out of scope from here on
    /// (when the code has marks), and `outer` is the scope again.
    fn close_scope(&mut self, outer: u32) {
        self.end_of_locals(self.scope, outer);
        self.scope = outer;
    }

    /// The locals of scope `inner` and of those around it are out of scope
    /// from here on, up to a scope that is `kept` or around it, when the code
    /// has marks: at the end of a scope, or where a jump left it.
    fn end_of_locals(&mut self, inner: u32, kept: u32) {
        if !self.marks {
            return;
        }
        let parent = |s: u32, lines: &Lines| lines.parents.get(s as usize).copied().unwrap_or(0);
        let mut around = vec![kept];
        while let Some(&s) = around.last().filter(|&&s| s != 0) {
            around.push(parent(s, &self.lines));
        }
        let mut s = inner;
        while !around.contains(&s) {
            for (i, &of) in self.lines.local_scopes.clone().iter().enumerate() {
                if of == s && self.declared(i) && i < ryvex_ir::DEBUG_VARS as usize {
                    self.push(Inst::Debug(i as u32, ryvex_ir::DebugValue::Out), None);
                }
            }
            s = parent(s, &self.lines);
        }
    }

    /// The end of the locals of the scopes that a jump to `b`, the end or the
    /// next turn of a loop or of a `switch`, leaves.
    fn jump_out(&mut self, b: Block) {
        if let Some(&kept) = self.scope_of.get(&b) {
            self.end_of_locals(self.scope, kept);
        }
        self.jump(b);
    }

    /// Whether local `i` was declared by a statement already lowered (its
    /// scope recorded), a variable a debugger shows.
    fn declared(&self, i: usize) -> bool {
        self.lines.local_scopes.get(i).is_some_and(|&s| s != u32::MAX)
    }

    /// Local `i` is declared here, in the current scope: the mark of its
    /// slot, when the code has marks.
    fn declare_local(&mut self, i: usize) {
        if self.lines.local_scopes.len() <= i {
            self.lines.local_scopes.resize(i + 1, u32::MAX);
        }
        self.lines.local_scopes[i] = self.scope;
        let l = &self.def.locals[i];
        // The marks number the locals below those of the scope.
        if !self.marks || l.name.is_empty() || l.name.starts_with('.') || i >= ryvex_ir::DEBUG_VARS as usize {
            return;
        }
        let at = self.locals[i];
        if matches!(self.func.inst(at), Inst::Slot { .. }) {
            self.push(Inst::Debug(i as u32, ryvex_ir::DebugValue::Addr(at)), None);
        }
    }

    /// The code that follows comes from the line of `loc`, unless it is in
    /// another file than the function (the debugger has the lines of the
    /// file of each function only).
    fn at(&mut self, loc: Loc) {
        if loc.file == self.def.loc.file && loc.line > 0 {
            self.line = loc.line;
        }
        self.call_at = None;
    }

    // --- Building blocks ---

    fn push(&mut self, inst: Inst, ty: Option<T>) -> Value {
        if self.marks && matches!(inst, Inst::Call(..) | Inst::CallInd(..) | Inst::CallAs(..)) {
            // The place of the call, for a debugger: that of the call of
            // the source when it is in the file of the function, else the
            // line of the statement.
            let (line, column) = match self.call_at {
                Some(at) if at.file == self.def.loc.file && at.line > 0 => (at.line, at.col),
                _ => (self.line, 0),
            };
            if line > 0 {
                let var = ryvex_ir::debug_var(0, ryvex_ir::DEBUG_CALL_MARK).expect("fits");
                self.push(Inst::Debug(var, ryvex_ir::DebugValue::Line(line, column)), None);
            }
        }
        let v = self.func.add_inst(inst, ty);
        self.func.blocks[self.cur.index()].insts.push(v);
        if self.scope > 0 {
            let scopes = &mut self.lines.inst_scopes;
            if scopes.len() <= v.index() {
                scopes.resize(v.index() + 1, 0);
            }
            scopes[v.index()] = self.scope;
        }
        if self.line > 0 {
            let lines = &mut self.lines.insts;
            if lines.len() <= v.index() {
                lines.resize(v.index() + 1, 0);
            }
            lines[v.index()] = self.line;
            if self.marks {
                self.func.insts[v.index()].site.line = self.line;
            }
        }
        if self.def.strict_float {
            self.pin(v);
        }
        v
    }

    /// Stores the result of `v`, if it is an operation that reads the
    /// rounding mode or may raise an exception, in a slot of its type: the
    /// backends make no code for a value nothing uses, and may compute one
    /// where it is used, after a call that reads the exceptions.
    fn pin(&mut self, v: Value) {
        let float = |t: T| t.lane().map_or(t, ryvex_ir::Lane::ty).is_float();
        let computes = match *self.func.inst(v) {
            Inst::Bin(IrBin::FAdd | IrBin::FSub | IrBin::FMul | IrBin::FDiv, ..) | Inst::Fma(..) | Inst::Fcmp(..) => {
                true
            }
            Inst::VBin(..) => float(self.ty(v)),
            Inst::VFcmp(..) => true,
            Inst::Unary(op, _) => op.is_float() && op != IrUn::FNeg,
            Inst::Cast(
                CastOp::SIToF | CastOp::UIToF | CastOp::FToSI | CastOp::FToUI | CastOp::FTrunc | CastOp::FExt,
                _,
            ) => true,
            _ => false,
        };
        if !computes {
            return;
        }
        let t = self.ty(v);
        let slot = match self.pins.get(&t) {
            Some(&s) => s,
            None => {
                let s = self.slot(u64::from(t.bytes()), u64::from(t.bytes()));
                self.pins.insert(t, s);
                s
            }
        };
        self.push(Inst::Store(v, slot, 0), None);
    }

    fn iconst(&mut self, ty: T, x: i64) -> Value {
        self.push(Inst::Iconst(x as u64 & ty.mask()), Some(ty))
    }

    fn fconst(&mut self, ty: T, x: f64) -> Value {
        let x = if ty == T::F32 { x as f32 as f64 } else { x };
        self.push(Inst::Fconst(x), Some(ty))
    }

    fn zero_of(&mut self, ty: T) -> Value {
        if ty.is_float() { self.fconst(ty, 0.0) } else { self.iconst(ty, 0) }
    }

    fn ty(&self, v: Value) -> T {
        self.func.value_type(v)
    }

    fn bin(&mut self, op: IrBin, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::Bin(op, a, b, Wrap::NONE), Some(t))
    }

    fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.push(Inst::Icmp(c, a, b), Some(T::I8))
    }

    fn fcmp(&mut self, c: FCond, a: Value, b: Value) -> Value {
        self.push(Inst::Fcmp(c, a, b), Some(T::I8))
    }

    fn cast_ir(&mut self, op: CastOp, v: Value, to: T) -> Value {
        if self.ty(v) == to {
            return v;
        }
        self.push(Inst::Cast(op, v), Some(to))
    }

    /// Changes the width of an integer. On the targets of 32-bit
    /// addresses, an address goes to and from an integer of 32 bits or
    /// less without an `i64`: `trunc`, and `sext` or `zext` to `ptr`, of
    /// which the backends take the low word, as of the `bitcast` of an
    /// `i64` (the same value in the IR, where a `ptr` has 64 bits).
    fn resize(&mut self, v: Value, to: T, signed: bool) -> Value {
        let from = self.ty(v);
        if from == to {
            return v;
        }
        if self.types.ilp32 && from == T::Ptr && to.bits() <= 32 {
            return self.cast_ir(CastOp::Trunc, v, to);
        }
        if self.types.ilp32 && to == T::Ptr && from.bits() <= 32 {
            let i = self.resize(v, T::I32, signed);
            return self.cast_ir(if signed { CastOp::Sext } else { CastOp::Zext }, i, T::Ptr);
        }
        if from == T::Ptr {
            let i = self.cast_ir(CastOp::Bitcast, v, T::I64);
            return self.resize(i, to, signed);
        }
        if to == T::Ptr {
            let i = self.resize(v, T::I64, signed);
            return self.cast_ir(CastOp::Bitcast, i, T::Ptr);
        }
        if to.bits() < from.bits() {
            self.cast_ir(CastOp::Trunc, v, to)
        } else {
            self.cast_ir(if signed { CastOp::Sext } else { CastOp::Zext }, v, to)
        }
    }

    fn load(&mut self, ty: T, addr: Value, off: i64) -> Value {
        let (addr, off) = self.small_offset(addr, off);
        self.push(Inst::Load(addr, off), Some(ty))
    }

    fn store(&mut self, v: Value, addr: Value, off: i64) -> Value {
        let (addr, off) = self.small_offset(addr, off);
        self.push(Inst::Store(v, addr, off), None)
    }

    /// An address and an offset that fits the instructions.
    fn small_offset(&mut self, addr: Value, off: i64) -> (Value, i32) {
        match i32::try_from(off) {
            Ok(o) if o.unsigned_abs() < 1 << 20 => (addr, o),
            _ => (self.ptr_add_const(addr, off), 0),
        }
    }

    /// A slot of the frame, in the entry block, aligned as asked up to a
    /// page (as the arrays of variable length are): beyond the alignment of
    /// the stack, the backends round its address in the frame. A value of
    /// 4 GiB or more gets the largest slot there is, which no backend has
    /// room for in a frame.
    fn slot(&mut self, size: u64, align: u64) -> Value {
        let size = u32::try_from(size.max(1)).unwrap_or(u32::MAX);
        let v = self.func.add_inst(Inst::Slot { size, align: align.clamp(1, 4096) as u32 }, Some(T::Ptr));
        self.func.blocks[0].insts.push(v);
        v
    }

    /// Refuses a local variable aligned to more than the frames and the
    /// memory taken from the stack can be.
    fn check_local_align(&self, align: u64, loc: Loc) -> Result<()> {
        if align > 4096 {
            return err(loc, format!("a local variable aligned to {align} bytes is not supported: at most 4096"));
        }
        Ok(())
    }

    fn new_block(&mut self) -> Block {
        self.func.add_block()
    }

    /// Ends the current block; what follows goes to a block nothing reaches.
    fn term(&mut self, t: Term) {
        if self.line > 0 {
            let terms = &mut self.lines.terms;
            if terms.len() <= self.cur.index() {
                terms.resize(self.cur.index() + 1, 0);
            }
            terms[self.cur.index()] = self.line;
            if self.marks {
                self.func.blocks[self.cur.index()].site.line = self.line;
            }
        }
        if self.scope > 0 {
            let scopes = &mut self.lines.term_scopes;
            if scopes.len() <= self.cur.index() {
                scopes.resize(self.cur.index() + 1, 0);
            }
            scopes[self.cur.index()] = self.scope;
        }
        self.func.blocks[self.cur.index()].term = t;
        self.cur = self.func.add_block();
    }

    fn jump(&mut self, to: Block) {
        self.term(Term::Jump(to));
    }

    fn switch_to(&mut self, b: Block) {
        self.cur = b;
    }

    /// Jumps to a block and continues in it.
    fn enter(&mut self, b: Block) {
        self.jump(b);
        self.switch_to(b);
    }

    /// `p + off`, `off` an integer of [`FnGen::index_type`] (or wider, of
    /// which the low bits count). On the targets of 32-bit addresses the
    /// sum is of the `ptr` itself, the offset an `i32` sign-extended to
    /// it: no `i64` is computed, whose high half nothing would read.
    fn ptr_add(&mut self, p: Value, off: Value) -> Value {
        if self.types.ilp32 {
            let off = self.resize(off, T::I32, true);
            let x = self.cast_ir(CastOp::Sext, off, T::Ptr);
            return self.bin(IrBin::Add, p, x);
        }
        let pi = self.cast_ir(CastOp::Bitcast, p, T::I64);
        let s = self.bin(IrBin::Add, pi, off);
        self.cast_ir(CastOp::Bitcast, s, T::Ptr)
    }

    fn ptr_add_const(&mut self, p: Value, off: i64) -> Value {
        if off == 0 {
            return p;
        }
        if self.types.ilp32 {
            // The constant as a `ptr`, sign-extended from its 32 bits.
            let k = self.iconst(T::Ptr, off as i32 as i64);
            return self.bin(IrBin::Add, p, k);
        }
        let k = self.iconst(T::I64, off);
        self.ptr_add(p, k)
    }

    /// The integer type of the offsets added to an address, that of
    /// `ptrdiff_t`: an `i32` on the targets of 32-bit addresses.
    fn index_type(&self) -> T {
        if self.types.ilp32 { T::I32 } else { T::I64 }
    }

    fn addr_of_symbol(&mut self, sym: &str) -> Value {
        self.push(Inst::Addr(sym.to_string()), Some(T::Ptr))
    }

    /// The address of a variable with static storage: one of a library of
    /// Windows is read where the loader writes it.
    fn addr_of_global(&mut self, sym: &Rc<str>) -> Value {
        if self.unit.emulated_tls && self.unit.thread_locals.contains(sym) {
            // Android below API level 29: the copy of the running thread.
            let control = self.addr_of_symbol(&android::emutls_control(sym));
            return self.push(Inst::Call(android::EMUTLS_GET_ADDRESS.into(), vec![control], false), Some(T::Ptr));
        }
        if self.unit.elf_tls && self.unit.thread_locals.contains(sym) {
            // The thread-local variables of ELF: the copy of the running
            // thread, from the function the backend adds.
            return self.push(Inst::Call(tls::address_function(sym), vec![], false), Some(T::Ptr));
        }
        if self.unit.dllimports.contains(sym) {
            let slot = self.addr_of_symbol(&format!("__imp_{sym}"));
            return self.load(T::Ptr, slot, 0);
        }
        self.addr_of_symbol(sym)
    }

    fn size(&self, t: &Type) -> u64 {
        self.types.size(t)
    }

    // --- Memory ---

    fn lv_addr(&mut self, lv: LV) -> Value {
        self.ptr_add_const(lv.base, lv.off)
    }

    /// Calls the function that does an access of a volatile object.
    /// The type of the IR of a `size_t`, the size the memory functions of the
    /// C library take.
    fn size_t(&self) -> T {
        if self.types.ilp32 { T::I32 } else { T::I64 }
    }

    fn access(&mut self, a: Access, args: Vec<Value>, ty: Option<T>) -> Option<Value> {
        if !self.accesses.contains(&a) {
            self.accesses.push(a);
        }
        let v = self.push(Inst::Call(a.symbol(), args, false), ty);
        ty.map(|_| v)
    }

    /// Reads a scalar, or the unit of a bit-field, at a place.
    fn load_at(&mut self, t: T, lv: LV) -> Value {
        if !lv.volatile {
            let v = self.load(t, lv.base, lv.off);
            self.func.set_tag(v, lv.tag);
            self.misaligned(v, t, lv.align);
            return v;
        }
        let a = self.lv_addr(lv);
        let align = self.misalignment(t, lv.align);
        self.access(Access::Load(t, align), vec![a], Some(t)).expect("a value")
    }

    fn store_at(&mut self, v: Value, lv: LV) {
        if !lv.volatile {
            let s = self.store(v, lv.base, lv.off);
            self.func.set_tag(s, lv.tag);
            let t = self.ty(v);
            self.misaligned(s, t, lv.align);
            return;
        }
        let (a, t) = (self.lv_addr(lv), self.ty(v));
        let align = self.misalignment(t, lv.align);
        self.access(Access::Store(t, align), vec![v, a], None);
    }

    /// Says the alignment of the address of the access `v` of type `t`
    /// when it is below the bytes the access takes (see
    /// [`ryvex_ir::Function::align`]).
    fn misaligned(&mut self, v: Value, t: T, align: u64) {
        let align = self.misalignment(t, align);
        if align != 0 {
            self.func.set_align(v, align);
        }
    }

    /// `align` when it is below the bytes an access of type `t` takes, else 0.
    fn misalignment(&self, t: T, align: u64) -> u32 {
        let bytes = if t == T::Ptr && self.types.ilp32 { 4 } else { t.bytes() as u64 };
        if align != 0 && align < bytes { align as u32 } else { 0 }
    }

    /// Copies the bytes of an object to a place or from one, in one access
    /// when either is volatile.
    fn copy_lv(&mut self, dst: LV, src: LV, size: u64, align: u64) {
        if !dst.volatile && !src.volatile {
            let align = [dst.align, src.align].into_iter().filter(|&a| a != 0).fold(align, u64::min);
            return self.copy(dst.base, dst.off, src.base, src.off, size, align);
        }
        let (d, s) = (self.lv_addr(dst), self.lv_addr(src));
        let t = self.size_t();
        let n = self.iconst(t, size as i64);
        self.access(Access::Copy(t), vec![d, s, n], None);
    }

    /// The value a bit-field of `w` bits holds once `v` is written to it.
    fn bit_field_value(&mut self, v: Value, w: u32, ty: &Type) -> Value {
        let t = self.ty(v);
        let sh = self.iconst(t, (t.bits() - w) as i64);
        let up = self.bin(IrBin::Shl, v, sh);
        self.bin(if ty.is_signed() { IrBin::AShr } else { IrBin::LShr }, up, sh)
    }

    /// The value of an assignment to a place: what was written, which a
    /// bit-field truncates. A volatile place is not read again.
    fn assigned(&mut self, lv: LV, v: Value, ty: &Type) -> Value {
        match lv.bits {
            Some(unit) if lv.volatile => self.bit_field_value(v, unit.width, ty),
            Some(_) => self.load_lv(lv, ty),
            None => v,
        }
    }

    fn load_lv(&mut self, lv: LV, ty: &Type) -> Value {
        let t = vt(ty);
        let Some(BitUnit { low: b, width: w, bytes, .. }) = lv.bits else {
            let v = self.load_at(t, lv);
            return self.bitint(v, ty);
        };
        if bytes == 9 {
            let v = self.load_nine(lv);
            return self.bit_field_value(v, w, ty);
        }
        let unit = self.load_unit(lv, t);
        let narrow = t;
        let t = self.ty(unit);
        let bits = t.bits();
        let up = self.iconst(t, (bits - b - w) as i64);
        let shifted = self.bin(IrBin::Shl, unit, up);
        let down = self.iconst(t, (bits - w) as i64);
        let op = if ty.is_signed() { IrBin::AShr } else { IrBin::LShr };
        let v = self.bin(op, shifted, down);
        self.resize(v, narrow, ty.is_signed())
    }

    /// The pieces that the unit of a bit-field is read and written in: where
    /// they are in it, their type, and how far their bits are shifted in the
    /// integer they make.
    fn pieces(&self, bytes: u32, align: u64) -> Vec<(u32, T, u32)> {
        let mut out = vec![];
        let mut at = 0;
        while at < bytes {
            let most = if self.conv.takes_misaligned() { 8 } else { align.min(1 << at.min(8).trailing_zeros().min(3)) };
            let (n, t) = [(8, T::I64), (4, T::I32), (2, T::I16), (1, T::I8)]
                .into_iter()
                .find(|&(n, _)| n <= bytes - at && (u64::from(n) <= most || n == 1))
                .expect("a byte");
            let shift = if self.types.big_endian { bytes - at - n } else { at };
            out.push((at, t, 8 * shift));
            at += n;
        }
        out
    }

    /// The unit of a bit-field whose type is of the type `t`: an integer of
    /// this type, or of one where the unit is not one object of it.
    fn load_unit(&mut self, lv: LV, t: T) -> Value {
        let unit = lv.bits.expect("a bit-field");
        if unit.bytes == t.bytes() {
            return self.load_at(t, lv);
        }
        let to = if unit.bytes > 4 { T::I64 } else { T::I32 };
        let mut whole = None;
        for (at, piece, shift) in self.pieces(unit.bytes, self.unit_align(lv)) {
            let v = self.load_at(piece, self.piece(lv, at));
            let v = self.resize(v, to, false);
            let by = self.iconst(to, shift.into());
            let v = if shift == 0 { v } else { self.bin(IrBin::Shl, v, by) };
            whole = Some(match whole {
                Some(before) => self.bin(IrBin::Or, before, v),
                None => v,
            });
        }
        whole.expect("a piece")
    }

    /// The alignment known of the unit of a bit-field.
    fn unit_align(&self, lv: LV) -> u64 {
        if lv.align == 0 { 8 } else { lv.align }
    }

    /// The bits of a bit-field in 9 bytes, those above it not cleared: of
    /// the first eight and of the last one.
    fn load_nine(&mut self, lv: LV) -> Value {
        let low = lv.bits.expect("a bit-field").low;
        let first = self.load_at(T::I64, self.piece(lv, 0));
        let last = self.load_at(T::I8, self.piece(lv, 8));
        let last = self.resize(last, T::I64, false);
        let (down, up) = if self.types.big_endian { (last, first) } else { (first, last) };
        let (by, back) = if self.types.big_endian { (low, 8 - low) } else { (low, 64 - low) };
        let (by, back) = (self.iconst(T::I64, by.into()), self.iconst(T::I64, back.into()));
        let down = self.bin(IrBin::LShr, down, by);
        let up = self.bin(IrBin::Shl, up, back);
        self.bin(IrBin::Or, down, up)
    }

    fn store_nine(&mut self, lv: LV, v: Value) {
        let BitUnit { low, width, .. } = lv.bits.expect("a bit-field");
        let mask = u64::MAX >> (64 - width);
        let keep = self.iconst(T::I64, mask as i64);
        let v = self.bin(IrBin::And, v, keep);
        let (first, last) = (self.piece(lv, 0), self.piece(lv, 8));
        // The part of the value that is shifted down, and the other.
        let (down, up) = if self.types.big_endian { (first, last) } else { (last, first) };
        let back = if self.types.big_endian { 8 - low } else { 64 - low };
        for (place, by, op, mask) in [(down, back, IrBin::LShr, mask >> back), (up, low, IrBin::Shl, mask << low)] {
            let t = if place.off == lv.off { T::I64 } else { T::I8 };
            let held = self.load_at(t, place);
            let others = self.iconst(t, !mask as i64);
            let held = self.bin(IrBin::And, held, others);
            let by = self.iconst(T::I64, by.into());
            let part = self.bin(op, v, by);
            let part = self.resize(part, t, false);
            let new = self.bin(IrBin::Or, held, part);
            self.store_at(new, place);
        }
    }

    fn piece(&self, lv: LV, at: u32) -> LV {
        let align = self.unit_align(lv);
        let align = if at == 0 { align } else { align.min(1 << at.trailing_zeros()) };
        LV { off: lv.off + i64::from(at), align, ..lv }
    }

    fn store_lv(&mut self, lv: LV, v: Value, ty: &Type) {
        let Some(BitUnit { low: b, width: w, bytes, .. }) = lv.bits else { return self.store_at(v, lv) };
        if bytes == 9 {
            return self.store_nine(lv, v);
        }
        let unit = self.load_unit(lv, vt(ty));
        let t = self.ty(unit);
        let v = self.resize(v, t, false);
        let mask: u64 = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
        let keep = self.iconst(t, !(mask << b) as i64);
        let cleared = self.bin(IrBin::And, unit, keep);
        let m = self.iconst(t, mask as i64);
        let vm = self.bin(IrBin::And, v, m);
        let sh = self.iconst(t, b as i64);
        let placed = self.bin(IrBin::Shl, vm, sh);
        let new = self.bin(IrBin::Or, cleared, placed);
        if bytes == vt(ty).bytes() {
            return self.store_at(new, lv);
        }
        for (at, piece, shift) in self.pieces(bytes, self.unit_align(lv)) {
            let by = self.iconst(t, shift.into());
            let part = if shift == 0 { new } else { self.bin(IrBin::LShr, new, by) };
            let part = self.resize(part, piece, false);
            self.store_at(part, self.piece(lv, at));
        }
    }

    /// Copies `size` bytes, `dst + doff` and `src + soff` aligned to
    /// `align`, or less where [`FnGen::mem`] gave either base the address
    /// of an object less aligned than its type. Where the processor takes a
    /// misaligned integer ([`Conv::takes_misaligned`]), the bytes go by its
    /// widest integers whatever their alignment, each access saying it, as
    /// clang copies them (a vector of a packed structure in two words on
    /// x86-64); elsewhere by pieces of the alignment.
    fn copy(&mut self, dst: Value, doff: i64, src: Value, soff: i64, size: u64, align: u64) {
        let align = align.min(self.base_align(dst, doff)).min(self.base_align(src, soff)).max(1);
        let widest = if self.conv.takes_misaligned() { self.types.pointer_size() } else { align };
        if size > 128 {
            let d = self.ptr_add_const(dst, doff);
            let s = self.ptr_add_const(src, soff);
            let n = self.iconst(self.size_t(), size as i64);
            self.push(Inst::Call("memcpy".into(), vec![d, s, n], false), Some(T::Ptr));
            return;
        }
        let mut o = 0;
        while o < size {
            let chunk = [8u64, 4, 2, 1].into_iter().find(|&c| c <= size - o && c <= widest).unwrap_or(1);
            let t = match chunk {
                8 => T::I64,
                4 => T::I32,
                2 => T::I16,
                _ => T::I8,
            };
            // Two words are read before they are written: a backend may then
            // copy both at once, wherever the two addresses are.
            let parts = if chunk == 8 && size - o >= 16 { 2 } else { 1 };
            let places = (0..parts).map(|k| o + k * chunk);
            // The alignment of both addresses there.
            let aligned = |o: u64| if o == 0 { align } else { align.min(1 << o.trailing_zeros()) };
            let mut read = vec![];
            for o in places.clone() {
                let v = self.load(t, src, soff + o as i64);
                self.misaligned(v, t, aligned(o));
                read.push(v);
            }
            for (v, o) in read.into_iter().zip(places) {
                let s = self.store(v, dst, doff + o as i64);
                self.misaligned(s, t, aligned(o));
            }
            o += parts * chunk;
        }
    }

    /// Copies a value of type `ty` from `src` to `dst`: a vector whole (one
    /// of 8 bytes as the `f64` of its bits, [`FnGen::short_vector`]), and the
    /// vectors of a structure of one to four of them so, which keeps the
    /// slots it goes through promotable, aligned as [`FnGen::base_align`]
    /// says; anything else as [`FnGen::copy`].
    fn copy_typed(&mut self, dst: Value, src: Value, ty: &Type) {
        if let Some((t, n)) = self.whole_vectors(ty).filter(|_| self.short_vectors()) {
            for off in (0..n).map(|k| k * i64::from(t.bytes())) {
                let d = self.load(t, src, off);
                let align = self.align_at(src, off, self.types.align(ty));
                self.misaligned(d, t, align);
                let s = self.store(d, dst, off);
                let align = self.align_at(dst, off, self.types.align(ty));
                self.misaligned(s, t, align);
            }
        } else {
            let (size, align) = (self.size(ty), self.types.align(ty));
            self.copy(dst, 0, src, 0, size, align);
        }
    }

    /// The alignment of `base + off`: `base` is aligned as the slot of the
    /// frame it is says, else to `align` (that of the type of the object
    /// there), or less where [`FnGen::mem`] noted it.
    fn align_at(&self, base: Value, off: i64, align: u64) -> u64 {
        let align = match *self.func.inst(base) {
            Inst::Slot { align, .. } => u64::from(align),
            _ => align,
        };
        let align = align.min(self.base_align(base, 0)).max(1);
        if off == 0 { align } else { align.min(1 << off.trailing_zeros()) }
    }

    /// A load of a piece of an aggregate that a convention passes in
    /// registers, at `base + off` ([`FnGen::align_at`]): it says its
    /// alignment where that is below its size (a member of a packed
    /// structure). A slot of the frame is aligned for its pieces first, as
    /// clang aligns the temporary it passes or receives them through.
    fn load_piece(&mut self, t: T, base: Value, off: i64, align: u64) -> Value {
        self.align_slot_for(base, t);
        let at = self.align_at(base, off, align);
        let v = self.load(t, base, off);
        self.misaligned(v, t, at);
        v
    }

    /// The store of a piece, as [`FnGen::load_piece`].
    fn store_piece(&mut self, v: Value, base: Value, off: i64, align: u64) {
        let t = self.ty(v);
        self.align_slot_for(base, t);
        let at = self.align_at(base, off, align);
        let s = self.store(v, base, off);
        self.misaligned(s, t, at);
    }

    /// Raises the alignment of `base`, when it is a slot of the frame, to
    /// that of the pieces of type `t` (8 bytes at most).
    fn align_slot_for(&mut self, base: Value, t: T) {
        let want = t.bytes().min(8);
        if let Inst::Slot { size, align } = *self.func.inst(base)
            && align < want
        {
            *self.func.inst_mut(base) = Inst::Slot { size, align: want };
        }
    }

    /// Fills `size` bytes with zeros, `dst + off` aligned to `align`: the
    /// alignment of the object there, below or above that of its type
    /// (a local declared with the name of a type aligned below or above
    /// its type, or with an attribute `aligned`), or less where
    /// [`FnGen::mem`] gave `dst` the address of an object less aligned
    /// than its type. The stores are of the alignment of their addresses
    /// at most, never wider: none needs to say an alignment below its size
    /// ([`FnGen::misaligned`]), and every processor takes them as they are.
    fn zero(&mut self, dst: Value, off: i64, size: u64, align: u64) {
        if size > 128 {
            let d = self.ptr_add_const(dst, off);
            let z = self.iconst(T::I32, 0);
            let n = self.iconst(self.size_t(), size as i64);
            self.push(Inst::Call("memset".into(), vec![d, z, n], false), Some(T::Ptr));
            return;
        }
        let align = align.min(self.base_align(dst, off)).max(1);
        let mut o = 0;
        while o < size {
            // The alignment of the address there.
            let at = if o == 0 { align } else { align.min(1 << o.trailing_zeros()) };
            // Whatever it is where the processor takes any, as in
            // [`FnGen::copy`].
            let widest = if self.conv.takes_misaligned() { self.types.pointer_size() } else { at };
            let chunk = [8u64, 4, 2, 1].into_iter().find(|&c| c <= size - o && c <= widest).unwrap_or(1);
            let t = match chunk {
                8 => T::I64,
                4 => T::I32,
                2 => T::I16,
                _ => T::I8,
            };
            let z = self.iconst(t, 0);
            let s = self.store(z, dst, off + o as i64);
            self.misaligned(s, t, at);
            o += chunk;
        }
    }

    // --- Conversions ---

    /// Converts a scalar from one C type to another.
    fn conv(&mut self, v: Value, from: &Type, to: &Type) -> Value {
        let v = self.conv_storage(v, from, to);
        if from == to { v } else { self.bitint(v, to) }
    }

    /// A value of a `_BitInt` of fewer bits than its storage
    /// ([`crate::types::IntKind::BitInt`]), extended again from its bits:
    /// by its sign, or with zeros; any other value as it is.
    fn bitint(&mut self, v: Value, ty: &Type) -> Value {
        let Type::Int(IntKind::BitInt(n), signed, _) = *ty else { return v };
        let t = vt(ty);
        let bits = t.bits();
        if u32::from(n) >= bits {
            return v;
        }
        if signed {
            let by = self.iconst(t, i64::from(bits - u32::from(n)));
            let up = self.bin(IrBin::Shl, v, by);
            self.bin(IrBin::AShr, up, by)
        } else {
            let mask = self.iconst(t, ((1u64 << n) - 1) as i64);
            self.bin(IrBin::And, v, mask)
        }
    }

    /// [`FnGen::bitint`] of the two words of an integer of more than 64
    /// bits.
    fn bitint_wide(&mut self, p: Pair, ty: &Type) -> Pair {
        let Type::Int(IntKind::BitInt(n @ 65..128), signed, _) = *ty else { return p };
        let by = self.iconst(T::I64, i64::from(128 - n));
        let up = self.bin(IrBin::Shl, p.hi, by);
        Pair::new(p.lo, self.bin(if signed { IrBin::AShr } else { IrBin::LShr }, up, by))
    }

    /// [`FnGen::conv`] to the storage of the type.
    fn conv_storage(&mut self, v: Value, from: &Type, to: &Type) -> Value {
        if to.is_void() || from == to {
            return v;
        }
        if from.is_half() || to.is_half() {
            return self.conv_half(v, from, to);
        }
        let (ft, tt) = (self.ty(v), vt(to));
        if to.is_bool() {
            let c = if from.is_float() {
                let z = self.fconst(ft, 0.0);
                self.fcmp(FCond::Ne, v, z)
            } else {
                let z = self.iconst(ft, 0);
                self.icmp(ICond::Ne, v, z)
            };
            return c;
        }
        match (from.is_float(), to.is_float()) {
            (true, true) => {
                if ft == tt {
                    v
                } else if tt == T::F64 {
                    self.cast_ir(CastOp::FExt, v, T::F64)
                } else {
                    self.cast_ir(CastOp::FTrunc, v, T::F32)
                }
            }
            (false, true) => {
                let op = if from.is_signed() || from.is_pointer() { CastOp::SIToF } else { CastOp::UIToF };
                let v = if ft == T::Ptr { self.cast_ir(CastOp::Bitcast, v, T::I64) } else { v };
                self.cast_ir(op, v, tt)
            }
            (true, false) => {
                let mut v = v;
                if self.def.strict_float {
                    v = self.check_range(v, tt.bits().max(32), to.is_signed());
                    // Some processors clamp from -2^31 down without a
                    // conversion, and miss that the fraction of a number
                    // just below is lost: 64 bits hold it.
                    let narrow = tt.bits() <= 32 && to.is_signed() && ft == T::F64;
                    if narrow && (self.types.x87 || !self.types.ilp32) {
                        let i = self.cast_ir(CastOp::FToSI, v, T::I64);
                        return self.resize(i, tt, true);
                    }
                }
                if tt.bits() < 32 || tt == T::Ptr {
                    let i = self.cast_ir(if to.is_signed() { CastOp::FToSI } else { CastOp::FToUI }, v, T::I32);
                    return self.resize(i, tt, to.is_signed());
                }
                self.cast_ir(if to.is_signed() { CastOp::FToSI } else { CastOp::FToUI }, v, tt)
            }
            (false, false) => self.resize(v, tt, from.is_signed()),
        }
    }

    /// Raises the exception of an invalid operation (`0.0 / 0.0`) when `ok`
    /// is 0, by a division that is always done: the comparisons of the IR
    /// raise none for a NaN, where those of C do but `==` and `!=`.
    fn invalid_unless(&mut self, ok: Value) {
        let (one, zero) = (self.fconst(T::F64, 1.0), self.fconst(T::F64, 0.0));
        let x = self.select(ok, one, zero);
        self.bin(IrBin::FDiv, x, x);
    }

    /// Raises that exception for a float `v` an integer of `bits` bits does
    /// not hold once truncated: the conversions of the IR give the nearest
    /// integer. Gives the float to convert: `v`, or its opposite between -1
    /// and 0 when the integer is unsigned, which the processors that clamp
    /// at 0 convert, so that it is inexact there too.
    fn check_range(&mut self, v: Value, bits: u32, signed: bool) -> Value {
        let t = self.ty(v);
        let top = (if signed { bits - 1 } else { bits }) as i32;
        let least = if signed { -(2f64.powi(top)) } else { 0.0 };
        // Above the least integer minus 1, or where the float type has not
        // that number, at the least integer or above it.
        let digits = if t == T::F32 { 24 } else { 53 };
        let below = !signed || top < digits;
        let from = self.fconst(t, if below { least - 1.0 } else { least });
        let to = self.fconst(t, 2f64.powi(top));
        let above = self.fcmp(if below { FCond::Gt } else { FCond::Ge }, v, from);
        let under = self.fcmp(FCond::Lt, v, to);
        let ok = self.bin(IrBin::And, above, under);
        self.invalid_unless(ok);
        if signed {
            return v;
        }
        let zero = self.fconst(t, 0.0);
        let below = self.fcmp(FCond::Lt, v, zero);
        let fraction = self.bin(IrBin::And, above, below);
        let opposite = self.push(Inst::Unary(IrUn::FNeg, v), Some(t));
        self.select(fraction, opposite, v)
    }

    /// Whether a scalar is not zero, as an `i8`.
    fn truth(&mut self, v: Value) -> Value {
        let t = self.ty(v);
        if t.is_float() {
            let z = self.fconst(t, 0.0);
            self.fcmp(FCond::Ne, v, z)
        } else {
            let z = self.iconst(t, 0);
            self.icmp(ICond::Ne, v, z)
        }
    }

    // --- __int128 ---

    /// The offsets of the low and the high word of an `__int128` in memory.
    fn wide_offsets(&self) -> (i64, i64) {
        if self.types.big_endian { (8, 0) } else { (0, 8) }
    }

    /// i686: the high word of a pair is the 4 bytes after the 8 of the
    /// low one, those a `long double` of x87 of 12 bytes has left (the
    /// 32-bit targets have no `__int128`).
    fn short_high_word(&self) -> bool {
        self.types.x87 && self.types.ilp32
    }

    fn load_wide(&mut self, lv: LV) -> Pair {
        let (l, h) = self.wide_offsets();
        let lo = self.load_at(T::I64, LV { off: lv.off + l, ..lv });
        let hi = if self.short_high_word() {
            let hi = self.load_at(T::I32, LV { off: lv.off + h, ..lv });
            self.cast_ir(CastOp::Zext, hi, T::I64)
        } else {
            self.load_at(T::I64, LV { off: lv.off + h, ..lv })
        };
        Pair::new(lo, hi)
    }

    fn store_wide(&mut self, p: Pair, lv: LV) {
        let (l, h) = self.wide_offsets();
        self.store_at(p.lo, LV { off: lv.off + l, ..lv });
        let hi = if self.short_high_word() { self.cast_ir(CastOp::Trunc, p.hi, T::I32) } else { p.hi };
        self.store_at(hi, LV { off: lv.off + h, ..lv });
    }

    /// An `__int128` in a slot of its own: the address of the slot.
    fn spill(&mut self, p: Pair) -> Value {
        let tmp = self.slot(16, 16);
        self.store_wide(p, LV { base: tmp, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 });
        tmp
    }

    /// The words of a value of type `ty`, an `__int128` or another of two
    /// words, wherever it is.
    fn as_wide(&mut self, v: RV, ty: &Type, loc: Loc) -> Result<Pair> {
        match v {
            RV::Wide(p) => Ok(p),
            RV::Mem(a) => {
                let at = LV { base: a, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                Ok(self.load_wide_of(at, ty))
            }
            _ => err(loc, "internal error: expected an __int128"),
        }
    }

    /// [`FnGen::load_wide`] of a value of type `ty`: a `_BitInt` is extended
    /// from its bits.
    fn load_wide_of(&mut self, lv: LV, ty: &Type) -> Pair {
        let p = self.load_wide(lv);
        self.bitint_wide(p, ty)
    }

    fn wide(&mut self, e: &Expr) -> Result<Pair> {
        let v = self.expr(e)?;
        self.as_wide(v, &e.ty, e.loc)
    }

    /// Calls a function for `__int128`, which the module gets.
    fn call_helper(&mut self, h: Helper, args: Vec<Value>, ret: T) -> Value {
        if !self.helpers.contains(&h) {
            self.helpers.push(h);
        }
        self.push(Inst::Call(helper_name(h), args, false), Some(ret))
    }

    /// Calls a function for `__int128` that gives one.
    fn call_helper_pair(&mut self, h: Helper, args: Vec<Value>) -> Pair {
        let lo = self.call_helper(h, args, T::I64);
        let hi = self.push(Inst::Result(lo, 1), Some(T::I64));
        Pair::new(lo, hi)
    }

    /// Converts a scalar from one C type to another, `__int128` and
    /// `long double` of 128 bits included.
    fn convert(&mut self, v: RV, from: &Type, to: &Type, loc: Loc) -> Result<RV> {
        if to.is_void() {
            return Ok(RV::None);
        }
        let (fq, tq) = (self.types.is_quad(from), self.types.is_quad(to));
        if fq || tq {
            return self.convert_quad(v, from, to, loc);
        }
        match (from.is_wide_int(), to.is_wide_int()) {
            (false, false) => Ok(match v {
                RV::Val(x) => RV::Val(self.conv(x, from, to)),
                other => other,
            }),
            (true, true) => {
                let p = self.as_wide(v, from, loc)?;
                Ok(RV::Wide(if from == to { p } else { self.bitint_wide(p, to) }))
            }
            (false, true) => {
                let RV::Val(x) = v else { return err(loc, "internal error: expected a scalar value") };
                if from.is_float() {
                    let x = if from.is_half() { self.widened_half(x, T::F64) } else { x };
                    let x = if self.def.strict_float { self.check_range(x, 128, to.is_signed()) } else { x };
                    let x = self.cast_ir(CastOp::FExt, x, T::F64);
                    let unsigned = self.iconst(T::I32, i64::from(!to.is_signed()));
                    let p = self.call_helper_pair(Helper::FromF64, vec![x, unsigned]);
                    return Ok(RV::Wide(self.bitint_wide(p, to)));
                }
                let signed = from.is_signed();
                let x = self.resize(x, T::I64, signed);
                let p = int128::extend(self, x, signed);
                Ok(RV::Wide(self.bitint_wide(p, to)))
            }
            (true, false) => {
                let p = self.as_wide(v, from, loc)?;
                if to.is_bool() {
                    return Ok(RV::Val(int128::nonzero(self, p)));
                }
                if to.is_float() {
                    let unsigned = self.iconst(T::I32, i64::from(!from.is_signed()));
                    let (h, t) = if vt(to) == T::F32 { (Helper::ToF32, T::F32) } else { (Helper::ToF64, T::F64) };
                    let f = self.call_helper(h, vec![p.lo, p.hi, unsigned], t);
                    return Ok(RV::Val(if to.is_half() { self.rounded_half(f) } else { f }));
                }
                let x = self.resize(p.lo, vt(to), false);
                Ok(RV::Val(self.bitint(x, to)))
            }
        }
    }

    // --- long double of 128 bits ---
    //
    // Its arithmetic, comparisons and conversions call the functions clang
    // calls on the target: those of libgcc (`__addtf3`...), which take and
    // give a `long double` in two integer registers (RISC-V 64, LoongArch),
    // two float registers (MIPS, SPARC64) or one vector register (AArch64,
    // through the image of [`Self::call_image`]), the doublewords in the
    // order of memory; on RISC-V 32 by address, the result written at the
    // address given first, as any value of more than 8 bytes; and on
    // SPARC64 those of its C library for the arithmetic, the comparisons and
    // the conversions of 64 bits or less (`_Qp_add`...), which take
    // addresses too. On s390x, those of the backend
    // ([`ryvex_codegen::s390x_quad`]) in the place of libgcc's, by address
    // too, and those of libgcc for `__int128`, which take and give both
    // types by address, as the convention passes them.

    /// Whether the functions of libgcc have a `long double` in float
    /// registers (MIPS, SPARC64, AArch64, x86-64 Android).
    fn quad_in_floats(&self) -> bool {
        matches!(self.conv, Conv::N64 | Conv::V9 | Conv::Aapcs64) || self.conv == Conv::SysV
    }

    /// SPARC64 (the functions of the C library), RISC-V 32 (those of
    /// libgcc) and s390x (those of the backend): a `long double` by
    /// address.
    fn quad_by_address(&self) -> bool {
        matches!(self.conv, Conv::V9 | Conv::Ilp32d | Conv::S390x)
    }

    /// The function of the library for an operation by address: that of
    /// the C library of SPARC64, that of the backend of s390x, else that
    /// of libgcc.
    fn by_address_name<'n>(&self, lib: &'n str, qp: &'n str) -> &'n str {
        match self.conv {
            Conv::V9 => qp,
            Conv::S390x => match S390xQuad::of_libgcc(lib) {
                Some(op) => op.name(),
                None => lib,
            },
            _ => lib,
        }
    }

    /// A call by name of a function of the compiler's library, with the
    /// halves of a `long double` at the indices of `quads` of its arguments
    /// and in its results with `quad_ret` (through the image of
    /// [`Self::call_image`] on AArch64, of [`Self::call_image_sysv`] on
    /// x86-64 Android); its results, of the types `rets`.
    fn call_library(&mut self, name: &str, args: Vec<Value>, quads: &[u32], rets: &[T], quad_ret: bool) -> Vec<Value> {
        if self.conv == Conv::Aapcs64 && (!quads.is_empty() || quad_ret) {
            let function = self.push(Inst::Addr(name.into()), Some(T::Ptr));
            return self.call_image(function, &args, quads, false, rets, quad_ret);
        }
        if self.conv == Conv::SysV && (!quads.is_empty() || quad_ret) {
            let function = self.push(Inst::Addr(name.into()), Some(T::Ptr));
            return self.call_image_sysv(function, &args, quads, rets, quad_ret).expect("no vector of 32 bytes");
        }
        let first = self.push(Inst::Call(name.into(), args, false), rets.first().copied());
        let mut results = vec![first];
        for (i, &t) in rets.iter().enumerate().skip(1) {
            results.push(self.push(Inst::Result(first, i as u32), Some(t)));
        }
        results.truncate(rets.len());
        results
    }

    /// The doublewords of a pair in the order of memory, as integers.
    fn memory_words(&self, p: Pair) -> [Value; 2] {
        if self.types.big_endian { [p.hi, p.lo] } else { [p.lo, p.hi] }
    }

    /// The pair of doublewords given in the order of memory.
    fn pair_of_memory_words(&self, a: Value, b: Value) -> Pair {
        if self.types.big_endian { Pair::new(b, a) } else { Pair::new(a, b) }
    }

    /// The arguments of a function of libgcc for a `long double`.
    fn quad_args(&mut self, p: Pair) -> Vec<Value> {
        let words = self.memory_words(p);
        if self.quad_in_floats() {
            words.iter().map(|&w| self.cast_ir(CastOp::Bitcast, w, T::F64)).collect()
        } else {
            words.to_vec()
        }
    }

    /// Calls a function of libgcc that gives a `long double`, with the
    /// halves of one at the indices of `quads` of its arguments.
    fn call_quad(&mut self, name: &str, args: Vec<Value>, quads: &[u32]) -> Pair {
        let t = if self.quad_in_floats() { T::F64 } else { T::I64 };
        let r = self.call_library(name, args, quads, &[t, t], true);
        let (a, b) = (self.cast_ir(CastOp::Bitcast, r[0], T::I64), self.cast_ir(CastOp::Bitcast, r[1], T::I64));
        self.pair_of_memory_words(a, b)
    }

    /// Calls a function of libgcc that gives an `__int128`, in the
    /// registers of one, the doublewords in the order of memory.
    fn call_giving_int128(&mut self, name: &str, args: Vec<Value>, quads: &[u32]) -> Pair {
        let r = self.call_library(name, args, quads, &[T::I64, T::I64], false);
        self.pair_of_memory_words(r[0], r[1])
    }

    /// Calls a function that writes a `long double` at the address it is
    /// given first: of the C library of SPARC64, of libgcc on RISC-V 32, of
    /// the backend on s390x; there, libgcc's for `__int128`, which write
    /// one or the other type.
    fn call_qp_giving(&mut self, name: &str, mut args: Vec<Value>) -> Pair {
        let out = self.slot(16, 16);
        args.insert(0, out);
        // libgcc's is the address of the result of C (sret), which a
        // definition of C gives back.
        let sret = self.conv == Conv::Ilp32d || self.conv == Conv::S390x && S390xQuad::of_name(name).is_none();
        self.push(Inst::Call(name.into(), args, sret), sret.then_some(T::Ptr));
        self.load_wide(LV { base: out, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 })
    }

    /// `x op y` on two `long double` of 128 bits.
    fn quad_arith(&mut self, op: ast::BinOp, x: Pair, y: Pair, x87: bool) -> Pair {
        let (lib, qp) = match op {
            ast::BinOp::Add => ("__addtf3", "_Qp_add"),
            ast::BinOp::Sub => ("__subtf3", "_Qp_sub"),
            ast::BinOp::Mul => ("__multf3", "_Qp_mul"),
            ast::BinOp::Div => ("__divtf3", "_Qp_div"),
            _ => unreachable!("the parser has no other operation on floats"),
        };
        if x87 {
            let op = match op {
                ast::BinOp::Add => X87::Add,
                ast::BinOp::Sub => X87::Sub,
                ast::BinOp::Mul => X87::Mul,
                _ => X87::Div,
            };
            let (a, b) = (self.spill(x), self.spill(y));
            return self.x87_giving(op, vec![a, b]);
        }
        if self.quad_by_address() {
            let (a, b) = (self.spill(x), self.spill(y));
            return self.call_qp_giving(self.by_address_name(lib, qp), vec![a, b]);
        }
        let mut args = self.quad_args(x);
        args.extend(self.quad_args(y));
        self.call_quad(lib, args, &[0, 2])
    }

    /// A comparison of two `long double` of 128 bits, as an `i8`: false for
    /// a NaN but with `!=`.
    fn quad_compare(&mut self, op: ast::BinOp, x: Pair, y: Pair, x87: bool) -> Value {
        if x87 || self.conv == Conv::S390x {
            // 0 when equal, 1 below, 2 above, 3 unordered.
            let (a, b) = (self.spill(x), self.spill(y));
            let r = if x87 {
                self.x87_call(X87::Cmp, vec![a, b], Some(T::I32))
            } else {
                self.push(Inst::Call(S390xQuad::Cmp.name().into(), vec![a, b], false), Some(T::I32))
            };
            let (r, cond, k) = match op {
                ast::BinOp::Eq => (r, ICond::Eq, 0),
                ast::BinOp::Ne => (r, ICond::Ne, 0),
                ast::BinOp::Lt => (r, ICond::Eq, 1),
                ast::BinOp::Le => (r, ICond::Ule, 1),
                ast::BinOp::Gt => (r, ICond::Eq, 2),
                _ => {
                    // Equal or above: the low bit clear.
                    let one = self.iconst(T::I32, 1);
                    (self.bin(IrBin::And, r, one), ICond::Eq, 0)
                }
            };
            let k = self.iconst(T::I32, k);
            return self.icmp(cond, r, k);
        }
        if self.conv == Conv::V9 {
            // The functions of the C library that say whether the
            // comparison holds, as clang calls them.
            let name = match op {
                ast::BinOp::Eq => "_Qp_feq",
                ast::BinOp::Ne => "_Qp_fne",
                ast::BinOp::Lt => "_Qp_flt",
                ast::BinOp::Le => "_Qp_fle",
                ast::BinOp::Gt => "_Qp_fgt",
                _ => "_Qp_fge",
            };
            let (a, b) = (self.spill(x), self.spill(y));
            let r = self.push(Inst::Call(name.into(), vec![a, b], false), Some(T::I32));
            let z = self.iconst(T::I32, 0);
            return self.icmp(ICond::Ne, r, z);
        }
        // libgcc: a number whose sign says the order, the unordered case
        // giving the one that makes the comparison false.
        let (name, cond) = match op {
            ast::BinOp::Eq => ("__eqtf2", ICond::Eq),
            ast::BinOp::Ne => ("__netf2", ICond::Ne),
            ast::BinOp::Lt => ("__lttf2", ICond::Slt),
            ast::BinOp::Le => ("__letf2", ICond::Sle),
            ast::BinOp::Gt => ("__gttf2", ICond::Sgt),
            _ => ("__getf2", ICond::Sge),
        };
        if self.quad_by_address() {
            let (a, b) = (self.spill(x), self.spill(y));
            let r = self.push(Inst::Call(name.into(), vec![a, b], false), Some(T::I32));
            let z = self.iconst(T::I32, 0);
            return self.icmp(cond, r, z);
        }
        let mut args = self.quad_args(x);
        args.extend(self.quad_args(y));
        let r = self.call_library(name, args, &[0, 2], &[T::I32], false)[0];
        let z = self.iconst(T::I32, 0);
        self.icmp(cond, r, z)
    }

    /// Whether a `long double` of 128 bits is not zero (a NaN is not), as
    /// an `i8`: its bits but the sign.
    fn quad_nonzero(&mut self, p: Pair, x87: bool) -> Value {
        if x87 {
            // The exponent, and the significand with its integer bit.
            let m = self.iconst(T::I64, 0x7fff);
            let e = self.bin(IrBin::And, p.hi, m);
            let any = self.bin(IrBin::Or, e, p.lo);
            let z = self.iconst(T::I64, 0);
            return self.icmp(ICond::Ne, any, z);
        }
        let one = self.iconst(T::I64, 1);
        let h = self.bin(IrBin::Shl, p.hi, one);
        let any = self.bin(IrBin::Or, h, p.lo);
        let z = self.iconst(T::I64, 0);
        self.icmp(ICond::Ne, any, z)
    }

    /// The opposite of a `long double` of 128 bits: its sign bit flipped.
    fn quad_neg(&mut self, p: Pair, x87: bool) -> Pair {
        let sign = self.iconst(T::I64, if x87 { 0x8000 } else { i64::MIN });
        Pair::new(p.lo, self.bin(IrBin::Xor, p.hi, sign))
    }

    /// A `long double` of 128 bits that is a constant (of x87: its bits
    /// as [`crate::quad`] gives them, which have the integer bit implicit).
    fn quad_const(&mut self, bits: u128, ty: &Type) -> Pair {
        int128::constant(self, crate::quad::memory(bits, self.types.quad_format(ty)))
    }

    /// The absolute value of a `long double` of 128 bits or of x87: its
    /// sign bit clear.
    fn quad_abs(&mut self, p: Pair, x87: bool) -> Pair {
        let m = self.iconst(T::I64, if x87 { 0x7fff } else { i64::MAX });
        Pair::new(p.lo, self.bin(IrBin::And, p.hi, m))
    }

    /// Whether a `long double` of 128 bits is of a class, read in its bits:
    /// an `i8`.
    fn quad_is(&mut self, p: Pair, class: FloatClass, x87: bool) -> Value {
        if x87 {
            return self.x87_is(p, class);
        }
        let inf = self.iconst(T::I64, 0x7fff_0000_0000_0000);
        let m = self.iconst(T::I64, i64::MAX);
        let zero = self.iconst(T::I64, 0);
        match class {
            FloatClass::Negative => self.icmp(ICond::Slt, p.hi, zero),
            FloatClass::Nan => {
                // The magnitude above that of an infinity.
                let hi = self.bin(IrBin::And, p.hi, m);
                let lo_set = self.icmp(ICond::Ne, p.lo, zero);
                let lo_set = self.cast_ir(CastOp::Zext, lo_set, T::I64);
                let hi = self.bin(IrBin::Or, hi, lo_set);
                self.icmp(ICond::Ugt, hi, inf)
            }
            FloatClass::Infinite => {
                // No bit of its fraction set.
                let hi = self.bin(IrBin::And, p.hi, m);
                let a = self.icmp(ICond::Eq, hi, inf);
                let b = self.icmp(ICond::Eq, p.lo, zero);
                self.bin(IrBin::And, a, b)
            }
            FloatClass::Zero => {
                let hi = self.bin(IrBin::And, p.hi, m);
                let any = self.bin(IrBin::Or, hi, p.lo);
                self.icmp(ICond::Eq, any, zero)
            }
            FloatClass::Finite | FloatClass::Normal | FloatClass::Subnormal => {
                let e = self.bin(IrBin::And, p.hi, inf);
                self.exponent_is(p, e, inf, class, false)
            }
        }
    }

    /// Whether a `long double` whose exponent bits are `e`, `top` when all
    /// are set, is finite, normal or subnormal: an `i8`.
    fn exponent_is(&mut self, p: Pair, e: Value, top: Value, class: FloatClass, x87: bool) -> Value {
        let zero = self.iconst(T::I64, 0);
        if class == FloatClass::Subnormal {
            let least = self.icmp(ICond::Eq, e, zero);
            let any = self.quad_nonzero(p, x87);
            return self.bin(IrBin::And, least, any);
        }
        let finite = self.icmp(ICond::Ne, e, top);
        if class == FloatClass::Finite {
            return finite;
        }
        let above = self.icmp(ICond::Ne, e, zero);
        self.bin(IrBin::And, finite, above)
    }

    /// Whether a float is of a class: an `i8`.
    fn float_is(&mut self, x: &RV, ty: &Type, class: FloatClass, loc: Loc) -> Result<Value> {
        let x = match *x {
            RV::Val(x) => x,
            RV::Wide(p) => return Ok(self.quad_is(p, class, self.types.is_x87(ty))),
            _ => return err(loc, "internal error: expected a scalar value"),
        };
        let t = self.ty(x);
        // The least normal number of the type; that of `_Float16`, whose value
        // is in a `float`, is 2^-14.
        let least = match t {
            _ if ty.is_half() => 2f64.powi(-14),
            T::F32 => f32::MIN_POSITIVE as f64,
            _ => f64::MIN_POSITIVE,
        };
        Ok(match class {
            FloatClass::Nan => self.fcmp(FCond::Ne, x, x),
            FloatClass::Infinite | FloatClass::Finite => {
                let a = self.fabs(x);
                let inf = self.fconst(t, f64::INFINITY);
                self.fcmp(if class == FloatClass::Infinite { FCond::Eq } else { FCond::Lt }, a, inf)
            }
            FloatClass::Normal => {
                let a = self.fabs(x);
                let least = self.fconst(t, least);
                let above = self.fcmp(FCond::Ge, a, least);
                let inf = self.fconst(t, f64::INFINITY);
                let finite = self.fcmp(FCond::Lt, a, inf);
                self.bin(IrBin::And, above, finite)
            }
            FloatClass::Subnormal => {
                let a = self.fabs(x);
                let least = self.fconst(t, least);
                let below = self.fcmp(FCond::Lt, a, least);
                let zero = self.fconst(t, 0.0);
                let any = self.fcmp(FCond::Ne, a, zero);
                self.bin(IrBin::And, below, any)
            }
            FloatClass::Zero => {
                let zero = self.fconst(t, 0.0);
                self.fcmp(FCond::Eq, x, zero)
            }
            FloatClass::Negative => {
                let it = if t == T::F32 { T::I32 } else { T::I64 };
                let bits = self.cast_ir(CastOp::Bitcast, x, it);
                let zero = self.iconst(it, 0);
                self.icmp(ICond::Slt, bits, zero)
            }
        })
    }

    /// The builtins that tell the class of a float, of every floating type:
    /// an `int`.
    fn classify(&mut self, op: Builtin, args: &[Expr], loc: Loc) -> Result<Value> {
        let mut vals = vec![];
        let half = args[0].ty.is_half();
        for a in args {
            vals.push(if self.types.is_quad(&a.ty) { RV::Wide(self.wide(a)?) } else { RV::Val(self.rval(a)?) });
        }
        if half {
            for (v, a) in vals.iter_mut().zip(args).filter(|(_, a)| a.ty.is_half()) {
                let RV::Val(x) = *v else { return err(a.loc, "internal error: expected a scalar value") };
                *v = RV::Val(self.widened_half(x, T::F32));
            }
        }
        let c = match op {
            Builtin::Unordered => {
                let a = self.float_is(&vals[0], &args[0].ty, FloatClass::Nan, loc)?;
                let b = self.float_is(&vals[1], &args[1].ty, FloatClass::Nan, loc)?;
                self.bin(IrBin::Or, a, b)
            }
            Builtin::LessGreater => {
                let (below, above) = match (&vals[0], &vals[1]) {
                    (&RV::Wide(x), &RV::Wide(y)) => {
                        let x87 = self.types.is_x87(&args[0].ty);
                        let below = self.quad_compare(ast::BinOp::Lt, x, y, x87);
                        (below, self.quad_compare(ast::BinOp::Gt, x, y, x87))
                    }
                    (&RV::Val(x), &RV::Val(y)) if self.def.strict_float => {
                        // By `==`, which raises no exception anywhere.
                        let (one, other) = (self.fcmp(FCond::Eq, x, x), self.fcmp(FCond::Eq, y, y));
                        let (ordered, equal) = (self.bin(IrBin::And, one, other), self.fcmp(FCond::Eq, x, y));
                        let c = self.bin(IrBin::Xor, ordered, equal);
                        return Ok(self.resize(c, T::I32, false));
                    }
                    (&RV::Val(x), &RV::Val(y)) => (self.fcmp(FCond::Lt, x, y), self.fcmp(FCond::Gt, x, y)),
                    _ => return err(loc, "internal error: two operands of two types"),
                };
                self.bin(IrBin::Or, below, above)
            }
            Builtin::Is(class) => self.float_is(&vals[0], &args[0].ty, class, loc)?,
            Builtin::IsInfSign => {
                let inf = self.float_is(&vals[0], &args[0].ty, FloatClass::Infinite, loc)?;
                let neg = self.float_is(&vals[0], &args[0].ty, FloatClass::Negative, loc)?;
                let (one, minus, zero) = (self.iconst(T::I32, 1), self.iconst(T::I32, -1), self.iconst(T::I32, 0));
                let sign = self.select(neg, minus, one);
                return Ok(self.select(inf, sign, zero));
            }
            Builtin::FpClassify => {
                let mut of = vec![];
                for v in &vals[1..] {
                    let RV::Val(v) = *v else { return err(loc, "internal error: expected a scalar value") };
                    of.push(v);
                }
                let [nan, inf, normal, subnormal, zero] = of[..] else { unreachable!("five values") };
                let mut out = subnormal;
                for (class, v) in [
                    (FloatClass::Normal, normal),
                    (FloatClass::Zero, zero),
                    (FloatClass::Infinite, inf),
                    (FloatClass::Nan, nan),
                ] {
                    let c = self.float_is(&vals[0], &args[0].ty, class, loc)?;
                    out = self.select(c, v, out);
                }
                return Ok(out);
            }
            _ => return err(loc, "internal error: not a class of floats"),
        };
        Ok(self.resize(c, T::I32, false))
    }

    /// A conversion from or to a `long double` of 128 bits.
    fn convert_quad(&mut self, v: RV, from: &Type, to: &Type, loc: Loc) -> Result<RV> {
        let (fq, tq) = (self.types.is_quad(from), self.types.is_quad(to));
        if fq && tq {
            let p = self.as_wide(v, from, loc)?;
            return match (self.types.is_x87(from), self.types.is_x87(to)) {
                (a, b) if a == b => Ok(RV::Wide(p)),
                // The value on the stack, after six values that fill the
                // integer registers; the result in xmm0.
                (true, _) => {
                    let mut args: Vec<Value> = (0..6).map(|_| self.iconst(T::I64, 0)).collect();
                    args.extend([p.lo, p.hi]);
                    Ok(RV::Wide(self.call_quad("__extendxftf2", args, &[])))
                }
                // The value in xmm0, the result in st0.
                _ => {
                    let args = self.quad_args(p);
                    self.call_library("__trunctfxf2", args, &[0], &[], false);
                    let at = self.x87_result();
                    Ok(RV::Wide(self.load_wide(complex::plain(at))))
                }
            };
        }
        // A float of 16 bits is a `double`; and one is made of a `double` that
        // keeps on which side of every middle the value is.
        if from.is_half() {
            let RV::Val(x) = v else { return err(loc, "internal error: expected a scalar value") };
            let x = self.widened_half(x, T::F64);
            return self.convert_quad(RV::Val(x), &Type::Double(false), to, loc);
        }
        if to.is_half() {
            let p = self.as_wide(v, from, loc)?;
            let x = self.quad_to_odd(p, self.types.is_x87(from));
            return Ok(RV::Val(self.rounded_half(x)));
        }
        if self.types.is_x87(if fq { from } else { to }) {
            return self.convert_x87(v, from, to, loc);
        }
        if tq {
            if from.is_wide_int() {
                let p = self.as_wide(v, from, loc)?;
                let name = if from.is_signed() { "__floattitf" } else { "__floatuntitf" };
                if self.conv == Conv::S390x {
                    // Both by address.
                    let a = self.spill(p);
                    return Ok(RV::Wide(self.call_qp_giving(name, vec![a])));
                }
                let args = self.memory_words(p).to_vec();
                return Ok(RV::Wide(self.call_quad(name, args, &[])));
            }
            let RV::Val(x) = v else { return err(loc, "internal error: expected a scalar value") };
            let by_address = self.quad_by_address();
            let p = if from.is_float() {
                let single = self.ty(x) == T::F32;
                match (by_address, single) {
                    (true, true) => self.call_qp_giving(self.by_address_name("__extendsftf2", "_Qp_stoq"), vec![x]),
                    (true, false) => self.call_qp_giving(self.by_address_name("__extenddftf2", "_Qp_dtoq"), vec![x]),
                    (false, true) => self.call_quad("__extendsftf2", vec![x], &[]),
                    (false, false) => self.call_quad("__extenddftf2", vec![x], &[]),
                }
            } else {
                // An integer of at most 32 bits as an `int` (or an
                // `unsigned`), the others as one of 64 bits, as clang does:
                // each converts exactly.
                let signed = from.is_signed() || from.is_pointer();
                let small = self.size(from) <= 4;
                let (t, signed) = if small { (T::I32, signed || self.size(from) < 4) } else { (T::I64, signed) };
                // SPARC64 wants the `int` extended to 64 bits by the caller.
                let t = if self.conv == Conv::V9 { T::I64 } else { t };
                let x = self.resize(x, t, from.is_signed());
                let (lib, qp) = match (small, signed) {
                    (true, true) => ("__floatsitf", "_Qp_itoq"),
                    (true, false) => ("__floatunsitf", "_Qp_uitoq"),
                    (false, true) => ("__floatditf", "_Qp_xtoq"),
                    (false, false) => ("__floatunditf", "_Qp_uxtoq"),
                };
                if by_address {
                    self.call_qp_giving(self.by_address_name(lib, qp), vec![x])
                } else {
                    self.call_quad(lib, vec![x], &[])
                }
            };
            return Ok(RV::Wide(p));
        }
        let p = self.as_wide(v, from, loc)?;
        if to.is_bool() {
            return Ok(RV::Val(self.quad_nonzero(p, false)));
        }
        if to.is_wide_int() {
            let name = if to.is_signed() { "__fixtfti" } else { "__fixunstfti" };
            if self.conv == Conv::S390x {
                // Both by address: the `__int128` written at the address
                // given first.
                let a = self.spill(p);
                return Ok(RV::Wide(self.call_qp_giving(name, vec![a])));
            }
            let args = self.quad_args(p);
            let r = self.call_giving_int128(name, args, &[0]);
            return Ok(RV::Wide(self.bitint_wide(r, to)));
        }
        let want = vt(to);
        // AArch64: clang converts to an unsigned type narrower than `int`
        // as to `int` (out of its range, the bits are the same).
        let signed = to.is_signed() || (self.conv == Conv::Aapcs64 && matches!(want, T::I8 | T::I16));
        let (lib, qp, t) = match (want, signed) {
            (T::F32, _) => ("__trunctfsf2", "_Qp_qtos", T::F32),
            (T::F64, _) => ("__trunctfdf2", "_Qp_qtod", T::F64),
            (T::I64 | T::Ptr, true) => ("__fixtfdi", "_Qp_qtox", T::I64),
            (T::I64 | T::Ptr, false) => ("__fixunstfdi", "_Qp_qtoux", T::I64),
            (_, true) => ("__fixtfsi", "_Qp_qtoi", T::I32),
            (_, false) => ("__fixunstfsi", "_Qp_qtoui", T::I32),
        };
        let r = if self.quad_by_address() {
            let a = self.spill(p);
            let name = self.by_address_name(lib, qp);
            self.push(Inst::Call(name.into(), vec![a], false), Some(t))
        } else {
            let args = self.quad_args(p);
            self.call_library(lib, args, &[0], &[t], false)[0]
        };
        Ok(RV::Val(if t.is_float() { r } else { self.resize(r, want, to.is_signed()) }))
    }

    // --- long double of x87 ---
    //
    // x86-64 and i686 Linux: its arithmetic, comparisons and conversions
    // call the functions of the backend for it ([`ryvex_codegen::x87`]),
    // which read and write their operands in memory: a value goes to a
    // slot of its own ([`Self::spill`]), a result comes from one. Its sign
    // and its class are read in its bits: the sign and the exponent in the
    // 16 low bits of the high word, whose other bits are padding, the
    // significand, its integer bit included, in the low word. The
    // conversions from and to `__int128` call libgcc's, as clang does
    // (`__floattixf`, `__fixxfti`...), with the C convention: the value
    // whole on the stack, the result in st0.

    /// Calls a function of the backend for the `long double` of x87.
    fn x87_call(&mut self, op: X87, args: Vec<Value>, ret: Option<T>) -> Value {
        self.push(Inst::Call(op.name().into(), args, false), ret)
    }

    /// Calls one that writes a `long double` at the address given first:
    /// the value it wrote.
    fn x87_giving(&mut self, op: X87, mut args: Vec<Value>) -> Pair {
        let out = self.slot(16, 16);
        args.insert(0, out);
        self.x87_call(op, args, None);
        self.load_wide(LV { base: out, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 })
    }

    /// The `long double` a call just returned in st0, in a slot of its
    /// own: its address.
    fn x87_result(&mut self) -> Value {
        let out = self.slot(16, 16);
        self.x87_call(X87::Result, vec![out], None);
        out
    }

    /// A scalar in a slot of its own: its address.
    fn spill_scalar(&mut self, x: Value) -> Value {
        let tmp = self.slot(8, 8);
        self.store(x, tmp, 0);
        tmp
    }

    /// Whether a `long double` of x87 is of a class, read in its bits: an
    /// `i8`. The exponent all ones is an infinity when the significand is
    /// its integer bit alone, else a NaN (or an encoding x87 takes for one).
    fn x87_is(&mut self, p: Pair, class: FloatClass) -> Value {
        let m = self.iconst(T::I64, 0x7fff);
        let e = self.bin(IrBin::And, p.hi, m);
        match class {
            FloatClass::Negative => {
                let sign = self.iconst(T::I64, 0x8000);
                let sign = self.bin(IrBin::And, p.hi, sign);
                let zero = self.iconst(T::I64, 0);
                self.icmp(ICond::Ne, sign, zero)
            }
            FloatClass::Nan | FloatClass::Infinite => {
                let top = self.icmp(ICond::Eq, e, m);
                let integer = self.iconst(T::I64, i64::MIN);
                let cond = if class == FloatClass::Nan { ICond::Ne } else { ICond::Eq };
                let bare = self.icmp(cond, p.lo, integer);
                self.bin(IrBin::And, top, bare)
            }
            FloatClass::Zero => {
                let any = self.quad_nonzero(p, true);
                let one = self.iconst(T::I8, 1);
                self.bin(IrBin::Xor, any, one)
            }
            FloatClass::Finite | FloatClass::Normal | FloatClass::Subnormal => self.exponent_is(p, e, m, class, true),
        }
    }

    /// A conversion from or to a `long double` of x87.
    fn convert_x87(&mut self, v: RV, from: &Type, to: &Type, loc: Loc) -> Result<RV> {
        if self.types.is_quad(to) {
            if from.is_wide_int() {
                let p = self.as_wide(v, from, loc)?;
                let name = if from.is_signed() { "__floattixf" } else { "__floatuntixf" };
                self.push(Inst::Call(name.into(), vec![p.lo, p.hi], false), None);
                return Ok(RV::Mem(self.x87_result()));
            }
            let RV::Val(x) = v else { return err(loc, "internal error: expected a scalar value") };
            let (op, x) = if from.is_float() {
                (if self.ty(x) == T::F32 { X87::FromF32 } else { X87::FromF64 }, x)
            } else {
                // An integer of at most 32 bits as an `int`, an `unsigned`
                // as a `long long`: each converts exactly.
                let (size, signed) = (self.size(from), from.is_signed());
                if size < 4 || size == 4 && signed {
                    (X87::FromI32, self.resize(x, T::I32, signed))
                } else if size == 4 || signed {
                    (X87::FromI64, self.resize(x, T::I64, signed))
                } else {
                    (X87::FromU64, self.resize(x, T::I64, false))
                }
            };
            let a = self.spill_scalar(x);
            return Ok(RV::Wide(self.x87_giving(op, vec![a])));
        }
        let p = self.as_wide(v, from, loc)?;
        if to.is_bool() {
            return Ok(RV::Val(self.quad_nonzero(p, true)));
        }
        if to.is_wide_int() {
            // The value on the stack, after six values that fill the
            // integer registers; the result in rax and rdx.
            let name = if to.is_signed() { "__fixxfti" } else { "__fixunsxfti" };
            let mut args: Vec<Value> = (0..6).map(|_| self.iconst(T::I64, 0)).collect();
            args.extend([p.lo, p.hi]);
            let lo = self.push(Inst::Call(name.into(), args, false), Some(T::I64));
            let hi = self.push(Inst::Result(lo, 1), Some(T::I64));
            return Ok(RV::Wide(self.bitint_wide(Pair::new(lo, hi), to)));
        }
        let want = vt(to);
        // An `unsigned` through a `long long`, a narrower integer through
        // an `int`, as clang does: the same bits where the value fits.
        let (op, t) = match want {
            T::F32 => (X87::ToF32, T::F32),
            T::F64 => (X87::ToF64, T::F64),
            T::I64 | T::Ptr if to.is_signed() => (X87::ToI64, T::I64),
            T::I64 | T::Ptr => (X87::ToU64, T::I64),
            T::I32 if !to.is_signed() => (X87::ToI64, T::I64),
            _ => (X87::ToI32, T::I32),
        };
        let a = self.spill(p);
        let out = self.slot(8, 8);
        self.x87_call(op, vec![out, a], None);
        let r = self.load(t, out, 0);
        Ok(RV::Val(if t.is_float() { r } else { self.resize(r, want, to.is_signed()) }))
    }

    /// An arithmetic operation on operands of type `ty`, `__int128` or
    /// another integer of two words: a shift by the low word of the count, a
    /// division by a function of the module.
    fn arith_wide(&mut self, op: ast::BinOp, x: Pair, y: Pair, ty: &Type) -> Pair {
        let signed = ty.is_signed();
        let r = match op {
            ast::BinOp::Add => int128::add(self, x, y),
            ast::BinOp::Sub => int128::sub(self, x, y),
            ast::BinOp::Mul => int128::mul(self, x, y),
            ast::BinOp::And => int128::bitwise(self, IrBin::And, x, y),
            ast::BinOp::Or => int128::bitwise(self, IrBin::Or, x, y),
            ast::BinOp::Xor => int128::bitwise(self, IrBin::Xor, x, y),
            ast::BinOp::Shl => int128::shift(self, IrBin::Shl, x, y.lo),
            ast::BinOp::Shr => int128::shift(self, if signed { IrBin::AShr } else { IrBin::LShr }, x, y.lo),
            ast::BinOp::Div | ast::BinOp::Rem => {
                let h = if signed { Helper::SDivMod } else { Helper::UDivMod };
                let rem = self.iconst(T::I32, i64::from(op == ast::BinOp::Rem));
                self.call_helper_pair(h, vec![x.lo, x.hi, y.lo, y.hi, rem])
            }
            _ => unreachable!("comparisons are handled apart"),
        };
        self.bitint_wide(r, ty)
    }

    /// An arithmetic operation on operands of the C type `ty`, `__int128`
    /// or not.
    fn arith_rv(&mut self, op: ast::BinOp, x: RV, y: RV, ty: &Type, loc: Loc) -> Result<RV> {
        if self.types.is_quad(ty) {
            let (a, b) = (self.as_wide(x, ty, loc)?, self.as_wide(y, ty, loc)?);
            return Ok(RV::Wide(self.quad_arith(op, a, b, self.types.is_x87(ty))));
        }
        if ty.is_wide_int() {
            let (a, b) = (self.as_wide(x, ty, loc)?, self.as_wide(y, ty, loc)?);
            return Ok(RV::Wide(self.arith_wide(op, a, b, ty)));
        }
        match (x, y) {
            (RV::Val(a), RV::Val(b)) => Ok(RV::Val(self.arith_c(op, a, b, ty))),
            _ => err(loc, "internal error: expected a scalar value"),
        }
    }

    /// Refuses a structure with `_Atomic` members as a parameter, an
    /// argument or a result: GCC passes it as one without `_Atomic`, clang
    /// on several targets in another way.
    fn check_by_value(&self, t: &Type, loc: Loc) -> Result<()> {
        if t.is_record() && self.types.holds_atomic(t) {
            let name = self.types.name(t);
            return err(loc, format!("passing '{name}', which has _Atomic members, by value is not supported"));
        }
        Ok(())
    }

    // --- Function ---

    fn run(&mut self) -> Result<()> {
        let def = self.def;
        let fty = def.ty.clone();
        let entry = self.func.add_block();
        self.cur = entry;
        for t in fty.params.iter().chain([&fty.ret]) {
            self.check_by_value(t, def.loc)?;
        }
        // The parameters are received on the line of the function.
        self.at(def.loc);
        // Windows on ARM64 and ARMv7 pass the named parameters of a function
        // with variable arguments otherwise than those of the others.
        let all_integers = self.own.variadic_all_integers() || self.own.variadic_base();
        let types = self.params_apart(&fty.params);
        // Which parameter each value of these types is, or is a part of,
        // and at which byte.
        let mut places = vec![];
        for (i, t) in fty.params.iter().enumerate() {
            places.push((i, 0));
            if let Some(part) = self.apart(t, false) {
                places.push((i, self.types.size(part) as i64));
            }
        }
        let named = (fty.variadic && all_integers).then_some(types.len());
        let mut sig = abi::signature(&types, &fty.ret, self.own, self.types, named, false);
        if !fty.variadic {
            abi::whole_vectors(&mut sig, &types, &fty.ret, self.own, self.types);
        }
        self.ret_class = sig.ret.clone();
        self.func.conv = match fty.conv {
            ryvex_ir::Conv::Regparm(n) => abi::regparm(n, &types, &sig, self.types).or_else(|why| err(def.loc, why))?,
            conv => conv,
        };
        self.func.linkage = def.linkage;
        self.func.inline = def.inline;
        self.func.strict_float = def.strict_float;
        self.func.entry = def.entry;
        self.func.code_align = self.unit.code_aligns.get(def.origin()).copied().unwrap_or(0);
        self.apart |= sig.words_in_pieces() || fty.params.iter().any(bit_word);
        self.func.ret = sig.ir_ret;
        self.func.extra_rets = sig.extra_rets.clone();
        // Every local gets its slot first; parameters passed by address use
        // the caller's copy.
        let mut slots = vec![];
        // An array of variable length has a slot for its address.
        for l in &def.locals {
            let size = if l.ty.is_vla() { 8 } else { self.types.size(&l.ty) };
            // An array has its own bytes only, which the size of the
            // object (`__builtin_object_size`, [`crate::fortify`]) follows
            // as clang's; the other objects a multiple of 8, where the
            // calling conventions write whole registers.
            let size = if l.ty.is_array() { size } else { size.next_multiple_of(8) };
            slots.push(Some(size.max(1)));
        }
        // Where `va_list` is a pointer, the named parameters are received as
        // those of any function, and the variable arguments as words after
        // them.
        let words = (fty.variadic && self.own.va_list_is_pointer()).then(|| abi::variadic_words(self.own, &sig));
        // AArch64 has the hidden pointer in x8, before every register.
        let x8 = fty.variadic && words.is_none() && sig.sret && self.own == Conv::Aapcs64;
        self.func.params = match &words {
            Some(w) => w.params.clone(),
            None if fty.variadic => x8.then_some(T::Ptr).into_iter().chain(abi::variadic_params(self.own)).collect(),
            None => sig.ir_params.clone(),
        };
        // Elsewhere a variadic function receives the hidden pointer in its
        // first slot.
        self.func.sret = sig.sret && (!fty.variadic || words.is_some() || x8);
        // AArch64 Linux and x86-64 Android: the `long double` of 128 bits
        // each whole in a vector register (a vector of 16 bytes too, on
        // AArch64 and x86-64), and every vector register whole for a
        // function with variable arguments, whose `va_list` may meet one.
        let (quads, quad_ret) = abi::quads(&fty.params, &fty.ret, &sig, self.own, self.types);
        self.func.quad_ret = quad_ret;
        self.func.quads = match &words {
            None if fty.variadic && abi::fpr_halves(self.own) == 2 => {
                let first = usize::from(x8) + abi::gpr_count(self.own);
                (0..abi::fpr_count(self.own)).map(|j| (first + 2 * j) as u32).collect()
            }
            None if !fty.variadic => quads,
            _ => vec![],
        };
        if (self.own, self.conv) == (Conv::SysV, Conv::Win64)
            && (fty.variadic || !self.func.quads.is_empty() || quad_ret)
        {
            return err(
                def.loc,
                "a function 'sysv_abi' with variable arguments, or with a vector of 16 bytes among its floats, is not \
                 supported on Windows",
            );
        }
        let received: Vec<Value> = (0..self.func.params.len() as u32)
            .map(|i| self.push(Inst::Param(i), Some(self.func.params[i as usize])))
            .collect();
        // The values in the order of the parameters, where the convention
        // has them in another (ELFv2; x86-64 with a structure or an
        // `__int128` on the stack). A function with variable arguments that
        // receives every register and stack word finds them itself.
        let order = match &words {
            Some(w) => &w.order,
            None if fty.variadic => &vec![],
            None => &sig.order,
        };
        let incoming: Vec<Value> =
            if order.is_empty() { received.clone() } else { order.iter().map(|&i| received[i]).collect() };
        for (i, l) in def.locals.iter().enumerate() {
            let size = slots[i].expect("set");
            let align = if l.ty.is_vla() { 8 } else { self.types.named_align(&l.ty, l.named_align).max(l.align) };
            if size > u64::from(u32::MAX) {
                return err(l.loc, "a local variable of 4 GiB or more is not supported");
            }
            self.check_local_align(align, l.loc)?;
            let s = self.slot(size, align);
            self.locals.push(s);
        }
        // The parameters are declared before they are received.
        for &p in &def.params {
            self.declare_local(p as usize);
        }
        if fty.variadic && words.is_none() {
            if x8 {
                self.sret = Some(incoming[0]);
            }
            self.variadic_entry(&sig, &incoming[usize::from(x8)..])?;
        } else {
            let mut k = 0;
            if sig.sret {
                self.sret = Some(incoming[0]);
                k = 1;
            }
            for (pi, class) in sig.params.iter().enumerate() {
                k += sig.pads[pi].len();
                let (param, at) = places[pi];
                let local = def.params[param] as usize;
                let lty = def.locals[local].ty.value().clone();
                let lty = self.apart(&lty, false).cloned().unwrap_or(lty);
                let slot = self.locals[local];
                match class {
                    Class::Ignore | Class::X87 => {}
                    Class::Scalar(_) => {
                        // A parameter of an old-style definition comes
                        // promoted, and is converted to its type.
                        let pty = &types[pi];
                        let v = if *pty != lty && pty.is_arith() && lty.is_arith() {
                            let v = self.resize_param(incoming[k], pty);
                            self.conv(v, pty, &lty)
                        } else {
                            self.resize_param(incoming[k], &lty)
                        };
                        // `T *restrict p`.
                        let index = if order.is_empty() { k } else { order[k] };
                        if def.locals[local].quals.restrict & 1 != 0 && self.func.params[index] == T::Ptr {
                            self.func.noalias.push(index as u32);
                        }
                        self.store(v, slot, at);
                        k += 1;
                    }
                    Class::Pieces(ps) => {
                        for (_, off) in ps {
                            self.store_member(incoming[k], &lty, slot, at, *off);
                            k += 1;
                        }
                    }
                    // Its bytes, 8 by 8, into a slot of whole words.
                    Class::Stack(words) => {
                        for w in 0..*words {
                            self.store_piece(incoming[k], slot, 8 * w as i64, 0);
                            k += 1;
                        }
                    }
                    Class::Narrow(t) => {
                        let v = self.cast_ir(CastOp::Trunc, incoming[k], *t);
                        self.store_piece(v, slot, 0, 0);
                        k += 1;
                    }
                    Class::Right(n) => {
                        let v = self.right_to_memory(incoming[k], *n);
                        self.store_piece(v, slot, 0, 0);
                        k += 1;
                    }
                    Class::Indirect => {
                        self.locals[local] = incoming[k];
                        k += 1;
                    }
                }
            }
            self.func.noalias.sort_unstable();
            if let Some(w) = words {
                // The words of the registers right below the arguments on
                // the stack, as the convention keeps them.
                let args = self.push(Inst::StackArgs(w.below), Some(T::Ptr));
                self.below = w.below;
                let size = i64::from(w.word.bytes());
                for (k, &v) in received[w.first..w.first + w.count].iter().enumerate() {
                    self.store(v, args, i64::from(w.start) + size * k as i64);
                }
                self.va_words = Some(self.ptr_add_const(args, w.start as i64));
            }
        }
        let body = self.new_block();
        self.jump_from_entry(body);
        // The outermost compound statement is the scope of the parameters.
        match &def.body {
            Stmt::Block(stmts) => self.block(stmts)?,
            s => self.stmt(s)?,
        }
        // Falling off the end: main gives 0, others an unspecified value.
        self.at(def.end);
        self.default_return();
        self.begin_locals();
        Ok(())
    }

    /// Each time the code passes by the declaration of a local, the local
    /// begins again, without a value (C17 6.2.4p6). Where it may pass
    /// several times, a scalar without an initializer is made zero there, if
    /// it has only loads and stores: once the optimizer has it in registers,
    /// what one turn of a loop left in it does not live to the next, nor
    /// through the jumps of an interpreter, whose instructions each have
    /// variables of their own. One whose address is taken is left alone: it
    /// stays in memory, where the zero would cost a store.
    fn begin_locals(&mut self) {
        if self.begun.is_empty() {
            return;
        }
        // The type each of these slots is read and written with, or none
        // for one used otherwise, or as several types.
        let mut types: HashMap<Value, Option<Option<T>>> = self.begun.iter().map(|b| (b.0, None)).collect();
        for &v in self.func.blocks.iter().flat_map(|b| &b.insts) {
            let mut access = |slot: Value, ty: Option<T>| {
                if let Some(t) = types.get_mut(&slot) {
                    *t = Some(if t.is_none_or(|t| t == ty) { ty } else { None });
                }
            };
            match self.func.inst(v) {
                Inst::Load(a, 0) => access(*a, self.func.ty(v)),
                Inst::Store(x, a, 0) => {
                    access(*a, self.func.ty(*x));
                    access(*x, None);
                }
                Inst::Debug(..) => {}
                inst => inst.for_each_arg(|a| access(a, None)),
            }
        }
        for (slot, block, after) in std::mem::take(&mut self.begun) {
            let zero = match types[&slot].flatten() {
                Some(t) if t.is_float() => Inst::Fconst(0.0),
                Some(t) if t.is_int() || t == T::Ptr => Inst::Iconst(0),
                _ => continue,
            };
            let zero = self.func.add_inst(zero, types[&slot].flatten());
            let store = self.func.add_inst(Inst::Store(zero, slot, 0), None);
            let insts = &mut self.func.blocks[block.index()].insts;
            let at = after.map_or(0, |v| 1 + insts.iter().position(|&x| x == v).expect("still there"));
            insts.splice(at..at, [zero, store]);
        }
    }

    fn jump_from_entry(&mut self, body: Block) {
        self.func.blocks[0].term = Term::Jump(body);
        self.cur = body;
    }

    /// The value of a parameter received as an `i32`, to the width of its
    /// type.
    fn resize_param(&mut self, v: Value, ty: &Type) -> Value {
        let want = vt(ty);
        match self.ty(v) {
            t if t == want => v,
            _ if ty.is_half() => self.half_received(v),
            T::I64 if want == T::Ptr => self.cast_ir(CastOp::Bitcast, v, T::Ptr),
            T::F64 if want == T::F32 => {
                let i = self.cast_ir(CastOp::Bitcast, v, T::I64);
                let i = self.cast_ir(CastOp::Trunc, i, T::I32);
                self.cast_ir(CastOp::Bitcast, i, T::F32)
            }
            // A float received as its bits (the functions with variable
            // arguments of Windows on ARM64; ARMv7).
            T::I64 if want == T::F64 => self.cast_ir(CastOp::Bitcast, v, T::F64),
            T::I32 if want == T::F32 => self.cast_ir(CastOp::Bitcast, v, T::F32),
            T::I64 if want == T::F32 => {
                let i = self.cast_ir(CastOp::Trunc, v, T::I32);
                self.cast_ir(CastOp::Bitcast, i, T::F32)
            }
            _ => self.resize(v, want, ty.is_signed()),
        }
    }

    fn default_return(&mut self) {
        if self.ret_class == Class::X87 {
            // A zero in st0: the caller takes a value from there.
            let zero = self.slot(16, 16);
            let z = self.iconst(T::I64, 0);
            self.store(z, zero, 0);
            self.store(z, zero, 8);
            self.x87_call(X87::Return, vec![zero], None);
            if self.def.ty.ret.is_complex() {
                self.x87_call(X87::Return, vec![zero], None);
            }
            self.term(Term::Ret(None));
            return;
        }
        let extras = self.func.extra_rets.clone();
        for (i, t) in extras.iter().enumerate() {
            let z = self.zero_of(*t);
            self.push(Inst::RetExtra(i as u32 + 1, z), None);
        }
        let v = match self.func.ret {
            None => None,
            Some(T::Ptr) if self.sret.is_some() => self.sret,
            Some(t) => Some(self.zero_of(t)),
        };
        self.term(Term::Ret(v));
    }

    /// The entry of a function with variable arguments: its fixed
    /// parameters from the registers and stack words received, and the
    /// save areas `va_start` points into.
    fn variadic_entry(&mut self, sig: &abi::Sig, incoming: &[Value]) -> Result<()> {
        let def = self.def;
        let stack = self.push(Inst::StackArgs(0), Some(T::Ptr));
        self.in_stack = Some(stack);
        let mut slots = abi::Slots::new(self.conv);
        if sig.sret && self.conv != Conv::Aapcs64 {
            let s = slots.scalar(T::Ptr);
            self.sret = Some(self.received(incoming, s, T::Ptr, def.loc)?);
        }
        for (pi, class) in sig.params.iter().enumerate() {
            let local = def.params[pi] as usize;
            let lty = def.locals[local].ty.value().clone();
            let slot = self.locals[local];
            // AArch64: an aggregate of floats that found too few registers
            // is on the stack, and no later float takes those left. Its
            // class has the doublewords of its bytes, which may be few
            // enough for them.
            if self.conv == Conv::Aapcs64 && sig.pads[pi].contains(&T::F64) {
                slots.no_more_floats();
            }
            match class {
                Class::Ignore => {}
                Class::Scalar(t) => {
                    let s = slots.scalar(*t);
                    let v = self.received(incoming, s, *t, def.loc)?;
                    let v = self.resize_param(v, &lty);
                    self.store(v, slot, 0);
                }
                Class::Pieces(ps) if abi::quad_members(&def.ty.params[pi], self.conv, self.types) > 0 => {
                    let n = abi::quad_members(&def.ty.params[pi], self.conv, self.types);
                    for (k, halves) in slots.quads(n).into_iter().enumerate() {
                        for (h, s) in halves.into_iter().enumerate() {
                            let v = self.received(incoming, s, T::F64, def.loc)?;
                            self.store_piece(v, slot, ps[2 * k + h].1 as i64, 0);
                        }
                    }
                }
                // x86-64: a `long double` of x87 on the stack, at a
                // multiple of 16 bytes.
                Class::Pieces(ps) if self.types.is_x87(&lty) => {
                    let first = slots.stack_from(2, true);
                    for (k, &(t, off)) in ps.iter().enumerate() {
                        let v = self.received(incoming, Slot::Stack(first + k), t, def.loc)?;
                        self.store(v, slot, off as i64);
                    }
                }
                Class::Pieces(ps) => {
                    let kinds: Vec<T> = ps.iter().map(|p| p.0).collect();
                    // One piece is placed as a scalar is.
                    let places = if abi::as_int128(&lty, self.conv) || abi::even_pair(&lty, self.conv, self.types) {
                        Some(slots.int128().to_vec())
                    } else if let [t] = kinds[..] {
                        Some(vec![slots.scalar(t)])
                    } else {
                        slots.pieces(&kinds)
                    };
                    if let Some(places) = places {
                        for (&(t, off), s) in ps.iter().zip(places) {
                            let v = self.received(incoming, s, t, def.loc)?;
                            self.store_member(v, &lty, slot, 0, off);
                        }
                    } else {
                        self.locals[local] = self.received_whole(incoming, &mut slots, &lty, def.loc)?;
                    }
                }
                Class::Stack(_) => {
                    self.locals[local] = self.received_whole(incoming, &mut slots, &lty, def.loc)?;
                }
                Class::Indirect if abi::whole_on_the_stack(&lty, self.conv, self.types) => {
                    self.locals[local] = self.received_whole(incoming, &mut slots, &lty, def.loc)?;
                }
                Class::Narrow(t) => {
                    let s = slots.scalar(T::I64);
                    let v = self.received(incoming, s, T::I64, def.loc)?;
                    let v = self.cast_ir(CastOp::Trunc, v, *t);
                    self.store_piece(v, slot, 0, 0);
                }
                Class::Right(_) | Class::X87 => return err(def.loc, "internal error: a parameter of the wrong kind"),
                Class::Indirect => {
                    let s = slots.scalar(T::Ptr);
                    self.locals[local] = self.received(incoming, s, T::Ptr, def.loc)?;
                }
            }
        }
        let (fixed_gpr, fixed_fpr, fixed_stack) = slots.taken();
        let (ng, nf) = (abi::gpr_count(self.conv), abi::fpr_count(self.conv));
        let own = self.func.cpu.as_deref().and_then(cpu::Features::parse_names);
        let vectors = !own.unwrap_or_else(cpu::current).has(cpu::Features::NO_SSE);
        let save = match self.conv {
            Conv::SysV => {
                // The registers of SSE whole, as `va_arg` of a vector of 16
                // bytes reads them, unless the code leaves them alone.
                let area = self.slot(48 + 16 * 8, 16);
                for (i, &v) in incoming[..ng].iter().enumerate() {
                    self.store(v, area, 8 * i as i64);
                }
                for j in 0..if vectors { 2 * nf } else { 0 } {
                    self.store(incoming[ng + j], area, 48 + 8 * j as i64);
                }
                VaSave { gpr: area, fpr: area, stack, fixed_gpr, fixed_fpr, fixed_stack }
            }
            Conv::Aapcs64 => {
                let gpr = self.slot(8 * ng as u64, 16);
                for (i, &v) in incoming[..ng].iter().enumerate() {
                    self.store(v, gpr, 8 * i as i64);
                }
                // The vector registers whole, as `va_arg` of a `long
                // double` reads them, unless the code leaves them alone.
                let fpr = if vectors && nf > 0 { self.slot(16 * nf as u64, 16) } else { gpr };
                for j in 0..if vectors { 2 * nf } else { 0 } {
                    self.store(incoming[ng + j], fpr, 8 * j as i64);
                }
                VaSave { gpr, fpr, stack, fixed_gpr, fixed_fpr, fixed_stack }
            }
            Conv::S390x => {
                // The save area as the convention lays it out, which
                // `va_list` points to: %r2 to %r6 from 16, the four float
                // registers from 128.
                let area = self.slot(160, 8);
                for (i, &v) in incoming[..ng].iter().enumerate() {
                    self.store(v, area, 16 + 8 * i as i64);
                }
                for j in 0..nf {
                    self.store(incoming[ng + j], area, 128 + 8 * j as i64);
                }
                VaSave { gpr: area, fpr: area, stack, fixed_gpr, fixed_fpr, fixed_stack }
            }
            _ => unreachable!("`va_list` is a pointer"),
        };
        self.va = Some(save);
        Ok(())
    }

    /// A structure a function with variable arguments received whole on
    /// the stack, as it is in memory: the address of its copy.
    fn received_whole(&mut self, incoming: &[Value], slots: &mut abi::Slots, ty: &Type, loc: Loc) -> Result<Value> {
        let words = self.size(ty).div_ceil(8) as usize;
        let align = self.types.align(ty).max(8);
        let first = slots.stack_from(words, abi::stack_even(ty, self.conv, self.types));
        let image = self.slot(8 * words as u64, align);
        for w in 0..words {
            let v = self.received(incoming, Slot::Stack(first + w), T::I64, loc)?;
            self.store(v, image, 8 * w as i64);
        }
        Ok(image)
    }

    /// The value a function with variable arguments received in a slot, as
    /// a value of type `t`.
    fn received(&mut self, incoming: &[Value], slot: Slot, t: T, loc: Loc) -> Result<Value> {
        let v = match (slot, self.in_stack) {
            // A word of the stack, read where the caller left it.
            (Slot::Stack(i), Some(stack)) => self.load(T::I64, stack, 8 * i as i64),
            _ => match incoming.get(abi::variadic_index(slot, self.conv)) {
                Some(&v) => v,
                None => return err(loc, "internal error: a parameter in no register"),
            },
        };
        Ok(match (self.ty(v), t) {
            (a, b) if a == b => v,
            (T::I64, T::Ptr) => self.cast_ir(CastOp::Bitcast, v, T::Ptr),
            (T::I64, T::I32) => self.cast_ir(CastOp::Trunc, v, T::I32),
            (T::I64, T::F64) => self.cast_ir(CastOp::Bitcast, v, T::F64),
            (T::I64, T::F32) => {
                let i = self.cast_ir(CastOp::Trunc, v, T::I32);
                self.cast_ir(CastOp::Bitcast, i, T::F32)
            }
            (T::F64, T::F32) => {
                let mut i = self.cast_ir(CastOp::Bitcast, v, T::I64);
                if self.conv == Conv::S390x {
                    // A `float` is in the upper half of its register.
                    let half = self.iconst(T::I64, 32);
                    i = self.bin(IrBin::LShr, i, half);
                }
                let i = self.cast_ir(CastOp::Trunc, i, T::I32);
                self.cast_ir(CastOp::Bitcast, i, T::F32)
            }
            (T::F64, T::I32) | (T::F64, T::I64) | (T::F64, T::Ptr) => {
                let i = self.cast_ir(CastOp::Bitcast, v, T::I64);
                self.resize(i, t, false)
            }
            _ => v,
        })
    }

    // --- Statements ---

    fn label_block(&mut self, name: &Rc<str>) -> Block {
        if let Some(b) = self.labels.get(name) {
            return *b;
        }
        let b = self.new_block();
        self.labels.insert(name.clone(), b);
        b
    }

    /// `goto *e`, `e` being the number `number`, from the scopes `within`:
    /// a switch on the numbers of the labels whose address is taken. The
    /// `goto`s of the same scopes share one switch, whose edges would
    /// otherwise be as many as the `goto`s times the labels (tens of
    /// thousands in a large interpreter); the backends that have tables of
    /// jumps write it again at the end of each `goto`
    /// ([`ryvex_codegen::switches`]). A number that is no label's
    /// stops the program, as does one the `goto` cannot go to
    /// ([`Label::reached_from`]).
    fn dispatch(&mut self, number: Value, within: &[Within]) -> Result<()> {
        if let Some(&(_, block, slot)) = self.dispatches.iter().find(|d| d.0 == within) {
            self.store(number, slot, 0);
            self.jump(block);
            return Ok(());
        }
        let t = self.ty(number);
        let slot = self.slot(8, 8);
        let block = self.new_block();
        self.dispatches.push((within.to_vec(), block, slot));
        self.store(number, slot, 0);
        self.enter(block);
        let number = self.load(t, slot, 0);
        let mut targets: Vec<(u32, &'a Rc<str>, usize)> = vec![];
        let def = self.def;
        for (name, label) in &def.labels {
            if let Some(n) = label.number.filter(|_| label.reached_from(within)) {
                targets.push((n, name, label.left()));
            }
        }
        targets.sort_unstable_by_key(|t| t.0);
        // A label out of some of the scopes ([`FnGen::scoped`]) has a block
        // on its way, which leaves them.
        let mut cases = vec![];
        let mut left = vec![];
        for (n, name, around) in targets {
            let label = self.label_block(name);
            let to = if around < self.scoped.len() { self.new_block() } else { label };
            cases.push((u64::from(n), to));
            if to != label {
                left.push((to, label, around));
            }
        }
        let none = self.new_block();
        self.term(Term::Switch(number, cases, none));
        for (block, label, around) in left {
            self.switch_to(block);
            self.leave(around)?;
            self.jump(label);
        }
        self.switch_to(none);
        self.term(Term::Trap);
        Ok(())
    }

    fn stmt(&mut self, s: &Stmt) -> Result<()> {
        match s {
            Stmt::Expr(e) | Stmt::Switch(e, ..) => self.at(e.loc),
            Stmt::Asm(a) => self.at(a.loc),
            Stmt::Return(_, loc) | Stmt::Goto(_, loc) | Stmt::GotoValue(_, _, loc) => self.at(*loc),
            _ => {}
        }
        match s {
            Stmt::Empty => {}
            Stmt::Contract(mode) => {
                self.contract = mode.unwrap_or(self.unit.fp_contract);
                // `-ffp-contract=fast` contracts every function whatever
                // its pragmas, as LLVM does with clang's.
                self.fast_kept &= self.unit.fp_contract == FpContract::Fast || fast(self.contract);
            }
            Stmt::Expr(e) => {
                self.expr(e)?;
            }
            Stmt::Decl(items) => {
                for (id, init) in items {
                    self.declare_local(*id as usize);
                    if let Type::Vla(elem, size) = &self.def.locals[*id as usize].ty {
                        // Its memory, from the stack.
                        let local = &self.def.locals[*id as usize];
                        self.at(local.loc);
                        let align = self.types.align(elem).max(local.align).max(16);
                        self.check_local_align(align, local.loc)?;
                        let t = self.size_t();
                        let n = self.load(t, self.locals[*size as usize], 0);
                        let n = if t == T::I64 { n } else { self.cast_ir(CastOp::Zext, n, T::I64) };
                        let sp = self.push(Inst::StackSave, Some(T::Ptr));
                        self.scoped.push(Scoped::Array(sp));
                        let p = self.push(Inst::Alloca(n, align as u32), Some(T::Ptr));
                        self.store(p, self.locals[*id as usize], 0);
                        continue;
                    }
                    let again = !self.conts.is_empty() || !self.def.labels.is_empty();
                    if init.is_none() && self.start_in_register(*id)? {
                        continue;
                    }
                    if init.is_none() && again && !self.def.locals[*id as usize].volatile {
                        let after = self.func.blocks[self.cur.index()].insts.last().copied();
                        self.begun.push((self.locals[*id as usize], self.cur, after));
                    }
                    if let Some(init) = init {
                        self.at(self.def.locals[*id as usize].loc);
                        let base = self.locals[*id as usize];
                        let local = &self.def.locals[*id as usize];
                        let ty = local.ty.clone();
                        if local.volatile {
                            self.init_volatile(base, &ty, init)?;
                        } else {
                            self.init_object(base, &ty, init)?;
                        }
                    }
                }
            }
            Stmt::Block(stmts) => {
                let outer = self.open_scope();
                self.block(stmts)?;
                self.close_scope(outer);
            }
            Stmt::Seq(stmts) => {
                for s in stmts {
                    self.stmt(s)?;
                }
            }
            Stmt::If(arms, other) => {
                let mut ends = vec![];
                for (i, (c, then)) in arms.iter().enumerate() {
                    self.at(c.loc);
                    let (tb, eb, end) = (self.new_block(), self.new_block(), self.new_block());
                    let more = i + 1 < arms.len() || other.is_some();
                    self.cond_branch(c, tb, if more { eb } else { end })?;
                    self.switch_to(tb);
                    self.stmt(then)?;
                    self.jump(end);
                    if more {
                        self.switch_to(eb);
                    }
                    ends.push(end);
                }
                if let Some(o) = other {
                    self.stmt(o)?;
                } else if let Some(end) = ends.pop() {
                    self.switch_to(end);
                }
                for end in ends.into_iter().rev() {
                    self.jump(end);
                    self.switch_to(end);
                }
            }
            Stmt::While(c, body) => {
                let (head, bb, end) = (self.new_block(), self.new_block(), self.new_block());
                self.at(c.loc);
                self.enter(head);
                self.cond_branch(c, bb, end)?;
                self.switch_to(bb);
                self.loop_body(body, end, head)?;
                self.jump(head);
                self.switch_to(end);
            }
            Stmt::DoWhile(body, c) => {
                let (bb, test, end) = (self.new_block(), self.new_block(), self.new_block());
                self.enter(bb);
                self.loop_body(body, end, test)?;
                self.at(c.loc);
                self.enter(test);
                self.cond_branch(c, bb, end)?;
                self.switch_to(end);
            }
            Stmt::For(init, c, step, body) => {
                // Its declarations are in a scope of their own.
                let outer = init.is_some().then(|| self.open_scope());
                let scoped = self.scoped.len();
                if let Some(i) = init {
                    self.stmt(i)?;
                }
                let (head, bb, next, end) = (self.new_block(), self.new_block(), self.new_block(), self.new_block());
                if let Some(c) = c {
                    self.at(c.loc);
                }
                self.enter(head);
                match c {
                    Some(c) => self.cond_branch(c, bb, end)?,
                    None => self.jump(bb),
                }
                self.switch_to(bb);
                self.loop_body(body, end, next)?;
                if let Some(s) = step {
                    self.at(s.loc);
                }
                self.enter(next);
                if let Some(s) = step {
                    self.expr(s)?;
                }
                self.jump(head);
                self.switch_to(end);
                self.leave(scoped)?;
                self.scoped.truncate(scoped);
                if let Some(outer) = outer {
                    self.close_scope(outer);
                }
            }
            Stmt::Switch(e, body, cases, has_default) => {
                let end = self.new_block();
                let blocks: Vec<Block> = cases.iter().map(|_| self.func.add_block()).collect();
                let default = if *has_default { Some(self.new_block()) } else { None };
                // An `__int128` (or a `_BitInt` as wide): its cases are those of its low word, when
                // the high one is the extension of its sign (the parser
                // refuses the others).
                let wide = e.ty.is_wide_int();
                let v = if wide {
                    let p = self.wide(e)?;
                    let c63 = self.iconst(T::I64, 63);
                    let sign = self.bin(IrBin::AShr, p.lo, c63);
                    let fits = self.icmp(ICond::Eq, p.hi, sign);
                    let (yes, otherwise) = (self.new_block(), default.unwrap_or(end));
                    self.term(Term::Br(fits, yes, otherwise));
                    self.switch_to(yes);
                    p.lo
                } else {
                    self.rval(e)?
                };
                let t = self.ty(v);
                let mut list = vec![];
                for (n, &(lo, hi)) in cases.iter().enumerate() {
                    let (lo, hi) = (lo as i64, hi as i64);
                    let count = if e.ty.is_signed() || wide {
                        hi.wrapping_sub(lo) as u64
                    } else {
                        (hi as u64).wrapping_sub(lo as u64)
                    };
                    // Too many values to list: two comparisons in one.
                    if count > 256 {
                        let first = self.iconst(t, (lo as u64 & t.mask()) as i64);
                        let from = self.bin(IrBin::Sub, v, first);
                        let last = self.iconst(t, (count & t.mask()) as i64);
                        let inside = self.icmp(ICond::Ule, from, last);
                        let next = self.new_block();
                        self.term(Term::Br(inside, blocks[n], next));
                        self.switch_to(next);
                        continue;
                    }
                    for k in 0..=count {
                        list.push(((lo as u64).wrapping_add(k) & t.mask(), blocks[n]));
                    }
                }
                self.term(Term::Switch(v, list, default.unwrap_or(end)));
                self.switches.push((blocks, default));
                self.breaks.push(end);
                self.scope_of.insert(end, self.scope);
                self.break_scoped.push(self.scoped.len());
                let r = self.stmt(body);
                self.breaks.pop();
                self.break_scoped.pop();
                self.switches.pop();
                r?;
                self.enter(end);
            }
            Stmt::Case(n) => {
                let b = self.switches.last().expect("in a switch").0[*n];
                self.enter(b);
            }
            Stmt::Default => {
                let b = self.switches.last().expect("in a switch").1.expect("has a default");
                self.enter(b);
            }
            Stmt::Label(name, _) => {
                let b = self.label_block(name);
                self.enter(b);
                for s in self.gotos.remove(name).unwrap_or_default() {
                    self.end_of_locals(s, self.scope);
                }
            }
            Stmt::Goto(name, _) => {
                let b = self.label_block(name);
                if let Some(label) = self.def.labels.get(name) {
                    self.leave(label.left())?;
                }
                if self.marks {
                    self.gotos.entry(name.clone()).or_default().insert(self.scope);
                }
                self.jump(b);
            }
            Stmt::GotoValue(e, within, _) => {
                let number = self.rval(e)?;
                self.dispatch(number, within)?;
            }
            Stmt::Break => {
                let b = *self.breaks.last().expect("checked by the parser");
                self.leave(*self.break_scoped.last().expect("as many"))?;
                self.jump_out(b);
            }
            Stmt::Continue => {
                let b = *self.conts.last().expect("checked by the parser");
                self.leave(*self.cont_scoped.last().expect("as many"))?;
                self.jump_out(b);
            }
            Stmt::Return(e, _) => self.ret(e.as_ref())?,
            Stmt::Asm(a) => self.asm(a)?,
            Stmt::Cleanup(call) => self.scoped.push(Scoped::Cleanup(call.clone(), None)),
            Stmt::Leave => {
                for k in (0..self.scoped.len()).rev() {
                    self.clean(k)?;
                }
            }
        }
        Ok(())
    }

    /// The statements of a compound statement, in the current scope.
    fn block(&mut self, stmts: &[Stmt]) -> Result<()> {
        // The arrays of variable length of the block give back their
        // memory at its end, its variables with `cleanup` are cleaned.
        let outer = self.scoped.len();
        // A pragma of contraction holds to the end of the block.
        let contract = self.contract;
        for s in stmts {
            self.stmt(s)?;
        }
        self.leave(outer)?;
        self.scoped.truncate(outer);
        self.contract = contract;
        Ok(())
    }

    /// Leaves the scopes the statement is in but the first `n`, the innermost
    /// first: gives back the memory of an array of variable length, calls
    /// the function of a `cleanup`. C has no jump into the scope of such an
    /// array (C17 6.8.6.1p1) and the parser refuses one into that of a
    /// `cleanup`, so that every way here has passed by their declarations.
    fn leave(&mut self, n: usize) -> Result<()> {
        for k in (n..self.scoped.len()).rev() {
            match self.scoped[k] {
                // That of the array before gives back more.
                Scoped::Array(_) if k > n && matches!(self.scoped[k - 1], Scoped::Array(_)) => {}
                Scoped::Array(sp) => {
                    self.push(Inst::StackRestore(sp), None);
                }
                Scoped::Cleanup(..) => self.clean(k)?,
            }
        }
        Ok(())
    }

    /// The call of the scope `k` of [`FnGen::scoped`], if it has one. An
    /// exception that this call throws leaves the scopes around `k` alone.
    fn clean(&mut self, k: usize) -> Result<()> {
        if let Scoped::Cleanup(call, _) = &self.scoped[k] {
            let call = call.clone();
            let unleft = self.unleft.replace(k);
            let done = self.expr(&call);
            self.unleft = unleft;
            done?;
        }
        Ok(())
    }

    /// Refuses a call made through the image of its registers where an
    /// exception would have to leave the scope of a `cleanup`: no unwinder
    /// walks the code that makes such a call.
    fn no_landing(&mut self, loc: Loc) -> Result<()> {
        match self.landing()? {
            Some(_) => err(
                loc,
                "with -fexceptions, a call that passes or returns such a type in the scope of a variable with the \
                 attribute 'cleanup' is not supported",
            ),
            None => Ok(()),
        }
    }

    /// With `-fexceptions`, where an exception thrown through a call made
    /// here arrives, if it leaves the scope of a variable with the attribute
    /// `cleanup`: a landing block that makes the calls of these scopes, the
    /// innermost first, and lets the exception go on. The personality routine
    /// is that of C, which stops no exception.
    fn landing(&mut self) -> Result<Option<Block>> {
        let around = self.unleft.unwrap_or(self.scoped.len());
        let innermost = self.scoped[..around].iter().rposition(|s| matches!(s, Scoped::Cleanup(..)));
        let Some(k) = innermost.filter(|_| self.unit.exceptions) else { return Ok(None) };
        if let Scoped::Cleanup(_, Some(block)) = self.scoped[k] {
            return Ok(Some(block));
        }
        let personality = if self.unit.os == Os::Windows { "__gcc_personality_seh0" } else { "__gcc_personality_v0" };
        self.func.personality = Some(personality.into());
        let block = self.new_block();
        let from = std::mem::replace(&mut self.cur, block);
        let exception = self.push(Inst::LandingPad { cleanup: true, clauses: vec![] }, Some(T::Ptr));
        for k in (0..=k).rev() {
            self.clean(k)?;
        }
        self.term(Term::Resume(exception));
        self.cur = from;
        if let Scoped::Cleanup(_, landing) = &mut self.scoped[k] {
            *landing = Some(block);
        }
        Ok(Some(block))
    }

    fn loop_body(&mut self, body: &Stmt, brk: Block, cont: Block) -> Result<()> {
        self.breaks.push(brk);
        self.conts.push(cont);
        self.scope_of.extend([(brk, self.scope), (cont, self.scope)]);
        self.break_scoped.push(self.scoped.len());
        self.cont_scoped.push(self.scoped.len());
        let r = self.stmt(body);
        self.breaks.pop();
        self.conts.pop();
        self.break_scoped.pop();
        self.cont_scoped.pop();
        r
    }

    fn ret(&mut self, e: Option<&Expr>) -> Result<()> {
        let class = self.ret_class.clone();
        let Some(e) = e else {
            if self.func.ret.is_some() {
                self.default_return();
            } else {
                self.term(Term::Ret(None));
            }
            return Ok(());
        };
        if self.return_complex(e)? {
            return Ok(());
        }
        match class {
            Class::Ignore => {
                self.expr(e)?;
                if self.func.ret.is_some() {
                    self.default_return();
                } else {
                    self.term(Term::Ret(None));
                }
            }
            Class::Scalar(t) => {
                let v = self.rval(e)?;
                let v = self.widen_arg(v, &e.ty, t);
                self.term(Term::Ret(Some(v)));
            }
            // In xmm0 ([`abi::HALF_IN_XMM0`]).
            Class::Pieces(_) if e.ty.is_half() => {
                let v = self.rval(e)?;
                let v = self.half_register(v, T::F32);
                let none = self.iconst(T::I32, 0);
                self.push(Inst::RetExtra(1, v), None);
                self.term(Term::Ret(Some(none)));
            }
            Class::Pieces(ps) => {
                let src = self.mem(e)?;
                let size = self.size(&e.ty);
                let tmp = self.slot(size.next_multiple_of(8), pieces_align(&ps));
                self.copy_typed(tmp, src, &e.ty);
                let vals: Vec<Value> = ps.iter().map(|&(t, off)| self.load_member(t, &e.ty, tmp, off, 0)).collect();
                for (i, &v) in vals.iter().enumerate().skip(1) {
                    self.push(Inst::RetExtra(i as u32, v), None);
                }
                self.term(Term::Ret(Some(vals[0])));
            }
            Class::Right(n) => {
                let src = self.mem(e)?;
                let v = self.right_from_memory(src, &e.ty, n);
                self.term(Term::Ret(Some(v)));
            }
            Class::Indirect | Class::Narrow(_) | Class::Stack(_) => {
                let dst = self.sret.expect("a hidden pointer");
                if class == Class::Indirect && matches!(e.kind, ExprKind::Call(..)) {
                    self.result_to = Some(dst);
                }
                let src = self.mem(e)?;
                self.result_to = None;
                if src != dst {
                    self.copy_typed(dst, src, &e.ty);
                }
                // The callee gives back the address it is given, where the
                // convention wants it.
                let given = self.func.block(self.cur).insts.last().copied().filter(|&v| {
                    let called =
                        matches!(self.func.inst(v), Inst::Call(_, a, true) | Inst::CallInd(_, a, true) if a[0] == dst);
                    called && self.func.ty(v) == Some(T::Ptr)
                });
                self.term(Term::Ret(Some(given.unwrap_or(dst))));
            }
            // In st0, loaded last: nothing comes between that and the
            // return.
            Class::X87 => {
                let src = self.mem(e)?;
                self.x87_call(X87::Return, vec![src], None);
                self.term(Term::Ret(None));
            }
        }
        Ok(())
    }

    /// A scalar argument or result in its type of the convention: small
    /// integers extended to `i32`.
    fn widen_arg(&mut self, v: Value, ty: &Type, want: T) -> Value {
        let have = self.ty(v);
        if have == want {
            return v;
        }
        if ty.is_half() {
            return self.half_register(v, want);
        }
        if have.is_float() || want.is_float() {
            // A float as its bits (ARMv7: on the stack, and in the base
            // standard of the functions with variable arguments).
            if have.is_float() != want.is_float() && have.bytes() == want.bytes() {
                return self.cast_ir(CastOp::Bitcast, v, want);
            }
            return v;
        }
        self.resize(v, want, ty.is_signed())
    }

    /// The `i64` of [`Class::Right`]: the `n` bytes of an aggregate as the
    /// integer they make in big-endian, in the low bytes.
    fn right_from_memory(&mut self, src: Value, ty: &Type, n: u32) -> Value {
        let tmp = self.slot(8, 8);
        let (size, align) = (self.size(ty), self.types.align(ty));
        self.copy(tmp, 0, src, 0, size, align);
        let x = self.load(T::I64, tmp, 0);
        let sh = self.iconst(T::I64, 64 - 8 * n as i64);
        self.bin(IrBin::LShr, x, sh)
    }

    /// The doubleword to store at the address of an aggregate received as
    /// [`Class::Right`]: its bytes first.
    fn right_to_memory(&mut self, v: Value, n: u32) -> Value {
        let sh = self.iconst(T::I64, 64 - 8 * n as i64);
        self.bin(IrBin::Shl, v, sh)
    }

    /// Initializes a volatile object: a scalar with one write, anything else
    /// with one copy of the object built aside.
    fn init_volatile(&mut self, base: Value, ty: &Type, init: &Init) -> Result<()> {
        let ty = ty.value();
        let place = LV { base, off: 0, bits: None, volatile: true, tag: TypeTag::NONE, align: 0 };
        if let [InitItem { offset: 0, kind: InitKind::Scalar(e, None) }] = &init.items[..]
            && ty.is_scalar()
            && !self.types.is_pair(ty)
        {
            let v = self.rval(e)?;
            self.store_lv(place, v, &e.ty);
            return Ok(());
        }
        let (size, align) = (self.size(ty), self.types.align(ty));
        let tmp = self.slot(size.next_multiple_of(8), align);
        self.init_object(tmp, ty, init)?;
        self.copy_lv(place, LV { base: tmp, volatile: false, ..place }, size, align);
        Ok(())
    }

    /// Initializes an object: zeros where the initializer says nothing.
    /// `base` is aligned as the type of the object; a member of a packed
    /// structure at an offset that is not a multiple of its size is
    /// written as an access that says so ([`FnGen::misaligned`]).
    fn init_object(&mut self, base: Value, ty: &Type, init: &Init) -> Result<()> {
        if self.init_vector(base, ty, init)? {
            return Ok(());
        }
        let size = self.size(ty);
        let mut align = self.types.align(ty);
        // The object is aligned as its slot of the frame is: below its type
        // for a local declared with the name of a type aligned below it or
        // with an attribute `aligned` that lowers it, above it with one
        // that raises it ([`Types::named_align`]), as the zeros and the
        // members written heed.
        if let Inst::Slot { align: had, .. } = *self.func.inst(base) {
            align = u64::from(had).max(1);
        }
        // Constant bytes are written 8, 4 or 2 at a time: a slot of the
        // frame is aligned for that, as LLVM aligns an object of the stack
        // it copies a constant to, so that the writes need not be split
        // where the processor refuses a misaligned access.
        if init.items.iter().any(|i| matches!(i.kind, InitKind::Bytes(_)))
            && let Inst::Slot { size: bytes, align: had } = *self.func.inst(base)
        {
            let want = [8, 4, 2].into_iter().find(|&c| bytes >= c).unwrap_or(1);
            if had < want {
                *self.func.inst_mut(base) = Inst::Slot { size: bytes, align: want };
            }
            align = align.max(want as u64);
        }
        let whole = init.items.len() == 1
            && init.items[0].offset == 0
            && match &init.items[0].kind {
                InitKind::Scalar(e, None) => self.size(&e.ty) == size,
                InitKind::Copy(e) => self.size(&e.ty) == size,
                InitKind::Bytes(b) => b.len() as u64 == size,
                _ => false,
            };
        // Vectors that follow each other to the end (`{{a, b}}` for an
        // `int8x16x2_t`): no byte is left to zero, on the targets that
        // compute them in vector registers.
        let mut end = 0;
        let vectors = init.items.iter().all(|item| match &item.kind {
            InitKind::Copy(e) if item.offset == end && self.short_vectors() && self.whole_vectors(&e.ty).is_some() => {
                end += self.size(&e.ty);
                true
            }
            _ => false,
        });
        if !whole && !(vectors && end == size) {
            self.zero(base, 0, size, align);
        }
        // The alignment of `base + off`.
        let at = |off: i64| if off == 0 { align } else { align.min(1 << off.trailing_zeros()) };
        for item in &init.items {
            let off = item.offset as i64;
            let place = LV { base, off, bits: None, volatile: false, tag: TypeTag::NONE, align: at(off) };
            match &item.kind {
                InitKind::Scalar(e, _) if self.types.is_pair(&e.ty) => {
                    let p = self.wide(e)?;
                    self.store_wide(p, place);
                }
                InitKind::Scalar(e, bits) => {
                    let v = self.rval(e)?;
                    self.store_lv(LV { bits: *bits, ..place }, v, &e.ty);
                }
                InitKind::Copy(e) if let Some(part) = e.ty.complex_part() => {
                    let parts = self.parts(e)?;
                    self.store_parts(parts, place, part)?;
                }
                InitKind::Copy(e) => {
                    let src = self.mem(e)?;
                    let n = self.size(&e.ty);
                    let from = match self.base_align(src, 0) {
                        u64::MAX => 0,
                        a => a,
                    };
                    let from = LV { base: src, off: 0, align: from, ..place };
                    if !self.short_vectors() || !self.copy_vector(place, from, &e.ty) {
                        let a = self.types.align(&e.ty).min(at(off));
                        self.copy(base, off, src, 0, n, a);
                    }
                }
                InitKind::Bytes(b) => {
                    if b.len() > 256 {
                        let name = format!("{}.init.{}", self.def.name, self.extra_data.len());
                        self.extra_data.push(Data {
                            name: name.clone(),
                            linkage: Linkage::Local,
                            writable: false,
                            align: 8,
                            bytes: b.clone(),
                            zeros: 0,
                            section: None,
                            relocs: vec![],
                        });
                        let src = self.addr_of_symbol(&name);
                        self.copy(base, off, src, 0, b.len() as u64, 1);
                    } else {
                        let mut o = 0;
                        while o < b.len() {
                            let n = [8usize, 4, 2, 1].into_iter().find(|&c| c <= b.len() - o).unwrap_or(1);
                            let t = match n {
                                8 => T::I64,
                                4 => T::I32,
                                2 => T::I16,
                                _ => T::I8,
                            };
                            let k = self.iconst(t, int_of_bytes(&b[o..o + n], self.types.big_endian) as i64);
                            let s = self.store(k, base, off + o as i64);
                            self.misaligned(s, t, at(off + o as i64));
                            o += n;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Initializes a vector of the IR (see [`FnGen::ir_vector`]) with one
    /// store of its value: a copy of another, its elements, constant bytes.
    /// `false` for an initializer of another form.
    fn init_vector(&mut self, base: Value, ty: &Type, init: &Init) -> Result<bool> {
        let Some(vty) = self.ir_vector(ty) else { return Ok(false) };
        let lane = vty.lane().expect("a vector");
        let w = lane.bytes() as u64;
        let size = self.size(ty);
        // A vector of 8 bytes: its lanes again in the high half.
        let n = (size / w) as u32;
        let order = if self.types.big_endian { ryvex_ir::ByteOrder::Big } else { ryvex_ir::ByteOrder::Little };
        let v = match &init.items[..] {
            [InitItem { offset: 0, kind: InitKind::Copy(e) }]
                if self.ir_vector(&e.ty) == Some(vty) && self.size(&e.ty) == size =>
            {
                let src = self.mem(e)?;
                self.load_vector(vty, ty, src, 0)
            }
            [InitItem { offset: 0, kind: InitKind::Bytes(b) }] if b.len() as u64 == size => {
                // Of 8 bytes, again in the high half.
                let bytes: Vec<u8> = b.iter().cycle().take(vty.bytes() as usize).copied().collect();
                let x = ryvex_ir::vector::from_memory(&bytes, vty, order);
                self.push(Inst::VConst(ryvex_ir::vector::to_bytes(x)), Some(vty))
            }
            items
                if items.iter().all(|i| {
                    matches!(&i.kind, InitKind::Scalar(e, None) if vt(&e.ty) == lane.ty() && !self.types.is_pair(&e.ty))
                        && i.offset.is_multiple_of(w)
                        && i.offset < size
                }) =>
            {
                // The constant elements in the constant, the others put in.
                let mut bits = [0u128; 2];
                let mut others = vec![];
                for i in items {
                    let InitKind::Scalar(e, None) = &i.kind else { unreachable!() };
                    let x = self.rval(e)?;
                    let k = (i.offset / w) as u32;
                    // A later element of the same place replaces it.
                    others.retain(|o: &(u32, Value)| o.0 != k);
                    let c = match *self.func.inst(x) {
                        Inst::Iconst(c) => c,
                        Inst::Fconst(c) if lane == ryvex_ir::Lane::F32 => (c as f32).to_bits() as u64,
                        Inst::Fconst(c) => c.to_bits(),
                        _ => {
                            others.push((k, x));
                            continue;
                        }
                    };
                    for at in (k..vty.lanes()).step_by(n as usize) {
                        bits = ryvex_ir::vector::with_lane(bits, lane, at, c);
                    }
                }
                let mut v = self.push(Inst::VConst(ryvex_ir::vector::to_bytes(bits)), Some(vty));
                for (k, x) in others {
                    for at in (k..vty.lanes()).step_by(n as usize) {
                        v = self.push(Inst::VInsert(v, x, at as u8), Some(vty));
                    }
                }
                v
            }
            _ => return Ok(false),
        };
        self.store_vector(v, ty, base, 0);
        Ok(true)
    }

    // --- Conditions ---

    fn cond_branch(&mut self, e: &Expr, t: Block, f: Block) -> Result<()> {
        match &e.kind {
            ExprKind::LogAnd(a, b) => {
                let mid = self.new_block();
                self.cond_branch(a, mid, f)?;
                self.switch_to(mid);
                self.cond_branch(b, t, f)
            }
            ExprKind::LogOr(a, b) => {
                let mid = self.new_block();
                self.cond_branch(a, t, mid)?;
                self.switch_to(mid);
                self.cond_branch(b, t, f)
            }
            ExprKind::Unary(UnOp::LogNot, x) => self.cond_branch(x, f, t),
            ExprKind::Binary(op, a, b) if op.is_comparison() => {
                let c = self.compare(*op, a, b)?;
                self.term(Term::Br(c, t, f));
                Ok(())
            }
            _ => {
                let c = if self.types.is_quad(&e.ty) {
                    let p = self.wide(e)?;
                    self.quad_nonzero(p, self.types.is_x87(&e.ty))
                } else if e.ty.is_wide_int() {
                    let p = self.wide(e)?;
                    int128::nonzero(self, p)
                } else {
                    let v = self.rval(e)?;
                    if e.ty.is_half() { self.half_nonzero(v) } else { self.truth(v) }
                };
                self.term(Term::Br(c, t, f));
                Ok(())
            }
        }
    }

    /// One of the values of a `?:`, computed in the block `at`: into the slot
    /// `tmp`, then to `end`.
    fn choice(&mut self, x: &Expr, at: Block, tmp: Value, end: Block) -> Result<()> {
        self.switch_to(at);
        let v = match self.expr(x)? {
            RV::Val(v) | RV::Mem(v) => v,
            RV::Wide(_) | RV::None => return err(x.loc, "internal error: no value"),
        };
        self.store(v, tmp, 0);
        self.jump(end);
        Ok(())
    }

    fn compare(&mut self, op: ast::BinOp, a: &Expr, b: &Expr) -> Result<Value> {
        if a.ty.is_complex() || b.ty.is_complex() {
            return self.compare_complex(op, a, b);
        }
        if self.types.is_quad(&a.ty) {
            let x = self.wide(a)?;
            let y = self.wide(b)?;
            return Ok(self.quad_compare(op, x, y, self.types.is_x87(&a.ty)));
        }
        if a.ty.is_wide_int() {
            let x = self.wide(a)?;
            let y = self.wide(b)?;
            return Ok(int128::cmp(self, icond(op, a.ty.is_signed()), x, y));
        }
        let x = self.rval(a)?;
        let y = self.rval(b)?;
        if self.def.strict_float && a.ty.is_float() && !matches!(op, ast::BinOp::Eq | ast::BinOp::Ne) {
            let (one, other) = (self.fcmp(FCond::Eq, x, x), self.fcmp(FCond::Eq, y, y));
            let ordered = self.bin(IrBin::And, one, other);
            self.invalid_unless(ordered);
        }
        Ok(if a.ty.is_float() { self.fcmp(fcond(op), x, y) } else { self.icmp(icond(op, a.ty.is_signed()), x, y) })
    }

    // --- Expressions ---

    /// A scalar value.
    fn rval(&mut self, e: &Expr) -> Result<Value> {
        match self.expr(e)? {
            RV::Val(v) => Ok(v),
            _ => err(e.loc, "internal error: expected a scalar value"),
        }
    }

    /// The address of a structure value. That of a member of a packed
    /// structure is kept with its alignment, which the copies of its bytes
    /// heed ([`FnGen::copy`]).
    fn mem(&mut self, e: &Expr) -> Result<Value> {
        let v = match self.expr(e)? {
            RV::Mem(v) => v,
            RV::Wide(p) => self.spill(p),
            _ => return err(e.loc, "internal error: expected a structure"),
        };
        self.note_alignment(e, v);
        Ok(v)
    }

    /// Keeps the alignment of the address `v` of the value of `e` (a
    /// structure, a vector) when it is below that of its type: a member of
    /// a packed structure ([`FnGen::base_align`]).
    fn note_alignment(&mut self, e: &Expr, v: Value) {
        let align = self.lv_align(e);
        if align < self.types.align(&e.ty) {
            let known = self.misaligned_bases.get(&v).copied().unwrap_or(u64::MAX);
            self.misaligned_bases.insert(v, align.min(known));
        }
    }

    /// The alignment of `base + off`: below that of its type when
    /// [`FnGen::mem`] gave `base` (else as large as any).
    fn base_align(&self, base: Value, off: i64) -> u64 {
        match self.misaligned_bases.get(&base) {
            Some(&a) if off == 0 => a,
            Some(&a) => a.min(1 << off.trailing_zeros()),
            None => u64::MAX,
        }
    }

    /// The place of an lvalue, volatile when the expression says so.
    fn lvalue(&mut self, e: &Expr) -> Result<LV> {
        let lv = self.place(e)?;
        let tag = if e.volatile || lv.bits.is_some() { TypeTag::NONE } else { self.type_tag(e) };
        let align = self.lv_align(e);
        let align = if align < self.types.align(&e.ty) || lv.bits.is_some() { align } else { 0 };
        Ok(LV { volatile: e.volatile, tag, align, ..lv })
    }

    /// The alignment known of the object an lvalue designates, as clang
    /// reckons it: that of its type, but a member of a structure is aligned
    /// as the structure is and as its offset in it allows, so that the
    /// members of a packed structure may be aligned below their types, and
    /// an element of an array no more than the array (its elements are at
    /// multiples of their size, which their alignment divides), and what a
    /// pointer to a type named with a lower alignment points to no more
    /// than that ([`Type::Aligned`]), nor a variable declared with such a
    /// name ([`Types::named_align`]).
    fn lv_align(&self, e: &Expr) -> u64 {
        match &e.kind {
            ExprKind::Local(id) | ExprKind::CompoundLocal(id, _) => {
                self.types.named_align(&e.ty, self.def.locals[*id as usize].named_align)
            }
            ExprKind::Global(sym) => {
                self.types.named_align(&e.ty, self.unit.named_aligns.get(sym).copied().unwrap_or_default())
            }
            ExprKind::Member(b, f) => match f.place() {
                0 => self.lv_align(b),
                off => self.lv_align(b).min(1 << off.trailing_zeros()),
            },
            ExprKind::Deref(p) => self.pointee_align(p).min(self.types.align(&e.ty)),
            _ => self.types.align(&e.ty),
        }
    }

    /// The alignment known of what a pointer points to, as large as any
    /// when it is that of its type: that of an array it moves in, or that
    /// of the name of a type it points to.
    fn pointee_align(&self, p: &Expr) -> u64 {
        if let Some(a) = p.ty.pointee_align() {
            return a.into();
        }
        match &p.kind {
            ExprKind::PtrAdd(a, _, _) => self.pointee_align(a),
            ExprKind::Decay(array) if array.ty.is_array() => self.lv_align(array),
            ExprKind::Addr(object) => self.lv_align(object),
            _ => u64::MAX,
        }
    }

    /// What the rules of C on types say of the accesses of an lvalue
    /// ([`TypeTag`]): its scalar (none for a character type and the types
    /// that are not one scalar of the IR), and the structure it is a member
    /// of, with its bytes in it; nothing through a member of a union, nor
    /// in a unit that names `_Atomic`.
    fn type_tag(&self, e: &Expr) -> TypeTag {
        let scalar = match e.ty {
            Type::Int(IntKind::Bool, _, _) => Scalar::Bool,
            Type::Int(IntKind::Short, _, _) => Scalar::I16,
            Type::Int(IntKind::Int | IntKind::Long32, _, _) => Scalar::I32,
            Type::Int(IntKind::Long | IntKind::LongLong, _, _) => Scalar::I64,
            // Of one's own bits alone.
            Type::Half(_) => return TypeTag::NONE,
            Type::Float => Scalar::F32,
            Type::Double(false) => Scalar::F64,
            Type::Ptr(_) => Scalar::Ptr,
            _ => return TypeTag::NONE,
        };
        if self.unit.atomics || self.unit.may_alias || vt(&e.ty) != scalar.ty() {
            return TypeTag::NONE;
        }
        let narrow = |x: u64| u32::try_from(x).unwrap_or(u32::MAX);
        match self.path(e) {
            Path::Plain => TypeTag::scalar(scalar),
            Path::Union => TypeTag::NONE,
            Path::Member { record, from, to, .. } => {
                TypeTag::member(scalar, narrow(record as u64 + 1), narrow(from), to.map(narrow))
            }
        }
    }

    /// Where an lvalue is in a structure: a member, through members and
    /// the elements of arrays that are members (`a[i].v[k]` is somewhere in
    /// `v` of the structure of `a[i]`, at the bytes of `v[k]` for a constant
    /// `k` within `v`). An array indexed past its bytes, or by a variable,
    /// may reach the end of memory when nothing of the structure follows it,
    /// as an array at the end of a structure is used for what follows it.
    fn path(&self, e: &Expr) -> Path {
        match &e.kind {
            ExprKind::Member(b, f) => {
                let Type::Record(id) = b.ty else { return Path::Union };
                if self.types.record(id).union {
                    return Path::Union;
                }
                let size = self.types.size(&f.ty);
                // A part of a `_Complex` number is a scalar as another.
                match self.path(b) {
                    Path::Plain if b.ty.is_complex() => Path::Plain,
                    Path::Plain => Path::Member { record: id, from: f.offset, to: Some(f.offset + size), exact: true },
                    Path::Member { record, from, exact: true, .. } => {
                        let at = from + f.offset;
                        Path::Member { record, from: at, to: Some(at + size), exact: true }
                    }
                    other => other,
                }
            }
            ExprKind::Deref(p) => {
                let ExprKind::PtrAdd(a, i, scale) = &p.kind else { return Path::Plain };
                let ExprKind::Decay(array) = &a.kind else { return Path::Plain };
                if !matches!(array.ty, Type::Array(..)) {
                    return Path::Plain;
                }
                let within = self.path(array);
                let Path::Member { record, from, to, exact } = within else { return within };
                let k = match i.kind {
                    ExprKind::Int(k) => u64::try_from(k as i128).ok(),
                    _ => None,
                };
                if let (true, Some(k), Some(to)) = (exact, k, to)
                    && let Some(end) =
                        k.checked_add(1).and_then(|n| n.checked_mul(*scale)).and_then(|n| n.checked_add(from))
                    && end <= to
                {
                    return Path::Member { record, from: end - scale, to: Some(end), exact: true };
                }
                let r = self.types.record(record);
                let tail = to.is_none_or(|to| r.size.saturating_sub(to) < r.align.max(1));
                Path::Member { record, from, to: if tail { None } else { to }, exact: false }
            }
            _ => Path::Plain,
        }
    }

    fn place(&mut self, e: &Expr) -> Result<LV> {
        let reach = self.reach.take();
        let plain = |base| Ok(LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 });
        match &e.kind {
            // An array of variable length is where its slot says.
            ExprKind::Local(id) if self.def.locals[*id as usize].ty.is_vla() => {
                let p = self.load(T::Ptr, self.locals[*id as usize], 0);
                plain(p)
            }
            ExprKind::Local(id) => plain(self.locals[*id as usize]),
            ExprKind::Global(sym) => {
                let a = self.addr_of_global(sym);
                plain(a)
            }
            ExprKind::Str(id) => {
                let a = self.addr_of_symbol(&str_symbol(*id));
                plain(a)
            }
            ExprKind::Deref(p) => {
                if let ExprKind::PtrAdd(q, i, scale) = &p.kind
                    && let ExprKind::Int(k) = i.kind
                {
                    let off = (k as i64).wrapping_mul(*scale as i64);
                    if off.unsigned_abs() < 1 << 20 {
                        let base = self.rval(q)?;
                        if !self.sanitize.checks.is_none() {
                            let at = self.iconst(self.index_type(), k as i64);
                            self.sanitize_index(q, i, at, true, e.loc);
                            if off != 0 {
                                let by = self.iconst(self.index_type(), off);
                                let sum = self.ptr_add_const(base, off);
                                self.sanitize_offset(q, (base, by, sum), Some(i), e.loc);
                            }
                            self.sanitize_reach(reach, p, base, off, e);
                        }
                        return Ok(LV { base, off, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 });
                    }
                }
                // The index of an element, not one past the last.
                if self.looks_for(Checks::BOUNDS)
                    && let ExprKind::PtrAdd(q, i, scale) = &p.kind
                {
                    let base = self.rval(q)?;
                    let at = self.rval(i)?;
                    self.sanitize_index(q, i, at, true, e.loc);
                    let off = self.scale(at, *scale);
                    let sum = self.ptr_add(base, off);
                    self.sanitize_offset(q, (base, off, sum), Some(i), e.loc);
                    self.sanitize_reach(reach, p, sum, 0, e);
                    return plain(sum);
                }
                let base = self.rval(p)?;
                self.sanitize_reach(reach, p, base, 0, e);
                plain(base)
            }
            ExprKind::Member(b, f) => {
                self.reach = Some(sanitize::Reach::Member);
                let mut lv = self.lvalue(b)?;
                lv.off += f.place() as i64;
                lv.bits = f.unit;
                Ok(lv)
            }
            ExprKind::CompoundLocal(id, init) => {
                let base = self.locals[*id as usize];
                let ty = self.def.locals[*id as usize].ty.clone();
                self.init_object(base, &ty, init)?;
                plain(base)
            }
            _ if e.ty.is_aggregate_value() => {
                let a = self.mem(e)?;
                plain(a)
            }
            _ => err(e.loc, "internal error: not an lvalue"),
        }
    }

    /// The expressions that compute on an `__int128`; `None` for the
    /// others.
    fn expr_wide(&mut self, e: &Expr) -> Result<Option<RV>> {
        let ty = &e.ty;
        let quad = self.types.is_quad(ty);
        let wide = quad || ty.is_wide_int();
        Ok(Some(match &e.kind {
            ExprKind::Int(v) if wide => RV::Wide(int128::constant(self, *v)),
            ExprKind::Quad(q) => RV::Wide(self.quad_const(*q, ty)),
            ExprKind::Float(f) if quad => {
                let q = crate::quad::convert(f.to_bits() as u128, crate::quad::DOUBLE, self.types.quad_format(ty));
                RV::Wide(self.quad_const(q, ty))
            }
            ExprKind::Local(_)
            | ExprKind::Global(_)
            | ExprKind::Deref(_)
            | ExprKind::Member(..)
            | ExprKind::CompoundLocal(..)
                if wide =>
            {
                let lv = self.lvalue(e)?;
                RV::Wide(self.load_wide_of(lv, ty))
            }
            ExprKind::Unary(op, x) if self.types.is_quad(&x.ty) => {
                let p = self.wide(x)?;
                let x87 = self.types.is_x87(&x.ty);
                match op {
                    UnOp::Neg => RV::Wide(self.quad_neg(p, x87)),
                    UnOp::LogNot => {
                        let c = self.quad_nonzero(p, x87);
                        let one = self.iconst(T::I8, 1);
                        let n = self.bin(IrBin::Xor, c, one);
                        RV::Val(self.resize(n, T::I32, false))
                    }
                    UnOp::BitNot => return err(e.loc, "internal error: '~' on a float"),
                }
            }
            ExprKind::Unary(op, x) if x.ty.is_wide_int() => {
                let p = self.wide(x)?;
                match op {
                    UnOp::Neg | UnOp::BitNot => {
                        let r = if *op == UnOp::Neg { int128::neg(self, p) } else { int128::not(self, p) };
                        RV::Wide(self.bitint_wide(r, ty))
                    }
                    UnOp::LogNot => {
                        let c = int128::nonzero(self, p);
                        let one = self.iconst(T::I8, 1);
                        let n = self.bin(IrBin::Xor, c, one);
                        RV::Val(self.resize(n, T::I32, false))
                    }
                }
            }
            ExprKind::Binary(op, a, b) if self.types.is_pair(&a.ty) => {
                if op.is_comparison() {
                    let c = self.compare(*op, a, b)?;
                    return Ok(Some(RV::Val(self.resize(c, T::I32, false))));
                }
                let x = self.wide(a)?;
                let y = self.wide(b)?;
                if self.types.is_quad(&a.ty) {
                    RV::Wide(self.quad_arith(*op, x, y, self.types.is_x87(&a.ty)))
                } else {
                    RV::Wide(self.arith_wide(*op, x, y, &a.ty))
                }
            }
            ExprKind::Assign(l, r) if wide => {
                let p = self.wide(r)?;
                let lv = self.lvalue(l)?;
                self.store_wide(p, lv);
                RV::Wide(p)
            }
            ExprKind::CompoundAssign(op, l, r, comp, _) if wide || self.types.is_pair(comp) => {
                let rv = self.expr(r)?;
                let lv = self.lvalue(l)?;
                let old = if wide { RV::Wide(self.load_wide_of(lv, ty)) } else { RV::Val(self.load_lv(lv, ty)) };
                let o = self.convert(old, ty, comp, e.loc)?;
                let res = self.arith_rv(*op, o, rv, comp, e.loc)?;
                match self.convert(res, comp, ty, e.loc)? {
                    RV::Wide(p) => {
                        self.store_wide(p, lv);
                        RV::Wide(p)
                    }
                    RV::Val(v) => {
                        self.store_lv(lv, v, ty);
                        RV::Val(self.assigned(lv, v, ty))
                    }
                    _ => return err(e.loc, "internal error: expected a scalar value"),
                }
            }
            ExprKind::IncDec(prefix, inc, x, _) if wide => {
                let lv = self.lvalue(x)?;
                let old = self.load_wide_of(lv, ty);
                let new = if quad {
                    let one = crate::quad::parse("1", self.types.quad_format(ty)).expect("a number");
                    let one = self.quad_const(one, ty);
                    let op = if *inc { ast::BinOp::Add } else { ast::BinOp::Sub };
                    self.quad_arith(op, old, one, self.types.is_x87(ty))
                } else {
                    let one = int128::constant(self, 1);
                    let new = if *inc { int128::add(self, old, one) } else { int128::sub(self, old, one) };
                    self.bitint_wide(new, ty)
                };
                self.store_wide(new, lv);
                RV::Wide(if *prefix { new } else { old })
            }
            // A constant condition: the other operand is not evaluated,
            // and not compiled (the type-generic macros of the C library
            // name the functions of every floating type in it).
            ExprKind::Cond(c, a, b) if wide && self.known_truth(c).is_some() => {
                let live = if self.known_truth(c) == Some(true) { a } else { b };
                RV::Wide(self.wide(live)?)
            }
            ExprKind::Cond(c, a, b) if wide => {
                let (tb, fb, end) = (self.new_block(), self.new_block(), self.new_block());
                self.cond_branch(c, tb, fb)?;
                let tmp = self.slot(16, 16);
                let at = LV { base: tmp, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                for (blk, x) in [(tb, a), (fb, b)] {
                    self.switch_to(blk);
                    let p = self.wide(x)?;
                    self.store_wide(p, at);
                    self.jump(end);
                }
                self.switch_to(end);
                RV::Wide(self.load_wide(at))
            }
            ExprKind::Cast(x)
                if !ty.is_void() && !ty.is_vector() && !x.ty.is_vector() && (wide || self.types.is_pair(&x.ty)) =>
            {
                let v = self.expr(x)?;
                self.convert(v, &x.ty, ty, e.loc)?
            }
            ExprKind::Builtin(Builtin::Fabs, args) if quad => {
                let p = self.wide(&args[0])?;
                RV::Wide(self.quad_abs(p, self.types.is_x87(ty)))
            }
            _ => return Ok(None),
        }))
    }

    /// The vector of the IR and the place of the element `*p` reads, of
    /// type `ty`, when it is `v[k]` (`*((elem *)&v + k)`) with a constant
    /// `k` in the vector, `v` not volatile.
    fn vector_lane<'e>(&self, p: &'e Expr, ty: &Type) -> Option<(&'e Expr, u8)> {
        let (base, k) = match &p.kind {
            ExprKind::PtrAdd(base, i, scale) => match i.kind {
                ExprKind::Int(k) => (&**base, (k as i64).checked_mul(*scale as i64)?),
                _ => return None,
            },
            _ => (p, 0),
        };
        let ExprKind::Cast(addr) = &base.kind else { return None };
        let ExprKind::Addr(x) = &addr.kind else { return None };
        let (elem, n) = x.ty.vector()?;
        let w = self.size(elem) as i64;
        let vty = self.ir_vector(&x.ty)?;
        let fits = !x.volatile && !p.volatile && elem.unqualified() == ty.unqualified() && vt(ty) == vty.lane()?.ty();
        (fits && k >= 0 && k % w == 0 && k / w < n as i64).then_some((&**x, (k / w) as u8))
    }

    /// A slot for a vector of type `ty`, aligned as it is.
    fn vector_slot(&mut self, ty: &Type) -> Value {
        let (size, align) = (self.size(ty), self.types.align(ty));
        self.slot(size, align)
    }

    /// The vector of the IR of a vector type of C of 16 bytes, with
    /// elements of 1, 2, 4 or 8 bytes (a vector of three elements, which
    /// takes 16 bytes too, has none): its values are then computed whole,
    /// in the vector registers of the targets that have them. On x86-64
    /// and AArch64 also one of 8 bytes, as the low half of a vector of the
    /// IR ([`FnGen::short_vector`]). On x86-64 (System V), one of 32 bytes
    /// too: in ymm registers with AVX, by halves otherwise (and on the
    /// other targets, by elements).
    fn ir_vector(&self, ty: &Type) -> Option<T> {
        let (elem, n) = ty.vector()?;
        let lane = ryvex_ir::Lane::of(vt(elem))?;
        if elem.is_bool() {
            return None;
        }
        match self.size(ty) {
            16 if lane.count() == n => Some(T::Vector(lane)),
            8 if lane.count() == 2 * n && self.short_vectors() => Some(T::Vector(lane)),
            32 if 2 * lane.count() == n && self.conv == Conv::SysV => Some(T::Wide(lane)),
            _ => None,
        }
    }

    /// Whether the vectors of 8 bytes are computed in vector registers:
    /// on x86-64 (the low half of a register of SSE) and AArch64 (a `d`
    /// register of NEON), whose backends have them. Elsewhere they would
    /// be computed lane by lane, twice as many lanes as they have.
    fn short_vectors(&self) -> bool {
        matches!(self.conv, Conv::SysV | Conv::Win64 | Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64)
    }

    /// Whether a vector type of C with a vector of the IR has 8 bytes: its
    /// value is then the low half of that vector, whose high half holds the
    /// same lanes again (a load gives both halves the 8 bytes of memory,
    /// and every operation keeps them so), and it is read and written in
    /// memory as the `f64` of its bits, the `d` register of AArch64, which
    /// is also how it crosses calls.
    fn short_vector(&self, ty: &Type) -> bool {
        self.ir_vector(ty).is_some() && self.size(ty) == 8
    }

    /// The vector of type `vty` (that of the IR of `ty`) at `addr + off`,
    /// which says the alignment of a member of a packed structure
    /// ([`FnGen::base_align`]).
    fn load_vector(&mut self, vty: T, ty: &Type, addr: Value, off: i64) -> Value {
        let align = self.base_align(addr, off);
        if !self.short_vector(ty) {
            let v = self.load(vty, addr, off);
            self.misaligned(v, vty, align);
            return v;
        }
        let d = self.load(T::F64, addr, off);
        self.misaligned(d, T::F64, align);
        self.short_of_bits(vty, d)
    }

    /// The vector of type `vty` whose halves both hold the bits of `d`, an
    /// `f64`.
    fn short_of_bits(&mut self, vty: T, d: Value) -> Value {
        let both = T::Vector(ryvex_ir::Lane::F64);
        let v = self.push(Inst::VSplat(d), Some(both));
        self.cast_ir(CastOp::Bitcast, v, vty)
    }

    /// The `f64` of the bits of the low half of a vector.
    fn bits_of_short(&mut self, v: Value) -> Value {
        let both = T::Vector(ryvex_ir::Lane::F64);
        let x = self.cast_ir(CastOp::Bitcast, v, both);
        self.push(Inst::VExtract(x, 0), Some(T::F64))
    }

    /// Stores the vector `v` of the IR of `ty` at `addr + off`: of 8 bytes,
    /// its low half alone. Aligned as [`FnGen::load_vector`] says.
    fn store_vector(&mut self, v: Value, ty: &Type, addr: Value, off: i64) {
        let x = if self.short_vector(ty) { self.bits_of_short(v) } else { v };
        let s = self.store(x, addr, off);
        let (t, align) = (self.ty(x), self.base_align(addr, off));
        self.misaligned(s, t, align);
    }

    /// The picks of a `vshuffle` of two vectors of `n` elements each into
    /// one of `picks.len()` elements, the vectors of the IR having `lanes`
    /// lanes: those of the second start at lane `lanes`. An element left
    /// undefined (-1) is the first. A result of 8 bytes has its picks
    /// again in its high half.
    fn shuffle_picks(picks: &[i64], n: usize, lanes: usize) -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, &p) in picks.iter().enumerate() {
            k[i] = match p {
                p if p < 0 => 0,
                p if (p as usize) < n => p as u8,
                p => (lanes + p as usize - n) as u8,
            };
        }
        let m = picks.len();
        if m < lanes {
            for i in m..lanes {
                k[i] = k[i - m];
            }
        }
        k
    }

    /// `op` on the vectors at `x` and `y` of type `ty` whole, into a new
    /// slot of the type `rty` of the result; `None` for an operation the IR
    /// has no instruction for (division and remainder of integers, shifts).
    fn vector_whole(&mut self, op: ast::BinOp, x: Value, y: Value, ty: &Type, rty: &Type) -> Option<Value> {
        let (vty, rvty) = (self.ir_vector(ty)?, self.ir_vector(rty)?);
        let elem = ty.vector()?.0;
        // The IR has no floats of 16 bits.
        if elem.is_half() {
            return None;
        }
        let float = elem.is_float();
        let bin = |op: IrBin| Some(op);
        let inst = |a, b| -> Option<Inst> {
            if op.is_comparison() {
                return Some(if float {
                    Inst::VFcmp(fcond(op), a, b)
                } else {
                    Inst::VIcmp(icond(op, elem.is_signed()), a, b)
                });
            }
            let ir = match (op, float) {
                (ast::BinOp::Add, false) => bin(IrBin::Add),
                (ast::BinOp::Sub, false) => bin(IrBin::Sub),
                (ast::BinOp::Mul, false) => bin(IrBin::Mul),
                (ast::BinOp::And, false) => bin(IrBin::And),
                (ast::BinOp::Or, false) => bin(IrBin::Or),
                (ast::BinOp::Xor, false) => bin(IrBin::Xor),
                (ast::BinOp::Add, true) => bin(IrBin::FAdd),
                (ast::BinOp::Sub, true) => bin(IrBin::FSub),
                (ast::BinOp::Mul, true) => bin(IrBin::FMul),
                (ast::BinOp::Div, true) => bin(IrBin::FDiv),
                _ => None,
            }?;
            Some(Inst::VBin(ir, a, b))
        };
        // Known before any instruction is written.
        inst(x, y)?;
        let a = self.load_vector(vty, ty, x, 0);
        let b = self.load_vector(vty, ty, y, 0);
        let r = self.push(inst(a, b).expect("checked"), Some(rvty));
        let out = self.vector_slot(rty);
        self.store_vector(r, rty, out, 0);
        Some(out)
    }

    /// A vector shifted by a count the same for every element (`v << n`,
    /// `v >> 3`): the count as an `i32`. `None` for the others.
    fn vector_shift(&mut self, op: ast::BinOp, a: &Expr, b: &Expr) -> Result<Option<Value>> {
        let (Some(vty), ExprKind::Splat(n)) = (self.ir_vector(&a.ty), &b.kind) else { return Ok(None) };
        let elem = a.ty.vector().expect("a vector").0;
        let ir = match op {
            ast::BinOp::Shl => IrBin::Shl,
            ast::BinOp::Shr if elem.is_signed() => IrBin::AShr,
            ast::BinOp::Shr => IrBin::LShr,
            _ => return Ok(None),
        };
        if elem.is_float() || !n.ty.is_integer() || n.ty.is_wide_int() {
            return Ok(None);
        }
        let x = self.mem(a)?;
        let count = self.rval(n)?;
        let count = self.resize(count, T::I32, false);
        let v = self.load_vector(vty, &a.ty, x, 0);
        let r = self.push(Inst::VBin(ir, v, count), Some(vty));
        let out = self.vector_slot(&a.ty);
        self.store_vector(r, &a.ty, out, 0);
        Ok(Some(out))
    }

    /// How an object of this type is copied by whole vectors: the type of
    /// each and their number. A vector of 8 bytes is the `f64` of its bits,
    /// as everywhere else; a structure of one to four vectors and nothing
    /// else (`uint8x16x3_t`) is copied as they are, so that the slots it
    /// goes through become registers.
    fn whole_vectors(&self, ty: &Type) -> Option<(T, i64)> {
        if self.short_vector(ty) {
            return Some((T::F64, 1));
        }
        if let Some(t) = self.ir_vector(ty) {
            return Some((t, 1));
        }
        let (bytes, n) = abi::vectors_of(ty, self.types).filter(|_| self.short_vectors())?;
        Some((if bytes == 8 { T::F64 } else { T::Vector(ryvex_ir::Lane::I64) }, n as i64))
    }

    /// The value of a vector of the IR, or of a structure of them, copied
    /// whole from `src` to `dst` (`false`: a value of another type, or a
    /// volatile place).
    fn copy_vector(&mut self, dst: LV, src: LV, ty: &Type) -> bool {
        let Some((t, n)) = self.whole_vectors(ty) else { return false };
        if dst.volatile || src.volatile || dst.bits.is_some() || src.bits.is_some() {
            return false;
        }
        // The alignment `off` bytes further, 0 where it is that of the type.
        let further =
            |align: u64, off: i64| if off == 0 || align == 0 { align } else { align.min(1 << off.trailing_zeros()) };
        for off in (0..n).map(|k| k * i64::from(t.bytes())) {
            let v = self.load(t, src.base, src.off + off);
            self.misaligned(v, t, further(src.align, off));
            let s = self.store(v, dst.base, dst.off + off);
            self.misaligned(s, t, further(dst.align, off));
        }
        true
    }

    /// One element of an operation on vectors of elements of type `elem`:
    /// an integer narrower than `int` is computed in `int` and truncated. A
    /// comparison gives -1 or 0 in the type `mask` of the elements of its
    /// result.
    fn vector_element(&mut self, op: ast::BinOp, x: Value, y: Value, elem: &Type, mask: &Type) -> Value {
        // As a scalar of the type: in `float`, then rounded.
        if elem.is_half() {
            let (x, y) = (self.widened_half(x, T::F32), self.widened_half(y, T::F32));
            if op.is_comparison() {
                return self.vector_element(op, x, y, &Type::Float, mask);
            }
            let r = self.arith(op, x, y, &Type::Float);
            return self.rounded_half(r);
        }
        if op.is_comparison() {
            let c = if elem.is_float() {
                self.fcmp(fcond(op), x, y)
            } else {
                let p = promote(elem);
                let (x, y) = (self.conv(x, elem, &p), self.conv(y, elem, &p));
                self.icmp(icond(op, elem.is_signed()), x, y)
            };
            let t = vt(mask);
            let one = self.resize(c, t, false);
            return self.push(Inst::Unary(IrUn::Neg, one), Some(t));
        }
        if elem.is_float() {
            return self.arith(op, x, y, elem);
        }
        let p = promote(elem);
        let (x, y) = (self.conv(x, elem, &p), self.conv(y, elem, &p));
        let r = self.arith(op, x, y, &p);
        self.conv(r, &p, elem)
    }

    /// `op` on the elements of the vectors at `x` and `y`, of type `ty`,
    /// into a new slot of the type `rty` of the result.
    fn vector_arith(&mut self, op: ast::BinOp, x: Value, y: Value, ty: &Type, rty: &Type) -> Value {
        if let Some(out) = self.vector_whole(op, x, y, ty, rty) {
            return out;
        }
        let (elem, n) = ty.vector().expect("a vector");
        let (elem, mask) = (elem.clone(), rty.vector().expect("a vector").0.clone());
        let (t, size) = (vt(&elem), self.size(&elem) as i64);
        let out = self.vector_slot(rty);
        for i in 0..n as i64 {
            let a = self.load(t, x, i * size);
            let b = self.load(t, y, i * size);
            let r = self.vector_element(op, a, b, &elem, &mask);
            self.store(r, out, i * size);
        }
        out
    }

    /// The vector of the IR `v` of floats with the sign of each lane
    /// flipped (-0.0 for 0.0): the IR has no negation of vectors.
    fn vector_fneg(&mut self, v: Value) -> Value {
        let vty = self.ty(v);
        let lane = vty.lane().expect("a vector");
        let ity = vty.with_lane(lane.int());
        let sign = 1u64 << (lane.bits() - 1);
        let mask = self.push(ryvex_ir::vector::constant(lane.int(), (0..vty.lanes()).map(|_| sign)), Some(ity));
        let bits = self.push(Inst::Cast(CastOp::Bitcast, v), Some(ity));
        let flipped = self.push(Inst::VBin(IrBin::Xor, bits, mask), Some(ity));
        self.push(Inst::Cast(CastOp::Bitcast, flipped), Some(vty))
    }

    /// `x * y + c` of the vectors of floats at the addresses `[x, y, c]`,
    /// of type `ty`, `x` negated with `neg_x` and `c` with `neg_c`, into a
    /// new slot: one `fmuladd` of the vectors of the IR, or of each
    /// element where the type has none.
    fn vector_fmuladd(&mut self, [x, y, c]: [Value; 3], neg_x: bool, neg_c: bool, ty: &Type) -> Value {
        let out = self.vector_slot(ty);
        if let Some(vty) = self.ir_vector(ty) {
            let a = self.load_vector(vty, ty, x, 0);
            let b = self.load_vector(vty, ty, y, 0);
            let z = self.load_vector(vty, ty, c, 0);
            let a = if neg_x { self.vector_fneg(a) } else { a };
            let z = if neg_c { self.vector_fneg(z) } else { z };
            let r = self.push(Inst::Fma(FmaOp::MulAdd, a, b, z), Some(vty));
            self.store_vector(r, ty, out, 0);
            return out;
        }
        let (elem, n) = ty.vector().expect("a vector");
        let (t, size) = (vt(elem), self.size(elem) as i64);
        for i in 0..n as i64 {
            let a = self.load(t, x, i * size);
            let b = self.load(t, y, i * size);
            let z = self.load(t, c, i * size);
            let a = if neg_x { self.push(Inst::Unary(IrUn::FNeg, a), Some(t)) } else { a };
            let z = if neg_c { self.push(Inst::Unary(IrUn::FNeg, z), Some(t)) } else { z };
            let r = self.push(Inst::Fma(FmaOp::MulAdd, a, b, z), Some(t));
            self.store(r, out, i * size);
        }
        out
    }

    /// [`FnGen::contracted`] of vectors of floats (GCC's `vector_size`), as
    /// clang contracts them: `x * y + c`, `c - x * y`, `-(x * y) + c`...,
    /// a scalar operand made a vector of it, into a new slot of their type
    /// ([`FnGen::vector_fmuladd`]). `None` for the other operations.
    fn vector_contracted(&mut self, op: ast::BinOp, a: &Expr, b: &Expr) -> Result<Option<Value>> {
        if !matches!(op, ast::BinOp::Add | ast::BinOp::Sub) {
            return Ok(None);
        }
        let ty = &a.ty;
        let sub = op == ast::BinOp::Sub;
        let (operands, neg_x, neg_c) = if let Some((x, y, neg)) = self.vector_product(a, ty) {
            let (x, y) = (self.mem(x)?, self.mem(y)?);
            ([x, y, self.mem(b)?], neg, sub)
        } else if let Some((x, y, neg)) = self.vector_product(b, ty) {
            let c = self.mem(a)?;
            let (x, y) = (self.mem(x)?, self.mem(y)?);
            ([x, y, c], sub != neg, false)
        } else {
            return Ok(None);
        };
        Ok(Some(self.vector_fmuladd(operands, neg_x, neg_c, ty)))
    }

    /// The operations whose result is a vector, and those on vectors;
    /// `None` for the others.
    fn expr_vector(&mut self, e: &Expr) -> Result<Option<RV>> {
        let ty = &e.ty;
        Ok(Some(match &e.kind {
            ExprKind::Binary(op, a, b) if a.ty.is_vector() => {
                if let Some(out) = self.vector_shift(*op, a, b)? {
                    return Ok(Some(RV::Mem(out)));
                }
                if let Some(out) = self.vector_contracted(*op, a, b)? {
                    return Ok(Some(RV::Mem(out)));
                }
                let x = self.mem(a)?;
                let y = self.mem(b)?;
                RV::Mem(self.vector_arith(*op, x, y, &a.ty, ty))
            }
            ExprKind::Unary(op @ (UnOp::Neg | UnOp::BitNot), a) if self.ir_vector(ty).is_some() => {
                let vty = self.ir_vector(ty).expect("a vector");
                let lane = vty.lane().expect("a vector");
                let x = self.mem(a)?;
                let v = self.load_vector(vty, ty, x, 0);
                let r = if ty.vector().is_some_and(|(e, _)| e.is_half()) {
                    let signs = ryvex_ir::vector::constant(lane, (0..vty.lanes()).map(|_| 0x8000));
                    let signs = self.push(signs, Some(vty));
                    self.push(Inst::VBin(IrBin::Xor, v, signs), Some(vty))
                } else if lane.is_float() {
                    self.vector_fneg(v)
                } else if *op == UnOp::Neg {
                    let zero = self.push(Inst::VConst([0; 32]), Some(vty));
                    self.push(Inst::VBin(IrBin::Sub, zero, v), Some(vty))
                } else {
                    let ones =
                        self.push(ryvex_ir::vector::constant(lane, (0..vty.lanes()).map(|_| u64::MAX)), Some(vty));
                    self.push(Inst::VBin(IrBin::Xor, v, ones), Some(vty))
                };
                let out = self.vector_slot(ty);
                self.store_vector(r, ty, out, 0);
                RV::Mem(out)
            }
            ExprKind::Unary(op, a) if a.ty.is_vector() => {
                let x = self.mem(a)?;
                let (elem, n) = ty.vector().expect("a vector");
                let elem = elem.clone();
                let (t, size) = (vt(&elem), self.size(&elem) as i64);
                let out = self.vector_slot(ty);
                for i in 0..n as i64 {
                    let v = self.load(t, x, i * size);
                    let r = match op {
                        UnOp::Neg if elem.is_half() => {
                            let sign = self.iconst(t, 0x8000);
                            self.bin(IrBin::Xor, v, sign)
                        }
                        UnOp::Neg if elem.is_float() => self.push(Inst::Unary(IrUn::FNeg, v), Some(t)),
                        _ => {
                            let p = promote(&elem);
                            let w = self.conv(v, &elem, &p);
                            let un = if *op == UnOp::Neg { IrUn::Neg } else { IrUn::Not };
                            let r = self.push(Inst::Unary(un, w), Some(vt(&p)));
                            self.conv(r, &p, &elem)
                        }
                    };
                    self.store(r, out, i * size);
                }
                RV::Mem(out)
            }
            ExprKind::Splat(x) if self.ir_vector(ty).is_some() => {
                let v = self.rval(x)?;
                let r = self.push(Inst::VSplat(v), self.ir_vector(ty));
                let out = self.vector_slot(ty);
                self.store_vector(r, ty, out, 0);
                RV::Mem(out)
            }
            ExprKind::Splat(x) => {
                let v = self.rval(x)?;
                let (elem, n) = ty.vector().expect("a vector");
                let size = self.size(elem) as i64;
                let out = self.vector_slot(ty);
                for i in 0..n as i64 {
                    self.store(v, out, i * size);
                }
                RV::Mem(out)
            }
            // Of 16 bytes or of 8 (two halves joined, a half taken...); an
            // element left undefined (-1) is the first.
            ExprKind::Shuffle(a, b, picks)
                if self.ir_vector(ty).is_some() && self.ir_vector(&a.ty) == self.ir_vector(ty) =>
            {
                let vty = self.ir_vector(ty).expect("a vector");
                let (x, y) = (self.mem(a)?, self.mem(b)?);
                let (va, vb) = (self.load_vector(vty, &a.ty, x, 0), self.load_vector(vty, &b.ty, y, 0));
                let n = a.ty.vector().expect("a vector").1 as usize;
                let k = Self::shuffle_picks(picks, n, vty.lanes() as usize);
                let r = self.push(Inst::VShuffle(va, vb, k), Some(vty));
                let out = self.vector_slot(ty);
                self.store_vector(r, ty, out, 0);
                RV::Mem(out)
            }
            ExprKind::Shuffle(a, b, picks) => {
                let x = self.mem(a)?;
                let y = self.mem(b)?;
                let (elem, n) = a.ty.vector().expect("a vector");
                let (t, size) = (vt(elem), self.size(elem) as i64);
                let out = self.vector_slot(ty);
                for (i, &k) in picks.iter().enumerate() {
                    let v = match k {
                        k if k < 0 => self.zero_of(t),
                        k if k < n as i64 => self.load(t, x, k * size),
                        k => self.load(t, y, (k - n as i64) * size),
                    };
                    self.store(v, out, i as i64 * size);
                }
                RV::Mem(out)
            }
            // Between integers and floats of the same width, whole; but one
            // by one where the exceptions are read ([`FnGen::check_range`]).
            ExprKind::ConvertVector(a)
                if !self.def.strict_float
                    && ![&a.ty, ty].iter().any(|t| t.vector().is_some_and(|(e, _)| e.is_half()))
                    && let (Some(from), Some(to)) = (self.ir_vector(&a.ty), self.ir_vector(ty))
                    && from.lane().map(|l| l.bytes()) == to.lane().map(|l| l.bytes()) =>
            {
                let (fe, te) = (a.ty.vector().expect("a vector").0, ty.vector().expect("a vector").0);
                let op = match (fe.is_float(), te.is_float()) {
                    (false, true) if fe.is_signed() => Some(CastOp::SIToF),
                    (false, true) => Some(CastOp::UIToF),
                    (true, false) if te.is_signed() => Some(CastOp::FToSI),
                    (true, false) => Some(CastOp::FToUI),
                    // The same bits.
                    _ => None,
                };
                let x = self.mem(a)?;
                let v = self.load_vector(from, &a.ty, x, 0);
                let r = match op {
                    Some(op) => self.push(Inst::Cast(op, v), Some(to)),
                    None => self.cast_ir(CastOp::Bitcast, v, to),
                };
                let out = self.vector_slot(ty);
                self.store_vector(r, ty, out, 0);
                RV::Mem(out)
            }
            ExprKind::ConvertVector(a) => {
                let x = self.mem(a)?;
                let ((from, n), (to, _)) = (a.ty.vector().expect("a vector"), ty.vector().expect("a vector"));
                let (from, to) = (from.clone(), to.clone());
                let (ft, fsize, tsize) = (vt(&from), self.size(&from) as i64, self.size(&to) as i64);
                let out = self.vector_slot(ty);
                for i in 0..n as i64 {
                    let v = self.load(ft, x, i * fsize);
                    let c = self.conv(v, &from, &to);
                    self.store(c, out, i * tsize);
                }
                RV::Mem(out)
            }
            // The same bytes: a vector of another type, or an integer.
            ExprKind::Cast(x) if ty.is_vector() && x.ty.is_vector() => RV::Mem(self.mem(x)?),
            ExprKind::Cast(x) if ty.is_vector() => {
                let out = self.vector_slot(ty);
                let at = LV { base: out, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                match self.expr(x)? {
                    RV::Wide(p) => self.store_wide(p, at),
                    // Of 8 bytes, the `f64` of its bits, as everywhere else.
                    RV::Val(v) if self.short_vector(ty) && self.ty(v) == T::I64 => {
                        let d = self.cast_ir(CastOp::Bitcast, v, T::F64);
                        self.store(d, out, 0);
                    }
                    RV::Val(v) => {
                        self.store(v, out, 0);
                    }
                    _ => return err(x.loc, "internal error: expected an integer"),
                }
                RV::Mem(out)
            }
            ExprKind::Cast(x) if x.ty.is_vector() && !ty.is_void() => {
                let src = self.mem(x)?;
                let at = LV { base: src, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                if ty.is_wide_int() {
                    RV::Wide(self.load_wide_of(at, ty))
                } else if self.short_vector(&x.ty) && vt(ty) == T::I64 {
                    let d = self.load(T::F64, src, 0);
                    RV::Val(self.cast_ir(CastOp::Bitcast, d, vt(ty)))
                } else {
                    RV::Val(self.load(vt(ty), src, 0))
                }
            }
            // `s += x * y`, `s -= x * y`: one `fmuladd`, as clang contracts
            // them (see [`FnGen::vector_contracted`]).
            ExprKind::CompoundAssign(op @ (ast::BinOp::Add | ast::BinOp::Sub), l, r, _, _)
                if self.vector_product(r, ty).is_some() =>
            {
                let (x, y, neg) = self.vector_product(r, ty).expect("checked");
                let (x, y) = (self.mem(x)?, self.mem(y)?);
                let lv = self.lvalue(l)?;
                let (size, align) = (self.size(ty), self.types.align(ty));
                let old = self.vector_slot(ty);
                let plain = |base| LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                if !self.copy_vector(plain(old), lv, ty) {
                    self.copy_lv(plain(old), lv, size, align);
                }
                let new = self.vector_fmuladd([x, y, old], (*op == ast::BinOp::Sub) != neg, false, ty);
                if !self.copy_vector(lv, plain(new), ty) {
                    self.copy_lv(lv, plain(new), size, align);
                }
                RV::Mem(new)
            }
            ExprKind::CompoundAssign(op, l, r, _, _) if ty.is_vector() => {
                let y = self.mem(r)?;
                let lv = self.lvalue(l)?;
                let (size, align) = (self.size(ty), self.types.align(ty));
                // The value of the place, read once, and the new one,
                // written once.
                let old = self.vector_slot(ty);
                let plain = |base| LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                if !self.copy_vector(plain(old), lv, ty) {
                    self.copy_lv(plain(old), lv, size, align);
                }
                let new = self.vector_arith(*op, old, y, ty, ty);
                if !self.copy_vector(lv, plain(new), ty) {
                    self.copy_lv(lv, plain(new), size, align);
                }
                RV::Mem(new)
            }
            _ => return Ok(None),
        }))
    }

    fn expr(&mut self, e: &Expr) -> Result<RV> {
        if let Some(v) = self.expr_complex(e)? {
            return Ok(v);
        }
        if let Some(v) = self.expr_wide(e)? {
            return Ok(v);
        }
        if let Some(v) = self.expr_vector(e)? {
            return Ok(v);
        }
        let ty = &e.ty;
        Ok(match &e.kind {
            ExprKind::Int(v) => RV::Val(self.iconst(vt(ty), *v as i64)),
            ExprKind::Float(f) if ty.is_half() => {
                let bits = ryvex_codegen::half::from_f64(*f);
                RV::Val(self.iconst(T::I16, bits.into()))
            }
            ExprKind::Float(f) => RV::Val(self.fconst(vt(ty), *f)),
            ExprKind::Quad(_) => return err(e.loc, "internal error: a long double of 128 bits as a scalar"),
            // An element of a vector of the IR at a constant place: its
            // lane, the vector read whole, so that a vector kept in a slot
            // is never read there in pieces and the slot is promoted.
            ExprKind::Deref(p) if let Some((x, k)) = self.vector_lane(p, ty) => {
                let vty = self.ir_vector(&x.ty).expect("a vector");
                let a = self.mem(x)?;
                let v = self.load_vector(vty, &x.ty, a, 0);
                RV::Val(self.push(Inst::VExtract(v, k), Some(vt(ty))))
            }
            ExprKind::Local(_)
            | ExprKind::Global(_)
            | ExprKind::Str(_)
            | ExprKind::Deref(_)
            | ExprKind::Member(..)
            | ExprKind::CompoundLocal(..) => {
                if ty.is_func() {
                    return err(e.loc, "internal error: a function used as a value");
                }
                if ty.is_atomic() {
                    return err(e.loc, "internal error: an atomic object read as another");
                }
                if let ExprKind::Local(id) = e.kind
                    && let Some(v) = self.stack_register(id)
                {
                    return Ok(RV::Val(v));
                }
                self.reach = (!ty.is_array()).then_some(sanitize::Reach::Load);
                let lv = self.lvalue(e)?;
                if lv.volatile && ty.is_aggregate_value() {
                    // The value of a volatile structure: one read of it.
                    let (size, align) = (self.size(ty), self.types.align(ty));
                    let tmp = self.slot(size.next_multiple_of(8), align);
                    self.copy_lv(
                        LV { base: tmp, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 },
                        lv,
                        size,
                        align,
                    );
                    RV::Mem(tmp)
                } else if ty.is_aggregate_value() || ty.is_array() {
                    RV::Mem(self.lv_addr(lv))
                } else if ty.is_void() {
                    RV::None
                } else {
                    let v = self.load_lv(lv, ty);
                    self.sanitize_bool(v, ty, e.loc);
                    RV::Val(v)
                }
            }
            ExprKind::Decay(x) | ExprKind::Addr(x) => {
                if let ExprKind::Global(sym) = &x.kind
                    && x.ty.is_func()
                {
                    return Ok(RV::Val(self.addr_of_symbol(sym)));
                }
                if matches!(e.kind, ExprKind::Addr(_)) && in_frame(x) {
                    self.holds = self.holds.max(Holds::Arrays);
                }
                let lv = self.lvalue(x)?;
                RV::Val(self.lv_addr(lv))
            }
            ExprKind::Unary(op, x) => {
                let v = self.rval(x)?;
                let t = self.ty(v);
                RV::Val(match op {
                    UnOp::Neg if t.is_float() => self.push(Inst::Unary(IrUn::FNeg, v), Some(t)),
                    UnOp::Neg => {
                        self.sanitize_neg(v, ty, e.loc);
                        let n = self.push(Inst::Unary(IrUn::Neg, v), Some(t));
                        self.bitint(n, ty)
                    }
                    UnOp::BitNot => {
                        let n = self.push(Inst::Unary(IrUn::Not, v), Some(t));
                        self.bitint(n, ty)
                    }
                    UnOp::LogNot => {
                        let c = if x.ty.is_half() { self.half_nonzero(v) } else { self.truth(v) };
                        let one = self.iconst(T::I8, 1);
                        let n = self.bin(IrBin::Xor, c, one);
                        self.resize(n, T::I32, false)
                    }
                })
            }
            ExprKind::Binary(op, a, b) => {
                if op.is_comparison() {
                    let c = self.compare(*op, a, b)?;
                    return Ok(RV::Val(self.resize(c, T::I32, false)));
                }
                if let Some(v) = self.contracted(*op, a, b)? {
                    return Ok(RV::Val(v));
                }
                let x = self.rval(a)?;
                let y = self.rval(b)?;
                self.sanitize_arith(*op, x, y, &a.ty, b, e.loc);
                RV::Val(self.arith_c(*op, x, y, &a.ty))
            }
            ExprKind::PtrAdd(p, i, scale) => {
                let pv = self.rval(p)?;
                let iv = self.rval(i)?;
                self.sanitize_index(p, i, iv, false, e.loc);
                let off = self.scale(iv, *scale);
                let sum = self.ptr_add(pv, off);
                self.sanitize_offset(p, (pv, off, sum), Some(i), e.loc);
                RV::Val(sum)
            }
            ExprKind::PtrDiff(a, b, scale) => {
                let x = self.rval(a)?;
                let y = self.rval(b)?;
                // In the width of `ptrdiff_t`: 32 bits on the targets of
                // 32-bit addresses, as clang computes it there.
                let t = self.index_type();
                let x = self.resize(x, t, false);
                let y = self.resize(y, t, false);
                let d = self.bin(IrBin::Sub, x, y);
                let d = if *scale > 1 {
                    let s = self.iconst(t, *scale as i64);
                    self.bin(IrBin::SDiv, d, s)
                } else {
                    d
                };
                // `ptrdiff_t` is an `int` on the 32-bit targets.
                RV::Val(self.resize(d, vt(ty), true))
            }
            ExprKind::LogAnd(..) | ExprKind::LogOr(..) => {
                let tmp = self.slot(4, 4);
                let (t, f, end) = (self.new_block(), self.new_block(), self.new_block());
                self.cond_branch(e, t, f)?;
                self.switch_to(t);
                let one = self.iconst(T::I32, 1);
                self.store(one, tmp, 0);
                self.jump(end);
                self.switch_to(f);
                let zero = self.iconst(T::I32, 0);
                self.store(zero, tmp, 0);
                self.jump(end);
                self.switch_to(end);
                RV::Val(self.load(T::I32, tmp, 0))
            }
            ExprKind::Assign(l, _) | ExprKind::CompoundAssign(_, l, ..) | ExprKind::IncDec(_, _, l, _)
                if l.ty.is_atomic() =>
            {
                return err(e.loc, "internal error: an atomic object written as another");
            }
            ExprKind::Atomic(op, object, args) => self.atomic(op, object.as_deref(), args, ty, e.loc)?,
            ExprKind::Assign(l, r) => {
                if ty.is_aggregate_value() {
                    let src = self.mem(r)?;
                    self.reach = Some(sanitize::Reach::Store);
                    let lv = self.lvalue(l)?;
                    let n = self.size(ty);
                    let a = self.types.align(ty);
                    // A member of a packed structure is read as it is aligned.
                    let align = match self.base_align(src, 0) {
                        u64::MAX => 0,
                        a => a,
                    };
                    let from = LV { base: src, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align };
                    if !self.copy_vector(lv, from, ty) {
                        self.copy_lv(lv, from, n, a);
                    }
                    // The value is what was written, not a read of the
                    // place when it is volatile.
                    return Ok(RV::Mem(if lv.volatile { src } else { self.lv_addr(lv) }));
                }
                let v = self.rval(r)?;
                self.reach = Some(sanitize::Reach::Store);
                let lv = self.lvalue(l)?;
                self.store_lv(lv, v, ty);
                RV::Val(self.assigned(lv, v, ty))
            }
            // `s += x * y`, `s -= x * y`, `s += -(x * y)`: one `fmuladd`, as
            // clang contracts them (see [`FnGen::contracted`]).
            ExprKind::CompoundAssign(op @ (ast::BinOp::Add | ast::BinOp::Sub), l, r, comp, _)
                if self.product(r, comp).is_some() =>
            {
                let (x, y, neg) = self.product(r, comp).expect("checked");
                let (mut x, y) = (self.rval(x)?, self.rval(y)?);
                let lv = self.lvalue(l)?;
                let old = self.load_lv(lv, ty);
                let o = self.conv(old, ty, comp);
                if (*op == ast::BinOp::Sub) != neg {
                    x = self.push(Inst::Unary(IrUn::FNeg, x), Some(vt(comp)));
                }
                let res = self.push(Inst::Fma(FmaOp::MulAdd, x, y, o), Some(vt(comp)));
                let new = self.conv(res, comp, ty);
                self.store_lv(lv, new, ty);
                RV::Val(self.assigned(lv, new, ty))
            }
            ExprKind::CompoundAssign(op, l, r, comp, scale) => {
                let rv = self.rval(r)?;
                self.reach = Some(sanitize::Reach::Store);
                let lv = self.lvalue(l)?;
                let old = self.load_lv(lv, ty);
                let new = if ty.is_pointer() {
                    let mut off = self.scale(rv, *scale);
                    if *op == ast::BinOp::Sub {
                        let t = self.ty(off);
                        off = self.push(Inst::Unary(IrUn::Neg, off), Some(t));
                    }
                    let sum = self.ptr_add(old, off);
                    let by = (*op == ast::BinOp::Add).then_some(&**r);
                    self.sanitize_offset(l, (old, off, sum), by, e.loc);
                    sum
                } else {
                    let o = self.conv(old, ty, comp);
                    self.sanitize_arith(*op, o, rv, comp, r, e.loc);
                    let res = self.arith_c(*op, o, rv, comp);
                    self.conv(res, comp, ty)
                };
                self.store_lv(lv, new, ty);
                RV::Val(self.assigned(lv, new, ty))
            }
            ExprKind::IncDec(prefix, inc, x, step) => {
                self.reach = Some(sanitize::Reach::Store);
                let lv = self.lvalue(x)?;
                let old = self.load_lv(lv, ty);
                let new = if ty.is_pointer() {
                    let by = if *inc { *step as i64 } else { -(*step as i64) };
                    let sum = self.ptr_add_const(old, by);
                    if self.looks_for(Checks::POINTER_OVERFLOW) {
                        let by = self.iconst(self.index_type(), by);
                        self.sanitize_offset(x, (old, by, sum), None, e.loc);
                    }
                    sum
                } else if ty.is_float() {
                    let f = if ty.is_half() { self.widened_half(old, T::F32) } else { old };
                    let t = self.ty(f);
                    let one = self.fconst(t, 1.0);
                    let r = self.bin(if *inc { IrBin::FAdd } else { IrBin::FSub }, f, one);
                    if ty.is_half() { self.rounded_half(r) } else { r }
                } else {
                    let p = promote(ty);
                    let o = self.conv(old, ty, &p);
                    let one = self.iconst(vt(&p), 1);
                    let op = if *inc { ast::BinOp::Add } else { ast::BinOp::Sub };
                    // (Those narrower than `int` wrap when converted back.)
                    self.sanitize_arith(op, o, one, &p, x, e.loc);
                    let r = self.arith_c(op, o, one, &p);
                    self.conv(r, &p, ty)
                };
                self.store_lv(lv, new, ty);
                if *prefix { RV::Val(self.assigned(lv, new, ty)) } else { RV::Val(old) }
            }
            // See the case of `__int128` above.
            ExprKind::Cond(c, a, b) if self.known_truth(c).is_some() => {
                let live = if self.known_truth(c) == Some(true) { a } else { b };
                match self.expr(live)? {
                    _ if ty.is_void() => RV::None,
                    v => v,
                }
            }
            ExprKind::Cond(c, a, b) => {
                let (tb, fb, end) = (self.new_block(), self.new_block(), self.new_block());
                self.cond_branch(c, tb, fb)?;
                if ty.is_void() {
                    self.switch_to(tb);
                    self.expr(a)?;
                    self.jump(end);
                    self.switch_to(fb);
                    self.expr(b)?;
                    self.jump(end);
                    self.switch_to(end);
                    return Ok(RV::None);
                }
                let record = ty.is_aggregate_value();
                let t = if record { T::Ptr } else { vt(ty) };
                let tmp = self.slot(t.bytes() as u64, t.bytes() as u64);
                // `c ? a : d ? b : ...` is one choice between them all, in
                // one slot: with one for each, those of a long chain would
                // all be live at each of its ends.
                let mut values = vec![];
                let (mut then, mut a, mut other, mut b) = (tb, a, fb, b);
                loop {
                    values.push(a);
                    self.choice(a, then, tmp, end)?;
                    match &b.kind {
                        ExprKind::Cond(c, x, y) if b.ty == *ty && self.known_truth(c).is_none() => {
                            self.switch_to(other);
                            (then, other) = (self.new_block(), self.new_block());
                            self.cond_branch(c, then, other)?;
                            (a, b) = (x, y);
                        }
                        _ => break,
                    }
                }
                values.push(b);
                self.choice(b, other, tmp, end)?;
                self.switch_to(end);
                let v = self.load(t, tmp, 0);
                if record {
                    // One of the addresses, as aligned as the least aligned.
                    for x in values {
                        self.note_alignment(x, v);
                    }
                }
                if record { RV::Mem(v) } else { RV::Val(v) }
            }
            ExprKind::Comma(a, b) => {
                self.expr(a)?;
                self.expr(b)?
            }
            ExprKind::Call(callee, fty, args) => match self.call(callee, fty, args, ty, e.loc)? {
                // A `_BitInt` comes back with what the convention leaves in
                // the bits above its own.
                RV::Val(v) => RV::Val(self.bitint(v, ty)),
                other => other,
            },
            ExprKind::Cast(x) => {
                let v = self.expr(x)?;
                if ty.is_void() {
                    return Ok(RV::None);
                }
                match v {
                    RV::Val(v) => {
                        self.sanitize_cast(v, &x.ty, ty, e.loc);
                        RV::Val(self.conv(v, &x.ty, ty))
                    }
                    other => other,
                }
            }
            ExprKind::VaStart(ap) if self.def.packs.is_some() => {
                return err(ap.loc, "va_start in a function that uses its variable arguments as a whole");
            }
            ExprKind::VaStart(ap) => {
                self.va_start(ap)?;
                RV::None
            }
            ExprKind::VaArg(ap) => self.va_arg(ap, ty)?,
            ExprKind::VaArgPack => {
                return err(e.loc, "'__builtin_va_arg_pack()' is only the last argument of a call, a variable one");
            }
            ExprKind::VaArgPackLen => match &self.def.pack {
                Some((_, n)) => RV::Val(self.iconst(T::I32, *n as i64)),
                None => return err(e.loc, NOT_INLINED),
            },
            ExprKind::VaCopy(d, s) => {
                let dst = self.va_list_addr(d)?;
                match self.conv {
                    Conv::SysV | Conv::Aapcs64 | Conv::S390x if !self.is_ms_list(d) => {
                        let src = self.va_list_addr(s)?;
                        let n = if self.conv == Conv::SysV { 24 } else { 32 };
                        self.copy(dst, 0, src, 0, n, 8);
                    }
                    _ => {
                        let v = self.rval(s)?;
                        self.store(v, dst, 0);
                    }
                }
                RV::None
            }
            ExprKind::Register(name) => RV::Val(self.read_register(name, vt(ty))),
            ExprKind::Union(init) => {
                let place = self.slot(self.size(ty).next_multiple_of(8), self.types.align(ty));
                self.init_object(place, ty, init)?;
                if ty.is_scalar() { RV::Val(self.load(vt(ty), place, 0)) } else { RV::Mem(place) }
            }
            ExprKind::StmtExpr(stmts) => {
                let Some((last, rest)) = stmts.split_last() else { return Ok(RV::None) };
                let contract = self.contract;
                let outer = self.scoped.len();
                for s in rest {
                    self.stmt(s)?;
                }
                let v = match last {
                    Stmt::Expr(x) => self.expr(x)?,
                    s => {
                        self.stmt(s)?;
                        RV::None
                    }
                };
                // Its arrays of variable length give back their memory, unless
                // the value is still read there; what a `cleanup` changes is
                // not the value.
                let cleaned = self.scoped[outer..].iter().any(|s| matches!(s, Scoped::Cleanup(..)));
                let v = match v {
                    RV::Mem(at) if cleaned => {
                        let place = self.slot(self.size(ty).next_multiple_of(8), self.types.align(ty));
                        self.copy_typed(place, at, ty);
                        RV::Mem(place)
                    }
                    v => v,
                };
                if cleaned || !matches!(v, RV::Mem(..)) {
                    self.leave(outer)?;
                }
                self.scoped.truncate(outer);
                self.contract = contract;
                v
            }
            ExprKind::SysWrite(args) => {
                let vals = args.iter().map(|a| self.rval(a)).collect::<Result<Vec<_>>>()?;
                RV::Val(self.push(Inst::Sys(SysOp::Write, vals), Some(T::I64)))
            }
            ExprKind::SysExit(a) => {
                let v = self.rval(a)?;
                self.push(Inst::Sys(SysOp::Exit, vec![v]), None);
                RV::None
            }
            ExprKind::Unreachable => {
                if self.looks_for(Checks::UNREACHABLE) {
                    self.sanitize_unreachable(e.loc);
                } else {
                    self.term(Term::Unreachable);
                }
                RV::None
            }
            ExprKind::Trap => {
                self.term(Term::Trap);
                RV::None
            }
            ExprKind::Builtin(Builtin::HalfIn, args) => RV::Val(self.half_operand(&args[0])?),
            ExprKind::Builtin(Builtin::HalfOf, args) => RV::Val(self.half_result(&args[0])?),
            ExprKind::Builtin(op, args) => RV::Val(self.builtin(*op, args, e.loc)?),
            ExprKind::Splat(_) | ExprKind::Shuffle(..) | ExprKind::ConvertVector(_) | ExprKind::Complex(..) => {
                return err(e.loc, "internal error: an operation not lowered");
            }
            ExprKind::Intrinsic(row, args) => self.intrinsic(row, args, e.loc)?,
            ExprKind::Neon(row, args) => self.neon(row, args)?,
            ExprKind::Alloca(size, align, fill) => {
                self.holds = Holds::Buffers;
                let n = self.rval(size)?;
                let n = if self.ty(n) == T::I64 { n } else { self.cast_ir(CastOp::Zext, n, T::I64) };
                let p = self.push(Inst::Alloca(n, *align as u32), Some(T::Ptr));
                if let Some(byte) = *fill {
                    let z = self.iconst(T::I32, i64::from(byte));
                    let n = if self.size_t() == T::I64 { n } else { self.cast_ir(CastOp::Trunc, n, T::I32) };
                    self.push(Inst::Call("memset".into(), vec![p, z, n], false), Some(T::Ptr));
                }
                RV::Val(p)
            }
        })
    }

    /// The bytes of an integer in the other order.
    fn bswap(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        if t.bits() > 16 {
            return self.push(Inst::Unary(IrUn::Bswap, x), Some(t));
        }
        let eight = self.iconst(t, 8);
        let (a, b) = (self.bin(IrBin::Shl, x, eight), self.bin(IrBin::LShr, x, eight));
        self.bin(IrBin::Or, a, b)
    }

    /// The zeros below the lowest bit set of an integer, or above the
    /// highest one: an `int`, the number of bits of its type for 0.
    fn zeros(&mut self, op: IrUn, x: Value) -> Value {
        let t = self.ty(x);
        if t.bits() >= 32 {
            let n = self.push(Inst::Unary(op, x), Some(t));
            return self.resize(n, T::I32, false);
        }
        let x = self.resize(x, T::I32, false);
        if op == IrUn::Ctz {
            // A bit above the last one stops the count.
            let end = self.iconst(T::I32, 1 << t.bits());
            let x = self.bin(IrBin::Or, x, end);
            return self.push(Inst::Unary(op, x), Some(T::I32));
        }
        let n = self.push(Inst::Unary(op, x), Some(T::I32));
        let above = self.iconst(T::I32, i64::from(32 - t.bits()));
        self.bin(IrBin::Sub, n, above)
    }

    /// Whether a condition is a constant expression, and true
    /// ([`consteval::known_truth`]): one that computes on floats is not
    /// where their environment is accessed.
    fn known_truth(&self, c: &Expr) -> Option<bool> {
        if self.def.strict_float && consteval::computes_floats(c) {
            return None;
        }
        consteval::known_truth(c, self.types)
    }

    // --- Atomic operations ---

    /// The value of an object of type `ty` as the 64-bit integer of its
    /// bytes, zeros above them, that the functions of
    /// [`ryvex_codegen::threads`] take. A structure is read where it is.
    fn atomic_bits(&mut self, v: RV, ty: &Type, loc: Loc) -> Result<Value> {
        let int = Self::atomic_int(self.size(ty));
        let v = match v {
            RV::Mem(m) => {
                // A copy that is aligned for it.
                let (size, align) = (self.size(ty), self.types.align(ty));
                let tmp = self.slot(8, 8);
                self.copy(tmp, 0, m, 0, size, align);
                self.load(int, tmp, 0)
            }
            RV::Val(v) if self.ty(v).is_float() => self.cast_ir(CastOp::Bitcast, v, int),
            RV::Val(v) => self.resize(v, int, false),
            _ => return err(loc, "internal error: no value"),
        };
        Ok(self.resize(v, T::I64, false))
    }

    /// The value of type `ty` whose bytes [`FnGen::atomic_bits`] gives.
    fn atomic_value(&mut self, bits: Value, ty: &Type) -> RV {
        let int = Self::atomic_int(self.size(ty));
        let v = self.resize(bits, int, false);
        if ty.is_record() {
            let tmp = self.slot(8, 8);
            self.store(v, tmp, 0);
            return RV::Mem(tmp);
        }
        let t = vt(ty);
        RV::Val(if t.is_float() { self.cast_ir(CastOp::Bitcast, v, t) } else { self.resize(v, t, false) })
    }

    /// The integer of the IR of `size` bytes.
    fn atomic_int(size: u64) -> T {
        match size {
            1 => T::I8,
            2 => T::I16,
            4 => T::I32,
            _ => T::I64,
        }
    }

    /// An operation of [`ryvex_codegen::threads`] on the `size` bytes at
    /// `p`.
    fn atomic_call(&mut self, op: &str, size: u64, args: Vec<Value>) -> Value {
        let ret = (!matches!(op, "store" | "put")).then_some(T::I64);
        self.push(Inst::Call(format!("__ryvex_atomic_{op}_{size}"), args, false), ret)
    }

    /// The place of the object of an atomic operation, and its size: an
    /// error where the target has no such operation, or where the object
    /// is not aligned to its size, which would not be atomic. (Those of
    /// i686 are atomic on 8 bytes at any address, where the ABI aligns a
    /// `long long` to 4.)
    fn atomic_place(&mut self, object: &Expr, loc: Loc) -> Result<(Value, u64)> {
        let (size, widest) = (self.size(&object.ty), u64::from(self.unit.atomic_bytes));
        if size > widest {
            return err(loc, format!("atomic operations on {size} bytes are not supported on this target"));
        }
        let align = self.lv_align(object);
        let enough = if self.conv == Conv::I386 && size == 8 { 4 } else { size };
        if align < enough {
            return err(
                loc,
                format!("an atomic operation on {size} bytes at an address aligned to {align} is not supported"),
            );
        }
        let lv = self.lvalue(object)?;
        Ok((self.lv_addr(lv), size))
    }

    /// An atomic operation ([`AtomicOp`]) on `object`, of the value type
    /// `ty`.
    fn atomic(&mut self, op: &AtomicOp, object: Option<&Expr>, args: &[Expr], ty: &Type, loc: Loc) -> Result<RV> {
        let Some(object) = object else {
            if self.unit.atomic_bytes == 0 {
                return err(loc, "atomic operations are not supported on this target");
            }
            let fence = match op {
                AtomicOp::Signal => Inst::Asm(Box::new(ryvex_ir::Asm::barrier())),
                AtomicOp::Order => Inst::Call("__ryvex_atomic_order".into(), vec![], false),
                _ => Inst::Call("__ryvex_atomic_fence".into(), vec![], false),
            };
            self.push(fence, None);
            return Ok(RV::None);
        };
        let of = object.ty.value();
        if of.is_complex() || matches!(op, AtomicOp::Update { comp, .. } if comp.is_complex()) {
            return self.atomic_complex(op, object, args, ty, loc);
        }
        match op {
            AtomicOp::Load => {
                let (p, size) = self.atomic_place(object, loc)?;
                let bits = self.atomic_call("load", size, vec![p]);
                Ok(self.atomic_value(bits, of))
            }
            AtomicOp::Store | AtomicOp::Put | AtomicOp::Swap => {
                let v = self.expr(&args[0])?;
                let bits = self.atomic_bits(v, of, loc)?;
                let (p, size) = self.atomic_place(object, loc)?;
                if *op == AtomicOp::Swap {
                    let old = self.atomic_call("swap", size, vec![p, bits]);
                    return Ok(self.atomic_value(old, of));
                }
                self.atomic_call(if *op == AtomicOp::Put { "put" } else { "store" }, size, vec![p, bits]);
                Ok(if ty.is_void() { RV::None } else { v })
            }
            AtomicOp::CompareSwap { wrote } => {
                let (v, new) = (self.expr(&args[0])?, self.expr(&args[1])?);
                let (v, new) = (self.atomic_bits(v, of, loc)?, self.atomic_bits(new, of, loc)?);
                let (p, size) = self.atomic_place(object, loc)?;
                let seen = self.atomic_call("cas", size, vec![p, v, new]);
                Ok(if *wrote { RV::Val(self.icmp(ICond::Eq, seen, v)) } else { self.atomic_value(seen, of) })
            }
            AtomicOp::CompareExchange => {
                let new = self.expr(&args[1])?;
                let new = self.atomic_bits(new, of, loc)?;
                let place = self.lvalue(&args[0])?;
                let expected = if of.is_record() {
                    let v = RV::Mem(self.lv_addr(place));
                    self.atomic_bits(v, of, loc)?
                } else {
                    let v = RV::Val(self.load_lv(place, &args[0].ty));
                    self.atomic_bits(v, &args[0].ty, loc)?
                };
                let (p, size) = self.atomic_place(object, loc)?;
                let seen = self.atomic_call("cas", size, vec![p, expected, new]);
                let wrote = self.icmp(ICond::Eq, seen, expected);
                let (failed, end) = (self.new_block(), self.new_block());
                self.term(Term::Br(wrote, end, failed));
                self.switch_to(failed);
                match self.atomic_value(seen, &args[0].ty) {
                    RV::Mem(m) => {
                        let align = self.types.align(of);
                        let from = LV { base: m, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 };
                        self.copy_lv(place, from, size, align);
                    }
                    RV::Val(v) => self.store_lv(place, v, &args[0].ty),
                    _ => return err(loc, "internal error: no value"),
                }
                self.jump(end);
                self.switch_to(end);
                Ok(RV::Val(wrote))
            }
            AtomicOp::Update { op, comp, scale, old } => {
                let mut by = self.expr(&args[0])?;
                // That of a `_Float16` is done in `float`, as the others.
                let comp = if comp.is_half() {
                    by = self.convert(by, comp, &Type::Float, loc)?;
                    &Type::Float
                } else {
                    comp
                };
                let sum = matches!(op, UpdateOp::Arith(ast::BinOp::Add | ast::BinOp::Sub));
                if sum && (of.is_pointer() || of.is_integer() && !of.is_bool() && comp.is_integer()) {
                    // Modulo the size of the object, whatever type the sum
                    // is computed in: one addition.
                    let by = if of.is_pointer() {
                        let by = self.rv_scalar(by, loc)?;
                        self.scale(by, *scale)
                    } else {
                        let by = self.convert(by, comp, of, loc)?;
                        self.rv_scalar(by, loc)?
                    };
                    let int = Self::atomic_int(self.size(of));
                    let mut by = self.resize(by, int, true);
                    if *op == UpdateOp::Arith(ast::BinOp::Sub) {
                        by = self.push(Inst::Unary(IrUn::Neg, by), Some(int));
                    }
                    let (p, size) = self.atomic_place(object, loc)?;
                    let word = self.resize(by, T::I64, false);
                    let was = self.atomic_call("add", size, vec![p, word]);
                    if *old {
                        return Ok(self.atomic_value(was, of));
                    }
                    let was = self.resize(was, int, false);
                    let now = self.bin(IrBin::Add, was, by);
                    let now = self.resize(now, T::I64, false);
                    return Ok(self.atomic_value(now, of));
                }
                // The value read, what the operation gives of it, written if
                // the object still holds the value read, again otherwise
                // with the one it holds.
                let (p, size) = self.atomic_place(object, loc)?;
                let first = self.atomic_call("load", size, vec![p]);
                let seen = self.slot(8, 8);
                self.store(first, seen, 0);
                let (again, done) = (self.new_block(), self.new_block());
                self.enter(again);
                let was = self.load(T::I64, seen, 0);
                let value = self.atomic_value(was, of);
                let x = self.convert(value, of, comp, loc)?;
                let new = self.updated(*op, x, by, comp, loc)?;
                let new = self.convert(new, comp, of, loc)?;
                let bits = self.atomic_bits(new, of, loc)?;
                let now = self.atomic_call("cas", size, vec![p, was, bits]);
                self.store(now, seen, 0);
                let wrote = self.icmp(ICond::Eq, now, was);
                self.term(Term::Br(wrote, done, again));
                self.switch_to(done);
                Ok(if *old { value } else { new })
            }
            AtomicOp::Fence | AtomicOp::Order | AtomicOp::Signal => err(loc, "internal error: a fence on an object"),
        }
    }

    /// The value of a scalar of one value of the IR.
    fn rv_scalar(&self, v: RV, loc: Loc) -> Result<Value> {
        match v {
            RV::Val(v) => Ok(v),
            _ => err(loc, "internal error: expected a scalar value"),
        }
    }

    /// What an atomic update computes of two operands of type `ty`; the
    /// integers wrap, as the operations of `<stdatomic.h>` do.
    fn updated(&mut self, op: UpdateOp, x: RV, y: RV, ty: &Type, loc: Loc) -> Result<RV> {
        let bop = match op {
            UpdateOp::Arith(op) => op,
            _ => ast::BinOp::And,
        };
        if self.types.is_pair(ty) {
            return self.arith_rv(bop, x, y, ty, loc);
        }
        let (x, y) = (self.rv_scalar(x, loc)?, self.rv_scalar(y, loc)?);
        Ok(RV::Val(match op {
            UpdateOp::Arith(op) => self.arith(op, x, y, ty),
            UpdateOp::Nand => {
                let both = self.arith(ast::BinOp::And, x, y, ty);
                let t = self.ty(both);
                self.push(Inst::Unary(IrUn::Not, both), Some(t))
            }
            UpdateOp::Min | UpdateOp::Max => {
                let less = if op == UpdateOp::Min { ast::BinOp::Lt } else { ast::BinOp::Gt };
                let keep = if ty.is_float() {
                    self.fcmp(fcond(less), x, y)
                } else {
                    self.icmp(icond(less, ty.is_signed()), x, y)
                };
                self.select(keep, x, y)
            }
        }))
    }

    fn select(&mut self, c: Value, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::Select(c, a, b), Some(t))
    }

    /// The number of bits set in an integer, with shifts and masks.
    fn popcount(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        let x = self.resize(x, T::I64, false);
        let k = |g: &mut Self, v: u64| g.iconst(T::I64, v as i64);
        let (c1, c2, c4, c01) = (k(self, 1), k(self, 2), k(self, 4), k(self, 0x0101_0101_0101_0101));
        let m1 = k(self, 0x5555_5555_5555_5555);
        let m2 = k(self, 0x3333_3333_3333_3333);
        let m4 = k(self, 0x0f0f_0f0f_0f0f_0f0f);
        let s = self.bin(IrBin::LShr, x, c1);
        let s = self.bin(IrBin::And, s, m1);
        let x = self.bin(IrBin::Sub, x, s);
        let a = self.bin(IrBin::And, x, m2);
        let s = self.bin(IrBin::LShr, x, c2);
        let s = self.bin(IrBin::And, s, m2);
        let x = self.bin(IrBin::Add, a, s);
        let s = self.bin(IrBin::LShr, x, c4);
        let x = self.bin(IrBin::Add, x, s);
        let x = self.bin(IrBin::And, x, m4);
        let x = self.bin(IrBin::Mul, x, c01);
        let c56 = k(self, 56);
        let x = self.bin(IrBin::LShr, x, c56);
        self.resize(x, t, false)
    }

    fn builtin(&mut self, op: Builtin, args: &[Expr], loc: Loc) -> Result<Value> {
        match op {
            Builtin::VlaLength => return self.sanitize_length(&args[0], loc),
            Builtin::Overflow(op) => return self.overflow(op, args),
            Builtin::ReturnAddress | Builtin::FrameAddress => {
                let level = args.first().and_then(|n| consteval::int(n, self.types)).unwrap_or(0);
                return self.frame(op, level, loc);
            }
            Builtin::Unordered | Builtin::LessGreater | Builtin::Is(_) | Builtin::IsInfSign | Builtin::FpClassify => {
                return self.classify(op, args, loc);
            }
            _ => {}
        }
        let vals = args.iter().map(|a| self.rval(a)).collect::<Result<Vec<_>>>()?;
        let x = vals[0];
        let t = self.ty(x);
        let int = |g: &mut Self, v: Value| g.resize(v, T::I32, false);
        if let Builtin::Quiet(op) = op {
            // The comparison of some processors raises an exception for a
            // NaN (`flt` of RISC-V): of zeros then.
            let y = vals[1];
            let (one, other) = (self.fcmp(FCond::Eq, x, x), self.fcmp(FCond::Eq, y, y));
            let ordered = self.bin(IrBin::And, one, other);
            let zero = self.fconst(t, 0.0);
            let (x, y) = (self.select(ordered, x, zero), self.select(ordered, y, zero));
            let c = self.fcmp(fcond(op), x, y);
            let c = self.bin(IrBin::And, c, ordered);
            return Ok(int(self, c));
        }
        Ok(match op {
            Builtin::Popcount => {
                let n = self.popcount(x);
                int(self, n)
            }
            Builtin::Parity => {
                let n = self.popcount(x);
                let n = int(self, n);
                let one = self.iconst(T::I32, 1);
                self.bin(IrBin::And, n, one)
            }
            Builtin::Clz => {
                if vals.len() == 1 {
                    self.sanitize_zeros(x, 1, loc);
                }
                let n = self.zeros(IrUn::Clz, x);
                self.unless_zero(x, n, vals.get(1).copied())
            }
            Builtin::Clrsb => {
                // The leading zeros of the bits that differ from the sign,
                // but the sign bit itself.
                let top = self.iconst(t, t.bits() as i64 - 1);
                let sign = self.bin(IrBin::AShr, x, top);
                let v = self.bin(IrBin::Xor, x, sign);
                let n = self.zeros(IrUn::Clz, v);
                let one = self.iconst(T::I32, 1);
                self.bin(IrBin::Sub, n, one)
            }
            Builtin::Ctz => {
                if vals.len() == 1 {
                    self.sanitize_zeros(x, 0, loc);
                }
                let n = self.zeros(IrUn::Ctz, x);
                self.unless_zero(x, n, vals.get(1).copied())
            }
            Builtin::Ffs => {
                let n = self.zeros(IrUn::Ctz, x);
                let one = self.iconst(T::I32, 1);
                let n1 = self.bin(IrBin::Add, n, one);
                let zero = self.iconst(t, 0);
                let is0 = self.icmp(ICond::Eq, x, zero);
                let z = self.iconst(T::I32, 0);
                self.select(is0, z, n1)
            }
            Builtin::Bswap => self.bswap(x),
            Builtin::Bitreverse => {
                // Halves exchanged, then the halves of each, to the bits.
                let mut v = x;
                let mut sh = t.bits() / 2;
                while sh > 0 {
                    let mut mask = (1u64 << sh) - 1;
                    let mut w = 2 * sh;
                    while w < t.bits() {
                        mask |= mask << w;
                        w *= 2;
                    }
                    let mask = self.iconst(t, mask as i64);
                    let c = self.iconst(t, sh as i64);
                    let high = self.bin(IrBin::LShr, v, c);
                    let high = self.bin(IrBin::And, high, mask);
                    let low = self.bin(IrBin::And, v, mask);
                    let low = self.bin(IrBin::Shl, low, c);
                    v = self.bin(IrBin::Or, high, low);
                    sh /= 2;
                }
                v
            }
            Builtin::Rotate { left } => {
                // Both counts below the number of bits: of a turn of 0, the
                // value twice.
                let last = self.iconst(t, t.bits() as i64 - 1);
                let zero = self.iconst(t, 0);
                let n = self.bin(IrBin::And, vals[1], last);
                let back = self.bin(IrBin::Sub, zero, vals[1]);
                let back = self.bin(IrBin::And, back, last);
                let (l, r) = if left { (n, back) } else { (back, n) };
                let a = self.bin(IrBin::Shl, x, l);
                let b = self.bin(IrBin::LShr, x, r);
                self.bin(IrBin::Or, a, b)
            }
            Builtin::Abs => {
                let zero = self.iconst(t, 0);
                let below = self.icmp(ICond::Slt, x, zero);
                let minus = self.bin(IrBin::Sub, zero, x);
                self.select(below, minus, x)
            }
            Builtin::Carry(op) => {
                let (b, carry, out) = (vals[1], vals[2], vals[3]);
                let ir = if op == ast::BinOp::Add { IrBin::Add } else { IrBin::Sub };
                let one = self.bin(ir, x, b);
                let two = self.bin(ir, one, carry);
                let (c1, c2) = if op == ast::BinOp::Add {
                    (self.icmp(ICond::Ult, one, x), self.icmp(ICond::Ult, two, one))
                } else {
                    (self.icmp(ICond::Ult, x, b), self.icmp(ICond::Ult, one, carry))
                };
                let c = self.bin(IrBin::Or, c1, c2);
                let c = self.resize(c, t, false);
                self.store(c, out, 0);
                two
            }
            Builtin::Fabs => self.fabs(x),
            Builtin::Prefetch { write, level } => {
                let arm = matches!(self.conv, Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64);
                self.push(Inst::Asm(Box::new(ryvex_codegen::asm::prefetch(arm, x, write, level))), None)
            }
            Builtin::HalfCopysign => {
                let (rest, sign) = (self.iconst(t, 0x7fff), self.iconst(t, 0x8000));
                let (rest, sign) = (self.bin(IrBin::And, x, rest), self.bin(IrBin::And, vals[1], sign));
                self.bin(IrBin::Or, rest, sign)
            }
            Builtin::HalfIn
            | Builtin::HalfOf
            | Builtin::VlaLength
            | Builtin::ReturnAddress
            | Builtin::FrameAddress
            | Builtin::Overflow(_)
            | Builtin::Unordered
            | Builtin::LessGreater
            | Builtin::Quiet(_)
            | Builtin::Is(_)
            | Builtin::IsInfSign
            | Builtin::FpClassify => unreachable!("handled above"),
        })
    }

    /// `n`, or `other` when there is one and `x` is zero.
    fn unless_zero(&mut self, x: Value, n: Value, other: Option<Value>) -> Value {
        let Some(other) = other else { return n };
        let zero = self.iconst(self.ty(x), 0);
        let none = self.icmp(ICond::Eq, x, zero);
        self.select(none, other, n)
    }

    /// The address the function returns to, or that of its frame. Every
    /// backend saves the return address at a place it keeps from the
    /// arguments on the stack ([`Inst::StackArgs`]), but that of SPARC64,
    /// where it stays in a register window, and those of Windows on ARM64.
    /// The frame is what clang gives where a chain of frames starts there
    /// (the place of the saved frame pointer on x86, AArch64 and ARMv7, the
    /// top of the frame on RISC-V and LoongArch64), else its top. With a
    /// `level`, those of a caller, found through the chain of the frames:
    /// what is there is right where every function keeps it, as GCC has it.
    fn frame(&mut self, op: Builtin, level: i64, loc: Loc) -> Result<Value> {
        let below = i64::from(self.below);
        let (ret, frame) = match self.own {
            Conv::SysV | Conv::Aapcs64 | Conv::Apple64 => (-8, -16),
            Conv::Win64 => (-40, -48),
            Conv::I386 => (-4, -8),
            Conv::Lp64d | Conv::Ilp32d | Conv::La64 | Conv::N64 => {
                let home = (below + 15) / 16 * 16;
                (-home - if self.own == Conv::Ilp32d { 4 } else { 8 }, -home)
            }
            Conv::AapcsVfp => {
                let home = (below + 7) / 8 * 8;
                (-home - 4, -home - 8)
            }
            // At 16 bytes of the frame of the caller, whose area of
            // parameters starts at 32, or 48 in ELFv1.
            Conv::Elfv2 => (-80, -96),
            Conv::Elfv1 => (-96, -112),
            // `%r14` in the save area the caller gives.
            Conv::S390x => (-48, -160),
            Conv::V9 | Conv::WinArm64 => {
                return err(loc, "the address of the frame or of the caller is not supported on this target");
            }
        };
        if level > 0 && !matches!(self.own, Conv::SysV | Conv::Aapcs64 | Conv::Apple64 | Conv::I386) {
            return err(loc, "the address of the frame or of the caller of a caller is not supported on this target");
        }
        if op == Builtin::FrameAddress || level > 0 {
            let args = self.push(Inst::StackArgs(0), Some(T::Ptr));
            let mut at = self.ptr_add_const(args, frame);
            // Each frame starts with the address of that of its caller, and
            // the return address after it.
            for _ in 0..level {
                at = self.load(T::Ptr, at, 0);
            }
            if op == Builtin::FrameAddress {
                return Ok(at);
            }
            let address = self.load(T::Ptr, at, ret - frame);
            return Ok(self.plain_address(address));
        }
        // RYVEX calls those that receive whole registers of vectors through
        // a function of its own, which places the arguments: the address
        // would be in that function. (On x86-64 but for Android, a function
        // with variable arguments is called by itself.)
        let f = &self.func;
        let variadic = self.def.ty.variadic && self.va_words.is_none();
        let itself = variadic && self.own == Conv::SysV && (self.types.x87 || !self.types.quad);
        if !itself && (!f.quads.is_empty() || f.quad_ret) {
            return err(
                loc,
                "the return address of a function with variable arguments, or with a `long double` or a vector \
                 of 16 bytes in a vector register, is not supported on this target",
            );
        }
        let args = self.push(Inst::StackArgs(0), Some(T::Ptr));
        let address = self.load(T::Ptr, args, ret);
        Ok(self.plain_address(address))
    }

    /// A return address without the signature it may have on AArch64.
    fn plain_address(&mut self, address: Value) -> Value {
        if self.own != Conv::Aapcs64 {
            return address;
        }
        let plain = ryvex_codegen::asm::return_address(address);
        self.push(Inst::Asm(Box::new(plain)), Some(T::Ptr))
    }

    /// The absolute value of a float, its sign bit cleared.
    fn fabs(&mut self, x: Value) -> Value {
        let t = self.ty(x);
        if t == T::I16 {
            // The bits of a `_Float16`.
            let m = self.iconst(t, 0x7fff);
            return self.bin(IrBin::And, x, m);
        }
        let it = if t == T::F32 { T::I32 } else { T::I64 };
        let i = self.cast_ir(CastOp::Bitcast, x, it);
        let m = self.iconst(it, (it.mask() >> 1) as i64);
        let i = self.bin(IrBin::And, i, m);
        self.cast_ir(CastOp::Bitcast, i, t)
    }

    /// `__builtin_{add,sub,mul}_overflow(a, b, &r)`: stores the result
    /// wrapped to the type of `r`, gives whether the exact result did not
    /// fit. Operands of at most 32 bits are computed exactly in 64 bits;
    /// wider ones that convert to the type of the result without change of
    /// value are checked with the usual tests of that type, the others by
    /// [`FnGen::overflow_mixed`].
    fn overflow(&mut self, op: ast::BinOp, args: &[Expr]) -> Result<Value> {
        let res_ty = args[2].ty.pointee().cloned().expect("checked pointer");
        let (rt, rs) = (vt(&res_ty), res_ty.is_signed());
        let a = self.rval(&args[0])?;
        let b = self.rval(&args[1])?;
        let p = self.rval(&args[2])?;
        let (at, bt) = (&args[0].ty, &args[1].ty);
        let irop = match op {
            ast::BinOp::Add => IrBin::Add,
            ast::BinOp::Sub => IrBin::Sub,
            _ => IrBin::Mul,
        };
        let narrow = |t: &Type| vt(t).bits() <= 32;
        if narrow(at) && narrow(bt) {
            let a = self.resize(a, T::I64, at.is_signed());
            let b = self.resize(b, T::I64, bt.is_signed());
            let r = self.bin(irop, a, b);
            // The exact value is `r` as a signed number, except for the
            // product of two unsigned operands, which is `r` unsigned.
            let unsigned_mul = op == ast::BinOp::Mul && !at.is_signed() && !bt.is_signed();
            let zero = self.iconst(T::I64, 0);
            let ovf = if rt == T::I64 {
                let neg = self.icmp(ICond::Slt, r, zero);
                if rs == unsigned_mul { neg } else { self.iconst(T::I8, 0) }
            } else {
                let w = self.resize(r, rt, false);
                let back = self.resize(w, T::I64, rs);
                self.icmp(ICond::Ne, back, r)
            };
            let w = self.resize(r, rt, false);
            self.store(w, p, 0);
            return Ok(ovf);
        }
        let fits = |t: &Type| (t.is_signed() == rs || vt(t).bits() < rt.bits()) && vt(t).bits() <= rt.bits();
        if op == ast::BinOp::Mul || rt != T::I64 || !fits(at) || !fits(bt) {
            let a = self.resize(a, T::I64, at.is_signed());
            let b = self.resize(b, T::I64, bt.is_signed());
            let (w, ovf) = self.overflow_mixed(op, (a, at.is_signed()), (b, bt.is_signed()), rt, rs);
            self.store(w, p, 0);
            return Ok(ovf);
        }
        let a = self.resize(a, T::I64, at.is_signed());
        let b = self.resize(b, T::I64, bt.is_signed());
        let r = self.bin(irop, a, b);
        self.store(r, p, 0);
        let zero = self.iconst(T::I64, 0);
        Ok(match (op, rs) {
            (ast::BinOp::Add, false) => self.icmp(ICond::Ult, r, a),
            (ast::BinOp::Sub, false) => self.icmp(ICond::Ult, a, b),
            (ast::BinOp::Add, true) | (ast::BinOp::Sub, true) => {
                // Signed: the sign of the result is wrong.
                let x = self.bin(IrBin::Xor, a, r);
                let y = if op == ast::BinOp::Add { self.bin(IrBin::Xor, b, r) } else { self.bin(IrBin::Xor, a, b) };
                let both = self.bin(IrBin::And, x, y);
                self.icmp(ICond::Slt, both, zero)
            }
            _ => unreachable!("computed in two halves"),
        })
    }

    /// An operation on two `i64`, each signed or not, whose exact result goes
    /// to an integer of the type `rt`, signed (`rs`) or not: the result
    /// wrapped to it, and whether it does not hold the exact one.
    fn overflow_mixed(
        &mut self,
        op: ast::BinOp,
        (a, a_signed): (Value, bool),
        (b, b_signed): (Value, bool),
        rt: T,
        rs: bool,
    ) -> (Value, Value) {
        let zero = self.iconst(T::I64, 0);
        let top = self.iconst(T::I64, 63);
        // The exact result in two halves.
        let (low, high) = if op == ast::BinOp::Mul {
            let low = self.bin(IrBin::Mul, a, b);
            let high = self.bin(if a_signed && b_signed { IrBin::SMulH } else { IrBin::UMulH }, a, b);
            // One signed: less the other where it is negative.
            let high = match (a_signed, b_signed) {
                (true, false) | (false, true) => {
                    let (x, y) = if a_signed { (a, b) } else { (b, a) };
                    let sign = self.bin(IrBin::AShr, x, top);
                    let less = self.bin(IrBin::And, sign, y);
                    self.bin(IrBin::Sub, high, less)
                }
                _ => high,
            };
            (low, high)
        } else {
            // The upper halves extend the operands.
            let mut upper = |x: Value, signed: bool| if signed { self.bin(IrBin::AShr, x, top) } else { zero };
            let (ha, hb) = (upper(a, a_signed), upper(b, b_signed));
            let irop = if op == ast::BinOp::Add { IrBin::Add } else { IrBin::Sub };
            let low = self.bin(irop, a, b);
            let carry = if op == ast::BinOp::Add { (low, a) } else { (a, b) };
            let carry = self.icmp(ICond::Ult, carry.0, carry.1);
            let carry = self.resize(carry, T::I64, false);
            let high = self.bin(irop, ha, hb);
            (low, self.bin(irop, high, carry))
        };
        // The result extended to two halves again.
        let w = self.resize(low, rt, false);
        let back = self.resize(w, T::I64, rs);
        let back_high = if rs { self.bin(IrBin::AShr, back, top) } else { zero };
        let x = self.icmp(ICond::Ne, back, low);
        let y = self.icmp(ICond::Ne, back_high, high);
        (w, self.bin(IrBin::Or, x, y))
    }

    /// An index times the size of an element, in `i64`.
    /// An index times the size of the elements, as an offset of
    /// [`FnGen::index_type`]: modulo 2^32 on the targets of 32-bit addresses,
    /// which is all an address of theirs keeps.
    fn scale(&mut self, i: Value, scale: u64) -> Value {
        let t = self.index_type();
        let i = self.resize(i, t, true);
        if scale == 1 {
            return i;
        }
        let s = self.iconst(t, scale as i64);
        self.bin(IrBin::Mul, i, s)
    }

    /// The factors of `e` when it is a product of `float` or `double` of
    /// the C type `ty`, or the negation of one (then `true`), that the code
    /// may contract with a sum or a difference it is an operand of
    /// (`-ffp-contract=on`, the default, as with clang; see
    /// [`FnGen::contracted`]).
    fn product<'e>(&self, e: &'e Expr, ty: &Type) -> Option<(&'e Expr, &'e Expr, bool)> {
        if !matches!(ty, Type::Float | Type::Double(false)) {
            return None;
        }
        self.factors(e, ty)
    }

    /// [`FnGen::product`] of vectors of `float` or `double` (GCC's
    /// `vector_size`), which clang contracts the same way.
    fn vector_product<'e>(&self, e: &'e Expr, ty: &Type) -> Option<(&'e Expr, &'e Expr, bool)> {
        if !ty.vector().is_some_and(|(elem, _)| matches!(elem, Type::Float | Type::Double(false))) {
            return None;
        }
        self.factors(e, ty)
    }

    /// The factors of `e`, of type `ty`, when it is a product or the
    /// negation of one (then `true`) that the contraction in force
    /// contracts within the expression.
    fn factors<'e>(&self, e: &'e Expr, ty: &Type) -> Option<(&'e Expr, &'e Expr, bool)> {
        // Under `fast`, the products are left to [`crate::contract`], but
        // in a function of `fast-honor-pragmas` that a pragma makes
        // otherwise somewhere, contracted as `on`.
        let later = fast(self.contract) && (self.whole_fast || self.unit.fp_contract == FpContract::Fast);
        let off = self.contract == FpContract::Off || later;
        if off || e.ty != *ty {
            return None;
        }
        let e = self.through_half(e);
        let (p, neg) = match &e.kind {
            ExprKind::Unary(UnOp::Neg, p) => (self.through_half(p), true),
            _ => (e, false),
        };
        let ExprKind::Binary(ast::BinOp::Mul, x, y) = &p.kind else { return None };
        (p.ty == *ty).then_some((x, y, neg))
    }

    /// `x * y + c`, `c + x * y`, `x * y - c` and `c - x * y` of floats, a
    /// product or its negation (`-(x * y) + c`, `c + -(x * y)`...) being an
    /// operand of the sum or the difference itself: one `fmuladd` of the IR
    /// ([`FmaOp::MulAdd`], fused where the target has the instruction), its
    /// addend or a factor negated for a difference or a negation, as clang
    /// contracts them within an expression: the left operand first, through
    /// one negation, not two. The operands are computed in their order.
    /// `None` for the other operations.
    fn contracted(&mut self, op: ast::BinOp, a: &Expr, b: &Expr) -> Result<Option<Value>> {
        if !matches!(op, ast::BinOp::Add | ast::BinOp::Sub) {
            return Ok(None);
        }
        let t = vt(&a.ty);
        let sub = op == ast::BinOp::Sub;
        let negate = |g: &mut Self, v: Value| g.push(Inst::Unary(IrUn::FNeg, v), Some(t));
        let (x, y, c) = if let Some((x, y, neg)) = self.product(a, &a.ty) {
            let (x, y) = (self.rval(x)?, self.rval(y)?);
            let c = self.rval(b)?;
            let x = if neg { negate(self, x) } else { x };
            (x, y, if sub { negate(self, c) } else { c })
        } else if let Some((x, y, neg)) = self.product(b, &a.ty) {
            let c = self.rval(a)?;
            let (x, y) = (self.rval(x)?, self.rval(y)?);
            (if sub != neg { negate(self, x) } else { x }, y, c)
        } else {
            return Ok(None);
        };
        Ok(Some(self.push(Inst::Fma(FmaOp::MulAdd, x, y, c), Some(t))))
    }

    /// An arithmetic operation on operands of the C type `ty`, which wraps
    /// (the lanes of a vector).
    fn arith(&mut self, op: ast::BinOp, x: Value, y: Value, ty: &Type) -> Value {
        self.arith_op(op, x, y, ty, false)
    }

    /// An arithmetic operation of C on scalars of type `ty`: a sum, a
    /// difference or a product of a signed type does not overflow (C says
    /// it may not), `nsw` as clang marks it.
    fn arith_c(&mut self, op: ast::BinOp, x: Value, y: Value, ty: &Type) -> Value {
        self.arith_op(op, x, y, ty, true)
    }

    fn arith_op(&mut self, op: ast::BinOp, x: Value, y: Value, ty: &Type, promise: bool) -> Value {
        let float = ty.is_float();
        let signed = ty.is_signed();
        let irop = match op {
            ast::BinOp::Add => {
                if float {
                    IrBin::FAdd
                } else {
                    IrBin::Add
                }
            }
            ast::BinOp::Sub => {
                if float {
                    IrBin::FSub
                } else {
                    IrBin::Sub
                }
            }
            ast::BinOp::Mul => {
                if float {
                    IrBin::FMul
                } else {
                    IrBin::Mul
                }
            }
            ast::BinOp::Div => {
                if float {
                    IrBin::FDiv
                } else if signed {
                    IrBin::SDiv
                } else {
                    IrBin::UDiv
                }
            }
            ast::BinOp::Rem => {
                if signed {
                    IrBin::SRem
                } else {
                    IrBin::URem
                }
            }
            ast::BinOp::Shl => IrBin::Shl,
            ast::BinOp::Shr => {
                if signed {
                    IrBin::AShr
                } else {
                    IrBin::LShr
                }
            }
            ast::BinOp::And => IrBin::And,
            ast::BinOp::Or => IrBin::Or,
            ast::BinOp::Xor => IrBin::Xor,
            _ => unreachable!("comparisons are handled apart"),
        };
        let t = self.ty(x);
        let wrap = if promise
            && signed
            && ty.is_integer()
            && promote(ty) == *ty
            && matches!(irop, IrBin::Add | IrBin::Sub | IrBin::Mul)
            && t != T::Ptr
            && t.bits() == vt(ty).bits()
            && !matches!(ty, Type::Int(IntKind::BitInt(_), _, _))
        {
            Wrap::NSW
        } else {
            Wrap::NONE
        };
        let v = self.push(Inst::Bin(irop, x, y, wrap), Some(t));
        if t.bits() == vt(ty).bits() { self.bitint(v, ty) } else { v }
    }

    // --- Calls ---

    fn direct_callee(callee: &Expr) -> Option<&Rc<str>> {
        match &callee.kind {
            ExprKind::Decay(x) | ExprKind::Addr(x) => match &x.kind {
                ExprKind::Global(s) if x.ty.is_func() => Some(s),
                _ => None,
            },
            _ => None,
        }
    }

    fn call(&mut self, callee: &Expr, fty: &Rc<FuncType>, args: &[Expr], ret_ty: &Type, loc: Loc) -> Result<RV> {
        // Not for the calls of the arguments.
        let result_to = self.result_to.take();
        // The variable arguments of the call this copy of the function is
        // for, in the place of `__builtin_va_arg_pack()`.
        let whole;
        let args = match args {
            [named @ .., last]
                if matches!(last.kind, ExprKind::VaArgPack) && fty.variadic && named.len() >= fty.params.len() =>
            {
                let Some((_, n)) = &self.def.pack else { return err(last.loc, NOT_INLINED) };
                let own = &self.def.params[self.def.params.len() - n..];
                let own = own
                    .iter()
                    .map(|&id| Expr::new(ExprKind::Local(id), self.def.locals[id as usize].ty.clone(), last.loc));
                whole = named.iter().cloned().chain(own).collect::<Vec<Expr>>();
                &whole[..]
            }
            _ => args,
        };
        // A function of the unit defined without a prototype and called with
        // another number of arguments than it has: through its address, as
        // its own signature does not take them.
        let weak = &self.unit.types.weak;
        let symbol = Self::direct_callee(callee).cloned();
        let symbol = symbol.map(|s| self.unit.external_inlines.get(&s).cloned().unwrap_or(s));
        if let Some(def) = symbol.as_ref().and_then(|s| self.packs.of.get(s)).map(|&i| &self.unit.functions[i])
            && args.len() >= def.params.len()
        {
            let copy = self.pack_copy(def, &args[def.params.len()..], loc)?;
            let mut vals = vec![];
            for (a, p) in args.iter().zip(&copy.ty.params) {
                let v = self.expr(a)?;
                if let RV::Mem(m) = v {
                    self.note_alignment(a, m);
                }
                let v =
                    if &a.ty != p && p.is_scalar() && a.ty.is_scalar() { self.convert(v, &a.ty, p, a.loc)? } else { v };
                vals.push((v, p.clone(), false));
            }
            self.call_at = Some(if callee.loc.line > 0 { callee.loc } else { loc });
            self.result_to = result_to;
            return self.call_values(Ok(copy.name.clone()), copy.ty.clone(), vals, ret_ty, args, loc);
        }
        let direct = symbol.clone().filter(|s| {
            let here = self.defined.contains(s) || weak.contains(s);
            let ty = self.unit.func_types.get(s).filter(|t| !t.prototyped && here);
            !self.by_address.contains(s) && ty.is_none_or(|t| t.params.len() == args.len())
        });
        let fty: Rc<FuncType> = symbol
            .as_ref()
            .filter(|s| direct.is_some() || self.by_address.contains(*s))
            .and_then(|s| self.unit.func_types.get(s))
            .filter(|t| t.prototyped)
            .cloned()
            .unwrap_or_else(|| fty.clone());
        // The arguments, in the types of the parameters (those of the
        // definition, for a call through an older declaration).
        let mut vals: Vec<(RV, Type, bool)> = vec![];
        for (i, a) in args.iter().enumerate() {
            let v = self.expr(a)?;
            // A structure or a vector of a packed structure is copied from
            // where it is as its alignment allows.
            if let RV::Mem(m) = v {
                self.note_alignment(a, m);
            }
            match fty.params.get(i).filter(|_| fty.prototyped) {
                Some(p) => {
                    let v = if &a.ty != p && p.is_scalar() && a.ty.is_scalar() {
                        self.convert(v, &a.ty, p, a.loc)?
                    } else {
                        v
                    };
                    vals.push((v, p.clone(), false));
                }
                None => vals.push((v, a.ty.clone(), true)),
            }
            self.check_by_value(&vals[i].1, a.loc)?;
        }
        self.check_by_value(&fty.ret, loc)?;
        let target = match &direct {
            Some(s) => Ok(s.clone()),
            None => Err(self.rval(callee)?),
        };
        // A function that a cast calls with variable arguments.
        if direct.is_none() && (fty.variadic || !fty.prototyped) {
            let mut called = callee;
            while let ExprKind::Cast(x) = &called.kind {
                called = x;
            }
            if let Some(s) = Self::direct_callee(called) {
                self.fixed.insert(s.clone(), false);
            }
        }
        // Where the call is, for a debugger: at its callee, as other
        // compilers give it.
        self.call_at = Some(if callee.loc.line > 0 { callee.loc } else { loc });
        self.result_to = result_to;
        self.call_values(target, fty, vals, ret_ty, args, loc)
    }

    /// The copy of a function that uses its variable arguments as a whole
    /// ([`FuncDef::packs`]) for a call with the arguments `more` after its
    /// parameters: one for each list of types.
    fn pack_copy(&self, def: &FuncDef, more: &[Expr], loc: Loc) -> Result<Rc<FuncDef>> {
        let types: Vec<Type> = more.iter().map(|a| a.ty.clone()).collect();
        let mut packs = self.packs.copies.borrow_mut();
        let same = |c: &&Rc<FuncDef>| *c.origin() == def.name && c.ty.params[def.params.len()..] == types[..];
        if let Some(copy) = packs.iter().find(same) {
            return Ok(copy.clone());
        }
        // A function that calls itself with one argument more each time.
        if types.len() > 1000 || packs.len() >= 10_000 {
            return err(loc, format!("too many calls of '{}', each with other variable arguments", def.name));
        }
        let copy = Rc::new(def.with_pack(packs.len(), types));
        packs.push(copy.clone());
        Ok(copy)
    }

    /// Whether the unit defines the function `s`, and no other module may
    /// replace it.
    fn is_defined(&self, s: &Rc<str>) -> bool {
        self.defined.contains(s) || self.packs.copies.borrow().iter().any(|c| c.name == *s)
    }

    /// Refuses a call of a function whose extensions of the processor (its
    /// attribute `target`) do not go with those of the caller: one that must
    /// be inlined and may use some the caller may not, and one that has a
    /// vector of 32 bytes in another place, a ymm register where only one of
    /// the two may use AVX.
    fn check_extensions(&self, callee: &Rc<str>, fty: &FuncType, vals: &[(RV, Type, bool)], loc: Loc) -> Result<()> {
        if self.unit.targets.is_empty() {
            return Ok(());
        }
        let own = cpu::current();
        let its = self.unit.targets.get(callee).copied().unwrap_or(self.build);
        if own == its {
            return Ok(());
        }
        let must = |f: &FuncDef| f.name == *callee && f.inline == ryvex_ir::Inline::Always;
        if !own.has(its) && self.unit.functions.iter().any(must) {
            let names = its.names();
            let missing: Vec<&str> =
                names.split(',').filter(|n| cpu::Features::named(n).is_some_and(|x| !own.has(x))).collect();
            return err(
                loc,
                format!(
                    "'{callee}' must be inlined (always_inline) in '{}', which may not use its extensions: {}",
                    self.def.name,
                    missing.join(", ")
                ),
            );
        }
        let avx = cpu::Features::AVX;
        let wide = |t: &Type| self.conv == Conv::SysV && self.size(t) >= 32 && abi::has_vector(t, self.types);
        if own.has(avx) != its.has(avx) && (wide(&fty.ret) || vals.iter().any(|v| wide(&v.1))) {
            return err(
                loc,
                format!(
                    "'{callee}' and '{}' pass a vector of 32 bytes in different places: one of them may use AVX, the \
                     other not",
                    self.def.name
                ),
            );
        }
        Ok(())
    }

    /// A call of a function, by its symbol or its address, with the values
    /// of its arguments, the type each is passed as, and whether it is a
    /// variable one; `args`, the arguments as they were written. All of it
    /// is of the convention of the function.
    fn call_values(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        fty: Rc<FuncType>,
        vals: Vec<(RV, Type, bool)>,
        ret_ty: &Type,
        args: &[Expr],
        loc: Loc,
    ) -> Result<RV> {
        let (conv, callee) = (self.conv, self.callee);
        self.callee = fty.conv;
        self.conv = conv.of_function(fty.conv);
        let last = target.as_ref().is_ok_and(|s| self.unit.noreturns.contains(s));
        let out = if (self.conv, conv) == (Conv::SysV, Conv::Win64) && fty.variadic {
            err(loc, "a call of a function 'sysv_abi' with variable arguments is not supported on Windows")
        } else {
            self.call_values_of(target, fty, vals, ret_ty, args, loc)
        };
        (self.conv, self.callee) = (conv, callee);
        // Nothing is after a function that does not return.
        if last && out.is_ok() {
            self.term(Term::Trap);
        }
        out
    }

    /// The instruction of a call in the convention of the callee.
    fn call_inst(&self, target: std::result::Result<Rc<str>, Value>, args: Vec<Value>, sret: bool) -> Inst {
        match (self.callee, target) {
            (ryvex_ir::Conv::C, Ok(s)) => Inst::Call(s.to_string(), args, sret),
            (ryvex_ir::Conv::C, Err(p)) => Inst::CallInd(p, args, sret),
            (conv, Ok(s)) => Inst::CallAs(conv, ryvex_ir::Callee::Symbol(s.to_string()), args, sret),
            (conv, Err(p)) => Inst::CallAs(conv, ryvex_ir::Callee::Value(p), args, sret),
        }
    }

    /// Where a call writes the structure it returns: a slot of its own, but
    /// for the one a `return` is of.
    fn result_slot(&mut self, ty: &Type) -> Value {
        match self.result_to.take() {
            Some(place) => place,
            None => self.slot(self.size(ty), self.types.align(ty)),
        }
    }

    /// [`Self::call_values`], once the convention is that of the callee.
    fn call_values_of(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        fty: Rc<FuncType>,
        vals: Vec<(RV, Type, bool)>,
        ret_ty: &Type,
        args: &[Expr],
        loc: Loc,
    ) -> Result<RV> {
        let direct = target.as_ref().ok().cloned();
        let external = direct.as_ref().is_none_or(|s| !self.is_defined(s));
        if let Some(callee) = &direct {
            *self.fixed.entry(callee.clone()).or_insert(true) &= fty.prototyped && !fty.variadic;
        }
        let (fty, vals) = self.with_apart(fty, vals, external, loc)?;
        let name = direct.as_deref().unwrap_or("a function pointer").to_string();
        if let Some(callee) = &direct {
            self.check_extensions(callee, &fty, &vals, loc)?;
        }
        // Variadic functions of the module take every register and stack
        // slot of variable arguments, see [`abi::variadic_params`]. So do
        // the calls through pointers with an argument that a call of the IR
        // does not place as C does: the arguments land where the convention
        // puts them, the other slots get zeros. The other ones are plain
        // calls, as of a function of another module (on x86-64, the backend
        // sets %al before calls through pointers and calls to other
        // modules): the function pointed to may be of the module or not.
        let pointer_va = self.conv.va_list_is_pointer();
        let plain = || {
            let types: Vec<Type> = vals.iter().map(|v| v.1.clone()).collect();
            let sig = abi::signature(&types, &fty.ret, self.conv, self.types, Some(fty.params.len()), true);
            sig.c_abi.is_none() && {
                let (quads, quad_ret) = abi::quads(&types, &fty.ret, &sig, self.conv, self.types);
                quads.is_empty() && !quad_ret
            }
        };
        let local_variadic = fty.variadic
            && match &direct {
                Some(s) => self.is_defined(s),
                // Where `va_list` is a pointer, the arguments of a call
                // through a pointer are placed by the signature below.
                None => !pointer_va && !plain(),
            };
        if local_variadic {
            // AArch64: by the address of the function, for the registers
            // that nothing is in are not arguments of the call.
            if direct.is_some() && self.conv == Conv::Aapcs64 && plain() {
                let address = self.push(Inst::Addr(name), Some(T::Ptr));
                return self.call_values_of(Err(address), fty, vals, ret_ty, args, loc);
            }
            return if pointer_va {
                self.call_variadic_words(target, &fty, &vals, ret_ty, loc)
            } else {
                self.call_variadic_def(target, &fty, &vals, ret_ty, loc)
            };
        }
        let types: Vec<Type> = vals.iter().map(|v| v.1.clone()).collect();
        // PowerPC64 passes the arguments of a function declared without its
        // parameters as it passes variable ones.
        let unknown = matches!(self.conv, Conv::Elfv2 | Conv::Elfv1) && !fty.prototyped;
        let named = if unknown { Some(0) } else { fty.variadic.then_some(fty.params.len()) };
        let mut sig = abi::signature(&types, &fty.ret, self.conv, self.types, named, direct.is_none());
        if !fty.variadic {
            abi::whole_vectors(&mut sig, &types, &fty.ret, self.conv, self.types);
        }
        if let ryvex_ir::Conv::Regparm(n) = fty.conv {
            self.callee = abi::regparm(n, &types, &sig, self.types).or_else(|why| err(loc, why))?;
        }
        // A function with variable arguments of another module, and a
        // structure that goes whole to the stack (it does not find all the
        // registers it wants, or x86-64 passes it in memory): the call that
        // gives every register and stack word places it.
        if external && direct.is_some() && fty.variadic && !pointer_va && sig.c_abi.is_some() {
            let placeable = |t: &Type| {
                abi::classify(t, self.conv, self.types, Pass::Named).1.is_none()
                    || abi::whole_on_the_stack(t, self.conv, self.types)
                        && (self.types.long_double_refused.is_none() || !abi::has_long_double(t, self.types))
            };
            let ret_ok = abi::classify(&fty.ret, self.conv, self.types, Pass::Result).1.is_none();
            if ret_ok && types.iter().all(placeable) {
                return self.call_variadic_def(target, &fty, &vals, ret_ty, loc);
            }
        }
        if let (true, Some(why), Some(_)) = (external, &sig.c_abi, &direct) {
            return err(
                loc,
                format!("cannot call {name} of another module: {why} does not follow the C convention in RYVEX"),
            );
        }
        if let (true, Some(callee)) = (fty.variadic && external, &direct) {
            self.variadic.insert(callee.to_string(), sig.named_values);
        }
        let mut ir_args = vec![];
        let mut sret_slot = None;
        if sig.sret {
            let s = self.result_slot(ret_ty);
            sret_slot = Some(s);
            ir_args.push(s);
        }
        for (i, ((v, t, va), class)) in vals.iter().zip(&sig.params).enumerate() {
            for &pad in &sig.pads[i] {
                let zero = self.zero_of(pad);
                ir_args.push(zero);
            }
            // RISC-V, LoongArch, MIPS and SPARC pass variable float
            // arguments in integer registers, Windows on ARM64 every float
            // argument of a function with variable arguments.
            let float_as_int =
                fty.variadic && (self.conv.variadic_all_integers() || self.conv.variable_floats_as_integers() && *va);
            self.push_arg(&mut ir_args, v, t, class, float_as_int, loc)?;
        }
        if !sig.order.is_empty() {
            // Each value at its index (ELFv2).
            let natural = ir_args.clone();
            for (&v, &at) in natural.iter().zip(&sig.order) {
                ir_args[at] = v;
            }
        }
        // AArch64 Linux: a `long double` whole in a vector register, which
        // a call of the IR does not say; on AArch64 Linux and x86-64, a
        // vector of 16 bytes.
        let (quads, quad_ret) = abi::quads(&types, &fty.ret, &sig, self.conv, self.types);
        if !quads.is_empty() || quad_ret {
            let function = match target {
                Ok(s) => self.push(Inst::Addr(s.to_string()), Some(T::Ptr)),
                Err(p) => p,
            };
            let rets: Vec<T> = sig.ir_ret.into_iter().chain(sig.extra_rets.iter().copied()).collect();
            if self.callee != ryvex_ir::Conv::C {
                return err(
                    loc,
                    "a call of a function 'sysv_abi' with a vector of 16 bytes among its floats is not supported on \
                     Windows",
                );
            }
            let results = if self.conv == Conv::SysV {
                let Some(results) = self.call_image_sysv(function, &ir_args, &quads, &rets, quad_ret) else {
                    return err(
                        loc,
                        "a call that passes a vector of 32 bytes after eight vectors and floats is not supported \
                         (System V wants it on the stack at a multiple of 32 bytes)",
                    );
                };
                results
            } else {
                self.call_image(function, &ir_args, &quads, sig.sret, &rets, quad_ret)
            };
            self.no_landing(loc)?;
            return self.results(results, &sig, ret_ty, sret_slot);
        }
        let inst = self.call_inst(target, ir_args, sig.sret);
        let call = self.push(inst, sig.ir_ret);
        if let Some(align) = self.memory_call_align(direct.as_deref(), args) {
            self.func.set_align(call, align);
        }
        self.call_result(call, &sig, ret_ty, sret_slot)
    }

    /// What a call of `memcpy`, `memmove`, `memset` or `memcmp` says of the
    /// alignment of the addresses it gives ([`ryvex_ir::Function::call_align`]):
    /// that of the types its pointers had before they became `void *`, as
    /// clang gives them to `llvm.memcpy` (1 for a `char *`, a `void *`), or
    /// less where the address says less (`&p->x` of a packed structure).
    fn memory_call_align(&self, callee: Option<&str>, args: &[Expr]) -> Option<u32> {
        let pointers = match callee? {
            "memcpy" | "memmove" | "memcmp" | "bcmp" => args.get(..2)?,
            "memset" => args.get(..1)?,
            _ => return None,
        };
        let pointee = |mut a: &Expr| {
            // Through the conversions of a pointer to another.
            while let ExprKind::Cast(x) = &a.kind
                && matches!((&a.ty, &x.ty), (Type::Ptr(_), Type::Ptr(_)))
            {
                a = x;
            }
            match &a.ty {
                Type::Ptr(t) if !t.is_void() => self.types.align(t).min(self.pointee_align(a)),
                _ => 1,
            }
        };
        let align = pointers.iter().map(pointee).min()?;
        u32::try_from(align).ok()
    }

    /// AArch64 Linux: a call through [`ryvex_codegen::aapcs64::CALL`],
    /// the values of `args` placed in its image as the backend places the
    /// arguments of a call (each pair of halves at an index of `quads`
    /// whole in a vector register, or at a multiple of 16 bytes of the
    /// stack), the first in x8 with `sret`. The results, of the types
    /// `rets`, are read from the image: pairs of halves of 128-bit floats in
    /// q0 to q3 with `quad_ret`.
    fn call_image(
        &mut self,
        function: Value,
        args: &[Value],
        quads: &[u32],
        sret: bool,
        rets: &[T],
        quad_ret: bool,
    ) -> Vec<Value> {
        use ryvex_codegen::aapcs64 as image;
        let mut at = vec![];
        let (mut ni, mut nf, mut stack) = (0u32, 0u32, 0u32);
        let mut k = 0;
        while k < args.len() {
            if sret && k == 0 {
                at.push((args[0], image::X8));
                k += 1;
                continue;
            }
            if quads.contains(&(k as u32)) {
                let place = if nf < 8 {
                    nf += 1;
                    image::Q + 16 * (nf - 1)
                } else {
                    stack = stack.next_multiple_of(16) + 16;
                    image::STACK + stack - 16
                };
                at.push((args[k], place));
                at.push((args[k + 1], place + 8));
                k += 2;
                continue;
            }
            let float = self.ty(args[k]).is_float();
            let place = if float && nf < 8 {
                nf += 1;
                image::Q + 16 * (nf - 1)
            } else if !float && ni < 8 {
                ni += 1;
                8 * (ni - 1)
            } else {
                stack += 8;
                image::STACK + stack - 8
            };
            at.push((args[k], place));
            k += 1;
        }
        self.call_with_image(function, at, stack, rets, quad_ret)
    }

    /// x86-64: a call through [`ryvex_codegen::sysv::CALL`], the values of
    /// `args` placed in its image as the backend places the arguments of a
    /// call (each pair of halves at an index of `quads` whole in a register
    /// of SSE, or at a multiple of 16 bytes of the stack). The results, of
    /// the types `rets`, are read from the image: the halves of xmm0 with
    /// `quad_ret`. With a vector of 32 bytes among the arguments or the
    /// results (a build for AVX), through [`ryvex_codegen::sysv::CALL_YMM`],
    /// whose image has the ymm registers whole; `None` when such a vector
    /// would be on the stack.
    fn call_image_sysv(
        &mut self,
        function: Value,
        args: &[Value],
        quads: &[u32],
        rets: &[T],
        quad_ret: bool,
    ) -> Option<Vec<Value>> {
        use ryvex_codegen::sysv as image;
        let ymm = args.iter().any(|&a| self.ty(a).is_wide()) || rets.iter().any(|t| t.is_wide());
        let (regs, stack_at, size, call) = if ymm {
            (image::YMM, image::STACK_YMM, 32, image::CALL_YMM)
        } else {
            (image::XMM, image::STACK, 16, image::CALL)
        };
        let mut at = vec![];
        let (mut ni, mut nf, mut stack) = (0u32, 0u32, 0u32);
        let mut k = 0;
        while k < args.len() {
            if self.ty(args[k]).is_wide() {
                if nf == 8 {
                    return None;
                }
                nf += 1;
                at.push((args[k], regs + size * (nf - 1)));
                k += 1;
                continue;
            }
            if quads.contains(&(k as u32)) {
                let place = if nf < 8 {
                    nf += 1;
                    regs + size * (nf - 1)
                } else {
                    stack = stack.next_multiple_of(16) + 16;
                    stack_at + stack - 16
                };
                at.push((args[k], place));
                at.push((args[k + 1], place + 8));
                k += 2;
                continue;
            }
            let float = self.ty(args[k]).is_float();
            let place = if float && nf < 8 {
                nf += 1;
                regs + size * (nf - 1)
            } else if !float && ni < 6 {
                ni += 1;
                image::INT + 8 * (ni - 1)
            } else {
                stack += 8;
                stack_at + stack - 8
            };
            at.push((args[k], place));
            k += 1;
        }
        let bytes = stack.next_multiple_of(16);
        let img = self.slot(u64::from(stack_at + bytes), 16);
        for (v, off) in at {
            let v = match self.ty(v) {
                T::I8 | T::I16 | T::I32 => self.resize(v, T::I64, true),
                _ => v,
            };
            self.store(v, img, i64::from(off));
        }
        let n = self.iconst(T::I64, i64::from(bytes));
        self.store(n, img, i64::from(image::STACK_BYTES));
        self.push(Inst::Call(call.into(), vec![function, img], false), None);
        let (mut ni, mut nf) = (0u32, 0u32);
        let mut results = vec![];
        for (i, &t) in rets.iter().enumerate() {
            let off = if quad_ret {
                regs + 8 * i as u32
            } else if t.is_float() || t.is_wide() {
                nf += 1;
                regs + size * (nf - 1)
            } else {
                ni += 1;
                image::INT + 8 * (ni - 1)
            };
            results.push(self.load(t, img, i64::from(off)));
        }
        Some(results)
    }

    /// Writes each value at its offset in an image of the registers of
    /// AAPCS64 with `stack` bytes of the stack, calls `function` through
    /// [`ryvex_codegen::aapcs64::CALL`], and reads the results (see
    /// [`Self::call_image`]).
    fn call_with_image(
        &mut self,
        function: Value,
        at: Vec<(Value, u32)>,
        stack: u32,
        rets: &[T],
        quad_ret: bool,
    ) -> Vec<Value> {
        use ryvex_codegen::aapcs64 as image;
        let bytes = stack.next_multiple_of(16);
        let img = self.slot(u64::from(image::STACK + bytes), 16);
        for (v, off) in at {
            // A narrow integer whole in its register.
            let v = match self.ty(v) {
                T::I8 | T::I16 | T::I32 => self.resize(v, T::I64, true),
                _ => v,
            };
            self.store(v, img, i64::from(off));
        }
        let n = self.iconst(T::I64, i64::from(bytes));
        self.store(n, img, i64::from(image::STACK_BYTES));
        self.push(Inst::Call(image::CALL.into(), vec![function, img], false), None);
        let (mut ni, mut nf) = (0u32, 0u32);
        let mut results = vec![];
        for (i, &t) in rets.iter().enumerate() {
            let off = if quad_ret {
                image::Q + 16 * (i as u32 / 2) + 8 * (i as u32 % 2)
            } else if t.is_float() {
                nf += 1;
                image::Q + 16 * (nf - 1)
            } else {
                ni += 1;
                8 * (ni - 1)
            };
            results.push(self.load(t, img, i64::from(off)));
        }
        results
    }

    /// The values of the IR of one argument of a call, as its class says.
    /// With `float_as_int`, floats travel as the integers of their bits.
    fn push_arg(
        &mut self,
        ir_args: &mut Vec<Value>,
        v: &RV,
        t: &Type,
        class: &Class,
        float_as_int: bool,
        loc: Loc,
    ) -> Result<()> {
        // An `__int128` travels as the structure of its two words.
        let spilled;
        let v = match v {
            RV::Wide(p) => {
                spilled = RV::Mem(self.spill(*p));
                &spilled
            }
            v => v,
        };
        match class {
            Class::Ignore | Class::X87 => {}
            Class::Scalar(want) => {
                let RV::Val(x) = v else { return err(loc, "internal error: a scalar argument") };
                let mut x = self.widen_arg(*x, t, *want);
                if float_as_int && *want == T::F32 {
                    x = self.cast_ir(CastOp::Bitcast, x, T::I32);
                    // One of 16 bits takes one word on the targets of 32.
                    if !self.types.ilp32 {
                        x = self.cast_ir(CastOp::Zext, x, T::I64);
                    }
                } else if float_as_int && want.is_float() {
                    x = self.cast_ir(CastOp::Bitcast, x, T::I64);
                }
                ir_args.push(x);
            }
            Class::Pieces(ps) => {
                let size = self.size(t);
                let tmp = self.slot(size.next_multiple_of(8), pieces_align(ps));
                match v {
                    RV::Mem(src) => self.copy_typed(tmp, *src, t),
                    // A float whose bytes travel (ELFv2).
                    RV::Val(x) => {
                        self.store(*x, tmp, 0);
                    }
                    RV::Wide(_) | RV::None => return err(loc, "internal error: a structure argument"),
                }
                for &(pt, off) in ps {
                    let mut x = self.load_member(pt, t, tmp, off, 0);
                    if float_as_int && pt.is_float() {
                        x = self.cast_ir(CastOp::Bitcast, x, if pt == T::F32 { T::I32 } else { T::I64 });
                    }
                    ir_args.push(x);
                }
            }
            Class::Stack(words) => {
                let RV::Mem(src) = v else { return err(loc, "internal error: a structure argument") };
                let size = self.size(t);
                let tmp = self.slot(size.next_multiple_of(8), 8);
                self.copy(tmp, 0, *src, 0, size, self.types.align(t));
                for w in 0..*words {
                    let x = self.load(T::I64, tmp, 8 * w as i64);
                    ir_args.push(x);
                }
            }
            Class::Narrow(nt) => {
                let RV::Mem(src) = v else { return err(loc, "internal error: a structure argument") };
                let x = self.load_piece(*nt, *src, 0, self.types.align(t));
                ir_args.push(self.cast_ir(CastOp::Zext, x, T::I64));
            }
            Class::Right(n) => {
                let RV::Mem(src) = v else { return err(loc, "internal error: a structure argument") };
                let x = self.right_from_memory(*src, t, *n);
                ir_args.push(x);
            }
            Class::Indirect => {
                let RV::Mem(src) = v else { return err(loc, "internal error: a structure argument") };
                let size = self.size(t);
                let align = self.types.align(t);
                // Windows on x86-64 reads a vector with an aligned load of
                // 16 bytes.
                let tmp = if t.is_vector() { self.slot(size.max(16), align.max(16)) } else { self.slot(size, align) };
                self.copy_typed(tmp, *src, t);
                ir_args.push(tmp);
            }
        }
        Ok(())
    }

    /// A call by name of a function with variable arguments defined in the
    /// module, where `va_list` is a pointer: the named arguments, then every
    /// word of its signature ([`abi::variadic_words`]), the variable
    /// arguments first.
    fn call_variadic_words(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        fty: &Rc<FuncType>,
        vals: &[(RV, Type, bool)],
        ret_ty: &Type,
        loc: Loc,
    ) -> Result<RV> {
        let all_integers = self.conv.variadic_all_integers();
        let sig = abi::signature(
            &fty.params,
            &fty.ret,
            self.conv,
            self.types,
            (all_integers || self.conv.variadic_base()).then_some(fty.params.len()),
            false,
        );
        let words = abi::variadic_words(self.conv, &sig);
        let (params, first) = (&words.params, words.first);
        let mut values = vec![];
        let mut sret_slot = None;
        if sig.sret {
            let s = self.result_slot(ret_ty);
            sret_slot = Some(s);
            values.push(s);
        }
        let named = sig.params.len();
        if self.conv.words32() {
            return self.call_words32(target, fty, vals, ret_ty, (&sig, &words), values, sret_slot, loc);
        }
        for (i, ((v, t, _), class)) in vals.iter().zip(&sig.params).enumerate() {
            for &pad in &sig.pads[i] {
                let zero = self.zero_of(pad);
                values.push(zero);
            }
            self.push_arg(&mut values, v, t, class, all_integers, loc)?;
        }
        // The named values at their indices; zeros in the registers no
        // variable argument travels in.
        let mut args = vec![];
        for (i, &t) in params[..first].iter().enumerate() {
            let v = match words.order.iter().position(|&at| at == i) {
                Some(k) => values[k],
                None => self.zero_of(t),
            };
            args.push(v);
        }
        for (v, t, _) in &vals[named.min(vals.len())..] {
            let (class, _) = abi::classify(t, self.conv, self.types, Pass::Variable);
            if abi::va_even(t, self.conv, self.types) && ((args.len() - first) % 2 == 1) != words.odd {
                let zero = self.iconst(T::I64, 0);
                args.push(zero);
            }
            let mut values = vec![];
            self.push_arg(&mut values, v, t, &class, false, loc)?;
            for x in values {
                let word = match self.ty(x) {
                    T::I64 => x,
                    T::F64 | T::Ptr => self.cast_ir(CastOp::Bitcast, x, T::I64),
                    T::F32 => {
                        let i = self.cast_ir(CastOp::Bitcast, x, T::I32);
                        self.cast_ir(CastOp::Zext, i, T::I64)
                    }
                    _ => self.resize(x, T::I64, t.is_signed()),
                };
                args.push(word);
            }
        }
        // Zeros in the words of the registers left, then the named values
        // after them (ELFv2: floats, whose registers the words leave); the
        // words past the registers go on the stack after the named
        // parameters there, where the function reads them.
        while args.len() < first + words.count {
            args.push(self.zero_of(words.word));
        }
        for (i, &t) in params.iter().enumerate().skip(first + words.count) {
            let v = match words.order.iter().position(|&at| at == i) {
                Some(k) => values[k],
                None => self.zero_of(t),
            };
            args.push(v);
        }
        let call = self.call_words(target, args, params, sig.sret, sig.ir_ret);
        self.call_result(call, &sig, ret_ty, sret_slot)
    }

    /// A call of a function with variable arguments whose signature is
    /// `params` when the module defines it: by name when the arguments are
    /// those of the signature or when the function is of another module,
    /// else through its address (the words of the stack after them are not
    /// among its parameters).
    fn call_words(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        args: Vec<Value>,
        params: &[T],
        sret: bool,
        ret: Option<T>,
    ) -> Value {
        let fits = args.len() == params.len() && args.iter().zip(params).all(|(&a, &t)| self.ty(a) == t);
        let inst = match target {
            Ok(s) if fits || !self.is_defined(&s) => self.call_inst(Ok(s), args, sret),
            Ok(s) => {
                let p = self.push(Inst::Addr(s.to_string()), Some(T::Ptr));
                self.call_inst(Err(p), args, sret)
            }
            Err(p) => self.call_inst(Err(p), args, sret),
        };
        self.push(inst, ret)
    }

    /// [`Self::call_variadic_words`] on i686, RISC-V 32 and ARMv7: every argument
    /// as the convention passes it to a function of another module
    /// ([`abi::signature`] with the variable arguments), the named ones as
    /// the parameters of the function, the others as the 4-byte words of
    /// the area they are in ([`abi::area_words`]), at the place of the word
    /// of the function that receives each, zeros in the others.
    #[allow(clippy::too_many_arguments)]
    fn call_words32(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        fty: &Rc<FuncType>,
        vals: &[(RV, Type, bool)],
        ret_ty: &Type,
        (sig, words): (&abi::Sig, &abi::Words),
        mut values: Vec<Value>,
        sret_slot: Option<Value>,
        loc: Loc,
    ) -> Result<RV> {
        let named = fty.params.len();
        let types: Vec<Type> = vals.iter().map(|v| v.1.clone()).collect();
        let all = abi::signature(&types, &fty.ret, self.conv, self.types, Some(named), false);
        for (i, ((v, t, _), class)) in vals.iter().zip(&all.params).enumerate() {
            for &pad in &all.pads[i] {
                let zero = self.zero_of(pad);
                values.push(zero);
            }
            let float_as_int = i >= named && self.conv.variable_floats_as_integers();
            self.push_arg(&mut values, v, t, class, float_as_int, loc)?;
        }
        let places = abi::area_words(self.conv, &all.ir_params);
        let first = words.first;
        let mut args = values[..first].to_vec();
        let mut at: HashMap<u32, Value> = HashMap::new();
        for (k, &x) in values.iter().enumerate().skip(first) {
            let halves = self.halves(x);
            if halves.len() != places[k].len() {
                return err(loc, "internal error: a variable argument in a float register");
            }
            at.extend(places[k].iter().copied().zip(halves));
        }
        // The words of the registers, at their place in the area of the
        // arguments (the registers, then the stack), then those of the
        // stack after the named parameters there, zeros in the words no
        // argument is in.
        let registers = (0..words.count as u32).map(|k| (words.below as i32 + words.start) as u32 + 4 * k);
        let stack = words.below + sig.stack_bytes;
        let end = at.keys().map(|&p| p + 4).max().unwrap_or(0).max(stack);
        for place in registers.chain((stack..end).step_by(4)) {
            let w = match at.remove(&place) {
                Some(w) => w,
                None => self.iconst(T::I32, 0),
            };
            args.push(w);
        }
        if !at.is_empty() {
            return err(loc, "internal error: a variable argument among the named ones");
        }
        let call = self.call_words(target, args, &words.params, sig.sret, sig.ir_ret);
        self.call_result(call, sig, ret_ty, sret_slot)
    }

    /// The 4-byte words of a value, its low half first.
    fn halves(&mut self, x: Value) -> Vec<Value> {
        match self.ty(x) {
            T::I64 | T::F64 => {
                let i = self.cast_ir(CastOp::Bitcast, x, T::I64);
                let lo = self.cast_ir(CastOp::Trunc, i, T::I32);
                let k = self.iconst(T::I64, 32);
                let up = self.bin(IrBin::LShr, i, k);
                let hi = self.cast_ir(CastOp::Trunc, up, T::I32);
                vec![lo, hi]
            }
            T::F32 => vec![self.cast_ir(CastOp::Bitcast, x, T::I32)],
            _ => vec![self.resize(x, T::I32, false)],
        }
    }

    /// The value of a call, from the values the IR gives.
    fn call_result(&mut self, call: Value, sig: &abi::Sig, ret_ty: &Type, sret: Option<Value>) -> Result<RV> {
        let extras: Vec<Value> = sig
            .extra_rets
            .iter()
            .enumerate()
            .map(|(i, &t)| self.push(Inst::Result(call, i as u32 + 1), Some(t)))
            .collect();
        let results = std::iter::once(call).chain(extras).collect();
        if let Some(landing) = self.landing()? {
            let next = self.new_block();
            self.term(Term::Invoke(next, landing));
            self.cur = next;
        }
        self.results(results, sig, ret_ty, sret)
    }

    /// The value of a call as C sees it, from the values of its results.
    fn results(&mut self, results: Vec<Value>, sig: &abi::Sig, ret_ty: &Type, sret: Option<Value>) -> Result<RV> {
        self.apart |= bit_word(ret_ty);
        if let Some(v) = self.complex_result(&results, sig, ret_ty) {
            return Ok(v);
        }
        Ok(match &sig.ret {
            Class::Ignore => {
                if ret_ty.is_aggregate_value() {
                    RV::Mem(self.slot(1, 1))
                } else {
                    RV::None
                }
            }
            Class::Scalar(_) => RV::Val(self.resize_param(results[0], ret_ty)),
            Class::Pieces(_) if ret_ty.is_half() => RV::Val(self.half_received(results[1])),
            Class::Pieces(ps) => {
                let size = self.size(ret_ty);
                let tmp = self.slot(size.next_multiple_of(8), pieces_align(ps));
                for (&(_, off), v) in ps.iter().zip(results) {
                    self.store_member(v, ret_ty, tmp, 0, off);
                }
                RV::Mem(tmp)
            }
            Class::Right(n) => {
                let tmp = self.slot(8, 8);
                let v = self.right_to_memory(results[0], *n);
                self.store(v, tmp, 0);
                RV::Mem(tmp)
            }
            Class::Indirect | Class::Narrow(_) | Class::Stack(_) => RV::Mem(sret.expect("a slot for the result")),
            // Stored from st0 at once.
            Class::X87 => RV::Mem(self.x87_result()),
        })
    }

    /// A call of a function with variable arguments defined in the module:
    /// every argument register and stack word of its signature.
    fn call_variadic_def(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        fty: &Rc<FuncType>,
        vals: &[(RV, Type, bool)],
        ret_ty: &Type,
        loc: Loc,
    ) -> Result<RV> {
        let fixed: Vec<Type> = fty.params.clone();
        let sig = abi::signature(&fixed, &fty.ret, self.conv, self.types, None, false);
        // Each value with the place the convention gives it.
        let mut slots = abi::Slots::new(self.conv);
        let mut placed: Vec<(Value, Slot)> = vec![];
        let mut sret_slot = None;
        // AArch64 has the hidden pointer in x8, before every register.
        let x8 = sig.sret && self.conv == Conv::Aapcs64;
        if sig.sret {
            let s = self.result_slot(ret_ty);
            sret_slot = Some(s);
            if !x8 {
                placed.push((s, slots.scalar(T::Ptr)));
            }
        }
        for (v, t, _) in vals {
            let (class, _) = abi::classify(t, self.conv, self.types, Pass::Named);
            let spilled;
            let v = match v {
                RV::Wide(p) => {
                    spilled = RV::Mem(self.spill(*p));
                    &spilled
                }
                v => v,
            };
            match (class, v) {
                // AArch64 Linux: a `long double`, or a homogeneous aggregate
                // of them, whole in vector registers; x86-64 Android: one,
                // or a structure of one, whole in a register of SSE.
                (Class::Pieces(ps), RV::Mem(src)) if abi::quad_members(t, self.conv, self.types) > 0 => {
                    let n = abi::quad_members(t, self.conv, self.types);
                    for (k, halves) in slots.quads(n).into_iter().enumerate() {
                        for (h, s) in halves.into_iter().enumerate() {
                            let x = self.load_piece(T::F64, *src, ps[2 * k + h].1 as i64, self.types.align(t));
                            placed.push((x, s));
                        }
                    }
                }
                // x86-64: a `long double` of x87 on the stack, at a multiple
                // of 16 bytes.
                (Class::Pieces(ps), RV::Mem(src)) if self.types.is_x87(t) => {
                    let first = slots.stack_from(2, true);
                    for (k, (pt, off)) in ps.into_iter().enumerate() {
                        let x = self.load(pt, *src, off as i64);
                        placed.push((x, Slot::Stack(first + k)));
                    }
                }
                (Class::Pieces(ps), RV::Mem(src))
                    if abi::as_int128(t, self.conv) || abi::even_pair(t, self.conv, self.types) =>
                {
                    for ((pt, off), s) in ps.into_iter().zip(slots.int128()) {
                        let x = self.load_piece(pt, *src, off as i64, self.types.align(t));
                        placed.push((x, s));
                    }
                }
                (Class::Ignore, _) => {}
                (Class::Scalar(want), RV::Val(x)) => {
                    let x = self.widen_arg(*x, t, want);
                    placed.push((x, slots.scalar(self.ty(x))));
                }
                (Class::Pieces(ps), RV::Mem(src)) => {
                    let size = self.size(t);
                    let tmp = self.slot(size.next_multiple_of(8), 8);
                    self.copy_typed(tmp, *src, t);
                    let kinds: Vec<T> = ps.iter().map(|p| p.0).collect();
                    // One piece is placed as a scalar is, but one followed
                    // by padding, whole on the stack.
                    let places = match kinds[..] {
                        [t] if size <= 8 => Some(vec![slots.scalar(t)]),
                        _ => slots.pieces(&kinds),
                    };
                    if let Some(places) = places {
                        for ((pt, off), s) in ps.into_iter().zip(places) {
                            let x = self.load_member(pt, t, tmp, off, 0);
                            placed.push((x, s));
                        }
                    } else {
                        let even = abi::stack_even(t, self.conv, self.types);
                        self.place_whole(&mut placed, &mut slots, tmp, size, even);
                    }
                }
                (Class::Indirect, RV::Mem(src)) if abi::whole_on_the_stack(t, self.conv, self.types) => {
                    let size = self.size(t);
                    let tmp = self.slot(size.next_multiple_of(8), 8);
                    self.copy(tmp, 0, *src, 0, size, self.types.align(t));
                    let even = self.types.align(t) == 16;
                    self.place_whole(&mut placed, &mut slots, tmp, size, even);
                }
                (Class::Narrow(nt), RV::Mem(src)) => {
                    let x = self.load_piece(nt, *src, 0, self.types.align(t));
                    let x = self.cast_ir(CastOp::Zext, x, T::I64);
                    placed.push((x, slots.scalar(T::I64)));
                }
                (Class::Indirect, RV::Mem(src)) => {
                    let size = self.size(t);
                    let align = self.types.align(t);
                    let tmp = self.slot(size, align);
                    self.copy(tmp, 0, *src, 0, size, align);
                    placed.push((tmp, slots.scalar(T::Ptr)));
                }
                _ => return err(loc, "internal error: an argument of the wrong kind"),
            }
        }
        // Every register, then the words of the stack the arguments take.
        let placed_high = placed.iter().any(|p| matches!(p.1, Slot::FprHigh(_)));
        let params = abi::variadic_params(self.conv);
        let mut args: Vec<Value> = params.iter().map(|&t| self.zero_of(t)).collect();
        for (v, s) in placed {
            let i = abi::variadic_index(s, self.conv);
            while args.len() <= i {
                let zero = self.iconst(T::I64, 0);
                args.push(zero);
            }
            let want = params.get(i).copied().unwrap_or(T::I64);
            let x = match (self.ty(v), want) {
                (a, b) if a == b => v,
                (T::F32, T::F64) => {
                    let i = self.cast_ir(CastOp::Bitcast, v, T::I32);
                    let mut i = self.cast_ir(CastOp::Zext, i, T::I64);
                    if self.conv == Conv::S390x {
                        // A `float` is in the upper half of its register.
                        let half = self.iconst(T::I64, 32);
                        i = self.bin(IrBin::Shl, i, half);
                    }
                    self.cast_ir(CastOp::Bitcast, i, T::F64)
                }
                (T::F32, T::I64) => {
                    let i = self.cast_ir(CastOp::Bitcast, v, T::I32);
                    self.cast_ir(CastOp::Zext, i, T::I64)
                }
                (T::F64, T::I64) => self.cast_ir(CastOp::Bitcast, v, T::I64),
                (T::Ptr, T::I64) => self.cast_ir(CastOp::Bitcast, v, T::I64),
                (t, T::I64) => self.resize(v, T::I64, t == T::I32),
                _ => v,
            };
            args[i] = x;
        }
        if self.conv == Conv::SysV {
            return self.call_variadic_sysv(target, args, fty, &sig, (ret_ty, sret_slot), placed_high, loc);
        }
        if self.conv == Conv::Aapcs64 {
            // AArch64 Linux: every vector register whole, through the
            // image of the registers.
            use ryvex_codegen::aapcs64 as image;
            let (ng, nf) = (abi::gpr_count(self.conv), abi::fpr_count(self.conv));
            let mut at: Vec<(Value, u32)> = args
                .iter()
                .enumerate()
                .map(|(i, &v)| {
                    let off = if i < ng {
                        8 * i
                    } else if i < ng + 2 * nf {
                        image::Q as usize + 8 * (i - ng)
                    } else {
                        image::STACK as usize + 8 * (i - ng - 2 * nf)
                    };
                    (v, off as u32)
                })
                .collect();
            if let (true, Some(s)) = (x8, sret_slot) {
                at.push((s, image::X8));
            }
            let function = match target {
                Ok(s) => self.push(Inst::Addr(s.to_string()), Some(T::Ptr)),
                Err(p) => p,
            };
            let (_, quad_ret) = abi::quads(&fixed, &fty.ret, &sig, self.conv, self.types);
            let rets: Vec<T> = sig.ir_ret.into_iter().chain(sig.extra_rets.iter().copied()).collect();
            let stack = 8 * (args.len() - ng - 2 * nf) as u32;
            let results = self.call_with_image(function, at, stack, &rets, quad_ret);
            self.no_landing(loc)?;
            return self.results(results, &sig, ret_ty, sret_slot);
        }
        let mut params = params;
        if let (true, Some(s)) = (x8, sret_slot) {
            args.insert(0, s);
            params.insert(0, T::Ptr);
        }
        let call = self.call_words(target, args, &params, x8, sig.ir_ret);
        self.call_result(call, &sig, ret_ty, sret_slot)
    }

    /// x86-64: the call of a function with variable arguments given every
    /// register, each of SSE whole ([`abi::variadic_params`]), then the
    /// words of the stack: `args`. A function of the module receives them
    /// so (the backend places the halves of each register of SSE of a call
    /// that gives a function of the module its parameters in it). Another,
    /// or one through a pointer, which may be a function of another module
    /// (whose register of SSE holds a `double`), is given the low halves
    /// alone, or every register whole through the image of
    /// [`ryvex_codegen::sysv`] where a high half holds something (a vector
    /// of 16 bytes) or the function returns one in xmm0 whole; a call
    /// through a pointer always so, as the function may be one of the
    /// module, which reads every parameter. (A `long double` it returns stays in
    /// st0.)
    #[allow(clippy::too_many_arguments)]
    fn call_variadic_sysv(
        &mut self,
        target: std::result::Result<Rc<str>, Value>,
        mut args: Vec<Value>,
        fty: &FuncType,
        sig: &abi::Sig,
        (ret_ty, sret_slot): (&Type, Option<Value>),
        high: bool,
        loc: Loc,
    ) -> Result<RV> {
        let (ng, nf) = (abi::gpr_count(self.conv), abi::fpr_count(self.conv));
        let mut params = abi::variadic_params(self.conv);
        let (_, quad_ret) = abi::quads(&fty.params, &fty.ret, sig, self.conv, self.types);
        let own = matches!(&target, Ok(s) if self.is_defined(s));
        if !own && (high || quad_ret || target.is_err() && nf > 0) {
            let function = match target {
                Ok(s) => self.push(Inst::Addr(s.to_string()), Some(T::Ptr)),
                Err(p) => p,
            };
            let quads: Vec<u32> = (0..nf).map(|j| (ng + 2 * j) as u32).collect();
            let rets: Vec<T> = sig.ir_ret.into_iter().chain(sig.extra_rets.iter().copied()).collect();
            let Some(results) = self.call_image_sysv(function, &args, &quads, &rets, quad_ret) else {
                return err(
                    loc,
                    "a call that passes a vector of 32 bytes after eight vectors and floats is not supported",
                );
            };
            self.no_landing(loc)?;
            return self.results(results, sig, ret_ty, sret_slot);
        }
        if !own {
            // The low halves.
            for j in (0..nf).rev() {
                args.remove(ng + 2 * j + 1);
                params.remove(ng + 2 * j + 1);
            }
        }
        let call = self.call_words(target, args, &params, false, sig.ir_ret);
        self.call_result(call, sig, ret_ty, sret_slot)
    }

    /// The words of a structure that goes whole on the stack, as it is in
    /// memory at `tmp` (`size` bytes, followed by room to a whole word),
    /// from a multiple of 16 bytes with `even`.
    fn place_whole(
        &mut self,
        placed: &mut Vec<(Value, Slot)>,
        slots: &mut abi::Slots,
        tmp: Value,
        size: u64,
        even: bool,
    ) {
        let words = size.div_ceil(8) as usize;
        let first = slots.stack_from(words, even);
        for w in 0..words {
            let x = self.load(T::I64, tmp, 8 * w as i64);
            placed.push((x, Slot::Stack(first + w)));
        }
    }

    // --- Variable arguments ---

    /// The address of a `va_list` object: an array with the System V
    /// convention of x86-64 and on s390x (a pointer when it is a
    /// parameter), a structure on AArch64 Linux, a pointer variable
    /// elsewhere.
    fn va_list_addr(&mut self, ap: &Expr) -> Result<Value> {
        if matches!(self.conv, Conv::SysV | Conv::S390x) && ap.ty.is_pointer() && !self.is_ms_list(ap) {
            return self.rval(ap);
        }
        if let ExprKind::Decay(x) = &ap.kind {
            let lv = self.lvalue(x)?;
            return Ok(self.lv_addr(lv));
        }
        let lv = self.lvalue(ap)?;
        Ok(self.lv_addr(lv))
    }

    /// Whether `ap` is a list of the convention of Windows where that of the
    /// target is another ([`abi::is_ms_list`]).
    fn is_ms_list(&self, ap: &Expr) -> bool {
        self.conv == Conv::SysV && abi::is_ms_list(&ap.ty)
    }

    fn va_start(&mut self, ap: &Expr) -> Result<()> {
        let addr = self.va_list_addr(ap)?;
        if let Some(words) = self.va_words {
            self.store(words, addr, 0);
            return Ok(());
        }
        let Some(va) = &self.va else { return err(ap.loc, "va_start outside a function with variable arguments") };
        let (gpr, fpr, stack) = (va.gpr, va.fpr, va.stack);
        let (fg, ff, fs) = (va.fixed_gpr as i64, va.fixed_fpr as i64, va.fixed_stack as i64);
        let (ng, nf) = (abi::gpr_count(self.conv) as i64, abi::fpr_count(self.conv) as i64);
        match self.conv {
            Conv::SysV => {
                let gp = self.iconst(T::I32, 8 * fg);
                self.store(gp, addr, 0);
                let fp = self.iconst(T::I32, 48 + 16 * ff);
                self.store(fp, addr, 4);
                let over = self.ptr_add_const(stack, 8 * fs);
                self.store(over, addr, 8);
                self.store(gpr, addr, 16);
            }
            Conv::Aapcs64 => {
                let st = self.ptr_add_const(stack, 8 * fs);
                self.store(st, addr, 0);
                let gt = self.ptr_add_const(gpr, 8 * ng);
                self.store(gt, addr, 8);
                let vt_ = self.ptr_add_const(fpr, 16 * nf);
                self.store(vt_, addr, 16);
                let go = self.iconst(T::I32, -(ng - fg) * 8);
                self.store(go, addr, 24);
                let vo = self.iconst(T::I32, -(nf - ff) * 16);
                self.store(vo, addr, 28);
            }
            Conv::S390x => {
                // The registers of each kind the named parameters took,
                // the arguments on the stack, the save area.
                let taken = self.iconst(T::I64, fg);
                self.store(taken, addr, 0);
                let taken = self.iconst(T::I64, ff);
                self.store(taken, addr, 8);
                let over = self.ptr_add_const(stack, 8 * fs);
                self.store(over, addr, 16);
                self.store(gpr, addr, 24);
            }
            _ => unreachable!("`va_list` is a pointer"),
        }
        Ok(())
    }

    /// Where `va_list` is a pointer: the next argument is at the pointer,
    /// which moves on by whole 8-byte words. A structure the convention
    /// passes by address is found through the address in its word.
    fn va_arg_words(&mut self, addr: Value, ty: &Type) -> RV {
        let mut p = self.load(T::Ptr, addr, 0);
        if ty.is_vector() {
            // A vector in the words of its bytes, from an even place when it
            // is aligned to 16 bytes (MIPS64, RISC-V 64, LoongArch), at the
            // end of its word when it is smaller on big-endian PowerPC64;
            // or through the address in its word.
            let (class, _) = abi::classify(ty, self.conv, self.types, Pass::Variable);
            if class == Class::Indirect {
                let next = self.ptr_add_const(p, 8);
                self.store(next, addr, 0);
                return RV::Mem(self.load(T::Ptr, p, 0));
            }
            if abi::va_even(ty, self.conv, self.types) {
                p = self.align16(p);
            }
            let next = self.ptr_add_const(p, self.size(ty).next_multiple_of(8) as i64);
            self.store(next, addr, 0);
            return match class {
                Class::Right(n) => RV::Mem(self.ptr_add_const(p, 8 - n as i64)),
                _ => RV::Mem(p),
            };
        }
        if self.types.is_pair(ty) && !abi::va_arg_indirect(ty, self.conv, self.types) {
            // Its two words, from an even place where the convention says
            // so.
            if abi::va_even(ty, self.conv, self.types) {
                p = self.align16(p);
            }
            let next = self.ptr_add_const(p, 16);
            self.store(next, addr, 0);
            return RV::Mem(p);
        }
        let inline = ty.is_record() && !abi::va_arg_indirect(ty, self.conv, self.types);
        if inline && abi::va_even(ty, self.conv, self.types) {
            // An aggregate with vectors aligned to 16 bytes: from an even
            // place, as such a vector.
            p = self.align16(p);
        }
        let size = if inline { self.size(ty).next_multiple_of(8) } else { 8 };
        let next = self.ptr_add_const(p, size as i64);
        self.store(next, addr, 0);
        if inline {
            // Big-endian PowerPC: a small structure at the end of its word.
            match abi::classify(ty, self.conv, self.types, Pass::Variable).0 {
                Class::Right(n) => RV::Mem(self.ptr_add_const(p, 8 - n as i64)),
                _ => RV::Mem(p),
            }
        } else if ty.is_record() || self.types.is_pair(ty) {
            RV::Mem(self.load(T::Ptr, p, 0))
        } else {
            // A big-endian word has a narrower scalar at its end.
            let t = vt(ty);
            let at = if self.types.big_endian { 8 - t.bytes() as i64 } else { 0 };
            RV::Val(self.load(t, p, at))
        }
    }

    /// i686, RISC-V 32 and ARMv7: the next argument is at the pointer, which
    /// moves on by whole 4-byte words. On RISC-V 32, one of 8 bytes aligned
    /// to 8 is at the next multiple of 8, and an aggregate of more than 8
    /// bytes is found through the address in its word; on ARMv7, one aligned
    /// to 8 or more is at the next multiple of 8.
    fn va_arg_words32(&mut self, addr: Value, ty: &Type) -> RV {
        let mut p = self.load(T::Ptr, addr, 0);
        let (size, align) = (self.size(ty), self.types.align(ty));
        let indirect = self.conv == Conv::Ilp32d && (ty.is_aggregate_value() || self.types.is_quad(ty)) && size > 8;
        let align8 = match self.conv {
            Conv::Ilp32d => !indirect && align == 8,
            Conv::AapcsVfp => align >= 8,
            _ => false,
        };
        if align8 {
            // In 32 bits, those of the address.
            let i = self.resize(p, T::I32, false);
            let seven = self.iconst(T::I32, 7);
            let up = self.bin(IrBin::Add, i, seven);
            let mask = self.iconst(T::I32, -8);
            let aligned = self.bin(IrBin::And, up, mask);
            p = self.resize(aligned, T::Ptr, false);
        }
        // An empty structure takes no word (it is not passed at all).
        let step = if indirect { 4 } else { size.next_multiple_of(4) };
        let next = self.ptr_add_const(p, step as i64);
        self.store(next, addr, 0);
        if indirect {
            RV::Mem(self.load(T::Ptr, p, 0))
        } else if ty.is_aggregate_value() || self.types.is_quad(ty) {
            RV::Mem(p)
        } else {
            RV::Val(self.load(vt(ty), p, 0))
        }
    }

    fn va_arg(&mut self, ap: &Expr, ty: &Type) -> Result<RV> {
        let addr = self.va_list_addr(ap)?;
        if self.is_ms_list(ap) {
            let conv = std::mem::replace(&mut self.conv, Conv::Win64);
            let v = self.va_arg_words(addr, ty);
            self.conv = conv;
            return Ok(v);
        }
        if self.conv.words32() {
            return Ok(self.va_arg_words32(addr, ty));
        }
        if let Some(v) = self.va_arg_complex(addr, ty) {
            return Ok(v);
        }
        if self.conv.va_list_is_pointer() {
            return Ok(self.va_arg_words(addr, ty));
        }
        if self.conv == Conv::S390x {
            return Ok(self.va_arg_s390x(addr, ty));
        }
        let quads = abi::quad_members(ty, self.conv, self.types);
        if quads > 0 && self.conv == Conv::SysV {
            return Ok(RV::Mem(self.va_arg_sse(addr)));
        }
        if quads > 0 {
            return Ok(RV::Mem(self.va_arg_quads(addr, quads)));
        }
        if self.types.is_x87(ty) {
            // x86-64: on the stack, at a multiple of 16 bytes.
            let over = self.load(T::Ptr, addr, 8);
            let over = self.align16(over);
            let next = self.ptr_add_const(over, 16);
            self.store(next, addr, 8);
            return Ok(RV::Mem(over));
        }
        // AArch64 Linux: a structure of 16 bytes aligned to 16 by its
        // members is where an `__int128` is (clang's `va_arg` of Windows
        // reads one in the next two words).
        if abi::as_int128(ty, self.conv) || self.conv == Conv::Aapcs64 && abi::even_pair(ty, self.conv, self.types) {
            return Ok(RV::Mem(self.va_arg_int128(addr)));
        }
        if !ty.is_aggregate_value() && !ty.is_wide_bitint() {
            return self.va_arg_scalar(addr, ty).map(RV::Val);
        }
        // A structure, or a vector of 8 bytes or fewer: in its pieces. On
        // AArch64, a vector of more than 16 bytes through its address.
        let (class, _) = abi::classify(ty, self.conv, self.types, Pass::Variable);
        match class {
            Class::Pieces(ps) if self.conv == Conv::SysV => Ok(self.va_arg_eightbytes(addr, ty, &ps)),
            // x86-64: a structure of the class MEMORY, whole on the stack.
            Class::Indirect if self.conv == Conv::SysV => {
                let mut over = self.load(T::Ptr, addr, 8);
                if self.types.align(ty) == 16 {
                    over = self.align16(over);
                }
                let next = self.ptr_add_const(over, self.size(ty).next_multiple_of(8) as i64);
                self.store(next, addr, 8);
                Ok(RV::Mem(over))
            }
            Class::Pieces(ps) => Ok(self.va_arg_aapcs64(addr, ty, &ps)),
            // AArch64: a copy the caller made, its address passed as a
            // pointer is.
            Class::Indirect if self.conv == Conv::Aapcs64 => {
                let p = self.va_arg_scalar(addr, &Type::ptr(Type::Void))?;
                Ok(RV::Mem(p))
            }
            Class::Ignore => Ok(RV::Mem(self.slot(1, 1))),
            _ => err(ap.loc, "internal error: va_arg of a structure the parser refuses"),
        }
    }

    /// x86-64 and AArch64: the address of an `__int128`, in two integer
    /// registers of the save area when they are left (an even pair on
    /// AArch64), else on the stack at a multiple of 16 bytes.
    fn va_arg_int128(&mut self, addr: Value) -> Value {
        let tmp = self.slot(8, 8);
        let (reg, mem, end) = (self.new_block(), self.new_block(), self.new_block());
        if self.conv == Conv::SysV {
            let gp = self.load(T::I32, addr, 0);
            let lim = self.iconst(T::I32, 48 - 16);
            let c = self.icmp(ICond::Ule, gp, lim);
            self.term(Term::Br(c, reg, mem));
            self.switch_to(reg);
            let save = self.load(T::Ptr, addr, 16);
            let o64 = self.resize(gp, T::I64, false);
            let p = self.ptr_add(save, o64);
            self.store(p, tmp, 0);
            let st = self.iconst(T::I32, 16);
            let next = self.bin(IrBin::Add, gp, st);
            self.store(next, addr, 0);
        } else {
            // `__gr_offs`, negative while registers are left, taken to an
            // even register, then past the two: the stack once it is
            // positive.
            let offs = self.load(T::I32, addr, 24);
            let fifteen = self.iconst(T::I32, 15);
            let up = self.bin(IrBin::Add, offs, fifteen);
            let mask = self.iconst(T::I32, -16);
            let offs = self.bin(IrBin::And, up, mask);
            let st = self.iconst(T::I32, 16);
            let next = self.bin(IrBin::Add, offs, st);
            self.store(next, addr, 24);
            let zero = self.iconst(T::I32, 0);
            let c = self.icmp(ICond::Sle, next, zero);
            self.term(Term::Br(c, reg, mem));
            self.switch_to(reg);
            let base = self.load(T::Ptr, addr, 8);
            let o64 = self.resize(offs, T::I64, true);
            let p = self.ptr_add(base, o64);
            self.store(p, tmp, 0);
        }
        self.jump(end);
        self.switch_to(mem);
        let field = if self.conv == Conv::SysV { 8 } else { 0 };
        let over = self.load(T::Ptr, addr, field);
        let p = self.align16(over);
        self.store(p, tmp, 0);
        let next = self.ptr_add_const(p, 16);
        self.store(next, addr, field);
        self.jump(end);
        self.switch_to(end);
        self.load(T::Ptr, tmp, 0)
    }

    /// x86-64: the address of a vector of 16 bytes, in the save area of the
    /// registers of SSE, whole, when one is left, else on the stack at a
    /// multiple of 16 bytes.
    fn va_arg_sse(&mut self, addr: Value) -> Value {
        let tmp = self.slot(8, 8);
        let (reg, mem, end) = (self.new_block(), self.new_block(), self.new_block());
        let fp = self.load(T::I32, addr, 4);
        let lim = self.iconst(T::I32, 176 - 16);
        let c = self.icmp(ICond::Ule, fp, lim);
        self.term(Term::Br(c, reg, mem));
        self.switch_to(reg);
        let save = self.load(T::Ptr, addr, 16);
        let o64 = self.resize(fp, T::I64, false);
        let p = self.ptr_add(save, o64);
        self.store(p, tmp, 0);
        let st = self.iconst(T::I32, 16);
        let next = self.bin(IrBin::Add, fp, st);
        self.store(next, addr, 4);
        self.jump(end);
        self.switch_to(mem);
        let over = self.load(T::Ptr, addr, 8);
        let p = self.align16(over);
        self.store(p, tmp, 0);
        let next = self.ptr_add_const(p, 16);
        self.store(next, addr, 8);
        self.jump(end);
        self.switch_to(end);
        self.load(T::Ptr, tmp, 0)
    }

    /// AArch64: the address of a `long double`, or of a homogeneous
    /// aggregate of `n` of them: in the save area of the vector registers,
    /// each in the 16 bytes of its register as in memory, when the
    /// registers left are enough for all of it, else whole on the stack at
    /// a multiple of 16 bytes.
    fn va_arg_quads(&mut self, addr: Value, n: usize) -> Value {
        let tmp = self.slot(8, 8);
        let (try_reg, reg, mem, end) = (self.new_block(), self.new_block(), self.new_block(), self.new_block());
        let offs = self.load(T::I32, addr, 28);
        let zero = self.iconst(T::I32, 0);
        let c = self.icmp(ICond::Sge, offs, zero);
        self.term(Term::Br(c, mem, try_reg));
        self.switch_to(try_reg);
        let st = self.iconst(T::I32, 16 * n as i64);
        let next = self.bin(IrBin::Add, offs, st);
        self.store(next, addr, 28);
        let z = self.iconst(T::I32, 0);
        let c = self.icmp(ICond::Sgt, next, z);
        self.term(Term::Br(c, mem, reg));
        self.switch_to(reg);
        let base = self.load(T::Ptr, addr, 16);
        let o64 = self.resize(offs, T::I64, true);
        let p = self.ptr_add(base, o64);
        self.store(p, tmp, 0);
        self.jump(end);
        self.switch_to(mem);
        let over = self.load(T::Ptr, addr, 0);
        let p = self.align16(over);
        self.store(p, tmp, 0);
        let next = self.ptr_add_const(p, 16 * n as i64);
        self.store(next, addr, 0);
        self.jump(end);
        self.switch_to(end);
        self.load(T::Ptr, tmp, 0)
    }

    /// A pointer taken up to a multiple of 16.
    fn align16(&mut self, p: Value) -> Value {
        let i = self.cast_ir(CastOp::Bitcast, p, T::I64);
        let fifteen = self.iconst(T::I64, 15);
        let up = self.bin(IrBin::Add, i, fifteen);
        let mask = self.iconst(T::I64, -16);
        let aligned = self.bin(IrBin::And, up, mask);
        self.cast_ir(CastOp::Bitcast, aligned, T::Ptr)
    }

    /// x86-64: a structure of one or two eightbytes is in the register save
    /// area when the registers of both kinds that are left are enough for
    /// all of it, each eightbyte in the area of its kind, else it is whole
    /// on the stack. The eightbytes of the save area are put together in a
    /// temporary.
    fn va_arg_eightbytes(&mut self, addr: Value, ty: &Type, pieces: &[(T, u32)]) -> RV {
        let floats = pieces.iter().filter(|p| p.0.is_float()).count() as i64;
        let ints = pieces.len() as i64 - floats;
        let whole = self.slot(self.size(ty).next_multiple_of(8), 8);
        let tmp = self.slot(8, 8);
        let (reg, mem, end) = (self.new_block(), self.new_block(), self.new_block());
        let gp = self.load(T::I32, addr, 0);
        let fp = self.load(T::I32, addr, 4);
        for (count, off, last) in [(ints, gp, 48 - 8 * ints), (floats, fp, 176 - 16 * floats)] {
            if count > 0 {
                let lim = self.iconst(T::I32, last);
                let c = self.icmp(ICond::Ule, off, lim);
                let next = self.new_block();
                self.term(Term::Br(c, next, mem));
                self.switch_to(next);
            }
        }
        self.jump(reg);
        self.switch_to(reg);
        let save = self.load(T::Ptr, addr, 16);
        let gp64 = self.resize(gp, T::I64, false);
        let ints_at = self.ptr_add(save, gp64);
        let fp64 = self.resize(fp, T::I64, false);
        let floats_at = self.ptr_add(save, fp64);
        let (mut i, mut j) = (0, 0);
        for &(t, off) in pieces {
            let v = if t.is_float() {
                j += 1;
                self.load(t, floats_at, 16 * (j - 1))
            } else {
                i += 1;
                self.load(t, ints_at, 8 * (i - 1))
            };
            self.store(v, whole, off as i64);
        }
        for (count, off, field, step) in [(ints, gp, 0, 8), (floats, fp, 4, 16)] {
            if count > 0 {
                let st = self.iconst(T::I32, step * count);
                let next = self.bin(IrBin::Add, off, st);
                self.store(next, addr, field);
            }
        }
        self.store(whole, tmp, 0);
        self.jump(end);
        self.switch_to(mem);
        let mut over = self.load(T::Ptr, addr, 8);
        if self.types.align(ty) == 16 {
            over = self.align16(over);
        }
        self.store(over, tmp, 0);
        let next = self.ptr_add_const(over, self.size(ty).next_multiple_of(8) as i64);
        self.store(next, addr, 8);
        self.jump(end);
        self.switch_to(end);
        RV::Mem(self.load(T::Ptr, tmp, 0))
    }

    /// AArch64: a homogeneous float aggregate has each member in 16 bytes
    /// of the save area of the float registers, another structure of at
    /// most 16 bytes its words in the save area of the integer registers,
    /// when the registers left are enough for all of it; else it is whole
    /// on the stack.
    fn va_arg_aapcs64(&mut self, addr: Value, ty: &Type, pieces: &[(T, u32)]) -> RV {
        let size = self.size(ty).next_multiple_of(8);
        let float = pieces[0].0.is_float();
        let (field, top, step) = if float { (28, 16, 16) } else { (24, 8, 8) };
        let whole = self.slot(size, 8);
        let tmp = self.slot(8, 8);
        let (try_reg, reg, mem, end) = (self.new_block(), self.new_block(), self.new_block(), self.new_block());
        let offs = self.load(T::I32, addr, field);
        let zero = self.iconst(T::I32, 0);
        let c = self.icmp(ICond::Sge, offs, zero);
        self.term(Term::Br(c, mem, try_reg));
        self.switch_to(try_reg);
        let st = self.iconst(T::I32, step * pieces.len() as i64);
        let next = self.bin(IrBin::Add, offs, st);
        self.store(next, addr, field);
        let z = self.iconst(T::I32, 0);
        let c = self.icmp(ICond::Sgt, next, z);
        self.term(Term::Br(c, mem, reg));
        self.switch_to(reg);
        let base = self.load(T::Ptr, addr, top);
        let o64 = self.resize(offs, T::I64, true);
        let p = self.ptr_add(base, o64);
        for (k, &(t, off)) in pieces.iter().enumerate() {
            let t = self.piece_in_memory(t, ty, off);
            let v = self.load(t, p, step * k as i64);
            self.store(v, whole, off as i64);
        }
        self.store(whole, tmp, 0);
        self.jump(end);
        self.switch_to(mem);
        let sp = self.load(T::Ptr, addr, 0);
        self.store(sp, tmp, 0);
        let next = self.ptr_add_const(sp, size as i64);
        self.store(next, addr, 0);
        self.jump(end);
        self.switch_to(end);
        RV::Mem(self.load(T::Ptr, tmp, 0))
    }

    /// s390x: the next argument is in the save area of the registers of its
    /// kind while the count of `va_list` says some are left, else on the
    /// stack. An integer, or a structure passed as one, is at the end of
    /// its 8 bytes; a float register was saved whole, a `float` at its
    /// start. A structure passed by address is found through it.
    fn va_arg_s390x(&mut self, addr: Value, ty: &Type) -> RV {
        let (class, _) = abi::classify(ty, self.conv, self.types, Pass::Variable);
        let (float, size) = match &class {
            Class::Ignore | Class::X87 => return if ty.is_record() { RV::Mem(self.slot(1, 1)) } else { RV::None },
            Class::Scalar(t) => (t.is_float(), self.size(ty) as i64),
            Class::Pieces(ps) => (ps[0].0.is_float(), ps[0].0.bytes() as i64),
            Class::Narrow(t) => (false, t.bytes() as i64),
            Class::Right(n) => (false, *n as i64),
            Class::Indirect | Class::Stack(_) => (false, 8),
        };
        let (count, limit, first) = if float { (8, 4, 128) } else { (0, 5, 16) };
        let tmp = self.slot(8, 8);
        let (reg, mem, end) = (self.new_block(), self.new_block(), self.new_block());
        let n = self.load(T::I64, addr, count);
        let lim = self.iconst(T::I64, limit);
        let c = self.icmp(ICond::Ult, n, lim);
        self.term(Term::Br(c, reg, mem));
        self.switch_to(reg);
        let save = self.load(T::Ptr, addr, 24);
        let eight = self.iconst(T::I64, 8);
        let off = self.bin(IrBin::Mul, n, eight);
        let p = self.ptr_add(save, off);
        let p = self.ptr_add_const(p, first + if float { 0 } else { 8 - size });
        self.store(p, tmp, 0);
        let one = self.iconst(T::I64, 1);
        let next = self.bin(IrBin::Add, n, one);
        self.store(next, addr, count);
        self.jump(end);
        self.switch_to(mem);
        let over = self.load(T::Ptr, addr, 16);
        let p = self.ptr_add_const(over, 8 - size);
        self.store(p, tmp, 0);
        let next = self.ptr_add_const(over, 8);
        self.store(next, addr, 16);
        self.jump(end);
        self.switch_to(end);
        let p = self.load(T::Ptr, tmp, 0);
        match class {
            Class::Indirect => RV::Mem(self.load(T::Ptr, p, 0)),
            _ if ty.is_record() => RV::Mem(p),
            _ => RV::Val(self.load(vt(ty), p, 0)),
        }
    }

    fn va_arg_scalar(&mut self, addr: Value, ty: &Type) -> Result<Value> {
        let t = vt(ty);
        let float = ty.is_float();
        match self.conv {
            Conv::SysV => {
                let (field, limit, step) = if float { (4, 176, 16) } else { (0, 48, 8) };
                let tmp = self.slot(8, 8);
                let (reg, mem, end) = (self.new_block(), self.new_block(), self.new_block());
                let off = self.load(T::I32, addr, field);
                let lim = self.iconst(T::I32, limit);
                let c = self.icmp(ICond::Ult, off, lim);
                self.term(Term::Br(c, reg, mem));
                self.switch_to(reg);
                let save = self.load(T::Ptr, addr, 16);
                let o64 = self.resize(off, T::I64, false);
                let p = self.ptr_add(save, o64);
                self.store(p, tmp, 0);
                let st = self.iconst(T::I32, step);
                let next = self.bin(IrBin::Add, off, st);
                self.store(next, addr, field);
                self.jump(end);
                self.switch_to(mem);
                let over = self.load(T::Ptr, addr, 8);
                self.store(over, tmp, 0);
                let next = self.ptr_add_const(over, 8);
                self.store(next, addr, 8);
                self.jump(end);
                self.switch_to(end);
                let p = self.load(T::Ptr, tmp, 0);
                Ok(self.load(t, p, 0))
            }
            Conv::Aapcs64 => {
                let (field, top, step) = if float { (28, 16, 16) } else { (24, 8, 8) };
                let tmp = self.slot(8, 8);
                let (try_reg, reg, mem, end) = (self.new_block(), self.new_block(), self.new_block(), self.new_block());
                let offs = self.load(T::I32, addr, field);
                let zero = self.iconst(T::I32, 0);
                let c = self.icmp(ICond::Sge, offs, zero);
                self.term(Term::Br(c, mem, try_reg));
                self.switch_to(try_reg);
                let st = self.iconst(T::I32, step);
                let next = self.bin(IrBin::Add, offs, st);
                self.store(next, addr, field);
                let z = self.iconst(T::I32, 0);
                let c = self.icmp(ICond::Sgt, next, z);
                self.term(Term::Br(c, mem, reg));
                self.switch_to(reg);
                let base = self.load(T::Ptr, addr, top);
                let o64 = self.resize(offs, T::I64, true);
                let p = self.ptr_add(base, o64);
                self.store(p, tmp, 0);
                self.jump(end);
                self.switch_to(mem);
                let sp = self.load(T::Ptr, addr, 0);
                self.store(sp, tmp, 0);
                let next = self.ptr_add_const(sp, 8);
                self.store(next, addr, 0);
                self.jump(end);
                self.switch_to(end);
                let p = self.load(T::Ptr, tmp, 0);
                Ok(self.load(t, p, 0))
            }
            _ => unreachable!("`va_list` is a pointer"),
        }
    }
}
