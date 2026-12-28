//! LLVM IR for WebAssembly (`wasm32`): what differs there from the other
//! targets.
//!
//! - **Pointers.** A `ptr` of LLVM IR has 4 bytes in memory there. The
//!   backend of RYVEX keeps 8 for a `ptr` of its own IR, so the import writes
//!   every load and store of an address as one of its `i32`
//!   ([`narrow_pointers`]): the module says itself what its memory holds,
//!   whoever reads it (the backend, the interpreter, a file of the IR).
//! - **Threads.** The module is for a program of one thread, unless its
//!   functions ask for `+atomics`, which is refused: an atomic operation is
//!   the plain one, a fence nothing, and a thread-local variable a variable,
//!   as the backend of LLVM has them there.
//! - **Exceptions.** Without `+exception-handling` nothing unwinds: an
//!   `invoke` is a call, as the backend of LLVM has it. With it (the
//!   funclets of `__gxx_wasm_personality_v0`), the module is refused.
//! - **Calls.** The machine checks the type of each call. A call whose type
//!   is not that of the function it names (C without prototypes) gives the
//!   function what it takes: see [`Fx::call_of_another_type`].
//! - **The host.** The module and the name of an import, and the names of
//!   the exports, are attributes of the functions ([`interface`]).

use crate::Error;
use crate::consts::symbol;
use crate::llvm::{self, Arg, Const, Operand, ParamAttrs, Term, Ty};
use crate::translate::{Fx, err};
use ryvex_codegen::wasm::{Import, Interface};
use ryvex_ir::{CastOp, Inst, Module, Type, Value};

fn refuse<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, message))
}

/// Whether the features of a function have `name`.
fn has(module: &llvm::Module, f: &llvm::Function, name: &str) -> bool {
    let features = f.string_attr(module, "target-features").unwrap_or("");
    features.split(',').rfind(|x| x.get(1..) == Some(name)).is_some_and(|x| x.starts_with('+'))
}

/// Whether a type is or holds a vector of more than one element.
fn has_vector(m: &llvm::Module, ty: &Ty, depth: u32) -> bool {
    match ty {
        Ty::Vector(n, _) => *n > 1,
        Ty::Array(_, e) => has_vector(m, e, depth),
        Ty::Struct(fields, _) => fields.iter().any(|f| has_vector(m, f, depth)),
        Ty::Named(n) if depth < 64 => m.types.get(n).is_some_and(|t| has_vector(m, t, depth + 1)),
        _ => false,
    }
}

/// Refuses the modules of WebAssembly that RYVEX would compile to something
/// else than what they say.
pub fn check(m: &llvm::Module) -> Result<(), Error> {
    if let Some(space) = &m.address_space {
        return refuse(format!(
            "`addrspace({space})`: the references to objects of the host and the variables out of the memory of \
             WebAssembly are not supported"
        ));
    }
    if m.flag("target-abi").is_some_and(|abi| abi == "experimental-mv") {
        return refuse("-mabi=experimental-mv (several results for a call of C) is not supported for WebAssembly");
    }
    for f in m.functions.iter().filter(|f| !f.is_declaration()) {
        let refuse = |what: &str| Err(Error::new(f.line, format!("@{}: {what}", f.name)));
        if has(m, f, "atomics") {
            return refuse("made for threads (`+atomics`), which are not supported for WebAssembly");
        }
        if crate::funclets::has_pads(f) {
            return refuse("the exceptions of WebAssembly (`-fwasm-exceptions`) are not supported");
        }
        // With `simd128` LLVM passes a vector as a `v128`.
        if has(m, f, "simd128") {
            let called = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|i| match &i.kind {
                llvm::InstKind::Call { ret, callee, args, .. } if !matches!(callee, Operand::Const(Const::Global(n)) if n.starts_with("llvm.")) => {
                    Some(std::iter::once(ret).chain(args.iter().map(|a| &a.ty)))
                }
                _ => None,
            });
            let own = std::iter::once(&f.ret).chain(f.params.iter().map(|p| &p.ty));
            if own.chain(called.flatten()).any(|t| has_vector(m, t, 0)) {
                return refuse("a vector given to a function or returned by one with `+simd128` is not supported");
            }
        }
    }
    Ok(())
}

/// The module with a call for each `invoke`, whose exceptional edge nothing
/// takes; `None` when it has none.
pub fn without_unwinding(m: &llvm::Module) -> Option<llvm::Module> {
    let unwinds = |f: &llvm::Function| f.blocks.iter().any(|b| matches!(b.term, Term::Invoke(..)));
    if !m.functions.iter().any(|f| unwinds(f) || !f.is_declaration() && f.personality.is_some()) {
        return None;
    }
    let mut out = m.clone();
    for f in &mut out.functions {
        for b in &mut f.blocks {
            if let Term::Invoke(next, _) = &b.term {
                b.term = Term::Br(next.clone());
            }
        }
        // The one that could be reached only from a landing pad.
        f.personality = None;
    }
    Some(out)
}

/// The names the module has for its host, and the types of the functions it
/// declares, which `types` gives.
pub fn interface(m: &llvm::Module, types: impl Fn(&str) -> Option<(Vec<Type>, Vec<Type>)>) -> Interface {
    let mut out = Interface { c: true, ..Interface::default() };
    for f in &m.functions {
        let said = |key: &str| f.string_attr(m, key).map(str::to_string);
        if f.is_declaration() {
            let (module, field) = (said("wasm-import-module"), said("wasm-import-name"));
            if module.is_some() || field.is_some() {
                out.imports.insert(symbol(&f.name), Import { module, field });
            }
            if let Some(types) = types(&f.name).filter(|_| !f.name.starts_with("llvm.")) {
                out.declared.insert(symbol(&f.name), types);
            }
        } else if let Some(name) = said("wasm-export-name") {
            out.exports.push((symbol(&f.name), name));
        }
    }
    out
}

/// Writes the loads and the stores of a `ptr` as those of the `i32` that
/// holds it: see the module.
pub fn narrow_pointers(m: &mut Module) {
    for f in &mut m.functions {
        for b in 0..f.blocks.len() {
            let narrow = |v: &Value| match f.inst(*v) {
                Inst::Load(..) => f.ty(*v) == Some(Type::Ptr),
                Inst::Store(x, ..) => f.ty(*x) == Some(Type::Ptr),
                _ => false,
            };
            if !f.blocks[b].insts.iter().any(narrow) {
                continue;
            }
            let mut insts = Vec::with_capacity(f.blocks[b].insts.len() + 8);
            for v in std::mem::take(&mut f.blocks[b].insts) {
                match *f.inst(v) {
                    Inst::Load(at, off) if f.ty(v) == Some(Type::Ptr) => {
                        let low = f.add_inst(Inst::Load(at, off), Some(Type::I32));
                        let marks = f.insts[v.index()].clone();
                        f.copy_marks(low, &marks);
                        *f.inst_mut(v) = Inst::Cast(CastOp::Zext, low);
                        insts.push(low);
                    }
                    Inst::Store(x, at, off) if f.ty(x) == Some(Type::Ptr) => {
                        let low = f.add_inst(Inst::Cast(CastOp::Trunc, x), Some(Type::I32));
                        *f.inst_mut(v) = Inst::Store(low, at, off);
                        insts.push(low);
                    }
                    _ => {}
                }
                insts.push(v);
            }
            f.blocks[b].insts = insts;
        }
    }
}

impl Fx<'_, '_> {
    /// A call of `f` whose type is not that of `f`, as the code generator of
    /// LLVM makes it for WebAssembly, whose machine stops at a call of
    /// another type: the arguments `f` does not take are left out, those the
    /// call does not give are zeros, and a scalar of the same size is given
    /// by its bits; a result `f` does not give is zero. `None` when the types
    /// are the same, and where a value cannot be given so: the call goes
    /// through the table then, where the machine stops, as it does with
    /// LLVM.
    pub(crate) fn call_of_another_type(
        &mut self,
        f: &llvm::Function,
        ret: &Ty,
        ret_attrs: &ParamAttrs,
        sig: &Option<(Vec<Ty>, bool)>,
        callee: &Operand,
        args: &[Arg],
    ) -> Result<Option<Vec<Value>>, Error> {
        let cx = self.cx;
        let lay = &cx.lay;
        let same = |a: &Ty, b: &Ty| a == b || matches!((lay.resolve(a), lay.resolve(b)), (Ok(x), Ok(y)) if x == y);
        let (named, variadic) = match sig {
            Some((params, variadic)) => (params.len(), *variadic),
            None => (args.len(), false),
        };
        let as_defined = f.params.len() == named
            && f.varargs == variadic
            && f.params.iter().zip(args).all(|(p, a)| same(&p.ty, &a.ty));
        if as_defined && same(&f.ret, ret) {
            return Ok(None);
        }
        // Scalars whose bits one can be given for those of the other.
        let bits = |t: &Ty| -> Option<u64> {
            match lay.resolve(t).ok()? {
                Ty::Ptr => Some(32),
                Ty::Int(b @ (32 | 64)) => Some(u64::from(*b)),
                Ty::Float => Some(32),
                Ty::Double => Some(64),
                _ => None,
            }
        };
        let fits = |a: &Ty, b: &Ty| same(a, b) || matches!((bits(a), bits(b)), (Some(x), Some(y)) if x == y);
        let fitting = f.params.iter().zip(args).all(|(p, a)| fits(&p.ty, &a.ty));
        let result = *ret == Ty::Void || f.ret == Ty::Void || fits(&f.ret, ret);
        if !fitting || !result {
            return Ok(None);
        }
        let mut given = vec![];
        for (i, p) in f.params.iter().enumerate() {
            let value = match args.get(i) {
                Some(a) if same(&a.ty, &p.ty) => a.value.clone(),
                Some(a) => {
                    let v = self.operand(&a.ty, &a.value)?[0];
                    let v = self.same_bits(v, &p.ty)?;
                    // A name no value of LLVM has.
                    let name = format!("\u{1}argument.{i}");
                    self.vals.insert(name.clone(), vec![v]);
                    Operand::Local(name)
                }
                None => Operand::Const(Const::Zero),
            };
            given.push(Arg {
                ty: p.ty.clone(),
                attrs: args.get(i).map_or(p.attrs.clone(), |a| a.attrs.clone()),
                value,
            });
        }
        if f.varargs {
            given.extend(args.iter().skip(f.params.len()).cloned());
        }
        let own = Some((f.params.iter().map(|p| p.ty.clone()).collect(), f.varargs));
        let ret_attrs = if same(&f.ret, ret) { ret_attrs } else { &f.ret_attrs };
        let out = self.call(&f.ret, ret_attrs, &own, callee, &given)?;
        Ok(Some(if *ret == Ty::Void {
            vec![]
        } else if f.ret == Ty::Void {
            self.constant(ret, &Const::Zero)?
        } else if same(&f.ret, ret) {
            out
        } else {
            vec![self.same_bits(out[0], ret)?]
        }))
    }

    /// A scalar of 32 or 64 bits as one of another type of the same size.
    fn same_bits(&mut self, v: Value, ty: &Ty) -> Result<Value, Error> {
        let to = self.leaves(ty)?[0].ty;
        let int = |t: Type| if matches!(t, Type::F64 | Type::I64) { Type::I64 } else { Type::I32 };
        let from = self.ty(v);
        let v = if from.is_float() { self.cast(CastOp::Bitcast, v, int(from)) } else { v };
        let v = self.resize(v, int(to));
        Ok(if to.is_float() { self.cast(CastOp::Bitcast, v, to) } else { self.resize(v, to) })
    }

    /// The intrinsics `llvm.wasm.*`: the size of the memory, and what makes
    /// it larger, which the allocators of the C libraries call, and the
    /// conversions of floats that saturate or trap.
    pub(crate) fn wasm_intrinsic(&mut self, name: &str, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let rest = name.strip_prefix("llvm.wasm.").unwrap_or(name);
        let mut given = vec![];
        for a in args {
            given.extend(self.operand(&a.ty, &a.value)?);
        }
        // The memory is the first operand: there is only one.
        let zero = |fx: &Self, i: usize| fx.const_arg(&args[i]) == Some(0);
        match rest {
            "memory.size.i32" if args.len() == 1 && zero(self, 0) => {
                Ok(vec![self.push(Inst::Call(ryvex_codegen::wasm::MEMORY_SIZE.into(), vec![], false), Some(Type::I32))])
            }
            "memory.grow.i32" if args.len() == 2 && zero(self, 0) => {
                let call = Inst::Call(ryvex_codegen::wasm::MEMORY_GROW.into(), vec![given[1]], false);
                Ok(vec![self.push(call, Some(Type::I32))])
            }
            _ => {
                let conversion = |prefix: &str| {
                    let types = rest.strip_prefix(prefix)?;
                    let (signed, types) = match types.strip_prefix("signed.") {
                        Some(types) => (true, types),
                        None => (false, types.strip_prefix("unsigned.")?),
                    };
                    let to = match types.split_once('.')?.0 {
                        "i32" => Type::I32,
                        "i64" => Type::I64,
                        _ => return None,
                    };
                    Some((signed, to))
                };
                if let (Some((signed, to)), 1) = (conversion("trunc.saturate."), given.len()) {
                    // As the conversions of the IR do there.
                    let op = if signed { CastOp::FToSI } else { CastOp::FToUI };
                    return Ok(vec![self.cast(op, given[0], to)]);
                }
                err(format!("the intrinsic @{name} is not supported"))
            }
        }
    }
}
