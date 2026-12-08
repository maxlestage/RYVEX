//! Functions no MIR describes: the C `main` that starts a Rust program, and
//! the allocator shim that routes `__rust_alloc` and friends to the
//! allocator in use.

use rustc_ast::expand::allocator::{
    ALLOC_ERROR_HANDLER, AllocatorKind, AllocatorTy, NO_ALLOC_SHIM_IS_UNSTABLE, default_fn_name, global_fn_name,
};
use rustc_attr_ir::LangItem;
use rustc_codegen_ssa::base::allocator_shim_contents;
use rustc_middle::ty::{self, Instance, TyCtxt, Unnormalized};
use rustc_session::config::EntryFnType;
use rustc_span::DUMMY_SP;
use rustc_symbol_mangling::mangle_internal_symbol;
use ryvex_ir::{Builder, CastOp, Function, Inst, Linkage, Module, Term, Type};

use crate::abi::Signature;
use crate::context::ModuleCx;

/// Adds `int main(int argc, char **argv)`, which calls the `start` lang item
/// (`std::rt::lang_start`) with the Rust `main`, if the crate has one.
pub fn add_entry_wrapper(cx: &mut ModuleCx<'_>) {
    let tcx = cx.tcx;
    let Some((main_def_id, EntryFnType::Main { sigpipe })) = tcx.entry_fn(()) else {
        return;
    };
    let typing_env = cx.typing_env();
    let main_sym = cx.symbol(Instance::mono(tcx, main_def_id));
    let main_ret = tcx.fn_sig(main_def_id).no_bound_vars().expect("main has no generics").output();
    let main_ret = tcx.normalize_erasing_regions(
        typing_env,
        Unnormalized::new_wip(main_ret.no_bound_vars().expect("main has no late-bound regions")),
    );
    let start_def_id = tcx.require_lang_item(LangItem::Start, DUMMY_SP);
    let start = Instance::expect_resolve(tcx, typing_env, start_def_id, tcx.mk_args(&[main_ret.into()]), DUMMY_SP);
    let start_sym = cx.symbol(start);
    let fn_abi = cx.fn_abi_of_instance(start, ty::List::empty());
    let sig = Signature::new(fn_abi, &tcx);
    if sig.params.len() != 4 {
        tcx.dcx().fatal("RYVEX: unexpected signature of the start lang item");
    }

    let mut f = Function::new("main", vec![Type::I32, Type::Ptr], Some(Type::I32));
    f.linkage = Linkage::Export;
    let mut b = Builder::new(&mut f);
    let params = b.params();
    let argc = b.cast(CastOp::Sext, params[0], Type::I64);
    let main_addr = b.addr(main_sym);
    let pipe = b.iconst(Type::I8, sigpipe as i64);
    let args = vec![main_addr, argc, params[1], pipe];
    let r = b.call(start_sym, args, sig.ret_type);
    let r = match sig.ret_type {
        Some(Type::I32) => r,
        Some(_) => b.cast(CastOp::Trunc, r, Type::I32),
        None => b.iconst(Type::I32, 0),
    };
    b.ret(Some(r));
    cx.defined.insert("main".to_string());
    cx.module.functions.push(f);
}

/// The allocator shim: each `__rust_<method>` calls `__rdl_<method>`, the
/// default implementation in the standard library.
pub fn allocator_module(tcx: TyCtxt<'_>, kind: AllocatorKind) -> Module {
    let mut module = Module::default();
    for method in allocator_shim_contents(tcx, kind) {
        let from = mangle_internal_symbol(tcx, &global_fn_name(method.name));
        let to = mangle_internal_symbol(tcx, &default_fn_name(method.name));
        let mut params = vec![];
        for input in method.inputs {
            match input.ty {
                AllocatorTy::Layout => params.extend([Type::I64, Type::I64]),
                AllocatorTy::Ptr => params.push(Type::Ptr),
                AllocatorTy::Usize => params.push(Type::I64),
                _ => tcx.dcx().fatal("RYVEX: unexpected allocator argument"),
            }
        }
        let ret = match method.output {
            AllocatorTy::ResultPtr | AllocatorTy::Ptr => Some(Type::Ptr),
            AllocatorTy::Usize => Some(Type::I64),
            AllocatorTy::Unit | AllocatorTy::Never | AllocatorTy::Layout => None,
        };
        let never = matches!(method.output, AllocatorTy::Never) || method.name == ALLOC_ERROR_HANDLER;
        let mut f = Function::new(from, params, ret);
        f.linkage = Linkage::Export;
        let mut b = Builder::new(&mut f);
        let args = b.params();
        let r = b.push(Inst::Call(to, args, false), ret);
        if never {
            b.term(Term::Trap);
        } else {
            b.ret(ret.map(|_| r));
        }
        module.functions.push(f);
    }
    // A marker the standard library calls to check that a shim is linked.
    let mut f = Function::new(mangle_internal_symbol(tcx, NO_ALLOC_SHIM_IS_UNSTABLE), vec![], None);
    f.linkage = Linkage::Export;
    Builder::new(&mut f).ret(None);
    module.functions.push(f);
    module
}
