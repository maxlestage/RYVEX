//! From rustc's monomorphized items to object files.
//!
//! All codegen units of the crate go into one RYVEX module (and one object):
//! the internal symbols of one unit stay visible to the others, and items
//! that rustc copies into several units are compiled once.

use std::path::PathBuf;

use rustc_attr_ir::Linkage as RustLinkage;
use rustc_codegen_ssa::base::allocator_kind_for_codegen;
use rustc_codegen_ssa::{CompiledModule, CompiledModules, ModuleKind};
use rustc_middle::mono::{MonoItem, MonoItemPartitions};
use rustc_middle::ty::TyCtxt;
use rustc_session::output::OutputType;
use rustc_target::spec::Arch;
use ryvex_codegen::{Backend, Object};
use ryvex_ir::{Linkage, Module, Term};
use ryvex_x64::X64;

use crate::context::ModuleCx;
use crate::function::lower_instance;
use crate::shims;

pub fn codegen_crate(tcx: TyCtxt<'_>) -> CompiledModules {
    if tcx.sess.target.arch != Arch::X86_64 {
        tcx.dcx().fatal("RYVEX: only x86_64 targets are supported");
    }
    let MonoItemPartitions { codegen_units, .. } = tcx.collect_and_partition_mono_items(());
    let mut cx = ModuleCx::new(tcx);

    // Each item once; exported if any unit exports it.
    let mut items: Vec<(MonoItem<'_>, Linkage)> = vec![];
    let mut index = std::collections::HashMap::new();
    for cgu in codegen_units {
        for (item, data) in cgu.items_in_deterministic_order(tcx) {
            let linkage = if data.linkage == RustLinkage::Internal { Linkage::Local } else { Linkage::Export };
            match index.get(&item) {
                Some(&i) => {
                    if linkage == Linkage::Export {
                        items[i] = (item, Linkage::Export);
                    }
                }
                None => {
                    index.insert(item, items.len());
                    items.push((item, linkage));
                }
            }
        }
    }

    for (item, linkage) in items {
        match item {
            MonoItem::Fn(instance) => {
                let name = cx.symbol(instance);
                if !cx.defined.insert(name.clone()) {
                    continue;
                }
                let f = lower_instance(&mut cx, instance, name, linkage);
                let f = check(&cx, f);
                cx.module.functions.push(f);
            }
            MonoItem::Static(def_id) => cx.define_static(def_id, linkage),
            MonoItem::GlobalAsm(_) => cx.unsupported("global assembly", "the crate"),
        }
    }
    shims::add_entry_wrapper(&mut cx);
    let level = opt_level(tcx);
    ryvex_opt::optimize(&mut cx.module, level);
    dump(&cx.module);

    let name = codegen_units
        .first()
        .map(|c| c.name().to_string())
        .unwrap_or_else(|| format!("{}.ryvex", tcx.crate_name(rustc_span::def_id::LOCAL_CRATE)));
    let raw = std::mem::take(&mut cx.raw_functions);
    let object = write_module(tcx, &cx.module, raw, &cx.tls_symbols, &name);
    let modules = vec![compiled(name, ModuleKind::Regular, object)];

    let allocator_module = allocator_kind_for_codegen(tcx).map(|kind| {
        let module = shims::allocator_module(tcx, kind);
        dump(&module);
        let name = format!("{}.allocator", tcx.crate_name(rustc_span::def_id::LOCAL_CRATE));
        let object = write_module(tcx, &module, vec![], &Default::default(), &name);
        compiled(name, ModuleKind::Allocator, object)
    });
    CompiledModules { modules, allocator_module }
}

/// The level of RYVEX's optimizer for `-C opt-level`: 0 → O0, 1 and the
/// size levels → O1, 2 and 3 → O2. `RYVEX_OPT=0|1|2` overrides it.
fn opt_level(tcx: TyCtxt<'_>) -> ryvex_opt::Level {
    use rustc_session::config::OptLevel;
    use ryvex_opt::Level;
    match std::env::var("RYVEX_OPT").as_deref() {
        Ok("0") => return Level::O0,
        Ok("1") => return Level::O1,
        Ok("2") => return Level::O2,
        _ => {}
    }
    match tcx.sess.opts.optimize {
        OptLevel::No => Level::O0,
        OptLevel::More | OptLevel::Aggressive => Level::O2,
        _ => Level::O1,
    }
}

fn compiled(name: String, kind: ModuleKind, object: PathBuf) -> CompiledModule {
    CompiledModule {
        name,
        kind,
        object: Some(object),
        global_asm_object: None,
        dwarf_object: None,
        bytecode: None,
        assembly: None,
        llvm_ir: None,
    }
}

/// Checks a generated function; a broken one is reported and replaced by
/// a trap, so that the gap is visible and the build goes on.
fn check(cx: &ModuleCx<'_>, f: ryvex_ir::Function) -> ryvex_ir::Function {
    match ryvex_ir::verify::function(&f) {
        Ok(()) => f,
        Err(e) => {
            if std::env::var_os("RYVEX_DUMP_BAD").is_some() {
                eprintln!("{f}");
            }
            cx.tcx.dcx().warn(format!("RYVEX: invalid IR generated: {e}"));
            let mut g = ryvex_ir::Function::new(f.name.clone(), f.params.clone(), f.ret);
            g.extra_rets = f.extra_rets.clone();
            g.linkage = f.linkage;
            ryvex_ir::Builder::new(&mut g).term(Term::Trap);
            g
        }
    }
}

/// Prints the IR of the functions selected by `RYVEX_DUMP_IR`.
fn dump(module: &Module) {
    let Ok(filter) = std::env::var("RYVEX_DUMP_IR") else { return };
    for f in &module.functions {
        if filter == "1" || f.name.contains(&filter) {
            eprintln!("{f}");
        }
    }
    if filter == "1" {
        for d in &module.data {
            eprintln!("data @{} ({} bytes, {} relocations)", d.name, d.bytes.len(), d.relocs.len());
        }
    }
}

/// Compiles a module with the x86-64 backend and writes its object file.
fn write_module(
    tcx: TyCtxt<'_>,
    module: &Module,
    raw: Vec<ryvex_codegen::CompiledFunction>,
    tls_symbols: &std::collections::HashSet<String>,
    name: &str,
) -> PathBuf {
    let mut obj: Object = match X64.compile(module) {
        Ok(o) => o,
        Err(e) => tcx.dcx().fatal(format!("RYVEX: x86-64 code generation failed: {e}")),
    };
    obj.functions.extend(raw);
    let mut bytes = match ryvex_codegen::elf::write_object(&obj) {
        Ok(b) => b,
        Err(e) => tcx.dcx().fatal(format!("RYVEX: writing the object failed: {e}")),
    };
    if !tls_symbols.is_empty()
        && let Err(e) = crate::tls::patch_object(&mut bytes, tls_symbols)
    {
        tcx.dcx().fatal(format!("RYVEX: patching thread-local relocations failed: {e}"));
    }
    let path = tcx.output_filenames(()).temp_path_for_cgu(OutputType::Object, name);
    if let Err(e) = std::fs::write(&path, bytes) {
        tcx.dcx().fatal(format!("RYVEX: cannot write {}: {e}", path.display()));
    }
    path
}
