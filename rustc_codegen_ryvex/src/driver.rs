//! From rustc's monomorphized items to object files.
//!
//! All codegen units of the crate go into one RYVEX module (and one object):
//! the internal symbols of one unit stay visible to the others, and items
//! that rustc copies into several units are compiled once. The optimizer and
//! the backend reuse, function by function, what earlier builds kept in the
//! store of RYVEX, when `RYVEX_CACHE` keeps anything (see `cache`).

use std::cell::RefCell;
use std::path::PathBuf;

use rustc_abi::{CanonAbi, InterruptKind};
use rustc_attr_ir::Linkage as RustLinkage;
use rustc_codegen_ssa::base::{allocator_kind_for_codegen, codegen_global_asm};
use rustc_codegen_ssa::mir::naked_asm::codegen_naked_asm;
use rustc_codegen_ssa::{CompiledModule, CompiledModules, ModuleKind};
use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
use rustc_middle::mono::{MonoItem, MonoItemData, MonoItemPartitions, Visibility};
use rustc_middle::ty::{self, Instance, TyCtxt};
use rustc_session::output::OutputType;
use ryvex_cache::incremental::Incremental;
use ryvex_codegen::{Arch, Backend, Object};
use ryvex_ir::{Linkage, Module, Term};

use crate::context::{ModuleCx, target_arch};
use crate::function::lower_instance;
use crate::shims;

pub fn codegen_crate(tcx: TyCtxt<'_>) -> CompiledModules {
    for output in tcx.output_filenames(()).outputs.keys() {
        if let OutputType::Assembly | OutputType::LlvmAssembly | OutputType::Bitcode = output {
            tcx.dcx().fatal(format!(
                "RYVEX writes objects, not what --emit={} asks for: `--emit=obj` and a disassembler, or the backend \
                 of LLVM",
                output.shorthand()
            ));
        }
    }
    // The extensions of x86-64 of `-C target-cpu` and `-C target-feature`
    // for the code of the crate, as `ryvex cc -march= -mfma` has them: the
    // backend reads them, and so do the keys of the code kept.
    let _cpu = ryvex_codegen::cpu::scoped(crate::x86_features(tcx.sess));
    // The guard page of a thread is met by the largest frame.
    let probes = !matches!(tcx.sess.target.stack_probes, rustc_target::spec::StackProbeType::None);
    let _probes = ryvex_codegen::stack_probes::scoped(probes);
    // `-C no-redzone`, and the targets without a system.
    let options = &tcx.sess.opts.cg;
    let _zone = ryvex_codegen::red_zone::scoped(!options.no_redzone.unwrap_or(tcx.sess.target.disable_redzone));
    let MonoItemPartitions { codegen_units, .. } = tcx.collect_and_partition_mono_items(());
    let mut cx = ModuleCx::new(tcx);

    // Each item once, seen as the unit that shows it most.
    let mut items: Vec<(MonoItem<'_>, MonoItemData)> = vec![];
    let mut index: std::collections::HashMap<MonoItem<'_>, usize> = std::collections::HashMap::new();
    for cgu in codegen_units {
        for (item, data) in cgu.items_in_deterministic_order(tcx) {
            match index.get(&item) {
                Some(&i) => {
                    if seen(linkage_of(data.linkage)) > seen(linkage_of(items[i].1.linkage)) {
                        items[i] = (item, data);
                    }
                }
                None => {
                    index.insert(item, items.len());
                    items.push((item, data));
                }
            }
        }
    }

    for (item, data) in items {
        let linkage = linkage_of(data.linkage);
        match item {
            MonoItem::Fn(instance) => {
                let name = cx.symbol(instance);
                if !cx.defined.insert(name.clone()) {
                    continue;
                }
                // A function that is assembly alone.
                let attrs = tcx.codegen_instance_attrs(instance.def);
                if attrs.flags.contains(CodegenFnAttrFlags::NAKED) && cx.machine().is_some() {
                    codegen_naked_asm(&mut cx, instance, data);
                    continue;
                }
                let f = lower_instance(&mut cx, instance, name.clone(), linkage);
                let f = check(&cx, f);
                cx.module.functions.push(f);
                enter_interrupt(&mut cx, instance, &name, data.visibility);
            }
            MonoItem::Static(def_id) => cx.define_static(def_id, linkage),
            MonoItem::GlobalAsm(item) if cx.machine().is_some() => codegen_global_asm(&mut cx, item),
            MonoItem::GlobalAsm(_) => cx.unsupported("global assembly", "the crate"),
        }
    }
    shims::add_entry_wrapper(&mut cx);
    let called = std::mem::take(&mut cx.fixed).into_iter().filter(|(_, fixed)| *fixed).map(|(s, _)| s);
    let defined = ryvex_codegen::weak::defined(&cx.module);
    cx.module.fixed = called.filter(|s| !defined.contains(s.as_str())).collect();
    let level = opt_level(tcx);
    // A thread-local in `.tdata` is only reached from the helper that gives
    // its address, which the optimizer does not see: it is kept as an
    // exported object is, with what it points to.
    let mut kept = vec![];
    for d in cx.module.data.iter_mut().filter(|d| d.linkage == Linkage::Local && cx.tls_symbols.contains(&d.name)) {
        d.linkage = Linkage::Export;
        kept.push(d.name.clone());
    }
    // The work of earlier builds on the same functions, when the policy of
    // `RYVEX_CACHE` keeps it (see `cache`).
    let label = crate::cache::crate_label(tcx);
    let names = cx.names.take().map(RefCell::into_inner).unwrap_or_default();
    let incremental = crate::cache::open(tcx, &label, &cx.module, level, names);
    // What the optimizer is told of the target: its addresses, its way of
    // choosing between values, its vectors where rustc wants loops of them.
    let mut layout = cx.arch.data_layout();
    let wanted = level == ryvex_opt::Level::O2;
    if options.no_vectorize_loops || !wanted {
        layout = layout.with_vectors(ryvex_ir::Vectors::None);
    }
    ryvex_codegen::cpu::floats_with_sse(&mut cx.module);
    incremental.run(|| ryvex_opt::optimize_for(&mut cx.module, level, layout));
    for d in cx.module.data.iter_mut().filter(|d| kept.contains(&d.name)) {
        d.linkage = Linkage::Local;
    }
    dump(&cx.module);

    let name = codegen_units
        .first()
        .map(|c| c.name().to_string())
        .unwrap_or_else(|| format!("{}.ryvex", tcx.crate_name(rustc_span::def_id::LOCAL_CRATE)));
    let raw = std::mem::take(&mut cx.raw_functions);
    let object = write_module(tcx, &cx.module, raw, &cx.tls_symbols, &cx.assembly, &name, Some(&incremental));
    incremental.finish();
    let modules = vec![compiled(name, ModuleKind::Regular, object)];

    let allocator_module = allocator_kind_for_codegen(tcx).map(|kind| {
        let module = shims::allocator_module(tcx, kind);
        dump(&module);
        let name = format!("{}.allocator", tcx.crate_name(rustc_span::def_id::LOCAL_CRATE));
        let object = write_module(tcx, &module, vec![], &Default::default(), "", &name, None);
        compiled(name, ModuleKind::Allocator, object)
    });
    let modules = CompiledModules { modules, allocator_module };
    // `--emit=obj`: the object under the name asked for.
    rustc_codegen_ssa::back::write::produce_final_output_artifacts(tcx.sess, &modules, tcx.output_filenames(()));
    modules
}

/// A function that the processor calls (`extern "x86-interrupt"`, `extern
/// "riscv-interrupt-m"`, `extern "riscv-interrupt-s"`): its entry.
fn enter_interrupt<'tcx>(cx: &mut ModuleCx<'tcx>, instance: Instance<'tcx>, name: &str, visibility: Visibility) {
    use ryvex_asm::interrupt::Kind;
    let abi = cx.fn_abi_of_instance(instance, ty::List::empty());
    let kind = match abi.conv {
        CanonAbi::Interrupt(InterruptKind::X86) => Kind::X86 { code: abi.args.len() == 2 },
        CanonAbi::Interrupt(InterruptKind::RiscvMachine) => Kind::Machine,
        CanonAbi::Interrupt(InterruptKind::RiscvSupervisor) => Kind::Supervisor,
        _ => return,
    };
    let visibility = match visibility {
        Visibility::Default => None,
        Visibility::Hidden => Some("hidden"),
        Visibility::Protected => Some("protected"),
    };
    let entry = match cx.machine() {
        Some(machine) => ryvex_asm::interrupt::enter(machine, &mut cx.module, name, visibility, kind),
        None => Err("a function that the processor calls is not supported on this target".into()),
    };
    match entry {
        Ok(text) => cx.assembly.push_str(&text),
        Err(why) => {
            cx.tcx.dcx().span_err(cx.tcx.def_span(instance.def_id()), format!("RYVEX: {why}"));
        }
    }
}

/// The linkage of an item (`#[linkage = "weak"]`, or the one the compiler
/// chose): the definitions another crate or a C file may replace are weak,
/// those of which every object has the same copy are not concluded from less
/// than the others.
fn linkage_of(linkage: RustLinkage) -> Linkage {
    match linkage {
        RustLinkage::Internal | RustLinkage::AvailableExternally => Linkage::Local,
        RustLinkage::LinkOnceODR => Linkage::Once,
        RustLinkage::LinkOnceAny | RustLinkage::WeakAny | RustLinkage::WeakODR => Linkage::Weak,
        RustLinkage::External | RustLinkage::ExternalWeak => Linkage::Export,
    }
}

/// How much of an item the other objects see.
fn seen(linkage: Linkage) -> u8 {
    match linkage {
        Linkage::Local => 0,
        Linkage::Once => 1,
        Linkage::Weak => 2,
        Linkage::Export => 3,
    }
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

/// Compiles a module with the RYVEX backend of the target and writes its
/// object file; with `incremental`, the backend takes the code of the
/// functions the store holds, and keeps the code of the others. `assembly`
/// is that of the crate out of its functions.
fn write_module(
    tcx: TyCtxt<'_>,
    module: &Module,
    raw: Vec<ryvex_codegen::CompiledFunction>,
    tls_symbols: &std::collections::HashSet<String>,
    assembly: &str,
    name: &str,
    incremental: Option<&Incremental<'_>>,
) -> PathBuf {
    let arch = target_arch(tcx);
    let backend: &dyn Backend = match arch {
        Arch::X86_64 => &ryvex_x64::X64,
        Arch::Aarch64 => &ryvex_a64::A64,
        Arch::Riscv64 => &ryvex_rv64::Rv64,
        Arch::Loongarch64 => &ryvex_la64::La64,
        _ => &ryvex_ppc64::Ppc64,
    };
    // The loops aligned and the cold blocks last unless at -C opt-level=0;
    // `RYVEX_ALIGN` (`none`, or `loops`, `branches` and `cold` separated by
    // commas, `branches` keeping the jumps off the boundaries of 32 bytes)
    // chooses otherwise.
    // The layout is part of the key of the store.
    let level = match opt_level(tcx) {
        ryvex_opt::Level::O0 => 0,
        ryvex_opt::Level::O1 => 1,
        ryvex_opt::Level::O2 => 2,
    };
    let layout = match ryvex_codegen::layout::for_build(level) {
        Ok(l) => l,
        Err(e) => tcx.dcx().fatal(format!("RYVEX: {e}")),
    };
    let compiled = ryvex_codegen::layout::with(layout, || match incremental {
        Some(incremental) => incremental.run(|| backend.compile(module)),
        None => backend.compile(module),
    });
    let mut obj: Object = match compiled {
        Ok(o) => o,
        Err(e) => tcx.dcx().fatal(format!("RYVEX: {} code generation failed: {e}", arch.name())),
    };
    obj.functions.extend(raw);
    // x86-64 objects are written without thread-locals, then patched; the
    // others have theirs in `.tdata` (see `tls`).
    let written = if arch == Arch::X86_64 {
        ryvex_codegen::elf::write_object(&obj)
    } else {
        ryvex_codegen::elf::write_object_with(&obj, tls_symbols)
    };
    let mut bytes = match written {
        Ok(b) => b,
        Err(e) => tcx.dcx().fatal(format!("RYVEX: writing the object failed: {e}")),
    };
    if arch == Arch::X86_64
        && !tls_symbols.is_empty()
        && let Err(e) = crate::tls::patch_object(&mut bytes, tls_symbols)
    {
        tcx.dcx().fatal(format!("RYVEX: patching thread-local relocations failed: {e}"));
    }
    let bytes = match crate::asm::joined(ryvex_asm::Machine::of(arch), assembly, bytes) {
        Ok(b) => b,
        Err(e) => tcx.dcx().fatal(format!("RYVEX: the assembly out of the functions: {e}")),
    };
    let path = tcx.output_filenames(()).temp_path_for_cgu(OutputType::Object, name);
    if let Err(e) = std::fs::write(&path, bytes) {
        tcx.dcx().fatal(format!("RYVEX: cannot write {}: {e}", path.display()));
    }
    path
}
