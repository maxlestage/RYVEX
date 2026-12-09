//! The module being built: the RYVEX module, the layouts of types, the
//! symbols of instances, and the data objects made from constant allocations.

use std::collections::{BTreeSet, HashMap, HashSet};

use rustc_abi::{HasDataLayout, TargetDataLayout};
use rustc_middle::mir::interpret::{AllocId, ConstAllocation, GlobalAlloc};
use rustc_middle::ty::layout::{
    FnAbiError, FnAbiOfHelpers, FnAbiRequest, HasTyCtxt, HasTypingEnv, LayoutError, LayoutOfHelpers, TyAndLayout,
};
use rustc_middle::ty::{self, Instance, Ty, TyCtxt, TypingEnv};
use rustc_span::Span;
use rustc_target::callconv::FnAbi;
use ryvex_codegen::{Arch, CompiledFunction};
use ryvex_ir::{Data, Linkage, Module, Reloc};

/// The RYVEX architecture of the target of the session; a fatal error for
/// the targets RYVEX has no backend for.
pub fn target_arch(tcx: TyCtxt<'_>) -> Arch {
    match tcx.sess.target.arch {
        rustc_target::spec::Arch::X86_64 => Arch::X86_64,
        rustc_target::spec::Arch::AArch64 => Arch::Aarch64,
        rustc_target::spec::Arch::RiscV64 => Arch::Riscv64,
        rustc_target::spec::Arch::LoongArch64 => Arch::Loongarch64,
        rustc_target::spec::Arch::PowerPC64 if tcx.sess.target.endian == rustc_abi::Endian::Little => Arch::Ppc64le,
        _ => tcx.dcx().fatal("RYVEX: only x86_64, aarch64, riscv64, loongarch64 and powerpc64le targets are supported"),
    }
}

/// Everything shared by the functions of one RYVEX module.
pub struct ModuleCx<'tcx> {
    pub tcx: TyCtxt<'tcx>,
    /// The architecture code is generated for.
    pub arch: Arch,
    pub module: Module,
    /// Machine-code helpers written directly (see `atomics`), added to the
    /// object after compilation.
    pub raw_functions: Vec<CompiledFunction>,
    /// The symbol of each allocation already turned into data (or found to
    /// be a function or a static).
    alloc_symbols: HashMap<AllocId, String>,
    /// Symbols defined in the module, to keep each definition unique.
    pub defined: HashSet<String>,
    /// Counter for the names of local data objects.
    next_data: u32,
    /// Thread-local symbols the object writer must know (see `tls`): on
    /// x86-64 those of other crates the module uses, on the other targets
    /// every one it defines or uses.
    pub tls_symbols: HashSet<String>,
    /// Whether panics unwind in the crate being compiled (see
    /// [`crate::unwind`]).
    pub unwinds: bool,
    /// Constructs reported as unsupported, each once.
    reported: BTreeSet<String>,
}

impl<'tcx> ModuleCx<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>) -> ModuleCx<'tcx> {
        ModuleCx {
            tcx,
            arch: target_arch(tcx),
            module: Module::default(),
            raw_functions: vec![],
            alloc_symbols: HashMap::new(),
            defined: HashSet::new(),
            next_data: 0,
            tls_symbols: HashSet::new(),
            unwinds: tcx.sess.panic_strategy().unwinds() && crate::unwind::arch_unwinds(&tcx.sess.target.arch),
            reported: BTreeSet::new(),
        }
    }

    pub fn typing_env(&self) -> TypingEnv<'tcx> {
        TypingEnv::fully_monomorphized()
    }

    /// The layout of a monomorphic type.
    pub fn layout(&self, ty: Ty<'tcx>) -> TyAndLayout<'tcx> {
        match self.tcx.layout_of(self.typing_env().as_query_input(ty)) {
            Ok(l) => l,
            Err(e) => self.tcx.dcx().fatal(format!("RYVEX: no layout for `{ty}`: {e}")),
        }
    }

    /// How calls to an instance pass their values.
    pub fn fn_abi_of_instance(
        &self,
        instance: Instance<'tcx>,
        extra_args: &'tcx ty::List<Ty<'tcx>>,
    ) -> &'tcx FnAbi<'tcx, Ty<'tcx>> {
        match self.tcx.fn_abi_of_instance(self.typing_env().as_query_input((instance, extra_args))) {
            Ok(abi) => abi,
            Err(e) => self.tcx.dcx().fatal(format!("RYVEX: no ABI for `{instance}`: {e:?}")),
        }
    }

    /// How calls through a function pointer of this signature pass their values.
    pub fn fn_abi_of_fn_ptr(
        &self,
        sig: ty::PolyFnSig<'tcx>,
        extra_args: &'tcx ty::List<Ty<'tcx>>,
    ) -> &'tcx FnAbi<'tcx, Ty<'tcx>> {
        match self.tcx.fn_abi_of_fn_ptr(self.typing_env().as_query_input((sig, extra_args))) {
            Ok(abi) => abi,
            Err(e) => self.tcx.dcx().fatal(format!("RYVEX: no ABI for `{sig}`: {e:?}")),
        }
    }

    /// The linker name of an instance.
    pub fn symbol(&self, instance: Instance<'tcx>) -> String {
        self.tcx.symbol_name(instance).name.to_string()
    }

    /// Reports, once per kind, a construct RYVEX does not compile; the code
    /// generated in its place stops the program if it is reached.
    pub fn unsupported(&mut self, what: &str, in_fn: &str) {
        if self.reported.insert(what.to_string()) {
            self.tcx.dcx().warn(format!("RYVEX: unsupported {what} (first seen in `{in_fn}`); it traps if reached"));
        }
    }

    /// The symbol of the memory behind an allocation: a function, a static,
    /// or a data object made here from a constant allocation.
    pub fn alloc_symbol(&mut self, id: AllocId) -> String {
        if let Some(s) = self.alloc_symbols.get(&id) {
            return s.clone();
        }
        let tcx = self.tcx;
        match tcx.global_alloc(id) {
            GlobalAlloc::Function { instance } => {
                let s = self.symbol(instance);
                self.alloc_symbols.insert(id, s.clone());
                s
            }
            GlobalAlloc::Static(def_id) => {
                let s = self.symbol(Instance::mono(tcx, def_id));
                self.alloc_symbols.insert(id, s.clone());
                s
            }
            GlobalAlloc::VTable(ty, dyn_ty) => {
                let principal = dyn_ty.principal().map(|p| tcx.instantiate_bound_regions_with_erased(p));
                let vtable = tcx.vtable_allocation((ty, principal));
                let s = self.alloc_symbol(vtable);
                self.alloc_symbols.insert(id, s.clone());
                s
            }
            GlobalAlloc::Memory(alloc) => {
                let name = self.fresh_data_name("const");
                // Named before its contents, which may point back to it.
                self.alloc_symbols.insert(id, name.clone());
                let writable = alloc.inner().mutability.is_mut();
                let data = self.alloc_to_data(name.clone(), alloc, Linkage::Local, writable);
                self.module.data.push(data);
                name
            }
            GlobalAlloc::TypeId { .. } => {
                // Type ids are plain integers in compiled code; their
                // "pointers" never reach memory.
                let name = self.fresh_data_name("typeid");
                self.module.data.push(Data {
                    name: name.clone(),
                    linkage: Linkage::Local,
                    writable: false,
                    align: 1,
                    bytes: vec![0],
                    zeros: 0,
                    section: None,
                    relocs: vec![],
                });
                self.alloc_symbols.insert(id, name.clone());
                name
            }
        }
    }

    /// A new name for a local data object.
    pub fn fresh_data_name(&mut self, what: &str) -> String {
        self.next_data += 1;
        format!("__ryvex_{what}.{}", self.next_data)
    }

    /// Whether an allocation is a type id, whose pointers are only integers.
    pub fn is_type_id(&self, id: AllocId) -> bool {
        matches!(self.tcx.global_alloc(id), GlobalAlloc::TypeId { .. })
    }

    /// A data object with the bytes of an allocation; each pointer in it
    /// becomes a relocation to the symbol it points to.
    pub fn alloc_to_data(
        &mut self,
        name: String,
        alloc: ConstAllocation<'tcx>,
        linkage: Linkage,
        writable: bool,
    ) -> Data {
        let inner = alloc.inner();
        let mut bytes = inner.inspect_with_uninit_and_ptr_outside_interpreter(0..inner.len()).to_vec();
        let ptrs: Vec<(u64, AllocId)> =
            inner.provenance().ptrs().iter().map(|(off, prov)| (off.bytes(), prov.alloc_id())).collect();
        let mut relocs = vec![];
        for (off, target) in ptrs {
            let at = off as usize;
            let addend = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
            if self.is_type_id(target) {
                // The bytes already hold the integer.
                continue;
            }
            bytes[at..at + 8].fill(0);
            let symbol = self.alloc_symbol(target);
            relocs.push(Reloc { offset: off as u32, symbol, addend: addend as i64, form: ryvex_ir::RelocForm::Abs64 });
        }
        Data {
            name,
            linkage,
            // Addresses in data need the dynamic loader to write them in a
            // position-independent executable: keep such objects writable
            // rather than ask for text relocations.
            writable: writable || !relocs.is_empty(),
            align: inner.align.bytes() as u32,
            bytes,
            zeros: 0,
            section: None,
            relocs,
        }
    }
}

impl HasDataLayout for ModuleCx<'_> {
    fn data_layout(&self) -> &TargetDataLayout {
        &self.tcx.data_layout
    }
}

impl<'tcx> HasTyCtxt<'tcx> for ModuleCx<'tcx> {
    fn tcx(&self) -> TyCtxt<'tcx> {
        self.tcx
    }
}

impl<'tcx> HasTypingEnv<'tcx> for ModuleCx<'tcx> {
    fn typing_env(&self) -> TypingEnv<'tcx> {
        TypingEnv::fully_monomorphized()
    }
}

impl<'tcx> LayoutOfHelpers<'tcx> for ModuleCx<'tcx> {
    fn handle_layout_err(&self, err: LayoutError<'tcx>, _span: Span, ty: Ty<'tcx>) -> ! {
        self.tcx.dcx().fatal(format!("RYVEX: no layout for `{ty}`: {err}"))
    }
}

impl<'tcx> FnAbiOfHelpers<'tcx> for ModuleCx<'tcx> {
    fn handle_fn_abi_err(&self, err: FnAbiError<'tcx>, _span: Span, req: FnAbiRequest<'tcx>) -> ! {
        self.tcx.dcx().fatal(format!("RYVEX: no ABI for {req:?}: {err:?}"))
    }
}
