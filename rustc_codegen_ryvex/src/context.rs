//! The module being built: the RYVEX module, the layouts of types, the
//! symbols of instances, and the data objects made from constant allocations.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use rustc_abi::{HasDataLayout, TargetDataLayout};
use rustc_attr_ir::Linkage as RustLinkage;
use rustc_middle::mir::interpret::{AllocId, ConstAllocation, GlobalAlloc};
use rustc_middle::ty::layout::{
    FnAbiError, FnAbiOfHelpers, FnAbiRequest, HasTyCtxt, HasTypingEnv, LayoutError, LayoutOfHelpers, TyAndLayout,
};
use rustc_middle::ty::{self, Instance, Ty, TyCtxt, TypingEnv};
use rustc_span::Span;
use rustc_target::callconv::FnAbi;
use ryvex_codegen::{Arch, CompiledFunction};
use ryvex_ir::sha256::{Sha256, to_hex};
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
    /// The functions called by name, and whether no call has variable
    /// arguments ([`Module::fixed`]).
    pub fixed: std::collections::BTreeMap<String, bool>,
    /// Machine-code helpers written directly (see `atomics`), added to the
    /// object after compilation.
    pub raw_functions: Vec<CompiledFunction>,
    /// The symbol of each allocation already turned into data (or found to
    /// be a function or a static).
    alloc_symbols: HashMap<AllocId, String>,
    /// Symbols defined in the module, to keep each definition unique.
    pub defined: HashSet<String>,
    /// The local data objects named by what they hold, made already: a
    /// read-only one asked for again is the same object.
    pub content_data: HashSet<String>,
    /// How many writable objects of each content were made: each has its
    /// own name, and its own memory.
    writable_data: HashMap<String, u32>,
    /// Whether panics unwind in the crate being compiled (see
    /// [`crate::unwind`]).
    pub unwinds: bool,
    /// The assembly of the crate out of its functions (see `asm`).
    pub assembly: String,
    /// Constructs reported as unsupported, each once.
    reported: BTreeSet<String>,
    /// With `RYVEX_EXPLAIN`, the instance of each symbol named, as rustc
    /// writes it, for what the cache says of the functions (see `cache`).
    pub names: Option<RefCell<HashMap<String, String>>>,
    /// The debugging information, when it is asked for (see
    /// [`crate::debug`]).
    pub debug: Option<crate::debug::Debug<'tcx>>,
}

impl<'tcx> ModuleCx<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>) -> ModuleCx<'tcx> {
        ModuleCx {
            tcx,
            arch: target_arch(tcx),
            module: Module::default(),
            fixed: Default::default(),
            raw_functions: vec![],
            alloc_symbols: HashMap::new(),
            defined: HashSet::new(),
            content_data: HashSet::new(),
            writable_data: HashMap::new(),
            unwinds: tcx.sess.panic_strategy().unwinds() && crate::unwind::arch_unwinds(&tcx.sess.target.arch),
            assembly: String::new(),
            reported: BTreeSet::new(),
            names: crate::cache::explains().then(Default::default),
            debug: None,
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
        let name = self.tcx.symbol_name(instance).name.to_string();
        if let Some(names) = &self.names {
            names
                .borrow_mut()
                .entry(name.clone())
                .or_insert_with(|| rustc_middle::ty::print::with_no_trimmed_paths!(instance.to_string()));
        }
        name
    }

    /// Reports, once per kind, a construct RYVEX does not compile; the code
    /// generated in its place stops the program if it is reached.
    pub fn unsupported(&mut self, what: &str, in_fn: &str) {
        if self.reported.insert(what.to_string()) {
            self.tcx.dcx().warn(format!("RYVEX: unsupported {what} (first seen in `{in_fn}`); it traps if reached"));
        }
    }

    /// What a static of an `extern` block with `#[linkage = "..."]` is: an
    /// object of this crate that holds the address of the symbol, 0 when
    /// nothing defines one that is `extern_weak`.
    fn imported_address(&mut self, symbol: String, may_be_absent: bool) -> String {
        let name = format!("_ryvex_extern_with_linkage.{symbol}");
        if self.content_data.insert(name.clone()) {
            if may_be_absent {
                self.module.weak_refs.push(symbol.clone());
            }
            self.module.data.push(Data {
                name: name.clone(),
                linkage: Linkage::Local,
                // As any object that holds an address (see `alloc_to_data`).
                writable: true,
                align: 8,
                bytes: vec![0; 8],
                zeros: 0,
                section: None,
                relocs: vec![Reloc { offset: 0, symbol, addend: 0, form: ryvex_ir::RelocForm::Abs64 }],
            });
        }
        name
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
                let mut s = self.symbol(Instance::mono(tcx, def_id));
                if let Some(linkage) = tcx.codegen_fn_attrs(def_id).import_linkage {
                    s = self.imported_address(s, linkage == RustLinkage::ExternalWeak);
                }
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
                let writable = alloc.inner().mutability.is_mut();
                let digest = self.alloc_digest(id, &mut vec![]);
                let name = self.content_name("const", &digest, writable);
                // Named before its contents, which may point back to it.
                self.alloc_symbols.insert(id, name.clone());
                if self.content_data.insert(name.clone()) {
                    let data = self.alloc_to_data(name.clone(), alloc, Linkage::Local, writable);
                    self.module.data.push(data);
                }
                name
            }
            GlobalAlloc::TypeId { ty } => {
                // Type ids are plain integers in compiled code; their
                // "pointers" never reach memory.
                let name = format!("__ryvex_typeid.{:032x}", tcx.type_id_hash(ty).as_u128());
                if self.content_data.insert(name.clone()) {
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
                }
                self.alloc_symbols.insert(id, name.clone());
                name
            }
        }
    }

    /// The name of a local data object, from the digest of what it holds:
    /// the same contents get the same name from one build to the next,
    /// whatever else the crate holds, so that an edit elsewhere changes
    /// neither the code that reads the object nor the keys of that code in
    /// the cache of the machine code (see `driver`). A read-only object is
    /// shared by whatever asks for the same bytes; a writable one gets a
    /// name of its own, numbered among those of the same contents.
    pub fn content_name(&mut self, what: &str, digest: &str, writable: bool) -> String {
        let name = format!("__ryvex_{what}.{}", &digest[..24]);
        if !writable {
            return name;
        }
        let n = self.writable_data.entry(name.clone()).or_insert(0);
        *n += 1;
        format!("{name}.{n}")
    }

    /// The digest of a constant allocation: its bytes, its alignment,
    /// whether it is writable, and for each pointer it holds, where it
    /// points (a function or a static by its symbol, other memory by its own
    /// digest; `open` holds the allocations whose digest is being made, for
    /// those that point back to themselves). It does not depend on what was
    /// named before, so not on the order the functions are lowered in.
    fn alloc_digest(&self, id: AllocId, open: &mut Vec<AllocId>) -> String {
        let tcx = self.tcx;
        let GlobalAlloc::Memory(alloc) = tcx.global_alloc(id) else { unreachable!("the digest of memory") };
        let inner = alloc.inner();
        let mut h = Sha256::new();
        let part = |h: &mut Sha256, bytes: &[u8]| {
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        part(&mut h, b"ryvex-rustc-alloc");
        part(&mut h, &inner.align.bytes().to_le_bytes());
        part(&mut h, &[inner.mutability.is_mut() as u8]);
        part(&mut h, inner.inspect_with_uninit_and_ptr_outside_interpreter(0..inner.len()));
        open.push(id);
        for (off, prov) in inner.provenance().ptrs().iter() {
            let target = prov.alloc_id();
            let to = match tcx.global_alloc(target) {
                GlobalAlloc::Function { instance } => format!("F{}", self.symbol(instance)),
                GlobalAlloc::Static(def_id) => format!("S{}", self.symbol(Instance::mono(tcx, def_id))),
                GlobalAlloc::VTable(ty, dyn_ty) => {
                    let principal = dyn_ty.principal().map(|p| tcx.instantiate_bound_regions_with_erased(p));
                    self.target_digest(tcx.vtable_allocation((ty, principal)), open)
                }
                GlobalAlloc::Memory(_) => self.target_digest(target, open),
                // The bytes hold the integer.
                GlobalAlloc::TypeId { .. } => "T".into(),
            };
            part(&mut h, &off.bytes().to_le_bytes());
            part(&mut h, to.as_bytes());
        }
        open.pop();
        to_hex(&h.finish())
    }

    /// What [`ModuleCx::alloc_digest`] says of memory a pointer points to.
    fn target_digest(&self, target: AllocId, open: &mut Vec<AllocId>) -> String {
        match open.iter().position(|&a| a == target) {
            Some(back) => format!("B{back}"),
            None => format!("M{}", self.alloc_digest(target, open)),
        }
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
            // The dynamic loader writes the addresses of code that goes
            // anywhere, in a section that is read-only after that. Code of
            // a fixed address may be linked so all the same: its objects
            // with addresses are writable, not to need relocations of text.
            writable: writable || !relocs.is_empty() && !ryvex_codegen::pic::current().model.is_relocatable(),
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
