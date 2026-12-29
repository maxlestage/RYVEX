//! Thread-local statics: variables of ELF, in `.tdata` or `.tbss`, as those
//! of `ryvex cc` and of rustc's other backends ([`ryvex_codegen::tls`]).
//!
//! The crate reaches one, its own or that of another crate, by a call of
//! `__ryvex_tls.SYMBOL`, a function that the backend of the architecture adds
//! to the object, in the model that the kind of the code asks for: local-exec
//! and initial-exec in a program, the dynamic models in what may end in a
//! shared library, which the linker relaxes when it does not.
//!
//! `-Z tls-model` asks for another, as `-ftls-model=` does.

use rustc_hir::def_id::DefId;
use rustc_middle::ty::Instance;
use rustc_target::spec::TlsModel;
use ryvex_codegen::tls;
use ryvex_ir::{Linkage, Type, Value};

use crate::context::ModuleCx;
use crate::function::FnCx;

/// The model of `-Z tls-model`, if it asks for one: general-dynamic is the
/// least any variable has.
pub fn asked(model: TlsModel) -> Option<tls::Model> {
    match model {
        TlsModel::GeneralDynamic | TlsModel::Emulated => None,
        TlsModel::LocalDynamic => Some(tls::Model::LocalDynamic),
        TlsModel::InitialExec => Some(tls::Model::InitialExec),
        TlsModel::LocalExec => Some(tls::Model::LocalExec),
    }
}

impl ModuleCx<'_> {
    /// Defines a thread-local static of this crate.
    pub fn define_thread_local(&mut self, def_id: DefId, symbol: String, linkage: Linkage) {
        let Ok(alloc) = self.tcx.eval_static_initializer(def_id) else {
            self.unsupported("a static whose value does not evaluate", &symbol);
            return;
        };
        let data = self.alloc_to_data(symbol, alloc, linkage, true);
        match tls::define(data) {
            Ok(data) => self.module.data.push(data),
            Err(why) => {
                self.tcx.dcx().span_err(self.tcx.def_span(def_id), format!("RYVEX: {why}"));
            }
        }
    }
}

impl FnCx<'_, '_> {
    /// The address of a thread-local static in the running thread.
    pub fn thread_local_address(&mut self, def_id: DefId) -> Value {
        let symbol = self.cx.symbol(Instance::mono(self.tcx, def_id));
        self.call(&tls::address_function(&symbol), vec![], Some(Type::Ptr))
    }
}
