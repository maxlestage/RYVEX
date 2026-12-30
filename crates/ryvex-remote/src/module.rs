//! A module of the IR of RYVEX that a worker optimizes and compiles, for the
//! backend of rustc: Cargo runs one rustc for each crate, and the module of a
//! crate is its unit.
//!
//! The worker answers with the module once optimized and with the machine
//! code of each of its functions, under the keys of the incremental builds
//! ([`ryvex_codegen::reuse`]). The build gives both to its own backend,
//! which finds each function compiled ([`Code`]) and makes the object as
//! always, with what only rustc knows of it. A key says all that the code of
//! a function is made from: code that is not that of the module is not used.
//!
//! The backend of rustc and the worker are two executables: they know that
//! they compile the same way by the digest of their sources
//! ([`crate::frame::fingerprint_of_sources`]).

use crate::frame::{self, Compiled, Kind, Origin};
use crate::settings::Settings;
use crate::units::Workers;
use ryvex_codegen::Target;
use ryvex_ir::binary::{self, Reader, Writer};
use ryvex_ir::reuse::{self, Cache, Stage};
use ryvex_ir::{DataLayout, Module, Vectors};
use std::cell::Cell;
use std::collections::HashMap;

/// A module for a worker.
#[derive(Clone, Debug, PartialEq)]
pub struct ModuleUnit {
    pub origin: Origin,
    pub settings: Settings,
    /// Whether the optimizer may make vectors of the loops.
    pub vectors: bool,
    /// Whether the build tells a debugger of the code: the worker makes the
    /// map of each function with it ([`ryvex_codegen::srcmap`]).
    pub mapped: bool,
    /// The module, in the binary form.
    pub module: Vec<u8>,
}

fn damaged() -> String {
    "a damaged request".into()
}

impl ModuleUnit {
    /// The unit of a module, with the settings of this thread.
    pub fn new(module: &Module, target: Target, level: u8, vectors: bool, mapped: bool) -> ModuleUnit {
        let name = target.name();
        ModuleUnit {
            origin: Origin { fingerprint: frame::fingerprint_of_sources(&name, level), target: name, level },
            settings: Settings::current(),
            vectors,
            mapped,
            module: binary::module(module),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        w.raw(self.settings.bytes());
        w.bool(self.vectors);
        w.bool(self.mapped);
        w.raw(&self.module);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<ModuleUnit, String> {
        let r = &mut Reader::new(bytes);
        let bad = |_| damaged();
        let unit = ModuleUnit {
            origin: Origin::read(r)?,
            settings: Settings::of_bytes(r.raw().map_err(bad)?.to_vec()),
            vectors: r.bool().map_err(bad)?,
            mapped: r.bool().map_err(bad)?,
            module: r.raw().map_err(bad)?.to_vec(),
        };
        if r.at_end() { Ok(unit) } else { Err(damaged()) }
    }

    /// The key of what is made of it.
    pub fn key(&self) -> String {
        let made_for = [self.origin.level, self.vectors as u8, self.mapped as u8];
        reuse::key(&[
            &b"module of the IR"[..],
            self.origin.target.as_bytes(),
            self.settings.bytes(),
            &made_for,
            &self.module,
        ])
    }

    /// What the optimizer is told of the target.
    pub fn layout(&self, target: Target) -> DataLayout {
        let layout = target.arch.data_layout();
        if self.vectors { layout } else { layout.with_vectors(Vectors::None) }
    }
}

/// What a worker makes of a module: the module optimized, and the code of
/// its functions.
pub fn made(module: &Module, code: &[Compiled]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&binary::module(module));
    frame::write_compiled(&mut w, code);
    w.bytes
}

/// The code of the functions of a module that a worker compiled: for
/// [`ryvex_ir::reuse::with`], around the backend.
pub struct Code {
    code: HashMap<String, Vec<u8>>,
    missed: Cell<usize>,
}

impl Code {
    /// How many functions were not found: the build compiled them itself.
    pub fn missed(&self) -> usize {
        self.missed.get()
    }
}

impl Cache for Code {
    fn get(&self, stage: Stage, _: &str, key: &str) -> Option<Vec<u8>> {
        (stage == Stage::Code).then(|| self.code.get(key).cloned()).flatten()
    }

    fn put(&self, stage: Stage, _: &str, _: &str, _: &[u8]) {
        if stage == Stage::Code {
            self.missed.set(self.missed.get() + 1);
        }
    }

    fn keeps(&self, stage: Stage) -> bool {
        stage == Stage::Code
    }
}

/// Has a worker optimize and compile a module, with the settings of this
/// thread: the module optimized, and its code. `None`: the build is to do it
/// itself. `name` is the crate, for what the build says.
pub fn compile(
    workers: &Workers,
    module: &Module,
    target: Target,
    level: u8,
    vectors: bool,
    mapped: bool,
    name: &str,
) -> Option<(Module, Code)> {
    let unit = ModuleUnit::new(module, target, level, vectors, mapped);
    let made = workers.through(&unit.origin, &unit.key(), Kind::UnitModule, || unit.to_bytes(), name)?;
    let r = &mut Reader::new(&made.object);
    let optimized = binary::read_module(r.raw().ok()?).ok()?;
    ryvex_ir::verify::module(&optimized).ok()?;
    let code = frame::read_compiled(r).ok()?;
    let code = code.into_iter().map(|c| (c.key, c.code)).collect();
    Some((optimized, Code { code, missed: Cell::new(0) }))
}
