//! Hot reload: a module runs in the JIT, and a new version of it replaces
//! the functions that changed while the program keeps running, its globals
//! and its heap untouched.
//!
//! Every function of the module is reached through a slot: a stub in the
//! code (8 bytes on x86-64, `jmp [rip + disp32]`; 16 on AArch64, `adrp x16`,
//! `ldr x16`, `br x16`), and the address it jumps to, in a table of the
//! data. Calls, `addr @f` and the data that points to a function all name
//! the stub, never the code. A reload compiles the functions whose
//! fingerprint changed (the Build Predictor,
//! [`ryvex_ir::fingerprint::compare`], at the level that reads read-only data
//! as constants and inlines nothing), maps their code in fresh pages (on
//! AArch64, made visible to the fetching of instructions of every core),
//! then writes the new addresses in the table, each with one atomic store: a
//! function changes at its next call, and a frame already running keeps the
//! code it started with. Old code stays mapped as long as the [`HotJit`]
//! lives, so no return address ever points to freed memory.
//!
//! The optimizer works on each function alone (nothing is inlined), so that
//! the code of a function is only ever its own: a change reaches the
//! functions it is made in, and the callers only when the signature changes.
//!
//! Data keeps its address. A writable object whose initial value changed
//! keeps its running value (or takes the new one in place, when asked); one
//! whose layout changed (size, alignment, section, writability) is refused,
//! or given new memory and its new initial value when asked, the functions
//! that name it compiled again. A read-only object that changed gets new
//! memory, and so does one that points to an object that moved; the
//! functions that name them are compiled again. A new object gets new
//! memory.
//!
//! A function whose signature changes gets a new slot: the callers are
//! compiled again (their fingerprints changed) and call the new slot, while
//! a frame of an old caller still running keeps calling the old version,
//! with the arguments it expects. That is refused when the address of the
//! function is taken: a pointer to it kept in memory would call the old
//! version with the new arguments.
//!
//! All the code and data live in one reservation of less than 2 GiB, so
//! that every relative address fits in 32 bits (x86-64) or in the 4 GiB of
//! `adrp` (AArch64); pages are made usable as the reloads need them. An
//! AArch64 `bl` reaches 128 MiB only: the code of a reload calls a function
//! of an earlier chunk through a veneer, a stub of its own chunk that jumps
//! through the same entry of the table. x86-64 and AArch64 Linux hosts.

use crate::isa::Isa;
use crate::{Error, MAP_ANONYMOUS, MAP_PRIVATE, PAGE, PROT_EXEC, PROT_READ, PROT_WRITE, mmap, mprotect, munmap};
use ryvex_codegen::{CodeReloc, elf};
use ryvex_ir::fingerprint::{self, Prints, Settings};
use ryvex_ir::{Data, Function, Inst, Module, Type};
use ryvex_opt::Level;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROT_NONE: i32 = 0;
const MAP_NORESERVE: i32 = 0x4000;
/// The span of the reservation: every distance within it fits in 32 bits.
const MAX_SPAN: usize = (1 << 31) - PAGE;
/// What the reservation holds beyond the first load, for the reloads.
const ROOM: usize = 256 << 20;

unsafe extern "C" {
    fn dlsym(handle: *mut u8, name: *const std::ffi::c_char) -> *mut u8;
}

/// What the ABI of a function is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sig {
    params: Vec<Type>,
    ret: Option<Type>,
    extra_rets: Vec<Type>,
    sret: bool,
    /// The pairs of parameters, and the results, whole in a vector
    /// register.
    quads: Vec<u32>,
    quad_ret: bool,
    conv: ryvex_ir::Conv,
}

impl Sig {
    fn of(f: &Function) -> Sig {
        Sig {
            params: f.params.clone(),
            ret: f.ret,
            extra_rets: f.extra_rets.clone(),
            sret: f.sret,
            quads: f.quads.clone(),
            quad_ret: f.quad_ret,
            conv: f.conv,
        }
    }
}

impl fmt::Display for Sig {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let params: Vec<String> = self.params.iter().map(|t| t.to_string()).collect();
        write!(f, "({})", params.join(", "))?;
        if let Some(r) = self.ret {
            write!(f, " -> {r}")?;
        }
        Ok(())
    }
}

/// The way to a function of the module: its stub and the entry of the table
/// the stub jumps through.
#[derive(Clone, Debug)]
struct Slot {
    stub: usize,
    entry: usize,
    sig: Sig,
    /// The code the entry holds.
    code: usize,
}

/// Why a reload compiles a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recompiled {
    pub name: String,
    /// In words, as the Build Predictor says them, and what the reload adds.
    pub reasons: Vec<String>,
    /// The new signature, when it changed: the function got a new slot.
    pub new_signature: Option<String>,
    /// Bytes of machine code.
    pub size: usize,
}

/// What a reload did to a data object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataChange {
    /// A new object, in new memory.
    New,
    /// New memory with the new contents; the functions that name it are
    /// compiled again. The reason in words.
    Moved(String),
    /// A writable object whose initial value changed: its running value is
    /// kept.
    ValueKept,
    /// A writable object given its new initial value in place, as asked.
    Reinitialized,
    /// No longer in the module: its memory stays for the code that still
    /// names it.
    Removed,
}

/// What a load or a reload did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// 0 for the load, then 1, 2... for each reload that succeeded.
    pub version: u32,
    /// The functions compiled, in the order of the module.
    pub compiled: Vec<Recompiled>,
    /// The functions kept as they were.
    pub unchanged: Vec<String>,
    /// The functions no longer in the module (their slot keeps the last
    /// version, for the code that still calls it).
    pub removed: Vec<String>,
    pub data: Vec<(String, DataChange)>,
}

impl Report {
    /// Whether the reload changed nothing that runs.
    pub fn is_empty(&self) -> bool {
        self.compiled.is_empty()
            && self.removed.is_empty()
            && self.data.iter().all(|(_, c)| matches!(c, DataChange::ValueKept | DataChange::Removed))
    }

    pub fn code_size(&self) -> usize {
        self.compiled.iter().map(|r| r.size).sum()
    }
}

impl fmt::Display for Report {
    /// One line of summary, then one line per function compiled and per
    /// data object changed.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let n = self.compiled.len();
        let s = if n == 1 { "" } else { "s" };
        if self.version == 0 {
            write!(
                f,
                "loaded: {n} function{s} compiled ({} bytes), {} data objects",
                self.code_size(),
                self.data.len()
            )?;
            return Ok(());
        }
        if n == 0 {
            write!(f, "reload {}: no function to compile again ({} unchanged)", self.version, self.unchanged.len())?;
        } else {
            write!(
                f,
                "reload {}: {n} function{s} compiled again ({} bytes), {} unchanged",
                self.version,
                self.code_size(),
                self.unchanged.len()
            )?;
        }
        for r in &self.compiled {
            write!(f, "\n  @{} ", r.name)?;
            if r.reasons == ["new function"] {
                write!(f, "is new")?;
            } else {
                write!(f, "changed: {}", r.reasons.join("; "))?;
            }
            if let Some(sig) = &r.new_signature {
                write!(
                    f,
                    " (new signature {sig}: a new slot; the frames already running keep calling the old version)"
                )?;
            }
        }
        for name in &self.removed {
            write!(f, "\n  @{name} removed (its last version stays for the code that still calls it)")?;
        }
        for (name, c) in &self.data {
            match c {
                DataChange::New => write!(f, "\n  @{name} is new")?,
                DataChange::Moved(why) => write!(f, "\n  @{name} in new memory: {why}")?,
                DataChange::ValueKept => {
                    write!(f, "\n  @{name}: its initial value changed; the running value is kept")?
                }
                DataChange::Reinitialized => write!(f, "\n  @{name}: given its new initial value, as asked")?,
                DataChange::Removed => write!(f, "\n  @{name} removed (its memory stays)")?,
            }
        }
        Ok(())
    }
}

/// How a reload treats the writable data whose initial value changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReloadOptions {
    /// Give the new initial value to a writable object whose initial value
    /// changed (in place), or whose layout changed (in new memory), instead
    /// of keeping its running value or refusing the reload.
    pub reinitialize: bool,
}

/// Builds a [`HotJit`].
pub struct HotBuilder {
    externals: HashMap<String, usize>,
    process_symbols: bool,
    level: Level,
}

impl Default for HotBuilder {
    fn default() -> HotBuilder {
        HotBuilder { externals: HashMap::new(), process_symbols: false, level: Level::O2 }
    }
}

impl HotBuilder {
    pub fn new() -> HotBuilder {
        HotBuilder::default()
    }

    /// Lets the module call `name`, a function of this process at `address`.
    pub fn define(mut self, name: &str, address: usize) -> HotBuilder {
        self.externals.insert(name.to_string(), address);
        self
    }

    /// Lets the module call any function the process can find by name
    /// (`dlsym`): the C library, for a program written in C. Functions
    /// only: a data object of the process is out of reach of the relative
    /// addresses of the code. A statically linked process finds nothing.
    pub fn process_symbols(mut self, yes: bool) -> HotBuilder {
        self.process_symbols = yes;
        self
    }

    /// How hard the optimizer works on each function (`O2` by default); it
    /// never inlines a function into another.
    pub fn level(mut self, level: Level) -> HotBuilder {
        self.level = level;
        self
    }

    /// Compiles and maps a module.
    pub fn load(self, module: &Module) -> Result<(HotJit, Report), Error> {
        let Some(isa) = Isa::host().filter(|_| cfg!(target_os = "linux")) else {
            return Err(Error("hot reload runs on x86-64 and AArch64 Linux hosts".into()));
        };
        let mut jit = HotJit {
            isa,
            base: std::ptr::null_mut(),
            reserved: 0,
            used: 0,
            externals: self.externals,
            process_symbols: self.process_symbols,
            level: self.level,
            module: Module::default(),
            prints: Prints { settings: settings(isa), functions: vec![] },
            slots: HashMap::new(),
            retired: vec![],
            external_stubs: HashMap::new(),
            data: HashMap::new(),
            version: 0,
        };
        let report = jit.apply(module, ReloadOptions::default(), true)?;
        Ok((jit, report))
    }
}

/// The fingerprints of hot reload: those of `-O1`, which reads read-only
/// data as constants and inlines nothing, as the optimizer is run here.
fn settings(isa: Isa) -> Settings {
    Settings::new(isa.target(), 1)
}

/// A module running in the memory of this process, whose functions can be
/// replaced while it runs.
pub struct HotJit {
    isa: Isa,
    base: *mut u8,
    reserved: usize,
    used: usize,
    externals: HashMap<String, usize>,
    process_symbols: bool,
    level: Level,
    /// The module of the last load or reload, the runtime linked in.
    module: Module,
    prints: Prints,
    /// The current slot of each function (those removed too).
    slots: HashMap<String, Slot>,
    /// The slots a change of signature replaced: their stubs still jump to
    /// the last version of the old signature.
    retired: Vec<(String, Slot)>,
    /// The stub of each function of the process called, and its entry.
    external_stubs: HashMap<String, (usize, usize)>,
    /// The address of each data object of the module.
    data: HashMap<String, usize>,
    version: u32,
}

// SAFETY: the HotJit owns its mapping and holds no reference to anything
// tied to a thread.
unsafe impl Send for HotJit {}

/// What a reload does to a data object of the new module.
enum Place {
    Keep,
    /// Keep the address, write the new initial value.
    Rewrite,
    /// New memory.
    Fresh(DataChange),
}

impl HotJit {
    /// Loads a module that calls nothing outside itself and the runtime, at
    /// `-O2` (each function alone).
    pub fn load(module: &Module) -> Result<(HotJit, Report), Error> {
        HotBuilder::new().load(module)
    }

    /// Replaces the module by a new version of it: compiles the functions
    /// that changed and swaps them in. On an error nothing changed.
    pub fn reload(&mut self, module: &Module) -> Result<Report, Error> {
        self.reload_with(module, ReloadOptions::default())
    }

    pub fn reload_with(&mut self, module: &Module, options: ReloadOptions) -> Result<Report, Error> {
        self.apply(module, options, false)
    }

    /// The address of a function (its stub: calls through it reach the
    /// current version) or of a data object.
    pub fn address(&self, name: &str) -> Option<usize> {
        if self.module.function(name).is_some_and(|f| !f.blocks.is_empty())
            && let Some(s) = self.slots.get(name)
        {
            return Some(s.stub);
        }
        if let Some(a) = self.module.alias(name) {
            return self.address(&a.target).map(|at| at + a.offset as usize);
        }
        self.data.get(name).copied()
    }

    /// A function of the module as a Rust function pointer: through its
    /// slot, so that each call reaches the version current then.
    ///
    /// # Safety
    /// `F` must be an `extern "C" fn` type matching the function's signature
    /// in the IR, and the pointer must not be used after the `HotJit` is
    /// dropped. After a change of signature, a pointer taken before calls
    /// the last version of the old signature.
    pub unsafe fn get<F: Copy>(&self, name: &str) -> Option<F> {
        assert_eq!(size_of::<F>(), size_of::<usize>(), "F must be a function pointer");
        let a = self.address(name)?;
        // SAFETY: the caller promises F is a function pointer type for this code.
        Some(unsafe { std::mem::transmute_copy::<usize, F>(&a) })
    }

    /// The number of reloads that succeeded.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The module of the last load or reload (the runtime linked in).
    pub fn module(&self) -> &Module {
        &self.module
    }

    /// Bytes of the reservation in use: every version of the code, and the data.
    pub fn mapped_size(&self) -> usize {
        self.used
    }

    fn apply(&mut self, new: &Module, options: ReloadOptions, first: bool) -> Result<Report, Error> {
        let mut m = new.clone();
        ryvex_codegen::runtime::link_into(&mut m)?;
        ryvex_ir::verify::module(&m).map_err(|e| Error(e.message))?;
        let m = ryvex_codegen::weak::alone(&m, &|name| self.external(name).is_some()).into_owned();
        let old = &self.module.clone();
        let has_body = |m: &Module, name: &str| m.function(name).is_some_and(|f| !f.blocks.is_empty());
        for f in m.functions.iter().filter(|f| !f.blocks.is_empty()) {
            if old.data_object(&f.name).is_some() {
                return Err(Error(format!("@{} was a data object and is now a function: restart the program", f.name)));
            }
        }
        for d in &m.data {
            if has_body(old, &d.name) {
                return Err(Error(format!("@{} was a function and is now a data object: restart the program", d.name)));
            }
        }

        // The data: what keeps its memory, what gets new memory.
        let mut places: Vec<Place> = vec![];
        for d in &m.data {
            let place = match old.data_object(&d.name) {
                None => Place::Fresh(DataChange::New),
                Some(o) if o == d => Place::Keep,
                Some(o) if o.writable => {
                    let same_layout =
                        d.writable && o.size() == d.size() && o.align == d.align && o.section == d.section;
                    match (same_layout, options.reinitialize) {
                        (true, false) => Place::Keep,
                        (true, true) => Place::Rewrite,
                        (false, true) => Place::Fresh(DataChange::Moved(format!(
                            "its layout changed ({}), and it was reinitialized as asked",
                            layout_change(o, d)
                        ))),
                        (false, false) => {
                            return Err(Error(format!(
                                "@{}: its layout changed ({}): the running value cannot be kept; restart the \
                                 program, or reload with reinitialization to give it new memory and its new \
                                 initial value",
                                d.name,
                                layout_change(o, d)
                            )));
                        }
                    }
                }
                Some(_) => Place::Fresh(DataChange::Moved("its contents changed".into())),
            };
            places.push(place);
        }
        // A read-only object that points to one that moved moves too.
        loop {
            let moved: HashSet<&str> = m
                .data
                .iter()
                .zip(&places)
                .filter(|(_, p)| matches!(p, Place::Fresh(DataChange::Moved(_))))
                .map(|(d, _)| d.name.as_str())
                .collect();
            let mut more = false;
            for (d, p) in m.data.iter().zip(places.iter_mut()) {
                if matches!(p, Place::Keep)
                    && !d.writable
                    && let Some(r) = d.relocs.iter().find(|r| moved.contains(r.symbol.as_str()))
                {
                    *p = Place::Fresh(DataChange::Moved(format!("it points to @{}, which moved", r.symbol)));
                    more = true;
                }
            }
            if !more {
                break;
            }
        }
        let moved: HashSet<&str> = m
            .data
            .iter()
            .zip(&places)
            .filter(|(_, p)| matches!(p, Place::Fresh(DataChange::Moved(_))))
            .map(|(d, _)| d.name.as_str())
            .collect();

        // The functions: what the Build Predictor says changed, and those
        // that name an object that moved.
        let prints = fingerprint::module(&m, &settings(self.isa));
        let predictions = fingerprint::compare(&self.prints, &prints);
        let mut compile: Vec<(usize, Vec<String>)> = vec![];
        let mut unchanged = vec![];
        for (i, f) in m.functions.iter().enumerate().filter(|(_, f)| !f.blocks.is_empty()) {
            let p = predictions.iter().find(|p| p.name == f.name).expect("a prediction per function with a body");
            let mut reasons = p.reasons.clone();
            if !self.slots.contains_key(&f.name) && reasons.is_empty() {
                reasons.push("new function".into());
            }
            for s in named(f) {
                if moved.contains(s) && !reasons.iter().any(|r| r.contains(&format!("@{s} "))) {
                    reasons.push(format!("@{s} moved to new memory"));
                }
            }
            if reasons.is_empty() {
                unchanged.push(f.name.clone());
            } else {
                compile.push((i, reasons));
            }
        }
        // A new signature: a new slot, unless a pointer to the function may
        // be kept somewhere.
        let mut new_slot: Vec<bool> = vec![];
        for (i, _) in &compile {
            let f = &m.functions[*i];
            let Some(slot) = self.slots.get(&f.name) else {
                new_slot.push(true);
                continue;
            };
            let sig = Sig::of(f);
            if slot.sig == sig {
                new_slot.push(false);
                continue;
            }
            if address_taken(old, &f.name) || address_taken(&m, &f.name) {
                return Err(Error(format!(
                    "@{}: its signature changed from {} to {}, and its address is taken: a pointer to it \
                     kept in memory would call it with the old arguments; restart the program",
                    f.name, slot.sig, sig
                )));
            }
            new_slot.push(true);
        }
        let removed: Vec<String> = old
            .functions
            .iter()
            .filter(|f| !f.blocks.is_empty() && !has_body(&m, &f.name))
            .map(|f| f.name.clone())
            .collect();

        // Compile.
        let isa = self.isa;
        let defined = ryvex_x64::defined_symbols(&m);
        // The signatures of the functions, the same once optimized.
        let callees = ryvex_x64::lower::Callees::of(&m);
        let mut optimized = m.clone();
        if self.level != Level::O0 {
            ryvex_opt::constload::run_for(&mut optimized, isa.arch().byte_order());
        }
        let layout = isa.arch().data_layout();
        let mut code = vec![];
        for (i, _) in &compile {
            let mut f = optimized.functions[*i].clone();
            ryvex_opt::optimize_function_for(&mut f, self.level, layout);
            let mut compiled = isa.compile_function(&f, &|n| defined.contains(n), &callees)?;
            compiled.aligned_as(&f);
            code.push(compiled);
        }
        // The functions of the backend this code calls, in its own chunk
        // (where a call of short reach finds them), after the others.
        let called: HashSet<String> = code.iter().flat_map(|f| &f.relocs).map(|r| r.symbol.clone()).collect();
        let helpers: Vec<_> = isa
            .helpers(&m)
            .into_iter()
            .filter(|h| called.contains(&h.name) && !has_body(&m, &h.name) && m.data_object(&h.name).is_none())
            .collect();
        let helper_names: Vec<String> = helpers.iter().map(|h| h.name.clone()).collect();
        let first_helper = code.len();
        code.extend(helpers);

        // The symbols outside the module.
        let mut externals: Vec<(String, usize)> = vec![];
        let mut need_external = |name: &str, jit: &HotJit| -> Result<(), Error> {
            if has_body(&m, name)
                || helper_names.iter().any(|h| h == name)
                || m.data_object(name).is_some()
                || jit.external_stubs.contains_key(name)
                || externals.iter().any(|(n, _)| n == name)
            {
                return Ok(());
            }
            let address = jit.external(name).ok_or_else(|| Error(format!("undefined symbol: {name}")))?;
            externals.push((name.to_string(), address));
            Ok(())
        };
        for f in &code {
            for r in &f.relocs {
                need_external(&r.symbol, self)?;
            }
        }
        for (d, p) in m.data.iter().zip(&places) {
            if !matches!(p, Place::Keep) {
                for r in &d.relocs {
                    need_external(&r.symbol, self)?;
                }
            }
        }

        // The layout of the chunk: code, stubs, veneers, then (from a page)
        // the entries of the stubs and the new data.
        let mut code_len = 0usize;
        let mut func_at = vec![];
        for f in &code {
            crate::check_align(f)?;
            code_len = code_len.next_multiple_of(f.align.max(1) as usize);
            func_at.push(code_len);
            code_len += f.code.len();
        }
        let stub = isa.slot_stub_size();
        code_len = code_len.next_multiple_of(stub);
        let stubs_at = code_len;
        let new_slots: Vec<&str> = compile
            .iter()
            .zip(&new_slot)
            .filter(|(_, n)| **n)
            .map(|((i, _), _)| m.functions[*i].name.as_str())
            .collect();
        let n_stubs = new_slots.len() + externals.len();
        // A direct call of short reach to the stub of an earlier chunk goes
        // to a veneer of this chunk instead, which jumps through the same
        // entry: the name called, and the address of the entry.
        let mut veneers: Vec<(&str, usize)> = vec![];
        for r in code.iter().flat_map(|f| &f.relocs).filter(|r| isa.short_call(r.kind)) {
            let name = r.symbol.as_str();
            if new_slots.contains(&name)
                || helper_names.iter().any(|h| h == name)
                || externals.iter().any(|(n, _)| n == name)
                || veneers.iter().any(|(n, _)| *n == name)
            {
                continue;
            }
            let entry = if has_body(&m, name) { self.slots.get(name).map(|s| s.entry) } else { None }
                .or_else(|| self.external_stubs.get(name).map(|e| e.1));
            if let Some(entry) = entry {
                veneers.push((name, entry));
            }
        }
        code_len += stub * (n_stubs + veneers.len());
        let code_pages = code_len.next_multiple_of(PAGE);
        let mut data_len = 8 * n_stubs;
        let mut data_at: Vec<Option<usize>> = vec![];
        let mut init_len = data_len;
        for (d, p) in m.data.iter().zip(&places) {
            if matches!(p, Place::Fresh(_)) {
                data_len = data_len.next_multiple_of(d.align.max(1) as usize);
                data_at.push(Some(data_len));
                init_len = init_len.max(data_len + d.bytes.len());
                data_len += d.size() as usize;
            } else {
                data_at.push(None);
            }
        }
        let chunk_len = code_pages + data_len.next_multiple_of(PAGE);
        let chunk = self.allocate(chunk_len)?;
        let data_base = chunk + code_pages;
        let stub_addr = |k: usize| chunk + stubs_at + stub * k;
        let entry_addr = |k: usize| data_base + 8 * k;

        // Where each symbol is, for the code and data of this chunk.
        let mut slot_stub: HashMap<&str, usize> = HashMap::new();
        for (k, name) in new_slots.iter().enumerate() {
            slot_stub.insert(name, stub_addr(k));
        }
        for (k, (name, _)) in externals.iter().enumerate() {
            slot_stub.insert(name, stub_addr(new_slots.len() + k));
        }
        let mut data_addr: HashMap<&str, usize> = HashMap::new();
        for (d, at) in m.data.iter().zip(&data_at) {
            match at {
                Some(at) => data_addr.insert(&d.name, data_base + at),
                None => data_addr.insert(&d.name, self.data[&d.name]),
            };
        }
        let resolve = |name: &str| -> Result<u64, Error> {
            helper_names
                .iter()
                .position(|h| h == name)
                .map(|k| chunk + func_at[first_helper + k])
                .or_else(|| slot_stub.get(name).copied())
                .or_else(|| if has_body(&m, name) { self.slots.get(name).map(|s| s.stub) } else { None })
                .or_else(|| data_addr.get(name).copied())
                .or_else(|| self.external_stubs.get(name).map(|e| e.0))
                .map(|a| a as u64)
                .ok_or_else(|| Error(format!("undefined symbol: {name}")))
        };

        // The bytes.
        let mut code_buf = vec![0u8; code_len];
        for (f, &at) in code.iter().zip(&func_at) {
            code_buf[at..at + f.code.len()].copy_from_slice(&f.code);
            for CodeReloc { offset, kind, symbol, addend } in &f.relocs {
                let place = at + *offset as usize;
                let veneer = veneers.iter().position(|(n, _)| n == symbol).filter(|_| isa.short_call(*kind));
                let to = match veneer {
                    Some(k) => stub_addr(n_stubs + k) as u64,
                    None => resolve(symbol)?,
                };
                elf::apply(*kind, &mut code_buf, place, (chunk + place) as u64, to.wrapping_add(*addend as u64))?;
            }
        }
        let mut data_buf = vec![0u8; init_len];
        let entries = (0..n_stubs).map(entry_addr).chain(veneers.iter().map(|v| v.1));
        for (k, entry) in entries.enumerate() {
            let at = stubs_at + stub * k;
            isa.slot_stub(&mut code_buf, at, (chunk + at) as u64, entry as u64)?;
        }
        for (k, name) in new_slots.iter().enumerate() {
            let j = compile.iter().position(|(i, _)| m.functions[*i].name == *name).expect("compiled");
            let target = chunk + func_at[j];
            data_buf[8 * k..8 * k + 8].copy_from_slice(&(target as u64).to_le_bytes());
        }
        for (k, (_, address)) in externals.iter().enumerate() {
            let at = 8 * (new_slots.len() + k);
            data_buf[at..at + 8].copy_from_slice(&(*address as u64).to_le_bytes());
        }
        for (d, at) in m.data.iter().zip(&data_at) {
            let Some(at) = *at else { continue };
            data_buf[at..at + d.bytes.len()].copy_from_slice(&d.bytes);
            for r in &d.relocs {
                let target = resolve(&r.symbol)?.wrapping_add(r.addend as u64);
                let place = at + r.offset as usize;
                elf::apply(elf::data_reloc_kind(r.form), &mut data_buf, place, (data_base + place) as u64, target)?;
            }
        }
        let mut in_place: Vec<(usize, Vec<u8>, u64)> = vec![];
        for (d, p) in m.data.iter().zip(&places) {
            if matches!(p, Place::Rewrite) {
                let address = self.data[&d.name];
                let mut bytes = d.bytes.clone();
                for r in &d.relocs {
                    let target = resolve(&r.symbol)?.wrapping_add(r.addend as u64);
                    let place = r.offset as usize;
                    elf::apply(elf::data_reloc_kind(r.form), &mut bytes, place, (address + place) as u64, target)?;
                }
                in_place.push((address, bytes, d.zeros));
            }
        }

        // Map the chunk.
        if chunk_len > 0 {
            // SAFETY: the chunk is within the reservation, and no code runs in it yet.
            unsafe {
                if mprotect(chunk as *mut u8, chunk_len, PROT_READ | PROT_WRITE) != 0 {
                    return Err(Error("cannot map memory for the code".into()));
                }
                std::ptr::copy_nonoverlapping(code_buf.as_ptr(), chunk as *mut u8, code_buf.len());
                std::ptr::copy_nonoverlapping(data_buf.as_ptr(), data_base as *mut u8, data_buf.len());
                if code_pages > 0 && mprotect(chunk as *mut u8, code_pages, PROT_READ | PROT_EXEC) != 0 {
                    return Err(Error("cannot make the code executable".into()));
                }
            }
            // The code is ready for every core before an entry names it.
            isa.flush(chunk, code_len);
            isa.sync_threads();
        }

        // Commit: the data first, then the slots, each with one store.
        for (address, bytes, zeros) in &in_place {
            // SAFETY: the object is in the data of an earlier chunk, of this size.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), *address as *mut u8, bytes.len());
                std::ptr::write_bytes((*address + bytes.len()) as *mut u8, 0, *zeros as usize);
            }
        }
        let mut report = Report {
            version: if first { 0 } else { self.version + 1 },
            compiled: vec![],
            unchanged,
            removed,
            data: vec![],
        };
        for (j, ((i, reasons), fresh)) in compile.into_iter().zip(new_slot).enumerate() {
            let f = &m.functions[i];
            let target = chunk + func_at[j];
            let sig = Sig::of(f);
            let mut new_signature = None;
            if fresh {
                let k = new_slots.iter().position(|n| *n == f.name).expect("a new slot");
                let slot = Slot { stub: stub_addr(k), entry: entry_addr(k), sig: sig.clone(), code: target };
                if let Some(old) = self.slots.insert(f.name.clone(), slot) {
                    new_signature = Some(sig.to_string());
                    self.retired.push((f.name.clone(), old));
                }
            } else {
                let slot = self.slots.get_mut(&f.name).expect("an old slot");
                // SAFETY: the entry is an aligned word of the table, in
                // writable data; the code it points to is mapped and executable.
                unsafe { (*(slot.entry as *const AtomicUsize)).store(target, Ordering::Release) };
                slot.code = target;
            }
            report.compiled.push(Recompiled { name: f.name.clone(), reasons, new_signature, size: code[j].code.len() });
        }
        for (k, (name, _)) in externals.iter().enumerate() {
            self.external_stubs.insert(name.clone(), (stub_addr(new_slots.len() + k), entry_addr(new_slots.len() + k)));
        }
        for ((d, p), at) in m.data.iter().zip(places).zip(&data_at) {
            if let Some(at) = at {
                self.data.insert(d.name.clone(), data_base + at);
            }
            let change = match p {
                Place::Fresh(c) => Some(c),
                Place::Rewrite => Some(DataChange::Reinitialized),
                Place::Keep => match old.data_object(&d.name) {
                    Some(o) if o != d => Some(DataChange::ValueKept),
                    _ => None,
                },
            };
            if let Some(c) = change
                && !first
            {
                report.data.push((d.name.clone(), c));
            }
        }
        if first {
            report.data = m.data.iter().map(|d| (d.name.clone(), DataChange::New)).collect();
        }
        for d in &old.data {
            if m.data_object(&d.name).is_none() {
                self.data.remove(&d.name);
                report.data.push((d.name.clone(), DataChange::Removed));
            }
        }
        if !first {
            self.version += 1;
        }
        self.module = m;
        self.prints = prints;
        Ok(report)
    }

    /// The address of a function of the process.
    fn external(&self, name: &str) -> Option<usize> {
        if let Some(&a) = self.externals.get(name) {
            return Some(a);
        }
        if !self.process_symbols {
            return None;
        }
        let c = std::ffi::CString::new(name).ok()?;
        // SAFETY: RTLD_DEFAULT (null) searches the global symbols of the process.
        let a = unsafe { dlsym(std::ptr::null_mut(), c.as_ptr()) };
        (!a.is_null()).then_some(a as usize)
    }

    /// Takes `len` bytes (whole pages) of the reservation, made the first
    /// time with room for the reloads.
    fn allocate(&mut self, len: usize) -> Result<usize, Error> {
        if self.base.is_null() {
            let reserve = len.saturating_mul(2).saturating_add(ROOM).min(MAX_SPAN);
            if len > reserve {
                return Err(Error(format!("the module needs {len} bytes: more than hot reload can map")));
            }
            // SAFETY: an anonymous private reservation, owned by the HotJit
            // and released in Drop; its pages are made usable as needed.
            let base = unsafe {
                mmap(std::ptr::null_mut(), reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
            };
            if base.is_null() || base as isize == -1 {
                return Err(Error("cannot reserve memory for the code".into()));
            }
            self.base = base;
            self.reserved = reserve;
        }
        if self.used + len > self.reserved {
            return Err(Error(format!(
                "the memory reserved for hot reload is full ({} bytes): restart the program",
                self.reserved
            )));
        }
        let at = self.base as usize + self.used;
        self.used += len;
        Ok(at)
    }
}

impl Drop for HotJit {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: the reservation was made by `allocate` with this length.
            unsafe {
                munmap(self.base, self.reserved);
            }
        }
    }
}

/// What changed in the layout of a data object, in words.
fn layout_change(o: &Data, d: &Data) -> String {
    let mut what = vec![];
    if o.size() != d.size() {
        what.push(format!("size {} then {}", o.size(), d.size()));
    }
    if o.align != d.align {
        what.push(format!("alignment {} then {}", o.align, d.align));
    }
    if o.writable != d.writable {
        what.push("no longer writable".into());
    }
    if o.section != d.section {
        what.push("another section".into());
    }
    what.join(", ")
}

/// The symbols a function names other than by a direct call.
fn named(f: &Function) -> Vec<&str> {
    let mut out = vec![];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        match f.inst(v) {
            Inst::Addr(s) | Inst::TypeId(s) => out.push(s.as_str()),
            Inst::SwiftCall(ryvex_ir::Callee::Symbol(s), ..) => out.push(s.as_str()),
            _ => {}
        }
    }
    out
}

/// Whether a module takes the address of a function: in its code, or in
/// its data.
fn address_taken(m: &Module, name: &str) -> bool {
    m.functions
        .iter()
        .any(|f| f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Addr(s) if s == name)))
        || m.data.iter().any(|d| d.relocs.iter().any(|r| r.symbol == name))
}
