//! The machine code of a function kept from one build to the next.
//!
//! When a build installs a cache ([`ryvex_ir::reuse`]), the ELF backends
//! (x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 in both byte orders,
//! MIPS64 in both, s390x, SPARC64, and those of 32 bits: i686, RISC-V 32,
//! ARMv7) look up each function there before they
//! compile it, and keep what they made: its code, its relocations and what
//! the unwinder needs of it. The key is the function exactly as the backend
//! gets it (after the optimizer), the backend, and what the backend reads
//! of the module for it: for each symbol the function names, whether the
//! module defines it, as a function (its signature and attributes) or as
//! data (its size, alignment, section, whether it is writable), or knows
//! it for a function without variable arguments, and the
//! layout of the code the build asks for ([`crate::layout`]) and, for
//! position-independent code, its model and the symbols hidden
//! ([`crate::pic`]), the extensions of the processor beyond the
//! baseline ([`crate::cpu`]), the realignment of the stack when it is
//! asked ([`crate::realign`]), and Thumb-2 for ARMv7 when it is asked
//! ([`crate::thumb`]). Nothing else
//! of the module reaches the code of a function; the object is then made
//! from the functions as always (the tables of unwinding of the whole module
//! included), and is the same, byte for byte, as without a cache.
//!
//! The backends of 32 bits make the module ready before they compile its
//! functions (the sizes of the memory functions narrowed to 32 bits, the
//! functions that divide and convert 64-bit integers added): the key is that
//! of each function as the module ready has it. Their relocations are kept
//! with their addends, as the others: an ELF32 object of `Elf32_Rel` (i686,
//! ARMv7) has its addends written in the bytes they patch by the writer of
//! the object, from the relocations, so the code kept is the code made.
//!
//! While the map of the code is collected for a debugger
//! ([`crate::srcmap::collect`]), nothing is looked up or kept: the map is
//! made while the code is, and code kept would have none.
//!
//! The backends of macOS and Windows (x86-64 and ARM64) keep the code of
//! each function too, after the module is made ready for the system (its
//! requests to the system become calls to libSystem or to kernel32): their
//! keys add what else the code reads (the table of the functions with
//! variable arguments of ARM64, [`Reuse::with_context`]); on macOS, what
//! the unwinder needs of each function is kept with its code as on Linux
//! ([`Reuse::unwinding`]), and on Windows, the unwinding information of
//! each function, a data object of its own ([`Reuse::with_data`]).
//!
//! The backend of WebAssembly keeps the body of each function, without
//! what it reads of the rest of the module: the indices of the functions it
//! calls, of the imports and of the function types, the addresses of the
//! data and of the stack, the globals of further results are references of
//! the `Wasm` kinds of [`RelocKind`], written when the module is put
//! together. Its key is that of the other backends: the function, and the
//! signatures of the functions it names, which the code of a call reads.

use crate::unwind::{CallSite, Cfi, Pad, Unwind};
use crate::{CompiledFunction, Error, RelocKind, Result};
use ryvex_ir::binary::{self, Reader, Writer};
use ryvex_ir::reuse::{self, Cache, Stage};
use ryvex_ir::{Alias, Callee, Clause, Data, Function, Inst, Module};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// The code of a function, and what the unwinder needs of it when its
/// backend writes tables of unwinding.
pub type Kept = (CompiledFunction, Option<Unwind>);

/// What is kept of a function besides its code.
#[derive(Clone, Debug, PartialEq)]
pub enum Extra {
    None,
    /// What the unwinder needs of it ([`crate::unwind::tables`]).
    Unwind(Unwind),
    /// A data object of its own that its backend makes with it (the
    /// unwinding information of Windows).
    Data(Data),
}

/// What a backend needs to keep the code of the functions of one module.
pub struct Reuse<'m> {
    cache: Option<Rc<dyn Cache>>,
    backend: &'static str,
    functions: HashMap<&'m str, &'m Function>,
    data: HashMap<&'m str, &'m Data>,
    aliases: HashMap<&'m str, &'m Alias>,
    /// Those of [`Module::fixed`].
    fixed: HashSet<&'m str>,
    /// What else than the module the code of every function reads
    /// ([`Reuse::with_context`]).
    context: Vec<u8>,
    /// The keys computed for [`Cache::prefetch`], by the address of their
    /// function in the module.
    keys: HashMap<*const Function, String>,
}

/// The symbols a function names, in the order it names them: all that the
/// key of its code reads of the module is what the module says of them.
pub fn symbols(f: &Function) -> Vec<&str> {
    let mut out = vec![];
    for d in &f.insts {
        match &d.inst {
            Inst::Call(s, ..) | Inst::Addr(s) | Inst::TypeId(s) | Inst::CallAs(_, Callee::Symbol(s), ..) => {
                out.push(s.as_str())
            }
            Inst::LandingPad { clauses, .. } => {
                for c in clauses {
                    match c {
                        Clause::Catch(t) => out.extend(t.as_deref()),
                        Clause::Filter(list) => out.extend(list.iter().map(String::as_str)),
                        Clause::State(_) => {}
                    }
                }
            }
            _ => {}
        }
    }
    out.extend(f.personality.as_deref());
    out.extend(f.funclet_symbols());
    out
}

impl<'m> Reuse<'m> {
    /// For the functions of `module`, compiled by `backend` (a name that
    /// tells it from every other backend, its system and byte order
    /// included).
    pub fn new(module: &'m Module, backend: &'static str) -> Reuse<'m> {
        Reuse::with_context(module, backend, vec![])
    }

    /// [`Reuse::new`] for a backend whose code reads something else than
    /// the module: `context` is that, in bytes (the same for every build
    /// that would make the same code), which every key includes.
    pub fn with_context(module: &'m Module, backend: &'static str, context: Vec<u8>) -> Reuse<'m> {
        // The map a debugger needs is made with the code: not kept.
        let cache = reuse::active().filter(|_| !crate::srcmap::active());
        let (mut functions, mut data, mut aliases) = (HashMap::new(), HashMap::new(), HashMap::new());
        if cache.is_some() {
            for f in &module.functions {
                functions.entry(f.name.as_str()).or_insert(f);
            }
            for d in &module.data {
                data.entry(d.name.as_str()).or_insert(d);
            }
            for a in &module.aliases {
                aliases.entry(a.name.as_str()).or_insert(a);
            }
        }
        let fixed = if cache.is_some() { module.fixed.iter().map(String::as_str).collect() } else { HashSet::new() };
        let mut reuse = Reuse { cache, backend, functions, data, aliases, fixed, context, keys: HashMap::new() };
        if let Some(cache) = reuse.cache.clone().filter(|c| c.wants_prefetch()) {
            // A function and its funclets are compiled together, here.
            let wanted = module.functions.iter().enumerate();
            let wanted: Vec<(usize, String)> = wanted
                .filter(|(_, f)| f.funclets.is_none() && f.funclet.is_none())
                .map(|(i, f)| (i, reuse.key(f)))
                .collect();
            cache.prefetch(module, backend, &wanted);
            for (i, key) in wanted {
                reuse.keys.insert(&module.functions[i] as *const Function, key);
            }
        }
        reuse
    }

    /// The key of the code of `f`.
    fn key(&self, f: &Function) -> String {
        let mut w = Writer::new();
        let mut names = symbols(f);
        // The code of a function has that of its funclets.
        let mut code = binary::function(f);
        for g in f.funclets.iter().flat_map(|all| all.names()).filter_map(|n| self.functions.get(n)) {
            code.extend(binary::function(g));
            names.extend(symbols(g));
        }
        names.sort_unstable();
        names.dedup();
        for &name in &names {
            w.str(name);
            if self.fixed.contains(name) {
                w.u8(b'V');
            }
            match (self.functions.get(name), self.data.get(name)) {
                (Some(g), _) => {
                    w.u8(b'F');
                    binary::write_signature(&mut w, g);
                    w.bool(!g.blocks.is_empty());
                }
                (None, Some(d)) => {
                    w.u8(b'D');
                    binary::write_linkage(&mut w, d.linkage);
                    w.bool(d.writable);
                    w.uint(d.align as u64);
                    w.uint(d.size());
                    w.opt_str(d.section.as_deref());
                }
                (None, None) => match self.aliases.get(name) {
                    Some(a) => {
                        w.u8(b'A');
                        binary::write_linkage(&mut w, a.linkage);
                    }
                    None => w.u8(b'U'),
                },
            }
        }
        // The layout of the code: its loops aligned or not, its cold blocks
        // last or not, as the level of the build says.
        let layout = [crate::layout::current().key()];
        let parts: &[&[u8]] = &[b"ryvex-codegen", self.backend.as_bytes(), &code, &w.bytes, &layout];
        // Position-independent code, and the symbols hidden among those it
        // names: nothing for the code of a fixed address, whose keys stay
        // those of before.
        let position = crate::pic::current().key_of(&names);
        let position: &[&[u8]] = if position.is_empty() { &[] } else { &[b"position", &position] };
        // The extensions of the processor beyond the baseline: nothing for
        // the baseline, whose keys stay those of before.
        let cpu = crate::cpu::current().key();
        let cpu: &[&[u8]] = if cpu.is_empty() { &[] } else { &[b"cpu", &cpu] };
        // The stack realigned in every function: nothing when it is not,
        // whose keys stay those of before.
        let realign = crate::realign::key();
        let realign: &[&[u8]] = if realign.is_empty() { &[] } else { &[b"realign", &realign] };
        // Thumb-2 for ARMv7: nothing for A32, whose keys stay those of
        // before. The code is kept with its mark ([`encode_parts`]).
        let thumb = crate::thumb::key();
        let thumb: &[&[u8]] = if thumb.is_empty() { &[] } else { &[b"isa marked", &thumb] };
        // The version of 32-bit ARM and its floats: nothing for ARMv7-A
        // with VFP and the hard-float convention, whose keys stay those of
        // before.
        let arm = crate::arm::current().key();
        let arm: &[&[u8]] = if arm.is_empty() { &[] } else { &[b"arm", &arm] };
        // The frame pointer kept in every function: nothing when it is
        // left out.
        let frame = crate::frame_pointer::key();
        let frame: &[&[u8]] = if frame.is_empty() { &[] } else { &[b"frame-pointer", &frame] };
        // The bytes below rsp left alone: nothing when they are used.
        let zone = crate::red_zone::key();
        let zone: &[&[u8]] = if zone.is_empty() { &[] } else { &[b"red-zone", &zone] };
        // The pages of the large frames touched: nothing when they are not.
        let probes = crate::stack_probes::key();
        let probes: &[&[u8]] = if probes.is_empty() { &[] } else { &[b"stack-probes", &probes] };
        // The registers made 0 before a return: nothing without the option.
        let zeros = crate::zero_regs::key();
        let zeros: &[&[u8]] = if zeros.is_empty() { &[] } else { &[b"zero-regs", &zeros] };
        // The jumps and the returns protected: nothing when they are not.
        let protection = crate::branch_protection::key();
        let protection: &[&[u8]] = if protection.is_empty() { &[] } else { &[b"protection", &protection] };
        // No tables of jumps: nothing when they are allowed.
        let tables: &[&[u8]] = if crate::switches::allowed() { &[] } else { &[b"no-jump-tables"] };
        // The stack aligned to less than 16 bytes: nothing for 16.
        let stack = crate::overalign::key();
        let stack: &[&[u8]] = if stack.is_empty() { &[] } else { &[b"stack-alignment", &stack] };
        // The calls and the returns by thunks: nothing without them.
        let barriers = crate::speculation::key();
        let barriers: &[&[u8]] = if barriers.is_empty() { &[] } else { &[b"speculation", &barriers] };
        let parts = [parts, position, cpu, realign, thumb, arm, frame, zone, probes, zeros].concat();
        let parts = [&parts[..], protection, tables, stack, barriers].concat();
        if self.context.is_empty() {
            reuse::key(&parts)
        } else {
            reuse::key(&[&parts[..], &[b"context".as_slice(), &self.context]].concat())
        }
    }

    /// The key of `f`, and its code if an earlier build kept it; `None`
    /// without a cache.
    fn lookup(&self, f: &Function) -> Option<(String, Option<(CompiledFunction, Extra)>)> {
        let cache = self.cache.as_ref()?;
        let key = match self.keys.get(&(f as *const Function)) {
            Some(key) => key.clone(),
            None => self.key(f),
        };
        let found = cache.get(Stage::Code, &f.name, &key).and_then(|bytes| decode_extra(&bytes).ok());
        Some((key, found))
    }

    /// Keeps the bytes of [`encode_parts`] for `f`.
    fn keep(&self, key: &str, f: &Function, bytes: &[u8]) {
        if let Some(cache) = &self.cache {
            cache.put(Stage::Code, &f.name, key, bytes);
        }
    }

    /// The code of `f` and what the unwinder needs of it: kept by an earlier
    /// build, or made by `compile` (and kept).
    pub fn unwinding(
        &self,
        f: &Function,
        compile: impl FnOnce() -> Result<(CompiledFunction, Unwind)>,
    ) -> Result<(CompiledFunction, Unwind)> {
        let Some((key, found)) = self.lookup(f) else { return compile() };
        if let Some((code, Extra::Unwind(unwind))) = found {
            return Ok((code, unwind));
        }
        let (code, unwind) = compile()?;
        self.keep(&key, f, &encode_parts(&code, Some(&unwind), None));
        Ok((code, unwind))
    }

    /// The code of `f` and the data object its backend makes with it: kept
    /// by an earlier build, or made by `compile` (and kept).
    pub fn with_data(
        &self,
        f: &Function,
        compile: impl FnOnce() -> Result<(CompiledFunction, Data)>,
    ) -> Result<(CompiledFunction, Data)> {
        let Some((key, found)) = self.lookup(f) else { return compile() };
        if let Some((code, Extra::Data(data))) = found {
            return Ok((code, data));
        }
        let (code, data) = compile()?;
        self.keep(&key, f, &encode_parts(&code, None, Some(&data)));
        Ok((code, data))
    }

    /// The code of `f`, if an earlier build kept it, for a backend without
    /// tables of unwinding that compiles elsewhere than on this thread (the
    /// cache is that of the thread that builds): with the key under which
    /// [`Reuse::keep_plain`] keeps what it compiles instead. `None` without
    /// a cache.
    pub fn find_plain(&self, f: &Function) -> Option<(String, Option<CompiledFunction>)> {
        let (key, found) = self.lookup(f)?;
        Some((key, found.and_then(|(code, extra)| matches!(extra, Extra::None).then_some(code))))
    }

    /// Keeps the code of `f`, compiled because [`Reuse::find_plain`] found
    /// none under `key`.
    pub fn keep_plain(&self, key: &str, f: &Function, code: &CompiledFunction) {
        self.keep(key, f, &encode_parts(code, None, None));
    }

    /// The code of `f`, for a backend without tables of unwinding.
    pub fn plain(&self, f: &Function, compile: impl FnOnce() -> Result<CompiledFunction>) -> Result<CompiledFunction> {
        let Some((key, found)) = self.lookup(f) else { return compile() };
        if let Some((code, Extra::None)) = found {
            return Ok(code);
        }
        let code = compile()?;
        self.keep(&key, f, &encode_parts(&code, None, None));
        Ok(code)
    }
}

fn write_cfi(w: &mut Writer, c: &Cfi) {
    match *c {
        Cfi::DefCfa(r, off) => {
            w.u8(0);
            w.u8(r);
            w.uint(off as u64);
        }
        Cfi::DefCfaRegister(r) => {
            w.u8(1);
            w.u8(r);
        }
        Cfi::DefCfaOffset(off) => {
            w.u8(2);
            w.uint(off as u64);
        }
        Cfi::Saved(r, off) => {
            w.u8(3);
            w.u8(r);
            w.uint(off as u64);
        }
        Cfi::SavedAbove(r, off) => {
            w.u8(4);
            w.u8(r);
            w.uint(off as u64);
        }
        Cfi::Restored(r) => {
            w.u8(5);
            w.u8(r);
        }
        Cfi::Remember => w.u8(6),
        Cfi::Restore => w.u8(7),
        Cfi::WindowSave => w.u8(8),
        Cfi::InRegister(r, other) => {
            w.u8(9);
            w.u8(r);
            w.u8(other);
        }
        Cfi::SavedHigh(r, off) => {
            w.u8(10);
            w.uint(r as u64);
            w.uint(off as u64);
        }
    }
}

fn bad() -> Error {
    Error("not machine code kept by this version of RYVEX".into())
}

fn u32_of(r: &mut Reader) -> Result<u32> {
    u32::try_from(r.uint()?).map_err(|_| bad())
}

fn read_cfi(r: &mut Reader) -> Result<Cfi> {
    Ok(match r.u8()? {
        0 => Cfi::DefCfa(r.u8()?, u32_of(r)?),
        1 => Cfi::DefCfaRegister(r.u8()?),
        2 => Cfi::DefCfaOffset(u32_of(r)?),
        3 => Cfi::Saved(r.u8()?, u32_of(r)?),
        4 => Cfi::SavedAbove(r.u8()?, u32_of(r)?),
        5 => Cfi::Restored(r.u8()?),
        6 => Cfi::Remember,
        7 => Cfi::Restore,
        8 => Cfi::WindowSave,
        9 => Cfi::InRegister(r.u8()?, r.u8()?),
        10 => Cfi::SavedHigh(u16::try_from(r.uint()?).map_err(|_| bad())?, u32_of(r)?),
        _ => return Err(bad()),
    })
}

/// The bytes kept for the code of a function.
pub fn encode(code: &CompiledFunction, unwind: Option<&Unwind>) -> Vec<u8> {
    encode_parts(code, unwind, None)
}

/// The bytes kept for the code of a function and what else is kept of it.
pub fn encode_extra(code: &CompiledFunction, extra: &Extra) -> Vec<u8> {
    match extra {
        Extra::None => encode_parts(code, None, None),
        Extra::Unwind(u) => encode_parts(code, Some(u), None),
        Extra::Data(d) => encode_parts(code, None, Some(d)),
    }
}

/// The bytes of the code of a function, with what the unwinder needs of it
/// or the data object made with it (one at most).
fn encode_parts(code: &CompiledFunction, unwind: Option<&Unwind>, data: Option<&Data>) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(&code.name);
    binary::write_linkage(&mut w, code.linkage);
    w.raw(&code.code);
    // The same bytes as before for the code that is not Thumb.
    w.uint(code.align as u64 | u64::from(code.thumb) << 32);
    w.uint(code.relocs.len() as u64);
    for r in &code.relocs {
        w.uint(r.offset as u64);
        w.u8(r.kind.index());
        w.str(&r.symbol);
        w.int(r.addend);
    }
    match (unwind, data) {
        (None, None) => w.u8(0),
        (_, Some(d)) => {
            w.u8(2);
            binary::write_data(&mut w, d);
        }
        (Some(u), None) => {
            w.u8(1);
            w.uint(u.cfi.len() as u64);
            for (at, c) in &u.cfi {
                w.uint(*at as u64);
                write_cfi(&mut w, c);
            }
            w.uint(u.calls.len() as u64);
            for c in &u.calls {
                w.uint(c.start as u64);
                w.uint(c.end as u64);
                match c.pad {
                    None => w.u8(0),
                    Some(p) => {
                        w.u8(1);
                        w.uint(p as u64);
                    }
                }
            }
            w.uint(u.pads.len() as u64);
            for p in &u.pads {
                w.uint(p.at as u64);
                w.bool(p.cleanup);
                binary::write_clauses(&mut w, &p.clauses);
            }
            w.opt_str(u.personality.as_deref());
            w.uint(u.types.len() as u64);
            for t in &u.types {
                w.opt_str(t.as_deref());
            }
        }
    }
    w.bytes
}

/// The code [`encode`] kept (or [`encode_extra`]: without the data object
/// it kept besides, if any).
pub fn decode(bytes: &[u8]) -> Result<Kept> {
    let (function, extra) = decode_extra(bytes)?;
    Ok(match extra {
        Extra::Unwind(u) => (function, Some(u)),
        Extra::None | Extra::Data(_) => (function, None),
    })
}

/// The code [`encode_extra`] kept, and what else.
pub fn decode_extra(bytes: &[u8]) -> Result<(CompiledFunction, Extra)> {
    let r = &mut Reader::new(bytes);
    let name = r.str()?;
    let linkage = binary::read_linkage(r)?;
    let code = r.raw()?.to_vec();
    let align = r.uint()?;
    let (align, thumb) = (align as u32, align >> 32 != 0);
    let n = r.count()?;
    let mut relocs = Vec::with_capacity(n);
    for _ in 0..n {
        let offset = u32_of(r)?;
        let kind = RelocKind::of_index(r.u8()?).ok_or_else(bad)?;
        relocs.push(crate::CodeReloc { offset, kind, symbol: r.str()?, addend: r.int()? });
    }
    let function = CompiledFunction { name, linkage, code, relocs, align, thumb };
    let extra = match r.u8()? {
        0 => Extra::None,
        2 => Extra::Data(binary::read_data(r)?),
        1 => {
            let mut u = Unwind::default();
            let n = r.count()?;
            for _ in 0..n {
                let at = u32_of(r)?;
                u.cfi.push((at, read_cfi(r)?));
            }
            let n = r.count()?;
            for _ in 0..n {
                let (start, end) = (u32_of(r)?, u32_of(r)?);
                let pad = match r.u8()? {
                    0 => None,
                    1 => Some(r.uint()? as usize),
                    _ => return Err(bad()),
                };
                u.calls.push(CallSite { start, end, pad });
            }
            let n = r.count()?;
            for _ in 0..n {
                u.pads.push(Pad { at: u32_of(r)?, cleanup: r.bool()?, clauses: binary::read_clauses(r)? });
            }
            u.personality = r.opt_str()?;
            let n = r.count()?;
            for _ in 0..n {
                u.types.push(r.opt_str()?);
            }
            Extra::Unwind(u)
        }
        _ => return Err(bad()),
    };
    if !r.at_end() {
        return Err(bad());
    }
    Ok((function, extra))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CodeReloc;
    use ryvex_ir::Linkage;

    #[test]
    fn code_comes_back_exactly() {
        let code = CompiledFunction {
            name: "f".into(),
            linkage: Linkage::Local,
            code: vec![0x55, 0x48, 0x89, 0xe5, 0xc3],
            relocs: vec![
                CodeReloc { offset: 1, kind: RelocKind::Call32, symbol: "g".into(), addend: -4 },
                CodeReloc { offset: 3, kind: RelocKind::SparcL44, symbol: "d".into(), addend: 1 << 40 },
            ],
            align: 16,
            thumb: false,
        };
        let unwind = Unwind {
            cfi: vec![(1, Cfi::DefCfaOffset(16)), (1, Cfi::Saved(6, 16)), (4, Cfi::DefCfa(7, 8)), (5, Cfi::Restore)],
            calls: vec![CallSite { start: 1, end: 5, pad: Some(0) }, CallSite { start: 6, end: 9, pad: None }],
            pads: vec![Pad {
                at: 12,
                cleanup: true,
                clauses: vec![Clause::Catch(None), Clause::Filter(vec!["_ZTIi".into()])],
            }],
            personality: Some("__gxx_personality_v0".into()),
            types: vec![None, Some("_ZTIi".into())],
        };
        assert_eq!(decode(&encode(&code, Some(&unwind))).unwrap(), (code.clone(), Some(unwind)));
        let thumb = CompiledFunction { align: 2, thumb: true, ..code.clone() };
        assert_eq!(decode(&encode(&thumb, None)).unwrap(), (thumb, None));
        assert_eq!(decode(&encode(&code, None)).unwrap(), (code.clone(), None));
        let bytes = encode(&code, None);
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
        let data = Data {
            name: "$unwind$f".into(),
            linkage: Linkage::Local,
            writable: false,
            align: 4,
            bytes: vec![0x19, 4, 1, 0, 4, 2, 0, 0, 0, 0, 0, 0],
            zeros: 0,
            section: Some(".xdata".into()),
            relocs: vec![
                ryvex_ir::Reloc { offset: 4, symbol: "f".into(), addend: 0, form: ryvex_ir::RelocForm::Abs32 },
                // The handler of the function, as Windows reads it.
                ryvex_ir::Reloc {
                    offset: 8,
                    symbol: "__gxx_personality_seh0".into(),
                    addend: 0,
                    form: ryvex_ir::RelocForm::ImageRel32,
                },
            ],
        };
        let bytes = encode_extra(&code, &Extra::Data(data.clone()));
        assert_eq!(decode_extra(&bytes).unwrap(), (code.clone(), Extra::Data(data)));
        assert_eq!(decode(&bytes).unwrap(), (code.clone(), None));
        assert!(decode_extra(&bytes[..bytes.len() - 1]).is_err());
    }
}
