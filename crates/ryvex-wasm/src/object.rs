//! Object files of WebAssembly, for a linker (`wasm-ld`): the format of the
//! "Object file linking" of the conventions of the tools of WebAssembly
//! (`Linking.md`), written from that text.
//!
//! An object is a module whose memory, table and stack pointer are imports
//! of `env`, with custom sections for the linker:
//!
//! - `linking`: the table of the symbols (functions, data, the stack
//!   pointer), the names and the alignments of the data segments, and the
//!   functions to call before `main`;
//! - `reloc.CODE` and `reloc.DATA`: where the code and the data hold an
//!   index or an address that the linker writes again. An integer it writes
//!   takes 5 bytes, whatever its value;
//! - `target_features`: what the code uses beyond the first WebAssembly.
//!
//! Each data object has a segment of its own, and each function is one for
//! the linker, which leaves out what nothing reaches. A definition of C++
//! that several objects have ([`Linkage::Once`]) is a weak symbol: the
//! linker takes one, and leaves the others out as it does what nothing
//! reaches.
//!
//! The constructors of the module (`.init_array`) are the functions to call
//! before `main`; there is nothing for destructors (`.fini_array`), which a
//! constructor of the same priority gives to `__cxa_atexit`, as LLVM does.

use crate::encode::{FuncType, ValType, name, op, section, sleb, sleb_padded, uleb, uleb_padded};
use crate::func::{self, Form, STACK_POINTER};
use crate::{Import, address_taken, bodies, declared, prepare, scan, signature, structors, want_import};
use ryvex_codegen::wasm::Interface;
use ryvex_codegen::{Error, RelocKind, Result};
use ryvex_ir::{Builder, Data, Function, Inst, Linkage, Module, RelocForm, Type};
use std::collections::{HashMap, HashSet};

/// The flags of a symbol.
mod flag {
    pub const WEAK: u32 = 0x01;
    pub const LOCAL: u32 = 0x02;
    pub const HIDDEN: u32 = 0x04;
    pub const UNDEFINED: u32 = 0x10;
    pub const EXPORTED: u32 = 0x20;
    pub const EXPLICIT_NAME: u32 = 0x40;
    pub const NO_STRIP: u32 = 0x80;
}

/// The kinds of relocation, by their numbers in the format.
mod reloc {
    pub const FUNCTION_INDEX_LEB: u8 = 0;
    pub const TABLE_INDEX_SLEB: u8 = 1;
    pub const TABLE_INDEX_I32: u8 = 2;
    pub const MEMORY_ADDR_SLEB: u8 = 4;
    pub const MEMORY_ADDR_I32: u8 = 5;
    pub const TYPE_INDEX_LEB: u8 = 6;
    pub const GLOBAL_INDEX_LEB: u8 = 7;
    pub const MEMORY_ADDR_LOCREL_I32: u8 = 23;
}

/// What a symbol is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum What {
    /// The function of this index.
    Function(u32),
    /// The bytes of a segment: its number, where they start in it, how many.
    Data(u32, u64, u64),
    /// Data of another object.
    OtherData,
    /// The stack pointer, the only global.
    StackPointer,
}

struct Symbol {
    name: String,
    what: What,
    flags: u32,
}

/// A relocation: its kind, where it is in its section, the symbol (or the
/// type) it is about, and what is added to the address.
struct Reloc {
    kind: u8,
    offset: u32,
    index: u32,
    addend: i64,
}

/// The symbols and the types of an object, as it is written.
struct Object {
    symbols: Vec<Symbol>,
    by_name: HashMap<String, u32>,
    types: Vec<FuncType>,
    /// The functions whose address the object holds, in the order of the
    /// table it would have alone (from 1).
    table: Vec<u32>,
}

impl Object {
    fn type_index(&mut self, t: &FuncType) -> u32 {
        if let Some(i) = self.types.iter().position(|x| x == t) {
            return i as u32;
        }
        self.types.push(t.clone());
        self.types.len() as u32 - 1
    }

    fn add(&mut self, name: &str, what: What, flags: u32) {
        self.by_name.insert(name.to_string(), self.symbols.len() as u32);
        self.symbols.push(Symbol { name: name.to_string(), what, flags });
    }

    /// The symbol of a name, and what it is; data of another object when
    /// nothing says it is a function.
    fn symbol(&mut self, name: &str, weak: &HashSet<&str>, hidden: &dyn Fn(&str) -> u32) -> (u32, What) {
        if !self.by_name.contains_key(name) {
            let weak = if weak.contains(name) { flag::WEAK } else { 0 };
            self.add(name, What::OtherData, flag::UNDEFINED | weak | hidden(name));
        }
        let i = self.by_name[name];
        (i, self.symbols[i as usize].what)
    }

    /// The slot of a function in the table the object would have.
    fn slot(&mut self, function: u32) -> u32 {
        let at = self.table.iter().position(|&f| f == function).unwrap_or_else(|| {
            self.table.push(function);
            self.table.len() - 1
        });
        at as u32 + 1
    }
}

/// Compiles a module of the C convention into an object file for a linker of
/// WebAssembly. What the module calls and does not define, the functions of
/// the C library included, is left to the linker.
///
/// The interface this thread said ([`ryvex_codegen::wasm::scoped`]) gives the
/// types of the functions of other objects and the names for the host, and
/// [`ryvex_codegen::pic`] the hidden symbols.
pub fn compile_object(m: &Module) -> Result<Vec<u8>> {
    let interface = ryvex_codegen::wasm::current();
    let mut module = m.clone();
    let destructors = destructors(&mut module);
    let module = prepare(&module, Form::Object)?;
    // No code of another compiler calls a function of several results, and
    // the code here does by its name alone: the table has no place for them.
    let taken = address_taken(&module);
    if let Some(f) = module
        .functions
        .iter()
        .find(|f| !f.extra_rets.is_empty() && (!f.linkage.is_local() || taken.contains(f.name.as_str())))
    {
        let why = "a function with several results that other code may call, in an object of WebAssembly";
        return Err(Error(format!("@{}: {why}", f.name)));
    }
    let imports = imports(&module, &interface)?;
    write(&module, &interface, imports, &bodies(&module, Form::Object)?, &destructors)
}

/// Takes the destructors of a module (`.fini_array`), and gives for each a
/// function that asks `__cxa_atexit` for it, with its priority. The last
/// asked is the first called.
fn destructors(m: &mut Module) -> Vec<(u16, String)> {
    let (mut out, mut added) = (vec![], vec![]);
    m.data.retain(|d| match structors(d) {
        Some((true, priority)) => {
            out.extend(d.relocs.iter().map(|r| (priority, r.symbol.clone())));
            false
        }
        _ => true,
    });
    for (i, (_, target)) in out.iter_mut().enumerate() {
        let call = format!("__ryvex_destructor.{i}");
        let mut f = Function::new(&call, vec![Type::Ptr], None);
        f.linkage = Linkage::Local;
        let mut b = Builder::new(&mut f);
        b.params();
        b.call(target.clone(), vec![], None);
        b.ret(None);
        added.push(f);
        let ask = format!("__ryvex_destructor.{i}.ask");
        let mut f = Function::new(&ask, vec![], None);
        f.linkage = Linkage::Local;
        let mut b = Builder::new(&mut f);
        let (function, zero, handle) = (b.addr(call), b.iconst(Type::Ptr, 0), b.addr("__dso_handle"));
        b.call("__cxa_atexit", vec![function, zero, handle], Some(Type::I32));
        b.ret(None);
        added.push(f);
        *target = ask;
    }
    m.functions.extend(added);
    out
}

/// The functions of other objects the module names, with their types: those
/// it calls and those it declares and takes the address of.
fn imports(m: &Module, interface: &Interface) -> Result<Vec<Import>> {
    let mut named: Vec<&str> = vec![];
    let mut seen = HashSet::new();
    let addresses = m.functions.iter().flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts).map(|&v| f.inst(v)));
    let addresses = addresses.filter_map(|i| if let Inst::Addr(s) = i { Some(s.as_str()) } else { None });
    let in_data = m.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str());
    let asked = m.used.iter().map(|u| u.symbol.as_str());
    for s in addresses.chain(in_data).chain(asked) {
        if !m.defines(s) && seen.insert(s) {
            named.push(s);
        }
    }
    // `scan` refuses the address of a symbol that nothing gives: the linker
    // tells it of an object.
    let known: HashMap<String, u32> = named.iter().map(|s| (s.to_string(), 0)).collect();
    let known = known.into_iter().chain(m.definitions().map(|(s, _)| (s.to_string(), 0))).collect();
    // A call by another name is one of a function of the module.
    let mut direct = m.clone();
    let aliases: HashMap<&str, &str> = m.aliases.iter().map(|a| (a.name.as_str(), a.target.as_str())).collect();
    for f in &mut direct.functions {
        for d in &mut f.insts {
            if let Inst::Call(callee, ..) = &mut d.inst
                && let Some(target) = aliases.get(callee.as_str())
            {
                *callee = target.to_string();
            }
        }
    }
    let mut out = scan(&direct, &known, Form::Object)?;
    for i in &out {
        if let Some(t) = declared(interface, &i.field)
            && t != i.ty
        {
            return Err(Error(format!(
                "@{} is called with {:?} -> {:?}, and declared with {:?} -> {:?}",
                i.field, i.ty.params, i.ty.results, t.params, t.results
            )));
        }
    }
    for s in named {
        if let Some(t) = declared(interface, s) {
            want_import(&mut out, s, t, "")?;
        }
    }
    Ok(out)
}

fn write(
    m: &Module,
    interface: &Interface,
    imports: Vec<Import>,
    bodies: &[ryvex_codegen::CompiledFunction],
    destructors: &[(u16, String)],
) -> Result<Vec<u8>> {
    let position = ryvex_codegen::pic::current();
    let hidden = |name: &str| if position.hidden.contains(name) { flag::HIDDEN } else { 0 };
    let weak: HashSet<&str> = m.weak_refs.iter().map(String::as_str).collect();
    let used: HashMap<&str, bool> = m.used.iter().map(|u| (u.symbol.as_str(), u.retain)).collect();
    let exports: HashMap<&str, &str> = interface.exports.iter().map(|(s, n)| (s.as_str(), n.as_str())).collect();
    let flags = |name: &str, linkage: Linkage| {
        let bound = match linkage {
            Linkage::Local => flag::LOCAL,
            Linkage::Weak | Linkage::Once => flag::WEAK,
            Linkage::Export => 0,
        };
        let kept = if used.contains_key(name) { flag::NO_STRIP } else { 0 };
        let exported = if exports.contains_key(name) { flag::EXPORTED } else { 0 };
        bound | kept | exported | hidden(name)
    };
    let mut o = Object { symbols: vec![], by_name: HashMap::new(), types: vec![], table: vec![] };

    // The functions: those of others, then those of the module.
    let import_types: Vec<u32> = imports.iter().map(|i| o.type_index(&i.ty)).collect();
    for (i, imp) in imports.iter().enumerate() {
        let host = interface.imports.contains_key(&imp.field);
        let bound = if weak.contains(imp.field.as_str()) { flag::WEAK } else { 0 };
        let own = if host { flag::EXPLICIT_NAME } else { 0 };
        o.add(&imp.field, What::Function(i as u32), flag::UNDEFINED | bound | own | hidden(&imp.field));
    }
    let first = imports.len() as u32;
    let types: Vec<u32> = m.functions.iter().map(|f| o.type_index(&signature(f))).collect();
    for (i, f) in m.functions.iter().enumerate() {
        o.add(&f.name, What::Function(first + i as u32), flags(&f.name, f.linkage));
    }

    // The data, each object in a segment of its own but those that are the
    // functions to call before `main`.
    let mut segments: Vec<&Data> = vec![];
    let mut constructors: Vec<(u16, String)> = vec![];
    for d in &m.data {
        if let Some((_, priority)) = structors(d) {
            constructors.extend(d.relocs.iter().map(|r| (priority, r.symbol.clone())));
            continue;
        }
        let n = segments.len() as u32;
        o.add(&d.name, What::Data(n, 0, d.size()), flags(&d.name, d.linkage));
        segments.push(d);
    }
    for a in &m.aliases {
        let target = o.by_name.get(&a.target).map(|&i| o.symbols[i as usize].what);
        let what = match target {
            Some(What::Function(i)) if a.offset == 0 => What::Function(i),
            Some(What::Data(n, at, size)) if a.offset <= size => What::Data(n, at + a.offset, size - a.offset),
            _ => return Err(Error(format!("@{}: another name of something that is no symbol", a.name))),
        };
        o.add(&a.name, what, flags(&a.name, a.linkage));
    }
    // The symbols the module only asks for.
    for u in &m.used {
        o.symbol(&u.symbol, &weak, &hidden);
    }

    // The addresses of the data of the object alone, which the linker
    // writes again.
    let mut addresses = vec![];
    let mut end = 0u64;
    for d in &segments {
        let at = end.next_multiple_of(d.align.max(1) as u64);
        end = at + d.size();
        if end > u32::MAX as u64 {
            return Err(Error("the data do not fit in the 4 GiB of wasm32 memory".into()));
        }
        addresses.push(at as u32);
    }
    let address = |what: What| match what {
        What::Data(n, at, _) => addresses[n as usize].wrapping_add(at as u32),
        _ => 0,
    };

    // The code.
    let mut code = vec![];
    let mut code_relocs: Vec<Reloc> = vec![];
    let mut calls_table = false;
    uleb(&mut code, bodies.len() as u64);
    for body in bodies {
        let bad = |r: &ryvex_codegen::CodeReloc| {
            Error(format!("@{}: a reference {:?} to `{}` in an object of WebAssembly", body.name, r.kind, r.symbol))
        };
        let inserted: usize = body.relocs.len() * 5;
        uleb(&mut code, (body.code.len() + inserted) as u64);
        let mut at = 0;
        for r in &body.relocs {
            let offset = r.offset as usize;
            if offset < at || offset > body.code.len() {
                return Err(bad(r));
            }
            code.extend_from_slice(&body.code[at..offset]);
            at = offset;
            let offset = code.len() as u32;
            let (kind, index, addend) = match r.kind {
                RelocKind::WasmFunction => {
                    let (index, what) = o.symbol(&r.symbol, &weak, &hidden);
                    let What::Function(function) = what else { return Err(bad(r)) };
                    uleb_padded(&mut code, function);
                    (reloc::FUNCTION_INDEX_LEB, index, 0)
                }
                RelocKind::WasmType => {
                    calls_table = true;
                    let index = o.type_index(&func::parse_type(&r.symbol).ok_or_else(|| bad(r))?);
                    uleb_padded(&mut code, index);
                    (reloc::TYPE_INDEX_LEB, index, 0)
                }
                RelocKind::WasmAddress => {
                    let (index, what) = o.symbol(&r.symbol, &weak, &hidden);
                    match what {
                        What::Function(function) if r.addend == 0 => {
                            let slot = o.slot(function);
                            sleb_padded(&mut code, slot as i32);
                            (reloc::TABLE_INDEX_SLEB, index, 0)
                        }
                        What::Data(..) | What::OtherData => {
                            let addend = i32::try_from(r.addend).map_err(|_| bad(r))?;
                            sleb_padded(&mut code, (address(what) as i32).wrapping_add(addend));
                            (reloc::MEMORY_ADDR_SLEB, index, r.addend)
                        }
                        _ => return Err(bad(r)),
                    }
                }
                RelocKind::WasmStackBottom if r.symbol == STACK_POINTER => {
                    if !o.by_name.contains_key(STACK_POINTER) {
                        o.add(STACK_POINTER, What::StackPointer, flag::UNDEFINED);
                    }
                    uleb_padded(&mut code, 0);
                    (reloc::GLOBAL_INDEX_LEB, o.by_name[STACK_POINTER], 0)
                }
                _ => return Err(bad(r)),
            };
            code_relocs.push(Reloc { kind, offset, index, addend });
        }
        code.extend_from_slice(&body.code[at..]);
    }

    // The data.
    let mut data = vec![];
    let mut data_relocs: Vec<Reloc> = vec![];
    uleb(&mut data, segments.len() as u64);
    for (d, &at) in segments.iter().zip(&addresses) {
        let mut bytes = d.bytes.clone();
        bytes.resize(d.size() as usize, 0);
        data.extend_from_slice(&[0, op::I32_CONST]);
        sleb(&mut data, at as i32 as i64);
        data.push(op::END);
        uleb(&mut data, bytes.len() as u64);
        let start = data.len();
        let mut relocs: Vec<&ryvex_ir::Reloc> = d.relocs.iter().collect();
        relocs.sort_by_key(|r| r.offset);
        for r in relocs {
            let bad = |what: &str| Error(format!("@{}: {what} of @{} at {}", d.name, r.symbol, r.offset));
            let p = r.offset as usize;
            let size = r.form.bytes() as usize;
            if p + size > bytes.len() {
                return Err(bad("an address past the end"));
            }
            let (index, what) = o.symbol(&r.symbol, &weak, &hidden);
            let (kind, value) = match (r.form, what) {
                (RelocForm::Abs32 | RelocForm::Abs64, What::Function(function)) if r.addend == 0 => {
                    (reloc::TABLE_INDEX_I32, o.slot(function))
                }
                (RelocForm::Abs32 | RelocForm::Abs64, What::Data(..) | What::OtherData) => {
                    (reloc::MEMORY_ADDR_I32, address(what).wrapping_add(r.addend as u32))
                }
                (RelocForm::Rel32, What::Data(..) | What::OtherData) => {
                    let here = at.wrapping_add(r.offset);
                    (reloc::MEMORY_ADDR_LOCREL_I32, address(what).wrapping_add(r.addend as u32).wrapping_sub(here))
                }
                _ => return Err(bad("a relocation that an object of WebAssembly does not have,")),
            };
            // The high half of 8 bytes is 0: an address has 32 bits.
            bytes[p..p + size].copy_from_slice(&(value as u64).to_le_bytes()[..size]);
            let addend = if kind == reloc::TABLE_INDEX_I32 { 0 } else { r.addend };
            data_relocs.push(Reloc { kind, offset: (start + p) as u32, index, addend });
        }
        data.extend_from_slice(&bytes);
    }

    // The functions to call before `main`, those that ask for destructors
    // after the others of their priority.
    constructors.extend(destructors.iter().cloned());
    constructors.sort_by_key(|c| c.0);
    let mut starts = vec![];
    for (priority, symbol) in &constructors {
        let (index, what) = o.symbol(symbol, &weak, &hidden);
        let plain = match what {
            What::Function(i) if i >= first => {
                signature(&m.functions[(i - first) as usize]) == FuncType { params: vec![], results: vec![] }
            }
            _ => false,
        };
        if !plain {
            return Err(Error(format!(
                "@{symbol}: a constructor that is not a function of the module without arguments"
            )));
        }
        starts.push((*priority, index));
    }

    let mut out = b"\0asm".to_vec();
    out.extend_from_slice(&1u32.to_le_bytes());
    // The number of each section, which the relocations name.
    let mut sections = 0;
    let mut put = |out: &mut Vec<u8>, id: u8, body: &[u8]| {
        section(out, id, body);
        sections += 1;
        sections - 1
    };

    let mut s = vec![];
    uleb(&mut s, o.types.len() as u64);
    for t in &o.types {
        t.encode(&mut s);
    }
    put(&mut out, 1, &s);

    let stack = o.by_name.contains_key(STACK_POINTER);
    let table = calls_table || !o.table.is_empty();
    let mut s = vec![];
    uleb(&mut s, (imports.len() + 1 + usize::from(stack) + usize::from(table)) as u64);
    name(&mut s, "env");
    name(&mut s, "__linear_memory");
    s.extend_from_slice(&[0x02, 0x00]);
    uleb(&mut s, end.div_ceil(crate::PAGE));
    for (imp, &t) in imports.iter().zip(&import_types) {
        let host = interface.imports.get(&imp.field);
        name(&mut s, host.and_then(|h| h.module.as_deref()).unwrap_or("env"));
        name(&mut s, host.and_then(|h| h.field.as_deref()).unwrap_or(&imp.field));
        s.push(0x00);
        uleb(&mut s, t as u64);
    }
    if stack {
        name(&mut s, "env");
        name(&mut s, STACK_POINTER);
        s.extend_from_slice(&[0x03, ValType::I32.byte(), 1]);
    }
    if table {
        name(&mut s, "env");
        name(&mut s, "__indirect_function_table");
        s.extend_from_slice(&[0x01, 0x70, 0x00]);
        uleb(&mut s, o.table.len() as u64 + u64::from(!o.table.is_empty()));
    }
    put(&mut out, 2, &s);

    let mut s = vec![];
    uleb(&mut s, types.len() as u64);
    for &t in &types {
        uleb(&mut s, t as u64);
    }
    put(&mut out, 3, &s);

    let shown: Vec<(&str, u32)> = (m.functions.iter().enumerate())
        .filter_map(|(i, f)| Some((*exports.get(f.name.as_str())?, first + i as u32)))
        .collect();
    if !shown.is_empty() {
        let mut s = vec![];
        uleb(&mut s, shown.len() as u64);
        for (n, index) in shown {
            name(&mut s, n);
            s.push(0);
            uleb(&mut s, index as u64);
        }
        put(&mut out, 7, &s);
    }

    if !o.table.is_empty() {
        let mut s = vec![1, 0x00, op::I32_CONST, 1, op::END];
        uleb(&mut s, o.table.len() as u64);
        for &f in &o.table {
            uleb(&mut s, f as u64);
        }
        put(&mut out, 9, &s);
    }

    let code_section = put(&mut out, 10, &code);
    let data_section = (!segments.is_empty()).then(|| put(&mut out, 11, &data));

    let mut s = vec![];
    name(&mut s, "linking");
    // The version of the format.
    uleb(&mut s, 2);
    let mut table = vec![];
    uleb(&mut table, o.symbols.len() as u64);
    for symbol in &o.symbols {
        let undefined = symbol.flags & flag::UNDEFINED != 0;
        table.push(match symbol.what {
            What::Function(_) => 0,
            What::Data(..) | What::OtherData => 1,
            What::StackPointer => 2,
        });
        uleb(&mut table, symbol.flags as u64);
        match symbol.what {
            What::Function(i) => {
                uleb(&mut table, i as u64);
                if !undefined || symbol.flags & flag::EXPLICIT_NAME != 0 {
                    name(&mut table, &symbol.name);
                }
            }
            What::Data(n, at, size) => {
                name(&mut table, &symbol.name);
                uleb(&mut table, n as u64);
                uleb(&mut table, at);
                uleb(&mut table, size);
            }
            What::OtherData => name(&mut table, &symbol.name),
            What::StackPointer => uleb(&mut table, 0),
        }
    }
    section(&mut s, 8, &table);
    if !segments.is_empty() {
        let mut info = vec![];
        uleb(&mut info, segments.len() as u64);
        for d in &segments {
            name(&mut info, &segment_name(d));
            uleb(&mut info, d.align.max(1).trailing_zeros() as u64);
            // The linker keeps it, as it is asked.
            uleb(&mut info, if used.get(d.name.as_str()) == Some(&true) { 4 } else { 0 });
        }
        section(&mut s, 5, &info);
    }
    if !starts.is_empty() {
        let mut calls = vec![];
        uleb(&mut calls, starts.len() as u64);
        for (priority, index) in starts {
            uleb(&mut calls, priority as u64);
            uleb(&mut calls, index as u64);
        }
        section(&mut s, 6, &calls);
    }
    put(&mut out, 0, &s);

    for (title, of, relocs) in
        [("reloc.CODE", Some(code_section), &code_relocs), ("reloc.DATA", data_section, &data_relocs)]
    {
        let Some(of) = of.filter(|_| !relocs.is_empty()) else { continue };
        let mut s = vec![];
        name(&mut s, title);
        uleb(&mut s, of as u64);
        uleb(&mut s, relocs.len() as u64);
        for r in relocs {
            s.push(r.kind);
            uleb(&mut s, r.offset as u64);
            uleb(&mut s, r.index as u64);
            if matches!(r.kind, reloc::MEMORY_ADDR_SLEB | reloc::MEMORY_ADDR_I32 | reloc::MEMORY_ADDR_LOCREL_I32) {
                sleb(&mut s, r.addend);
            }
        }
        put(&mut out, 0, &s);
    }

    let mut s = vec![];
    name(&mut s, "target_features");
    let mut features = vec!["mutable-globals", "nontrapping-fptoint", "sign-ext"];
    if o.types.iter().any(|t| t.results.len() > 1) {
        features.insert(0, "multivalue");
    }
    uleb(&mut s, features.len() as u64);
    for f in features {
        s.push(b'+');
        name(&mut s, f);
    }
    put(&mut out, 0, &s);
    Ok(out)
}

/// The name of the segment of a data object: that of its section, else one
/// by which the linker puts it with those of its kind.
fn segment_name(d: &Data) -> String {
    match &d.section {
        Some(s) => s.clone(),
        None if !d.writable => format!(".rodata.{}", d.name),
        None if d.bytes.iter().all(|&b| b == 0) && d.relocs.is_empty() => format!(".bss.{}", d.name),
        None => format!(".data.{}", d.name),
    }
}
