//! The WebAssembly backend of RYVEX: compiles a module of the IR into a
//! complete `.wasm` binary (WebAssembly 2.0: multi-value results, sign
//! extension, non-trapping conversions and bulk memory), written byte by byte.
//!
//! # The machine
//!
//! - Values: `i8`, `i16` and `i32` are wasm `i32`s, kept zero-extended to
//!   their width; `i64`, `f32` and `f64` are themselves. A `ptr` is an `i32`
//!   (wasm32 addresses), but takes 8 bytes in memory, as in the IR: loads and
//!   stores of pointers read and write 64 bits, and the relocations of data
//!   objects are 8-byte little-endian addresses.
//! - Memory: one memory, exported as `memory`. Address 0 and the first
//!   [`DATA_BASE`] bytes stay unused; the data objects follow, then the stack
//!   ([`STACK_SIZE`] bytes, growing down from its top), then the heap, whose
//!   start is exported as the global `__heap_base`.
//! - Frames: the stack pointer is the mutable global 0. A function with slots
//!   lowers it on entry by the size of its frame (trapping if the stack
//!   overflows) and puts it back before every return.
//! - Functions: every function of the module is in the table, at its index in
//!   the module plus one (0 stays a null address): the address of a function
//!   is its index in the table, and `call_ind` is a `call_indirect` with the
//!   signature its arguments and first result imply. For a function with
//!   several results, the table holds a function that calls it, gives its
//!   first result and leaves result `n` of wasm type `t` in a mutable global
//!   of its own, where `call_ind` reads it: a call need not name every
//!   result of its callee. A `call_ind` without a result is a
//!   `call_indirect` on a second table, present when the module has such a
//!   call: there, at the same index, a function whose address is taken and
//!   that gives results is a function that calls it and drops them, so that
//!   a call through a pointer may ignore what its callee returns, as it does
//!   on the other targets. `main` and every function
//!   with export linkage are exported under their names.
//! - The host: `sys write` calls the import `env.write(fd: i32, ptr: i32,
//!   len: i64) -> i64`, `sys exit` calls `env.exit(code: i32)`, then traps if
//!   it returns. A call to a function the module does not define (after the
//!   memory functions of [`ryvex_codegen::runtime`] are added) imports it from
//!   `env`, with the signature of the call.
//! - Traps: division by zero and signed overflow trap, as in the IR; `trap`
//!   is `unreachable`. Float to integer conversions saturate, NaN giving 0.
//!
//! The control flow of each function is rebuilt into structured constructs;
//! the private `func` module explains how.
//!
//! # Function by function
//!
//! Each function is compiled alone, into a body that holds references to
//! the module instead of its indices and addresses (the `Wasm` kinds of
//! [`ryvex_codegen::RelocKind`]); the module is then put together, and the
//! references written, in the order of the functions. A build with a cache
//! ([`ryvex_ir::reuse`]) so keeps the body of each function
//! ([`ryvex_codegen::reuse`]): an edit compiles again the functions it
//! changed, not the module, and the module is the same, byte for byte, as a
//! clean build. The function types the bodies name enter the type section
//! in that order too, as they did when the bodies were written in place.

//! # Modules of C
//!
//! A module whose [`ryvex_codegen::wasm::Interface`] says `c` (LLVM IR for
//! wasm32) follows the C convention of WebAssembly instead: a size given to
//! `memcpy` is an `i32`, a slot holds anything at first, a call through a
//! pointer is one of the type it says (the machine stops at another), the
//! imports and the exports have the names their functions ask for, a hidden
//! function is not exported, and the data that is exported is, as a constant
//! global of its address. The addresses that linkers define (`__heap_base`,
//! `__data_end`, `__stack_low`...) are there. [`compile_object`] writes such
//! a module as an object file, for a linker.

pub mod encode;
mod entries;
mod func;
mod object;
mod tidy;

pub use object::compile_object;

use encode::{FuncType, ValType, name, op, section, sleb, uleb};
use func::Form;
use ryvex_codegen::reuse::Reuse;
use ryvex_codegen::wasm::Interface;
use ryvex_codegen::{CodeReloc, CompiledFunction, Error, RelocKind, Result};
use ryvex_ir::{Function, Inst, Linkage, Module, SysOp, Type};
use std::collections::HashMap;

/// The global of the stack pointer.
pub(crate) const SP_GLOBAL: u32 = 0;

/// The table of the calls through a pointer that take no result.
pub(crate) const VOID_TABLE: u32 = 1;

/// The address of the first data object; the bytes below stay unused, so
/// that small addresses (null) are never valid data.
pub const DATA_BASE: u32 = 1024;
/// The size of the stack of the slots, in bytes.
pub const STACK_SIZE: u32 = 1 << 20;
/// The memory reserved for a heap after the stack, in bytes.
pub const HEAP_SIZE: u32 = 1 << 20;
const PAGE: u64 = 65536;

/// The layout of the memory of a module of C, for the optimizer: pointers of
/// 4 bytes, where a module of the IR of RYVEX has 8.
pub const C_LAYOUT: ryvex_ir::DataLayout = ryvex_ir::DataLayout::ILP32;

/// The wasm type of an IR type.
pub fn valtype(t: Type) -> ValType {
    match t {
        Type::I8 | Type::I16 | Type::I32 | Type::Ptr => ValType::I32,
        Type::I64 => ValType::I64,
        Type::F32 => ValType::F32,
        Type::F64 => ValType::F64,
        Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
    }
}

/// The wasm signature of a function of the IR.
pub fn signature(f: &Function) -> FuncType {
    FuncType { params: f.params.iter().map(|&t| valtype(t)).collect(), results: func::results(f) }
}

/// Where the data objects, the stack and the heap are in linear memory.
#[derive(Clone, Debug, PartialEq)]
pub struct Layout {
    /// The address of every data object, and the table index of every
    /// function.
    pub symbols: HashMap<String, u32>,
    /// The bytes of memory from [`DATA_BASE`], relocations applied.
    pub image: Vec<u8>,
    /// The lowest address of the stack; the stack pointer never goes below.
    pub stack_bottom: u32,
    /// The initial stack pointer.
    pub stack_top: u32,
    /// The first address after the stack, free for a heap.
    pub heap_base: u32,
    /// The initial size of memory, in 64 KiB pages.
    pub pages: u32,
}

/// Lays out the data objects from [`DATA_BASE`], each at its alignment and
/// followed by one zero byte that keeps it apart from the next, and writes the
/// addresses of their relocations.
pub fn layout(m: &Module) -> Result<Layout> {
    layout_with(m, &[], false)
}

/// [`layout`], with a slot of the table for each of the functions `imported`
/// whose address the module takes, after its own, and the addresses that
/// linkers define for the programs of `c`, where the module names them.
fn layout_with(m: &Module, imported: &[String], c: bool) -> Result<Layout> {
    let mut symbols = HashMap::new();
    for (i, f) in m.functions.iter().map(|f| &f.name).chain(imported).enumerate() {
        symbols.insert(f.clone(), i as u32 + 1);
    }
    // The image holds the bytes up to the last object that has some: the
    // zeros after them ([`ryvex_ir::Data::zeros`]) are the memory as it is.
    let mut image: Vec<u8> = vec![];
    let mut end = 0u64;
    let mut at = vec![];
    for d in &m.data {
        let align = d.align.max(1) as u64;
        let off = (DATA_BASE as u64 + end).next_multiple_of(align) - DATA_BASE as u64;
        end = off + d.size() + 1;
        if DATA_BASE as u64 + end > u32::MAX as u64 {
            return Err(Error("the data do not fit in the 4 GiB of wasm32 memory".into()));
        }
        at.push(off as usize);
        symbols.insert(d.name.clone(), DATA_BASE + off as u32);
        if !d.bytes.is_empty() {
            image.resize(off as usize, 0);
            image.extend_from_slice(&d.bytes);
        }
    }
    let stack_bottom = (DATA_BASE as u64 + end).next_multiple_of(16);
    let stack_top = stack_bottom + STACK_SIZE as u64;
    let heap_base = stack_top;
    let pages = (heap_base + HEAP_SIZE as u64).div_ceil(PAGE);
    if pages > 65536 {
        return Err(Error("the data do not fit in the 4 GiB of wasm32 memory".into()));
    }
    if c {
        for (name, address) in [
            ("__global_base", DATA_BASE as u64),
            ("__data_end", DATA_BASE as u64 + end),
            ("__stack_low", stack_bottom),
            ("__stack_high", stack_top),
            ("__heap_base", heap_base),
            // The end of 4 GiB is no address: the last one is given.
            ("__heap_end", (pages * PAGE).min(u32::MAX as u64)),
            ("__dso_handle", DATA_BASE as u64),
        ] {
            symbols.entry(name.to_string()).or_insert(address as u32);
        }
    }
    for (d, &off) in m.data.iter().zip(&at) {
        for r in &d.relocs {
            let Some(&target) = symbols.get(&r.symbol) else {
                return Err(Error(format!("@{}: @{} is not defined", d.name, r.symbol)));
            };
            if matches!(r.form, ryvex_ir::RelocForm::Prel31 | ryvex_ir::RelocForm::Needs) {
                return Err(Error(format!("@{}: a relocation of the unwinding tables of ARM", d.name)));
            }
            if r.form == ryvex_ir::RelocForm::ImageRel32 {
                return Err(Error(format!("@{}: an address relative to the image of a Windows executable", d.name)));
            }
            if r.form == ryvex_ir::RelocForm::GotRel32 {
                return Err(Error(format!("@{}: an entry of the global offset table of Mach-O", d.name)));
            }
            let p = off + r.offset as usize;
            let size = r.form.bytes() as usize;
            if p + size > off + d.bytes.len() {
                return Err(Error(format!("@{}: an address at {} runs past its end", d.name, r.offset)));
            }
            let mut value = (target as u64).wrapping_add(r.addend as u64);
            if r.form == ryvex_ir::RelocForm::Rel32 {
                value = value.wrapping_sub(DATA_BASE as u64 + p as u64);
            }
            image[p..p + size].copy_from_slice(&value.to_le_bytes()[..size]);
        }
    }
    Ok(Layout {
        symbols,
        image,
        stack_bottom: stack_bottom as u32,
        stack_top: stack_top as u32,
        heap_base: heap_base as u32,
        pages: pages as u32,
    })
}

/// A function the module imports from the host.
#[derive(Clone, Debug)]
pub(crate) struct Import {
    /// The symbol the module calls.
    pub field: String,
    pub ty: FuncType,
    /// The module of the host it is in, `env` when nothing says it.
    pub module: Option<String>,
    /// Its name there, when it is not the symbol.
    pub name: Option<String>,
}

/// What the references of the bodies of the functions are written with.
pub(crate) struct Ctx<'m> {
    /// The wasm index of each function of the module.
    pub functions: HashMap<&'m str, u32>,
    pub imports: Vec<Import>,
    /// The wasm index of each import, by field name.
    pub import_index: HashMap<String, u32>,
    pub symbols: HashMap<String, u32>,
    pub types: Vec<FuncType>,
    type_map: HashMap<FuncType, u32>,
    /// The global that holds result `n` (from 1), of wasm type `t`, of a
    /// function with several results called through the table.
    pub extra_globals: HashMap<(u32, ValType), u32>,
    pub stack_bottom: u32,
}

impl Ctx<'_> {
    /// The index of a function type, added to the type section if new.
    pub fn type_index(&mut self, t: FuncType) -> u32 {
        if let Some(&i) = self.type_map.get(&t) {
            return i;
        }
        let i = self.types.len() as u32;
        self.types.push(t.clone());
        self.type_map.insert(t, i);
        i
    }
}

/// Adds an import, or checks that an earlier one has the same signature.
fn want_import(imports: &mut Vec<Import>, field: &str, ty: FuncType, who: &str) -> Result<()> {
    match imports.iter().find(|i| i.field == field) {
        Some(i) if i.ty != ty => Err(Error(format!(
            "@{who}: @{field} is called with {:?} -> {:?}, elsewhere with {:?} -> {:?}",
            ty.params, ty.results, i.ty.params, i.ty.results
        ))),
        Some(_) => Ok(()),
        None => {
            imports.push(Import { field: field.into(), ty, module: None, name: None });
            Ok(())
        }
    }
}

/// Finds the imports the module needs, and checks the symbols it names.
fn scan(m: &Module, symbols: &HashMap<String, u32>, form: Form) -> Result<Vec<Import>> {
    let mut imports = vec![];
    for f in &m.functions {
        ryvex_codegen::results::refuse_convs(f, "WebAssembly", &[])?;
        let results = func::call_results(f);
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            match f.inst(v) {
                Inst::Call(callee, args, _) => match m.function(callee) {
                    Some(g) => {
                        let types: Vec<Type> = args.iter().map(|&a| f.value_type(a)).collect();
                        if types != g.params {
                            return Err(Error(format!("@{}: {v} calls @{callee} with other arguments", f.name)));
                        }
                    }
                    None if m.data_object(callee).is_some() => {
                        return Err(Error(format!("@{}: {v} calls @{callee}, which is data", f.name)));
                    }
                    None if form != Form::Ir && func::memory_operation(callee).is_some() => {
                        let ty = func::implied_signature(f, v, args, &results)?;
                        let taken = (callee == ryvex_codegen::wasm::MEMORY_GROW) as usize;
                        if ty.params != [ValType::I32][..taken] || ty.results != [ValType::I32] {
                            return Err(Error(format!("@{}: {v} calls @{callee} with another type", f.name)));
                        }
                    }
                    None => want_import(&mut imports, callee, func::implied_signature(f, v, args, &results)?, &f.name)?,
                },
                Inst::CallInd(_, args, _) => {
                    func::implied_signature(f, v, args, &results)?;
                }
                Inst::Sys(op, _) if form == Form::Object => {
                    return Err(Error(format!("@{}: {v}: sys {op} in an object of WebAssembly", f.name)));
                }
                Inst::Sys(SysOp::Write, _) => {
                    let ty = FuncType {
                        params: vec![ValType::I32, ValType::I32, ValType::I64],
                        results: vec![ValType::I64],
                    };
                    want_import(&mut imports, "write", ty, &f.name)?
                }
                Inst::Sys(SysOp::Exit, _) => want_import(
                    &mut imports,
                    "exit",
                    FuncType { params: vec![ValType::I32], results: vec![] },
                    &f.name,
                )?,
                Inst::Sys(op, _) => {
                    return Err(Error(format!(
                        "@{}: {v}: sys {op} has no host function in WebAssembly (only write and exit)",
                        f.name
                    )));
                }
                Inst::Addr(s) if !symbols.contains_key(s) => {
                    return Err(Error(format!("@{}: {v} takes the address of @{s}, which is not defined", f.name)));
                }
                _ => {}
            }
        }
    }
    Ok(imports)
}

/// The globals of the further results of functions called through the
/// table, after the stack pointer and the start of the heap.
fn extra_globals(m: &Module) -> HashMap<(u32, ValType), u32> {
    let mut out = HashMap::new();
    for f in &m.functions {
        for (n, &t) in f.extra_rets.iter().enumerate() {
            let next = 2 + out.len() as u32;
            out.entry((n as u32 + 1, valtype(t))).or_insert(next);
        }
    }
    out
}

/// Compiles a module into a WebAssembly binary.
///
/// The memory functions of [`ryvex_codegen::runtime`] the module calls
/// without defining are added to it first; other undefined functions are
/// imported from `env`. The module is verified: an ill-formed one gives an
/// error.
///
/// The interface this thread said ([`ryvex_codegen::wasm::scoped`]) tells
/// whether the module is one of C, and the names it has for its host.
pub fn compile_module(m: &Module) -> Result<Vec<u8>> {
    let interface = ryvex_codegen::wasm::current();
    let form = if interface.c { Form::C } else { Form::Ir };
    let module = prepare(m, form)?;
    let (layout, imports) = place(&module, &interface, form)?;
    let bodies = bodies(&module, form)?;
    assemble(&module, layout, imports, &bodies, &interface)
}

/// The layout of a prepared module and its imports.
fn place(m: &Module, interface: &Interface, form: Form) -> Result<(Layout, Vec<Import>)> {
    if form == Form::Ir {
        let layout = layout(m)?;
        let imports = scan(m, &layout.symbols, form)?;
        return Ok((layout, imports));
    }
    if let Some(d) = m.data.iter().find(|d| structors(d).is_some()) {
        return Err(Error(format!(
            "@{}: a constructor or a destructor of `{}`, which nothing calls in a module without `main`: write an \
             object (`--object`) and link it with wasm-ld",
            d.name,
            d.section.as_deref().unwrap_or_default()
        )));
    }
    // The functions of the host whose address is taken.
    let mut taken: Vec<String> = vec![];
    let addresses = m.functions.iter().flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts).map(|&v| f.inst(v)));
    let addresses = addresses.filter_map(|i| if let Inst::Addr(s) = i { Some(s) } else { None });
    for s in addresses.chain(m.data.iter().flat_map(|d| &d.relocs).map(|r| &r.symbol)) {
        if interface.declared.contains_key(s) && !m.defines(s) && !taken.contains(s) {
            taken.push(s.clone());
        }
    }
    let layout = layout_with(m, &taken, true)?;
    let mut imports = scan(m, &layout.symbols, form)?;
    for s in &taken {
        want_import(&mut imports, s, declared(interface, s).expect("declared"), "")?;
    }
    for i in &mut imports {
        if let Some(name) = interface.imports.get(&i.field) {
            i.module = name.module.clone();
            i.name = name.field.clone();
        }
    }
    Ok((layout, imports))
}

/// The type of a function the module declares.
fn declared(interface: &Interface, name: &str) -> Option<FuncType> {
    let of = |types: &[Type]| types.iter().map(|&t| valtype(t)).collect();
    let (params, results) = interface.declared.get(name)?;
    Some(FuncType { params: of(params), results: of(results) })
}

/// What a data object for the startup code holds
/// ([`ryvex_codegen::elf::structors_of_section`]).
fn structors(d: &ryvex_ir::Data) -> Option<(bool, u16)> {
    ryvex_codegen::elf::structors_of_section(d.section.as_deref()?)
}

/// The bodies of the functions of a module, each with its references to
/// the module (see [the module](self)), as [`compile_module`] makes them
/// before it puts the module together: what a worker of a distributed build
/// compiles. Kept by the cache of the build, or taken from it.
pub fn compile_functions(m: &Module) -> Result<Vec<CompiledFunction>> {
    let interface = ryvex_codegen::wasm::current();
    let form = if interface.c { Form::C } else { Form::Ir };
    let module = prepare(m, form)?;
    place(&module, &interface, form)?;
    bodies(&module, form)
}

/// The module with the memory functions it calls (and `fma` and `fmaf`
/// of the runtime where it has a fused multiplication-addition), verified,
/// its vectors computed lane by lane (WebAssembly has vectors of its own,
/// which RYVEX does not use).
///
/// An object calls these functions from its linker, which tells what may be
/// absent too.
fn prepare(m: &Module, form: Form) -> Result<Module> {
    let mut module = m.clone();
    if let Some(i) = m.ifuncs.first() {
        return Err(Error(format!("@{}: a function the loader chooses (`ifunc`) is not one of WebAssembly", i.name)));
    }
    match form {
        Form::Ir => ryvex_codegen::runtime::link_into(&mut module)?,
        Form::C => ryvex_codegen::runtime::link_into_32(&mut module)?,
        Form::Object => {
            if let Some(narrowed) = ryvex_codegen::runtime::narrow_sizes(&module) {
                module = narrowed;
            }
        }
    }
    ryvex_ir::verify::module(&module)?;
    // Nothing links the module with others: its definitions are those of
    // the program, and what may be absent is, but for what the host gives.
    if form != Form::Object {
        module = ryvex_codegen::weak::alone(&module, &|_| false).into_owned();
    }
    // The host calls a function exported under another name too: it is not
    // one of this module alone.
    for a in module.aliases.iter().filter(|a| a.linkage.is_kept() && form == Form::Ir) {
        if let Some(f) = module.functions.iter_mut().find(|f| f.name == a.target && f.linkage.is_local()) {
            f.linkage = Linkage::Once;
        }
    }
    for f in &mut module.functions {
        // Before the vectors, which an empty statement may have.
        if let std::borrow::Cow::Owned(g) = ryvex_codegen::asm::barriers(f, "WebAssembly", false)? {
            *f = g;
        }
        if let std::borrow::Cow::Owned(g) = ryvex_codegen::prepare::without_vectors(f)? {
            *f = g;
        }
        if let std::borrow::Cow::Owned(g) = ryvex_codegen::bits::expand(f, false, &|op, _| op != ryvex_ir::UnOp::Bswap)
        {
            *f = g;
        }
        // The high half of a product of two `i64`.
        if let std::borrow::Cow::Owned(g) = ryvex_codegen::products::expand(f, &|_| false) {
            *f = g;
        }
        // `fround` (the others are `f64.floor`, `f64.ceil`, `f64.trunc`,
        // `f64.nearest`, which is `frint` too: WebAssembly has no other
        // rounding mode).
        if let std::borrow::Cow::Owned(g) = ryvex_codegen::rounding::expand(f, &|op, _| op != ryvex_ir::UnOp::FRound) {
            *f = g;
        }
        // WebAssembly has no fused multiplication-addition: `fma` is
        // called, that of RYVEX's runtime, in the module.
        if let std::borrow::Cow::Owned(g) = ryvex_codegen::fma::expand(f, &|_| false) {
            *f = g;
        }
    }
    Ok(module)
}

/// The body of every function of `m`: kept by an earlier build, or compiled
/// (and kept). The cache is that of this thread; the bodies are compiled on
/// another, of a large stack: the construction of the control flow recurses
/// along the dominator tree.
fn bodies(m: &Module, form: Form) -> Result<Vec<CompiledFunction>> {
    let reuse = Reuse::new(m, form.backend());
    let found: Vec<_> = m.functions.iter().map(|f| reuse.find_plain(f)).collect();
    let missing: Vec<&Function> = m
        .functions
        .iter()
        .zip(&found)
        .filter(|(_, found)| !matches!(found, Some((_, Some(_)))))
        .map(|(f, _)| f)
        .collect();
    let compiled = if missing.is_empty() {
        vec![]
    } else {
        let defined: HashMap<&str, &Function> = m.functions.iter().map(|f| (f.name.as_str(), f)).collect();
        on_large_stack(|| missing.iter().map(|f| func::compile(&defined, f, form)).collect::<Result<Vec<_>>>())?
    };
    let mut compiled = compiled.into_iter();
    let mut out = Vec::with_capacity(m.functions.len());
    for (f, found) in m.functions.iter().zip(found) {
        let code = match found {
            Some((_, Some(code))) => code,
            found => {
                let code = compiled.next().expect("a body for each function not kept");
                if let Some((key, None)) = found {
                    reuse.keep_plain(&key, f, &code);
                }
                code
            }
        };
        out.push(code);
    }
    Ok(out)
}

/// Runs `work` on a thread with a stack of 512 MiB.
fn on_large_stack<R: Send>(work: impl FnOnce() -> Result<R> + Send) -> Result<R> {
    std::thread::scope(|s| {
        let worker = std::thread::Builder::new()
            .name("ryvex-wasm".into())
            .stack_size(512 << 20)
            .spawn_scoped(s, work)
            .map_err(|e| Error(format!("cannot start the compilation: {e}")))?;
        worker.join().unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

/// The body of a function with its references to the module written.
fn resolve(cx: &mut Ctx, body: &CompiledFunction) -> Result<Vec<u8>> {
    let bad = |r: &CodeReloc| {
        Error(format!("@{}: a reference {:?} to `{}` that the module does not have", body.name, r.kind, r.symbol))
    };
    let mut out = Vec::with_capacity(body.code.len() + 2 * body.relocs.len());
    let mut at = 0;
    for r in &body.relocs {
        let offset = r.offset as usize;
        if offset < at || offset > body.code.len() {
            return Err(bad(r));
        }
        out.extend_from_slice(&body.code[at..offset]);
        at = offset;
        let symbol = r.symbol.as_str();
        match r.kind {
            RelocKind::WasmFunction => {
                let index = cx.functions.get(symbol).or_else(|| cx.import_index.get(symbol));
                uleb(&mut out, *index.ok_or_else(|| bad(r))? as u64);
            }
            RelocKind::WasmImport => uleb(&mut out, *cx.import_index.get(symbol).ok_or_else(|| bad(r))? as u64),
            RelocKind::WasmType => {
                let t = func::parse_type(symbol).ok_or_else(|| bad(r))?;
                let index = cx.type_index(t);
                uleb(&mut out, index as u64);
            }
            RelocKind::WasmAddress => {
                let address = *cx.symbols.get(symbol).ok_or_else(|| bad(r))? as i64;
                sleb(&mut out, address.wrapping_add(r.addend) as i32 as i64);
            }
            RelocKind::WasmStackBottom => sleb(&mut out, cx.stack_bottom as i32 as i64),
            RelocKind::WasmResultGlobal => {
                let t = ValType::parse(symbol).ok_or_else(|| bad(r))?;
                let n = u32::try_from(r.addend).map_err(|_| bad(r))?;
                match cx.extra_globals.get(&(n, t)) {
                    Some(&g) => {
                        out.push(op::GLOBAL_GET);
                        uleb(&mut out, g as u64);
                    }
                    // No function gives such a result.
                    None => func::zero(&mut out, t),
                }
            }
            _ => return Err(bad(r)),
        }
    }
    out.extend_from_slice(&body.code[at..]);
    Ok(out)
}

/// The functions whose address the module takes, in its code or its data:
/// those a call through a pointer may reach.
fn address_taken(m: &Module) -> std::collections::HashSet<&str> {
    let mut out = std::collections::HashSet::new();
    for f in &m.functions {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Addr(s) = f.inst(v) {
                out.insert(s.as_str());
            }
        }
    }
    out.extend(m.data.iter().flat_map(|d| &d.relocs).map(|r| r.symbol.as_str()));
    out
}

/// Puts the module together from the bodies of its functions.
fn assemble(
    m: &Module,
    layout: Layout,
    imports: Vec<Import>,
    bodies: &[CompiledFunction],
    interface: &Interface,
) -> Result<Vec<u8>> {
    let c = interface.c;
    let position = ryvex_codegen::pic::current();
    let hidden = |name: &str| c && position.hidden.contains(name);
    let nimports = imports.len() as u32;
    let mut cx = Ctx {
        functions: m.functions.iter().enumerate().map(|(i, f)| (f.name.as_str(), nimports + i as u32)).collect(),
        import_index: imports.iter().enumerate().map(|(i, imp)| (imp.field.clone(), i as u32)).collect(),
        imports,
        symbols: layout.symbols.clone(),
        types: vec![],
        type_map: HashMap::new(),
        extra_globals: extra_globals(m),
        stack_bottom: layout.stack_bottom,
    };
    let import_types: Vec<u32> = cx.imports.clone().into_iter().map(|i| cx.type_index(i.ty)).collect();
    let mut func_types: Vec<u32> = m.functions.iter().map(|f| cx.type_index(signature(f))).collect();
    let exported =
        |f: &Function| f.linkage.is_kept() && !hidden(&f.name) || f.name == "main" || c && f.name == "__main_argc_argv";
    let mut bodies = bodies.iter().map(|b| resolve(&mut cx, b)).collect::<Result<Vec<_>>>()?;
    // The functions the table holds for those with several results, after
    // the functions of the module; the table entry of each function.
    let mut thunks = vec![];
    let mut entries: Vec<u32> = vec![];
    for (i, f) in m.functions.iter().enumerate() {
        if f.extra_rets.is_empty() {
            entries.push(nimports + i as u32);
            continue;
        }
        let ty = FuncType { params: signature(f).params, results: f.ret.map(valtype).into_iter().collect() };
        func_types.push(cx.type_index(ty));
        bodies.push(func::thunk(&cx, nimports + i as u32, f));
        entries.push(nimports + m.functions.len() as u32 + thunks.len() as u32);
        thunks.push((f, "indirect"));
    }
    // The second table, for the calls through a pointer that take no
    // result: a function that gives none is there itself, one that gives
    // some and whose address is taken is called by a function that drops
    // them. The others are never called through a pointer.
    let void_entries: Option<Vec<u32>> = (!c && m.functions.iter().any(func::has_void_call_ind)).then(|| {
        let taken = address_taken(m);
        let mut out = vec![];
        for (i, f) in m.functions.iter().enumerate() {
            if func::results(f).is_empty() || !taken.contains(f.name.as_str()) {
                out.push(nimports + i as u32);
                continue;
            }
            let ty = FuncType { params: signature(f).params, results: vec![] };
            func_types.push(cx.type_index(ty));
            bodies.push(func::void_thunk(nimports + i as u32, f));
            out.push(nimports + m.functions.len() as u32 + thunks.len() as u32);
            thunks.push((f, "void"));
        }
        out
    });

    let mut out = b"\0asm".to_vec();
    out.extend_from_slice(&1u32.to_le_bytes());

    let mut s = vec![];
    uleb(&mut s, cx.types.len() as u64);
    for t in &cx.types {
        t.encode(&mut s);
    }
    section(&mut out, 1, &s);

    if !cx.imports.is_empty() {
        let mut s = vec![];
        uleb(&mut s, cx.imports.len() as u64);
        for (imp, &t) in cx.imports.iter().zip(&import_types) {
            name(&mut s, imp.module.as_deref().unwrap_or("env"));
            name(&mut s, imp.name.as_deref().unwrap_or(&imp.field));
            s.push(0x00);
            uleb(&mut s, t as u64);
        }
        section(&mut out, 2, &s);
    }

    let mut s = vec![];
    uleb(&mut s, func_types.len() as u64);
    for &t in &func_types {
        uleb(&mut s, t as u64);
    }
    section(&mut out, 3, &s);

    // The functions of the host whose address is taken, at the slots
    // `layout_with` gave them.
    let mut of_host: Vec<(u32, u32)> = vec![];
    if c {
        let taken = cx.imports.iter().enumerate().filter_map(|(i, imp)| Some((*cx.symbols.get(&imp.field)?, i as u32)));
        of_host.extend(taken);
        of_host.sort_unstable();
        entries.extend(of_host.iter().map(|&(_, i)| i));
    }

    // The tables: entry 0 null, then every function.
    let table_size = entries.len() as u64 + 1;
    let tables = 1 + u8::from(void_entries.is_some());
    let mut s = vec![tables];
    for _ in 0..tables {
        s.extend_from_slice(&[0x70, 0x01]);
        uleb(&mut s, table_size);
        uleb(&mut s, table_size);
    }
    section(&mut out, 4, &s);

    let mut s = vec![1, 0x00];
    uleb(&mut s, layout.pages as u64);
    section(&mut out, 5, &s);

    // Globals: the stack pointer, the start of the heap, then the further
    // results of the functions called through the table, zero at first.
    //
    // Then the addresses of the data that a module of C shows its host.
    let shown = |name: &str, linkage: Linkage| c && linkage.is_kept() && !hidden(name);
    let mut addresses: Vec<(&str, u32)> = vec![];
    for d in m.data.iter().filter(|d| shown(&d.name, d.linkage)) {
        addresses.push((&d.name, cx.symbols[&d.name]));
    }
    for a in m.aliases.iter().filter(|a| shown(&a.name, a.linkage) && m.data_object(&a.target).is_some()) {
        addresses.push((&a.name, cx.symbols[&a.target].wrapping_add(a.offset as u32)));
    }
    let mut s = vec![];
    uleb(&mut s, (2 + cx.extra_globals.len() + addresses.len()) as u64);
    for (mutable, value) in [(1u8, layout.stack_top), (0, layout.heap_base)] {
        s.extend_from_slice(&[ValType::I32.byte(), mutable, encode::op::I32_CONST]);
        sleb(&mut s, value as i32 as i64);
        s.push(encode::op::END);
    }
    let mut extras: Vec<(u32, ValType)> = cx.extra_globals.iter().map(|(&(_, t), &g)| (g, t)).collect();
    extras.sort_by_key(|e| e.0);
    for (_, t) in extras {
        s.extend_from_slice(&[t.byte(), 1]);
        match t {
            ValType::I32 => s.extend_from_slice(&[encode::op::I32_CONST, 0]),
            ValType::I64 => s.extend_from_slice(&[encode::op::I64_CONST, 0]),
            ValType::F32 => {
                s.push(encode::op::F32_CONST);
                s.extend_from_slice(&[0; 4]);
            }
            ValType::F64 => {
                s.push(encode::op::F64_CONST);
                s.extend_from_slice(&[0; 8]);
            }
        }
        s.push(encode::op::END);
    }
    for (_, address) in &addresses {
        s.extend_from_slice(&[ValType::I32.byte(), 0, encode::op::I32_CONST]);
        sleb(&mut s, *address as i32 as i64);
        s.push(encode::op::END);
    }
    section(&mut out, 6, &s);

    let mut exports: Vec<(&str, u8, u32)> = vec![("memory", 2, 0), ("__heap_base", 3, 1)];
    for (symbol, shown) in &interface.exports {
        let Some(&index) = cx.functions.get(symbol.as_str()) else { continue };
        if exports.iter().any(|e| e.0 == shown) {
            return Err(Error(format!("@{symbol}: something else is exported as {shown:?}")));
        }
        exports.push((shown, 0, index));
    }
    for (i, f) in m.functions.iter().enumerate() {
        // A name of its own takes the place of that of the symbol.
        let named = interface.exports.iter().any(|(symbol, _)| *symbol == f.name);
        if exported(f) && !named && !exports.iter().any(|e| e.0 == f.name) {
            exports.push((&f.name, 0, nimports + i as u32));
        }
    }
    for a in m.aliases.iter().filter(|a| a.linkage.is_kept() && !hidden(&a.name)) {
        if let Some(&index) = cx.functions.get(a.target.as_str())
            && !exports.iter().any(|e| e.0 == a.name)
        {
            exports.push((&a.name, 0, index));
        }
    }
    let first = 2 + cx.extra_globals.len() as u32;
    for (i, &(n, _)) in addresses.iter().enumerate() {
        if !exports.iter().any(|e| e.0 == n) {
            exports.push((n, 3, first + i as u32));
        }
    }
    let mut s = vec![];
    uleb(&mut s, exports.len() as u64);
    for (n, kind, idx) in exports {
        name(&mut s, n);
        s.push(kind);
        uleb(&mut s, idx as u64);
    }
    section(&mut out, 7, &s);

    if !entries.is_empty() {
        let mut s = vec![tables, 0x00, encode::op::I32_CONST, 1, encode::op::END];
        uleb(&mut s, entries.len() as u64);
        for &e in &entries {
            uleb(&mut s, e as u64);
        }
        if let Some(void_entries) = &void_entries {
            // An active segment of an explicit table, of function indices.
            s.push(0x02);
            uleb(&mut s, VOID_TABLE as u64);
            s.extend_from_slice(&[encode::op::I32_CONST, 1, encode::op::END, 0x00]);
            uleb(&mut s, void_entries.len() as u64);
            for &e in void_entries {
                uleb(&mut s, e as u64);
            }
        }
        section(&mut out, 9, &s);
    }

    let mut s = vec![];
    uleb(&mut s, bodies.len() as u64);
    for b in &bodies {
        uleb(&mut s, b.len() as u64);
        s.extend_from_slice(b);
    }
    section(&mut out, 10, &s);

    if !layout.image.is_empty() {
        let mut s = vec![1, 0x00, encode::op::I32_CONST];
        sleb(&mut s, DATA_BASE as i64);
        s.push(encode::op::END);
        uleb(&mut s, layout.image.len() as u64);
        s.extend_from_slice(&layout.image);
        section(&mut out, 11, &s);
    }

    // The custom "name" section: the names of the functions, for debuggers
    // and stack traces.
    let mut names = vec![];
    uleb(&mut names, (nimports as usize + m.functions.len() + thunks.len()) as u64);
    for (i, imp) in cx.imports.iter().enumerate() {
        uleb(&mut names, i as u64);
        name(&mut names, &imp.field);
    }
    for (i, f) in m.functions.iter().enumerate() {
        uleb(&mut names, (nimports as usize + i) as u64);
        name(&mut names, &f.name);
    }
    for (i, (f, kind)) in thunks.iter().enumerate() {
        uleb(&mut names, (nimports as usize + m.functions.len() + i) as u64);
        name(&mut names, &format!("{}.{kind}", f.name));
    }
    let mut s = vec![];
    name(&mut s, "name");
    s.push(1);
    uleb(&mut s, names.len() as u64);
    s.extend_from_slice(&names);
    section(&mut out, 0, &s);
    Ok(out)
}
