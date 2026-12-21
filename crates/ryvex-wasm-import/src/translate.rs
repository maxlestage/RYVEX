//! The translation of a whole module: functions and their names, the linear
//! memory, globals, tables, element and data segments, imports, the native
//! `main`.

use crate::decode::*;
use crate::runtime::{self, Host};
use crate::{Entry, Error, ImportPolicy, Options};
use ryvex_ir::{BinOp, Builder, ByteOrder, CastOp, Data, Function, Inst, Linkage, Module, Reloc, Term, Type, Value};
use std::collections::{BTreeSet, HashMap};

pub(crate) const PAGE: u64 = 65536;
pub(crate) const MEMORY: &str = "__wasm_memory";
pub(crate) const MEMORY_BYTES: &str = "__wasm_memory_bytes";
/// The first bytes of the memory, with [`Options::memory_image`].
pub(crate) const MEMORY_IMAGE: &str = "__wasm_memory_image";
/// Where functions leave the results that do not go in registers.
pub(crate) const RESULTS: &str = "__wasm_results";

/// How a function returns its results: the backends return at most two
/// integers and two floats in registers; the further results are written in
/// [`RESULTS`], 8 bytes each, right before the return, and read by the caller
/// right after the call.
pub(crate) struct Abi {
    /// The results in registers (the first is the value of the call), by
    /// index in the results of the wasm signature.
    pub regs: Vec<usize>,
    /// The results in memory, in order of their slot.
    pub mem: Vec<usize>,
}

pub(crate) fn abi(results: &[ValType]) -> Abi {
    let (mut ints, mut floats) = (0, 0);
    let mut a = Abi { regs: vec![], mem: vec![] };
    for (i, &t) in results.iter().enumerate() {
        let n = if matches!(t, ValType::F32 | ValType::F64) { &mut floats } else { &mut ints };
        *n += 1;
        if *n <= 2 { a.regs.push(i) } else { a.mem.push(i) }
    }
    a
}

/// The IR signature of a wasm function type: parameters, result, further
/// results in registers.
pub(crate) fn ir_signature(ty: &FuncType) -> (Vec<Type>, Option<Type>, Vec<Type>) {
    let params = ty.params.iter().map(|&t| ir_type(t)).collect();
    let regs: Vec<Type> = abi(&ty.results).regs.iter().map(|&i| ir_type(ty.results[i])).collect();
    (params, regs.first().copied(), regs.iter().skip(1).copied().collect())
}

/// Emits a call (direct to `symbol`, or through `callee`) of a function of
/// type `ty`; returns its results, in order.
pub(crate) fn emit_call(
    b: &mut Builder,
    needs: &mut Needs,
    symbol: &str,
    callee: Option<Value>,
    ty: &FuncType,
    args: Vec<Value>,
) -> Vec<Value> {
    let a = abi(&ty.results);
    let (_, ret, extra) = ir_signature(ty);
    let r = match callee {
        None => b.call(symbol, args, ret),
        Some(p) => b.call_ind(p, args, ret),
    };
    let mut values = vec![r; ty.results.len()];
    for (k, &t) in extra.iter().enumerate() {
        values[a.regs[k + 1]] = b.push(Inst::Result(r, k as u32 + 1), Some(t));
    }
    if !a.mem.is_empty() {
        needs.result_slots = needs.result_slots.max(a.mem.len());
        let area = b.addr(RESULTS);
        for (slot, &i) in a.mem.iter().enumerate() {
            values[i] = b.load(ir_type(ty.results[i]), area, 8 * slot as i32);
        }
    }
    values
}

/// Ends the current block with the return of `values` (the results of a
/// function of type `ty`).
pub(crate) fn emit_ret(b: &mut Builder, needs: &mut Needs, ty: &FuncType, values: &[Value]) {
    let a = abi(&ty.results);
    if !a.mem.is_empty() {
        needs.result_slots = needs.result_slots.max(a.mem.len());
        let area = b.addr(RESULTS);
        for (slot, &i) in a.mem.iter().enumerate() {
            b.store(values[i], area, 8 * slot as i32);
        }
    }
    for (k, &i) in a.regs.iter().enumerate().skip(1) {
        b.push(Inst::RetExtra(k as u32, values[i]), None);
    }
    b.ret(a.regs.first().map(|&i| values[i]));
}

/// The IR type of a wasm value type.
pub(crate) fn ir_type(t: ValType) -> Type {
    match t {
        ValType::I32 => Type::I32,
        ValType::I64 => Type::I64,
        ValType::F32 => Type::F32,
        ValType::F64 => Type::F64,
        ValType::FuncRef | ValType::ExternRef => Type::Ptr,
    }
}

/// The value of a constant expression.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Const {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    Null,
    /// A reference to a function, by index.
    Func(u32),
}

/// What a function of the module is in the IR.
#[derive(Clone, Debug)]
pub(crate) struct FuncInfo {
    pub symbol: String,
    pub ty: FuncType,
    /// For an imported function: what implements it.
    pub host: Option<Host>,
}

#[derive(Clone, Debug)]
pub(crate) struct GlobalInfo {
    pub ty: ValType,
    pub mutable: bool,
    pub init: Const,
    pub symbol: String,
}

#[derive(Clone, Debug)]
pub(crate) struct TableInfo {
    pub elem: ValType,
    pub symbol: String,
    pub initial: u32,
    /// Elements the data object holds.
    pub reserved: u32,
    /// The data object with the current size, if the table can grow.
    pub size_symbol: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct MemInfo {
    pub initial: u32,
    pub reserved: u32,
    /// Whether the module uses `memory.grow`: the current size is then in
    /// [`MEMORY_BYTES`].
    pub growable: bool,
}

/// What the translation of functions needs to know about the module.
pub(crate) struct Ctx<'m> {
    pub wasm: &'m WasmModule,
    pub opts: &'m Options,
    pub funcs: Vec<FuncInfo>,
    /// The number of each signature: equal signatures share it.
    pub canon: Vec<u32>,
    pub globals: Vec<GlobalInfo>,
    pub tables: Vec<TableInfo>,
    pub memory: Option<MemInfo>,
    pub elem_count: u32,
    pub data_count: u32,
}

/// What the functions use, which the module then has to define.
#[derive(Default)]
pub(crate) struct Needs {
    /// Functions whose descriptor is used.
    pub descriptors: BTreeSet<u32>,
    pub helpers: BTreeSet<runtime::Helper>,
    /// Passive data and element segments read by `memory.init`,
    /// `table.init` or dropped.
    pub data_segments: BTreeSet<u32>,
    pub elem_segments: BTreeSet<u32>,
    /// The results returned in memory, at most.
    pub result_slots: usize,
}

pub(crate) fn descriptor(func: u32) -> String {
    format!("__wasm_ref{func}")
}

pub(crate) fn data_segment(i: u32) -> String {
    format!("__wasm_data{i}")
}

pub(crate) fn data_len(i: u32) -> String {
    format!("__wasm_data{i}_len")
}

pub(crate) fn elem_segment(i: u32) -> String {
    format!("__wasm_elem{i}")
}

pub(crate) fn elem_len(i: u32) -> String {
    format!("__wasm_elem{i}_len")
}

/// Evaluates a constant expression of type `want`.
pub(crate) fn eval_const(e: &ConstExpr, globals: &[GlobalInfo], funcs: u32, want: ValType) -> Result<Const, Error> {
    let mut stack: Vec<(Const, ValType)> = vec![];
    for op in &e.0 {
        let item = match *op {
            Op::I32Const(x) => (Const::I32(x), ValType::I32),
            Op::I64Const(x) => (Const::I64(x), ValType::I64),
            Op::F32Const(x) => (Const::F32(x), ValType::F32),
            Op::F64Const(x) => (Const::F64(x), ValType::F64),
            Op::RefNull(t) => (Const::Null, t),
            Op::RefFunc(f) => {
                if f >= funcs {
                    return Err(Error::new(format!("ref.func {f}: no such function")));
                }
                (Const::Func(f), ValType::FuncRef)
            }
            Op::GlobalGet(g) => match globals.get(g as usize) {
                Some(gi) if !gi.mutable => (gi.init, gi.ty),
                Some(_) => return Err(Error::new(format!("a constant expression reads the mutable global {g}"))),
                None => return Err(Error::new(format!("a constant expression reads global {g}, not defined before"))),
            },
            Op::Num(0x7c..=0x7e) => return eval_i64_expr(e, want),
            Op::Num(code) => {
                let (Some((Const::I32(b), _)), Some((Const::I32(a), _))) = (stack.pop(), stack.pop()) else {
                    return Err(Error::new("a bad extended constant expression"));
                };
                let r = match code {
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    0x6c => a.wrapping_mul(b),
                    _ => return Err(Error::new("a bad extended constant expression")),
                };
                (Const::I32(r), ValType::I32)
            }
            _ => return Err(Error::new(format!("{op:?} in a constant expression"))),
        };
        stack.push(item);
    }
    match stack.as_slice() {
        [(c, t)] if *t == want => Ok(*c),
        [(_, t)] => Err(Error::new(format!("a constant expression of type {t} where {want} is wanted"))),
        _ => Err(Error::new("a constant expression that does not give one value")),
    }
}

/// The extended constant expressions on `i64`.
fn eval_i64_expr(e: &ConstExpr, want: ValType) -> Result<Const, Error> {
    let mut stack: Vec<i64> = vec![];
    for op in &e.0 {
        match *op {
            Op::I64Const(x) => stack.push(x),
            Op::Num(code @ 0x7c..=0x7e) => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return Err(Error::new("a bad extended constant expression"));
                };
                stack.push(match code {
                    0x7c => a.wrapping_add(b),
                    0x7d => a.wrapping_sub(b),
                    _ => a.wrapping_mul(b),
                });
            }
            _ => return Err(Error::new("a bad constant expression")),
        }
    }
    match stack.as_slice() {
        [x] if want == ValType::I64 => Ok(Const::I64(*x)),
        _ => Err(Error::new("a bad constant expression")),
    }
}

/// Keeps the characters symbols usually have.
fn sanitize(name: &str) -> String {
    name.chars().take(48).map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

pub(crate) fn module(w: &WasmModule, opts: &Options) -> Result<Module, Error> {
    let nfuncs = w.function_count();
    let nimported = w.imported_functions();

    // The entry point, and the exports renamed for the native `main`.
    let entry = find_entry(w, opts)?;
    let has_main = entry.is_some() || (opts.entry == Entry::Auto && w.start.is_some());
    let export_name = |name: &str| -> String {
        if has_main && (name == "main" || name == "_start") {
            format!("__wasm_export_{name}")
        } else {
            name.to_string()
        }
    };

    // Functions.
    let mut funcs = vec![];
    let mut fi = 0;
    for imp in &w.imports {
        if let ImportKind::Func(t) = imp.kind {
            let ty = w.types[t as usize].clone();
            let host = runtime::host_for(imp, &ty, opts)?;
            let symbol = match &host {
                Host::External(s) => s.clone(),
                h => h.symbol(),
            };
            funcs.push(FuncInfo { symbol, ty, host: Some(host) });
            fi += 1;
        }
    }
    for (i, &t) in w.functions.iter().enumerate() {
        let index = nimported + i as u32;
        let symbol = match w.names.get(&index) {
            Some(n) => format!("__wasm_f{index}_{}", sanitize(n)),
            None => format!("__wasm_f{index}"),
        };
        funcs.push(FuncInfo { symbol, ty: w.types[t as usize].clone(), host: None });
        fi += 1;
    }
    debug_assert_eq!(fi, nfuncs);
    // The first export of a defined function names it.
    let mut exported: Vec<Option<String>> = vec![None; nfuncs as usize];
    let mut aliases: Vec<(String, u32)> = vec![];
    for e in &w.exports {
        if e.kind != ExportKind::Func {
            continue;
        }
        if e.index >= nfuncs {
            return Err(Error::new(format!("the export {} names function {}, which does not exist", e.name, e.index)));
        }
        let name = export_name(&e.name);
        if e.index >= nimported && exported[e.index as usize].is_none() {
            funcs[e.index as usize].symbol = name.clone();
            exported[e.index as usize] = Some(name);
        } else {
            aliases.push((name, e.index));
        }
    }

    // Signatures: structurally equal types share a number.
    let mut canon = vec![];
    for (i, t) in w.types.iter().enumerate() {
        canon.push(w.types.iter().position(|u| u == t).unwrap_or(i) as u32);
    }

    // Globals.
    if let Some(imp) = w.imports.iter().find(|i| matches!(i.kind, ImportKind::Global(_))) {
        return Err(Error::new(format!(
            "unsupported: the imported global {}.{} (RYVEX provides no host globals)",
            imp.module, imp.name
        )));
    }
    let mut globals: Vec<GlobalInfo> = vec![];
    for (i, g) in w.globals.iter().enumerate() {
        let init = eval_const(&g.init, &globals, nfuncs, g.ty.ty)
            .map_err(|e| Error::new(format!("global {i}: {}", e.message)))?;
        globals.push(GlobalInfo { ty: g.ty.ty, mutable: g.ty.mutable, init, symbol: format!("__wasm_global{i}") });
    }

    // What the code uses.
    let mut memory_grows = false;
    let mut table_grows = BTreeSet::new();
    for b in &w.bodies {
        for op in &b.ops {
            match op {
                Op::MemoryGrow => memory_grows = true,
                Op::TableGrow(t) => {
                    table_grows.insert(*t);
                }
                _ => {}
            }
        }
    }

    // Memory.
    let memories = w.all_memories();
    if memories.len() > 1 {
        return Err(Error::new("unsupported: more than one memory (multiple memories)"));
    }
    let memory = memories.first().map(|l| {
        let max = l.max.unwrap_or(65536).max(l.min);
        let reserved =
            if memory_grows { (l.min as u64 + opts.memory_growth_pages as u64).min(max as u64) } else { l.min as u64 };
        MemInfo { initial: l.min, reserved: reserved as u32, growable: memory_grows }
    });

    // Tables.
    let mut tables = vec![];
    for (i, t) in w.all_tables().iter().enumerate() {
        let grows = table_grows.contains(&(i as u32));
        let max = t.limits.max.unwrap_or(u32::MAX).max(t.limits.min);
        let reserved =
            if grows { (t.limits.min as u64 + opts.table_growth as u64).min(max as u64) as u32 } else { t.limits.min };
        if reserved as u64 * 8 > u32::MAX as u64 / 2 {
            return Err(Error::new(format!("table {i} is too large")));
        }
        tables.push(TableInfo {
            elem: t.elem,
            symbol: format!("__wasm_table{i}"),
            initial: t.limits.min,
            reserved,
            size_symbol: grows.then(|| format!("__wasm_table{i}_size")),
        });
    }

    let cx = Ctx {
        wasm: w,
        opts,
        funcs,
        canon,
        globals,
        tables,
        memory,
        elem_count: w.elems.len() as u32,
        data_count: w.data.len() as u32,
    };
    let mut needs = Needs::default();
    let mut out = Module::default();

    // The bodies.
    for (i, body) in w.bodies.iter().enumerate() {
        let index = nimported + i as u32;
        let mut f = crate::func::translate(&cx, &mut needs, index, body).map_err(|e| {
            Error::new(format!("function {index} ({}): {}", cx.funcs[index as usize].symbol, e.message))
        })?;
        f.linkage = if exported[index as usize].is_some() { Linkage::Export } else { Linkage::Local };
        out.functions.push(f);
    }
    // The shims of the imports.
    for (i, info) in cx.funcs.iter().enumerate().take(nimported as usize) {
        if let Some(h) = &info.host
            && !matches!(h, Host::External(_))
            && out.function(&info.symbol).is_none()
        {
            out.functions.push(
                runtime::host_function(&cx, &mut needs, h, &info.ty)
                    .map_err(|e| Error::new(format!("import {i} ({}): {}", info.symbol, e.message)))?,
            );
        }
    }
    // Further exports of a function, and exports of imports: wrappers.
    for (name, index) in aliases {
        out.functions.push(wrapper(&cx, &mut needs, &name, index, Linkage::Export));
    }

    // Data: memory, globals, tables, segments.
    let (init_ok, mut memory) = data_objects(&cx, &mut needs, &mut out)?;
    // The bytes of the memory apart, for `main` to copy.
    let mut image = 0;
    if opts.memory_image
        && has_main
        && let Some(m) = &mut memory
        && !m.bytes.is_empty()
    {
        image = m.bytes.len() as u64;
        m.zeros += image;
        out.data.push(data(MEMORY_IMAGE, false, 16, std::mem::take(&mut m.bytes), vec![]));
    }

    // The entry.
    let start = match w.start {
        Some(s) => {
            let ty = w.function_type(s).ok_or_else(|| Error::new(format!("the start function {s} does not exist")))?;
            if !ty.params.is_empty() || !ty.results.is_empty() {
                return Err(Error::new("the start function takes or returns values"));
            }
            Some(s)
        }
        None => None,
    };
    if has_main {
        out.functions.push(native_main(&cx, &mut needs, start, entry, init_ok, image)?);
    } else if let Some(s) = start {
        let mut f = wrapper(&cx, &mut needs, "__wasm_start", s, Linkage::Export);
        if !init_ok {
            f.blocks[0].insts.clear();
            f.blocks[0].term = Term::Trap;
        }
        out.functions.push(f);
    }

    // Helpers last: the functions above may need some.
    runtime::add_helpers(&cx, &mut needs, &mut out)?;
    descriptors(&cx, &needs, &mut out);
    if needs.result_slots > 0 {
        out.data.push(data(RESULTS, true, 8, vec![0; 8 * needs.result_slots], vec![]));
    }
    // The memory last: its zero pages end the writable data.
    out.data.extend(memory);

    let mut names: Vec<&str> = out.functions.iter().map(|f| f.name.as_str()).collect();
    names.extend(out.data.iter().map(|d| d.name.as_str()));
    names.sort_unstable();
    if let Some(n) = names.windows(2).find(|p| p[0] == p[1]) {
        return Err(Error::new(format!("the symbol {} is defined twice (an export with a reserved name?)", n[0])));
    }
    ryvex_ir::verify::module(&out).map_err(|e| Error::new(format!("internal error, the IR does not verify: {e}")))?;
    Ok(out)
}

/// The function the native `main` calls, if any.
fn find_entry(w: &WasmModule, opts: &Options) -> Result<Option<u32>, Error> {
    let export = |name: &str| w.exports.iter().find(|e| e.kind == ExportKind::Func && e.name == name).map(|e| e.index);
    let index = match &opts.entry {
        Entry::None => return Ok(None),
        Entry::Export(name) => Some(export(name).ok_or_else(|| Error::new(format!("no exported function {name}")))?),
        Entry::Auto => export("_start").or_else(|| export("main")),
    };
    let Some(index) = index else { return Ok(None) };
    let ty = w.function_type(index).ok_or_else(|| Error::new(format!("the entry {index} does not exist")))?;
    let params_ok = ty.params.is_empty() || ty.params == [ValType::I32, ValType::I32];
    let results_ok = matches!(ty.results.as_slice(), [] | [ValType::I32] | [ValType::I64]);
    if !params_ok || !results_ok {
        return Err(Error::new(format!(
            "the entry function has the signature {ty}; RYVEX calls () or (i32 argc, i32 argv), returning nothing or an integer"
        )));
    }
    Ok(Some(index))
}

/// A function `name` that calls function `index` with its arguments.
fn wrapper(cx: &Ctx, needs: &mut Needs, name: &str, index: u32, linkage: Linkage) -> Function {
    let info = &cx.funcs[index as usize];
    let (params, ret, extra) = ir_signature(&info.ty);
    let mut f = Function::new(name, params, ret);
    f.extra_rets = extra;
    f.linkage = linkage;
    let mut b = Builder::new(&mut f);
    let args = b.params();
    let values = emit_call(&mut b, needs, &info.symbol, None, &info.ty, args);
    emit_ret(&mut b, needs, &info.ty, &values);
    f
}

/// The native entry: `main() -> i32`.
fn native_main(
    cx: &Ctx,
    needs: &mut Needs,
    start: Option<u32>,
    entry: Option<u32>,
    init_ok: bool,
    image: u64,
) -> Result<Function, Error> {
    // With the system: `main(argc, argv)`, which keeps the arguments and the
    // environment (the list after the null that ends `argv`) for WASI. An
    // entry that has no arguments to give calls `main(0, null)`: the program
    // then has no arguments and no environment.
    let params = if cx.opts.system { vec![Type::I32, Type::Ptr] } else { vec![] };
    let mut f = Function::new("main", params, Some(Type::I32));
    let mut b = Builder::new(&mut f);
    if cx.opts.system {
        let p = b.params();
        let argv = b.addr(runtime::ARGV);
        b.store(p[1], argv, 0);
        let argc = b.cast(ryvex_ir::CastOp::Sext, p[0], Type::I64);
        let one = b.iconst(Type::I64, 1);
        let n = b.bin(ryvex_ir::BinOp::Add, argc, one);
        let eight = b.iconst(Type::I64, 8);
        let off = b.bin(ryvex_ir::BinOp::Mul, n, eight);
        let base = b.cast(ryvex_ir::CastOp::Bitcast, p[1], Type::I64);
        let env = b.bin(ryvex_ir::BinOp::Add, base, off);
        let zero = b.iconst(Type::I64, 0);
        let none = b.icmp(ryvex_ir::ICond::Eq, base, zero);
        let env = b.select(none, zero, env);
        let envp = b.addr(runtime::ENVP);
        b.store(env, envp, 0);
    }
    if !init_ok {
        // A segment out of its memory or table: instantiation fails.
        b.term(Term::Trap);
        return Ok(f);
    }
    if image > 0 {
        // The first bytes of the memory, before any code of the module runs.
        needs.helpers.insert(runtime::Helper::MemMove);
        let (to, from) = (b.addr(MEMORY), b.addr(MEMORY_IMAGE));
        let n = b.iconst(Type::I64, image as i64);
        b.call(runtime::Helper::MemMove.symbol(), vec![to, from, n], None);
    }
    if let Some(s) = start {
        b.call(cx.funcs[s as usize].symbol.clone(), vec![], None);
    }
    let mut code = b.iconst(Type::I32, 0);
    if let Some(e) = entry {
        let info = &cx.funcs[e as usize];
        let args = if info.ty.params.is_empty() {
            vec![]
        } else {
            let zero = b.iconst(Type::I32, 0);
            vec![zero, zero]
        };
        let values = emit_call(&mut b, needs, &info.symbol, None, &info.ty, args);
        code = match info.ty.results.first() {
            Some(ValType::I32) => values[0],
            Some(ValType::I64) => b.cast(ryvex_ir::CastOp::Trunc, values[0], Type::I32),
            _ => code,
        };
    }
    b.ret(Some(code));
    Ok(f)
}

/// The 8 bytes of a global in a data object: its value at the start, in
/// the byte order of the target, as a load of its type reads it.
fn const_bytes(c: Const, order: ByteOrder) -> [u8; 8] {
    let (x, size) = match c {
        Const::I32(x) => (x as u32 as u64, 4),
        Const::I64(x) => (x as u64, 8),
        Const::F32(x) => (x as u64, 4),
        Const::F64(x) => (x, 8),
        Const::Null | Const::Func(_) => (0, 8),
    };
    let mut bytes = [0; 8];
    order.write(x, &mut bytes[..size]);
    bytes
}

/// The 8 bytes of an `i64` of the program in a data object.
pub(crate) fn word_bytes(x: u64, order: ByteOrder) -> Vec<u8> {
    let mut bytes = vec![0; 8];
    order.write(x, &mut bytes);
    bytes
}

/// `v` (an integer of 2, 4 or 8 bytes) with its bytes in the reverse order:
/// neighbours are exchanged, then pairs, then halves.
fn swap_bytes(b: &mut Builder, v: Value) -> Value {
    let t = b.func.value_type(v);
    let bits: i64 = match t {
        Type::I16 => 16,
        Type::I32 => 32,
        _ => 64,
    };
    let mut x = v;
    let mut width = 8;
    while width < bits {
        // The low half of each group of `2 * width` bits.
        let mut low = 0u64;
        for group in 0..64 / (2 * width) {
            low |= ((1u64 << width) - 1) << (group * 2 * width);
        }
        let low = if bits == 64 { low as i64 } else { (low & ((1u64 << bits) - 1)) as i64 };
        let n = b.iconst(t, width);
        let down = b.bin(BinOp::LShr, x, n);
        let (kept, down) = if 2 * width == bits {
            (x, down)
        } else {
            let mask = b.iconst(t, low);
            (b.bin(BinOp::And, x, mask), b.bin(BinOp::And, down, mask))
        };
        let up = b.bin(BinOp::Shl, kept, n);
        x = b.bin(BinOp::Or, up, down);
        width *= 2;
    }
    x
}

/// What an access of the linear memory says of its address. WebAssembly
/// runs a misaligned access as any other, and the alignment its `memarg`
/// hints is no promise (Cranelift never takes it for one, and reads every
/// access of the memory whole on RISC-V; wasm2c copies each value with
/// `memcpy`). An access whose hint is below its size says an alignment of
/// 1; one whose hint is its size hints it ([`ryvex_ir::Function::hint`]):
/// the processors that take a misaligned access read it whole, SPARC64
/// tests its address, MIPS64 reads it with `lwl`/`lwr`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Place {
    /// At any address.
    Any,
    /// Expected at a multiple of these bytes.
    Hinted(u32),
}

impl Place {
    /// The place of an access of `bytes` bytes whose `memarg` hints
    /// `hint` bytes.
    pub(crate) fn of_hint(hint: u32, bytes: u32) -> Place {
        if hint >= bytes { Place::Hinted(hint) } else { Place::Any }
    }

    /// Says it of the access `v` of type `t`, when it takes more than a
    /// byte.
    fn say(self, b: &mut Builder, v: Value, t: Type) {
        if t == Type::I8 {
            return;
        }
        match self {
            Place::Any => b.func.set_align(v, 1),
            Place::Hinted(h) => b.func.set_hint(v, h),
        }
    }
}

/// A load of a value of the linear memory or of a structure of WASI in it:
/// they are little-endian whatever the target, so on a big-endian one the
/// bytes are read as an integer and reversed. The access says what `place`
/// says.
pub(crate) fn load_le(b: &mut Builder, order: ByteOrder, t: Type, p: Value, off: i32, place: Place) -> Value {
    if order == ByteOrder::Little || t == Type::I8 {
        let v = b.load(t, p, off);
        place.say(b, v, t);
        return v;
    }
    let int = match t {
        Type::F32 => Type::I32,
        Type::F64 => Type::I64,
        t => t,
    };
    let raw = b.load(int, p, off);
    place.say(b, raw, int);
    let x = swap_bytes(b, raw);
    if int == t { x } else { b.cast(CastOp::Bitcast, x, t) }
}

/// The store that [`load_le`] reads.
pub(crate) fn store_le(b: &mut Builder, order: ByteOrder, v: Value, p: Value, off: i32, place: Place) {
    let t = b.func.value_type(v);
    let x = if order == ByteOrder::Little || t == Type::I8 {
        v
    } else {
        let x = match t {
            Type::F32 => b.cast(CastOp::Bitcast, v, Type::I32),
            Type::F64 => b.cast(CastOp::Bitcast, v, Type::I64),
            _ => v,
        };
        swap_bytes(b, x)
    };
    let s = b.push(Inst::Store(x, p, off), None);
    place.say(b, s, t);
}

fn data(name: impl Into<String>, writable: bool, align: u32, bytes: Vec<u8>, relocs: Vec<Reloc>) -> Data {
    Data { name: name.into(), linkage: Linkage::Local, writable, align, bytes, zeros: 0, section: None, relocs }
}

/// Adds the data objects but the memory, which it returns; and false if a
/// segment does not fit, which makes instantiation fail.
fn data_objects(cx: &Ctx, needs: &mut Needs, out: &mut Module) -> Result<(bool, Option<Data>), Error> {
    let w = cx.wasm;
    let nfuncs = w.function_count();
    let mut ok = true;

    // Mutable globals.
    for g in &cx.globals {
        if g.mutable {
            let relocs = match g.init {
                Const::Func(f) => {
                    needs.descriptors.insert(f);
                    vec![Reloc { offset: 0, symbol: descriptor(f), addend: 0, form: ryvex_ir::RelocForm::Abs64 }]
                }
                _ => vec![],
            };
            out.data.push(data(g.symbol.clone(), true, 8, const_bytes(g.init, cx.opts.byte_order).to_vec(), relocs));
        }
    }

    // Tables, with their active element segments.
    let mut entries: Vec<HashMap<u32, u32>> = vec![HashMap::new(); cx.tables.len()];
    for (i, e) in w.elems.iter().enumerate() {
        let items: Vec<Const> = e
            .items
            .iter()
            .map(|x| eval_const(x, &cx.globals, nfuncs, e.ty))
            .collect::<Result<_, _>>()
            .map_err(|err| Error::new(format!("element segment {i}: {}", err.message)))?;
        match &e.mode {
            ElemMode::Active { table, offset } => {
                let t = cx
                    .tables
                    .get(*table as usize)
                    .ok_or_else(|| Error::new(format!("element segment {i}: no table {table}")))?;
                if t.elem != e.ty {
                    return Err(Error::new(format!(
                        "element segment {i}: {} elements for a table of {}",
                        e.ty, t.elem
                    )));
                }
                let Const::I32(at) = eval_const(offset, &cx.globals, nfuncs, ValType::I32)? else { unreachable!() };
                let at = at as u32 as u64;
                if at + items.len() as u64 > t.initial as u64 {
                    ok = false;
                    continue;
                }
                for (k, c) in items.iter().enumerate() {
                    let slot = (at + k as u64) as u32;
                    match c {
                        Const::Func(f) => {
                            entries[*table as usize].insert(slot, *f);
                        }
                        _ => {
                            entries[*table as usize].remove(&slot);
                        }
                    }
                }
            }
            ElemMode::Passive => {
                if needs.elem_segments.contains(&(i as u32)) {
                    let mut relocs = vec![];
                    for (k, c) in items.iter().enumerate() {
                        if let Const::Func(f) = c {
                            needs.descriptors.insert(*f);
                            relocs.push(Reloc {
                                offset: 8 * k as u32,
                                symbol: descriptor(*f),
                                addend: 0,
                                form: ryvex_ir::RelocForm::Abs64,
                            });
                        }
                    }
                    // One more element: a data object is never empty.
                    let bytes = vec![0; 8 * (items.len() + 1)];
                    out.data.push(data(elem_segment(i as u32), false, 8, bytes, relocs));
                }
            }
            ElemMode::Declarative => {}
        }
    }
    // The current length of each segment read or dropped: active and
    // declarative ones are dropped once instantiated.
    for &i in &needs.elem_segments.clone() {
        let e = &w.elems[i as usize];
        let len = if e.mode == ElemMode::Passive { e.items.len() as u64 } else { 0 };
        out.data.push(data(elem_len(i), true, 8, word_bytes(len, cx.opts.byte_order), vec![]));
    }
    for (i, t) in cx.tables.iter().enumerate() {
        let mut slots: Vec<(u32, u32)> = entries[i].iter().map(|(&s, &f)| (s, f)).collect();
        slots.sort();
        let mut relocs = vec![];
        for (s, f) in slots {
            needs.descriptors.insert(f);
            relocs.push(Reloc { offset: 8 * s, symbol: descriptor(f), addend: 0, form: ryvex_ir::RelocForm::Abs64 });
        }
        let bytes = vec![0; 8 * (t.reserved as usize).max(1)];
        out.data.push(data(t.symbol.clone(), true, 8, bytes, relocs));
        if let Some(s) = &t.size_symbol {
            out.data.push(data(s.clone(), true, 8, word_bytes(t.initial as u64, cx.opts.byte_order), vec![]));
        }
    }

    // Data segments: the active ones are written in the memory.
    // The image holds the initial pages; the pages reserved after them are
    // zeros of the data object.
    let initial = cx.memory.as_ref().map_or(0, |m| m.initial as u64 * PAGE);
    let mut image: Vec<u8> = vec![0; initial as usize];
    for (i, d) in w.data.iter().enumerate() {
        match &d.mode {
            DataMode::Active { memory, offset } => {
                if *memory != 0 || cx.memory.is_none() {
                    return Err(Error::new(format!("data segment {i}: no memory {memory}")));
                }
                let Const::I32(at) = eval_const(offset, &cx.globals, nfuncs, ValType::I32)
                    .map_err(|e| Error::new(format!("data segment {i}: {}", e.message)))?
                else {
                    unreachable!()
                };
                let at = at as u32 as u64;
                if at + d.bytes.len() as u64 > initial {
                    ok = false;
                    continue;
                }
                image[at as usize..at as usize + d.bytes.len()].copy_from_slice(&d.bytes);
            }
            DataMode::Passive => {
                if needs.data_segments.contains(&(i as u32)) {
                    let mut bytes = d.bytes.clone();
                    bytes.push(0);
                    out.data.push(data(data_segment(i as u32), false, 8, bytes, vec![]));
                }
            }
        }
    }
    for &i in &needs.data_segments {
        let d = &w.data[i as usize];
        let len = if d.mode == DataMode::Passive { d.bytes.len() as u64 } else { 0 };
        out.data.push(data(data_len(i), true, 8, word_bytes(len, cx.opts.byte_order), vec![]));
    }
    let mut memory = None;
    if let Some(m) = &cx.memory {
        if m.growable {
            let bytes = word_bytes(m.initial as u64 * PAGE, cx.opts.byte_order);
            out.data.push(data(MEMORY_BYTES, true, 8, bytes, vec![]));
        }
        // The zeros that end the image, and the pages reserved for
        // `memory.grow`, take no room in the module.
        let used = image.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        image.truncate(used);
        let mut mem = data(MEMORY, true, 16, image, vec![]);
        mem.zeros = (m.reserved as u64 * PAGE).max(16) - used as u64;
        if cx.opts.imports == ImportPolicy::External {
            mem.linkage = Linkage::Export;
        }
        memory = Some(mem);
    }
    Ok((ok, memory))
}

/// The descriptors of the functions used as references.
fn descriptors(cx: &Ctx, needs: &Needs, out: &mut Module) {
    for &f in &needs.descriptors {
        let info = &cx.funcs[f as usize];
        let ty = cx.canon[cx.wasm.function_type_index(f).expect("checked") as usize];
        let mut bytes = vec![0; 16];
        cx.opts.byte_order.write(ty as u64, &mut bytes[8..]);
        let relocs =
            vec![Reloc { offset: 0, symbol: info.symbol.clone(), addend: 0, form: ryvex_ir::RelocForm::Abs64 }];
        out.data.push(data(descriptor(f), false, 8, bytes, relocs));
    }
}
