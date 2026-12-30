//! The translation of one function of the IR into the body of a WebAssembly
//! function.
//!
//! Every value of the IR lives in a local of its own (parameters in the
//! parameter locals); each instruction reads its operands with `local.get` and
//! writes its result with `local.set`. Phis are written on the edges that reach
//! their block, as parallel copies through the operand stack. A body of the C
//! convention is then written again with few locals ([`crate::tidy`]).
//!
//! The control flow of the IR is an arbitrary graph, which WebAssembly cannot
//! express: it only has nested `block`, `loop` and `if` constructs, and
//! branches to the end of an enclosing `block` or to the start of an enclosing
//! `loop`. A reducible graph is turned into those constructs by a walk of the
//! dominator tree, with the blocks in reverse postorder:
//!
//! - a block that is the target of a back edge (a loop header) is wrapped in a
//!   `loop`, together with every block it dominates; the back edges branch to
//!   the start of that `loop`;
//! - a block reached by several forward edges (a merge block) is placed right
//!   after a `block` that encloses its immediate dominator and every block
//!   that can branch to it; those branches leave the `block`;
//! - a block reached by a single forward edge is placed where that edge is
//!   taken, inline.
//!
//! The merge blocks dominated by the same block are nested by reverse
//! postorder, the latest outermost, so that every forward edge leaves the
//! `block` of its target. An irreducible graph (a cycle with several entries)
//! has no such nesting: it is run by a dispatch loop instead, a `loop` around
//! one `block` per basic block and a `br_table` on a local that holds the
//! number of the next block to run. In a body of the C convention, such a
//! cycle gets a single entry first ([`crate::entries`]).
//!
//! The body does not depend on the rest of the module but through the
//! signatures of the functions it calls: what it reads of the module (the
//! index of a function, of an import, of a function type, the address of a
//! data object, the lowest address of the stack, the global of a further
//! result) is a reference ([`ryvex_codegen::RelocKind`]'s `Wasm` kinds),
//! written when the module is put together. A body is so kept from one build
//! to the next ([`ryvex_codegen::reuse`]) whatever else changed.

use crate::encode::{FuncType, ValType, op, sleb, uleb};
use crate::tidy::{Body, tidy};
use crate::{Ctx, SP_GLOBAL, VOID_TABLE, valtype};
use ryvex_codegen::{CodeReloc, CompiledFunction, Error, RelocKind, Result};
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::*;
use std::collections::HashMap;

/// What an enclosing construct is, to compute the depth of a branch to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    /// A `block` whose end is followed by this merge block.
    Merge(Block),
    /// The `loop` of this loop header.
    Loop(Block),
    /// The `loop` of the dispatch of an irreducible function.
    Dispatch,
    /// Any other construct: `if`, the arms of a switch, a check.
    Other,
}

/// What a body is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    /// A module of the IR of RYVEX, whole.
    Ir,
    /// A module of the C convention ([`ryvex_codegen::wasm::Interface`]),
    /// whole.
    C,
    /// A module of the C convention, for a linker ([`crate::object`]).
    Object,
}

impl Form {
    /// The name of the backend in the keys of the code it keeps.
    pub fn backend(self) -> &'static str {
        match self {
            Form::Ir => "wasm32",
            Form::C => "wasm32-c",
            Form::Object => "wasm32-object",
        }
    }
}

/// The symbol of the stack pointer, which the linker gives.
pub(crate) const STACK_POINTER: &str = "__stack_pointer";

/// The largest offset an access adds itself to an address nothing is known
/// of. The sum of the instruction has 33 bits: an address that wraps (`p +
/// i` of a negative `i`, computed first) would be out of the memory, but an
/// offset of this size to the end of the addresses reaches only the first
/// ones, where a C program has nothing.
const FREE_OFFSET: i32 = 1024;

/// The frame of the function in linear memory, for its slots.
struct Frame {
    /// The value of the stack pointer at entry, put back at every return.
    saved: u32,
    /// The base of the frame: the stack pointer after the allocation.
    fp: u32,
    size: u32,
    align: u32,
    /// The function calls nothing: nobody looks at the stack pointer, which
    /// stays what it is.
    leaf: bool,
}

struct Emitter<'a, 'm> {
    /// The functions of the module, by name: the signatures of the callees.
    defined: &'a HashMap<&'m str, &'m Function>,
    form: Form,
    f: &'m Function,
    cfg: Cfg,
    dom: DomTree,
    code: Vec<u8>,
    /// The types of the locals after the parameters.
    locals: Vec<ValType>,
    nparams: u32,
    /// The local of each value; `u32::MAX` for values without one.
    local_of: Vec<u32>,
    /// The constructs enclosing the code being written, innermost last.
    labels: Vec<Label>,
    /// Blocks reached by two or more forward edges.
    merge: Vec<bool>,
    /// Blocks reached by a back edge.
    header: Vec<bool>,
    /// The local of the dispatch loop, for an irreducible function.
    dispatch: Option<u32>,
    frame: Option<Frame>,
    /// The offset of each slot in the frame.
    slot_offset: HashMap<Value, u32>,
    /// The locals that hold the further results of the function until `ret`.
    extra_ret_locals: Vec<u32>,
    /// The `result` instructions that follow each call, by result number.
    results_of: HashMap<Value, Vec<(u32, Value)>>,
    scratch: HashMap<ValType, u32>,
    /// The references to the module, at their offsets in `code`.
    relocs: Vec<CodeReloc>,
    /// The operands and the results of each call, by the offset of its
    /// opcode.
    calls: HashMap<u32, (u32, u32)>,
}

/// The wasm results of a function of the IR: its result, then the others.
pub(crate) fn results(f: &Function) -> Vec<ValType> {
    f.ret.iter().chain(&f.extra_rets).map(|&t| valtype(t)).collect()
}

/// The `result` instructions that follow each call of `f`.
pub(crate) fn call_results(f: &Function) -> HashMap<Value, Vec<(u32, Value)>> {
    let mut out: HashMap<Value, Vec<(u32, Value)>> = HashMap::new();
    for b in &f.blocks {
        for (i, &v) in b.insts.iter().enumerate() {
            if !matches!(f.inst(v), Inst::Call(..) | Inst::CallInd(..)) {
                continue;
            }
            for &r in &b.insts[i + 1..] {
                match f.inst(r) {
                    Inst::Result(c, n) if *c == v => out.entry(v).or_default().push((*n, r)),
                    _ => break,
                }
            }
        }
    }
    out
}

/// The signature a call implies, for callees known only by the call: imports
/// and indirect calls. The results are the call's value, then the values of
/// the `result` instructions after it.
pub(crate) fn implied_signature(
    f: &Function,
    call: Value,
    args: &[Value],
    results: &HashMap<Value, Vec<(u32, Value)>>,
) -> Result<FuncType> {
    let params = args.iter().map(|&a| valtype(f.value_type(a))).collect();
    let mut out: Vec<ValType> = f.ty(call).map(valtype).into_iter().collect();
    if let Some(extra) = results.get(&call) {
        if f.ty(call).is_none() {
            return Err(Error(format!("@{}: {call} has further results but no first result", f.name)));
        }
        for n in 1..=extra.iter().map(|x| x.0).max().unwrap_or(0) {
            match extra.iter().find(|x| x.0 == n) {
                Some(&(_, r)) => out.push(valtype(f.value_type(r))),
                None => return Err(Error(format!("@{}: the type of result {n} of {call} is unknown", f.name))),
            }
        }
    }
    Ok(FuncType { params, results: out })
}

/// The body of the function the table holds for `g`, a function with
/// several results, at wasm index `index`: it takes the arguments of `g`,
/// calls it, gives its first result and leaves the others in their globals.
pub(crate) fn thunk(cx: &Ctx, index: u32, g: &Function) -> Vec<u8> {
    let mut code = vec![0];
    for i in 0..g.params.len() as u32 {
        code.push(op::LOCAL_GET);
        uleb(&mut code, i as u64);
    }
    code.push(op::CALL);
    uleb(&mut code, index as u64);
    for (n, &t) in g.extra_rets.iter().enumerate().rev() {
        code.push(op::GLOBAL_SET);
        uleb(&mut code, cx.extra_globals[&(n as u32 + 1, valtype(t))] as u64);
    }
    code.push(op::END);
    code
}

/// The body of the function the second table holds for `g`, a function
/// with results whose address is taken, at wasm index `index`: it takes the
/// arguments of `g`, calls it and drops its results, for the calls through
/// a pointer that want none.
pub(crate) fn void_thunk(index: u32, g: &Function) -> Vec<u8> {
    let mut code = vec![0];
    for i in 0..g.params.len() as u32 {
        code.push(op::LOCAL_GET);
        uleb(&mut code, i as u64);
    }
    code.push(op::CALL);
    uleb(&mut code, index as u64);
    code.extend(std::iter::repeat_n(op::DROP, results(g).len()));
    code.push(op::END);
    code
}

/// Whether `f` calls through a pointer without taking a result, which the
/// second table is for.
pub(crate) fn has_void_call_ind(f: &Function) -> bool {
    f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::CallInd(..)) && f.ty(v).is_none())
}

/// The alignment (its logarithm) a load or a store tells the engine: that of
/// its size, or less where the IR says its address is less aligned
/// ([`Function::align`]) or hints it ([`Function::hint`]), as clang writes
/// `p2align`. Any address works; the engine may be slower where it was told
/// more than the truth.
fn hint(f: &Function, v: Value, natural: u32) -> u32 {
    f.align(v).or(f.hint(v)).map_or(natural, |a| natural.min(a.trailing_zeros()))
}

/// The instruction a call of one of the functions of the memory is
/// ([`ryvex_codegen::wasm`]).
pub(crate) fn memory_operation(callee: &str) -> Option<u8> {
    match callee {
        ryvex_codegen::wasm::MEMORY_SIZE => Some(op::MEMORY_SIZE),
        ryvex_codegen::wasm::MEMORY_GROW => Some(op::MEMORY_GROW),
        _ => None,
    }
}

fn narrow(t: Type) -> bool {
    matches!(t, Type::I8 | Type::I16)
}

/// Translates a function: the encoded locals and code of its entry in the
/// code section, without the size before it, and the references to the
/// module it holds (written by [`crate::resolve`]). `defined` holds the
/// functions of the module, by name.
pub(crate) fn compile(defined: &HashMap<&str, &Function>, f: &Function, form: Form) -> Result<CompiledFunction> {
    ryvex_codegen::unwind::refuse(f, "WebAssembly")?;
    match form {
        Form::Ir => body(defined, f, form),
        _ => body(defined, &crate::entries::single(f), form),
    }
}

fn body<'m>(defined: &HashMap<&'m str, &'m Function>, f: &'m Function, form: Form) -> Result<CompiledFunction> {
    // The C convention says nothing of the bits above a narrow parameter,
    // and a function of the module may be called by its address.
    let exported = !f.linkage.is_local() || f.name == "main" || form != Form::Ir;
    if f.stack_args().is_some() {
        return Err(Error(format!("@{}: stackargs: a function of WebAssembly receives no argument in memory", f.name)));
    }
    let slots = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|&v| match *f.inst(v) {
        Inst::Slot { size, align } => Some((size, align)),
        _ => None,
    });
    let slots: Vec<(u32, u32)> = slots.collect();
    ryvex_codegen::overalign::check_frame("WebAssembly", &f.name, &slots, 0, 0, ryvex_codegen::overalign::FRAME_LIMIT)?;
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let n = f.blocks.len();
    let mut fwd = vec![0u32; n];
    let mut header = vec![false; n];
    let mut reducible = true;
    for &p in &cfg.rpo {
        for &s in &cfg.succs[p.index()] {
            if cfg.order[s.index()] > cfg.order[p.index()] {
                fwd[s.index()] += 1;
            } else {
                header[s.index()] = true;
                reducible &= dom.dominates(s, p);
            }
        }
    }
    let mut e = Emitter {
        defined,
        form,
        f,
        cfg,
        dom,
        code: vec![],
        locals: vec![],
        nparams: f.params.len() as u32,
        local_of: vec![u32::MAX; f.insts.len()],
        labels: vec![],
        merge: fwd.iter().map(|&c| c >= 2).collect(),
        header,
        dispatch: None,
        frame: None,
        slot_offset: HashMap::new(),
        extra_ret_locals: vec![],
        results_of: call_results(f),
        scratch: HashMap::new(),
        relocs: vec![],
        calls: HashMap::new(),
    };
    e.assign_locals();
    e.prologue(exported);
    if reducible {
        e.tree(f.entry());
    } else {
        e.dispatch_loop();
    }
    // The constructs never end by falling through; this tells the validator.
    e.op(op::UNREACHABLE);
    e.op(op::END);
    if form != Form::Ir {
        let types = f.params.iter().map(|&t| valtype(t)).chain(e.locals.iter().copied()).collect();
        let body = Body {
            types,
            params: f.params.len(),
            results: results(f).len(),
            code: &e.code,
            relocs: &e.relocs,
            calls: &e.calls,
            frame: e.frame.as_ref().map(|f| f.fp),
        };
        if let Some(tidied) = tidy(&body) {
            (e.locals, e.code, e.relocs) = tidied;
        }
    }

    let mut out = vec![];
    let mut groups: Vec<(u32, ValType)> = vec![];
    for &t in &e.locals {
        match groups.last_mut() {
            Some((count, last)) if *last == t => *count += 1,
            _ => groups.push((1, t)),
        }
    }
    uleb(&mut out, groups.len() as u64);
    for (count, t) in groups {
        uleb(&mut out, count as u64);
        out.push(t.byte());
    }
    let header = out.len() as u32;
    out.extend_from_slice(&e.code);
    let relocs = e.relocs.into_iter().map(|r| CodeReloc { offset: r.offset + header, ..r }).collect();
    Ok(CompiledFunction { name: f.name.clone(), linkage: f.linkage, code: out, relocs, align: 1, thumb: false })
}

/// The name of a function type in a [`RelocKind::WasmType`] reference:
/// `i32,i64:i32`.
pub(crate) fn type_name(t: &FuncType) -> String {
    let list = |types: &[ValType]| types.iter().map(|t| t.name()).collect::<Vec<_>>().join(",");
    format!("{}:{}", list(&t.params), list(&t.results))
}

/// The function type of [`type_name`].
pub(crate) fn parse_type(s: &str) -> Option<FuncType> {
    let list = |s: &str| -> Option<Vec<ValType>> {
        if s.is_empty() { Some(vec![]) } else { s.split(',').map(ValType::parse).collect() }
    };
    let (params, results) = s.split_once(':')?;
    Some(FuncType { params: list(params)?, results: list(results)? })
}

/// Appends a zero of type `t`.
pub(crate) fn zero(code: &mut Vec<u8>, t: ValType) {
    match t {
        ValType::I32 => code.extend_from_slice(&[op::I32_CONST, 0]),
        ValType::I64 => code.extend_from_slice(&[op::I64_CONST, 0]),
        ValType::F32 => {
            code.push(op::F32_CONST);
            code.extend_from_slice(&[0; 4]);
        }
        ValType::F64 => {
            code.push(op::F64_CONST);
            code.extend_from_slice(&[0; 8]);
        }
    }
}

impl Emitter<'_, '_> {
    /// A reference to the module at the end of the code.
    fn reloc(&mut self, kind: RelocKind, symbol: &str, addend: i64) {
        let offset = self.code.len() as u32;
        self.relocs.push(CodeReloc { offset, kind, symbol: symbol.to_string(), addend });
    }

    fn new_local(&mut self, t: ValType) -> u32 {
        self.locals.push(t);
        self.nparams + self.locals.len() as u32 - 1
    }

    /// A local for short-lived temporaries of a type.
    fn scratch(&mut self, t: ValType) -> u32 {
        match self.scratch.get(&t) {
            Some(&l) => l,
            None => {
                let l = self.new_local(t);
                self.scratch.insert(t, l);
                l
            }
        }
    }

    /// Gives a local to every value placed in a reachable block, and lays out
    /// the slots in the frame.
    fn assign_locals(&mut self) {
        let f = self.f;
        let mut frame_size = 0u32;
        let mut frame_align = 16u32;
        let rpo = self.cfg.rpo.clone();
        for b in rpo {
            for &v in &f.block(b).insts {
                match f.inst(v) {
                    Inst::Param(i) => self.local_of[v.index()] = *i,
                    Inst::Slot { size, align } => {
                        let at = frame_size.next_multiple_of((*align).max(1));
                        frame_size = at + size;
                        frame_align = frame_align.max(*align);
                        self.slot_offset.insert(v, at);
                    }
                    _ => {}
                }
                if let Some(t) = f.ty(v)
                    && !matches!(f.inst(v), Inst::Param(_))
                {
                    self.local_of[v.index()] = self.new_local(valtype(t));
                }
            }
        }
        self.extra_ret_locals = f.extra_rets.iter().map(|&t| self.new_local(valtype(t))).collect();
        if !self.slot_offset.is_empty() || f.uses_dynamic_stack() {
            let saved = self.new_local(ValType::I32);
            let fp = self.new_local(ValType::I32);
            let calls = |v: &Value| matches!(f.inst(*v), Inst::Call(..) | Inst::CallInd(..) | Inst::Sys(..));
            let leaf =
                self.form != Form::Ir && !f.uses_dynamic_stack() && !f.blocks.iter().flat_map(|b| &b.insts).any(calls);
            let size = frame_size.next_multiple_of(16);
            self.frame = Some(Frame { saved, fp, size, align: frame_align, leaf });
        }
    }

    /// Clears the bits above the width of narrow parameters a host may pass,
    /// and allocates the frame.
    fn prologue(&mut self, exported: bool) {
        if exported {
            for (i, &t) in self.f.params.iter().enumerate() {
                if narrow(t) {
                    self.local_get(i as u32);
                    self.mask(t);
                    self.local_set(i as u32);
                }
            }
        }
        let Some(frame) = &self.frame else { return };
        let (saved, fp, size, align, leaf) = (frame.saved, frame.fp, frame.size, frame.align, frame.leaf);
        self.stack_pointer(op::GLOBAL_GET);
        self.op(op::LOCAL_TEE);
        self.u(saved);
        self.i32c(size as i32);
        self.op(op::I32_SUB);
        // The stack pointer of the C convention is a multiple of 16.
        if self.form == Form::Ir || align > 16 {
            self.i32c(-(align as i32));
            self.op(op::I32_AND);
        }
        self.op(op::LOCAL_TEE);
        self.u(fp);
        self.lower_stack(fp, leaf);
    }

    /// Makes the address on the stack, which the local `at` holds too, the
    /// stack pointer. Below the stack, it overflowed: the program stops (in
    /// an object, what the linker puts below decides, as for the code of
    /// clang). That of a `leaf` is only checked.
    fn lower_stack(&mut self, at: u32, leaf: bool) {
        if self.form != Form::Object {
            self.op(op::I32_CONST);
            self.reloc(RelocKind::WasmStackBottom, "", 0);
            self.op(op::I32_LT_U);
            self.trap_if();
            self.local_get(at);
        }
        if leaf {
            self.op(op::DROP);
        } else {
            self.stack_pointer(op::GLOBAL_SET);
        }
    }

    /// `global.get` or `global.set` of the stack pointer.
    fn stack_pointer(&mut self, opcode: u8) {
        self.op(opcode);
        if self.form == Form::Object {
            self.reloc(RelocKind::WasmStackBottom, STACK_POINTER, 0);
        } else {
            self.u(SP_GLOBAL);
        }
    }

    // ---- Encoding helpers ----

    fn op(&mut self, b: u8) {
        self.code.push(b);
    }

    fn u(&mut self, x: u32) {
        uleb(&mut self.code, x as u64);
    }

    fn i32c(&mut self, x: i32) {
        self.op(op::I32_CONST);
        sleb(&mut self.code, x as i64);
    }

    fn i64c(&mut self, x: i64) {
        self.op(op::I64_CONST);
        sleb(&mut self.code, x);
    }

    fn fc(&mut self, sub: u32) {
        self.op(op::PREFIX_FC);
        self.u(sub);
    }

    fn local_get(&mut self, l: u32) {
        self.op(op::LOCAL_GET);
        self.u(l);
    }

    fn local_set(&mut self, l: u32) {
        self.op(op::LOCAL_SET);
        self.u(l);
    }

    fn local(&self, v: Value) -> u32 {
        let l = self.local_of[v.index()];
        assert!(l != u32::MAX, "@{}: {v} has no local", self.f.name);
        l
    }

    fn get(&mut self, v: Value) {
        let l = self.local(v);
        self.local_get(l);
    }

    fn set(&mut self, v: Value) {
        let l = self.local(v);
        self.local_set(l);
    }

    /// Clears the bits of an `i32` above the width of a narrow type.
    fn mask(&mut self, t: Type) {
        if narrow(t) {
            self.i32c(t.mask() as i32);
            self.op(op::I32_AND);
        }
    }

    /// Sign-extends a narrow value on the stack to 32 bits.
    fn sext(&mut self, t: Type) {
        match t {
            Type::I8 => self.op(op::I32_EXTEND8_S),
            Type::I16 => self.op(op::I32_EXTEND16_S),
            _ => {}
        }
    }

    /// `if (cond) unreachable`.
    fn trap_if(&mut self) {
        self.op(op::IF);
        self.op(op::EMPTY);
        self.op(op::UNREACHABLE);
        self.op(op::END);
    }

    fn memarg(&mut self, align_log2: u32, offset: u32) {
        self.u(align_log2);
        self.u(offset);
    }

    /// Pushes `addr + off` as far as needed, and gives the static offset left
    /// for the memory instruction (which cannot be negative).
    fn address(&mut self, addr: Value, off: i32) -> u32 {
        self.get(addr);
        let known = || matches!(self.f.inst(addr), Inst::Slot { .. } | Inst::Addr(_));
        if off < 0 || self.form != Form::Ir && off > FREE_OFFSET && !known() {
            self.i32c(off);
            self.op(op::I32_ADD);
            0
        } else {
            off as u32
        }
    }

    fn depth(&self, l: Label) -> u32 {
        let pos = self.labels.iter().rposition(|&x| x == l).expect("the target of a branch encloses it");
        (self.labels.len() - 1 - pos) as u32
    }

    fn br(&mut self, l: Label) {
        let d = self.depth(l);
        self.op(op::BR);
        self.u(d);
    }

    fn open(&mut self, opcode: u8, l: Label) {
        self.op(opcode);
        self.op(op::EMPTY);
        self.labels.push(l);
    }

    fn close(&mut self) {
        self.op(op::END);
        self.labels.pop();
    }

    // ---- Control flow ----

    /// Writes `b` and every block it dominates.
    fn tree(&mut self, b: Block) {
        let mut merges: Vec<Block> =
            self.dom.children[b.index()].iter().copied().filter(|c| self.merge[c.index()]).collect();
        merges.sort_by_key(|c| self.cfg.order[c.index()]);
        if self.header[b.index()] {
            self.open(op::LOOP, Label::Loop(b));
            self.within(b, &merges);
            self.close();
        } else {
            self.within(b, &merges);
        }
    }

    /// Writes `b`, inside a `block` for each of the merge blocks it dominates,
    /// each merge block after the end of its `block`.
    fn within(&mut self, b: Block, merges: &[Block]) {
        match merges.split_last() {
            Some((&last, inner)) => {
                self.open(op::BLOCK, Label::Merge(last));
                self.within(b, inner);
                self.close();
                self.tree(last);
            }
            None => {
                self.body(b);
                self.terminator(b);
            }
        }
    }

    /// The edge `from -> to`: the phis of `to`, then the jump.
    fn branch(&mut self, from: Block, to: Block) {
        self.phi_copies(from, to);
        if let Some(label) = self.dispatch {
            self.i32c(self.cfg.order[to.index()] as i32);
            self.local_set(label);
            self.br(Label::Dispatch);
        } else if self.cfg.order[to.index()] <= self.cfg.order[from.index()] {
            self.br(Label::Loop(to));
        } else if self.merge[to.index()] {
            self.br(Label::Merge(to));
        } else {
            debug_assert_eq!(self.dom.idom[to.index()], Some(from));
            self.tree(to);
        }
    }

    /// The phis of `to` take their values from `from`, all at once: the
    /// sources go on the operand stack, then into the phis.
    fn phi_copies(&mut self, from: Block, to: Block) {
        let f = self.f;
        let moves: Vec<(Value, Value)> = f
            .block(to)
            .insts
            .iter()
            .map_while(|&v| match f.inst(v) {
                Inst::Phi(incoming) => Some((v, incoming.iter().find(|x| x.0 == from).map(|x| x.1))),
                _ => None,
            })
            .filter_map(|(v, x)| x.filter(|&x| x != v).map(|x| (v, x)))
            .collect();
        if self.form != Form::Ir {
            return self.copies_in_turn(moves.iter().map(|&(d, s)| (self.local(d), self.local(s))).collect());
        }
        for &(_, src) in &moves {
            self.get(src);
        }
        for &(dst, _) in moves.iter().rev() {
            self.set(dst);
        }
    }

    /// The same copies, each a statement of its own: one whose target is read
    /// by none of those left goes first, and a cycle goes through a new local.
    fn copies_in_turn(&mut self, mut left: Vec<(u32, u32)>) {
        left.retain(|(to, from)| to != from);
        let mut reads: HashMap<u32, u32> = HashMap::new();
        left.iter().for_each(|m| *reads.entry(m.1).or_default() += 1);
        while !left.is_empty() {
            let before = left.len();
            let mut later = vec![];
            for (to, from) in left {
                if reads.get(&to).is_some_and(|&n| n > 0) {
                    later.push((to, from));
                    continue;
                }
                self.local_get(from);
                self.local_set(to);
                *reads.get_mut(&from).expect("a local that is read") -= 1;
            }
            left = later;
            if left.len() == before {
                // Only cycles are left: what the first target holds goes
                // elsewhere.
                let to = left[0].0;
                let t = self.local_type(to);
                let kept = self.new_local(t);
                self.local_get(to);
                self.local_set(kept);
                left.iter_mut().filter(|m| m.1 == to).for_each(|m| m.1 = kept);
                let n = reads.insert(to, 0).unwrap_or(0);
                reads.insert(kept, n);
            }
        }
    }

    fn local_type(&self, l: u32) -> ValType {
        match l.checked_sub(self.nparams) {
            Some(i) => self.locals[i as usize],
            None => valtype(self.f.params[l as usize]),
        }
    }

    /// The fallback for irreducible graphs: a `loop` around one `block` per
    /// basic block, in reverse postorder, the first innermost; a `br_table`
    /// on the number of the next block leaves the `block` that its code
    /// follows. Every edge sets that number and branches back to the `loop`.
    fn dispatch_loop(&mut self) {
        let label = self.new_local(ValType::I32);
        self.dispatch = Some(label);
        let order = self.cfg.rpo.clone();
        self.open(op::LOOP, Label::Dispatch);
        for _ in &order {
            self.open(op::BLOCK, Label::Other);
        }
        self.local_get(label);
        self.op(op::BR_TABLE);
        self.u(order.len() as u32);
        for i in 0..order.len() {
            self.u(i as u32);
        }
        self.u(0);
        for &b in &order {
            self.close();
            self.body(b);
            self.terminator(b);
        }
        self.close();
    }

    fn terminator(&mut self, b: Block) {
        let f = self.f;
        match &f.block(b).term {
            Term::Ret(v) => {
                if let Some(frame) = self.frame.as_ref().filter(|f| !f.leaf) {
                    let saved = frame.saved;
                    self.local_get(saved);
                    self.stack_pointer(op::GLOBAL_SET);
                }
                if let Some(v) = v {
                    self.get(*v);
                }
                for l in self.extra_ret_locals.clone() {
                    self.local_get(l);
                }
                self.op(op::RETURN);
            }
            Term::Jump(t) => self.branch(b, *t),
            Term::Br(_, t, e) if t == e => self.branch(b, *t),
            Term::Br(c, t, e) => {
                self.get(*c);
                self.condition(f.value_type(*c));
                self.open(op::IF, Label::Other);
                self.branch(b, *t);
                self.op(op::ELSE);
                self.branch(b, *e);
                self.close();
            }
            Term::Switch(x, cases, default) => self.switch(b, *x, cases, *default),
            Term::Trap | Term::Unreachable => self.op(op::UNREACHABLE),
            Term::Invoke(..) | Term::Resume(_) => unreachable!("refused"),
        }
    }

    /// Turns an integer on the stack into an `i32` condition.
    fn condition(&mut self, t: Type) {
        if valtype(t) == ValType::I64 {
            self.i64c(0);
            self.op(op::I64_NE);
        }
    }

    /// A switch: one `block` per distinct target, the first innermost, and in
    /// the innermost a `br_table` (dense cases) or a chain of comparisons
    /// (sparse cases) that leaves the `block` of the target.
    fn switch(&mut self, b: Block, x: Value, cases: &[(u64, Block)], default: Block) {
        let t = self.f.value_type(x);
        let is64 = valtype(t) == ValType::I64;
        let mut arms: Vec<Block> = vec![];
        for &s in cases.iter().map(|c| &c.1).chain([&default]) {
            if !arms.contains(&s) {
                arms.push(s);
            }
        }
        let arm = |s: Block| arms.iter().position(|&a| a == s).expect("an arm per target") as u32;
        // Cases the value cannot hold never match; the first of equal cases wins.
        let limit = if is64 { u64::MAX } else { t.mask().min(u32::MAX as u64) };
        let mut live: Vec<(u64, u32)> = vec![];
        for &(c, s) in cases {
            if c <= limit && !live.iter().any(|l| l.0 == c) {
                live.push((c, arm(s)));
            }
        }
        let default_arm = arm(default);
        for _ in &arms {
            self.open(op::BLOCK, Label::Other);
        }
        let min = live.iter().map(|l| l.0).min().unwrap_or(0);
        let max = live.iter().map(|l| l.0).max().unwrap_or(0);
        // Cases 0 and u64::MAX span every value: no table holds them.
        let range = (max - min).saturating_add(1);
        if !live.is_empty() && range <= 1024 && range <= 4 * live.len() as u64 + 4 {
            let table: Vec<u32> =
                (0..range).map(|i| live.iter().find(|l| l.0 == min + i).map_or(default_arm, |l| l.1)).collect();
            self.get(x);
            if is64 {
                let tmp = self.scratch(ValType::I64);
                if min != 0 {
                    self.i64c(min as i64);
                    self.op(op::I64_SUB);
                }
                self.op(op::LOCAL_TEE);
                self.u(tmp);
                self.i64c(range as i64);
                self.op(op::I64_GE_U);
                self.op(op::BR_IF);
                self.u(default_arm);
                self.local_get(tmp);
                self.op(op::I32_WRAP_I64);
            } else if min != 0 {
                self.i32c(min as u32 as i32);
                self.op(op::I32_SUB);
            }
            self.op(op::BR_TABLE);
            self.u(table.len() as u32);
            for a in table {
                self.u(a);
            }
            self.u(default_arm);
        } else {
            for &(c, a) in &live {
                self.get(x);
                if is64 {
                    self.i64c(c as i64);
                    self.op(op::I64_EQ);
                } else {
                    self.i32c(c as u32 as i32);
                    self.op(op::I32_EQ);
                }
                self.op(op::BR_IF);
                self.u(a);
            }
            self.op(op::BR);
            self.u(default_arm);
        }
        for s in arms.clone() {
            self.close();
            self.branch(b, s);
        }
    }

    // ---- Instructions ----

    fn body(&mut self, b: Block) {
        let f = self.f;
        for &v in &f.block(b).insts {
            self.inst(v);
        }
    }

    fn inst(&mut self, v: Value) {
        let f = self.f;
        let ty = f.ty(v);
        let t = ty.unwrap_or(Type::I64);
        match f.inst(v) {
            Inst::VConst(_)
            | Inst::VBin(..)
            | Inst::VIcmp(..)
            | Inst::VFcmp(..)
            | Inst::VSplat(_)
            | Inst::VExtract(..)
            | Inst::VInsert(..)
            | Inst::VShuffle(..)
            | Inst::VHalf(..)
            | Inst::VConcat(..) => {
                unreachable!("vectors are scalarized before")
            }
            Inst::Param(_) | Inst::Phi(_) | Inst::Result(..) | Inst::Nop | Inst::Debug(..) => return,
            // Only what is left of an empty statement: the others are refused.
            Inst::Asm(_) => return,
            Inst::LandingPad { .. } | Inst::TypeId(_) => unreachable!("refused"),
            Inst::StackArgs(_) => unreachable!("refused"),
            Inst::StackSave => self.stack_pointer(op::GLOBAL_GET),
            Inst::StackRestore(p) => {
                self.get(*p);
                self.stack_pointer(op::GLOBAL_SET);
            }
            Inst::Alloca(size, align) => {
                // What the stack has left, in 64 bits: a size that is larger
                // wraps nothing.
                let bottom = self.new_local(ValType::I64);
                self.stack_pointer(op::GLOBAL_GET);
                self.op(op::I64_EXTEND_I32_U);
                self.get(*size);
                self.op(op::I64_SUB);
                self.op(op::LOCAL_TEE);
                self.u(bottom);
                self.i64c(0);
                self.op(op::I64_LT_S);
                self.trap_if();
                self.local_get(bottom);
                self.op(op::I32_WRAP_I64);
                self.i32c(-((*align).max(16) as i32));
                self.op(op::I32_AND);
                self.op(op::LOCAL_TEE);
                let l = self.local(v);
                self.u(l);
                self.lower_stack(l, false);
                return;
            }
            Inst::Iconst(x) => match valtype(t) {
                ValType::I64 => self.i64c(*x as i64),
                _ => self.i32c(*x as u32 as i32),
            },
            Inst::Fconst(x) => {
                if t == Type::F32 {
                    self.op(op::F32_CONST);
                    self.code.extend_from_slice(&(*x as f32).to_bits().to_le_bytes());
                } else {
                    self.op(op::F64_CONST);
                    self.code.extend_from_slice(&x.to_bits().to_le_bytes());
                }
            }
            Inst::Bin(o, a, b, _) if o.is_float() => {
                self.get(*a);
                self.get(*b);
                let base = if t == Type::F32 { op::F32_ADD } else { op::F64_ADD };
                let k = match o {
                    BinOp::FAdd => 0,
                    BinOp::FSub => 1,
                    BinOp::FMul => 2,
                    _ => 3,
                };
                self.op(base + k);
            }
            Inst::Bin(o, a, b, _) => self.int_binary(*o, t, *a, *b),
            Inst::Fma(..) => unreachable!("the multiplication-additions are computed before (`ryvex_codegen::fma`)"),
            Inst::Unary(UnOp::FNeg, a) => {
                self.get(*a);
                self.op(if t == Type::F32 { op::F32_NEG } else { op::F64_NEG });
            }
            Inst::Unary(UnOp::FSqrt, a) => {
                self.get(*a);
                self.op(if t == Type::F32 { op::F32_SQRT } else { op::F64_SQRT });
            }
            // `fround` is computed before (`ryvex_codegen::rounding`).
            Inst::Unary(
                o @ (UnOp::FFloor | UnOp::FCeil | UnOp::FTrunc | UnOp::FNearest | UnOp::FRound | UnOp::FRint),
                a,
            ) => {
                self.get(*a);
                let (f32_op, f64_op) = match o {
                    UnOp::FFloor => (op::F32_FLOOR, op::F64_FLOOR),
                    UnOp::FCeil => (op::F32_CEIL, op::F64_CEIL),
                    UnOp::FTrunc => (op::F32_TRUNC, op::F64_TRUNC),
                    UnOp::FNearest | UnOp::FRint => (op::F32_NEAREST, op::F64_NEAREST),
                    _ => unreachable!("fround is computed before"),
                };
                self.op(if t == Type::F32 { f32_op } else { f64_op });
            }
            Inst::Unary(UnOp::Neg, a) => {
                if valtype(t) == ValType::I64 {
                    self.i64c(0);
                    self.get(*a);
                    self.op(op::I64_SUB);
                } else {
                    self.i32c(0);
                    self.get(*a);
                    self.op(op::I32_SUB);
                    self.mask(t);
                }
            }
            // The number of bits for 0, as the operations say. `bswap` is
            // computed before (`ryvex_codegen::bits`).
            Inst::Unary(o @ (UnOp::Ctz | UnOp::Clz | UnOp::Bswap), a) => {
                self.get(*a);
                self.op(match (o, t == Type::I64) {
                    (UnOp::Ctz, false) => op::I32_CTZ,
                    (UnOp::Ctz, true) => op::I64_CTZ,
                    (UnOp::Clz, false) => op::I32_CLZ,
                    (UnOp::Clz, true) => op::I64_CLZ,
                    _ => unreachable!("bswap is computed before"),
                });
            }
            Inst::Unary(UnOp::Not, a) => {
                self.get(*a);
                if valtype(t) == ValType::I64 {
                    self.i64c(-1);
                    self.op(op::I64_XOR);
                } else {
                    self.i32c(if narrow(t) { t.mask() as i32 } else { -1 });
                    self.op(op::I32_XOR);
                }
            }
            Inst::Icmp(c, a, b) => {
                let at = f.value_type(*a);
                let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
                self.get(*a);
                if signed {
                    self.sext(at);
                }
                self.get(*b);
                if signed {
                    self.sext(at);
                }
                let k = match c {
                    ICond::Eq => 0,
                    ICond::Ne => 1,
                    ICond::Slt => 2,
                    ICond::Ult => 3,
                    ICond::Sgt => 4,
                    ICond::Ugt => 5,
                    ICond::Sle => 6,
                    ICond::Ule => 7,
                    ICond::Sge => 8,
                    ICond::Uge => 9,
                };
                self.op(if valtype(at) == ValType::I64 { op::I64_EQ } else { op::I32_EQ } + k);
            }
            Inst::Fcmp(c, a, b) => {
                let at = f.value_type(*a);
                self.get(*a);
                self.get(*b);
                let k = match c {
                    FCond::Eq => 0,
                    FCond::Ne => 1,
                    FCond::Lt => 2,
                    FCond::Gt => 3,
                    FCond::Le => 4,
                    FCond::Ge => 5,
                };
                self.op(if at == Type::F32 { op::F32_EQ } else { op::F64_EQ } + k);
            }
            Inst::Cast(o, a) => {
                self.get(*a);
                self.cast(*o, f.value_type(*a), t);
            }
            Inst::Select(c, a, b) => {
                self.get(*a);
                self.get(*b);
                self.get(*c);
                self.condition(f.value_type(*c));
                self.op(op::SELECT);
            }
            Inst::Load(a, off) => {
                let off = self.address(*a, *off);
                let (opcode, align) = match t {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => (op::I32_LOAD8_U, 0),
                    Type::I16 => (op::I32_LOAD16_U, 1),
                    Type::I32 => (op::I32_LOAD, 2),
                    Type::F32 => (op::F32_LOAD, 2),
                    Type::F64 => (op::F64_LOAD, 3),
                    Type::I64 | Type::Ptr => (op::I64_LOAD, 3),
                };
                self.op(opcode);
                self.memarg(hint(f, v, align), off);
                if t == Type::Ptr {
                    // Addresses take 8 bytes in memory, as in the IR.
                    self.op(op::I32_WRAP_I64);
                }
            }
            Inst::Store(x, a, off) => {
                let off = self.address(*a, *off);
                let xt = f.value_type(*x);
                self.get(*x);
                let (opcode, align) = match xt {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => (op::I32_STORE8, 0),
                    Type::I16 => (op::I32_STORE16, 1),
                    Type::I32 => (op::I32_STORE, 2),
                    Type::F32 => (op::F32_STORE, 2),
                    Type::F64 => (op::F64_STORE, 3),
                    Type::I64 => (op::I64_STORE, 3),
                    Type::Ptr => {
                        self.op(op::I64_EXTEND_I32_U);
                        (op::I64_STORE, 3)
                    }
                };
                self.op(opcode);
                self.memarg(hint(f, v, align), off);
            }
            Inst::Slot { size, .. } => {
                let (fp, at) = (self.frame.as_ref().expect("a frame for the slots").fp, self.slot_offset[&v]);
                self.local_get(fp);
                if at != 0 {
                    self.i32c(at as i32);
                    self.op(op::I32_ADD);
                }
                if self.form != Form::Ir {
                    self.set(v);
                    return;
                }
                self.op(op::LOCAL_TEE);
                self.u(self.local(v));
                // A slot starts with zeros, as in the interpreter.
                self.i32c(0);
                self.i32c(*size as i32);
                self.fc(op::MEMORY_FILL);
                self.op(0);
                return;
            }
            Inst::Addr(s) => {
                self.op(op::I32_CONST);
                self.reloc(RelocKind::WasmAddress, s, 0);
            }
            Inst::Call(callee, args, _) if self.form != Form::Ir && memory_operation(callee).is_some() => {
                for &a in args {
                    self.get(a);
                }
                self.op(memory_operation(callee).expect("one of them"));
                self.op(0);
            }
            Inst::Call(callee, args, _) => {
                for &a in args {
                    self.get(a);
                }
                let at = self.code.len() as u32;
                self.op(op::CALL);
                self.reloc(RelocKind::WasmFunction, callee, 0);
                if let Some(g) = self.defined.get(callee.as_str()) {
                    let (ret, extras) = (g.ret.is_some(), g.extra_rets.len() as u32);
                    self.calls.insert(at, (args.len() as u32, u32::from(ret) + extras));
                    // The linker may take the definition of another object.
                    let host = self.form == Form::Object && !g.linkage.is_local();
                    self.take_results(v, ret, extras, host);
                } else {
                    // An import, whose signature is the one this call implies
                    // (every call of it implies the same: see `crate::scan`).
                    let extras = self.results_of.get(&v).and_then(|r| r.iter().map(|x| x.0).max()).unwrap_or(0);
                    self.calls.insert(at, (args.len() as u32, u32::from(ty.is_some()) + extras));
                    self.take_results(v, ty.is_some(), extras, true);
                }
                return;
            }
            Inst::CallAs(..) => unreachable!("refused by the module"),
            Inst::CallInd(p, args, _) => {
                // The first result only: the table holds, for a function
                // with several results, a function that leaves the others in
                // globals (see `thunk`), so that a call need not name them
                // all; the optimizer removes the `result` instructions no one
                // reads. A call without a result goes through the second
                // table, whose functions give none (see `void_thunk`),
                // whatever its callee returns.
                let sig = FuncType {
                    params: args.iter().map(|&a| valtype(f.value_type(a))).collect(),
                    results: ty.map(valtype).into_iter().collect(),
                };
                for &a in args {
                    self.get(a);
                }
                self.get(*p);
                self.calls.insert(self.code.len() as u32, (args.len() as u32 + 1, u32::from(ty.is_some())));
                self.op(op::CALL_INDIRECT);
                self.reloc(RelocKind::WasmType, &type_name(&sig), 0);
                self.op(if ty.is_some() || self.form != Form::Ir { 0 } else { VOID_TABLE as u8 });
                self.take_results(v, ty.is_some(), 0, self.form != Form::Ir);
                for (n, r) in self.results_of.get(&v).cloned().unwrap_or_default() {
                    // A `global.get` of the global of the result, or zero if
                    // no function gives such a result.
                    let t = valtype(f.value_type(r));
                    self.reloc(RelocKind::WasmResultGlobal, t.name(), n as i64);
                    self.set(r);
                }
                return;
            }
            Inst::Sys(SysOp::Write, args) => {
                for &a in args {
                    self.get(a);
                }
                self.calls.insert(self.code.len() as u32, (args.len() as u32, 1));
                self.op(op::CALL);
                self.reloc(RelocKind::WasmImport, "write", 0);
            }
            Inst::Sys(SysOp::Exit, args) => {
                self.get(args[0]);
                self.calls.insert(self.code.len() as u32, (1, 0));
                self.op(op::CALL);
                self.reloc(RelocKind::WasmImport, "exit", 0);
                self.op(op::UNREACHABLE);
                return;
            }
            Inst::Sys(op, _) => unreachable!("sys {op} is refused before the bodies are written"),
            Inst::Copy(a) => self.get(*a),
            Inst::RetExtra(n, x) => {
                self.get(*x);
                let l = self.extra_ret_locals[*n as usize - 1];
                self.local_set(l);
                return;
            }
        }
        if ty.is_some() {
            self.set(v);
        }
    }

    /// After a call: the further results (on top of the stack) go to their
    /// `result` instructions, then the first result to the call's value.
    /// `ret`: whether the callee gives a first result. `host`: results of a
    /// host function, whose narrow integers are masked.
    fn take_results(&mut self, call: Value, ret: bool, extras: u32, host: bool) {
        let f = self.f;
        let found = self.results_of.get(&call).cloned().unwrap_or_default();
        for n in (1..=extras).rev() {
            match found.iter().find(|x| x.0 == n) {
                Some(&(_, r)) => {
                    if host {
                        self.mask(f.value_type(r));
                    }
                    self.set(r)
                }
                None => self.op(op::DROP),
            }
        }
        match (ret, f.ty(call)) {
            (true, Some(t)) => {
                if host {
                    self.mask(t);
                }
                self.set(call)
            }
            (true, None) => self.op(op::DROP),
            (false, Some(t)) => {
                // The interpreter gives 0 for a call to a function without result.
                self.zero(valtype(t));
                self.set(call)
            }
            (false, None) => {}
        }
    }

    /// Pushes a zero of type `t`.
    fn zero(&mut self, t: ValType) {
        zero(&mut self.code, t);
    }

    /// An integer operation: on `i32` for the narrow types, which are kept
    /// zero-extended (results that can overflow the width are masked; signed
    /// operations read sign-extended operands).
    fn int_binary(&mut self, o: BinOp, t: Type, a: Value, b: Value) {
        let is64 = valtype(t) == ValType::I64;
        let base = if is64 { op::I64_ADD } else { op::I32_ADD };
        // The offsets of the operations from `add`, the same for i32 and i64.
        let k = match o {
            BinOp::Add => 0,
            BinOp::Sub => 1,
            BinOp::Mul => 2,
            BinOp::SDiv => 3,
            BinOp::UDiv => 4,
            BinOp::SRem => 5,
            BinOp::URem => 6,
            BinOp::And => 7,
            BinOp::Or => 8,
            BinOp::Xor => 9,
            BinOp::Shl => 10,
            BinOp::AShr => 11,
            BinOp::LShr => 12,
            _ => unreachable!("float operation"),
        };
        let signed = matches!(o, BinOp::SDiv | BinOp::SRem | BinOp::AShr);
        if matches!(o, BinOp::SDiv | BinOp::SRem) && (o == BinOp::SRem || narrow(t)) && self.form == Form::Ir {
            // MIN / -1 overflows: wasm traps on it only for a full-width
            // division, and the remainder gives 0. The IR traps in every case
            // (LLVM IR does not say what it does).
            self.overflow_check(t, a, b);
        }
        self.get(a);
        if signed {
            self.sext(t);
        }
        self.get(b);
        if matches!(o, BinOp::SDiv | BinOp::SRem) {
            self.sext(t);
        }
        if matches!(o, BinOp::Shl | BinOp::AShr | BinOp::LShr) && narrow(t) {
            // The shift amount is taken modulo the width.
            self.i32c(t.bits() as i32 - 1);
            self.op(op::I32_AND);
        }
        self.op(base + k);
        if !matches!(o, BinOp::UDiv | BinOp::URem | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::LShr) {
            self.mask(t);
        }
    }

    /// Traps when `a` is the smallest signed integer of its type and `b` is -1.
    fn overflow_check(&mut self, t: Type, a: Value, b: Value) {
        self.get(a);
        if valtype(t) == ValType::I64 {
            self.i64c(i64::MIN);
            self.op(op::I64_EQ);
            self.get(b);
            self.i64c(-1);
            self.op(op::I64_EQ);
        } else {
            let bits = if narrow(t) { t.bits() } else { 32 };
            self.i32c((1u32 << (bits - 1)) as i32);
            self.op(op::I32_EQ);
            self.get(b);
            self.i32c(if narrow(t) { t.mask() as i32 } else { -1 });
            self.op(op::I32_EQ);
        }
        self.op(op::I32_AND);
        self.trap_if();
    }

    /// A conversion of the value on the stack, from `from` to `to`.
    fn cast(&mut self, o: CastOp, from: Type, to: Type) {
        let (wf, wt) = (valtype(from), valtype(to));
        match o {
            CastOp::Zext => {
                if wf == ValType::I32 && wt == ValType::I64 {
                    self.op(op::I64_EXTEND_I32_U);
                }
            }
            CastOp::Sext => {
                self.sext(from);
                if wt == ValType::I64 {
                    self.op(op::I64_EXTEND_I32_S);
                } else {
                    self.mask(to);
                }
            }
            CastOp::Trunc => {
                if wf == ValType::I64 && wt == ValType::I32 {
                    self.op(op::I32_WRAP_I64);
                }
                self.mask(to);
            }
            CastOp::Bitcast => match (from, to) {
                (Type::Ptr, Type::I64) => self.op(op::I64_EXTEND_I32_U),
                (Type::I64, Type::Ptr) => self.op(op::I32_WRAP_I64),
                (Type::I32, Type::F32) => self.op(op::F32_REINTERPRET_I32),
                (Type::F32, Type::I32) => self.op(op::I32_REINTERPRET_F32),
                (Type::I64, Type::F64) => self.op(op::F64_REINTERPRET_I64),
                (Type::F64, Type::I64) => self.op(op::I64_REINTERPRET_F64),
                (Type::Ptr, Type::F64) => {
                    self.op(op::I64_EXTEND_I32_U);
                    self.op(op::F64_REINTERPRET_I64);
                }
                (Type::F64, Type::Ptr) => {
                    self.op(op::I64_REINTERPRET_F64);
                    self.op(op::I32_WRAP_I64);
                }
                _ => {}
            },
            CastOp::FToSI | CastOp::FToUI => {
                let unsigned = o == CastOp::FToUI;
                let k = if from == Type::F64 { 2 } else { 0 } + unsigned as u32;
                match to {
                    Type::I64 => self.fc(op::I64_TRUNC_SAT_F32_S + k),
                    Type::Ptr => {
                        self.fc(op::I64_TRUNC_SAT_F32_S + k);
                        self.op(op::I32_WRAP_I64);
                    }
                    Type::I32 => self.fc(op::I32_TRUNC_SAT_F32_S + k),
                    _ => {
                        // Saturate to 32 bits, then clamp to the narrow range.
                        self.fc(op::I32_TRUNC_SAT_F32_S + k);
                        let s = self.scratch(ValType::I32);
                        if unsigned {
                            self.clamp(s, to.mask() as i32, op::I32_LT_U);
                        } else {
                            let half = 1i32 << (to.bits() - 1);
                            self.clamp(s, half - 1, op::I32_LT_S); // min(x, max)
                            self.clamp(s, -half, op::I32_GT_S); // max(x, min)
                            self.mask(to);
                        }
                    }
                }
            }
            CastOp::SIToF | CastOp::UIToF => {
                let f32 = to == Type::F32;
                let opcode = match (o, wf, from) {
                    (_, ValType::I32, Type::Ptr) | (CastOp::UIToF, ValType::I32, _) => {
                        if f32 {
                            op::F32_CONVERT_I32_U
                        } else {
                            op::F64_CONVERT_I32_U
                        }
                    }
                    (CastOp::SIToF, ValType::I32, _) => {
                        self.sext(from);
                        if f32 { op::F32_CONVERT_I32_S } else { op::F64_CONVERT_I32_S }
                    }
                    (CastOp::SIToF, _, _) => {
                        if f32 {
                            op::F32_CONVERT_I64_S
                        } else {
                            op::F64_CONVERT_I64_S
                        }
                    }
                    _ => {
                        if f32 {
                            op::F32_CONVERT_I64_U
                        } else {
                            op::F64_CONVERT_I64_U
                        }
                    }
                };
                self.op(opcode);
            }
            CastOp::FExt => self.op(op::F64_PROMOTE_F32),
            CastOp::FTrunc => self.op(op::F32_DEMOTE_F64),
        }
    }

    /// Replaces `x` on the stack by `x cmp bound ? x : bound`, through the
    /// scratch local `s`.
    fn clamp(&mut self, s: u32, bound: i32, cmp: u8) {
        self.op(op::LOCAL_TEE);
        self.u(s);
        self.i32c(bound);
        self.local_get(s);
        self.i32c(bound);
        self.op(cmp);
        self.op(op::SELECT);
    }
}
