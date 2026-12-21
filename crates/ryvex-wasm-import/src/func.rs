//! The translation of a function body to SSA form.
//!
//! The body is read once, in order. The operand stack holds SSA values with
//! their wasm types (checked as instructions pop them), and each local has
//! its current SSA value. Control frames remember what their label needs:
//!
//! - `block` and `if`: the label is the block after the `end`; each branch to
//!   it (and the fall-through) records its predecessor, the values it carries
//!   and the values of the locals. At the `end` all of them are known: a phi
//!   is made for each result and each local whose incoming values differ.
//! - `loop`: the label is the header, entered before the back edges are
//!   seen; the header gets a phi for each parameter and for each local the
//!   loop writes (found by a scan before the translation), and each branch
//!   back adds its values to them.
//!
//! Code after `br`, `br_table`, `return` or `unreachable` is dead up to the
//! end of its frame: its instructions are skipped (their immediates were
//! checked by the decoder, their types are not checked). At the end, phis
//! whose incoming values are all one value (or themselves) are replaced by
//! that value.

use crate::decode::{BlockType, Body, FuncType, MemArg, Op, ValType};
use crate::translate::{
    Const, Ctx, MEMORY, MEMORY_BYTES, Needs, descriptor, emit_call, emit_ret, ir_signature, ir_type, load_le_aligned,
    store_le_aligned,
};
use crate::{Error, runtime::Helper};
use ryvex_ir::{BinOp, Block, Builder, CastOp, FCond, Function, ICond, Inst, Term, Type, Value};
use std::collections::HashMap;

pub(crate) type Res<T> = Result<T, Error>;

pub(crate) fn err<T>(msg: impl Into<String>) -> Res<T> {
    Err(Error::new(msg))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Func,
    Block,
    Loop,
    If,
    Else,
}

/// An edge to the end of a block: the predecessor, the values of the
/// results, the values of the locals.
type Incoming = (Block, Vec<Value>, Vec<Value>);

struct Frame {
    kind: Kind,
    params: Vec<ValType>,
    results: Vec<ValType>,
    /// The height of the stack below the parameters.
    height: usize,
    /// Entered in dead code: nothing in it is translated.
    dead: bool,
    /// The end block (the header for a loop).
    label: Block,
    incoming: Vec<Incoming>,
    /// Loop: the phis of the parameters, and of the locals the loop writes.
    param_phis: Vec<Value>,
    local_phis: Vec<(usize, Value)>,
    /// If: the block of the else branch, and the state at the `if`.
    else_block: Block,
    if_params: Vec<Value>,
    if_locals: Vec<Value>,
}

pub(crate) struct Tx<'a, 'm> {
    pub cx: &'a Ctx<'m>,
    /// The index of the function.
    index: u32,
    pub needs: &'a mut Needs,
    pub f: Function,
    /// The block being filled; `None` in dead code.
    pub cur: Option<Block>,
    locals: Vec<Value>,
    local_types: Vec<ValType>,
    stack: Vec<(Value, ValType)>,
    frames: Vec<Frame>,
    trap: Option<Block>,
    /// The address of the memory as an `i64`, defined in the entry block.
    pub membase: Option<Value>,
    /// The locals each loop writes, by the position of its `loop`.
    loop_writes: HashMap<usize, Vec<u32>>,
}

/// The parameters and results of a block type.
pub(crate) fn block_sig(cx: &Ctx, bt: BlockType) -> Res<(Vec<ValType>, Vec<ValType>)> {
    Ok(match bt {
        BlockType::Empty => (vec![], vec![]),
        BlockType::Value(t) => (vec![], vec![t]),
        BlockType::Func(i) => match cx.wasm.types.get(i as usize) {
            Some(t) => (t.params.clone(), t.results.clone()),
            None => return err(format!("a block of type {i}, which does not exist")),
        },
    })
}

/// The locals written inside each loop, the nested loops included.
fn scan_loops(ops: &[Op]) -> HashMap<usize, Vec<u32>> {
    let mut result = HashMap::new();
    // Open constructs: (position of the loop, or None for a block or an if, writes).
    let mut open: Vec<(Option<usize>, Vec<u32>)> = vec![];
    for (i, op) in ops.iter().enumerate() {
        match op {
            Op::Loop(_) => open.push((Some(i), vec![])),
            Op::Block(_) | Op::If(_) => open.push((None, vec![])),
            Op::End => {
                if let Some((pos, mut writes)) = open.pop() {
                    writes.sort_unstable();
                    writes.dedup();
                    if let Some(parent) = open.last_mut() {
                        parent.1.extend_from_slice(&writes);
                    }
                    if let Some(p) = pos {
                        result.insert(p, writes);
                    }
                }
            }
            Op::LocalSet(l) | Op::LocalTee(l) => {
                if let Some(top) = open.last_mut() {
                    top.1.push(*l)
                }
            }
            _ => {}
        }
    }
    result
}

/// Translates the body of function `index`.
pub(crate) fn translate(cx: &Ctx, needs: &mut Needs, index: u32, body: &Body) -> Res<Function> {
    let info = &cx.funcs[index as usize];
    let ty: FuncType = info.ty.clone();
    let (params, ret, extra) = ir_signature(&ty);
    let mut f = Function::new(info.symbol.clone(), params, ret);
    f.extra_rets = extra;
    let mut b = Builder::new(&mut f);
    let mut locals = b.params();
    let mut local_types = ty.params.clone();
    // The locals start at zero.
    let mut zeros: HashMap<ValType, Value> = HashMap::new();
    for &t in &body.locals {
        let z = *zeros.entry(t).or_insert_with(|| match t {
            ValType::F32 | ValType::F64 => b.fconst(ir_type(t), 0.0),
            _ => b.iconst(ir_type(t), 0),
        });
        locals.push(z);
        local_types.push(t);
    }
    let membase = cx.memory.as_ref().map(|_| {
        let a = b.addr(MEMORY);
        b.cast(CastOp::Bitcast, a, Type::I64)
    });
    let ret_block = b.new_block();
    let entry = f.entry();
    let mut tx = Tx {
        cx,
        index,
        needs,
        f,
        cur: Some(entry),
        locals,
        local_types,
        stack: vec![],
        frames: vec![],
        trap: None,
        membase,
        loop_writes: scan_loops(&body.ops),
    };
    tx.frames.push(Frame {
        kind: Kind::Func,
        params: vec![],
        results: ty.results.clone(),
        height: 0,
        dead: false,
        label: ret_block,
        incoming: vec![],
        param_phis: vec![],
        local_phis: vec![],
        else_block: ret_block,
        if_params: vec![],
        if_locals: vec![],
    });
    for (pos, op) in body.ops.iter().enumerate() {
        if tx.frames.is_empty() {
            return err("instructions after the end of the function");
        }
        tx.op(pos, op)?;
    }
    if !tx.frames.is_empty() {
        return err("the function does not end");
    }
    let mut f = tx.f;
    remove_trivial_phis(&mut f);
    Ok(f)
}

impl Tx<'_, '_> {
    /// A builder on the current block.
    pub fn b(&mut self) -> Builder<'_> {
        let block = self.cur.expect("live code");
        Builder { func: &mut self.f, block }
    }

    pub fn iconst(&mut self, ty: Type, x: i64) -> Value {
        self.b().iconst(ty, x)
    }

    pub fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.b().bin(op, a, b)
    }

    pub fn cast(&mut self, op: CastOp, a: Value, ty: Type) -> Value {
        self.b().cast(op, a, ty)
    }

    pub fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.b().icmp(c, a, b)
    }

    pub fn fcmp(&mut self, c: FCond, a: Value, b: Value) -> Value {
        self.b().fcmp(c, a, b)
    }

    pub fn select(&mut self, c: Value, a: Value, b: Value) -> Value {
        self.b().select(c, a, b)
    }

    pub fn ty(&self, v: Value) -> Type {
        self.f.value_type(v)
    }

    /// The block that traps, shared by the checks of the function.
    fn trap_block(&mut self) -> Block {
        if let Some(t) = self.trap {
            return t;
        }
        let t = self.f.add_block();
        self.trap = Some(t);
        t
    }

    /// Traps if `bad` is not zero; the code goes on in a new block.
    pub fn trap_if(&mut self, bad: Value) {
        let trap = self.trap_block();
        let cont = self.f.add_block();
        self.b().br(bad, trap, cont);
        self.cur = Some(cont);
    }

    /// Traps if `ok` is zero.
    pub fn trap_unless(&mut self, ok: Value) {
        let trap = self.trap_block();
        let cont = self.f.add_block();
        self.b().br(ok, cont, trap);
        self.cur = Some(cont);
    }

    pub fn push(&mut self, v: Value, t: ValType) {
        self.stack.push((v, t));
    }

    fn frame(&self) -> &Frame {
        self.frames.last().expect("a frame")
    }

    pub fn pop_any(&mut self) -> Res<(Value, ValType)> {
        if self.stack.len() <= self.frame().height {
            return err("an instruction takes a value from an empty stack");
        }
        Ok(self.stack.pop().expect("checked"))
    }

    pub fn pop(&mut self, want: ValType) -> Res<Value> {
        let (v, t) = self.pop_any()?;
        if t != want {
            return err(format!("an instruction wants a {want} and finds a {t}"));
        }
        Ok(v)
    }

    /// Pops values of the given types (the last on top), in order.
    fn pop_list(&mut self, types: &[ValType]) -> Res<Vec<Value>> {
        let mut v = vec![Value(0); types.len()];
        for (i, &t) in types.iter().enumerate().rev() {
            v[i] = self.pop(t)?;
        }
        Ok(v)
    }

    /// The values of the given types on top of the stack, left there.
    fn peek_list(&mut self, types: &[ValType]) -> Res<Vec<Value>> {
        let v = self.pop_list(types)?;
        for (&x, &t) in v.iter().zip(types) {
            self.push(x, t);
        }
        Ok(v)
    }

    /// The rest of the frame is dead code.
    fn kill(&mut self) {
        self.cur = None;
        let h = self.frame().height;
        self.stack.truncate(h);
    }

    fn frame_index(&self, depth: u32) -> Res<usize> {
        match (self.frames.len() - 1).checked_sub(depth as usize) {
            Some(i) => Ok(i),
            None => err(format!("a branch to label {depth}, deeper than the blocks")),
        }
    }

    /// The types a branch to a label carries.
    fn label_types(&self, depth: u32) -> Res<Vec<ValType>> {
        let fr = &self.frames[self.frame_index(depth)?];
        Ok(if fr.kind == Kind::Loop { fr.params.clone() } else { fr.results.clone() })
    }

    /// Records an edge from the current block to a label; returns its block.
    fn edge(&mut self, depth: u32, values: Vec<Value>) -> Res<Block> {
        let from = self.cur.expect("live code");
        let i = self.frame_index(depth)?;
        let locals = self.locals.clone();
        let fr = &mut self.frames[i];
        if fr.kind == Kind::Loop {
            let mut adds: Vec<(Value, Value)> = fr.param_phis.iter().copied().zip(values).collect();
            adds.extend(fr.local_phis.iter().map(|&(l, phi)| (phi, locals[l])));
            let label = fr.label;
            for (phi, x) in adds {
                if let Inst::Phi(incoming) = self.f.inst_mut(phi) {
                    incoming.push((from, x));
                }
            }
            Ok(label)
        } else {
            fr.incoming.push((from, values, locals));
            Ok(fr.label)
        }
    }

    fn local(&self, i: u32) -> Res<usize> {
        if (i as usize) < self.locals.len() { Ok(i as usize) } else { err(format!("local {i} does not exist")) }
    }

    /// Emits a call to `symbol` of signature `ty`, with arguments taken from
    /// the stack, and pushes its results.
    fn call(&mut self, symbol: String, ty: &FuncType, callee: Option<Value>) -> Res<()> {
        let args = self.pop_list(&ty.params)?;
        let block = self.cur.expect("live code");
        let mut b = Builder { func: &mut self.f, block };
        let values = emit_call(&mut b, self.needs, &symbol, callee, ty, args);
        for (&v, &t) in values.iter().zip(&ty.results) {
            self.push(v, t);
        }
        Ok(())
    }

    /// Returns `values` from the function, in the current block.
    fn ret(&mut self, values: &[Value]) {
        let block = self.cur.expect("live code");
        let ty = self.cx.funcs[self.index as usize].ty.clone();
        let mut b = Builder { func: &mut self.f, block };
        emit_ret(&mut b, self.needs, &ty, values);
    }

    /// A constant of the module (immutable global, reference).
    pub fn constant(&mut self, c: Const, t: ValType) -> Value {
        match c {
            Const::I32(x) => self.iconst(Type::I32, x as i64),
            Const::I64(x) => self.iconst(Type::I64, x),
            Const::F32(bits) => self.f32_const(bits),
            Const::F64(bits) => self.f64_const(bits),
            Const::Null => {
                debug_assert!(t.is_ref());
                self.iconst(Type::Ptr, 0)
            }
            Const::Func(f) => {
                self.needs.descriptors.insert(f);
                self.b().addr(descriptor(f))
            }
        }
    }

    /// An `f32` of these exact bits (NaNs go through an integer).
    pub fn f32_const(&mut self, bits: u32) -> Value {
        let x = f32::from_bits(bits);
        if x.is_nan() {
            let i = self.iconst(Type::I32, bits as i64);
            self.cast(CastOp::Bitcast, i, Type::F32)
        } else {
            self.b().fconst(Type::F32, x as f64)
        }
    }

    pub fn f64_const(&mut self, bits: u64) -> Value {
        let x = f64::from_bits(bits);
        if x.is_nan() {
            let i = self.iconst(Type::I64, bits as i64);
            self.cast(CastOp::Bitcast, i, Type::F64)
        } else {
            self.b().fconst(Type::F64, x)
        }
    }

    /// The current size of the memory in bytes, as an `i64`.
    pub fn memory_bytes(&mut self) -> Res<Value> {
        let Some(m) = self.cx.memory.as_ref() else { return err("an instruction on memory, without a memory") };
        if m.growable {
            let a = self.b().addr(MEMORY_BYTES);
            Ok(self.b().load(Type::I64, a, 0))
        } else {
            let n = m.initial as i64 * crate::translate::PAGE as i64;
            Ok(self.iconst(Type::I64, n))
        }
    }

    /// The address in memory of `size` bytes at `addr` (an `i32`) plus
    /// `offset`, checked; with the offset to give the access.
    pub fn mem_addr(&mut self, addr: Value, offset: u32, size: u32) -> Res<(Value, i32)> {
        let Some(base) = self.membase else { return err("an access to memory, without a memory") };
        let a = self.cast(CastOp::Zext, addr, Type::I64);
        if self.cx.opts.bounds_checks {
            let limit = self.memory_bytes()?;
            let extent = self.iconst(Type::I64, offset as i64 + size as i64);
            let end = self.bin(BinOp::Add, a, extent);
            let bad = self.icmp(ICond::Ugt, end, limit);
            self.trap_if(bad);
        }
        let sum = self.bin(BinOp::Add, base, a);
        let p = self.cast(CastOp::Bitcast, sum, Type::Ptr);
        if offset <= i32::MAX as u32 {
            Ok((p, offset as i32))
        } else {
            let o = self.iconst(Type::I64, offset as i64);
            let sum = self.bin(BinOp::Add, sum, o);
            Ok((self.cast(CastOp::Bitcast, sum, Type::Ptr), 0))
        }
    }

    /// Checks that `[start, start + len)` (both `i64`) is within `limit`.
    pub fn check_range(&mut self, start: Value, len: Value, limit: Value) {
        let end = self.bin(BinOp::Add, start, len);
        let bad = self.icmp(ICond::Ugt, end, limit);
        self.trap_if(bad);
    }

    /// `base + offset` as a `ptr`, for `i64` values.
    pub fn ptr_add(&mut self, base: Value, offset: Value) -> Value {
        let base = if self.ty(base) == Type::Ptr { self.cast(CastOp::Bitcast, base, Type::I64) } else { base };
        let s = self.bin(BinOp::Add, base, offset);
        self.cast(CastOp::Bitcast, s, Type::Ptr)
    }

    pub fn helper(&mut self, h: Helper, args: Vec<Value>, ret: Option<Type>) -> Value {
        self.needs.helpers.insert(h);
        self.b().call(h.symbol(), args, ret)
    }

    /// The size of a table, as an `i64`.
    fn table_size(&mut self, t: u32) -> Res<Value> {
        let Some(info) = self.cx.tables.get(t as usize) else { return err(format!("table {t} does not exist")) };
        match info.size_symbol.clone() {
            Some(s) => {
                let a = self.b().addr(s);
                Ok(self.b().load(Type::I64, a, 0))
            }
            None => {
                let n = info.initial as i64;
                Ok(self.iconst(Type::I64, n))
            }
        }
    }

    /// The address of element `i` (an `i32`) of a table, checked.
    fn table_slot(&mut self, t: u32, i: Value) -> Res<Value> {
        let size = self.table_size(t)?;
        let i = self.cast(CastOp::Zext, i, Type::I64);
        let bad = self.icmp(ICond::Uge, i, size);
        self.trap_if(bad);
        let base = self.table_base(t);
        let eight = self.iconst(Type::I64, 8);
        let off = self.bin(BinOp::Mul, i, eight);
        Ok(self.ptr_add(base, off))
    }

    /// The address of a table.
    fn table_base(&mut self, t: u32) -> Value {
        let symbol = self.cx.tables[t as usize].symbol.clone();
        self.b().addr(symbol)
    }

    fn table_type(&self, t: u32) -> Res<ValType> {
        match self.cx.tables.get(t as usize) {
            Some(info) => Ok(info.elem),
            None => err(format!("table {t} does not exist")),
        }
    }

    fn op(&mut self, pos: usize, op: &Op) -> Res<()> {
        // Dead code: only the structure matters.
        if self.cur.is_none() {
            return self.dead_op(op);
        }
        match op {
            Op::Unreachable => {
                self.b().term(Term::Trap);
                self.kill();
            }
            Op::Nop => {}
            Op::Block(bt) => {
                let (params, results) = block_sig(self.cx, *bt)?;
                self.peek_list(&params)?;
                let label = self.f.add_block();
                self.open(Kind::Block, params, results, label);
            }
            Op::Loop(bt) => {
                let (params, results) = block_sig(self.cx, *bt)?;
                let values = self.pop_list(&params)?;
                let from = self.cur.expect("live");
                let header = self.f.add_block();
                self.b().jump(header);
                self.cur = Some(header);
                let mut param_phis = vec![];
                for (&v, &t) in values.iter().zip(&params) {
                    let phi = self.b().phi(ir_type(t), vec![(from, v)]);
                    param_phis.push(phi);
                    self.push(phi, t);
                }
                let mut local_phis = vec![];
                let writes = self.loop_writes.get(&pos).cloned().unwrap_or_default();
                for l in writes {
                    let l = self.local(l)?;
                    let t = ir_type(self.local_types[l]);
                    let old = self.locals[l];
                    let phi = self.b().phi(t, vec![(from, old)]);
                    self.locals[l] = phi;
                    local_phis.push((l, phi));
                }
                self.open(Kind::Loop, params, results, header);
                let fr = self.frames.last_mut().expect("just pushed");
                fr.param_phis = param_phis;
                fr.local_phis = local_phis;
            }
            Op::If(bt) => {
                let (params, results) = block_sig(self.cx, *bt)?;
                let cond = self.pop(ValType::I32)?;
                let if_params = self.peek_list(&params)?;
                let (then_b, else_b, end) = (self.f.add_block(), self.f.add_block(), self.f.add_block());
                self.b().br(cond, then_b, else_b);
                self.cur = Some(then_b);
                let if_locals = self.locals.clone();
                self.open(Kind::If, params, results, end);
                let fr = self.frames.last_mut().expect("just pushed");
                fr.else_block = else_b;
                fr.if_params = if_params;
                fr.if_locals = if_locals;
            }
            Op::Else => self.else_()?,
            Op::End => self.end()?,
            Op::Br(depth) => {
                let types = self.label_types(*depth)?;
                let values = self.pop_list(&types)?;
                let target = self.edge(*depth, values)?;
                self.b().jump(target);
                self.kill();
            }
            Op::BrIf(depth) => {
                let cond = self.pop(ValType::I32)?;
                let types = self.label_types(*depth)?;
                let values = self.peek_list(&types)?;
                let target = self.edge(*depth, values)?;
                let cont = self.f.add_block();
                self.b().br(cond, target, cont);
                self.cur = Some(cont);
            }
            Op::BrTable(labels, default) => {
                let index = self.pop(ValType::I32)?;
                let types = self.label_types(*default)?;
                for &l in labels {
                    if self.label_types(l)?.len() != types.len() {
                        return err("br_table to labels of different arities");
                    }
                }
                let values = self.peek_list(&types)?;
                for &l in labels {
                    let lt = self.label_types(l)?;
                    self.peek_list(&lt)?;
                }
                let mut targets: HashMap<u32, Block> = HashMap::new();
                let mut cases = vec![];
                for (i, &l) in labels.iter().enumerate() {
                    let target = match targets.get(&l) {
                        Some(&b) => b,
                        None => {
                            let b = self.edge(l, values.clone())?;
                            targets.insert(l, b);
                            b
                        }
                    };
                    cases.push((i as u64, target));
                }
                let default_block = match targets.get(default) {
                    Some(&b) => b,
                    None => self.edge(*default, values)?,
                };
                // Cases that go where the default goes need no entry.
                cases.retain(|c| c.1 != default_block);
                self.b().term(Term::Switch(index, cases, default_block));
                self.kill();
            }
            Op::Return => {
                let results = self.frames[0].results.clone();
                let values = self.pop_list(&results)?;
                self.ret(&values);
                self.kill();
            }
            Op::Call(i) => {
                let Some(info) = self.cx.funcs.get(*i as usize) else {
                    return err(format!("a call to function {i}, which does not exist"));
                };
                let (symbol, ty) = (info.symbol.clone(), info.ty.clone());
                self.call(symbol, &ty, None)?;
            }
            Op::CallIndirect { ty, table } => {
                let Some(sig) = self.cx.wasm.types.get(*ty as usize).cloned() else {
                    return err(format!("call_indirect with type {ty}, which does not exist"));
                };
                if self.table_type(*table)? != ValType::FuncRef {
                    return err("call_indirect through a table that is not of funcref");
                }
                let i = self.pop(ValType::I32)?;
                let slot = self.table_slot(*table, i)?;
                let desc = self.b().load(Type::Ptr, slot, 0);
                let null = self.iconst(Type::Ptr, 0);
                let is_null = self.icmp(ICond::Eq, desc, null);
                self.trap_if(is_null);
                let id = self.b().load(Type::I64, desc, 8);
                let want = self.iconst(Type::I64, self.cx.canon[*ty as usize] as i64);
                let wrong = self.icmp(ICond::Ne, id, want);
                self.trap_if(wrong);
                let p = self.b().load(Type::Ptr, desc, 0);
                self.call(String::new(), &sig, Some(p))?;
            }
            Op::Drop => {
                self.pop_any()?;
            }
            Op::Select(t) => {
                let cond = self.pop(ValType::I32)?;
                let (b, tb) = self.pop_any()?;
                let (a, ta) = self.pop_any()?;
                if ta != tb {
                    return err(format!("select of a {ta} and a {tb}"));
                }
                match t {
                    Some(t) if *t != ta => return err(format!("select of {t} with {ta} operands")),
                    None if ta.is_ref() => return err("select of references without a type"),
                    _ => {}
                }
                let r = self.select(cond, a, b);
                self.push(r, ta);
            }
            Op::LocalGet(i) => {
                let l = self.local(*i)?;
                self.push(self.locals[l], self.local_types[l]);
            }
            Op::LocalSet(i) => {
                let l = self.local(*i)?;
                self.locals[l] = self.pop(self.local_types[l])?;
            }
            Op::LocalTee(i) => {
                let l = self.local(*i)?;
                let v = self.pop(self.local_types[l])?;
                self.locals[l] = v;
                self.push(v, self.local_types[l]);
            }
            Op::GlobalGet(i) => {
                let Some(g) = self.cx.globals.get(*i as usize).cloned() else {
                    return err(format!("global {i} does not exist"));
                };
                let v = if g.mutable {
                    let a = self.b().addr(g.symbol);
                    self.b().load(ir_type(g.ty), a, 0)
                } else {
                    self.constant(g.init, g.ty)
                };
                self.push(v, g.ty);
            }
            Op::GlobalSet(i) => {
                let Some(g) = self.cx.globals.get(*i as usize).cloned() else {
                    return err(format!("global {i} does not exist"));
                };
                if !g.mutable {
                    return err(format!("global.set of the immutable global {i}"));
                }
                let v = self.pop(g.ty)?;
                let a = self.b().addr(g.symbol);
                self.b().store(v, a, 0);
            }
            Op::TableGet(t) => {
                let et = self.table_type(*t)?;
                let i = self.pop(ValType::I32)?;
                let slot = self.table_slot(*t, i)?;
                let v = self.b().load(Type::Ptr, slot, 0);
                self.push(v, et);
            }
            Op::TableSet(t) => {
                let et = self.table_type(*t)?;
                let v = self.pop(et)?;
                let i = self.pop(ValType::I32)?;
                let slot = self.table_slot(*t, i)?;
                self.b().store(v, slot, 0);
            }
            Op::Load(code, arg) => self.load(*code, *arg)?,
            Op::Store(code, arg) => self.store(*code, *arg)?,
            Op::MemorySize => {
                let bytes = self.memory_bytes()?;
                let sixteen = self.iconst(Type::I64, 16);
                let pages = self.bin(BinOp::LShr, bytes, sixteen);
                let r = self.cast(CastOp::Trunc, pages, Type::I32);
                self.push(r, ValType::I32);
            }
            Op::MemoryGrow => self.memory_grow()?,
            Op::I32Const(x) => {
                let v = self.iconst(Type::I32, *x as i64);
                self.push(v, ValType::I32);
            }
            Op::I64Const(x) => {
                let v = self.iconst(Type::I64, *x);
                self.push(v, ValType::I64);
            }
            Op::F32Const(bits) => {
                let v = self.f32_const(*bits);
                self.push(v, ValType::F32);
            }
            Op::F64Const(bits) => {
                let v = self.f64_const(*bits);
                self.push(v, ValType::F64);
            }
            Op::Num(code) => self.numeric(*code)?,
            Op::TruncSat(n) => self.trunc_sat(*n)?,
            Op::MemoryInit(seg) => self.memory_init(*seg)?,
            Op::DataDrop(seg) => {
                if *seg >= self.cx.data_count {
                    return err(format!("data.drop of segment {seg}, which does not exist"));
                }
                self.needs.data_segments.insert(*seg);
                let a = self.b().addr(crate::translate::data_len(*seg));
                let zero = self.iconst(Type::I64, 0);
                self.b().store(zero, a, 0);
            }
            Op::MemoryCopy => {
                let n = self.pop(ValType::I32)?;
                let s = self.pop(ValType::I32)?;
                let d = self.pop(ValType::I32)?;
                let limit = self.memory_bytes()?;
                let base = self.membase.expect("a memory");
                let [n, s, d] = [n, s, d].map(|x| self.cast(CastOp::Zext, x, Type::I64));
                if self.cx.opts.bounds_checks {
                    self.check_range(s, n, limit);
                    self.check_range(d, n, limit);
                }
                let dp = self.ptr_add(base, d);
                let sp = self.ptr_add(base, s);
                self.helper(Helper::MemMove, vec![dp, sp, n], None);
            }
            Op::MemoryFill => {
                let n = self.pop(ValType::I32)?;
                let v = self.pop(ValType::I32)?;
                let d = self.pop(ValType::I32)?;
                let limit = self.memory_bytes()?;
                let base = self.membase.expect("a memory");
                let [n, d] = [n, d].map(|x| self.cast(CastOp::Zext, x, Type::I64));
                if self.cx.opts.bounds_checks {
                    self.check_range(d, n, limit);
                }
                let dp = self.ptr_add(base, d);
                self.helper(Helper::MemSet, vec![dp, v, n], None);
            }
            Op::TableInit { elem, table } => self.table_init(*elem, *table)?,
            Op::ElemDrop(seg) => {
                if *seg >= self.cx.elem_count {
                    return err(format!("elem.drop of segment {seg}, which does not exist"));
                }
                self.needs.elem_segments.insert(*seg);
                let a = self.b().addr(crate::translate::elem_len(*seg));
                let zero = self.iconst(Type::I64, 0);
                self.b().store(zero, a, 0);
            }
            Op::TableCopy { dst, src } => {
                if self.table_type(*dst)? != self.table_type(*src)? {
                    return err("table.copy between tables of different types");
                }
                let n = self.pop(ValType::I32)?;
                let s = self.pop(ValType::I32)?;
                let d = self.pop(ValType::I32)?;
                let [n, s, d] = [n, s, d].map(|x| self.cast(CastOp::Zext, x, Type::I64));
                let src_size = self.table_size(*src)?;
                self.check_range(s, n, src_size);
                let dst_size = self.table_size(*dst)?;
                self.check_range(d, n, dst_size);
                let eight = self.iconst(Type::I64, 8);
                let [n, s, d] = [n, s, d].map(|x| self.bin(BinOp::Mul, x, eight));
                let sb = self.table_base(*src);
                let db = self.table_base(*dst);
                let sp = self.ptr_add(sb, s);
                let dp = self.ptr_add(db, d);
                self.helper(Helper::MemMove, vec![dp, sp, n], None);
            }
            Op::TableGrow(t) => self.table_grow(*t)?,
            Op::TableSize(t) => {
                let n = self.table_size(*t)?;
                let r = self.cast(CastOp::Trunc, n, Type::I32);
                self.push(r, ValType::I32);
            }
            Op::TableFill(t) => {
                let et = self.table_type(*t)?;
                let n = self.pop(ValType::I32)?;
                let v = self.pop(et)?;
                let i = self.pop(ValType::I32)?;
                let [n, i] = [n, i].map(|x| self.cast(CastOp::Zext, x, Type::I64));
                let size = self.table_size(*t)?;
                self.check_range(i, n, size);
                let base = self.table_base(*t);
                let eight = self.iconst(Type::I64, 8);
                let off = self.bin(BinOp::Mul, i, eight);
                let p = self.ptr_add(base, off);
                self.helper(Helper::Fill8, vec![p, v, n], None);
            }
            Op::RefNull(t) => {
                let v = self.iconst(Type::Ptr, 0);
                self.push(v, *t);
            }
            Op::RefIsNull => {
                let (v, t) = self.pop_any()?;
                if !t.is_ref() {
                    return err(format!("ref.is_null of a {t}"));
                }
                let null = self.iconst(Type::Ptr, 0);
                let c = self.icmp(ICond::Eq, v, null);
                let r = self.cast(CastOp::Zext, c, Type::I32);
                self.push(r, ValType::I32);
            }
            Op::RefFunc(i) => {
                if *i >= self.cx.wasm.function_count() {
                    return err(format!("ref.func {i}: no such function"));
                }
                let v = self.constant(Const::Func(*i), ValType::FuncRef);
                self.push(v, ValType::FuncRef);
            }
        }
        Ok(())
    }

    /// An instruction in dead code: only the frames are followed.
    fn dead_op(&mut self, op: &Op) -> Res<()> {
        match op {
            Op::Block(bt) | Op::Loop(bt) | Op::If(bt) => {
                let (params, results) = block_sig(self.cx, *bt)?;
                let kind = match op {
                    Op::Loop(_) => Kind::Loop,
                    Op::If(_) => Kind::If,
                    _ => Kind::Block,
                };
                let label = Block(0);
                self.frames.push(Frame {
                    kind,
                    params,
                    results,
                    height: self.stack.len(),
                    dead: true,
                    label,
                    incoming: vec![],
                    param_phis: vec![],
                    local_phis: vec![],
                    else_block: label,
                    if_params: vec![],
                    if_locals: vec![],
                });
                Ok(())
            }
            Op::Else => self.else_(),
            Op::End => self.end(),
            _ => Ok(()),
        }
    }

    fn open(&mut self, kind: Kind, params: Vec<ValType>, results: Vec<ValType>, label: Block) {
        let height = self.stack.len() - params.len();
        self.frames.push(Frame {
            kind,
            params,
            results,
            height,
            dead: false,
            label,
            incoming: vec![],
            param_phis: vec![],
            local_phis: vec![],
            else_block: label,
            if_params: vec![],
            if_locals: vec![],
        });
    }

    /// Checks that the stack holds exactly the results of the frame.
    fn check_results(&mut self) -> Res<Vec<Value>> {
        let results = self.frame().results.clone();
        let values = self.pop_list(&results)?;
        if self.stack.len() != self.frame().height {
            return err(format!(
                "{} values left on the stack at the end of a block",
                self.stack.len() - self.frame().height
            ));
        }
        Ok(values)
    }

    fn else_(&mut self) -> Res<()> {
        if self.frame().kind != Kind::If {
            return err("else without if");
        }
        if self.frame().dead {
            self.frames.last_mut().expect("a frame").kind = Kind::Else;
            return Ok(());
        }
        if self.cur.is_some() {
            let values = self.check_results()?;
            let from = self.cur.expect("live");
            let locals = self.locals.clone();
            let fr = self.frames.last_mut().expect("a frame");
            let label = fr.label;
            fr.incoming.push((from, values, locals));
            self.b().jump(label);
        }
        let fr = self.frames.last_mut().expect("a frame");
        fr.kind = Kind::Else;
        self.cur = Some(fr.else_block);
        self.locals = fr.if_locals.clone();
        let restore: Vec<(Value, ValType)> = fr.if_params.iter().copied().zip(fr.params.iter().copied()).collect();
        let h = fr.height;
        self.stack.truncate(h);
        self.stack.extend(restore);
        Ok(())
    }

    fn end(&mut self) -> Res<()> {
        let kind = self.frame().kind;
        if self.frame().dead {
            let fr = self.frames.pop().expect("a frame");
            self.stack.truncate(fr.height);
            return Ok(());
        }
        if kind == Kind::Loop {
            // The values on the stack go on; the header is complete.
            if self.cur.is_some() {
                let values = self.check_results()?;
                let results = self.frame().results.clone();
                let fr = self.frames.pop().expect("a frame");
                self.stack.truncate(fr.height);
                self.stack.extend(values.into_iter().zip(results));
            } else {
                let fr = self.frames.pop().expect("a frame");
                self.stack.truncate(fr.height);
            }
            return Ok(());
        }
        if self.cur.is_some() {
            let values = self.check_results()?;
            let from = self.cur.expect("live");
            let locals = self.locals.clone();
            let label = self.frame().label;
            self.frames.last_mut().expect("a frame").incoming.push((from, values, locals));
            self.b().jump(label);
        }
        let mut fr = self.frames.pop().expect("a frame");
        if fr.kind == Kind::If {
            // No else: the parameters go through as the results.
            if fr.params != fr.results {
                return err("an if without else whose parameters are not its results");
            }
            let e = fr.else_block;
            self.f.block_mut(e).term = Term::Jump(fr.label);
            fr.incoming.push((e, fr.if_params.clone(), fr.if_locals.clone()));
        }
        self.stack.truncate(fr.height);
        if fr.incoming.is_empty() {
            // Nothing reaches the end: the code after it is dead too.
            self.cur = None;
            return Ok(());
        }
        // The merge: a phi where the incoming values differ.
        let label = fr.label;
        self.cur = Some(label);
        let merge = |tx: &mut Self, ty: Type, pick: &dyn Fn(&Incoming) -> Value| -> Value {
            let first = pick(&fr.incoming[0]);
            if fr.incoming.iter().all(|x| pick(x) == first) {
                return first;
            }
            let list = fr.incoming.iter().map(|x| (x.0, pick(x))).collect();
            tx.b().phi(ty, list)
        };
        let mut results = vec![];
        for (i, &t) in fr.results.iter().enumerate() {
            results.push(merge(self, ir_type(t), &|x: &Incoming| x.1[i]));
        }
        for l in 0..self.locals.len() {
            let t = ir_type(self.local_types[l]);
            self.locals[l] = merge(self, t, &|x: &Incoming| x.2[l]);
        }
        if fr.kind == Kind::Func {
            self.ret(&results);
            self.cur = None;
            return Ok(());
        }
        self.stack.extend(results.into_iter().zip(fr.results.iter().copied()));
        Ok(())
    }

    fn memory_grow(&mut self) -> Res<()> {
        let delta = self.pop(ValType::I32)?;
        let Some(m) = self.cx.memory.clone() else { return err("memory.grow without a memory") };
        let a = self.b().addr(MEMORY_BYTES);
        let bytes = self.b().load(Type::I64, a, 0);
        let sixteen = self.iconst(Type::I64, 16);
        let pages = self.bin(BinOp::LShr, bytes, sixteen);
        let delta = self.cast(CastOp::Zext, delta, Type::I64);
        let new = self.bin(BinOp::Add, pages, delta);
        let reserved = self.iconst(Type::I64, m.reserved as i64);
        let ok = self.icmp(ICond::Ule, new, reserved);
        let new_bytes = self.bin(BinOp::Shl, new, sixteen);
        let stored = self.select(ok, new_bytes, bytes);
        self.b().store(stored, a, 0);
        let old = self.cast(CastOp::Trunc, pages, Type::I32);
        let fail = self.iconst(Type::I32, -1);
        let r = self.select(ok, old, fail);
        self.push(r, ValType::I32);
        Ok(())
    }

    fn memory_init(&mut self, seg: u32) -> Res<()> {
        if seg >= self.cx.data_count {
            return err(format!("memory.init of segment {seg}, which does not exist"));
        }
        self.needs.data_segments.insert(seg);
        let n = self.pop(ValType::I32)?;
        let s = self.pop(ValType::I32)?;
        let d = self.pop(ValType::I32)?;
        let limit = self.memory_bytes()?;
        let base = self.membase.expect("a memory");
        let [n, s, d] = [n, s, d].map(|x| self.cast(CastOp::Zext, x, Type::I64));
        let la = self.b().addr(crate::translate::data_len(seg));
        let len = self.b().load(Type::I64, la, 0);
        self.check_range(s, n, len);
        self.check_range(d, n, limit);
        let dp = self.ptr_add(base, d);
        let sb = self.b().addr(crate::translate::data_segment(seg));
        let sp = self.ptr_add(sb, s);
        self.helper(Helper::MemMove, vec![dp, sp, n], None);
        Ok(())
    }

    fn table_init(&mut self, elem: u32, table: u32) -> Res<()> {
        let Some(e) = self.cx.wasm.elems.get(elem as usize) else {
            return err(format!("table.init of segment {elem}, which does not exist"));
        };
        if e.ty != self.table_type(table)? {
            return err("table.init of elements of another type than the table's");
        }
        self.needs.elem_segments.insert(elem);
        let n = self.pop(ValType::I32)?;
        let s = self.pop(ValType::I32)?;
        let d = self.pop(ValType::I32)?;
        let [n, s, d] = [n, s, d].map(|x| self.cast(CastOp::Zext, x, Type::I64));
        let la = self.b().addr(crate::translate::elem_len(elem));
        let len = self.b().load(Type::I64, la, 0);
        self.check_range(s, n, len);
        let size = self.table_size(table)?;
        self.check_range(d, n, size);
        let eight = self.iconst(Type::I64, 8);
        let [n, s, d] = [n, s, d].map(|x| self.bin(BinOp::Mul, x, eight));
        // A passive segment has its data object; an active or declarative one
        // is dropped (its length is 0), so only `n = 0` gets here.
        let sp = if e.mode == crate::decode::ElemMode::Passive {
            let sb = self.b().addr(crate::translate::elem_segment(elem));
            self.ptr_add(sb, s)
        } else {
            let tb = self.table_base(table);
            self.ptr_add(tb, s)
        };
        let tb = self.table_base(table);
        let dp = self.ptr_add(tb, d);
        self.helper(Helper::MemMove, vec![dp, sp, n], None);
        Ok(())
    }

    fn table_grow(&mut self, t: u32) -> Res<()> {
        let et = self.table_type(t)?;
        let n = self.pop(ValType::I32)?;
        let v = self.pop(et)?;
        let info = self.cx.tables[t as usize].clone();
        let size_symbol = info.size_symbol.expect("a growing table has its size");
        let a = self.b().addr(size_symbol);
        let old = self.b().load(Type::I64, a, 0);
        let n = self.cast(CastOp::Zext, n, Type::I64);
        let new = self.bin(BinOp::Add, old, n);
        let reserved = self.iconst(Type::I64, info.reserved as i64);
        let ok = self.icmp(ICond::Ule, new, reserved);
        // Fills the new elements (none if it fails), then sets the size.
        let zero = self.iconst(Type::I64, 0);
        let count = self.select(ok, n, zero);
        let base = self.b().addr(info.symbol);
        let eight = self.iconst(Type::I64, 8);
        let off = self.bin(BinOp::Mul, old, eight);
        let p = self.ptr_add(base, off);
        self.helper(Helper::Fill8, vec![p, v, count], None);
        let stored = self.select(ok, new, old);
        self.b().store(stored, a, 0);
        let old32 = self.cast(CastOp::Trunc, old, Type::I32);
        let fail = self.iconst(Type::I32, -1);
        let r = self.select(ok, old32, fail);
        self.push(r, ValType::I32);
        Ok(())
    }

    /// A load, which says an alignment of 1 when the hint of its `memarg`
    /// is below its size.
    fn load(&mut self, code: u8, arg: MemArg) -> Res<()> {
        let (mem, size, result, ext) = match code {
            0x28 => (Type::I32, 4, ValType::I32, None),
            0x29 => (Type::I64, 8, ValType::I64, None),
            0x2a => (Type::F32, 4, ValType::F32, None),
            0x2b => (Type::F64, 8, ValType::F64, None),
            0x2c => (Type::I8, 1, ValType::I32, Some(CastOp::Sext)),
            0x2d => (Type::I8, 1, ValType::I32, Some(CastOp::Zext)),
            0x2e => (Type::I16, 2, ValType::I32, Some(CastOp::Sext)),
            0x2f => (Type::I16, 2, ValType::I32, Some(CastOp::Zext)),
            0x30 => (Type::I8, 1, ValType::I64, Some(CastOp::Sext)),
            0x31 => (Type::I8, 1, ValType::I64, Some(CastOp::Zext)),
            0x32 => (Type::I16, 2, ValType::I64, Some(CastOp::Sext)),
            0x33 => (Type::I16, 2, ValType::I64, Some(CastOp::Zext)),
            0x34 => (Type::I32, 4, ValType::I64, Some(CastOp::Sext)),
            0x35 => (Type::I32, 4, ValType::I64, Some(CastOp::Zext)),
            _ => return err(format!("bad load opcode {code:#04x}")),
        };
        let addr = self.pop(ValType::I32)?;
        let (p, off) = self.mem_addr(addr, arg.offset, size)?;
        let order = self.cx.opts.byte_order;
        let mut v = load_le_aligned(&mut self.b(), order, mem, p, off, hint(arg));
        if let Some(op) = ext {
            v = self.cast(op, v, ir_type(result));
        }
        self.push(v, result);
        Ok(())
    }

    /// A store, which reads the hint of its `memarg` as a load.
    fn store(&mut self, code: u8, arg: MemArg) -> Res<()> {
        let (operand, size, narrow) = match code {
            0x36 => (ValType::I32, 4, None),
            0x37 => (ValType::I64, 8, None),
            0x38 => (ValType::F32, 4, None),
            0x39 => (ValType::F64, 8, None),
            0x3a => (ValType::I32, 1, Some(Type::I8)),
            0x3b => (ValType::I32, 2, Some(Type::I16)),
            0x3c => (ValType::I64, 1, Some(Type::I8)),
            0x3d => (ValType::I64, 2, Some(Type::I16)),
            0x3e => (ValType::I64, 4, Some(Type::I32)),
            _ => return err(format!("bad store opcode {code:#04x}")),
        };
        let mut v = self.pop(operand)?;
        let addr = self.pop(ValType::I32)?;
        let (p, off) = self.mem_addr(addr, arg.offset, size)?;
        if let Some(t) = narrow {
            v = self.cast(CastOp::Trunc, v, t);
        }
        let order = self.cx.opts.byte_order;
        store_le_aligned(&mut self.b(), order, v, p, off, hint(arg));
        Ok(())
    }
}

/// The alignment hint of the `memarg` of an access, for its effective
/// address (offset included), in bytes: `2^align`.
fn hint(arg: MemArg) -> u32 {
    1 << arg.align
}

/// Replaces the phis whose incoming values are one value (or the phi itself)
/// by that value, until none is left.
pub(crate) fn remove_trivial_phis(f: &mut Function) {
    let mut repl: Vec<Option<Value>> = vec![None; f.insts.len()];
    let resolve = |repl: &[Option<Value>], mut v: Value| {
        while let Some(r) = repl[v.index()] {
            v = r;
        }
        v
    };
    let phis: Vec<Value> = f
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))))
        .collect();
    loop {
        let mut changed = false;
        for &p in &phis {
            if repl[p.index()].is_some() {
                continue;
            }
            let Inst::Phi(incoming) = f.inst(p) else { continue };
            let mut same = None;
            let mut trivial = true;
            for &(_, x) in incoming {
                let x = resolve(&repl, x);
                if x == p || Some(x) == same {
                    continue;
                }
                if same.is_some() {
                    trivial = false;
                    break;
                }
                same = Some(x);
            }
            if trivial && let Some(s) = same {
                repl[p.index()] = Some(s);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    if repl.iter().all(|r| r.is_none()) {
        return;
    }
    for b in 0..f.blocks.len() {
        let insts = std::mem::take(&mut f.blocks[b].insts);
        let kept: Vec<Value> = insts.into_iter().filter(|v| repl[v.index()].is_none()).collect();
        for &v in &kept {
            f.insts[v.index()].inst.map_args(|a| *a = resolve(&repl, *a));
        }
        f.blocks[b].insts = kept;
        f.blocks[b].term.map_arg(|a| *a = resolve(&repl, *a));
    }
}
