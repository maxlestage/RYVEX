//! Building functions instruction by instruction.

use crate::*;

/// Appends instructions to the end of a current block.
pub struct Builder<'f> {
    pub func: &'f mut Function,
    pub block: Block,
}

impl<'f> Builder<'f> {
    /// A builder on a function; creates the entry block and its parameters if
    /// the function has no block yet.
    pub fn new(func: &'f mut Function) -> Builder<'f> {
        if func.blocks.is_empty() {
            let entry = func.add_block();
            let params = func.params.clone();
            let mut b = Builder { func, block: entry };
            for (i, ty) in params.into_iter().enumerate() {
                b.push(Inst::Param(i as u32), Some(ty));
            }
            return b;
        }
        Builder { func, block: Block(0) }
    }

    /// The values of the parameters, in order.
    pub fn params(&self) -> Vec<Value> {
        let entry = &self.func.blocks[0];
        let mut params: Vec<(u32, Value)> = entry
            .insts
            .iter()
            .filter_map(|&v| match self.func.inst(v) {
                Inst::Param(i) => Some((*i, v)),
                _ => None,
            })
            .collect();
        params.sort();
        params.into_iter().map(|p| p.1).collect()
    }

    pub fn new_block(&mut self) -> Block {
        self.func.add_block()
    }

    pub fn switch_to(&mut self, block: Block) {
        self.block = block;
    }

    pub fn push(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        let v = self.func.add_inst(inst, ty);
        self.func.blocks[self.block.index()].insts.push(v);
        v
    }

    pub fn ty(&self, v: Value) -> Type {
        self.func.value_type(v)
    }

    pub fn iconst(&mut self, ty: Type, x: i64) -> Value {
        self.push(Inst::Iconst(x as u64 & ty.mask()), Some(ty))
    }

    pub fn fconst(&mut self, ty: Type, x: f64) -> Value {
        let x = if ty == Type::F32 { x as f32 as f64 } else { x };
        self.push(Inst::Fconst(x), Some(ty))
    }

    pub fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        self.bin_wrap(op, a, b, Wrap::NONE)
    }

    /// An `add`, `sub`, `mul` or `shl` of integers that promises not to
    /// wrap as `wrap` says ([`Wrap`]).
    pub fn bin_wrap(&mut self, op: BinOp, a: Value, b: Value, wrap: Wrap) -> Value {
        let ty = self.ty(a);
        self.push(Inst::Bin(op, a, b, wrap), Some(ty))
    }

    pub fn unary(&mut self, op: UnOp, a: Value) -> Value {
        let ty = self.ty(a);
        self.push(Inst::Unary(op, a), Some(ty))
    }

    pub fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.push(Inst::Icmp(c, a, b), Some(Type::I8))
    }

    pub fn fcmp(&mut self, c: FCond, a: Value, b: Value) -> Value {
        self.push(Inst::Fcmp(c, a, b), Some(Type::I8))
    }

    pub fn cast(&mut self, op: CastOp, a: Value, ty: Type) -> Value {
        self.push(Inst::Cast(op, a), Some(ty))
    }

    pub fn select(&mut self, c: Value, a: Value, b: Value) -> Value {
        let ty = self.ty(a);
        self.push(Inst::Select(c, a, b), Some(ty))
    }

    /// `a * b + c` of floats, fused or not as `op` says.
    pub fn fma(&mut self, op: FmaOp, a: Value, b: Value, c: Value) -> Value {
        let ty = self.ty(a);
        self.push(Inst::Fma(op, a, b, c), Some(ty))
    }

    pub fn load(&mut self, ty: Type, addr: Value, offset: i32) -> Value {
        self.push(Inst::Load(addr, offset), Some(ty))
    }

    pub fn store(&mut self, value: Value, addr: Value, offset: i32) {
        self.push(Inst::Store(value, addr, offset), None);
    }

    /// A load from `addr + offset`, which says that this address is aligned
    /// to `align` bytes, a power of two (see [`Function::align`]): a member
    /// of a packed structure, read on a processor that refuses a misaligned
    /// access, is read in pieces. 0 says nothing, as [`Builder::load`].
    pub fn load_aligned(&mut self, ty: Type, addr: Value, offset: i32, align: u32) -> Value {
        let v = self.load(ty, addr, offset);
        self.func.set_align(v, align);
        v
    }

    /// A store to `addr + offset`, aligned to `align` bytes as
    /// [`Builder::load_aligned`] says.
    pub fn store_aligned(&mut self, value: Value, addr: Value, offset: i32, align: u32) {
        let s = self.push(Inst::Store(value, addr, offset), None);
        self.func.set_align(s, align);
    }

    /// A load from `addr + offset`, which hints that this address is
    /// probably aligned to `hint` bytes, a power of two, without promising
    /// it (see [`Function::hint`]): the access runs at any address, SPARC64
    /// tests the address when the program runs, MIPS64 reads it with
    /// `lwl`/`lwr`, the others whole. 0 hints nothing, as [`Builder::load`].
    /// An access says an alignment or a hint, not both.
    pub fn load_hinted(&mut self, ty: Type, addr: Value, offset: i32, hint: u32) -> Value {
        let v = self.load(ty, addr, offset);
        self.func.set_hint(v, hint);
        v
    }

    /// A store to `addr + offset` that hints the alignment of its address,
    /// as [`Builder::load_hinted`] says.
    pub fn store_hinted(&mut self, value: Value, addr: Value, offset: i32, hint: u32) {
        let s = self.push(Inst::Store(value, addr, offset), None);
        self.func.set_hint(s, hint);
    }

    pub fn slot(&mut self, size: u32, align: u32) -> Value {
        self.push(Inst::Slot { size, align }, Some(Type::Ptr))
    }

    pub fn addr(&mut self, symbol: impl Into<String>) -> Value {
        self.push(Inst::Addr(symbol.into()), Some(Type::Ptr))
    }

    pub fn call(&mut self, callee: impl Into<String>, args: Vec<Value>, ret: Option<Type>) -> Value {
        self.push(Inst::Call(callee.into(), args, false), ret)
    }

    pub fn call_ind(&mut self, callee: Value, args: Vec<Value>, ret: Option<Type>) -> Value {
        self.push(Inst::CallInd(callee, args, false), ret)
    }

    /// A phi, added after the phis already at the start of the current block.
    pub fn phi(&mut self, ty: Type, incoming: Vec<(Block, Value)>) -> Value {
        let v = self.func.add_inst(Inst::Phi(incoming), Some(ty));
        let block = &mut self.func.blocks[self.block.index()];
        let at = block.insts.iter().take_while(|&&i| matches!(self.func.insts[i.index()].inst, Inst::Phi(_))).count();
        block.insts.insert(at, v);
        v
    }

    pub fn sys(&mut self, op: SysOp, args: Vec<Value>) -> Value {
        self.push(Inst::Sys(op, args), op.signature().1)
    }

    pub fn term(&mut self, term: Term) {
        self.func.blocks[self.block.index()].term = term;
    }

    pub fn ret(&mut self, v: Option<Value>) {
        self.term(Term::Ret(v))
    }

    pub fn jump(&mut self, to: Block) {
        self.term(Term::Jump(to))
    }

    pub fn br(&mut self, cond: Value, then: Block, other: Block) {
        self.term(Term::Br(cond, then, other))
    }
}
