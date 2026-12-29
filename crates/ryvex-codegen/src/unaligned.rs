//! The loads and stores whose address the IR knows to be misaligned
//! ([`Function::align`]: the members of packed structures, the `align 1` of
//! LLVM), for a processor that refuses such an access: SPARC64, RISC-V
//! (whose Linux emulates it, slowly, and whose clang splits it all the
//! same unless told the processor takes it), 32-bit ARM before ARMv7 (whose
//! word loads rotate the bytes of a misaligned address, or trap). Each
//! becomes accesses of the alignment known, as clang writes them: bytes
//! for an alignment of 1, halfwords for 2, words for 4, the value put
//! together by shifts and `or` in the byte order of the target, a float or
//! a `ptr` through the integer of its bits. A value of 8 bytes on a target
//! of 32-bit registers is two words, each put together alone.
//!
//! A value that is only copied, from one such address to another in the same
//! block, is never put together: its pieces are read, then written.
//!
//! The pieces say their alignment, that of their size
//! ([`InstData::align`]).
//!
//! An access that only hints its alignment ([`Function::hint`]: the
//! `memarg` of WebAssembly) is split where the target says so
//! ([`Target::hints`]), as one at any address.

use ryvex_ir::{BinOp, ByteOrder, CastOp, DebugValue, Function, Inst, InstData, Type, TypeTag, Value, Wrap};
use std::borrow::Cow;

/// What a target wants of its accesses.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub order: ByteOrder,
    /// The bytes of a `ptr`: 8, or 4 on a target of 32-bit addresses,
    /// whose values of 8 bytes are two words.
    pub ptr: u32,
    /// The alignment the processor wants of an access of an integer (or a
    /// `ptr`) of that many bytes at most: one of 8 bytes that it makes of
    /// two words wants 4.
    pub int_most: u32,
    /// The same of an access of a float (`fld` of RISC-V 32 wants 8).
    pub float_most: u32,
    /// Whether an access that only hints its alignment
    /// ([`Function::hint`]) is split too, as one at any address: where a
    /// misaligned access gives a wrong value (ARM before ARMv7). The others
    /// take it whole: their system emulates a misaligned one (RISC-V), or
    /// their backend tests its address (SPARC64).
    pub hints: bool,
}

impl Target {
    /// The bytes an access of the type reads or writes.
    fn bytes(&self, t: Type) -> u32 {
        if t == Type::Ptr { self.ptr } else { t.bytes() }
    }

    /// Whether an access of type `t` at an address aligned to `align`
    /// must be split.
    fn splits(&self, t: Type, align: u32) -> bool {
        let most = if t.is_float() { self.float_most } else { self.int_most };
        !t.is_vector() && align < self.bytes(t).min(most)
    }
}

/// The pieces of the copies of a block ([`copies`]) in registers at once.
const COPIED: u32 = 16;

/// The loads of a block whose value goes to a store of the block alone, both
/// to split (`todo`), with the alignment of the pieces of the two.
fn copies(f: &Function, insts: &[Value], uses: &[u32], todo: impl Fn(&Function, Value) -> bool) -> Vec<(Value, u32)> {
    let mut found: Vec<(Value, u32)> = vec![];
    let (mut loads, mut named) = (vec![], vec![]);
    for &v in insts {
        match *f.inst(v) {
            Inst::Load(..) if uses[v.index()] == 1 && todo(f, v) => loads.push(v),
            Inst::Store(x, a, _) if x != a && loads.contains(&x) && todo(f, v) => {
                found.push((x, f.align(x).unwrap_or(1).min(f.align(v).unwrap_or(1))));
            }
            Inst::Debug(_, DebugValue::Value(x)) => named.push(x),
            _ => {}
        }
    }
    found.retain(|c| !named.contains(&c.0));
    found
}

/// The function with each load and store that [`Function::align`] says is
/// less aligned than the target wants made of accesses it takes (see the
/// module's documentation). A load keeps its value; a store becomes a
/// `nop`. A function without such an access is given back as it is.
pub fn expand<'a>(f: &'a Function, target: Target) -> Cow<'a, Function> {
    let todo = |f: &Function, v: Value| {
        let ty = match *f.inst(v) {
            Inst::Load(..) => f.ty(v),
            Inst::Store(x, ..) => f.ty(x),
            _ => None,
        };
        match (ty, f.align(v)) {
            (Some(t), Some(a)) => target.splits(t, a),
            (Some(t), None) if target.hints && f.hint(v).is_some() => target.splits(t, 1),
            _ => false,
        }
    };
    if !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| todo(f, v)) {
        return Cow::Borrowed(f);
    }
    let mut g = f.clone();
    let uses = f.use_counts();
    for b in 0..g.blocks.len() {
        let insts = std::mem::take(&mut g.blocks[b].insts);
        let mut out = Vec::with_capacity(insts.len());
        let copied = copies(f, &insts, &uses, todo);
        // The pieces of those read and not yet written.
        let mut pieces: Vec<(Value, Vec<Value>)> = vec![];
        for v in insts {
            if !todo(f, v) {
                out.push(v);
                continue;
            }
            // An access that only hints its alignment is at any address.
            let align = g.align(v).unwrap_or(1);
            let inst = g.inst(v).clone();
            let mut e = Emit { g: &mut g, out: &mut out, target };
            match inst {
                Inst::Load(a, off)
                    if let Some(&(_, align)) = copied.iter().find(|c| c.0 == v)
                        && pieces.iter().map(|p| p.1.len() as u32).sum::<u32>()
                            + e.target.bytes(f.value_type(v)) / align
                            <= COPIED =>
                {
                    let n = e.target.bytes(e.g.value_type(v)) / align;
                    let read = (0..n).map(|k| e.load_piece(a, off + (k * align) as i32, align)).collect();
                    pieces.push((v, read));
                    g.insts[v.index()] = nop();
                }
                Inst::Store(x, a, off) if let Some(at) = pieces.iter().position(|p| p.0 == x) => {
                    let read = pieces.swap_remove(at).1;
                    let n = e.target.bytes(f.value_type(x)) / read.len() as u32;
                    for (k, y) in read.into_iter().enumerate() {
                        e.store_piece(y, a, off + k as i32 * n as i32, n);
                    }
                    g.insts[v.index()] = nop();
                }
                Inst::Load(a, off) => {
                    let t = e.g.value_type(v);
                    let bits = e.load(e.int(t), a, off, align);
                    e.value_of_bits(bits, t);
                    // The last instruction made gives the value: it takes
                    // the place of the load.
                    let last = out.pop().expect("an instruction");
                    g.insts[v.index()] = std::mem::replace(&mut g.insts[last.index()], nop());
                    out.push(v);
                }
                Inst::Store(x, a, off) => {
                    let t = e.g.value_type(x);
                    let bits = e.bits_of(x, t);
                    e.store(bits, a, off, align);
                    g.insts[v.index()] = nop();
                }
                _ => unreachable!("a load or a store"),
            }
        }
        g.blocks[b].insts = out;
    }
    Cow::Owned(g)
}

fn nop() -> InstData {
    InstData { inst: Inst::Nop, ty: None, tag: TypeTag::NONE, align: 0, hint: 0, site: ryvex_ir::Site::NONE }
}

/// The integer of `n` bytes.
fn piece(n: u32) -> Type {
    match n {
        1 => Type::I8,
        2 => Type::I16,
        4 => Type::I32,
        _ => Type::I64,
    }
}

/// Adds instructions at the end of a block being made.
struct Emit<'a> {
    g: &'a mut Function,
    out: &'a mut Vec<Value>,
    target: Target,
}

impl Emit<'_> {
    fn push(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        let v = self.g.add_inst(inst, ty);
        self.out.push(v);
        v
    }

    fn konst(&mut self, t: Type, k: u64) -> Value {
        self.push(Inst::Iconst(k & t.mask()), Some(t))
    }

    fn bin(&mut self, op: BinOp, a: Value, b: Value, t: Type) -> Value {
        self.push(Inst::Bin(op, a, b, Wrap::NONE), Some(t))
    }

    fn cast(&mut self, op: CastOp, a: Value, t: Type) -> Value {
        self.push(Inst::Cast(op, a), Some(t))
    }

    /// The integer type of the bytes of a value of type `t`.
    fn int(&self, t: Type) -> Type {
        match self.target.bytes(t) {
            1 => Type::I8,
            2 => Type::I16,
            4 => Type::I32,
            _ => Type::I64,
        }
    }

    /// Whether a value of `n` bytes is two words of the target.
    fn two_words(&self, n: u32) -> bool {
        n == 8 && self.target.ptr == 4
    }

    /// The value of type `t` of the bits `x` (of [`Emit::int`]), made
    /// last: an integer is its bits.
    fn value_of_bits(&mut self, x: Value, t: Type) -> Value {
        match t {
            Type::F32 | Type::F64 => self.cast(CastOp::Bitcast, x, t),
            Type::Ptr if self.target.ptr == 4 => self.cast(CastOp::Zext, x, t),
            Type::Ptr => self.cast(CastOp::Bitcast, x, t),
            _ => x,
        }
    }

    /// The bits of `x` of type `t`, an integer of [`Emit::int`].
    fn bits_of(&mut self, x: Value, t: Type) -> Value {
        match t {
            Type::F32 => self.cast(CastOp::Bitcast, x, Type::I32),
            Type::F64 => self.cast(CastOp::Bitcast, x, Type::I64),
            Type::Ptr if self.target.ptr == 4 => self.cast(CastOp::Trunc, x, Type::I32),
            Type::Ptr => self.cast(CastOp::Bitcast, x, Type::I64),
            _ => x,
        }
    }

    /// Where the bytes `k * n..(k + 1) * n` of a value of `size` bytes are
    /// in it: the bits it is shifted by.
    fn shift(&self, size: u32, n: u32, k: u32) -> u64 {
        let at = match self.target.order {
            ByteOrder::Little => k * n,
            ByteOrder::Big => size - (k + 1) * n,
        };
        8 * at as u64
    }

    /// The `n` bytes at `a + off`, aligned to `n`.
    fn load_piece(&mut self, a: Value, off: i32, n: u32) -> Value {
        let x = self.push(Inst::Load(a, off), Some(piece(n)));
        self.g.set_align(x, n);
        x
    }

    /// Writes the `n` bytes `x` at `a + off`, aligned to `n`.
    fn store_piece(&mut self, x: Value, a: Value, off: i32, n: u32) {
        let s = self.push(Inst::Store(x, a, off), None);
        self.g.set_align(s, n);
    }

    /// The bits of type `t` (an integer) at `a + off`, aligned to `align`.
    fn load(&mut self, t: Type, a: Value, off: i32, align: u32) -> Value {
        let size = t.bytes();
        if self.two_words(size) {
            let words = [0, 1].map(|k| {
                let w = self.load(Type::I32, a, off + 4 * k as i32, align);
                let w = self.cast(CastOp::Zext, w, Type::I64);
                match self.shift(8, 4, k) {
                    0 => w,
                    s => {
                        let s = self.konst(Type::I64, s);
                        self.bin(BinOp::Shl, w, s, Type::I64)
                    }
                }
            });
            return self.bin(BinOp::Or, words[0], words[1], Type::I64);
        }
        let n = align.clamp(1, size);
        let piece = piece(n);
        let mut acc: Option<Value> = None;
        for k in 0..size / n {
            let x = self.load_piece(a, off + (k * n) as i32, n);
            let x = if piece == t { x } else { self.cast(CastOp::Zext, x, t) };
            let x = match self.shift(size, n, k) {
                0 => x,
                s => {
                    let s = self.konst(t, s);
                    self.bin(BinOp::Shl, x, s, t)
                }
            };
            acc = Some(match acc {
                Some(y) => self.bin(BinOp::Or, y, x, t),
                None => x,
            });
        }
        acc.expect("a piece")
    }

    /// The bits `x >> s` of type `t` truncated to `to`: a constant when
    /// `x` is one.
    fn piece_of(&mut self, x: Value, t: Type, s: u64, to: Type) -> Value {
        if let Inst::Iconst(k) = *self.g.inst(x) {
            return self.konst(to, k >> s);
        }
        let y = match s {
            0 => x,
            s => {
                let s = self.konst(t, s);
                self.bin(BinOp::LShr, x, s, t)
            }
        };
        if to == t { y } else { self.cast(CastOp::Trunc, y, to) }
    }

    /// Writes the bits `x` (an integer) at `a + off`, aligned to `align`.
    fn store(&mut self, x: Value, a: Value, off: i32, align: u32) {
        let t = self.g.value_type(x);
        let size = t.bytes();
        if self.two_words(size) {
            for k in 0..2 {
                let s = self.shift(8, 4, k);
                let w = self.piece_of(x, t, s, Type::I32);
                self.store(w, a, off + 4 * k as i32, align);
            }
            return;
        }
        let n = align.clamp(1, size);
        let piece = piece(n);
        for k in 0..size / n {
            let s = self.shift(size, n, k);
            let y = self.piece_of(x, t, s, piece);
            self.store_piece(y, a, off + (k * n) as i32, n);
        }
    }
}

/// The truncations of a function a backend need not compute: a `trunc` of an
/// integer of `bits` bits at most (one register of the target) read once
/// (`uses`), by a store of its block that writes it, and named by no mark for
/// a debugger. The store writes the low bytes of the register of the wider
/// integer ([`stored`]), which are those of the truncation: the pieces of the
/// stores split above need no `and` or shifts to clear their upper bits.
pub fn stored_truncations(f: &Function, uses: &[u32], bits: u32) -> Vec<Value> {
    let mut found = vec![];
    // The block each truncation is in, met before the stores that read it.
    let mut block_of = vec![usize::MAX; f.insts.len()];
    let mut named = vec![false; f.insts.len()];
    for (bi, block) in f.blocks.iter().enumerate() {
        for &v in &block.insts {
            match *f.inst(v) {
                Inst::Cast(CastOp::Trunc, y)
                    if f.ty(y).is_some_and(|t| t.is_int() && t != Type::Ptr && t.bits() <= bits) =>
                {
                    block_of[v.index()] = bi;
                }
                Inst::Store(x, a, _) if x != a && uses[x.index()] == 1 && block_of[x.index()] == bi => found.push(x),
                Inst::Debug(_, DebugValue::Value(x)) => named[x.index()] = true,
                _ => {}
            }
        }
    }
    found.retain(|x| !named[x.index()]);
    found
}

/// The value whose register a store of `x` writes from: the operand of a
/// truncation of [`stored_truncations`] that the backend did not compute
/// (`fused`), else `x`.
pub fn stored(f: &Function, x: Value, fused: &[bool]) -> Value {
    match *f.inst(x) {
        Inst::Cast(CastOp::Trunc, y) if fused[x.index()] => y,
        _ => x,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{DataLayout, interp, parse, verify};

    /// Loads and stores of every scalar at addresses aligned to 1, 2 and
    /// 4, then a sum of the bytes they leave.
    const PROGRAM: &str = "data mut @bytes align 8 = \"\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x11\\x12\\x13\\x14\\x15\\x16\\x17\\x18\\x21\\x22\\x23\\x24\\x25\\x26\\x27\\x28\\x31\\x32\\x33\\x34\\x35\\x36\\x37\\x38\\x41\\x42\\x43\\x44\\x45\\x46\\x47\\x48\\x51\\x52\\x53\\x54\\x55\\x56\\x57\\x58\"

export fn @main() -> i64 {
b0:
  v0:ptr = addr @bytes
  v1:i16 = load v0+1 align 1
  v2:i32 = load v0+3 align 1
  v3:i64 = load v0+5 align 1
  v4:f32 = load v0+10 align 2
  v5:f64 = load v0+13 align 1
  v6:i64 = load v0+20 align 4
  v7:ptr = load v0+25 align 1
  v8:i64 = load v0+26 align 2
  store v3, v0+33 align 1
  store v2, v0+19 align 1
  store v1, v0+7 align 1
  store v5, v0+2 align 2
  store v4, v0+41 align 1
  store v6, v0+12 align 4
  store v7, v0+29 align 1
  store v8, v0+38 align 2
  v9:i64 = load v0
  v10:i64 = load v0+8
  v11:i64 = load v0+16
  v12:i64 = load v0+24
  v13:i64 = load v0+32
  v14:i64 = load v0+40
  v15:i64 = add v9, v10
  v16:i64 = mul v15, v11
  v17:i64 = xor v16, v12
  v18:i64 = add v17, v13
  v19:i64 = mul v18, v14
  ret v19
}
";

    #[test]
    fn accesses_split_as_the_target_wants_them() {
        let m = parse::module(PROGRAM).unwrap();
        verify::module(&m).unwrap();
        // RISC-V 64, SPARC64, ARM before ARMv7, RISC-V 32.
        let targets = [
            (ByteOrder::Little, 8, 8, 8),
            (ByteOrder::Big, 8, 8, 8),
            (ByteOrder::Little, 4, 4, 4),
            (ByteOrder::Little, 4, 4, 8),
        ];
        for (order, ptr, int_most, float_most) in targets {
            let target = Target { order, ptr, int_most, float_most, hints: false };
            let layout = DataLayout::new(order, ptr);
            let want = interp::run_in(layout, &m, "main", &[], 1000).unwrap();
            let mut split = m.clone();
            split.functions[0] = expand(&m.functions[0], target).into_owned();
            verify::module(&split).unwrap();
            let f = &split.functions[0];
            // Every access left says nothing, or an alignment the target takes.
            for &v in f.blocks.iter().flat_map(|b| &b.insts) {
                let t = match *f.inst(v) {
                    Inst::Load(..) => f.value_type(v),
                    Inst::Store(x, ..) => f.value_type(x),
                    _ => continue,
                };
                assert!(f.align(v).is_none_or(|a| !target.splits(t, a)), "{target:?}: {}", f);
            }
            // The interpreter checks each address against its alignment.
            let got = interp::run_in(layout, &split, "main", &[], 1000).unwrap();
            assert_eq!(got.code, want.code, "{target:?}");
            let pieces = f.blocks[0].insts.iter().filter(|&&v| f.align(v).is_some()).count();
            assert!(pieces > 30, "{target:?}: {pieces}");
        }
        // Nothing to split: the function itself.
        let aligned = parse::module(&PROGRAM.replace(" align 1", "").replace(" align 2", "").replace(" align 4", ""));
        let f = &aligned.unwrap().functions[0];
        let target = Target { order: ByteOrder::Big, ptr: 8, int_most: 8, float_most: 8, hints: false };
        assert!(matches!(expand(f, target), Cow::Borrowed(_)));
        // Accesses that only hint their alignment: taken whole where the
        // target takes them, split as at any address where it does not.
        let hinted = PROGRAM.replace(" align 1\n", " hint 8\n").replace(" align 2\n", " hint 8\n");
        let hinted = parse::module(&hinted.replace(" align 4\n", " hint 8\n")).unwrap();
        verify::module(&hinted).unwrap();
        let f = &hinted.functions[0];
        assert!(matches!(expand(f, target), Cow::Borrowed(_)));
        let older_arm = Target { order: ByteOrder::Little, ptr: 4, int_most: 4, float_most: 4, hints: true };
        let layout = DataLayout::new(ByteOrder::Little, 4);
        let want = interp::run_in(layout, &hinted, "main", &[], 1000).unwrap();
        let mut split = hinted.clone();
        split.functions[0] = expand(f, older_arm).into_owned();
        verify::module(&split).unwrap();
        let g = &split.functions[0];
        assert!(g.blocks[0].insts.iter().all(|&v| g.hint(v).is_none()), "{g}");
        assert_eq!(interp::run_in(layout, &split, "main", &[], 1000).unwrap().code, want.code);
    }

    #[test]
    fn a_value_copied_is_not_put_together() {
        // Two copies over each other, one read twice, five of 8 bytes at once.
        let text = "data mut @bytes align 8 = \"\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x11\\x12\\x13\\x14\\x15\\x16\\x17\\x18\\x21\\x22\\x23\\x24\\x25\\x26\\x27\\x28\\x31\\x32\\x33\\x34\\x35\\x36\\x37\\x38\\x41\\x42\\x43\\x44\\x45\\x46\\x47\\x48\"
export fn @main() -> i64 {
b0:
  v0:ptr = addr @bytes
  v1:i64 = load v0+1 align 1
  v2:f64 = load v0+4 align 2
  store v1, v0+3 align 1
  store v2, v0+7 align 1
  v3:i32 = load v0+17 align 1
  store v3, v0+21 align 1
  store v3, v0+13 align 1
  v4:i64 = load v0+9 align 1
  v5:ptr = load v0+17 align 1
  v6:f32 = load v0+25 align 1
  v7:i64 = load v0+30 align 2
  store v4, v0+17 align 1
  store v5, v0+9 align 1
  store v6, v0+2 align 1
  store v7, v0+26 align 2
  v8:i64 = load v0
  v9:i64 = load v0+8
  v10:i64 = load v0+16
  v11:i64 = load v0+24
  v12:i64 = load v0+32
  v13:i64 = mul v8, v9
  v14:i64 = xor v13, v10
  v15:i64 = mul v14, v11
  v16:i64 = add v15, v12
  ret v16
}
";
        let m = parse::module(text).unwrap();
        verify::module(&m).unwrap();
        for (order, ptr) in [(ByteOrder::Little, 8), (ByteOrder::Big, 8), (ByteOrder::Little, 4)] {
            let target = Target { order, ptr, int_most: ptr, float_most: ptr, hints: false };
            let layout = DataLayout::new(order, ptr);
            let want = interp::run_in(layout, &m, "main", &[], 1000).unwrap();
            let mut split = m.clone();
            split.functions[0] = expand(&m.functions[0], target).into_owned();
            verify::module(&split).unwrap();
            assert_eq!(interp::run_in(layout, &split, "main", &[], 1000).unwrap().code, want.code, "{target:?}");
            let f = &split.functions[0];
            let shifts = f.insts.iter().filter(|d| matches!(d.inst, Inst::Bin(BinOp::Shl, ..))).count();
            // v3, which is read twice, and v7 (and v6 on 64 bits), for which
            // no register is left.
            assert!((3..=9).contains(&shifts), "{target:?}: {shifts} {f}");
        }
    }

    #[test]
    fn a_truncation_stored_is_not_computed() {
        let text = "fn @f(i64, ptr) {
b0:
  v0:i64 = param 0
  v1:ptr = param 1
  v2:i8 = trunc v0
  store v2, v1 align 1
  v3:i16 = trunc v0
  store v3, v1+2
  v4:i16 = trunc v0
  store v4, v1+4
  store v4, v1+6
  v5:i32 = trunc v0
  debug 1, v5
  store v5, v1+8
  ret
}
";
        let f = &parse::module(text).unwrap().functions[0];
        let uses = f.use_counts();
        let fused = stored_truncations(f, &uses, 64);
        // The one read twice is computed, and the one a debugger names;
        // none from an `i64` where a register has 32 bits.
        assert_eq!(fused, [Value(2), Value(3)]);
        assert!(stored_truncations(f, &uses, 32).is_empty());
        let mut flags = vec![false; f.insts.len()];
        fused.iter().for_each(|v| flags[v.index()] = true);
        assert_eq!((stored(f, Value(2), &flags), stored(f, Value(4), &flags)), (Value(0), Value(4)));
    }
}
