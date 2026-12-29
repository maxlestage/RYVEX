//! Runs of bits of a value, for the processors with an instruction that
//! takes one out (`bstrpick.d`, `dext`, `rldicl`, `risbg`, `ubfx`) or that
//! clears the low bits: a mask is then no constant to make, and the shift
//! before it is the same instruction.

use ryvex_ir::{BinOp, Function, Inst, Value};
use std::collections::HashMap;

/// `value >> low`, its low `bits` alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Field {
    pub value: Value,
    pub low: u32,
    pub bits: u32,
    /// The shift, when the field makes it too.
    pub shift: Option<Value>,
}

/// The constant that masks the integer `v` of `width` bits at most 64, and
/// what it masks.
fn mask(f: &Function, v: Value) -> Option<(Value, u64, u32)> {
    let Inst::Bin(BinOp::And, a, b, _) = *f.inst(v) else { return None };
    let Inst::Iconst(k) = *f.inst(b) else { return None };
    let ty = f.value_type(v);
    let width = ty.bits();
    (!ty.is_vector() && width <= 64).then(|| (a, k & (!0 >> (64 - width)), width))
}

/// The low bits of a value that `v` keeps, no other: their number.
pub fn kept(f: &Function, v: Value) -> Option<(Value, u32)> {
    let (a, k, width) = mask(f, v)?;
    let bits = k.trailing_ones();
    (bits != 0 && bits < width && k >> bits == 0).then_some((a, bits))
}

/// The run of bits that `v` is: a mask of the low bits, of a value or of
/// one shifted to the right by a constant.
pub fn field(f: &Function, v: Value) -> Option<Field> {
    let (a, bits) = kept(f, v)?;
    let width = f.value_type(v).bits();
    if let Inst::Bin(BinOp::LShr, x, by, _) = *f.inst(a)
        && let Inst::Iconst(by) = *f.inst(by)
    {
        let low = (by % u64::from(width)) as u32;
        if low != 0 {
            return Some(Field { value: x, low, bits: bits.min(width - low), shift: Some(a) });
        }
    }
    Some(Field { value: a, low: 0, bits, shift: None })
}

/// The low bits that `v` clears, all the others kept: their number.
pub fn cleared(f: &Function, v: Value) -> Option<(Value, u32)> {
    let (a, k, width) = mask(f, v)?;
    let low = k.trailing_zeros();
    (k != 0 && low != 0 && k >> low == !0 >> (64 - width + low)).then_some((a, low))
}

/// The fields of a block whose shift nothing else reads, which is then
/// marked `fused`: made nowhere else. `wanted` says which the target makes
/// in fewer instructions than the shift and the mask.
pub fn shifted(
    f: &Function,
    insts: &[Value],
    uses: &[u32],
    fused: &mut [bool],
    wanted: impl Fn(&Field) -> bool,
) -> HashMap<Value, Field> {
    let mut found = HashMap::new();
    for &v in insts.iter().rev() {
        if !fused[v.index()]
            && let Some(x) = field(f, v)
            && let Some(shift) = x.shift
            && wanted(&x)
            && uses[shift.index()] == 1
            && insts.contains(&shift)
            && !fused[shift.index()]
            && !fused[x.value.index()]
        {
            fused[shift.index()] = true;
            found.insert(v, x);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_of_bits() {
        let f = ryvex_ir::parse::function(
            "fn @f(i64, i32) -> i64 {
b0:
  v0:i64 = param 0
  v1:i32 = param 1
  v2:i64 = iconst 12
  v3:i64 = lshr v0, v2
  v4:i64 = iconst 511
  v5:i64 = and v3, v4
  v6:i64 = iconst 510
  v7:i64 = and v3, v6
  v8:i32 = iconst 28
  v9:i32 = lshr v1, v8
  v10:i32 = iconst 255
  v11:i32 = and v9, v10
  v12:i32 = iconst -4096
  v13:i32 = and v1, v12
  v14:i64 = iconst 4294963200
  v15:i64 = and v0, v14
  v16:i32 = iconst -1
  v17:i32 = and v1, v16
  store v5, v0
  ret v5
}",
        )
        .unwrap();
        let v = Value;
        let of = |value, low, bits, shift| Some(Field { value, low, bits, shift });
        assert_eq!(field(&f, v(5)), of(v(0), 12, 9, Some(v(3))));
        assert_eq!(field(&f, v(7)), None);
        // No more bits than are left above the shift.
        assert_eq!(field(&f, v(11)), of(v(1), 28, 4, Some(v(9))));
        assert_eq!(field(&f, v(13)), None);
        assert_eq!(cleared(&f, v(13)), Some((v(1), 12)));
        assert_eq!(cleared(&f, v(15)), None);
        assert_eq!((field(&f, v(17)), cleared(&f, v(17))), (None, None));
        // The shift is read by two masks.
        let insts = &f.blocks[0].insts;
        let mut uses = vec![1; f.insts.len()];
        uses[3] = 2;
        let mut fused = vec![false; f.insts.len()];
        let found = shifted(&f, insts, &uses, &mut fused, |_| true);
        assert_eq!(found.keys().collect::<Vec<_>>(), [&v(11)]);
        assert!(fused[9] && !fused[3]);
    }
}
