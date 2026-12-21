//! Builders: instructions and terminators appended to a block.

use crate::convert::{BINOPS, CASTS, FCONDS, FMAS, ICONDS, SYSOPS, UNOPS, maybe_type, pick, value_type};
use crate::module::{ModuleHandle, block, function, typed, value};
use crate::status::*;
use ryvex_sdk::ir::{BinOp, Block, Builder, Inst, Term, Type, Value, Wrap};
use std::ffi::c_char;

/// `ryvex_builder_t`: a position in a module, which it does not own.
pub struct BuilderHandle {
    module: *mut ModuleHandle,
    /// The function and the block instructions go to.
    position: Option<(u32, u32)>,
}

/// A builder of the IR at the position of `b`.
///
/// # Safety
/// `b` is null or a live builder whose module is still live, and nothing else
/// uses that module during the call.
unsafe fn at<'a>(b: *mut BuilderHandle) -> Res<Builder<'a>> {
    // SAFETY: the caller gives null or a valid builder.
    let b = unsafe { object(b, "b") }?;
    let Some((f, blk)) = b.position else {
        return invalid("the builder has no position: call ryvex_builder_position first");
    };
    // SAFETY: a builder is made from a non-null module, which the caller keeps alive.
    let m = unsafe { object_mut(b.module, "the module of the builder") }?;
    let func = crate::module::function_mut(&mut m.module, f)?;
    let block = block(func, blk)?;
    Ok(Builder { func, block })
}

/// The values of an array, each one checked.
fn values(b: &Builder, vs: &[u32]) -> Res<Vec<Value>> {
    vs.iter().map(|&v| typed(b.func, v)).collect()
}

/// Appends an instruction and writes its value.
///
/// # Safety
/// As [`at`], and `out` is null or writable.
unsafe fn build(b: *mut BuilderHandle, out: *mut u32, make: impl FnOnce(&mut Builder) -> Res<Value>) -> Status {
    guard(|| {
        // SAFETY: the caller's guarantees on `b`.
        let mut bld = unsafe { at(b) }?;
        let v = make(&mut bld)?;
        // SAFETY: the caller's guarantees on `out`.
        unsafe { put_opt(out, v.0) };
        Ok(())
    })
}

/// Sets the terminator of the current block.
///
/// # Safety
/// As [`at`].
unsafe fn terminate(b: *mut BuilderHandle, make: impl FnOnce(&Builder) -> Res<Term>) -> Status {
    guard(|| {
        // SAFETY: the caller's guarantees on `b`.
        let mut bld = unsafe { at(b) }?;
        let term = make(&bld)?;
        bld.term(term);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_builder_create(m: *mut ModuleHandle, out: *mut *mut BuilderHandle) -> Status {
    guard(|| {
        required(m, "m")?;
        let b = Box::new(BuilderHandle { module: m, position: None });
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, Box::into_raw(b), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_builder_free(b: *mut BuilderHandle) {
    guard_void(|| {
        if !b.is_null() {
            // SAFETY: a builder comes from Box::into_raw and is freed once.
            drop(unsafe { Box::from_raw(b) });
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_builder_position(b: *mut BuilderHandle, f: u32, blk: u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid builder.
        let b = unsafe { object_mut(b, "b") }?;
        // SAFETY: the module of a builder outlives it.
        let m = unsafe { object(b.module, "the module of the builder") }?;
        block(function(&m.module, f)?, blk)?;
        b.position = Some((f, blk));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_builder_get_position(b: *const BuilderHandle, f: *mut u32, blk: *mut u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid builder.
        let b = unsafe { object(b, "b") }?;
        let Some((func, block)) = b.position else { return invalid("the builder has no position") };
        // SAFETY: the caller gives null or writable outputs.
        unsafe {
            put_opt(f, func);
            put_opt(blk, block);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_iconst(b: *mut BuilderHandle, ty: u32, x: i64, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { build(b, out, |bld| Ok(bld.iconst(value_type(ty)?, x))) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_fconst(b: *mut BuilderHandle, ty: u32, x: f64, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { build(b, out, |bld| Ok(bld.fconst(value_type(ty)?, x))) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_bin(b: *mut BuilderHandle, op: u32, x: u32, y: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let op = pick(&BINOPS, op, "ryvex_binop_t")?;
            let (x, y) = (typed(bld.func, x)?, typed(bld.func, y)?);
            Ok(bld.bin(op, x, y))
        })
    }
}

/// The flags of `ryvex_build_bin_wrap` (`RYVEX_WRAP_NSW`, `RYVEX_WRAP_NUW`):
/// of an `add`, a `sub`, a `mul` or a `shl` of integers (not of a `ptr`).
fn wrap_flags(op: BinOp, ty: Type, flags: u32) -> Res<Wrap> {
    let Some(w) = u8::try_from(flags).ok().and_then(Wrap::from_bits) else {
        return invalid(format!("the flags {flags} are not a set of RYVEX_WRAP_NSW and RYVEX_WRAP_NUW"));
    };
    if !w.is_none() && (!Wrap::allowed(op) || !ty.is_int() || ty == Type::Ptr) {
        return invalid(format!("{op}{w} of {ty}: nsw and nuw are of add, sub, mul and shl of integers"));
    }
    Ok(w)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_bin_wrap(
    b: *mut BuilderHandle,
    op: u32,
    x: u32,
    y: u32,
    flags: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let op = pick(&BINOPS, op, "ryvex_binop_t")?;
            let (x, y) = (typed(bld.func, x)?, typed(bld.func, y)?);
            let w = wrap_flags(op, bld.func.value_type(x), flags)?;
            Ok(bld.bin_wrap(op, x, y, w))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_unary(b: *mut BuilderHandle, op: u32, x: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let op = pick(&UNOPS, op, "ryvex_unop_t")?;
            let x = typed(bld.func, x)?;
            Ok(bld.unary(op, x))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_icmp(b: *mut BuilderHandle, cond: u32, x: u32, y: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let cond = pick(&ICONDS, cond, "ryvex_icond_t")?;
            let (x, y) = (typed(bld.func, x)?, typed(bld.func, y)?);
            Ok(bld.icmp(cond, x, y))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_fcmp(b: *mut BuilderHandle, cond: u32, x: u32, y: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let cond = pick(&FCONDS, cond, "ryvex_fcond_t")?;
            let (x, y) = (typed(bld.func, x)?, typed(bld.func, y)?);
            Ok(bld.fcmp(cond, x, y))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_cast(b: *mut BuilderHandle, op: u32, x: u32, ty: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let op = pick(&CASTS, op, "ryvex_cast_t")?;
            let (x, ty) = (typed(bld.func, x)?, value_type(ty)?);
            Ok(bld.cast(op, x, ty))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_fma(
    b: *mut BuilderHandle,
    op: u32,
    x: u32,
    y: u32,
    z: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let op = pick(&FMAS, op, "ryvex_fma_t")?;
            let (x, y, z) = (typed(bld.func, x)?, typed(bld.func, y)?, typed(bld.func, z)?);
            Ok(bld.fma(op, x, y, z))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_select(b: *mut BuilderHandle, cond: u32, x: u32, y: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let (cond, x, y) = (typed(bld.func, cond)?, typed(bld.func, x)?, typed(bld.func, y)?);
            Ok(bld.select(cond, x, y))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_load(
    b: *mut BuilderHandle,
    ty: u32,
    addr: u32,
    offset: i32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let (ty, addr) = (value_type(ty)?, typed(bld.func, addr)?);
            Ok(bld.load(ty, addr, offset))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_store(b: *mut BuilderHandle, x: u32, addr: u32, offset: i32) -> Status {
    // SAFETY: the caller's guarantees, passed on; there is no output.
    unsafe {
        build(b, std::ptr::null_mut(), |bld| {
            let (x, addr) = (typed(bld.func, x)?, typed(bld.func, addr)?);
            Ok(bld.push(Inst::Store(x, addr, offset), None))
        })
    }
}

/// The alignment of an access: 0 (none said) or a power of two.
fn access_align(align: u32) -> Res<u32> {
    if align != 0 && !align.is_power_of_two() {
        return invalid(format!("the alignment {align} is not 0 or a power of two"));
    }
    Ok(align)
}

/// The alignment an access hints: 0 (none hinted) or a power of two.
fn access_hint(hint: u32) -> Res<u32> {
    if hint != 0 && !hint.is_power_of_two() {
        return invalid(format!("the hint of alignment {hint} is not 0 or a power of two"));
    }
    Ok(hint)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_load_aligned(
    b: *mut BuilderHandle,
    ty: u32,
    addr: u32,
    offset: i32,
    align: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let (ty, addr, align) = (value_type(ty)?, typed(bld.func, addr)?, access_align(align)?);
            Ok(bld.load_aligned(ty, addr, offset, align))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_store_aligned(
    b: *mut BuilderHandle,
    x: u32,
    addr: u32,
    offset: i32,
    align: u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on; there is no output.
    unsafe {
        build(b, std::ptr::null_mut(), |bld| {
            let (x, addr, align) = (typed(bld.func, x)?, typed(bld.func, addr)?, access_align(align)?);
            let s = bld.push(Inst::Store(x, addr, offset), None);
            bld.func.set_align(s, align);
            Ok(s)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_load_hinted(
    b: *mut BuilderHandle,
    ty: u32,
    addr: u32,
    offset: i32,
    hint: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let (ty, addr, hint) = (value_type(ty)?, typed(bld.func, addr)?, access_hint(hint)?);
            Ok(bld.load_hinted(ty, addr, offset, hint))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_store_hinted(
    b: *mut BuilderHandle,
    x: u32,
    addr: u32,
    offset: i32,
    hint: u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on; there is no output.
    unsafe {
        build(b, std::ptr::null_mut(), |bld| {
            let (x, addr, hint) = (typed(bld.func, x)?, typed(bld.func, addr)?, access_hint(hint)?);
            let s = bld.push(Inst::Store(x, addr, offset), None);
            bld.func.set_hint(s, hint);
            Ok(s)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_slot(b: *mut BuilderHandle, size: u32, align: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            if !align.is_power_of_two() {
                return invalid(format!("the alignment {align} is not a power of two"));
            }
            Ok(bld.slot(size, align))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_addr(b: *mut BuilderHandle, symbol: *const c_char, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on; `symbol` is null or a NUL-terminated string.
    unsafe {
        build(b, out, |bld| {
            let symbol = text(symbol, "symbol")?;
            Ok(bld.addr(symbol))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_call(
    b: *mut BuilderHandle,
    callee: *const c_char,
    args: *const u32,
    nargs: usize,
    ret: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on; `callee` is null or a string, `args` holds `nargs` ids.
    unsafe {
        build(b, out, |bld| {
            let (callee, args) = (text(callee, "callee")?, array(args, nargs, "args")?);
            let (args, ret) = (values(bld, args)?, maybe_type(ret)?);
            Ok(bld.call(callee, args, ret))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_call_ind(
    b: *mut BuilderHandle,
    callee: u32,
    args: *const u32,
    nargs: usize,
    ret: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on; `args` holds `nargs` ids.
    unsafe {
        build(b, out, |bld| {
            let args = array(args, nargs, "args")?;
            let (callee, args, ret) = (typed(bld.func, callee)?, values(bld, args)?, maybe_type(ret)?);
            Ok(bld.call_ind(callee, args, ret))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_result(
    b: *mut BuilderHandle,
    call: u32,
    n: u32,
    ty: u32,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let (call, ty) = (value(bld.func, call)?, value_type(ty)?);
            if !matches!(bld.func.inst(call), Inst::Call(..) | Inst::CallInd(..)) {
                return invalid(format!("{call} is not a call"));
            }
            if n == 0 {
                return invalid("results are numbered from 1 (the first is the value of the call)");
            }
            Ok(bld.push(Inst::Result(call, n), Some(ty)))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_phi(b: *mut BuilderHandle, ty: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { build(b, out, |bld| Ok(bld.phi(value_type(ty)?, vec![]))) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_sys(
    b: *mut BuilderHandle,
    op: u32,
    args: *const u32,
    nargs: usize,
    out: *mut u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on; `args` holds `nargs` ids.
    unsafe {
        build(b, out, |bld| {
            let op = pick(&SYSOPS, op, "ryvex_sysop_t")?;
            let args = values(bld, array(args, nargs, "args")?)?;
            Ok(bld.sys(op, args))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_copy(b: *mut BuilderHandle, x: u32, out: *mut u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        build(b, out, |bld| {
            let x = typed(bld.func, x)?;
            let ty = bld.ty(x);
            Ok(bld.push(Inst::Copy(x), Some(ty)))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_retx(b: *mut BuilderHandle, n: u32, x: u32) -> Status {
    // SAFETY: the caller's guarantees, passed on; there is no output.
    unsafe {
        build(b, std::ptr::null_mut(), |bld| {
            let x = typed(bld.func, x)?;
            if n == 0 {
                return invalid("further results are numbered from 1 (ret gives the first)");
            }
            Ok(bld.push(Inst::RetExtra(n, x), None))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_ret(b: *mut BuilderHandle, x: u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { terminate(b, |bld| Ok(Term::Ret(Some(typed(bld.func, x)?)))) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_ret_void(b: *mut BuilderHandle) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { terminate(b, |_| Ok(Term::Ret(None))) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_jump(b: *mut BuilderHandle, to: u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { terminate(b, |bld| Ok(Term::Jump(block(bld.func, to)?))) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_br(b: *mut BuilderHandle, cond: u32, then_block: u32, else_block: u32) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe {
        terminate(b, |bld| {
            let cond = typed(bld.func, cond)?;
            Ok(Term::Br(cond, block(bld.func, then_block)?, block(bld.func, else_block)?))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_switch(
    b: *mut BuilderHandle,
    x: u32,
    keys: *const u64,
    targets: *const u32,
    ncases: usize,
    default_block: u32,
) -> Status {
    // SAFETY: the caller's guarantees, passed on; `keys` and `targets` hold `ncases` elements.
    unsafe {
        terminate(b, |bld| {
            let x = typed(bld.func, x)?;
            let (keys, targets) = (array(keys, ncases, "keys")?, array(targets, ncases, "targets")?);
            let cases = keys
                .iter()
                .zip(targets)
                .map(|(&k, &t)| Ok((k, block(bld.func, t)?)))
                .collect::<Res<Vec<(u64, Block)>>>()?;
            Ok(Term::Switch(x, cases, block(bld.func, default_block)?))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_build_trap(b: *mut BuilderHandle) -> Status {
    // SAFETY: the caller's guarantees, passed on.
    unsafe { terminate(b, |_| Ok(Term::Trap)) }
}
