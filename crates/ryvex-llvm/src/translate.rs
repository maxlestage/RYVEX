//! The translation of a module of LLVM IR into a module of the RYVEX IR.
//!
//! Each LLVM value becomes the list of its scalar elements (leaves, see
//! [`crate::layout`]): one RYVEX value for a scalar, several for an `i128`, an
//! aggregate or a vector. Blocks are translated in reverse postorder, so that
//! every value is translated before its uses outside phis; phis are completed
//! at the end, when the values of every predecessor are known. Unreachable
//! blocks are dropped.
//!
//! The RYVEX function starts with a block of its own, where the parameters
//! are read and the `alloca`s become slots; it jumps to the translation of the
//! LLVM entry block.

use crate::Error;
use crate::abi::{self, Abi, Pass, Placed, RetForm};
use crate::abi32;
use crate::consts::{self, Aliases, CVal, symbol};
use crate::funclets;
use crate::labels;
use crate::layout::{Layout, Leaf, container, show};
use crate::llvm::{self, Arg, Const, ConstExpr, InstKind, Operand, ParamAttrs, Ty, Typed};
use crate::pieces::Shape;
use ryvex_codegen::{Arch, Os, Target};
use ryvex_ir::{
    BinOp, Block, ByteOrder, Callee, CastOp, Conv, FCond, Function, ICond, Inst, Lane, Linkage, Module, Site, Term,
    Type, UnOp, Value, Wrap,
};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The name [`structors_in_main`] gives the `main` of a module with static
/// constructors or destructors for Linux; a new `main` calls the
/// constructors, then it, then the destructors.
pub const MAIN_AFTER_CTORS: &str = "__ryvex_llvm_main";

/// An index of a `getelementptr`: an operand, or a lane of a vector of
/// indices (an integer of so many bits).
#[derive(Clone, Copy)]
enum GepIndex<'t> {
    Operand(&'t Typed),
    Lane(Value, u32),
}

/// How a function is called in RYVEX.
#[derive(Clone, Debug)]
pub struct Sig {
    /// The types of the values LLVM divides each parameter into
    /// ([`abi::parts`]), first that of the address of a result returned
    /// through memory (`demoted`), and how each value is passed.
    pub parts: Vec<Vec<Ty>>,
    pub passes: Vec<Pass>,
    pub placed: Placed,
    pub ret: Option<Type>,
    pub extra: Vec<Type>,
    /// On x86-64 and MIPS64, a function with a `sret` parameter returns its
    /// address.
    pub sret_ret: bool,
    /// The result goes through memory ([`abi::through_memory`]): its address
    /// is the first parameter, as that of a `sret` result.
    pub demoted: bool,
    /// How the result is brought to the form the convention gives it.
    pub ret_form: Option<RetForm>,
    /// On AArch64, the first parameter is `sret`: the IR flag of the
    /// function and of its calls (the address goes in x8). Also set for a
    /// `sret` parameter of the Swift convention.
    pub sret: bool,
    /// The function is of the Swift convention (`swiftcc`): whether it has
    /// a `swifterror` parameter.
    pub swift: Option<bool>,
    /// The convention of the function in the IR.
    pub conv: Conv,
    /// On AArch64, whether a named parameter that went whole to the stack
    /// closed the registers left, of integers and of floats, and the bytes
    /// of the stack the named parameters take.
    pub settled: abi::Settled,
}

/// The name of the object that holds the address of a symbol of another
/// module, for a Swift program: its code reads the address there, since a
/// linker cannot give the address of an object of a shared library to code
/// that is not position-independent (it would have to copy the object).
fn import_slot(symbol: &str) -> String {
    format!("__ryvex_import.{symbol}")
}

/// The results of a function of the Swift convention returning `ty`: up to
/// four integers and four floats.
fn swift_results(lay: &Layout, ty: &Ty) -> Result<Vec<Type>, Error> {
    if *ty == Ty::Void {
        return Ok(vec![]);
    }
    if lay.floated(ty)?.is_some() {
        return err("a result with a half in the Swift convention is not supported");
    }
    let types: Vec<Type> = lay.leaves(ty)?.iter().map(|l| l.ty).collect();
    let floats = types.iter().filter(|t| t.is_float()).count();
    if floats > 4 || types.len() - floats > 4 {
        return err("a result of more scalars than the Swift convention has result registers");
    }
    Ok(types)
}

/// The signature of a `swiftcc` function: the address of the result if it
/// has a `sret` parameter, the parameters of C, then the context
/// (`swiftself`) and the error (`swifterror`), which every function of the
/// convention has in RYVEX (see [`Conv::Swift`]).
fn swift_signature(lay: &Layout, f: &llvm::Function) -> Result<Sig, Error> {
    if lay.abi != Abi::SysV {
        return err("the Swift calling convention is imported for x86-64 only");
    }
    if f.varargs {
        return err("a variadic function of the Swift convention");
    }
    let sret = f.params.first().is_some_and(|p| p.attrs.sret.is_some());
    let mut passes = vec![];
    // For each piece: Ok(its type) for one passed as in C, Err(0) for the
    // context and Err(1) for the error.
    let mut kinds: Vec<std::result::Result<Type, usize>> = vec![];
    for (i, p) in f.params.iter().enumerate() {
        let pass = abi::pass(lay, &p.ty, &p.attrs, None)?;
        let pieces = pass.pieces();
        if pieces.iter().any(|p| p.stack) || (p.attrs.sret.is_some() && i > 0) {
            return err("a `byval` parameter, or a `sret` parameter that is not the first, in the Swift convention");
        }
        if p.attrs.swiftself || p.attrs.swifterror {
            if pieces.len() != 1 || pieces[0].ty != Type::Ptr {
                return err("a `swiftself` or `swifterror` parameter that is not a pointer");
            }
            kinds.push(Err(p.attrs.swifterror as usize));
        } else {
            kinds.extend(pieces.iter().map(|p| Ok(p.ty)));
        }
        passes.push(pass);
    }
    let mut placed = Placed { types: kinds.iter().filter_map(|k| k.ok()).collect(), ..Placed::default() };
    let plain = placed.types.len();
    placed.types.extend([Type::Ptr, Type::Ptr]);
    let mut next = 0;
    for k in &kinds {
        placed.order.push(match k {
            Ok(_) => {
                next += 1;
                next - 1
            }
            Err(which) => plain + which,
        });
    }
    let error = f.params.iter().any(|p| p.attrs.swifterror);
    Ok(Sig {
        parts: f.params.iter().map(|p| vec![p.ty.clone()]).collect(),
        passes,
        placed,
        ret: Some(Type::Ptr),
        extra: swift_results(lay, &f.ret)?,
        sret_ret: false,
        demoted: false,
        ret_form: None,
        sret,
        swift: Some(error),
        conv: Conv::Swift,
        settled: abi::Settled::default(),
    })
}

/// Whether the first of the pieces of the parameters is the address of the
/// result that AArch64 passes in x8: a `sret` parameter, which on Windows
/// is not `inreg` (that one is a pointer like the others).
fn sret_first(abi: Abi, first: Option<&ParamAttrs>, pieces: &[abi::Piece]) -> bool {
    abi.sret_register()
        && first.is_some_and(|a| a.sret.is_some() && !(a.inreg && abi == Abi::WinA64))
        && pieces.first().map(|p| p.ty) == Some(Type::Ptr)
}

/// What every function of a module shares.
pub struct ModCx<'m> {
    pub m: &'m llvm::Module,
    pub lay: Layout<'m>,
    pub arch: Arch,
    pub abi: Abi,
    pub aliases: Aliases,
    pub funcs: HashMap<&'m str, &'m llvm::Function>,
    pub sigs: HashMap<&'m str, Result<Sig, Error>>,
    /// The module comes from Swift (it has `swiftcc` functions). Its data
    /// goes to the sections it names, where the Swift runtime looks for its
    /// tables, with true relative pointers; and its code reads the
    /// addresses of the symbols of other modules, which are those of the
    /// shared libraries of Swift, from objects of its own (`imports`).
    pub swift: bool,
    pub target: Target,
    /// The volatile accesses the functions make, by the name of the
    /// function that does each ([`crate::memory`]).
    pub accesses: std::cell::RefCell<std::collections::BTreeMap<String, crate::memory::Access>>,
    /// The symbols the module does not define.
    pub external: std::collections::HashSet<String>,
    /// The symbols of other modules whose address the code reads.
    pub imports: std::cell::RefCell<std::collections::BTreeSet<String>>,
    /// Whether a function has an `alloca` of a size known only when the
    /// program runs: the module gets the functions that serve them.
    pub dynamic_allocas: std::cell::Cell<bool>,
    /// The functions that fill an array with a value, by their names
    /// ([`fill_function`]).
    pub fills: std::cell::RefCell<std::collections::BTreeMap<String, Function>>,
    /// The functions on `i128` the module needs, where it takes none of a
    /// library ([`Fx::wide_helper`]).
    pub wide_helpers: std::cell::RefCell<Vec<ryvex_codegen::int128::Helper>>,
    /// The functions of [`ryvex_codegen::half`] the module calls.
    pub halves: std::cell::RefCell<std::collections::BTreeSet<ryvex_codegen::half::Helper>>,
    /// Windows: the variables of other libraries (`dllimport`), whose
    /// address is read where the loader writes it (`__imp_name`).
    pub dllimport: std::collections::HashSet<String>,
    /// Apple Silicon: the functions with variable arguments of other
    /// modules that are called by name, with the number of values of their
    /// named parameters (see [`crate::Imported::variadic`]).
    pub variadic: std::cell::RefCell<std::collections::BTreeMap<String, usize>>,
    /// The functions called by name, and whether no call has variable
    /// arguments ([`ryvex_ir::Module::fixed`]).
    pub fixed: std::cell::RefCell<std::collections::BTreeMap<String, bool>>,
    /// Android below API level 29: the thread-local variables are emulated
    /// as clang compiles them there, each reached through the library of
    /// the compiler (`llvm.threadlocal.address`).
    pub emulated_tls: bool,
    /// The thread-local variables are those of the system, each reached
    /// through the function the backend adds ([`ryvex_codegen::tls`]).
    pub native_tls: bool,
    /// The thread-local variables of the module, those of other modules it
    /// declares and their other names too.
    pub thread_locals: std::collections::HashSet<String>,
    /// Whether the backend has [`ryvex_codegen::x86_insts`]: x86-64 and
    /// i686 with ELF objects.
    pub x86_insts: bool,
    /// What the marks for a debugger mean ([`crate::debug`]), for a module
    /// read with its debugging information.
    pub debug: Option<std::cell::RefCell<crate::debug::DebugInfo>>,
}

/// Allocates for an `alloca` of a size known only when the program runs:
/// `(list, size, alignment) -> ptr`. The memory comes from `malloc`; the
/// blocks of a function are chained from `list`, a slot of its frame, the
/// last one first. On Windows it is the stack itself: see [`Late::Stack`].
const DYNAMIC_ALLOCA: &str = "__ryvex_alloca";
/// Frees the blocks of a list down to the one given (null for all of them):
/// at `llvm.stackrestore`, and when the function returns.
pub(crate) const DYNAMIC_RELEASE: &str = "__ryvex_alloca_release";

/// Where the `alloca`s of a size known only when the program runs take their
/// memory.
#[derive(Clone, Copy)]
pub enum Late {
    /// From `malloc`: the slot of the list of their blocks
    /// ([`DYNAMIC_ALLOCA`]).
    List(Value),
    /// From the stack ([`Inst::Alloca`]), on Windows: what leaves the
    /// function, an exception and `longjmp` too, gives it back.
    Stack,
}

/// `narrow`: `malloc` takes a size of 32 bits (the targets of 32 bits).
fn dynamic_alloca_functions(narrow: bool) -> [Function; 2] {
    let mut alloca = Function::new(DYNAMIC_ALLOCA, vec![Type::Ptr, Type::I64, Type::I64], Some(Type::Ptr));
    alloca.linkage = Linkage::Local;
    let mut b = ryvex_ir::Builder::new(&mut alloca);
    let [list, size, align] = b.params()[..] else { unreachable!() };
    // The link to the block before, room to align, then the bytes.
    let k16 = b.iconst(Type::I64, 16);
    let room = b.bin(BinOp::Add, size, k16);
    let total = b.bin(BinOp::Add, room, align);
    let total = if narrow { b.cast(CastOp::Trunc, total, Type::I32) } else { total };
    let block = b.call("malloc", vec![total], Some(Type::Ptr));
    let before = b.load(Type::Ptr, list, 0);
    b.store(before, block, 0);
    b.store(block, list, 0);
    let base = b.cast(CastOp::Bitcast, block, Type::I64);
    let k15 = b.iconst(Type::I64, 15);
    let up = b.bin(BinOp::Add, base, k15);
    let up = b.bin(BinOp::Add, up, align);
    let zero = b.iconst(Type::I64, 0);
    let mask = b.bin(BinOp::Sub, zero, align);
    let at = b.bin(BinOp::And, up, mask);
    let p = b.cast(CastOp::Bitcast, at, Type::Ptr);
    b.ret(Some(p));

    let mut release = Function::new(DYNAMIC_RELEASE, vec![Type::Ptr, Type::Ptr], None);
    release.linkage = Linkage::Local;
    let mut b = ryvex_ir::Builder::new(&mut release);
    let [list, down_to] = b.params()[..] else { unreachable!() };
    let (head, free, done) = (b.new_block(), b.new_block(), b.new_block());
    b.jump(head);
    b.switch_to(head);
    let block = b.load(Type::Ptr, list, 0);
    let same = b.icmp(ICond::Eq, block, down_to);
    b.br(same, done, free);
    b.switch_to(free);
    let before = b.load(Type::Ptr, block, 0);
    b.store(before, list, 0);
    b.call("free", vec![block], None);
    b.jump(head);
    b.switch_to(done);
    b.ret(None);
    [alloca, release]
}

/// Fills an array with a value (`llvm.experimental.memset.pattern`), which
/// clang writes for macOS where another target keeps the loop of the
/// program: `(ptr, leaves of the value, count)`. An element takes `stride`
/// bytes, aligned on `align`.
pub(crate) fn fill_function(name: &str, leaves: &[Leaf], stride: u64, align: u32) -> Function {
    let mut params = vec![Type::Ptr];
    params.extend(leaves.iter().map(|l| l.ty));
    params.push(Type::I64);
    let mut fill = Function::new(name, params, None);
    fill.linkage = Linkage::Local;
    let mut b = ryvex_ir::Builder::new(&mut fill);
    let params = b.params();
    let (start, count) = (params[0], params[params.len() - 1]);
    let next = b.slot(8, 8);
    b.store(start, next, 0);
    let size = b.iconst(Type::I64, stride as i64);
    let bytes = b.bin(BinOp::Mul, count, size);
    let bytes = b.cast(CastOp::Bitcast, bytes, Type::Ptr);
    let end = b.bin(BinOp::Add, start, bytes);
    let (head, one, done) = (b.new_block(), b.new_block(), b.new_block());
    b.jump(head);
    b.switch_to(head);
    let at = b.load(Type::Ptr, next, 0);
    let more = b.icmp(ICond::Ne, at, end);
    b.br(more, one, done);
    b.switch_to(one);
    for (l, &v) in leaves.iter().zip(&params[1..]) {
        b.store_aligned(v, at, l.offset as i32, align);
    }
    let size = b.iconst(Type::Ptr, stride as i64);
    let after = b.bin(BinOp::Add, at, size);
    b.store(after, next, 0);
    b.jump(head);
    b.switch_to(done);
    b.ret(None);
    fill
}

/// Whether a convention is that of C where the callee keeps more registers
/// than C asks: any function may be called so.
fn keeps_more(convention: &str) -> bool {
    matches!(convention, "preserve_mostcc" | "preserve_allcc")
}

/// The convention of the IR for `win64cc` and `x86_64_sysvcc`, those of the
/// functions `ms_abi` and `sysv_abi` of clang, on x86-64: where a function
/// passes nothing but integers of 64 bits at most, pointers, `float` and
/// `double`, for which RYVEX has the same signature in both. `None` for
/// another convention, or another type.
fn other_convention<'t>(
    lay: &Layout,
    convention: &str,
    ret: &'t Ty,
    params: impl Iterator<Item = (&'t Ty, &'t ParamAttrs)>,
) -> Option<Conv> {
    let conv = match (convention, lay.abi) {
        ("win64cc", Abi::SysV) => Conv::Win64,
        ("x86_64_sysvcc", Abi::Win64) => Conv::SysV,
        ("win64cc", Abi::Win64) | ("x86_64_sysvcc", Abi::SysV) => Conv::C,
        _ => return None,
    };
    let scalar = |t: &Ty| matches!(t, Ty::Int(1..=64) | Ty::Float | Ty::Double | Ty::Ptr);
    let plain = (*ret == Ty::Void || scalar(ret)) && {
        let mut params = params;
        params.all(|(t, a)| scalar(t) && a.byval.is_none() && a.unsupported.is_none())
    };
    (plain || conv == Conv::C).then_some(conv)
}

/// Whether both sides of every direct call of a function are of this module.
/// Those of a function `available_externally` may go to the one of another
/// module ([`leave_definitions_of_others`]).
fn is_ours(f: &llvm::Function) -> bool {
    !f.is_declaration() && f.linkage != llvm::Linkage::AvailableExternally && consts::linkage(f.linkage).is_local()
}

/// x86-64: a function made for AVX returns a vector of 32 bytes in ymm0,
/// also in a module whose other functions have no AVX, where RYVEX returns
/// it by halves: refused where the other side is not of this module. So it
/// is on Windows in every module, whose vectors RYVEX passes by halves
/// ([`abi::xmm_parts`]), as LLVM does without AVX only; the arguments too,
/// each the address of one copy with AVX.
fn check_ymm(cx: &ModCx, m: &llvm::Module, f: &llvm::Function) -> Result<(), Error> {
    use ryvex_codegen::cpu::{self, Features};
    let windows = cx.lay.abi == Abi::Win64;
    let whole = cx.lay.abi == Abi::SysV && cpu::current().has(Features::AVX);
    if whole || !(windows || cx.lay.abi == Abi::SysV) || !crate::features_of(m, f).has(Features::AVX) {
        return Ok(());
    }
    let wide = |ty: &Ty| match windows {
        true => matches!(abi::xmm_parts(&cx.lay, ty), Ok(Some(2))),
        false => abi::vector32(&cx.lay, ty).is_some(),
    };
    let refuse = |line, what| {
        let module = if windows { "on Windows" } else { "in a module that is not" };
        Err(Error::new(line, format!("@{}: a vector of 32 bytes {what} a function made for AVX {module}", f.name)))
    };
    if !is_ours(f) {
        if wide(&f.ret) {
            return refuse(f.line, "returned by");
        }
        if windows && f.params.iter().any(|p| wide(&p.ty)) {
            return refuse(f.line, "taken by");
        }
    }
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        let InstKind::Call { ret, callee, args, .. } = &i.kind else { continue };
        let ours = match callee {
            Operand::Const(Const::Global(n)) => {
                n.starts_with("llvm.") || cx.funcs.get(n.as_str()).is_some_and(|f| is_ours(f))
            }
            // Its operands are in registers it names, or in memory.
            Operand::Asm(..) => true,
            _ => false,
        };
        if !ours && wide(ret) {
            return refuse(f.line, "returned by");
        }
        if !ours && windows && args.iter().any(|a| wide(&a.ty)) {
            return refuse(f.line, "given to another by");
        }
    }
    Ok(())
}

/// The refusal of a value RYVEX and LLVM do not pass alike
/// ([`abi::split_vectors`], [`abi::unlike_llvm`]). `types` are those of the
/// [`abi::parts`] of the arguments.
fn check_shared<'t>(
    lay: &Layout,
    name: &str,
    types: impl Iterator<Item = &'t Ty>,
    result: &'t Ty,
    base: bool,
) -> Result<(), Error> {
    for (ty, what) in types.map(|t| (t, "an argument")).chain([(result, "a result")]) {
        let of = what == "a result";
        if *ty != Ty::Void && (abi::split_vectors(lay, ty, of)? || abi::unlike_llvm(lay, ty, of, base)?) {
            return err(format!("{name}: {what} of type {} shared with another module is not supported", show(ty)));
        }
    }
    Ok(())
}

/// What the caller of a function gives before its arguments when its result
/// goes through memory: the address of it, as that of a `sret` result.
fn result_address(ty: &Ty) -> llvm::Param {
    let attrs = ParamAttrs { sret: Some(ty.clone()), ..ParamAttrs::default() };
    llvm::Param { name: None, ty: Ty::Ptr, attrs }
}

/// Whether the processor calls a function, with what it pushed: that of
/// x86-64.
fn interrupted(f: &llvm::Function) -> bool {
    f.ret_attrs.unsupported.as_deref() == Some("x86_intrcc")
}

fn signature(lay: &Layout, f: &llvm::Function) -> Result<Sig, Error> {
    let abi = lay.abi;
    if let Some(a) = &f.ret_attrs.unsupported
        && let Some(conv) = other_convention(lay, a, &f.ret, f.params.iter().map(|p| (&p.ty, &p.attrs)))
    {
        if conv != Conv::C && f.varargs && !f.is_declaration() {
            return err(format!("functions `{a}` with variable arguments are not supported"));
        }
        let mut plain = f.clone();
        plain.ret_attrs.unsupported = None;
        return Ok(Sig { conv, ..signature(lay, &plain)? });
    }
    if interrupted(f) {
        // The address of what the processor pushed, which the function reads
        // and changes there, and the error code.
        let mut plain = f.clone();
        plain.ret_attrs.unsupported = None;
        let known = f.ret == Ty::Void
            && match &mut plain.params[..] {
                [frame] => std::mem::take(&mut frame.attrs.byval).is_some(),
                [frame, code] => std::mem::take(&mut frame.attrs.byval).is_some() && code.ty == Ty::Int(64),
                _ => false,
            };
        if !known {
            return err("functions `x86_intrcc` with other parameters than those of LLVM are not supported");
        }
        return signature(lay, &plain);
    }
    if let Some(a) = &f.ret_attrs.unsupported
        && !(keeps_more(a) && (f.is_declaration() || is_ours(f) || f.linkage == llvm::Linkage::AvailableExternally))
    {
        return err(format!("functions `{a}` are not supported"));
    }
    if f.ret_attrs.swiftcc {
        return swift_signature(lay, f);
    }
    if f.params.iter().any(|p| p.attrs.swiftself || p.attrs.swifterror) {
        return err("a `swiftself` or `swifterror` parameter of a function that is not `swiftcc`");
    }
    if abi.words32() {
        return signature32(lay, f);
    }
    let mut passes = vec![];
    let mut pieces = vec![];
    // Windows on ARM64 passes every argument of a function with variable
    // arguments as a variable one.
    let variable = (f.varargs && abi == Abi::WinA64).then_some(false);
    let demoted = abi::through_memory(lay, &f.ret, false)?;
    let address = demoted.then(|| result_address(&f.ret));
    let mut parts = vec![];
    for p in address.iter().chain(&f.params) {
        let of = abi::parts(lay, &p.ty, false)?;
        for ty in &of {
            passes.push(abi::pass(lay, ty, &p.attrs, variable)?);
        }
        parts.push(of);
    }
    let named = passes.len();
    abi::halves(&mut passes, named)?;
    let types: Vec<&Ty> = parts.iter().flatten().collect();
    if !f.is_declaration() && !is_ours(f) {
        check_shared(lay, &format!("@{}", f.name), types.iter().copied(), &f.ret, false)?;
    }
    abi::settle_sysv(lay, &types, &mut passes, false)?;
    let first = address.iter().chain(&f.params).next().map(|p| &p.attrs);
    let settled = abi::settle(lay, &types, &mut passes, first.is_some_and(|a| a.sret.is_some()))?;
    abi::align(lay, &types, &mut passes, types.len())?;
    for pass in &passes {
        pieces.extend(pass.pieces());
    }
    let sret = sret_first(abi, first, &pieces);
    let defined = f.varargs && !f.is_declaration();
    if defined && abi == Abi::Elfv2 && pieces.iter().any(|p| p.joined) {
        return err("a variadic function with a structure of floats among its named parameters (PowerPC64)");
    }
    abi::check_packed(abi, &pieces)?;
    let mut placed = abi::place(abi, &pieces, defined && abi != Abi::Wasm, sret);
    if f.varargs && abi == Abi::Wasm {
        // The address of the variable arguments.
        placed.va_words = vec![placed.types.len()];
        placed.types.push(Type::Ptr);
    }
    // The variable arguments would come in the registers left, then on the
    // stack past the bytes: not one area. clang passes such a structure by
    // its address on RISC-V.
    if defined && !placed.va_words.is_empty() && pieces.iter().any(|p| p.stack) {
        return err("a variadic function with a `byval` parameter on the stack and integer registers left (RISC-V)");
    }
    let ret_form = if demoted { None } else { abi::ret_form(lay, &f.ret, &f.ret_attrs)? };
    let (sret_ret, ret, extra) = signature_results(lay, f, demoted, ret_form)?;
    Ok(Sig {
        parts,
        passes,
        placed,
        ret,
        extra,
        sret_ret,
        demoted,
        ret_form,
        sret,
        swift: None,
        conv: Conv::C,
        settled,
    })
}

/// The results of a function: whether it returns the address of its result,
/// the first and the others.
fn signature_results(
    lay: &Layout,
    f: &llvm::Function,
    demoted: bool,
    form: Option<RetForm>,
) -> Result<(bool, Option<Type>, Vec<Type>), Error> {
    let sret = demoted || f.ret == Ty::Void && f.params.iter().any(|p| p.attrs.sret.is_some());
    if sret && lay.abi.returns_sret() {
        return Ok((true, Some(Type::Ptr), vec![]));
    }
    let (ret, extra) = if demoted { (None, vec![]) } else { abi::results(lay, &f.ret, form)? };
    Ok((false, ret, extra))
}

/// [`signature`] on the targets of 32 bits: see [`crate::abi32`].
fn signature32(lay: &Layout, f: &llvm::Function) -> Result<Sig, Error> {
    let abi = lay.abi;
    let base = abi.arm_base(f.varargs);
    let demoted = abi::through_memory(lay, &f.ret, base)?;
    let address = demoted.then(|| result_address(&f.ret));
    let (mut parts, mut passes) = (vec![], vec![]);
    for p in address.iter().chain(&f.params) {
        let of = abi::parts(lay, &p.ty, base)?;
        for ty in &of {
            passes.push(abi32::pass(lay, ty, &p.attrs, false, base)?);
        }
        parts.push(of);
    }
    let types: Vec<&Ty> = parts.iter().flatten().collect();
    if !f.is_declaration() && !is_ours(f) {
        check_shared(lay, &format!("@{}", f.name), types.iter().copied(), &f.ret, base)?;
    }
    let placed = abi32::place(lay, &types, &passes, types.len(), base, f.varargs && !f.is_declaration())?;
    let sret = abi == Abi::I386 && (demoted || f.params.first().is_some_and(|p| p.attrs.sret.is_some()));
    let ret_form = if demoted { None } else { abi32::ret_form(lay, &f.ret, &f.ret_attrs, base)? };
    let (sret_ret, ret, extra) = signature_results(lay, f, demoted, ret_form)?;
    let settled = abi::Settled::default();
    Ok(Sig {
        parts,
        passes,
        placed,
        ret,
        extra,
        sret_ret,
        demoted,
        ret_form,
        sret,
        swift: None,
        conv: Conv::C,
        settled,
    })
}

/// What the translation of a module gives: see [`crate::Imported`].
pub struct Translated {
    pub module: Module,
    pub variadic: Vec<(String, usize)>,
    /// The text of the functions that are assembly alone, which `module`
    /// only calls.
    pub naked: String,
    pub debug: Option<crate::debug::DebugInfo>,
    pub wasm: ryvex_codegen::wasm::Interface,
}

/// The system of a target, whatever version of FreeBSD it names: IR for
/// FreeBSD 14 is imported for FreeBSD 15, whose conventions are the same.
fn system(os: Os) -> Os {
    match os {
        Os::Freebsd(_) => Os::Freebsd(0),
        os => os,
    }
}

pub fn module(m: &llvm::Module, target: Target) -> Result<Translated, Error> {
    if target.arch == Arch::Wasm32 {
        crate::wasm::check(m)?;
        if let Some(plain) = crate::wasm::without_unwinding(m) {
            return module(&plain, target);
        }
    }
    if labels::needed(m) {
        return module(&labels::numbered(m)?, target);
    }
    if let Some(t) = &m.triple
        && let Some(system) = crate::foreign_system(t)
    {
        return Err(Error::new(
            0,
            format!(
                "the module is for {t}: LLVM IR is imported for Linux, FreeBSD, Windows and macOS, not for {system}"
            ),
        ));
    }
    if let Some(t) = &m.triple
        && !crate::says_armv7(m, t)
        && let Some(why) = crate::refused_arm(t)
    {
        return Err(Error::new(0, format!("the module is for {t}: {why}")));
    }
    if let Some(t) = &m.triple
        && !matches!(t.split('-').next(), Some("" | "unknown"))
        && crate::triple_arch(t).is_none()
        && !crate::says_armv7(m, t)
    {
        return Err(Error::new(0, format!("the module is for {t}, an architecture RYVEX does not compile for")));
    }
    if let Some((f, what)) = m.functions.iter().filter(|f| !f.is_declaration()).find_map(|f| {
        let naked =
            (f.has_attr(m, "naked") && !assembles(target)).then_some("a naked function (its body is assembly alone)");
        Some((f, naked.or_else(|| left_out(m, f, target))?))
    }) {
        return Err(Error::new(f.line, format!("@{}: {what} is not supported", f.name)));
    }
    // The triple does not tell ELFv1 from ELFv2 on big-endian PowerPC64,
    // whose IR is imported alike (the data layout does: see the crate).
    if let Some(t) = &m.triple
        && let Some(theirs) = crate::module_target(t)
        && (theirs.arch, system(theirs.os)) != (target.arch, system(target.os))
    {
        let what = if theirs.arch != target.arch { target.arch.name().to_string() } else { target.name() };
        return Err(Error::new(0, format!("the module is for {t}: its calling conventions are not those of {what}")));
    }
    if let Some(a) = m.module_asm.first()
        && !assembles(target)
    {
        let why = format!("module-level inline assembly is not supported for {}: {a:?}", target.name());
        return Err(Error::new(0, why));
    }
    // The exceptions of the Microsoft convention are said before the tables
    // of its run-time library, which clang writes with them, are read.
    if funclets::needed(m) {
        if (target.arch, target.os) != (Arch::X86_64, Os::Windows) {
            let has = |f: &&llvm::Function| funclets::has_pads(f);
            let f = m.functions.iter().find(has).or(m.functions.first()).expect("a function");
            return Err(Error::new(
                f.line,
                format!(
                    "@{}: the exceptions of Windows with funclets (`catchpad`, `cleanuppad`: those of the Microsoft \
                     C++ library, and `__try`) are compiled for x86-64 Windows only, not for {}: another backend \
                     does not write the tables that the handler of that library reads; those of MinGW (`invoke`, \
                     `landingpad`) are, on ARM64 too",
                    f.name,
                    target.name()
                ),
            ));
        }
        return module(&funclets::outlined(m, target)?, target);
    }
    let lay = Layout::new(&m.types, target, m.datalayout.as_deref())?;
    let abi = lay.abi;
    let (names, aliases) = other_names(m, &lay, target.os.elf())?;
    let mut funcs: HashMap<&str, &llvm::Function> = m.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    // A call by another name is that of the function.
    let by_symbol: HashMap<String, &llvm::Function> =
        m.functions.iter().filter(|f| !f.is_declaration()).map(|f| (symbol(&f.name), f)).collect();
    for a in &m.aliases {
        if let Some(&f) = names.iter().find(|n| n.name == symbol(&a.name)).and_then(|n| by_symbol.get(&n.target)) {
            funcs.insert(&a.name, f);
        }
    }
    let sigs = m
        .functions
        .iter()
        .map(|f| {
            let s = signature(&lay, f)
                .map_err(|e| Error::new(f.line, format!("the signature of @{}: {}", f.name, e.message)));
            (f.name.as_str(), s)
        })
        .collect();
    let swift = m.functions.iter().any(|f| f.ret_attrs.swiftcc);
    let external = (m.functions.iter().filter(|f| f.is_declaration()).map(|f| &f.name))
        .chain(m.globals.iter().filter(|g| g.init.is_none()).map(|g| &g.name))
        .map(|n| symbol(n))
        .collect();
    let mut thread_locals: HashSet<String> =
        m.globals.iter().filter(|g| g.thread_local).map(|g| symbol(&g.name)).collect();
    // Another name of such a variable is that of one too, which the code may
    // read without `llvm.threadlocal.address`.
    for a in &names {
        if thread_locals.contains(&a.target) {
            if target.emulated_tls() {
                let line = m.aliases.iter().find(|x| symbol(&x.name) == a.name).map_or(0, |x| x.line);
                let what = "an alias of a thread-local variable is not supported where they are emulated";
                return Err(Error::new(line, format!("@{}: {what}", a.name)));
            }
            thread_locals.insert(a.name.clone());
        }
    }
    // A module of WebAssembly without threads: a thread-local variable is a
    // variable, as LLVM has it there.
    let wasm = target.arch == Arch::Wasm32;
    let cx = ModCx {
        m,
        lay,
        arch: target.arch,
        abi,
        aliases,
        funcs,
        sigs,
        swift,
        target,
        accesses: Default::default(),
        external,
        imports: Default::default(),
        dynamic_allocas: Default::default(),
        fills: Default::default(),
        halves: Default::default(),
        wide_helpers: Default::default(),
        dllimport: m.globals.iter().filter(|g| g.dllimport && g.init.is_none()).map(|g| symbol(&g.name)).collect(),
        variadic: Default::default(),
        fixed: Default::default(),
        emulated_tls: target.emulated_tls() && !wasm,
        native_tls: target.native_tls() && !wasm,
        thread_locals: if wasm { HashSet::new() } else { thread_locals },
        x86_insts: matches!(target.arch, Arch::X86_64 | Arch::I686) && target.os.elf(),
        debug: m.debug.clone().map(|d| crate::debug::DebugInfo::new(d).into()),
    };
    let mut out = Module { aliases: names, ..Default::default() };
    // The symbols of `llvm.used`, which the linker keeps too, and of
    // `llvm.compiler.used`.
    let mut used: BTreeMap<String, bool> = BTreeMap::new();
    let functions = m.functions.iter().filter(|f| f.linkage == llvm::Linkage::ExternWeak).map(|f| &f.name);
    let globals = m.globals.iter().filter(|g| g.linkage == llvm::Linkage::ExternWeak);
    if let Some(g) = globals.clone().find(|g| g.thread_local) {
        // Its place is an offset in the memory of the thread: the address the
        // program compares with null is that of other data where no object
        // defines it, with the code of clang too.
        let why = if target.native_tls() { ": its address would not be null then" } else { "" };
        return Err(Error::new(
            g.line,
            format!("@{}: a thread-local variable that may be absent (extern_weak) is not supported{why}", g.name),
        ));
    }
    out.weak_refs = functions.chain(globals.map(|g| &g.name)).map(|n| symbol(n)).collect();
    // The static constructors and destructors: (destructor, priority,
    // function), in their order in the module.
    let mut structors: Vec<(bool, i128, String)> = vec![];
    // Windows: the definition whose section each entry follows, if any.
    let mut structor_keys: Vec<Option<String>> = vec![];
    for g in &m.globals {
        if g.name == "llvm.global_ctors" || g.name == "llvm.global_dtors" {
            let fini = g.name == "llvm.global_dtors";
            if let Some(Const::Aggregate(items)) = &g.init {
                for (_, item) in items {
                    if let Const::Aggregate(fields) = item
                        && let (Some((_, Const::Int(prio))), Some((_, Const::Global(f)))) =
                            (fields.first(), fields.get(1))
                    {
                        if u16::try_from(*prio).is_err() {
                            return Err(Error::new(
                                g.line,
                                format!("@{f}: the priority {prio} is not from 0 to 65535"),
                            ));
                        }
                        structors.push((fini, *prio, symbol(f)));
                        structor_keys.push(match fields.get(2) {
                            Some((_, Const::Global(key))) => Some(symbol(key)),
                            _ => None,
                        });
                    }
                }
            }
            continue;
        }
        if matches!(g.name.as_str(), "llvm.used" | "llvm.compiler.used") {
            if let Some(init) = &g.init {
                for r in consts::data(&cx.lay, &cx.aliases, g, init)?.relocs {
                    *used.entry(r.symbol).or_default() |= g.name == "llvm.used";
                }
            }
            continue;
        }
        if g.name.starts_with("llvm.") {
            continue;
        }
        if g.thread_local && !cx.emulated_tls && !cx.native_tls && !wasm {
            return Err(Error::new(g.line, format!("@{}: thread-local variables are not supported", g.name)));
        }
        let Some(init) = &g.init else { continue };
        // The object is that of the module that defines it: a copy here would
        // have another address. A program of Swift reaches those of other
        // modules another way (see `ModCx::swift`), and keeps its copies.
        if g.linkage == llvm::Linkage::AvailableExternally && !swift {
            continue;
        }
        if g.thread_local && cx.native_tls {
            let mut d = consts::data(&cx.lay, &cx.aliases, g, init)?;
            d.section = g.section.clone();
            out.data.push(ryvex_codegen::tls::define(d).map_err(|e| Error::new(g.line, e))?);
            continue;
        }
        if g.thread_local && !wasm {
            let d = consts::data(&cx.lay, &cx.aliases, g, init)?;
            if let Some(a) = out.aliases.iter().find(|a| a.target == d.name) {
                return Err(Error::new(
                    g.line,
                    format!(
                        "@{}: another name of a thread-local variable (@{}) is not supported there",
                        a.name, g.name
                    ),
                ));
            }
            out.data.extend(ryvex_codegen::android::emulated_tls(d, cx.lay.ptr_bytes as u32));
            continue;
        }
        if cx.swift {
            let mut d = consts::data(&cx.lay, &cx.aliases, g, init)?;
            // The sections of the compiler stay its own.
            d.section = g.section.clone().filter(|s| ![".rodata", ".data", ".bss"].iter().any(|p| s.starts_with(p)));
            // The dynamic linker writes the addresses of the symbols of
            // shared libraries: not in read-only memory.
            d.writable |=
                d.relocs.iter().any(|r| r.form == ryvex_ir::RelocForm::Abs64 && cx.external.contains(&r.symbol));
            out.data.push(d);
            continue;
        }
        let mut d = consts::data(&cx.lay, &cx.aliases, g, init)?;
        d.section = consts::section(&g.section, target.os);
        out.data.push(d);
    }
    // A thread-local variable has one address per thread: none is a constant.
    for d in &out.data {
        if let Some(r) = d.relocs.iter().find(|r| cx.thread_locals.contains(&r.symbol)) {
            let line = m.globals.iter().find(|g| symbol(&g.name) == d.name).map_or(0, |g| g.line);
            let what = format!("@{}: the address of the thread-local variable @{} in its value", d.name, r.symbol);
            return Err(Error::new(line, what));
        }
    }
    // What each function asks of the stack protector, where one asks for
    // it: what a function that does not holds goes to the callers it is
    // inlined in.
    let protector = crate::ssp::wanted(m, target)?;
    let mut frozen: Vec<crate::freeze::At> = vec![];
    let x86 = matches!(target.arch, Arch::X86_64 | Arch::I686);
    let common = ryvex_codegen::cpu::current();
    for f in m.functions.iter().filter(|f| !f.is_declaration()) {
        check_ymm(&cx, m, f)?;
        let (mut g, values) = function(&cx, f)?;
        frozen.extend(values.into_iter().map(|v| (out.functions.len(), v)));
        if protector {
            g.protect = crate::ssp::of(&cx.lay, m, f);
        }
        g.section = consts::section(&f.section, target.os);
        g.code_align = f.code_align;
        // What the option leaves at its start, for a tracer.
        let left = |key: &str| match f.string_attr(m, key) {
            Some(n) => n.parse().map_err(|_| Error::new(f.line, format!("@{}: \"{key}\"=\"{n}\"", f.name))),
            None => Ok(0u16),
        };
        g.entry = ryvex_ir::Entry {
            before: left("patchable-function-prefix")?,
            after: left("patchable-function-entry")?,
            fentry: f.string_attr(m, "fentry-call") == Some("true"),
        };
        // The extensions it is made for, where they are more than those of
        // the module: its vectors cross calls as those of the module.
        let own = crate::features_of(m, f);
        if x86 && own != common && own.common(common) == common {
            g.cpu = Some(own.names());
        }
        out.functions.push(g);
    }
    crate::freeze::drop_promises(&mut out, frozen);
    if !swift {
        leave_definitions_of_others(m, &mut out);
    }
    let helper_name = crate::intrinsics::helper_name;
    out.functions.extend(cx.wide_helpers.take().into_iter().map(|h| h.function(&helper_name(h), helper_name)));
    out.functions.extend(cx.halves.take().into_iter().map(|h| h.function(false)));
    out.functions.extend(cx.accesses.take().into_values().map(crate::memory::Access::function));
    out.functions.extend(cx.fills.take().into_values());
    if cx.dynamic_allocas.get() {
        let mut functions = dynamic_alloca_functions(cx.lay.ptr_bytes == 4);
        // A function with such an `alloca` is protected by every level, as
        // clang protects it: its list stays a slot of its frame, given to
        // these functions, where the optimizer would have removed it
        // after inlining them, and the function with it.
        if protector {
            for f in &mut functions {
                f.inline = ryvex_ir::Inline::Never;
            }
        }
        out.functions.extend(functions);
    }
    for s in cx.imports.take() {
        out.data.push(ryvex_ir::Data {
            name: import_slot(&s),
            linkage: Linkage::Local,
            writable: true,
            align: 8,
            bytes: vec![0; 8],
            zeros: 0,
            section: None,
            relocs: vec![ryvex_ir::Reloc { offset: 0, symbol: s, addend: 0, form: ryvex_ir::RelocForm::Abs64 }],
        });
    }
    if target.os == Os::Windows {
        keep_one_instance(m, &mut out, &mut used);
        lead_by_names(m, &mut out)?;
    }
    if target.os.elf() {
        let replaced = interposable(m);
        let functions = out.functions.iter_mut().map(|f| (&f.name, &mut f.linkage));
        let data = out.data.iter_mut().map(|d| (&d.name, &mut d.linkage));
        let aliases = out.aliases.iter_mut().map(|a| (&a.name, &mut a.linkage));
        for (_, linkage) in functions.chain(data).chain(aliases).filter(|(name, _)| replaced.contains(*name)) {
            *linkage = Linkage::Weak;
        }
    }
    // Those the module defines: a thread-local variable that is emulated has
    // another name, and is not one.
    let defined: HashSet<&str> = out.definitions().map(|(name, _)| name).collect();
    used.retain(|symbol, _| defined.contains(symbol.as_str()));
    // What the assembly of the module asks the linker for.
    used.extend(m.asked.iter().map(|symbol| (symbol.clone(), false)));
    out.used = used.into_iter().map(|(symbol, retain)| ryvex_ir::Used { symbol, retain }).collect();
    // The priorities were checked to fit 16 bits.
    match target.os {
        Os::Linux | Os::Freebsd(_) => {
            for (i, (fini, priority, f)) in structors.into_iter().enumerate() {
                let section = ryvex_codegen::elf::structor_section(fini, priority as u16);
                let mut d = structor_address(format!("__ryvex_structor.{i}"), &section, f, true);
                if cx.lay.ptr_bytes == 4 {
                    d.relocs[0].form = ryvex_ir::RelocForm::Abs32;
                    (d.align, d.bytes) = (4, vec![0; 4]);
                }
                out.data.push(d);
            }
        }
        Os::Windows => {
            for (i, (fini, priority, f)) in structors.into_iter().enumerate() {
                let section = ryvex_codegen::coff::structor_section(fini, priority as u16);
                // The initializer of an inline variable, which no guard
                // keeps from running once for each object: its address
                // stays only with the variable the linker keeps. That is for
                // the names of Microsoft; MinGW has guards.
                let shared = |key: &String| {
                    key.starts_with('?') && out.definitions().any(|(n, l)| n == key && l == Linkage::Once)
                };
                let name = match structor_keys[i].as_ref().filter(|k| shared(k)) {
                    Some(key) => ryvex_codegen::coff::following(key, i),
                    None => format!("__ryvex_structor.{i}"),
                };
                out.data.push(structor_address(name, &section, f, false));
            }
        }
        Os::Macos => macho_structors(&mut out, structors),
    }
    let naked = take_naked(m, &mut out, target)? + &enter_interrupts(m, &mut out, target)?;
    let mut interface = Default::default();
    if wasm {
        crate::wasm::narrow_pointers(&mut out);
        interface = crate::wasm::interface(m, |name| {
            let sig = cx.sigs.get(name)?.as_ref().ok()?;
            Some((sig.placed.types.clone(), sig.ret.into_iter().chain(sig.extra.iter().copied()).collect()))
        });
    }
    let variadic = cx.variadic.take().into_iter().collect();
    let fixed = cx.fixed.take().into_iter().filter(|(_, fixed)| *fixed).map(|(s, _)| s);
    let defined = ryvex_codegen::weak::defined(&out);
    out.fixed = fixed.filter(|s| !defined.contains(s.as_str())).collect();
    let nounwind = m.functions.iter().filter(|f| !f.name.starts_with("llvm.") && f.has_attr(m, "nounwind"));
    out.nounwind = nounwind.map(|f| symbol(&f.name)).collect();
    let unnamed = m.functions.iter().filter(|f| !f.blocks.is_empty() && f.has_attr(m, "unnamed_addr"));
    let names: std::collections::HashSet<String> = unnamed.map(|f| symbol(&f.name)).collect();
    let ours = out.functions.iter().filter(|f| !f.linkage.is_kept() && names.contains(&f.name));
    out.unnamed = ours.map(|f| f.name.clone()).collect();
    Ok(Translated { module: out, variadic, naked, debug: cx.debug.map(|d| d.into_inner()), wasm: interface })
}

/// What an attribute of a function asks of its code that RYVEX does not
/// write: a program that counts on it is not compiled without it.
fn left_out(m: &llvm::Module, f: &llvm::Function, target: Target) -> Option<&'static str> {
    const WORDS: [(&str, &str); 3] = [
        ("shadowcallstack", "a function that keeps its return address in a second stack (shadowcallstack)"),
        ("safestack", "a function with a second stack for its arrays (safestack)"),
        ("speculative_load_hardening", "a function whose loads are hardened (speculative_load_hardening)"),
    ];
    // With the values that ask for nothing.
    let zeros: &[&str] = match target.arch {
        Arch::X86_64 | Arch::I686 | Arch::Aarch64 if target.os.elf() => {
            &["skip", "used-gpr", "used-gpr-arg", "all-gpr", "all-gpr-arg"]
        }
        _ => &["skip"],
    };
    let names: [(&str, &[&str], &str); 11] = [
        ("no_caller_saved_registers", &[], "a function that saves every register"),
        ("zero-call-used-regs", zeros, "a function that clears the registers (zero-call-used-regs)"),
        ("patchable-function-entry", &["0"], "a function with room at its entry (patchable-function-entry)"),
        ("patchable-function-prefix", &["0"], "a function with room before it (patchable-function-prefix)"),
        ("fentry-call", &["false"], "a function that calls __fentry__ (fentry-call)"),
        ("split-stack", &[], "a function whose stack grows by pieces (split-stack)"),
        ("instrument-function-entry", &[], "a function that says when it starts (instrument-function-entry)"),
        ("instrument-function-exit", &[], "a function that says when it ends (instrument-function-exit)"),
        (
            "instrument-function-entry-inlined",
            &[],
            "a function that says when it starts (instrument-function-entry-inlined)",
        ),
        (
            "instrument-function-exit-inlined",
            &[],
            "a function that says when it ends (instrument-function-exit-inlined)",
        ),
        ("function-instrument", &["xray-never"], "a function with the entries of XRay (function-instrument)"),
    ];
    const FEATURES: [&str; 4] = ["+retpoline", "+lvi-", "+harden-sls-", "+seses"];
    // What a function starts with for a tracer (see [`ryvex_ir::Entry`]), on
    // the targets whose backends write it.
    let written = |name: &str| match name {
        "patchable-function-entry" | "patchable-function-prefix" => {
            matches!(target.arch, Arch::X86_64 | Arch::Aarch64) && target.os.elf()
        }
        "fentry-call" => target.arch == Arch::X86_64 && target.os.elf(),
        _ => false,
    };
    let word = WORDS.iter().find(|(word, _)| f.has_attr(m, word)).map(|w| w.1);
    let asked = |name: &str, none: &[&str]| f.string_attr(m, name).is_some_and(|v| !none.contains(&v));
    let name = || names.iter().find(|(name, none, _)| asked(name, none) && !written(name)).map(|n| n.2);
    let feature = || {
        let features = f.string_attr(m, "target-features")?;
        let asked = features.split(',').any(|x| FEATURES.iter().any(|start| x.starts_with(start)));
        asked.then_some("a function hardened against the speculation of the processor (its target-features)")
    };
    word.or_else(name).or_else(feature)
}

/// Whether a part in assembly may be joined to the objects of a target.
fn assembles(target: Target) -> bool {
    target.os.elf() && ryvex_asm::Machine::of(target.arch).is_some()
}

/// Takes the functions that are assembly alone out of the module, and gives
/// their text.
fn take_naked(m: &llvm::Module, out: &mut ryvex_ir::Module, target: Target) -> Result<String, Error> {
    use ryvex_asm::naked::End;
    let mut text = String::new();
    for f in m.functions.iter().filter(|f| !f.is_declaration() && f.has_attr(m, "naked")) {
        let assembly = |i: &llvm::Inst| match &i.kind {
            InstKind::Call { callee: Operand::Asm(_), .. } => true,
            InstKind::Call { callee: Operand::Const(Const::Global(name)), .. } => name.starts_with("llvm.dbg."),
            _ => false,
        };
        let [block] = &f.blocks[..] else {
            return Err(Error::new(
                f.line,
                format!("@{}: a naked function of several blocks is not supported", f.name),
            ));
        };
        let name = symbol(&f.name);
        let g = out.functions.iter_mut().find(|g| g.name == name).expect("translated");
        // A hint that the importer leaves out would be missing in the text.
        let written = |i: &&llvm::Inst| matches!(&i.kind, InstKind::Call { callee: Operand::Asm(a), .. } if !a.text.trim().is_empty());
        let kept = |v: &&Value| matches!(g.inst(**v), Inst::Asm(a) if !a.template.trim().is_empty());
        let all =
            block.insts.iter().filter(written).count() == g.blocks.iter().flat_map(|b| &b.insts).filter(kept).count();
        // What clang puts at the end of one of C++, at -O0.
        let is_trap = |i: &llvm::Inst| {
            let InstKind::Call { callee: Operand::Const(Const::Global(name)), .. } = &i.kind else { return false };
            name == "llvm.trap"
        };
        let trap = block.insts.last().is_some_and(is_trap);
        let body = &block.insts[..block.insts.len() - usize::from(trap)];
        let end = match block.term {
            llvm::Term::Ret(None) if !trap => Some(End::Return),
            llvm::Term::Unreachable if trap => Some(End::Trap),
            llvm::Term::Unreachable => Some(End::Nothing),
            _ => None,
        };
        let Some(end) = end.filter(|_| body.iter().all(assembly) && all) else {
            return Err(Error::new(f.line, format!("@{}: a naked function that is not assembly alone", f.name)));
        };
        // One that a shared library may replace is global all the same.
        if f.linkage == llvm::Linkage::External {
            g.linkage = Linkage::Export;
        }
        let visibility = visibility_of(f);
        let machine = ryvex_asm::Machine::of(target.arch).expect("checked");
        text += &ryvex_asm::naked::take(machine, out, &name, visibility, end)
            .map_err(|e| Error::new(f.line, format!("@{}: {e}", f.name)))?;
    }
    Ok(text)
}

/// Makes the functions that the processor calls: gives the text of their
/// entries.
fn enter_interrupts(m: &llvm::Module, out: &mut ryvex_ir::Module, target: Target) -> Result<String, Error> {
    use ryvex_asm::interrupt::Kind;
    let mut text = String::new();
    for f in m.functions.iter().filter(|f| !f.is_declaration()) {
        let fault = |what: &str| Error::new(f.line, format!("@{}: {what}", f.name));
        let kind = match f.string_attr(m, "interrupt") {
            _ if interrupted(f) => Kind::X86 { code: f.params.len() == 2 },
            None => continue,
            Some("machine") => Kind::Machine,
            Some("supervisor") => Kind::Supervisor,
            Some(other) => return Err(fault(&format!("a function `\"interrupt\"=\"{other}\"` is not supported"))),
        };
        if !assembles(target) {
            return Err(fault("a function that the processor calls is not supported on this target"));
        }
        let name = symbol(&f.name);
        // One that nothing names, removed since.
        let Some(g) = out.functions.iter_mut().find(|g| g.name == name) else { continue };
        if f.linkage == llvm::Linkage::External {
            g.linkage = Linkage::Export;
        }
        let machine = ryvex_asm::Machine::of(target.arch).expect("checked");
        let visibility = visibility_of(f);
        text += &ryvex_asm::interrupt::enter(machine, out, &name, visibility, kind).map_err(|e| fault(&e))?;
    }
    Ok(text)
}

/// What an object says of the symbol of a function.
fn visibility_of(f: &llvm::Function) -> Option<&'static str> {
    match (f.hidden, f.protected) {
        (true, _) => Some("hidden"),
        (_, true) => Some("protected"),
        _ => None,
    }
}

/// The definitions `weak_odr` (an explicit instantiation of a template, a
/// variable `selectany`), of which every module has the same one, in objects
/// for Windows: COMDAT sections, as those that are `linkonce_odr`, but kept
/// when nothing names them. Of two definitions that are weak and no COMDAT
/// section, linkers for Windows take none: the symbol is a duplicate.
fn keep_one_instance(m: &llvm::Module, out: &mut ryvex_ir::Module, used: &mut BTreeMap<String, bool>) {
    let functions = m.functions.iter().filter(|f| !f.is_declaration() && f.linkage == llvm::Linkage::WeakOdr);
    let globals = m.globals.iter().filter(|g| g.linkage == llvm::Linkage::WeakOdr);
    let names: HashSet<String> =
        functions.map(|f| consts::symbol(&f.name)).chain(globals.map(|g| consts::symbol(&g.name))).collect();
    let linkages = out.functions.iter_mut().map(|f| (&f.name, &mut f.linkage));
    for (name, linkage) in linkages.chain(out.data.iter_mut().map(|d| (&d.name, &mut d.linkage))) {
        if names.contains(name) {
            *linkage = Linkage::Once;
            used.entry(name.clone()).or_default();
        }
    }
}

/// The comdats of objects for Windows that another name leads than that of
/// the data in it: the table of the virtual functions of a class with RTTI
/// (`??_7A@@6B@`) is an alias, past the address of its RTTI, of private data
/// in a comdat of its name, of which the linker takes the largest. The alias
/// becomes the one definition every module has, and the writer of the
/// objects gives the data its section. Other choices than `any` are refused
/// for the rest.
fn lead_by_names(m: &llvm::Module, out: &mut ryvex_ir::Module) -> Result<(), Error> {
    let mut of_data = HashSet::new();
    for g in m.globals.iter().filter(|g| g.init.is_some()) {
        let Some(comdat) = &g.comdat else { continue };
        of_data.insert(comdat);
        let private = matches!(g.linkage, llvm::Linkage::Private | llvm::Linkage::Internal);
        let (target, leader) = (symbol(&g.name), symbol(comdat));
        let alias = out.aliases.iter_mut().find(|a| private && a.name == leader && a.target == target);
        let selection = m.comdats.get(comdat).map_or("any", String::as_str);
        match (alias, selection) {
            (Some(alias), "any" | "largest") => alias.linkage = Linkage::Once,
            (None, "any" | "nodeduplicate") => {}
            _ => {
                return Err(Error::new(g.line, format!("@{}: `comdat {selection}` is not supported there", g.name)));
            }
        }
    }
    // Those of functions.
    let mut others = m.comdats.iter().filter(|(name, _)| !of_data.contains(name));
    match others.find(|(_, selection)| !matches!(selection.as_str(), "any" | "nodeduplicate")) {
        Some((name, selection)) => {
            Err(Error::new(0, format!("${name}: `comdat {selection}` is not supported for code")))
        }
        None => Ok(()),
    }
}

/// Removes the functions `available_externally` whose address the module
/// takes: the address is that of the function of the module that defines it,
/// which the program may compare with the one another module takes. The
/// others are only called, and the copy of the module is as good.
fn leave_definitions_of_others(m: &llvm::Module, out: &mut Module) {
    let functions = m.functions.iter().filter(|f| !f.is_declaration());
    let copies: HashSet<String> =
        functions.filter(|f| f.linkage == llvm::Linkage::AvailableExternally).map(|f| symbol(&f.name)).collect();
    if copies.is_empty() {
        return;
    }
    let of_code = out.functions.iter().flat_map(|f| &f.insts).filter_map(|d| match &d.inst {
        Inst::Addr(s) => Some(s),
        _ => None,
    });
    let of_data = out.data.iter().flat_map(|d| &d.relocs).map(|r| &r.symbol);
    let taken: HashSet<String> = of_code.chain(of_data).filter(|s| copies.contains(*s)).cloned().collect();
    let of_one = |f: &Function| f.funclet.as_ref().is_some_and(|c| taken.contains(&c.parent));
    out.functions.retain(|f| !taken.contains(&f.name) && !of_one(f));
}

/// The definitions of a module of `-fsemantic-interposition` that another
/// module of the running program may take the place of: those of a shared
/// library that nothing says to be its own (`dso_local`, `hidden`,
/// `protected`). Nothing is concluded from them, as from the weak ones;
/// without that option LLVM optimizes as if none were replaced.
fn interposable(m: &llvm::Module) -> HashSet<String> {
    if m.flag("SemanticInterposition").is_none_or(|v| v == "0") {
        return HashSet::new();
    }
    let external = |l: llvm::Linkage| l == llvm::Linkage::External;
    let functions = m.functions.iter().filter(|f| !f.is_declaration() && external(f.linkage));
    let functions = functions.filter(|f| !(f.dso_local || f.hidden || f.protected)).map(|f| &f.name);
    let globals = m.globals.iter().filter(|g| g.init.is_some() && external(g.linkage));
    let globals = globals.filter(|g| !(g.dso_local || g.hidden || g.protected)).map(|g| &g.name);
    let aliases = m.aliases.iter().filter(|a| external(a.linkage));
    let aliases = aliases.filter(|a| !(a.dso_local || a.hidden || a.protected)).map(|a| &a.name);
    functions.chain(globals).chain(aliases).map(|n| symbol(n)).collect()
}

/// The aliases of a module: those of the module of RYVEX, and those that
/// name their aliasee wherever they are read, whatever the linker chooses
/// (the others are read by their own name). One that the programs which use
/// a shared library see is not among them: such a program may have an
/// address of its own for each name, a copy of a variable or an entry of
/// its PLT. Nor is one that leads the comdat of its aliasee
/// ([`lead_by_names`]): the linker may leave out this section for that of
/// another object, and the code finds the one it keeps by that name only.
fn other_names(m: &llvm::Module, lay: &Layout, elf: bool) -> Result<(Vec<ryvex_ir::Alias>, Aliases), Error> {
    if m.aliases.is_empty() {
        return Ok(Default::default());
    }
    let all: Aliases = m.aliases.iter().map(|a| (a.name.clone(), a.aliasee.clone())).collect();
    let functions = m.functions.iter().filter(|f| !f.is_declaration()).map(|f| (symbol(&f.name), f.linkage));
    let globals = m.globals.iter().filter(|g| g.init.is_some()).map(|g| (symbol(&g.name), g.linkage));
    let defined: HashMap<String, llvm::Linkage> = functions.chain(globals).collect();
    let (mut names, mut plain) = (vec![], Aliases::new());
    let replaced = interposable(m);
    let leaders: HashSet<&String> =
        m.globals.iter().filter(|g| g.init.is_some()).filter_map(|g| g.comdat.as_ref()).collect();
    for a in &m.aliases {
        let target = consts::eval(lay, &all, &a.aliasee.0, &a.aliasee.1).map_err(|e| Error::new(a.line, e.message))?;
        let target = match target {
            Some(CVal::Addr(s, offset)) => defined.get(&s).map(|&l| (s, offset, consts::linkage(l))),
            _ => None,
        };
        let Some((target, offset, of)) = target.filter(|t| t.1 >= 0) else {
            return Err(Error::new(a.line, format!("@{}: an alias of what the module does not define", a.name)));
        };
        let linkage = consts::linkage(a.linkage);
        let replaced = |s: &str| replaced.contains(s);
        let own =
            if elf { linkage.is_local() || a.dso_local || a.hidden || a.protected } else { !leaders.contains(&a.name) };
        if own
            && linkage.is_final()
            && !linkage.is_weak()
            && !of.is_weak()
            && !replaced(&symbol(&a.name))
            && !replaced(&target)
        {
            plain.insert(a.name.clone(), a.aliasee.clone());
        }
        names.push(ryvex_ir::Alias { name: symbol(&a.name), linkage, target, offset: offset as u64 });
    }
    // An alias of an alias that is read by its name is so too.
    let all_plain = |c: &(Ty, Const)| match &c.1 {
        Const::Global(n) => !all.contains_key(n) || plain.contains_key(n),
        _ => true,
    };
    let plain = plain.iter().filter(|(_, c)| all_plain(c)).map(|(n, c)| (n.clone(), c.clone())).collect();
    Ok((names, plain))
}

/// The address of a constructor or a destructor, in the section the C
/// library or the loader reads it from.
fn structor_address(name: String, section: &str, function: String, writable: bool) -> ryvex_ir::Data {
    ryvex_ir::Data {
        name,
        linkage: Linkage::Local,
        writable,
        align: 8,
        bytes: vec![0; 8],
        zeros: 0,
        section: Some(section.into()),
        relocs: vec![ryvex_ir::Reloc { offset: 0, symbol: function, addend: 0, form: ryvex_ir::RelocForm::Abs64 }],
    }
}

/// The static constructors and destructors of a module for macOS, as LLVM
/// writes them: the addresses of the constructors in
/// `__DATA,__mod_init_func`, sorted by priority (stably); for the
/// destructors of each priority, a function that calls them in the other
/// order, and a constructor of that priority, after the others, that gives
/// it to `__cxa_atexit`.
fn macho_structors(out: &mut Module, structors: Vec<(bool, i128, String)>) {
    let mut ctors: Vec<(i128, String)> = structors.iter().filter(|s| !s.0).map(|s| (s.1, s.2.clone())).collect();
    let mut priorities: Vec<i128> = structors.iter().filter(|s| s.0).map(|s| s.1).collect();
    priorities.sort_unstable();
    priorities.dedup();
    for priority in priorities {
        let call = format!("__ryvex_call_dtors.{priority}");
        let mut f = Function::new(call.clone(), vec![Type::Ptr], None);
        f.linkage = Linkage::Local;
        let mut b = ryvex_ir::Builder::new(&mut f);
        for (_, _, d) in structors.iter().rev().filter(|s| s.0 && s.1 == priority) {
            b.call(d.clone(), vec![], None);
        }
        b.ret(None);
        out.functions.push(f);
        let register = format!("__ryvex_register_call_dtors.{priority}");
        let mut f = Function::new(register.clone(), vec![], None);
        f.linkage = Linkage::Local;
        let mut b = ryvex_ir::Builder::new(&mut f);
        let (function, zero, image) = (b.addr(call), b.iconst(Type::I64, 0), b.addr("__dso_handle"));
        let null = b.cast(CastOp::Bitcast, zero, Type::Ptr);
        b.call("__cxa_atexit", vec![function, null, image], Some(Type::I32));
        b.ret(None);
        out.functions.push(f);
        ctors.push((priority, register));
    }
    ctors.sort_by_key(|c| c.0);
    for (i, (_, f)) in ctors.into_iter().enumerate() {
        out.data.push(structor_address(format!("__ryvex_structor.{i}"), ryvex_codegen::macho::MOD_INIT_FUNC, f, true));
    }
}

/// Calls from `main` the static constructors and destructors of a module
/// for Linux, for what runs it without a C library (the interpreter, the
/// JIT, the executables RYVEX links itself): the addresses of the sections
/// of [`ryvex_codegen::elf::structor_section`] are taken out, `main` is
/// renamed [`MAIN_AFTER_CTORS`], and a new `main` calls the constructors by
/// priority, then it, then the destructors as the C library does (by
/// priority, the highest first, in the other order of the module), and
/// returns its result. A module without them, or without `main`, stays as
/// it is.
pub fn structors_in_main(m: &mut Module) -> Result<(), Error> {
    let of = |d: &ryvex_ir::Data| d.section.as_deref().and_then(ryvex_codegen::elf::structors_of_section);
    // That of C with arguments has a name of its own on WebAssembly.
    let Some(name) = ["main", "__main_argc_argv"].into_iter().find(|n| m.function(n).is_some()) else {
        return Ok(());
    };
    if !m.data.iter().any(|d| of(d).is_some()) {
        return Ok(());
    }
    let mut ctors: Vec<(u16, String)> = vec![];
    let mut dtors: Vec<(u16, String)> = vec![];
    for d in &m.data {
        let Some((fini, priority)) = of(d) else { continue };
        let [r] = &d.relocs[..] else {
            return Err(Error::new(0, format!("{}: one address of a function is expected", d.name)));
        };
        if fini { &mut dtors } else { &mut ctors }.push((priority, r.symbol.clone()));
    }
    m.data.retain(|d| of(d).is_none());
    ctors.sort_by_key(|c| c.0);
    dtors.sort_by_key(|c| c.0);
    let main = m.functions.iter_mut().find(|f| f.name == name).expect("main");
    main.name = MAIN_AFTER_CTORS.into();
    main.linkage = Linkage::Local;
    let (params, ret, extra) = (main.params.clone(), main.ret, main.extra_rets.clone());
    if !extra.is_empty() {
        return Err(Error::new(0, "main returns several values"));
    }
    let mut f = Function::new(name, params, ret);
    let mut b = ryvex_ir::Builder::new(&mut f);
    let args = b.params();
    for (_, c) in ctors {
        b.call(c, vec![], None);
    }
    let r = b.call(MAIN_AFTER_CTORS, args, ret);
    for (_, d) in dtors.into_iter().rev() {
        b.call(d, vec![], None);
    }
    b.ret(ret.map(|_| r));
    m.functions.push(f);
    Ok(())
}

/// Where a variadic function keeps its register arguments, and finds those
/// of the stack, for `va_start`.
struct VaArea {
    /// Integer and float registers taken by the fixed parameters.
    gp_used: usize,
    fp_used: usize,
    /// x86-64: the register save area; AArch64: the general registers;
    /// s390x: the register save area; where `va_list` is a pointer, the
    /// first variable argument, those of the registers right below those
    /// of the stack.
    regs: Value,
    /// AArch64: the vector registers.
    vregs: Option<Value>,
    /// x86-64, AArch64 and s390x: the variable arguments on the stack.
    stack: Option<Value>,
}

/// A phi whose incoming values are filled in after the last block: its
/// leaves, its type and its incoming pairs.
type PendingPhi<'m> = (Vec<Value>, Ty, &'m [(Operand, String)]);

/// A phi of a vector (see [`crate::vectors`]), or of a piece of one, filled
/// in the same way: the phi of the IR, how the vector is held, the first
/// element of the piece, the type of LLVM, the incoming pairs.
type PendingVectorPhi<'m> = (Value, Shape, usize, Ty, &'m [(Operand, String)]);

pub(crate) struct Fx<'a, 'm> {
    pub cx: &'a ModCx<'m>,
    pub lf: &'m llvm::Function,
    pub f: Function,
    pub cur: Block,
    /// The block of the parameters and slots.
    pub entry: Block,
    pub vals: HashMap<String, Vec<Value>>,
    blocks: HashMap<String, Block>,
    ends: HashMap<String, Block>,
    phis: Vec<PendingPhi<'m>>,
    vphis: Vec<PendingVectorPhi<'m>>,
    /// Pointers known as another pointer plus a constant.
    offs: HashMap<Value, (Value, i64)>,
    sret: Option<Value>,
    /// The integer it returns is extended, says the module.
    extends: bool,
    /// The last call that was given that address for its result, which it
    /// gives back.
    given_back: Option<Value>,
    /// Where the function writes its result, when it goes through memory
    /// ([`Sig::demoted`]).
    demoted: Option<Value>,
    /// The form the convention gives the result of the function.
    ret_form: Option<RetForm>,
    va: Option<VaArea>,
    /// In a function of the Swift convention, the error it gives back: the
    /// slot its `swifterror` parameter stands for (`Ok`), or the value it
    /// received when it has no such parameter (`Err`).
    swift_error: Option<std::result::Result<Value, Value>>,
    /// The memory of the `alloca`s of a size known only when the program
    /// runs, if the function has any.
    pub dynamic: Option<Late>,
    /// The bytes right below the arguments on the stack that hold those of
    /// the registers, in a function with variable arguments whose `va_list`
    /// is a pointer.
    pub below: u32,
    /// The block being translated may run again: an `alloca` there is not
    /// one slot of the frame.
    repeated: bool,
    /// The landing block of the `invoke` being translated: its call ends
    /// its block.
    pub unwind: Option<Block>,
    /// Where the last inline assembly that may jump went
    /// ([`ryvex_asm::template::goto_end`]).
    pub asm_went: Option<Value>,
    /// The slot that the lanes left out of a load or a store under a mask
    /// read and write, once one needs it: see [`crate::masked`].
    pub scratch: Option<Value>,
    /// The alignment the instruction being translated says of the address
    /// of its loads or its stores (`load i32, ptr %p, align 1`), 0 for
    /// none: [`Fx::load`] and [`Fx::store`] say it of those below it.
    pub access_align: u64,
    /// The instruction being translated is `volatile`: [`Fx::load`] and
    /// [`Fx::store`] make volatile accesses.
    pub volatile: bool,
    /// The values of the `fmul`, `fadd` and `fsub` marked `contract`
    /// ([`crate::contract`]).
    pub contract: Vec<Value>,
    /// The flags `nsw` and `nuw` of the `add`, `sub`, `mul` or `shl` being
    /// translated: [`Fx::bin1`] gives them to the operation of the IR when
    /// its type is that of LLVM (not an `i1` or an `i24` in a wider type).
    pub wrap: Wrap,
    /// The operands of the `freeze`s: see [`crate::freeze`].
    pub frozen: Vec<Value>,
    /// x86-64: the function is for processors with `cmpxchg16b` (`+cx16`
    /// among its `"target-features"`).
    pub cx16: bool,
    /// The vectors of `i1` held whole ([`crate::mask`]).
    pub masks: crate::mask::Masks,
    /// Their phis, as [`Fx::vphis`].
    mphis: Vec<PendingVectorPhi<'m>>,
    /// The vectors held in several of the IR, or in a part of one.
    pub pieces: crate::pieces::Pieces<'m>,
    /// The marks for a debugger, for a function with debugging information.
    pub debug: Option<crate::debug::Marks>,
}

/// The translation of a function, and the operands of its `freeze`s, for
/// [`crate::freeze::drop_promises`].
pub fn function(cx: &ModCx, lf: &llvm::Function) -> Result<(Function, Vec<Value>), Error> {
    let mut fx = Fx {
        cx,
        lf,
        f: Function::new(symbol(&lf.name), vec![], None),
        cur: Block(0),
        entry: Block(0),
        vals: HashMap::new(),
        blocks: HashMap::new(),
        ends: HashMap::new(),
        phis: vec![],
        vphis: vec![],
        offs: HashMap::new(),
        sret: None,
        extends: lf.ret_attrs.signext || lf.ret_attrs.zeroext,
        given_back: None,
        demoted: None,
        ret_form: None,
        va: None,
        swift_error: None,
        dynamic: None,
        below: 0,
        repeated: false,
        unwind: None,
        asm_went: None,
        scratch: None,
        access_align: 0,
        volatile: false,
        contract: vec![],
        wrap: Wrap::NONE,
        frozen: vec![],
        cx16: crate::has_cx16(cx.m, lf),
        masks: Default::default(),
        mphis: vec![],
        pieces: Default::default(),
        debug: None,
    };
    if let Some(info) = &cx.debug {
        fx.debug = crate::debug::Marks::new(&mut info.borrow_mut(), lf, &symbol(&lf.name));
    }
    // What the inliner is told: `noinline` but at -O0 (where clang marks
    // every function `noinline optnone`, and RYVEX optimizes them all the
    // same), `alwaysinline`, `inlinehint`.
    if lf.funclet.is_some() {
        fx.f.inline = ryvex_ir::Inline::Never;
    } else if lf.has_attr(cx.m, "alwaysinline") {
        fx.f.inline = ryvex_ir::Inline::Always;
    } else if lf.has_attr(cx.m, "noinline") && !lf.has_attr(cx.m, "optnone") {
        fx.f.inline = ryvex_ir::Inline::Never;
    } else if lf.has_attr(cx.m, "inlinehint") {
        fx.f.inline = ryvex_ir::Inline::Hint;
    }
    if lf.string_attr(cx.m, "disable-tail-calls") == Some("true") {
        fx.f.siblings = ryvex_ir::Siblings::Never;
    }
    let mut line = lf.line;
    fx.body(&mut line).map_err(|e| {
        let at = if e.line > 0 { e.line } else { line };
        Error::new(at, format!("in @{}: {}", lf.name, e.message))
    })?;
    // Not even at -O0 one that asks for the address of its own frame.
    if fx.f.inline == ryvex_ir::Inline::Auto && fx.f.stack_args().is_some() && lf.has_attr(cx.m, "noinline") {
        fx.f.inline = ryvex_ir::Inline::Never;
    }
    fx.settle_masks();
    let mut marked = std::mem::take(&mut fx.contract);
    // A product read through a `freeze` is not fused, as LLVM leaves it.
    if !fx.frozen.is_empty() {
        let frozen: HashSet<Value> = fx.frozen.iter().copied().collect();
        marked.retain(|v| !frozen.contains(v));
    }
    crate::contract::contract(&mut fx.f, &marked);
    if let Some(marks) = fx.debug {
        fx.f.inlined = marks.inlined;
        crate::debug::settle(&mut fx.f);
    }
    Ok((fx.f, fx.frozen))
}

/// The blocks one may go to.
pub(crate) fn successors(b: &llvm::BasicBlock) -> Vec<&str> {
    match &b.term {
        llvm::Term::Br(t) => vec![t.as_str()],
        llvm::Term::CondBr(_, t, e) => vec![t.as_str(), e.as_str()],
        llvm::Term::Switch { default, cases, .. } => {
            let mut v = vec![default.as_str()];
            v.extend(cases.iter().map(|c| c.1.as_str()));
            v
        }
        llvm::Term::Invoke(next, landing) => vec![next.as_str(), landing.as_str()],
        llvm::Term::CallBr(next, labels) => {
            let mut v = vec![next.as_str()];
            v.extend(labels.iter().map(|l| l.as_str()));
            v
        }
        _ => vec![],
    }
}

pub(crate) fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// The scalar kind of a type that is not an aggregate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sc {
    Int(u32),
    /// A float of 16 bits, by its bits (see [`crate::half`]).
    Half,
    F32,
    F64,
    Ptr,
}

impl Sc {
    pub fn ty(self) -> Type {
        match self {
            Sc::Int(b) => container(b),
            Sc::Half => Type::I16,
            Sc::F32 => Type::F32,
            Sc::F64 => Type::F64,
            Sc::Ptr => Type::Ptr,
        }
    }
}

pub(crate) fn native(bits: u32) -> bool {
    matches!(bits, 8 | 16 | 32 | 64)
}

impl ryvex_codegen::int128::Emit for Fx<'_, '_> {
    fn emit(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        self.push(inst, ty)
    }

    fn type_of(&self, v: Value) -> Type {
        self.ty(v)
    }
}

impl<'a, 'm> Fx<'a, 'm> {
    pub fn lay(&self) -> &Layout<'m> {
        &self.cx.lay
    }

    /// The type of a size of the C library (`size_t`): `i32` on the
    /// targets of 32 bits.
    pub fn size_type(&self) -> Type {
        if self.lay().ptr_bytes == 4 { Type::I32 } else { Type::I64 }
    }

    // --- Emitting ------------------------------------------------------------------

    pub fn push(&mut self, inst: Inst, ty: Option<Type>) -> Value {
        let v = self.f.add_inst(inst, ty);
        self.f.blocks[self.cur.index()].insts.push(v);
        v
    }

    pub fn ty(&self, v: Value) -> Type {
        self.f.value_type(v)
    }

    pub fn iconst(&mut self, ty: Type, x: u64) -> Value {
        self.push(Inst::Iconst(x & ty.mask()), Some(ty))
    }

    pub fn fconst(&mut self, ty: Type, x: f64) -> Value {
        if ty == Type::F32 && x.is_nan() {
            // The bits of a signaling NaN, which no `fconst` keeps.
            let bits = self.iconst(Type::I32, consts::float_bits(x).into());
            return self.cast(CastOp::Bitcast, bits, Type::F32);
        }
        let x = if ty == Type::F32 { x as f32 as f64 } else { x };
        self.push(Inst::Fconst(x), Some(ty))
    }

    /// The address of a symbol. In a Swift program, that of a symbol of
    /// another module is read from an object of this one (see `ModCx::swift`).
    /// That of a thread-local variable is the one of the running thread: clang
    /// names the guards of such variables (`__tls_guard`) without
    /// `llvm.threadlocal.address`.
    pub fn addr(&mut self, s: String) -> Value {
        if self.cx.thread_locals.contains(&s) {
            return self.thread_local(&s);
        }
        if self.cx.swift && self.cx.external.contains(&s) {
            let slot = self.push(Inst::Addr(import_slot(&s)), Some(Type::Ptr));
            self.cx.imports.borrow_mut().insert(s);
            return self.push(Inst::Load(slot, 0), Some(Type::Ptr));
        }
        if self.cx.dllimport.contains(&s) {
            let slot = self.push(Inst::Addr(format!("__imp_{s}")), Some(Type::Ptr));
            return self.push(Inst::Load(slot, 0), Some(Type::Ptr));
        }
        self.push(Inst::Addr(s), Some(Type::Ptr))
    }

    /// The address of a thread-local variable in the running thread: from the
    /// function the backend adds for those of the system, or from the library
    /// of the compiler for the emulated ones.
    pub fn thread_local(&mut self, symbol: &str) -> Value {
        if self.cx.native_tls {
            let f = ryvex_codegen::tls::address_function(symbol);
            return self.push(Inst::Call(f, vec![], false), Some(Type::Ptr));
        }
        let control = self.addr(ryvex_codegen::android::emutls_control(symbol));
        let get = ryvex_codegen::android::EMUTLS_GET_ADDRESS.into();
        self.push(Inst::Call(get, vec![control], false), Some(Type::Ptr))
    }

    /// The zero of a type.
    pub fn zero(&mut self, ty: Type) -> Value {
        if ty.is_float() { self.fconst(ty, 0.0) } else { self.iconst(ty, 0) }
    }

    pub fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::Bin(op, a, b, Wrap::NONE), Some(t))
    }

    /// `a op k` for a constant `k`.
    pub fn bin_k(&mut self, op: BinOp, a: Value, k: u64) -> Value {
        let t = self.ty(a);
        let k = self.iconst(t, k);
        self.bin(op, a, k)
    }

    pub fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Value {
        self.push(Inst::Icmp(c, a, b), Some(Type::I8))
    }

    pub fn fcmp(&mut self, c: FCond, a: Value, b: Value) -> Value {
        self.push(Inst::Fcmp(c, a, b), Some(Type::I8))
    }

    pub fn cast(&mut self, op: CastOp, a: Value, to: Type) -> Value {
        // The bits of a `half` are an integer already.
        if op == CastOp::Bitcast && to == Type::I16 && self.ty(a) == to {
            return a;
        }
        self.push(Inst::Cast(op, a), Some(to))
    }

    pub fn select(&mut self, c: Value, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::Select(c, a, b), Some(t))
    }

    pub fn not1(&mut self, a: Value) -> Value {
        self.bin_k(BinOp::Xor, a, 1)
    }

    /// An integer of one RYVEX type as another: zero-extended or truncated.
    pub fn resize(&mut self, v: Value, to: Type) -> Value {
        let from = self.ty(v);
        if from == to {
            v
        } else if from == Type::Ptr || to == Type::Ptr {
            let v =
                if from == Type::Ptr { self.cast(CastOp::Bitcast, v, Type::I64) } else { self.resize(v, Type::I64) };
            if to == Type::Ptr { self.cast(CastOp::Bitcast, v, Type::Ptr) } else { self.resize(v, to) }
        } else if to.bits() > from.bits() {
            self.cast(CastOp::Zext, v, to)
        } else {
            self.cast(CastOp::Trunc, v, to)
        }
    }

    /// Sign-extends an integer to a wider RYVEX type.
    pub fn sresize(&mut self, v: Value, to: Type) -> Value {
        let from = self.ty(v);
        if to.bits() > from.bits() { self.cast(CastOp::Sext, v, to) } else { self.resize(v, to) }
    }

    /// Clears the bits of an integer of `bits` bits above its width.
    pub fn canon(&mut self, v: Value, bits: u32) -> Value {
        if native(bits) || bits >= 64 { v } else { self.bin_k(BinOp::And, v, (1u64 << bits) - 1) }
    }

    /// The integer of `bits` bits in `v`, sign-extended to its whole RYVEX type.
    pub fn sext_in(&mut self, v: Value, bits: u32) -> Value {
        let t = self.ty(v);
        if bits >= t.bits() {
            return v;
        }
        let s = (t.bits() - bits) as u64;
        let x = self.bin_k(BinOp::Shl, v, s);
        self.bin_k(BinOp::AShr, x, s)
    }

    /// `p + k`, remembering it as such.
    pub fn ptr_add_k(&mut self, p: Value, k: i64) -> Value {
        self.ptr_add_k_wrap(p, k, Wrap::NONE)
    }

    fn ptr_add_k_wrap(&mut self, p: Value, k: i64, wrap: Wrap) -> Value {
        if k == 0 {
            return p;
        }
        let (base, off) = self.ptr_parts(p);
        let kv = self.iconst(Type::Ptr, k as u64);
        let r = self.push(Inst::Bin(BinOp::Add, p, kv, wrap), Some(Type::Ptr));
        self.offs.insert(r, (base, off.wrapping_add(k)));
        r
    }

    /// `p + x` for an integer `x` of any type (sign-extended).
    pub fn ptr_add(&mut self, p: Value, x: Value) -> Value {
        self.ptr_add_wrap(p, x, Wrap::NONE)
    }

    fn ptr_add_wrap(&mut self, p: Value, x: Value, wrap: Wrap) -> Value {
        let x = self.sresize(x, Type::I64);
        let x = self.cast(CastOp::Bitcast, x, Type::Ptr);
        // `(q + k) + x` as `(q + x) + k`: `k` goes into the address of a load
        // or a store, and what differs in `k` alone is added once. Where an
        // address and its offset are added as the pointers are.
        let (base, off) = self.ptr_parts(p);
        if off != 0 && self.has_masks() {
            let q = self.bin(BinOp::Add, base, x);
            return self.ptr_add_k(q, off);
        }
        self.push(Inst::Bin(BinOp::Add, p, x, wrap), Some(Type::Ptr))
    }

    /// A pointer as a base and a constant offset.
    pub fn ptr_parts(&self, p: Value) -> (Value, i64) {
        self.offs.get(&p).copied().unwrap_or((p, 0))
    }

    /// A slot of the frame, in the entry block, aligned as asked up to a
    /// page: beyond the alignment of the stack, the backends round its
    /// address in the frame.
    pub fn slot(&mut self, size: u64, align: u64) -> Result<Value, Error> {
        let size = u32::try_from(size.max(1)).map_err(|_| Error::new(0, "a stack object of more than 4 GiB"))?;
        if align > 4096 {
            return err(format!("a stack object aligned to {align} bytes is not supported: at most 4096"));
        }
        let v = self.f.add_inst(Inst::Slot { size, align: align.max(1) as u32 }, Some(Type::Ptr));
        self.f.blocks[self.entry.index()].insts.push(v);
        Ok(v)
    }

    pub fn load(&mut self, ty: Type, p: Value, off: i64) -> Value {
        if self.volatile {
            let (at, align) = (self.ptr_add_k(p, off), self.below(ty, off));
            return self.volatile_load(ty, at, align);
        }
        let (base, o) = self.ptr_parts(p);
        let total = o.wrapping_add(off);
        let v = match i32::try_from(total) {
            Ok(k) => self.push(Inst::Load(base, k), Some(ty)),
            Err(_) => {
                let q = self.ptr_add_k(p, off);
                self.push(Inst::Load(q, 0), Some(ty))
            }
        };
        self.misaligned(v, ty, off);
        v
    }

    pub fn store(&mut self, v: Value, p: Value, off: i64) {
        if self.volatile {
            let (at, align) = (self.ptr_add_k(p, off), self.below(self.ty(v), off));
            return self.volatile_store(v, at, align);
        }
        let (base, o) = self.ptr_parts(p);
        let total = o.wrapping_add(off);
        let s = match i32::try_from(total) {
            Ok(k) => self.push(Inst::Store(v, base, k), None),
            Err(_) => {
                let q = self.ptr_add_k(p, off);
                self.push(Inst::Store(v, q, 0), None)
            }
        };
        let t = self.ty(v);
        self.misaligned(s, t, off);
    }

    /// Says the alignment of the access `v` of type `ty` at `off` bytes
    /// from the address of the instruction being translated, when what it
    /// says of that address ([`Fx::access_align`]) leaves it below the
    /// bytes the access takes (see [`ryvex_ir::Function::align`]).
    pub(crate) fn misaligned(&mut self, v: Value, ty: Type, off: i64) {
        let at = self.below(ty, off);
        if at != 0 {
            self.f.set_align(v, at);
        }
    }

    /// The alignment of [`Fx::misaligned`], 0 when it is that of the access.
    /// An instruction that says none has that of its type, and so has what
    /// the translation keeps on the stack, but a part of the value may be
    /// at any byte of it: the low word of an `i100` in big-endian memory, a
    /// field of a packed structure.
    fn below(&self, ty: Type, off: i64) -> u32 {
        let at = match (self.access_align, off) {
            (0, 0) => return 0,
            (0, off) => 1 << off.trailing_zeros().min(4),
            (align, 0) => align,
            (align, off) => align.min(1 << off.trailing_zeros()),
        };
        let bytes = if ty == Type::Ptr && self.size_type() == Type::I32 { 4 } else { ty.bytes() as u64 };
        if at < bytes { at as u32 } else { 0 }
    }

    /// Reads `n` bytes (1 to 8) as an unsigned integer of the RYVEX type that
    /// holds them.
    pub fn load_bytes(&mut self, p: Value, off: i64, n: u64) -> Value {
        let t = container(n as u32 * 8);
        if matches!(n, 1 | 2 | 4 | 8) {
            return self.load(t, p, off);
        }
        let big = self.lay().order == ByteOrder::Big;
        let mut acc: Option<Value> = None;
        let mut done = 0;
        for chunk in [4u64, 2, 1] {
            if n - done >= chunk {
                let x = self.load(container(chunk as u32 * 8), p, off + done as i64);
                let x = self.resize(x, t);
                // The bytes read first are the low ones, or the high ones.
                let x = if done > 0 && !big { self.bin_k(BinOp::Shl, x, done * 8) } else { x };
                acc = Some(match acc {
                    Some(a) if big => {
                        let a = self.bin_k(BinOp::Shl, a, chunk * 8);
                        self.bin(BinOp::Or, a, x)
                    }
                    Some(a) => self.bin(BinOp::Or, a, x),
                    None => x,
                });
                done += chunk;
            }
        }
        acc.expect("at least one byte")
    }

    /// Reads `n` bytes (1 to 8) as the start of an 8-byte word of memory:
    /// the bytes after them are zeros.
    pub fn load_word(&mut self, p: Value, off: i64, n: u64) -> Value {
        let w = self.load_bytes(p, off, n);
        let w = self.resize(w, Type::I64);
        if n < 8 && self.lay().order == ByteOrder::Big { self.bin_k(BinOp::Shl, w, 8 * (8 - n)) } else { w }
    }

    /// Writes the `n` low bytes (1 to 8) of an integer.
    pub fn store_bytes(&mut self, v: Value, p: Value, off: i64, n: u64) {
        if matches!(n, 1 | 2 | 4 | 8) {
            let t = container(n as u32 * 8);
            let x = self.resize(v, t);
            self.store(x, p, off);
            return;
        }
        let big = self.lay().order == ByteOrder::Big;
        let mut done = 0;
        for chunk in [4u64, 2, 1] {
            if n - done >= chunk {
                let shift = if big { (n - done - chunk) * 8 } else { done * 8 };
                let x = if shift > 0 { self.bin_k(BinOp::LShr, v, shift) } else { v };
                let x = self.resize(x, container(chunk as u32 * 8));
                self.store(x, p, off + done as i64);
                done += chunk;
            }
        }
    }

    // --- Types ---------------------------------------------------------------------

    pub fn scalar(&self, ty: &Ty) -> Result<Sc, Error> {
        Ok(match self.lay().resolve(ty)? {
            Ty::Int(b) if *b <= 64 => Sc::Int(*b),
            Ty::Half => Sc::Half,
            Ty::Float => Sc::F32,
            Ty::Double => Sc::F64,
            Ty::Ptr => Sc::Ptr,
            t => {
                let why = crate::layout::wide_float(t);
                return err(why.unwrap_or_else(|| format!("{} where a scalar is expected", show(t))));
            }
        })
    }

    /// The elements of a vector type, or the type itself once.
    pub fn lanes(&self, ty: &Ty) -> Result<(usize, Ty), Error> {
        Ok(match self.lay().resolve(ty)? {
            Ty::Vector(n, e) => (*n as usize, (**e).clone()),
            t => (1, t.clone()),
        })
    }

    pub fn is_i128(&self, ty: &Ty) -> bool {
        matches!(self.lay().resolve(ty), Ok(Ty::Int(128)))
    }

    pub fn leaves(&self, ty: &Ty) -> Result<Vec<Leaf>, Error> {
        self.lay().leaves(ty)
    }

    // --- Operands ------------------------------------------------------------------

    pub fn operand(&mut self, ty: &Ty, op: &Operand) -> Result<Vec<Value>, Error> {
        match op {
            Operand::Local(n) => match self.vals.get(n) {
                Some(v) => Ok(v.clone()),
                None => err(format!("%{n} is used where it is not defined")),
            },
            Operand::Const(c) => self.constant(ty, c),
            Operand::Metadata => err("a metadata operand outside of an intrinsic"),
            Operand::Asm(..) => err("inline assembly is not supported"),
        }
    }

    pub fn typed(&mut self, t: &Typed) -> Result<Vec<Value>, Error> {
        self.operand(&t.ty, &t.value)
    }

    /// The single value of a scalar operand.
    pub fn scalar_op(&mut self, t: &Typed) -> Result<Value, Error> {
        let v = self.typed(t)?;
        match v.as_slice() {
            [x] => Ok(*x),
            _ => err(format!("{} where a scalar is expected", show(&t.ty))),
        }
    }

    /// The value of a constant integer operand.
    pub fn const_int(&self, t: &Typed) -> Option<i128> {
        match &t.value {
            Operand::Const(c) => match consts::eval(self.lay(), &self.cx.aliases, &t.ty, c) {
                Ok(Some(CVal::Int(x))) => Some(x),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn constant(&mut self, ty: &Ty, c: &Const) -> Result<Vec<Value>, Error> {
        let rty = self.lay().resolve(ty)?.clone();
        match c {
            Const::Int(_) | Const::Float(_) | Const::OtherFloat(_) if rty == Ty::Half => {
                let bits = consts::half_bits(c).ok_or_else(|| Error::new(0, format!("a half written {c:?}")))?;
                Ok(vec![self.iconst(Type::I16, bits.into())])
            }
            Const::Int(x) => {
                if rty == Ty::Int(128) {
                    let lo = self.iconst(Type::I64, *x as u64);
                    let hi = self.iconst(Type::I64, (*x >> 64) as u64);
                    return Ok(vec![lo, hi]);
                }
                let leaves = self.leaves(&rty)?;
                if matches!(rty, Ty::Int(b) if b > 64) || rty == Ty::X86Fp80 {
                    let words: Vec<Value> = leaves
                        .iter()
                        .enumerate()
                        .map(|(i, l)| {
                            // Its sign above the 128 bits known.
                            let word = (*x >> (64 * i).min(127)) as u64;
                            self.iconst(l.ty, consts::zero_ext(word as i128, l.bits) as u64)
                        })
                        .collect();
                    return Ok(words);
                }
                match leaves.as_slice() {
                    [l] if l.ty.is_float() => Ok(vec![self.fconst(l.ty, *x as f64)]),
                    // A pointer written as an integer (`inttoptr (i64 N to ptr)`)
                    // keeps its 64 bits.
                    [l] if l.ty == Type::Ptr => Ok(vec![self.iconst(Type::Ptr, *x as u64)]),
                    [l] => Ok(vec![self.iconst(l.ty, consts::zero_ext(*x, l.bits.max(1)) as u64)]),
                    _ => err(format!("an integer constant of type {}", show(&rty))),
                }
            }
            Const::Words(words) => {
                if !matches!(rty, Ty::Int(_)) {
                    return err(format!("an integer constant of type {}", show(&rty)));
                }
                let cut = |(i, l): (usize, Leaf)| (l.ty, consts::zero_ext(consts::word(words, i).into(), l.bits));
                let leaves: Vec<(Type, i128)> = self.leaves(&rty)?.into_iter().enumerate().map(cut).collect();
                Ok(leaves.into_iter().map(|(t, x)| self.iconst(t, x as u64)).collect())
            }
            Const::Float(x) => match self.scalar(&rty)? {
                Sc::F32 => Ok(vec![self.fconst(Type::F32, *x)]),
                Sc::F64 => Ok(vec![self.fconst(Type::F64, *x)]),
                _ => err(format!("a float constant of type {}", show(&rty))),
            },
            Const::OtherFloat(s) => err(format!("constants of type {} ({s}) are not supported", show(&rty))),
            Const::Null | Const::Zero | Const::Undef | Const::Poison => {
                let leaves = self.leaves(&rty)?;
                Ok(leaves.iter().map(|l| self.zero(l.ty)).collect())
            }
            Const::None => Ok(vec![]),
            Const::Global(name) => {
                if let Some((t, c)) = self.cx.aliases.get(name) {
                    return self.constant(t, c);
                }
                Ok(vec![self.addr(symbol(name))])
            }
            Const::Aggregate(items) => {
                let mut out = vec![];
                for (t, c) in items {
                    out.extend(self.constant(t, c)?);
                }
                Ok(out)
            }
            Const::Bytes(b) => Ok(b.iter().map(|&x| self.iconst(Type::I8, x as u64)).collect()),
            Const::Splat(item) => {
                let (n, _) = self.lanes(&rty)?;
                let one = self.constant(&item.0, &item.1)?;
                Ok((0..n).flat_map(|_| one.iter().copied()).collect())
            }
            Const::BlockAddress(..) => err("the address of a label that is not in the module is not supported"),
            Const::Expr(e) => {
                match consts::eval(self.lay(), &self.cx.aliases, ty, c)? {
                    Some(CVal::Addr(s, off)) => {
                        let a = self.addr(s);
                        let p = self.ptr_add_k(a, off);
                        return Ok(vec![match self.scalar(&rty)? {
                            Sc::Ptr => p,
                            Sc::Int(b) => {
                                let x = self.cast(CastOp::Bitcast, p, Type::I64);
                                let x = self.resize(x, container(b));
                                self.canon(x, b)
                            }
                            _ => return err("the address of a symbol as a float"),
                        }]);
                    }
                    Some(CVal::Int(x)) if !matches!(rty, Ty::Vector(..)) => return self.constant(ty, &Const::Int(x)),
                    _ => {}
                }
                // An expression of values known when the program runs.
                match &**e {
                    ConstExpr::Gep { source, base, indices } => {
                        let base = Typed { ty: base.0.clone(), value: Operand::Const(base.1.clone()) };
                        let idx: Vec<Typed> = indices
                            .iter()
                            .map(|(t, c)| Typed { ty: t.clone(), value: Operand::Const(c.clone()) })
                            .collect();
                        Ok(vec![self.gep(source, &base, &idx)?])
                    }
                    ConstExpr::Cast { op, value, to } => {
                        let v = self.constant(&value.0, &value.1)?;
                        self.convert(op, &value.0, v, to)
                    }
                    ConstExpr::Bin { op, a, b } => {
                        let x = self.constant(&a.0, &a.1)?;
                        let y = self.constant(&b.0, &b.1)?;
                        self.binop(op, &a.0, x, y)
                    }
                    ConstExpr::Icmp { cond, a, b } => {
                        let x = self.constant(&a.0, &a.1)?;
                        let y = self.constant(&b.0, &b.1)?;
                        self.icmp_op(cond, &a.0, x, y)
                    }
                }
            }
        }
    }

    // --- The function ----------------------------------------------------------------

    fn body(&mut self, line: &mut u32) -> Result<(), Error> {
        let lf = self.lf;
        let sig = match &self.cx.sigs[lf.name.as_str()] {
            Ok(s) => s.clone(),
            Err(e) => return Err(e.clone()),
        };
        self.f.params = sig.placed.types.clone();
        self.f.ret = sig.ret;
        self.f.extra_rets = sig.extra.clone();
        self.f.sret = sig.sret;
        self.ret_form = sig.ret_form;
        self.f.conv = sig.conv;
        self.f.linkage = consts::linkage(lf.linkage);
        self.entry = self.f.add_block();
        self.cur = self.entry;
        let params: Vec<Value> =
            sig.placed.types.iter().enumerate().map(|(i, &t)| self.push(Inst::Param(i as u32), Some(t))).collect();
        let mut k = 0;
        // The second half of the doubleword of a pair, for the parameter
        // after it.
        let mut joined = None;
        let mut parts = &sig.parts[..];
        let mut passes = sig.passes.iter();
        if sig.demoted {
            let address = params[sig.placed.order[0]];
            self.demoted = Some(address);
            self.sret = sig.sret_ret.then_some(address);
            parts = &parts[1..];
            passes.next();
            k = 1;
        }
        for (p, of) in lf.params.iter().zip(parts) {
            let mut vals = vec![];
            for (ty, pass) in of.iter().zip(passes.by_ref()) {
                let n = pass.pieces().len();
                let places = &sig.placed.order[k..k + n];
                if let [i] = places[..]
                    && p.attrs.byval.is_none()
                    && !p.attrs.swifterror
                    && sig.placed.types[i] == Type::Ptr
                {
                    self.f.noalias.extend(p.attrs.noalias.then_some(i as u32));
                    self.f.nonnull.extend(p.attrs.nonnull.then_some(i as u32));
                }
                let mine: Vec<Value> = places.iter().map(|&i| params[i]).collect();
                k += n;
                vals.extend(self.received(pass, ty, mine, &mut joined)?);
            }
            if p.attrs.sret.is_some() && sig.sret_ret {
                self.sret = Some(vals[0]);
            }
            // The error lives in a slot, which the parameter names.
            let vals = if sig.swift.is_some() && p.attrs.swifterror {
                let s = self.slot(8, 8)?;
                self.store(vals[0], s, 0);
                self.swift_error = Some(Ok(s));
                vec![s]
            } else {
                vals
            };
            if let Some(name) = &p.name {
                self.vals.insert(name.clone(), vals);
            }
        }
        self.f.noalias.sort_unstable();
        self.f.nonnull.sort_unstable();
        if sig.swift == Some(false) {
            self.swift_error = Some(Err(params[params.len() - 1]));
        }
        let index: HashMap<&str, usize> = lf.blocks.iter().enumerate().map(|(i, b)| (b.name.as_str(), i)).collect();
        // Whether a block may run again: each of its `alloca`s is then a new
        // object at each turn.
        let repeats = |b: &llvm::BasicBlock| {
            let (mut seen, mut stack) = (vec![false; lf.blocks.len()], successors(b));
            while let Some(name) = stack.pop() {
                if name == b.name {
                    return true;
                }
                if let Some(&j) = index.get(name)
                    && !std::mem::replace(&mut seen[j], true)
                {
                    stack.extend(successors(&lf.blocks[j]));
                }
            }
            false
        };
        let is_alloca = |i: &llvm::Inst| matches!(i.kind, InstKind::Alloca { .. });
        let repeated: HashSet<&str> = lf.blocks[1..]
            .iter()
            .filter(|b| b.insts.iter().any(is_alloca) && repeats(b))
            .map(|b| b.name.as_str())
            .collect();
        let sized_late = |i: &llvm::Inst| matches!(&i.kind, InstKind::Alloca { count: Some(c), .. } if !matches!(c.value, Operand::Const(_)));
        if !repeated.is_empty() || lf.blocks.iter().flat_map(|b| &b.insts).any(sized_late) {
            self.dynamic = Some(if self.cx.target.os == Os::Windows || self.cx.arch == Arch::Wasm32 {
                Late::Stack
            } else {
                let list = self.slot(8, 8)?;
                let null = self.zero(Type::Ptr);
                self.store(null, list, 0);
                self.cx.dynamic_allocas.set(true);
                Late::List(list)
            });
        }
        if lf.varargs {
            self.va_area(&sig.placed, &params, sig.settled)?;
        }
        // The blocks, in reverse postorder.
        let mut seen = vec![false; lf.blocks.len()];
        let mut post = vec![];
        let mut stack = vec![(0usize, 0usize)];
        seen[0] = true;
        while let Some((b, i)) = stack.pop() {
            let s = successors(&lf.blocks[b]);
            if let Some(name) = s.get(i) {
                stack.push((b, i + 1));
                let Some(&j) = index.get(name) else {
                    *line = lf.blocks[b].line;
                    return err(format!("no block %{name}"));
                };
                if !seen[j] {
                    seen[j] = true;
                    stack.push((j, 0));
                }
            } else {
                post.push(b);
            }
        }
        post.reverse();
        for &b in &post {
            let nb = self.f.add_block();
            self.blocks.insert(lf.blocks[b].name.clone(), nb);
        }
        let first = self.blocks[&lf.blocks[0].name];
        self.f.blocks[self.entry.index()].term = Term::Jump(first);
        self.f.personality = match &lf.personality {
            Some(Const::Global(n)) => Some(symbol(n)),
            Some(_) => return err("a personality that is not a function"),
            None => None,
        };
        self.f.funclets = lf.funclets.clone();
        self.f.funclet = lf.funclet.clone();
        // An unwinding edge copies nothing, so a phi of a landing block is a
        // slot for each of its values: written before each `invoke` that
        // unwinds to the block, read after its `landingpad`.
        let mut landing_phis: HashMap<&str, Vec<(&llvm::Inst, Vec<Value>)>> = HashMap::new();
        for &b in &post {
            let block = &lf.blocks[b];
            let Some(at) = block.insts.iter().position(|i| matches!(i.kind, InstKind::LandingPad { .. })) else {
                continue;
            };
            let mut phis = vec![];
            for inst in &block.insts[..at] {
                let InstKind::Phi { ty, .. } = &inst.kind else {
                    *line = inst.line;
                    return err("an instruction before the `landingpad` of its block");
                };
                let slots = self.leaves(ty)?.iter().map(|_| self.slot(8, 8)).collect::<Result<Vec<_>, _>>()?;
                phis.push((inst, slots));
            }
            landing_phis.insert(block.name.as_str(), phis);
        }
        for &b in &post {
            let block = &lf.blocks[b];
            self.cur = self.blocks[&block.name];
            self.repeated = repeated.contains(block.name.as_str());
            if let Some(marks) = &mut self.debug {
                marks.start(&block.name);
            }
            let phis = landing_phis.get(block.name.as_str());
            let mut insts: Vec<&'m llvm::Inst> = block.insts.iter().collect();
            if let Some(phis) = phis {
                // The landing pad first, then what stands for the phis.
                insts.rotate_left(phis.len());
                insts.truncate(insts.len() - phis.len());
            }
            for (i, inst) in insts.iter().enumerate() {
                *line = inst.line;
                let (first, made) = (self.f.insts.len(), self.f.blocks.len());
                if let Some(marks) = &mut self.debug {
                    marks.site = Site::NONE;
                    if !crate::debug::starts_block(&inst.kind) {
                        self.mark_ends();
                    }
                    if crate::debug::is_record(&inst.kind) {
                        self.mark_record(inst.line);
                        continue;
                    }
                    if matches!(inst.kind, InstKind::Store { .. }) {
                        self.mark_early(inst.line);
                    }
                    if !matches!(inst.kind, InstKind::Phi { .. } | InstKind::LandingPad { .. }) {
                        self.mark_place(inst.line, matches!(inst.kind, InstKind::Call { .. }));
                    }
                }
                if let (llvm::Term::Invoke(_, landing), true) = (&block.term, i + 1 == insts.len()) {
                    for (phi, slots) in landing_phis.get(landing.as_str()).into_iter().flatten() {
                        let InstKind::Phi { ty, incoming } = &phi.kind else { unreachable!() };
                        let Some((op, _)) = incoming.iter().find(|i| i.1 == block.name) else {
                            return err(format!("a phi of %{landing} has no value from %{}", block.name));
                        };
                        let vals = self.operand(ty, op)?;
                        for (&v, &s) in vals.iter().zip(slots) {
                            self.store(v, s, 0);
                        }
                    }
                    self.unwind = Some(self.block_of(landing)?);
                }
                let r = self.inst(&inst.kind)?;
                if let Some(name) = &inst.name {
                    self.vals.insert(name.clone(), r);
                }
                if let Some(marks) = self.debug.as_ref().filter(|m| m.site.line > 0) {
                    self.f.insts[first..].iter_mut().for_each(|d| d.site = marks.site);
                }
                if let (Some(phis), 0) = (phis, i) {
                    for (phi, slots) in phis {
                        let InstKind::Phi { ty, .. } = &phi.kind else { unreachable!() };
                        let leaves = self.leaves(ty)?;
                        let r = leaves.iter().zip(slots).map(|(l, &s)| self.load(l.ty, s, 0)).collect();
                        if let Some(name) = &phi.name {
                            self.vals.insert(name.clone(), r);
                        }
                    }
                }
                self.mark_blocks(made);
            }
            *line = block.line;
            let made = self.f.blocks.len();
            self.mark_ends();
            let first = self.f.insts.len();
            self.mark_place(block.line, false);
            self.term(&block.term)?;
            if let Some(marks) = self.debug.as_ref().filter(|m| m.site.line > 0) {
                self.f.insts[first..].iter_mut().for_each(|d| d.site = marks.site);
                self.f.block_mut(self.cur).site = marks.site;
            }
            self.mark_blocks(made);
            self.ends.insert(block.name.clone(), self.cur);
        }
        // The phis, now that every value is known.
        let phis = std::mem::take(&mut self.phis);
        for (leaves, ty, incoming) in phis {
            let mut done: Vec<Block> = vec![];
            let mut lists: Vec<Vec<(Block, Value)>> = vec![vec![]; leaves.len()];
            for (op, pred) in incoming {
                let Some(&end) = self.ends.get(pred) else { continue };
                if done.contains(&end) {
                    continue;
                }
                done.push(end);
                let vals = match op {
                    Operand::Local(_) => self.operand(&ty, op)?,
                    _ => {
                        let saved = self.cur;
                        self.cur = self.entry;
                        let v = self.operand(&ty, op)?;
                        self.cur = saved;
                        v
                    }
                };
                if vals.len() != leaves.len() {
                    return err("a phi of values of different types");
                }
                for (l, v) in lists.iter_mut().zip(vals) {
                    l.push((end, v));
                }
            }
            for (p, list) in leaves.into_iter().zip(lists) {
                *self.f.inst_mut(p) = Inst::Phi(list);
            }
        }
        // The phis of vectors: the elements of each incoming value packed
        // at the end of its block.
        let vphis = std::mem::take(&mut self.vphis).into_iter().map(|p| (p, false));
        let mphis = std::mem::take(&mut self.mphis).into_iter().map(|p| (p, true));
        for ((p, shape, at, ty, incoming), mask) in vphis.chain(mphis) {
            let mut list: Vec<(Block, Value)> = vec![];
            for (op, pred) in incoming {
                let Some(&end) = self.ends.get(pred) else { continue };
                if list.iter().any(|&(b, _)| b == end) {
                    continue;
                }
                let saved = self.cur;
                self.cur = end;
                let vals = self.operand(&ty, op)?;
                if vals.len() != shape.n * shape.count {
                    return err("a phi of values of different types");
                }
                let vals = &vals[at..at + shape.n];
                let v = if mask { self.mask_whole(shape.vt, vals) } else { self.pack_clean(shape.vt, vals) };
                self.cur = saved;
                list.push((end, v));
            }
            *self.f.inst_mut(p) = Inst::Phi(list);
        }
        Ok(())
    }

    /// The values of a parameter of type `ty`, one of [`abi::parts`], passed
    /// as `pass`, from the parameters of the RYVEX function that hold it.
    /// `joined` is the second half of the doubleword of a pair, for the
    /// parameter after it.
    fn received(
        &mut self,
        mut pass: &Pass,
        ty: &Ty,
        mut mine: Vec<Value>,
        joined: &mut Option<Value>,
    ) -> Result<Vec<Value>, Error> {
        // Where it goes was chosen; the words before an aligned value
        // hold nothing.
        while let Pass::Stack(inner) | Pass::Padded(inner) = pass {
            if matches!(pass, Pass::Padded(_)) {
                mine.remove(0);
            }
            pass = inner;
        }
        Ok(match pass {
            Pass::Leaves(_) => self.wire_back(ty, mine)?,
            // A `half`.
            Pass::FloatAsInt(Type::I16) => vec![self.resize(mine[0], Type::I16)],
            Pass::Widened { bits, .. } => {
                let v = self.resize(mine[0], container(*bits));
                vec![self.canon(v, *bits)]
            }
            Pass::ByVal { size, align, .. } => {
                let s = self.slot(size.next_multiple_of(8), (*align).max(8))?;
                for (j, &w) in mine.iter().enumerate() {
                    self.store(w, s, 8 * j as i64);
                }
                vec![s]
            }
            // The copy is the callee's to change.
            Pass::Copy { .. } => mine,
            Pass::Upper { bits } => {
                let v = self.bin_k(BinOp::LShr, mine[0], 64 - *bits as u64);
                vec![self.resize(v, container(*bits))]
            }
            Pass::Pair { first, second, .. } => {
                let (hi, lo) = self.unpair(mine[0], *first, *second);
                *joined = lo;
                vec![hi]
            }
            Pass::Joined => vec![joined.take().expect("the first half before")],
            Pass::Half(_) => unreachable!("paired"),
            Pass::Words { size, .. } => {
                let s = self.slot(size.next_multiple_of(8), 8)?;
                for (j, &w) in mine.iter().enumerate() {
                    self.store(w, s, 8 * j as i64);
                }
                self.load_value(ty, s)?
            }
            // A named float of a function with variable arguments of
            // Windows on ARM64.
            Pass::FloatAsInt(t) => {
                let bits = if *t == Type::F32 { self.resize(mine[0], Type::I32) } else { mine[0] };
                vec![self.cast(CastOp::Bitcast, bits, *t)]
            }
            Pass::Slot { .. } => unreachable!("only variadic arguments"),
            Pass::Padded(_) | Pass::Stack(_) => unreachable!("taken off above"),
            Pass::ByVal32 { size, align } => {
                let s = self.slot(size.next_multiple_of(4), *align)?;
                for (j, &w) in mine.iter().enumerate() {
                    self.store(w, s, 4 * j as i64);
                }
                vec![s]
            }
            Pass::Bits(types) => {
                let mut vals = vec![];
                for (&v, &t) in mine.iter().zip(types) {
                    vals.push(if t.is_float() { self.cast(CastOp::Bitcast, v, t) } else { v });
                }
                let vals = self.halves_received(ty, vals)?;
                self.clear_above(ty, vals)?
            }
            Pass::FloatPair => self.sse_elements(ty, mine[0])?,
            Pass::PairOnStack => {
                let low = self.unpack(mine[0])[0];
                self.sse_elements(ty, low)?
            }
            Pass::Whole(_) => self.unpack(mine[0]),
            Pass::Indirect { .. } => self.load_value(ty, mine[0])?,
            Pass::FourWords => {
                let mut vals = vec![];
                for half in mine.chunks(2) {
                    let [lo, hi] = [half[0], half[1]].map(|w| self.resize(w, Type::I64));
                    let hi = self.bin_k(BinOp::Shl, hi, 32);
                    vals.push(self.bin(BinOp::Or, lo, hi));
                }
                vals
            }
            Pass::Neon(members) => self.neon_elements(members, &mine),
            // The caller's copy of each 16 bytes, gathered in one.
            Pass::Vector { parts } => match mine[..] {
                [one] => self.load_value(ty, one)?,
                _ => {
                    let s = self.slot(16 * parts, 16)?;
                    for (j, &part) in mine.iter().enumerate() {
                        let to = self.ptr_add_k(s, 16 * j as i64);
                        self.copy_inline(to, part, 16, false, [0, 0]);
                    }
                    self.load_value(ty, s)?
                }
            },
        })
    }

    /// Keeps the arguments of a variadic function where `va_start` finds
    /// them: those of the registers it received, and the address of those
    /// on the stack ([`Inst::StackArgs`]), as many as its caller gave.
    fn va_area(&mut self, placed: &Placed, params: &[Value], settled: abi::Settled) -> Result<(), Error> {
        let closed = settled.closed;
        let pads: Vec<usize> = placed.pads.iter().map(|p| p.0).collect();
        let used = |regs: &[usize], closed: bool| match closed {
            true => regs.len(),
            false => regs.iter().filter(|i| !pads.contains(i)).count(),
        };
        let gp_used = used(&placed.int_regs, closed[0]);
        let fp_used = used(&placed.float_regs, closed[1]);
        if self.cx.abi == Abi::Wasm {
            let regs = params[placed.va_words[0]];
            self.va = Some(VaArea { gp_used: 0, fp_used: 0, regs, vregs: None, stack: None });
            return Ok(());
        }
        if self.cx.abi.va_list_is_pointer() {
            // The words of the registers left to the variable arguments,
            // saved right below those on the stack, at the address each
            // has in the arguments as memory has them: one area, which
            // `va_list` walks, where a value aligned on 8 or 16 bytes is
            // aligned too.
            let word = self.lay().ptr_bytes as i64;
            let below = if placed.va_words.is_empty() { 0 } else { (-placed.va_start).max(0) as u32 };
            self.below = below;
            let args = self.push(Inst::StackArgs(below), Some(Type::Ptr));
            for (k, &i) in placed.va_words.iter().enumerate() {
                self.store(params[i], args, placed.va_start + word * k as i64);
            }
            let regs = self.ptr_add_k(args, placed.va_start);
            self.va = Some(VaArea { gp_used: 0, fp_used: 0, regs, vregs: None, stack: None });
            return Ok(());
        }
        // The variable arguments on the stack, past the named parameters.
        let args = self.push(Inst::StackArgs(0), Some(Type::Ptr));
        let stack = Some(self.ptr_add_k(args, placed.va_start));
        let area = match self.cx.abi {
            Abi::SysV => {
                let regs = self.slot(176, 16)?;
                for (k, &i) in placed.int_regs.iter().enumerate() {
                    self.store(params[i], regs, 8 * k as i64);
                }
                // Those of SSE, unless the code leaves them alone.
                let own = crate::features_of(self.cx.m, self.lf);
                let sse = !own.has(ryvex_codegen::cpu::Features::NO_SSE);
                for (k, &i) in placed.float_regs.iter().enumerate().filter(|_| sse) {
                    self.store(params[i], regs, 48 + 16 * k as i64);
                }
                VaArea { gp_used, fp_used, regs, vregs: None, stack }
            }
            Abi::Aapcs64 => {
                let regs = self.slot(64, 16)?;
                for (k, &i) in placed.int_regs.iter().enumerate() {
                    self.store(params[i], regs, 8 * k as i64);
                }
                let vregs = self.slot(128, 16)?;
                for (k, &i) in placed.float_regs.iter().enumerate() {
                    self.store(params[i], vregs, 16 * k as i64);
                }
                VaArea { gp_used, fp_used, regs, vregs: Some(vregs), stack }
            }
            // The registers where the `va_list` of s390x looks for them, in
            // the area a function of C saves them in: r2 to r6 from its
            // byte 16, f0 to f6 from its byte 128.
            Abi::S390x => {
                let regs = self.slot(160, 8)?;
                for (k, &i) in placed.int_regs.iter().enumerate() {
                    self.store(params[i], regs, 16 + 8 * k as i64);
                }
                for (k, &i) in placed.float_regs.iter().enumerate() {
                    self.store(params[i], regs, 128 + 8 * k as i64);
                }
                VaArea { gp_used, fp_used, regs, vregs: None, stack }
            }
            abi => unreachable!("`va_list` is a pointer on {abi:?}"),
        };
        self.va = Some(area);
        Ok(())
    }

    /// `va_start(ap)`: fills the `va_list` at `ap`.
    pub fn va_start(&mut self, ap: Value) -> Result<(), Error> {
        let Some(va) = &self.va else { return err("va_start in a function that is not variadic") };
        let (gp, fp, regs, vregs, stack) = (va.gp_used as u64, va.fp_used as u64, va.regs, va.vregs, va.stack);
        match self.cx.abi {
            Abi::SysV => {
                // { i32 gp_offset, i32 fp_offset, ptr overflow_arg_area, ptr reg_save_area }
                let g = self.iconst(Type::I32, 8 * gp);
                self.store(g, ap, 0);
                let f = self.iconst(Type::I32, 48 + 16 * fp);
                self.store(f, ap, 4);
                self.store(stack.expect("x86-64"), ap, 8);
                self.store(regs, ap, 16);
            }
            Abi::S390x => {
                // { i64 __gpr, i64 __fpr, ptr __overflow_arg_area, ptr __reg_save_area }
                let g = self.iconst(Type::I64, gp);
                self.store(g, ap, 0);
                let f = self.iconst(Type::I64, fp);
                self.store(f, ap, 8);
                self.store(stack.expect("s390x"), ap, 16);
                self.store(regs, ap, 24);
            }
            Abi::Aapcs64 => {
                // { ptr __stack, ptr __gr_top, ptr __vr_top, i32 __gr_offs, i32 __vr_offs }
                self.store(stack.expect("aarch64"), ap, 0);
                let gr_top = self.ptr_add_k(regs, 64);
                self.store(gr_top, ap, 8);
                let vr_top = self.ptr_add_k(vregs.expect("aarch64"), 128);
                self.store(vr_top, ap, 16);
                let g = self.iconst(Type::I32, (-8 * (8 - gp as i64)) as u64);
                self.store(g, ap, 24);
                let f = self.iconst(Type::I32, (-16 * (8 - fp as i64)) as u64);
                self.store(f, ap, 28);
            }
            _ => {
                // A pointer to the next argument.
                let p = self.ptr_add_k(regs, 8 * gp as i64);
                self.store(p, ap, 0);
            }
        }
        Ok(())
    }

    /// The size of a `va_list`.
    pub fn va_list_size(&self) -> u64 {
        match self.cx.abi {
            Abi::SysV => 24,
            Abi::Aapcs64 | Abi::S390x => 32,
            _ => self.lay().ptr_bytes,
        }
    }

    /// The `va_arg` instruction, where `va_list` is a pointer that walks
    /// 8-byte words (4-byte words on the targets of 32 bits): reads the
    /// next argument and steps over its words. On a big-endian target a
    /// value shorter than its word is at its end.
    fn va_arg(&mut self, list: &Typed, ty: &Ty) -> Result<Vec<Value>, Error> {
        if !self.cx.abi.va_list_is_pointer() {
            return err(format!(
                "the va_arg instruction is not supported for {} (its front-ends read a `va_list` themselves)",
                self.cx.arch.name()
            ));
        }
        let ap = self.scalar_op(list)?;
        let (size, align) = (self.lay().size(ty)?, self.lay().align(ty)?);
        let word = self.lay().ptr_bytes;
        let mut p = self.load(Type::Ptr, ap, 0);
        if align > word {
            let up = self.bin_k(BinOp::Add, p, align - 1);
            p = self.bin_k(BinOp::And, up, !(align - 1));
        }
        let next = self.ptr_add_k(p, size.next_multiple_of(word) as i64);
        self.store(next, ap, 0);
        let big = size < word && self.lay().order == ByteOrder::Big;
        let at = if big { self.ptr_add_k(p, (word - size) as i64) } else { p };
        self.load_value(ty, at)
    }

    /// The values of the leaves of a value of type `ty`, in the order they
    /// cross a call ([`Layout::wire`]).
    fn wired(&mut self, ty: &Ty, vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        let vals = self.halves_sent(ty, vals)?;
        if self.lay().order == ByteOrder::Little || vals.len() < 2 {
            return Ok(vals);
        }
        let leaves = self.leaves(ty)?;
        Ok(self.lay().wire(&leaves).into_iter().map(|i| vals[i]).collect())
    }

    /// The opposite of [`Fx::wired`].
    fn wire_back(&mut self, ty: &Ty, vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        let vals = self.halves_received(ty, vals)?;
        if self.lay().order == ByteOrder::Little || vals.len() < 2 {
            return self.clear_above(ty, vals);
        }
        let leaves = self.leaves(ty)?;
        let mut out = vals.clone();
        for (place, i) in self.lay().wire(&leaves).into_iter().enumerate() {
            out[i] = vals[place];
        }
        self.clear_above(ty, out)
    }

    /// Clears what another module left above the integers of a value it gave
    /// (an `i1` of a pair, an `i24`): without `zeroext` or `signext`, LLVM
    /// says nothing of the rest of their register.
    fn clear_above(&mut self, ty: &Ty, vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        let leaves = self.leaves(ty)?;
        let cleared = |(v, l): (Value, &Leaf)| if l.bits == 0 { v } else { self.canon(v, l.bits) };
        Ok(vals.into_iter().zip(&leaves).map(cleared).collect())
    }

    fn block_of(&self, name: &str) -> Result<Block, Error> {
        match self.blocks.get(name) {
            Some(&b) => Ok(b),
            None => err(format!("no block %{name}")),
        }
    }

    fn term(&mut self, t: &llvm::Term) -> Result<(), Error> {
        if let (llvm::Term::Ret(_) | llvm::Term::Resume(_), Some(Late::List(list))) = (t, self.dynamic) {
            let null = self.zero(Type::Ptr);
            self.push(Inst::Call(DYNAMIC_RELEASE.into(), vec![list, null], false), None);
        }
        let term = match t {
            // The Swift convention: the error first, then the results.
            llvm::Term::Ret(v) if self.swift_error.is_some() => {
                let vals = match v {
                    Some(v) => self.typed(v)?,
                    None => vec![],
                };
                let error = match self.swift_error {
                    Some(Ok(slot)) => self.load(Type::Ptr, slot, 0),
                    Some(Err(v)) => v,
                    None => unreachable!(),
                };
                for (n, &x) in vals.iter().enumerate() {
                    self.push(Inst::RetExtra(n as u32 + 1, x), None);
                }
                Term::Ret(Some(error))
            }
            // The call before it may give back that very address.
            llvm::Term::Ret(None) => {
                let last = self.f.block(self.cur).insts.last();
                Term::Ret(self.given_back.filter(|v| last == Some(v)).or(self.sret))
            }
            llvm::Term::Ret(Some(v)) => {
                let vals = self.typed(v)?;
                if let Some(address) = self.demoted {
                    self.store_value(&v.ty, vals, address)?;
                    self.f.blocks[self.cur.index()].term = Term::Ret(self.sret);
                    return Ok(());
                }
                let vals = self.wired(&v.ty, vals)?;
                let vals = match self.ret_form {
                    Some(RetForm::X87) => {
                        self.x87_return(&vals)?;
                        vec![]
                    }
                    Some(form) => self.form_result(&v.ty, form, vals)?,
                    None => vals,
                };
                for (n, &x) in vals.iter().enumerate().skip(1) {
                    self.push(Inst::RetExtra(n as u32, x), None);
                }
                Term::Ret(vals.first().copied())
            }
            llvm::Term::Br(l) => Term::Jump(self.block_of(l)?),
            llvm::Term::CondBr(c, a, b) => {
                let c = self.scalar_op(c)?;
                let (a, b) = (self.block_of(a)?, self.block_of(b)?);
                if a == b { Term::Jump(a) } else { Term::Br(c, a, b) }
            }
            llvm::Term::Switch { value, default, cases } => {
                if self.is_i128(&value.ty) || self.is_wide(&value.ty) {
                    let term = self.wide_switch(value, default, cases)?;
                    self.f.blocks[self.cur.index()].term = term;
                    return Ok(());
                }
                let v = self.scalar_op(value)?;
                // An integer of an odd width (i4) is kept zero-extended in
                // its container: a case is cut to the width of LLVM (-8 of
                // an i4 is 8), not to that of the container.
                let mask = match self.scalar(&value.ty)? {
                    Sc::Int(bits) if bits < 64 => self.ty(v).mask() & ((1u64 << bits) - 1),
                    _ => self.ty(v).mask(),
                };
                let mut list = vec![];
                for (c, l) in cases {
                    let k = match consts::eval(self.lay(), &self.cx.aliases, &value.ty, c)? {
                        Some(CVal::Int(x)) => x as u64 & mask,
                        _ => return err("a case of a switch that is not an integer"),
                    };
                    list.push((k, self.block_of(l)?));
                }
                Term::Switch(v, list, self.block_of(default)?)
            }
            llvm::Term::Unreachable => Term::Unreachable,
            // The call ended its block when it was one that may unwind: an
            // intrinsic was not.
            llvm::Term::Invoke(next, _) => {
                self.unwind = None;
                Term::Jump(self.block_of(next)?)
            }
            llvm::Term::CallBr(next, labels) => {
                let Some(went) = self.asm_went.take() else {
                    return err("`callbr` of inline assembly that is not supported");
                };
                let mut list = vec![];
                for (n, l) in labels.iter().enumerate() {
                    list.push((n as u64 + 1, self.block_of(l)?));
                }
                Term::Switch(went, list, self.block_of(next)?)
            }
            llvm::Term::Resume(v) => match self.typed(v)?.first() {
                Some(&exception) if self.ty(exception) == Type::Ptr => Term::Resume(exception),
                _ => return err("`resume` of a value that does not start with a pointer"),
            },
            llvm::Term::IndirectBr(..) => unreachable!("a switch, by `labels::numbered`"),
            llvm::Term::CatchSwitch { .. } | llvm::Term::CatchRet { .. } | llvm::Term::CleanupRet { .. } => {
                unreachable!("functions of their own, by `funclets::outlined`")
            }
            llvm::Term::Unsupported(op) => return err(format!("`{op}` is not supported")),
        };
        self.f.blocks[self.cur.index()].term = term;
        Ok(())
    }

    /// A `switch` on an integer of several words: one on the number of the
    /// case whose words are all the same, 0 for the default.
    fn wide_switch(&mut self, value: &Typed, default: &str, cases: &[(Const, String)]) -> Result<Term, Error> {
        let words = self.typed(value)?;
        let mut which = self.iconst(Type::I64, 0);
        let mut list = vec![];
        for (n, (c, l)) in cases.iter().enumerate() {
            let known = match consts::eval(self.lay(), &self.cx.aliases, &value.ty, c)? {
                Some(CVal::Int(x)) => self.constant(&value.ty, &Const::Int(x))?,
                _ => return err("a case of a switch that is not an integer"),
            };
            let mut same = self.iconst(Type::I8, 1);
            for (&x, y) in words.iter().zip(known) {
                let equal = self.icmp(ICond::Eq, x, y);
                same = self.bin(BinOp::And, same, equal);
            }
            let number = self.iconst(Type::I64, n as u64 + 1);
            which = self.select(same, number, which);
            list.push((n as u64 + 1, self.block_of(l)?));
        }
        Ok(Term::Switch(which, list, self.block_of(default)?))
    }

    /// Ends the current block with a trap and goes on in a new block that
    /// nothing reaches.
    /// Stops the program, which may go on ([`ModCx::x86_insts`]).
    pub fn breakpoint(&mut self) {
        self.push(Inst::Call(ryvex_codegen::x86_insts::BREAKPOINT.into(), vec![], false), None);
    }

    pub fn trap(&mut self) {
        self.f.blocks[self.cur.index()].term = Term::Trap;
        self.cur = self.f.add_block();
    }

    // --- Instructions --------------------------------------------------------------

    /// A phi of a vector of the IR, still without its values, among those
    /// that start the block.
    fn vector_phi(&mut self, vt: Type) -> Value {
        let v = self.f.add_inst(Inst::Phi(vec![]), Some(vt));
        let block = &mut self.f.blocks[self.cur.index()];
        let at = block.insts.iter().take_while(|&&i| matches!(self.f.insts[i.index()].inst, Inst::Phi(_))).count();
        block.insts.insert(at, v);
        v
    }

    fn inst(&mut self, k: &'m InstKind) -> Result<Vec<Value>, Error> {
        self.pieces.apart = self.is_apart(k);
        let r = self.any_inst(k);
        self.pieces.apart = false;
        r
    }

    fn any_inst(&mut self, k: &'m InstKind) -> Result<Vec<Value>, Error> {
        Ok(match k {
            InstKind::Bin { op, ty, a, b, contract, nsw, nuw } => {
                let x = self.operand(ty, a)?;
                let y = self.operand(ty, b)?;
                if let Some(m) = self.mask_bin(op, &x, &y) {
                    return self.with_mask(Some(m), |fx| fx.binop(op, ty, x, y));
                }
                let r = match self.vector_bin(op, ty, &x, &y) {
                    Some(r) => r,
                    None => {
                        let nsw = if *nsw { Wrap::NSW } else { Wrap::NONE };
                        self.wrap = nsw.join(if *nuw { Wrap::NUW } else { Wrap::NONE });
                        let r = self.binop(op, ty, x, y);
                        self.wrap = Wrap::NONE;
                        r?
                    }
                };
                // What may be fused: each element, or the vector they are
                // the lanes of.
                if *contract && matches!(op.as_str(), "fmul" | "fadd" | "fsub") {
                    for &v in &r {
                        self.contract.push(v);
                        if let Inst::VExtract(whole, _) = *self.f.inst(v) {
                            self.contract.push(whole);
                        }
                    }
                }
                r
            }
            InstKind::FNeg { ty, a } => {
                let x = self.operand(ty, a)?;
                if self.is_fp80(ty) {
                    return Ok(self.x87_neg(&x));
                }
                if self.is_half(ty)? {
                    return Ok(x.into_iter().map(|v| self.bin_k(BinOp::Xor, v, 0x8000)).collect());
                }
                if let Some(r) = self.vector_fneg(ty, &x) {
                    return Ok(r);
                }
                x.into_iter().map(|v| self.push(Inst::Unary(UnOp::FNeg, v), Some(self.f.value_type(v)))).collect()
            }
            InstKind::Icmp { cond, ty, a, b } => {
                let x = self.operand(ty, a)?;
                let y = self.operand(ty, b)?;
                if let Some(r) = self.word_test(cond, ty, &x, &y) {
                    return Ok(vec![r]);
                }
                self.icmp_op(cond, ty, x, y)?
            }
            InstKind::Fcmp { cond, ty, a, b } => {
                let x = self.operand(ty, a)?;
                let y = self.operand(ty, b)?;
                if self.is_fp80(ty) {
                    return Ok(vec![self.x87_cmp(cond, &x, &y)?]);
                }
                let half = self.is_half(ty)?;
                let mask = self.vector_fcmp(cond, ty, &x, &y);
                self.with_mask(mask, |fx| {
                    let mut out = vec![];
                    for (p, q) in x.into_iter().zip(y) {
                        let (p, q) = if half { (fx.widened_half(p), fx.widened_half(q)) } else { (p, q) };
                        out.push(fx.fcmp_op(cond, p, q)?);
                    }
                    Ok(out)
                })?
            }
            InstKind::Cast { op, value, to, small } => {
                let v = self.typed(value)?;
                if let Some(r) = self.mask_convert(op, &value.ty, &v, to) {
                    return Ok(r);
                }
                let whole = match op.as_str() {
                    "trunc" | "zext" | "sext" => self.vector_resize(op, &value.ty, &v, to, *small),
                    "bitcast" => {
                        self.vector_convert(op, &value.ty, &v, to).or_else(|| self.scalar_bits(&value.ty, &v, to))
                    }
                    _ => self.vector_convert(op, &value.ty, &v, to),
                };
                match whole {
                    Some(r) => r,
                    None => self.convert(op, &value.ty, v, to)?,
                }
            }
            InstKind::Select { cond, a, b } => {
                let c = self.typed(cond)?;
                let x = self.typed(a)?;
                let y = self.typed(b)?;
                if c.len() == 1 {
                    if let Some(r) = self.whole_select(c[0], &a.ty, &x, &y) {
                        return Ok(r);
                    }
                    x.into_iter().zip(y).map(|(p, q)| self.select(c[0], p, q)).collect()
                } else {
                    // A vector of conditions: whole, or element by element.
                    if let Some(r) = self.vector_select(&c, &a.ty, &x, &y) {
                        return Ok(r);
                    }
                    let mask = self.mask_select(&c, &a.ty, &x, &y);
                    let per = x.len() / c.len().max(1);
                    self.with_mask(mask, |fx| {
                        let mut out = vec![];
                        for (i, (p, q)) in x.into_iter().zip(y).enumerate() {
                            out.push(fx.select(c[i / per.max(1)], p, q));
                        }
                        Ok(out)
                    })?
                }
            }
            InstKind::Alloca { ty, count, align } => {
                let n = match count {
                    None => 1,
                    Some(c) => match self.const_int(c) {
                        Some(n) => n.max(0) as u64,
                        None => {
                            let n = self.scalar_op(c)?;
                            let n = self.resize(n, Type::I64);
                            let size = self.bin_k(BinOp::Mul, n, self.lay().size(ty)?);
                            return self.late_alloca(size, (*align).max(self.lay().align(ty)?));
                        }
                    },
                };
                let mut size = self.lay().size(ty)? * n;
                // clang 21 copies a structure of halves by its registers,
                // whole ones (`va_arg` on x86-64 at -O0): 16 bytes into an
                // object of 14.
                if size % 8 != 0 && size > 8 && self.lay().has_halves(ty)? {
                    size = size.next_multiple_of(8);
                }
                let align = (*align).max(self.lay().align(ty)?);
                if self.repeated {
                    let size = self.iconst(Type::I64, size);
                    return self.late_alloca(size, align);
                }
                vec![self.slot(size, align)?]
            }
            InstKind::Load { ty, ptr, atomic: true, align, .. } => {
                let p = self.scalar_op(ptr)?;
                self.atomic_load(ty, p, *align)?
            }
            InstKind::Store { value, ptr, atomic: true, weak, align, .. } => {
                let v = self.typed(value)?;
                let p = self.scalar_op(ptr)?;
                self.atomic_store(&value.ty, &v, p, *align, *weak)?;
                vec![]
            }
            InstKind::Load { ty, ptr, volatile, align, .. } => {
                let p = self.scalar_op(ptr)?;
                (self.access_align, self.volatile) = (*align, *volatile);
                let whole = if *volatile { None } else { self.vector_load(ty, p) };
                let r = match whole {
                    Some(r) => Ok(r),
                    None => self.load_value(ty, p),
                };
                (self.access_align, self.volatile) = (0, false);
                r?
            }
            InstKind::Store { value, ptr, volatile, align, .. } => {
                let v = self.typed(value)?;
                let p = self.scalar_op(ptr)?;
                (self.access_align, self.volatile) = (*align, *volatile);
                let whole = if *volatile { Ok(false) } else { self.vector_store(&value.ty, &v, p) };
                let r = match whole {
                    Ok(true) => Ok(()),
                    Ok(false) => self.store_value(&value.ty, v, p),
                    Err(e) => Err(e),
                };
                (self.access_align, self.volatile) = (0, false);
                r?;
                vec![]
            }
            InstKind::Gep { source, base, indices, nusw, nuw } => {
                let nsw = if *nusw { Wrap::NSW } else { Wrap::NONE };
                let wrap = nsw.join(if *nuw { Wrap::NUW } else { Wrap::NONE });
                self.gep_values(source, base, indices, wrap)?
            }
            InstKind::Phi { ty, incoming } if let Some(s) = self.shape(ty) => {
                let mut out = vec![];
                for r in s.pieces() {
                    let v = self.vector_phi(s.vt);
                    self.stays_clean(v, s.n);
                    self.vphis.push((v, s, r.start, ty.clone(), incoming));
                    out.extend(self.unpack_n(v, s.n));
                }
                out
            }
            InstKind::Phi { ty, incoming } if let Some(s) = self.mask_of_phi(ty, incoming) => {
                let mut out = vec![];
                for r in s.pieces() {
                    let v = self.vector_phi(s.vt);
                    self.mphis.push((v, s, r.start, ty.clone(), incoming));
                    out.extend(self.phi_elements(v, s.n));
                }
                out
            }
            InstKind::Phi { ty, incoming } => {
                let leaves = self.leaves(ty)?;
                let vals: Vec<Value> = leaves
                    .iter()
                    .map(|l| {
                        let v = self.f.add_inst(Inst::Phi(vec![]), Some(l.ty));
                        let block = &mut self.f.blocks[self.cur.index()];
                        let at = block
                            .insts
                            .iter()
                            .take_while(|&&i| matches!(self.f.insts[i.index()].inst, Inst::Phi(_)))
                            .count();
                        block.insts.insert(at, v);
                        v
                    })
                    .collect();
                self.phis.push((vals.clone(), ty.clone(), incoming));
                vals
            }
            InstKind::Call { ret, ret_attrs, sig, callee, args } => self.call(ret, ret_attrs, sig, callee, args)?,
            InstKind::ExtractValue { agg, indices } => {
                let v = self.typed(agg)?;
                let (start, len, _) = self.leaf_range(&agg.ty, indices)?;
                v[start..start + len].to_vec()
            }
            InstKind::InsertValue { agg, value, indices } => {
                let mut v = self.typed(agg)?;
                let x = self.typed(value)?;
                let (start, len, _) = self.leaf_range(&agg.ty, indices)?;
                if x.len() != len {
                    return err("insertvalue of a value of another type");
                }
                v[start..start + len].copy_from_slice(&x);
                v
            }
            InstKind::ExtractElement { vector, index } => {
                let v = self.typed(vector)?;
                let (n, e) = self.lanes(&vector.ty)?;
                let per = v.len() / n.max(1);
                match self.const_int(index) {
                    Some(i) if (i as usize) < n => v[i as usize * per..(i as usize + 1) * per].to_vec(),
                    Some(_) => self.leaves(&e)?.iter().map(|l| self.zero(l.ty)).collect(),
                    // A vector of i1 is not put in memory: its bits in a
                    // doubleword, shifted by the index (clang indexes its
                    // constants so, for the lanes of a comparison).
                    // One by one past the bits of a doubleword.
                    None if matches!(self.lay().resolve(&e)?, Ty::Int(1)) && n > 64 => {
                        let i = self.scalar_op(index)?;
                        let i = self.resize(i, Type::I64);
                        let mut found = v[0];
                        for (k, &x) in v.iter().enumerate().skip(1) {
                            let k = self.iconst(Type::I64, k as u64);
                            let here = self.icmp(ICond::Eq, i, k);
                            found = self.select(here, x, found);
                        }
                        vec![found]
                    }
                    None if matches!(self.lay().resolve(&e)?, Ty::Int(1)) && !v.is_empty() => {
                        let t = self.ty(v[0]);
                        let mut word = self.iconst(Type::I64, 0);
                        for (k, &x) in v.iter().enumerate() {
                            let x = self.resize(x, Type::I64);
                            let x = self.bin_k(BinOp::And, x, 1);
                            let x = if k == 0 { x } else { self.bin_k(BinOp::Shl, x, k as u64) };
                            word = self.bin(BinOp::Or, word, x);
                        }
                        let i = self.scalar_op(index)?;
                        let i = self.resize(i, Type::I64);
                        let bit = self.bin(BinOp::LShr, word, i);
                        let bit = self.bin_k(BinOp::And, bit, 1);
                        vec![self.resize(bit, t)]
                    }
                    None => {
                        let s = self.spill(&vector.ty, &v)?;
                        let i = self.scalar_op(index)?;
                        let size = self.lay().size(&e)?;
                        // An index is a number without sign.
                        let i = self.resize(i, Type::I64);
                        let off = self.bin_k_any(i, size);
                        let p = self.ptr_add(s, off);
                        self.load_value(&e, p)?
                    }
                }
            }
            InstKind::InsertElement { vector, value, index } => {
                let mut v = self.typed(vector)?;
                let mut x = self.typed(value)?;
                let (n, e) = self.lanes(&vector.ty)?;
                let per = v.len() / n.max(1);
                // clang writes the element of a vector of booleans as an
                // integer as wide as the vector, 0 or 1.
                if *self.lay().resolve(&e)? == Ty::Int(1)
                    && *self.lay().resolve(&value.ty)? != Ty::Int(1)
                    && !x.is_empty()
                {
                    let bit = self.resize(x[0], Type::I8);
                    x = vec![self.bin_k(BinOp::And, bit, 1)];
                }
                match self.const_int(index) {
                    Some(i) if (i as usize) < n => {
                        v[i as usize * per..(i as usize + 1) * per].copy_from_slice(&x);
                        v
                    }
                    Some(_) => v,
                    // The bits of a vector of i1 have no address: each
                    // element is the new one or the old one.
                    None if matches!(self.lay().resolve(&e)?, Ty::Int(1)) => {
                        let i = self.scalar_op(index)?;
                        let i = self.resize(i, Type::I64);
                        for (k, old) in v.iter_mut().enumerate() {
                            let k = self.iconst(Type::I64, k as u64);
                            let here = self.icmp(ICond::Eq, i, k);
                            *old = self.select(here, x[0], *old);
                        }
                        v
                    }
                    None => {
                        let s = self.spill(&vector.ty, &v)?;
                        let i = self.scalar_op(index)?;
                        let size = self.lay().size(&e)?;
                        // An index is a number without sign.
                        let i = self.resize(i, Type::I64);
                        let off = self.bin_k_any(i, size);
                        let p = self.ptr_add(s, off);
                        self.store_value(&e, x, p)?;
                        let whole = if self.has_masks() { self.vector_load(&vector.ty, s) } else { None };
                        match whole {
                            Some(r) => r,
                            None => self.load_value(&vector.ty, s)?,
                        }
                    }
                }
            }
            InstKind::ShuffleVector { a, b, mask } => {
                let x = self.typed(a)?;
                let y = self.typed(b)?;
                let (n, e) = self.lanes(&a.ty)?;
                let per = x.len() / n.max(1);
                // clang writes some shuffles whose operand has another type
                // than where it is computed (the elements of a wide vector
                // of booleans, as wide integers).
                let leaves = self.leaves(&a.ty)?.len();
                if x.len() != leaves || y.len() != leaves {
                    return err("shufflevector of a value of another type");
                }
                let (m, _) = self.lanes(&mask.ty)?;
                let Some(picks) = crate::keep::picks_of(&mask.value, m) else {
                    return err("shufflevector with a mask that is not a constant");
                };
                let rty = Ty::Vector(m as u64, Box::new(e.clone()));
                if let Some(r) = self.vector_shuffle(&a.ty, &rty, &x, &y, &picks) {
                    return Ok(r);
                }
                let mut out = vec![];
                for p in picks {
                    match p {
                        Some(i) if i < n => out.extend_from_slice(&x[i * per..(i + 1) * per]),
                        Some(i) if i < 2 * n => out.extend_from_slice(&y[(i - n) * per..(i - n + 1) * per]),
                        _ => {
                            for l in self.leaves(&e)? {
                                out.push(self.undefined(l.ty));
                            }
                        }
                    }
                }
                out
            }
            InstKind::Freeze(v) => {
                let r: Vec<Value> = self.typed(v)?.into_iter().map(|e| self.settled(e)).collect();
                // The lanes of a vector may be read through it alone.
                for &v in &r {
                    self.frozen.push(v);
                    if let Inst::VExtract(whole, _) = *self.f.inst(v) {
                        self.frozen.push(whole);
                    }
                    self.frozen.extend(self.mask_vector(v));
                }
                r
            }
            InstKind::AtomicRmw { op, ptr, value, align } => self.atomic_update(op, ptr, value, *align)?,
            InstKind::CmpXchg { ptr, cmp, new, align } => self.atomic_exchange(ptr, cmp, new, *align)?,
            // Nothing for the one thread of WebAssembly.
            InstKind::Fence { .. } if self.cx.arch == Arch::Wasm32 => vec![],
            InstKind::Fence { weak, alone } => {
                self.atomic_fence(*weak, *alone)?;
                vec![]
            }
            InstKind::VaArg { list, ty } => self.va_arg(list, ty)?,
            InstKind::LandingPad { clauses, .. } if matches!(clauses[..], [llvm::LandingClause::State(_)]) => {
                let [llvm::LandingClause::State(s)] = clauses[..] else { unreachable!("a state") };
                let clauses = vec![ryvex_ir::Clause::State(s)];
                vec![self.push(Inst::LandingPad { cleanup: false, clauses }, Some(Type::Ptr))]
            }
            InstKind::LandingPad { cleanup, clauses } => {
                let name = |c: &Const| match c {
                    Const::Global(n) => Ok(symbol(n)),
                    _ => err("a type of a `landingpad` that is not a global"),
                };
                let mut list = vec![];
                for c in clauses {
                    list.push(match c {
                        llvm::LandingClause::State(_) => return err("the state of a landing block with clauses"),
                        llvm::LandingClause::Catch(Const::Null | Const::Zero) => ryvex_ir::Clause::Catch(None),
                        llvm::LandingClause::Catch(c) => ryvex_ir::Clause::Catch(Some(name(c)?)),
                        llvm::LandingClause::Filter(types) => {
                            ryvex_ir::Clause::Filter(types.iter().map(name).collect::<Result<_, _>>()?)
                        }
                    });
                }
                let exception = self.push(Inst::LandingPad { cleanup: *cleanup, clauses: list }, Some(Type::Ptr));
                vec![exception, self.push(Inst::Result(exception, 1), Some(Type::I32))]
            }
            InstKind::CatchPad { .. } | InstKind::CleanupPad { .. } => {
                unreachable!("functions of their own, by `funclets::outlined`")
            }
            InstKind::Unsupported(op) => return err(format!("the instruction `{op}` is not supported")),
        })
    }

    /// `i * k` as an `i64`, for an index `i` of any integer type.
    pub fn bin_k_any(&mut self, i: Value, k: u64) -> Value {
        self.bin_k_wrap(i, k, Wrap::NONE)
    }

    /// [`Self::bin_k_any`], the product promising `wrap` (a shift by the
    /// power of two promises the same as the product by it).
    pub fn bin_k_wrap(&mut self, i: Value, k: u64, wrap: Wrap) -> Value {
        let i = self.sresize(i, Type::I64);
        let (op, k) = if k == 1 {
            return i;
        } else if k.is_power_of_two() {
            (BinOp::Shl, k.trailing_zeros() as u64)
        } else {
            (BinOp::Mul, k)
        };
        let kv = self.iconst(Type::I64, k);
        self.push(Inst::Bin(op, i, kv, wrap), Some(Type::I64))
    }

    /// Writes a value in a new slot; returns the slot.
    pub fn spill(&mut self, ty: &Ty, v: &[Value]) -> Result<Value, Error> {
        let size = self.lay().size(ty)?;
        let align = self.lay().align(ty)?;
        let s = self.slot(size, align)?;
        if !self.has_masks() || !self.vector_store(ty, v, s)? {
            self.store_value(ty, v.to_vec(), s)?;
        }
        Ok(s)
    }

    /// The leaves of `ty` that `indices` (of `extractvalue`) designate: the
    /// first, how many, and the type there.
    fn leaf_range(&self, ty: &Ty, indices: &[u32]) -> Result<(usize, usize, Ty), Error> {
        let mut start = 0;
        let mut cur = self.lay().resolve(ty)?.clone();
        for &i in indices {
            let elems: Vec<Ty> = match &cur {
                Ty::Struct(fields, _) => fields.clone(),
                Ty::Array(n, e) | Ty::Vector(n, e) => vec![(**e).clone(); *n as usize],
                t => return err(format!("extractvalue into {}", show(t))),
            };
            let Some(t) = elems.get(i as usize) else { return err(format!("no element {i} in {}", show(&cur))) };
            for e in &elems[..i as usize] {
                start += self.leaves(e)?.len();
            }
            cur = self.lay().resolve(t)?.clone();
        }
        let len = self.leaves(&cur)?.len();
        Ok((start, len, cur))
    }

    /// The parts of a structure or an array, each with its offset.
    fn parts(&self, ty: &Ty) -> Result<Vec<(u64, Ty)>, Error> {
        let n = match self.lay().resolve(ty)? {
            Ty::Struct(fields, _) => fields.len() as u64,
            Ty::Array(n, _) => *n,
            _ => 0,
        };
        (0..n).map(|i| self.lay().element(ty, i)).collect()
    }

    pub fn load_value(&mut self, ty: &Ty, p: Value) -> Result<Vec<Value>, Error> {
        self.lay().in_memory(ty)?;
        if let Some(n) = self.lay().vector_of_bits(ty)? {
            let v = self.load_value(&Ty::Int(n), p)?;
            return self.convert("bitcast", &Ty::Int(n), v, ty);
        }
        if self.lay().has_vector_of_bits(ty)? {
            let mut out = vec![];
            for (offset, part) in self.parts(ty)? {
                let at = self.ptr_add_k(p, offset as i64);
                out.extend(self.load_value(&part, at)?);
            }
            return Ok(out);
        }
        let leaves = self.leaves(ty)?;
        let mut out = vec![];
        for l in leaves {
            let off = l.offset as i64;
            let v = if l.ty.is_int() && l.ty != Type::Ptr && !native(l.bits) && l.bits > 1 {
                let n = (l.bits as u64).div_ceil(8);
                let x = self.load_bytes(p, off, n);
                let x = self.resize(x, l.ty);
                self.canon(x, l.bits)
            } else {
                self.load(l.ty, p, off)
            };
            out.push(v);
        }
        Ok(out)
    }

    pub fn store_value(&mut self, ty: &Ty, v: Vec<Value>, p: Value) -> Result<(), Error> {
        self.lay().in_memory(ty)?;
        let leaves = self.leaves(ty)?;
        if leaves.len() != v.len() {
            return err("a store of a value of another type");
        }
        if let Some(n) = self.lay().vector_of_bits(ty)? {
            let v = self.convert("bitcast", ty, v, &Ty::Int(n))?;
            return self.store_value(&Ty::Int(n), v, p);
        }
        if self.lay().has_vector_of_bits(ty)? {
            let mut v = v.into_iter();
            for (offset, part) in self.parts(ty)? {
                let given = v.by_ref().take(self.leaves(&part)?.len()).collect();
                let at = self.ptr_add_k(p, offset as i64);
                self.store_value(&part, given, at)?;
            }
            return Ok(());
        }
        for (l, x) in leaves.into_iter().zip(v) {
            let off = l.offset as i64;
            if l.ty.is_int() && l.ty != Type::Ptr && !native(l.bits) && l.bits > 1 {
                self.store_bytes(x, p, off, (l.bits as u64).div_ceil(8));
            } else {
                self.store(x, p, off);
            }
        }
        Ok(())
    }

    pub fn gep(&mut self, source: &Ty, base: &Typed, indices: &[Typed]) -> Result<Value, Error> {
        self.gep_wrap(source, base, indices, Wrap::NONE)
    }

    /// [`Self::gep`], the arithmetic of the indices promising `wrap` (that
    /// of `getelementptr inbounds`, `nusw` and `nuw`).
    fn gep_wrap(&mut self, source: &Ty, base: &Typed, indices: &[Typed], wrap: Wrap) -> Result<Value, Error> {
        if matches!(self.lay().resolve(&base.ty)?, Ty::Vector(..)) {
            return err("getelementptr on vectors of pointers is not supported");
        }
        let p = self.scalar_op(base)?;
        let indices: Vec<GepIndex> = indices.iter().map(GepIndex::Operand).collect();
        self.gep_from(source, p, &indices, wrap)
    }

    /// A `getelementptr` whose base or some index is a vector: a vector of
    /// addresses, each computed from its lane of the vectors and from the
    /// scalars (as `@llvm.masked.gather` and `@llvm.masked.scatter` take
    /// them).
    pub fn gep_values(
        &mut self,
        source: &Ty,
        base: &Typed,
        indices: &[Typed],
        wrap: Wrap,
    ) -> Result<Vec<Value>, Error> {
        let mut n = None;
        for t in std::iter::once(&base.ty).chain(indices.iter().map(|i| &i.ty)) {
            if let Ty::Vector(m, _) = self.lay().resolve(t)? {
                n = Some(*m as usize);
            }
        }
        let Some(n) = n else { return Ok(vec![self.gep_wrap(source, base, indices, wrap)?]) };
        let bases = self.typed(base)?;
        // The lanes of each index that is a vector, its scalar otherwise.
        let mut lanes: Vec<Option<(Vec<Value>, u32)>> = vec![];
        for idx in indices {
            lanes.push(match self.lay().resolve(&idx.ty)?.clone() {
                Ty::Vector(m, e) => {
                    let Ty::Int(bits) = self.lay().resolve(&e)?.clone() else {
                        return err("getelementptr with an index that is not an integer");
                    };
                    if bits > 64 {
                        return err("getelementptr with an i128 index");
                    }
                    let v = self.typed(idx)?;
                    if m as usize != n || v.len() != n {
                        return err("getelementptr with vectors of different lengths");
                    }
                    Some((v, bits))
                }
                _ => None,
            });
        }
        let mut out = Vec::with_capacity(n);
        for j in 0..n {
            let p = if bases.len() == n { bases[j] } else { bases[0] };
            let list: Vec<GepIndex> = indices
                .iter()
                .zip(&lanes)
                .map(|(idx, l)| match l {
                    Some((v, bits)) => GepIndex::Lane(v[j], *bits),
                    None => GepIndex::Operand(idx),
                })
                .collect();
            out.push(self.gep_from(source, p, &list, wrap)?);
        }
        Ok(out)
    }

    /// An `alloca` made when the program reaches it, of a size in an `i64`
    /// ([`Late`]).
    fn late_alloca(&mut self, size: Value, align: u64) -> Result<Vec<Value>, Error> {
        let list = match self.dynamic {
            Some(Late::List(list)) => list,
            Some(Late::Stack) => {
                let align = match u32::try_from(align.max(1)) {
                    Ok(align) if align <= 4096 => align,
                    _ => return err("an alloca aligned beyond 4096 bytes, of a size known when the program runs"),
                };
                return Ok(vec![self.push(Inst::Alloca(size, align), Some(Type::Ptr))]);
            }
            None => return err("an alloca whose size is neither a constant nor a value"),
        };
        let align = self.iconst(Type::I64, align.max(1));
        Ok(vec![self.push(Inst::Call(DYNAMIC_ALLOCA.into(), vec![list, size, align], false), Some(Type::Ptr))])
    }

    /// The address `p` plus the offsets of `indices` into `source`. With
    /// `wrap` (`getelementptr inbounds`, `nusw`, `nuw`), each product of an
    /// index by the size of its element promises not to wrap, as LLVM says
    /// of it (`mul nsw`, `shl nsw`), and so does the sum of the offsets
    /// chosen when the program runs while no constant offset came before
    /// the second of them (LLVM promises it of the sums of all of them, in
    /// their order); an index wider than the pointers, which LLVM
    /// truncates first, promises nothing here.
    fn gep_from(&mut self, source: &Ty, p: Value, indices: &[GepIndex], wrap: Wrap) -> Result<Value, Error> {
        let mut off: i64 = 0;
        let mut dynamic: Option<Value> = None;
        let ptr_bits = 8 * self.lay().ptr_bytes as u32;
        // Whether every index chosen when the program runs so far is as
        // wide as the pointers or narrower: its product promises.
        let mut narrow = true;
        let mut cur = source.clone();
        for (k, index) in indices.iter().enumerate() {
            let known = match *index {
                GepIndex::Operand(idx) => {
                    if matches!(self.lay().resolve(&idx.ty)?, Ty::Vector(..)) {
                        return err("getelementptr with vector indices is not supported");
                    }
                    self.const_int(idx)
                }
                GepIndex::Lane(v, bits) => match *self.f.inst(v) {
                    Inst::Iconst(x) => Some(consts::sign_ext(x as i128, bits)),
                    _ => None,
                },
            };
            let (scale, next) = if k == 0 {
                (self.lay().size(source)?, source.clone())
            } else {
                match self.lay().resolve(&cur)?.clone() {
                    Ty::Struct(..) => {
                        let Some(i) = known else {
                            return err("a field of a structure chosen when the program runs");
                        };
                        let (o, t) = self.lay().element(&cur, i as u64)?;
                        off = off.wrapping_add(o as i64);
                        cur = t;
                        continue;
                    }
                    Ty::Array(_, e) | Ty::Vector(_, e) => (self.lay().size(&e)?, (*e).clone()),
                    t => return err(format!("getelementptr into {}", show(&t))),
                }
            };
            cur = next;
            match (known, *index) {
                (Some(i), GepIndex::Lane(..)) => off = off.wrapping_add((i as i64).wrapping_mul(scale as i64)),
                (Some(i), GepIndex::Operand(idx)) => {
                    let bits = match self.lay().resolve(&idx.ty)? {
                        Ty::Int(b) => *b,
                        _ => 64,
                    };
                    let i = consts::sign_ext(i, bits) as i64;
                    off = off.wrapping_add(i.wrapping_mul(scale as i64));
                }
                (None, index) => {
                    let (i, bits) = match index {
                        GepIndex::Operand(idx) => {
                            if self.is_i128(&idx.ty) {
                                return err("getelementptr with an i128 index");
                            }
                            let i = self.scalar_op(idx)?;
                            let bits = match self.lay().resolve(&idx.ty)? {
                                Ty::Int(b) => *b,
                                _ => 64,
                            };
                            (i, bits)
                        }
                        GepIndex::Lane(v, bits) => (v, bits),
                    };
                    let i = self.sext_in(i, bits);
                    narrow &= bits <= ptr_bits;
                    let x = self.bin_k_wrap(i, scale, if bits <= ptr_bits { wrap } else { Wrap::NONE });
                    dynamic = Some(match dynamic {
                        Some(d) => {
                            // The sum of the offsets so far is that of
                            // these two when no constant came before.
                            let w = if off == 0 && narrow { wrap } else { Wrap::NONE };
                            let t = self.ty(d);
                            self.push(Inst::Bin(BinOp::Add, d, x, w), Some(t))
                        }
                        None => x,
                    });
                }
            }
        }
        // `nuw`: each address on the way is further in the same object.
        let wrap = if wrap.nuw() && off >= 0 { Wrap::NUW } else { Wrap::NONE };
        let q = match dynamic {
            Some(d) => self.ptr_add_wrap(p, d, if narrow { wrap } else { Wrap::NONE }),
            None => p,
        };
        Ok(self.ptr_add_k_wrap(q, off, wrap))
    }

    // --- Arithmetic --------------------------------------------------------------------

    pub fn binop(&mut self, op: &str, ty: &Ty, a: Vec<Value>, b: Vec<Value>) -> Result<Vec<Value>, Error> {
        if self.is_i128(ty) {
            return self.i128_bin(op, &a, &b);
        }
        if self.is_fp80(ty) {
            return self.x87_bin(op, &a, &b);
        }
        if let Some(bits) = self.two_words(ty) {
            return self.two_words_bin(op, bits, &a, &b);
        }
        if let Some(bits) = self.many_words(ty) {
            return self.many_words_bin(op, ty, bits, &a, &b);
        }
        // A vector of integers of several words, each on its own.
        if let Some((e, words)) = self.wide_lanes(ty)? {
            let mut out = vec![];
            for (x, y) in a.chunks(words).zip(b.chunks(words)) {
                out.extend(self.binop(op, &e, x.to_vec(), y.to_vec())?);
            }
            return Ok(out);
        }
        let (n, e) = self.lanes(ty)?;
        let sc = self.scalar(&e)?;
        if a.len() != n || b.len() != n {
            return err(format!("{op} of operands of another type than {}", show(ty)));
        }
        let mut out = vec![];
        for (x, y) in a.into_iter().zip(b) {
            out.push(self.bin1(op, sc, x, y)?);
        }
        Ok(out)
    }

    pub fn bin1(&mut self, op: &str, sc: Sc, x: Value, y: Value) -> Result<Value, Error> {
        if let Sc::Int(bits) = sc {
            // The flags of LLVM, of a type of the IR of its width.
            let t = self.ty(x);
            let wrap = if t != Type::Ptr && t.bits() == bits { self.wrap } else { Wrap::NONE };
            let wrapping = |this: &mut Self, op: BinOp| {
                let t = this.ty(x);
                this.push(Inst::Bin(op, x, y, wrap), Some(t))
            };
            let r = match op {
                "add" => wrapping(self, BinOp::Add),
                "sub" => wrapping(self, BinOp::Sub),
                "mul" => wrapping(self, BinOp::Mul),
                "shl" => wrapping(self, BinOp::Shl),
                "and" => return Ok(self.bin(BinOp::And, x, y)),
                "or" => return Ok(self.bin(BinOp::Or, x, y)),
                "xor" => return Ok(self.bin(BinOp::Xor, x, y)),
                "lshr" => return Ok(self.bin(BinOp::LShr, x, y)),
                "udiv" => return Ok(self.bin(BinOp::UDiv, x, y)),
                "urem" => return Ok(self.bin(BinOp::URem, x, y)),
                "ashr" | "sdiv" | "srem" => {
                    let sx = self.sext_in(x, bits);
                    let o = match op {
                        "ashr" => BinOp::AShr,
                        "sdiv" => BinOp::SDiv,
                        _ => BinOp::SRem,
                    };
                    let sy = if o == BinOp::AShr { y } else { self.sext_in(y, bits) };
                    self.bin(o, sx, sy)
                }
                _ => return err(format!("{op} on integers")),
            };
            return Ok(self.canon(r, bits));
        }
        // Done in `float`, and rounded.
        if sc == Sc::Half {
            let (x, y) = (self.widened_half(x), self.widened_half(y));
            let r = self.bin1(op, Sc::F32, x, y)?;
            return Ok(self.rounded_half(r));
        }
        let t = sc.ty();
        if !t.is_float() {
            return err(format!("{op} on pointers"));
        }
        Ok(match op {
            "fadd" => self.bin(BinOp::FAdd, x, y),
            "fsub" => self.bin(BinOp::FSub, x, y),
            "fmul" => self.bin(BinOp::FMul, x, y),
            "fdiv" => self.bin(BinOp::FDiv, x, y),
            "frem" => {
                let name = if t == Type::F32 { "fmodf" } else { "fmod" };
                self.push(Inst::Call(name.into(), vec![x, y], false), Some(t))
            }
            _ => return err(format!("{op} on floats")),
        })
    }

    pub fn icmp_op(&mut self, cond: &str, ty: &Ty, a: Vec<Value>, b: Vec<Value>) -> Result<Vec<Value>, Error> {
        if self.is_i128(ty) {
            return Ok(vec![self.i128_cmp(cond, &a, &b)?]);
        }
        if let Some(bits) = self.two_words(ty) {
            return Ok(vec![self.two_words_cmp(cond, bits, &a, &b)?]);
        }
        if let Some(bits) = self.many_words(ty) {
            return Ok(vec![self.many_words_cmp(cond, bits, &a, &b)?]);
        }
        if let Some((e, words)) = self.wide_lanes(ty)? {
            let mut out = vec![];
            for (x, y) in a.chunks(words).zip(b.chunks(words)) {
                out.extend(self.icmp_op(cond, &e, x.to_vec(), y.to_vec())?);
            }
            return Ok(out);
        }
        let (_, e) = self.lanes(ty)?;
        let sc = self.scalar(&e)?;
        let c = match cond {
            "eq" => ICond::Eq,
            "ne" => ICond::Ne,
            "slt" => ICond::Slt,
            "sle" => ICond::Sle,
            "sgt" => ICond::Sgt,
            "sge" => ICond::Sge,
            "ult" => ICond::Ult,
            "ule" => ICond::Ule,
            "ugt" => ICond::Ugt,
            "uge" => ICond::Uge,
            c => return err(format!("unknown condition {c}")),
        };
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let mask = self.vector_icmp(c, ty, &a, &b);
        self.with_mask(mask, |fx| {
            let mut out = vec![];
            for (x, y) in a.into_iter().zip(b) {
                let (x, y) = match sc {
                    Sc::Int(bits) if signed && !native(bits) => (fx.sext_in(x, bits), fx.sext_in(y, bits)),
                    // A pointer of 32 bits is never negative in the IR.
                    Sc::Ptr if signed && fx.lay().ptr_bytes == 4 => (fx.resize(x, Type::I32), fx.resize(y, Type::I32)),
                    _ => (x, y),
                };
                out.push(fx.icmp(c, x, y));
            }
            Ok(out)
        })
    }

    pub fn fcmp_op(&mut self, cond: &str, x: Value, y: Value) -> Result<Value, Error> {
        let ordered = |s: &mut Self, c: FCond| s.fcmp(c, x, y);
        Ok(match cond {
            "false" => self.iconst(Type::I8, 0),
            "true" => self.iconst(Type::I8, 1),
            "oeq" => ordered(self, FCond::Eq),
            "ogt" => ordered(self, FCond::Gt),
            "oge" => ordered(self, FCond::Ge),
            "olt" => ordered(self, FCond::Lt),
            "ole" => ordered(self, FCond::Le),
            "une" => ordered(self, FCond::Ne),
            "one" => {
                let l = self.fcmp(FCond::Lt, x, y);
                let g = self.fcmp(FCond::Gt, x, y);
                self.bin(BinOp::Or, l, g)
            }
            "ueq" => {
                let l = self.fcmp(FCond::Lt, x, y);
                let g = self.fcmp(FCond::Gt, x, y);
                let o = self.bin(BinOp::Or, l, g);
                self.not1(o)
            }
            "ord" => {
                let a = self.fcmp(FCond::Eq, x, x);
                let b = self.fcmp(FCond::Eq, y, y);
                self.bin(BinOp::And, a, b)
            }
            "uno" => {
                let a = self.fcmp(FCond::Ne, x, x);
                let b = self.fcmp(FCond::Ne, y, y);
                self.bin(BinOp::Or, a, b)
            }
            "ugt" | "uge" | "ult" | "ule" => {
                let c = match cond {
                    "ugt" => FCond::Le,
                    "uge" => FCond::Lt,
                    "ult" => FCond::Ge,
                    _ => FCond::Gt,
                };
                let o = self.fcmp(c, x, y);
                self.not1(o)
            }
            c => return err(format!("unknown condition {c}")),
        })
    }

    /// Whether a type is an integer wider than 64 bits other than `i128`:
    /// see [`Layout::leaves`].
    pub(crate) fn is_wide(&self, ty: &Ty) -> bool {
        matches!(self.lay().resolve(ty), Ok(Ty::Int(b)) if *b > 64 && *b != 128)
    }

    /// `zext`, `sext` and `trunc` to or from an integer wider than 64 bits:
    /// the words kept, the last one cut to its width, and zeros or the sign
    /// above.
    pub(crate) fn wide_convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        let ints = |t: &Ty| matches!(self.lay().resolve(t), Ok(Ty::Int(_)));
        if !matches!(op, "zext" | "sext" | "trunc") || !ints(from) || !ints(to) {
            return err(format!("`{op}` from {} to {} is not supported", show(from), show(to)));
        }
        let (mut v, mut above) = (v, None);
        if op == "sext" {
            let last = v.len() - 1;
            let bits = self.leaves(from)?[last].bits;
            let x = self.sext_in(v[last], bits);
            v[last] = self.sresize(x, Type::I64);
            above = Some(self.bin_k(BinOp::AShr, v[last], 63));
        }
        let mut out = vec![];
        for (i, l) in self.leaves(to)?.into_iter().enumerate() {
            out.push(match v.get(i).or(above.as_ref()) {
                Some(&x) => {
                    let x = self.resize(x, l.ty);
                    self.canon(x, l.bits)
                }
                None => self.zero(l.ty),
            });
        }
        Ok(out)
    }

    /// A `bitcast` between a vector of more than 64 booleans and the integer
    /// of its bits, whose words have 64 of them each, the lowest first; `None`
    /// for another one.
    fn wide_flags(&mut self, from: &Ty, v: &[Value], to: &Ty) -> Result<Option<Vec<Value>>, Error> {
        let flags = |t: &Ty| Ok(self.lay().vector_of_bits(t)?.filter(|n| *n > 64));
        let word = |t: &Ty| matches!(self.lay().resolve(t), Ok(Ty::Int(_)));
        let (gather, n) = match (flags(from)?, flags(to)?) {
            (Some(n), None) if word(to) => (true, n as usize),
            (None, Some(n)) if word(from) => (false, n as usize),
            _ => return Ok(None),
        };
        // The first element is the lowest bit, or the highest one on a
        // big-endian target.
        let big = self.lay().order == ByteOrder::Big;
        let place = |i: usize| if big { n - 1 - i } else { i };
        if !gather {
            let bit = |fx: &mut Self, i: usize| {
                let x = fx.resize(v[place(i) / 64], Type::I64);
                let x = fx.bin_k(BinOp::LShr, x, place(i) as u64 % 64);
                let x = fx.bin_k(BinOp::And, x, 1);
                fx.resize(x, Type::I8)
            };
            return Ok(Some((0..n).map(|i| bit(self, i)).collect()));
        }
        let leaves = self.leaves(to)?;
        let mut words: Vec<Value> = leaves.iter().map(|_| self.iconst(Type::I64, 0)).collect();
        for (i, &x) in v.iter().enumerate() {
            let x = self.resize(x, Type::I64);
            let x = self.bin_k(BinOp::And, x, 1);
            let x = self.bin_k(BinOp::Shl, x, place(i) as u64 % 64);
            let word = place(i) / 64;
            words[word] = self.bin(BinOp::Or, words[word], x);
        }
        Ok(Some(leaves.iter().zip(words).map(|(l, w)| self.resize(w, l.ty)).collect()))
    }

    /// A conversion (`trunc`, `zext`, `bitcast`...) of a value of type `from`.
    pub fn convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        if op != "bitcast" && (self.is_half(from)? || self.is_half(to)?) {
            return self.half_convert(op, from, v, to);
        }
        if op != "bitcast" && (self.is_fp80(from) || self.is_fp80(to)) {
            return self.x87_convert(op, from, v, to);
        }
        if op == "bitcast"
            && let Some(r) = self.wide_flags(from, &v, to)?
        {
            return Ok(r);
        }
        // The bits of a wide integer as another type of this size: through
        // memory, where it fills its bytes.
        let words = |t: &Ty| !matches!(self.lay().resolve(t), Ok(Ty::Int(b)) if b % 8 != 0);
        let same_size = |s: &Self| Ok::<_, Error>(s.lay().store_size(from)? == s.lay().store_size(to)?);
        let fp80 = self.is_fp80(from) || self.is_fp80(to);
        let bits_of = op == "bitcast" && (fp80 || words(from) && words(to) && same_size(self)?);
        if (self.is_wide(from) || self.is_wide(to)) && !bits_of {
            return self.wide_convert(op, from, v, to);
        }
        if op == "bitcast" || op == "addrspacecast" {
            let (fl, tl) = (self.leaves(from)?, self.leaves(to)?);
            // The same leaves at the same places (the low half of an `i128`
            // is the second on a big-endian target).
            let same = |(a, b): (&Leaf, &Leaf)| a.ty == b.ty && a.bits == b.bits && a.offset == b.offset;
            if fl.len() == tl.len() && fl.iter().zip(&tl).all(same) {
                return Ok(v);
            }
            if let ([a], [b]) = (fl.as_slice(), tl.as_slice())
                && a.ty.bits() == b.ty.bits()
                && native(a.bits.max(8))
                && native(b.bits.max(8))
            {
                return Ok(vec![self.cast(CastOp::Bitcast, v[0], b.ty)]);
            }
            // A vector of booleans and the integer of its bits.
            let flags = |ls: &[Leaf]| ls.iter().all(|l| l.bits == 1);
            // The first element is the lowest bit, or the highest one on a
            // big-endian target.
            let big = self.lay().order == ByteOrder::Big;
            let bit = |i: usize, n: usize| if big { (n - 1 - i) as u64 } else { i as u64 };
            if let ([x], true) = (tl.as_slice(), flags(&fl)) {
                let mut acc = self.iconst(Type::I64, 0);
                for (i, &b) in v.iter().enumerate() {
                    let b = self.resize(b, Type::I64);
                    let b = self.bin_k(BinOp::And, b, 1);
                    let b = self.bin_k(BinOp::Shl, b, bit(i, v.len()));
                    acc = self.bin(BinOp::Or, acc, b);
                }
                let r = self.resize(acc, abi::bits_of(x.ty));
                return Ok(vec![if x.ty.is_float() { self.cast(CastOp::Bitcast, r, x.ty) } else { r }]);
            }
            if let ([_], true) = (fl.as_slice(), flags(&tl)) {
                let t = self.ty(v[0]);
                let x = if t.is_float() { self.cast(CastOp::Bitcast, v[0], abi::bits_of(t)) } else { v[0] };
                let x = self.resize(x, Type::I64);
                let mut out = vec![];
                for i in 0..tl.len() {
                    let b = self.bin_k(BinOp::LShr, x, bit(i, tl.len()));
                    let b = self.bin_k(BinOp::And, b, 1);
                    out.push(self.resize(b, Type::I8));
                }
                return Ok(out);
            }
            // Through memory: the bytes of one type read as the other.
            let s = self.spill(from, &v)?;
            return self.load_value(to, s);
        }
        if self.is_i128(from) || self.is_i128(to) {
            return self.i128_convert(op, from, v, to);
        }
        // Vectors of integers of several words, each on its own.
        let (n, fe) = self.lanes(from)?;
        let (m, te) = self.lanes(to)?;
        if n == m && (self.wide_lanes(from)?.is_some() || self.wide_lanes(to)?.is_some()) {
            let mut out = vec![];
            for x in v.chunks(self.leaves(&fe)?.len()) {
                out.extend(self.convert(op, &fe, x.to_vec(), &te)?);
            }
            return Ok(out);
        }
        let (n, fe) = self.lanes(from)?;
        let (_, te) = self.lanes(to)?;
        let (fs, ts) = (self.scalar(&fe)?, self.scalar(&te)?);
        if v.len() != n {
            return err(format!("{op} of a value of another type than {}", show(from)));
        }
        let mut out = vec![];
        for x in v {
            out.push(self.convert1(op, fs, ts, x)?);
        }
        Ok(out)
    }

    pub fn convert1(&mut self, op: &str, fs: Sc, ts: Sc, x: Value) -> Result<Value, Error> {
        let tt = ts.ty();
        Ok(match (op, fs, ts) {
            ("trunc", Sc::Int(_), Sc::Int(tb)) => {
                let r = self.resize(x, tt);
                self.canon(r, tb)
            }
            ("zext", Sc::Int(_), Sc::Int(_)) => self.resize(x, tt),
            ("sext", Sc::Int(fb), Sc::Int(tb)) => {
                let s = self.sext_in(x, fb);
                let r = self.sresize(s, tt);
                self.canon(r, tb)
            }
            ("fptrunc", Sc::F64, Sc::F32) => self.cast(CastOp::FTrunc, x, Type::F32),
            ("fpext", Sc::F32, Sc::F64) => self.cast(CastOp::FExt, x, Type::F64),
            ("fptrunc" | "fpext", a, b) if a == b => x,
            ("fptosi" | "fptoui", Sc::F32 | Sc::F64, Sc::Int(tb)) => {
                let o = if op == "fptosi" { CastOp::FToSI } else { CastOp::FToUI };
                // Through 64 bits for odd widths, so that the conversion saturates
                // at least where the result fits.
                if native(tb) {
                    self.cast(o, x, tt)
                } else {
                    let r = self.cast(o, x, Type::I64);
                    let r = self.resize(r, tt);
                    self.canon(r, tb)
                }
            }
            ("sitofp", Sc::Int(fb), Sc::F32 | Sc::F64) => {
                let s = self.sext_in(x, fb);
                self.cast(CastOp::SIToF, s, tt)
            }
            ("uitofp", Sc::Int(fb), Sc::F32 | Sc::F64) => {
                let s = if fb == 1 { self.resize(x, Type::I32) } else { x };
                self.cast(CastOp::UIToF, s, tt)
            }
            ("ptrtoint" | "ptrtoaddr", Sc::Ptr, Sc::Int(tb)) => {
                let i = self.cast(CastOp::Bitcast, x, Type::I64);
                let r = self.resize(i, tt);
                self.canon(r, tb)
            }
            ("inttoptr", Sc::Int(_), Sc::Ptr) => {
                let i = self.resize(x, Type::I64);
                self.cast(CastOp::Bitcast, i, Type::Ptr)
            }
            _ => return err(format!("{op} from {fs:?} to {ts:?} is not supported")),
        })
    }

    // --- Calls -------------------------------------------------------------------------

    pub(crate) fn call(
        &mut self,
        ret: &Ty,
        ret_attrs: &ParamAttrs,
        sig: &Option<(Vec<Ty>, bool)>,
        callee: &Operand,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        if let Operand::Asm(asm) = callee {
            return self.inline_asm(ret, asm, args);
        }
        let mut known = None;
        if let Operand::Const(Const::Global(n)) = callee {
            if n.starts_with("llvm.") {
                return self.intrinsic(n, ret, args);
            }
            known = self.cx.funcs.get(n.as_str()).copied();
        }
        if self.cx.abi == Abi::Wasm
            && let Some(f) = known
            && let Some(r) = self.call_of_another_type(f, ret, ret_attrs, sig, callee, args)?
        {
            return Ok(r);
        }
        let mut conv = Conv::C;
        if let Some(a) = ret_attrs.unsupported.as_ref().filter(|a| !keeps_more(a)) {
            match other_convention(self.lay(), a, ret, args.iter().map(|a| (&a.ty, &a.attrs))) {
                Some(c) => conv = c,
                None => return err(format!("calls `{a}` are not supported")),
            }
        }
        if ret_attrs.swiftcc {
            return self.swift_call(ret, known, callee, args);
        }
        let (nfixed, variadic) = match sig {
            Some((ps, va)) => (ps.len(), *va),
            None => (args.len(), false),
        };
        // Of another type than its declaration, it is called by its address.
        if let (true, Some(f)) = (variadic, known) {
            self.cx.fixed.borrow_mut().insert(symbol(&f.name), false);
        }
        let abi = self.cx.abi;
        // ARMv7: a call of a function with variable arguments follows the
        // base standard, its named arguments too.
        let base = abi.arm_base(variadic);
        let lay = self.lay();
        let same = |a: &Ty, b: &Ty| a == b || matches!((lay.resolve(a), lay.resolve(b)), (Ok(x), Ok(y)) if x == y);
        let direct = known.filter(|f| {
            f.params.len() == nfixed
                && f.varargs == variadic
                && same(&f.ret, ret)
                && f.params.iter().zip(args).all(|(p, a)| same(&p.ty, &a.ty))
        });
        // The callee, then the arguments.
        let target = match (direct, callee) {
            // By the name the call has, which may be another one of `f`.
            (Some(f), Operand::Const(Const::Global(n))) if !f.varargs || f.is_declaration() || abi == Abi::Wasm => {
                Err(symbol(n))
            }
            _ => Ok(self.operand(&Ty::Ptr, callee)?.first().copied().ok_or(Error::new(0, "no callee"))?),
        };
        // Apple Silicon: the backend puts the variable arguments of a call
        // by name to a function of another module on the stack itself.
        let mut told = matches!((&target, direct), (Err(_), Some(f)) if f.is_declaration() && f.varargs);
        // The address of a result that goes through memory comes first.
        let demoted = abi::through_memory(self.lay(), ret, base)?;
        let mut types: Vec<Ty> = vec![];
        let mut passes = vec![];
        let mut first_attrs = None;
        if demoted {
            let address = result_address(ret);
            types.push(address.ty);
            passes.push(Pass::Leaves(self.leaves(&Ty::Ptr)?));
            first_attrs = Some(address.attrs);
        }
        // For each argument, how many values LLVM divides it into; how many
        // are not among the variable ones; the attributes of each.
        let mut counts = vec![];
        let mut fixed = passes.len();
        let mut all_attrs = vec![ParamAttrs::default(); passes.len()];
        for (i, a) in args.iter().enumerate() {
            let attrs = match direct {
                Some(f) if i < f.params.len() => {
                    let d = &f.params[i].attrs;
                    ParamAttrs {
                        elementtype: None,
                        byval: d.byval.clone().or(a.attrs.byval.clone()),
                        sret: d.sret.clone().or(a.attrs.sret.clone()),
                        signext: d.signext || a.attrs.signext,
                        zeroext: d.zeroext || a.attrs.zeroext,
                        inreg: d.inreg || a.attrs.inreg,
                        swiftself: d.swiftself || a.attrs.swiftself,
                        swifterror: d.swifterror || a.attrs.swifterror,
                        swiftcc: false,
                        noalias: false,
                        nonnull: false,
                        align: a.attrs.align.max(d.align),
                        unsupported: d.unsupported.clone().or(a.attrs.unsupported.clone()),
                    }
                }
                _ => a.attrs.clone(),
            };
            let variable = i >= nfixed || (variadic && abi == Abi::WinA64);
            let of = abi::parts(self.lay(), &a.ty, base)?;
            for ty in &of {
                passes.push(if abi.words32() {
                    abi32::pass(self.lay(), ty, &attrs, i >= nfixed, base)?
                } else {
                    abi::pass(self.lay(), ty, &attrs, variable.then_some(told))?
                });
                all_attrs.push(attrs.clone());
            }
            if i < nfixed {
                fixed = passes.len();
            }
            counts.push(of.len());
            types.extend(of);
            if first_attrs.is_none() {
                first_attrs = Some(attrs);
            }
        }
        let types: Vec<&Ty> = types.iter().collect();
        let sret_arg = first_attrs.as_ref().is_some_and(|a| a.sret.is_some());
        // The backend counts the named arguments from the first: not when
        // one of them is kept out of the registers left, which dummy
        // arguments fill then. The variable ones say where they go.
        if told && abi == Abi::Apple64 {
            let mut trial = passes.clone();
            abi::settle(self.lay(), &types, &mut trial, sret_arg)?;
            if trial.iter().any(|p| matches!(p, Pass::Stack(_))) {
                told = false;
                for ((ty, attrs), pass) in types.iter().zip(&all_attrs).zip(&mut passes).skip(fixed) {
                    *pass = abi::pass(self.lay(), ty, attrs, Some(false))?;
                }
            }
        }
        abi::halves(&mut passes, fixed)?;
        let ours = known.is_some_and(is_ours);
        if !ours {
            check_shared(self.lay(), "a call", types.iter().copied(), ret, base)?;
        }
        abi::settle_sysv(self.lay(), &types, &mut passes, !ours)?;
        abi::settle(self.lay(), &types, &mut passes, sret_arg)?;
        abi::align(self.lay(), &types, &mut passes, fixed)?;
        let mut pieces = vec![];
        let mut values = vec![];
        let mut named = 0;
        // The first half of the doubleword of a pair, until the second.
        let mut half: Option<(Type, Value)> = None;
        // WebAssembly: the variable arguments, in a buffer (the alignment of
        // each and its pieces, then the values of all the pieces).
        let (mut variable, mut in_buffer) = (vec![], vec![]);
        // The values of the arguments, one list for each of `types`.
        let mut given = vec![];
        let result = match demoted {
            true => {
                let (size, align) = (self.lay().size(ret)?, self.lay().align(ret)?);
                let to = self.slot(size, align.max(8))?;
                given.push(vec![to]);
                Some(to)
            }
            false => None,
        };
        for (a, &count) in args.iter().zip(&counts) {
            let mut vs = self.operand(&a.ty, &a.value)?.into_iter();
            let first = given.len();
            for ty in &types[first..first + count] {
                let n = if count == 1 { vs.len() } else { self.leaves(ty)?.len() };
                given.push(vs.by_ref().take(n).collect());
            }
        }
        for (i, ((ty, vs), pass)) in types.iter().zip(given).zip(&passes).enumerate() {
            if abi == Abi::Wasm && i >= fixed {
                let align = if matches!(pass, Pass::Copy { .. }) { 4 } else { self.lay().align(ty)? };
                variable.push((align, pass.pieces().iter().map(|p| p.ty).collect()));
                in_buffer.extend(self.lower_arg(pass, ty, vs)?);
                continue;
            }
            match pass {
                Pass::Pair { image, second: Some(_), .. } => half = Some((*image, vs[0])),
                Pass::Pair { image, second: None, .. } => values.push(self.doubleword(*image, vs[0], None)),
                Pass::Joined => {
                    let (image, hi) = half.take().expect("the first half before");
                    values.push(self.doubleword(image, hi, Some(vs[0])));
                }
                _ => values.extend(self.lower_arg(pass, ty, vs)?),
            }
            pieces.extend(pass.pieces());
            if i < fixed {
                named = pieces.len();
            }
        }
        if abi == Abi::Wasm && variadic {
            let (offsets, size) = abi::buffer(&variable);
            let buffer = if size == 0 { self.zero(Type::Ptr) } else { self.slot(size, 16)? };
            for (v, offset) in in_buffer.into_iter().zip(offsets) {
                let v = if matches!(self.ty(v), Type::I8 | Type::I16) { self.resize(v, Type::I32) } else { v };
                self.store(v, buffer, offset as i64);
            }
            values.push(buffer);
            pieces.extend(Pass::Leaves(self.leaves(&Ty::Ptr)?).pieces());
        }
        let sret = match abi {
            Abi::I386 => sret_arg,
            _ => sret_first(abi, first_attrs.as_ref(), &pieces),
        };
        if told && abi == Abi::Apple64 {
            let name = direct.map(|f| symbol(&f.name)).unwrap_or_default();
            self.cx.variadic.borrow_mut().insert(name, named - sret as usize);
        }
        let placed = match abi.words32() {
            true => abi32::place(self.lay(), &types, &passes, fixed, base, false)?,
            false => {
                abi::check_packed(abi, &pieces)?;
                abi::place(abi, &pieces, false, sret)
            }
        };
        let mut call_args: Vec<Option<Value>> = vec![None; placed.types.len()];
        for (k, v) in values.into_iter().enumerate() {
            call_args[placed.order[k]] = Some(v);
        }
        for &(i, t) in &placed.pads {
            call_args[i] = Some(self.zero(t));
        }
        let call_args: Vec<Value> = call_args.into_iter().map(|v| v.expect("every argument placed")).collect();
        // Where it writes its result: where this function writes its own?
        let ours = !demoted
            && self.sret.is_some()
            && args.first().is_some_and(|a| a.attrs.sret.is_some())
            && call_args.get(placed.order.first().copied().unwrap_or(0)).copied() == self.sret;
        let sret_ret =
            abi.returns_sret() && (demoted || *ret == Ty::Void && args.iter().any(|a| a.attrs.sret.is_some()));
        let form = {
            let d = direct.map(|f| &f.ret_attrs);
            let attrs = ParamAttrs {
                signext: ret_attrs.signext || d.is_some_and(|d| d.signext),
                zeroext: ret_attrs.zeroext || d.is_some_and(|d| d.zeroext),
                inreg: ret_attrs.inreg || d.is_some_and(|d| d.inreg),
                ..ParamAttrs::default()
            };
            // Nothing extends the integer it gives, and this function says
            // that its own is: it has that left to do.
            let extended = |a: &ParamAttrs| a.signext || a.zeroext;
            if self.extends && matches!(ret, Ty::Int(_)) && !extended(&attrs) {
                self.f.siblings = ryvex_ir::Siblings::Never;
            }
            match abi.words32() {
                _ if demoted => None,
                true => abi32::ret_form(self.lay(), ret, &attrs, base)?,
                false => abi::ret_form(self.lay(), ret, &attrs)?,
            }
        };
        let (rt, extra) = match demoted {
            _ if sret_ret => (Some(Type::Ptr), vec![]),
            true => (None, vec![]),
            false => abi::results(self.lay(), ret, form)?,
        };
        // A direct call to a function of the module passes what it takes, in
        // its convention.
        let target = match target {
            Err(name) if conv != direct.map_or(conv, |f| self.convention_of(f)) => {
                Ok(self.push(Inst::Addr(name), Some(Type::Ptr)))
            }
            Err(name) => match direct.and_then(|f| self.cx.sigs.get(f.name.as_str())) {
                Some(Ok(s)) if !direct.is_some_and(|f| f.is_declaration()) => {
                    if s.placed.types == placed.types && s.ret == rt && s.extra == extra && s.sret == sret {
                        Err(name)
                    } else {
                        Ok(self.push(Inst::Addr(name), Some(Type::Ptr)))
                    }
                }
                _ => Err(name),
            },
            t => t,
        };
        let call = match (conv, target) {
            (Conv::C, Err(name)) => {
                *self.cx.fixed.borrow_mut().entry(name.clone()).or_insert(true) &= !variadic;
                self.push(Inst::Call(name, call_args, sret), rt)
            }
            (Conv::C, Ok(p)) => self.push(Inst::CallInd(p, call_args, sret), rt),
            (conv, Err(name)) => self.push(Inst::CallAs(conv, Callee::Symbol(name), call_args, sret), rt),
            (conv, Ok(p)) => self.push(Inst::CallAs(conv, Callee::Value(p), call_args, sret), rt),
        };
        if sret_ret && ours {
            self.given_back = Some(call);
        }
        // A call of memcpy, memmove or memset by name says what the `align`
        // of its pointers tells of their addresses, as the expansion of
        // `llvm.memcpy` reads it: the least, nothing when one says nothing.
        if let Inst::Call(name, ..) = self.f.inst(call)
            && ryvex_ir::MEMORY_FUNCTIONS.contains(&name.as_str())
        {
            let pointers = if name == "memset" { 1 } else { 2 };
            let align = args.iter().take(pointers).map(|a| a.attrs.align).min().unwrap_or(0);
            if align > 1 && align.is_power_of_two() && args.len() >= pointers {
                self.f.set_align(call, align.min(1 << 16) as u32);
            }
        }
        let mut out = vec![];
        if rt.is_some() && !sret_ret {
            out.push(call);
        }
        for (n, &t) in extra.iter().enumerate() {
            out.push(self.push(Inst::Result(call, n as u32 + 1), Some(t)));
        }
        // An `invoke`: the call ends its block, what follows runs when it returns.
        if let Some(landing) = self.unwind.take() {
            let next = self.f.add_block();
            self.f.blocks[self.cur.index()].term = Term::Invoke(next, landing);
            self.cur = next;
        }
        if let Some(from) = result {
            return self.load_value(ret, from);
        }
        if form == Some(RetForm::X87) {
            return self.x87_result();
        }
        if !sret_ret && !out.is_empty() {
            if let Some(form) = form {
                out = self.unform_result(ret, form, out)?;
                if matches!(form, RetForm::Widened { .. }) {
                    return Ok(out);
                }
            }
            out = self.wire_back(ret, out)?;
        }
        Ok(out)
    }

    /// The results of the function, in the order they cross a call, in the
    /// form its convention gives them.
    fn form_result(&mut self, ty: &Ty, form: RetForm, vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        Ok(match form {
            RetForm::X87 => unreachable!("loaded in st0 by the return"),
            RetForm::Widened { signed, bits, to } => vec![self.widen(vals[0], signed, bits, to)],
            RetForm::Upper => {
                let leaves = self.leaves(ty)?;
                let wire = self.lay().wire(&leaves);
                let mut out = vec![];
                for (&v, i) in vals.iter().zip(wire) {
                    let l = leaves[i];
                    out.push(if l.ty.is_int() && l.ty != Type::Ptr {
                        let v = self.resize(v, Type::I64);
                        if l.bits < 64 { self.bin_k(BinOp::Shl, v, 64 - l.bits as u64) } else { v }
                    } else {
                        v
                    });
                }
                out
            }
            RetForm::Packed { inreg } => {
                let mut out = vec![];
                for (image, places) in abi::packed(self.lay(), ty, inreg)? {
                    out.push(match places[..] {
                        [a, b] => self.doubleword(image, vals[a], Some(vals[b])),
                        [a] if self.ty(vals[a]).bits() < image.bits() => self.doubleword(image, vals[a], None),
                        [a] => vals[a],
                        _ => unreachable!("a doubleword of one or two values"),
                    });
                }
                out
            }
            RetForm::Bits => vals
                .into_iter()
                .map(|v| {
                    let t = self.ty(v);
                    if t.is_float() { self.cast(CastOp::Bitcast, v, abi::bits_of(t)) } else { v }
                })
                .collect(),
            RetForm::FloatPairs => vals.chunks(2).map(|c| self.float_pair(c)).collect(),
            RetForm::Whole => {
                let vt = abi::whole(self.lay(), ty).expect("a vector of 16 or 32 bytes");
                vec![self.pack(vt, &vals)]
            }
            RetForm::Halves => {
                let half = abi::vector32(self.lay(), ty).expect("a vector of 32 bytes").half();
                let (lo, hi) = vals.split_at(vals.len() / 2);
                vec![self.pack(half, lo), self.pack(half, hi)]
            }
            RetForm::Neon => {
                let members = abi::neon(self.lay(), ty).expect("vectors");
                self.neon_registers(&members, &vals)
            }
            RetForm::FloatVectors => {
                let vectors = abi::float_pairs(self.lay(), ty)?;
                let leaves = self.leaves(ty)?;
                let groups = abi::sse_values(self.lay(), ty)?;
                groups
                    .iter()
                    .map(|(g, _)| match vectors.iter().any(|v| v.0 == leaves[g[0]].offset) {
                        true => self.sse_register(&vals[g[0]..g[0] + g.len()]),
                        false => vals[g[0]],
                    })
                    .collect()
            }
            RetForm::HalfXmm => vec![self.iconst(Type::I32, 0), vals[0]],
            RetForm::LowXmm => vec![self.iconst(Type::I32, 0), self.sse_register(&vals)],
            RetForm::Separate => {
                let mut out = vals;
                out.insert(1, self.fconst(Type::F64, 0.0));
                out
            }
            RetForm::FloatFirst => {
                let mut out = vals;
                let float = out.iter().position(|&v| self.ty(v).is_float()).expect("a float");
                out[..=float].rotate_right(1);
                out
            }
            RetForm::Xmm { parts } => {
                let leaves = self.leaves(ty)?;
                let mut out = vec![];
                for q in 0..2 * parts {
                    let inside: Vec<(Leaf, Value)> =
                        leaves.iter().copied().zip(vals.iter().copied()).filter(|(l, _)| l.offset / 8 == q).collect();
                    if let [(l, v)] = inside[..]
                        && l.ty == Type::F64
                    {
                        out.push(v);
                        continue;
                    }
                    let mut word = self.iconst(Type::I64, 0);
                    for (l, v) in inside {
                        let v = match l.ty {
                            Type::F32 => self.cast(CastOp::Bitcast, v, Type::I32),
                            Type::F64 => self.cast(CastOp::Bitcast, v, Type::I64),
                            Type::Ptr => v,
                            _ => self.canon(v, l.bits),
                        };
                        let v = self.resize(v, Type::I64);
                        let v = if l.offset % 8 == 0 { v } else { self.bin_k(BinOp::Shl, v, l.offset % 8 * 8) };
                        word = self.bin(BinOp::Or, word, v);
                    }
                    out.push(self.cast(CastOp::Bitcast, word, Type::F64));
                }
                out
            }
        })
    }

    /// The two `float`s of the bits of a `double`, the one of its low half
    /// first: the opposite of [`Fx::float_pair`].
    pub(crate) fn float_halves(&mut self, v: Value) -> [Value; 2] {
        let w = self.cast(CastOp::Bitcast, v, Type::I64);
        let h = self.bin_k(BinOp::LShr, w, 32);
        [w, h].map(|x| {
            let i = self.resize(x, Type::I32);
            self.cast(CastOp::Bitcast, i, Type::F32)
        })
    }

    /// Two `float`s as the `double` of their bits, the first in its low
    /// half (s0 and s1 in d0; the low half of an xmm register); one alone
    /// as itself.
    pub(crate) fn float_pair(&mut self, c: &[Value]) -> Value {
        let [lo, hi] = c[..] else { return c[0] };
        let bits = |s: &mut Self, v: Value| {
            let i = s.cast(CastOp::Bitcast, v, Type::I32);
            s.resize(i, Type::I64)
        };
        let l = bits(self, lo);
        let h = bits(self, hi);
        let h = self.bin_k(BinOp::Shl, h, 32);
        let w = self.bin(BinOp::Or, l, h);
        self.cast(CastOp::Bitcast, w, Type::F64)
    }

    /// The results of a call, from the form of the convention to the
    /// values of their type.
    fn unform_result(&mut self, ty: &Ty, form: RetForm, vals: Vec<Value>) -> Result<Vec<Value>, Error> {
        Ok(match form {
            RetForm::X87 => unreachable!("stored from st0 by the call"),
            RetForm::Widened { bits, .. } => {
                let v = self.resize(vals[0], container(bits));
                vec![self.canon(v, bits)]
            }
            RetForm::Upper => {
                let leaves = self.leaves(ty)?;
                let wire = self.lay().wire(&leaves);
                let mut out = vec![];
                for (&v, i) in vals.iter().zip(wire) {
                    let l = leaves[i];
                    out.push(if l.ty.is_int() && l.ty != Type::Ptr {
                        let v = if l.bits < 64 { self.bin_k(BinOp::LShr, v, 64 - l.bits as u64) } else { v };
                        self.resize(v, l.ty)
                    } else {
                        v
                    });
                }
                out
            }
            RetForm::Packed { inreg } => {
                let leaves = self.leaves(ty)?;
                let mut out = vec![None; leaves.len()];
                let wire: Vec<Type> = self.lay().wire(&leaves).into_iter().map(|i| leaves[i].ty).collect();
                for ((image, places), &w) in abi::packed(self.lay(), ty, inreg)?.iter().zip(&vals) {
                    match places[..] {
                        [a, b] => {
                            let (hi, lo) = self.unpair(w, wire[a], Some(wire[b]));
                            out[a] = Some(hi);
                            out[b] = lo;
                        }
                        [a] if wire[a].bits() < image.bits() => out[a] = Some(self.unpair(w, wire[a], None).0),
                        [a] => out[a] = Some(w),
                        _ => unreachable!("a doubleword of one or two values"),
                    }
                }
                out.into_iter().map(|v| v.expect("every leaf")).collect()
            }
            RetForm::Bits => {
                let leaves = self.leaves(ty)?;
                let mut out = vec![];
                for (v, l) in vals.into_iter().zip(leaves) {
                    out.push(if l.ty.is_float() { self.cast(CastOp::Bitcast, v, l.ty) } else { v });
                }
                out
            }
            RetForm::Whole => self.unpack(vals[0]),
            RetForm::Halves => {
                let mut out = self.unpack(vals[0]);
                out.extend(self.unpack(vals[1]));
                out
            }
            RetForm::Neon => {
                let members = abi::neon(self.lay(), ty).expect("vectors");
                self.neon_elements(&members, &vals)
            }
            RetForm::FloatVectors => {
                let vectors = abi::float_pairs(self.lay(), ty)?;
                let leaves = self.leaves(ty)?;
                let mut out = vec![];
                for ((g, _), &v) in abi::sse_values(self.lay(), ty)?.iter().zip(&vals) {
                    if vectors.iter().any(|v| v.0 == leaves[g[0]].offset) {
                        out.extend(self.sse_lanes(leaves[g[0]].ty, g.len(), v));
                    } else {
                        out.push(v);
                    }
                }
                out
            }
            RetForm::HalfXmm => vec![vals[1]],
            RetForm::LowXmm => self.sse_elements(ty, vals[1])?,
            RetForm::Separate => {
                let mut out = vals;
                out.remove(1);
                out
            }
            RetForm::FloatFirst => {
                let mut out = vals;
                let float = self.leaves(ty)?.iter().position(|l| l.ty.is_float()).expect("a float");
                out[..=float].rotate_left(1);
                out
            }
            RetForm::Xmm { .. } => {
                let mut out = vec![];
                for l in self.leaves(ty)? {
                    let word = vals[(l.offset / 8) as usize];
                    if l.ty == Type::F64 {
                        out.push(word);
                        continue;
                    }
                    let w = self.cast(CastOp::Bitcast, word, Type::I64);
                    let w = if l.offset % 8 == 0 { w } else { self.bin_k(BinOp::LShr, w, l.offset % 8 * 8) };
                    out.push(if l.ty == Type::F32 {
                        let i = self.resize(w, Type::I32);
                        self.cast(CastOp::Bitcast, i, Type::F32)
                    } else if l.ty == Type::Ptr {
                        self.resize(w, l.ty)
                    } else {
                        let v = self.resize(w, l.ty);
                        self.canon(v, l.bits)
                    });
                }
                out
            }
            RetForm::FloatPairs => {
                let mut out = vec![];
                for v in vals {
                    if self.ty(v) == Type::F32 {
                        out.push(v);
                        continue;
                    }
                    out.extend(self.float_halves(v));
                }
                out
            }
        })
    }

    /// The doubleword of SPARC64 of two halves of 32 bits (an `i32` or a
    /// `float`), the first in its upper bits, as a value of type `image`.
    fn doubleword(&mut self, image: Type, hi: Value, lo: Option<Value>) -> Value {
        let bits = |s: &mut Self, v: Value| {
            let v = if s.ty(v) == Type::F32 { s.cast(CastOp::Bitcast, v, Type::I32) } else { v };
            s.resize(v, Type::I64)
        };
        let h = bits(self, hi);
        let mut w = self.bin_k(BinOp::Shl, h, 32);
        if let Some(lo) = lo {
            let l = bits(self, lo);
            w = self.bin(BinOp::Or, w, l);
        }
        if image == Type::F64 { self.cast(CastOp::Bitcast, w, Type::F64) } else { w }
    }

    /// The opposite of [`Fx::doubleword`]: the halves of a doubleword, of the
    /// types given.
    fn unpair(&mut self, w: Value, first: Type, second: Option<Type>) -> (Value, Option<Value>) {
        let w = if self.ty(w) == Type::F64 { self.cast(CastOp::Bitcast, w, Type::I64) } else { w };
        let half = |s: &mut Self, v: Value, t: Type| {
            let v = s.resize(v, Type::I32);
            if t == Type::F32 { s.cast(CastOp::Bitcast, v, Type::F32) } else { v }
        };
        let h = self.bin_k(BinOp::LShr, w, 32);
        let hi = half(self, h, first);
        let lo = second.map(|t| half(self, w, t));
        (hi, lo)
    }

    /// An integer of `bits` bits extended to the type `to`.
    fn widen(&mut self, v: Value, signed: bool, bits: u32, to: Type) -> Value {
        if signed {
            let s = self.sext_in(v, bits);
            self.sresize(s, to)
        } else {
            self.resize(v, to)
        }
    }

    /// The convention of a function of the module, or declared there.
    fn convention_of(&self, f: &llvm::Function) -> Conv {
        let said = f.ret_attrs.unsupported.as_ref();
        said.and_then(|a| other_convention(self.lay(), a, &f.ret, f.params.iter().map(|p| (&p.ty, &p.attrs))))
            .unwrap_or(Conv::C)
    }

    /// A call in the Swift convention: see [`swift_signature`].
    fn swift_call(
        &mut self,
        ret: &Ty,
        known: Option<&llvm::Function>,
        callee: &Operand,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        if self.cx.abi != Abi::SysV {
            return err("the Swift calling convention is imported for x86-64 only");
        }
        if self.unwind.is_some() {
            return err("an `invoke` in the Swift calling convention is not supported");
        }
        let sret = args.first().is_some_and(|a| a.attrs.sret.is_some());
        let mut call_args = vec![];
        let (mut context, mut error) = (None, None);
        for (i, a) in args.iter().enumerate() {
            let vs = self.operand(&a.ty, &a.value)?;
            if a.attrs.swiftself || a.attrs.swifterror {
                let [p] = vs[..] else { return err("a `swiftself` or `swifterror` argument that is not a pointer") };
                if a.attrs.swifterror {
                    error = Some(p);
                } else {
                    context = Some(p);
                }
                continue;
            }
            let pass = abi::pass(self.lay(), &a.ty, &a.attrs, None)?;
            if pass.pieces().iter().any(|p| p.stack) || (a.attrs.sret.is_some() && i > 0) {
                return err("a `byval` argument, or a `sret` argument that is not the first, in the Swift convention");
            }
            call_args.extend(self.lower_arg(&pass, &a.ty, vs)?);
        }
        // The context and the error, which every call passes.
        let context = match context {
            Some(c) => c,
            None => self.zero(Type::Ptr),
        };
        let error_in = match error {
            Some(p) => self.load(Type::Ptr, p, 0),
            None => self.zero(Type::Ptr),
        };
        call_args.extend([context, error_in]);
        let extra = swift_results(self.lay(), ret)?;
        let types: Vec<Type> = call_args.iter().map(|&v| self.ty(v)).collect();
        // By name when the function is one of another module, or one of
        // this module that takes exactly this.
        let by_name = known.filter(|f| f.ret_attrs.swiftcc).filter(|f| {
            f.is_declaration()
                || matches!(self.cx.sigs.get(f.name.as_str()), Some(Ok(s))
                    if s.placed.types == types && s.extra == extra && s.sret == sret)
        });
        let target = match (by_name, callee) {
            (Some(_), Operand::Const(Const::Global(n))) => Callee::Symbol(symbol(n)),
            _ => Callee::Value(self.operand(&Ty::Ptr, callee)?.first().copied().ok_or(Error::new(0, "no callee"))?),
        };
        let call = self.push(Inst::CallAs(Conv::Swift, target, call_args, sret), Some(Type::Ptr));
        let out: Vec<Value> =
            extra.iter().enumerate().map(|(n, &t)| self.push(Inst::Result(call, n as u32 + 1), Some(t))).collect();
        if let Some(p) = error {
            self.store(call, p, 0);
        }
        if out.is_empty() { Ok(out) } else { self.clear_above(ret, out) }
    }

    /// The `size` bytes at `p` as 8-byte words of memory.
    fn words_at(&mut self, p: Value, size: u64) -> Vec<Value> {
        (0..size.div_ceil(8)).map(|j| self.load_word(p, 8 * j as i64, (size - 8 * j).min(8))).collect()
    }

    /// The RYVEX arguments of an argument of type `ty` passed as `pass`.
    fn lower_arg(&mut self, pass: &Pass, ty: &Ty, vs: Vec<Value>) -> Result<Vec<Value>, Error> {
        Ok(match pass {
            Pass::Leaves(_) => self.wired(ty, vs)?,
            Pass::Widened { signed, bits, to } => vec![self.widen(vs[0], *signed, *bits, *to)],
            Pass::ByVal { size, .. } => self.words_at(vs[0], *size),
            Pass::Copy { size, align } => {
                let copy = self.slot(*size, *align)?;
                if *size <= 128 {
                    // Of the alignment of the aggregate, both: that of a
                    // packed structure may be 1.
                    self.copy_inline(copy, vs[0], *size, false, [*align; 2]);
                } else {
                    let len = self.iconst(self.size_type(), *size);
                    self.push(Inst::Call("memcpy".into(), vec![copy, vs[0], len], false), Some(Type::Ptr));
                }
                vec![copy]
            }
            Pass::Words { size, .. } => {
                let s = self.slot(size.next_multiple_of(8), self.lay().align(ty)?.max(8))?;
                self.store_value(ty, vs, s)?;
                self.words_at(s, *size)
            }
            Pass::Slot { ty: to, .. } => {
                let v = vs[0];
                vec![match (self.ty(v), *to) {
                    (Type::F32, Type::F64) => self.cast(CastOp::FExt, v, Type::F64),
                    (from, to) if from == to => v,
                    (_, to) => self.resize(v, to),
                }]
            }
            Pass::Upper { bits } => {
                let v = self.resize(vs[0], Type::I64);
                vec![self.bin_k(BinOp::Shl, v, 64 - *bits as u64)]
            }
            Pass::Padded(inner) => {
                let mut words = vec![self.iconst(Type::I64, 0)];
                words.extend(self.lower_arg(inner, ty, vs)?);
                words
            }
            Pass::Stack(inner) => self.lower_arg(inner, ty, vs)?,
            Pass::Half(_) | Pass::Pair { .. } | Pass::Joined => unreachable!("lowered by the call"),
            Pass::ByVal32 { size, .. } => {
                let p = vs[0];
                let mut words = vec![];
                for j in 0..size.div_ceil(4) {
                    let w = self.load_bytes(p, 4 * j as i64, (size - 4 * j).min(4));
                    words.push(self.resize(w, Type::I32));
                }
                words
            }
            Pass::Bits(_) => self
                .halves_sent(ty, vs)?
                .into_iter()
                .map(|v| {
                    let t = self.ty(v);
                    if t.is_float() { self.cast(CastOp::Bitcast, v, abi::bits_of(t)) } else { v }
                })
                .collect(),
            Pass::FloatPair => vec![self.sse_register(&vs)],
            Pass::PairOnStack => {
                let low = self.sse_register(&vs);
                let zero = self.fconst(Type::F64, 0.0);
                vec![self.pack(Type::Vector(Lane::F64), &[low, zero])]
            }
            Pass::Whole(t) => vec![self.pack(*t, &vs)],
            Pass::Indirect { size } => {
                let copy = self.slot(*size, 16)?;
                self.store_value(ty, vs, copy)?;
                vec![copy]
            }
            Pass::FourWords => {
                let mut words = vec![];
                for v in vs {
                    let high = self.bin_k(BinOp::LShr, v, 32);
                    words.extend([v, high].map(|w| self.resize(w, Type::I32)));
                }
                words
            }
            Pass::Neon(members) => self.neon_registers(members, &vs),
            Pass::Vector { parts } => {
                let copy = self.slot(16 * parts, 16)?;
                self.store_value(ty, vs, copy)?;
                (0..*parts).map(|j| self.ptr_add_k(copy, 16 * j as i64)).collect()
            }
            Pass::FloatAsInt(Type::I16) => {
                let bits = self.half_register(vs[0]);
                vec![self.resize(bits, Type::I64)]
            }
            Pass::FloatAsInt(t) => {
                let v = vs[0];
                if *t == Type::F32 {
                    let i = self.cast(CastOp::Bitcast, v, Type::I32);
                    vec![self.resize(i, Type::I64)]
                } else {
                    vec![self.cast(CastOp::Bitcast, v, Type::I64)]
                }
            }
        })
    }
}
