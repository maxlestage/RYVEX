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
use crate::abi::{self, Pass, Placed};
use crate::consts::{self, Aliases, CVal, symbol};
use crate::layout::{Layout, Leaf, container, show};
use crate::llvm::{self, Arg, Const, ConstExpr, InstKind, Operand, ParamAttrs, Ty, Typed};
use ryvex_codegen::Arch;
use ryvex_ir::{
    BinOp, Block, Callee, CastOp, Conv, FCond, Function, ICond, Inst, Linkage, Module, Term, Type, UnOp, Value,
};
use std::collections::HashMap;

/// The name the `main` of a module with static constructors is given; a new
/// `main` runs the constructors, then calls it.
pub const MAIN_AFTER_CTORS: &str = "__ryvex_llvm_main";

/// How a function is called in RYVEX.
#[derive(Clone, Debug)]
pub struct Sig {
    pub passes: Vec<Pass>,
    pub placed: Placed,
    pub ret: Option<Type>,
    pub extra: Vec<Type>,
    /// On x86-64, a function with a `sret` parameter returns its address.
    pub sret_ret: bool,
    /// On AArch64, the first parameter is `sret`: the IR flag of the
    /// function and of its calls (the address goes in x8). Also set for a
    /// `sret` parameter of the Swift convention.
    pub sret: bool,
    /// The function is of the Swift convention (`swiftcc`): whether it has
    /// a `swifterror` parameter.
    pub swift: Option<bool>,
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
fn swift_signature(lay: &Layout, arch: Arch, f: &llvm::Function) -> Result<Sig, Error> {
    if arch != Arch::X86_64 {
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
        let pass = abi::pass(lay, &p.ty, &p.attrs, false)?;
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
        passes,
        placed,
        ret: Some(Type::Ptr),
        extra: swift_results(lay, &f.ret)?,
        sret_ret: false,
        sret,
        swift: Some(error),
    })
}

/// Whether the first of the pieces of the parameters is the address of the
/// result that AArch64 passes in x8: a `sret` parameter.
fn sret_first(arch: Arch, first: Option<&ParamAttrs>, pieces: &[abi::Piece]) -> bool {
    arch == Arch::Aarch64 && first.is_some_and(|a| a.sret.is_some()) && pieces.first().map(|p| p.ty) == Some(Type::Ptr)
}

/// What every function of a module shares.
pub struct ModCx<'m> {
    pub m: &'m llvm::Module,
    pub lay: Layout<'m>,
    pub arch: Arch,
    pub aliases: Aliases,
    pub funcs: HashMap<&'m str, &'m llvm::Function>,
    pub sigs: HashMap<&'m str, Result<Sig, Error>>,
    /// Tables of relative pointers (`trunc (sub (ptrtoint @x, ptrtoint @table))`),
    /// kept as tables of absolute addresses: RYVEX's data has no relative
    /// relocations. `llvm.load.relative` reads them.
    pub rel_tables: std::collections::HashSet<String>,
    /// The module comes from Swift (it has `swiftcc` functions). Its data
    /// goes to the sections it names, where the Swift runtime looks for its
    /// tables, with true relative pointers; and its code reads the
    /// addresses of the symbols of other modules, which are those of the
    /// shared libraries of Swift, from objects of its own (`imports`).
    pub swift: bool,
    /// The symbols the module does not define.
    pub external: std::collections::HashSet<String>,
    /// The symbols of other modules whose address the code reads.
    pub imports: std::cell::RefCell<std::collections::BTreeSet<String>>,
    /// Whether a function has an `alloca` of a size known only when the
    /// program runs: the module gets the functions that serve them.
    pub dynamic_allocas: std::cell::Cell<bool>,
}

/// Allocates for an `alloca` of a size known only when the program runs:
/// `(list, size, alignment) -> ptr`. RYVEX's frames have a fixed size, so
/// the memory comes from `malloc`; the blocks of a function are chained from
/// `list`, a slot of its frame, the last one first.
const DYNAMIC_ALLOCA: &str = "__ryvex_alloca";
/// Frees the blocks of a list down to the one given (null for all of them):
/// at `llvm.stackrestore`, and when the function returns.
pub(crate) const DYNAMIC_RELEASE: &str = "__ryvex_alloca_release";

fn dynamic_alloca_functions() -> [Function; 2] {
    let mut alloca = Function::new(DYNAMIC_ALLOCA, vec![Type::Ptr, Type::I64, Type::I64], Some(Type::Ptr));
    alloca.linkage = Linkage::Local;
    let mut b = ryvex_ir::Builder::new(&mut alloca);
    let [list, size, align] = b.params()[..] else { unreachable!() };
    // The link to the block before, room to align, then the bytes.
    let k16 = b.iconst(Type::I64, 16);
    let room = b.bin(BinOp::Add, size, k16);
    let total = b.bin(BinOp::Add, room, align);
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

fn signature(lay: &Layout, arch: Arch, f: &llvm::Function) -> Result<Sig, Error> {
    if let Some(a) = &f.ret_attrs.unsupported {
        return err(format!("functions `{a}` are not supported"));
    }
    if f.ret_attrs.swiftcc {
        return swift_signature(lay, arch, f);
    }
    if f.params.iter().any(|p| p.attrs.swiftself || p.attrs.swifterror) {
        return err("a `swiftself` or `swifterror` parameter of a function that is not `swiftcc`");
    }
    let mut passes = vec![];
    let mut pieces = vec![];
    for p in &f.params {
        let pass = abi::pass(lay, &p.ty, &p.attrs, false)?;
        pieces.extend(pass.pieces());
        passes.push(pass);
    }
    let sret = sret_first(arch, f.params.first().map(|p| &p.attrs), &pieces);
    let placed = abi::place(arch, &pieces, f.varargs && !f.is_declaration(), sret);
    let sret_ret = arch == Arch::X86_64 && f.ret == Ty::Void && f.params.iter().any(|p| p.attrs.sret.is_some());
    let (ret, extra) = if sret_ret { (Some(Type::Ptr), vec![]) } else { abi::results(lay, &f.ret)? };
    Ok(Sig { passes, placed, ret, extra, sret_ret, sret, swift: None })
}

pub fn module(m: &llvm::Module, target: Arch) -> Result<Module, Error> {
    if target == Arch::Wasm32 {
        return Err(Error::new(0, "importing LLVM IR for wasm32 is not supported (its pointers have 32 bits)"));
    }
    if matches!(
        target,
        Arch::Loongarch64 | Arch::Ppc64le | Arch::Mips64el | Arch::S390x | Arch::Mips64 | Arch::Ppc64 | Arch::Sparc64
    ) {
        let name = target.name();
        return Err(Error::new(
            0,
            format!("importing LLVM IR for {name} is not supported yet (its conventions are not written)"),
        ));
    }
    if let Some(t) = &m.triple
        && let Some(a) = crate::triple_arch(t)
        && a != target
    {
        return Err(Error::new(
            0,
            format!("the module is for {t}: its calling conventions are not those of {}", target.name()),
        ));
    }
    if let Some(a) = m.module_asm.first() {
        return Err(Error::new(0, format!("module-level inline assembly is not supported: {a:?}")));
    }
    let lay = Layout::new(&m.types, target, m.datalayout.as_deref())?;
    let aliases: Aliases = m.aliases.iter().map(|a| (a.name.clone(), a.aliasee.clone())).collect();
    let funcs: HashMap<&str, &llvm::Function> = m.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let sigs = m
        .functions
        .iter()
        .map(|f| {
            let s = signature(&lay, target, f)
                .map_err(|e| Error::new(f.line, format!("the signature of @{}: {}", f.name, e.message)));
            (f.name.as_str(), s)
        })
        .collect();
    let swift = m.functions.iter().any(|f| f.ret_attrs.swiftcc);
    let external = (m.functions.iter().filter(|f| f.is_declaration()).map(|f| &f.name))
        .chain(m.globals.iter().filter(|g| g.init.is_none()).map(|g| &g.name))
        .map(|n| symbol(n))
        .collect();
    let mut cx = ModCx {
        m,
        lay,
        arch: target,
        aliases,
        funcs,
        sigs,
        rel_tables: Default::default(),
        swift,
        external,
        imports: Default::default(),
        dynamic_allocas: Default::default(),
    };
    let mut out = Module::default();
    let mut ctors: Vec<(i128, String)> = vec![];
    for g in &m.globals {
        if g.name == "llvm.global_ctors" || g.name == "llvm.global_dtors" {
            if let Some(Const::Aggregate(items)) = &g.init {
                for (_, item) in items {
                    if let Const::Aggregate(fields) = item
                        && let (Some((_, Const::Int(prio))), Some((_, Const::Global(f)))) =
                            (fields.first(), fields.get(1))
                    {
                        if g.name == "llvm.global_dtors" {
                            return Err(Error::new(g.line, "static destructors (llvm.global_dtors) are not supported"));
                        }
                        ctors.push((*prio, symbol(f)));
                    }
                }
            }
            continue;
        }
        if g.name.starts_with("llvm.") {
            continue;
        }
        if g.thread_local {
            return Err(Error::new(g.line, format!("@{}: thread-local variables are not supported", g.name)));
        }
        let Some(init) = &g.init else { continue };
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
        if let Some(d) = relative_table(&cx.lay, &cx.aliases, g, init)? {
            cx.rel_tables.insert(d.name.clone());
            out.data.push(d);
            continue;
        }
        out.data.push(consts::data(&cx.lay, &cx.aliases, g, init)?);
    }
    for f in m.functions.iter().filter(|f| !f.is_declaration()) {
        out.functions.push(function(&cx, f)?);
    }
    if cx.dynamic_allocas.get() {
        out.functions.extend(dynamic_alloca_functions());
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
    if !ctors.is_empty() {
        ctors.sort_by_key(|c| c.0);
        run_ctors(&mut out, ctors.into_iter().map(|c| c.1).collect())?;
    }
    Ok(out)
}

/// A table of 32-bit offsets from itself to other symbols (written by LLVM
/// for lookup tables in position-independent code), as a table of 8-byte
/// addresses.
fn relative_table(
    lay: &Layout,
    aliases: &Aliases,
    g: &llvm::Global,
    init: &Const,
) -> Result<Option<ryvex_ir::Data>, Error> {
    let Const::Aggregate(items) = init else { return Ok(None) };
    if items.is_empty() {
        return Ok(None);
    }
    let mut relocs = vec![];
    for (i, (_, c)) in items.iter().enumerate() {
        let Const::Expr(e) = c else { return Ok(None) };
        let ConstExpr::Cast { op, value, .. } = &**e else { return Ok(None) };
        let Const::Expr(sub) = &value.1 else { return Ok(None) };
        let ConstExpr::Bin { op: bop, a, b } = &**sub else { return Ok(None) };
        if op != "trunc" || bop != "sub" {
            return Ok(None);
        }
        let (Some(CVal::Addr(target, o)), Some(CVal::Addr(base, k))) =
            (consts::eval(lay, aliases, &a.0, &a.1)?, consts::eval(lay, aliases, &b.0, &b.1)?)
        else {
            return Ok(None);
        };
        if base != symbol(&g.name) {
            return Ok(None);
        }
        relocs.push(ryvex_ir::Reloc {
            offset: 8 * i as u32,
            symbol: target,
            addend: o - k,
            form: ryvex_ir::RelocForm::Abs64,
        });
    }
    Ok(Some(ryvex_ir::Data {
        name: symbol(&g.name),
        linkage: if consts::is_local(g.linkage) { Linkage::Local } else { Linkage::Export },
        writable: false,
        align: 8,
        bytes: vec![0; 8 * items.len()],
        zeros: 0,
        section: None,
        relocs,
    }))
}

/// Renames `main` and puts in its place a `main` that calls the static
/// constructors first: RYVEX's objects have no `.init_array`.
fn run_ctors(m: &mut Module, ctors: Vec<String>) -> Result<(), Error> {
    let Some(main) = m.functions.iter_mut().find(|f| f.name == "main") else {
        return Err(Error::new(
            0,
            "the module has static constructors (llvm.global_ctors) but no main to call them from",
        ));
    };
    main.name = MAIN_AFTER_CTORS.into();
    main.linkage = Linkage::Local;
    let (params, ret, extra) = (main.params.clone(), main.ret, main.extra_rets.clone());
    if !extra.is_empty() {
        return Err(Error::new(0, "main returns several values"));
    }
    let mut f = Function::new("main", params, ret);
    let mut b = ryvex_ir::Builder::new(&mut f);
    let args = b.params();
    for c in ctors {
        b.call(c, vec![], None);
    }
    let r = b.call(MAIN_AFTER_CTORS, args, ret);
    b.ret(ret.map(|_| r));
    m.functions.push(f);
    Ok(())
}

/// The area a variadic function keeps its register and stack arguments in,
/// for `va_start`.
struct VaArea {
    /// Integer and float registers taken by the fixed parameters.
    gp_used: usize,
    fp_used: usize,
    /// x86-64: the register save area; AArch64: the general registers;
    /// RISC-V: the registers followed by the stack words.
    regs: Value,
    /// AArch64: the vector registers.
    vregs: Option<Value>,
    /// x86-64 and AArch64: the words of the stack.
    stack: Option<Value>,
}

/// A phi whose incoming values are filled in after the last block: its
/// leaves, its type and its incoming pairs.
type PendingPhi<'m> = (Vec<Value>, Ty, &'m [(Operand, String)]);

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
    /// Pointers known as another pointer plus a constant.
    offs: HashMap<Value, (Value, i64)>,
    sret: Option<Value>,
    va: Option<VaArea>,
    /// In a function of the Swift convention, the error it gives back: the
    /// slot its `swifterror` parameter stands for (`Ok`), or the value it
    /// received when it has no such parameter (`Err`).
    swift_error: Option<std::result::Result<Value, Value>>,
    /// The list of the blocks of the `alloca`s of a size known only when
    /// the program runs, if the function has any: see [`DYNAMIC_ALLOCA`].
    pub dynamic: Option<Value>,
    /// The landing block of the `invoke` being translated: its call ends
    /// its block.
    unwind: Option<Block>,
}

pub fn function(cx: &ModCx, lf: &llvm::Function) -> Result<Function, Error> {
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
        offs: HashMap::new(),
        sret: None,
        va: None,
        swift_error: None,
        dynamic: None,
        unwind: None,
    };
    let mut line = lf.line;
    fx.body(&mut line).map_err(|e| {
        let at = if e.line > 0 { e.line } else { line };
        Error::new(at, format!("in @{}: {}", lf.name, e.message))
    })?;
    Ok(fx.f)
}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// The scalar kind of a type that is not an aggregate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sc {
    Int(u32),
    F32,
    F64,
    Ptr,
}

impl Sc {
    pub fn ty(self) -> Type {
        match self {
            Sc::Int(b) => container(b),
            Sc::F32 => Type::F32,
            Sc::F64 => Type::F64,
            Sc::Ptr => Type::Ptr,
        }
    }
}

fn native(bits: u32) -> bool {
    matches!(bits, 8 | 16 | 32 | 64)
}

impl<'a, 'm> Fx<'a, 'm> {
    pub fn lay(&self) -> &Layout<'m> {
        &self.cx.lay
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
        let x = if ty == Type::F32 { x as f32 as f64 } else { x };
        self.push(Inst::Fconst(x), Some(ty))
    }

    /// The zero of a type.
    /// The address of a symbol. In a Swift program, that of a symbol of
    /// another module is read from an object of this one (see `ModCx::swift`).
    pub fn addr(&mut self, s: String) -> Value {
        if self.cx.swift && self.cx.external.contains(&s) {
            let slot = self.push(Inst::Addr(import_slot(&s)), Some(Type::Ptr));
            self.cx.imports.borrow_mut().insert(s);
            return self.push(Inst::Load(slot, 0), Some(Type::Ptr));
        }
        self.push(Inst::Addr(s), Some(Type::Ptr))
    }

    pub fn zero(&mut self, ty: Type) -> Value {
        if ty.is_float() { self.fconst(ty, 0.0) } else { self.iconst(ty, 0) }
    }

    pub fn bin(&mut self, op: BinOp, a: Value, b: Value) -> Value {
        let t = self.ty(a);
        self.push(Inst::Bin(op, a, b), Some(t))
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
        if k == 0 {
            return p;
        }
        let (base, off) = self.ptr_parts(p);
        let kv = self.iconst(Type::Ptr, k as u64);
        let r = self.bin(BinOp::Add, p, kv);
        self.offs.insert(r, (base, off.wrapping_add(k)));
        r
    }

    /// `p + x` for an integer `x` of any type (sign-extended).
    pub fn ptr_add(&mut self, p: Value, x: Value) -> Value {
        let x = self.sresize(x, Type::I64);
        let x = self.cast(CastOp::Bitcast, x, Type::Ptr);
        self.bin(BinOp::Add, p, x)
    }

    /// A pointer as a base and a constant offset.
    pub fn ptr_parts(&self, p: Value) -> (Value, i64) {
        self.offs.get(&p).copied().unwrap_or((p, 0))
    }

    /// A slot of the frame, in the entry block.
    pub fn slot(&mut self, size: u64, align: u64) -> Result<Value, Error> {
        let size = u32::try_from(size.max(1)).map_err(|_| Error::new(0, "a stack object of more than 4 GiB"))?;
        let v = self.f.add_inst(Inst::Slot { size, align: align.clamp(1, 16) as u32 }, Some(Type::Ptr));
        self.f.blocks[self.entry.index()].insts.push(v);
        Ok(v)
    }

    pub fn load(&mut self, ty: Type, p: Value, off: i64) -> Value {
        let (base, o) = self.ptr_parts(p);
        let total = o.wrapping_add(off);
        match i32::try_from(total) {
            Ok(k) => self.push(Inst::Load(base, k), Some(ty)),
            Err(_) => {
                let q = self.ptr_add_k(p, off);
                self.push(Inst::Load(q, 0), Some(ty))
            }
        }
    }

    pub fn store(&mut self, v: Value, p: Value, off: i64) {
        let (base, o) = self.ptr_parts(p);
        let total = o.wrapping_add(off);
        match i32::try_from(total) {
            Ok(k) => {
                self.push(Inst::Store(v, base, k), None);
            }
            Err(_) => {
                let q = self.ptr_add_k(p, off);
                self.push(Inst::Store(v, q, 0), None);
            }
        }
    }

    /// Reads `n` bytes (1 to 8) as an unsigned integer of the RYVEX type that
    /// holds them.
    pub fn load_bytes(&mut self, p: Value, off: i64, n: u64) -> Value {
        let t = container(n as u32 * 8);
        if matches!(n, 1 | 2 | 4 | 8) {
            return self.load(t, p, off);
        }
        let mut acc: Option<Value> = None;
        let mut done = 0;
        for chunk in [4u64, 2, 1] {
            if n - done >= chunk {
                let x = self.load(container(chunk as u32 * 8), p, off + done as i64);
                let x = self.resize(x, t);
                let x = if done > 0 { self.bin_k(BinOp::Shl, x, done * 8) } else { x };
                acc = Some(match acc {
                    Some(a) => self.bin(BinOp::Or, a, x),
                    None => x,
                });
                done += chunk;
            }
        }
        acc.expect("at least one byte")
    }

    /// Writes the `n` low bytes (1 to 8) of an integer.
    pub fn store_bytes(&mut self, v: Value, p: Value, off: i64, n: u64) {
        if matches!(n, 1 | 2 | 4 | 8) {
            let t = container(n as u32 * 8);
            let x = self.resize(v, t);
            self.store(x, p, off);
            return;
        }
        let mut done = 0;
        for chunk in [4u64, 2, 1] {
            if n - done >= chunk {
                let x = if done > 0 { self.bin_k(BinOp::LShr, v, done * 8) } else { v };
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
            Ty::Float => Sc::F32,
            Ty::Double => Sc::F64,
            Ty::Ptr => Sc::Ptr,
            t => return err(format!("{} where a scalar is expected", show(t))),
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
            Operand::Asm(_) => err("inline assembly is not supported"),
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
            Const::Int(x) => {
                if rty == Ty::Int(128) {
                    let lo = self.iconst(Type::I64, *x as u64);
                    let hi = self.iconst(Type::I64, (*x >> 64) as u64);
                    return Ok(vec![lo, hi]);
                }
                let leaves = self.leaves(&rty)?;
                if matches!(rty, Ty::Int(b) if b > 64) {
                    let words: Vec<Value> = leaves
                        .iter()
                        .enumerate()
                        .map(|(i, l)| {
                            let word = if i < 2 { (*x >> (64 * i)) as u64 } else { 0 };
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
            Const::BlockAddress(..) => err("blockaddress is not supported"),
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
        if sig.swift.is_some() {
            self.f.conv = Conv::Swift;
        }
        self.f.linkage = if consts::is_local(lf.linkage) { Linkage::Local } else { Linkage::Export };
        self.entry = self.f.add_block();
        self.cur = self.entry;
        let params: Vec<Value> =
            sig.placed.types.iter().enumerate().map(|(i, &t)| self.push(Inst::Param(i as u32), Some(t))).collect();
        let mut k = 0;
        for (p, pass) in lf.params.iter().zip(&sig.passes) {
            let n = pass.pieces().len();
            let mine: Vec<Value> = sig.placed.order[k..k + n].iter().map(|&i| params[i]).collect();
            k += n;
            let vals = match pass {
                Pass::Leaves(_) => mine,
                Pass::Widened { bits, .. } => {
                    let v = self.resize(mine[0], container(*bits));
                    vec![self.canon(v, *bits)]
                }
                Pass::ByVal { size } => {
                    let align = p.attrs.byval.as_ref().map_or(Ok(8), |t| self.lay().align(t))?.max(8);
                    let s = self.slot(size.next_multiple_of(8), align)?;
                    for (j, &w) in mine.iter().enumerate() {
                        self.store(w, s, 8 * j as i64);
                    }
                    vec![s]
                }
                Pass::FloatAsInt(_) => unreachable!("only variadic arguments"),
            };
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
        if sig.swift == Some(false) {
            self.swift_error = Some(Err(params[params.len() - 1]));
        }
        let sized_late = |i: &llvm::Inst| matches!(&i.kind, InstKind::Alloca { count: Some(c), .. } if !matches!(c.value, Operand::Const(_)));
        if lf.blocks.iter().flat_map(|b| &b.insts).any(sized_late) {
            let list = self.slot(8, 8)?;
            let null = self.zero(Type::Ptr);
            self.store(null, list, 0);
            self.dynamic = Some(list);
            self.cx.dynamic_allocas.set(true);
        }
        if lf.varargs {
            self.va_area(&sig.placed, &params)?;
        }
        // The blocks, in reverse postorder.
        let index: HashMap<&str, usize> = lf.blocks.iter().enumerate().map(|(i, b)| (b.name.as_str(), i)).collect();
        fn succs(b: &llvm::BasicBlock) -> Vec<&str> {
            match &b.term {
                llvm::Term::Br(t) => vec![t.as_str()],
                llvm::Term::CondBr(_, t, e) => vec![t.as_str(), e.as_str()],
                llvm::Term::Switch { default, cases, .. } => {
                    let mut v = vec![default.as_str()];
                    v.extend(cases.iter().map(|c| c.1.as_str()));
                    v
                }
                llvm::Term::Invoke(next, landing) => vec![next.as_str(), landing.as_str()],
                _ => vec![],
            }
        }
        let mut seen = vec![false; lf.blocks.len()];
        let mut post = vec![];
        let mut stack = vec![(0usize, 0usize)];
        seen[0] = true;
        while let Some((b, i)) = stack.pop() {
            let s = succs(&lf.blocks[b]);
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
            let phis = landing_phis.get(block.name.as_str());
            let mut insts: Vec<&'m llvm::Inst> = block.insts.iter().collect();
            if let Some(phis) = phis {
                // The landing pad first, then what stands for the phis.
                insts.rotate_left(phis.len());
                insts.truncate(insts.len() - phis.len());
            }
            for (i, inst) in insts.iter().enumerate() {
                *line = inst.line;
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
            }
            *line = block.line;
            self.term(&block.term)?;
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
        Ok(())
    }

    /// Keeps the arguments of a variadic function where `va_start` finds them.
    fn va_area(&mut self, placed: &Placed, params: &[Value]) -> Result<(), Error> {
        let pads: Vec<usize> = placed.pads.iter().map(|p| p.0).collect();
        let gp_used = placed.int_regs.iter().filter(|i| !pads.contains(i)).count();
        let fp_used = placed.float_regs.iter().filter(|i| !pads.contains(i)).count();
        let arch = self.cx.arch;
        let words = placed.va_words.len() as u64;
        let area = match arch {
            Arch::X86_64 => {
                let regs = self.slot(176, 16)?;
                for (k, &i) in placed.int_regs.iter().enumerate() {
                    self.store(params[i], regs, 8 * k as i64);
                }
                for (k, &i) in placed.float_regs.iter().enumerate() {
                    self.store(params[i], regs, 48 + 16 * k as i64);
                }
                let stack = self.slot(8 * words, 16)?;
                for (k, &i) in placed.va_words.iter().enumerate() {
                    self.store(params[i], stack, 8 * k as i64);
                }
                VaArea { gp_used, fp_used, regs, vregs: None, stack: Some(stack) }
            }
            Arch::Aarch64 => {
                let regs = self.slot(64, 16)?;
                for (k, &i) in placed.int_regs.iter().enumerate() {
                    self.store(params[i], regs, 8 * k as i64);
                }
                let vregs = self.slot(128, 16)?;
                for (k, &i) in placed.float_regs.iter().enumerate() {
                    self.store(params[i], vregs, 16 * k as i64);
                }
                let stack = self.slot(8 * words, 16)?;
                for (k, &i) in placed.va_words.iter().enumerate() {
                    self.store(params[i], stack, 8 * k as i64);
                }
                VaArea { gp_used, fp_used, regs, vregs: Some(vregs), stack: Some(stack) }
            }
            _ => {
                let regs = self.slot(64 + 8 * words, 16)?;
                for (k, &i) in placed.int_regs.iter().enumerate() {
                    self.store(params[i], regs, 8 * k as i64);
                }
                for (k, &i) in placed.va_words.iter().enumerate() {
                    self.store(params[i], regs, 64 + 8 * k as i64);
                }
                VaArea { gp_used, fp_used, regs, vregs: None, stack: None }
            }
        };
        self.va = Some(area);
        Ok(())
    }

    /// `va_start(ap)`: fills the `va_list` at `ap`.
    pub fn va_start(&mut self, ap: Value) -> Result<(), Error> {
        let Some(va) = &self.va else { return err("va_start in a function that is not variadic") };
        let (gp, fp, regs, vregs, stack) = (va.gp_used as u64, va.fp_used as u64, va.regs, va.vregs, va.stack);
        match self.cx.arch {
            Arch::X86_64 => {
                // { i32 gp_offset, i32 fp_offset, ptr overflow_arg_area, ptr reg_save_area }
                let g = self.iconst(Type::I32, 8 * gp);
                self.store(g, ap, 0);
                let f = self.iconst(Type::I32, 48 + 16 * fp);
                self.store(f, ap, 4);
                self.store(stack.expect("x86-64"), ap, 8);
                self.store(regs, ap, 16);
            }
            Arch::Aarch64 => {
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
        match self.cx.arch {
            Arch::X86_64 => 24,
            Arch::Aarch64 => 32,
            _ => 8,
        }
    }

    fn block_of(&self, name: &str) -> Result<Block, Error> {
        match self.blocks.get(name) {
            Some(&b) => Ok(b),
            None => err(format!("no block %{name}")),
        }
    }

    fn term(&mut self, t: &llvm::Term) -> Result<(), Error> {
        if let (llvm::Term::Ret(_) | llvm::Term::Resume(_), Some(list)) = (t, self.dynamic) {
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
            llvm::Term::Ret(None) => Term::Ret(self.sret),
            llvm::Term::Ret(Some(v)) => {
                let vals = self.typed(v)?;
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
                if self.is_i128(&value.ty) {
                    return err("switch on an i128 is not supported");
                }
                let v = self.scalar_op(value)?;
                let mask = self.ty(v).mask();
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
            llvm::Term::Unreachable => Term::Trap,
            // The call ended its block when it was one that may unwind: an
            // intrinsic was not.
            llvm::Term::Invoke(next, _) => {
                self.unwind = None;
                Term::Jump(self.block_of(next)?)
            }
            llvm::Term::Resume(v) => match self.typed(v)?.first() {
                Some(&exception) if self.ty(exception) == Type::Ptr => Term::Resume(exception),
                _ => return err("`resume` of a value that does not start with a pointer"),
            },
            llvm::Term::Unsupported(op) => {
                let what = match op.as_str() {
                    "catchswitch" | "catchret" | "cleanupret" => {
                        "the exceptions of Windows (funclets); the Itanium ones (`invoke`, `landingpad`) are"
                    }
                    _ => "indirect branches",
                };
                return err(format!("`{op}` is not supported ({what})"));
            }
        };
        self.f.blocks[self.cur.index()].term = term;
        Ok(())
    }

    /// Ends the current block with a trap and goes on in a new block that
    /// nothing reaches.
    pub fn trap(&mut self) {
        self.f.blocks[self.cur.index()].term = Term::Trap;
        self.cur = self.f.add_block();
    }

    // --- Instructions --------------------------------------------------------------

    fn inst(&mut self, k: &'m InstKind) -> Result<Vec<Value>, Error> {
        Ok(match k {
            InstKind::Bin { op, ty, a, b } => {
                let x = self.operand(ty, a)?;
                let y = self.operand(ty, b)?;
                self.binop(op, ty, x, y)?
            }
            InstKind::FNeg { ty, a } => {
                let x = self.operand(ty, a)?;
                x.into_iter().map(|v| self.push(Inst::Unary(UnOp::FNeg, v), Some(self.f.value_type(v)))).collect()
            }
            InstKind::Icmp { cond, ty, a, b } => {
                let x = self.operand(ty, a)?;
                let y = self.operand(ty, b)?;
                self.icmp_op(cond, ty, x, y)?
            }
            InstKind::Fcmp { cond, ty, a, b } => {
                let x = self.operand(ty, a)?;
                let y = self.operand(ty, b)?;
                let mut out = vec![];
                for (p, q) in x.into_iter().zip(y) {
                    out.push(self.fcmp_op(cond, p, q)?);
                }
                out
            }
            InstKind::Cast { op, value, to } => {
                let v = self.typed(value)?;
                self.convert(op, &value.ty, v, to)?
            }
            InstKind::Select { cond, a, b } => {
                let c = self.typed(cond)?;
                let x = self.typed(a)?;
                let y = self.typed(b)?;
                if c.len() == 1 {
                    x.into_iter().zip(y).map(|(p, q)| self.select(c[0], p, q)).collect()
                } else {
                    // A vector of conditions: element by element.
                    let per = x.len() / c.len().max(1);
                    let mut out = vec![];
                    for (i, (p, q)) in x.into_iter().zip(y).enumerate() {
                        out.push(self.select(c[i / per.max(1)], p, q));
                    }
                    out
                }
            }
            InstKind::Alloca { ty, count, align } => {
                let n = match count {
                    None => 1,
                    Some(c) => match (self.const_int(c), self.dynamic) {
                        (Some(n), _) => n.max(0) as u64,
                        (None, Some(list)) => {
                            let n = self.scalar_op(c)?;
                            let n = self.resize(n, Type::I64);
                            let size = self.bin_k(BinOp::Mul, n, self.lay().size(ty)?);
                            let align = (*align).max(self.lay().align(ty)?).max(1);
                            let align = self.iconst(Type::I64, align);
                            let args = vec![list, size, align];
                            return Ok(vec![
                                self.push(Inst::Call(DYNAMIC_ALLOCA.into(), args, false), Some(Type::Ptr)),
                            ]);
                        }
                        (None, None) => return err("an alloca whose size is neither a constant nor a value"),
                    },
                };
                let size = self.lay().size(ty)? * n;
                let align = (*align).max(self.lay().align(ty)?);
                vec![self.slot(size, align)?]
            }
            InstKind::Load { ty, ptr, .. } => {
                let p = self.scalar_op(ptr)?;
                self.load_value(ty, p)?
            }
            InstKind::Store { value, ptr, .. } => {
                let v = self.typed(value)?;
                let p = self.scalar_op(ptr)?;
                self.store_value(&value.ty, v, p)?;
                vec![]
            }
            InstKind::Gep { source, base, indices } => vec![self.gep(source, base, indices)?],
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
                    None => {
                        let s = self.spill(&vector.ty, &v)?;
                        let i = self.scalar_op(index)?;
                        let size = self.lay().size(&e)?;
                        let off = self.bin_k_any(i, size);
                        let p = self.ptr_add(s, off);
                        self.load_value(&e, p)?
                    }
                }
            }
            InstKind::InsertElement { vector, value, index } => {
                let mut v = self.typed(vector)?;
                let x = self.typed(value)?;
                let (n, e) = self.lanes(&vector.ty)?;
                let per = v.len() / n.max(1);
                match self.const_int(index) {
                    Some(i) if (i as usize) < n => {
                        v[i as usize * per..(i as usize + 1) * per].copy_from_slice(&x);
                        v
                    }
                    Some(_) => v,
                    None => {
                        let s = self.spill(&vector.ty, &v)?;
                        let i = self.scalar_op(index)?;
                        let size = self.lay().size(&e)?;
                        let off = self.bin_k_any(i, size);
                        let p = self.ptr_add(s, off);
                        self.store_value(&e, x, p)?;
                        self.load_value(&vector.ty, s)?
                    }
                }
            }
            InstKind::ShuffleVector { a, b, mask } => {
                let x = self.typed(a)?;
                let y = self.typed(b)?;
                let (n, e) = self.lanes(&a.ty)?;
                let per = x.len() / n.max(1);
                let (m, _) = self.lanes(&mask.ty)?;
                let picks: Vec<Option<usize>> = match &mask.value {
                    Operand::Const(Const::Aggregate(items)) => items
                        .iter()
                        .map(|(_, c)| match c {
                            Const::Int(i) => Some(*i as usize),
                            _ => None,
                        })
                        .collect(),
                    Operand::Const(Const::Zero) => vec![Some(0); m],
                    Operand::Const(Const::Undef | Const::Poison) => vec![None; m],
                    Operand::Const(Const::Splat(item)) => match item.1 {
                        Const::Int(i) => vec![Some(i as usize); m],
                        _ => vec![None; m],
                    },
                    _ => return err("shufflevector with a mask that is not a constant"),
                };
                let mut out = vec![];
                for p in picks {
                    match p {
                        Some(i) if i < n => out.extend_from_slice(&x[i * per..(i + 1) * per]),
                        Some(i) if i < 2 * n => out.extend_from_slice(&y[(i - n) * per..(i - n + 1) * per]),
                        _ => {
                            for l in self.leaves(&e)? {
                                out.push(self.zero(l.ty));
                            }
                        }
                    }
                }
                out
            }
            InstKind::Freeze(v) => self.typed(v)?,
            InstKind::AtomicRmw { op, ptr, value } => {
                // Atomics are plain memory operations: correct for programs
                // of one thread only.
                let p = self.scalar_op(ptr)?;
                let x = self.typed(value)?;
                let old = self.load_value(&value.ty, p)?;
                let new = match op.as_str() {
                    "xchg" => x,
                    "add" | "sub" | "and" | "or" | "xor" | "fadd" | "fsub" => {
                        self.binop(op, &value.ty, old.clone(), x)?
                    }
                    "nand" => {
                        let a = self.binop("and", &value.ty, old.clone(), x)?;
                        a.into_iter()
                            .map(|v| self.push(Inst::Unary(UnOp::Not, v), Some(self.f.value_type(v))))
                            .collect()
                    }
                    "max" | "min" | "umax" | "umin" => {
                        let cond = match op.as_str() {
                            "max" => "sgt",
                            "min" => "slt",
                            "umax" => "ugt",
                            _ => "ult",
                        };
                        let c = self.icmp_op(cond, &value.ty, old.clone(), x.clone())?;
                        vec![self.select(c[0], old[0], x[0])]
                    }
                    o => return err(format!("atomicrmw {o} is not supported")),
                };
                self.store_value(&value.ty, new, p)?;
                old
            }
            InstKind::CmpXchg { ptr, cmp, new } => {
                let p = self.scalar_op(ptr)?;
                let c = self.typed(cmp)?;
                let n = self.typed(new)?;
                let old = self.load_value(&cmp.ty, p)?;
                let eq = self.icmp_op("eq", &cmp.ty, old.clone(), c)?;
                let v: Vec<Value> = old.iter().zip(&n).map(|(&o, &x)| self.select(eq[0], x, o)).collect();
                self.store_value(&cmp.ty, v, p)?;
                let mut r = old;
                r.push(eq[0]);
                r
            }
            InstKind::Fence => vec![],
            InstKind::VaArg { .. } => return err("the va_arg instruction is not supported"),
            InstKind::LandingPad { cleanup, clauses } => {
                let name = |c: &Const| match c {
                    Const::Global(n) => Ok(symbol(n)),
                    _ => err("a type of a `landingpad` that is not a global"),
                };
                let mut list = vec![];
                for c in clauses {
                    list.push(match c {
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
            InstKind::Unsupported(op) => {
                let what = match op.as_str() {
                    "catchpad" | "cleanuppad" => {
                        " (the exceptions of Windows, funclets; the Itanium ones, `invoke` and `landingpad`, are)"
                    }
                    _ => "",
                };
                return err(format!("the instruction `{op}` is not supported{what}"));
            }
        })
    }

    /// `i * k` as an `i64`, for an index `i` of any integer type.
    pub fn bin_k_any(&mut self, i: Value, k: u64) -> Value {
        let i = self.sresize(i, Type::I64);
        if k == 1 {
            i
        } else if k.is_power_of_two() {
            self.bin_k(BinOp::Shl, i, k.trailing_zeros() as u64)
        } else {
            self.bin_k(BinOp::Mul, i, k)
        }
    }

    /// Writes a value in a new slot; returns the slot.
    pub fn spill(&mut self, ty: &Ty, v: &[Value]) -> Result<Value, Error> {
        let size = self.lay().size(ty)?;
        let align = self.lay().align(ty)?;
        let s = self.slot(size, align)?;
        self.store_value(ty, v.to_vec(), s)?;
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

    pub fn load_value(&mut self, ty: &Ty, p: Value) -> Result<Vec<Value>, Error> {
        if let Ty::Vector(_, e) = self.lay().resolve(ty)?
            && matches!(**e, Ty::Int(1))
        {
            return err("vectors of i1 in memory are not supported");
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
        if let Ty::Vector(_, e) = self.lay().resolve(ty)?
            && matches!(**e, Ty::Int(1))
        {
            return err("vectors of i1 in memory are not supported");
        }
        let leaves = self.leaves(ty)?;
        if leaves.len() != v.len() {
            return err("a store of a value of another type");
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
        if matches!(self.lay().resolve(&base.ty)?, Ty::Vector(..)) {
            return err("getelementptr on vectors of pointers is not supported");
        }
        let p = self.scalar_op(base)?;
        let mut off: i64 = 0;
        let mut dynamic: Option<Value> = None;
        let mut cur = source.clone();
        for (k, idx) in indices.iter().enumerate() {
            if matches!(self.lay().resolve(&idx.ty)?, Ty::Vector(..)) {
                return err("getelementptr with vector indices is not supported");
            }
            let (scale, next) = if k == 0 {
                (self.lay().size(source)?, source.clone())
            } else {
                match self.lay().resolve(&cur)?.clone() {
                    Ty::Struct(..) => {
                        let Some(i) = self.const_int(idx) else {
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
            match self.const_int(idx) {
                Some(i) => {
                    let bits = match self.lay().resolve(&idx.ty)? {
                        Ty::Int(b) => *b,
                        _ => 64,
                    };
                    let i = consts::sign_ext(i, bits) as i64;
                    off = off.wrapping_add(i.wrapping_mul(scale as i64));
                }
                None => {
                    if self.is_i128(&idx.ty) {
                        return err("getelementptr with an i128 index");
                    }
                    let i = self.scalar_op(idx)?;
                    let bits = match self.lay().resolve(&idx.ty)? {
                        Ty::Int(b) => *b,
                        _ => 64,
                    };
                    let i = self.sext_in(i, bits);
                    let x = self.bin_k_any(i, scale);
                    dynamic = Some(match dynamic {
                        Some(d) => self.bin(BinOp::Add, d, x),
                        None => x,
                    });
                }
            }
        }
        let q = match dynamic {
            Some(d) => self.ptr_add(p, d),
            None => p,
        };
        Ok(self.ptr_add_k(q, off))
    }

    // --- Arithmetic --------------------------------------------------------------------

    pub fn binop(&mut self, op: &str, ty: &Ty, a: Vec<Value>, b: Vec<Value>) -> Result<Vec<Value>, Error> {
        if self.is_i128(ty) {
            return self.i128_bin(op, &a, &b);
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
            let r = match op {
                "add" => self.bin(BinOp::Add, x, y),
                "sub" => self.bin(BinOp::Sub, x, y),
                "mul" => self.bin(BinOp::Mul, x, y),
                "shl" => self.bin(BinOp::Shl, x, y),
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
        let mut out = vec![];
        for (x, y) in a.into_iter().zip(b) {
            let (x, y) = match sc {
                Sc::Int(bits) if signed && !native(bits) => (self.sext_in(x, bits), self.sext_in(y, bits)),
                _ => (x, y),
            };
            out.push(self.icmp(c, x, y));
        }
        Ok(out)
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

    /// A conversion (`trunc`, `zext`, `bitcast`...) of a value of type `from`.
    /// Whether a type is an integer wider than 64 bits other than `i128`:
    /// see [`Layout::leaves`].
    fn is_wide(&self, ty: &Ty) -> bool {
        matches!(self.lay().resolve(ty), Ok(Ty::Int(b)) if *b > 64 && *b != 128)
    }

    /// `zext` and `trunc` to or from an integer wider than 64 bits: the
    /// words kept, the last one cut to its width, and zeros above.
    fn wide_convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        let ints = |t: &Ty| matches!(self.lay().resolve(t), Ok(Ty::Int(_)));
        if !matches!(op, "zext" | "trunc") || !ints(from) || !ints(to) {
            return err(format!("`{op}` from {} to {} is not supported", show(from), show(to)));
        }
        let mut out = vec![];
        for (i, l) in self.leaves(to)?.into_iter().enumerate() {
            out.push(match v.get(i) {
                Some(&x) => {
                    let x = self.resize(x, l.ty);
                    self.canon(x, l.bits)
                }
                None => self.zero(l.ty),
            });
        }
        Ok(out)
    }

    pub fn convert(&mut self, op: &str, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        if self.is_wide(from) || self.is_wide(to) {
            return self.wide_convert(op, from, v, to);
        }
        if op == "bitcast" || op == "addrspacecast" {
            let (fl, tl) = (self.leaves(from)?, self.leaves(to)?);
            if fl.len() == tl.len() && fl.iter().zip(&tl).all(|(a, b)| a.ty == b.ty && a.bits == b.bits) {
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
            if let ([x], true) = (tl.as_slice(), flags(&fl)) {
                let mut acc = self.iconst(Type::I64, 0);
                for (i, &b) in v.iter().enumerate() {
                    let b = self.resize(b, Type::I64);
                    let b = self.bin_k(BinOp::And, b, 1);
                    let b = self.bin_k(BinOp::Shl, b, i as u64);
                    acc = self.bin(BinOp::Or, acc, b);
                }
                return Ok(vec![self.resize(acc, x.ty)]);
            }
            if let ([_], true) = (fl.as_slice(), flags(&tl)) {
                let x = self.resize(v[0], Type::I64);
                let mut out = vec![];
                for i in 0..tl.len() {
                    let b = self.bin_k(BinOp::LShr, x, i as u64);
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
            ("ptrtoint", Sc::Ptr, Sc::Int(tb)) => {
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

    fn call(
        &mut self,
        ret: &Ty,
        ret_attrs: &ParamAttrs,
        sig: &Option<(Vec<Ty>, bool)>,
        callee: &Operand,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        if let Operand::Asm(text) = callee {
            if text.trim().is_empty() {
                // An empty asm statement: a barrier for the compiler only.
                if *ret == Ty::Void {
                    return Ok(vec![]);
                }
                return self.constant(ret, &Const::Undef);
            }
            return err(format!("inline assembly is not supported: {text:?}"));
        }
        let mut known = None;
        if let Operand::Const(Const::Global(n)) = callee {
            if n.starts_with("llvm.") {
                return self.intrinsic(n, ret, args);
            }
            known = self.cx.funcs.get(n.as_str()).copied();
        }
        if let Some(a) = &ret_attrs.unsupported {
            return err(format!("calls `{a}` are not supported"));
        }
        if ret_attrs.swiftcc {
            return self.swift_call(ret, known, callee, args);
        }
        let (nfixed, variadic) = match sig {
            Some((ps, va)) => (ps.len(), *va),
            None => (args.len(), false),
        };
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
            (Some(f), _) if !(f.varargs && !f.is_declaration()) => Err(symbol(&f.name)),
            _ => Ok(self.operand(&Ty::Ptr, callee)?.first().copied().ok_or(Error::new(0, "no callee"))?),
        };
        let mut pieces = vec![];
        let mut values = vec![];
        let mut first_attrs = None;
        for (i, a) in args.iter().enumerate() {
            let attrs = match direct {
                Some(f) if i < f.params.len() => {
                    let d = &f.params[i].attrs;
                    ParamAttrs {
                        byval: d.byval.clone().or(a.attrs.byval.clone()),
                        sret: d.sret.clone().or(a.attrs.sret.clone()),
                        signext: d.signext || a.attrs.signext,
                        zeroext: d.zeroext || a.attrs.zeroext,
                        inreg: d.inreg || a.attrs.inreg,
                        swiftself: d.swiftself || a.attrs.swiftself,
                        swifterror: d.swifterror || a.attrs.swifterror,
                        swiftcc: false,
                        unsupported: d.unsupported.clone().or(a.attrs.unsupported.clone()),
                    }
                }
                _ => a.attrs.clone(),
            };
            let pass = abi::pass(self.lay(), &a.ty, &attrs, i >= nfixed)?;
            let vs = self.operand(&a.ty, &a.value)?;
            values.extend(self.lower_arg(&pass, vs)?);
            pieces.extend(pass.pieces());
            if i == 0 {
                first_attrs = Some(attrs);
            }
        }
        let sret = sret_first(self.cx.arch, first_attrs.as_ref(), &pieces);
        let placed = abi::place(self.cx.arch, &pieces, false, sret);
        let mut call_args: Vec<Option<Value>> = vec![None; placed.types.len()];
        for (k, v) in values.into_iter().enumerate() {
            call_args[placed.order[k]] = Some(v);
        }
        for &(i, t) in &placed.pads {
            call_args[i] = Some(self.zero(t));
        }
        let call_args: Vec<Value> = call_args.into_iter().map(|v| v.expect("every argument placed")).collect();
        let sret_ret = self.cx.arch == Arch::X86_64 && *ret == Ty::Void && args.iter().any(|a| a.attrs.sret.is_some());
        let (rt, extra) = if sret_ret { (Some(Type::Ptr), vec![]) } else { abi::results(self.lay(), ret)? };
        // A direct call to a function of the module passes what it takes.
        let target = match target {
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
        let call = match target {
            Err(name) => self.push(Inst::Call(name, call_args, sret), rt),
            Ok(p) => self.push(Inst::CallInd(p, call_args, sret), rt),
        };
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
        Ok(out)
    }

    /// A call in the Swift convention: see [`swift_signature`].
    fn swift_call(
        &mut self,
        ret: &Ty,
        known: Option<&llvm::Function>,
        callee: &Operand,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        if self.cx.arch != Arch::X86_64 {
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
            let pass = abi::pass(self.lay(), &a.ty, &a.attrs, false)?;
            if pass.pieces().iter().any(|p| p.stack) || (a.attrs.sret.is_some() && i > 0) {
                return err("a `byval` argument, or a `sret` argument that is not the first, in the Swift convention");
            }
            call_args.extend(self.lower_arg(&pass, vs)?);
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
        let target = match by_name {
            Some(f) => Callee::Symbol(symbol(&f.name)),
            None => Callee::Value(self.operand(&Ty::Ptr, callee)?.first().copied().ok_or(Error::new(0, "no callee"))?),
        };
        let call = self.push(Inst::SwiftCall(target, call_args, sret), Some(Type::Ptr));
        let out: Vec<Value> =
            extra.iter().enumerate().map(|(n, &t)| self.push(Inst::Result(call, n as u32 + 1), Some(t))).collect();
        if let Some(p) = error {
            self.store(call, p, 0);
        }
        Ok(out)
    }

    /// The RYVEX arguments of an argument passed as `pass`.
    fn lower_arg(&mut self, pass: &Pass, vs: Vec<Value>) -> Result<Vec<Value>, Error> {
        Ok(match pass {
            Pass::Leaves(_) => vs,
            Pass::Widened { signed, bits } => {
                let v = vs[0];
                let v = if *signed {
                    let s = self.sext_in(v, *bits);
                    self.sresize(s, Type::I32)
                } else {
                    self.resize(v, Type::I32)
                };
                vec![v]
            }
            Pass::ByVal { size } => {
                let p = vs[0];
                let mut words = vec![];
                for j in 0..size.div_ceil(8) {
                    let n = (size - 8 * j).min(8);
                    let w = self.load_bytes(p, 8 * j as i64, n);
                    words.push(self.resize(w, Type::I64));
                }
                words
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
