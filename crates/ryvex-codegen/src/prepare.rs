//! Preparing a function of the IR for instruction selection.
//!
//! Phis become copies at the end of predecessors. For that, an edge from a
//! block with several successors to a block with phis is split by a new block
//! that holds the copies, but for the edge back to the head of a loop when
//! its copies may be made before the branch of the block it leaves (see
//! [`latch_copies`]): the loop then branches back to its head itself, with no
//! block that only jumps; the next value of a counter or of a pointer is
//! computed as late as that asks for ([`latches`]). Blocks are laid out in
//! reverse postorder, without the unreachable ones. A switch of many cases is
//! first cut in smaller ones ([`crate::switches`]).
//!
//! Two things more are done here for every backend with registers: a constant
//! added to an address goes to the offsets of the loads and the stores that
//! read it ([`fold_offsets`]), and an access of a volatile object, a call in
//! the IR, is given to them as the load or the store it is ([`made`]).

use crate::regalloc::{EarlyCopies, Reg};
use crate::srcmap::{Marks, Origin};
use crate::switches::Table;
use ryvex_ir::analysis::{Cfg, DomTree};
use ryvex_ir::{BinOp, Block, CastOp, Function, ICond, Inst, Term, Type, Value};
use std::collections::HashMap;

/// Whether the copies of an edge back to the head of a loop are made
/// before the branch that takes it, where they may be ([`latch_copies`]).
pub const LATCH_COPIES: bool = true;

pub struct Prepared {
    pub func: Function,
    pub cfg: Cfg,
    /// The blocks in the order of the code.
    pub order: Vec<Block>,
    /// How many times each value is read.
    pub uses: Vec<u32>,
    /// For each block that ends in a branch, the successor whose phis it
    /// copies before that branch, if one does (see [`latch_copies`]): the
    /// copies of [`Prepared::phi_moves`], made as those of a jump are.
    pub latch: Vec<Option<Block>>,
    /// The fewest cases of a table of jumps ([`crate::switches::fewest`]),
    /// for a backend that has some.
    tables: Option<usize>,
    /// The blocks added to search the cases of a switch, each with the block
    /// that ends by it.
    cut: Vec<(Block, Block)>,
    /// The phis whose copies are made, until the end of the block being
    /// lowered: none may be read any more ([`Prepared::read`]).
    written: std::cell::RefCell<Vec<Value>>,
}

/// What a target does with the integers it loads.
#[derive(Clone, Copy)]
struct Words {
    /// The order of the bytes ([`crate::halves`]).
    order: ryvex_ir::ByteOrder,
    /// Whether its registers have 64 bits.
    wide: bool,
    /// Whether two words are copied through a register of vectors
    /// ([`crate::whole`]).
    whole: bool,
    /// Whether it reads 16 bits at an odd address: MIPS and SPARC refuse
    /// it, the system of a RISC-V may do it, slowly, and
    /// [`crate::cpu::Features::ALIGNED`] says not to.
    odd: bool,
}

impl Prepared {
    /// The preparation of the backend of an architecture: it is left the
    /// switches of [`Prepared::table`], when it has tables of jumps.
    pub fn for_arch(f: &Function, arch: crate::Arch) -> Prepared {
        let address = arch.data_layout().mask(ryvex_ir::Type::Ptr);
        // The targets the vectorizer writes loops for, which start by a few
        // tests that all lead to the loop as it was.
        let share = arch.vectors() != ryvex_ir::Vectors::None;
        // Whether the overflow of products is a flag too, where that of sums
        // is one.
        let flags = match arch {
            crate::Arch::X86_64 => Some(true),
            crate::Arch::Aarch64 => Some(false),
            _ => None,
        };
        let whole = arch.vectors() == ryvex_ir::Vectors::Sse2;
        let odd = matches!(arch, crate::Arch::X86_64 | crate::Arch::I686 | crate::Arch::Aarch64)
            && !crate::cpu::current().has(crate::cpu::Features::ALIGNED);
        let words = Some(Words { order: arch.byte_order(), wide: address == u64::MAX, whole, odd });
        Prepared::of(f, crate::switches::fewest(arch), address, words, share, arch == crate::Arch::X86_64, flags)
    }

    /// For a backend that compares the cases of a switch one after the
    /// other.
    pub fn new(f: &Function) -> Prepared {
        Prepared::of(f, None, u64::MAX, None, false, false, None)
    }

    /// `address`: the greatest value of a `ptr`; `words`: for
    /// a known architecture; `share`: see
    /// [`share_phi_edges`]; `prefetch`: whether the backend has an
    /// instruction for [`crate::asm::prefetched`]; `flags`: whether it reads
    /// the overflow of sums, and of products, in flags
    /// ([`crate::overflow::apart`]).
    fn of(
        f: &Function,
        tables: Option<usize>,
        address: u64,
        words: Option<Words>,
        share: bool,
        prefetch: bool,
        flags: Option<bool>,
    ) -> Prepared {
        let mut func = f.clone();
        if let Some(products) = flags {
            crate::overflow::apart(&mut func, &|op, _, _| products || op != BinOp::Mul);
        }
        fold_offsets(&mut func, prefetch);
        if let Some(words) = words {
            if words.whole {
                crate::whole::copies(&mut func);
            }
            crate::halves::bytes(&mut func, words.order, words.odd);
            if words.wide {
                crate::halves::apart(&mut func, words.order);
            }
            crate::halves::bytes(&mut func, words.order, words.odd);
        }
        if share {
            crate::low32::narrow(&mut func);
            // x86-64, whose operands scale by 1 to 8, and AArch64.
            crate::scaled::apart(&mut func, !prefetch);
        }
        let cut = crate::switches::split(&mut func, tables, address);
        late_steps(&mut func);
        let latch = if LATCH_COPIES { latches(&mut func, address) } else { vec![None; func.blocks.len()] };
        if share {
            share_phi_edges(&mut func, &latch);
        }
        split_phi_edges(&mut func, &latch);
        if share {
            split_exits(&mut func);
        }
        let mut latch = latch;
        latch.resize(func.blocks.len(), None);
        let cfg = Cfg::new(&func);
        let order = cfg.rpo.clone();
        let uses = func.use_counts();
        Prepared { func, cfg, order, uses, latch, tables, cut, written: Default::default() }
    }

    /// The table of jumps of the cases of a switch, for a backend that has
    /// them ([`crate::switches::table`]).
    pub fn table(&self, cases: &[(u64, Block)], default: Block) -> Option<Table> {
        crate::switches::table(cases, default, self.tables?)
    }

    /// Whether the table of a switch on `x` has all the values `x` may have,
    /// which need then not be compared with its length: those `x` may have
    /// after the last one are added when they are few.
    pub fn whole_table(&self, x: Value, table: &mut Table, default: Block) -> bool {
        crate::switches::whole(&self.func, x, table, default)
    }

    /// Whether a table of jumps is read in the block `b`, which a loop comes
    /// back to: what does not change from one turn to the next (an address)
    /// is better computed before.
    pub fn table_in_loop(&self, b: Block) -> bool {
        matches!(&self.func.block(b).term, Term::Switch(_, cases, default) if self.table(cases, *default).is_some())
            && crate::switches::in_loop(&self.cfg, b)
    }

    /// The same, where the end of the first block may compute it: not that
    /// of one whose call may go on in a landing block, which would not have
    /// it.
    pub fn table_made_first(&self, b: Block) -> bool {
        self.table_in_loop(b) && !matches!(self.func.block(self.func.entry()).term, Term::Invoke(..))
    }

    /// Says that the copies of the phis of `to` on the edge from `b` are
    /// made, before the branch that ends `b`: that branch reads none of
    /// these phis ([`Prepared::read`]), nor does what follows the loop,
    /// which the allocator checks on the code itself. `regs`: the register
    /// of each value (the two halves, in two tables).
    pub fn copied(&self, b: Block, to: Block, regs: &[&[Option<Reg>]]) -> EarlyCopies {
        let phis: Vec<Value> = self.phi_moves(b, to).into_iter().map(|(phi, _)| phi).collect();
        let exit = self.func.block(b).term.successors().into_iter().find(|&t| t != to).expect("a way out of the loop");
        let early = EarlyCopies {
            function: self.func.name.clone(),
            block: self.cfg.order[b.index()],
            exit: self.cfg.order[exit.index()],
            phis: phis.iter().flat_map(|&p| regs.iter().filter_map(move |r| Some((p, r[p.index()]?)))).collect(),
        };
        self.written.replace(phis);
        early
    }

    /// Says that a block is lowered: the phis may be read again.
    pub fn block_done(&self) {
        self.written.borrow_mut().clear();
    }

    /// Checks that `v`, which a backend reads or writes, is not a phi
    /// already copied over in the block being lowered: the code would read
    /// the value of the next turn of a loop. No code is better than wrong
    /// code. The blocks after the loop, and the values that share the
    /// register of a phi, are checked on the code, by
    /// [`crate::regalloc::allocate`] (see [`EarlyCopies`]).
    pub fn read(&self, v: Value) {
        let written = self.written.borrow().contains(&v);
        assert!(!written, "{}: v{} is read after the copies of its loop", self.func.name, v.0);
    }

    /// Where the code of the end of `b` comes from: the end of the block of
    /// the function given, whose switch a block added may search.
    pub fn end(&self, b: Block) -> Origin {
        Origin::Term(self.cut.iter().find(|c| c.0 == b).map_or(b, |c| c.1))
    }

    /// The marks of the code of `b`, which start with the block itself, or
    /// with the end of the one whose switch it searches.
    pub fn marks(&self, b: Block) -> Marks {
        match self.end(b) {
            Origin::Term(from) if from != b => Marks(vec![(0, Origin::Term(from))]),
            _ => Marks::of(b),
        }
    }

    /// The copies an edge implies: for each phi of `to`, (phi, value from `from`).
    pub fn phi_moves(&self, from: Block, to: Block) -> Vec<(Value, Value)> {
        let f = &self.func;
        f.block(to)
            .insts
            .iter()
            .map_while(|&v| match f.inst(v) {
                Inst::Phi(incoming) => Some((v, incoming.iter().find(|x| x.0 == from).map(|x| x.1))),
                _ => None,
            })
            .filter_map(|(v, x)| x.map(|x| (v, x)))
            .collect()
    }

    /// The block laid out after `b`, if any.
    pub fn next_block(&self, b: Block) -> Option<Block> {
        let i = self.cfg.order[b.index()];
        self.order.get(i + 1).copied()
    }
}

/// The offsets that the loads and the stores of every target with registers
/// have room for.
const NEAR: std::ops::RangeInclusive<i64> = -256..=2047;

/// An addition of a constant that is only the address of loads and stores
/// goes to their offsets (`*(p - 1)` is `load p-1`), when all of them stay
/// [`NEAR`]: the instructions have room for it, and the constant and the
/// sum take no register. One that something else reads too (the next value
/// of a pointer that a loop carries) is computed anyway and stays the
/// address. With `prefetch`, those of the [`crate::asm::prefetched`] too.
fn fold_offsets(f: &mut Function, prefetch: bool) {
    // The address read by an access, but not one that stores itself.
    let access = |f: &Function, v: Value| match *f.inst(v) {
        Inst::Load(a, off) => Some((a, off)),
        Inst::Store(x, a, off) if x != a => Some((a, off)),
        Inst::Asm(ref asm) if prefetch => crate::asm::prefetched(asm).map(|(_, a, off)| (a, off)),
        _ => None,
    };
    let constant = |f: &Function, v: Value| match *f.inst(v) {
        Inst::Iconst(k) => Some(k),
        Inst::Cast(CastOp::Bitcast, x) => match *f.inst(x) {
            Inst::Iconst(k) => Some(k),
            _ => None,
        },
        _ => None,
    };
    // An address as another one and a constant, whether the sum is one of
    // `ptr` or of the bits of one. With no other address, but the bits of
    // one (a sum: base, index and constant), the address becomes these.
    let uses = f.use_counts();
    let split = |f: &Function, a: Value| {
        let sum = match *f.inst(a) {
            Inst::Cast(CastOp::Bitcast, x) if f.ty(x).is_some_and(|t| t.is_int()) => x,
            _ => a,
        };
        let Inst::Bin(BinOp::Add, x, k, _) = *f.inst(sum) else { return None };
        let bits = f.ty(sum)?.bits();
        let k = constant(f, k)?;
        // Of the 32 bits of an address, or 64.
        let k = if bits == 32 { i64::from(k as u32 as i32) } else { k as i64 };
        let base = match *f.inst(x) {
            _ if f.ty(x) == Some(Type::Ptr) => x,
            Inst::Cast(CastOp::Bitcast, p) if f.ty(p) == Some(Type::Ptr) => p,
            _ if uses[sum.index()] == 1 && f.ty(sum) != Some(Type::Ptr) => x,
            _ => return None,
        };
        Some((base, k))
    };
    // For each address split, how many accesses it is that of, and whether
    // their offsets are near.
    let mut sums: Vec<(Value, (Value, i64), u32, bool)> = vec![];
    let mut of = std::collections::HashMap::new();
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        let Some((a, off)) = access(f, v) else { continue };
        let i = *of.entry(a).or_insert_with(|| {
            split(f, a).map(|s| {
                sums.push((a, s, 0, true));
                sums.len() - 1
            })
        });
        if let Some(i) = i {
            let sum = &mut sums[i];
            sum.2 += 1;
            sum.3 &= NEAR.contains(&(sum.1.1 + i64::from(off)));
        }
    }
    if sums.is_empty() {
        return;
    }
    sums.retain(|(a, _, n, near)| *near && uses[a.index()] == *n);
    let sums: std::collections::HashMap<Value, (Value, i64)> = sums.into_iter().map(|s| (s.0, s.1)).collect();
    if sums.is_empty() {
        return;
    }
    for b in 0..f.blocks.len() {
        for i in 0..f.blocks[b].insts.len() {
            let v = f.blocks[b].insts[i];
            let Some(&(base, k)) = access(f, v).and_then(|(a, _)| sums.get(&a)) else { continue };
            let address = f.ty(base) == Some(Type::Ptr);
            if let Inst::Load(a, off) | Inst::Store(_, a, off) = f.inst_mut(v) {
                if address {
                    *a = base;
                }
                *off += k as i32;
            } else if let Inst::Asm(asm) = f.inst_mut(v)
                && let [ryvex_ir::AsmOperand::Mem { addr, offset }] = &mut asm.operands[..]
            {
                if address {
                    *addr = base;
                }
                *offset += k as i32;
            }
        }
    }
    // The sums, and what only they read, are computed no more.
    let mut gone = vec![];
    for (a, (base, _)) in sums {
        if f.ty(base) == Some(Type::Ptr) {
            gone.push(a);
        } else if let Inst::Cast(_, x) = f.inst_mut(a) {
            gone.push(std::mem::replace(x, base));
        }
    }
    let mut uses = f.use_counts();
    let mut i = 0;
    while let Some(&v) = gone.get(i) {
        i += 1;
        f.inst(v).for_each_arg(|x| {
            uses[x.index()] -= 1;
            if uses[x.index()] == 0 && matches!(f.inst(x), Inst::Cast(..) | Inst::Bin(BinOp::Add, ..) | Inst::Iconst(_))
            {
                gone.push(x);
            }
        });
    }
    let gone: std::collections::HashSet<Value> = gone.into_iter().collect();
    for b in &mut f.blocks {
        b.insts.retain(|v| !gone.contains(v));
    }
}

/// The instruction a backend makes of `v`: its own, but for an access of a
/// volatile object, which the C front-end and the importer of LLVM IR write
/// as a call to a function that makes it (`volatile.load.i32`,
/// `volatile.store.i32`), so that no pass merges it, moves it or drops it.
/// Nothing is left to do that here: it is the load or the store itself, of
/// the alignment of its type (another one stays a call).
pub fn made(f: &Function, v: Value) -> Inst {
    let inst = f.inst(v);
    let Inst::Call(callee, args, _) = inst else { return inst.clone() };
    let named = |what: &str, t: Type| {
        let name =
            callee.strip_prefix("volatile.").and_then(|c| c.strip_prefix(what)).and_then(|c| c.strip_prefix('.'));
        !t.is_vector() && !t.is_wide() && name.is_some_and(|name| name == t.to_string())
    };
    match (&args[..], f.ty(v)) {
        (&[a], Some(t)) if named("load", t) => Inst::Load(a, 0),
        (&[x, a], None) if named("store", f.value_type(x)) => Inst::Store(x, a, 0),
        _ => inst.clone(),
    }
}

/// Whether `name` is a function of the C library or of that of the compiler
/// that RYVEX itself makes calls of, none of which has variable arguments
/// ([`ryvex_ir::Module::fixed`]).
pub fn is_of_runtime(name: &str) -> bool {
    matches!(
        name,
        "memcpy" | "memmove" | "memset" | "memcmp" | "bcmp" | "strlen" | "_Unwind_Resume" | "__stack_chk_fail"
    ) || name.starts_with("__ryvex_")
}

/// The functions of a module that a backend compiles: all of them, but
/// those of the accesses of volatile objects whose calls [`made`] makes
/// the access itself, which nothing calls then. (An integer wider than the
/// registers, a float or a vector may be made of several accesses: their
/// functions stay.)
pub fn compiled(module: &ryvex_ir::Module, arch: crate::Arch) -> impl Iterator<Item = &Function> {
    let made = move |f: &Function| {
        let name = f.name.strip_prefix("volatile.").and_then(|n| n.split_once('.'));
        let wide = arch.pointer_bits() == 64;
        f.linkage.is_local()
            && name.is_some_and(|(what, t)| {
                matches!(what, "load" | "store") && (matches!(t, "i8" | "i16" | "i32" | "ptr") || (wide && t == "i64"))
            })
    };
    module.functions.iter().filter(move |f| !made(f))
}

/// The function without vectors, for a backend that has no vector
/// registers: each vector value becomes its lanes and each operation on
/// vectors one operation per lane ([`ryvex_ir::vector::scalarize`]). A
/// function without vectors is given back as it is; one that takes, gives
/// or passes a vector to a call is refused.
pub fn without_vectors(f: &Function) -> crate::Result<std::borrow::Cow<'_, Function>> {
    if !ryvex_ir::vector::has_vectors(f) {
        return Ok(std::borrow::Cow::Borrowed(f));
    }
    ryvex_ir::vector::scalarize(f).map(std::borrow::Cow::Owned).map_err(|e| crate::Error(e.message))
}

/// The function without vectors of 32 bytes, for a backend whose vector
/// registers have 16 (or a build without AVX on x86-64): each becomes its
/// two halves ([`ryvex_ir::vector::split`]). A function without them is
/// given back as it is; one that takes, gives or passes one to a call is
/// refused.
pub fn split_wide<'a>(f: &'a Function, target: &str) -> crate::Result<std::borrow::Cow<'a, Function>> {
    if !ryvex_ir::vector::has_wide(f) {
        return Ok(std::borrow::Cow::Borrowed(f));
    }
    ryvex_ir::vector::split(f, target).map(std::borrow::Cow::Owned).map_err(|e| crate::Error(e.message))
}

/// For a backend with vector registers: the operations on vectors for
/// which `native` is false made lane by lane ([`ryvex_ir::vector::expand`]).
/// The values of the function keep their numbers.
pub fn expand_vectors<'a>(
    f: &'a Function,
    native: &dyn Fn(&Function, &Inst, ryvex_ir::Type) -> bool,
) -> std::borrow::Cow<'a, Function> {
    if !ryvex_ir::vector::has_vectors(f) {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    if ryvex_ir::vector::expand(&mut g, native) { std::borrow::Cow::Owned(g) } else { std::borrow::Cow::Borrowed(f) }
}

/// The function with the vectors of the IR it receives and passes as the
/// Microsoft convention of x86-64 passes an `__m128` (its default one, not
/// `__vectorcall`): by the address of a copy aligned to 16 bytes, which
/// the caller makes, in the position of the vector, named or variable. A
/// vector parameter becomes that address, which the vector is read from;
/// each vector argument of a call is written to a slot of the frame (the
/// n-th vector of every call to the n-th slot, which the call alone reads),
/// and the call is given its address. A vector result is left to the
/// backend, which returns it whole in xmm0. A function that passes no
/// vector is given back as it is; the values of the others keep their
/// numbers. `of_windows`, the conventions of the IR that are the one of
/// Microsoft: the functions and the calls of the others are left as they
/// are.
pub fn vectors_by_reference<'a>(
    f: &'a Function,
    of_windows: &dyn Fn(ryvex_ir::Conv) -> bool,
) -> std::borrow::Cow<'a, Function> {
    let vector = |v: &Value| f.value_type(*v).is_vector();
    let passed = |i: &Inst| match i {
        Inst::Call(_, args, _) | Inst::CallInd(_, args, _) if of_windows(ryvex_ir::Conv::C) => args.clone(),
        Inst::CallAs(conv, _, args, _) if of_windows(*conv) => args.clone(),
        _ => vec![],
    };
    let calls = f.blocks.iter().flat_map(|b| &b.insts).any(|&v| passed(f.inst(v)).iter().any(vector));
    let own = of_windows(f.conv) && f.params.iter().any(|t| t.is_vector());
    if !calls && !own {
        return std::borrow::Cow::Borrowed(f);
    }
    let mut g = f.clone();
    let entry = g.entry().index();
    // The parameters: an address, then the vector read from it.
    let mut insts = vec![];
    for v in std::mem::take(&mut g.blocks[entry].insts) {
        if let Inst::Param(i) = *g.inst(v)
            && own
            && g.value_type(v).is_vector()
        {
            let p = g.add_inst(Inst::Param(i), Some(ryvex_ir::Type::Ptr));
            *g.inst_mut(v) = Inst::Load(p, 0);
            insts.push(p);
        }
        insts.push(v);
    }
    g.blocks[entry].insts = insts;
    for t in &mut g.params {
        if own && t.is_vector() {
            *t = ryvex_ir::Type::Ptr;
        }
    }
    // The arguments: each vector written to its slot before the call.
    let bytes = g.insts.iter().filter_map(|i| i.ty).filter(|t| t.is_vector()).map(|t| t.bytes()).max().unwrap_or(16);
    let mut slots: Vec<Value> = vec![];
    for b in 0..g.blocks.len() {
        let mut insts = vec![];
        for v in std::mem::take(&mut g.blocks[b].insts) {
            let mut args = passed(g.inst(v));
            let mut n = 0;
            for a in &mut args {
                if !g.value_type(*a).is_vector() {
                    continue;
                }
                if n == slots.len() {
                    slots.push(g.add_inst(Inst::Slot { size: bytes, align: bytes }, Some(ryvex_ir::Type::Ptr)));
                }
                insts.push(g.add_inst(Inst::Store(*a, slots[n], 0), None));
                *a = slots[n];
                n += 1;
            }
            if n > 0 {
                match g.inst_mut(v) {
                    Inst::Call(_, list, _) | Inst::CallInd(_, list, _) | Inst::CallAs(_, _, list, _) => *list = args,
                    _ => unreachable!("a call"),
                }
            }
            insts.push(v);
        }
        g.blocks[b].insts = insts;
    }
    // The slots after the parameters.
    let at = g.blocks[entry].insts.iter().take_while(|&&v| matches!(g.inst(v), Inst::Param(_))).count();
    g.blocks[entry].insts.splice(at..at, slots);
    std::borrow::Cow::Owned(g)
}

/// Refuses a function that moves its stack pointer while it runs
/// ([`Function::uses_dynamic_stack`]: `alloca`, `stacksave`,
/// `stackrestore`), for a backend that does not compile those.
pub fn refuse_dynamic_stack(f: &Function, target: &str) -> crate::Result<()> {
    if f.uses_dynamic_stack() {
        return Err(crate::Error(format!(
            "@{}: memory of the stack of a size known when the program runs (alloca, variable length arrays) \
             is not compiled for {target}",
            f.name
        )));
    }
    Ok(())
}

/// Refuses a function that writes more bytes below its arguments on the
/// stack ([`Function::stack_args`]) than the target has there: `room`
/// bytes, none for a target whose return address or register save area
/// is right below them.
pub fn refuse_stack_args(f: &Function, target: &str, room: u32) -> crate::Result<()> {
    match f.stack_args() {
        Some(n) if n > room => Err(crate::Error(format!(
            "@{}: stackargs {n}: {target} has {room} bytes below the arguments on the stack",
            f.name
        ))),
        _ => Ok(()),
    }
}

/// [`latch_copies`], once the values of the next turn are computed as late
/// as they may be. `while (n--) s += *p++` computes `p + 1` before it reads
/// `p`, and `n - 1` before the branch looks at `n`: both values then live
/// at once, and each turn copies one to the other on a block of its own,
/// which jumps back.
///
/// - The next value of a phi, itself plus a constant, that the block goes
///   on to compute before a read of the phi, goes after it: before what
///   reads that value first, or to the end of the block (before the call of
///   an `invoke`).
/// - A branch back that compares the phi with a constant compares the next
///   value, with that constant and the step (`n - 1 != -1` for `n != 0`,
///   whatever the wrap), when nothing else reads the phi after: kept only
///   where the copies then go before the branch.
fn latches(f: &mut Function, address: u64) -> Vec<Option<Block>> {
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let mut pos: Option<Vec<Option<(Block, usize)>>> = None;
    // The blocks whose branch is changed, as they were.
    let mut changed: Vec<(Block, Vec<Value>, Term)> = vec![];
    for b in f.block_ids() {
        if !cfg.reachable(b) {
            continue;
        }
        let Some(s) = f.block(b).term.successors().into_iter().find(|&s| dom.dominates(s, b)) else { continue };
        let received: Vec<(Value, Value)> = f
            .block(s)
            .insts
            .iter()
            .map_while(|&v| match f.inst(v) {
                Inst::Phi(incoming) => Some(incoming.iter().find(|x| x.0 == b).map(|x| (v, x.1))),
                _ => None,
            })
            .flatten()
            .collect();
        for (p, x) in received {
            let pos = pos.get_or_insert_with(|| ryvex_ir::analysis::positions(f));
            let Some((at, _)) = pos[x.index()] else { continue };
            if !dom.dominates(s, at) {
                continue;
            }
            let Some((chain, step)) = next_value(f, p, x) else { continue };
            // All in one block, whose positions may be old: a move keeps
            // each value in its block.
            if chain.iter().any(|v| pos[v.index()].is_none_or(|(c, _)| c != at)) {
                continue;
            }
            sink(f, at, p, &chain);
            if at == b
                && let Some(term) = branch_on_next(f, b, p, x, step, address, &dom)
            {
                changed.push((b, f.block(b).insts.clone(), f.block(b).term.clone()));
                let (cond, k, old) = term;
                let t = f.value_type(x);
                let k = f.add_inst(Inst::Iconst(k), Some(t));
                let end = room_at_end(f, Block(0));
                f.blocks[0].insts.insert(end, k);
                let c = f.add_inst(Inst::Icmp(cond, x, k), Some(Type::I8));
                let block = f.block_mut(b);
                block.insts.retain(|&v| Some(v) != old);
                block.insts.push(c);
                if let Term::Br(on, ..) = &mut block.term {
                    *on = c;
                }
                pos.resize(f.insts.len(), None);
            }
        }
    }
    let latch = latch_copies(f);
    let mut back = false;
    for (b, insts, term) in changed {
        if latch[b.index()].is_none() {
            let block = f.block_mut(b);
            (block.insts, block.term) = (insts, term);
            back = true;
        }
    }
    // What a block reads at its end counts for the others.
    if back { latch_copies(f) } else { latch }
}

/// The sum of a phi and a constant, computed before the last read of the
/// phi in its block, goes just after that read when the phi is dead there:
/// both may then have one register (`a[n++] = x` where only some turns of
/// the loop do it, whose next value goes to another phi), where [`latches`]
/// only looks at the phis of the loop itself. An access whose address is
/// computed from the phi reads it ([`last_read`]).
/// Not after a call, whose other results are read right after it.
fn late_steps(f: &mut Function) {
    let mut found: Vec<(Block, Value, Value)> = vec![];
    for b in f.block_ids() {
        let insts = &f.block(b).insts;
        for (i, &v) in insts.iter().enumerate() {
            let Inst::Bin(BinOp::Add | BinOp::Sub, p, k, _) = *f.inst(v) else { continue };
            if matches!(f.inst(p), Inst::Phi(_))
                && matches!(f.inst(k), Inst::Iconst(_))
                && last_read(f, insts, p, v).is_some_and(|last| last > i)
            {
                found.push((b, p, v));
            }
        }
    }
    if found.is_empty() {
        return;
    }
    let cfg = Cfg::new(f);
    for (b, p, v) in found {
        let insts = &f.block(b).insts;
        let Some(from) = insts.iter().position(|&u| u == v) else { continue };
        let reads = |u: Value, x: Value| {
            let mut found = false;
            f.inst(u).for_each_arg(|a| found |= a == x);
            found
        };
        let Some(last) = last_read(f, insts, p, v) else { continue };
        if last <= from
            || last >= room_at_end(f, b)
            || insts[from + 1..=last].iter().any(|&u| reads(u, v) || f.inst(u).is_call())
        {
            continue;
        }
        if live_after(f, &cfg, p, b) {
            continue;
        }
        f.block_mut(b).insts[from..=last].rotate_left(1);
    }
}

/// Where the instructions of a block read `p` last, `but` one: itself, or in
/// the address of an access that is made of it there (`p` times the size of
/// an element, plus a base), which the access may compute.
fn last_read(f: &Function, insts: &[Value], p: Value, but: Value) -> Option<usize> {
    let mut of = vec![p];
    let mut last = None;
    for (i, &u) in insts.iter().enumerate().filter(|x| *x.1 != but) {
        let made = match *f.inst(u) {
            Inst::Bin(BinOp::Shl, x, k, _) => of.contains(&x) && matches!(f.inst(k), Inst::Iconst(1..=3)),
            Inst::Bin(BinOp::Add, x, y, _) => of.contains(&x) || of.contains(&y),
            Inst::Cast(CastOp::Bitcast, x) => of.contains(&x),
            _ => false,
        };
        let mut read = matches!(*f.inst(u), Inst::Load(a, _) | Inst::Store(_, a, _) if of.contains(&a));
        f.inst(u).for_each_arg(|a| read |= a == p);
        if read {
            last = Some(i);
        }
        if made {
            of.push(u);
        }
    }
    last
}

/// Whether the phi `p` is read after the block `b`, or by its end, before it
/// is written again; `true` too when it takes long to know.
fn live_after(f: &Function, cfg: &Cfg, p: Value, b: Block) -> bool {
    const MOST: usize = 64;
    let mut read = f.block(b).term.arg() == Some(p);
    let mut seen = vec![b];
    let mut todo: Vec<(Block, Block)> = cfg.succs[b.index()].iter().map(|&s| (b, s)).collect();
    while let Some((from, to)) = todo.pop() {
        if read || seen.len() > MOST {
            return true;
        }
        let mut writes = false;
        for &v in &f.block(to).insts {
            match f.inst(v) {
                Inst::Phi(incoming) => {
                    read |= incoming.iter().any(|&(q, x)| q == from && x == p);
                    writes |= v == p;
                }
                inst if !writes => inst.for_each_arg(|a| read |= a == p),
                _ => break,
            }
        }
        if writes || seen.contains(&to) {
            continue;
        }
        read |= f.block(to).term.arg() == Some(p);
        seen.push(to);
        todo.extend(cfg.succs[to.index()].iter().map(|&s| (to, s)));
    }
    read
}

/// For a phi `p` whose next value is `x`, itself plus a constant: what
/// computes `x` from it, in order (with the copies of bits between a `ptr`
/// and an integer), and the constant.
fn next_value(f: &Function, p: Value, x: Value) -> Option<(Vec<Value>, u64)> {
    let mut chain = vec![];
    let mut step = None;
    let mut v = x;
    while v != p {
        chain.push(v);
        v = match *f.inst(v) {
            Inst::Cast(CastOp::Bitcast, y) if f.ty(y).is_some_and(|t| t.is_int() || t == Type::Ptr) => y,
            Inst::Bin(op @ (BinOp::Add | BinOp::Sub), y, k, _) if step.is_none() => {
                let Inst::Iconst(k) = *f.inst(k) else { return None };
                step = Some(if op == BinOp::Add { k } else { k.wrapping_neg() });
                y
            }
            _ => return None,
        };
        if chain.len() > 3 {
            return None;
        }
    }
    chain.reverse();
    Some((chain, step?))
}

/// Where an instruction may go last in a block: at its end, but before the
/// call that an `invoke` ends it with, which has to stay the last (and what
/// is after it does not run when it unwinds).
pub(crate) fn room_at_end(f: &Function, b: Block) -> usize {
    let insts = &f.block(b).insts;
    match f.block(b).term {
        Term::Invoke(..) => insts.iter().rposition(|&v| f.inst(v).is_call()).unwrap_or(insts.len()),
        _ => insts.len(),
    }
}

/// Moves `chain`, which computes the next value of a phi `p` in the block
/// `b`, after the reads of `p` that come later there, if none of its values
/// is read before (see [`latches`]).
fn sink(f: &mut Function, b: Block, p: Value, chain: &[Value]) {
    let insts = &f.block(b).insts;
    let Some(first) = insts.iter().position(|&v| v == chain[0]) else { return };
    let reads = |v: Value, of: &dyn Fn(Value) -> bool| {
        let mut found = false;
        f.inst(v).for_each_arg(|a| found |= of(a));
        found
    };
    let after = || insts.iter().enumerate().skip(first).filter(|(_, v)| !chain.contains(v));
    // A copy of the bits of the phi is the phi.
    let mut same = vec![p];
    let mut last = None;
    for (i, &v) in after() {
        if reads(v, &|a| same.contains(&a)) {
            last = Some(i);
            if matches!(f.inst(v), Inst::Cast(CastOp::Bitcast, _)) {
                same.push(v);
            }
        }
    }
    let to = after().find(|&(_, &v)| reads(v, &|a| chain.contains(&a))).map_or(room_at_end(f, b), |(i, _)| i);
    if last.is_none_or(|last| last >= to) {
        return;
    }
    let (head, tail) = insts.split_at(to);
    let kept = head.iter().filter(|v| !chain.contains(v)).chain(chain);
    let moved = kept.chain(tail.iter().filter(|v| !chain.contains(v))).copied().collect();
    f.block_mut(b).insts = moved;
}

/// For a block `b` that goes back to the head of a loop when the phi `p`
/// differs from a constant, or equals it, and computes `x`, that phi plus
/// `step`: the condition on `x`, the constant it is compared with, and the
/// comparison it replaces, if the phi has no reader after `x` but the
/// branch (see [`latches`]).
fn branch_on_next(
    f: &Function,
    b: Block,
    p: Value,
    x: Value,
    step: u64,
    address: u64,
    dom: &DomTree,
) -> Option<(ICond, u64, Option<Value>)> {
    let t = f.ty(p)?;
    if !matches!(t, Type::I32 | Type::I64) || f.ty(x) != Some(t) || t.bits() == 64 && address >> 32 == 0 {
        return None;
    }
    let block = f.block(b);
    let Term::Br(c, ..) = block.term else { return None };
    let (cond, k, old) = match *f.inst(c) {
        _ if c == p => (ICond::Ne, 0, None),
        Inst::Icmp(cond @ (ICond::Eq | ICond::Ne), y, k) if y == p => match *f.inst(k) {
            Inst::Iconst(k) => (cond, k, Some(c)),
            _ => return None,
        },
        _ => return None,
    };
    // Every instruction that compares has room for the constant.
    let k = k.wrapping_add(step) & t.mask();
    if !(-256..256).contains(&t.sext(k)) {
        return None;
    }
    // No other reader of the phi after `x`, nor of the comparison.
    let made = block.insts.iter().position(|&v| v == x)?;
    let mut reads = 0;
    for (u, i) in f.block_ids().flat_map(|u| f.block(u).insts.iter().map(move |&i| (u, i))) {
        let mut found = false;
        f.inst(i).for_each_arg(|a| {
            found |= a == p;
            reads += u32::from(Some(a) == old);
        });
        if !found || Some(i) == old {
            continue;
        }
        let before = if u == b {
            block.insts.iter().position(|&v| v == i).is_some_and(|at| at <= made)
        } else {
            dom.dominates(u, b) && !matches!(f.inst(i), Inst::Phi(_))
        };
        if !before {
            return None;
        }
    }
    let elsewhere = f.block_ids().any(|u| u != b && f.block(u).term.arg().is_some_and(|a| a == p || Some(a) == old));
    (!elsewhere && reads == 0).then_some((cond, k, old))
}

/// The edges back to the head of a loop whose copies are made before the
/// branch that ends the block they leave, rather than on a block of their
/// own: by block, the head it goes back to. Such an edge `b -> s` leaves a
/// branch on a value (`br c, s, t`), and
///
/// - `s` dominates `b`: the copies are made at each turn anyway, and once
///   more on the way out;
/// - no phi of `s` is read after the copies, which write them before the
///   branch, on both of its ways: neither by the branch nor from where `t`
///   starts, and no value read there may be one that a backend computes,
///   from a phi of `s`, where it is read ([`read_late`]): that would read
///   the values of the next turn;
/// - each phi of `s` receives a value computed in the loop, not a constant,
///   a value from before the loop, another phi of `s` or a phi that takes
///   the value of another phi of `s` and never its own, nor one computed
///   before the last read of its phi in its block: one whose register the
///   phi may take, so that the copy, made on the way out too, is likely to
///   come to nothing.
///
/// The copies of the loop then come to nothing once the allocator gives the
/// values it carries the registers of its phis (see the webs of
/// [`crate::regalloc`]), and no block that only jumps is left on its way.
pub fn latch_copies(f: &Function) -> Vec<Option<Block>> {
    let n = f.blocks.len();
    let mut latch = vec![None; n];
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let mut live: Option<Vec<Vec<Value>>> = None;
    let mut pos: Option<Vec<Option<(Block, usize)>>> = None;
    let phis = |s: Block| -> Vec<Value> {
        f.block(s).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect()
    };
    for b in 0..n {
        let b = Block(b as u32);
        let Term::Br(c, x, y) = f.block(b).term else { continue };
        if x == y || !cfg.reachable(b) {
            continue;
        }
        for (s, t) in [(x, y), (y, x)] {
            let ps = phis(s);
            if ps.is_empty() || !dom.dominates(s, b) {
                continue;
            }
            // Each phi receives a value computed in the loop, which may take
            // its register: not a constant, nor one from before the loop, nor
            // another phi of the head (a rotation, whose copies stay).
            let pos = pos.get_or_insert_with(|| ryvex_ir::analysis::positions(f));
            let made_in_loop = |x: Value| {
                !ps.contains(&x)
                    && !matches!(f.inst(x), Inst::Iconst(_) | Inst::Fconst(_))
                    && pos.get(x.index()).copied().flatten().is_some_and(|(at, _)| dom.dominates(s, at))
            };
            // Nor a phi of the loop that takes, on some way, the value of
            // another phi of the head and never that of its own (two values
            // of the loop that trade places, whose copies stay, also on the
            // way out).
            let traded = |p: Value, x: Value| match f.inst(x) {
                Inst::Phi(incoming) => {
                    incoming.iter().any(|&(_, y)| y != p && ps.contains(&y)) && incoming.iter().all(|&(_, y)| y != p)
                }
                _ => false,
            };
            let received: Vec<(Value, Value)> = ps
                .iter()
                .filter_map(|&p| match f.inst(p) {
                    Inst::Phi(incoming) => incoming.iter().find(|x| x.0 == b).map(|x| (p, x.1)),
                    _ => None,
                })
                .collect();
            // Nor a value computed while its phi is still to be read in
            // that block (`i + 1` before the load of `a[i]`): both live at
            // once, the copy stays.
            let overlaps = |p: Value, x: Value| {
                let Some((at, k)) = pos.get(x.index()).copied().flatten() else { return false };
                let insts = &f.block(at).insts;
                insts[k + 1..].iter().any(|&y| {
                    let mut reads = false;
                    f.inst(y).for_each_arg(|a| reads |= a == p);
                    reads
                })
            };
            if !received.iter().all(|&(p, x)| made_in_loop(x) && !traded(p, x) && !overlaps(p, x)) {
                continue;
            }
            // Nothing read after the copies is made of the phis: neither the
            // condition of the branch, nor what the phis of `t` receive on
            // the edge from `b`, copied after the branch, nor what lives
            // where `t` starts, which every block after it that reads a
            // value of the loop reads.
            let kept: Vec<Value> = received.iter().map(|&(_, x)| x).collect();
            if read_late(f, &[c], &ps, &kept, true) {
                continue;
            }
            let live = live.get_or_insert_with(|| ryvex_ir::analysis::live_in(f, &cfg));
            let mut after: Vec<Value> = live[t.index()].clone();
            for p in phis(t) {
                if let Inst::Phi(incoming) = f.inst(p) {
                    after.extend(incoming.iter().filter(|x| x.0 == b).map(|x| x.1));
                }
            }
            // A value from before the loop reads none of them.
            after.retain(|v| pos[v.index()].is_some_and(|(at, _)| dom.dominates(s, at)));
            if read_late(f, &after, &ps, &kept, false) {
                continue;
            }
            latch[b.index()] = Some(s);
            break;
        }
    }
    latch
}

/// Whether a backend may read one of the phis `ps` where it reads one of the
/// values `roots`, being computed there rather than where the IR computes
/// it. `kept` are the values the phis receive for the next turn: their
/// copies read each in a register, where it is computed. `here`: the reader
/// is in the block of the values.
///
/// What a backend computes at a reader, in this block or in another one:
///
/// - a comparison, at each branch or choice that reads it, though it be
///   kept in a register too (the `cmp` before a `jcc`, the `ccmp` of a row
///   of them);
/// - a truncation, an extension, a copy or another cast, which may also
///   have the register of its operand;
/// - the bits, shifts and masks under them: a bit tested (`tbz`), the sign
///   of a float put back among its bits (`andps`);
/// - whatever computes the address of a load or a store, folded into it, and
///   any other operation, into the one that reads it (`madd`, `csinc`):
///   unless it is `kept`, since they are all left out where they are, which
///   one a phi reads may not be;
/// - a load, into the operation that reads it: in its block, or that of a
///   float in another one (see [`crate::reread`]).
///
/// Through a `kept` value of bits, backends only look for a cast or a
/// comparison under it (`x = (x >> 8) ^ ...`, a sum of the turns, is read
/// after the loop in its register). A value too many only leaves the copies
/// on a block of their own; one too few, and the allocator stops the
/// compilation (see [`crate::regalloc::EarlyCopies`]).
fn read_late(f: &Function, roots: &[Value], ps: &[Value], kept: &[Value], here: bool) -> bool {
    // Each value with whether what reads it is under a kept value.
    let mut work: Vec<(Value, bool)> = roots.iter().map(|&v| (v, false)).collect();
    let mut seen = std::collections::HashSet::new();
    while let Some((v, under)) = work.pop() {
        if !seen.insert((v, under)) {
            continue;
        }
        if ps.contains(&v) {
            if under {
                continue;
            }
            return true;
        }
        let own = kept.contains(&v);
        let next = match f.inst(v) {
            Inst::Phi(_) => continue,
            Inst::Icmp(..) | Inst::Fcmp(..) | Inst::Cast(..) | Inst::Copy(_) => false,
            Inst::Bin(BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::LShr | BinOp::AShr, ..) => under || own,
            _ if under || own => continue,
            Inst::Load(..) if here || f.value_type(v).is_float() => false,
            inst if inst.is_pure() || matches!(inst, Inst::Bin(..)) => false,
            _ => continue,
        };
        f.inst(v).for_each_arg(|a| work.push((a, next)));
    }
    false
}

/// Makes the edges that go forward from blocks with several successors to a
/// block with phis go through one block when they give its phis the same
/// values: the copies are then made in one place for all of them.
fn share_phi_edges(f: &mut Function, latch: &[Option<Block>]) {
    let blocks = f.blocks.len();
    // The edges to each block with phis that [`split_phi_edges`] will split.
    let mut to: HashMap<Block, Vec<Block>> = HashMap::new();
    for b in (0..blocks).map(|b| Block(b as u32)) {
        let mut succs = f.block(b).term.successors();
        if succs.len() < 2 {
            continue;
        }
        succs.sort();
        succs.dedup();
        for s in succs {
            let phi = f.block(s).insts.first().is_some_and(|&v| matches!(f.inst(v), Inst::Phi(_)));
            if phi && latch.get(b.index()).copied().flatten() != Some(s) {
                to.entry(s).or_default().push(b);
            }
        }
    }
    let mut to: Vec<_> = to.into_iter().filter(|(_, from)| from.len() > 1).collect();
    if to.is_empty() {
        return;
    }
    to.sort();
    let cfg = Cfg::new(f);
    for (s, from) in to {
        let phis: Vec<Value> =
            f.block(s).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect();
        let mut given: HashMap<Block, Vec<Value>> = from
            .into_iter()
            .filter(|&b| cfg.reachable(b) && cfg.order[b.index()] < cfg.order[s.index()])
            .map(|b| (b, vec![]))
            .collect();
        for &p in &phis {
            if let Inst::Phi(incoming) = f.inst(p) {
                for (b, v) in incoming {
                    if let Some(g) = given.get_mut(b) {
                        g.push(*v);
                    }
                }
            }
        }
        let mut groups: HashMap<Vec<Value>, Vec<Block>> = HashMap::new();
        for (b, values) in given {
            groups.entry(values).or_default().push(b);
        }
        let mut groups: Vec<Vec<Block>> = groups.into_values().filter(|g| g.len() > 1).collect();
        groups.iter_mut().for_each(|g| g.sort());
        groups.sort();
        for from in groups {
            let mid = f.add_block();
            f.block_mut(mid).term = Term::Jump(s);
            for &b in &from {
                f.block_mut(b).term.map_successors(|t| {
                    if *t == s {
                        *t = mid
                    }
                });
            }
            for &p in &phis {
                if let Inst::Phi(incoming) = f.inst_mut(p) {
                    incoming.retain(|i| i.0 == from[0] || from.binary_search(&i.0).is_err());
                    incoming.iter_mut().filter(|i| i.0 == from[0]).for_each(|i| i.0 = mid);
                }
            }
        }
    }
}

/// Splits every edge from a block with several successors to a block with
/// phis, but those of `latch` (see [`latch_copies`]).
pub fn split_phi_edges(f: &mut Function, latch: &[Option<Block>]) {
    let n = f.blocks.len();
    for b in 0..n {
        let b = Block(b as u32);
        let succs = f.block(b).term.successors();
        if succs.len() < 2 {
            continue;
        }
        let mut targets = succs.clone();
        targets.sort();
        targets.dedup();
        for s in targets {
            let has_phi = f.block(s).insts.first().is_some_and(|&v| matches!(f.inst(v), Inst::Phi(_)));
            if !has_phi || latch.get(b.index()).copied().flatten() == Some(s) {
                continue;
            }
            let mid = f.add_block();
            f.block_mut(mid).term = Term::Jump(s);
            f.block_mut(b).term.map_successors(|t| {
                if *t == s {
                    *t = mid
                }
            });
            let phis: Vec<Value> =
                f.block(s).insts.iter().copied().take_while(|&v| matches!(f.inst(v), Inst::Phi(_))).collect();
            for p in phis {
                if let Inst::Phi(incoming) = f.inst_mut(p) {
                    for x in incoming.iter_mut() {
                        if x.0 == b {
                            x.0 = mid;
                        }
                    }
                }
            }
        }
    }
}

/// Splits the edges out of a loop from a block with several successors to a
/// block that others than the loop go to: the allocator has a place there
/// for what it gives back on that way alone
/// ([`crate::regalloc`], a register borrowed around the loop). A block left
/// empty is passed over once the code is laid out
/// ([`crate::layout::skip_jumps`]). The ways of a call that may unwind stay:
/// an exception goes to the block that starts with the landing pad itself.
fn split_exits(f: &mut Function) {
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let mut inside = vec![false; f.blocks.len()];
    let mut cut: Vec<(Block, Block)> = vec![];
    for l in ryvex_ir::analysis::loops(&cfg, &dom) {
        l.blocks.iter().for_each(|b| inside[b.index()] = true);
        for &b in &l.blocks {
            if cfg.succs[b.index()].len() < 2 || matches!(f.block(b).term, Term::Invoke(..)) {
                continue;
            }
            for &s in &cfg.succs[b.index()] {
                if !inside[s.index()]
                    && !cut.contains(&(b, s))
                    && cfg.preds[s.index()].iter().any(|u| !inside[u.index()])
                {
                    cut.push((b, s));
                }
            }
        }
        l.blocks.iter().for_each(|b| inside[b.index()] = false);
    }
    for (b, s) in cut {
        // The way back to the head of another loop, whose copies are made
        // before the branch, has phis: it stays.
        if f.block(s).insts.first().is_some_and(|&v| matches!(f.inst(v), Inst::Phi(_))) {
            continue;
        }
        let mid = f.add_block();
        f.block_mut(mid).term = Term::Jump(s);
        f.block_mut(b).term.map_successors(|t| {
            if *t == s {
                *t = mid
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    /// A loop of one block whose exit reads `exit`: the value of the next
    /// turn (`v6`), or the phi of the turn that ends (`v5`).
    fn rotated(exit: &str) -> Function {
        parse::function(&format!(
            "fn @f(i64) -> i64 {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b1: v4]
  v5:i64 = phi [b0: v1], [b1: v6]
  v4:i64 = add v3, v2
  v6:i64 = add v5, v4
  v7:i8 = icmp slt v4, v0
  br v7, b1, b2
b2:
  ret {exit}
}}
"
        ))
        .expect("the function parses")
    }

    /// A loop left for a block that another way goes to: a block of its own
    /// on the way out, for the targets with a vectorizer.
    #[test]
    fn the_way_out_of_a_loop_has_its_block() {
        let f = parse::function(
            "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  v3:i8 = icmp slt v0, v1
  br v3, b1, b3
b1:
  v4:i64 = phi [b0: v0], [b2: v6]
  v5:i8 = icmp eq v4, v1
  br v5, b3, b2
b2:
  v6:i64 = add v4, v2
  v7:i8 = icmp slt v6, v0
  br v7, b1, b4
b3:
  ret v0
b4:
  ret v1
}
",
        )
        .expect("the function parses");
        let shared = Prepared::of(&f, None, u64::MAX, None, true, false, None);
        let Term::Br(_, out, _) = shared.func.block(Block(1)).term else { panic!("a branch") };
        assert_ne!(out, Block(3));
        assert_eq!(shared.func.block(out).term.successors(), [Block(3)]);
        // One that the loop alone goes to is its own.
        let Term::Br(_, _, end) = shared.func.block(Block(2)).term else { panic!("a branch") };
        assert_eq!(end, Block(4));
        let plain = Prepared::of(&f, None, u64::MAX, None, false, false, None);
        assert_eq!(plain.func.block(Block(1)).term.successors(), [Block(3), Block(2)]);
    }

    /// A call of a loop and one before it that unwind to the same block: an
    /// exception goes to that block itself, which starts with the landing
    /// pad, not to one that jumps to it.
    #[test]
    fn a_landing_block_stays_the_one_of_its_calls() {
        let f = parse::function(
            "fn @f() personality @p {
b0:
  call @g()
  invoke b1, b3
b1:
  call @g()
  invoke b2, b3
b2:
  v0:i8 = call @h()
  br v0, b1, b4
b3:
  v1:ptr = landingpad cleanup
  resume v1
b4:
  ret
}
",
        )
        .expect("the function parses");
        let p = Prepared::of(&f, None, u64::MAX, None, true, false, None);
        for b in [0, 1] {
            let Term::Invoke(_, to) = p.func.block(Block(b)).term else { panic!("a call that may unwind") };
            assert_eq!(to, Block(3));
        }
    }

    /// Two tests before a loop that both leave for the same block with the
    /// same value: one block of copies, for the targets with a vectorizer.
    #[test]
    fn edges_that_copy_the_same_share_a_block() {
        let f = parse::function(
            "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 7
  v3:i8 = icmp slt v0, v1
  br v3, b1, b3
b1:
  v4:i8 = icmp slt v0, v2
  br v4, b2, b3
b2:
  v5:i64 = add v0, v1
  v6:i8 = icmp slt v5, v2
  br v6, b4, b3
b3:
  v7:i64 = phi [b0: v2], [b1: v2], [b2: v5]
  ret v7
b4:
  ret v0
}
",
        )
        .expect("the function parses");
        let blocks = |arch| Prepared::for_arch(&f, arch).func.blocks.len() - f.blocks.len();
        assert_eq!(blocks(crate::Arch::X86_64), 2);
        assert_eq!(blocks(crate::Arch::Riscv64), 3);
        let p = Prepared::for_arch(&f, crate::Arch::X86_64);
        ryvex_ir::verify::function(&p.func).expect("the function prepared");
        assert_eq!(p.func.block(Block(0)).term.successors()[1], p.func.block(Block(1)).term.successors()[1]);
    }

    #[test]
    fn the_copies_of_a_loop_go_before_its_branch_back() {
        let f = rotated("v6");
        assert_eq!(latch_copies(&f)[1], Some(Block(1)));
        let p = Prepared::new(&f);
        assert_eq!(p.latch[1], Some(Block(1)));
        assert_eq!(p.func.blocks.len(), f.blocks.len(), "the edge back is not split");
    }

    #[test]
    fn a_load_the_branch_compares_reads_its_address_there() {
        // `do { x = *p; p++; } while (x != 7)`: `cmp dword [p], 7` at the
        // branch, as x86-64 and i686 write it, would read `p + 1`.
        let f = |address: &str| {
            parse::function(&format!(
                "fn @f(ptr) -> ptr {{
b0:
  v0:ptr = param 0
  v1:i64 = iconst 4
  v2:i32 = iconst 7
  jump b1
b1:
  v3:ptr = phi [b0: v0], [b1: v6]
  v4:ptr = add v3, v1
  v5:i32 = load {address}
  v6:ptr = add v3, v1
  v7:i8 = icmp ne v5, v2
  br v7, b1, b2
b2:
  ret v6
}}
"
            ))
            .expect("the function parses")
        };
        assert_eq!(latch_copies(&f("v0"))[1], Some(Block(1)));
        for address in ["v3", "v4"] {
            assert_eq!(latch_copies(&f(address))[1], None, "{address}");
        }
    }

    #[test]
    fn a_row_of_comparisons_reads_all_its_operands() {
        // Four comparisons (`cmp` then three `ccmp`), the first of a sum
        // extended: the phi is six operations under the branch.
        let f = parse::function(
            "fn @f(i64, i8) -> i64 {
b0:
  v0:i64 = param 0
  v1:i8 = param 1
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v0], [b1: v4]
  v5:i8 = trunc v3
  v6:i32 = sext v5
  v7:i32 = sext v1
  v8:i8 = icmp ne v6, v7
  v4:i64 = add v3, v2
  v9:i8 = icmp ne v4, v0
  v10:i8 = and v8, v9
  v11:i8 = icmp slt v4, v2
  v12:i8 = and v10, v11
  v13:i8 = icmp sgt v4, v2
  v14:i8 = and v12, v13
  br v14, b1, b2
b2:
  ret v4
}
",
        )
        .expect("the function parses");
        assert_eq!(latch_copies(&f)[1], None);
    }

    #[test]
    #[should_panic(expected = "read after the copies")]
    fn a_phi_already_copied_is_not_read() {
        let p = Prepared::new(&rotated("v6"));
        let early = p.copied(Block(1), Block(1), &[]);
        assert_eq!((early.block, early.exit), (1, 2));
        p.read(Value(4));
        p.read(Value(3));
    }

    #[test]
    fn a_phi_read_on_the_way_out_keeps_its_edge() {
        // The exit reads the phi: the copies before the branch would give
        // it the value of the next turn.
        let f = rotated("v5");
        assert_eq!(latch_copies(&f)[1], None);
        // A branch that reads a phi of the head through its comparison.
        let g = parse::function(
            "fn @g(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 1
  jump b1
b1:
  v3:i64 = phi [b0: v1], [b1: v4]
  v4:i64 = add v3, v2
  v7:i8 = icmp slt v3, v0
  br v7, b1, b2
b2:
  ret v4
}
",
        )
        .expect("the function parses");
        assert_eq!(latch_copies(&g)[1], None);
    }

    /// A loop of one block on a counter, `v4` its phi and `v6` its next
    /// value: `made` is computed in it, `after` is what follows it.
    fn loop_then(made: &str, after: &str) -> Option<Block> {
        let f = parse::function(&format!(
            "fn @f(ptr, i64, f64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  v40:f64 = param 2
  jump b1
b1:
  v4:i64 = phi [b0: v2], [b1: v6]
  v5:i64 = phi [b0: v2], [b1: v7]
  v8:f64 = phi [b0: v40], [b1: v9]
{made}
  v9:f64 = fadd v8, v40
  v6:i64 = add v4, v3
  v7:i64 = xor v5, v6
  v10:i8 = icmp slt v6, v1
  br v10, b1, b2
b2:
  jump b3
b3:
{after}
}}
"
        ))
        .unwrap_or_else(|e| panic!("{e}\n{made}\n{after}"));
        ryvex_ir::verify::function(&f).unwrap_or_else(|e| panic!("{e}\n{f}"));
        latch_copies(&f)[1]
    }

    #[test]
    fn what_a_loop_computes_from_a_phi_and_leaves_keeps_its_edge() {
        // Each is read two blocks after the loop, where a backend may
        // compute it.
        for (made, after) in [
            // A truncation, which may have the register of the phi.
            ("  v11:i32 = trunc v4", "  v12:i64 = sext v11\n  ret v12"),
            // A comparison made again at its branch, or at its choice.
            ("  v11:i8 = icmp slt v4, v3", "  br v11, b4, b5\nb4:\n  ret v2\nb5:\n  ret v3"),
            ("  v11:i8 = icmp slt v4, v3", "  v12:i64 = select v11, v2, v3\n  ret v12"),
            ("  v11:i8 = fcmp olt v8, v40", "  v12:i64 = select v11, v2, v3\n  ret v12"),
            // One of a row of comparisons.
            (
                "  v11:i8 = icmp slt v4, v3\n  v12:i8 = icmp ne v1, v3\n  v13:i8 = and v11, v12",
                "  br v13, b4, b5\nb4:\n  ret v2\nb5:\n  ret v3",
            ),
            // The bit of a mask.
            ("  v11:i64 = and v4, v3", "  br v11, b4, b5\nb4:\n  ret v2\nb5:\n  ret v3"),
            // An address: base and index, or base and constant.
            (
                "  v11:i64 = bitcast v0\n  v12:i64 = add v11, v4\n  v13:ptr = bitcast v12",
                "  v14:i64 = load v13\n  ret v14",
            ),
            // The bits of a float.
            ("  v11:i64 = bitcast v8", "  ret v11"),
            // An operation another one may take in, and a choice.
            ("  v11:i64 = mul v4, v1", "  v12:i64 = add v11, v1\n  ret v12"),
            ("  v11:i64 = select v1, v4, v3", "  ret v11"),
        ] {
            assert_eq!(loop_then(made, after), None, "{made}\n{after}");
        }
    }

    #[test]
    fn what_a_loop_leaves_in_registers_does_not_keep_its_edge() {
        for (made, after) in [
            ("", "  ret v2"),
            // The next values, which the copies read: a sum, one of bits.
            ("", "  ret v6"),
            ("", "  v11:i64 = add v6, v7\n  ret v11"),
            ("", "  v11:i32 = trunc v7\n  v12:i64 = sext v11\n  ret v12"),
            // What is computed from them, and an address made of one.
            ("  v11:i32 = trunc v2", "  v12:i64 = sext v11\n  ret v12"),
            (
                "",
                "  v11:i64 = bitcast v0\n  v12:i64 = add v11, v6\n  v13:ptr = bitcast v12\n  v14:i64 = load v13\n  ret v14",
            ),
            // What the loop reads from memory, and a comparison of it.
            ("  v11:i64 = load v0\n  v12:i8 = icmp slt v11, v3", "  v13:i64 = select v12, v2, v11\n  ret v13"),
        ] {
            assert_eq!(loop_then(made, after), Some(Block(1)), "{made}\n{after}");
        }
    }

    /// The instructions of a function once prepared.
    fn prepared(body: &str) -> String {
        let m = ryvex_ir::parse::module(&format!("export fn @f(ptr, i64) -> i64 {{\nb0:\n{body}\n}}\n")).unwrap();
        let mut m2 = m.clone();
        m2.functions[0] = Prepared::new(&m.functions[0]).func;
        ryvex_ir::verify::module(&m2).unwrap();
        m2.functions[0].to_string()
    }

    #[test]
    fn a_constant_added_to_an_address_goes_to_the_offset() {
        let head = "  v0:ptr = param 0\n  v1:i64 = param 1\n";
        // On the bits of the address, two accesses.
        let f = prepared(&format!(
            "{head}  v2:i64 = iconst -8\n  v3:i64 = bitcast v0\n  v4:i64 = add v3, v2\n  v5:ptr = bitcast v4\n  \
             store v1, v5\n  v7:i64 = load v5+16\n  ret v7"
        ));
        assert!(f.contains("store v1, v0-8") && f.contains("= load v0+8"), "{f}");
        assert!(!f.contains("add") && !f.contains("bitcast") && !f.contains("iconst"), "{f}");
        // Of a base and an index: their sum is the address.
        let f = prepared(&format!(
            "{head}  v2:i64 = iconst -1\n  v3:i64 = bitcast v0\n  v4:i64 = add v3, v1\n  v5:i64 = add v4, v2\n  \
             v6:ptr = bitcast v5\n  v7:i64 = load v6\n  ret v7"
        ));
        assert!(f.contains("v6:ptr = bitcast v4") && f.contains("load v6-1"), "{f}");
        assert!(!f.contains("v5:") && !f.contains("iconst"), "{f}");
        // Of a pointer.
        let f = prepared(&format!("{head}  v2:ptr = iconst 24\n  v3:ptr = add v0, v2\n  v4:i64 = load v3\n  ret v4"));
        assert!(f.contains("load v0+24") && !f.contains("add"), "{f}");
    }

    #[test]
    fn an_address_read_elsewhere_or_far_stays() {
        let head = "  v0:ptr = param 0\n  v1:i64 = param 1\n";
        for (k, end) in [
            // Given back, and stored: something else reads the sum.
            ("8", "  v4:i64 = load v3\n  v5:i64 = bitcast v3\n  v6:i64 = add v4, v5\n  ret v6"),
            ("8", "  store v3, v3\n  ret v1"),
            // One of its accesses is out of the room of the instructions.
            ("2040", "  v4:i64 = load v3\n  store v4, v3+8\n  ret v4"),
            ("-257", "  v4:i64 = load v3\n  ret v4"),
        ] {
            let f = prepared(&format!("{head}  v2:ptr = iconst {k}\n  v3:ptr = add v0, v2\n{end}"));
            assert!(f.contains("v3:ptr = add v0, v2"), "{f}");
        }
    }

    /// The constant of a prefetched address goes to its offset for x86-64
    /// alone, which has an instruction for it.
    #[test]
    fn the_offset_of_a_prefetched_address() {
        let f = parse::function(
            "fn @f(ptr) {
b0:
  v0:ptr = param 0
  v1:ptr = iconst 64
  v2:ptr = add v0, v1
  asm volatile anywhere \"prefetcht0 %0\" [mem v2]
  ret
}
",
        )
        .unwrap();
        let of = |arch| Prepared::for_arch(&f, arch).func.to_string();
        assert!(of(crate::Arch::X86_64).contains("[mem v0+64]"), "{}", of(crate::Arch::X86_64));
        assert!(of(crate::Arch::I686).contains("[mem v2]"));
    }

    /// `if (c) a[n++] = x`: the next value of `n` is computed after `n` is
    /// read, unless `n` is read later (`exit`).
    #[test]
    fn the_next_value_of_a_phi_goes_after_its_last_read() {
        let of = |exit: &str| {
            let f = parse::function(&format!(
                "fn @f(ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v2], [b3: v9]
  v5:i64 = phi [b0: v1], [b3: v10]
  br v5, b2, b3
b2:
  v6:i64 = add v4, v3
  v7:i64 = shl v4, v3
  v8:ptr = bitcast v7
  v11:ptr = add v0, v8
  store v5, v11
  jump b3
b3:
  v9:i64 = phi [b1: v4], [b2: v6]
  v10:i64 = load v0
  br v10, b1, b4
b4:
  ret {exit}
}}
"
            ));
            let f = Prepared::for_arch(&f.unwrap(), crate::Arch::X86_64).func;
            let insts = &f.blocks[2].insts;
            let at = |v: u32| insts.iter().position(|&x| x == Value(v)).unwrap();
            let store = insts.iter().position(|&x| matches!(f.inst(x), Inst::Store(..))).unwrap();
            assert_eq!(at(6) > at(7), at(6) > store);
            at(6) > store
        };
        assert!(of("v9") && !of("v4"));
    }

    /// The results of a call stay next to it.
    #[test]
    fn no_step_goes_after_a_call() {
        let f = parse::function(
            "fn @f(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = iconst 1
  br v0, b1, b2
b1:
  jump b2
b2:
  v3:i64 = phi [b0: v0], [b1: v1]
  v4:i64 = add v3, v2
  v5:i64 = call @two(v3)
  v6:i64 = result v5, 1
  v7:i64 = add v4, v6
  ret v7
}
",
        );
        let f = Prepared::for_arch(&f.unwrap(), crate::Arch::X86_64).func;
        assert_eq!(f.blocks[2].insts[1..4], [Value(4), Value(5), Value(6)], "{f}");
    }

    /// `while (n--) sum += *p++`, whose exit reads `exit`.
    fn counted_down(exit: &str) -> Function {
        parse::function(&format!(
            "fn @f(ptr, i64) -> i64 {{
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 0
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v2], [b1: v12]
  v5:ptr = phi [b0: v0], [b1: v9]
  v6:i64 = phi [b0: v1], [b1: v13]
  v7:i64 = bitcast v5
  v8:i64 = add v7, v3
  v9:ptr = bitcast v8
  v10:i8 = load v5
  v11:i64 = zext v10
  v12:i64 = add v4, v11
  v13:i64 = sub v6, v3
  br v6, b1, b2
b2:
  ret {exit}
}}
"
        ))
        .unwrap()
    }

    #[test]
    fn a_loop_that_counts_down_copies_before_its_branch() {
        let p = Prepared::new(&counted_down("v12"));
        ryvex_ir::verify::function(&p.func).unwrap();
        assert_eq!((p.latch[1], p.func.blocks.len()), (Some(Block(1)), 3), "{}", p.func);
        // The pointer goes on after its read, the branch looks at n - 1.
        let insts = &p.func.block(Block(1)).insts;
        let at = |v: u32| insts.iter().position(|&x| x == Value(v)).unwrap();
        assert!(at(10) < at(7) && at(7) < at(8) && at(8) < at(9), "{}", p.func);
        let Term::Br(c, ..) = p.func.block(Block(1)).term else { panic!("{}", p.func) };
        let Inst::Icmp(ICond::Ne, Value(13), k) = *p.func.inst(c) else { panic!("{}", p.func) };
        assert!(matches!(p.func.inst(k), Inst::Iconst(u64::MAX)), "{}", p.func);
    }

    /// The call of an `invoke` stays the last of its block: what would go to
    /// the end of the block goes before it, as it would not run when the
    /// call unwinds. The constant of a branch, in an entry block that ends
    /// with an `invoke`, too.
    #[test]
    fn nothing_moves_after_the_call_of_an_invoke() {
        // The step of `v4`, read again by the call: it goes past `v6`.
        let p = Prepared::new(
            &parse::function(
                "fn @f(i64) -> i64 personality @p {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = iconst 9
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b3: v5]
  v5:i64 = add v4, v1
  v6:i64 = mul v4, v2
  call @g(v6)
  invoke b3, b2
b2:
  v8:ptr = landingpad catch null
  jump b3
b3:
  v9:i8 = icmp ne v5, v2
  br v9, b1, b4
b4:
  ret v5
}
",
            )
            .unwrap(),
        );
        ryvex_ir::verify::function(&p.func).unwrap();
        assert_eq!(p.func.block(Block(1)).insts[..3], [4, 6, 5].map(Value), "{}", p.func);
        // The constant that the branch of `b1` compares with.
        let p = Prepared::new(
            &parse::function(
                "fn @f(i64) personality @p {
b0:
  v0:i64 = param 0
  v1:i64 = iconst -1
  call @g(v0)
  invoke b1, b3
b1:
  v3:i64 = phi [b0: v0], [b1: v4]
  v4:i64 = add v3, v1
  call @g(v3)
  br v3, b1, b2
b2:
  ret
b3:
  v6:ptr = landingpad catch null
  ret
}
",
            )
            .unwrap(),
        );
        ryvex_ir::verify::function(&p.func).unwrap();
        let Term::Br(c, ..) = p.func.block(Block(1)).term else { panic!("{}", p.func) };
        assert!(matches!(p.func.inst(c), Inst::Icmp(ICond::Ne, Value(4), _)), "{}", p.func);
    }

    /// What the phi held is read after the loop, or the copies stay: the
    /// branch is as it was.
    #[test]
    fn a_loop_whose_count_is_read_after_keeps_its_branch() {
        let p = Prepared::new(&counted_down("v6"));
        ryvex_ir::verify::function(&p.func).unwrap();
        assert_eq!(p.latch[1], None);
        assert!(matches!(p.func.block(Block(1)).term, Term::Br(Value(6), ..)), "{}", p.func);
        // Two values that trade places: no copies before the branch.
        let f = parse::function(
            "fn @f(i64, i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = param 2
  v3:i64 = iconst 1
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b1: v5]
  v5:i64 = phi [b0: v1], [b1: v4]
  v6:i64 = phi [b0: v2], [b1: v7]
  v7:i64 = sub v6, v3
  br v6, b1, b2
b2:
  ret v4
}
",
        )
        .unwrap();
        let p = Prepared::new(&f);
        ryvex_ir::verify::function(&p.func).unwrap();
        assert_eq!(p.latch[1], None);
        assert!(matches!(p.func.block(Block(1)).term, Term::Br(Value(6), ..)), "{}", p.func);
    }

    /// The functions of the accesses that are made in place have no code.
    #[test]
    fn the_functions_that_are_compiled() {
        let names = ["load.i32", "store.i64", "load.f64", "load.i32.align1", "copy"];
        let of = |n: &str| format!("fn @volatile.{n}(ptr) {{ b0: v0:ptr = param 0 ret }}\n");
        let text: String = names.map(of).concat() + "export fn @volatile.load.i16(ptr) { b0: v0:ptr = param 0 ret }";
        let m = parse::module(&text).unwrap();
        let left = |arch| compiled(&m, arch).map(|f| f.name.trim_start_matches("volatile.")).collect::<Vec<_>>();
        assert_eq!(left(crate::Arch::X86_64), ["load.f64", "load.i32.align1", "copy", "load.i16"]);
        assert_eq!(left(crate::Arch::I686), ["store.i64", "load.f64", "load.i32.align1", "copy", "load.i16"]);
    }

    #[test]
    fn a_volatile_access_is_one_of_the_backend() {
        let f = parse::function(
            "fn @f(ptr, i32) {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i32 = call @volatile.load.i32(v0)
  call @volatile.store.i32(v1, v0)
  v4:i32 = call @volatile.load.i32.align1(v0)
  call @volatile.store.i64(v1, v0)
  ret
}
",
        )
        .unwrap();
        let (a, x) = (Value(0), Value(1));
        let insts = &f.blocks[0].insts;
        assert_eq!(made(&f, insts[2]), Inst::Load(a, 0));
        assert_eq!(made(&f, insts[3]), Inst::Store(x, a, 0));
        // Of another alignment, or not of its type.
        for &v in &insts[4..] {
            assert_eq!(made(&f, v), *f.inst(v));
        }
    }
}
