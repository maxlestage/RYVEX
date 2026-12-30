//! Inlining of calls to functions of the module.
//!
//! A call is inlined when the callee is small, or when it is a local function
//! called from a single place whose address is never taken (it then becomes
//! dead, for `globaldce`), or when the constants this call gives decide
//! branches of the callee and little is left of it ([`small_with`]: a
//! function that reads a word of either byte order, called with one of them).
//! A function says otherwise with
//! [`Function::inline`]: one marked `noinline` is never inlined, so that
//! each call of it stays a call, and one marked `alwaysinline` is inlined
//! whatever its size. A function that another module may replace
//! ([`Linkage::Weak`]) is never inlined: another one may run in its place.
//! Nor is one that never returns ([`crate::never`]), unless it is as short
//! as the call. Functions that can reach themselves through direct
//! calls are inlined only when they are tiny and no cycle of calls has
//! none but such ones ([`opens`]: the release of a reference, whose last
//! one frees an object, whose members are released), or when they are marked
//! `alwaysinline` and no cycle has none but these (a decoder made for each
//! of its callers, one of which it calls), so the process ends;
//! nor are those that call `setjmp` or compute their floats as written, in which nothing is inlined
//! either (see [`crate::left_alone`]). Callers are visited callees
//! first, so that small functions are already inlined into the functions that
//! are inlined in turn.
//!
//! The block of the call is split after it; the body of the callee is copied
//! between the two halves, its parameters replaced by the arguments, and each
//! `ret` jumps to the second half, where a phi gathers the result.
//!
//! The slots of the callee move to the entry block of the caller, so that a
//! call in a loop does not make the frame grow at each iteration. A slot is
//! filled with zeros each time it is executed: when the call is in a loop of
//! the caller, or the slot in a loop of the callee, stores of zeros where the
//! slot was keep that true. A callee whose slots are large is not inlined in a
//! loop, nor in a recursive caller (whose frames would all grow); a large slot
//! in a loop of the callee stays where it is.
//!
//! For a debugger (`cc -g`), the marks of the callee ([`Inst::Debug`]) are
//! kept, in a scope of their own ([`Function::inlined`]): the call, the
//! scope it was in and its place in the source (the mark of the call
//! before it, [`ryvex_ir::DEBUG_CALL_MARK`]). The marks of the scope say
//! where its code starts and ends, and the variables of the callee are out
//! of scope where it returns. Without marks, nothing of this is added.
//!
//! The stack protector, which decides once the optimizer is done, is told
//! what the callee asked for and held ([`Function::protect`],
//! [`ryvex_ir::StackProtect::inlined`]): a caller that gets an array by
//! inlining is protected as clang protects it.
//!
//! Unwinding: a callee with landing pads is inlined into a caller without a
//! personality or with the same one, which the caller then has; its
//! `resume`s go on unwinding out of the caller, as they did out of the
//! callee. At the call of an `invoke`, the calls of the body that an
//! exception may leave unwind to its landing block ([`landings::guard`]), its
//! landing pads stop what that one stops too, and its `resume`s jump behind
//! that one ([`landings::open`]).

use crate::fold::eval;
use crate::landings;
use crate::util::{const_bits, insert_in_entry, phi_count, rename_phi_pred, unique_succs};
use ryvex_ir::analysis::{Cfg, DomTree, loops};
use ryvex_ir::{
    BinOp, Block, Callee, CastOp, Clause, Conv, DEBUG_CALL_MARK, DEBUG_SCOPE_MARK, DEBUG_SCOPES, DebugValue, Function,
    Inline, InlinedCall, Inst, Life, Linkage, Module, Term, Type, Value, debug_var, debug_var_parts, is_life_mark,
    life_mark,
};
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};

/// A callee at most this big (instructions and terminators) is inlined
/// everywhere.
const SMALL: usize = 40;
/// So is one whose code takes at most this much ([`cost`]).
const CHEAP: usize = 30;
/// So is one that the program asks to inline and whose code takes at most
/// this much (GCC and clang also inline more of those marked `inline`).
const ASKED: usize = 60;
/// One that takes at most this much, little more than what its call does (the
/// registers it may overwrite, written to memory and read back), is inlined
/// in a caller bigger than [`CALLER_LIMIT`] too, up to [`GROWN`]: the loop
/// of an interpreter calls such functions at each turn.
const TINY: usize = 24;
const GROWN: usize = 40_000;
/// A callee of which the constants of a call leave at most this much is
/// inlined there: about what the call takes itself, so that the caller does
/// not grow (with [`SMALL`], the loop of an interpreter took in five times
/// its code of slow paths, and ran at half its speed).
const LEFT: usize = 15;
/// The most that one takes ([`takes`]) which only reads and writes at the
/// address of a slot, for it to be inlined there.
const LOCAL: usize = 90;
/// A callee bigger than this is not looked at for that.
const DECIDED: usize = 400;
/// A caller is not made bigger than this by inlining, but for [`TINY`].
const CALLER_LIMIT: usize = 5_000;
/// Where the code is to be small, a callee is inlined everywhere when it
/// takes at most this much and its parameters: no more than its call.
const LEAST: usize = 4;
/// The slots of a callee inlined in a loop take at most this many bytes.
const LOOP_SLOT_BYTES: u32 = 64;
/// Inlined calls per caller, at most, in one run.
const MAX_PER_CALLER: usize = 200;
/// The same three limits for the callees marked `alwaysinline`, far above
/// what a program writes: the code of such a function may only have a sense
/// in its callers (a constant of an instruction that is its parameter, as
/// the functions made of those of `<immintrin.h>` have), and gcc and clang
/// inline it whatever its size.
const ALWAYS_CALLER_LIMIT: usize = 200_000;
const ALWAYS_LOOP_SLOT_BYTES: u32 = 4096;
const ALWAYS_PER_CALLER: usize = 5_000;

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    run_with(m, false, false)
}

/// [`run`], for code that is to be `small` rather than fast: a function
/// called from several places is inlined only where its code takes no more
/// than the call.
pub fn run_for(m: &mut Module, small: bool) -> bool {
    run_with(m, false, small)
}

/// Inlines only the calls of the functions marked `alwaysinline`, as
/// clang does at every level (what `-O1` runs). Returns whether it
/// changed.
pub fn run_always(m: &mut Module) -> bool {
    if !m.functions.iter().any(|f| f.inline == Inline::Always && !f.blocks.is_empty()) {
        return false;
    }
    run_with(m, true, false)
}

/// The function a call names, its arguments, and its convention where the
/// call says it: the code of a function reads its parameters alike in all.
fn called(inst: &Inst) -> Option<(&String, &[Value], Option<Conv>)> {
    match inst {
        Inst::Call(name, args, _) => Some((name, args, None)),
        Inst::CallAs(conv, Callee::Symbol(name), args, _) => Some((name, args, Some(*conv))),
        _ => None,
    }
}

fn run_with(m: &mut Module, always_only: bool, small: bool) -> bool {
    let index: HashMap<String, usize> = m.functions.iter().enumerate().map(|(i, f)| (f.name.clone(), i)).collect();
    let n = m.functions.len();
    let mut callees: Vec<Vec<usize>> = vec![vec![]; n];
    let mut calls = vec![0usize; n];
    let mut address_taken = vec![false; n];
    for (i, f) in m.functions.iter().enumerate() {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            match f.inst(v) {
                call if let Some((name, ..)) = called(call) => {
                    if let Some(&j) = index.get(name) {
                        calls[j] += 1;
                        if !callees[i].contains(&j) {
                            callees[i].push(j);
                        }
                    }
                }
                Inst::Addr(name) => {
                    if let Some(&j) = index.get(name) {
                        address_taken[j] = true;
                    }
                }
                _ => {}
            }
        }
    }
    for d in &m.data {
        for r in &d.relocs {
            if let Some(&j) = index.get(&r.symbol) {
                address_taken[j] = true;
            }
        }
    }
    // Another name may be called from anywhere, as what something outside
    // may use.
    for name in m.aliases.iter().map(|a| &a.target).chain(m.used.iter().map(|u| &u.symbol)) {
        if let Some(&j) = index.get(name) {
            address_taken[j] = true;
        }
    }
    // A function that calls `setjmp`, or whose floats are computed as
    // written, stays whole and as it is: counted as recursive, it is not
    // inlined, and nothing is inlined in it.
    let alone: Vec<bool> = m.functions.iter().map(crate::left_alone).collect();
    let cyclic = on_cycles(&callees);
    let recursive: Vec<bool> = (0..n).map(|j| alone[j] || cyclic[j]).collect();

    // What the search for call sites reads of each callee, kept up to date
    // as functions grow (reading it again at each call site of each search
    // would be quadratic in a caller of many calls).
    let mut facts: Vec<Facts> = m.functions.iter().map(Facts::of).collect();
    let always: Vec<bool> = m.functions.iter().map(|f| f.inline == Inline::Always).collect();
    let opens = opens(&callees, &cyclic, &always, &facts);
    let closed: Vec<bool> = (0..n).map(|j| recursive[j] && (alone[j] || !opens[j])).collect();

    // What [`small_with`] said of a callee and constants: a callee does not
    // change any more once its callers are looked at.
    let left = RefCell::new(HashMap::new());

    let calm = if m.functions.iter().any(landings::has_invokes) { landings::calm(m) } else { HashSet::new() };

    let mut changed = false;
    for i in callees_first(&callees) {
        if alone[i] {
            continue;
        }
        // Those of the callees marked `alwaysinline`, and the others: once
        // these are too many, only the first are inlined.
        let (mut always, mut others) = (0, 0);
        while always < ALWAYS_PER_CALLER {
            let always_only = always_only || others >= MAX_PER_CALLER;
            let graph = Graph {
                recursive: &recursive,
                closed: &closed,
                calls: &calls,
                address_taken: &address_taken,
                always_only,
                small,
                left: &left,
            };
            let Some((b, at, j, in_loop)) = find_site(m, &index, i, &graph, &facts) else {
                break;
            };
            let callee = m.functions[j].clone();
            for &v in callee.blocks.iter().flat_map(|b| &b.insts) {
                if let Some((name, ..)) = called(callee.inst(v))
                    && let Some(&k) = index.get(name)
                {
                    calls[k] += 1;
                }
            }
            calls[j] -= 1;
            inline_call(&mut m.functions[i], b, at, &callee, in_loop, &calm);
            // (The search reads only the size of the function it is in.)
            facts[i].size = m.functions[i].size();
            match callee.inline {
                Inline::Always => always += 1,
                _ => others += 1,
            }
        }
        if always + others > 0 {
            facts[i] = Facts::of(&m.functions[i]);
            changed = true;
        }
    }
    changed
}

/// What the search for call sites reads of a callee.
struct Facts {
    /// [`Function::size`].
    size: usize,
    /// [`cost`].
    cost: usize,
    /// [`Function::uses_unwind`].
    uses_unwind: bool,
    /// [`slot_bytes`].
    slot_bytes: u32,
    /// Whether it has slots (of any size).
    slots: bool,
    /// [`Function::uses_dynamic_stack`]: such a callee is not inlined, the
    /// memory it takes from the stack is given back only when it returns.
    dynamic_stack: bool,
    /// [`Function::stack_args`]: such a callee is not inlined, it reads the
    /// arguments its caller gave it on the stack; but for one that has
    /// [`only_an_address`] of them.
    stack_args: bool,
    /// What it takes ([`takes`]), when the program asks to inline it.
    asked: usize,
    /// Whether it has inline assembly.
    asm: bool,
    /// Whether it goes on unwinding with an exception whose selector is not
    /// known ([`landings::knows_selector`]).
    unselected: bool,
    /// [`decides`].
    decides: u64,
    /// [`accesses`], where it takes at most [`LOCAL`] and has no loop.
    accesses: u64,
}

impl Facts {
    fn of(f: &Function) -> Facts {
        let size = f.size();
        let slots = f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Slot { .. }));
        Facts {
            size,
            cost: cost(f),
            uses_unwind: f.uses_unwind(),
            slot_bytes: slot_bytes(f),
            slots,
            dynamic_stack: f.uses_dynamic_stack(),
            asked: if f.inline == Inline::Hint { takes(f) } else { usize::MAX },
            stack_args: f.stack_args().is_some_and(|n| n > 0 || !ryvex_ir::analysis::only_an_address(f)),
            asm: f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Asm(a) if !a.is_hint())),
            unselected: f.blocks.iter().any(|b| matches!(b.term, Term::Resume(x) if !landings::knows_selector(f, x))),
            // The small ones are inlined without a look at it.
            decides: if (SMALL + 1..=DECIDED).contains(&size) && f.inline != Inline::Never { decides(f) } else { 0 },
            accesses: if size <= DECIDED && f.inline != Inline::Never && takes(f) <= LOCAL && !loops_back(f) {
                accesses(f)
            } else {
                0
            },
        }
    }
}

/// The address an instruction gives another one of, a constant away.
fn moved(f: &Function, inst: &Inst) -> Option<Value> {
    match *inst {
        Inst::Bin(BinOp::Add, a, k, _) if const_bits(f, k).is_some() => Some(a),
        Inst::Cast(CastOp::Bitcast, a) => Some(a),
        _ => None,
    }
}

/// Whether it is a call that fills or copies a constant number of bytes.
fn fills(f: &Function, inst: &Inst) -> bool {
    matches!(inst, Inst::Call(name, args, _) if matches!(&name[..], "memcpy" | "memset" | "memmove")
        && matches!(args[..], [_, _, n] if const_bits(f, n).is_some()))
}

/// The parameters (a bit each, of the first 64) that a function only reads
/// and writes at, itself.
fn accesses(f: &Function) -> u64 {
    // The parameter each value is an address in.
    let mut of: Vec<u64> = vec![0; f.insts.len()];
    let mut all = 0;
    for &v in &f.block(f.entry()).insts {
        if let Inst::Param(n) = f.inst(v)
            && f.ty(v) == Some(Type::Ptr)
        {
            of[v.index()] = param_bit(*n as usize);
            all |= of[v.index()];
        }
    }
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        match *f.inst(v) {
            ref inst if let Some(a) = moved(f, inst) => of[v.index()] = of[a.index()],
            ref inst if fills(f, inst) => {}
            Inst::Load(..) | Inst::Debug(..) => {}
            Inst::Store(x, ..) => all &= !of[x.index()],
            ref inst => inst.for_each_arg(|a| all &= !of[a.index()]),
        }
    }
    // (An address read before the block that makes it, in the order they are
    // in, is not seen: what is said is only a guess of what is gained.)
    for b in &f.blocks {
        if let Some(a) = b.term.arg() {
            all &= !of[a.index()];
        }
    }
    all
}

/// Whether nothing would have the address of a slot any more once the calls
/// that only read and write there are inlined: its parts are then in
/// registers. `fine`: whether a call that is given an address in it, as such
/// an argument, is one of these.
fn stays_local(f: &Function, users: &Users, slot: Value, fine: impl Fn(Value, usize) -> bool) -> bool {
    let mut of = vec![slot];
    let mut at = 0;
    while let Some(&a) = of.get(at) {
        at += 1;
        if users.in_term[a.index()] {
            return false;
        }
        for &v in &users.of[a.index()] {
            match f.inst(v) {
                inst if moved(f, inst) == Some(a) => of.push(v),
                Inst::Bin(BinOp::Add, ..) => of.push(v),
                inst if fills(f, inst) => {}
                Inst::Load(..) | Inst::Debug(..) => {}
                Inst::Store(x, ..) if *x != a => {}
                Inst::Call(_, args, _) if args.iter().enumerate().all(|(n, &x)| x != a || fine(v, n)) => {}
                _ => return false,
            }
        }
    }
    true
}

/// What reads each value of a function, and whether the end of a block does.
struct Users {
    of: Vec<Vec<Value>>,
    in_term: Vec<bool>,
}

impl Users {
    fn new(f: &Function) -> Users {
        let mut users = Users { of: vec![vec![]; f.insts.len()], in_term: vec![false; f.insts.len()] };
        for b in &f.blocks {
            for &v in &b.insts {
                f.inst(v).for_each_arg(|a| users.of[a.index()].push(v));
            }
            if let Some(a) = b.term.arg() {
                users.in_term[a.index()] = true;
            }
        }
        users
    }
}

/// Whether a function has a loop.
fn loops_back(f: &Function) -> bool {
    let cfg = Cfg::new(f);
    let of = |b: Block| cfg.order[b.index()];
    cfg.rpo.iter().any(|&b| cfg.succs[b.index()].iter().any(|&s| of(s) <= of(b)))
}

/// What the code of a function takes, about: its instructions and its
/// terminators, but for those most often part of another one (a constant,
/// the address of a symbol) or no code at all (a parameter, a conversion
/// that keeps the bits or their low part, a jump). That of a function with a
/// loop is not known: next to its turns the call is nothing, and its values
/// would take the registers of the caller.
fn cost(f: &Function) -> usize {
    let takes = takes(f);
    if takes <= CHEAP && loops_back(f) { usize::MAX } else { takes }
}

/// [`cost`], loops or not.
fn takes(f: &Function) -> usize {
    let free = |v: Value| {
        matches!(
            f.inst(v),
            Inst::Param(_)
                | Inst::Iconst(_)
                | Inst::Fconst(_)
                | Inst::Addr(_)
                | Inst::Cast(CastOp::Bitcast | CastOp::Trunc | CastOp::Zext, _)
                | Inst::Debug(..)
        )
    };
    let block = |b: &ryvex_ir::BlockData| {
        b.insts.iter().filter(|&&v| !free(v)).count() + usize::from(!matches!(b.term, Term::Jump(_)))
    };
    f.blocks.iter().map(block).sum()
}

/// The functions of the cycles of calls that may be inlined all the same:
/// those marked `alwaysinline` (`always`) that make no cycle by themselves,
/// and those that take about what their call does ([`TINY`]), when they make
/// none with these nor by themselves. Each cycle then has a function that
/// stays one.
fn opens(callees: &[Vec<usize>], cyclic: &[bool], always: &[bool], facts: &[Facts]) -> Vec<bool> {
    // Those of `of` on no cycle that has only functions of `of`.
    let outside = |of: &[bool]| -> Vec<bool> {
        let among: Vec<Vec<usize>> = callees
            .iter()
            .zip(of)
            .map(|(to, &s)| if s { to.iter().copied().filter(|&j| of[j]).collect() } else { vec![] })
            .collect();
        of.iter().zip(on_cycles(&among)).map(|(&s, c)| s && !c).collect()
    };
    let n = callees.len();
    let always = outside(&(0..n).map(|j| cyclic[j] && always[j]).collect::<Vec<_>>());
    let open = outside(&(0..n).map(|j| always[j] || cyclic[j] && facts[j].cost <= TINY).collect::<Vec<_>>());
    (0..n).map(|j| always[j] || open[j]).collect()
}

/// The functions that can reach themselves by one call or more: those of a
/// strongly connected component of the call graph with more than one
/// function, and those that call themselves. Found by the algorithm of
/// Tarjan, in one walk of the graph (a walk from each function would be
/// quadratic in a large module).
fn on_cycles(callees: &[Vec<usize>]) -> Vec<bool> {
    const NONE: usize = usize::MAX;
    let n = callees.len();
    let mut index = vec![NONE; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = vec![];
    let mut cyclic = vec![false; n];
    let mut next = 0;
    for root in 0..n {
        if index[root] != NONE {
            continue;
        }
        // (function, next callee to look at)
        let mut walk = vec![(root, 0usize)];
        index[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (x, ref mut i)) = walk.last_mut() {
            if let Some(&y) = callees[x].get(*i) {
                *i += 1;
                if y == x {
                    cyclic[x] = true;
                } else if index[y] == NONE {
                    index[y] = next;
                    low[y] = next;
                    next += 1;
                    stack.push(y);
                    on_stack[y] = true;
                    walk.push((y, 0));
                } else if on_stack[y] {
                    low[x] = low[x].min(index[y]);
                }
                continue;
            }
            walk.pop();
            if let Some(&(parent, _)) = walk.last() {
                low[parent] = low[parent].min(low[x]);
            }
            if low[x] == index[x] {
                let at = stack.iter().rposition(|&y| y == x).expect("x is on the stack");
                let component = stack.split_off(at);
                let several = component.len() > 1;
                for y in component {
                    on_stack[y] = false;
                    cyclic[y] |= several;
                }
            }
        }
    }
    cyclic
}

/// The functions in a postorder of the call graph: callees before callers,
/// except around cycles.
fn callees_first(callees: &[Vec<usize>]) -> Vec<usize> {
    let n = callees.len();
    let mut seen = vec![false; n];
    let mut out = vec![];
    for root in 0..n {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut stack = vec![(root, 0usize)];
        while let Some((x, i)) = stack.pop() {
            if let Some(&y) = callees[x].get(i) {
                stack.push((x, i + 1));
                if !seen[y] {
                    seen[y] = true;
                    stack.push((y, 0));
                }
            } else {
                out.push(x);
            }
        }
    }
    out
}

/// The bit of a parameter in [`decides`].
fn param_bit(n: usize) -> u64 {
    if n < 64 { 1 << n } else { 0 }
}

/// The parameters (a bit each, of the first 64) that decide branches of a
/// function by themselves or with constants, no load nor phi between.
fn decides(f: &Function) -> u64 {
    if f.params.is_empty() || !f.blocks.iter().any(|b| matches!(b.term, Term::Br(..) | Term::Switch(..))) {
        return 0;
    }
    // Of each value computed from parameters and constants alone, these
    // parameters. A block may come before the one that computes what it
    // reads: that value is then not known, and nothing is lost but a call
    // that stays.
    let mut from: Vec<Option<u64>> = vec![None; f.insts.len()];
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        from[v.index()] = match f.inst(v) {
            Inst::Param(n) => Some(param_bit(*n as usize)),
            Inst::Iconst(_) => Some(0),
            Inst::Cast(_, a) => from[a.index()],
            Inst::Bin(_, a, b, _) | Inst::Icmp(_, a, b) => from[a.index()].and_then(|x| Some(x | from[b.index()]?)),
            _ => None,
        };
    }
    let term = |b: &ryvex_ir::BlockData| match &b.term {
        Term::Br(c, ..) | Term::Switch(c, ..) => from[c.index()].unwrap_or(0),
        _ => 0,
    };
    f.blocks.iter().map(term).fold(0, |a, b| a | b)
}

/// Whether at most [`LEFT`] instructions and terminators are left of a
/// function once its parameters are these constants (those that are known):
/// what they compute alone is done, and the blocks they do not go to are
/// not there.
fn small_with(f: &Function, given: &[Option<u64>]) -> bool {
    let mut known: Vec<Option<u64>> = vec![None; f.insts.len()];
    let mut reached = vec![false; f.blocks.len()];
    let mut todo = vec![f.entry()];
    let mut left = 0;
    // A block is looked at after those that dominate it, where what it
    // reads is computed.
    while let Some(b) = todo.pop() {
        if std::mem::replace(&mut reached[b.index()], true) {
            continue;
        }
        for &v in &f.block(b).insts {
            let x = match f.inst(v) {
                Inst::Param(n) => given.get(*n as usize).copied().flatten(),
                inst => eval(f, inst, f.ty(v), |a| known[a.index()]),
            };
            known[v.index()] = x;
            if x.is_none() && !matches!(f.inst(v), Inst::Param(_)) && !f.inst(v).is_debug() {
                left += 1;
            }
        }
        let decided = match &f.block(b).term {
            Term::Br(c, yes, no) => known[c.index()].map(|x| if x != 0 { *yes } else { *no }),
            Term::Switch(c, cases, default) => {
                known[c.index()].map(|x| cases.iter().find(|case| case.0 == x).map_or(*default, |case| case.1))
            }
            _ => None,
        };
        match decided {
            Some(to) => todo.push(to),
            None => {
                left += 1;
                todo.extend(f.block(b).term.successors());
            }
        }
        if left > LEFT {
            return false;
        }
    }
    true
}

/// The bytes of the slots of a function.
fn slot_bytes(f: &Function) -> u32 {
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .map(|&v| match f.inst(v) {
            Inst::Slot { size, .. } => *size,
            _ => 0,
        })
        .fold(0u32, u32::saturating_add)
}

/// A call of function `i` to inline: (block, index in it, callee, whether the
/// block is in a loop, told only when the callee has slots: it is `false`
/// otherwise, which [`inline_call`] does not read then).
/// What the search for call sites reads of the calls of the module: the
/// functions that are recursive, those of them never inlined ([`opens`]), how often each is called, whose address
/// is taken, and whether only those marked `alwaysinline` are inlined.
struct Graph<'a> {
    recursive: &'a [bool],
    closed: &'a [bool],
    calls: &'a [usize],
    address_taken: &'a [bool],
    always_only: bool,
    /// The code is to be small ([`LEAST`]).
    small: bool,
    left: &'a RefCell<HashMap<Given, bool>>,
}

/// A callee and the parameters of it that a call gives as constants.
type Given = (usize, Vec<Option<u64>>);

/// Whether the extensions of the processor ([`Function::cpu`]) let the
/// body of `callee` go in `caller`: it may use every one the callee may.
/// Where only the caller has AVX, a callee with inline assembly (`asm`)
/// stays a function unless it must be inlined: its text is in the
/// encodings of SSE, which are slow among those of VEX.
fn may_take(caller: &Function, callee: &Function, asm: bool) -> bool {
    if caller.cpu == callee.cpu {
        return true;
    }
    let (Some(to), Some(from)) = (&caller.cpu, &callee.cpu) else { return false };
    let has = |list: &str, name: &str| list.split(',').any(|x| x == name);
    let all = from == "baseline" || from.split(',').all(|x| has(to, x));
    // Nor what takes the registers of SSE where the caller leaves them.
    all && has(to, "no-sse") == has(from, "no-sse")
        && (!asm || callee.inline == Inline::Always || has(to, "avx") == has(from, "avx"))
}

fn find_site(
    m: &Module,
    index: &HashMap<String, usize>,
    i: usize,
    graph: &Graph,
    facts: &[Facts],
) -> Option<(Block, usize, usize, bool)> {
    let Graph { recursive, closed, calls, address_taken, always_only, small, left } = *graph;
    let f = &m.functions[i];
    let size = facts[i].size;
    if size >= ALWAYS_CALLER_LIMIT {
        return None;
    }
    // What [`stays_local`] says of the slots looked at.
    let kept: RefCell<HashMap<Value, bool>> = RefCell::default();
    let users: OnceCell<Users> = OnceCell::new();
    let rare: OnceCell<Vec<bool>> = OnceCell::new();
    // The callee of the call `v` of block `b`, if it is to be inlined
    // there, wherever the block is.
    let wanted = |b: Block, v: Value| -> Option<usize> {
        let (name, args, conv) = called(f.inst(v))?;
        let &j = index.get(name)?;
        let g = &m.functions[j];
        if j == i
            || conv.is_some_and(|c| c != g.conv)
            || closed[j]
            || g.blocks.is_empty()
            || !g.linkage.is_final()
            || g.inline == Inline::Never
            || g.funclets.is_some()
            || g.funclet.is_some()
            || facts[j].dynamic_stack
            || facts[j].stack_args
            || !may_take(f, g, facts[j].asm)
        {
            return None;
        }
        if (f.invoke_call(b) == Some(v) && !passes(f, b, facts[j].unselected))
            || (facts[j].uses_unwind && f.personality.is_some() && f.personality != g.personality)
        {
            return None;
        }
        if args.len() != g.params.len()
            || args.iter().zip(&g.params).any(|(&a, &t)| f.ty(a) != Some(t))
            || f.ty(v) != g.ret
        {
            return None;
        }
        let whole = size + facts[j].size;
        if g.inline == Inline::Always {
            return (whole <= ALWAYS_CALLER_LIMIT).then_some(j);
        }
        let once = calls[j] == 1 && g.linkage == Linkage::Local && !address_taken[j];
        let decided = || {
            if facts[j].decides == 0 {
                return false;
            }
            // Only the constants that decide something.
            let given = |(n, &a): (usize, &Value)| const_bits(f, a).filter(|_| facts[j].decides & param_bit(n) != 0);
            let given: Vec<Option<u64>> = args.iter().enumerate().map(given).collect();
            given.iter().any(|x| x.is_some())
                && *left.borrow_mut().entry((j, given)).or_insert_with_key(|(_, given)| small_with(g, given))
        };
        // One that only reads and writes at the address of a slot, which
        // nothing else has: its parts are then in registers, here and there.
        let local = || {
            if facts[j].accesses == 0 {
                return false;
            }
            let slot = |mut v: Value| loop {
                match f.inst(v) {
                    Inst::Slot { .. } => return Some(v),
                    inst => v = moved(f, inst)?,
                }
            };
            let fine = |v: Value, n: usize| {
                called(f.inst(v))
                    .and_then(|(name, ..)| index.get(name))
                    .is_some_and(|&j| facts[j].accesses & param_bit(n) != 0 && !closed[j])
            };
            let given = |(n, &a): (usize, &Value)| (facts[j].accesses & param_bit(n) != 0).then(|| slot(a)).flatten();
            let slots: Vec<Value> = args.iter().enumerate().filter_map(given).collect();
            slots.into_iter().any(|s| {
                *kept
                    .borrow_mut()
                    .entry(s)
                    .or_insert_with(|| stays_local(f, users.get_or_init(|| Users::new(f)), s, fine))
            })
        };
        // A call that never returns is made once at most: the code of its
        // callee stays apart, unless it is no more than the call.
        let ends = match f.block(b).term {
            Term::Trap | Term::Unreachable => f.block(b).insts.last() == Some(&v),
            Term::Invoke(next, _) => {
                f.invoke_call(b) == Some(v) && f.block(next).term.stops() && f.block(next).insts.is_empty()
            }
            _ => false,
        };
        let wanted = !always_only
            && if ends {
                facts[j].cost <= LEAST + g.params.len()
            } else if once && whole <= CALLER_LIMIT {
                true
            } else if rare.get_or_init(|| rare_blocks(f))[b.index()] {
                whole <= CALLER_LIMIT && (facts[j].cost <= LEAST + g.params.len() || !small && local())
            } else if small {
                whole <= CALLER_LIMIT && (once || facts[j].cost <= LEAST + g.params.len())
            } else if whole <= CALLER_LIMIT {
                {
                    let asked = facts[j].asked <= ASKED;
                    facts[j].size <= SMALL || facts[j].cost <= CHEAP || asked || once || decided() || local()
                }
            } else {
                whole <= GROWN && facts[j].cost <= TINY
            };
        wanted.then_some(j)
    };
    // Most searches find nothing: they are told so without the graph.
    let any = f.block_ids().any(|b| f.block(b).insts.iter().any(|&v| wanted(b, v).is_some()));
    if !any {
        return None;
    }
    let cfg = Cfg::new(f);
    let mut in_loop: Option<Vec<bool>> = None;
    for &b in &cfg.rpo {
        for (at, &v) in f.block(b).insts.iter().enumerate() {
            let Some(j) = wanted(b, v) else { continue };
            // Whether the call is in a loop matters only for the slots of
            // the callee: the loops are not looked for when it has none.
            let looped = facts[j].slots
                && in_loop.get_or_insert_with(|| {
                    let dom = DomTree::new(&cfg);
                    let mut flags = vec![false; f.blocks.len()];
                    for l in loops(&cfg, &dom) {
                        for &x in &l.blocks {
                            flags[x.index()] = true;
                        }
                    }
                    flags
                })[b.index()];
            let most = match m.functions[j].inline {
                Inline::Always => ALWAYS_LOOP_SLOT_BYTES,
                _ => LOOP_SLOT_BYTES,
            };
            if (looped || recursive[i]) && facts[j].slot_bytes > most {
                continue;
            }
            return Some((b, at, j, looped));
        }
    }
    None
}

/// The blocks that run once at most: no way from them comes back to them, or
/// returns from the function. They write an error and stop the program, or
/// free what is left while an exception goes through: their calls stay.
fn rare_blocks(f: &Function) -> Vec<bool> {
    let cfg = Cfg::new(f);
    let mut rare = vec![true; f.blocks.len()];
    let mut left: Vec<Block> = vec![];
    for &b in &cfg.rpo {
        let back = cfg.succs[b.index()].iter().any(|s| cfg.order[s.index()] <= cfg.order[b.index()]);
        if back || matches!(f.block(b).term, Term::Ret(_)) {
            rare[b.index()] = false;
            left.push(b);
        }
    }
    while let Some(b) = left.pop() {
        for &p in &cfg.preds[b.index()] {
            if std::mem::replace(&mut rare[p.index()], false) {
                left.push(p);
            }
        }
    }
    rare
}

/// Whether the body of a callee may take the place of the call that the
/// block `b` ends with ([`Term::Invoke`]): not where the state of the caller
/// says what stops an exception, nor where the landing block reads which
/// clause did and the callee does not know it (`unselected`).
fn passes(f: &Function, b: Block, unselected: bool) -> bool {
    let Term::Invoke(_, landing) = f.block(b).term else { return true };
    let reads = |v: &Value| matches!(f.inst(*v), Inst::Result(..));
    let states = match f.block(landing).insts.first().map(|&v| f.inst(v)) {
        Some(Inst::LandingPad { clauses, .. }) => clauses.iter().any(|c| matches!(c, Clause::State(_))),
        _ => true,
    };
    let selected = f.block(landing).insts.get(1).is_some_and(reads);
    f.funclets.is_none() && f.funclet.is_none() && !states && !(unselected && selected)
}

/// The type of vector a slot is read or written with whole, if any.
fn vector_access(f: &Function, slot: Value) -> Option<Type> {
    f.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| match *f.inst(v) {
        Inst::Load(a, 0) if a == slot => f.ty(v).filter(|t| t.is_vector()),
        Inst::Store(x, a, 0) if a == slot => f.ty(x).filter(|t| t.is_vector()),
        _ => None,
    })
}

/// Stores of zeros over `size` bytes at `slot`, in pieces as wide as the
/// alignment allows; the constants they need are added to `consts`.
fn zero_stores(f: &mut Function, slot: Value, size: u32, align: u32, consts: &mut Vec<Value>) -> Vec<Value> {
    let mut zeros: HashMap<u32, Value> = HashMap::new();
    let mut out = vec![];
    let mut offset = 0;
    while offset < size {
        let width = [8u32, 4, 2, 1]
            .into_iter()
            .find(|&w| w <= size - offset && w <= align.max(1) && offset % w == 0)
            .expect("a width of 1 always fits");
        let ty = match width {
            8 => Type::I64,
            4 => Type::I32,
            2 => Type::I16,
            _ => Type::I8,
        };
        let zero = *zeros.entry(width).or_insert_with(|| {
            let z = f.add_inst(Inst::Iconst(0), Some(ty));
            consts.push(z);
            z
        });
        out.push(f.add_inst(Inst::Store(zero, slot, offset as i32), None));
        offset += width;
    }
    out
}

/// The scope the marks for a debugger of `callee` get when it is inlined
/// at `caller.block(b).insts[at]`, its inlined call and those of the
/// callee added to [`Function::inlined`] of the caller; the mark of the
/// place of the call before it, if any, is taken out (it says the place of
/// the scope now). None without marks, or when the scopes do not fit.
fn debug_scope(caller: &mut Function, b: Block, at: usize, callee: &Function) -> Option<u32> {
    if !caller.has_debug() && !callee.has_debug() {
        return None;
    }
    let base = caller.inlined.len() as u32 + 1;
    if base + callee.inlined.len() as u32 >= DEBUG_SCOPES {
        return None;
    }
    // The mark of the call: the last before it in its block, no other
    // call between.
    let insts = &caller.block(b).insts;
    let mut site = None;
    for (i, &v) in insts[..at].iter().enumerate().rev() {
        match caller.inst(v) {
            Inst::Debug(var, DebugValue::Line(line, column)) if debug_var_parts(*var).1 == DEBUG_CALL_MARK => {
                site = Some((i, debug_var_parts(*var).0, *line, *column));
                break;
            }
            inst if inst.is_call() => break,
            _ => {}
        }
    }
    let (parent, line, column) = match site {
        Some((i, parent, line, column)) => {
            let v = caller.block_mut(b).insts.remove(i);
            *caller.inst_mut(v) = Inst::Nop;
            (parent, line, column)
        }
        None => (0, 0, 0),
    };
    caller.inlined.push(InlinedCall { callee: callee.name.clone(), parent, line, column });
    for c in &callee.inlined {
        let parent = base + c.parent;
        caller.inlined.push(InlinedCall { parent, ..c.clone() });
    }
    Some(base)
}

/// Inlines the call at `caller.block(b).insts[at]`.
fn inline_call(caller: &mut Function, b: Block, at: usize, callee: &Function, in_loop: bool, calm: &HashSet<String>) {
    let call = caller.block(b).insts[at];
    // Where the call returns and unwinds, when it is that of an `invoke`,
    // and the landing block that the `resume`s of the callee go behind.
    let mut invoked = match caller.block(b).term {
        Term::Invoke(next, landing) if caller.invoke_call(b) == Some(call) => Some((next, landing)),
        _ => None,
    };
    let mut behind = None;
    if let Some((_, landing)) = &mut invoked
        && callee.blocks.iter().any(|b| matches!(b.term, Term::Resume(_)))
    {
        behind = Some(*landing);
        *landing = landings::open(caller, *landing);
    }
    let stops = invoked.map(|(_, landing)| match caller.inst(caller.block(landing).insts[0]) {
        Inst::LandingPad { cleanup, clauses } => (*cleanup, clauses.clone()),
        _ => unreachable!("a landing block starts with its landing pad"),
    });
    let mut resumes: Vec<(Block, Value)> = vec![];
    let args = called(caller.inst(call)).expect("a call").1.to_vec();
    if callee.uses_unwind() && callee.personality.is_some() {
        caller.personality = callee.personality.clone();
    }
    // The frame of the caller holds the slots of the callee: the stack
    // protector decides from both, as LLVM's inliner merges `ssp`.
    caller.protect = caller.protect.inlined(callee.protect);
    // The calls of one that must not leave by them come with it.
    if callee.siblings == ryvex_ir::Siblings::Never {
        caller.siblings = callee.siblings;
    }
    // The scope of the marks of the callee, when there are marks (the mark
    // of the call taken out of its block).
    let scope = debug_scope(caller, b, at, callee);
    let at = caller.block(b).insts.iter().position(|&v| v == call).expect("the call is in its block");

    // Split the block after the call.
    let cont = caller.add_block();
    let tail = caller.block_mut(b).insts.split_off(at + 1);
    caller.block_mut(b).insts.pop();
    let term = std::mem::replace(&mut caller.block_mut(b).term, Term::Trap);
    caller.block_mut(cont).insts = tail;
    caller.block_mut(cont).term = match invoked {
        Some((next, _)) => Term::Jump(next),
        None => term,
    };
    caller.block_mut(cont).site = std::mem::take(&mut caller.block_mut(b).site);
    for s in unique_succs(caller, cont) {
        rename_phi_pred(caller, s, b, cont);
    }

    // Copy the reachable blocks of the callee.
    let ccfg = Cfg::new(callee);
    let mut callee_loops = vec![false; callee.blocks.len()];
    for l in loops(&ccfg, &DomTree::new(&ccfg)) {
        for &x in &l.blocks {
            callee_loops[x.index()] = true;
        }
    }
    let mut bmap: Vec<Option<Block>> = vec![None; callee.blocks.len()];
    for &cb in &ccfg.rpo {
        bmap[cb.index()] = Some(caller.add_block());
    }
    // The variables the marks of the callee name, in the caller.
    let renumber = |var: u32| {
        let (s, n) = debug_var_parts(var);
        let base = scope.expect("marks are kept with a scope");
        debug_var(base + s, n).expect("the scopes fit")
    };
    let mut callee_vars: Vec<u32> = vec![];
    if scope.is_some() {
        for &v in callee.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Debug(var, _) = *callee.inst(v)
                && debug_var_parts(var).1 != DEBUG_CALL_MARK
                && !is_life_mark(callee.inst(v))
                && !callee_vars.contains(&renumber(var))
            {
                callee_vars.push(renumber(var));
            }
        }
    }
    let mut vmap: Vec<Option<Value>> = vec![None; callee.insts.len()];
    for &cb in &ccfg.rpo {
        for &v in &callee.block(cb).insts {
            vmap[v.index()] = Some(match callee.inst(v) {
                Inst::Param(n) => args[*n as usize],
                _ => caller.add_inst(Inst::Nop, callee.ty(v)),
            });
        }
    }
    let map_value = |v: Value| vmap[v.index()].expect("the callee uses only values it defines");
    let mut slots: Vec<Value> = vec![];
    // Those that are in use from the start to the end of the call, or as the
    // marks of the callee say.
    let mut own: Vec<Value> = vec![];
    let mut marked: HashSet<Value> = HashSet::new();
    let mut entry_consts: Vec<Value> = vec![];
    let mut rets: Vec<(Block, Option<Value>)> = vec![];
    // The further results each returning block sets, by number.
    let mut extras: Vec<Vec<Option<Value>>> = vec![];
    for &cb in &ccfg.rpo {
        let nb = bmap[cb.index()].expect("mapped");
        let mut insts = vec![];
        let mut set_extra: Vec<(u32, Value)> = vec![];
        for &v in &callee.block(cb).insts {
            let mut inst = callee.inst(v).clone();
            if matches!(inst, Inst::Param(_)) {
                continue;
            }
            // The marks for a debugger: in the scope of the call, of what
            // its values became (a value the callee no longer has is not
            // known, but a constant).
            if is_life_mark(&inst) {
                if let Some((s, what)) = life_mark(&inst)
                    && let Some(s) = vmap.get(s.index()).copied().flatten()
                {
                    marked.insert(s);
                    let nv = map_value(v);
                    *caller.inst_mut(nv) = what.mark(s);
                    insts.push(nv);
                }
                continue;
            }
            if let Inst::Debug(var, what) = inst {
                if scope.is_none() {
                    continue;
                }
                let what = match what.operand() {
                    Some(x) => match (vmap.get(x.index()).copied().flatten(), what) {
                        (Some(y), DebugValue::Addr(_)) => DebugValue::Addr(y),
                        (Some(y), _) => DebugValue::Value(y),
                        (None, DebugValue::Addr(_)) => DebugValue::Declared,
                        (None, _) => callee.debug_constant(x).unwrap_or(DebugValue::Unknown),
                    },
                    None => what,
                };
                let nv = map_value(v);
                *caller.inst_mut(nv) = Inst::Debug(renumber(var), what);
                insts.push(nv);
                continue;
            }
            if let Inst::RetExtra(n, x) = inst {
                // Becomes the value of `result n` after the call.
                set_extra.push((n, map_value(x)));
                *caller.inst_mut(map_value(v)) = Inst::Nop;
                continue;
            }
            if let Inst::Phi(incoming) = &mut inst {
                incoming.retain(|(p, _)| bmap[p.index()].is_some());
                for (p, _) in incoming.iter_mut() {
                    *p = bmap[p.index()].expect("kept");
                }
            }
            // An exception that the callee lets through is one the caller may
            // stop.
            if let (Inst::LandingPad { cleanup, clauses }, Some((also, more))) = (&mut inst, &stops)
                && !landings::stops_all(clauses)
            {
                *cleanup |= also;
                let new: Vec<Clause> = more.iter().filter(|c| !clauses.contains(c)).cloned().collect();
                clauses.extend(new);
            }
            inst.map_args(|a| *a = map_value(*a));
            let nv = map_value(v);
            let mut keep = true;
            if let Inst::Slot { size, align } = inst {
                own.push(nv);
                // Executed more than once per call of the caller: it must be
                // filled with zeros each time, as the slot instruction did.
                let again = in_loop || callee_loops[cb.index()];
                if !again {
                    slots.push(nv);
                    keep = false;
                } else if size <= LOOP_SLOT_BYTES {
                    slots.push(nv);
                    keep = false;
                    match vector_access(callee, v) {
                        // A vector held whole: one store of zeros of its type,
                        // which keeps the slot promotable.
                        Some(t) if t.bytes() == size => {
                            let z = caller.add_inst(Inst::VConst([0; 32]), Some(t));
                            entry_consts.push(z);
                            insts.push(caller.add_inst(Inst::Store(z, nv, 0), None));
                        }
                        _ => insts.extend(zero_stores(caller, nv, size, align, &mut entry_consts)),
                    }
                }
            }
            if keep {
                insts.push(nv);
            }
            *caller.inst_mut(nv) = inst;
            caller.copy_marks(nv, &callee.insts[v.index()]);
            caller.insts[nv.index()].site = callee.insts[v.index()].site.inlined(scope);
        }
        if cb == callee.entry()
            && let Some(s) = scope
        {
            // Where the code of the call starts (after the phis).
            let var = debug_var(s, DEBUG_SCOPE_MARK).expect("the scopes fit");
            let mark = caller.add_inst(Inst::Debug(var, DebugValue::Declared), None);
            let at = insts.iter().position(|&v| !matches!(caller.inst(v), Inst::Phi(_))).unwrap_or(insts.len());
            insts.insert(at, mark);
        }
        let mut term = callee.block(cb).term.clone();
        term.map_arg(|a| *a = map_value(*a));
        term.map_successors(|s| *s = bmap[s.index()].expect("a reachable block goes to reachable blocks"));
        let on = match term {
            Term::Resume(x) if behind.is_some() => Some(x),
            _ => None,
        };
        if matches!(term, Term::Ret(_)) || on.is_some() {
            // The variables of the callee leave their scope, then the
            // call ends.
            if let Some(s) = scope {
                for &var in &callee_vars {
                    insts.push(caller.add_inst(Inst::Debug(var, DebugValue::Out), None));
                }
                let var = debug_var(s, DEBUG_SCOPE_MARK).expect("the scopes fit");
                insts.push(caller.add_inst(Inst::Debug(var, DebugValue::Out), None));
            }
        }
        if let Some(x) = on {
            resumes.push((nb, x));
        }
        if let Term::Ret(x) = term {
            rets.push((nb, x));
            let mut set = vec![None; callee.extra_rets.len()];
            for (n, x) in set_extra {
                set[n as usize - 1] = Some(x);
            }
            extras.push(set);
            term = Term::Jump(cont);
        }
        caller.block_mut(nb).insts = insts;
        caller.block_mut(nb).term = term;
        caller.block_mut(nb).site = callee.block(cb).site.inlined(scope);
    }
    let body = bmap[callee.entry().index()].expect("the entry is reachable");
    caller.block_mut(b).term = Term::Jump(body);
    // The slots of the callee hold nothing out of the call.
    own.retain(|s| slots.contains(s));
    let life = |caller: &mut Function, what: Life| -> Vec<Value> {
        let those = own.iter().filter(|s| what == Life::Ends || !marked.contains(s));
        those.map(|&s| caller.add_inst(what.mark(s), None)).collect()
    };
    if !own.is_empty() {
        let marks = life(caller, Life::Starts);
        let at = phi_count(caller, body);
        caller.block_mut(body).insts.splice(at..at, marks);
        for nb in rets.iter().map(|r| r.0).chain(resumes.iter().map(|r| r.0)) {
            let marks = life(caller, Life::Ends);
            caller.block_mut(nb).insts.extend(marks);
        }
    }

    // The further results: what each `result n` of the call reads, found before
    // the uses of the call are replaced (nothing when the callee never returns, as for the first result).
    let reads: Vec<(Value, u32)> = if rets.is_empty() {
        vec![]
    } else {
        caller
            .block(cont)
            .insts
            .iter()
            .filter_map(|&r| match caller.inst(r) {
                Inst::Result(c, n) if *c == call => Some((r, *n)),
                _ => None,
            })
            .collect()
    };
    // The result.
    if let Some(ty) = caller.ty(call) {
        let result = match &rets[..] {
            [] => None,
            [(_, x)] => *x,
            _ => {
                let incoming: Vec<(Block, Value)> =
                    rets.iter().map(|(p, x)| (*p, x.expect("the callee returns a value"))).collect();
                let phi = caller.add_inst(Inst::Phi(incoming), Some(ty));
                caller.block_mut(cont).insts.insert(0, phi);
                Some(phi)
            }
        };
        if let Some(r) = result {
            caller.replace_uses(call, r);
        }
    }
    for (r, n) in reads {
        let values: Vec<Value> = extras
            .iter()
            .map(|set| set[n as usize - 1].expect("each returning block sets every further result"))
            .collect();
        let value = match &values[..] {
            [x] => *x,
            _ => {
                let incoming: Vec<(Block, Value)> = rets.iter().map(|(p, _)| *p).zip(values).collect();
                let phi = caller.add_inst(Inst::Phi(incoming), caller.ty(r));
                caller.block_mut(cont).insts.insert(0, phi);
                phi
            }
        };
        caller.replace_uses(r, value);
        caller.block_mut(cont).insts.retain(|&x| x != r);
        *caller.inst_mut(r) = Inst::Nop;
    }
    *caller.inst_mut(call) = Inst::Nop;
    if let Some((_, landing)) = invoked {
        if let Some(to) = behind {
            landings::arrive(caller, to, landing, &resumes);
        }
        for nb in bmap.into_iter().flatten() {
            landings::guard(caller, nb, landing, calm);
        }
        // The variables of the callee are out of scope where an exception
        // of its calls arrives.
        let mut marks = life(caller, Life::Ends);
        if let Some(s) = scope {
            let mut out: Vec<u32> = callee_vars.clone();
            out.push(debug_var(s, DEBUG_SCOPE_MARK).expect("the scopes fit"));
            marks.extend(out.into_iter().map(|var| caller.add_inst(Inst::Debug(var, DebugValue::Out), None)));
        }
        if !marks.is_empty() {
            let insts = &caller.block(landing).insts;
            let after = |v: &Value| !matches!(caller.inst(*v), Inst::LandingPad { .. } | Inst::Result(..));
            let at = insts.iter().position(after).unwrap_or(insts.len());
            caller.block_mut(landing).insts.splice(at..at, marks);
        }
    }
    slots.extend(entry_consts);
    if !slots.is_empty() {
        insert_in_entry(caller, &slots);
    }
}

#[cfg(test)]
mod tests {
    use super::on_cycles;

    /// The functions on cycles are those that reach themselves, on random
    /// call graphs.
    #[test]
    fn cycles_of_random_call_graphs() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..500 {
            let n = 1 + next(15) as usize;
            let edges = next(2 * n as u64 + 1);
            let mut callees: Vec<Vec<usize>> = vec![vec![]; n];
            for _ in 0..edges {
                let (a, b) = (next(n as u64) as usize, next(n as u64) as usize);
                if !callees[a].contains(&b) {
                    callees[a].push(b);
                }
            }
            let reaches_itself = |j: usize| {
                let mut seen = vec![false; n];
                let mut work = callees[j].clone();
                while let Some(x) = work.pop() {
                    if x == j {
                        return true;
                    }
                    if !std::mem::replace(&mut seen[x], true) {
                        work.extend(&callees[x]);
                    }
                }
                false
            };
            let want: Vec<bool> = (0..n).map(reaches_itself).collect();
            assert_eq!(on_cycles(&callees), want, "{callees:?}");
        }
    }
}
