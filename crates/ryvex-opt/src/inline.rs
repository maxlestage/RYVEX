//! Inlining of calls to functions of the module.
//!
//! A call is inlined when the callee is small, or when it is a local function
//! called from a single place whose address is never taken (it then becomes
//! dead, for `globaldce`). A function says otherwise with
//! [`Function::inline`]: one marked `noinline` is never inlined, so that
//! each call of it stays a call, and one marked `alwaysinline` is inlined
//! whatever its size. Functions that can reach themselves through direct
//! calls are never inlined, so the process ends; nor are those that call
//! `setjmp`, in which nothing is inlined either (see
//! [`crate::calls_returns_twice`]). Callers are visited callees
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
//! Unwinding: the call of an `invoke` is not inlined (the calls of the body
//! would have to unwind to its landing block). A callee with landing pads is
//! inlined at other calls, into a caller without a personality or with the
//! same one, which the caller then has; its `resume`s go on unwinding out of
//! the caller, as they did out of the callee.

use crate::util::{insert_in_entry, rename_phi_pred, unique_succs};
use ryvex_ir::analysis::{Cfg, DomTree, loops};
use ryvex_ir::{Block, Function, Inline, Inst, Linkage, Module, Term, Type, Value};
use std::collections::HashMap;

/// A callee at most this big (instructions and terminators) is inlined
/// everywhere.
const SMALL: usize = 40;
/// A caller is not made bigger than this by inlining.
const CALLER_LIMIT: usize = 5_000;
/// The slots of a callee inlined in a loop take at most this many bytes.
const LOOP_SLOT_BYTES: u32 = 64;
/// Inlined calls per caller, at most, in one run.
const MAX_PER_CALLER: usize = 200;

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    let index: HashMap<String, usize> = m.functions.iter().enumerate().map(|(i, f)| (f.name.clone(), i)).collect();
    let n = m.functions.len();
    let mut callees: Vec<Vec<usize>> = vec![vec![]; n];
    let mut calls = vec![0usize; n];
    let mut address_taken = vec![false; n];
    for (i, f) in m.functions.iter().enumerate() {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            match f.inst(v) {
                Inst::Call(name, ..) => {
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
    // A function that calls `setjmp` stays whole and as it is: counted as
    // recursive, it is not inlined, and nothing is inlined in it.
    let twice: Vec<bool> = m.functions.iter().map(crate::calls_returns_twice).collect();
    let recursive: Vec<bool> = (0..n).map(|j| twice[j] || reaches(&callees, j, j)).collect();

    let mut changed = false;
    for i in callees_first(&callees) {
        if twice[i] {
            continue;
        }
        let mut count = 0;
        while count < MAX_PER_CALLER {
            let Some((b, at, j, in_loop)) = find_site(m, &index, i, &recursive, &calls, &address_taken) else {
                break;
            };
            let callee = m.functions[j].clone();
            for &v in callee.blocks.iter().flat_map(|b| &b.insts) {
                if let Inst::Call(name, ..) = callee.inst(v)
                    && let Some(&k) = index.get(name)
                {
                    calls[k] += 1;
                }
            }
            calls[j] -= 1;
            inline_call(&mut m.functions[i], b, at, &callee, in_loop);
            changed = true;
            count += 1;
        }
    }
    changed
}

/// Whether `to` can be reached from `from` by one call or more.
fn reaches(callees: &[Vec<usize>], from: usize, to: usize) -> bool {
    let mut seen = vec![false; callees.len()];
    let mut work = callees[from].clone();
    while let Some(x) = work.pop() {
        if x == to {
            return true;
        }
        if !std::mem::replace(&mut seen[x], true) {
            work.extend(&callees[x]);
        }
    }
    false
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
/// block is in a loop).
fn find_site(
    m: &Module,
    index: &HashMap<String, usize>,
    i: usize,
    recursive: &[bool],
    calls: &[usize],
    address_taken: &[bool],
) -> Option<(Block, usize, usize, bool)> {
    let f = &m.functions[i];
    let size = f.size();
    if size >= CALLER_LIMIT {
        return None;
    }
    let cfg = Cfg::new(f);
    let mut in_loop: Option<Vec<bool>> = None;
    for &b in &cfg.rpo {
        for (at, &v) in f.block(b).insts.iter().enumerate() {
            let Inst::Call(name, args, _) = f.inst(v) else { continue };
            let Some(&j) = index.get(name) else { continue };
            let g = &m.functions[j];
            if j == i || recursive[j] || g.blocks.is_empty() || g.inline == Inline::Never {
                continue;
            }
            if f.invoke_call(b) == Some(v)
                || (g.uses_unwind() && f.personality.is_some() && f.personality != g.personality)
            {
                continue;
            }
            let arg_types: Vec<Option<Type>> = args.iter().map(|&a| f.ty(a)).collect();
            let param_types: Vec<Option<Type>> = g.params.iter().map(|&t| Some(t)).collect();
            if arg_types != param_types || f.ty(v) != g.ret {
                continue;
            }
            let once = calls[j] == 1 && g.linkage == Linkage::Local && !address_taken[j];
            let wanted = g.size() <= SMALL || once || g.inline == Inline::Always;
            if !wanted || size + g.size() > CALLER_LIMIT {
                continue;
            }
            let looped = in_loop.get_or_insert_with(|| {
                let dom = DomTree::new(&cfg);
                let mut flags = vec![false; f.blocks.len()];
                for l in loops(&cfg, &dom) {
                    for &x in &l.blocks {
                        flags[x.index()] = true;
                    }
                }
                flags
            })[b.index()];
            if (looped || recursive[i]) && slot_bytes(g) > LOOP_SLOT_BYTES {
                continue;
            }
            return Some((b, at, j, looped));
        }
    }
    None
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

/// Inlines the call at `caller.block(b).insts[at]`.
fn inline_call(caller: &mut Function, b: Block, at: usize, callee: &Function, in_loop: bool) {
    let call = caller.block(b).insts[at];
    let Inst::Call(_, args, _) = caller.inst(call).clone() else { panic!("not a call") };
    if callee.uses_unwind() && callee.personality.is_some() {
        caller.personality = callee.personality.clone();
    }

    // Split the block after the call.
    let cont = caller.add_block();
    let tail = caller.block_mut(b).insts.split_off(at + 1);
    caller.block_mut(b).insts.pop();
    let term = std::mem::replace(&mut caller.block_mut(b).term, Term::Trap);
    caller.block_mut(cont).insts = tail;
    caller.block_mut(cont).term = term;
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
            inst.map_args(|a| *a = map_value(*a));
            let nv = map_value(v);
            let mut keep = true;
            if let Inst::Slot { size, align } = inst {
                // Executed more than once per call of the caller: it must be
                // filled with zeros each time, as the slot instruction did.
                let again = in_loop || callee_loops[cb.index()];
                if !again {
                    slots.push(nv);
                    keep = false;
                } else if size <= LOOP_SLOT_BYTES {
                    slots.push(nv);
                    keep = false;
                    insts.extend(zero_stores(caller, nv, size, align, &mut entry_consts));
                }
            }
            if keep {
                insts.push(nv);
            }
            *caller.inst_mut(nv) = inst;
        }
        let mut term = callee.block(cb).term.clone();
        term.map_arg(|a| *a = map_value(*a));
        term.map_successors(|s| *s = bmap[s.index()].expect("a reachable block goes to reachable blocks"));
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
    }
    let body = bmap[callee.entry().index()].expect("the entry is reachable");
    caller.block_mut(b).term = Term::Jump(body);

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
    slots.extend(entry_consts);
    if !slots.is_empty() {
        insert_in_entry(caller, &slots);
    }
}
