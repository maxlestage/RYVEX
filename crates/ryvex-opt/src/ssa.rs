//! Values that have more than one definition after a block was copied: each
//! use then reads the definition that reaches it, through phis where two of
//! them meet.

use ryvex_ir::analysis::Cfg;
use ryvex_ir::{Block, DebugValue, Function, Inst, Type, Value};
use std::collections::HashMap;

/// One value: its definitions, and the phis made for it.
struct Reaching {
    ty: Option<Type>,
    /// The definition at the end of each block that has one.
    defs: Vec<(Block, Value)>,
    /// The value at the start of the blocks looked at.
    start: HashMap<Block, Value>,
    /// The phis made, whose incoming values are not known yet.
    pending: Vec<(Block, Value)>,
}

impl Reaching {
    fn def(&self, b: Block) -> Option<Value> {
        self.defs.iter().find(|d| d.0 == b).map(|d| d.1)
    }

    /// The value at the start of `b`: that of the block it comes from, back
    /// to a definition, or a phi where several blocks go to one.
    fn at_start(&mut self, f: &mut Function, preds: &dyn Fn(Block) -> Vec<Block>, b: Block) -> Value {
        let mut path = vec![];
        let mut x = b;
        let found = loop {
            if let Some(&v) = self.start.get(&x) {
                break v;
            }
            path.push(x);
            match preds(x)[..] {
                [] => unreachable!("a value read where no definition reaches"),
                [p] => match self.def(p) {
                    Some(v) => break v,
                    None => x = p,
                },
                _ => {
                    let phi = f.add_inst(Inst::Phi(vec![]), self.ty);
                    self.pending.push((x, phi));
                    break phi;
                }
            }
        };
        self.start.extend(path.into_iter().map(|b| (b, found)));
        found
    }

    fn at_end(&mut self, f: &mut Function, preds: &dyn Fn(Block) -> Vec<Block>, b: Block) -> Value {
        match self.def(b) {
            Some(v) => v,
            None => self.at_start(f, preds, b),
        }
    }

    /// The value at the start of `b` when it needs no phi that is not made.
    fn known(&self, cfg: &Cfg, b: Block) -> Option<Value> {
        let mut x = b;
        loop {
            if let Some(&v) = self.start.get(&x) {
                return Some(v);
            }
            let [p] = cfg.live_preds(x)[..] else { return None };
            if let Some(v) = self.def(p) {
                return Some(v);
            }
            x = p;
        }
    }
}

/// Whether [`repair`] may give the values of the block `home` other
/// definitions, wherever they are: not when one of them is read in or after a
/// landing block that several calls unwind to, where the phi it could need
/// has no place (an unwinding edge copies nothing).
pub(crate) fn repairable(f: &Function, cfg: &Cfg, home: Block) -> bool {
    let shared = |b: Block| f.is_landing(b) && cfg.live_preds(b).len() > 1;
    if !f.block_ids().any(shared) {
        return true;
    }
    let own = |x: Value| f.block(home).insts.contains(&x);
    // The blocks a value of `home` is live at the start of.
    let mut todo = vec![];
    for b in f.block_ids().filter(|&b| cfg.reachable(b)) {
        let mut reads = b != home && f.block(b).term.arg().is_some_and(own);
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Phi(incoming) => todo.extend(incoming.iter().filter(|e| e.0 != home && own(e.1)).map(|e| e.0)),
                inst if inst.is_debug() || b == home => {}
                inst => inst.for_each_arg(|x| reads |= own(x)),
            }
        }
        if reads {
            todo.push(b);
        }
    }
    let mut seen = vec![false; f.blocks.len()];
    while let Some(b) = todo.pop() {
        if b == home || !cfg.reachable(b) || std::mem::replace(&mut seen[b.index()], true) {
            continue;
        }
        if shared(b) {
            return false;
        }
        todo.extend(cfg.live_preds(b));
    }
    true
}

/// Gives the uses of the values of the block `home` what reaches them, now
/// that the ends of other blocks define them too. `defs`: for each value of
/// `home` that has another definition, all of them, by the block at whose
/// end they hold (`home` with the value itself). `cfg` is the graph with
/// these blocks. `skip`: the blocks whose instructions read their own
/// definitions already; in `home`, only the phis are looked at. Every use
/// must be where no path from the entry comes without a definition, as when
/// `home` dominated them all before it was copied, and [`repairable`] must
/// have said yes. The marks for a debugger
/// make no phi of their own: the variable is then not known.
pub(crate) fn repair(
    f: &mut Function,
    cfg: &Cfg,
    home: Block,
    defs: HashMap<Value, Vec<(Block, Value)>>,
    skip: &[Block],
) {
    let mut all: HashMap<Value, Reaching> = defs
        .into_iter()
        .map(|(v, defs)| (v, Reaching { ty: f.ty(v), defs, start: HashMap::new(), pending: vec![] }))
        .collect();
    let preds = |b: Block| cfg.live_preds(b);
    let mut marks = vec![];
    for b in f.block_ids().collect::<Vec<_>>() {
        if !cfg.reachable(b) || skip.contains(&b) {
            continue;
        }
        for i in 0..f.block(b).insts.len() {
            let v = f.block(b).insts[i];
            let inst = f.inst(v);
            let phi = matches!(inst, Inst::Phi(_));
            let mut reads = false;
            inst.for_each_arg(|x| reads |= all.contains_key(&x));
            if !reads || b == home && !phi {
                continue;
            }
            if inst.is_debug() {
                marks.push((b, v));
                continue;
            }
            let mut inst = inst.clone();
            match &mut inst {
                Inst::Phi(incoming) => {
                    // What comes from a block nothing reaches any more stays.
                    for (p, x) in incoming.iter_mut().filter(|e| cfg.reachable(e.0)) {
                        if let Some(r) = all.get_mut(x) {
                            *x = r.at_end(f, &preds, *p);
                        }
                    }
                }
                other => other.map_args(|x| {
                    if let Some(r) = all.get_mut(x) {
                        *x = r.at_start(f, &preds, b);
                    }
                }),
            }
            *f.inst_mut(v) = inst;
        }
        if b != home && f.block(b).term.arg().is_some_and(|x| all.contains_key(&x)) {
            let mut term = f.block(b).term.clone();
            term.map_arg(|x| {
                if let Some(r) = all.get_mut(x) {
                    *x = r.at_start(f, &preds, b);
                }
            });
            f.block_mut(b).term = term;
        }
    }
    // The order of the values, for the same code each time.
    let mut order: Vec<Value> = all.keys().copied().collect();
    order.sort_by_key(|v| v.index());
    for v in &order {
        let r = all.get_mut(v).expect("one of them");
        while let Some((b, phi)) = r.pending.pop() {
            let mut from = preds(b);
            from.dedup();
            let incoming = from.into_iter().map(|p| (p, r.at_end(f, &preds, p))).collect();
            *f.inst_mut(phi) = Inst::Phi(incoming);
            f.block_mut(b).insts.insert(0, phi);
        }
    }
    for (b, m) in marks {
        let Inst::Debug(var, what) = *f.inst(m) else { unreachable!() };
        let old = what.operand().expect("a value read");
        let now = match all[&old].known(cfg, b) {
            Some(v) if matches!(what, DebugValue::Addr(_)) => DebugValue::Addr(v),
            Some(v) => DebugValue::Value(v),
            None if matches!(what, DebugValue::Addr(_)) => DebugValue::Declared,
            None => f.debug_constant(old).unwrap_or(DebugValue::Unknown),
        };
        *f.inst_mut(m) = Inst::Debug(var, now);
    }
}
