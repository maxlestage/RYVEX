//! Sparse conditional constant propagation.
//!
//! Every value starts unknown (`Top`) and every edge unexecuted; the solver
//! only looks at blocks some executed edge reaches, and a branch whose
//! condition is a known constant executes only one of its edges. Values are
//! lowered to a constant, then to "varies" (`Bottom`), never raised: the
//! solution is reached when no worklist has anything left. Then constant
//! values are rewritten in place and branches on constants become jumps; the
//! blocks no longer reached are left for `simplify_cfg`.

use crate::fold::eval;
use crate::util::{const_bits, const_inst, drop_phi_entries_if_no_edge, phi_count, unique_succs};
use ryvex_ir::analysis::{Cfg, positions};
use ryvex_ir::{BinOp, Block, Function, Inst, Term, Value};
use std::collections::{HashMap, HashSet};

/// What is known of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lat {
    /// Nothing yet: no executed path defines it.
    Top,
    /// Always these bits.
    Const(u64),
    /// Varies.
    Bottom,
}

fn meet(a: Lat, b: Lat) -> Lat {
    match (a, b) {
        (Lat::Top, x) | (x, Lat::Top) => x,
        (Lat::Const(x), Lat::Const(y)) if x == y => a,
        _ => Lat::Bottom,
    }
}

struct Solver<'f> {
    f: &'f Function,
    lat: Vec<Lat>,
    block_of: Vec<Option<Block>>,
    /// The instructions other than phis that read each value.
    users: Vec<Vec<Value>>,
    /// The phis that read each value, with the predecessor it comes from.
    phi_users: Vec<Vec<(Value, Block)>>,
    /// The phi entries of each edge: (phi, value), by (predecessor, block).
    edge_entries: HashMap<(Block, Block), Vec<(Value, Value)>>,
    /// The blocks whose terminator reads each value.
    term_users: Vec<Vec<Block>>,
    exec_block: Vec<bool>,
    exec_edge: HashSet<(Block, Block)>,
    edge_work: Vec<(Block, Block)>,
    value_work: Vec<Value>,
}

impl Solver<'_> {
    fn get(&self, v: Value) -> Lat {
        self.lat[v.index()]
    }

    /// What the instruction `v` gives, from what is known of its operands.
    fn compute(&self, v: Value, b: Block) -> Lat {
        let f = self.f;
        let Some(ty) = f.ty(v) else { return Lat::Bottom };
        let inst = f.inst(v);
        match inst {
            Inst::Iconst(_) | Inst::Fconst(_) => const_bits(f, v).map_or(Lat::Bottom, Lat::Const),
            Inst::Copy(a) => self.get(*a),
            Inst::Phi(incoming) => incoming
                .iter()
                .filter(|(p, _)| self.exec_edge.contains(&(*p, b)))
                .fold(Lat::Top, |acc, &(_, x)| meet(acc, self.get(x))),
            Inst::Select(c, a, x) => match self.get(*c) {
                Lat::Top => Lat::Top,
                Lat::Const(k) => self.get(if k != 0 { *a } else { *x }),
                Lat::Bottom => meet(self.get(*a), self.get(*x)),
            },
            Inst::Bin(..) | Inst::Unary(..) | Inst::Fma(..) | Inst::Icmp(..) | Inst::Fcmp(..) | Inst::Cast(..) => {
                let args = inst.args();
                if args.iter().any(|&a| self.get(a) == Lat::Top) {
                    return Lat::Top;
                }
                // A product or a mask with zero is zero, whatever the other side.
                if let Inst::Bin(BinOp::Mul | BinOp::And, x, y, _) = inst
                    && (self.get(*x) == Lat::Const(0) || self.get(*y) == Lat::Const(0))
                {
                    return Lat::Const(0);
                }
                let known = |a: Value| match self.get(a) {
                    Lat::Const(k) => Some(k),
                    _ => None,
                };
                match eval(f, inst, Some(ty), known) {
                    Some(bits) => Lat::Const(bits),
                    None => Lat::Bottom,
                }
            }
            _ => Lat::Bottom,
        }
    }

    fn update(&mut self, v: Value, b: Block) {
        let old = self.get(v);
        let new = meet(old, self.compute(v, b));
        if new != old {
            self.lat[v.index()] = new;
            self.value_work.push(v);
        }
    }

    /// Lowers the phi `v` with what one of its entries, on an executed edge,
    /// brings: `x`. Values only go down a chain (`Top`, a constant,
    /// `Bottom`), so the meet of the phi with the new value of one entry is
    /// the meet of all its entries on executed edges, without reading them
    /// all again (a phi of a block with thousands of predecessors would be
    /// read once per edge and per change of an entry).
    fn lower_phi(&mut self, v: Value, x: Value) {
        let old = self.get(v);
        let new = if self.f.ty(v).is_none() { Lat::Bottom } else { meet(old, self.get(x)) };
        if new != old {
            self.lat[v.index()] = new;
            self.value_work.push(v);
        }
    }

    fn visit_term(&mut self, b: Block) {
        let f = self.f;
        let targets: Vec<Block> = match &f.block(b).term {
            Term::Ret(_) | Term::Trap | Term::Unreachable | Term::Resume(_) => vec![],
            Term::Jump(t) => vec![*t],
            Term::Invoke(next, landing) => vec![*next, *landing],
            Term::Br(c, t, e) => match self.get(*c) {
                Lat::Top => vec![],
                Lat::Const(k) => vec![if k != 0 { *t } else { *e }],
                Lat::Bottom => vec![*t, *e],
            },
            Term::Switch(x, cases, default) => match self.get(*x) {
                Lat::Top => vec![],
                Lat::Const(k) => vec![cases.iter().find(|c| c.0 == k).map_or(*default, |c| c.1)],
                Lat::Bottom => f.block(b).term.successors(),
            },
        };
        for t in targets {
            if !self.exec_edge.contains(&(b, t)) {
                self.edge_work.push((b, t));
            }
        }
    }

    fn solve(&mut self) {
        let f = self.f;
        self.exec_block[f.entry().index()] = true;
        for &v in &f.block(f.entry()).insts {
            self.update(v, f.entry());
        }
        self.visit_term(f.entry());
        loop {
            if let Some((p, b)) = self.edge_work.pop() {
                if !self.exec_edge.insert((p, b)) {
                    continue;
                }
                // The phis of b read their entries from p.
                if let Some(entries) = self.edge_entries.remove(&(p, b)) {
                    for (v, x) in entries {
                        self.lower_phi(v, x);
                    }
                }
                if !self.exec_block[b.index()] {
                    self.exec_block[b.index()] = true;
                    for &v in &f.block(b).insts[phi_count(f, b)..] {
                        self.update(v, b);
                    }
                    self.visit_term(b);
                }
            } else if let Some(v) = self.value_work.pop() {
                for i in 0..self.users[v.index()].len() {
                    let u = self.users[v.index()][i];
                    if let Some(b) = self.block_of[u.index()]
                        && self.exec_block[b.index()]
                    {
                        self.update(u, b);
                    }
                }
                for i in 0..self.phi_users[v.index()].len() {
                    let (u, p) = self.phi_users[v.index()][i];
                    if let Some(b) = self.block_of[u.index()]
                        && self.exec_edge.contains(&(p, b))
                    {
                        self.lower_phi(u, v);
                    }
                }
                for i in 0..self.term_users[v.index()].len() {
                    let b = self.term_users[v.index()][i];
                    if self.exec_block[b.index()] {
                        self.visit_term(b);
                    }
                }
            } else {
                break;
            }
        }
    }
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let cfg = Cfg::new(f);
    let n = f.insts.len();
    let mut users = vec![vec![]; n];
    let mut phi_users = vec![vec![]; n];
    let mut edge_entries: HashMap<(Block, Block), Vec<(Value, Value)>> = HashMap::new();
    let mut term_users = vec![vec![]; n];
    for &b in &cfg.rpo {
        for &v in &f.block(b).insts {
            match f.inst(v) {
                Inst::Phi(incoming) => {
                    for &(p, x) in incoming {
                        phi_users[x.index()].push((v, p));
                        edge_entries.entry((p, b)).or_default().push((v, x));
                    }
                }
                inst => inst.for_each_arg(|a| users[a.index()].push(v)),
            }
        }
        if let Some(a) = f.block(b).term.arg() {
            term_users[a.index()].push(b);
        }
    }
    let block_of: Vec<Option<Block>> = positions(f).into_iter().map(|p| p.map(|x| x.0)).collect();
    let mut solver = Solver {
        f,
        lat: vec![Lat::Top; n],
        block_of,
        users,
        phi_users,
        edge_entries,
        term_users,
        exec_block: vec![false; f.blocks.len()],
        exec_edge: HashSet::new(),
        edge_work: vec![],
        value_work: vec![],
    };
    solver.solve();
    let Solver { lat, exec_block, .. } = solver;

    let mut changed = false;
    for b in f.block_ids() {
        if !exec_block[b.index()] {
            continue;
        }
        let nphis = phi_count(f, b);
        let mut const_phis = vec![];
        let insts = f.block(b).insts.clone();
        for (i, &v) in insts.iter().enumerate() {
            let Lat::Const(bits) = lat[v.index()] else { continue };
            let Some(ty) = f.ty(v) else { continue };
            if matches!(f.inst(v), Inst::Iconst(_) | Inst::Fconst(_)) {
                continue;
            }
            let Some(inst) = const_inst(ty, bits) else { continue };
            *f.inst_mut(v) = inst;
            changed = true;
            if i < nphis {
                const_phis.push(v);
            }
        }
        if !const_phis.is_empty() {
            // Former phis are now constants: they go after the phis.
            let insts = &mut f.block_mut(b).insts;
            let (phis, rest): (Vec<Value>, Vec<Value>) = insts[..nphis].iter().partition(|v| !const_phis.contains(v));
            let mut order = phis;
            order.extend(rest);
            order.extend_from_slice(&insts[nphis..]);
            *insts = order;
        }
        // Branches on constants.
        let target = match &f.block(b).term {
            Term::Br(c, t, e) => match lat[c.index()] {
                Lat::Const(k) => Some(if k != 0 { *t } else { *e }),
                _ => None,
            },
            Term::Switch(x, cases, default) => match lat[x.index()] {
                Lat::Const(k) => Some(cases.iter().find(|c| c.0 == k).map_or(*default, |c| c.1)),
                _ => None,
            },
            _ => None,
        };
        if let Some(t) = target {
            let old = unique_succs(f, b);
            f.block_mut(b).term = Term::Jump(t);
            for s in old {
                drop_phi_entries_if_no_edge(f, s, b);
            }
            changed = true;
        }
    }
    changed
}
