//! Checks that a function is well formed: types agree, every value is defined
//! before it is used on every path, phis match the predecessors of their block.

use crate::analysis::{Cfg, DomTree, positions};
use crate::*;

/// Checks every function of a module, and that the names it defines are unique.
pub fn module(m: &Module) -> Result<()> {
    let mut names: Vec<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
    names.extend(m.data.iter().map(|d| d.name.as_str()));
    names.sort_unstable();
    if let Some(w) = names.windows(2).find(|w| w[0] == w[1]) {
        return Err(Error::new(format!("@{} is defined twice", w[0])));
    }
    for d in &m.data {
        if !d.align.is_power_of_two() {
            return Err(Error::new(format!("@{}: the alignment {} is not a power of two", d.name, d.align)));
        }
        for r in &d.relocs {
            if r.offset as usize + r.form.bytes() as usize > d.bytes.len() {
                return Err(Error::new(format!("@{}: an address at {} runs past its end", d.name, r.offset)));
            }
        }
    }
    for f in &m.functions {
        function(f)?;
        // A call to a function of the module passes what it takes.
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            let (callee, args, sret, conv) = match f.inst(v) {
                Inst::Call(callee, args, sret) => (callee, args, sret, Conv::C),
                Inst::SwiftCall(Callee::Symbol(callee), args, sret) => (callee, args, sret, Conv::Swift),
                _ => continue,
            };
            if let Some(g) = m.function(callee) {
                if conv != g.conv {
                    return Err(Error::new(format!(
                        "@{}: {v} calls @{callee}, {}, {}",
                        f.name,
                        if g.conv == Conv::Swift { "a swift fn" } else { "which is not a swift fn" },
                        if conv == Conv::Swift { "with swiftcall" } else { "with call" },
                    )));
                }
                if *sret != g.sret {
                    return Err(Error::new(format!(
                        "@{}: {v} calls @{callee} {} the sret flag of its definition",
                        f.name,
                        if *sret { "with" } else { "without" }
                    )));
                }
                let types: Vec<Type> = args.iter().map(|&a| f.value_type(a)).collect();
                let pos = f.blocks.iter().find_map(|b| b.insts.iter().position(|&x| x == v).map(|i| &b.insts[i + 1..]));
                for &r in pos.unwrap_or(&[]) {
                    match f.inst(r) {
                        Inst::Result(c, n) if *c == v => {
                            if g.extra_rets.get(*n as usize - 1).copied() != f.ty(r) {
                                return Err(Error::new(format!("@{}: {r} is not a result of @{callee}", f.name)));
                            }
                        }
                        _ => break,
                    }
                }
                if types != g.params || f.ty(v) != g.ret {
                    return Err(Error::new(format!(
                        "@{}: {v} calls @{callee} with ({}) -> {:?}, which takes ({}) -> {:?}",
                        f.name,
                        names_of(&types),
                        f.ty(v),
                        names_of(&g.params),
                        g.ret
                    )));
                }
            }
        }
    }
    Ok(())
}

const SRET_ARG: &str = "a call with sret whose first argument is not a ptr";
/// The last parameters of a function of the Swift convention.
const SWIFT_LAST: [Type; 2] = [Type::Ptr, Type::Ptr];
const SWIFT_SHAPE: &str =
    "the Swift convention: the last two parameters are ptrs (context, error) and the first result a ptr (error)";

fn names_of(types: &[Type]) -> String {
    types.iter().map(|t| t.name()).collect::<Vec<_>>().join(", ")
}

pub fn function(f: &Function) -> Result<()> {
    Checker { f, cfg: Cfg::new(f) }.run()
}

struct Checker<'a> {
    f: &'a Function,
    cfg: Cfg,
}

impl Checker<'_> {
    fn err<T>(&self, msg: impl std::fmt::Display) -> Result<T> {
        Err(Error::new(format!("@{}: {msg}", self.f.name)))
    }

    fn run(&self) -> Result<()> {
        let f = self.f;
        if f.blocks.is_empty() {
            return self.err("no block");
        }
        if f.sret && f.params.first() != Some(&Type::Ptr) {
            return self.err("sret without a first parameter of type ptr");
        }
        if f.conv == Conv::Swift
            && !(f.params.len() >= 2 + f.sret as usize && f.params.ends_with(&SWIFT_LAST) && f.ret == Some(Type::Ptr))
        {
            return self.err(SWIFT_SHAPE);
        }
        if !self.cfg.preds[0].is_empty() {
            return self.err("the entry block b0 has predecessors");
        }
        let pos = positions(f);
        let mut placed = vec![false; f.insts.len()];
        for b in f.block_ids() {
            for &v in &f.block(b).insts {
                if v.index() >= f.insts.len() {
                    return self.err(format!("{v} does not exist"));
                }
                if std::mem::replace(&mut placed[v.index()], true) {
                    return self.err(format!("{v} is placed twice"));
                }
            }
            for s in f.block(b).term.successors() {
                if s.index() >= f.blocks.len() {
                    return self.err(format!("{b} goes to {s}, which does not exist"));
                }
            }
        }
        let dom = DomTree::new(&self.cfg);
        for b in f.block_ids() {
            if !self.cfg.reachable(b) {
                continue;
            }
            let data = f.block(b);
            let mut in_phis = true;
            for (i, &v) in data.insts.iter().enumerate() {
                let inst = f.inst(v);
                match inst {
                    Inst::Phi(_) if !in_phis => return self.err(format!("{v}: a phi after other instructions in {b}")),
                    Inst::Phi(_) => {}
                    Inst::Param(_) if b != f.entry() => return self.err(format!("{v}: a param outside the entry")),
                    _ => in_phis = false,
                }
                // Every operand is defined before, on every path.
                let mut bad = None;
                if let Inst::Phi(incoming) = inst {
                    let mut from: Vec<Block> = incoming.iter().map(|x| x.0).collect();
                    from.sort();
                    if from.windows(2).any(|w| w[0] == w[1]) {
                        return self.err(format!("{v}: a predecessor appears twice in the phi"));
                    }
                    if from != self.cfg.live_preds(b) {
                        let all: Vec<Block> = self.cfg.preds[b.index()].clone();
                        // Phis may list unreachable predecessors too.
                        let reachable: Vec<Block> = from.iter().copied().filter(|&p| self.cfg.reachable(p)).collect();
                        if reachable != self.cfg.live_preds(b) || from.iter().any(|p| !all.contains(p)) {
                            return self.err(format!("{v}: the phi does not list the predecessors of {b}"));
                        }
                    }
                    for &(p, x) in incoming {
                        if self.cfg.reachable(p) && !self.available_at_end(&pos, &dom, x, p) {
                            bad = Some(x);
                        }
                    }
                } else {
                    inst.for_each_arg(|x| {
                        if !self.available_before(&pos, &dom, x, b, i) {
                            bad = Some(x);
                        }
                    });
                }
                if let Some(x) = bad {
                    return self.err(format!("{v} uses {x} where it is not defined on every path"));
                }
                self.types(v)?;
            }
            if let Some(x) = data.term.arg()
                && !self.available_before(&pos, &dom, x, b, data.insts.len())
            {
                return self.err(format!("the terminator of {b} uses {x} where it is not defined on every path"));
            }
            self.term_types(b)?;
        }
        Ok(())
    }

    fn available_before(&self, pos: &[Option<(Block, usize)>], dom: &DomTree, x: Value, b: Block, i: usize) -> bool {
        match pos.get(x.index()).copied().flatten() {
            Some((db, di)) if db == b => di < i,
            Some((db, _)) => dom.dominates(db, b) && self.f.ty(x).is_some(),
            None => false,
        }
    }

    fn available_at_end(&self, pos: &[Option<(Block, usize)>], dom: &DomTree, x: Value, b: Block) -> bool {
        self.available_before(pos, dom, x, b, usize::MAX)
    }

    fn ty(&self, v: Value) -> Result<Type> {
        match self.f.ty(v) {
            Some(t) => Ok(t),
            None => self.err(format!("{v} has no value")),
        }
    }

    fn types(&self, v: Value) -> Result<()> {
        let f = self.f;
        let ty = f.ty(v);
        let want = |cond: bool, what: &str| if cond { Ok(()) } else { self.err(format!("{v}: {what}")) };
        match f.inst(v) {
            Inst::Param(i) => want(f.params.get(*i as usize).copied() == ty, "the param does not match the signature"),
            Inst::Iconst(x) => {
                let t = self.ty(v)?;
                want(t.is_int() && x & !t.mask() == 0, "bad integer constant")
            }
            Inst::Fconst(x) => {
                let t = self.ty(v)?;
                want(t.is_float() && (t == Type::F64 || (*x as f32 as f64 == *x || x.is_nan())), "bad float constant")
            }
            Inst::Bin(op, a, b) => {
                let (ta, tb, t) = (self.ty(*a)?, self.ty(*b)?, self.ty(v)?);
                want(ta == tb && ta == t, "operands and result of different types")?;
                want(op.is_float() == t.is_float(), "integer operation on floats, or the reverse")
            }
            Inst::Unary(op, a) => {
                let (ta, t) = (self.ty(*a)?, self.ty(v)?);
                want(ta == t && matches!(op, UnOp::FNeg | UnOp::FSqrt) == t.is_float(), "bad unary operation")
            }
            Inst::Icmp(_, a, b) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                want(ta == tb && ta.is_int() && ty == Some(Type::I8), "bad integer comparison")
            }
            Inst::Fcmp(_, a, b) => {
                let (ta, tb) = (self.ty(*a)?, self.ty(*b)?);
                want(ta == tb && ta.is_float() && ty == Some(Type::I8), "bad float comparison")
            }
            Inst::Cast(op, a) => {
                let (from, to) = (self.ty(*a)?, self.ty(v)?);
                let ok = match op {
                    CastOp::Zext | CastOp::Sext => from.is_int() && to.is_int() && to.bits() > from.bits(),
                    CastOp::Trunc => from.is_int() && to.is_int() && to.bits() < from.bits(),
                    CastOp::Bitcast => from.bits() == to.bits() && from != to,
                    CastOp::FToSI | CastOp::FToUI => from.is_float() && to.is_int(),
                    CastOp::SIToF | CastOp::UIToF => from.is_int() && to.is_float(),
                    CastOp::FExt => from == Type::F32 && to == Type::F64,
                    CastOp::FTrunc => from == Type::F64 && to == Type::F32,
                };
                want(ok, &format!("cannot {op} {from} to {to}"))
            }
            Inst::Select(c, a, b) => {
                let (tc, ta, tb, t) = (self.ty(*c)?, self.ty(*a)?, self.ty(*b)?, self.ty(v)?);
                want(tc.is_int() && tc != Type::Ptr && ta == tb && ta == t, "bad select")
            }
            Inst::Load(a, _) => {
                self.ty(v)?;
                want(self.ty(*a)? == Type::Ptr, "load from a value that is not a ptr")
            }
            Inst::Store(x, a, _) => {
                self.ty(*x)?;
                want(self.ty(*a)? == Type::Ptr && ty.is_none(), "store to a value that is not a ptr")
            }
            Inst::Slot { size, align } => {
                want(ty == Some(Type::Ptr) && align.is_power_of_two() && *size > 0, "bad slot")
            }
            Inst::Addr(_) => want(ty == Some(Type::Ptr), "addr gives a ptr"),
            Inst::Call(_, args, sret) => {
                want(!sret || args.first().map(|&a| self.ty(a)).transpose()? == Some(Type::Ptr), SRET_ARG)?;
                args.iter().try_for_each(|&a| self.ty(a).map(|_| ()))
            }
            Inst::CallInd(p, args, sret) => {
                want(self.ty(*p)? == Type::Ptr, "call_ind through a value that is not a ptr")?;
                want(!sret || args.first().map(|&a| self.ty(a)).transpose()? == Some(Type::Ptr), SRET_ARG)?;
                args.iter().try_for_each(|&a| self.ty(a).map(|_| ()))
            }
            Inst::SwiftCall(callee, args, sret) => {
                if let Callee::Value(p) = callee {
                    want(self.ty(*p)? == Type::Ptr, "swiftcall_ind through a value that is not a ptr")?;
                }
                let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect::<Result<_>>()?;
                want(!sret || types.first() == Some(&Type::Ptr), SRET_ARG)?;
                want(
                    types.len() >= 2 + *sret as usize && types.ends_with(&SWIFT_LAST) && ty == Some(Type::Ptr),
                    SWIFT_SHAPE,
                )
            }
            Inst::Phi(incoming) => {
                let t = self.ty(v)?;
                for &(_, x) in incoming {
                    want(self.ty(x)? == t, "phi of values of different types")?;
                }
                Ok(())
            }
            Inst::Sys(op, args) => {
                let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect::<Result<_>>()?;
                let (params, ret) = op.signature();
                want(
                    types == params && ty == ret,
                    match op {
                        SysOp::Write => "sys write takes (i32 fd, ptr, i64 len) and gives an i64",
                        SysOp::Exit => "sys exit takes an i32",
                        SysOp::Read => "sys read takes (i32 fd, ptr, i64 len) and gives an i64",
                        SysOp::Clock => "sys clock takes (i32 clock, ptr) and gives an i64",
                        SysOp::Sleep => "sys sleep takes a ptr and gives an i64",
                        SysOp::Random => "sys random takes (ptr, i64 len) and gives an i64",
                    },
                )
            }
            Inst::Copy(a) => want(Some(self.ty(*a)?) == ty, "copy of another type"),
            Inst::Result(c, n) => {
                self.ty(v)?;
                want(*n >= 1 && f.inst(*c).is_call(), "result of what is not a call")?;
                // Right after the call, or after other results of it.
                let pos = positions(f);
                let (Some((bc, ic)), Some((bv, iv))) = (pos[c.index()], pos[v.index()]) else {
                    return self.err(format!("{v}: result of a call in no block"));
                };
                let between = &f.block(bv).insts[ic + 1..iv.max(ic + 1)];
                want(
                    bc == bv && iv > ic && between.iter().all(|&x| matches!(f.inst(x), Inst::Result(cc, _) if cc == c)),
                    "a result is not right after its call",
                )
            }
            Inst::RetExtra(n, x) => {
                let t = self.ty(*x)?;
                want(
                    *n >= 1 && f.extra_rets.get(*n as usize - 1) == Some(&t) && ty.is_none(),
                    "retx does not match the extra results of the function",
                )
            }
            Inst::Nop => want(ty.is_none(), "nop has no value"),
        }
    }

    fn term_types(&self, b: Block) -> Result<()> {
        match &self.f.block(b).term {
            Term::Ret(v) => {
                let mut set: Vec<u32> = self
                    .f
                    .block(b)
                    .insts
                    .iter()
                    .filter_map(|&x| match self.f.inst(x) {
                        Inst::RetExtra(n, _) => Some(*n),
                        _ => None,
                    })
                    .collect();
                set.sort();
                if set != (1..=self.f.extra_rets.len() as u32).collect::<Vec<_>>() {
                    return self.err(format!("{b} returns without setting each extra result once"));
                }
                let t = v.map(|v| self.ty(v)).transpose()?;
                if t != self.f.ret {
                    let show = |t: Option<Type>| t.map_or("nothing".to_string(), |t| t.to_string());
                    return self.err(format!("{b} returns {}, the function returns {}", show(t), show(self.f.ret)));
                }
            }
            Term::Br(c, ..) | Term::Switch(c, ..) => {
                let t = self.ty(*c)?;
                if !t.is_int() {
                    return self.err(format!("{b} branches on a {t}"));
                }
            }
            Term::Jump(_) | Term::Trap => {}
        }
        Ok(())
    }
}
