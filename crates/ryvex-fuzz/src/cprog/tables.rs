//! Switches of 5 to 40 cases, enough for a table of jumps: the cases next to
//! each other, some of them missing, a few values apart or scattered over the
//! whole type, from any value of it (its first, its last, around 0); the
//! number switched on of every integer type, brought near the cases most of
//! the time and left as it is otherwise. The cases fall through, share their
//! bodies, hold loops and other switches, and leave loops around; half of
//! the switches are in a loop of their own that goes over the cases.

use super::*;

/// `switch ((ty)((of & mask) * step + first))`, or `switch ((ty)of)`.
#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    pub ty: CType,
    pub of: Expr,
    /// Whether `of` is taken as it is.
    pub whole: bool,
    pub mask: u64,
    pub step: u64,
    pub first: u64,
    /// The cases, by their distance from the first in steps, each with its
    /// body and whether it ends with `break`.
    pub cases: Vec<(u64, Vec<Stmt>, bool)>,
    /// `default`, and before how many of the cases it is written.
    pub default: Option<(Vec<Stmt>, usize)>,
}

impl Table {
    fn value(&self, k: u64) -> u64 {
        let v = k.wrapping_mul(self.step).wrapping_add(self.first);
        if self.ty.bits() == 64 { v } else { v & ((1 << self.ty.bits()) - 1) }
    }

    /// The simpler forms of the statement, which are statements in its place.
    pub(super) fn simpler(&self) -> Vec<Vec<Stmt>> {
        let with = |t: Table| vec![Stmt::Table(Box::new(t))];
        let mut forms = vec![vec![]];
        let half = self.cases.len() / 2;
        if half > 0 {
            forms.push(with(Table { cases: self.cases[..half].to_vec(), ..self.clone() }));
            forms.push(with(Table { cases: self.cases[half..].to_vec(), ..self.clone() }));
        }
        for k in 0..self.cases.len() {
            let mut cases = self.cases.clone();
            cases.remove(k);
            forms.push(with(Table { cases, ..self.clone() }));
        }
        if self.default.is_some() {
            forms.push(with(Table { default: None, ..self.clone() }));
        }
        let bodies = self.cases.iter().map(|c| &c.1).chain(self.default.iter().map(|d| &d.0));
        forms.extend(bodies.filter(|b| !b.is_empty()).cloned());
        forms
    }
}

impl Gen {
    /// A switch of many cases, in a loop or not.
    pub(super) fn table(&mut self) -> Stmt {
        if !self.rng.chance(50) || self.total + 40 * self.mult > MAX_COST / 2 {
            return self.table_of(None);
        }
        let counter = self.add_var(Var {
            ty: I32,
            shape: Shape::Counter,
            scope: Scope::Local(self.func),
            init: Init::Value(Expr::Int(I32, 0)),
            constant: false,
            volatile: false,
            is_static: false,
        });
        self.p.funcs[self.func].locals.push(counter);
        let trips = 4 + self.rng.below(29) as u32;
        let kind = self.rng.pick(&[LoopKind::For, LoopKind::While, LoopKind::DoWhile]);
        self.depth += 1;
        self.loops += 1;
        self.mult *= trips as u64;
        let mut body = vec![self.table_of(Some(counter))];
        if self.rng.chance(40) {
            body.extend(self.stmt());
        }
        self.mult /= trips as u64;
        self.loops -= 1;
        self.depth -= 1;
        Stmt::Loop(kind, counter, trips, None, body)
    }

    fn table_of(&mut self, counter: Option<usize>) -> Stmt {
        self.total += 2 * self.mult;
        let ty = self.int_type();
        let of = self.int_type();
        let of = self.expr(of, 2);
        let of = match counter {
            // The cases one after the other, or as the expression says.
            Some(c) if self.rng.chance(40) => Expr::Load(Place::Var(c)),
            Some(c) => Expr::Bin(BinOp::Add, Box::new(Expr::Load(Place::Var(c))), Box::new(of)),
            None => of,
        };
        let count = 5 + self.rng.below(36);
        let step = match self.rng.below(10) {
            0..=6 => 1,
            7 => 2 + self.rng.below(3),
            8 => 8,
            _ => self.rng.bits() | 1,
        };
        // How many values the cases are taken from: some of them have none.
        let span = count + if self.rng.chance(50) { self.rng.below(count) } else { 0 };
        let first = match self.rng.below(8) {
            0..=2 => self.rng.below(3),
            // The lowest value of the signed type, the highest, or around 0.
            3 => 1 << (ty.bits() - 1),
            4 => (1u64 << (ty.bits() - 1)).wrapping_sub(count.wrapping_mul(step)),
            5 | 6 => self.rng.below(count).wrapping_neg(),
            _ => self.rng.bits(),
        };
        let mut t = Table {
            ty,
            of,
            whole: self.rng.chance(20),
            mask: (span + 1).next_power_of_two() - 1,
            step,
            first,
            cases: vec![],
            default: None,
        };
        self.depth += 1;
        self.switches += 1;
        let mut left: Vec<u64> = (0..span).collect();
        let ordered = self.rng.chance(60);
        let breaks = self.rng.pick(&[95, 80, 50]);
        let mut values = vec![];
        for _ in 0..count {
            let k = left.remove(self.rng.below(left.len() as u64) as usize);
            // Two may meet in a type of 8 bits.
            if !values.contains(&t.value(k)) {
                values.push(t.value(k));
                t.cases.push((k, vec![], false));
            }
        }
        if ordered {
            t.cases.sort_by_key(|c| c.0);
        }
        for c in &mut t.cases {
            // Nothing: it shares the body of the next one. And nothing more
            // for a function that costs too much to be called.
            if self.rng.chance(85) && self.total < MAX_COST / 2 {
                let n = 1 + self.rng.below(10) as usize / 8;
                c.1 = self.block(n);
                c.2 = self.rng.chance(breaks);
            }
        }
        if self.rng.chance(80) {
            let n = self.rng.below(3) as usize;
            let at = if self.rng.chance(80) { t.cases.len() } else { self.rng.below(t.cases.len() as u64) as usize };
            t.default = Some((self.block(n), at));
        }
        self.switches -= 1;
        self.depth -= 1;
        Stmt::Table(Box::new(t))
    }
}

impl Writer<'_> {
    pub(super) fn table(&self, t: &Table, out: &mut String, ind: usize) {
        let pad = "  ".repeat(ind);
        let of = self.int(&t.of).text;
        let of = if t.whole {
            format!("({of})")
        } else {
            let u = |v: u64| int_text(U64, v);
            format!("(((unsigned long long)({of}) & {}) * {} + {})", u(t.mask), u(t.step), u(t.first))
        };
        let _ = writeln!(out, "{pad}switch (({}){of}) {{", t.ty.name());
        for k in 0..=t.cases.len() {
            if let Some((body, at)) = &t.default
                && *at.min(&t.cases.len()) == k
            {
                let _ = writeln!(out, "{pad}default: {{");
                self.block(body, out, ind + 1);
                let _ = writeln!(out, "{pad}}}");
            }
            let Some((k, body, ends)) = t.cases.get(k) else { break };
            let _ = writeln!(out, "{pad}case {}: {{", int_text(t.ty, t.value(*k)));
            self.block(body, out, ind + 1);
            if *ends {
                let _ = writeln!(out, "{pad}  break;");
            }
            let _ = writeln!(out, "{pad}}}");
        }
        let _ = writeln!(out, "{pad}}}");
    }
}
