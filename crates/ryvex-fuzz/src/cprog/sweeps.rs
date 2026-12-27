//! Loops that compute arrays element by element ([`Sweep`]), which the
//! optimizer computes on vectors, added to the C programs between their
//! other statements: 0 to 40 turns, up or down, what they write in the
//! array they read a few elements away or in another place of it, and what
//! they accumulate. A turn may pass over two elements of an array. All the
//! elements are mixed after the loop. Some are followed by a loop that
//! searches what it wrote, and leaves on what it reads.

use super::*;

/// The turns of a sweep are fewer than this, and the elements of its arrays,
/// when a turn passes over one element and when it does over two.
const TURNS: u32 = 41;
const ROOM: u32 = 64;
const ROOM_FOR_TWO: u32 = 112;
/// Where a search starts at most in the array it compares with.
const START: u32 = ROOM - TURNS;

/// A loop over the elements of `m`, where it reads and writes, and of `b`,
/// in a block of its own: `x` is what a turn computes from `m[from + i]`,
/// `s` what it accumulates.
#[derive(Clone, Debug, PartialEq)]
pub struct Sweep {
    /// The type of the elements of `m`, and that of those of `b`.
    pub ty: CType,
    pub other: CType,
    pub index: CType,
    pub down: bool,
    /// Whether it reads `b` from its last element.
    pub back: bool,
    /// How many turns, modulo [`TURNS`].
    pub turns: Expr,
    /// Where it reads and writes in `m`; it may only read.
    pub from: u32,
    pub to: Option<u32>,
    /// Whether a turn passes over two elements of what it reads in `m`, of
    /// `b` and of what it writes, both of them.
    pub two: [bool; 3],
    pub fill: (u32, u32),
    /// A number that does not change in the loop.
    pub k: Expr,
    pub acts: Vec<Act>,
    /// What is accumulated: its type, the operation, its first value.
    pub sum: Option<(CType, Total, Expr)>,
    pub find: Option<Find>,
}

/// A search after a sweep: the first element of `m[from + i]` that compares
/// with `k`, or with that of a copy of which one element was changed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Find {
    pub op: BinOp,
    /// Where the copy starts in its array.
    pub copy: Option<u32>,
    /// The element changed.
    pub at: u32,
}

/// One operation on `x`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act {
    With(BinOp, Src),
    /// A shift by a constant, right with the sign or not.
    Shift(BinOp, u32, bool),
    /// `x = a op b ? x : c`, compared in the type of the elements.
    Choose(BinOp, Src, Src, Src),
    /// `x > a ? x - a : 0`, compared as they are read.
    Less(Src),
    /// The difference without its sign.
    Apart(Src),
    /// The mean of the two, more than half.
    Mean(Src),
    /// The low bits, extended as those of an integer of the type.
    Cut(CType),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    X,
    A,
    B,
    /// The second element of two, in `m` or in `b`.
    Second,
    K,
    Index,
    Int(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Total {
    With(BinOp),
    Least,
    Greatest,
}

impl Sweep {
    pub(super) fn exprs(&mut self, f: &mut dyn FnMut(&mut Expr) -> bool) -> bool {
        f(&mut self.turns) || f(&mut self.k) || self.sum.as_mut().is_some_and(|s| f(&mut s.2))
    }

    /// The simpler forms of the statement.
    pub(super) fn simpler(&self) -> Vec<Sweep> {
        let mut forms: Vec<Sweep> = (0..self.acts.len())
            .map(|i| {
                let mut s = self.clone();
                s.acts.remove(i);
                s
            })
            .collect();
        if self.sum.is_some() {
            forms.push(Sweep { sum: None, ..self.clone() });
        }
        if self.to.is_some() {
            forms.push(Sweep { to: None, ..self.clone() });
        }
        if self.find.is_some() {
            forms.push(Sweep { find: None, ..self.clone() });
        }
        if self.down {
            forms.push(Sweep { down: false, ..self.clone() });
        }
        if self.back {
            forms.push(Sweep { back: false, ..self.clone() });
        }
        for i in (0..3).filter(|&i| self.two[i]) {
            let mut s = self.clone();
            s.two[i] = false;
            forms.push(s);
        }
        forms
    }

    /// Its parts, for the size of a program.
    pub(super) fn size(&self) -> usize {
        let ways = self.down as usize + self.back as usize + self.two.iter().filter(|&&t| t).count();
        let ways = ways + self.find.is_some() as usize;
        self.acts.len() + self.sum.is_some() as usize + self.to.is_some() as usize + ways
    }
}

const COMPARE: [BinOp; 6] = [BinOp::Lt, BinOp::Le, BinOp::Gt, BinOp::Ge, BinOp::Eq, BinOp::Ne];

impl Gen {
    fn src(&mut self) -> Src {
        match self.rng.below(13) {
            0..=2 => Src::X,
            3 | 4 => Src::A,
            12 => Src::Second,
            5..=7 => Src::B,
            8 => Src::K,
            9 => Src::Index,
            _ => Src::Int(self.rng.pick(&[0, 1, 2, 3, 5, 10, 77, 100, 127, 128, 255, 256, 1000, 65535])),
        }
    }

    pub(super) fn sweep(&mut self) -> Sweep {
        let ty = if self.rng.chance(25) { self.rng.pick(&[F32, F64]) } else { self.int_type() };
        let other = if self.rng.chance(50) {
            ty
        } else if ty.is_float() && self.rng.chance(50) {
            self.rng.pick(&[F32, F64])
        } else {
            self.int_type()
        };
        let mut acts = vec![];
        for _ in 0..self.rng.below(5) {
            acts.push(match self.rng.below(13) {
                _ if ty.is_float() && self.rng.chance(70) => {
                    let op = self.rng.pick(&[BinOp::Add, BinOp::Sub, BinOp::Mul, BinOp::Div]);
                    Act::With(op, self.src())
                }
                0..=4 if !ty.is_float() => {
                    let ops = [BinOp::Add, BinOp::Sub, BinOp::Mul, BinOp::And, BinOp::Or, BinOp::Xor];
                    Act::With(self.rng.pick(&ops), self.src())
                }
                5 | 6 if !ty.is_float() => {
                    let op = self.rng.pick(&[BinOp::Shl, BinOp::Shr]);
                    Act::Shift(op, self.rng.below(32) as u32, self.rng.chance(50))
                }
                10 if !ty.is_float() => Act::Less(self.src()),
                11 if !ty.is_float() => Act::Apart(self.src()),
                12 if !ty.is_float() => Act::Mean(self.src()),
                7 if !ty.is_float() => Act::Cut(self.rng.pick(&[I8, U8, I16, U16, I32, U32])),
                _ => Act::Choose(self.rng.pick(&COMPARE), self.src(), self.src(), self.src()),
            });
        }
        let two = if self.rng.chance(40) { [50, 40, 60].map(|p| self.rng.chance(p)) } else { [false; 3] };
        let places = if two.contains(&true) { ROOM_FOR_TWO - 2 * TURNS } else { ROOM - TURNS };
        let to = self.rng.chance(75).then(|| self.rng.below(places as u64) as u32);
        let sum = (to.is_none() || self.rng.chance(35)).then(|| {
            let t = if ty.is_float() { ty } else { self.int_type() };
            let op = match self.rng.below(8) {
                _ if ty.is_float() => Total::With(self.rng.pick(&[BinOp::Add, BinOp::Sub])),
                0..=2 => Total::With(BinOp::Add),
                3 => Total::With(BinOp::Sub),
                4 => Total::With(self.rng.pick(&[BinOp::And, BinOp::Or, BinOp::Xor])),
                5 | 6 => Total::Least,
                _ => Total::Greatest,
            };
            (t, op, self.constant(t))
        });
        let find = self.rng.chance(30).then(|| Find {
            op: if self.rng.chance(60) { BinOp::Ne } else { self.rng.pick(&COMPARE) },
            copy: self.rng.chance(70).then(|| self.rng.below(START as u64 + 1) as u32),
            at: self.rng.below(TURNS as u64) as u32,
        });
        Sweep {
            ty,
            other,
            index: self.rng.pick(&[I32, I32, U32, I64, U64]),
            down: self.rng.chance(35),
            back: self.rng.chance(15),
            turns: self.expr(I32, 1),
            from: self.rng.below(places as u64) as u32,
            to,
            two,
            fill: (1 + self.rng.below(5000) as u32, self.rng.below(1 << 16) as u32),
            k: self.expr(ty, 1),
            acts,
            sum,
            find,
        }
    }
}

impl Writer<'_> {
    /// A loop over arrays. It computes integers without a sign, of 32 bits
    /// or 64, where nothing is undefined.
    pub(super) fn sweep(&self, s: &Sweep, out: &mut String, pad: &str) {
        let (t, u) = (s.ty.name(), s.other.name());
        let wide = if s.ty.is_float() { s.ty } else { s.ty.promote().unsigned() };
        let w = wide.name();
        let mut line = |text: String| {
            let _ = writeln!(out, "{pad}{text}");
        };
        // The element of the turn `i`, or one of two.
        let at = |array: usize, i: &str, k: u32| match s.two[array] {
            true => format!("2 * ({i}) + {k}"),
            false => i.to_string(),
        };
        let b = if s.back { "n - 1 - i" } else { "i" };
        let room = if s.two.contains(&true) { ROOM_FOR_TWO } else { ROOM };
        let src = |x: Src| match x {
            Src::X => "x".into(),
            Src::A => format!("({w})a[{}]", at(0, "i", 0)),
            Src::B => format!("({w})b[{}]", at(1, b, 0)),
            Src::Second if !s.two[0] && s.two[1] => format!("({w})b[{}]", at(1, b, 1)),
            Src::Second => format!("({w})a[{}]", at(0, "i", 1)),
            Src::K => format!("({w})k"),
            Src::Index => format!("({w})i"),
            Src::Int(k) => format!("({w}){k}"),
        };
        line("{".into());
        line(format!("  {t} m[{room}]; {u} b[{room}];"));
        let turns = self.convert(self.expr(&s.turns), U32);
        line(format!("  unsigned int n = (unsigned int){turns} % {TURNS}u;"));
        line(format!("  {t} k = {};", self.convert(self.expr(&s.k), s.ty)));
        if let Some((ty, _, first)) = &s.sum {
            line(format!("  {} s = {};", ty.name(), self.convert(self.expr(first), *ty)));
        }
        line(format!(
            "  for (int j = 0; j < {room}; j++) {{ m[j] = ({t})(j * {} + {}); b[j] = ({u})(j * {} - 700); }}",
            s.fill.0,
            s.fill.1,
            s.fill.0 % 97 + 1,
        ));
        line(format!("  {t} *a = m + {}{};", s.from, s.to.map_or(String::new(), |d| format!(", *d = m + {d}"))));
        let i = s.index.name();
        line(if s.down {
            format!("  for ({i} i = ({i})n; i-- > 0;) {{")
        } else {
            format!("  for ({i} i = 0; i < ({i})n; i++) {{")
        });
        line(format!("    {w} x = {};", src(Src::A)));
        for act in &s.acts {
            line(match *act {
                Act::With(op, y) => format!("    x = x {} {};", op.sign(), src(y)),
                Act::Shift(op, k, signed) => {
                    let to = match (signed && op == BinOp::Shr, wide.bits()) {
                        (true, 64) => "(long long)",
                        (true, _) => "(int)",
                        _ => "",
                    };
                    format!("    x = ({w})({to}x {} {k});", op.sign())
                }
                Act::Choose(op, a, b, c) => {
                    format!("    x = ({t})({}) {} ({t})({}) ? x : {};", src(a), op.sign(), src(b), src(c))
                }
                Act::Less(y) => format!("    x = x > {0} ? x - {0} : 0;", src(y)),
                Act::Apart(y) => format!("    x = x > {0} ? x - {0} : {0} - x;", src(y)),
                Act::Mean(y) => format!("    x = (x + {} + 1) >> 1;", src(y)),
                Act::Cut(to) => format!("    x = ({w})({})x;", to.name()),
            });
        }
        if s.to.is_some() {
            line(format!("    d[{}] = ({t})x;", at(2, "i", 0)));
            if s.two[2] {
                line(format!("    d[{}] = ({t})({});", at(2, "i", 1), src(Src::Second)));
            }
        }
        if let Some((ty, op, _)) = &s.sum {
            let y = format!("({})x", ty.name());
            line(match op {
                Total::With(op) if ty.is_float() => format!("    s = s {} {y};", op.sign()),
                Total::With(op) => {
                    let u = ty.promote().unsigned().name();
                    format!("    s = ({})(({u})s {} ({u}){y});", ty.name(), op.sign())
                }
                Total::Least => format!("    if ({y} < s) s = {y};"),
                Total::Greatest => format!("    s = {y} > s ? {y} : s;"),
            });
        }
        line("  }".into());
        let mix = |ty: CType, x: &str| {
            if ty.is_float() { format!("mixf({x});") } else { format!("mix((unsigned long long){x});") }
        };
        if let Some((ty, ..)) = &s.sum {
            line(format!("  {}", mix(*ty, "s")));
        }
        line(format!("  for (int j = 0; j < {room}; j++) {}", mix(s.ty, "m[j]")));
        if let Some(find) = s.find {
            if let Some(start) = find.copy {
                line(format!("  {t} c[{ROOM}];"));
                line(format!("  for (int j = 0; j < {TURNS}; j++) c[{start} + j] = a[j];"));
                line(format!("  c[{start} + {}] = k;", find.at));
            }
            let with = find.copy.map_or("k".into(), |start| format!("c[{start} + f]"));
            line(format!("  {i} f = 0;"));
            line(format!("  for (; f < ({i})n; f++) if (a[f] {} {with}) break;", find.op.sign()));
            line("  mix((unsigned long long)f);".into());
        }
        line("}".into());
    }
}
