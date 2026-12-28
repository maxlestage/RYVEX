//! RYVEX against LLVM on vectors: random functions of LLVM IR that compare
//! vectors and use the vectors of `i1` that gives, built by clang and by
//! RYVEX (`ryvex-llvm`, the optimizer and the backend), must write the same.
//!
//! The C programs of [`crate::cprog`] have few of them, those the vectorizer
//! of LLVM finds. Here each function takes the address of its inputs and
//! that of its results, and computes on vectors of one number of lanes, of
//! 2 to 32, of integers of 8 to 64 bits, `float` and `double`: every
//! `icmp` and `fcmp`, the choices by a vector or by one condition, the
//! extensions of `i1`, the logic of vectors of `i1`, their shuffles, their
//! elements read and written, their reductions, the integers of their bits,
//! the loads and stores under them, the least and the greatest, and loops
//! whose phis are vectors, of `i1` too. On the numbers, the arithmetic, the
//! shifts by one count, the conversions between all the types, `bitcast`s,
//! shuffles, among them those that widen a vector and take it back,
//! reductions, elements, calls that pass them, branches on one lane after
//! the other, atomic operations that cut a block in several, and more
//! vectors at once than there are registers. Nothing it gives is undefined
//! or poison; the inputs have equal lanes, the ends of each type, NaNs,
//! infinities and zeros of both signs.
//!
//! The module calls each function on every set of inputs and writes a hash
//! of what it gives. The references are the objects clang makes of it at
//! -O0 and -O2; the builds of RYVEX are the module imported as it is, at
//! each level, and as clang -O2 rewrites it (`-emit-llvm`).

use crate::llvm::{Machine, TempDir, Tools, clang_command, run_tool, system};
use crate::{Behavior, FUEL, Rng, catching, par_map};
use ryvex_ir::Module;
use ryvex_opt::Level;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The types of the elements, with their bytes.
const TYPES: [(&str, usize); 6] = [("i8", 1), ("i16", 2), ("i32", 4), ("i64", 8), ("float", 4), ("double", 8)];
const LANES: [usize; 5] = [2, 4, 8, 16, 32];
/// The sets of inputs, and the vectors of 32 lanes of each type in one.
const SETS: usize = 8;
const VECTORS: usize = 3;
/// The bytes of a set, and those of the results of a function.
const SET: usize = VECTORS * 32 * (1 + 2 + 4 + 8 + 4 + 8);
const RESULTS: usize = 1536;

const ICONDS: [&str; 10] = ["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"];
const FCONDS: [&str; 16] =
    ["oeq", "ogt", "oge", "olt", "ole", "one", "ord", "ueq", "ugt", "uge", "ult", "ule", "une", "uno", "true", "false"];

/// The offset in a set of vector `k` of the type `t`.
fn offset(t: usize, k: usize) -> usize {
    TYPES[..t].iter().map(|&(_, b)| VECTORS * 32 * b).sum::<usize>() + k * 32 * TYPES[t].1
}

fn is_float(t: usize) -> bool {
    t >= 4
}

/// A function being written.
struct Writer {
    rng: Rng,
    text: String,
    next: usize,
    /// The number of lanes of its vectors.
    n: usize,
    /// The vectors of each type and those of `i1`, by their names.
    vectors: [Vec<String>; 6],
    masks: Vec<String>,
    /// The scalars: `i64`s.
    words: Vec<String>,
    /// The inputs of this turn of the loop.
    input: String,
    /// The name of the block being written.
    block: String,
    declared: std::collections::BTreeSet<String>,
    /// The bytes of the results written.
    written: usize,
    /// Whether the processor rounds and whether it fuses a multiplication
    /// and an addition: else clang calls the C library, which is not there.
    rounds: bool,
    fuses: bool,
    /// The bits of the vectors RYVEX has functions give back.
    passed: usize,
}

impl Writer {
    fn ty(&self, t: usize) -> String {
        format!("<{} x {}>", self.n, TYPES[t].0)
    }

    fn flags(&self) -> String {
        format!("<{} x i1>", self.n)
    }

    /// `%name = what`.
    fn def(&mut self, what: &str) -> String {
        let name = format!("%v{}", self.next);
        self.next += 1;
        writeln!(self.text, "  {name} = {what}").unwrap();
        name
    }

    fn call(&mut self, ret: &str, name: &str, args: &[(String, String)]) -> String {
        let types: Vec<&str> = args.iter().map(|a| a.0.as_str()).collect();
        self.declared.insert(format!("declare {ret} @{name}({})", types.join(", ")));
        let args: Vec<String> = args.iter().map(|(t, v)| format!("{t} {v}")).collect();
        self.def(&format!("call {ret} @{name}({})", args.join(", ")))
    }

    fn constant(&mut self, t: usize) -> String {
        let one = |rng: &mut Rng| match t {
            4 | 5 => rng.pick(&["0.0", "-0.0", "1.0", "-1.0", "2.5", "0x7FF0000000000000"]).to_string(),
            _ => {
                let top = 1i128 << (8 * TYPES[t].1 - 1);
                rng.pick(&[0, 0, 1, -1, 2, 5, 100, top - 1, -top]).to_string()
            }
        };
        if self.rng.chance(70) {
            let x = one(&mut self.rng);
            return format!("splat ({} {x})", TYPES[t].0);
        }
        let each: Vec<String> = (0..self.n).map(|_| format!("{} {}", TYPES[t].0, one(&mut self.rng))).collect();
        format!("<{}>", each.join(", "))
    }

    fn mask_constant(&mut self) -> String {
        match self.rng.below(4) {
            0 => "zeroinitializer".into(),
            1 => "splat (i1 true)".into(),
            _ => {
                let each: Vec<String> = (0..self.n).map(|_| format!("i1 {}", self.rng.below(2))).collect();
                format!("<{}>", each.join(", "))
            }
        }
    }

    /// A vector of the type `t`: one there is, an input, or a constant.
    fn vector(&mut self, t: usize) -> String {
        if !self.vectors[t].is_empty() && self.rng.chance(65) {
            let k = self.rng.below(self.vectors[t].len() as u64) as usize;
            return self.vectors[t][k].clone();
        }
        if self.rng.chance(20) {
            return self.constant(t);
        }
        let at = offset(t, self.rng.below(VECTORS as u64) as usize);
        let p = self.def(&format!("getelementptr i8, ptr {}, i64 {at}", self.input));
        let v = self.def(&format!("load {}, ptr {p}, align 1", self.ty(t)));
        self.vectors[t].push(v.clone());
        v
    }

    fn mask(&mut self) -> String {
        if !self.masks.is_empty() && self.rng.chance(75) {
            let k = self.rng.below(self.masks.len() as u64) as usize;
            return self.masks[k].clone();
        }
        if self.rng.chance(12) {
            return self.mask_constant();
        }
        self.compare()
    }

    fn type_of_lanes(&mut self) -> usize {
        // Those that fill a vector of 16 or 32 bytes more often.
        for _ in 0..4 {
            let t = self.rng.below(6) as usize;
            if matches!(TYPES[t].1 * self.n, 16 | 32) {
                return t;
            }
        }
        self.rng.below(6) as usize
    }

    fn int_type(&mut self) -> usize {
        loop {
            let t = self.type_of_lanes();
            if !is_float(t) {
                return t;
            }
        }
    }

    fn compare(&mut self) -> String {
        let t = self.type_of_lanes();
        let (a, b) = (self.vector(t), self.vector(t));
        let (op, cond) = if is_float(t) { ("fcmp", self.rng.pick(&FCONDS)) } else { ("icmp", self.rng.pick(&ICONDS)) };
        let ty = self.ty(t);
        let m = self.def(&format!("{op} {cond} {ty} {a}, {b}"));
        self.masks.push(m.clone());
        m
    }

    /// A condition alone: an `i1`.
    fn condition(&mut self) -> String {
        let w = self.word();
        let k = self.rng.pick(&[0, 1, -1, 3]);
        let c = self.rng.pick(&ICONDS);
        self.def(&format!("icmp {c} i64 {w}, {k}"))
    }

    fn word(&mut self) -> String {
        if self.words.is_empty() || self.rng.chance(40) {
            self.reduce()
        } else {
            let k = self.rng.below(self.words.len() as u64) as usize;
            self.words[k].clone()
        }
    }

    /// An `i64` of a vector of `i1`.
    fn reduce(&mut self) -> String {
        let (n, flags) = (self.n, self.flags());
        let m = self.mask();
        let w = match self.rng.below(10) {
            0..=2 => {
                let op = self.rng.pick(&["or", "and", "or", "and", "xor", "add"]);
                let r = self.call("i1", &format!("llvm.vector.reduce.{op}.v{n}i1"), &[(flags, m)]);
                self.def(&format!("zext i1 {r} to i64"))
            }
            3..=5 => {
                let bits = self.def(&format!("bitcast {flags} {m} to i{n}"));
                let c = self.rng.pick(&ICONDS);
                let k = self.rng.pick(&[0, -1, 0, -1, 1]);
                let (c, k) = if self.rng.chance(70) { (self.rng.pick(&["eq", "ne"]), k) } else { (c, k) };
                let r = self.def(&format!("icmp {c} i{n} {bits}, {k}"));
                self.def(&format!("zext i1 {r} to i64"))
            }
            6 | 7 => {
                let bits = self.def(&format!("bitcast {flags} {m} to i{n}"));
                self.def(&format!("zext i{n} {bits} to i64"))
            }
            8 => {
                let (t, i) = (self.int_type(), self.rng.below(n as u64));
                let (ty, one) = (self.ty(t), TYPES[t].0);
                let op = self.rng.pick(&["zext", "sext"]);
                let x = self.def(&format!("{op} {flags} {m} to {ty}"));
                let x = if self.rng.chance(50) {
                    self.def(&format!("extractelement {ty} {x}, i32 {i}"))
                } else {
                    self.call(one, &format!("llvm.vector.reduce.add.v{n}{one}"), &[(ty, x)])
                };
                if one == "i64" { x } else { self.def(&format!("sext {one} {x} to i64")) }
            }
            _ => {
                let i = self.rng.below(n as u64);
                let r = self.def(&format!("extractelement {flags} {m}, i32 {i}"));
                self.def(&format!("zext i1 {r} to i64"))
            }
        };
        self.words.push(w.clone());
        w
    }

    /// One more vector of `i1`.
    fn more_masks(&mut self) {
        let (n, flags) = (self.n, self.flags());
        let m = match self.rng.below(20) {
            0..=5 => {
                self.compare();
                return;
            }
            6..=8 => {
                let (a, b) = (self.mask(), self.mask());
                let op = self.rng.pick(&["and", "or", "xor"]);
                self.def(&format!("{op} {flags} {a}, {b}"))
            }
            9 | 10 => {
                let a = self.mask();
                self.def(&format!("xor {flags} {a}, splat (i1 true)"))
            }
            // The logic as LLVM writes it for operands that may be poison.
            11..=13 => {
                let (c, x) = (self.mask(), self.mask());
                let (a, b) = match self.rng.below(5) {
                    0 => (x, "zeroinitializer".to_string()),
                    1 => ("splat (i1 true)".to_string(), x),
                    2 => ("zeroinitializer".to_string(), x),
                    3 => (x, "splat (i1 true)".to_string()),
                    _ => (x, self.mask()),
                };
                self.def(&format!("select {flags} {c}, {flags} {a}, {flags} {b}"))
            }
            14 => {
                let (c, a, b) = (self.condition(), self.mask(), self.mask());
                self.def(&format!("select i1 {c}, {flags} {a}, {flags} {b}"))
            }
            15 => {
                let a = self.mask();
                self.def(&format!("freeze {flags} {a}"))
            }
            16 => {
                let t = self.int_type();
                let (x, ty) = (self.vector(t), self.ty(t));
                self.def(&format!("trunc {ty} {x} to {flags}"))
            }
            17 => {
                let w = self.word();
                let x = if n == 64 { w } else { self.def(&format!("trunc i64 {w} to i{n}")) };
                self.def(&format!("bitcast i{n} {x} to {flags}"))
            }
            18 => {
                let (a, b) = (self.mask(), self.mask());
                let kind = self.rng.below(3);
                let pick = |rng: &mut Rng, i: usize| match kind {
                    0 => n - 1 - i,
                    1 => (i + n / 2) % (2 * n),
                    _ => rng.below(2 * n as u64) as usize,
                };
                let picks: Vec<String> = (0..n).map(|i| format!("i32 {}", pick(&mut self.rng, i))).collect();
                self.def(&format!("shufflevector {flags} {a}, {flags} {b}, <{n} x i32> <{}>", picks.join(", ")))
            }
            _ => {
                let (a, i) = (self.mask(), self.rng.below(n as u64));
                let c = self.condition();
                self.def(&format!("insertelement {flags} {a}, i1 {c}, i32 {i}"))
            }
        };
        self.masks.push(m);
    }

    /// One more vector of numbers.
    fn more_vectors(&mut self) {
        let t = self.type_of_lanes();
        let (n, ty, flags) = (self.n, self.ty(t), self.flags());
        let (float, one) = (is_float(t), TYPES[t].0);
        let v = match self.rng.below(20) {
            0..=6 => {
                let (m, a, b) = (self.mask(), self.vector(t), self.vector(t));
                self.def(&format!("select {flags} {m}, {ty} {a}, {ty} {b}"))
            }
            7 => {
                let (c, a, b) = (self.condition(), self.vector(t), self.vector(t));
                self.def(&format!("select i1 {c}, {ty} {a}, {ty} {b}"))
            }
            8..=11 => {
                let ops: &[&str] = if float { &["uitofp", "sitofp"] } else { &["sext", "zext"] };
                let (m, op) = (self.mask(), self.rng.pick(ops));
                self.def(&format!("{op} {flags} {m} to {ty}"))
            }
            // What is counted.
            12 | 13 if !float => {
                let (m, a) = (self.mask(), self.vector(t));
                let ext = self.rng.pick(&["zext", "zext", "sext"]);
                let x = self.def(&format!("{ext} {flags} {m} to {ty}"));
                match self.rng.below(3) {
                    0 => self.def(&format!("add {ty} {a}, {x}")),
                    1 => self.def(&format!("add {ty} {x}, {a}")),
                    _ => self.def(&format!("sub {ty} {a}, {x}")),
                }
            }
            14 | 15 if !float => {
                let (a, b) = (self.vector(t), self.vector(t));
                let op = self.rng.pick(&["add", "sub", "and", "or", "xor"]);
                self.def(&format!("{op} {ty} {a}, {b}"))
            }
            16 | 17 if !float => {
                let ops = ["smin", "smax", "umin", "umax", "uadd.sat", "usub.sat", "sadd.sat", "ssub.sat"];
                let (a, b, op) = (self.vector(t), self.vector(t), self.rng.pick(&ops));
                self.call(&ty, &format!("llvm.{op}.v{n}{one}"), &[(ty.clone(), a), (ty.clone(), b)])
            }
            18 if !float => {
                let a = self.vector(t);
                self.call(&ty, &format!("llvm.abs.v{n}{one}"), &[(ty.clone(), a), ("i1".into(), "false".into())])
            }
            18 => {
                let a = self.vector(t);
                let name = if one == "float" { "f32" } else { "f64" };
                self.call(&ty, &format!("llvm.fabs.v{n}{name}"), &[(ty.clone(), a)])
            }
            _ => {
                let (m, a) = (self.mask(), self.vector(t));
                let k = self.rng.below(VECTORS as u64) as usize;
                let p = self.def(&format!("getelementptr i8, ptr {}, i64 {}", self.input, offset(t, k)));
                let args = [("ptr".into(), p), ("i32".into(), "1".into()), (flags, m), (ty.clone(), a)];
                let name = if float { format!("f{}", 8 * TYPES[t].1) } else { one.to_string() };
                self.call(&ty, &format!("llvm.masked.load.v{n}{name}.p0"), &args)
            }
        };
        self.vectors[t].push(v);
    }

    /// A vector of floats without NaNs: the bits of one that an operation
    /// makes are not said.
    fn numbers(&mut self, t: usize, v: &str) -> String {
        let (ty, flags) = (self.ty(t), self.flags());
        let nan = self.def(&format!("fcmp uno {ty} {v}, {v}"));
        self.def(&format!("select {flags} {nan}, {ty} splat ({} 1.0), {ty} {v}", TYPES[t].0))
    }

    /// One more vector of numbers, computed from others.
    fn arithmetic(&mut self) {
        let t = self.type_of_lanes();
        let (n, ty, one, bits) = (self.n, self.ty(t), TYPES[t].0, 8 * TYPES[t].1);
        let v = match self.rng.below(8) {
            0..=3 if is_float(t) => {
                let (a, b) = (self.vector(t), self.vector(t));
                let op = self.rng.pick(&["fadd", "fsub", "fmul", "fdiv", "fneg", "fma", "round"]);
                let name = format!("v{n}f{bits}");
                let r = match op {
                    "fma" | "round" if op == "fma" && !self.fuses || !self.rounds => {
                        self.def(&format!("fadd {ty} {a}, {b}"))
                    }
                    "fma" => {
                        let args = [&a, &b, &a].map(|x| (ty.clone(), x.clone()));
                        self.call(&ty, &format!("llvm.fma.{name}"), &args)
                    }
                    "round" => {
                        let op = self.rng.pick(&["floor", "ceil", "trunc", "rint", "nearbyint"]);
                        self.call(&ty, &format!("llvm.{op}.{name}"), &[(ty.clone(), a)])
                    }
                    "fneg" => self.def(&format!("fneg {ty} {a}")),
                    _ => self.def(&format!("{op} {ty} {a}, {b}")),
                };
                self.numbers(t, &r)
            }
            0 | 1 => {
                let (a, b) = (self.vector(t), self.vector(t));
                let op = self.rng.pick(&["add", "sub", "mul", "and", "or", "xor"]);
                self.def(&format!("{op} {ty} {a}, {b}"))
            }
            2 | 3 => {
                let (a, k) = (self.vector(t), self.rng.below(bits as u64));
                let op = self.rng.pick(&["shl", "lshr", "ashr"]);
                self.def(&format!("{op} {ty} {a}, splat ({one} {k})"))
            }
            4 | 5 => {
                let (a, b) = (self.vector(t), self.vector(t));
                self.shuffle(&ty, &a, &b)
            }
            6 => {
                // Read and written, at an index known or not.
                let (a, b) = (self.vector(t), self.vector(t));
                let index = |w: &mut Self| {
                    if w.rng.chance(75) {
                        return format!("i32 {}", w.rng.below(n as u64));
                    }
                    let i = w.word();
                    format!("i64 {}", w.def(&format!("and i64 {i}, {}", n - 1)))
                };
                let (from, to) = (index(self), index(self));
                let x = self.def(&format!("extractelement {ty} {a}, {from}"));
                self.def(&format!("insertelement {ty} {b}, {one} {x}, {to}"))
            }
            _ if n * bits > self.passed => return,
            _ => {
                // Through a function.
                let (a, b) = (self.vector(t), self.vector(t));
                let name = format!("second.v{n}{one}");
                self.declared.insert(format!(
                    "define internal {ty} @{name}({ty} %x, {ty} %y) noinline #0 {{\n  ret {ty} %y\n}}"
                ));
                self.def(&format!("call {ty} @{name}({ty} {a}, {ty} {b})"))
            }
        };
        self.vectors[t].push(v);
    }

    /// The lanes of two vectors, in one of as many or by one of twice or
    /// half as many.
    fn shuffle(&mut self, ty: &str, a: &str, b: &str) -> String {
        let n = self.n;
        let list = |picks: Vec<Option<usize>>| {
            let each = picks.iter().map(|p| p.map_or("i32 poison".into(), |p| format!("i32 {p}")));
            format!("<{} x i32> <{}>", picks.len(), each.collect::<Vec<_>>().join(", "))
        };
        let kind = self.rng.below(9);
        let k = self.rng.below(n as u64) as usize;
        let picks = match kind {
            0 => list((0..n).map(|i| Some(n - 1 - i)).collect()),
            1 => list((0..n).map(|i| Some(i + k)).collect()),
            2 => list(vec![Some(k); n]),
            3 => list((0..n).map(|i| Some(2 * i)).collect()),
            4 => list((0..n).map(|i| Some(i / 2 + if i % 2 == 0 { 0 } else { n })).collect()),
            5 => list((0..n).map(|_| Some(self.rng.below(2 * n as u64) as usize)).collect()),
            6 => {
                // Twice as many, the others undefined, then back.
                let wide = list((0..2 * n).map(|i| (i < n).then_some(i)).collect());
                let x = self.def(&format!("shufflevector {ty} {a}, {ty} poison, {wide}"));
                let y = self.def(&format!("shufflevector {ty} {b}, {ty} poison, {wide}"));
                let ty = ty.replacen(&format!("<{n} "), &format!("<{} ", 2 * n), 1);
                let back = list((0..n).map(|i| Some(if i < k { i } else { 2 * n + i })).collect());
                return self.def(&format!("shufflevector {ty} {x}, {ty} {y}, {back}"));
            }
            7 => {
                // Both in one, then lanes of it.
                let x =
                    self.def(&format!("shufflevector {ty} {a}, {ty} {b}, {}", list((0..2 * n).map(Some).collect())));
                let ty = ty.replacen(&format!("<{n} "), &format!("<{} ", 2 * n), 1);
                let from = self.rng.pick(&[0, n / 2, n]);
                let back = list((0..n).map(|i| Some(i + from)).collect());
                return self.def(&format!("shufflevector {ty} {x}, {ty} poison, {back}"));
            }
            _ if n > 2 => {
                // The two halves the other way round.
                let half = |from: usize| list((0..n / 2).map(|i| Some(i + from)).collect());
                let (lo, hi) = (half(0), half(n / 2));
                let x = self.def(&format!("shufflevector {ty} {a}, {ty} poison, {hi}"));
                let y = self.def(&format!("shufflevector {ty} {b}, {ty} poison, {lo}"));
                let ty = ty.replacen(&format!("<{n} "), &format!("<{} ", n / 2), 1);
                let both = list((0..n).map(Some).collect());
                return self.def(&format!("shufflevector {ty} {x}, {ty} {y}, {both}"));
            }
            _ => list(vec![Some(1), Some(2)]),
        };
        self.def(&format!("shufflevector {ty} {a}, {ty} {b}, {picks}"))
    }

    /// One more vector of numbers, from one of another type.
    fn converted(&mut self) {
        let (from, to) = (self.type_of_lanes(), self.type_of_lanes());
        let (n, x) = (self.n, self.vector(from));
        let (fty, tty) = (self.ty(from), self.ty(to));
        let (fb, tb) = (TYPES[from].1, TYPES[to].1);
        let v = match (is_float(from), is_float(to)) {
            // The bits as other lanes, computed on, and back.
            _ if from == to || self.rng.chance(25) => {
                let e = self.rng.below(4) as usize;
                let bytes = n * fb;
                if bytes <= TYPES[e].1 {
                    return;
                }
                let other = format!("<{} x {}>", bytes / TYPES[e].1, TYPES[e].0);
                let k = self.rng.pick(&[1, 3, 85]);
                let y = self.def(&format!("bitcast {fty} {x} to {other}"));
                let op = self.rng.pick(&["add", "xor", "sub"]);
                let y = self.def(&format!("{op} {other} {y}, splat ({} {k})", TYPES[e].0));
                let y = self.def(&format!("bitcast {other} {y} to {fty}"));
                self.vectors[from].push(y);
                return;
            }
            (false, false) if fb == tb => return,
            (false, false) if fb < tb => {
                let op = self.rng.pick(&["zext", "sext"]);
                self.def(&format!("{op} {fty} {x} to {tty}"))
            }
            (false, false) => match self.rng.below(4) {
                0 => {
                    let k = self.rng.pick(&[1u64, 127, 255]);
                    let x = self.def(&format!("and {fty} {x}, splat ({} {})", TYPES[from].0, k as i64));
                    self.def(&format!("trunc nuw {fty} {x} to {tty}"))
                }
                1 => {
                    let k = 8 * (fb - tb);
                    let x = self.def(&format!("ashr {fty} {x}, splat ({} {k})", TYPES[from].0));
                    self.def(&format!("trunc nsw {fty} {x} to {tty}"))
                }
                _ => self.def(&format!("trunc {fty} {x} to {tty}")),
            },
            (false, true) => {
                let op = self.rng.pick(&["uitofp", "sitofp"]);
                self.def(&format!("{op} {fty} {x} to {tty}"))
            }
            (true, false) => {
                // Those the type holds alone.
                let (op, least) = self.rng.pick(&[("fptosi", "-100.0"), ("fptoui", "0.0")]);
                let (flags, one) = (self.flags(), TYPES[from].0);
                let a = self.def(&format!("fcmp oge {fty} {x}, splat ({one} {least})"));
                let b = self.def(&format!("fcmp ole {fty} {x}, splat ({one} 100.0)"));
                let c = self.def(&format!("and {flags} {a}, {b}"));
                let x = self.def(&format!("select {flags} {c}, {fty} {x}, {fty} splat ({one} 7.5)"));
                self.def(&format!("{op} {fty} {x} to {tty}"))
            }
            (true, true) => {
                let x = self.numbers(from, &x);
                let op = if fb < tb { "fpext" } else { "fptrunc" };
                self.def(&format!("{op} {fty} {x} to {tty}"))
            }
        };
        self.vectors[to].push(v);
    }

    /// An `i64` of a vector of numbers: a reduction, or its bits when they
    /// fill an integer.
    fn gather(&mut self) {
        let t = self.int_type();
        let (n, ty, one, x) = (self.n, self.ty(t), TYPES[t].0, self.vector(t));
        let bits = 8 * n * TYPES[t].1;
        let (r, bits) = if bits <= 128 && self.rng.chance(35) {
            let r = self.def(&format!("bitcast {ty} {x} to i{bits}"));
            if self.rng.chance(40) {
                // And back.
                let r = self.def(&format!("add i{bits} {r}, 3"));
                let v = self.def(&format!("bitcast i{bits} {r} to {ty}"));
                self.vectors[t].push(v);
            }
            (r, bits)
        } else {
            let op = self.rng.pick(&["add", "add", "add", "and", "or", "xor", "smin", "smax", "umin", "umax", "mul"]);
            (self.call(one, &format!("llvm.vector.reduce.{op}.v{n}{one}"), &[(ty, x)]), 8 * TYPES[t].1)
        };
        let r = match bits {
            64 => r,
            128 => {
                let high = self.def(&format!("lshr i128 {r}, 61"));
                let r = self.def(&format!("xor i128 {r}, {high}"));
                self.def(&format!("trunc i128 {r} to i64"))
            }
            _ => self.def(&format!("zext i{bits} {r} to i64")),
        };
        self.words.push(r);
    }

    /// More vectors at once than there are registers, and numbers computed
    /// one by one from their elements, the first ones more often: those of
    /// a vector in memory are read there, each at its address.
    fn crowd(&mut self) {
        let t = self.type_of_lanes();
        let (ty, one, bits) = (self.ty(t), TYPES[t].0, 8 * TYPES[t].1);
        let float = is_float(t);
        let some = 17 + self.rng.below(8);
        let vectors: Vec<String> = (0..some)
            .map(|_| {
                let (a, k) = (self.vector(t), self.constant(t));
                let op = if float { "fadd" } else { "add" };
                self.def(&format!("{op} {ty} {a}, {k}"))
            })
            .collect();
        for _ in 0..1 + self.rng.below(2) {
            let mut sum = String::new();
            for v in &vectors {
                let lane = if self.rng.chance(60) { 0 } else { self.rng.below(self.n as u64) };
                let x = self.def(&format!("extractelement {ty} {v}, i64 {lane}"));
                sum = match float {
                    _ if sum.is_empty() => x,
                    true => {
                        let op = self.rng.pick(&["fadd", "fsub", "fmul", "fdiv"]);
                        self.def(&format!("{op} {one} {sum}, {x}"))
                    }
                    false => {
                        let op = self.rng.pick(&["add", "sub", "mul", "and", "or", "xor"]);
                        self.def(&format!("{op} {one} {sum}, {x}"))
                    }
                };
            }
            if float {
                let nan = self.def(&format!("fcmp uno {one} {sum}, {sum}"));
                let x = self.def(&format!("select i1 {nan}, {one} 1.0, {one} {sum}"));
                sum = self.def(&format!("bitcast {one} {x} to i{bits}"));
            }
            let word = if bits < 64 { self.def(&format!("zext i{bits} {sum} to i64")) } else { sum };
            self.words.push(word);
        }
        // All of them are read again after that.
        let op = if float { "fsub" } else { "xor" };
        let all = vectors.into_iter().reduce(|a, b| self.def(&format!("{op} {ty} {a}, {b}"))).unwrap_or_default();
        let all = if float { self.numbers(t, &all) } else { all };
        self.vectors[t].push(all);
    }

    /// Some lanes tested one by one, each with a block of its own that reads
    /// the same lane of a vector, as LLVM does for a loop that stores some
    /// of them.
    fn tested(&mut self) {
        let t = self.type_of_lanes();
        let (ty, flags) = (self.ty(t), self.flags());
        let (v, m) = (self.vector(t), self.mask());
        let start = self.rng.below(self.n as u64) as usize;
        let lanes: Vec<usize> = (0..self.n.min(6)).map(|k| (start + k) % self.n).collect();
        let bits = 8 * TYPES[t].1;
        let element = |w: &mut Self, k: usize| {
            let e = w.def(&format!("extractelement {ty} {v}, i64 {k}"));
            let e = if is_float(t) { w.def(&format!("bitcast {} {e} to i{bits}", TYPES[t].0)) } else { e };
            let e = if bits < 64 { w.def(&format!("zext i{bits} {e} to i64")) } else { e };
            w.def(&format!("mul i64 {e}, {}", 2 * k + 3))
        };
        let early = self.rng.chance(50);
        let before: Vec<String> =
            if early { lanes.iter().map(|&k| element(self, k)).collect() } else { Default::default() };
        // The element of another mask on each of the paths, in a block that
        // no other path crosses.
        let other = match self.rng.below(4) {
            0 => Some([self.mask(), self.mask()]),
            1 => Some(self.compared_later()),
            _ => None,
        };
        let mut sum = "0".to_string();
        for (i, &k) in lanes.iter().enumerate() {
            let e = self.def(&format!("extractelement {flags} {m}, i64 {k}"));
            let id = self.next;
            let not = if other.is_some() { "free" } else { "next" };
            writeln!(self.text, "  br i1 {e}, label %held{id}, label %{not}{id}\nheld{id}:").unwrap();
            let x = if early { before[i].clone() } else { element(self, k) };
            let mut more = self.def(&format!("xor i64 {sum}, {x}"));
            let mut from = std::mem::replace(&mut self.block, format!("next{id}"));
            let mut less = sum;
            if let Some([m, free]) = &other {
                let add = |w: &mut Self, m: &str, x: &str| {
                    let e = w.def(&format!("extractelement {flags} {m}, i64 {k}"));
                    let e = w.def(&format!("zext i1 {e} to i64"));
                    w.def(&format!("add i64 {x}, {e}"))
                };
                more = add(self, m, &more);
                writeln!(self.text, "  br label %next{id}\nfree{id}:").unwrap();
                less = add(self, free, &less);
                from = format!("free{id}");
            }
            writeln!(self.text, "  br label %next{id}\nnext{id}:").unwrap();
            sum = self.def(&format!("phi i64 [ {less}, %{from} ], [ {more}, %held{id} ]"));
        }
        self.words.push(sum);
    }

    /// Two comparisons of a vector computed at the end of a block that is
    /// cut in several, in the block after it.
    fn compared_later(&mut self) -> [String; 2] {
        let t = self.int_type();
        let (ty, v) = (self.ty(t), self.vector(t));
        self.atomic();
        let k = self.constant(t);
        let v = self.def(&format!("add {ty} {v}, {k}"));
        self.vectors[t].push(v.clone());
        let id = self.next;
        self.next += 1;
        writeln!(self.text, "  br label %later{id}\nlater{id}:").unwrap();
        self.block = format!("later{id}");
        [0; 2].map(|_| {
            let (cond, k) = (self.rng.pick(&ICONDS), self.constant(t));
            self.def(&format!("icmp {cond} {ty} {v}, {k}"))
        })
    }

    /// An atomic operation that RYVEX makes of a loop: what follows is in
    /// another block.
    fn atomic(&mut self) {
        let at = self.written.next_multiple_of(4);
        if at + 4 > RESULTS {
            return;
        }
        let p = self.def(&format!("getelementptr i8, ptr %out, i64 {at}"));
        writeln!(self.text, "  store i32 {}, ptr {p}, align 4", self.rng.below(4)).unwrap();
        let old = self.def(&format!("atomicrmw uinc_wrap ptr {p}, i32 2 seq_cst"));
        let old = self.def(&format!("zext i32 {old} to i64"));
        self.words.push(old);
        self.written = at + 4;
    }

    fn step(&mut self) {
        match self.rng.below(20) {
            19 => self.crowd(),
            16 | 17 => self.tested(),
            18 => self.atomic(),
            0..=3 => self.more_masks(),
            4..=8 => self.more_vectors(),
            9..=11 => self.arithmetic(),
            12 | 13 => self.converted(),
            14 => self.gather(),
            _ => {
                self.reduce();
            }
        }
    }

    /// Writes a value among the results.
    fn store(&mut self, ty: &str, v: &str, bytes: usize) {
        if self.written + bytes > RESULTS {
            return;
        }
        let p = self.def(&format!("getelementptr i8, ptr %out, i64 {}", self.written));
        writeln!(self.text, "  store {ty} {v}, ptr {p}, align 1").unwrap();
        // Bytes that must stay as they are after some.
        self.written += bytes + self.rng.pick(&[0, 0, 1, 4]);
    }

    /// Writes what was computed last.
    fn results(&mut self) {
        for t in 0..6 {
            for v in self.vectors[t].clone().iter().rev().take(2) {
                let ty = self.ty(t);
                self.store(&ty, v, self.n * TYPES[t].1);
            }
        }
        let flags = self.flags();
        for m in self.masks.clone().iter().rev().take(2) {
            let bits = self.def(&format!("bitcast {flags} {m} to i{}", self.n));
            let w = self.def(&format!("zext i{} {bits} to i64", self.n));
            self.store("i64", &w, 8);
        }
        for w in self.words.clone().iter().rev().take(3) {
            self.store("i64", w, 8);
        }
        // A store under a mask.
        if self.rng.chance(30) && self.written + 256 <= RESULTS {
            let t = self.type_of_lanes();
            let (ty, m, v) = (self.ty(t), self.mask(), self.vector(t));
            let p = self.def(&format!("getelementptr i8, ptr %out, i64 {}", self.written));
            let name = if is_float(t) { format!("f{}", 8 * TYPES[t].1) } else { TYPES[t].0.to_string() };
            let name = format!("llvm.masked.store.v{}{name}.p0", self.n);
            self.declared.insert(format!("declare void @{name}({ty}, ptr, i32, {flags})"));
            writeln!(self.text, "  call void @{name}({ty} {v}, ptr {p}, i32 1, {flags} {m})").unwrap();
            self.written += self.n * TYPES[t].1;
        }
    }
}

/// The function of a seed, `@f(ptr %in, ptr %out)`, and the intrinsics it
/// calls.
fn function(
    seed: u64,
    name: &str,
    (rounds, fuses, passed): (bool, bool, usize),
) -> (String, std::collections::BTreeSet<String>) {
    let mut rng = Rng::new(seed);
    let n = rng.pick(&LANES);
    let steps = 3 + rng.below(12);
    let turns = rng.chance(35);
    let mut w = Writer {
        rng,
        text: format!("define void @{name}(ptr %in, ptr %out) noinline #0 {{\nentry:\n"),
        next: 0,
        n,
        vectors: Default::default(),
        masks: vec![],
        words: vec![],
        input: "%in".into(),
        block: "entry".into(),
        declared: Default::default(),
        written: 0,
        rounds,
        fuses,
        passed,
    };
    if !turns {
        (0..steps).for_each(|_| w.step());
        w.results();
        w.text += "  ret void\n}\n";
        return (w.text, w.declared);
    }
    // A loop over a few sets of inputs, whose phis hold a vector of `i1`,
    // one of numbers and an integer.
    let (t, flags) = (w.type_of_lanes(), w.flags());
    if w.rng.chance(50) {
        w.step();
    }
    let first = if w.rng.chance(60) { "zeroinitializer".to_string() } else { w.mask() };
    let (start, ty) = (w.vector(t), w.ty(t));
    let head = std::mem::take(&mut w.text);
    let entry = std::mem::replace(&mut w.block, "loop".into());
    let from = w.words.clone();
    w.masks.push("%pm".into());
    w.vectors[t].push("%pv".into());
    w.words.push("%pw".into());
    w.input = "%at".into();
    (0..steps).for_each(|_| w.step());
    let (m, v, x) = (w.mask(), w.vector(t), w.word());
    let m = if w.rng.chance(60) { w.def(&format!("or {flags} %pm, {m}")) } else { m };
    let body = std::mem::take(&mut w.text);
    let last = std::mem::take(&mut w.block);
    // What is computed in the loop is read after it: its block is before
    // the last one.
    w.results();
    let tail = std::mem::take(&mut w.text);
    let word = from.first().map_or("0", String::as_str);
    let text = format!(
        "{head}  br label %loop\nloop:\n  \
         %i = phi i64 [ 0, %{entry} ], [ %more, %{last} ]\n  \
         %pm = phi {flags} [ {first}, %{entry} ], [ {m}, %{last} ]\n  \
         %pv = phi {ty} [ {start}, %{entry} ], [ {v}, %{last} ]\n  \
         %pw = phi i64 [ {word}, %{entry} ], [ {x}, %{last} ]\n  \
         %off = mul i64 %i, {SET}\n  %at = getelementptr i8, ptr %in, i64 %off\n{body}  \
         %more = add i64 %i, 1\n  %on = icmp ult i64 %more, 3\n  br i1 %on, label %loop, label %end\nend:\n{tail}  \
         ret void\n}}\n"
    );
    (text, w.declared)
}

/// The bytes of the inputs, the same for every module.
fn inputs() -> Vec<u8> {
    let mut rng = Rng::new(0x1a9e5);
    let mut out = vec![0u8; (SETS + 2) * SET];
    let doubles = [0.0, -0.0, 1.0, -1.0, 2.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e30, -3.5];
    for set in 0..SETS + 2 {
        for (t, &(_, bytes)) in TYPES.iter().enumerate() {
            for i in 0..32 * VECTORS {
                let at = set * SET + offset(t, 0) + i * bytes;
                let bits = match t {
                    4 => u64::from((rng.pick(&doubles) as f32).to_bits()),
                    5 => rng.pick(&doubles).to_bits(),
                    _ => {
                        let top = 1u64 << (8 * bytes - 1);
                        let near = rng.pick(&[0, 1, u64::MAX, 2, top, top - 1, top + 1, 5]);
                        // Halves of an `i64` that differ alone.
                        let mixed = rng.pick(&[1u64 << 31, 1 << 32, (1 << 32) - 1, u64::MAX << 31]);
                        match rng.below(10) {
                            0..=5 => near,
                            6 | 7 => mixed,
                            _ => rng.bits(),
                        }
                    }
                };
                out[at..at + bytes].copy_from_slice(&bits.to_le_bytes()[..bytes]);
            }
            // Some lanes the same as those of the first vector.
            for i in 32..32 * VECTORS {
                if rng.chance(30) {
                    let base = set * SET + offset(t, 0);
                    let from = base + i % 32 * bytes;
                    out.copy_within(from..from + bytes, base + i * bytes);
                }
            }
        }
    }
    out
}

/// Whether the functions may round and fuse, and the bits of the vectors
/// they pass: see [`Writer::rounds`].
fn able(triple: &str, attributes: &str) -> (bool, bool, usize) {
    let (arm, last) = (triple.starts_with("aarch64"), attributes.contains("x86-64-v3"));
    (arm || last || attributes.contains("x86-64-v2"), arm || last, if arm { 128 } else { 256 })
}

/// The module of the functions of some seeds, for a machine, with the
/// attributes given to the functions (`"target-cpu"="x86-64-v3"`); `main`
/// has them too or not.
pub fn module(seeds: &[u64], triple: &str, attributes: &str) -> String {
    let mut text = format!("target triple = \"{triple}\"\n");
    let bytes: String = inputs().iter().map(|b| format!("\\{b:02X}")).collect();
    writeln!(text, "@in = internal constant [{} x i8] c\"{bytes}\", align 16", (SETS + 2) * SET).unwrap();
    writeln!(text, "@out = internal global [{RESULTS} x i8] zeroinitializer, align 16").unwrap();
    let size = 8 * SETS * seeds.len();
    writeln!(text, "@hashes = internal global [{size} x i8] zeroinitializer, align 16").unwrap();
    writeln!(text, "@fs = internal constant [{} x ptr] [", seeds.len()).unwrap();
    let names: Vec<String> = seeds.iter().map(|s| format!("ptr @f{s}")).collect();
    writeln!(text, "{}]", names.join(", ")).unwrap();
    let mut declared = std::collections::BTreeSet::new();
    for &s in seeds {
        let (f, d) = function(s, &format!("f{s}"), able(triple, attributes));
        text += &f;
        declared.extend(d);
    }
    for d in declared {
        text += &d;
        text.push('\n');
    }
    let own = if seeds.first().is_some_and(|s| s % 2 == 0) { "#0" } else { "" };
    let (count, words) = (seeds.len(), RESULTS / 8);
    write!(
        text,
        "declare i64 @write(i32, ptr, i64)
define i32 @main() {own} {{
entry:
  br label %next
next:
  %k = phi i64 [ 0, %entry ], [ %k1, %hashed ]
  %f = udiv i64 %k, {SETS}
  %set = urem i64 %k, {SETS}
  %fp = getelementptr ptr, ptr @fs, i64 %f
  %fn = load ptr, ptr %fp, align 8
  %off = mul i64 %set, {SET}
  %in = getelementptr i8, ptr @in, i64 %off
  br label %clear
clear:
  %c = phi i64 [ 0, %next ], [ %c1, %clear ]
  %cp = getelementptr i64, ptr @out, i64 %c
  store i64 -6510615555426900571, ptr %cp, align 8
  %c1 = add i64 %c, 1
  %cc = icmp ult i64 %c1, {words}
  br i1 %cc, label %clear, label %run
run:
  call void %fn(ptr %in, ptr @out)
  br label %hash
hash:
  %h = phi i64 [ 0, %run ], [ %h1, %hash ]
  %a = phi i64 [ 1469598103934665603, %run ], [ %a2, %hash ]
  %hp = getelementptr i64, ptr @out, i64 %h
  %x = load volatile i64, ptr %hp, align 8
  %ax = xor i64 %a, %x
  %a1 = mul i64 %ax, 1099511628211
  %as = lshr i64 %a1, 29
  %a2 = xor i64 %a1, %as
  %h1 = add i64 %h, 1
  %hc = icmp ult i64 %h1, {words}
  br i1 %hc, label %hash, label %hashed
hashed:
  %rp = getelementptr i64, ptr @hashes, i64 %k
  store i64 %a2, ptr %rp, align 8
  %k1 = add i64 %k, 1
  %kc = icmp ult i64 %k1, {}
  br i1 %kc, label %next, label %done
done:
  %w = call i64 @write(i32 1, ptr @hashes, i64 {size})
  ret i32 0
}}
attributes #0 = {{ {attributes} }}
",
        count * SETS
    )
    .unwrap();
    text
}

/// How a module is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Clang(Level),
    /// The module imported as it is, or (`true`) as clang -O2 rewrites it.
    Ryvex(Level, bool),
    /// The interpreter of RYVEX, on the module imported.
    Interpreted,
}

impl Way {
    fn name(self) -> String {
        match self {
            Way::Clang(l) => format!("clang {l:?}"),
            Way::Ryvex(l, false) => format!("ryvex {l:?}"),
            Way::Ryvex(l, true) => format!("clang O2 -emit-llvm, ryvex {l:?}"),
            Way::Interpreted => "the interpreter".into(),
        }
    }
}

fn clang(tools: &Tools, m: &Machine, level: Level, text: &str, args: &[&str], dir: &Path) -> Result<Vec<u8>, String> {
    let (src, out) = (dir.join("in.ll"), dir.join(format!("out-{level:?}")));
    std::fs::write(&src, text).map_err(|e| e.to_string())?;
    run_tool(clang_command(tools, m, level).args(args).arg(&src).arg("-o").arg(&out))
        .map_err(|e| format!("clang: {e}"))?;
    std::fs::read(&out).map_err(|e| e.to_string())
}

/// How the message of a module that is not imported starts.
const REFUSED: &str = "ryvex-llvm refuses it: ";

/// The atomic operations that the backends make, for the interpreter, which
/// has one thread.
const ALONE: &str = "
define i64 @__ryvex_atomic_load_4(ptr %p) {
  %x = load i32, ptr %p, align 4
  %r = zext i32 %x to i64
  ret i64 %r
}
define i64 @__ryvex_atomic_cas_4(ptr %p, i64 %was, i64 %new) {
  %r = call i64 @__ryvex_atomic_load_4(ptr %p)
  %same = icmp eq i64 %r, %was
  %n = trunc i64 %new to i32
  %o = trunc i64 %r to i32
  %x = select i1 %same, i32 %n, i32 %o
  store i32 %x, ptr %p, align 4
  ret i64 %r
}
";

/// What a build of the module writes.
fn behave(tools: &Tools, m: &Machine, text: &str, way: Way, dir: &Path, limit: Duration) -> Result<Vec<u8>, String> {
    let ended = |b: Behavior| b.status.map(|_| b.stdout);
    let imported = |text: &str| -> Result<ryvex_llvm::Imported, String> {
        let target = ryvex_codegen::Target::new(m.arch, ryvex_codegen::Os::Linux);
        let mut i =
            catching("ryvex-llvm", || ryvex_llvm::import_for(text, target))?.map_err(|e| format!("{REFUSED}{e}"))?;
        i.module.functions.extend(system().functions.into_iter().filter(|f| f.name == "write"));
        Ok(i)
    };
    let exe = match way {
        Way::Interpreted => {
            let i = imported(&format!("{text}{ALONE}"))?;
            return crate::interpret(&i.module, m.arch.data_layout(), 10 * FUEL).and_then(ended);
        }
        Way::Clang(level) => {
            clang(tools, m, level, text, &["-c"], dir)?;
            let (support, exe) = (dir.join("support.o"), dir.join("exe"));
            std::fs::write(&support, &tools.support).map_err(|e| e.to_string())?;
            let mut link = Command::new("ld.lld");
            link.arg(&support).arg(dir.join(format!("out-{level:?}"))).args(m.lflags).arg("-o").arg(&exe);
            run_tool(link.stdin(Stdio::null())).map_err(|e| format!("ld.lld: {e}"))?;
            std::fs::read(&exe).map_err(|e| e.to_string())?
        }
        Way::Ryvex(level, rewritten) => {
            let new =
                if rewritten { Some(clang(tools, m, Level::O2, text, &["-S", "-emit-llvm"], dir)?) } else { None };
            let new = new.map(|b| String::from_utf8_lossy(&b).into_owned());
            let i = imported(new.as_deref().unwrap_or(text))?;
            ryvex_codegen::cpu::with(i.cpu, || {
                let module: Module = match level {
                    Level::O0 => i.module,
                    _ => crate::optimized(&i.module, level, m.arch.data_layout())?,
                };
                catching("backend", || m.target().compile(&module))?.map_err(|e| format!("backend: {e}"))
            })?
        }
    };
    let (stdout, status) = m.target().run(&exe, limit);
    ended(Behavior { stdout, status })
}

/// What to check.
pub struct Options {
    pub seeds: std::ops::Range<u64>,
    /// The functions of a module.
    pub batch: usize,
    pub jobs: usize,
    pub levels: Vec<Level>,
    /// Whether the interpreter runs the modules too.
    pub interpreted: bool,
}

/// What a run found.
#[derive(Debug, Default)]
pub struct Report {
    /// The functions compared, by build.
    pub functions: BTreeMap<String, u64>,
    /// The functions of which the builds of clang disagree: what the
    /// generator wrote is not defined.
    pub unclear: Vec<u64>,
    /// The functions RYVEX refuses to import, with its message: clang -O2
    /// writes a few with vectors of `i4`.
    pub refused: Vec<(u64, String)>,
    /// The functions a build of RYVEX computes otherwise, or the module it
    /// does not build, by its first seed: with the text of the function.
    pub wrong: Vec<(String, u64, String)>,
}

/// Compares the functions of one module: one by one those of a module that
/// RYVEX refuses.
fn compare(tools: &Tools, m: &'static Machine, attributes: &str, seeds: &[u64], ways: &[Way], r: &mut Report) {
    let dir = TempDir::new(m.name);
    let text = module(seeds, m.triple, attributes);
    let run = |way: Way| behave(tools, m, &text, way, &dir.0, Duration::from_secs(120));
    let (o0, o2) = match (run(Way::Clang(Level::O0)), run(Way::Clang(Level::O2))) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => {
            let why = a.err().or(b.err()).unwrap_or_default();
            r.wrong.push(("clang".into(), seeds[0], why));
            return;
        }
    };
    let of = |out: &[u8], k: usize| out.get(k * 8 * SETS..(k + 1) * 8 * SETS).map(<[u8]>::to_vec);
    let clear: Vec<bool> = (0..seeds.len()).map(|k| of(&o0, k).is_some() && of(&o0, k) == of(&o2, k)).collect();
    r.unclear.extend(seeds.iter().zip(&clear).filter(|(_, c)| !**c).map(|(s, _)| *s));
    for &way in ways {
        match run(way) {
            Err(why) if why.starts_with(REFUSED) => match seeds {
                &[seed] => r.refused.push((seed, why[REFUSED.len()..].to_string())),
                _ => seeds.iter().for_each(|&s| compare(tools, m, attributes, &[s], &[way], r)),
            },
            Err(why) => r.wrong.push((way.name(), seeds[0], why)),
            Ok(out) => {
                for (k, &s) in seeds.iter().enumerate().filter(|&(k, _)| clear[k]) {
                    *r.functions.entry(way.name()).or_default() += 1;
                    if of(&out, k) != of(&o0, k) {
                        r.wrong.push((way.name(), s, function(s, &format!("f{s}"), able(m.triple, attributes)).0));
                    }
                }
            }
        }
    }
}

/// Compares the functions of the seeds on a machine, made for a processor by
/// their attributes.
pub fn check(m: &'static Machine, attributes: &str, opts: &Options) -> Result<Report, String> {
    let tools = Tools::find(m)?;
    let seeds: Vec<u64> = opts.seeds.clone().collect();
    let chunks: Vec<&[u64]> = seeds.chunks(opts.batch).collect();
    let mut ways: Vec<Way> = opts.levels.iter().map(|&l| Way::Ryvex(l, false)).collect();
    ways.push(Way::Ryvex(Level::O2, true));
    if opts.interpreted {
        ways.push(Way::Interpreted);
    }
    let reports = par_map(&chunks, opts.jobs, |seeds| {
        let mut r = Report::default();
        compare(&tools, m, attributes, seeds, &ways, &mut r);
        r
    });
    let mut all = Report::default();
    for r in reports {
        for (w, n) in r.functions {
            *all.functions.entry(w).or_default() += n;
        }
        all.unclear.extend(r.unclear);
        all.refused.extend(r.refused);
        all.wrong.extend(r.wrong);
    }
    Ok(all)
}
