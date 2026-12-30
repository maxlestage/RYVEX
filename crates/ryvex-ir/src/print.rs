//! The text format of the IR, as written. [`crate::parse`] reads it back.

use crate::*;
use std::fmt::{self, Write};

impl fmt::Display for Module {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut first = true;
        for w in &self.weak_refs {
            writeln!(f, "extern weak {}", sym(w))?;
            first = false;
        }
        for w in &self.fixed {
            writeln!(f, "extern fixed {}", sym(w))?;
            first = false;
        }
        for w in &self.nounwind {
            writeln!(f, "extern nounwind {}", sym(w))?;
            first = false;
        }
        for w in &self.unnamed {
            writeln!(f, "extern unnamed {}", sym(w))?;
            first = false;
        }
        for u in &self.used {
            writeln!(f, "{} {}", if u.retain { "retain" } else { "used" }, sym(&u.symbol))?;
            first = false;
        }
        for d in &self.data {
            write!(f, "{d}")?;
            first = false;
        }
        for a in &self.aliases {
            write!(f, "{a}")?;
            first = false;
        }
        for i in &self.ifuncs {
            writeln!(f, "{}ifunc {} = {}", linkage(i.linkage), sym(&i.name), sym(&i.resolver))?;
            first = false;
        }
        for func in &self.functions {
            if !first {
                writeln!(f)?;
            }
            write!(f, "{func}")?;
            first = false;
        }
        Ok(())
    }
}

fn linkage(l: Linkage) -> &'static str {
    match l {
        Linkage::Export => "export ",
        Linkage::Local => "",
        Linkage::Weak => "weak ",
        Linkage::Once => "once ",
    }
}

/// A symbol: `@name`, or `@"name"` when the name has other characters than
/// letters, digits, `_`, `.` and `$`.
pub fn sym(name: &str) -> String {
    if !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.$".contains(&c)) {
        format!("@{name}")
    } else {
        format!("@{}", quote(name.as_bytes()))
    }
}

/// Writes bytes as a quoted string: printable ASCII as is, the rest escaped.
pub fn quote(bytes: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(b as char),
            _ => {
                let _ = write!(s, "\\x{b:02x}");
            }
        }
    }
    s.push('"');
    s
}

impl fmt::Display for Alias {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}alias {} = {}", linkage(self.linkage), sym(&self.name), sym(&self.target))?;
        match self.offset {
            0 => writeln!(f),
            n => writeln!(f, "+{n}"),
        }
    }
}

impl fmt::Display for Data {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}data {}{}{} align {} = {}",
            linkage(self.linkage),
            if self.writable { "mut " } else { "" },
            sym(&self.name),
            self.section.as_ref().map(|s| format!(" section {}", quote(s.as_bytes()))).unwrap_or_default(),
            self.align,
            quote(&self.bytes)
        )?;
        if self.zeros > 0 {
            write!(f, " zeroes {}", self.zeros)?;
        }
        if !self.relocs.is_empty() {
            let relocs: Vec<String> = self
                .relocs
                .iter()
                .map(|r| {
                    let form = match r.form {
                        RelocForm::Abs64 => "",
                        RelocForm::Rel32 => "rel32 ",
                        RelocForm::Abs32 => "abs32 ",
                        RelocForm::Prel31 => "prel31 ",
                        RelocForm::Needs => "needs ",
                        RelocForm::ImageRel32 => "imagerel ",
                        RelocForm::GotRel32 => "gotrel ",
                    };
                    match r.addend {
                        0 => format!("{}: {form}{}", r.offset, sym(&r.symbol)),
                        a => format!("{}: {form}{}{a:+}", r.offset, sym(&r.symbol)),
                    }
                })
                .collect();
            write!(f, " {{ {} }}", relocs.join(", "))?;
        }
        writeln!(f)
    }
}

/// The states and the `try` blocks of a function ([`crate::funclets`]).
fn funclets_text(all: &crate::Funclets) -> String {
    use crate::funclets::To;
    let mut parts = vec![];
    for s in &all.states {
        let to = s.to.map_or("none".to_string(), |to| to.to_string());
        let cleanup = s.cleanup.as_ref().map_or(String::new(), |c| format!(" cleanup {}", sym(c)));
        parts.push(format!("state {to}{cleanup}"));
    }
    for t in &all.tries {
        parts.push(format!("try {} to {} until {}", t.low, t.high, t.catch_high));
        for h in &t.handlers {
            let ty = h.ty.as_ref().map_or("null".to_string(), |t| sym(t).to_string());
            let at = h.object.map_or(String::new(), |at| format!(" at {at}"));
            let to = match &h.to {
                To::Funclet(name) => format!("funclet {}", sym(name)),
                To::Here(n) => format!("here {n}"),
            };
            parts.push(format!("catch {} {ty}{at} {to}", h.flags));
        }
    }
    parts.join(", ")
}

impl fmt::Display for Function {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut params: Vec<String> = self.params.iter().map(|t| t.name().to_string()).collect();
        for &q in &self.quads {
            if let Some(p) = params.get_mut(q as usize) {
                *p = format!("quad {p}");
            }
        }
        for &k in &self.nonnull {
            if let Some(p) = params.get_mut(k as usize) {
                *p = format!("nonnull {p}");
            }
        }
        for &k in &self.noalias {
            if let Some(p) = params.get_mut(k as usize) {
                *p = format!("noalias {p}");
            }
        }
        if self.sret
            && let Some(p) = params.first_mut()
        {
            *p = format!("sret {p}");
        }
        let conv = self.conv.word().map(|w| format!("{w} ")).unwrap_or_default();
        write!(f, "{}{conv}fn {}({})", linkage(self.linkage), sym(&self.name), params.join(", "))?;
        let quad = if self.quad_ret { "quad " } else { "" };
        match (self.ret, self.extra_rets.is_empty()) {
            (Some(r), true) => write!(f, " -> {quad}{r}")?,
            (Some(r), false) => {
                let extra: Vec<&str> = self.extra_rets.iter().map(|t| t.name()).collect();
                write!(f, " -> {quad}({r}, {})", extra.join(", "))?
            }
            (None, _) => {}
        }
        if let Some(p) = &self.personality {
            write!(f, " personality {}", sym(p))?;
        }
        if let Some(all) = &self.funclets {
            write!(f, " funclets [{}]", funclets_text(all))?;
        }
        if let Some(of) = &self.funclet {
            match &of.within {
                Some(within) => write!(f, " funclet catch of {} in {}", sym(&of.parent), sym(within))?,
                None => write!(f, " funclet cleanup of {}", sym(&of.parent))?,
            }
        }
        match self.inline {
            Inline::Auto => {}
            Inline::Never => write!(f, " noinline")?,
            Inline::Always => write!(f, " alwaysinline")?,
            Inline::Hint => write!(f, " inlinehint")?,
        }
        if self.protect != crate::StackProtect::default() {
            let [level, holds] = self.protect.words();
            write!(f, " ssp {level} {holds}")?;
        }
        if self.strict_float {
            write!(f, " strictfp")?;
        }
        match self.siblings {
            Siblings::Unknown => {}
            Siblings::Never => write!(f, " nosiblings")?,
            Siblings::May => write!(f, " siblings")?,
        }
        if self.entry.patchable() {
            write!(f, " patchable {}, {}", self.entry.before, self.entry.after)?;
        }
        if self.entry.fentry {
            write!(f, " fentry")?;
        }
        if self.code_align != 0 {
            write!(f, " align {}", self.code_align)?;
        }
        if let Some(names) = &self.cpu {
            write!(f, " cpu {}", quote(names.as_bytes()))?;
        }
        if let Some(s) = &self.section {
            write!(f, " section {}", quote(s.as_bytes()))?;
        }
        if let Some(part) = &self.part {
            let number = |k: &Option<u32>| k.map_or("_".to_string(), |k| k.to_string());
            let params: Vec<String> = part.params.iter().map(number).collect();
            write!(f, " part of {} [{}]", sym(&part.whole), params.join(", "))?;
        }
        writeln!(f, " {{")?;
        for c in &self.inlined {
            writeln!(f, "  inlined {} in {} at {}:{}", sym(&c.callee), c.parent, c.line, c.column)?;
        }
        for b in self.block_ids() {
            writeln!(f, "{b}:")?;
            for &v in &self.block(b).insts {
                writeln!(f, "  {}", inst_line(self, v))?;
            }
            writeln!(f, "  {}", term_text(&self.block(b).term))?;
        }
        writeln!(f, "}}")
    }
}

fn list(values: &[Value]) -> String {
    values.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", ")
}

/// What comes before the first argument of a call with the `sret` flag.
fn sret_mark(sret: bool) -> &'static str {
    if sret { "sret " } else { "" }
}

/// The [`TypeTag`] of a load or a store, after it: ` typed f64`, ` typed
/// i32 in 3 at 8 to 12`, ` typed ptr in 3 at 16 to end`; nothing without
/// one.
pub fn tag_text(tag: TypeTag) -> String {
    let Some(s) = tag.scalar_type() else { return String::new() };
    match tag.aggregate() {
        None => format!(" typed {}", s.name()),
        Some((a, from, Some(to))) => format!(" typed {} in {a} at {from} to {to}", s.name()),
        Some((a, from, None)) => format!(" typed {} in {a} at {from} to end", s.name()),
    }
}

fn offset(o: i32) -> String {
    match o {
        0 => String::new(),
        o => format!("{o:+}"),
    }
}

/// One instruction, with its result: `v3:i64 = add v1, v2`.
pub fn inst_line(f: &Function, v: Value) -> String {
    let data = &f.insts[v.index()];
    let mut text = inst_text(&data.inst, data.ty);
    if matches!(data.inst, Inst::Load(..) | Inst::Store(..)) {
        if let Some(a) = f.align(v) {
            text.push_str(&format!(" align {a}"));
        }
        if let Some(h) = f.hint(v) {
            text.push_str(&format!(" hint {h}"));
        }
        text.push_str(&tag_text(data.tag));
    }
    if let Some(a) = f.call_align(v) {
        text.push_str(&format!(" align {a}"));
    }
    match data.ty {
        Some(ty) => format!("{v}:{ty} = {text}"),
        None => text,
    }
}

pub fn inst_text(inst: &Inst, ty: Option<Type>) -> String {
    match inst {
        Inst::Param(i) => format!("param {i}"),
        Inst::Iconst(x) => {
            let ty = ty.unwrap_or(Type::I64);
            format!("iconst {}", ty.sext(*x))
        }
        Inst::Fconst(x) => format!("fconst {x:?}"),
        Inst::Bin(op, a, b, wrap) => format!("{op}{wrap} {a}, {b}"),
        Inst::Unary(op, a) => format!("{op} {a}"),
        Inst::Icmp(c, a, b) => format!("icmp {c} {a}, {b}"),
        Inst::Fcmp(c, a, b) => format!("fcmp {c} {a}, {b}"),
        Inst::Cast(op, a) => format!("{op} {a}"),
        Inst::Select(c, a, b) => format!("select {c}, {a}, {b}"),
        Inst::Fma(op, a, b, c) => format!("{op} {a}, {b}, {c}"),
        Inst::VConst(bytes) => {
            let lane = ty.and_then(Type::lane).unwrap_or(Lane::I8);
            let lanes: Vec<String> = (0..ty.map_or(16, Type::lanes))
                .map(|i| {
                    let bits = vector::lane_bits(bytes, lane, i);
                    match lane {
                        Lane::F32 if !f32::from_bits(bits as u32).is_nan() => {
                            format!("{:?}", f32::from_bits(bits as u32) as f64)
                        }
                        Lane::F64 if !f64::from_bits(bits).is_nan() => format!("{:?}", f64::from_bits(bits)),
                        Lane::F32 | Lane::F64 => format!("{bits}"),
                        _ => format!("{}", lane.ty().sext(bits)),
                    }
                })
                .collect();
            format!("vconst [{}]", lanes.join(", "))
        }
        Inst::VBin(op, a, b) => format!("v{op} {a}, {b}"),
        Inst::VIcmp(c, a, b) => format!("vicmp {c} {a}, {b}"),
        Inst::VFcmp(c, a, b) => format!("vfcmp {c} {a}, {b}"),
        Inst::VSplat(a) => format!("vsplat {a}"),
        Inst::VExtract(a, n) => format!("vextract {a}, {n}"),
        Inst::VInsert(a, x, n) => format!("vinsert {a}, {x}, {n}"),
        Inst::VHalf(a, n) => format!("vhalf {a}, {n}"),
        Inst::VConcat(a, b) => format!("vconcat {a}, {b}"),
        Inst::VShuffle(a, b, k) => {
            let n = ty.map_or(16, Type::lanes) as usize;
            let picks: Vec<String> = k[..n].iter().map(|x| x.to_string()).collect();
            format!("vshuffle {a}, {b}, [{}]", picks.join(", "))
        }
        Inst::Load(a, o) => format!("load {a}{}", offset(*o)),
        Inst::Store(x, a, o) => format!("store {x}, {a}{}", offset(*o)),
        Inst::Slot { size, align } => format!("slot {size}, {align}"),
        Inst::Addr(s) => format!("addr {}", sym(s)),
        Inst::Call(callee, args, sret) => format!("call {}({}{})", sym(callee), sret_mark(*sret), list(args)),
        Inst::CallInd(p, args, sret) => format!("call_ind {p}({}{})", sret_mark(*sret), list(args)),
        Inst::CallAs(conv, Callee::Symbol(callee), args, sret) => {
            format!("{}call {}({}{})", conv.word().unwrap_or(""), sym(callee), sret_mark(*sret), list(args))
        }
        Inst::CallAs(conv, Callee::Value(p), args, sret) => {
            format!("{}call_ind {p}({}{})", conv.word().unwrap_or(""), sret_mark(*sret), list(args))
        }
        Inst::Phi(incoming) => {
            let parts: Vec<String> = incoming.iter().map(|(b, v)| format!("[{b}: {v}]")).collect();
            format!("phi {}", parts.join(", "))
        }
        Inst::Sys(op, args) => format!("sys {op}({})", list(args)),
        Inst::Copy(a) => format!("copy {a}"),
        Inst::Asm(asm) => asm_text(asm),
        Inst::Result(c, n) => format!("result {c}, {n}"),
        Inst::RetExtra(n, v) => format!("retx {n}, {v}"),
        Inst::LandingPad { cleanup, clauses } => {
            let mut parts: Vec<String> = cleanup.then(|| "cleanup".to_string()).into_iter().collect();
            for c in clauses {
                parts.push(match c {
                    Clause::Catch(Some(t)) => format!("catch {}", sym(t)),
                    Clause::Catch(None) => "catch null".into(),
                    Clause::Filter(types) => {
                        format!("filter [{}]", types.iter().map(|t| sym(t)).collect::<Vec<_>>().join(", "))
                    }
                    Clause::State(s) => format!("state {s}"),
                });
            }
            format!("landingpad {}", parts.join(", ")).trim_end().to_string()
        }
        Inst::TypeId(t) => format!("typeid {}", sym(t)),
        Inst::Nop => "nop".into(),
        Inst::Alloca(size, align) => format!("alloca {size}, {align}"),
        Inst::StackSave => "stacksave".into(),
        Inst::StackArgs(n) => format!("stackargs {n}"),
        Inst::StackRestore(level) => format!("stackrestore {level}"),
        Inst::Debug(var, what) => match what {
            DebugValue::Addr(v) => format!("debug {var}, addr {v}"),
            DebugValue::Value(v) => format!("debug {var}, {v}"),
            DebugValue::Const(t, bits) => format!("debug {var}, const {t} {bits}"),
            DebugValue::Declared => format!("debug {var}, declared"),
            DebugValue::Unknown => format!("debug {var}, unknown"),
            DebugValue::Out => format!("debug {var}, out"),
            DebugValue::Line(line, column) => format!("debug {var}, line {line}:{column}"),
        },
    }
}

fn asm_text(asm: &Asm) -> String {
    let mut text = "asm".to_string();
    let words =
        [(asm.volatile, " volatile"), (asm.memory, " memory"), (asm.intel, " intel"), (asm.anywhere, " anywhere")];
    for (said, word) in words {
        if said {
            text.push_str(word);
        }
    }
    let place = |p: &AsmPlace| match p {
        AsmPlace::Class(c) => c.name().to_string(),
        AsmPlace::Fixed(r) => quote(r.as_bytes()),
        AsmPlace::Constant(takes) if **takes == AsmConstant::ANY => "constant".into(),
        AsmPlace::Constant(takes) => {
            let takes: Vec<String> = takes
                .iter()
                .map(|c| match c {
                    AsmConstant::Range(min, max) => format!("{min} to {max}"),
                    AsmConstant::Symbol => "symbol".into(),
                    AsmConstant::Add => "add".into(),
                    AsmConstant::Sub => "sub".into(),
                    AsmConstant::Logical(bits) => format!("logical {bits}"),
                    AsmConstant::Move(bits) => format!("move {bits}"),
                })
                .collect();
            format!("constant ({})", takes.join(", "))
        }
    };
    let operands: Vec<String> = asm
        .operands
        .iter()
        .map(|o| match o {
            AsmOperand::Out { ty, place: p, early } => {
                format!("out {}{ty} {}", if *early { "early " } else { "" }, place(p))
            }
            AsmOperand::In { value, place: p } => format!("in {} {value}", place(p)),
            AsmOperand::Tied { value, to } => format!("tied {to} {value}"),
            AsmOperand::Mem { addr, offset: o } => format!("mem {addr}{}", offset(*o)),
        })
        .collect();
    text.push_str(&format!(" {} [{}]", quote(asm.template.as_bytes()), operands.join(", ")));
    if !asm.clobbers.is_empty() {
        let names: Vec<String> = asm.clobbers.iter().map(|c| quote(c.as_bytes())).collect();
        text.push_str(&format!(" clobber [{}]", names.join(", ")));
    }
    text
}

pub fn term_text(t: &Term) -> String {
    match t {
        Term::Ret(None) => "ret".into(),
        Term::Ret(Some(v)) => format!("ret {v}"),
        Term::Jump(b) => format!("jump {b}"),
        Term::Br(c, t, e) => format!("br {c}, {t}, {e}"),
        Term::Switch(v, cases, default) => {
            let parts: Vec<String> = cases.iter().map(|(k, b)| format!("{k}: {b}")).collect();
            format!("switch {v}, [{}], {default}", parts.join(", "))
        }
        Term::Trap => "trap".into(),
        Term::Unreachable => "unreachable".into(),
        Term::Invoke(next, landing) => format!("invoke {next}, {landing}"),
        Term::Resume(v) => format!("resume {v}"),
    }
}
