//! Inline assembly: the constraints of its operands become the places of
//! those of [`Inst::Asm`], its text the one the assembler of RYVEX reads.
//!
//! On the architectures without that assembler, a statement keeps its text
//! as it is: the backend refuses it, but for an empty one, if the function
//! is compiled at all (one that a header defines and nothing calls is not).

use super::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::{self, Clobber};
use ryvex_asm::constraints::{self, Choice, Constraint, gnu};
use ryvex_asm::template;
use ryvex_ir::{Asm, AsmClass, AsmConstant, AsmOperand, AsmPlace, Lane};

/// Where an operand is.
#[derive(Clone, Debug, PartialEq)]
enum At {
    /// In a register: a general one, or one of vectors.
    Register(AsmPlace, Bank),
    Memory,
    /// One of these constants.
    Constant(Vec<AsmConstant>),
    /// The place of the output of this number.
    Tied(usize),
    /// A condition of the flags after the statement.
    Flag(String),
    /// In two registers, the lower half in the first: eax and edx for the
    /// `A` of x86, any two for a value of two registers where one is asked
    /// (GCC takes two that follow each other; the text names the first).
    Pair(AsmPlace, AsmPlace),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bank {
    Int,
    Vector,
}

/// How an output is written once the statement has run.
enum Written {
    Scalar,
    Flag,
    Pair,
}

/// The machine of a convention, where RYVEX has an assembler for it.
pub(crate) fn machine(conv: Conv) -> Option<Machine> {
    match conv {
        Conv::SysV | Conv::Win64 => Some(Machine::X86_64),
        Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64 => Some(Machine::Aarch64),
        Conv::I386 => Some(Machine::I686),
        Conv::Lp64d => Some(Machine::Riscv64),
        Conv::Ilp32d => Some(Machine::Riscv32),
        _ => None,
    }
}

/// The text with `to` where it names the operand `number`, with a letter
/// before the number or none.
fn named(text: &str, number: usize, to: &str) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while let Some(at) = rest.find('%') {
        let after = &rest[at + 1..];
        let letter = after.starts_with(|c: char| c.is_ascii_alphabetic()) as usize;
        let digits = after[letter..].bytes().take_while(u8::is_ascii_digit).count();
        let end = at + 1 + letter + digits;
        if after[letter..letter + digits].parse() == Ok(number) {
            out.push_str(&rest[..at]);
            out.push_str(to);
            rest = &rest[end..];
        } else {
            // A percent sign written twice is one that names nothing.
            let end = if after.starts_with('%') { at + 2 } else { end };
            out.push_str(&rest[..end]);
            rest = &rest[end..];
        }
    }
    out + rest
}

impl FnGen<'_> {
    fn machine(&self) -> Option<Machine> {
        machine(self.conv)
    }

    /// The bytes of a general register.
    pub(super) fn word(&self) -> u64 {
        self.types.pointer_size()
    }

    fn is_stack(&self, register: &str) -> bool {
        self.machine().is_some_and(|m| assign::register(m, register) == Some(assign::stack(m)))
    }

    /// What an empty statement finds in a register.
    pub(super) fn read_register(&mut self, register: &str, t: T) -> Value {
        let out = AsmOperand::Out { ty: t, place: AsmPlace::Fixed(register.into()), early: false };
        let asm = Asm {
            template: String::new(),
            intel: false,
            volatile: false,
            memory: false,
            anywhere: false,
            operands: vec![out],
            clobbers: vec![],
        };
        self.push(Inst::Asm(Box::new(asm)), Some(t))
    }

    /// The value of a local that is the stack pointer (`register void *sp
    /// asm("rsp")`), which it is wherever it is read.
    pub(super) fn stack_register(&mut self, id: u32) -> Option<Value> {
        let local = &self.def.locals[id as usize];
        let register = local.register.clone().filter(|r| self.is_stack(r))?;
        let t = vt(&local.ty);
        (local.ty.is_scalar() && u64::from(t.bytes()) >= self.word()).then(|| self.read_register(&register, t))
    }

    /// A local with a register and no value starts with what the register
    /// holds: what a program that declares one to read it expects.
    pub(super) fn start_in_register(&mut self, id: u32) -> Result<bool> {
        let local = &self.def.locals[id as usize];
        let Some(register) = local.register.clone() else { return Ok(false) };
        let Some(machine) = self.machine() else { return Ok(false) };
        let Some(r) = assign::register(machine, &register) else {
            return err(local.loc, format!("'{register}' is no register of the target"));
        };
        let t = vt(&local.ty);
        let bytes = if t == T::Ptr { self.word() } else { u64::from(t.bytes()) };
        let volatile = local.volatile;
        let fits = local.ty.is_scalar() && !self.types.is_pair(&local.ty) && matches!(r, assign::Reg::Int(_));
        if !fits || t.is_float() || bytes > self.word() || self.is_stack(&register) || volatile {
            return Ok(false);
        }
        let v = self.read_register(&register, t);
        self.store(v, self.locals[id as usize], 0);
        Ok(true)
    }

    /// The constraint of an operand, as the target has it; where RYVEX has
    /// no assembler, what every target reads alike.
    fn constraint(&self, text: &str, loc: Loc) -> Result<Constraint> {
        if let Some(m) = self.machine() {
            return gnu(m, text).or_else(|e| err(loc, e));
        }
        let mut choice = Choice::default();
        let letters = || text.chars().filter(|c| !"=+&%*?! ".contains(*c));
        if let Some(d) = text.trim_start_matches(['%', ' ']).split(',').next().and_then(|d| d.parse().ok()) {
            choice.tied = Some(d);
        } else if letters().all(|c| "moV<>QRTS".contains(c)) {
            choice.memory = true;
        } else if letters().all(|c| "insIJKLMNOP".contains(c)) {
            choice.constants.extend(AsmConstant::ANY);
        } else {
            choice.register = Some(AsmPlace::Class(AsmClass::Int));
            choice.memory = letters().any(|c| "mg".contains(c));
        }
        Ok(Constraint {
            output: text.contains(['=', '+']),
            read: text.contains('+'),
            early: text.contains('&'),
            indirect: false,
            choices: vec![choice],
        })
    }

    /// The type of the IR of a value of type `ty` in a register of `bank`;
    /// none where it does not fit.
    fn in_bank(&self, ty: &Type, bank: Bank) -> Option<T> {
        let size = self.size(ty);
        // A value the IR has in one piece, or the bytes of another.
        let whole = ty.is_scalar() && !self.types.is_pair(ty);
        match bank {
            Bank::Int if ty.is_complex() => None,
            Bank::Int => match size {
                _ if size > self.word() => None,
                _ if whole && ty.is_pointer() => Some(T::Ptr),
                1 => Some(T::I8),
                2 => Some(T::I16),
                4 => Some(T::I32),
                8 => Some(T::I64),
                _ => None,
            },
            Bank::Vector => match size {
                // It is marked in the bits above there.
                _ if ty.is_half() && matches!(self.conv, Conv::Lp64d | Conv::Ilp32d | Conv::La64) => None,
                1 | 2 | 4 if whole => Some(T::F32),
                4 if ty.is_vector() => Some(T::F32),
                8 if whole || ty.is_vector() => Some(T::F64),
                16 if ty.is_vector() || self.types.is_pair(ty) && !self.types.is_x87(ty) => {
                    Some(self.ir_vector(ty).unwrap_or(T::Vector(Lane::I64)))
                }
                32 if ty.is_vector() => Some(self.ir_vector(ty).unwrap_or(T::Wide(Lane::I64))),
                _ => None,
            },
        }
    }

    /// The place of a class or of a named register, with its bank.
    fn bank(&self, place: &AsmPlace, ty: &Type) -> Bank {
        match (place, self.machine()) {
            (AsmPlace::Class(AsmClass::Vector | AsmClass::VectorLow | AsmClass::VectorFirst), _) => Bank::Vector,
            (AsmPlace::Fixed(name), Some(m)) => match assign::register(m, name) {
                Some(assign::Reg::Vector(_)) => Bank::Vector,
                _ => Bank::Int,
            },
            // Without an assembler, the bank of the value.
            (_, None) if ty.is_float() || ty.is_vector() => Bank::Vector,
            _ => Bank::Int,
        }
    }

    /// Where the operand is with this choice, none if it cannot be.
    fn at_choice(&self, arg: &ast::AsmArg, c: &Choice, outputs: &[At]) -> Option<At> {
        let ty = &arg.value.ty;
        if let Some(cc) = &c.flag {
            return (ty.is_integer() || ty.is_pointer()).then(|| At::Flag(cc.clone()));
        }
        if let Some(n) = c.tied {
            return ((n as usize) < outputs.len()).then_some(At::Tied(n as usize));
        }
        let output = c.constants.is_empty();
        // Whether the constant is one the constraint takes, where it is
        // known already.
        let fits = match consteval::eval(&arg.value, self.types) {
            Some(consteval::Const::Int(v)) if !output => {
                let bits = 8 * self.size(ty).min(8) as u32;
                Some(c.constants.iter().any(|r| constraints::has(r, v as i64, bits)))
            }
            _ => None,
        };
        if fits == Some(true) && (ty.is_integer() || ty.is_pointer()) {
            return Some(At::Constant(c.constants.clone()));
        }
        if c.pair && self.size(ty) == 2 * self.word() && ty.is_integer() {
            return Some(At::Pair(AsmPlace::Fixed("eax".into()), AsmPlace::Fixed("edx".into())));
        }
        let place = if c.pair { Some(AsmPlace::Fixed("eax".into())) } else { c.register.clone() };
        if let Some(mut place) = place {
            let mut bank = self.bank(&place, ty);
            if let ExprKind::Local(id) = Self::uncast(&arg.value).kind
                && let Some(register) = &self.def.locals[id as usize].register
            {
                let named = AsmPlace::Fixed(register.to_string());
                if !matches!(place, AsmPlace::Fixed(_)) {
                    bank = self.bank(&named, ty);
                    place = named;
                }
            }
            if self.in_bank(ty, bank).is_some() {
                return Some(At::Register(place, bank));
            }
            let two = place == AsmPlace::Class(AsmClass::Int) && bank == Bank::Int;
            let machine = self.machine().is_some_and(|m| m.is_x86() || m == Machine::Riscv32);
            if two && machine && ty.is_integer() && self.size(ty) == 2 * self.word() {
                return Some(At::Pair(place.clone(), place));
            }
        }
        if c.memory && !matches!(arg.value.kind, ExprKind::Member(_, ref f) if f.bits.is_some()) {
            return Some(At::Memory);
        }
        // Known once the function is optimized, where it is not yet.
        (!output && c.register.is_none() && !ty.is_float() && fits.is_none()).then(|| At::Constant(c.constants.clone()))
    }

    /// The value inside the conversions that keep its bits: the variable
    /// that names a register, read as another type.
    fn uncast(e: &Expr) -> &Expr {
        match &e.kind {
            ExprKind::Cast(x) if x.ty.is_scalar() => Self::uncast(x),
            _ => e,
        }
    }

    /// The object of an operand in memory, as one of the statement.
    fn asm_memory(&mut self, e: &Expr) -> Result<LV> {
        if in_frame(e) {
            self.holds = self.holds.max(Holds::Arrays);
        }
        let lvalue = matches!(
            e.kind,
            ExprKind::Local(_)
                | ExprKind::Global(_)
                | ExprKind::Str(_)
                | ExprKind::Deref(_)
                | ExprKind::Member(..)
                | ExprKind::CompoundLocal(..)
        );
        if lvalue && !e.ty.is_func() {
            return self.lvalue(e);
        }
        // A value: in memory of its own.
        let base = self.value_in_memory(e)?;
        Ok(LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 })
    }

    fn value_in_memory(&mut self, e: &Expr) -> Result<Value> {
        Ok(match self.expr(e)? {
            RV::Val(v) => {
                let size = self.size(&e.ty).max(1);
                let slot = self.slot(size, size);
                self.store(v, slot, 0);
                slot
            }
            RV::Wide(p) => self.spill(p),
            RV::Mem(a) => a,
            RV::None => return err(e.loc, "an operand of inline assembly without a value"),
        })
    }

    fn asm_place(&mut self, lv: LV, c: &Constraint, loc: Loc) -> Result<AsmOperand> {
        if lv.bits.is_some() {
            return err(loc, "a bit-field as an operand of inline assembly in memory");
        }
        // An address in a register alone, or whose offset is more than the
        // 12 bits of the instructions of RISC-V.
        let riscv = self.machine().is_some_and(Machine::is_riscv);
        if riscv && lv.off != 0 && (c.choices.iter().any(|c| c.alone) || !(-2048..2032).contains(&lv.off)) {
            return Ok(AsmOperand::Mem { addr: self.ptr_add_const(lv.base, lv.off), offset: 0 });
        }
        match i32::try_from(lv.off) {
            Ok(offset) => Ok(AsmOperand::Mem { addr: lv.base, offset }),
            Err(_) => err(loc, "an operand of inline assembly too far in its object"),
        }
    }

    /// The bits of the scalar `v`, or of the bytes at `v`, as the type `t`
    /// of a register.
    fn in_register(&mut self, v: Value, t: T) -> Value {
        let from = self.ty(v);
        if from == t {
            return v;
        }
        match (from.is_float(), t.is_float()) {
            // The two bytes of one narrower, its low half.
            (true, false) if t.bytes() < from.bytes() => {
                let v = self.cast_ir(CastOp::Bitcast, v, if from == T::F32 { T::I32 } else { T::I64 });
                self.resize(v, t, false)
            }
            (true, false) => self.cast_ir(CastOp::Bitcast, v, t),
            (false, true) => {
                let int = if t == T::F32 { T::I32 } else { T::I64 };
                let v = self.resize(v, int, false);
                self.cast_ir(CastOp::Bitcast, v, t)
            }
            _ => self.resize(v, t, false),
        }
    }

    /// The value of an object of type `ty`, for a register of type `t`.
    fn asm_load(&mut self, lv: LV, ty: &Type, t: T) -> Value {
        if ty.is_scalar() && !self.types.is_pair(ty) {
            let v = self.load_lv(lv, ty);
            return self.in_register(v, t);
        }
        let align = self.types.align(ty);
        let v = self.load(t, lv.base, lv.off);
        self.misaligned(v, t, if lv.align != 0 { lv.align } else { align });
        v
    }

    fn asm_store(&mut self, v: Value, lv: LV, ty: &Type) {
        if ty.is_scalar() && !self.types.is_pair(ty) {
            let v = self.in_register(v, vt(ty));
            return self.store_lv(lv, v, ty);
        }
        let (t, align) = (self.ty(v), self.types.align(ty));
        let s = self.store(v, lv.base, lv.off);
        self.misaligned(s, t, if lv.align != 0 { lv.align } else { align });
    }

    /// The value of an input, for a register of type `t`.
    fn asm_value(&mut self, e: &Expr, t: T) -> Result<Value> {
        if e.ty.is_scalar() && !self.types.is_pair(&e.ty) {
            let v = self.rval(e)?;
            return Ok(self.in_register(v, t));
        }
        let base = self.value_in_memory(e)?;
        let lv = LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: self.base_align(base, 0) };
        let lv = if lv.align == u64::MAX { LV { align: 0, ..lv } } else { lv };
        Ok(self.asm_load(lv, &e.ty, t))
    }

    /// The value of an operand that must be a constant. What the language
    /// knows to be one is written as the number, or the address plus a
    /// number, that it is: nothing may have to compute it, as the optimizer
    /// does not run at -O0.
    fn asm_constant(&mut self, e: &Expr) -> Result<Value> {
        match consteval::eval(e, self.types) {
            Some(Const::Int(v)) => {
                let t = if self.size(&e.ty) <= 8 { vt(&e.ty) } else { T::I64 };
                Ok(self.iconst(t, v as i64))
            }
            Some(Const::Addr(symbol, offset))
                if !self.unit.thread_locals.contains(&symbol) && !self.unit.dllimports.contains(&symbol) =>
            {
                let base = self.push(Inst::Addr(symbol.to_string()), Some(T::Ptr));
                Ok(self.ptr_add_const(base, offset))
            }
            _ => self.rval(e),
        }
    }

    /// The type of one register of two.
    fn half(&self) -> T {
        if self.word() == 4 { T::I32 } else { T::I64 }
    }

    /// The text as the assembler of RYVEX reads it: the names of operands as
    /// their numbers, the syntax of AT&T of the two a text may have.
    fn asm_template(&self, a: &ast::AsmStmt, machine: Machine) -> std::result::Result<String, String> {
        if !a.extended {
            return Ok(a.template.replace('%', "%%"));
        }
        let args = || a.outputs.iter().chain(&a.inputs);
        let count = args().count();
        // GCC counts an output that is read too twice before the labels.
        let read = a.outputs.iter().filter(|o| o.constraint.contains('+')).count();
        let text = if machine.is_x86() { template::dialect(&a.template, false)? } else { a.template.to_string() };
        let (mut out, mut rest) = (String::new(), &text[..]);
        while let Some(at) = rest.find('%') {
            out.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            let mut chars = rest.chars();
            let first = chars.next().ok_or("the assembly ends with a %")?;
            let modifier = first.is_ascii_alphabetic().then_some(first);
            let after = &rest[modifier.is_some() as usize..];
            let (number, len) = if let Some(named) = after.strip_prefix('[') {
                let end = named.find(']').ok_or("the name of an operand of the assembly has no end")?;
                let name = &named[..end];
                let found = match modifier {
                    Some('l') => a.labels.iter().position(|l| &*l.0 == name).map(|n| count + read + n),
                    _ => args().position(|x| x.name.as_deref() == Some(name)),
                };
                (found.ok_or_else(|| format!("the assembly names the operand '{name}', which is not there"))?, end + 2)
            } else {
                let end = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
                match after[..end].parse::<usize>() {
                    Ok(n) => (n, end),
                    // `%%` and the like, kept with what follows.
                    Err(_) => {
                        out.push('%');
                        out.push(first);
                        rest = chars.as_str();
                        continue;
                    }
                }
            };
            rest = &after[len..];
            match modifier {
                Some('l') if !a.labels.is_empty() => {
                    let n = number.checked_sub(count + read).filter(|n| *n < a.labels.len());
                    out += &template::goto_label(n.ok_or("the assembly names a label that is not there")?);
                }
                // The letter of the size of an operand, memory too.
                Some('z') if machine.is_x86() && number < count => {
                    let arg = args().nth(number).expect("counted");
                    out.push_str(match self.size(&arg.value.ty) {
                        1 => "b",
                        2 => "w",
                        4 => "l",
                        8 => "q",
                        _ => return Err("an operand of the assembly has no letter of size".into()),
                    });
                }
                m => {
                    out.push('%');
                    out.extend(m);
                    out += &number.to_string();
                }
            }
        }
        out.push_str(rest);
        Ok(out)
    }

    /// The clobbers: the registers, and whether memory is one.
    fn asm_clobbers(&self, a: &ast::AsmStmt, places: &[&At]) -> Result<(Vec<String>, bool)> {
        let (mut names, mut memory) = (vec![], false);
        for c in &a.clobbers {
            let Some(machine) = self.machine() else {
                match &**c {
                    "memory" => memory = true,
                    "cc" => {}
                    c => names.push(c.to_string()),
                }
                continue;
            };
            match assign::clobber(machine, c) {
                Some(Clobber::Memory) => memory = true,
                Some(Clobber::Nothing) => {}
                Some(Clobber::Reg(r)) => {
                    let same = |p: &&At| matches!(p, At::Register(AsmPlace::Fixed(n), _) if assign::register(machine, n) == Some(r));
                    if places.iter().any(same) {
                        return err(a.loc, format!("inline assembly clobbers the register {c} of an operand"));
                    }
                    names.push(c.to_string());
                }
                None => return err(a.loc, format!("inline assembly clobbers '{c}', which is no known register")),
            }
        }
        Ok((names, memory))
    }

    /// Where the operands are: the first alternative of the constraints that
    /// they all may take.
    fn asm_places(&self, a: &ast::AsmStmt, constraints: &[Constraint]) -> Result<Vec<At>> {
        let args: Vec<&ast::AsmArg> = a.outputs.iter().chain(&a.inputs).collect();
        let most = constraints.iter().map(|c| c.choices.len()).max().unwrap_or(1);
        let mut bad = None;
        for n in 0..most {
            let mut places: Vec<At> = vec![];
            for (arg, c) in args.iter().zip(constraints) {
                let choice = match c.choices.len() {
                    1 => &c.choices[0],
                    _ => match c.choices.get(n) {
                        Some(x) => x,
                        None => {
                            return err(
                                arg.value.loc,
                                "operands of inline assembly with other numbers of alternatives",
                            );
                        }
                    },
                };
                let outputs = places.len().min(a.outputs.len());
                match self.at_choice(arg, choice, &places[..outputs]) {
                    Some(at) => places.push(at),
                    None => {
                        bad.get_or_insert(*arg);
                        break;
                    }
                }
            }
            if places.len() == args.len() {
                return Ok(places);
            }
        }
        let arg = bad.expect("one that did not fit");
        err(
            arg.value.loc,
            format!(
                "the constraint \"{}\" of inline assembly does not take this value of type '{}'",
                arg.constraint,
                self.types.name(&arg.value.ty)
            ),
        )
    }

    pub(super) fn asm(&mut self, a: &ast::AsmStmt) -> Result<()> {
        let machine = self.machine();
        let args: Vec<&ast::AsmArg> = a.outputs.iter().chain(&a.inputs).collect();
        let constraints: Vec<Constraint> =
            args.iter().map(|x| self.constraint(&x.constraint, x.value.loc)).collect::<Result<_>>()?;
        let places = self.asm_places(a, &constraints)?;
        let (clobbers, memory) = self.asm_clobbers(a, &places.iter().collect::<Vec<_>>())?;
        let mut text = match machine {
            Some(m) => self.asm_template(a, m).or_else(|e| err(a.loc, e))?,
            None => a.template.to_string(),
        };
        let mut operands: Vec<AsmOperand> = vec![];
        // The operands without a number in the text: those tied to the
        // outputs that are read, and the second registers of pairs.
        let mut hidden: Vec<AsmOperand> = vec![];
        // The outputs in registers: the operand, the place, the type.
        let mut results: Vec<(usize, LV, &Type, Written)> = vec![];
        let mut objects: Vec<Option<LV>> = vec![];
        let mut flags = String::new();
        let count = args.len();
        let half = self.half();
        // The place of the second register of each pair among the hidden
        // operands.
        let mut seconds: HashMap<usize, usize> = HashMap::new();
        // The variables that name a register, once read.
        let mut held: HashMap<(u32, T), Value> = HashMap::new();
        let in_register = |e: &Expr| match Self::uncast(e).kind {
            ExprKind::Local(id) => self.def.locals[id as usize].register.is_some().then_some(id),
            _ => None,
        };
        let registers: Vec<Option<u32>> = args.iter().map(|a| in_register(&a.value)).collect();
        for (i, (arg, at)) in a.outputs.iter().zip(&places).enumerate() {
            let ty = &arg.value.ty;
            let c = &constraints[i];
            // A variable of file scope that is a register: named in the
            // text by its name, and no register of the statement.
            if let ExprKind::Register(name) = &arg.value.kind {
                if !matches!(at, At::Register(..)) || !c.read {
                    return err(arg.value.loc, format!("the register '{name}' is an output of inline assembly"));
                }
                let sign = if machine.is_some_and(Machine::is_x86) { "%%" } else { "" };
                text = named(&text, i, &format!("{sign}{name}"));
                let nothing = self.iconst(T::I32, 0);
                operands.push(AsmOperand::In { value: nothing, place: AsmPlace::Constant(AsmConstant::ANY.into()) });
                objects.push(None);
                continue;
            }
            // The stack pointer is not written: a statement that names it
            // only says that it needs it.
            let stack = match arg.value.kind {
                ExprKind::Local(id) if matches!(at, At::Register(..)) => self.stack_register(id),
                _ => None,
            };
            let lv = if *at == At::Memory { self.asm_memory(&arg.value)? } else { self.lvalue(&arg.value)? };
            objects.push(Some(lv));
            match at {
                At::Memory => operands.push(self.asm_place(lv, c, arg.value.loc)?),
                At::Register(place, bank) => {
                    let t = self.in_bank(ty, *bank).expect("checked");
                    operands.push(AsmOperand::Out { ty: t, place: place.clone(), early: c.early });
                    if c.read {
                        let value = match stack {
                            Some(v) => self.in_register(v, t),
                            None => self.asm_load(lv, ty, t),
                        };
                        held.extend(registers[i].map(|id| ((id, t), value)));
                        hidden.push(AsmOperand::Tied { value, to: i as u32 });
                    }
                    if stack.is_none() {
                        results.push((i, lv, ty, Written::Scalar));
                    }
                }
                At::Pair(low, high) => {
                    operands.push(AsmOperand::Out { ty: half, place: low.clone(), early: c.early });
                    seconds.insert(i, hidden.len());
                    let second = (count + hidden.len()) as u32;
                    hidden.push(AsmOperand::Out { ty: half, place: high.clone(), early: c.early });
                    if c.read {
                        let (lo, hi) = self.asm_halves(lv);
                        hidden.push(AsmOperand::Tied { value: lo, to: i as u32 });
                        hidden.push(AsmOperand::Tied { value: hi, to: second });
                    }
                    results.push((i, lv, ty, Written::Pair));
                }
                At::Flag(cc) => {
                    let machine = machine.expect("a constraint of one");
                    if !ryvex_asm::is_condition(machine, cc) {
                        return err(arg.value.loc, format!("the condition '{cc}' of the flags is not known"));
                    }
                    // The bytes of a value of 32 bits are clear above it.
                    let class = if machine.is_x86() { AsmClass::Byte } else { AsmClass::Int };
                    let t = if machine.is_x86() { T::I8 } else { T::I32 };
                    operands.push(AsmOperand::Out { ty: t, place: AsmPlace::Class(class), early: false });
                    flags += &template::flag(machine, cc, i);
                    results.push((i, lv, ty, Written::Flag));
                }
                At::Constant(_) | At::Tied(_) => {
                    return err(
                        arg.value.loc,
                        "the constraint of an output of inline assembly is not one of an output",
                    );
                }
            }
        }
        // The objects of the outputs in memory that start with the value of
        // an input: written once every input is read, as one of them may
        // read the object.
        let mut starts: Vec<(LV, Value, u64, u64)> = vec![];
        for (k, arg) in a.inputs.iter().enumerate() {
            let i = a.outputs.len() + k;
            let (e, ty) = (&arg.value, &arg.value.ty);
            match &places[i] {
                At::Memory => {
                    let lv = self.asm_memory(e)?;
                    operands.push(self.asm_place(lv, &constraints[i], e.loc)?);
                }
                At::Constant(takes) => {
                    let value = self.asm_constant(e)?;
                    operands.push(AsmOperand::In { value, place: AsmPlace::Constant(takes.clone()) });
                }
                At::Register(place, bank) => {
                    let t = self.in_bank(ty, *bank).expect("checked");
                    let value = match registers[i].and_then(|id| held.get(&(id, t))) {
                        Some(&value) => value,
                        None => self.asm_value(e, t)?,
                    };
                    held.extend(registers[i].map(|id| ((id, t), value)));
                    operands.push(AsmOperand::In { value, place: place.clone() });
                }
                At::Pair(low, high) => {
                    let (lo, hi) = self.asm_input_halves(e)?;
                    operands.push(AsmOperand::In { value: lo, place: low.clone() });
                    hidden.push(AsmOperand::In { value: hi, place: high.clone() });
                }
                At::Tied(n) => match &places[*n] {
                    // The object of the output starts with the value.
                    At::Memory => {
                        let (lv, to) = (objects[*n].expect("an output"), &a.outputs[*n].value.ty);
                        if self.size(to) != self.size(ty) {
                            return err(e.loc, "an input of inline assembly tied to an output of another size");
                        }
                        let from = self.value_in_memory(e)?;
                        starts.push((lv, from, self.size(ty), self.types.align(ty).min(self.types.align(to))));
                        operands.push(self.asm_place(lv, &constraints[*n], e.loc)?);
                    }
                    At::Pair(..) => {
                        let (lo, hi) = self.asm_input_halves(e)?;
                        operands.push(AsmOperand::Tied { value: lo, to: *n as u32 });
                        let second = (count + seconds[n]) as u32;
                        hidden.push(AsmOperand::Tied { value: hi, to: second });
                    }
                    At::Register(_, bank) => {
                        let own = self.in_bank(ty, *bank);
                        let out = self.in_bank(&a.outputs[*n].value.ty, *bank).expect("checked");
                        let Some(own) = own else {
                            return err(e.loc, "an input of inline assembly does not fit the output it is tied to");
                        };
                        let mut value = self.asm_value(e, own)?;
                        // A narrower number is extended by its sign to the
                        // register; a wider one is there whole.
                        if own.is_int() && out.is_int() && own.bytes() < out.bytes() {
                            value = self.resize(value, out, ty.is_signed());
                        }
                        operands.push(AsmOperand::Tied { value, to: *n as u32 });
                    }
                    _ => return err(e.loc, "an input of inline assembly tied to an output that is not a place"),
                },
                At::Flag(_) => return err(e.loc, "the flags are no input of inline assembly"),
            }
        }
        for (lv, from, size, align) in starts {
            let to = self.lv_addr(lv);
            self.copy(to, 0, from, 0, size, align);
        }
        operands.append(&mut hidden);
        text += &flags;
        // `asm goto`: a register says where the statement went.
        let selector = operands.len();
        if !a.labels.is_empty() {
            let Some(machine) = machine else {
                return err(a.loc, "'asm goto' is not supported on this target");
            };
            if !flags.is_empty() {
                return err(a.loc, "'asm goto' with outputs in the flags is not supported");
            }
            operands.push(AsmOperand::Out { ty: T::I32, place: AsmPlace::Class(AsmClass::Int), early: false });
            text += &template::goto_end(machine, false, selector, a.labels.len());
        }
        // One whose outputs are all in memory has none in the IR, and writes.
        let volatile = a.volatile || !operands.iter().any(|o| matches!(o, AsmOperand::Out { .. }));
        let asm = Asm { template: text, intel: false, volatile, memory, anywhere: false, operands, clobbers };
        // The number of each output among those in registers.
        let numbers: HashMap<usize, u32> = asm
            .operands
            .iter()
            .enumerate()
            .filter(|(_, o)| matches!(o, AsmOperand::Out { .. }))
            .enumerate()
            .map(|(n, (i, _))| (i, n as u32))
            .collect();
        let types: Vec<T> = asm.outputs().collect();
        let whole = self.push(Inst::Asm(Box::new(asm)), types.first().copied());
        let result = |g: &mut Self, i: usize| match numbers[&i] {
            0 => whole,
            n => g.push(Inst::Result(whole, n), Some(types[n as usize])),
        };
        // The results follow the statement, before what reads them.
        let mut read = vec![];
        for (i, lv, ty, kind) in results {
            let v = result(self, i);
            let second = matches!(kind, Written::Pair).then(|| result(self, count + seconds[&i]));
            read.push((v, second, lv, ty, kind));
        }
        let gone = (!a.labels.is_empty()).then(|| result(self, selector));
        for (v, second, lv, ty, kind) in read {
            match kind {
                Written::Scalar => self.asm_store(v, lv, ty),
                Written::Flag => {
                    let v = if ty.is_pointer() { self.resize(v, T::I64, false) } else { v };
                    self.asm_store(v, lv, ty)
                }
                Written::Pair => self.asm_store_halves((v, second.expect("a pair")), lv),
            }
        }
        if let Some(gone) = gone {
            for (n, (_, label)) in a.labels.iter().enumerate() {
                let next = self.new_block();
                let to = self.label_block(label);
                let arrays = self.def.labels.get(label).map(|l| l.left());
                let leaves = arrays.is_some_and(|n| n < self.scoped.len());
                let way = if leaves { self.new_block() } else { to };
                let k = self.iconst(T::I32, n as i64 + 1);
                let c = self.icmp(ICond::Eq, gone, k);
                self.term(Term::Br(c, way, next));
                if let Some(arrays) = arrays.filter(|_| leaves) {
                    self.switch_to(way);
                    self.leave(arrays)?;
                    self.jump(to);
                }
                self.switch_to(next);
            }
        }
        Ok(())
    }

    /// The two halves of an object of two registers.
    fn asm_halves(&mut self, lv: LV) -> (Value, Value) {
        let (t, word) = (self.half(), self.word() as i64);
        let lo = self.load(t, lv.base, lv.off);
        let hi = self.load(t, lv.base, lv.off + word);
        for v in [lo, hi] {
            self.misaligned(v, t, lv.align);
        }
        (lo, hi)
    }

    fn asm_input_halves(&mut self, e: &Expr) -> Result<(Value, Value)> {
        let base = self.value_in_memory(e)?;
        Ok(self.asm_halves(LV { base, off: 0, bits: None, volatile: false, tag: TypeTag::NONE, align: 0 }))
    }

    fn asm_store_halves(&mut self, (lo, hi): (Value, Value), lv: LV) {
        let (t, word) = (self.half(), self.word() as i64);
        let s = [self.store(lo, lv.base, lv.off), self.store(hi, lv.base, lv.off + word)];
        for v in s {
            self.misaligned(v, t, lv.align);
        }
    }
}
