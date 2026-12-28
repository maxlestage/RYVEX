//! The assembly a crate has out of its functions: `global_asm!`, and the
//! functions that are assembly alone (`#[unsafe(naked)]`), of which rustc
//! writes the symbol, the section and the end around the text they give.
//!
//! The assembler of RYVEX makes an object of the whole, which is joined to
//! that of the crate: each sees the symbols of the other, local ones too.
//!
//! `asm!` in a function is a statement of the IR ([`ryvex_ir::Asm`]), whose
//! registers the assembler chooses in the backend: the classes of rustc
//! become those of the IR, and its text that of GNU C. What the assembler
//! does not know is said when the crate is compiled, and traps if reached.

use rustc_abi::Align;
use rustc_ast::{InlineAsmOptions, InlineAsmTemplatePiece};
use rustc_codegen_ssa::common::asm_const_ptr_clean;
use rustc_codegen_ssa::common::asm_const_to_str;
use rustc_codegen_ssa::traits::{AsmCodegenMethods, GlobalAsmOperandRef};
use rustc_middle::mir::interpret::Scalar;
use rustc_middle::mir::{BasicBlock, ConstValue, InlineAsmOperand};
use rustc_middle::ty::{self, Instance};
use rustc_span::Span;
use rustc_target::asm::{
    AArch64InlineAsmRegClass, InlineAsmRegClass, InlineAsmRegOrRegClass, RiscVInlineAsmRegClass, X86InlineAsmRegClass,
};
use ryvex_asm::Machine;
use ryvex_asm::assign::{self, Pool, Reg};
use ryvex_asm::file::{self, Options};
use ryvex_asm::object::Object;
use ryvex_asm::statement;
use ryvex_asm::template;
use ryvex_ir::{Asm, AsmClass, AsmOperand, AsmPlace, Inst, Lane, Term, Type, Value};

use crate::abi::{Repr, repr};
use crate::context::ModuleCx;
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

impl<'tcx> AsmCodegenMethods<'tcx> for ModuleCx<'tcx> {
    /// Adds a text to the assembly of the crate, its operands written in it.
    fn codegen_global_asm(
        &mut self,
        template: &[InlineAsmTemplatePiece],
        operands: &[GlobalAsmOperandRef<'tcx>],
        options: InlineAsmOptions,
        _line_spans: &[Span],
        // The assembler reads all the instructions it knows.
        _target_features: &[String],
    ) {
        let intel = self.machine().is_some_and(Machine::is_x86) && !options.contains(InlineAsmOptions::ATT_SYNTAX);
        let mut text = String::new();
        for piece in template {
            match piece {
                InlineAsmTemplatePiece::String(s) => text.push_str(s),
                InlineAsmTemplatePiece::Placeholder { operand_idx, .. } => {
                    let operand = self.global_operand(&operands[*operand_idx]);
                    text.push_str(&operand);
                }
            }
        }
        let (before, after) = if intel { (".intel_syntax noprefix\n", ".att_syntax\n") } else { ("", "") };
        self.assembly.push_str(&format!("{before}{text}\n{after}"));
    }

    fn mangled_name(&self, instance: Instance<'tcx>) -> String {
        self.symbol(instance)
    }
}

impl<'tcx> ModuleCx<'tcx> {
    /// The machine whose assembly RYVEX reads for the target, if any.
    pub fn machine(&self) -> Option<Machine> {
        Machine::of(self.arch)
    }

    /// An operand of `global_asm!` or `naked_asm!`: a number, or a symbol,
    /// which the assembly alone may use.
    fn global_operand(&mut self, operand: &GlobalAsmOperandRef<'tcx>) -> String {
        let (symbol, offset) = match *operand {
            GlobalAsmOperandRef::Const { value: Scalar::Int(value), ty } => {
                return asm_const_to_str(rustc_span::DUMMY_SP, value, self.layout(ty));
            }
            GlobalAsmOperandRef::Const { value: Scalar::Ptr(pointer, _), .. } => {
                let (provenance, offset) = pointer.prov_and_relative_offset();
                (self.alloc_symbol(provenance.alloc_id()), offset.bytes())
            }
            GlobalAsmOperandRef::SymThreadLocalStatic { def_id } => (self.symbol(Instance::mono(self.tcx, def_id)), 0),
        };
        self.keep(&symbol);
        if offset == 0 { symbol } else { format!("{symbol}+{offset}") }
    }

    /// Keeps a symbol that the text of an assembly names, and nothing else
    /// may.
    fn keep(&mut self, symbol: &str) {
        if !self.module.used.iter().any(|u| u.symbol == symbol) {
            self.module.used.push(ryvex_ir::Used { symbol: symbol.into(), retain: false });
        }
    }
}

/// The object of a crate with that of its assembly, if it has any.
pub fn joined(machine: Option<Machine>, assembly: &str, object: Vec<u8>) -> Result<Vec<u8>, String> {
    if assembly.is_empty() {
        return Ok(object);
    }
    let machine = machine.ok_or("no assembler for this target")?;
    let options = Options { part: true, ..Options::default() };
    let mut part = file::assemble(machine, assembly, "global assembly", &options).map_err(|faults| {
        let lines: Vec<String> = faults.iter().map(|f| f.to_string()).collect();
        lines.join("\n")
    })?;
    part.join(Object::read(&object, machine)?)?;
    part.finish()?;
    part.write()
}

/// The two kinds of registers.
#[derive(Clone, Copy, PartialEq)]
enum Bank {
    Int,
    Vector,
}

/// Where the registers of an operand are.
struct Home {
    place: AsmPlace,
    bank: Bank,
    /// The letter of GNU C for the operand written without a modifier.
    letter: Option<char>,
}

/// The registers of rustc; an error for those that RYVEX gives no value to.
fn home(machine: Machine, reg: InlineAsmRegOrRegClass) -> Result<Home, String> {
    let class = |class, bank, letter| Ok(Home { place: AsmPlace::Class(class), bank, letter });
    let reg = match reg {
        InlineAsmRegOrRegClass::Reg(reg) => {
            let name = reg.name();
            let name = name.as_ref();
            // The high half of a register of 16 bits is not one of its own
            // to the assembler.
            let high = machine.is_x86() && matches!(name, "ah" | "bh" | "ch" | "dh");
            let bank = match assign::register(machine, name).filter(|_| !high) {
                Some(Reg::Int(_)) => Bank::Int,
                Some(Reg::Vector(_)) => Bank::Vector,
                None => return Err(format!("a value in the register {name}")),
            };
            return Ok(Home { place: AsmPlace::Fixed(name.into()), bank, letter: None });
        }
        InlineAsmRegOrRegClass::RegClass(class) => class,
    };
    match reg {
        InlineAsmRegClass::X86(X86InlineAsmRegClass::reg) => class(AsmClass::Int, Bank::Int, Some('q')),
        InlineAsmRegClass::X86(X86InlineAsmRegClass::reg_abcd) => class(AsmClass::Byte, Bank::Int, Some('q')),
        InlineAsmRegClass::X86(X86InlineAsmRegClass::reg_byte) => class(AsmClass::Int, Bank::Int, Some('b')),
        InlineAsmRegClass::X86(X86InlineAsmRegClass::xmm_reg) => class(AsmClass::Vector, Bank::Vector, Some('x')),
        InlineAsmRegClass::X86(X86InlineAsmRegClass::ymm_reg) => class(AsmClass::Vector, Bank::Vector, Some('t')),
        InlineAsmRegClass::AArch64(AArch64InlineAsmRegClass::reg) => class(AsmClass::Int, Bank::Int, Some('x')),
        InlineAsmRegClass::AArch64(AArch64InlineAsmRegClass::vreg) => class(AsmClass::Vector, Bank::Vector, None),
        InlineAsmRegClass::AArch64(AArch64InlineAsmRegClass::vreg_low16) => {
            class(AsmClass::VectorLow, Bank::Vector, None)
        }
        InlineAsmRegClass::RiscV(RiscVInlineAsmRegClass::reg) => class(AsmClass::Int, Bank::Int, None),
        InlineAsmRegClass::RiscV(RiscVInlineAsmRegClass::freg) => class(AsmClass::Vector, Bank::Vector, None),
        other => Err(format!("a value in a register of the class {}", other.name())),
    }
}

/// The letter of GNU C for a modifier of rustc.
fn letter(machine: Machine, bank: Bank, modifier: char) -> Option<char> {
    Some(match (machine.is_x86(), bank, modifier) {
        (true, Bank::Int, 'l') => 'b',
        (true, Bank::Int, 'h') => 'h',
        (true, Bank::Int, 'x') => 'w',
        (true, Bank::Int, 'e') => 'k',
        (true, Bank::Int, 'r') => 'q',
        (true, Bank::Vector, 'x') => 'x',
        (true, Bank::Vector, 'y') => 't',
        (false, _, m) if machine == Machine::Aarch64 => m,
        _ => return None,
    })
}

/// The registers of a statement when it is read here, to know whether the
/// assembler takes it: a backend has its own.
fn pool(machine: Machine) -> Pool<'static> {
    const X86: [u8; 14] = [0, 1, 2, 6, 7, 8, 9, 10, 11, 3, 12, 13, 14, 15];
    const ARM: [u8; 26] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28];
    const RISCV: [u8; 26] =
        [10, 11, 12, 13, 14, 15, 16, 17, 5, 6, 7, 28, 29, 30, 31, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
    const VECTORS: [u8; 32] = {
        let mut all = [0; 32];
        let mut n = 0;
        while n < 32 {
            all[n] = n as u8;
            n += 1;
        }
        all
    };
    match machine {
        Machine::X86_64 | Machine::I686 => Pool { ints: &X86, vectors: &VECTORS[..16] },
        Machine::Aarch64 => Pool { ints: &ARM, vectors: &VECTORS },
        Machine::Riscv64 | Machine::Riscv32 => Pool { ints: &RISCV, vectors: &VECTORS },
    }
}

/// An operand of rustc in the text.
enum Written {
    /// The one of the statement of this number, and its letter.
    Operand(usize, Bank, Option<char>),
    Text(String),
    /// One without a value, that no text names.
    Nothing,
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// `asm!`: a statement of the IR, then the block it goes to. An error
    /// says what is not supported of it.
    pub fn lower_asm(
        &mut self,
        template: &[InlineAsmTemplatePiece],
        operands: &[InlineAsmOperand<'tcx>],
        options: InlineAsmOptions,
        targets: &[BasicBlock],
    ) -> Result<(), String> {
        let machine = self.cx.machine().ok_or("no assembler for this target")?;
        if options.contains(InlineAsmOptions::MAY_UNWIND) {
            return Err("may_unwind".into());
        }
        let intel = machine.is_x86() && !options.contains(InlineAsmOptions::ATT_SYNTAX);
        let mut list: Vec<AsmOperand> = vec![];
        let mut clobbers: Vec<String> = vec![];
        let mut written = vec![];
        // The place each output is to be written to.
        let mut outputs: Vec<Option<PlaceRef<'tcx>>> = vec![];
        let mut labels = vec![];
        for op in operands {
            written.push(match op {
                InlineAsmOperand::In { reg, value } => {
                    let home = home(machine, *reg)?;
                    let value = self.codegen_operand(value);
                    let ty = asm_type(value.layout.size.bytes(), home.bank)?;
                    let value = self.asm_in(value, ty);
                    list.push(AsmOperand::In { value, place: home.place });
                    Written::Operand(list.len() - 1, home.bank, home.letter)
                }
                InlineAsmOperand::Out { reg: InlineAsmRegOrRegClass::Reg(reg), place: None, .. } => {
                    clobbers.push(reg.name().into_owned());
                    Written::Nothing
                }
                InlineAsmOperand::Out { reg, late, place } => {
                    let home = home(machine, *reg)?;
                    let place = place.map(|p| self.codegen_place(p));
                    let ty = match &place {
                        Some(p) => asm_type(p.layout.size.bytes(), home.bank)?,
                        None if home.letter == Some('b') => Type::I8,
                        None if home.bank == Bank::Int => Type::I64,
                        None => Type::F64,
                    };
                    list.push(AsmOperand::Out { ty, place: home.place, early: !late });
                    outputs.push(place);
                    Written::Operand(list.len() - 1, home.bank, home.letter)
                }
                InlineAsmOperand::InOut { reg, late, in_value, out_place } => {
                    let home = home(machine, *reg)?;
                    let value = self.codegen_operand(in_value);
                    let place = out_place.map(|p| self.codegen_place(p));
                    let ty = asm_type(value.layout.size.bytes(), home.bank)?;
                    if place.is_some_and(|p| p.layout.size != value.layout.size) {
                        return Err("an output of another size than the input in its register".into());
                    }
                    let value = self.asm_in(value, ty);
                    list.push(AsmOperand::Out { ty, place: home.place, early: !late });
                    outputs.push(place);
                    let to = list.len() - 1;
                    list.push(AsmOperand::Tied { value, to: to as u32 });
                    Written::Operand(to, home.bank, home.letter)
                }
                InlineAsmOperand::Const { value } => {
                    let constant = value.const_.eval(self.tcx, self.cx.typing_env(), value.span);
                    let Ok(ConstValue::Scalar(scalar)) = constant else {
                        return Err("a constant that is no scalar".into());
                    };
                    let scalar = asm_const_ptr_clean(self.tcx, scalar);
                    let operand = GlobalAsmOperandRef::Const { value: scalar, ty: value.const_.ty() };
                    Written::Text(self.cx.global_operand(&operand))
                }
                InlineAsmOperand::SymFn { value } => {
                    let ty::FnDef(def_id, args) = *value.const_.ty().kind() else {
                        return Err("a symbol that is no function".into());
                    };
                    let args = args.no_bound_vars().ok_or("a function with bound variables")?;
                    let env = self.cx.typing_env();
                    let instance = Instance::expect_resolve(self.tcx, env, def_id, args, value.span);
                    let symbol = self.cx.symbol(instance);
                    self.cx.keep(&symbol);
                    Written::Text(symbol)
                }
                InlineAsmOperand::SymStatic { def_id } => {
                    let symbol = self.cx.symbol(Instance::mono(self.tcx, *def_id));
                    self.cx.keep(&symbol);
                    Written::Text(symbol)
                }
                InlineAsmOperand::Label { target_index } => {
                    labels.push(targets[*target_index]);
                    Written::Text(template::goto_label(labels.len() - 1))
                }
            });
        }
        let mut text = String::new();
        for piece in template {
            match piece {
                InlineAsmTemplatePiece::String(s) => text.push_str(&escaped(s, intel)),
                InlineAsmTemplatePiece::Placeholder { operand_idx, modifier, .. } => match &written[*operand_idx] {
                    Written::Operand(n, bank, default) => {
                        let m = match modifier {
                            // A vector of AArch64 is `v0` without a letter.
                            Some('v') if machine == Machine::Aarch64 => None,
                            Some(m) => Some(letter(machine, *bank, *m).ok_or(format!("the modifier {m}"))?),
                            None => *default,
                        };
                        text.push('%');
                        text.extend(m);
                        text.push_str(&n.to_string());
                    }
                    Written::Text(t) => text.push_str(&escaped(t, false)),
                    Written::Nothing => return Err("the name of a register without a value".into()),
                },
            }
        }
        let first_label = list.len();
        if !labels.is_empty() {
            // A register says where the statement went.
            text += &template::goto_end(machine, intel, first_label, labels.len());
            list.push(AsmOperand::Out { ty: Type::I32, place: AsmPlace::Class(AsmClass::Int), early: false });
        }
        let has_outputs = list.iter().any(|o| matches!(o, AsmOperand::Out { .. }));
        let asm = Asm {
            template: text,
            intel,
            volatile: !options.contains(InlineAsmOptions::PURE) || !has_outputs,
            memory: !options.contains(InlineAsmOptions::NOMEM),
            anywhere: false,
            operands: list,
            clobbers,
        };
        let (pool, by_name) = (pool(machine), machine == Machine::X86_64);
        let target = statement::Target { machine, pool, reserved: &[], frame: true, symbols: true, by_name };
        statement::prepare(&target, &self.func, &asm)?;

        let types: Vec<Type> = asm.outputs().collect();
        let whole = self.push(Inst::Asm(Box::new(asm)), types.first().copied());
        // The results follow the statement, before what reads them.
        let values: Vec<Value> = (0..types.len())
            .map(|n| if n == 0 { whole } else { self.push(Inst::Result(whole, n as u32), Some(types[n])) })
            .collect();
        for (&v, place) in values.iter().zip(&outputs) {
            if let Some(place) = place {
                self.asm_out(v, *place);
            }
        }
        // The first target is where the end of the text goes, if it does.
        let after = match targets.first() {
            Some(&to) if !options.contains(InlineAsmOptions::NORETURN) => Some(self.block(to)),
            _ => None,
        };
        if labels.is_empty() {
            self.term(after.map_or(Term::Trap, Term::Jump));
            return Ok(());
        }
        let after = match after {
            Some(b) => b,
            // The blocks that nothing gives a terminator trap.
            None => {
                let (from, b) = (self.cur, self.new_block());
                self.switch_to(b);
                self.term(Term::Trap);
                self.switch_to(from);
                b
            }
        };
        let cases = labels.iter().enumerate().map(|(n, &to)| (n as u64 + 1, self.block(to))).collect();
        self.term(Term::Switch(*values.last().expect("the selector"), cases, after));
        Ok(())
    }

    /// The value of an operand as the type of its register.
    fn asm_in(&mut self, op: OpRef<'tcx>, ty: Type) -> Value {
        if let OpVal::Imm(v) = op.val
            && !ty.is_vector()
        {
            return self.bitcast(v, ty);
        }
        let slot = self.alloca(u64::from(ty.bytes()).max(op.layout.size.bytes()), 16);
        self.store_operand_aligned(op, slot, op.layout.align.min(SIXTEEN));
        self.load_aligned(ty, slot, 0, SIXTEEN)
    }

    /// Writes what a statement left in a register to its place.
    fn asm_out(&mut self, v: Value, place: PlaceRef<'tcx>) {
        let size = place.layout.size.bytes();
        let ty = self.ty(v);
        match repr(place.layout) {
            Repr::Scalar(t) if !ty.is_vector() => {
                let v = self.bitcast(v, t);
                self.store_aligned(v, place.ptr, 0, place.align);
            }
            _ if u64::from(ty.bytes()) == size => self.store_aligned(v, place.ptr, 0, place.align),
            _ => {
                let slot = self.alloca(ty.bytes().into(), 16);
                self.store(v, slot, 0);
                self.memcpy_aligned(place.ptr, place.align, slot, SIXTEEN, size);
            }
        }
    }
}

const SIXTEEN: Align = match Align::from_bytes(16) {
    Ok(a) => a,
    Err(_) => panic!("a power of two"),
};

/// The type of the IR for a value of so many bytes in a register.
fn asm_type(size: u64, bank: Bank) -> Result<Type, String> {
    Ok(match (bank, size) {
        (Bank::Int, 1) => Type::I8,
        (Bank::Int, 2) => Type::I16,
        (Bank::Int, 4) => Type::I32,
        (Bank::Int, 8) => Type::I64,
        (Bank::Vector, 1..=4) => Type::F32,
        (Bank::Vector, 8) => Type::F64,
        (Bank::Vector, 16) => Type::Vector(Lane::I64),
        (Bank::Vector, 32) if ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::AVX) => {
            Type::Wide(Lane::I64)
        }
        _ => return Err(format!("a value of {size} bytes in a register")),
    })
}

/// A piece of the text of rustc as GNU C writes it: a percent sign and the
/// braces twice. In the syntax of Intel, a number may come after a dollar
/// that says nothing, as for LLVM.
fn escaped(text: &str, intel: bool) -> String {
    let text = if intel { template::without_dollars(text) } else { text.to_string() };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%%"),
            '{' | '|' | '}' => out.extend(['%', c]),
            c => out.push(c),
        }
    }
    out
}
