//! The stack protector of GCC and clang (`-fstack-protector`,
//! `-fstack-protector-strong`, `-fstack-protector-all`): a function that
//! keeps arrays in its frame, or locals whose address it gives away, copies
//! a value the C library chose at random, the canary, into its frame,
//! between its locals and what it saved; before it returns, it compares the
//! copy with the canary and calls `__stack_chk_fail` (of the C library,
//! which stops the program) when they differ: an overflow of one of its
//! arrays that reaches the return address wrote over the copy first.
//!
//! The canary is where the C library keeps it, as clang reads it
//! ([`guard`]):
//!
//! - in the block of the running thread, at `fs:0x28` on x86-64 and
//!   `gs:0x14` on i686 (Linux and Android), at 0x28 bytes from `tpidr_el0`
//!   on AArch64 Android and 0x18 bytes below `tp` on RISC-V 64 Android
//!   (the slot `TLS_SLOT_STACK_GUARD` of bionic): the function the module
//!   calls for it, [`GUARD_FUNCTION`], is written by the backend in machine
//!   code and added to the object (the `helpers` of `ryvex_x64`,
//!   `ryvex_x86`, `ryvex_a64` and `ryvex_rv64`), as the accesses of
//!   [`crate::tls`] are;
//! - elsewhere in the variable `__stack_chk_guard` of the C library
//!   (AArch64 and RISC-V 64 Linux, ARMv7 Linux and Android), read through
//!   the global offset table in code of position, as any variable of
//!   another module.
//!
//! or where the options of a kernel say it is ([`Guard::At`],
//! `-mstack-protector-guard-reg=` and the like), which a statement of
//! assembly in the function reads.
//!
//! [`protect`] adds the check to a function of the IR, after the optimizer
//! (which would keep the copy in a register): a slot for the copy, the
//! canary stored in it at the entry, and before each `ret` the canary read
//! again and compared with the copy. The backends place that slot
//! ([`guard_slot`]) above the other slots of the frame, nearest to the
//! registers saved and the return address, as clang does.
//!
//! Which functions are protected is what each level of clang protects
//! ([`Level::protects`]), from what the front-end knows of the function
//! ([`Holds`]): with `-fstack-protector`, those with an array of `char` of
//! 8 bytes or more (in a structure too) or memory taken from the stack
//! when the program runs (`alloca`, an array of variable length); with
//! `-fstack-protector-strong`, also those with any array, a structure with
//! an array, or a local whose address is taken; with
//! `-fstack-protector-all`, every function. Each function of the IR says
//! what it asks for and holds ([`ryvex_ir::Function::protect`]): ryvex-c
//! sets it from the options and its locals ([`request`]), the importer of
//! LLVM IR from the attributes `ssp`, `sspstrong` and `sspreq` and the
//! types of the `alloca`s. As clang decides it once the code is optimized,
//! after inlining, the inliner gives a caller what each callee it inlines
//! asked for and held ([`StackProtect::inlined`]), and a function whose
//! locals the optimizer removed (none of its slots is left) is not
//! protected, but with `-all` ([`protect_module`]).

use crate::{Arch, Os, Target};
use ryvex_ir::{Asm, AsmClass, AsmOperand, AsmPlace, Block, Function, ICond, Inst, Module, Term, Type, Value};

/// The function of the C library a check that fails calls: it does not
/// return.
pub const FAIL: &str = "__stack_chk_fail";

/// The variable of the C library that holds the canary, where it is not in
/// the block of the thread ([`Guard::Global`]).
pub const GUARD_SYMBOL: &str = "__stack_chk_guard";

/// The function a module calls for the canary, where it is in the block of
/// the thread ([`Guard::Thread`]): `__ryvex_stack_guard() -> i64` (`i32` on
/// i686), which the backend adds to the object.
pub const GUARD_FUNCTION: &str = "__ryvex_stack_guard";

/// What is protected: the options of GCC and clang, the attributes
/// `ssp`, `sspstrong` and `sspreq` of LLVM. Off by default (clang's, the
/// NDK's clang too: the build systems of the NDK add
/// `-fstack-protector-strong`).
pub use ryvex_ir::StackProtector as Level;

/// What a function keeps in its frame that the levels protect, as the
/// front-end sees it in its source; with the level it asks for, the
/// [`StackProtect`] of the function.
pub use ryvex_ir::{Holds, StackProtect};

/// Where a target keeps the canary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guard {
    /// In the block of the running thread: read by [`GUARD_FUNCTION`].
    Thread,
    /// In the variable [`GUARD_SYMBOL`].
    Global,
    /// Where the instructions of this text read it, into `%0` ([`Options`]).
    At(String),
}

/// `-mstack-protector-guard=` and the options that go with it, as GCC and
/// clang have them for kernels: `-reg=`, `-offset=` and `-symbol=`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub kind: Option<String>,
    pub reg: Option<String>,
    pub offset: Option<i32>,
    pub symbol: Option<String>,
}

impl Options {
    /// Where they say the canary is; `None` when they say nothing.
    pub fn guard(&self, target: Target) -> std::result::Result<Option<Guard>, String> {
        if *self == Options::default() {
            return Ok(None);
        }
        let wrong = |what: &str| Err(format!("-mstack-protector-guard{what}: not for {}", target.arch.name()));
        let reg = self.reg.as_deref();
        let kind = self.kind.as_deref();
        if kind == Some("global") {
            return Ok(Some(Guard::Global));
        }
        let at = self.offset;
        Ok(Some(Guard::At(match target.arch {
            Arch::X86_64 | Arch::I686 => {
                let long = target.arch == Arch::X86_64;
                let reg = match reg.unwrap_or(if long { "fs" } else { "gs" }) {
                    reg @ ("fs" | "gs") => reg,
                    reg => return wrong(&format!("-reg={reg}")),
                };
                if kind.is_some_and(|k| k != "tls") {
                    return wrong(&format!("={}", kind.unwrap_or_default()));
                }
                let place = match (&self.symbol, at) {
                    (Some(s), at) => format!("{s}{:+}{}", at.unwrap_or(0), if long { "(%%rip)" } else { "" }),
                    (None, at) => at.unwrap_or(if long { 0x28 } else { 0x14 }).to_string(),
                };
                format!("mov{} %%{reg}:{place}, %0", if long { "q" } else { "l" })
            }
            Arch::Aarch64 if kind == Some("sysreg") && self.symbol.is_none() => {
                let reg = reg.unwrap_or("sp_el0");
                if !reg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    return wrong(&format!("-reg={reg}"));
                }
                format!("mrs %0, {reg}\n\tldr %0, [%0, #{}]", at.unwrap_or(0))
            }
            Arch::Riscv64 | Arch::Riscv32 if kind.is_none_or(|k| k == "tls") && self.symbol.is_none() => {
                let reg = match reg.unwrap_or("tp") {
                    reg @ ("tp" | "gp") => reg,
                    reg => return wrong(&format!("-reg={reg}")),
                };
                let load = if target.arch == Arch::Riscv64 { "ld" } else { "lw" };
                format!("{load} %0, {}({reg})", at.unwrap_or(0))
            }
            _ => return wrong(&kind.map_or_else(|| "-reg".into(), |k| format!("={k}"))),
        })))
    }
}

/// The statement that reads the canary by the text of [`Guard::At`].
fn read_at(template: &str, t: Type) -> Asm {
    Asm {
        template: template.into(),
        intel: false,
        volatile: true,
        memory: false,
        anywhere: false,
        operands: vec![AsmOperand::Out { ty: t, place: AsmPlace::Class(AsmClass::Int), early: false }],
        clobbers: vec![],
    }
}

/// Where the canary of a target is, as clang reads it; `None` where RYVEX
/// has no stack protector (the targets but Linux and Android on x86-64,
/// i686, AArch64, RISC-V 64 and ARMv7).
pub fn guard(target: Target) -> Option<Guard> {
    if target.os != Os::Linux {
        return None;
    }
    match target.arch {
        Arch::X86_64 | Arch::I686 => Some(Guard::Thread),
        Arch::Aarch64 | Arch::Riscv64 if target.is_android() => Some(Guard::Thread),
        Arch::Aarch64 | Arch::Riscv64 | Arch::Armv7 => Some(Guard::Global),
        _ => None,
    }
}

/// The integer of the size of an address of the target: the type of the
/// canary.
fn word(target: Target) -> Type {
    if target.arch.pointer_bits() == 32 { Type::I32 } else { Type::I64 }
}

/// Reads the canary into the function (the instruction, in no block yet).
fn read_canary(f: &mut Function, guard: &Guard, t: Type) -> Vec<Value> {
    match guard {
        Guard::Thread => vec![f.add_inst(Inst::Call(GUARD_FUNCTION.into(), vec![], false), Some(t))],
        Guard::Global => {
            let addr = f.add_inst(Inst::Addr(GUARD_SYMBOL.into()), Some(Type::Ptr));
            vec![addr, f.add_inst(Inst::Load(addr, 0), Some(t))]
        }
        Guard::At(text) => vec![f.add_inst(Inst::Asm(Box::new(read_at(text, t))), Some(t))],
    }
}

/// Adds the check of the canary to a function that has a body: the copy in
/// a slot of its own at the entry, compared before each `ret` with the
/// canary read again; [`FAIL`] is called when they differ. Nothing for a
/// target without [`guard`].
pub fn protect(f: &mut Function, target: Target) {
    if let Some(guard) = guard(target) {
        protect_with(f, target, &guard);
    }
}

/// [`protect`], the canary being where `guard` says.
fn protect_with(f: &mut Function, target: Target, guard: &Guard) {
    let fails = |v: &Value| matches!(f.inst(*v), Inst::Call(name, ..) if name == FAIL);
    if f.blocks.is_empty() || f.blocks.iter().flat_map(|b| &b.insts).any(fails) {
        return;
    }
    let t = word(target);
    let bytes = t.bytes();
    let slot = f.add_inst(Inst::Slot { size: bytes, align: bytes }, Some(Type::Ptr));
    let mut entry = read_canary(f, guard, t);
    let canary = *entry.last().expect("the canary");
    entry.insert(0, slot);
    entry.push(f.add_inst(Inst::Store(canary, slot, 0), None));
    // After the phis and the parameters.
    let first = f.blocks[0]
        .insts
        .iter()
        .position(|&v| !matches!(f.inst(v), Inst::Phi(_) | Inst::Param(_)))
        .unwrap_or(f.blocks[0].insts.len());
    f.blocks[0].insts.splice(first..first, entry);
    let returns: Vec<Block> = f.block_ids().filter(|&b| matches!(f.block(b).term, Term::Ret(_))).collect();
    if returns.is_empty() {
        return;
    }
    let fail = f.add_block();
    let call = f.add_inst(Inst::Call(FAIL.into(), vec![], false), None);
    f.block_mut(fail).insts.push(call);
    for b in returns {
        // The `ret` and the results it sets move to a block of their own,
        // which the check goes to.
        let ok = f.add_block();
        let term = std::mem::replace(&mut f.block_mut(b).term, Term::Trap);
        let insts = std::mem::take(&mut f.block_mut(b).insts);
        let (extra, kept): (Vec<Value>, Vec<Value>) =
            insts.into_iter().partition(|&v| matches!(f.inst(v), Inst::RetExtra(..)));
        f.block_mut(ok).insts = extra;
        f.block_mut(ok).term = term;
        let mut check = read_canary(f, guard, t);
        let now = *check.last().expect("the canary");
        let copy = f.add_inst(Inst::Load(slot, 0), Some(t));
        let differ = f.add_inst(Inst::Icmp(ICond::Ne, now, copy), Some(Type::I8));
        check.extend([copy, differ]);
        let block = f.block_mut(b);
        block.insts = kept;
        block.insts.extend(check);
        block.term = Term::Br(differ, fail, ok);
    }
}

/// The slot of the copy of the canary in a function [`protect`] checked,
/// if it is one: the slot the entry block stores the canary into. The
/// backends place it above the others.
pub fn guard_slot(f: &Function) -> Option<Value> {
    let entry = f.blocks.first()?;
    entry.insts.iter().find_map(|&v| {
        let Inst::Store(value, slot, 0) = *f.inst(v) else { return None };
        if !matches!(f.inst(slot), Inst::Slot { .. }) {
            return None;
        }
        let canary = match f.inst(value) {
            Inst::Call(name, args, _) => name == GUARD_FUNCTION && args.is_empty(),
            Inst::Load(addr, 0) => matches!(f.inst(*addr), Inst::Addr(s) if s == GUARD_SYMBOL),
            // The statement of [`read_at`], or one that a program writes as
            // it is: its slot is then the first one, no more.
            Inst::Asm(asm) => **asm == read_at(&asm.template, f.value_type(value)),
            _ => false,
        };
        canary.then_some(slot)
    })
}

/// The order in which a backend places the slots of a function, by their
/// indices among `slots` (the values of its `slot` instructions, in the
/// order it lowered them): their order, but the copy of the canary
/// ([`guard_slot`]) first, which a backend that places them from its saved
/// registers down puts nearest to them. `last`: that copy last, for a
/// backend that places them up to its saved registers.
pub fn slot_order(f: &Function, slots: &[Value], last: bool) -> Vec<usize> {
    let mut order: Vec<usize> = (0..slots.len()).collect();
    if let Some(at) = guard_slot(f).and_then(|g| slots.iter().position(|&s| s == g)) {
        order.retain(|&i| i != at);
        if last {
            order.push(at);
        } else {
            order.insert(0, at);
        }
    }
    order
}

/// The values of the slots of a function by their indices, from the pairs
/// (index, value) a backend records as it lowers them.
pub fn slot_values(pairs: &[(u32, Value)]) -> Vec<Value> {
    let mut out = vec![Value(u32::MAX); pairs.len()];
    for &(k, v) in pairs {
        if let Some(at) = out.get_mut(k as usize) {
            *at = v;
        }
    }
    out
}

/// Whether a module calls [`GUARD_FUNCTION`] and does not define it: the
/// backend adds it.
pub fn needs_guard_function(module: &Module) -> bool {
    !module.defines(GUARD_FUNCTION)
        && module
            .functions
            .iter()
            .flat_map(|f| f.insts.iter())
            .any(|i| matches!(&i.inst, Inst::Call(name, ..) if name == GUARD_FUNCTION))
}

/// Why a level other than [`Level::Off`] is refused for a target where
/// [`guard`] knows of no canary.
pub fn refused(level: Level, target: Target) -> String {
    format!(
        "{}: RYVEX has a stack protector on Linux and Android for x86_64, i686, aarch64, riscv64 and armv7, not \
         for {}",
        level.option(),
        target.name()
    )
}

/// Asks for a level for every function of a module that has a body, with
/// what each holds (`holds`, by name: [`Holds::Nothing`] for a function it
/// does not know), before the optimizer: the inliner gives a caller what
/// its callees asked for and held ([`StackProtect::inlined`]), and
/// [`protect_module`] decides after it. Nothing at [`Level::Off`].
pub fn request(module: &mut Module, level: Level, holds: impl Fn(&str) -> Holds) {
    if level == Level::Off {
        return;
    }
    for f in &mut module.functions {
        if !f.blocks.is_empty() {
            f.protect = StackProtect { level, holds: holds(&f.name) };
        }
    }
}

/// Protects the functions of a module that ask for it, after the
/// optimizer: those whose level protects what they hold
/// ([`StackProtect::wanted`]) and that keep memory in their frame (a slot,
/// or memory taken from the stack when they run), but at [`Level::All`]
/// every one. Nothing for a target without [`guard`], where the attributes
/// of LLVM IR (that clang writes for Windows, for one) have no effect.
pub fn protect_module(module: &mut Module, target: Target) {
    protect_module_with(module, target, None);
}

/// [`protect_module`], the canary being where `at` says, if it does.
pub fn protect_module_with(module: &mut Module, target: Target, at: Option<&Guard>) {
    let Some(guard) = at.cloned().or_else(|| guard(target)) else { return };
    for f in &mut module.functions {
        if f.blocks.is_empty() || !f.protect.wanted() {
            continue;
        }
        let frame =
            f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Slot { .. } | Inst::Alloca(..)));
        if frame || f.protect.level == Level::All {
            protect_with(f, target, &guard);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: &str = "fn @f(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:ptr = slot 16, 4
  store v0, v1
  v2:i8 = icmp eq v0, v0
  br v2, b1, b2
b1:
  v3:i32 = load v1
  ret v3
b2:
  v4:i32 = load v1+4
  ret v4
}";

    #[test]
    fn the_guards_of_clang() {
        let android = |a| guard(Target::android(a, 21));
        let linux = |a| guard(Target::new(a, Os::Linux));
        assert_eq!(android(Arch::X86_64), Some(Guard::Thread));
        assert_eq!(android(Arch::Aarch64), Some(Guard::Thread));
        assert_eq!(android(Arch::Riscv64), Some(Guard::Thread));
        assert_eq!(android(Arch::I686), Some(Guard::Thread));
        assert_eq!(android(Arch::Armv7), Some(Guard::Global));
        assert_eq!(linux(Arch::X86_64), Some(Guard::Thread));
        assert_eq!(linux(Arch::Aarch64), Some(Guard::Global));
        assert_eq!(linux(Arch::Riscv64), Some(Guard::Global));
        assert_eq!(linux(Arch::S390x), None);
        assert_eq!(guard(Target::new(Arch::X86_64, Os::Windows)), None);
    }

    #[test]
    fn the_levels_of_clang() {
        use Holds::*;
        assert!(!Level::Off.protects(Buffers));
        assert!(Level::Basic.protects(Buffers) && !Level::Basic.protects(Arrays));
        assert!(Level::Strong.protects(Arrays) && Level::Strong.protects(Buffers) && !Level::Strong.protects(Nothing));
        assert!(Level::All.protects(Nothing));
    }

    /// Each `ret` checks the copy, which the entry stores; the module
    /// verifies and computes what it computed.
    #[test]
    fn every_return_checks_the_copy() {
        for (target, thread) in
            [(Target::android(Arch::Aarch64, 21), true), (Target::new(Arch::Armv7, Os::Linux), false)]
        {
            let mut m = ryvex_ir::parse::module(F).unwrap();
            request(&mut m, Level::Strong, |_| Holds::Arrays);
            protect_module(&mut m, target);
            let f = &m.functions[0];
            ryvex_ir::verify::function(f).unwrap();
            let slot = guard_slot(f).expect("the copy");
            assert_eq!(
                f.inst(slot),
                &Inst::Slot { size: target.arch.pointer_bits() / 8, align: target.arch.pointer_bits() / 8 }
            );
            let calls = |name: &str| {
                f.blocks
                    .iter()
                    .flat_map(|b| &b.insts)
                    .filter(|&&v| matches!(f.inst(v), Inst::Call(n, ..) if n == name))
                    .count()
            };
            assert_eq!(calls(FAIL), 1);
            assert_eq!(calls(GUARD_FUNCTION), if thread { 3 } else { 0 });
            assert_eq!(needs_guard_function(&m), thread);
            let checks = f.blocks.iter().filter(|b| matches!(b.term, Term::Br(..))).count();
            assert_eq!(checks, 3, "the branch of the function, then one check for each ret");
            // The copy first, or last.
            let slots: Vec<Value> =
                f.blocks[0].insts.iter().copied().filter(|&v| matches!(f.inst(v), Inst::Slot { .. })).collect();
            assert_eq!(slots.len(), 2);
            let at = slots.iter().position(|&s| s == slot).unwrap();
            assert_eq!(slot_order(f, &slots, false)[0], at);
            assert_eq!(slot_order(f, &slots, true)[1], at);
            // Protected once.
            let mut again = m.functions[0].clone();
            protect(&mut again, target);
            assert_eq!(m.functions[0], again);
        }
    }

    /// What the levels leave: a function without slots, but with `-all`;
    /// a target without a stack protector has none.
    #[test]
    fn what_is_protected() {
        let text = format!("{F}\nfn @g(i32) -> i32 {{\nb0:\n  v0:i32 = param 0\n  ret v0\n}}");
        let target = Target::android(Arch::X86_64, 21);
        for (level, holds, protected) in [
            (Level::Strong, Holds::Arrays, [true, false]),
            (Level::Basic, Holds::Arrays, [false, false]),
            (Level::Basic, Holds::Buffers, [true, false]),
            (Level::All, Holds::Nothing, [true, true]),
            (Level::Off, Holds::Buffers, [false, false]),
        ] {
            let mut m = ryvex_ir::parse::module(&text).unwrap();
            request(&mut m, level, |_| holds);
            protect_module(&mut m, target);
            ryvex_ir::verify::module(&m).unwrap();
            let got = [guard_slot(&m.functions[0]).is_some(), guard_slot(&m.functions[1]).is_some()];
            assert_eq!(got, protected, "{level:?} {holds:?}");
        }
        let mut m = ryvex_ir::parse::module(F).unwrap();
        request(&mut m, Level::All, |_| Holds::Arrays);
        let asked = m.clone();
        protect_module(&mut m, Target::new(Arch::S390x, Os::Linux));
        assert_eq!(m, asked);
    }

    /// What a function asks for is written and read back in the text and
    /// binary forms of the IR.
    #[test]
    fn the_request_is_in_the_ir() {
        let mut m = ryvex_ir::parse::module(F).unwrap();
        request(&mut m, Level::Basic, |_| Holds::Buffers);
        let text = m.to_string();
        assert!(text.contains("fn @f(i32) -> i32 ssp basic buffers {"), "{text}");
        assert_eq!(ryvex_ir::parse::module(&text).unwrap(), m);
        let bytes = ryvex_ir::binary::module(&m);
        assert_eq!(ryvex_ir::binary::read_module(&bytes).unwrap(), m);
        assert!(ryvex_ir::parse::module(&text.replace("basic", "most")).is_err());
    }

    /// A caller that gets a buffer by inlining asks for what its callee
    /// asked for; a caller without a level keeps none.
    #[test]
    fn inlining_carries_the_request() {
        let p = |level, holds| StackProtect { level, holds };
        assert_eq!(
            p(Level::Basic, Holds::Nothing).inlined(p(Level::Basic, Holds::Buffers)),
            p(Level::Basic, Holds::Buffers)
        );
        assert_eq!(
            p(Level::Basic, Holds::Arrays).inlined(p(Level::Strong, Holds::Nothing)),
            p(Level::Strong, Holds::Arrays)
        );
        assert_eq!(
            p(Level::All, Holds::Nothing).inlined(p(Level::Strong, Holds::Arrays)),
            p(Level::All, Holds::Arrays)
        );
        assert_eq!(p(Level::Off, Holds::Nothing).inlined(p(Level::All, Holds::Buffers)), p(Level::Off, Holds::Buffers));
        for code in 0..12 {
            assert_eq!(StackProtect::from_code(code).unwrap().code(), code);
        }
        assert_eq!(StackProtect::from_code(12), None);
    }
}
