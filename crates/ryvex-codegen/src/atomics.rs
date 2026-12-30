//! The atomic operations of [`crate::threads`], in the functions that ask
//! for them: on x86-64 and AArch64, a call of `__ryvex_atomic_add_8` and
//! the like becomes the instructions themselves, a statement of assembly
//! that reads and writes any memory, as the call may. The registers of the
//! function live across it, and a function that only counts references
//! keeps no frame for it.
//!
//! The functions stay for what takes their address, for those that have no
//! instructions here ([`crate::threads::CAS_16`], the barriers), and for the
//! other targets.

use crate::Arch;
use crate::threads::{atomic_of_name, atomics};
use ryvex_ir::{Asm, AsmClass, AsmOperand, AsmPlace, CastOp, Function, Inst, Module, Term, Type, Value};
use std::borrow::Cow;

/// Whether the calls of the atomic operations are made in place, those of
/// the weaker orders (`put` and `order`) among them.
pub fn in_place(arch: Arch) -> bool {
    matches!(arch, Arch::X86_64 | Arch::Aarch64)
}

/// The functions of [`atomics`] that the object of a module needs, once its
/// functions went through [`inline`].
pub fn left(module: &Module, arch: Arch) -> Vec<String> {
    let mut names = atomics(module);
    if in_place(arch) && !names.is_empty() {
        let taken = |name: &str| {
            let is = |i: &Inst| matches!(i, Inst::Addr(s) if s == name);
            module.functions.iter().flat_map(|f| &f.insts).any(|i| is(&i.inst))
        };
        names.retain(|name| atomic_of_name(name).is_none() || taken(name));
    }
    names
}

/// The functions of [`crate::threads`] that a whole program needs: those the
/// module names, but the atomic operations that are in place.
pub fn needed(module: &Module, arch: Arch) -> Vec<String> {
    let left = left(module, arch);
    let mut names = crate::threads::needed(module);
    names.retain(|name| atomic_of_name(name).is_none() || left.contains(name));
    names
}

/// The function with its atomic operations in place. The names are those of
/// the backend: a program that defines one of them has a name it may not
/// use.
pub fn inline(f: &Function, arch: Arch) -> Cow<'_, Function> {
    let operation = |v: Value| match f.inst(v) {
        Inst::Call(name, args, false) => atomic_of_name(name).map(|(op, size)| (op, size, args)),
        _ => None,
    };
    if !in_place(arch) || !f.blocks.iter().flat_map(|b| &b.insts).any(|&v| operation(v).is_some()) {
        return Cow::Borrowed(f);
    }
    // Which values are read, and the type of what says that a value was
    // written, where something reads it.
    let mut read = vec![false; f.insts.len()];
    let mut wrote: Vec<Option<Type>> = vec![None; f.insts.len()];
    for b in &f.blocks {
        for &v in &b.insts {
            match *f.inst(v) {
                Inst::Result(of, 1) => wrote[of.index()] = f.ty(v),
                ref inst => inst.for_each_arg(|a| read[a.index()] = true),
            }
        }
        if let Some(a) = b.term.arg() {
            read[a.index()] = true;
        }
    }
    let mut g = f.clone();
    // The value of 64 bits of each narrower one.
    let mut whole: Vec<Option<Value>> = vec![None; f.insts.len()];
    for b in f.block_ids() {
        let calls: Vec<(usize, Value)> = f.block(b).insts.iter().copied().enumerate().collect();
        for (at, v) in calls.into_iter().rev() {
            let Some((op, size, args)) = operation(v) else { continue };
            let what = Operation { op, size, args, read: read[v.index()], wrote: wrote[v.index()] };
            let (template, operands) = match arch {
                Arch::X86_64 => what.x86_64(f),
                _ => what.aarch64(),
            };
            let value = operands.iter().find_map(|o| if let AsmOperand::Out { ty, .. } = o { Some(*ty) } else { None });
            // (`anywhere`: its text is known.)
            let (intel, clobbers) = (false, vec![]);
            let asm = Asm { template, intel, volatile: true, memory: true, anywhere: true, operands, clobbers };
            let data = &mut g.insts[v.index()];
            (data.inst, data.ty) = (Inst::Asm(Box::new(asm)), value);
            if read[v.index()] && value != Some(Type::I64) {
                let wide = g.add_inst(Inst::Cast(CastOp::Zext, v), Some(Type::I64));
                whole[v.index()] = Some(wide);
                let insts = &mut g.block_mut(b).insts;
                let results = f.block(b).insts[at + 1..].iter().take_while(|&&r| matches!(f.inst(r), Inst::Result(..)));
                insts.insert(at + 1 + results.count(), wide);
            }
            // It unwinds nowhere.
            if let Term::Invoke(next, _) = f.block(b).term
                && f.invoke_call(b) == Some(v)
            {
                g.block_mut(b).term = Term::Jump(next);
            }
        }
    }
    let of = |v: &mut Value| {
        if let Some(Some(wide)) = whole.get(v.index()) {
            *v = *wide;
        }
    };
    for (i, data) in g.insts.iter_mut().enumerate() {
        if i < f.insts.len() && !matches!(data.inst, Inst::Result(..)) {
            data.inst.map_args(of);
        }
    }
    for b in &mut g.blocks {
        b.term.map_arg(of);
    }
    Cow::Owned(g)
}

/// A call to replace.
struct Operation<'a> {
    op: &'a str,
    size: u32,
    args: &'a [Value],
    /// Whether the value from before is read.
    read: bool,
    /// The type of the second result of `cas`, read.
    wrote: Option<Type>,
}

fn int(value: Value) -> AsmOperand {
    AsmOperand::In { value, place: AsmPlace::Class(AsmClass::Int) }
}

fn out(ty: Type, early: bool) -> AsmOperand {
    AsmOperand::Out { ty, place: AsmPlace::Class(AsmClass::Int), early }
}

impl Operation<'_> {
    fn at(&self) -> AsmOperand {
        AsmOperand::Mem { addr: self.args[0], offset: 0 }
    }

    /// The type of the memory it reads and writes.
    fn ty(&self) -> Type {
        match self.size {
            1 => Type::I8,
            2 => Type::I16,
            4 => Type::I32,
            _ => Type::I64,
        }
    }

    /// The text and the operands on x86-64. A store is an exchange, and a
    /// load no more than one: the order of the whole program then is that of
    /// the instructions.
    fn x86_64(&self, f: &Function) -> (String, Vec<AsmOperand>) {
        // The suffix of the instruction, and the letter of the register.
        let (s, r) = match self.size {
            1 => ("b", "b"),
            2 => ("w", "w"),
            4 => ("l", "k"),
            _ => ("q", ""),
        };
        let old = || out(self.ty(), false);
        let tied = |value| AsmOperand::Tied { value, to: 0 };
        match self.op {
            "fence" => ("mfence".into(), vec![]),
            "load" => {
                let text = match self.size {
                    1 => "movzbl %1, %k0",
                    2 => "movzwl %1, %k0",
                    4 => "movl %1, %k0",
                    _ => "movq %1, %0",
                };
                (text.into(), vec![old(), self.at()])
            }
            // Loads and stores are in order but for a load after a store.
            "order" => (String::new(), vec![]),
            "put" => (format!("mov{s} %{r}1, %0"), vec![self.at(), int(self.args[1])]),
            "store" | "swap" => (format!("xchg{s} %{r}0, %1"), vec![old(), self.at(), tied(self.args[1])]),
            "add" if !self.read => {
                // The bits of the operation alone, as a number of 32 bits.
                let constant = match *f.inst(self.args[1]) {
                    Inst::Iconst(k) => Some((k as i64) << (64 - 8 * self.size) >> (64 - 8 * self.size)),
                    _ => None,
                };
                match constant.and_then(|k| i32::try_from(k).ok()) {
                    Some(k) => (format!("lock add{s} ${k}, %0"), vec![self.at()]),
                    None => (format!("lock add{s} %{r}1, %0"), vec![self.at(), int(self.args[1])]),
                }
            }
            "add" => (format!("lock xadd{s} %{r}0, %1"), vec![old(), self.at(), tied(self.args[1])]),
            _ => {
                let rax = AsmOperand::Out { ty: self.ty(), place: AsmPlace::Fixed("rax".into()), early: false };
                let mut text = format!("lock cmpxchg{s} %{r}3, %1");
                let mut operands = vec![rax, self.at(), tied(self.args[1]), int(self.args[2])];
                if self.wrote.is_some() {
                    // After the others, which keep their numbers; the bits
                    // above its type are cleared as those of any output.
                    text += "\n\tsete %b4";
                    operands.push(out(Type::I8, true));
                }
                (text, operands)
            }
        }
    }

    /// The text and the operands on AArch64: `ldar` and `stlr`, and for the
    /// others the loops of the exclusive accesses, as every processor has
    /// them.
    fn aarch64(&self) -> (String, Vec<AsmOperand>) {
        let (s, r) = match self.size {
            1 => ("b", "w"),
            2 => ("h", "w"),
            4 => ("", "w"),
            _ => ("", "x"),
        };
        let old = || out(self.ty(), true);
        let status = || out(Type::I32, true);
        match self.op {
            "fence" | "order" => ("dmb ish".into(), vec![]),
            "load" => (format!("ldar{s} %{r}0, %1"), vec![out(self.ty(), false), self.at()]),
            "store" | "put" => (format!("stlr{s} %{r}1, %0"), vec![self.at(), int(self.args[1])]),
            "swap" => (
                format!("1:\tldaxr{s} %{r}0, %2\n\tstlxr{s} %w1, %{r}3, %2\n\tcbnz %w1, 1b"),
                vec![old(), status(), self.at(), int(self.args[1])],
            ),
            "add" => (
                format!("1:\tldaxr{s} %{r}0, %3\n\tadd %{r}2, %{r}0, %{r}4\n\tstlxr{s} %w1, %{r}2, %3\n\tcbnz %w1, 1b"),
                vec![old(), status(), old(), self.at(), int(self.args[1])],
            ),
            _ => {
                let extend = match self.size {
                    1 => ", uxtb",
                    2 => ", uxth",
                    _ => "",
                };
                let set = if self.wrote.is_some() { "\n2:\tcset %w1, eq" } else { "\n2:" };
                (
                    format!(
                        "1:\tldaxr{s} %{r}0, %2\n\tcmp %{r}0, %{r}3{extend}\n\tb.ne 2f\n\t\
                         stlxr{s} %w1, %{r}4, %2\n\tcbnz %w1, 1b{set}"
                    ),
                    vec![
                        old(),
                        out(self.wrote.unwrap_or(Type::I32), true),
                        self.at(),
                        int(self.args[1]),
                        int(self.args[2]),
                    ],
                )
            }
        }
    }
}
