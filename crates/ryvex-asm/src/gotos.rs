//! The statements that may jump to labels of the program (`asm goto`).
//!
//! In the IR, such a statement gives the number of the place it went to,
//! which the code after it compares (see [`crate::template::goto_end`]):
//! every pass sees a value, and no instruction with several ends. Where a
//! block ends so, and nothing else reads the number, a backend makes of the
//! statement an instruction that leaves its block: its labels are those of
//! the blocks, `nop` is all that is left of a branch that a kernel turns on
//! by writing another instruction there, and no register is taken.
//!
//! The places of the blocks are known once the code is written, and the size
//! of the statement may depend on them: the function is written again until
//! nothing moves ([`Gotos::settled`]).

use crate::statement::{Statement, Target, prepare};
use crate::template::{goto_end, goto_label};
use crate::{Code, Machine};
use ryvex_ir::{Asm, AsmOperand, Block, Function, Inst, Term, Type, Value};

/// A block whose end is a statement that jumps.
#[derive(Clone, Debug, PartialEq)]
pub struct Goto {
    pub statement: Value,
    /// The comparison of its result, which the statement replaces.
    pub compared: Option<Value>,
    /// Without what gives the result.
    pub asm: Asm,
    /// The operand that was the result.
    pub selector: usize,
    /// Where the code goes on past the end of the statement.
    pub next: Block,
    /// The block of each of its labels.
    pub labels: Vec<Block>,
}

impl Goto {
    /// The statement ready for a backend, without a result.
    pub fn prepare(&self, target: &Target, f: &Function) -> Result<Statement, String> {
        let Inst::Asm(whole) = f.inst(self.statement) else { unreachable!("a statement") };
        Ok(prepare(target, f, whole)?.leaving(&self.asm.template))
    }
}

/// The text of a statement before what gives its result, the operand that is
/// the result, and the number of its labels.
fn parts(machine: Machine, asm: &Asm) -> Option<(&str, usize, usize)> {
    if !asm.is_goto() {
        return None;
    }
    let labels = (0..).take_while(|&n| asm.template.contains(&format!("\n{}:", goto_label(n)))).count();
    (0..asm.operands.len()).find_map(|n| {
        let text = asm.template.strip_suffix(&goto_end(machine, asm.intel, n, labels))?;
        Some((text, n, labels))
    })
}

/// The end of the block `b` of `f`, if it is such a statement: what is after
/// it in the block may as well be computed before. `uses` says how many times
/// each value of the function is read.
pub fn at_end(machine: Machine, f: &Function, b: Block, uses: &[u32]) -> Option<Goto> {
    let block = f.block(b);
    let (compared, read) = match block.term {
        Term::Br(c, ..) => match *f.inst(c) {
            Inst::Icmp(_, x, _) if uses[c.index()] == 1 => (Some(c), x),
            _ => return None,
        },
        Term::Switch(x, ..) => (None, x),
        _ => return None,
    };
    let Inst::Asm(asm) = f.inst(read) else { return None };
    let at = block.insts.iter().rposition(|&v| v == read).filter(|_| uses[read.index()] == 1)?;
    let after = &block.insts[at + 1..];
    if compared.is_some_and(|c| !after.contains(&c)) || !after.iter().all(|&v| f.inst(v).is_pure()) {
        return None;
    }
    let (text, selector, labels) = parts(machine, asm)?;
    let outputs = asm.operands.iter().filter(|o| matches!(o, AsmOperand::Out { .. })).count();
    if outputs != 1
        || !matches!(asm.operands[selector], AsmOperand::Out { ty: Type::I32, .. })
        || asm.operands.iter().any(|o| matches!(o, AsmOperand::Tied { .. }))
    {
        return None;
    }
    let to = |n: u64| match &block.term {
        Term::Br(c, yes, no) => {
            let Inst::Icmp(cond, _, k) = f.inst(*c) else { unreachable!("found above") };
            let Inst::Iconst(k) = f.inst(*k) else { return None };
            Some(if cond.eval(Type::I32, n, *k) { *yes } else { *no })
        }
        Term::Switch(_, cases, default) => Some(cases.iter().find(|c| c.0 == n).map_or(*default, |c| c.1)),
        _ => unreachable!("found above"),
    };
    let next = to(0)?;
    let labels = (1..=labels as u64).map(to).collect::<Option<_>>()?;
    let asm = Asm { template: text.into(), ..(**asm).clone() };
    Some(Goto { statement: read, compared, asm, selector, next, labels })
}

/// Where the blocks and the statements that jump were the last time the
/// function was written, and what is written this time.
#[derive(Clone, Debug, Default)]
pub struct Gotos {
    blocks: Vec<usize>,
    /// The size of each statement, and whether its labels are after it, each
    /// a jump to the block: where an instruction does not reach that far.
    before: Vec<(usize, bool)>,
    now: Vec<(usize, bool)>,
}

impl Gotos {
    /// The bytes of the next one, at the offset `base` of the function, as
    /// [`Statement::encode`] gives them. A statement never gets smaller than
    /// it was, so that the function takes its last form.
    pub fn encode(
        &mut self,
        statement: &Statement,
        labels: &[usize],
        base: u32,
        slot: &dyn Fn(Value) -> (u8, i64),
    ) -> Result<Code, String> {
        let (size, mut far) = self.before.get(self.now.len()).copied().unwrap_or_default();
        let distances: Vec<i64> =
            labels.iter().map(|&b| self.blocks.get(b).map_or(0, |&at| at as i64 - i64::from(base))).collect();
        let near = if far { None } else { statement.encode_to(base, slot, &distances, false).ok() };
        let mut code = match near {
            Some(code) => code,
            None => {
                far = true;
                statement.encode_to(base, slot, &distances, true)?
            }
        };
        statement.fill(&mut code.bytes, size);
        self.now.push((code.bytes.len(), far));
        Ok(code)
    }

    /// Whether what is written is where it was the last time, with the
    /// blocks at `blocks` now; if not, the function is to be written again.
    pub fn settled(&mut self, blocks: &[usize]) -> bool {
        let now = std::mem::take(&mut self.now);
        let same = now.is_empty() || now == self.before && blocks == self.blocks;
        self.before = now;
        self.blocks = blocks.to_vec();
        same
    }
}
