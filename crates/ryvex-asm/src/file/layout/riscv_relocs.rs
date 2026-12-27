//! The values and the relocations of RISC-V. The linker may make the code
//! shorter there: a relocation is to a symbol, never to a place counted from
//! the start of a section; and a distance over what may change is one that
//! the linker writes, by two relocations, `ADD` and `SUB`.

use super::{Base, Content, Layout, Target};
use crate::riscv::{Field, relocation};
use crate::source::{Expr, FixKind, Item, Result, Tree, write_known};

const PCREL_32: u32 = 57;
const RELAX: u32 = 51;
const SET_ULEB128: u32 = 60;
const SUB_ULEB128: u32 = 61;

impl Layout<'_> {
    /// The distance from a place of a section to what an expression names,
    /// when nothing may change it. `loose`: how many pieces before that
    /// place may get shorter.
    fn distance(&self, section: usize, at: usize, loose: u32, e: &Expr) -> Result<Option<i64>> {
        let near = self.near(&Expr { how: None, ..e.clone() }, section)?;
        let known = near.filter(|(_, mark)| mark.is_some_and(|m| m.loose == loose));
        Ok(known.map(|(l, _)| l - at as i64))
    }

    /// What a relocation to an expression is to, and the number to add.
    fn target(&self, e: &Expr) -> Result<(Target, i64)> {
        let Some(name) = &e.plus else { return Ok((Target::None, e.number)) };
        Ok(match self.symbol(name)? {
            (None, n) => (Target::None, n.wrapping_add(e.number)),
            (Some(Base::Symbol(other)), n) => (Target::Symbol(other.to_string()), n.wrapping_add(e.number)),
            // A section by its name has no other one.
            (Some(Base::Section(s)), n) if self.mark(name).is_none() => (Target::Section(s), n.wrapping_add(e.number)),
            _ => (Target::Symbol(name.clone()), e.number),
        })
    }

    pub(super) fn fix_riscv(
        &self,
        section: usize,
        out: &mut Content,
        at: usize,
        kind: FixKind,
        e: &Expr,
        loose: u32,
    ) -> Result<()> {
        let FixKind::Riscv(field, may_change) = kind else { return self.data_riscv(out, at, kind, e) };
        let mut write = |value: i64| write_known(&mut out.bytes, at, FixKind::Riscv(field, false), value, 0);
        if e.minus.is_some() {
            return Err("a distance cannot be written there".into());
        }
        match e.how {
            Some("hi" | "lo") if !may_change => {
                if let (Target::None, n) = self.target(e)? {
                    return write(n);
                }
            }
            None if field.is_jump() && !may_change => {
                if let Some(d) = self.distance(section, at, loose, e)? {
                    return write(d);
                }
            }
            Some("pcrel_hi") if !may_change => {
                if let Some(d) = self.distance(section, at, loose, e)? {
                    return write(d);
                }
            }
            Some("pcrel_lo") => {
                // The number is that of the `auipc` at the label.
                let label = e.plus.as_deref().expect("read so");
                let mark = self.mark(label).ok_or_else(|| format!("the label {label} is not in this file"))?;
                let items = self.items[mark.section].iter().skip(mark.item);
                let next = items.map(|i| i.0).find(|i| !matches!(i, Item::Label(_)));
                let upper = match next {
                    Some(Item::Bytes(_, fixes)) => fixes.iter().find(|f| f.at == 0).map(|f| (f.kind, &f.value)),
                    _ => None,
                };
                let Some((FixKind::Riscv(Field::High, changes), value)) = upper else {
                    return Err("%pcrel_lo is not of the label of an auipc".into());
                };
                if value.how == Some("pcrel_hi")
                    && !changes
                    && let Some(d) = self.distance(mark.section, mark.at as usize, mark.loose, value)?
                {
                    return write(d);
                }
            }
            _ => {}
        }
        let number = relocation(field, e.how).ok_or_else(|| self.no_relocation(kind, e))?;
        let (target, addend) = self.target(e)?;
        out.relocs.push((at as u64, number, target, addend));
        if may_change && field != Field::Align {
            out.relocs.push((at as u64, RELAX, Target::None, 0));
        }
        Ok(())
    }

    /// A number of data, of `.eh_frame` too.
    fn data_riscv(&self, out: &mut Content, at: usize, kind: FixKind, e: &Expr) -> Result<()> {
        if e.how.is_some() {
            return Err(self.no_relocation(kind, e));
        }
        let here = e.minus.as_deref() == Some(".#here");
        let (target, addend) = self.target(e)?;
        let Some(minus) = e.minus.as_ref().filter(|_| !here) else {
            let number = match (kind, here) {
                (FixKind::Abs(4), true) => PCREL_32,
                (_, true) => return Err(self.no_relocation(kind, e)),
                _ if target == Target::None => return write_known(&mut out.bytes, at, kind, addend, at as i64),
                (FixKind::Abs(4), _) => 1,
                (FixKind::Abs(8), _) if self.asm.machine.word() == 8 => 2,
                _ => return Err(self.no_relocation(kind, e)),
            };
            out.relocs.push((at as u64, number, target, addend));
            return Ok(());
        };
        let (less, taken) = self.target(&Expr { plus: Some(minus.clone()), ..Expr::default() })?;
        if less == Target::None {
            let value = Expr { minus: None, number: e.number.wrapping_sub(taken), ..e.clone() };
            return self.data_riscv(out, at, kind, &value);
        }
        let Some(plus) = &e.plus else {
            return Err(format!("the symbol {minus} is taken away from a number"));
        };
        // A distance that nothing changes is a number.
        if let ((Some(Base::Section(a)), x), (Some(Base::Section(b)), y)) = (self.symbol(plus)?, self.symbol(minus)?)
            && a == b
            && self.mark(plus).map(|m| m.loose) == self.mark(minus).map(|m| m.loose)
            && matches!(kind, FixKind::Abs(_))
        {
            let value = x.wrapping_sub(y).wrapping_add(e.number);
            return write_known(&mut out.bytes, at, kind, value, at as i64);
        }
        let (add, sub) = match kind {
            FixKind::Abs(1) => (33, 37),
            FixKind::Abs(2) => (34, 38),
            FixKind::Abs(4) => (35, 39),
            FixKind::Abs(8) => (36, 40),
            FixKind::Step(0) => (53, 52),
            FixKind::Step(1) => (54, 37),
            FixKind::Step(2) => (55, 38),
            FixKind::Step(4) => (56, 39),
            _ => return Err(self.no_relocation(kind, e)),
        };
        out.relocs.push((at as u64, add, target, addend));
        out.relocs.push((at as u64, sub, less, taken));
        Ok(())
    }

    /// A distance over what may change, in LEB128.
    pub(super) fn leb_riscv(&self, out: &mut Content, value: &Tree, signed: bool, size: usize) -> Result<()> {
        let e = self.asm.src.linear(value)?;
        let (Some(_), Some(minus), None, false) = (&e.plus, &e.minus, e.how, signed) else {
            return self.settled(value).map(|_| ());
        };
        let at = out.bytes.len() as u64;
        let (target, addend) = self.target(&e)?;
        let (less, taken) = self.target(&Expr { plus: Some(minus.clone()), ..Expr::default() })?;
        out.relocs.push((at, SET_ULEB128, target, addend));
        out.relocs.push((at, SUB_ULEB128, less, taken));
        out.bytes.extend(super::leb(self.number(value)?, false, size));
        Ok(())
    }
}
