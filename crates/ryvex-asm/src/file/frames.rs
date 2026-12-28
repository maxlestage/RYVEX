//! The directives `.cfi_...`, and the section `.eh_frame` they make: how
//! to go back from each place of a function to the one that called it.

use super::{Assembler, Draft, Spot, directives};
use crate::Machine;
use crate::riscv::names;
use crate::source::{Expr, FixKind, Item, Result, split_operands};

/// What changes in the frame at a place.
#[derive(Clone, Debug, PartialEq)]
enum Change {
    /// The frame is that of a register and a distance, or one of them alone.
    Cfa(u32, i64),
    CfaRegister(u32),
    CfaOffset(i64),
    /// Where a register is saved, from the frame.
    Saved(u32, i64),
    /// Its value is an address, from the frame.
    Value(u32, i64),
    Restored(u32),
    Undefined(u32),
    Same(u32),
    InRegister(u32, u32),
    Remember,
    Restore,
    /// Operations as their bytes.
    Bytes(Vec<u8>),
}

/// A function between `.cfi_startproc` and `.cfi_endproc`.
#[derive(Debug)]
struct Frame {
    spot: Spot,
    section: usize,
    /// The labels of its start and of its end.
    start: String,
    end: String,
    /// The changes, each after a label.
    changes: Vec<(String, Change)>,
    personality: Option<(u8, Expr)>,
    data: Option<(u8, Expr)>,
    signal: bool,
    /// Its return addresses are signed with the second key (AArch64).
    second_key: bool,
    returns: u32,
    /// The distance of the frame now, and those remembered.
    offset: i64,
    remembered: Vec<i64>,
}

#[derive(Default)]
pub struct Frames {
    done: Vec<Frame>,
    open: Option<Frame>,
    count: u32,
    /// `.cfi_sections` without `.eh_frame`.
    none: bool,
}

impl Frames {
    /// At the end of the text.
    pub fn check(&self) -> Result<()> {
        if self.open.is_some() { Err(".cfi_startproc without its .cfi_endproc".into()) } else { Ok(()) }
    }
}

/// The columns of a machine: that of the return address, the register of
/// the stack and its distance to the frame as a function starts, what the
/// distances of saved registers are counted in.
struct Columns {
    returns: u32,
    stack: u32,
    offset: i64,
    data: i64,
    code: u64,
}

fn columns(machine: Machine) -> Columns {
    match machine {
        Machine::X86_64 => Columns { returns: 16, stack: 7, offset: 8, data: -8, code: 1 },
        Machine::I686 => Columns { returns: 8, stack: 4, offset: 4, data: -4, code: 1 },
        Machine::Aarch64 => Columns { returns: 30, stack: 31, offset: 0, data: -8, code: 4 },
        Machine::Riscv64 => Columns { returns: 1, stack: 2, offset: 0, data: -8, code: 1 },
        Machine::Riscv32 => Columns { returns: 1, stack: 2, offset: 0, data: -4, code: 1 },
    }
}

/// The number DWARF gives to a register.
fn register(machine: Machine, name: &str) -> Option<u32> {
    let name = name.trim().trim_start_matches('%').to_ascii_lowercase();
    if let Ok(n) = name.parse() {
        return Some(n);
    }
    const SEGMENTS: [&str; 6] = ["es", "cs", "ss", "ds", "fs", "gs"];
    let of = |list: &[&str]| list.iter().position(|r| *r == name).map(|n| n as u32);
    let numbered =
        |prefix: &str, count: u32| name.strip_prefix(prefix).and_then(|n| n.parse::<u32>().ok()).filter(|n| *n < count);
    match machine {
        Machine::X86_64 => of(&["rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp"])
            .or_else(|| numbered("r", 16).filter(|n| *n >= 8))
            .or_else(|| numbered("xmm", 16).map(|n| n + 17))
            .or_else(|| numbered("xmm", 32).map(|n| n + 51))
            .or((name == "rip").then_some(16))
            .or(matches!(&*name, "rflags" | "eflags").then_some(49))
            .or_else(|| of(&SEGMENTS).map(|n| n + 50))
            .or_else(|| of(&["fs.base", "gs.base"]).map(|n| n + 58)),
        Machine::I686 => of(&["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags"])
            .or_else(|| numbered("xmm", 8).map(|n| n + 21))
            .or_else(|| of(&SEGMENTS).map(|n| n + 40)),
        Machine::Aarch64 => match name.as_str() {
            "sp" | "wsp" => Some(31),
            "lr" => Some(30),
            "fp" => Some(29),
            _ => numbered("x", 31)
                .or_else(|| numbered("w", 31))
                .or_else(|| ["v", "d", "q", "s", "h", "b"].iter().find_map(|p| numbered(p, 32)).map(|n| n + 64)),
        },
        Machine::Riscv64 | Machine::Riscv32 => names::integer(&name).or_else(|| names::float(&name).map(|n| n + 32)),
    }
}

fn uleb(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn sleb(mut n: i64, out: &mut Vec<u8>) {
    while !(-64..64).contains(&n) {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8 & 0x7f);
}

/// The bytes of an operation, `data` what the distances are counted in.
fn encode(change: &Change, data: i64, out: &mut Vec<u8>) -> Result<()> {
    let factored = |n: i64| {
        if n % data == 0 { Ok(n / data) } else { Err(format!("a place that is not a multiple of {}", -data)) }
    };
    match change {
        Change::Cfa(r, n) if *n >= 0 => {
            out.push(0x0c);
            uleb((*r).into(), out);
            uleb(*n as u64, out);
        }
        Change::Cfa(r, n) => {
            out.push(0x12);
            uleb((*r).into(), out);
            sleb(factored(*n)?, out);
        }
        Change::CfaRegister(r) => {
            out.push(0x0d);
            uleb((*r).into(), out);
        }
        Change::CfaOffset(n) if *n >= 0 => {
            out.push(0x0e);
            uleb(*n as u64, out);
        }
        Change::CfaOffset(n) => {
            out.push(0x13);
            sleb(factored(*n)?, out);
        }
        Change::Saved(r, n) => {
            let n = factored(*n)?;
            if n < 0 {
                out.push(0x11);
                uleb((*r).into(), out);
                sleb(n, out);
            } else {
                match u8::try_from(*r).ok().filter(|r| *r < 64) {
                    Some(r) => out.push(0x80 | r),
                    None => {
                        out.push(0x05);
                        uleb((*r).into(), out);
                    }
                }
                uleb(n as u64, out);
            }
        }
        Change::Value(r, n) => {
            let n = factored(*n)?;
            out.push(if n < 0 { 0x15 } else { 0x14 });
            uleb((*r).into(), out);
            if n < 0 { sleb(n, out) } else { uleb(n as u64, out) }
        }
        Change::Restored(r) => match u8::try_from(*r).ok().filter(|r| *r < 64) {
            Some(r) => out.push(0xc0 | r),
            None => {
                out.push(0x06);
                uleb((*r).into(), out);
            }
        },
        Change::Undefined(r) | Change::Same(r) => {
            out.push(if matches!(change, Change::Same(_)) { 0x08 } else { 0x07 });
            uleb((*r).into(), out);
        }
        Change::InRegister(r, other) => {
            out.push(0x09);
            uleb((*r).into(), out);
            uleb((*other).into(), out);
        }
        Change::Remember => out.push(0x0a),
        Change::Restore => out.push(0x0b),
        Change::Bytes(b) => out.extend_from_slice(b),
    }
    Ok(())
}

impl Assembler<'_> {
    pub fn frame_directive(&mut self, word: &str, args: &str) -> Result<()> {
        let operands = split_operands(args);
        let machine = self.machine;
        let own = columns(machine);
        let register = |i: usize| {
            let name = operands.get(i).ok_or("a register is missing")?;
            register(machine, name).ok_or_else(|| format!("{name} is no register for .cfi"))
        };
        let number = |a: &Self, i: usize| a.src.number(operands.get(i).ok_or("a number is missing")?);
        let count = |n: usize| {
            if operands.len() == n { Ok(()) } else { Err(format!("{n} operands are wanted")) }
        };
        match word {
            ".cfi_sections" => {
                if operands.iter().any(|o| !matches!(*o, ".eh_frame" | ".debug_frame")) {
                    return Err("a section that is not known here".into());
                }
                // Debuggers read .eh_frame as well.
                self.frames.none = !operands.contains(&".eh_frame") && !operands.contains(&".debug_frame");
                return Ok(());
            }
            ".cfi_startproc" => {
                if self.frames.open.is_some() {
                    return Err("the function before has no .cfi_endproc".into());
                }
                let simple = match operands[..] {
                    [] => false,
                    ["simple"] => true,
                    _ => return Err("only the word simple may follow".into()),
                };
                let start = self.mark();
                let changes = if simple {
                    vec![]
                } else {
                    let mut c = vec![(start.clone(), Change::Cfa(own.stack, own.offset))];
                    if machine.is_x86() {
                        c.push((start.clone(), Change::Saved(own.returns, -own.offset)));
                    }
                    c
                };
                self.frames.open = Some(Frame {
                    spot: self.spot,
                    section: self.now.0,
                    start,
                    end: String::new(),
                    changes,
                    personality: None,
                    data: None,
                    signal: false,
                    second_key: false,
                    returns: own.returns,
                    offset: if simple { 0 } else { own.offset },
                    remembered: vec![],
                });
                return Ok(());
            }
            _ => {}
        }
        let mark = self.mark();
        let now = self.now.0;
        let frame = self.frames.open.as_ref().ok_or("no .cfi_startproc before it")?;
        if frame.section != now {
            return Err("not in the section of its .cfi_startproc".into());
        }
        let frame_offset = frame.offset;
        let change = match word {
            ".cfi_endproc" => {
                let mut frame = self.frames.open.take().expect("open");
                frame.end = mark;
                if !self.frames.none {
                    self.frames.done.push(frame);
                }
                return Ok(());
            }
            ".cfi_personality" | ".cfi_lsda" => {
                let how = number(self, 0)?;
                let value = if how == 0xff {
                    None
                } else {
                    count(2)?;
                    let known = matches!(how & 0x70, 0 | 0x10) && matches!(how & 15, 0 | 2 | 3 | 4 | 10 | 11 | 12);
                    if !known || !(0..=255).contains(&how) {
                        return Err(format!("the encoding {how:#x} is not known"));
                    }
                    Some((how as u8, self.src.expr(operands[1])?))
                };
                let frame = self.frames.open.as_mut().expect("open");
                *if word == ".cfi_lsda" { &mut frame.data } else { &mut frame.personality } = value;
                return Ok(());
            }
            ".cfi_signal_frame" => {
                self.frames.open.as_mut().expect("open").signal = true;
                return Ok(());
            }
            ".cfi_b_key_frame" if machine == Machine::Aarch64 => {
                self.frames.open.as_mut().expect("open").second_key = true;
                return Ok(());
            }
            ".cfi_return_column" => {
                self.frames.open.as_mut().expect("open").returns = register(0)?;
                return Ok(());
            }
            ".cfi_def_cfa" => {
                count(2)?;
                Change::Cfa(register(0)?, number(self, 1)?)
            }
            ".cfi_def_cfa_register" => {
                count(1)?;
                Change::CfaRegister(register(0)?)
            }
            ".cfi_def_cfa_offset" => {
                count(1)?;
                Change::CfaOffset(number(self, 0)?)
            }
            ".cfi_adjust_cfa_offset" => {
                count(1)?;
                Change::CfaOffset(frame_offset + number(self, 0)?)
            }
            ".cfi_offset" => {
                count(2)?;
                Change::Saved(register(0)?, number(self, 1)?)
            }
            ".cfi_rel_offset" => {
                count(2)?;
                Change::Saved(register(0)?, number(self, 1)? - frame_offset)
            }
            ".cfi_val_offset" => {
                count(2)?;
                Change::Value(register(0)?, number(self, 1)?)
            }
            ".cfi_restore" | ".cfi_undefined" | ".cfi_same_value" => {
                if operands.is_empty() {
                    return Err("a register is missing".into());
                }
                let frame = self.frames.open.as_mut().expect("open");
                for i in 0..operands.len() {
                    let r = register(i)?;
                    let change = match word {
                        ".cfi_restore" => Change::Restored(r),
                        ".cfi_undefined" => Change::Undefined(r),
                        _ => Change::Same(r),
                    };
                    frame.changes.push((mark.clone(), change));
                }
                return Ok(());
            }
            ".cfi_register" => {
                count(2)?;
                Change::InRegister(register(0)?, register(1)?)
            }
            ".cfi_remember_state" => {
                self.frames.open.as_mut().expect("open").remembered.push(frame_offset);
                Change::Remember
            }
            ".cfi_restore_state" => {
                let frame = self.frames.open.as_mut().expect("open");
                frame.offset = frame.remembered.pop().ok_or("no .cfi_remember_state before it")?;
                Change::Restore
            }
            ".cfi_escape" => {
                let mut bytes = vec![];
                for o in &operands {
                    let n = self.src.number(o)?;
                    bytes.push(u8::try_from(n).map_err(|_| format!("{o} is no byte"))?);
                }
                Change::Bytes(bytes)
            }
            ".cfi_negate_ra_state" if machine == Machine::Aarch64 => Change::Bytes(vec![0x2d]),
            _ => return Err(format!("the directive {word} is not known to the assembler of RYVEX")),
        };
        // A mistake in it is told here.
        encode(&change, own.data, &mut vec![])?;
        let frame = self.frames.open.as_mut().expect("open");
        if let Change::Cfa(_, n) | Change::CfaOffset(n) = change {
            frame.offset = n;
        }
        frame.changes.push((mark, change));
        Ok(())
    }

    /// A label of this place, for the frames alone.
    fn mark(&mut self) -> String {
        self.frames.count += 1;
        let name = format!(".#c{}", self.frames.count);
        self.src.items.push(Item::Label(name.clone()));
        name
    }

    /// Writes `.eh_frame` after all the text is read, `at` the places of
    /// the labels. The linker may change the distance of two places of
    /// different `runs`.
    pub fn write_frames(
        &mut self,
        at: &dyn Fn(&str) -> i64,
        runs: &dyn Fn(&str) -> u32,
    ) -> std::result::Result<(), (Spot, String)> {
        let frames = std::mem::take(&mut self.frames.done);
        if frames.is_empty() {
            return Ok(());
        }
        let own = columns(self.machine);
        let index = match self.sections.iter().position(|s| s.name == ".eh_frame") {
            Some(i) => i,
            None => self.section(Draft { ..directives::by_name(self.machine, ".eh_frame") }),
        };
        let word = self.machine.word();
        self.sections[index].align = self.sections[index].align.max(word.into());
        let start = self.subsection(index, 0);
        self.go(start);
        self.src.items.push(Item::Align { to: word, fill: Some(vec![0]), max: u32::MAX, apart: false });
        // The first operations of functions, that others share: what makes
        // them alike, the operations, their place.
        type Common = (Option<(u8, Expr)>, Option<u8>, bool, bool, u32, Vec<Change>);
        let mut shared: Vec<(Common, usize)> = vec![];
        let mut place = 0;
        let last = frames.len() - 1;
        for (n, frame) in frames.into_iter().enumerate() {
            self.spot = frame.spot;
            let fail = |e: String| (frame.spot, e);
            let from = at(&frame.start);
            let alike = |c: &Common| {
                c.0 == frame.personality
                    && c.1 == frame.data.as_ref().map(|d| d.0)
                    && (c.2, c.3, c.4) == (frame.signal, frame.second_key, frame.returns)
                    && c.5.len() <= frame.changes.len()
                    && c.5.iter().zip(&frame.changes).all(|(a, b)| *a == b.1 && at(&b.0) == from)
            };
            let (common, first) = match shared.iter().find(|s| alike(&s.0)) {
                Some((c, first)) => (*first, c.5.len()),
                None => {
                    let head: Vec<Change> = frame
                        .changes
                        .iter()
                        .take_while(|c| at(&c.0) == from && !matches!(c.1, Change::Remember | Change::Bytes(_)))
                        .map(|c| c.1.clone())
                        .collect();
                    let mut b = Entry::default();
                    b.bytes.extend([0; 8]);
                    b.bytes.push(1);
                    b.bytes.push(b'z');
                    if frame.personality.is_some() {
                        b.bytes.push(b'P');
                    }
                    if frame.data.is_some() {
                        b.bytes.push(b'L');
                    }
                    b.bytes.push(b'R');
                    if frame.signal {
                        b.bytes.push(b'S');
                    }
                    if frame.second_key {
                        b.bytes.push(b'B');
                    }
                    b.bytes.push(0);
                    uleb(own.code, &mut b.bytes);
                    sleb(own.data, &mut b.bytes);
                    b.bytes.push(frame.returns as u8);
                    // The length of what follows, up to the operations.
                    let size = |how: u8| encoded_size(how, word);
                    let length =
                        1 + frame.personality.as_ref().map_or(0, |p| 1 + size(p.0)) + usize::from(frame.data.is_some());
                    uleb(length as u64, &mut b.bytes);
                    if let Some((how, value)) = &frame.personality {
                        b.bytes.push(*how);
                        b.address(*how, value, word);
                    }
                    if let Some((how, _)) = &frame.data {
                        b.bytes.push(*how);
                    }
                    // The addresses: 4 bytes, from their own place.
                    b.bytes.push(0x1b);
                    for c in &head {
                        encode(c, own.data, &mut b.bytes).map_err(fail)?;
                    }
                    let own_place = place;
                    place += b.finish(self, 4);
                    let len = head.len();
                    let kind = frame.data.as_ref().map(|d| d.0);
                    let key = (frame.personality.clone(), kind, frame.signal, frame.second_key, frame.returns, head);
                    shared.push((key, own_place));
                    (own_place, len)
                }
            };
            let mut b = Entry::default();
            b.bytes.extend([0; 4]);
            b.bytes.extend_from_slice(&((place + 4 - common) as u32).to_le_bytes());
            let start = Expr { plus: Some(frame.start.clone()), ..Expr::default() };
            b.address(0x1b, &start, word);
            let size = u32::try_from(at(&frame.end) - from).map_err(|_| fail("a function too large".into()))?;
            if runs(&frame.start) == runs(&frame.end) {
                b.bytes.extend_from_slice(&size.to_le_bytes());
            } else {
                b.distance(4, FixKind::Abs(4), &frame.start, &frame.end);
            }
            uleb(frame.data.as_ref().map_or(0, |d| encoded_size(d.0, word)) as u64, &mut b.bytes);
            if let Some((how, value)) = &frame.data {
                b.address(*how, value, word);
            }
            let mut now = from;
            let mut last_mark = &frame.start;
            for (mark, change) in &frame.changes[first..] {
                let to = at(mark);
                let steps = (to - now) as u64 / own.code;
                now = to;
                let loose = runs(last_mark) != runs(mark);
                let since = std::mem::replace(&mut last_mark, mark);
                match steps {
                    _ if loose => {
                        // The linker writes the number.
                        let (code, size) = match steps {
                            0..64 => (0x40, 0),
                            64..256 => (2, 1),
                            256..65536 => (3, 2),
                            _ => (4, 4),
                        };
                        if size > 0 {
                            b.bytes.push(code);
                        }
                        b.distance(size.max(1), FixKind::Step(size as u8), since, mark);
                        if size == 0 {
                            *b.bytes.last_mut().expect("just added") = code;
                        }
                    }
                    0 => {}
                    1..64 => b.bytes.push(0x40 | steps as u8),
                    64..256 => b.bytes.extend([2, steps as u8]),
                    256..65536 => {
                        b.bytes.push(3);
                        b.bytes.extend_from_slice(&(steps as u16).to_le_bytes());
                    }
                    _ => {
                        b.bytes.push(4);
                        b.bytes.extend_from_slice(&(steps as u32).to_le_bytes());
                    }
                }
                encode(change, own.data, &mut b.bytes).map_err(fail)?;
            }
            // The last one fills the section up to its alignment.
            let to = if n == last { word as usize } else { 4 };
            let end = (place + b.bytes.len()).next_multiple_of(to);
            b.bytes.resize(end - place, 0);
            place += b.finish(self, 4);
        }
        Ok(())
    }
}

/// The bytes of an address encoded as `how` says.
fn encoded_size(how: u8, word: u32) -> usize {
    match how & 7 {
        0 => word as usize,
        2 => 2,
        3 => 4,
        _ => 8,
    }
}

/// An entry of the section being written.
#[derive(Default)]
struct Entry {
    bytes: Vec<u8>,
    fixes: Vec<(usize, FixKind, Expr)>,
}

impl Entry {
    fn address(&mut self, how: u8, value: &Expr, word: u32) {
        let mut value = value.clone();
        if how & 0x70 == 0x10 {
            value.minus = Some(".#here".into());
        }
        let size = encoded_size(how, word);
        self.fixes.push((self.bytes.len(), FixKind::Abs(size as u8), value));
        self.bytes.resize(self.bytes.len() + size, 0);
    }

    /// The distance from a place to another, in `size` bytes.
    fn distance(&mut self, size: usize, kind: FixKind, from: &str, to: &str) {
        let value = Expr { plus: Some(to.into()), minus: Some(from.into()), ..Expr::default() };
        self.fixes.push((self.bytes.len(), kind, value));
        self.bytes.resize(self.bytes.len() + size, 0);
    }

    /// Writes its length and puts it in the current section; gives its
    /// size.
    fn finish(mut self, a: &mut Assembler, to: usize) -> usize {
        self.bytes.resize(self.bytes.len().next_multiple_of(to), 0);
        let size = self.bytes.len();
        self.bytes[..4].copy_from_slice(&(size as u32 - 4).to_le_bytes());
        let fixes = self.fixes.into_iter().map(|(at, kind, value)| crate::source::Fix { at, kind, value });
        a.src.bytes(self.bytes, fixes.collect());
        a.settle(false);
        size
    }
}
