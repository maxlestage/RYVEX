//! What a body of the C convention is written again as: the same program with
//! few locals, and its values on the operand stack.
//!
//! [`crate::func`] gives a local to every value. An engine that compiles
//! quickly keeps all of them in the frame of the function, clears them at
//! each call and moves them at each branch: with the thousands of values of
//! an interpreter or of a parser that costs more than the program. So the
//! body is read back as what it is, nested constructs around lists of
//! statements whose operands are expressions, then:
//!
//! 1. a branch to where the code goes anyway is left out, a branch alone in
//!    an `if` becomes a `br_if`, and a `block` that nothing leaves is opened;
//! 2. a local that holds a constant, or another local that does not change,
//!    is replaced by it ([`replace`]);
//! 3. an expression goes to where its value is read when that is the only
//!    place, or stays there as a `local.tee` when it is the first one, if
//!    nothing between the two changes what it reads or sees what it does
//!    ([`Stack`]); what is read nowhere is left out;
//! 4. the locals never live at the same time share one ([`share`]), those of
//!    a copy first, and the most read have the shortest numbers.
//!
//! An expression only ever moves later, never before a branch, an access or
//! a call that was before it. What the IR says is not defined (a division by
//! zero in a program of LLVM IR, an access out of the memory) may so stop
//! the program later, or not at all where the value is not read.

use crate::encode::{ValType, op, sleb, uleb};
use ryvex_codegen::CodeReloc;
use std::collections::{BTreeMap, HashMap};

/// What follows an opcode.
#[derive(Clone, Debug, PartialEq)]
enum Imm {
    None,
    /// A local, or a global the module has.
    Index(u32),
    /// The integer of `i32.const` and `i64.const`.
    Int(i64),
    /// The bytes of a float.
    Bytes(Vec<u8>),
    /// The logarithm of the alignment, and the offset.
    Memory(u32, u32),
    /// The operation after the prefix, and the memories it names.
    Prefixed(u32, Vec<u8>),
    /// A reference to the module, by its number, and the byte after it.
    Reloc(u32, Option<u8>),
    /// The construct a branch leaves, or goes to the start of.
    Label(u32),
    Labels(Vec<u32>),
}

/// An instruction and what computes its operands, evaluated in this order.
#[derive(Clone, Debug, PartialEq)]
struct Node {
    op: u8,
    imm: Imm,
    args: Vec<Node>,
}

#[derive(Debug)]
enum Item {
    /// A statement: what leaves nothing on the operand stack. The locals are
    /// those of the results of a call that has several, the last first.
    Do(Node, Vec<Option<u32>>),
    Block(u32, Vec<Item>),
    Loop(u32, Vec<Item>),
    If(Node, Vec<Item>, Vec<Item>),
}

/// The operands an instruction takes, and whether it gives a value; `None`
/// for those the backend does not write in an expression.
fn arity(o: u8) -> Option<(usize, bool)> {
    Some(match o {
        op::UNREACHABLE | op::BR => (0, false),
        op::BR_IF | op::BR_TABLE | op::DROP | op::LOCAL_SET | op::GLOBAL_SET => (1, false),
        op::SELECT => (3, true),
        op::LOCAL_GET | op::GLOBAL_GET | op::MEMORY_SIZE => (0, true),
        op::LOCAL_TEE | op::MEMORY_GROW => (1, true),
        op::I32_CONST..=op::F64_CONST => (0, true),
        0x28..=0x35 => (1, true),
        0x36..=0x3e => (2, false),
        op::I32_EQZ | op::I64_EQZ => (1, true),
        0x46..=0x66 => (2, true),
        0x67..=0x69 | 0x79..=0x7b | 0x8b..=0x91 | 0x99..=0x9f => (1, true),
        0x6a..=0xa6 => (2, true),
        0xa7..=0xc4 => (1, true),
        _ => return None,
    })
}

// ---- Reading ----

struct Reader<'a> {
    code: &'a [u8],
    at: usize,
    relocs: &'a [CodeReloc],
    /// The number of the next reference.
    reloc: usize,
    /// The operands and the results of the calls, by the offset of the
    /// opcode.
    calls: &'a HashMap<u32, (u32, u32)>,
    results: usize,
    labels: Vec<u32>,
    next_label: u32,
    /// The labels of the `if`, which no branch of the backend goes to.
    ifs: Vec<u32>,
}

/// What ended a list of statements.
#[derive(PartialEq)]
enum Ended {
    Else,
    End,
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.code.get(self.at)?;
        self.at += 1;
        Some(b)
    }

    fn uleb(&mut self) -> Option<u32> {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return u32::try_from(v).ok();
            }
            if shift > 35 {
                return None;
            }
        }
    }

    fn sleb(&mut self) -> Option<i64> {
        let (mut v, mut shift) = (0i64, 0);
        loop {
            let b = self.byte()?;
            v |= i64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Some(if shift < 64 && b & 0x40 != 0 { v | -1 << shift } else { v });
            }
            if shift > 63 {
                return None;
            }
        }
    }

    /// The reference at this place of the code, if there is one.
    fn reference(&mut self) -> Option<u32> {
        let r = self.relocs.get(self.reloc)?;
        if r.offset as usize != self.at {
            return None;
        }
        self.reloc += 1;
        Some(self.reloc as u32 - 1)
    }

    fn label(&mut self, depth: u32) -> Option<u32> {
        let i = self.labels.len().checked_sub(depth as usize + 1)?;
        Some(self.labels[i])
    }

    fn open(&mut self) -> Option<u32> {
        if self.byte()? != op::EMPTY {
            return None;
        }
        self.next_label += 1;
        self.labels.push(self.next_label);
        Some(self.next_label)
    }

    /// The statements up to the `end` or the `else` of their construct.
    fn list(&mut self) -> Option<(Vec<Item>, Ended)> {
        let mut out: Vec<Item> = vec![];
        let mut stack: Vec<Node> = vec![];
        // After what never goes on, nothing is kept.
        let mut dead = false;
        loop {
            let start = self.at as u32;
            let o = self.byte()?;
            let mut item = None;
            match o {
                op::END | op::ELSE => {
                    if !stack.is_empty() {
                        return None;
                    }
                    return Some((out, if o == op::END { Ended::End } else { Ended::Else }));
                }
                op::BLOCK | op::LOOP => {
                    if !stack.is_empty() {
                        return None;
                    }
                    let label = self.open()?;
                    let (body, Ended::End) = self.list()? else { return None };
                    self.labels.pop();
                    item = Some(if o == op::BLOCK { Item::Block(label, body) } else { Item::Loop(label, body) });
                }
                op::IF => {
                    let c = stack.pop()?;
                    if !stack.is_empty() {
                        return None;
                    }
                    let own = self.open()?;
                    self.ifs.push(own);
                    let (then, ended) = self.list()?;
                    let other = match ended {
                        Ended::End => vec![],
                        Ended::Else => {
                            let (other, Ended::End) = self.list()? else { return None };
                            other
                        }
                    };
                    self.labels.pop();
                    item = Some(Item::If(c, then, other));
                }
                _ => {
                    let (takes, gives, imm) = self.instruction(o, start)?;
                    let first = stack.len().checked_sub(takes)?;
                    let node = Node { op: o, imm, args: stack.split_off(first) };
                    match gives {
                        0 => {
                            if !stack.is_empty() {
                                return None;
                            }
                            item = Some(Item::Do(node, vec![]));
                        }
                        1 => stack.push(node),
                        n => {
                            if !stack.is_empty() {
                                return None;
                            }
                            let mut into = vec![];
                            for _ in 0..n {
                                into.push(match self.byte()? {
                                    op::LOCAL_SET => Some(self.uleb()?),
                                    op::DROP => None,
                                    _ => return None,
                                });
                            }
                            item = Some(Item::Do(node, into));
                        }
                    }
                }
            }
            let Some(item) = item.filter(|_| !dead) else { continue };
            dead = matches!(&item, Item::Do(n, _) if ends(n.op));
            out.push(item);
        }
    }

    /// The operands of an instruction, how many values it gives, and what
    /// follows its opcode.
    fn instruction(&mut self, o: u8, start: u32) -> Option<(usize, usize, Imm)> {
        match o {
            op::RETURN => return Some((self.results, 0, Imm::None)),
            op::CALL => {
                let &(takes, gives) = self.calls.get(&start)?;
                return Some((takes as usize, gives as usize, Imm::Reloc(self.reference()?, None)));
            }
            op::CALL_INDIRECT => {
                let r = self.reference()?;
                let table = self.byte()?;
                let &(takes, gives) = self.calls.get(&start)?;
                return Some((takes as usize, gives as usize, Imm::Reloc(r, Some(table))));
            }
            op::PREFIX_FC => {
                let sub = self.uleb()?;
                return match sub {
                    0..=7 => Some((1, 1, Imm::Prefixed(sub, vec![]))),
                    op::MEMORY_FILL => {
                        let memory = self.byte()?;
                        Some((3, 0, Imm::Prefixed(sub, vec![memory])))
                    }
                    _ => None,
                };
            }
            _ => {}
        }
        let (takes, gives) = arity(o)?;
        let imm = match o {
            op::LOCAL_GET | op::LOCAL_SET | op::LOCAL_TEE => Imm::Index(self.uleb()?),
            op::GLOBAL_GET | op::GLOBAL_SET | op::I32_CONST => match self.reference() {
                Some(r) => Imm::Reloc(r, None),
                None if o == op::I32_CONST => Imm::Int(self.sleb()?),
                None => Imm::Index(self.uleb()?),
            },
            op::I64_CONST => Imm::Int(self.sleb()?),
            op::F32_CONST | op::F64_CONST => {
                let n = if o == op::F32_CONST { 4 } else { 8 };
                let bytes = self.code.get(self.at..self.at + n)?.to_vec();
                self.at += n;
                Imm::Bytes(bytes)
            }
            0x28..=0x3e => Imm::Memory(self.uleb()?, self.uleb()?),
            op::MEMORY_SIZE | op::MEMORY_GROW => Imm::Index(self.uleb()?),
            op::BR | op::BR_IF => {
                let depth = self.uleb()?;
                Imm::Label(self.label(depth)?)
            }
            op::BR_TABLE => {
                let n = self.uleb()?;
                let mut to = vec![];
                for _ in 0..=n {
                    let depth = self.uleb()?;
                    to.push(self.label(depth)?);
                }
                Imm::Labels(to)
            }
            _ => Imm::None,
        };
        Some((takes, usize::from(gives), imm))
    }
}

/// Whether nothing after the instruction runs.
fn ends(o: u8) -> bool {
    matches!(o, op::BR | op::BR_TABLE | op::RETURN | op::UNREACHABLE)
}

// ---- Constants and conditions ----

impl Node {
    fn new(op: u8, imm: Imm, args: Vec<Node>) -> Node {
        Node { op, imm, args }
    }

    fn get(x: u32) -> Node {
        Node::new(op::LOCAL_GET, Imm::Index(x), vec![])
    }

    fn int(&self) -> Option<i64> {
        match self.imm {
            Imm::Int(x) if matches!(self.op, op::I32_CONST | op::I64_CONST) => Some(x),
            _ => None,
        }
    }

    /// The local of an instruction about one.
    fn local(&self) -> Option<u32> {
        match self.imm {
            Imm::Index(x) if matches!(self.op, op::LOCAL_GET | op::LOCAL_SET | op::LOCAL_TEE) => Some(x),
            _ => None,
        }
    }

    fn read(&self) -> Option<u32> {
        self.local().filter(|_| self.op == op::LOCAL_GET)
    }

    /// Calls `f` for the node and those below, in the order of the
    /// evaluation.
    fn each<'n>(&'n self, f: &mut impl FnMut(&'n Node)) {
        for a in &self.args {
            a.each(f);
        }
        f(self);
    }

    fn each_mut(&mut self, f: &mut impl FnMut(&mut Node)) {
        for a in &mut self.args {
            a.each_mut(f);
        }
        f(self);
    }

    /// The bits an `i32` may have, from the lowest: 32 where nothing is
    /// known. `known` gives those of the locals.
    fn bits(&self, known: &[u8]) -> u32 {
        match self.op {
            op::I32_CONST => self.int().map_or(32, |x| 32 - (x as u32).leading_zeros()),
            op::I32_EQZ..=0x66 => 1,
            op::I32_LOAD8_U => 8,
            op::I32_LOAD16_U => 16,
            op::I32_AND => self.args[0].bits(known).min(self.args[1].bits(known)),
            op::I32_OR | op::I32_XOR => self.args[0].bits(known).max(self.args[1].bits(known)),
            op::I32_SHR_U => match self.args[1].int() {
                Some(n) => self.args[0].bits(known).saturating_sub(n as u32 & 31),
                None => self.args[0].bits(known),
            },
            op::SELECT => self.args[0].bits(known).max(self.args[1].bits(known)),
            op::LOCAL_GET => self.local().and_then(|x| known.get(x as usize)).map_or(32, |&b| u32::from(b)),
            op::LOCAL_TEE => self.args[0].bits(known),
            _ => 32,
        }
    }

    /// The test this one is the contrary of, when an instruction has it.
    fn contrary(&self) -> Option<u8> {
        // eq, ne, lt_s, lt_u, gt_s, gt_u, le_s, le_u, ge_s, ge_u.
        const OTHER: [u8; 10] = [1, 0, 8, 9, 6, 7, 4, 5, 2, 3];
        match self.op {
            op::I32_EQ..=op::I32_GE_U => Some(op::I32_EQ + OTHER[(self.op - op::I32_EQ) as usize]),
            op::I64_EQ..=op::I64_GE_U => Some(op::I64_EQ + OTHER[(self.op - op::I64_EQ) as usize]),
            // Those of floats are false for a NaN, but `eq` and `ne`.
            op::F32_EQ | op::F64_EQ => Some(self.op + 1),
            0x5c | 0x62 => Some(self.op - 1),
            _ => None,
        }
    }

    /// 1 where the `i32` is 0, and 0 elsewhere.
    fn not(self) -> Node {
        match self.contrary() {
            Some(other) => Node { op: other, ..self },
            None => simpler(Node::new(op::I32_EQZ, Imm::None, vec![self]), &[]),
        }
    }

    /// What is 0 when the node is 0, and only then.
    fn condition(mut self) -> Node {
        loop {
            let zero = self.args.get(1).is_some_and(|b| b.int() == Some(0));
            self = match self.op {
                op::I32_NE if zero => self.args.swap_remove(0),
                op::I32_EQZ if self.args[0].op == op::I32_EQZ => self.args.swap_remove(0).args.swap_remove(0),
                _ => return self,
            };
        }
    }
}

/// The same value with fewer instructions, for a node whose operands are
/// already so.
fn simpler(mut n: Node, known: &[u8]) -> Node {
    let int = |n: &Node, i: usize| n.args.get(i).and_then(Node::int);
    match n.op {
        // A constant goes second.
        op::I32_ADD | op::I32_AND | op::I32_OR | op::I32_XOR | op::I64_ADD if int(&n, 0).is_some() => {
            if int(&n, 1).is_some() {
                return n;
            }
            n.args.swap(0, 1);
            simpler(n, known)
        }
        op::I32_ADD => match (int(&n, 1), &n.args[0]) {
            (Some(0), _) => n.args.swap_remove(0),
            (Some(b), first) if first.op == op::I32_ADD => match int(first, 1) {
                Some(a) => {
                    let mut first = n.args.swap_remove(0);
                    first.args[1].imm = Imm::Int(i64::from((a as i32).wrapping_add(b as i32)));
                    simpler(first, known)
                }
                None => n,
            },
            _ => n,
        },
        op::I32_AND => {
            let Some(mask) = int(&n, 1).map(|x| x as u32) else { return n };
            let low = mask != 0 && mask & mask.wrapping_add(1) == 0;
            if low && n.args[0].bits(known) <= mask.count_ones() {
                return n.args.swap_remove(0);
            }
            if n.args[0].op == op::I32_AND
                && let Some(other) = int(&n.args[0], 1)
            {
                let mut first = n.args.swap_remove(0);
                first.args[1].imm = Imm::Int(i64::from((other as u32 & mask) as i32));
                return simpler(first, known);
            }
            n
        }
        op::I32_XOR if int(&n, 1) == Some(1) && n.args[0].bits(known) <= 1 => n.args.swap_remove(0).not(),
        op::I32_EQ if int(&n, 1) == Some(0) => {
            simpler(Node::new(op::I32_EQZ, Imm::None, vec![n.args.swap_remove(0)]), known)
        }
        op::I32_NE if int(&n, 1) == Some(0) && n.args[0].bits(known) <= 1 => n.args.swap_remove(0),
        op::I64_EQ if int(&n, 1) == Some(0) => Node::new(op::I64_EQZ, Imm::None, vec![n.args.swap_remove(0)]),
        op::I32_EQZ => {
            let inner = &n.args[0];
            if let Some(other) = inner.contrary() {
                return Node { op: other, ..n.args.swap_remove(0) };
            }
            if inner.op == op::I32_EQZ && inner.args[0].bits(known) <= 1 {
                return n.args.swap_remove(0).args.swap_remove(0);
            }
            n
        }
        op::I32_WRAP_I64 if matches!(n.args[0].op, op::I64_EXTEND_I32_U | op::I64_EXTEND_I32_S) => {
            n.args.swap_remove(0).args.swap_remove(0)
        }
        op::I32_WRAP_I64 if int(&n, 0).is_some() => {
            let x = int(&n, 0).expect("a constant");
            Node::new(op::I32_CONST, Imm::Int(i64::from(x as i32)), vec![])
        }
        op::I64_EXTEND_I32_U if int(&n, 0).is_some() => {
            let x = int(&n, 0).expect("a constant");
            Node::new(op::I64_CONST, Imm::Int(i64::from(x as u32)), vec![])
        }
        // What an instruction does not read of its operand.
        op::I32_STORE8 | op::I32_STORE16 | op::I32_EXTEND8_S | op::I32_EXTEND16_S => {
            let read = if matches!(n.op, op::I32_STORE8 | op::I32_EXTEND8_S) { 0xff } else { 0xffff };
            let i = n.args.len() - 1;
            while n.args[i].op == op::I32_AND && int(&n.args[i], 1).is_some_and(|m| m & read == read) {
                n.args[i] = n.args[i].args.swap_remove(0);
            }
            n
        }
        op::SELECT | op::BR_IF => {
            let c = n.args.pop().expect("a condition");
            n.args.push(c.condition());
            n
        }
        _ => n,
    }
}

// ---- The constructs ----

/// Counts the branches to each construct.
fn count_labels(items: &[Item], to: &mut HashMap<u32, u32>) {
    for i in items {
        match i {
            Item::Do(n, _) => match &n.imm {
                Imm::Label(l) => *to.entry(*l).or_default() += 1,
                Imm::Labels(all) => all.iter().for_each(|l| *to.entry(*l).or_default() += 1),
                _ => {}
            },
            Item::Block(_, b) | Item::Loop(_, b) => count_labels(b, to),
            Item::If(_, a, b) => {
                count_labels(a, to);
                count_labels(b, to);
            }
        }
    }
}

/// Leaves out the branches to where the code goes anyway: `here` holds the
/// constructs that end where the list does.
fn fall_through(items: &mut Vec<Item>, here: &[u32]) {
    let n = items.len();
    for (i, item) in items.iter_mut().enumerate() {
        let after: &[u32] = if i + 1 == n { here } else { &[] };
        match item {
            Item::Do(..) => {}
            Item::Block(l, b) => fall_through(b, &[after, &[*l]].concat()),
            Item::Loop(_, b) => fall_through(b, after),
            Item::If(_, a, b) => {
                fall_through(a, after);
                fall_through(b, after);
            }
        }
    }
    if let Some(Item::Do(Node { op: op::BR, imm: Imm::Label(l), .. }, _)) = items.last()
        && here.contains(l)
    {
        items.pop();
    }
}

/// Opens the blocks nothing leaves, and writes the branches alone in an `if`
/// as `br_if`.
fn open_blocks(items: Vec<Item>, to: &HashMap<u32, u32>) -> Vec<Item> {
    let alone = |b: &[Item]| match b {
        [Item::Do(Node { op: op::BR, imm: Imm::Label(l), .. }, _)] => Some(*l),
        _ => None,
    };
    let mut out = vec![];
    for i in items {
        match i {
            Item::Do(..) => out.push(i),
            Item::Block(l, b) => {
                let b = open_blocks(b, to);
                if to.contains_key(&l) {
                    out.push(Item::Block(l, b));
                } else {
                    out.extend(b);
                }
            }
            Item::Loop(l, b) => {
                let b = open_blocks(b, to);
                if to.contains_key(&l) {
                    out.push(Item::Loop(l, b));
                } else {
                    out.extend(b);
                }
            }
            Item::If(c, a, b) => {
                let (a, b) = (open_blocks(a, to), open_blocks(b, to));
                let c = c.condition();
                let leave = |c, l| Item::Do(Node::new(op::BR_IF, Imm::Label(l), vec![c]), vec![]);
                if let Some(l) = alone(&a) {
                    out.push(leave(c, l));
                    out.extend(b);
                } else if let Some(l) = alone(&b) {
                    out.push(leave(c.not(), l));
                    out.extend(a);
                } else if a.is_empty() && !b.is_empty() {
                    out.push(Item::If(c.not(), b, a));
                } else {
                    out.push(Item::If(c, a, b));
                }
            }
        }
        // What was opened may never go on.
        if matches!(out.last(), Some(Item::Do(n, _)) if ends(n.op)) {
            break;
        }
    }
    out
}

/// Calls `f` for each expression and the locals its results go to, in the
/// order of the code.
fn each_root(items: &mut [Item], f: &mut impl FnMut(&mut Node, &mut Vec<Option<u32>>)) {
    for i in items {
        match i {
            Item::Do(n, into) => f(n, into),
            Item::Block(_, b) | Item::Loop(_, b) => each_root(b, f),
            Item::If(c, a, b) => {
                f(c, &mut vec![]);
                each_root(a, f);
                each_root(b, f);
            }
        }
    }
}

// ---- The locals that hold a constant ----

/// What is known of the locals: how many times each is written (a parameter
/// is once by the call) and read.
struct Uses {
    sets: Vec<u32>,
    gets: Vec<u32>,
}

fn uses(items: &mut [Item], params: usize, locals: usize) -> Uses {
    let mut u = Uses { sets: vec![0; locals], gets: vec![0; locals] };
    u.sets[..params].fill(1);
    each_root(items, &mut |n, into| {
        n.each(&mut |n| match n.local() {
            Some(x) if n.op == op::LOCAL_GET => u.gets[x as usize] += 1,
            Some(x) => u.sets[x as usize] += 1,
            None => {}
        });
        into.iter().flatten().for_each(|&x| u.sets[x as usize] += 1);
    });
    u
}

/// Where a local is written and read: by the number of the statement, in
/// the order of the code.
#[derive(Clone, Copy)]
struct Place {
    /// The statement that writes it, and the last one of its list: it comes
    /// before every one from the first to the second.
    set: u32,
    end: u32,
    first_get: u32,
    last_get: u32,
}

/// The bytes `sleb` writes.
fn sleb_size(x: i64) -> u32 {
    let mut v = vec![];
    sleb(&mut v, x);
    v.len() as u32
}

/// Replaces the locals written once with a constant, with another local that
/// is written once, or with a place of the frame when an access reads it, by
/// what they hold.
struct Replace {
    uses: Uses,
    places: Vec<Place>,
    by: Vec<Option<Node>>,
    /// The bits each local may have.
    bits: Vec<u8>,
    frame: Option<u32>,
}

impl Replace {
    /// The places of the statements of a list and of those inside.
    fn number(&mut self, items: &[Item], next: &mut u32) {
        let mut own: Vec<u32> = vec![];
        for i in items {
            *next += 1;
            let at = *next;
            let (node, into, inside): (Option<&Node>, &[Option<u32>], [&[Item]; 2]) = match i {
                Item::Do(n, into) => (Some(n), into, [&[], &[]]),
                Item::Block(_, b) | Item::Loop(_, b) => (None, &[], [b, &[]]),
                Item::If(c, a, b) => (Some(c), &[], [a, b]),
            };
            if let Some(n) = node {
                n.each(&mut |n| {
                    let Some(x) = n.local() else { return };
                    let p = &mut self.places[x as usize];
                    if n.op == op::LOCAL_GET {
                        p.first_get = p.first_get.min(at);
                        p.last_get = p.last_get.max(at);
                    } else {
                        p.set = at;
                        own.push(x);
                    }
                });
            }
            for &x in into.iter().flatten() {
                self.places[x as usize].set = at;
                own.push(x);
            }
            for b in inside {
                self.number(b, next);
            }
        }
        for x in own {
            self.places[x as usize].end = *next;
        }
    }

    /// Whether the only value of a local is there wherever it is read.
    fn steady(&self, x: u32, params: u32) -> bool {
        let (i, p) = (x as usize, &self.places[x as usize]);
        self.uses.sets[i] == 1 && (x < params || self.uses.gets[i] == 0 || p.set < p.first_get && p.last_get <= p.end)
    }

    fn run(&mut self, items: &mut Vec<Item>, params: u32) {
        let old = std::mem::take(items);
        for mut i in old {
            match &mut i {
                Item::Do(n, into) => {
                    self.node(n);
                    let set = n.local().filter(|&x| n.op == op::LOCAL_SET && self.steady(x, params));
                    if let Some(x) = set {
                        let value = &n.args[0];
                        self.bits[x as usize] = value.bits(&self.bits) as u8;
                        if self.is_free(value, self.uses.gets[x as usize], params) {
                            self.by[x as usize] = Some(n.args.swap_remove(0));
                            continue;
                        }
                        // A place of the frame, for the accesses.
                        if self.frame_offset(value).is_some() {
                            self.by[x as usize] = Some(value.clone());
                        }
                    }
                    debug_assert!(into.iter().flatten().all(|&x| self.by[x as usize].is_none()));
                }
                Item::Block(_, b) | Item::Loop(_, b) => self.run(b, params),
                Item::If(c, a, b) => {
                    self.node(c);
                    self.run(a, params);
                    self.run(b, params);
                }
            }
            items.push(i);
        }
    }

    /// Whether a value is as well written again at each of its `gets` reads.
    fn is_free(&self, value: &Node, gets: u32, params: u32) -> bool {
        let size = match (&value.imm, value.op) {
            (Imm::Int(x), op::I32_CONST | op::I64_CONST) => 1 + sleb_size(*x),
            (Imm::Reloc(..), op::I32_CONST) => 6,
            (Imm::Bytes(b), _) => 1 + b.len() as u32,
            (_, op::LOCAL_GET) => return value.local().is_some_and(|y| self.steady(y, params)),
            _ => return false,
        };
        gets.saturating_mul(size) <= size + 2 + gets.saturating_mul(2)
    }

    /// The offset in the frame of an address in it.
    fn frame_offset(&self, n: &Node) -> Option<u32> {
        let base = |n: &Node| n.read().is_some_and(|x| Some(x) == self.frame);
        match n.op {
            op::I32_ADD if base(&n.args[0]) => n.args[1].int().and_then(|x| u32::try_from(x).ok()),
            _ => None,
        }
    }

    fn node(&mut self, n: &mut Node) {
        if let Some(x) = n.read() {
            // A place of the frame is for the accesses alone.
            if let Some(by) = self.by[x as usize].as_ref().filter(|by| by.op != op::I32_ADD) {
                *n = by.clone();
            }
            return;
        }
        for a in &mut n.args {
            self.node(a);
        }
        // An access adds the offset of a place of the frame itself: the sum
        // is in the memory.
        if let Imm::Memory(_, offset) = n.imm {
            let place = match n.args[0].read().and_then(|x| self.by[x as usize].as_ref()) {
                Some(by) => self.frame_offset(by),
                None => self.frame_offset(&n.args[0]),
            };
            if let (Some(place), Some(fp)) = (place, self.frame)
                && let Some(sum) = place.checked_add(offset).filter(|s| *s <= i32::MAX as u32)
            {
                n.args[0] = Node::get(fp);
                let Imm::Memory(_, offset) = &mut n.imm else { unreachable!("an access") };
                *offset = sum;
            }
        }
        let own = std::mem::replace(n, Node::new(op::UNREACHABLE, Imm::None, vec![]));
        *n = simpler(own, &self.bits);
    }
}

// ---- The operand stack ----

/// What an expression does, for what may be done before it or after it.
#[derive(Clone, Default)]
struct Effect {
    /// Reads the memory, or the stack pointer.
    reads: bool,
    /// Writes them, or calls.
    writes: bool,
    /// May stop the program.
    stops: bool,
    /// May go elsewhere.
    leaves: bool,
    read: Vec<u32>,
    written: Vec<u32>,
}

impl Effect {
    fn add(&mut self, n: &Node) {
        n.each(&mut |n| self.one(n));
    }

    fn one(&mut self, n: &Node) {
        match n.op {
            op::LOCAL_GET => self.read.extend(n.local()),
            op::LOCAL_SET | op::LOCAL_TEE => self.written.extend(n.local()),
            0x28..=0x35 | op::GLOBAL_GET | op::MEMORY_SIZE => self.reads = true,
            0x36..=0x3e | op::GLOBAL_SET | op::MEMORY_GROW => self.writes = true,
            op::CALL | op::CALL_INDIRECT => (self.reads, self.writes) = (true, true),
            op::PREFIX_FC => self.writes |= matches!(n.imm, Imm::Prefixed(8.., _)),
            // The divisions of integers.
            0x6d..=0x70 | 0x7f..=0x82 | op::UNREACHABLE => self.stops = true,
            op::BR | op::BR_IF | op::BR_TABLE | op::RETURN => self.leaves = true,
            _ => {}
        }
    }

    /// Whether the expression may be evaluated after `other`, which comes
    /// after it.
    fn passes(&self, other: &Effect) -> bool {
        let shared = |a: &[u32], b: &[u32]| a.iter().any(|x| b.contains(x));
        !(self.reads && other.writes
            || self.writes && (other.reads || other.writes || other.stops || other.leaves)
            || self.stops && other.writes
            || !self.written.is_empty() && other.leaves
            || shared(&self.read, &other.written)
            || shared(&self.written, &other.written)
            || shared(&self.written, &other.read))
    }
}

/// How far an expression goes: the statements between, and the depth of
/// the expression it makes.
const FAR: usize = 80;
const DEEP: u32 = 200;

struct Stack {
    uses: Uses,
}

impl Stack {
    fn list(&mut self, items: Vec<Item>) -> Vec<Item> {
        let mut items: Vec<Option<Item>> = items.into_iter().map(Some).collect();
        for j in (0..items.len()).rev() {
            let Some(mut item) = items[j].take() else { continue };
            match &mut item {
                Item::Do(n, _) => {
                    if n.op == op::LOCAL_SET && self.uses.gets[n.local().expect("a local") as usize] == 0 {
                        let mut e = Effect::default();
                        e.add(&n.args[0]);
                        if !e.writes && e.written.is_empty() {
                            n.each(&mut |n| {
                                if let Some(x) = n.read() {
                                    self.uses.gets[x as usize] -= 1;
                                }
                            });
                            continue;
                        }
                        (n.op, n.imm) = (op::DROP, Imm::None);
                    }
                    self.operands(n, &Effect::default(), &mut items[..j], 0);
                }
                Item::If(c, a, b) => {
                    // What is inside is after the condition.
                    *a = self.list(std::mem::take(a));
                    *b = self.list(std::mem::take(b));
                    self.value(c, &Effect::default(), &mut items[..j], 0);
                }
                Item::Block(_, b) | Item::Loop(_, b) => *b = self.list(std::mem::take(b)),
            }
            items[j] = Some(item);
        }
        items.into_iter().flatten().collect()
    }

    /// The operands of a node, the last first: `before` is what its
    /// statement does before it.
    fn operands(&mut self, n: &mut Node, before: &Effect, items: &mut [Option<Item>], depth: u32) {
        for i in (0..n.args.len()).rev() {
            if n.args[i].args.is_empty() && n.args[i].op != op::LOCAL_GET {
                continue;
            }
            let mut before = before.clone();
            for a in &n.args[..i] {
                before.add(a);
            }
            self.value(&mut n.args[i], &before, items, depth + 1);
        }
    }

    /// A value read from a local becomes the expression that the local is
    /// written with, where that may be evaluated here.
    fn value(&mut self, n: &mut Node, before: &Effect, items: &mut [Option<Item>], depth: u32) {
        if depth > DEEP {
            return;
        }
        if let Some(x) = n.read()
            && self.uses.sets[x as usize] == 1
            && let Some(i) = self.writer(x, before, items)
        {
            let Some(Item::Do(mut set, _)) = items[i].take() else { unreachable!("the statement found") };
            if self.uses.gets[x as usize] == 1 {
                self.uses.gets[x as usize] = 0;
                *n = set.args.swap_remove(0);
                // The expression itself may be a local read.
                return self.value(n, before, items, depth + 1);
            }
            self.uses.gets[x as usize] -= 1;
            set.op = op::LOCAL_TEE;
            *n = set;
        }
        self.operands(n, before, items, depth);
    }

    /// The statement among the last ones that writes a local, when it may be
    /// evaluated after those that follow it.
    fn writer(&self, x: u32, before: &Effect, items: &[Option<Item>]) -> Option<usize> {
        let mut between = before.clone();
        let mut seen = 0;
        for i in (0..items.len()).rev() {
            let Some(item) = &items[i] else { continue };
            let Item::Do(n, into) = item else { return None };
            if n.op == op::LOCAL_SET && n.local() == Some(x) {
                let mut own = Effect::default();
                own.add(&n.args[0]);
                if self.uses.gets[x as usize] > 1 {
                    own.written.push(x);
                }
                return own.passes(&between).then_some(i);
            }
            between.add(n);
            between.written.extend(into.iter().flatten());
            seen += 1;
            if seen > FAR {
                return None;
            }
        }
        None
    }
}

// ---- The locals shared ----

/// The code between two places where it may go elsewhere.
#[derive(Default)]
struct Piece {
    /// The numbers of its first and of its last event.
    start: u32,
    end: u32,
    next: Vec<usize>,
}

/// The reads and the writes of the locals in the order of the code, and
/// where the code goes.
struct Flow {
    /// The local, whether it is written, and the number of the event.
    events: Vec<(u32, bool, u32)>,
    clock: u32,
    pieces: Vec<Piece>,
    now: usize,
    /// The piece a branch to each construct goes to.
    labels: HashMap<u32, usize>,
}

impl Flow {
    fn tick(&mut self) -> u32 {
        self.clock += 1;
        self.clock - 1
    }

    fn piece(&mut self) -> usize {
        self.pieces.push(Piece::default());
        self.pieces.len() - 1
    }

    /// The code goes on in the piece `p`, `from` the one before it or not.
    fn start(&mut self, p: usize, from_here: bool) {
        self.pieces[self.now].end = self.tick();
        if from_here {
            let now = self.now;
            self.pieces[now].next.push(p);
        }
        self.pieces[p].start = self.tick();
        self.now = p;
    }

    fn node(&mut self, n: &Node) {
        for a in &n.args {
            self.node(a);
        }
        if let Some(x) = n.local() {
            let at = self.tick();
            self.events.push((x, n.op != op::LOCAL_GET, at));
        }
    }

    /// Whether the end of the list is reached from its last statement.
    fn list(&mut self, items: &[Item]) -> bool {
        let mut on = true;
        for i in items {
            match i {
                Item::Do(n, into) => {
                    self.node(n);
                    for &x in into.iter().flatten() {
                        let at = self.tick();
                        self.events.push((x, true, at));
                    }
                    let now = self.now;
                    match &n.imm {
                        Imm::Label(l) => self.pieces[now].next.push(self.labels[l]),
                        Imm::Labels(all) => {
                            let to: Vec<usize> = all.iter().map(|l| self.labels[l]).collect();
                            self.pieces[now].next.extend(to);
                        }
                        _ => {}
                    }
                    on = !ends(n.op);
                    if n.op == op::BR_IF {
                        let p = self.piece();
                        self.start(p, true);
                    } else if !on {
                        // Nothing comes here.
                        let p = self.piece();
                        self.start(p, false);
                    }
                }
                Item::Block(l, b) => {
                    let after = self.piece();
                    self.labels.insert(*l, after);
                    let on_end = self.list(b);
                    self.start(after, on_end);
                    on = true;
                }
                Item::Loop(l, b) => {
                    let head = self.piece();
                    self.labels.insert(*l, head);
                    self.start(head, true);
                    on = self.list(b);
                }
                Item::If(c, a, b) => {
                    self.node(c);
                    let (then, other, after) = (self.piece(), self.piece(), self.piece());
                    let test = self.now;
                    self.start(then, true);
                    self.pieces[test].next.push(other);
                    if self.list(a) {
                        let now = self.now;
                        self.pieces[now].next.push(after);
                    }
                    self.start(other, false);
                    let on_end = self.list(b);
                    self.start(after, on_end);
                    on = true;
                }
            }
        }
        on
    }
}

/// When each local holds a value that is read later: first and last events.
fn live(flow: &Flow, params: usize, locals: usize) -> Vec<Vec<(u32, u32)>> {
    let mut out: Vec<Vec<(u32, u32)>> = vec![vec![]; locals];
    let n = flow.pieces.len();
    // The pieces in the order of the code, and the events of each.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&p| flow.pieces[p].start);
    let mut events: Vec<&[(u32, bool, u32)]> = vec![&[]; n];
    let mut rest = &flow.events[..];
    for &p in &order {
        let k = rest.partition_point(|e| e.2 <= flow.pieces[p].end);
        (events[p], rest) = rest.split_at(k);
    }
    // The locals of more than one piece have a bit.
    let mut piece_of = vec![usize::MAX; locals];
    let mut bit_of = vec![usize::MAX; locals];
    let mut written_in = vec![usize::MAX; locals];
    let mut wide: Vec<u32> = vec![];
    for (p, all) in events.iter().enumerate() {
        for e in all.iter() {
            let x = e.0 as usize;
            if piece_of[x] == usize::MAX {
                piece_of[x] = p;
            }
            if piece_of[x] != p && bit_of[x] == usize::MAX {
                bit_of[x] = wide.len();
                wide.push(x as u32);
            }
        }
        // One read before it is written in its piece may be so in another
        // turn of a loop.
        for e in all.iter() {
            let x = e.0 as usize;
            if e.1 {
                written_in[x] = p;
            } else if bit_of[x] == usize::MAX && written_in[x] != p {
                bit_of[x] = wide.len();
                wide.push(e.0);
            }
        }
    }
    let words = wide.len().div_ceil(64);
    let mut read = vec![0u64; n * words];
    let mut written = vec![0u64; n * words];
    for (p, all) in events.iter().enumerate() {
        for e in all.iter() {
            let b = bit_of[e.0 as usize];
            if b == usize::MAX {
                continue;
            }
            let (w, m) = (p * words + b / 64, 1 << (b % 64));
            if e.1 {
                written[w] |= m;
            } else if written[w] & m == 0 {
                read[w] |= m;
            }
        }
    }
    // What is live at the start of each piece.
    let mut start = read.clone();
    loop {
        let mut changed = false;
        for &p in order.iter().rev() {
            for w in 0..words {
                let after = flow.pieces[p].next.iter().fold(0, |x, &s| x | start[s * words + w]);
                let v = start[p * words + w] | after & !written[p * words + w];
                changed |= v != start[p * words + w];
                start[p * words + w] = v;
            }
        }
        if !changed {
            break;
        }
    }
    // From the end of each piece: the last event each local is wanted at.
    let mut until: Vec<Option<u32>> = vec![None; locals];
    for p in 0..n {
        let piece = &flow.pieces[p];
        let mut wanted: Vec<u32> = vec![];
        for w in 0..words {
            let mut after = piece.next.iter().fold(0, |x, &s| x | start[s * words + w]);
            while after != 0 {
                let x = wide[w * 64 + after.trailing_zeros() as usize];
                after &= after - 1;
                until[x as usize] = Some(piece.end);
                wanted.push(x);
            }
        }
        for &(x, set, at) in events[p].iter().rev() {
            let i = x as usize;
            if set {
                let last = until[i].take().unwrap_or(at);
                out[i].push((at, last));
            } else if until[i].is_none() {
                until[i] = Some(at);
                wanted.push(x);
            }
        }
        for x in wanted {
            if let Some(last) = until[x as usize].take() {
                out[x as usize].push((piece.start, last));
            }
        }
    }
    // What the call gives, and the zeros the others start with where they
    // are read first: all there when the function starts.
    for (x, ranges) in out.iter_mut().enumerate() {
        if x < params {
            ranges.push((0, 0));
        }
        ranges.sort_unstable();
    }
    out
}

/// A local of each local: those never live together share one. The types of
/// the locals after the parameters.
fn share(items: &mut [Item], types: &[ValType], params: usize) -> Vec<ValType> {
    let mut flow = Flow { events: vec![], clock: 1, pieces: vec![Piece::default()], now: 0, labels: HashMap::new() };
    flow.list(items);
    flow.pieces[flow.now].end = flow.clock;
    let live = live(&flow, params, types.len());
    let mut reads = vec![0u32; types.len()];
    flow.events.iter().for_each(|e| reads[e.0 as usize] += 1);
    // The locals that a copy would like to be one.
    let mut like: HashMap<u32, Vec<u32>> = HashMap::new();
    each_root(items, &mut |n, _| {
        if n.op == op::LOCAL_SET
            && let (Some(to), Some(from)) = (n.local(), n.args[0].read())
        {
            like.entry(to).or_default().push(from);
            like.entry(from).or_default().push(to);
        }
    });
    struct Shared {
        ty: ValType,
        busy: BTreeMap<u32, u32>,
        uses: u32,
    }
    impl Shared {
        fn is_free(&self, ranges: &[(u32, u32)]) -> bool {
            ranges.iter().all(|&(a, b)| self.busy.range(..=b).next_back().is_none_or(|(_, &end)| end < a))
        }
        fn take(&mut self, ranges: &[(u32, u32)], uses: u32) {
            self.busy.extend(ranges.iter().copied());
            self.uses += uses;
        }
    }
    let mut shared: Vec<Shared> = vec![];
    let mut of = vec![u32::MAX; types.len()];
    for p in 0..params {
        let mut s = Shared { ty: types[p], busy: BTreeMap::new(), uses: 0 };
        s.take(&live[p], reads[p]);
        of[p] = p as u32;
        shared.push(s);
    }
    let mut order: Vec<usize> = (params..types.len()).filter(|&x| !live[x].is_empty()).collect();
    order.sort_by_key(|&x| live[x][0].0);
    for x in order {
        let friends = like.get(&(x as u32)).into_iter().flatten().map(|&y| of[y as usize]).filter(|&s| s != u32::MAX);
        let all = friends.chain(0..shared.len() as u32);
        let free = |&s: &u32| shared[s as usize].ty == types[x] && shared[s as usize].is_free(&live[x]);
        let found = { all }.find(free);
        let s = found.unwrap_or_else(|| {
            shared.push(Shared { ty: types[x], busy: BTreeMap::new(), uses: 0 });
            shared.len() as u32 - 1
        });
        shared[s as usize].take(&live[x], reads[x]);
        of[x] = s;
    }
    // The most read first, those of a type together.
    let mut total: HashMap<u8, u32> = HashMap::new();
    shared[params..].iter().for_each(|s| *total.entry(s.ty.byte()).or_default() += s.uses);
    let mut numbers: Vec<usize> = (params..shared.len()).collect();
    let key = |&s: &usize| {
        let (ty, uses) = (shared[s].ty.byte(), shared[s].uses);
        (std::cmp::Reverse(total[&ty]), ty, std::cmp::Reverse(uses), s)
    };
    numbers.sort_by_key(key);
    let mut place: Vec<u32> = (0..shared.len() as u32).collect();
    for (i, &s) in numbers.iter().enumerate() {
        place[s] = (params + i) as u32;
    }
    each_root(items, &mut |n, into| {
        n.each_mut(&mut |n| {
            if let Some(x) = n.local() {
                n.imm = Imm::Index(place[of[x as usize] as usize]);
            }
        });
        into.iter_mut().flatten().for_each(|x| *x = place[of[*x as usize] as usize]);
    });
    numbers.iter().map(|&s| shared[s].ty).collect()
}

// ---- Writing ----

struct Writer<'a> {
    code: Vec<u8>,
    from: &'a [CodeReloc],
    relocs: Vec<CodeReloc>,
    labels: Vec<u32>,
    /// The local the last instruction wrote.
    set: Option<(usize, u32)>,
}

impl Writer<'_> {
    fn u(&mut self, x: u32) {
        uleb(&mut self.code, u64::from(x));
    }

    fn depth(&mut self, l: u32) {
        let at = self.labels.iter().rposition(|&x| x == l).expect("the target of a branch encloses it");
        self.u((self.labels.len() - 1 - at) as u32);
    }

    fn node(&mut self, n: &Node) {
        for a in &n.args {
            self.node(a);
        }
        let start = self.code.len();
        // A local read just after it is written stays on the stack.
        if let (Some(x), Some((at, y))) = (n.read(), self.set)
            && x == y
        {
            self.code[at] = op::LOCAL_TEE;
            self.set = None;
            return;
        }
        self.set = n.local().filter(|_| n.op == op::LOCAL_SET).map(|x| (start, x));
        self.code.push(n.op);
        match &n.imm {
            Imm::None => {}
            Imm::Index(x) => self.u(*x),
            Imm::Int(x) => sleb(&mut self.code, *x),
            Imm::Bytes(b) => self.code.extend_from_slice(b),
            Imm::Memory(align, offset) => {
                self.u(*align);
                self.u(*offset);
            }
            Imm::Prefixed(sub, rest) => {
                self.u(*sub);
                self.code.extend_from_slice(rest);
            }
            Imm::Reloc(r, rest) => {
                self.relocs.push(CodeReloc { offset: self.code.len() as u32, ..self.from[*r as usize].clone() });
                self.code.extend(rest);
            }
            Imm::Label(l) => self.depth(*l),
            Imm::Labels(all) => {
                self.u(all.len() as u32 - 1);
                all.iter().for_each(|&l| self.depth(l));
            }
        }
    }

    fn open(&mut self, o: u8, label: u32) {
        self.code.extend_from_slice(&[o, op::EMPTY]);
        self.labels.push(label);
        self.set = None;
    }

    fn close(&mut self) {
        self.code.push(op::END);
        self.labels.pop();
        self.set = None;
    }

    fn list(&mut self, items: &[Item]) {
        for i in items {
            match i {
                // A copy between locals that became one.
                Item::Do(n, _) if n.op == op::LOCAL_SET && n.args[0].read() == n.local() => {}
                Item::Do(n, into) => {
                    self.node(n);
                    for x in into {
                        match x {
                            Some(x) => {
                                self.code.push(op::LOCAL_SET);
                                self.u(*x);
                            }
                            None => self.code.push(op::DROP),
                        }
                        self.set = None;
                    }
                }
                Item::Block(l, b) => {
                    self.open(op::BLOCK, *l);
                    self.list(b);
                    self.close();
                }
                Item::Loop(l, b) => {
                    self.open(op::LOOP, *l);
                    self.list(b);
                    self.close();
                }
                Item::If(c, a, b) => {
                    self.node(c);
                    // No branch names it.
                    self.open(op::IF, 0);
                    self.list(a);
                    if !b.is_empty() {
                        self.code.push(op::ELSE);
                        self.set = None;
                        self.list(b);
                    }
                    self.close();
                }
            }
        }
    }
}

/// A body, written by [`crate::func`].
pub(crate) struct Body<'a> {
    /// The types of the parameters, then of the locals.
    pub types: Vec<ValType>,
    pub params: usize,
    /// The number of results.
    pub results: usize,
    pub code: &'a [u8],
    pub relocs: &'a [CodeReloc],
    /// By the offset of a call: how many operands and results it has.
    pub calls: &'a HashMap<u32, (u32, u32)>,
    /// The local of the base of the frame.
    pub frame: Option<u32>,
}

/// The types of the locals after the parameters, the code and its
/// references; `None` for a body that holds what is not read here.
pub(crate) fn tidy(body: &Body) -> Option<(Vec<ValType>, Vec<u8>, Vec<CodeReloc>)> {
    let mut reader = Reader {
        code: body.code,
        at: 0,
        relocs: body.relocs,
        reloc: 0,
        calls: body.calls,
        results: body.results,
        labels: vec![],
        next_label: 0,
        ifs: vec![],
    };
    let (mut items, Ended::End) = reader.list()? else { return None };
    if reader.at != body.code.len() || reader.reloc != body.relocs.len() {
        return None;
    }
    let locals = body.types.len();
    fall_through(&mut items, &[]);
    let mut to = HashMap::new();
    count_labels(&items, &mut to);
    if reader.ifs.iter().any(|l| to.contains_key(l)) {
        return None;
    }
    items = open_blocks(items, &to);

    let nowhere = Place { set: u32::MAX, end: 0, first_get: u32::MAX, last_get: 0 };
    let mut replace = Replace {
        uses: uses(&mut items, body.params, locals),
        places: vec![nowhere; locals],
        by: vec![None; locals],
        bits: vec![32; locals],
        frame: body.frame,
    };
    replace.number(&items, &mut 0);
    replace.run(&mut items, body.params as u32);
    let bits = replace.bits;

    let mut stack = Stack { uses: uses(&mut items, body.params, locals) };
    items = stack.list(items);
    each_root(&mut items, &mut |n, _| {
        n.each_mut(&mut |n| {
            let own = std::mem::replace(n, Node::new(op::UNREACHABLE, Imm::None, vec![]));
            *n = simpler(own, &bits);
        });
    });
    let types = share(&mut items, &body.types, body.params);

    let mut w = Writer { code: vec![], from: body.relocs, relocs: vec![], labels: vec![], set: None };
    w.list(&items);
    w.code.push(op::END);
    Some((types, w.code, w.relocs))
}
