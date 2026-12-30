//! The marks for a debugger ([`ryvex_ir::Inst::Debug`]) the importer puts in
//! the functions of a module read with its debugging information
//! ([`crate::parse_debug`]), and what the numbers in them stand for
//! ([`DebugInfo`]). They are those of `ryvex cc -g`: the optimizer keeps
//! them up to date, and they are taken out before the backend compiles a
//! function, so that its code is the same with them and without.
//!
//! **Scopes.** A location of LLVM (`DILocation`) names a lexical block and,
//! for code LLVM inlined, the location of the call (`inlinedAt`). Each call
//! LLVM inlined is one of the [`ryvex_ir::Function::inlined`], as those the
//! inliner of RYVEX adds later, its callee named by its `DISubprogram`
//! ([`DebugInfo::bodies`]). The code of each is told by the marks of its
//! scope, that of a lexical block by those of a number of its function
//! ([`Numbered::Block`]), as for a variable: [`DebugValue::Declared`] where
//! the code enters it, [`DebugValue::Out`] where it leaves it. What holds
//! at the start of a block is what the ends of the blocks before it have in
//! common: the scopes make a tree.
//!
//! **Places.** Before an instruction, its place in the source, by the mark
//! of a call ([`ryvex_ir::DEBUG_CALL_MARK`]): of the calls only when the
//! optimizer comes after, which moves the rest and knows these marks; of
//! every instruction when it does not ([`DebugInfo::places`]).
//!
//! **Variables.** A variable that LLVM says to be at an address has the
//! mark of its slot of the frame, or of the address; one that LLVM says to
//! be a value (`llvm.dbg.value`), the mark of the value. The expression of
//! the record says what to make of it, or which part of the variable it is:
//! each way to read the marks of a variable has its number
//! ([`Numbered::Variable`]). A record that is not understood, a value that
//! does not dominate it, is a variable whose value is not known from there
//! on: never another value.

use crate::llvm::{self, Const, InstKind, Operand};
use crate::metadata::{Metadata, NodeId, Record};
use crate::translate::{Fx, successors};
use ryvex_ir::{
    Block, DEBUG_CALL_MARK, DEBUG_SCOPE_MARK, DebugValue, Function, InlinedCall, Inst, Site, Type, Value, debug_var,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// How the value or the address a mark names gives the variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Holds {
    /// The variable is in the slot of the mark ([`DebugValue::Addr`]), or is
    /// the value of a mark, where the optimizer put the slot in values.
    Slot,
    /// The value of the mark is the address of the variable.
    Address,
    /// The value of the mark is the variable.
    Value,
}

/// A variable, and a way to read its marks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Variable {
    /// Its `DILocalVariable`.
    pub node: NodeId,
    pub holds: Holds,
    /// What to do with the address or the value before it gives the
    /// variable: operations of DWARF, by their names, and their numbers.
    pub ops: Vec<(String, Vec<u64>)>,
    /// The part of the variable it gives: its first bit and its bits. All
    /// of it when none.
    pub part: Option<(u64, u64)>,
}

/// What a number of the marks of a function stands for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Numbered {
    /// A `DILexicalBlock`: where its code is.
    Block(NodeId),
    Variable(Variable),
}

/// A function of the source: that of a function of the module, or one that
/// LLVM inlined.
#[derive(Clone, Debug, PartialEq)]
pub struct Body {
    pub subprogram: NodeId,
    /// What each number of its marks stands for.
    pub numbered: Vec<Numbered>,
}

/// A place in the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Place {
    /// The node whose field `file` is its file: a block or a function.
    pub scope: NodeId,
    pub line: u32,
    pub column: u32,
}

/// What the marks of the functions of a module mean, for what writes the
/// debugging information of its object.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DebugInfo {
    pub metadata: Arc<Metadata>,
    pub bodies: Vec<Body>,
    /// The index in `bodies` of each function of the module that has a
    /// `DISubprogram`, by its symbol, and of each callee of the calls LLVM
    /// inlined, by the name [`InlinedCall::callee`] gives it.
    pub functions: HashMap<String, usize>,
    /// Without the optimizer ([`Metadata::exact`]): the place each mark
    /// gives, by its number (the line of [`DebugValue::Line`]). The code of
    /// a block from there on, to the next mark, is of that place.
    pub places: Vec<Place>,
    /// The variables of the module with static storage, by their symbols,
    /// each with its `DIGlobalVariableExpression`s.
    pub globals: Vec<(String, Vec<NodeId>)>,
    /// The numbers given, and the bodies of the callees.
    numbers: HashMap<(usize, Numbered), u32>,
    place_numbers: HashMap<Place, u32>,
    /// The blocks that variables with static storage are declared in.
    of_statics: HashSet<NodeId>,
}

impl DebugInfo {
    pub(crate) fn new(metadata: Arc<Metadata>) -> DebugInfo {
        let mut of_statics = HashSet::new();
        let globals = metadata.globals();
        for &e in globals.iter().flat_map(|g| &g.1) {
            let var = metadata.node(e).and_then(|e| e.node("var")).and_then(|v| metadata.node(v));
            of_statics.extend(var.and_then(|v| v.node("scope")));
        }
        let globals = globals.into_iter().map(|(name, e)| (crate::consts::symbol(name), e)).collect();
        DebugInfo { metadata, globals, of_statics, ..Default::default() }
    }

    /// The body of a function, under a name.
    fn body(&mut self, name: String, subprogram: NodeId) -> usize {
        if let Some(&i) = self.functions.get(&name) {
            return i;
        }
        self.bodies.push(Body { subprogram, numbered: vec![] });
        self.functions.insert(name, self.bodies.len() - 1);
        self.bodies.len() - 1
    }

    /// The number of a block or a variable in a body; none when all are
    /// taken.
    fn number(&mut self, body: usize, what: Numbered) -> Option<u32> {
        let numbered = &mut self.bodies[body].numbered;
        if let Some(&n) = self.numbers.get(&(body, what.clone())) {
            return Some(n);
        }
        let n = u32::try_from(numbered.len()).ok().filter(|&n| n < ryvex_ir::DEBUG_VARS)?;
        numbered.push(what.clone());
        self.numbers.insert((body, what), n);
        Some(n)
    }

    fn place(&mut self, place: Place) -> u32 {
        *self.place_numbers.entry(place).or_insert_with(|| {
            self.places.push(place);
            self.places.len() as u32 - 1
        })
    }
}

/// The debugging information of a module that a front-end makes itself, in
/// the nodes that LLVM IR has: it writes them as it meets what they
/// describe, puts the marks in its functions, and gives all of it to what
/// writes the sections ([`Written::finish`]).
///
/// Until then a [`NodeId`] is the number of the node: the text of a node
/// names it `!7` ([`std::fmt::Display`] of [`Name`]).
#[derive(Default)]
pub struct Written {
    text: String,
    nodes: u32,
    info: DebugInfo,
}

/// The name of a node in the text of the others; `null` for none.
pub struct Name(pub Option<NodeId>);

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(id) => write!(f, "!{}", id.0),
            None => f.write_str("null"),
        }
    }
}

/// A string of the text of a node, with its quotes.
pub fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for &b in text.as_bytes() {
        match b {
            b' '..=b'~' if b != b'"' && b != b'\\' => out.push(b as char),
            _ => out.push_str(&format!("\\{b:02X}")),
        }
    }
    out.push('"');
    out
}

impl Written {
    /// A node that others may name before it is written.
    pub fn reserve(&mut self) -> NodeId {
        self.nodes += 1;
        NodeId(self.nodes - 1)
    }

    /// Writes a node: `text` is what follows `!7 =`, on one line.
    pub fn write(&mut self, id: NodeId, text: &str) {
        self.text.push_str(&format!("!{} = {text}\n", id.0));
    }

    /// A new node.
    pub fn add(&mut self, text: &str) -> NodeId {
        let id = self.reserve();
        self.write(id, text);
        id
    }

    /// A node that is a list of others.
    pub fn list(&mut self, items: &[Option<NodeId>]) -> NodeId {
        let names: Vec<String> = items.iter().map(|&n| Name(n).to_string()).collect();
        self.add(&format!("!{{{}}}", names.join(", ")))
    }

    /// The body of the function of a symbol, compiled or inlined.
    pub fn body(&mut self, symbol: &str, subprogram: NodeId) -> usize {
        self.info.body(symbol.to_string(), subprogram)
    }

    /// The number of the marks of a block or a variable in a body
    /// ([`debug_var`]).
    pub fn number(&mut self, body: usize, what: Numbered) -> Option<u32> {
        self.info.number(body, what)
    }

    /// The number of a place, for the marks of the code that no optimizer
    /// changes ([`DebugInfo::places`]).
    pub fn place(&mut self, place: Place) -> u32 {
        self.info.place(place)
    }

    /// The `DIGlobalVariableExpression` of a variable with static storage.
    pub fn global(&mut self, symbol: &str, expression: NodeId) {
        self.info.globals.push((symbol.to_string(), vec![expression]));
    }

    /// What the marks mean. `unit` is the `DICompileUnit`; `exact`: the
    /// functions have the marks of code that no optimizer changes.
    pub fn finish(self, unit: NodeId, exact: bool) -> Result<DebugInfo, String> {
        let Written { mut text, nodes, mut info } = self;
        text.push_str(&format!("!llvm.dbg.cu = !{{!{}}}\n", unit.0));
        let metadata = Metadata::of_text(&text, exact)?;
        let ids: Vec<Option<NodeId>> = (0..nodes).map(|n| metadata.named(&n.to_string())).collect();
        let settle = |id: &mut NodeId| {
            *id = ids.get(id.0 as usize).copied().flatten().ok_or(format!("the node !{} is not written", id.0))?;
            Ok::<_, String>(())
        };
        for body in &mut info.bodies {
            settle(&mut body.subprogram)?;
            for n in &mut body.numbered {
                match n {
                    Numbered::Block(id) => settle(id)?,
                    Numbered::Variable(v) => settle(&mut v.node)?,
                }
            }
        }
        info.places.iter_mut().try_for_each(|p| settle(&mut p.scope))?;
        info.globals.iter_mut().flat_map(|g| &mut g.1).try_for_each(settle)?;
        (info.numbers, info.place_numbers) = Default::default();
        info.metadata = Arc::new(metadata);
        Ok(info)
    }
}

/// The most scopes one is in, and calls it is inlined in: beyond, or in a
/// cycle, the scope is not described.
const DEPTH: usize = 512;
/// The most ways to read the marks of one variable in a function.
const FORMS: usize = 64;

/// A scope of the code of a function: itself, a call inlined, a block.
#[derive(Clone, Copy)]
struct Scope {
    parent: usize,
    depth: usize,
    /// The number of its call in the marks: 0 for the function.
    call: u32,
    /// The index in the bodies of the function it is of.
    body: usize,
    /// The number of the mark that says where its code is; none for the
    /// function itself.
    mark: Option<u32>,
}

/// A variable of an inlined call or of the function: its node, and the
/// location of the call.
type Whose = (NodeId, Option<NodeId>);

/// What a record says, before the values are known.
#[derive(Clone, Debug, PartialEq)]
struct Form {
    holds: Holds,
    ops: Vec<(String, Vec<u64>)>,
    part: Option<(u64, u64)>,
}

impl Form {
    /// Whether what one says of the variable replaces what the other says.
    fn meets(&self, other: &Form) -> bool {
        match (self.part, other.part) {
            (Some((a, n)), Some((b, m))) => a < b.saturating_add(m) && b < a.saturating_add(n),
            _ => true,
        }
    }
}

/// The marks of the function being translated.
pub(crate) struct Marks {
    meta: Arc<Metadata>,
    subprogram: NodeId,
    scopes: Vec<Scope>,
    /// The scope of each lexical scope and call met; none for one that is
    /// not understood.
    known: HashMap<(NodeId, Option<NodeId>), Option<usize>>,
    /// The scope and the place of each location met.
    locations: HashMap<NodeId, Option<(usize, Place)>>,
    pub inlined: Vec<InlinedCall>,
    /// With the optimizer: the line of the code being translated.
    pub site: Site,
    /// The blocks that declare variables: the others are part of the scope
    /// around them.
    declaring: HashSet<NodeId>,
    /// The functions whose lists of variables have been read for it.
    listed: HashSet<NodeId>,
    /// The forms of the records of each variable.
    forms: HashMap<Whose, Vec<Form>>,
    /// The variables in one slot of the frame wherever they are in scope.
    in_slots: HashSet<Whose>,
    /// The records taken before the store of a line of the file, by their
    /// lines.
    early: HashMap<u32, Vec<u32>>,
    taken: HashSet<u32>,
    /// The scope at the start of each block of the function.
    starts: HashMap<String, usize>,
    /// The marks of the scopes that end at the start of each block; those of
    /// the block being translated, until they are placed.
    ends: HashMap<String, Vec<u32>>,
    ending: Vec<u32>,
    /// The scope at the point of the translation, and the last place given
    /// in the block.
    scope: usize,
    place: Option<u32>,
}

/// The location of the instruction of a line.
fn whose(meta: &Metadata, record: &Record, line: u32) -> Option<Whose> {
    let variable = meta.at(record.variable)?;
    let at = meta.location(line).and_then(|l| meta.node(l)).and_then(|l| l.node("inlinedAt"));
    (meta.node(variable)?.kind == "DILocalVariable").then_some((variable, at))
}

/// The operations of an expression and the part of the variable it is of;
/// none for one with an operation that is not among those understood.
type Expression = (Vec<(String, Vec<u64>)>, Option<(u64, u64)>);

fn expression(meta: &Metadata, at: u32) -> Option<Expression> {
    let mut ops: Vec<(String, Vec<u64>)> = vec![];
    let mut part = None;
    for (op, numbers) in meta.expression(meta.at(at)?)? {
        let count = match op {
            "DW_OP_LLVM_fragment" => {
                let [from, bits] = numbers[..] else { return None };
                if part.is_some() || bits == 0 || !(from | bits).is_multiple_of(8) {
                    return None;
                }
                from.checked_add(bits)?;
                part = Some((from, bits));
                continue;
            }
            "DW_OP_LLVM_convert" if matches!(numbers.first(), Some(1..=64)) => 2,
            "DW_OP_plus_uconst" | "DW_OP_constu" | "DW_OP_consts" => 1,
            "DW_OP_deref" | "DW_OP_plus" | "DW_OP_minus" | "DW_OP_mul" | "DW_OP_and" | "DW_OP_or" | "DW_OP_xor"
            | "DW_OP_shl" | "DW_OP_neg" | "DW_OP_not" | "DW_OP_stack_value" => 0,
            _ => return None,
        };
        // The part comes last, the mark of a value before it.
        let closed = part.is_some() || ops.last().is_some_and(|o| o.0 == "DW_OP_stack_value");
        if closed || numbers.len() != count {
            return None;
        }
        ops.push((op.to_string(), numbers));
    }
    Some((ops, part))
}

/// What operations make of a constant of `bits` bits, and the bits of the
/// result; none where memory is read.
pub fn evaluate(value: u64, bits: u32, ops: &[(String, Vec<u64>)]) -> Option<(u64, u32)> {
    let mut stack = vec![value];
    // The bits of the value on the top that are those of the variable, and
    // whether the highest of them is a sign.
    let (mut bits, mut signed) = (bits, false);
    for (op, numbers) in ops {
        let n = numbers.first().copied().unwrap_or(0);
        let binary = match op.as_str() {
            "DW_OP_plus" => u64::wrapping_add,
            "DW_OP_minus" => u64::wrapping_sub,
            "DW_OP_mul" => u64::wrapping_mul,
            "DW_OP_and" => std::ops::BitAnd::bitand,
            "DW_OP_or" => std::ops::BitOr::bitor,
            "DW_OP_xor" => std::ops::BitXor::bitxor,
            "DW_OP_shl" => |a: u64, b: u64| u32::try_from(b).ok().and_then(|b| a.checked_shl(b)).unwrap_or(0),
            "DW_OP_constu" | "DW_OP_consts" => {
                stack.push(n);
                continue;
            }
            "DW_OP_stack_value" => continue,
            op => {
                let top = stack.last_mut()?;
                match op {
                    "DW_OP_neg" => *top = top.wrapping_neg(),
                    "DW_OP_not" => *top = !*top,
                    "DW_OP_plus_uconst" => *top = top.wrapping_add(n),
                    "DW_OP_LLVM_convert" if stack.len() == 1 => {
                        let to = n as u32;
                        if to > bits {
                            stack[0] = extended(stack[0], bits, signed);
                        }
                        (bits, signed) = (to, numbers[1] == 1);
                    }
                    _ => return None,
                }
                continue;
            }
        };
        let (b, a) = (stack.pop()?, stack.pop()?);
        stack.push(binary(a, b));
    }
    match stack[..] {
        [value] => Some((value, bits)),
        _ => None,
    }
}

/// The low `bits` of a value, with their sign or without.
fn extended(value: u64, bits: u32, signed: bool) -> u64 {
    let unused = 64 - bits.clamp(1, 64);
    if signed { ((value << unused) as i64 >> unused) as u64 } else { value << unused >> unused }
}

/// The form of a record; none for one whose variable is not known from
/// there on.
fn form(meta: &Metadata, record: &Record) -> Option<Form> {
    let (mut ops, part) = expression(meta, record.expression)?;
    if let Some(bits) = record.value.as_ref().and_then(|v| odd(&v.ty)) {
        // The bits of its container above its own say nothing: the first
        // operation leaves them out. A truth value has no other.
        match ops.first() {
            Some((op, n)) if op == "DW_OP_LLVM_convert" && n[0] <= bits.into() => {}
            None if bits == 1 => {
                let convert = |n| ("DW_OP_LLVM_convert".to_string(), vec![n, 0]);
                ops = vec![convert(1), convert(8), ("DW_OP_stack_value".into(), vec![])];
            }
            _ => return None,
        }
    }
    let last = ops.last().map(|o| o.0.as_str());
    let holds = if record.declare {
        // An address, whatever is done with it.
        if last == Some("DW_OP_stack_value") {
            return None;
        }
        Holds::Address
    } else {
        match last {
            None | Some("DW_OP_stack_value") => Holds::Value,
            Some("DW_OP_deref") => {
                ops.pop();
                Holds::Address
            }
            _ => return None,
        }
    };
    Some(Form { holds, ops, part })
}

impl Marks {
    /// What is known of a function before it is translated; none for one
    /// without debugging information.
    pub fn new(info: &mut DebugInfo, lf: &llvm::Function, symbol: &str) -> Option<Marks> {
        let meta = info.metadata.clone();
        let subprogram = meta.function(&lf.name)?;
        if meta.node(subprogram)?.kind != "DISubprogram" {
            return None;
        }
        let body = info.body(symbol.to_string(), subprogram);
        let mut marks = Marks {
            meta: meta.clone(),
            subprogram,
            scopes: vec![Scope { parent: 0, depth: 0, call: 0, body, mark: None }],
            known: HashMap::new(),
            locations: HashMap::new(),
            site: Site::NONE,
            inlined: vec![],
            declaring: info.of_statics.clone(),
            listed: HashSet::new(),
            forms: HashMap::new(),
            in_slots: HashSet::new(),
            early: HashMap::new(),
            taken: HashSet::new(),
            starts: HashMap::new(),
            ends: HashMap::new(),
            ending: vec![],
            scope: 0,
            place: None,
        };
        marks.records(lf);
        marks.flow(info, lf);
        Some(marks)
    }

    /// Reads the records of the function: the blocks that declare
    /// variables, the forms of each variable, and which are in one slot
    /// wherever they are in scope.
    fn records(&mut self, lf: &llvm::Function) {
        let meta = self.meta.clone();
        let mut of: HashMap<Whose, Vec<(&Record, &llvm::BasicBlock, usize)>> = HashMap::new();
        for b in &lf.blocks {
            for (i, inst) in b.insts.iter().enumerate() {
                if !is_record(&inst.kind) {
                    continue;
                }
                let Some(record) = meta.records.get(&inst.line) else { continue };
                let Some(key) = whose(&meta, record, inst.line) else { continue };
                self.declaring.extend(meta.node(key.0).and_then(|v| v.node("scope")));
                of.entry(key).or_default().push((record, b, i));
                let forms = self.forms.entry(key).or_default();
                if let Some(form) = form(&meta, record)
                    && !forms.contains(&form)
                    && forms.len() <= FORMS
                {
                    forms.push(form);
                }
            }
        }
        for (key, records) in of {
            let address = |r: &Record| match (r.declare, &r.assigned) {
                (true, _) => r.value.clone(),
                (false, Some((_, address, _))) => address.clone(),
                (false, None) => None,
            };
            let first = address(records[0].0);
            let one = first.is_some_and(|a| matches!(a.value, Operand::Local(_)))
                && records.iter().all(|(r, b, i)| {
                    address(r) == address(records[0].0) && (r.declare || stored_before(&meta, r, b, *i))
                });
            // Parts of the variable, each in a slot of its own.
            let parts: Vec<_> = records.iter().filter_map(|(r, ..)| form(&meta, r).and_then(|f| f.part)).collect();
            let apart = records.len() == parts.len()
                && records.iter().all(|(r, ..)| r.declare)
                && records.len() <= FORMS
                && (0..parts.len()).all(|i| {
                    (0..i).all(|j| parts[i].0 + parts[i].1 <= parts[j].0 || parts[j].0 + parts[j].1 <= parts[i].0)
                });
            if one || apart {
                self.in_slots.insert(key);
            }
            // A declaration after a store of the variable in its block, as
            // those of the parameters, is taken before it: the optimizer
            // then marks the value stored.
            for &(r, b, i) in records.iter().filter(|(r, ..)| r.declare && !meta.exact && (one || apart)) {
                let Some(slot) = &r.value else { continue };
                if let Some(store) = b.insts[..i].iter().find(|s| writes(s, slot)) {
                    self.early.entry(store.line).or_default().push(b.insts[i].line);
                }
            }
        }
    }

    /// The scope of a lexical scope, in the code of a call inlined.
    fn scope_of(&mut self, info: &mut DebugInfo, scope: NodeId, at: Option<NodeId>) -> Option<usize> {
        if let Some(&known) = self.known.get(&(scope, at)) {
            return known;
        }
        let meta = self.meta.clone();
        // The calls it is inlined in, the outermost last.
        let mut chain = vec![(scope, at)];
        let mut next = at;
        while let Some(call) = next {
            let Some(node) = meta.node(call).filter(|n| n.kind == "DILocation") else { break };
            let Some(scope) = node.node("scope") else { break };
            next = node.node("inlinedAt");
            chain.push((scope, next));
            if chain.len() > DEPTH {
                break;
            }
        }
        let whole = next.is_none();
        let mut found = None;
        for (i, &(scope, at)) in chain.iter().enumerate().rev() {
            found = match self.known.get(&(scope, at)) {
                Some(&known) => known,
                None if !whole => None,
                None => {
                    let around = if i + 1 == chain.len() { None } else { found };
                    let new = self.add_scope(info, scope, at, around);
                    self.known.insert((scope, at), new);
                    new
                }
            };
            if found.is_none() {
                break;
            }
        }
        self.known.insert((scope, at), found);
        found
    }

    /// Adds the blocks around a scope and the call they are of, in the
    /// scope of that call (`around`).
    fn add_scope(
        &mut self,
        info: &mut DebugInfo,
        scope: NodeId,
        at: Option<NodeId>,
        around: Option<usize>,
    ) -> Option<usize> {
        let meta = self.meta.clone();
        // The blocks from it to its function.
        let mut blocks = vec![];
        let mut next = scope;
        let mut steps = 0;
        let subprogram = loop {
            let node = meta.node(next)?;
            match node.kind {
                "DISubprogram" => break next,
                "DILexicalBlock" => blocks.push(next),
                "DILexicalBlockFile" => {}
                _ => return None,
            }
            next = node.node("scope")?;
            steps += 1;
            if steps > DEPTH {
                return None;
            }
        };
        if self.listed.insert(subprogram) {
            // The variables without a record too: one is not to be taken
            // for another of its name around it.
            for v in meta.node(subprogram)?.items("retainedNodes").into_iter().flatten() {
                self.declaring.extend(meta.node(v).and_then(|v| v.node("scope")));
            }
        }
        blocks.retain(|b| self.declaring.contains(b));
        let mut current = match (at, around) {
            (None, _) if subprogram == self.subprogram => 0,
            (Some(at), Some(around)) => match self.known.get(&(subprogram, Some(at))) {
                Some(&known) => known?,
                None => {
                    let new = self.add_call(info, subprogram, at, around);
                    self.known.insert((subprogram, Some(at)), new);
                    new?
                }
            },
            _ => return None,
        };
        for &block in blocks.iter().rev() {
            if let Some(&Some(known)) = self.known.get(&(block, at)) {
                current = known;
                continue;
            }
            let of = self.scopes[current];
            let n = info.number(of.body, Numbered::Block(block))?;
            let mark = debug_var(of.call, n)?;
            self.scopes.push(Scope { parent: current, depth: of.depth + 1, mark: Some(mark), ..of });
            current = self.scopes.len() - 1;
            self.known.insert((block, at), Some(current));
        }
        Some(current)
    }

    /// Adds a call that LLVM inlined.
    fn add_call(&mut self, info: &mut DebugInfo, callee: NodeId, at: NodeId, around: usize) -> Option<usize> {
        let of = self.scopes[around];
        let mark = debug_var(self.inlined.len() as u32 + 1, DEBUG_SCOPE_MARK)?;
        let node = self.meta.node(at)?;
        let name = format!("!{}", callee.0);
        let body = info.body(name.clone(), callee);
        // Its place, in the file of the function it is in: a debugger takes
        // it for a line of that one.
        let known = node.node("scope").is_some_and(|s| in_file(&self.meta, s, info.bodies[of.body].subprogram));
        let place = |field: &str| if known { small(node.number(field)) } else { 0 };
        self.inlined.push(InlinedCall { callee: name, parent: of.call, line: place("line"), column: place("column") });
        let call = self.inlined.len() as u32;
        self.scopes.push(Scope { parent: around, depth: of.depth + 1, call, body, mark: Some(mark) });
        Some(self.scopes.len() - 1)
    }

    /// The scope and the place of the instruction of a line.
    fn location(&mut self, info: &mut DebugInfo, line: u32) -> Option<(usize, Place)> {
        let id = self.meta.location(line)?;
        if let Some(&known) = self.locations.get(&id) {
            return known;
        }
        let meta = self.meta.clone();
        let found = meta.node(id).filter(|n| n.kind == "DILocation").and_then(|n| {
            let scope = n.node("scope")?;
            let place = Place { scope, line: small(n.number("line")), column: small(n.number("column")) };
            Some((self.scope_of(info, scope, n.node("inlinedAt"))?, place))
        });
        self.locations.insert(id, found);
        found
    }

    /// The nearest scope around both.
    fn common(&self, mut a: usize, mut b: usize) -> usize {
        while a != b {
            if self.scopes[a].depth >= self.scopes[b].depth {
                a = self.scopes[a].parent;
            } else {
                b = self.scopes[b].parent;
            }
        }
        a
    }

    /// The scope at the start of each block: what those at the ends of the
    /// blocks before it have in common.
    fn flow(&mut self, info: &mut DebugInfo, lf: &llvm::Function) {
        let index: HashMap<&str, usize> = lf.blocks.iter().enumerate().map(|(i, b)| (b.name.as_str(), i)).collect();
        // The last scope of each block that has a location.
        let last: Vec<Option<usize>> = lf
            .blocks
            .iter()
            .map(|b| {
                let lines = b.insts.iter().filter(|i| !starts_block(&i.kind) && !is_record(&i.kind)).map(|i| i.line);
                let lines: Vec<u32> = lines.chain([b.line]).collect();
                lines.iter().rev().find_map(|&l| self.location(info, l)).map(|l| l.0)
            })
            .collect();
        let mut starts: Vec<Option<usize>> = vec![None; lf.blocks.len()];
        let mut work = std::collections::VecDeque::new();
        if !lf.blocks.is_empty() {
            starts[0] = Some(0);
            work.push_back(0);
        }
        while let Some(b) = work.pop_front() {
            let end = last[b].or(starts[b]).unwrap_or(0);
            for name in successors(&lf.blocks[b]) {
                let Some(&s) = index.get(name) else { continue };
                let new = starts[s].map_or(end, |old| self.common(old, end));
                if starts[s] != Some(new) {
                    starts[s] = Some(new);
                    work.push_back(s);
                }
            }
        }
        // The optimizer may leave one way alone to a block, or give each a
        // copy of it: what is left on some of the ways ends in the block.
        if !self.meta.exact {
            for (b, start) in lf.blocks.iter().zip(&starts) {
                let Some(mut s) = last.get(index[b.name.as_str()]).copied().flatten().or(*start) else { continue };
                let mut open = vec![];
                while s != 0 {
                    open.push(s);
                    s = self.scopes[s].parent;
                }
                for next in successors(b) {
                    let to = index.get(next).and_then(|&i| starts[i]).unwrap_or(0);
                    let ends = open.iter().take_while(|&&s| s != to && !self.is_in(to, s));
                    let marks: Vec<u32> = ends.filter_map(|&s| self.scopes[s].mark).collect();
                    let all = self.ends.entry(next.to_string()).or_default();
                    for m in marks {
                        if !all.contains(&m) {
                            all.push(m);
                        }
                    }
                }
            }
        }
        self.starts = lf.blocks.iter().zip(starts).map(|(b, s)| (b.name.clone(), s.unwrap_or(0))).collect();
    }

    /// Whether a scope is inside another, or is that one.
    fn is_in(&self, mut scope: usize, other: usize) -> bool {
        while self.scopes[scope].depth > self.scopes[other].depth {
            scope = self.scopes[scope].parent;
        }
        scope == other
    }

    /// At the start of a block of the function.
    pub fn start(&mut self, block: &str) {
        self.scope = self.starts.get(block).copied().unwrap_or(0);
        self.place = None;
        self.ending = self.ends.remove(block).unwrap_or_default();
    }
}

/// Whether an instruction stores a value at an address.
fn writes(inst: &llvm::Inst, address: &llvm::Typed) -> bool {
    matches!(&inst.kind, llvm::InstKind::Store { ptr, .. } if ptr.value == address.value)
}

/// The bits of an integer that is in a wider container.
fn odd(ty: &llvm::Ty) -> Option<u32> {
    match ty {
        llvm::Ty::Int(bits) if *bits < 64 && !crate::translate::native(*bits) => Some(*bits),
        _ => None,
    }
}

/// Whether the lines of a scope are of the file of its function.
fn in_file(meta: &Metadata, scope: NodeId, subprogram: NodeId) -> bool {
    let file = |n: NodeId| meta.node(n).and_then(|n| n.node("file"));
    file(scope) == file(subprogram)
}

fn small(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(0)
}

/// Whether an instruction must come first in its block: no mark is before
/// it.
pub(crate) fn starts_block(kind: &InstKind) -> bool {
    matches!(kind, InstKind::Phi { .. } | InstKind::LandingPad { .. })
}

/// Whether an instruction is a debug record.
pub(crate) fn is_record(kind: &InstKind) -> bool {
    matches!(kind, InstKind::Call { callee: Operand::Const(Const::Global(name)), .. } if name.starts_with("llvm.dbg."))
}

/// Whether what a record `llvm.dbg.assign` says assigned is in the memory
/// of the variable there: the instruction that writes it (with the same
/// mark) is before it in its block, and nothing between them writes.
fn stored_before(meta: &Metadata, record: &Record, block: &llvm::BasicBlock, at: usize) -> bool {
    let Some((Some(id), _, _)) = &record.assigned else { return false };
    let Some(id) = meta.at(*id) else { return false };
    for inst in block.insts[..at].iter().rev() {
        if is_record(&inst.kind) {
            continue;
        }
        if meta.assign_id(inst.line) == Some(id) {
            return true;
        }
        if matches!(
            inst.kind,
            InstKind::Store { .. } | InstKind::Call { .. } | InstKind::AtomicRmw { .. } | InstKind::CmpXchg { .. }
        ) {
            return false;
        }
    }
    false
}

impl Fx<'_, '_> {
    fn mark(&mut self, var: u32, what: DebugValue) {
        self.push(Inst::Debug(var, what), None);
    }

    /// The marks before the instruction (or the end of a block) of a line
    /// of the file: the scopes its code leaves and enters, and its place.
    pub(crate) fn mark_place(&mut self, line: u32, call: bool) {
        let (Some(marks), Some(info)) = (&mut self.debug, &self.cx.debug) else { return };
        let mut info = info.borrow_mut();
        let exact = info.metadata.exact;
        marks.site = Site::NONE;
        let Some((scope, place)) = marks.location(&mut info, line) else {
            // A call without a place has not that of the one before it.
            if call && !exact && marks.place.is_some() {
                marks.place = None;
                drop(info);
                self.mark(DEBUG_CALL_MARK, DebugValue::Line(0, 0));
            }
            return;
        };
        let mut out: Vec<(u32, DebugValue)> = vec![];
        if scope != marks.scope {
            let common = marks.common(scope, marks.scope);
            let path = |mut s: usize| {
                let mut path = vec![];
                while s != common {
                    path.extend(marks.scopes[s].mark);
                    s = marks.scopes[s].parent;
                }
                path
            };
            out.extend(path(marks.scope).into_iter().map(|m| (m, DebugValue::Out)));
            out.extend(path(scope).into_iter().rev().map(|m| (m, DebugValue::Declared)));
            marks.scope = scope;
        }
        if exact {
            let n = info.place(place);
            if marks.place != Some(n) {
                marks.place = Some(n);
                out.push((DEBUG_CALL_MARK, DebugValue::Line(n, 0)));
            }
        } else {
            // Of the file of its function only, which the mark means.
            let scope = marks.scopes[scope];
            let same = in_file(&info.metadata, place.scope, info.bodies[scope.body].subprogram);
            let (line, column) = if same { (place.line, place.column) } else { (0, 0) };
            marks.site = Site { line, scope: scope.call };
            if call {
                marks.place = Some(0);
                out.extend(debug_var(scope.call, DEBUG_CALL_MARK).map(|m| (m, DebugValue::Line(line, column))));
            }
        }
        drop(info);
        for (var, what) in out {
            self.mark(var, what);
        }
    }

    /// The blocks added since `before`: their code is of the place of the
    /// instruction that made them.
    pub(crate) fn mark_blocks(&mut self, before: usize) {
        let Some(marks) = &self.debug else { return };
        let exact = self.cx.debug.as_ref().is_some_and(|i| i.borrow().metadata.exact);
        let Some(place) = marks.place.filter(|_| exact) else { return };
        for b in before..self.f.blocks.len() {
            let mark = self.f.add_inst(Inst::Debug(DEBUG_CALL_MARK, DebugValue::Line(place, 0)), None);
            let insts = &self.f.blocks[b].insts;
            let first = |&&v: &&Value| matches!(self.f.inst(v), Inst::Phi(_) | Inst::LandingPad { .. });
            let at = insts.iter().take_while(first).count();
            self.f.blocks[b].insts.insert(at, mark);
        }
    }

    /// The ends of the scopes left on some of the ways to the block.
    pub(crate) fn mark_ends(&mut self) {
        let ends = self.debug.as_mut().map(|marks| std::mem::take(&mut marks.ending));
        for mark in ends.unwrap_or_default() {
            self.mark(mark, DebugValue::Out);
        }
    }

    /// The records taken before the store of a line of the file.
    pub(crate) fn mark_early(&mut self, line: u32) {
        let early = self.debug.as_mut().and_then(|marks| marks.early.get(&line).cloned());
        for record in early.unwrap_or_default() {
            self.mark_record(record);
            if let Some(marks) = &mut self.debug {
                marks.taken.insert(record);
            }
        }
    }

    /// The marks of a debug record, that of a line of the file.
    pub(crate) fn mark_record(&mut self, line: u32) {
        let (Some(marks), Some(info)) = (&mut self.debug, &self.cx.debug) else { return };
        let mut info = info.borrow_mut();
        let meta = marks.meta.clone();
        let Some(record) = meta.records.get(&line).filter(|_| !marks.taken.contains(&line)) else { return };
        let Some(key) = whose(&meta, record, line) else { return };
        let Some(scope) = meta.node(key.0).and_then(|v| v.node("scope")) else { return };
        let Some(scope) = marks.scope_of(&mut info, scope, key.1).map(|s| marks.scopes[s]) else { return };
        let in_slot = marks.in_slots.contains(&key);
        let forms = marks.forms.get(&key).cloned().unwrap_or_default();
        let form = form(&meta, record).filter(|_| forms.len() <= FORMS);
        let known = form.is_some();
        drop(info);
        let value = match (&form, &record.assigned) {
            (None, _) => None,
            // In memory all along; or in a slot that is written elsewhere
            // too, where its value is not told.
            (_, Some((_, Some(address), _))) if in_slot => self.known_value(address),
            (_, Some((_, Some(address), _))) if matches!(address.value, Operand::Local(_)) => None,
            _ => record.value.as_ref().and_then(|v| self.known_value(v)),
        };
        let is_slot = |f: &Function, v: Value| matches!(f.inst(v), Inst::Slot { .. });
        // Of what is assigned, the expression is that of the value.
        let assigned = record.assigned.is_some() && in_slot;
        let found = match (form, value) {
            (Some(form), Some(DebugValue::Value(v))) if is_slot(&self.f, v) => {
                let address = assigned || form.holds == Holds::Address;
                let plain = !assigned || form.ops.is_empty();
                let form = Form { holds: Holds::Slot, ..form };
                (address && plain && in_slot).then_some((form, DebugValue::Addr(v)))
            }
            (Some(_), _) if assigned => None,
            // A constant is no address.
            (Some(form), Some(c @ DebugValue::Const(..))) => (form.holds == Holds::Value).then_some((form, c)),
            (Some(form), Some(value)) => Some((form, value)),
            _ => None,
        };
        // What the other forms of the variable said no longer holds.
        let info = self.cx.debug.as_ref().expect("checked");
        let mut out: Vec<(u32, DebugValue)> = vec![];
        let number = |form: &Form| {
            let (holds, ops, part) = (form.holds, form.ops.clone(), form.part);
            let variable = Variable { node: key.0, holds, ops, part };
            debug_var(scope.call, info.borrow_mut().number(scope.body, Numbered::Variable(variable))?)
        };
        for other in &forms {
            if !in_slot && found.as_ref().is_none_or(|(f, _)| f != other && f.meets(other)) {
                out.extend(number(other).map(|n| (n, DebugValue::Unknown)));
            }
        }
        if !known && forms.is_empty() {
            // It is there, in its scope, and its value is not known.
            let form = Form { holds: Holds::Value, ops: vec![], part: None };
            out.extend(number(&form).map(|n| (n, DebugValue::Unknown)));
        }
        if let Some((form, value)) = found
            && let Some(n) = number(&form)
        {
            if !matches!(value, DebugValue::Addr(_)) {
                out.push((n, DebugValue::Declared));
            }
            out.push((n, value));
        }
        for (var, what) in out {
            self.mark(var, what);
        }
    }

    /// The value a record names: one the function has, or a constant,
    /// without code to make it.
    fn known_value(&self, t: &llvm::Typed) -> Option<DebugValue> {
        let ty = match self.lay().resolve(&t.ty).ok()? {
            llvm::Ty::Int(bits) if *bits <= 64 => crate::translate::Sc::Int(*bits).ty(),
            llvm::Ty::Float => Type::F32,
            llvm::Ty::Double => Type::F64,
            llvm::Ty::Ptr => Type::Ptr,
            _ => return None,
        };
        match &t.value {
            Operand::Local(name) => match self.vals.get(name)?[..] {
                [v] if self.ty(v) == ty => Some(DebugValue::Value(v)),
                _ => None,
            },
            Operand::Const(Const::Int(x)) if !ty.is_float() && ty != Type::Ptr => {
                Some(DebugValue::Const(ty, *x as u64 & ty.mask()))
            }
            Operand::Const(Const::Float(x)) if ty == Type::F64 => Some(DebugValue::Const(ty, x.to_bits())),
            Operand::Const(Const::Float(x)) if ty == Type::F32 => {
                Some(DebugValue::Const(ty, crate::consts::float_bits(*x).into()))
            }
            Operand::Const(Const::Null) if ty == Type::Ptr => Some(DebugValue::Const(ty, 0)),
            _ => None,
        }
    }
}

/// Settles the marks of a function translated: a value a mark names that is
/// not computed on every way to the mark is not known there.
pub(crate) fn settle(f: &mut Function) {
    use ryvex_ir::analysis::{Cfg, DomTree};
    let cfg = Cfg::new(f);
    let dom = DomTree::new(&cfg);
    let mut home: HashMap<Value, (Block, usize)> = HashMap::new();
    for b in f.block_ids() {
        for (i, &v) in f.block(b).insts.iter().enumerate() {
            home.insert(v, (b, i));
        }
    }
    for b in f.block_ids().collect::<Vec<_>>() {
        for (i, v) in f.block(b).insts.clone().into_iter().enumerate() {
            let Inst::Debug(_, what) = f.inst(v) else { continue };
            let Some(x) = what.operand() else { continue };
            let there = home.get(&x).is_some_and(|&(d, at)| if d == b { at < i } else { dom.dominates(d, b) });
            if !there && let Inst::Debug(_, what) = f.inst_mut(v) {
                *what = DebugValue::Unknown;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_that_a_front_end_writes() {
        let mut w = Written::default();
        let unit = w.reserve();
        let subprogram = w.reserve();
        let file = w.add(&format!("!DIFile(filename: {}, directory: {})", quoted("a \"b\"\\é.rs"), quoted("/w")));
        w.write(unit, &format!("distinct !DICompileUnit(language: DW_LANG_Rust, file: {})", Name(Some(file))));
        let (body, again) = (w.body("f", subprogram), w.body("f", subprogram));
        assert_eq!(body, again);
        let none = w.list(&[None, Some(file)]);
        let text = format!("distinct !DISubprogram(name: \"f\", scope: {}, file: {}", Name(None), Name(Some(file)));
        w.write(subprogram, &format!("{text}, unit: {}, retainedNodes: {})", Name(Some(unit)), Name(Some(none))));
        let block = w.add(&format!("distinct !DILexicalBlock(scope: {}, line: 3)", Name(Some(subprogram))));
        assert_eq!(w.number(body, Numbered::Block(block)), Some(0));
        assert_eq!(w.number(body, Numbered::Block(block)), Some(0));
        let place = Place { scope: block, line: 3, column: 9 };
        assert_eq!((w.place(place), w.place(Place { line: 4, ..place }), w.place(place)), (0, 1, 0));
        let info = w.finish(unit, true).expect("the nodes");
        let of = |id: NodeId| info.metadata.node(id).expect("a node");
        let subprogram = of(info.bodies[info.functions["f"]].subprogram);
        assert_eq!(subprogram.kind, "DISubprogram");
        let Numbered::Block(block) = info.bodies[0].numbered[0] else { panic!("a block") };
        assert_eq!((of(block).kind, of(block).number("line")), ("DILexicalBlock", 3));
        assert_eq!(info.places[0].scope, block);
        let file = of(subprogram.node("file").expect("its file"));
        assert_eq!(file.text("filename").as_deref(), Some("a \"b\"\\é.rs"));
        assert!(info.metadata.exact);
    }

    /// A node named and never written is an error, not another node.
    #[test]
    fn a_node_that_is_not_written() {
        let mut w = Written::default();
        let unit = w.add("distinct !DICompileUnit(language: DW_LANG_Rust)");
        let missing = w.reserve();
        w.body("f", missing);
        assert!(w.finish(unit, false).is_err());
    }
}
