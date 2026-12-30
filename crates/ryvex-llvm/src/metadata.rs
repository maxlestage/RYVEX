//! The debugging information of a module of LLVM IR: the nodes `!DI...` of
//! its metadata, read when they are asked for, and the places of what the
//! instructions, the functions and the variables say of them.
//!
//! The nodes make a graph with cycles, of any size and any depth, and
//! nothing says that a file is well made. So nothing is read ahead: the
//! tokens of the file are kept, a node is the place of its first token
//! ([`NodeId`]), and [`Metadata::node`] reads the fields of one node, never
//! those of the nodes it names. A name that leads nowhere, a field of
//! another kind than the one asked for are as if they were not there: the
//! debugging information of a program is no reason to refuse it.

use crate::lexer::{Tok, Token};
use crate::llvm::Typed;
use std::collections::HashMap;

/// A node of the metadata: the place of its first token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

/// What a debug record says (`#dbg_value`, or the call of the intrinsic).
/// The places are those of tokens ([`Metadata::at`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// `llvm.dbg.declare`: the value is the address of the variable, in the
    /// whole of its scope.
    pub declare: bool,
    /// None for one that is not a value of the module (`!DIArgList(...)`,
    /// an empty node).
    pub value: Option<Typed>,
    pub variable: u32,
    pub expression: u32,
    /// Of `llvm.dbg.assign`: its mark (`DIAssignID`), the address the
    /// variable is stored at, the expression of that address.
    pub assigned: Option<(Option<u32>, Option<Typed>, Option<u32>)>,
}

/// The debugging information of a module.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Metadata {
    pub(crate) toks: Vec<Token>,
    /// The optimizer of RYVEX does not change the module: every instruction
    /// has a mark of its place ([`crate::debug`]).
    pub(crate) exact: bool,
    /// The place of each named or numbered node.
    nodes: HashMap<String, u32>,
    /// The units (`!llvm.dbg.cu`), and below the `!dbg` of functions,
    /// variables and instructions (by their line in the file): the places
    /// of the names of their nodes.
    pub(crate) units: Vec<u32>,
    pub(crate) functions: HashMap<String, u32>,
    pub(crate) globals: HashMap<String, Vec<u32>>,
    pub(crate) locations: HashMap<u32, u32>,
    /// The marks `!DIAssignID` of instructions.
    pub(crate) assign_ids: HashMap<u32, u32>,
    pub(crate) records: HashMap<u32, Record>,
}

impl Metadata {
    pub(crate) fn new(exact: bool) -> Metadata {
        Metadata { exact, ..Default::default() }
    }

    /// Keeps the node `name`, whose first token (after `distinct`) is at
    /// `at`.
    pub(crate) fn define(&mut self, name: &str, toks: &[Token], at: usize) {
        if name == "llvm.dbg.cu" {
            let line = toks.get(at).map(|t| t.line);
            let names = toks.iter().enumerate().skip(at + 1).take_while(|(_, t)| Some(t.line) == line);
            self.units.extend(names.filter(|(_, t)| matches!(t.tok, Tok::Meta(_))).map(|(i, _)| i as u32));
        } else {
            self.nodes.insert(name.to_string(), at as u32);
        }
    }

    /// The nodes of a text that has nothing else, one on each line.
    pub(crate) fn of_text(text: &str, exact: bool) -> Result<Metadata, String> {
        let toks = crate::lexer::lex(text).map_err(|e| e.to_string())?;
        let mut metadata = Metadata::new(exact);
        let mut at = 0;
        while let Some(first) = toks.get(at) {
            let after = |n: usize| toks.get(at + n).map(|t| &t.tok);
            if let (Tok::Meta(name), Some(Tok::Punct('='))) = (&first.tok, after(1)) {
                let distinct = matches!(after(2), Some(Tok::Ident(d)) if d == "distinct");
                metadata.define(name, &toks, at + if distinct { 3 } else { 2 });
            }
            at += toks[at..].iter().take_while(|t| t.line == first.line).count();
        }
        metadata.toks = toks;
        Ok(metadata)
    }

    /// The node of a name (`5` for `!5`).
    pub(crate) fn named(&self, name: &str) -> Option<NodeId> {
        self.nodes.get(name).copied().map(NodeId)
    }

    fn tok(&self, at: u32) -> Option<&Tok> {
        self.toks.get(at as usize).map(|t| &t.tok)
    }

    /// The node at a place: written there, or named there.
    pub fn at(&self, at: u32) -> Option<NodeId> {
        let Some(Tok::Meta(name)) = self.tok(at) else { return None };
        // The `{` after a name is that of a function.
        let written = |at: u32| match (self.tok(at), self.tok(at + 1)) {
            (Some(Tok::Meta(kind)), Some(Tok::Punct('('))) => !kind.is_empty(),
            (Some(Tok::Meta(kind)), Some(Tok::Punct('{'))) => kind.is_empty(),
            _ => false,
        };
        if written(at) {
            return Some(NodeId(at));
        }
        self.nodes.get(name).copied().filter(|&at| written(at)).map(NodeId)
    }

    /// The units of the module (`DICompileUnit`).
    pub fn units(&self) -> Vec<NodeId> {
        self.units.iter().filter_map(|&at| self.at(at)).collect()
    }

    /// The `DISubprogram` of a function, by its name in the module.
    pub fn function(&self, name: &str) -> Option<NodeId> {
        self.at(*self.functions.get(name)?)
    }

    /// The `DIGlobalVariableExpression` of each variable of the module that
    /// has some, by its name there, in order.
    pub fn globals(&self) -> Vec<(&str, Vec<NodeId>)> {
        let mut all: Vec<_> = self.globals.iter().collect();
        all.sort_by_key(|(name, at)| (at.first(), *name));
        all.into_iter().map(|(name, at)| (name.as_str(), at.iter().filter_map(|&a| self.at(a)).collect())).collect()
    }

    /// The `DILocation` of the instruction of a line of the file.
    pub fn location(&self, line: u32) -> Option<NodeId> {
        self.at(*self.locations.get(&line)?)
    }

    pub(crate) fn assign_id(&self, line: u32) -> Option<NodeId> {
        self.at(*self.assign_ids.get(&line)?)
    }

    /// The fields of a node; none for a tuple.
    pub fn node(&self, id: NodeId) -> Option<Node<'_>> {
        let Some(Tok::Meta(kind)) = self.tok(id.0) else { return None };
        let mut node = Node { of: self, kind, fields: vec![] };
        if !matches!(self.tok(id.0 + 1), Some(Tok::Punct('('))) {
            return None;
        }
        let mut at = id.0 + 2;
        while let Some(Tok::Label(name)) = self.tok(at) {
            let end = self.end(at + 1);
            node.fields.push((name, at + 1, end));
            at = end;
            if !matches!(self.tok(at), Some(Tok::Punct(','))) {
                break;
            }
            at += 1;
        }
        Some(node)
    }

    /// The end of what starts at a place: a `,` or the end of what it is
    /// in, on its line.
    fn end(&self, from: u32) -> u32 {
        let line = self.toks.get(from as usize).map(|t| t.line);
        let (mut at, mut depth) = (from, 0);
        while let Some(t) = self.toks.get(at as usize).filter(|t| Some(t.line) == line) {
            match t.tok {
                Tok::Punct('(' | '{' | '[' | '<') => depth += 1,
                Tok::Punct(')' | '}' | ']' | '>') if depth == 0 => break,
                Tok::Punct(')' | '}' | ']' | '>') => depth -= 1,
                Tok::Punct(',') if depth == 0 => break,
                _ => {}
            }
            at += 1;
        }
        at
    }

    /// The elements of a tuple, `!{!1, null, !2}`: the nodes, none for what
    /// is not one.
    pub fn items(&self, id: NodeId) -> Vec<Option<NodeId>> {
        let mut out = vec![];
        if !matches!((self.tok(id.0), self.tok(id.0 + 1)), (Some(Tok::Meta(_)), Some(Tok::Punct('{')))) {
            return out;
        }
        let mut at = id.0 + 2;
        while !matches!(self.tok(at), Some(Tok::Punct('}')) | None) {
            out.push(self.at(at));
            at = self.end(at);
            if !matches!(self.tok(at), Some(Tok::Punct(','))) {
                break;
            }
            at += 1;
        }
        out
    }

    /// The operations of a `DIExpression`, each a name (`DW_OP_...`) and
    /// its numbers; none when it is not understood.
    pub fn expression(&self, id: NodeId) -> Option<Vec<(&str, Vec<u64>)>> {
        let mut at = id.0 + 2;
        if !matches!(self.tok(id.0), Some(Tok::Meta(k)) if k == "DIExpression")
            || !matches!(self.tok(id.0 + 1), Some(Tok::Punct('(')))
        {
            return None;
        }
        let mut out: Vec<(&str, Vec<u64>)> = vec![];
        loop {
            match self.tok(at)? {
                Tok::Punct(')') => return Some(out),
                Tok::Punct(',') => {}
                Tok::Ident(op) if op.starts_with("DW_OP_") => out.push((op, vec![])),
                // The encoding of a type, after its size: whether it has a sign.
                Tok::Ident(w) if out.last().is_some_and(|o| o.0 == "DW_OP_LLVM_convert") => match w.as_str() {
                    "DW_ATE_signed" => out.last_mut()?.1.push(1),
                    "DW_ATE_unsigned" => out.last_mut()?.1.push(0),
                    _ => return None,
                },
                Tok::Int(n) => out.last_mut()?.1.push(integer(n)? as u64),
                _ => return None,
            }
            at += 1;
        }
    }
}

fn integer(text: &str) -> Option<i128> {
    text.parse().ok()
}

/// A node `!DI...(...)` and its fields.
pub struct Node<'a> {
    of: &'a Metadata,
    /// `DILocation`, `DISubprogram`...
    pub kind: &'a str,
    /// The name of each field, the places of its first token and of the end
    /// of its last.
    fields: Vec<(&'a str, u32, u32)>,
}

impl<'a> Node<'a> {
    fn field(&self, name: &str) -> Option<(u32, u32)> {
        self.fields.iter().find(|f| f.0 == name).map(|f| (f.1, f.2))
    }

    /// The node a field names.
    pub fn node(&self, name: &str) -> Option<NodeId> {
        self.of.at(self.field(name)?.0)
    }

    /// The elements of the tuple a field names.
    pub fn items(&self, name: &str) -> Vec<Option<NodeId>> {
        self.node(name).map(|n| self.of.items(n)).unwrap_or_default()
    }

    /// The number of a field, alone or after its type (`i64 3`).
    pub fn integer(&self, name: &str) -> Option<i128> {
        let (from, to) = self.field(name)?;
        match self.of.tok(to.checked_sub(1).filter(|&at| at >= from)?)? {
            Tok::Int(n) => integer(n),
            Tok::Ident(w) if w == "true" => Some(1),
            Tok::Ident(w) if w == "false" => Some(0),
            _ => None,
        }
    }

    /// A number that is not negative; 0 for a field left out, as LLVM
    /// writes it.
    pub fn number(&self, name: &str) -> u64 {
        self.integer(name).and_then(|n| u64::try_from(n).ok()).unwrap_or(0)
    }

    /// The text of a field; none for an empty one.
    pub fn text(&self, name: &str) -> Option<String> {
        match self.of.tok(self.field(name)?.0)? {
            Tok::Str(s) if !s.is_empty() => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        }
    }

    /// The word of a field: `DW_TAG_member`, `true`.
    pub fn word(&self, name: &str) -> Option<&'a str> {
        match self.of.tok(self.field(name)?.0)? {
            Tok::Ident(w) => Some(w),
            _ => None,
        }
    }

    /// Whether a word is among those of a field (`DIFlagA | DIFlagB`).
    pub fn says(&self, name: &str, word: &str) -> bool {
        let Some((from, to)) = self.field(name) else { return false };
        (from..to).any(|at| matches!(self.of.tok(at), Some(Tok::Ident(w)) if w == word))
    }
}
