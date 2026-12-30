//! The debugging information of a module of LLVM IR in its object (`ryvex
//! ir build -g` of a `.ll`, `ryvex c++ -g`, `ryvex swiftc -g`): what the
//! front-end wrote in the metadata of the module ([`ryvex_llvm::metadata`]),
//! with the places of the code of RYVEX.
//!
//! The importer puts in the functions the marks for a debugger of `ryvex cc
//! -g` ([`ryvex_llvm::debug`]), and the places of the variables and of the
//! inlined calls are found from them the same way ([`crate::marks`]).
//! Without the optimizer, each instruction is on the line LLVM gives it, in
//! the file of its scope; with it, a function has the line of its name, the
//! calls their own, and the code of an inlined call the line of the function
//! called.
//!
//! The entries are those the metadata describes, as LLVM writes them:
//! namespaces, classes with their bases, their members and the declarations
//! of their functions, enumerations, the variants of Rust, types with their
//! qualifiers, variables, functions, names brought from another namespace
//! (`using namespace`). Only what a function, a variable of the module, one
//! of these names or one of their types names is written. Not written: the
//! types of Swift beyond their names and their sizes (their members are not
//! in the metadata: the numbers and `Bool` are known by their names),
//! thread-local places, a location made with operations that are not known
//! here. The metadata is read as it comes, cycles, missing nodes and all:
//! what cannot be read is left out.

use crate::marks::{self, Compile, Places, ROW_CALL, ROW_END, ROW_START, Row, Settled, Track};
use crate::object as dw;
use crate::tree::{Attr, Entry, EntryId};
use ryvex_codegen::Target;
use ryvex_codegen::srcmap::{FunctionMap, Loc, Origin};
use ryvex_ir::{
    DEBUG_CALL_MARK, DEBUG_SCOPE_MARK, DebugValue, Function, Inst, Type, Value, debug_var, debug_var_parts,
};
use ryvex_llvm::debug::{DebugInfo, Holds, Numbered, Variable};
use ryvex_llvm::metadata::{Metadata, Node, NodeId};
use std::collections::{HashMap, HashSet, VecDeque};

mod tag {
    pub const ENUMERATION_TYPE: u64 = 0x04;
    pub const FORMAL_PARAMETER: u64 = 0x05;
    pub const IMPORTED_DECLARATION: u64 = 0x08;
    pub const LEXICAL_BLOCK: u64 = 0x0b;
    pub const MEMBER: u64 = 0x0d;
    pub const STRUCTURE_TYPE: u64 = 0x13;
    pub const SUBROUTINE_TYPE: u64 = 0x15;
    pub const UNSPECIFIED_PARAMETERS: u64 = 0x18;
    pub const VARIANT: u64 = 0x19;
    pub const INHERITANCE: u64 = 0x1c;
    pub const INLINED_SUBROUTINE: u64 = 0x1d;
    pub const SUBRANGE_TYPE: u64 = 0x21;
    pub const BASE_TYPE: u64 = 0x24;
    pub const ENUMERATOR: u64 = 0x28;
    pub const SUBPROGRAM: u64 = 0x2e;
    pub const TEMPLATE_TYPE_PARAMETER: u64 = 0x2f;
    pub const TEMPLATE_VALUE_PARAMETER: u64 = 0x30;
    pub const VARIANT_PART: u64 = 0x33;
    pub const VARIABLE: u64 = 0x34;
    pub const NAMESPACE: u64 = 0x39;
    pub const IMPORTED_MODULE: u64 = 0x3a;
}

mod at {
    pub const LOCATION: u64 = 0x02;
    pub const NAME: u64 = 0x03;
    pub const BYTE_SIZE: u64 = 0x0b;
    pub const BIT_SIZE: u64 = 0x0d;
    pub const LOW_PC: u64 = 0x11;
    pub const HIGH_PC: u64 = 0x12;
    pub const DISCR: u64 = 0x15;
    pub const DISCR_VALUE: u64 = 0x16;
    pub const IMPORT: u64 = 0x18;
    pub const CONTAINING_TYPE: u64 = 0x1d;
    pub const CONST_VALUE: u64 = 0x1c;
    pub const INLINE: u64 = 0x20;
    pub const LOWER_BOUND: u64 = 0x22;
    pub const PROTOTYPED: u64 = 0x27;
    pub const ABSTRACT_ORIGIN: u64 = 0x31;
    pub const ACCESSIBILITY: u64 = 0x32;
    pub const ARTIFICIAL: u64 = 0x34;
    pub const COUNT: u64 = 0x37;
    pub const DATA_MEMBER_LOCATION: u64 = 0x38;
    pub const DECL_FILE: u64 = 0x3a;
    pub const DECL_LINE: u64 = 0x3b;
    pub const DECLARATION: u64 = 0x3c;
    pub const ENCODING: u64 = 0x3e;
    pub const EXTERNAL: u64 = 0x3f;
    pub const FRAME_BASE: u64 = 0x40;
    pub const SPECIFICATION: u64 = 0x47;
    pub const TYPE: u64 = 0x49;
    pub const VIRTUALITY: u64 = 0x4c;
    pub const VTABLE_ELEM_LOCATION: u64 = 0x4d;
    pub const RANGES: u64 = 0x55;
    pub const CALL_COLUMN: u64 = 0x57;
    pub const CALL_FILE: u64 = 0x58;
    pub const CALL_LINE: u64 = 0x59;
    pub const OBJECT_POINTER: u64 = 0x64;
    pub const MAIN_SUBPROGRAM: u64 = 0x6a;
    pub const DATA_BIT_OFFSET: u64 = 0x6b;
    pub const ENUM_CLASS: u64 = 0x6d;
    pub const LINKAGE_NAME: u64 = 0x6e;
    pub const EXPORT_SYMBOLS: u64 = 0x89;
    pub const GNU_VECTOR: u64 = 0x2107;
}

/// `DW_OP_call_frame_cfa`, the base of the frame of a function.
const FRAME_BASE: &[u8] = &[0x9c];

/// The object of a module of LLVM IR compiled for `target`, with the
/// debugging information of its metadata. `optimized`: the module went
/// through the optimizer.
pub fn object(
    module: &ryvex_ir::Module,
    info: &DebugInfo,
    target: Target,
    optimized: bool,
    producer: &str,
    compile: Compile,
) -> Result<Vec<u8>, String> {
    let format = marks::format(target);
    marks::object_with(module, target, compile, |obj, maps| {
        let mut w = Writer::new(info, module, format, optimized);
        // The map of each function: the last made, if one was compiled
        // again.
        let of_name: HashMap<(&str, u64), &FunctionMap> =
            maps.iter().map(|m| ((m.name.as_str(), m.size as u64), m)).collect();
        let functions: HashMap<&str, &Function> = module.functions.iter().map(|f| (f.name.as_str(), f)).collect();
        let parts = marks::parts(module, obj);
        let mut last: Option<Described> = None;
        for compiled in &obj.functions {
            let size = compiled.code.len() as u64;
            let map = of_name.get(&(compiled.name.as_str(), size));
            let (Some(map), Some(f)) = (map, functions.get(compiled.name.as_str())) else { continue };
            let Some(body) = w.body_of(f, 0) else { continue };
            let next = w.describe(f, map, body);
            match (&mut last, parts.get(compiled.name.as_str())) {
                (Some(d), Some(&(whole, by))) if d.code.symbol == whole => {
                    d.join(next, by);
                    let Described { code, variables, .. } = d;
                    let number = |v: &dw::Variable| w.meta.node(variables[v.ty].node).map(|n| n.number("arg"));
                    code.params.sort_by_key(number);
                }
                _ => last.replace(next).into_iter().for_each(|d| w.function(d)),
            }
        }
        last.into_iter().for_each(|d| w.function(d));
        w.globals();
        w.imports();
        w.fill();
        let unit = dw::Unit {
            files: w.files.names,
            dir: w.files.dir,
            producer: producer.to_string(),
            functions: w.lines,
            code: marks::pieces(obj),
            ..Default::default()
        };
        unit.write_tree(format, w.language, &w.entries)
    })
}

/// The number DWARF gives a language (`DW_LANG_*`), or an encoding
/// (`DW_ATE_*`), or a tag (`DW_TAG_*`) of a type; none for one not known.
fn language(name: &str) -> Option<u16> {
    Some(match name.strip_prefix("DW_LANG_")? {
        "C89" => 0x01,
        "C" => 0x02,
        "Ada83" => 0x03,
        "C_plus_plus" => 0x04,
        "Fortran77" => 0x07,
        "Fortran90" => 0x08,
        "C99" => 0x0c,
        "Ada95" => 0x0d,
        "Fortran95" => 0x0e,
        "ObjC" => 0x10,
        "ObjC_plus_plus" => 0x11,
        "D" => 0x13,
        "Go" => 0x16,
        "C_plus_plus_03" => 0x19,
        "C_plus_plus_11" => 0x1a,
        "Rust" => 0x1c,
        "C11" => 0x1d,
        "Swift" => 0x1e,
        "Julia" => 0x1f,
        "C_plus_plus_14" => 0x21,
        "Fortran03" => 0x22,
        "Fortran08" => 0x23,
        "Zig" => 0x27,
        "C_plus_plus_17" => 0x2b,
        "C_plus_plus_20" => 0x2c,
        "C17" => 0x2d,
        _ => return None,
    })
}

fn encoding(name: &str) -> Option<u64> {
    Some(match name.strip_prefix("DW_ATE_")? {
        "address" => 0x01,
        "boolean" => 0x02,
        "complex_float" => 0x03,
        "float" => 0x04,
        "signed" => 0x05,
        "signed_char" => 0x06,
        "unsigned" => 0x07,
        "unsigned_char" => 0x08,
        "imaginary_float" => 0x09,
        "decimal_float" => 0x0f,
        "UTF" => 0x10,
        _ => return None,
    })
}

/// The tag of a type made from another, or of a structure of other types.
fn type_tag(name: &str) -> Option<u64> {
    Some(match name.strip_prefix("DW_TAG_")? {
        "array_type" => 0x01,
        "class_type" => 0x02,
        "enumeration_type" => tag::ENUMERATION_TYPE,
        "pointer_type" => 0x0f,
        "reference_type" => 0x10,
        "structure_type" => tag::STRUCTURE_TYPE,
        "typedef" => 0x16,
        "union_type" => 0x17,
        "ptr_to_member_type" => 0x1f,
        "const_type" => 0x26,
        "volatile_type" => 0x35,
        "restrict_type" => 0x37,
        "rvalue_reference_type" => 0x42,
        "template_alias" => 0x16,
        "atomic_type" => 0x47,
        _ => return None,
    })
}

/// The numbers and `Bool` of Swift, whose types say no more in the metadata
/// than their mangled name: name, encoding, bytes.
fn swift_number(mangled: &str) -> Option<(&'static str, &'static str, u64)> {
    Some(match mangled {
        "$sSiD" => ("Int", "DW_ATE_signed", 8),
        "$sSuD" => ("UInt", "DW_ATE_unsigned", 8),
        "$ss4Int8VD" => ("Int8", "DW_ATE_signed", 1),
        "$ss5Int16VD" => ("Int16", "DW_ATE_signed", 2),
        "$ss5Int32VD" => ("Int32", "DW_ATE_signed", 4),
        "$ss5Int64VD" => ("Int64", "DW_ATE_signed", 8),
        "$ss5UInt8VD" => ("UInt8", "DW_ATE_unsigned", 1),
        "$ss6UInt16VD" => ("UInt16", "DW_ATE_unsigned", 2),
        "$ss6UInt32VD" => ("UInt32", "DW_ATE_unsigned", 4),
        "$ss6UInt64VD" => ("UInt64", "DW_ATE_unsigned", 8),
        "$sSfD" => ("Float", "DW_ATE_float", 4),
        "$sSdD" => ("Double", "DW_ATE_float", 8),
        "$sSbD" => ("Bool", "DW_ATE_boolean", 1),
        _ => return None,
    })
}

/// The files of the module, by the nodes that name them.
struct Files {
    names: Vec<String>,
    dir: String,
    of_name: HashMap<String, u32>,
    of_node: HashMap<NodeId, u32>,
}

impl Files {
    fn of(&mut self, meta: &Metadata, file: Option<NodeId>) -> Option<u32> {
        let id = file?;
        if let Some(&known) = self.of_node.get(&id) {
            return Some(known);
        }
        let node = meta.node(id).filter(|n| n.kind == "DIFile")?;
        let (name, dir) = (node.text("filename")?, node.text("directory").unwrap_or_default());
        let name =
            if name.starts_with('/') || dir.is_empty() || dir == self.dir { name } else { format!("{dir}/{name}") };
        let next = self.names.len() as u32;
        let names = &mut self.names;
        let index = *self.of_name.entry(name.clone()).or_insert_with(|| {
            names.push(name);
            next
        });
        self.of_node.insert(id, index);
        Some(index)
    }
}

/// The most scopes around an entry, and types around another that are
/// followed.
const DEPTH: usize = 256;

/// The entries of the unit being made.
struct Writer<'a> {
    info: &'a DebugInfo,
    meta: &'a Metadata,
    format: crate::dwarf::Format,
    optimized: bool,
    language: u16,
    files: Files,
    entries: Vec<Entry>,
    /// The entry of each type, namespace, member function and static member
    /// written; none for one left out.
    of_node: HashMap<NodeId, Option<EntryId>>,
    /// The types whose attributes are still to be written.
    unfilled: VecDeque<(NodeId, EntryId)>,
    filled: HashSet<EntryId>,
    lines: Vec<dw::Function>,
    /// The blocks that declare variables.
    declaring: HashSet<NodeId>,
    /// The entry of each function inlined, and those of its variables and
    /// of its blocks.
    abstracts: HashMap<NodeId, EntryId>,
    abstract_variables: HashMap<(EntryId, NodeId), EntryId>,
    /// The entry of each function of the module, by its `DISubprogram`, and
    /// of its blocks.
    of_scope: HashMap<NodeId, EntryId>,
    /// The symbols of the thread-local variables, and of the others.
    symbols: HashMap<&'a str, bool>,
}

/// A variable of a function, or of a call inlined in it, with its place.
struct Local {
    node: NodeId,
    location: dw::Location,
}

impl<'a> Writer<'a> {
    fn new(
        info: &'a DebugInfo,
        module: &'a ryvex_ir::Module,
        format: crate::dwarf::Format,
        optimized: bool,
    ) -> Writer<'a> {
        let meta: &Metadata = &info.metadata;
        let unit = meta.units().into_iter().find_map(|u| meta.node(u).filter(|n| n.kind == "DICompileUnit"));
        let file = unit.as_ref().and_then(|u| u.node("file"));
        let dir = file.and_then(|f| meta.node(f)).and_then(|f| f.text("directory")).unwrap_or_default();
        let language = unit
            .as_ref()
            .and_then(|u| language(u.word("language").or_else(|| u.word("sourceLanguageName")).unwrap_or_default()));
        let mut files = Files { names: vec![], dir, of_name: HashMap::new(), of_node: HashMap::new() };
        files.of(meta, file);
        Writer {
            info,
            meta,
            format,
            optimized,
            language: language.unwrap_or(0x1d),
            files,
            entries: vec![],
            of_node: HashMap::new(),
            unfilled: VecDeque::new(),
            filled: HashSet::new(),
            lines: vec![],
            declaring: info
                .bodies
                .iter()
                .flat_map(|b| &b.numbered)
                .filter_map(|n| if let Numbered::Block(b) = n { Some(*b) } else { None })
                .collect(),
            abstracts: HashMap::new(),
            abstract_variables: HashMap::new(),
            of_scope: HashMap::new(),
            symbols: module.data.iter().map(|d| (d.name.as_str(), ryvex_codegen::tls::is_variable(d))).collect(),
        }
    }

    // --- Entries ---------------------------------------------------------------

    fn add(&mut self, tag: u64, parent: Option<EntryId>) -> EntryId {
        self.entries.push(Entry { tag, ..Default::default() });
        let id = self.entries.len() - 1;
        if let Some(p) = parent {
            self.entries[p].children.push(id);
        }
        id
    }

    fn set(&mut self, e: EntryId, name: u64, value: Attr) {
        self.entries[e].attrs.push((name, value));
    }

    fn set_text(&mut self, e: EntryId, name: u64, value: Option<String>) {
        if let Some(value) = value {
            self.set(e, name, Attr::Text(value));
        }
    }

    /// The type a field names, as the type of an entry; none for `void`.
    fn set_type(&mut self, e: EntryId, ty: Option<NodeId>) {
        if let Some(t) = ty.and_then(|t| self.type_of(t)) {
            self.set(e, at::TYPE, Attr::Entry(t));
        }
    }

    /// The file and the line of a declaration.
    fn set_place(&mut self, e: EntryId, node: &Node) {
        let line = node.number("line");
        if let Some(file) = self.files.of(self.meta, node.node("file"))
            && line > 0
        {
            self.set(e, at::DECL_FILE, Attr::Unsigned(file as u64 + 1));
            self.set(e, at::DECL_LINE, Attr::Unsigned(line));
        }
    }

    fn set_access(&mut self, e: EntryId, node: &Node) {
        let access = [("DIFlagPublic", 1), ("DIFlagProtected", 2), ("DIFlagPrivate", 3)];
        if let Some((_, n)) = access.iter().find(|(flag, _)| node.says("flags", flag)) {
            self.set(e, at::ACCESSIBILITY, Attr::Unsigned(*n));
        }
        if node.says("flags", "DIFlagArtificial") {
            self.set(e, at::ARTIFICIAL, Attr::Flag);
        }
    }

    // --- Types and scopes --------------------------------------------------------

    /// The entry of a type; none for what is no type, or is not known.
    fn type_of(&mut self, id: NodeId) -> Option<EntryId> {
        if let Some(&known) = self.of_node.get(&id) {
            return known;
        }
        // The scopes around it that have no entry yet, the outermost last.
        let mut chain = vec![id];
        let mut around = None;
        let mut next = self.meta.node(id).filter(|n| is_type(n.kind)).and_then(|n| n.node("scope"));
        while let Some(scope) = next {
            if let Some(&known) = self.of_node.get(&scope) {
                around = known;
                break;
            }
            let Some(node) = self.meta.node(scope) else { break };
            if !matches!(node.kind, "DINamespace" | "DICompositeType") {
                break;
            }
            if chain.contains(&scope) || chain.len() > DEPTH {
                // A cycle: the type is in none.
                chain.truncate(1);
                break;
            }
            chain.push(scope);
            next = node.node("scope");
        }
        for &id in chain.iter().rev() {
            around = self.add_type(id, around);
        }
        around
    }

    /// The entry of a scope that is a namespace or a type.
    fn scope(&mut self, id: Option<NodeId>) -> Option<EntryId> {
        let id = id?;
        let node = self.meta.node(id)?;
        matches!(node.kind, "DINamespace" | "DICompositeType").then(|| self.type_of(id)).flatten()
    }

    /// Adds the entry of a type or of a namespace, whose attributes are
    /// written later: they may name it.
    fn add_type(&mut self, id: NodeId, around: Option<EntryId>) -> Option<EntryId> {
        let known = self.meta.node(id).and_then(|node| {
            let named = node.word("tag");
            let mut around = around;
            let tag = match node.kind {
                "DINamespace" => tag::NAMESPACE,
                "DIBasicType" if named == Some("DW_TAG_unspecified_type") => 0x3b,
                "DIBasicType" => tag::BASE_TYPE,
                "DISubroutineType" => tag::SUBROUTINE_TYPE,
                "DICompositeType" if node.text("identifier").as_deref().is_some_and(|n| swift_number(n).is_some()) => {
                    tag::BASE_TYPE
                }
                "DICompositeType" | "DIDerivedType" => type_tag(named?)?,
                // Of another language, not described: its name.
                "DIStringType" | "DISubrangeType" | "DIFixedPointType" => 0x3b,
                _ => return None,
            };
            // The variants of Rust are entries of the type around them.
            if tag == tag::SUBROUTINE_TYPE || matches!(tag, 0x0f | 0x10 | 0x26 | 0x35 | 0x37 | 0x42 | 0x01) {
                around = None;
            }
            Some(self.add(tag, around))
        });
        self.of_node.insert(id, known);
        if let Some(e) = known {
            self.unfilled.push_back((id, e));
        }
        known
    }

    /// The attributes of the types added, and of those they name.
    fn fill(&mut self) {
        while let Some((id, e)) = self.unfilled.pop_front() {
            if !self.filled.insert(e) {
                continue;
            }
            let Some(node) = self.meta.node(id) else { continue };
            match node.kind {
                "DINamespace" => {
                    self.set_text(e, at::NAME, node.text("name"));
                    if node.integer("exportSymbols") == Some(1) {
                        self.set(e, at::EXPORT_SYMBOLS, Attr::Flag);
                    }
                }
                "DIBasicType" if self.entries[e].tag == tag::BASE_TYPE => {
                    self.set_text(e, at::NAME, node.text("name"));
                    let code = encoding(node.word("encoding").unwrap_or_default()).unwrap_or(0x07);
                    self.set(e, at::ENCODING, Attr::Unsigned(code));
                    self.set(e, at::BYTE_SIZE, Attr::Unsigned(node.number("size").div_ceil(8)));
                }
                "DISubroutineType" => {
                    let types = node.items("types");
                    self.set(e, at::PROTOTYPED, Attr::Flag);
                    self.set_type(e, types.first().copied().flatten());
                    self.parameter_types(e, types.get(1..).unwrap_or_default(), false);
                }
                "DIDerivedType" => {
                    self.set_text(e, at::NAME, node.text("name"));
                    if matches!(self.entries[e].tag, 0x0f | 0x10 | 0x42 | 0x1f) {
                        let size = node.number("size") / 8;
                        let size = if size == 0 { self.format.address_size as u64 } else { size };
                        self.set(e, at::BYTE_SIZE, Attr::Unsigned(size));
                    }
                    self.set_type(e, node.node("baseType"));
                    self.set_place(e, &node);
                    if self.entries[e].tag == 0x1f
                        && let Some(class) = node.node("extraData").and_then(|c| self.type_of(c))
                    {
                        self.set(e, at::CONTAINING_TYPE, Attr::Entry(class));
                    }
                }
                "DICompositeType" => self.composite(&node, e),
                _ => self.set_text(e, at::NAME, node.text("name")),
            }
        }
    }

    /// The types of parameters (none: `...`), those of a declaration with
    /// what it says of the object of a member function.
    fn parameter_types(&mut self, e: EntryId, types: &[Option<NodeId>], member: bool) {
        for (i, ty) in types.iter().enumerate() {
            let Some(ty) = ty else {
                if i + 1 == types.len() {
                    self.add(tag::UNSPECIFIED_PARAMETERS, Some(e));
                }
                continue;
            };
            let p = self.add(tag::FORMAL_PARAMETER, Some(e));
            self.set_type(p, Some(*ty));
            let node = self.meta.node(*ty);
            if node.as_ref().is_some_and(|n| n.says("flags", "DIFlagArtificial")) {
                self.set(p, at::ARTIFICIAL, Attr::Flag);
            }
            if member && i == 0 && node.is_some_and(|n| n.says("flags", "DIFlagObjectPointer")) {
                self.set(e, at::OBJECT_POINTER, Attr::Entry(p));
            }
        }
    }

    /// A structure, a class, an array, an enumeration.
    fn composite(&mut self, node: &Node, e: EntryId) {
        if let Some((name, code, size)) = node.text("identifier").as_deref().and_then(swift_number) {
            self.set(e, at::NAME, Attr::Text(name.into()));
            self.set(e, at::ENCODING, Attr::Unsigned(encoding(code).expect("known")));
            self.set(e, at::BYTE_SIZE, Attr::Unsigned(size));
            return;
        }
        self.set_text(e, at::NAME, node.text("name"));
        let elements = node.items("elements");
        if self.entries[e].tag == 0x01 {
            self.set_type(e, node.node("baseType"));
            if node.says("flags", "DIFlagVector") {
                self.set(e, at::GNU_VECTOR, Attr::Flag);
            }
            for range in elements.into_iter().flatten().filter_map(|n| self.meta.node(n)) {
                if range.kind != "DISubrange" {
                    continue;
                }
                let r = self.add(tag::SUBRANGE_TYPE, Some(e));
                let from = range.integer("lowerBound").and_then(|n| i64::try_from(n).ok()).unwrap_or(0);
                if from != 0 {
                    self.set(r, at::LOWER_BOUND, Attr::Signed(from));
                }
                let count = range
                    .integer("count")
                    .or_else(|| range.integer("upperBound").map(|last| last - i128::from(from) + 1));
                if let Some(count) = count.and_then(|n| u64::try_from(n).ok()) {
                    self.set(r, at::COUNT, Attr::Unsigned(count));
                }
            }
            return;
        }
        if node.says("flags", "DIFlagFwdDecl") {
            self.set(e, at::DECLARATION, Attr::Flag);
        } else {
            self.set(e, at::BYTE_SIZE, Attr::Unsigned(node.number("size") / 8));
        }
        self.set_place(e, node);
        if self.entries[e].tag == tag::ENUMERATION_TYPE {
            self.set_type(e, node.node("baseType"));
            if node.says("flags", "DIFlagEnumClass") {
                self.set(e, at::ENUM_CLASS, Attr::Flag);
            }
        }
        for element in elements.into_iter().flatten() {
            self.element(element, e);
        }
        self.template_parameters(node, e);
    }

    /// An element of a class or of an enumeration.
    fn element(&mut self, id: NodeId, class: EntryId) {
        let Some(node) = self.meta.node(id) else { return };
        match (node.kind, node.word("tag")) {
            ("DIEnumerator", _) => {
                let (Some(name), Some(value)) = (node.text("name"), node.integer("value")) else { return };
                let value = match (i64::try_from(value), u64::try_from(value)) {
                    (_, Ok(n)) if node.integer("isUnsigned") == Some(1) => Attr::Unsigned(n),
                    (Ok(n), _) => Attr::Signed(n),
                    (_, Ok(n)) => Attr::Unsigned(n),
                    _ => return,
                };
                let e = self.add(tag::ENUMERATOR, Some(class));
                self.set(e, at::NAME, Attr::Text(name));
                self.set(e, at::CONST_VALUE, value);
            }
            ("DISubprogram", _) => {
                self.declaration(id);
            }
            ("DIDerivedType", Some("DW_TAG_member" | "DW_TAG_variable"))
                if node.says("flags", "DIFlagStaticMember") =>
            {
                self.declaration(id);
            }
            ("DIDerivedType", Some("DW_TAG_member")) => {
                let e = self.add(tag::MEMBER, Some(class));
                self.member(&node, e);
            }
            ("DIDerivedType", Some("DW_TAG_inheritance")) => {
                let e = self.add(tag::INHERITANCE, Some(class));
                self.set_type(e, node.node("baseType"));
                let offset = node.number("offset");
                if node.says("flags", "DIFlagVirtual") {
                    // The offset of the base is in the table of the class,
                    // before the place its pointer gives.
                    let mut expr = vec![0x12, 0x06, 0x10];
                    crate::dwarf::uleb(&mut expr, offset);
                    expr.extend([0x1c, 0x06, 0x22]);
                    self.set(e, at::DATA_MEMBER_LOCATION, Attr::Expr(expr));
                    self.set(e, at::VIRTUALITY, Attr::Unsigned(1));
                } else {
                    self.set(e, at::DATA_MEMBER_LOCATION, Attr::Unsigned(offset / 8));
                }
                self.set_access(e, &node);
            }
            ("DICompositeType", Some("DW_TAG_variant_part")) => self.variants(&node, class),
            ("DIDerivedType" | "DICompositeType", _) => {
                self.type_of(id);
            }
            _ => {}
        }
    }

    /// A member of a structure.
    fn member(&mut self, node: &Node, e: EntryId) {
        self.set_text(e, at::NAME, node.text("name"));
        self.set_type(e, node.node("baseType"));
        self.set_place(e, node);
        let offset = node.number("offset");
        if node.says("flags", "DIFlagBitField") {
            self.set(e, at::BIT_SIZE, Attr::Unsigned(node.number("size")));
            self.set(e, at::DATA_BIT_OFFSET, Attr::Unsigned(offset));
        } else {
            self.set(e, at::DATA_MEMBER_LOCATION, Attr::Unsigned(offset / 8));
        }
        self.set_access(e, node);
    }

    /// The variants of an enumeration of Rust: the member that tells which,
    /// and the members of each.
    fn variants(&mut self, node: &Node, class: EntryId) {
        let part = self.add(tag::VARIANT_PART, Some(class));
        if let Some(discriminator) = node.node("discriminator").and_then(|d| self.meta.node(d)) {
            let e = self.add(tag::MEMBER, Some(part));
            self.member(&discriminator, e);
            self.set(part, at::DISCR, Attr::Entry(e));
        }
        for element in node.items("elements").into_iter().flatten() {
            let Some(member) = self.meta.node(element).filter(|m| m.word("tag") == Some("DW_TAG_member")) else {
                continue;
            };
            let variant = self.add(tag::VARIANT, Some(part));
            if let Some(value) = member.integer("extraData").and_then(|n| i64::try_from(n).ok()) {
                self.set(variant, at::DISCR_VALUE, Attr::Signed(value));
            }
            let e = self.add(tag::MEMBER, Some(variant));
            self.member(&member, e);
        }
    }

    fn template_parameters(&mut self, node: &Node, e: EntryId) {
        for id in node.items("templateParams").into_iter().flatten() {
            let Some(p) = self.meta.node(id) else { continue };
            let of = match p.kind {
                "DITemplateTypeParameter" => tag::TEMPLATE_TYPE_PARAMETER,
                "DITemplateValueParameter" if p.integer("value").is_some() => tag::TEMPLATE_VALUE_PARAMETER,
                _ => continue,
            };
            let t = self.add(of, Some(e));
            self.set_text(t, at::NAME, p.text("name"));
            self.set_type(t, p.node("type"));
            if let Some(value) = p.integer("value").and_then(|n| i64::try_from(n).ok()) {
                self.set(t, at::CONST_VALUE, Attr::Signed(value));
            }
        }
    }

    /// The declaration of a member function or of a static member, among
    /// the elements of its class.
    fn declared(&mut self, id: NodeId) -> Option<EntryId> {
        let scope = self.meta.node(id)?.node("scope");
        if let Some(e) = self.scope(scope)
            && let Some(class) = scope.and_then(|s| self.meta.node(s)).filter(|n| n.kind == "DICompositeType")
            && self.filled.insert(e)
        {
            // All of them, in their order.
            self.composite(&class, e);
        }
        self.declaration(id)
    }

    fn declaration(&mut self, id: NodeId) -> Option<EntryId> {
        if let Some(&known) = self.of_node.get(&id) {
            return known;
        }
        let node = self.meta.node(id)?;
        let class = self.scope(node.node("scope"));
        let e = match node.kind {
            "DISubprogram" => {
                let e = self.add(tag::SUBPROGRAM, class);
                self.subprogram(&node, e);
                let types = node.node("type").and_then(|t| self.meta.node(t)).map(|t| t.items("types"));
                self.parameter_types(e, types.unwrap_or_default().get(1..).unwrap_or_default(), true);
                Some(e)
            }
            "DIDerivedType" => {
                let e = self.add(tag::VARIABLE, class);
                self.set_text(e, at::NAME, node.text("name"));
                self.set_type(e, node.node("baseType"));
                self.set_place(e, &node);
                self.set(e, at::EXTERNAL, Attr::Flag);
                if let Some(value) = node.integer("extraData").and_then(|n| i64::try_from(n).ok()) {
                    self.set(e, at::CONST_VALUE, Attr::Signed(value));
                }
                self.set_access(e, &node);
                Some(e)
            }
            _ => None,
        };
        if let Some(e) = e {
            self.set(e, at::DECLARATION, Attr::Flag);
        }
        self.of_node.insert(id, e);
        e
    }

    /// What a function is, but its code: its names, its place, what it
    /// returns.
    fn subprogram(&mut self, node: &Node, e: EntryId) {
        self.set_text(e, at::NAME, node.text("name").or_else(|| node.text("linkageName")));
        self.set_text(e, at::LINKAGE_NAME, node.text("linkageName"));
        self.set_place(e, node);
        let types = node.node("type").and_then(|t| self.meta.node(t)).map(|t| t.items("types"));
        self.set_type(e, types.and_then(|t| t.first().copied()).flatten());
        if !node.says("spFlags", "DISPFlagLocalToUnit") {
            self.set(e, at::EXTERNAL, Attr::Flag);
        }
        if node.says("spFlags", "DISPFlagMainSubprogram") {
            self.set(e, at::MAIN_SUBPROGRAM, Attr::Flag);
        }
        let virtual_ = [("DISPFlagPureVirtual", 2), ("DISPFlagVirtual", 1)];
        if let Some((_, n)) = virtual_.iter().find(|(flag, _)| node.says("spFlags", flag)) {
            self.set(e, at::VIRTUALITY, Attr::Unsigned(*n));
            // Its place in the table of its class: DW_OP_constu.
            let mut expr = vec![0x10];
            crate::dwarf::uleb(&mut expr, node.number("virtualIndex"));
            self.set(e, at::VTABLE_ELEM_LOCATION, Attr::Expr(expr));
            if let Some(class) = node.node("containingType").and_then(|c| self.type_of(c)) {
                self.set(e, at::CONTAINING_TYPE, Attr::Entry(class));
            }
        }
        self.set_access(e, node);
    }

    /// The entry of a function defined or inlined: where it is declared in a
    /// class, it names that declaration.
    fn defined(&mut self, id: NodeId) -> EntryId {
        let node = self.meta.node(id);
        let declaration = node.as_ref().and_then(|n| n.node("declaration")).filter(|&d| d != id);
        if let Some(d) = declaration.and_then(|d| self.declared(d)) {
            let e = self.add(tag::SUBPROGRAM, None);
            self.set(e, at::SPECIFICATION, Attr::Entry(d));
            if let Some(node) = &node {
                self.set_place(e, node);
            }
            return e;
        }
        let around = node.as_ref().and_then(|n| self.scope(n.node("scope")));
        let e = self.add(tag::SUBPROGRAM, around);
        if let Some(node) = &node {
            self.subprogram(node, e);
            self.template_parameters(node, e);
        }
        e
    }

    /// The bytes of a type; none when it is not known.
    fn size_of(&self, ty: NodeId) -> Option<u64> {
        let mut next = ty;
        for _ in 0..DEPTH {
            let node = self.meta.node(next)?;
            if let Some((_, _, size)) = node.text("identifier").as_deref().and_then(swift_number) {
                return Some(size);
            }
            let bits = node.number("size");
            if bits > 0 {
                return Some(bits.div_ceil(8));
            }
            if node.kind != "DIDerivedType" {
                return None;
            }
            next = node.node("baseType")?;
        }
        None
    }

    /// Whether a type is an integer: only then are the low bytes of a wider
    /// one its value.
    fn is_integer(&self, ty: NodeId) -> bool {
        let mut next = ty;
        for _ in 0..DEPTH {
            let Some(node) = self.meta.node(next) else { return false };
            let named = matches!(
                node.word("tag"),
                Some("DW_TAG_typedef" | "DW_TAG_const_type" | "DW_TAG_volatile_type" | "DW_TAG_restrict_type")
            );
            match (node.kind, node.node("baseType")) {
                ("DIBasicType", _) => {
                    return matches!(
                        node.word("encoding"),
                        Some("DW_ATE_signed" | "DW_ATE_unsigned" | "DW_ATE_signed_char" | "DW_ATE_unsigned_char")
                    );
                }
                ("DIDerivedType", Some(base)) if named => next = base,
                _ => return false,
            }
        }
        false
    }

    // --- Variables with static storage ---------------------------------------------

    fn globals(&mut self) {
        let info = self.info;
        let mut seen: HashSet<NodeId> = HashSet::new();
        for (symbol, expressions) in &info.globals {
            for &e in expressions {
                if seen.insert(e) {
                    self.global(Some(symbol), e);
                }
            }
        }
        // Those that are a constant, or no longer there.
        for unit in self.meta.units() {
            let globals = self.meta.node(unit).map(|u| u.items("globals")).unwrap_or_default();
            for e in globals.into_iter().flatten() {
                if seen.insert(e) {
                    self.global(None, e);
                }
            }
        }
    }

    fn global(&mut self, symbol: Option<&str>, expression: NodeId) {
        let Some(pair) = self.meta.node(expression) else { return };
        let Some((id, var)) = pair.node("var").and_then(|v| Some((v, self.meta.node(v)?))) else { return };
        if var.kind != "DIGlobalVariable" {
            return;
        }
        let ops = pair.node("expr").and_then(|e| self.meta.expression(e)).unwrap_or_default();
        let symbol = symbol.and_then(|s| self.symbols.get_key_value(s)).filter(|s| !s.1).map(|s| *s.0);
        let location = match (&ops[..], symbol) {
            ([], Some(s)) => Some(Attr::Symbol(s.to_string())),
            // A constant: its bytes, whatever its type.
            ([("DW_OP_constu" | "DW_OP_consts", n), ("DW_OP_stack_value", _)], _) if n.len() == 1 => {
                var.node("type").and_then(|t| self.size_of(t)).filter(|s| matches!(s, 1..=8)).map(|size| {
                    let mut e = vec![0x9e];
                    crate::dwarf::uleb(&mut e, size);
                    let bytes = &n[0].to_le_bytes()[..size as usize];
                    if self.format.big_endian {
                        e.extend(bytes.iter().rev());
                    } else {
                        e.extend(bytes);
                    }
                    Attr::Expr(e)
                })
            }
            _ => None,
        };
        // One declared in a function is in the entry of its block there.
        let scope = var.node("scope");
        let around = match scope.and_then(|s| Some((s, self.meta.node(s)?.kind))) {
            Some((id, "DISubprogram" | "DILexicalBlock" | "DILexicalBlockFile")) => {
                let Some(&e) = self.of_scope.get(&id) else { return };
                Some(e)
            }
            _ => self.scope(scope),
        };
        let declaration = var.node("declaration").and_then(|d| self.declared(d));
        let e = match declaration {
            Some(d) => {
                let e = self.add(tag::VARIABLE, None);
                self.set(e, at::SPECIFICATION, Attr::Entry(d));
                self.set_place(e, &var);
                e
            }
            None => {
                let e = self.add(tag::VARIABLE, around);
                self.set_text(e, at::NAME, var.text("name"));
                self.set_type(e, var.node("type"));
                self.set_place(e, &var);
                if var.integer("isLocal") != Some(1) {
                    self.set(e, at::EXTERNAL, Attr::Flag);
                }
                e
            }
        };
        self.set_text(e, at::LINKAGE_NAME, var.text("linkageName"));
        if let Some(location) = location {
            self.set(e, at::LOCATION, location);
        }
        self.of_node.insert(id, Some(e));
    }

    // --- Names of another scope --------------------------------------------------------

    /// What `using namespace`, `using` and the other names of namespaces
    /// bring in a scope: in the unit or a namespace, or in the functions.
    fn imports(&mut self) {
        let items = |id: NodeId, field: &str| self.meta.node(id).map(|n| n.items(field)).unwrap_or_default();
        let units = self.meta.units().into_iter().flat_map(|u| items(u, "imports"));
        let functions = self.info.bodies.iter().flat_map(|b| items(b.subprogram, "retainedNodes"));
        let all: Vec<NodeId> = units.chain(functions).flatten().collect();
        let mut made: HashMap<NodeId, EntryId> = HashMap::new();
        for id in all {
            if made.contains_key(&id) {
                continue;
            }
            let Some(node) = self.meta.node(id).filter(|n| n.kind == "DIImportedEntity") else { continue };
            let tag = match node.word("tag") {
                Some("DW_TAG_imported_module") => tag::IMPORTED_MODULE,
                Some("DW_TAG_imported_declaration") => tag::IMPORTED_DECLARATION,
                _ => continue,
            };
            let Some(entity) = node.node("entity") else { continue };
            let what = match self.meta.node(entity).map(|n| n.kind) {
                Some("DIImportedEntity") => made.get(&entity).copied(),
                Some("DIGlobalVariable") => self.of_node.get(&entity).copied().flatten(),
                Some("DISubprogram") => self.of_scope.get(&entity).copied().or_else(|| self.declared(entity)),
                Some(_) => self.type_of(entity),
                None => None,
            };
            let Some(what) = what else { continue };
            for around in self.importing(node.node("scope")) {
                let e = self.add(tag, around);
                self.set_text(e, at::NAME, node.text("name"));
                self.set(e, at::IMPORT, Attr::Entry(what));
                self.set_place(e, &node);
                made.insert(id, e);
            }
        }
    }

    /// The entries of the scope of an imported name: none for the unit; for
    /// a block without an entry, that of the nearest around it. A function
    /// has one where it is compiled and one where it is inlined.
    fn importing(&mut self, scope: Option<NodeId>) -> Vec<Option<EntryId>> {
        let mut next = scope;
        for _ in 0..DEPTH {
            let Some((id, node)) = next.and_then(|id| Some((id, self.meta.node(id)?))) else { break };
            match node.kind {
                "DISubprogram" | "DILexicalBlock" | "DILexicalBlockFile" => {
                    let found = [self.of_scope.get(&id), self.abstracts.get(&id)];
                    let found: Vec<_> = found.into_iter().flatten().map(|&e| Some(e)).collect();
                    if !found.is_empty() || node.kind == "DISubprogram" {
                        return found;
                    }
                    next = node.node("scope");
                }
                "DINamespace" => return vec![self.type_of(id)],
                _ => break,
            }
        }
        vec![None]
    }

    // --- Functions -------------------------------------------------------------------

    /// The file and the line of a function.
    fn place_of(&mut self, subprogram: NodeId) -> (u32, u32) {
        let node = self.meta.node(subprogram);
        let file = self.files.of(self.meta, node.as_ref().and_then(|n| n.node("file"))).unwrap_or(0);
        (file, node.map_or(0, |n| u32::try_from(n.number("line")).unwrap_or(0)))
    }

    /// What a debugger is told of a compiled function.
    fn describe(&mut self, f: &Function, map: &FunctionMap, body: usize) -> Described {
        let info = self.info;
        let subprogram = info.bodies[body].subprogram;
        let (file, line) = self.place_of(subprogram);
        let mut rows: Vec<Row> = vec![(0, i32::MIN, file, line, 0)];
        let prologue_end = if self.optimized {
            self.lines_of_calls(f, map, &mut rows);
            marks::body_start(f, map)
        } else {
            self.lines_of_places(f, map, &mut rows)
        };
        if let Some(at) = prologue_end
            && !rows.iter().any(|r| r.0 == at)
        {
            rows.push((at, i32::MIN, file, line, 0));
        }
        let tracks = marks::tracks(f, map, prologue_end);
        if self.optimized {
            let files: Vec<Option<u32>> = (0..=f.inlined.len() as u32)
                .map(|s| Some(self.place_of(self.info.bodies[self.body_of(f, s)?].subprogram).0))
                .collect();
            rows.extend(marks::kept_rows(f, map, prologue_end, &tracks, |s| files.get(s as usize).copied()?));
        }
        let pointer = self.format.address_size as u64;
        let place = Places { f, map, format: self.format, pointer };
        let mut cx = Compiled::new(f, map, tracks, place);
        let (params, locals, scopes, inlined) = self.contents(&mut cx, 0, body, None, 0, &mut rows);
        let Settled { rows, columns, files } = marks::settled_rows(rows, file);
        let code = dw::Function {
            symbol: f.name.clone(),
            file,
            size: map.size as u64,
            rows,
            columns,
            prologue_end,
            params,
            locals,
            scopes,
            inlined,
            files,
            ..Default::default()
        };
        Described { subprogram, code, variables: cx.variables }
    }

    /// The entry of a compiled function, and its lines.
    fn function(&mut self, d: Described) {
        let Described { subprogram, mut code, variables } = d;
        let e = self.defined(subprogram);
        self.set(e, at::LOW_PC, Attr::Address(code.symbol.clone(), 0));
        self.set(e, at::HIGH_PC, Attr::Size(code.size));
        self.set(e, at::FRAME_BASE, Attr::Expr(FRAME_BASE.to_vec()));
        self.of_scope.insert(subprogram, e);
        let mut own = std::mem::take(&mut code.params);
        own.append(&mut code.locals);
        let (scopes, inlined) = (std::mem::take(&mut code.scopes), std::mem::take(&mut code.inlined));
        self.inside((&code.symbol, &variables), e, None, own, scopes, inlined);
        self.lines.push(code);
    }

    /// The rows of a function the optimizer did not change: each instruction
    /// on the line of the mark before it. Gives where its body starts, after
    /// the code that receives the parameters.
    fn lines_of_places(&mut self, f: &Function, map: &FunctionMap, rows: &mut Vec<Row>) -> Option<u64> {
        let mut places: HashMap<Value, u32> = HashMap::new();
        let mut ends: Vec<Option<u32>> = vec![None; f.blocks.len()];
        for b in f.block_ids() {
            let mut place = None;
            for &v in &f.block(b).insts {
                if let Inst::Debug(DEBUG_CALL_MARK, DebugValue::Line(n, _)) = *f.inst(v) {
                    place = Some(n);
                } else if let Some(n) = place {
                    places.insert(v, n);
                }
            }
            ends[b.index()] = place;
        }
        let first = match f.block(f.entry()).term {
            ryvex_ir::Term::Jump(next) => [f.entry(), next],
            _ => [f.entry(); 2],
        };
        let mut start = None;
        for &(at, origin) in &map.places {
            let place = match origin {
                Origin::Inst(v) => places.get(&v).copied(),
                Origin::Term(b) => ends.get(b.index()).copied().flatten(),
                // The code before the first instruction of a block is of its
                // place; but in the first blocks, which receive the
                // parameters.
                Origin::Block(b) if b.index() < f.blocks.len() && !first.contains(&b) => {
                    let insts = &f.block(b).insts;
                    insts.iter().find_map(|v| places.get(v).copied()).or(ends[b.index()])
                }
                Origin::Block(_) => None,
            };
            let Some(place) = place.and_then(|n| self.info.places.get(n as usize)) else { continue };
            if place.line == 0 {
                continue;
            }
            let file = self.meta.node(place.scope).and_then(|s| s.node("file"));
            let Some(file) = self.files.of(self.meta, file) else { continue };
            rows.push((at as u64, 0, file, place.line, place.column));
            start = Some(start.map_or(at as u64, |s: u64| s.min(at as u64)));
        }
        start.filter(|&at| at < map.size as u64)
    }

    /// The rows of the calls of a function the optimizer changed: each that
    /// has the mark of its place.
    fn lines_of_calls(&mut self, f: &Function, map: &FunctionMap, rows: &mut Vec<Row>) {
        let mut sites: HashMap<Value, (u32, u32, u32)> = HashMap::new();
        for b in &f.blocks {
            let mut last = None;
            for &v in &b.insts {
                match f.inst(v) {
                    Inst::Debug(var, DebugValue::Line(line, column)) => {
                        last = Some((debug_var_parts(*var).0, *line, *column));
                    }
                    inst if inst.is_call() => {
                        if let Some(site) = last.take() {
                            sites.insert(v, site);
                        }
                    }
                    _ => {}
                }
            }
        }
        for &(at, origin) in &map.places {
            if let Origin::Inst(v) = origin
                && let Some((scope, line, column)) = sites.remove(&v).filter(|s| s.1 > 0)
                && let Some(body) = self.body_of(f, scope)
            {
                let file = self.place_of(self.info.bodies[body].subprogram).0;
                rows.push((at as u64, ROW_CALL, file, line, column));
            }
        }
    }

    /// The function of the source of a scope of the marks.
    fn body_of(&self, f: &Function, scope: u32) -> Option<usize> {
        let own = || f.part.as_ref().map_or(&f.name, |p| &p.whole);
        let name = if scope == 0 { own() } else { &f.inlined.get(scope as usize - 1)?.callee };
        self.info.functions.get(name).copied()
    }

    /// The variables, the blocks and the calls inlined of a function or of
    /// an inlined call (scope `k` of the marks, over the code `within`).
    #[allow(clippy::type_complexity)]
    fn contents(
        &mut self,
        cx: &mut Compiled,
        k: usize,
        body: usize,
        within: Option<&[(u64, u64)]>,
        depth: i32,
        rows: &mut Vec<Row>,
    ) -> (Vec<dw::Variable>, Vec<dw::Variable>, Vec<dw::Scope>, Vec<dw::Inlined>) {
        let info = self.info;
        // The blocks and the variables the marks of the scope name.
        let mut blocks: HashMap<NodeId, Vec<(u64, u64)>> = HashMap::new();
        let mut variables: Vec<(NodeId, Vec<(&Variable, u32)>)> = vec![];
        let mut index: HashMap<NodeId, usize> = HashMap::new();
        for var in std::mem::take(&mut cx.marked[k]) {
            let n = debug_var_parts(var).1;
            match info.bodies[body].numbered.get(n as usize) {
                Some(Numbered::Block(block)) => {
                    let track = cx.tracks.get(&var).map(|t| t.iter().map(|s| (s.0, s.1)).collect());
                    let ranges = marks::merged(track.unwrap_or_default());
                    let ranges = within.map(|w| marks::intersect(&ranges, w)).unwrap_or(ranges);
                    blocks.insert(*block, ranges);
                }
                Some(Numbered::Variable(v)) => {
                    let i = *index.entry(v.node).or_insert_with(|| {
                        variables.push((v.node, vec![]));
                        variables.len() - 1
                    });
                    variables[i].1.push((v, var));
                }
                None => {}
            }
        }
        let (mut params, mut locals) = (vec![], vec![]);
        let mut in_blocks: HashMap<NodeId, Vec<dw::Variable>> = HashMap::new();
        for (node, forms) in variables {
            let Some(v) = self.meta.node(node) else { continue };
            let location = self.location(cx, &v, &forms);
            let location = match (location, within) {
                (dw::Location::List(list), Some(within)) => dw::Location::List(
                    list.into_iter()
                        .flat_map(|(a, z, e)| {
                            marks::intersect(&[(a, z)], within).into_iter().map(move |(a, z)| (a, z, e.clone()))
                        })
                        .collect(),
                ),
                (location, _) => location,
            };
            cx.variables.push(Local { node, location });
            let var = placeholder(cx.variables.len() - 1);
            let block = self.block_of(v.node("scope"), &blocks);
            if v.number("arg") > 0 {
                params.push((v.number("arg"), var));
            } else if let Some(block) = block {
                in_blocks.entry(block).or_default().push(var);
            } else {
                locals.push(var);
            }
        }
        // Those that no mark names: the optimizer took them out.
        let subprogram = self.meta.node(info.bodies[body].subprogram);
        for id in subprogram.map(|n| n.items("retainedNodes")).into_iter().flatten().flatten() {
            let Some(v) = self.meta.node(id).filter(|v| v.kind == "DILocalVariable") else { continue };
            if index.contains_key(&id) {
                continue;
            }
            cx.variables.push(Local { node: id, location: dw::Location::None });
            let var = placeholder(cx.variables.len() - 1);
            match self.block_of(v.node("scope"), &blocks) {
                _ if v.number("arg") > 0 => params.push((v.number("arg"), var)),
                Some(block) => in_blocks.entry(block).or_default().push(var),
                None => locals.push(var),
            }
        }
        params.sort_by_key(|p| p.0);
        let mut scopes = self.blocks(&blocks, in_blocks);
        // The calls inlined in it.
        let mut calls = vec![];
        for call in std::mem::take(&mut cx.calls[k]) {
            let Some(callee) = self.body_of(cx.f, call as u32) else { continue };
            let track = debug_var(call as u32, DEBUG_SCOPE_MARK).and_then(|m| cx.tracks.get(&m));
            let ranges = marks::merged(track.map(|t| t.iter().map(|s| (s.0, s.1)).collect()).unwrap_or_default());
            let ranges = within.map(|w| marks::intersect(&ranges, w)).unwrap_or(ranges);
            if ranges.is_empty() {
                continue;
            }
            let site = &cx.f.inlined[call - 1];
            let (call_line, call_column) = (site.line, site.column);
            let call_file = self.place_of(info.bodies[body].subprogram).0;
            let subprogram = info.bodies[callee].subprogram;
            if self.optimized {
                let (file, line) = self.place_of(subprogram);
                for &(from, to) in &ranges {
                    rows.push((from, ROW_START.saturating_add(depth), file, line, 0));
                    if to < cx.map.size as u64 && call_line > 0 {
                        rows.push((to, ROW_END - depth, call_file, call_line, call_column));
                    }
                }
            }
            let (params, locals, scopes, inlined) = self.contents(cx, call, callee, Some(&ranges), depth + 1, rows);
            calls.push(dw::Inlined {
                origin: callee,
                ranges,
                call_file,
                call_line,
                call_column,
                params,
                locals,
                scopes,
                inlined,
            });
        }
        let inlined = marks::nested(&mut scopes, calls);
        (params.into_iter().map(|p| p.1).collect(), locals, scopes, inlined)
    }

    /// The nearest block of those given around a scope (itself included).
    fn block_of(&self, scope: Option<NodeId>, blocks: &HashMap<NodeId, Vec<(u64, u64)>>) -> Option<NodeId> {
        let mut next = scope;
        for _ in 0..DEPTH {
            let id = next?;
            if blocks.contains_key(&id) {
                return Some(id);
            }
            let node = self.meta.node(id).filter(|n| n.kind != "DISubprogram")?;
            next = node.node("scope");
        }
        None
    }

    /// The tree of the blocks of a function or of an inlined call, with
    /// their variables; the number of each in the list of the function is
    /// its [`dw::Scope::origin`].
    fn blocks(
        &self,
        blocks: &HashMap<NodeId, Vec<(u64, u64)>>,
        mut variables: HashMap<NodeId, Vec<dw::Variable>>,
    ) -> Vec<dw::Scope> {
        // The blocks right inside each; those of the function under none.
        let mut inside: HashMap<Option<NodeId>, Vec<NodeId>> = HashMap::new();
        let mut all: Vec<NodeId> = blocks.keys().copied().collect();
        all.sort_unstable();
        for &b in &all {
            let around = self.block_of(self.meta.node(b).and_then(|n| n.node("scope")), blocks);
            inside.entry(around).or_default().push(b);
        }
        // Each after those inside it.
        let mut order: Vec<NodeId> = inside.get(&None).cloned().unwrap_or_default();
        let mut i = 0;
        while i < order.len() && order.len() <= all.len() {
            order.extend(inside.get(&Some(order[i])).into_iter().flatten());
            i += 1;
        }
        let mut made: HashMap<NodeId, dw::Scope> = HashMap::new();
        for &b in order.iter().rev() {
            let mut scope = dw::Scope {
                ranges: blocks[&b].clone(),
                locals: variables.remove(&b).unwrap_or_default(),
                origin: Some((0, b.0)),
                ..Default::default()
            };
            for c in inside.get(&Some(b)).into_iter().flatten() {
                if let Some(mut inner) = made.remove(c) {
                    marks::cut_scope(&mut inner, &scope.ranges);
                    scope.scopes.push(inner);
                }
            }
            made.insert(b, scope);
        }
        let mut out: Vec<dw::Scope> = inside.get(&None).into_iter().flatten().filter_map(|b| made.remove(b)).collect();
        out.retain(|s| !s.ranges.is_empty());
        out
    }

    /// Where a variable is, from the marks of each way to read them.
    fn location(&self, cx: &Compiled, v: &Node, forms: &[(&Variable, u32)]) -> dw::Location {
        if let ([(form, var)], false) = (forms, self.optimized)
            && form.holds == Holds::Slot
            && form.part.is_none()
            && let Some(&Some(slot)) = cx.slots.get(var)
        {
            // In its slot over the whole function.
            return match cx.place.map.slots.iter().find(|s| s.value == slot) {
                Some(slot) => match address(marks::in_slot(slot), &form.ops) {
                    Some(e) => dw::Location::Expr(e),
                    None => dw::Location::None,
                },
                None => dw::Location::None,
            };
        }
        let Some(size) = v.node("type").and_then(|t| self.size_of(t)) else { return dw::Location::None };
        let is_integer = v.node("type").is_some_and(|t| self.is_integer(t));
        let mut whole: Vec<(u64, u64, Vec<u8>)> = vec![];
        let mut parts: Vec<Part> = vec![];
        for (form, var) in forms {
            let Some(track) = cx.tracks.get(var) else { continue };
            let bytes = form.part.map_or(size, |p| p.1 / 8);
            let integer = is_integer && form.part.is_none();
            let list = cx.places(form, track, bytes, integer, self.format.address_size as u64);
            match form.part {
                None => whole.extend(list),
                Some((from, _)) => parts.push((from / 8, bytes, list)),
            }
        }
        if !parts.is_empty() {
            whole.extend(in_parts(parts, size));
        }
        dw::Location::List(apart(whole))
    }

    /// The entries inside that of a function, of a block or of an inlined
    /// call. `of_code`: the symbol of the function whose code it is, and the
    /// variables. `of`: the entry of the function inlined.
    fn inside(
        &mut self,
        of_code: (&str, &[Local]),
        e: EntryId,
        of: Option<EntryId>,
        variables: Vec<dw::Variable>,
        scopes: Vec<dw::Scope>,
        inlined: Vec<dw::Inlined>,
    ) {
        for v in variables {
            let local = &of_code.1[v.ty];
            let Some(node) = self.meta.node(local.node) else { continue };
            let tag = if node.number("arg") > 0 { tag::FORMAL_PARAMETER } else { tag::VARIABLE };
            let x = self.add(tag, Some(e));
            match of {
                Some(function) => {
                    let origin = self.abstract_variable(function, local.node);
                    self.set(x, at::ABSTRACT_ORIGIN, Attr::Entry(origin));
                }
                None => self.variable(&node, x),
            }
            if of.is_none() && node.number("arg") == 1 && node.says("flags", "DIFlagObjectPointer") {
                self.set(e, at::OBJECT_POINTER, Attr::Entry(x));
            }
            match &local.location {
                dw::Location::Expr(expr) => self.set(x, at::LOCATION, Attr::Expr(expr.clone())),
                dw::Location::List(list) if !list.is_empty() => {
                    self.set(x, at::LOCATION, Attr::Places(of_code.0.to_string(), list.clone()));
                }
                _ => {}
            }
        }
        for s in scopes {
            if s.ranges.is_empty() {
                continue;
            }
            let b = self.add(tag::LEXICAL_BLOCK, Some(e));
            self.set_code(b, of_code.0, &s.ranges);
            match (of, s.origin) {
                (None, Some((_, node))) => {
                    self.of_scope.insert(NodeId(node), b);
                }
                (Some(function), Some((_, node))) => {
                    let origin = self.abstract_block(function, Some(NodeId(node)));
                    if origin != function {
                        self.set(b, at::ABSTRACT_ORIGIN, Attr::Entry(origin));
                    }
                }
                _ => {}
            }
            self.inside(of_code, b, of, s.locals, s.scopes, s.inlined);
        }
        for i in inlined {
            if i.ranges.is_empty() {
                continue;
            }
            let c = self.add(tag::INLINED_SUBROUTINE, Some(e));
            let callee = self.abstract_function(self.info.bodies[i.origin].subprogram);
            self.set(c, at::ABSTRACT_ORIGIN, Attr::Entry(callee));
            self.set_code(c, of_code.0, &i.ranges);
            if i.call_line > 0 {
                self.set(c, at::CALL_FILE, Attr::Unsigned(i.call_file as u64 + 1));
                self.set(c, at::CALL_LINE, Attr::Unsigned(i.call_line as u64));
                self.set(c, at::CALL_COLUMN, Attr::Unsigned(i.call_column as u64));
            }
            self.inside(of_code, c, Some(callee), [i.params, i.locals].concat(), i.scopes, i.inlined);
        }
    }

    fn set_code(&mut self, e: EntryId, symbol: &str, ranges: &[(u64, u64)]) {
        match ranges {
            [(from, to)] => {
                self.set(e, at::LOW_PC, Attr::Address(symbol.into(), *from));
                self.set(e, at::HIGH_PC, Attr::Size(to - from));
            }
            _ => self.set(e, at::RANGES, Attr::Ranges(symbol.into(), ranges.to_vec())),
        }
    }

    /// What a variable is, but its place.
    fn variable(&mut self, node: &Node, e: EntryId) {
        self.set_text(e, at::NAME, node.text("name"));
        self.set_place(e, node);
        self.set_type(e, node.node("type"));
        if node.says("flags", "DIFlagArtificial") {
            self.set(e, at::ARTIFICIAL, Attr::Flag);
        }
    }

    /// The entry of a function inlined, without code.
    fn abstract_function(&mut self, subprogram: NodeId) -> EntryId {
        if let Some(&e) = self.abstracts.get(&subprogram) {
            return e;
        }
        let e = self.defined(subprogram);
        self.set(e, at::INLINE, Attr::Unsigned(1));
        self.abstracts.insert(subprogram, e);
        e
    }

    fn abstract_variable(&mut self, function: EntryId, node: NodeId) -> EntryId {
        if let Some(&e) = self.abstract_variables.get(&(function, node)) {
            return e;
        }
        let v = self.meta.node(node).expect("read before");
        let (tag, around) = if v.number("arg") > 0 {
            (tag::FORMAL_PARAMETER, function)
        } else {
            (tag::VARIABLE, self.abstract_block(function, v.node("scope")))
        };
        let e = self.add(tag, Some(around));
        self.variable(&v, e);
        self.abstract_variables.insert((function, node), e);
        e
    }

    /// The entry of the nearest block that declares variables around a scope
    /// (itself included) of a function inlined; or that of the function. GDB
    /// takes what is right in the function and not in the inlined call for a
    /// variable of the call: those of its blocks must be in theirs.
    fn abstract_block(&mut self, function: EntryId, scope: Option<NodeId>) -> EntryId {
        let mut chain = vec![];
        let mut next = scope;
        let mut around = function;
        for _ in 0..DEPTH {
            let Some(id) = next else { break };
            if let Some(&known) = self.abstract_variables.get(&(function, id)) {
                around = known;
                break;
            }
            let Some(node) = self.meta.node(id).filter(|n| n.kind != "DISubprogram") else { break };
            if self.declaring.contains(&id) {
                chain.push(id);
            }
            next = node.node("scope");
        }
        for id in chain.into_iter().rev() {
            around = self.add(tag::LEXICAL_BLOCK, Some(around));
            self.abstract_variables.insert((function, id), around);
        }
        around
    }
}

fn is_type(kind: &str) -> bool {
    matches!(
        kind,
        "DIBasicType"
            | "DIDerivedType"
            | "DICompositeType"
            | "DISubroutineType"
            | "DINamespace"
            | "DIStringType"
            | "DISubrangeType"
            | "DIFixedPointType"
    )
}

/// A variable of the lists the blocks and the inlined calls are made of
/// ([`crate::marks::nested`]): its number among those of the function.
fn placeholder(n: usize) -> dw::Variable {
    dw::Variable {
        name: String::new(),
        ty: n,
        file: 0,
        line: 0,
        location: dw::Location::None,
        external: false,
        origin: None,
    }
}

/// What a debugger is told of a compiled function: its variables, blocks and
/// inlined calls name those of `variables` ([`placeholder`]).
struct Described {
    subprogram: NodeId,
    code: dw::Function,
    variables: Vec<Local>,
}

impl Described {
    /// Adds a part of the function, whose code is `by` after the start of
    /// its own.
    fn join(&mut self, mut part: Described, by: u64) {
        let (size, more) = (self.code.size, part.code.size);
        let first = self.variables.len();
        // A variable both have is one, in the places of each.
        for (list, theirs) in [
            (&mut self.code.params, std::mem::take(&mut part.code.params)),
            (&mut self.code.locals, std::mem::take(&mut part.code.locals)),
        ] {
            let own = list.len();
            for v in theirs {
                let Local { node, location } = &mut part.variables[v.ty];
                match list[..own].iter().find(|x| self.variables[x.ty].node == *node) {
                    Some(x) => {
                        let location = std::mem::replace(location, dw::Location::None);
                        marks::join_location(&mut self.variables[x.ty].location, size, location, by, more);
                    }
                    None => list.push(placeholder(first + v.ty)),
                }
            }
        }
        fn renumber(scopes: &mut [dw::Scope], inlined: &mut [dw::Inlined], first: usize) {
            let own = |list: &mut [dw::Variable]| list.iter_mut().for_each(|v| v.ty += first);
            for s in scopes {
                own(&mut s.locals);
                renumber(&mut s.scopes, &mut s.inlined, first);
            }
            for c in inlined {
                own(&mut c.params);
                own(&mut c.locals);
                renumber(&mut c.scopes, &mut c.inlined, first);
            }
        }
        renumber(&mut part.code.scopes, &mut part.code.inlined, first);
        for local in &mut part.variables {
            marks::move_location(&mut local.location, by);
        }
        self.variables.append(&mut part.variables);
        marks::join(&mut self.code, part.code, by);
    }
}

/// A compiled function, while its entries are made.
struct Compiled<'a> {
    f: &'a Function,
    map: &'a FunctionMap,
    tracks: HashMap<u32, Track>,
    place: Places<'a>,
    /// The variables of the function and of the calls inlined in it.
    variables: Vec<Local>,
    /// The calls inlined in each scope of the marks.
    calls: Vec<Vec<usize>>,
    /// The numbers of the marks of each scope, in order.
    marked: Vec<Vec<u32>>,
    /// The slot of every mark of each variable; none when they are not all
    /// of one.
    slots: HashMap<u32, Option<Value>>,
}

/// A part of a variable: its first byte, its bytes, where it is.
type Part = (u64, u64, Vec<(u64, u64, Vec<u8>)>);

impl Compiled<'_> {
    fn new<'a>(f: &'a Function, map: &'a FunctionMap, tracks: HashMap<u32, Track>, place: Places<'a>) -> Compiled<'a> {
        let mut calls = vec![vec![]; f.inlined.len() + 1];
        for (k, call) in f.inlined.iter().enumerate() {
            calls[call.parent as usize].push(k + 1);
        }
        let mut marked: Vec<Vec<u32>> = vec![vec![]; f.inlined.len() + 1];
        let mut slots: HashMap<u32, Option<Value>> = HashMap::new();
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            let Inst::Debug(var, what) = *f.inst(v) else { continue };
            let (scope, n) = debug_var_parts(var);
            if n >= ryvex_ir::DEBUG_VARS {
                continue;
            }
            let slot = if let DebugValue::Addr(s) = what { Some(s) } else { None };
            slots.entry(var).and_modify(|s| *s = s.filter(|_| *s == slot)).or_insert_with(|| {
                marked[scope as usize].push(var);
                slot
            });
        }
        marked.iter_mut().for_each(|m| m.sort_unstable());
        Compiled { f, map, tracks, place, variables: vec![], calls, marked, slots }
    }

    /// Where the marks of a variable, read one way, put it (or its part) of
    /// `size` bytes; whether it is an `integer`.
    fn places(
        &self,
        form: &Variable,
        track: &Track,
        size: u64,
        integer: bool,
        pointer: u64,
    ) -> Vec<(u64, u64, Vec<u8>)> {
        let mut out = vec![];
        for &(from, to, what) in track {
            match (form.holds, what) {
                (Holds::Slot, Some(DebugValue::Addr(slot))) => {
                    let slot = self.map.slots.iter().find(|s| s.value == slot);
                    let e = slot.and_then(|s| address(marks::in_slot(s), &form.ops));
                    out.extend(e.map(|e| (from, to, e)));
                }
                // The slot is in values: the variable is each, or is at the
                // address each is.
                (Holds::Slot | Holds::Value, Some(_)) if form.ops.is_empty() => {
                    out.extend(self.place.list(&vec![(from, to, what)], size, integer));
                }
                (Holds::Slot, Some(DebugValue::Value(v))) if form.ops[0].0 == "DW_OP_deref" => {
                    out.extend(self.computed(v, from, to, &form.ops[1..], pointer, None));
                }
                (Holds::Value, Some(DebugValue::Const(t, bits))) => {
                    out.extend(self.constant(t, bits, &form.ops, size).map(|e| (from, to, e)));
                }
                (Holds::Address, Some(DebugValue::Value(v))) => {
                    out.extend(self.computed(v, from, to, &form.ops, pointer, None));
                }
                (Holds::Value, Some(DebugValue::Value(v))) => {
                    let known = (v.index() < self.f.insts.len()).then(|| self.f.debug_constant(v)).flatten();
                    if let Some(DebugValue::Const(t, bits)) = known {
                        out.extend(self.constant(t, bits, &form.ops, size).map(|e| (from, to, e)));
                    } else if size <= pointer {
                        out.extend(self.computed(v, from, to, &form.ops, pointer, Some(size)));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// What operations make of a value, where the backend put it: the
    /// address of the variable, or its value of `size` bytes.
    fn computed(
        &self,
        v: Value,
        from: u64,
        to: u64,
        ops: &[(String, Vec<u64>)],
        pointer: u64,
        size: Option<u64>,
    ) -> Vec<(u64, u64, Vec<u8>)> {
        let Some(ty) = (v.index() < self.f.insts.len()).then(|| self.f.ty(v)).flatten() else { return vec![] };
        let bytes = self.place.bytes(ty);
        let whole = bytes == pointer;
        let memory = size.is_none();
        if ty.is_float() || !whole && (memory || bytes > pointer || ops.iter().any(|o| o.0 == "DW_OP_deref")) {
            return vec![];
        }
        let mut out = vec![];
        for (a, z, loc) in self.place.of_value(v, from, to) {
            let start = match loc {
                Loc::Reg(n) => crate::dwarf::in_memory(n, 0),
                Loc::Mem(n, offset) => {
                    let mut e = crate::dwarf::in_memory(n, offset);
                    // DW_OP_deref_size
                    e.extend([0x94, bytes as u8]);
                    e
                }
                Loc::Pair(..) => continue,
            };
            let e = match size {
                None => address(start, ops),
                Some(size) => operations(start, ops, bytes * 8, pointer * 8).filter(|e| e.1 >= size * 8).map(|e| e.0),
            };
            out.extend(e.map(|e| (a, z, e)));
        }
        out
    }

    /// A variable of `size` bytes that operations make of a constant.
    fn constant(&self, ty: Type, bits: u64, ops: &[(String, Vec<u64>)], size: u64) -> Option<Vec<u8>> {
        let from = self.place.bytes(ty) as u32 * 8;
        let ty = match size {
            _ if ty.is_float() => return None,
            1 => Type::I8,
            2 => Type::I16,
            4 => Type::I32,
            8 => Type::I64,
            _ => return None,
        };
        let (value, known) = ryvex_llvm::debug::evaluate(bits, from, ops)?;
        if u64::from(known) < size * 8 { None } else { self.place.constant(ty, value & ty.mask()) }
    }
}

/// An expression followed by operations that give an address.
fn address(start: Vec<u8>, ops: &[(String, Vec<u64>)]) -> Option<Vec<u8>> {
    if ops.iter().any(|o| o.0 == "DW_OP_stack_value") { None } else { operations(start, ops, 0, 0).map(|e| e.0) }
}

/// An expression that gives a value of `bits` bits, among the `most` of an
/// address (nothing is known of the bits above), followed by operations; and
/// the bits known of what they give. An operation gives the low bits of its
/// result from those of its operands.
fn operations(mut e: Vec<u8>, ops: &[(String, Vec<u64>)], bits: u64, most: u64) -> Option<(Vec<u8>, u64)> {
    use crate::dwarf::{sleb, uleb};
    let (mut bits, mut signed, mut stacked) = (bits, false, 1);
    for (op, numbers) in ops {
        match op.as_str() {
            "DW_OP_LLVM_convert" if stacked != 1 => return None,
            "DW_OP_constu" | "DW_OP_consts" => stacked += 1,
            "DW_OP_and" | "DW_OP_minus" | "DW_OP_mul" | "DW_OP_or" | "DW_OP_plus" | "DW_OP_shl" | "DW_OP_xor" => {
                stacked -= 1;
            }
            _ => {}
        }
        if op == "DW_OP_LLVM_convert" {
            let to = numbers[0];
            if to > bits && bits < most {
                // The unused bits are shifted out, then the sign or zeros
                // are shifted in: DW_OP_shra, DW_OP_shr.
                for shift in [0x24, if signed { 0x26 } else { 0x25 }] {
                    e.push(0x10);
                    uleb(&mut e, most - bits);
                    e.push(shift);
                }
            }
            (bits, signed) = (to.min(most), numbers[1] == 1);
            continue;
        }
        e.push(match op.as_str() {
            "DW_OP_deref" => 0x06,
            "DW_OP_constu" => 0x10,
            "DW_OP_consts" => 0x11,
            "DW_OP_and" => 0x1a,
            "DW_OP_minus" => 0x1c,
            "DW_OP_mul" => 0x1e,
            "DW_OP_neg" => 0x1f,
            "DW_OP_not" => 0x20,
            "DW_OP_or" => 0x21,
            "DW_OP_plus" => 0x22,
            "DW_OP_plus_uconst" => 0x23,
            "DW_OP_shl" => 0x24,
            "DW_OP_xor" => 0x27,
            "DW_OP_stack_value" => 0x9f,
            _ => return None,
        });
        for &n in numbers {
            if op == "DW_OP_consts" { sleb(&mut e, n as i64) } else { uleb(&mut e, n) }
        }
    }
    (stacked == 1).then_some((e, bits))
}

/// The places of a list in order, without the code where two of them say
/// where the variable is: neither is believed there.
fn apart(mut list: Vec<(u64, u64, Vec<u8>)>) -> Vec<(u64, u64, Vec<u8>)> {
    list.sort();
    list.dedup();
    let mut out: Vec<(u64, u64, Vec<u8>)> = vec![];
    // Where what came before ends.
    let mut end = 0;
    for (from, to, e) in list {
        let start = from.max(end);
        if start > from
            && let Some(last) = out.last_mut()
            && last.2 != e
        {
            last.1 = last.1.min(from).max(last.0);
            if to > end {
                out.push((end, to, e));
            }
        } else if start < to {
            out.push((start, to, e));
        }
        end = end.max(to);
    }
    out.retain(|r| r.0 < r.1);
    out
}

/// The places of a variable of `size` bytes known by parts: over each piece
/// of code, the parts known there, and nothing for the others
/// (`DW_OP_piece`).
fn in_parts(mut parts: Vec<Part>, size: u64) -> Vec<(u64, u64, Vec<u8>)> {
    parts.retain(|p| p.0.checked_add(p.1).is_some_and(|end| end <= size));
    parts.sort_by_key(|p| (p.0, p.1));
    for p in &mut parts {
        p.2 = apart(std::mem::take(&mut p.2));
    }
    let mut cuts: Vec<u64> = parts.iter().flat_map(|p| &p.2).flat_map(|r| [r.0, r.1]).collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut next = vec![0usize; parts.len()];
    let mut out: Vec<(u64, u64, Vec<u8>)> = vec![];
    for w in cuts.windows(2) {
        let (mut e, mut at, mut sound) = (vec![], 0, true);
        for (p, next) in parts.iter().zip(&mut next) {
            while p.2.get(*next).is_some_and(|r| r.1 <= w[0]) {
                *next += 1;
            }
            let Some(r) = p.2.get(*next).filter(|r| r.0 <= w[0]) else { continue };
            // Two parts that overlap: not known.
            sound &= p.0 >= at;
            if p.0 > at {
                e.push(DW_OP_PIECE);
                crate::dwarf::uleb(&mut e, p.0 - at);
            }
            e.extend_from_slice(&r.2);
            e.push(DW_OP_PIECE);
            crate::dwarf::uleb(&mut e, p.1);
            at = p.0 + p.1;
        }
        if e.is_empty() || !sound {
            continue;
        }
        if at < size {
            e.push(DW_OP_PIECE);
            crate::dwarf::uleb(&mut e, size - at);
        }
        match out.last_mut() {
            Some(last) if last.1 == w[0] && last.2 == e => last.1 = w[1],
            _ => out.push((w[0], w[1], e)),
        }
    }
    out
}

const DW_OP_PIECE: u8 = 0x93;

#[cfg(test)]
mod tests {
    use super::*;

    /// A part of a function with several variables that the function does not
    /// have, and one that both have.
    #[test]
    fn the_variables_of_a_part_are_joined() {
        let described = |nodes: &[u32], at: u64| Described {
            subprogram: NodeId(0),
            code: dw::Function {
                size: 16,
                locals: (0..nodes.len()).map(placeholder).collect(),
                rows: vec![(0, 3)],
                columns: vec![(0, 7)],
                ..Default::default()
            },
            variables: nodes
                .iter()
                .map(|&n| Local { node: NodeId(n), location: dw::Location::List(vec![(at, at + 4, vec![n as u8])]) })
                .collect(),
        };
        let mut whole = described(&[1, 2], 0);
        whole.join(described(&[3, 2, 4], 8), 16);
        let locals: Vec<(u32, &dw::Location)> =
            whole.code.locals.iter().map(|v| (whole.variables[v.ty].node.0, &whole.variables[v.ty].location)).collect();
        let list =
            |places: &[(u64, u8)]| dw::Location::List(places.iter().map(|&(at, n)| (at, at + 4, vec![n])).collect());
        assert_eq!(
            locals,
            [(1, &list(&[(0, 1)])), (2, &list(&[(0, 2), (24, 2)])), (3, &list(&[(24, 3)])), (4, &list(&[(24, 4)]))]
        );
        assert_eq!(whole.code.columns, [(0, 7), (16, 7)]);
    }
}
