//! Debugging information (`-C debuginfo`, `cargo build` without
//! `--release`): what rustc tells LLVM of the crate, in the same nodes, for
//! what writes that of `ryvex c++ -g` and `ryvex swiftc -g`
//! ([`ryvex_debug::metadata`]).
//!
//! - `line-tables-only` and `1`: the functions, those that were inlined
//!   too, and the line of each piece of code: what a panic with
//!   `RUST_BACKTRACE=1`, a profiler or a debugger needs to say where the
//!   program is;
//! - `2` (`full`): the variables, the types ([`types`]) and the statics too.
//!
//! While the MIR of a function is lowered, [`FnDebug`] notes the place in
//! the source of what is added to it. Once it is, [`FnDebug::settle`] puts
//! the marks for a debugger in it ([`Inst::Debug`]): the optimizer keeps
//! them up to date, and they are taken out before the backend compiles the
//! function.
//!
//! The scopes are those of the MIR: a block for each `let` that declares a
//! variable, and the calls that rustc inlined in the MIR. The calls that
//! RYVEX inlines are added to them by its inliner.
//!
//! Without the optimizer, a constant that the MIR keeps for the debugger
//! alone, and the address of a value the caller passed in memory, are stored
//! in the frame for it, as with LLVM. With the optimizer the code is the
//! same as without debugging information.

mod types;

use std::collections::HashMap;

use rustc_abi::{FieldsShape, Size};
use rustc_attr_ir::DebuggerVisualizerType;
use rustc_codegen_ssa::base::collect_debugger_visualizers_transitive;
use rustc_codegen_ssa::debuginfo::type_names::{push_generic_args, push_item_name};
use rustc_hir::def::DefKind;
use rustc_middle::mir::{self, Local, ProjectionElem, SourceInfo, SourceScope, VarDebugInfoContents};
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{self, Instance, Ty, TyCtxt, Unnormalized};
use rustc_session::config::DebugInfo as Asked;
use rustc_span::def_id::{DefId, LOCAL_CRATE};
use rustc_span::{DUMMY_SP, FileName, RemapPathScopeComponents, SourceFile, Span, hygiene};
use rustc_structures::CrateType;
use ryvex_ir::analysis::Cfg;
use ryvex_ir::{
    Block, DEBUG_CALL_MARK, DEBUG_SCOPE_MARK, Data, DebugValue, Function, InlinedCall, Inst, Linkage, Site, Term, Type,
    Used, Value, debug_var,
};
use ryvex_llvm::debug::{DebugInfo, Holds, Name, Numbered, Place, Variable, Written, quoted};
use ryvex_llvm::metadata::NodeId;

use crate::context::ModuleCx;
use crate::function::FnCx;

/// The debugging information of the crate being compiled.
pub struct Debug<'tcx> {
    pub written: Written,
    types: types::Types<'tcx>,
    unit: NodeId,
    /// The variables and the types are asked for.
    full: bool,
    /// The optimizer does not change the functions: each instruction has a
    /// mark of its place.
    exact: bool,
    files: HashMap<(String, String), NodeId>,
    of_source: HashMap<rustc_span::StableSourceFileId, NodeId>,
    /// The `DISubprogram` of each function, compiled or inlined.
    functions: HashMap<Instance<'tcx>, NodeId>,
    /// The variables of each, for the entry of the function.
    variables: HashMap<NodeId, Vec<NodeId>>,
    /// The functions whose text waits for the list of their variables.
    unwritten: Vec<(NodeId, String)>,
    /// The nodes that are written once: blocks and variables, by their text.
    once: HashMap<String, NodeId>,
}

/// What wrote the debugging information (`DW_AT_producer`).
pub const PRODUCER: &str = concat!("RYVEX rustc_codegen_ryvex ", env!("CARGO_PKG_VERSION"));

/// A place in a file.
#[derive(Clone, Copy, PartialEq)]
struct Spot {
    file: NodeId,
    line: u32,
    column: u32,
}

/// A scope of the code of a function: the function, a block that declares
/// variables, a call inlined in the MIR.
#[derive(Clone, Copy)]
struct Scope {
    parent: usize,
    depth: usize,
    /// The number of its call in the marks: 0 for the function.
    call: u32,
    /// Its function, in [`Written`].
    body: usize,
    /// The number of the mark that says where its code is; none for the
    /// function itself.
    mark: Option<u32>,
    /// Its node, and the file of that one.
    node: NodeId,
    file: NodeId,
    subprogram: NodeId,
}

/// Operations of DWARF on an address, by their names, and their numbers.
type Operations = Vec<(String, Vec<u64>)>;

/// Where the code added next is from: a scope and a place in it.
type At = (usize, Spot);

/// The debugging information of the function being lowered.
pub struct FnDebug {
    scopes: Vec<Scope>,
    /// That of each scope of the MIR.
    of_mir: Vec<usize>,
    inlined: Vec<InlinedCall>,
    places: Vec<At>,
    /// The number of instructions there were when the place changed, and the
    /// new one.
    from: Vec<(usize, Option<usize>)>,
    /// The place of the end of each block.
    ends: HashMap<Block, Option<usize>>,
    /// The marks of variables that follow an instruction of the entry
    /// block, all along the function.
    variables: Vec<(Value, Vec<(u32, DebugValue)>)>,
    /// Without the optimizer: the slots that hold the address of a
    /// parameter that the caller passed in memory.
    addresses: HashMap<Local, Value>,
}

/// Whether debugging information is asked for, and written for the target.
pub fn wanted(tcx: TyCtxt<'_>) -> bool {
    tcx.sess.opts.debuginfo != Asked::None
}

impl<'tcx> Debug<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>, exact: bool) -> Debug<'tcx> {
        let mut written = Written::default();
        let unit = written.reserve();
        let debug = Debug {
            written,
            types: Default::default(),
            unit,
            full: tcx.sess.opts.debuginfo == Asked::Full,
            exact,
            files: HashMap::new(),
            of_source: HashMap::new(),
            functions: HashMap::new(),
            variables: HashMap::new(),
            unwritten: vec![],
            once: HashMap::new(),
        };
        let mut debug = debug;
        let work = tcx.sess.source_map().working_dir();
        let work = work.path(RemapPathScopeComponents::DEBUGINFO).to_string_lossy().into_owned();
        let name = match tcx.sess.local_crate_source_file() {
            Some(file) => file.path(RemapPathScopeComponents::DEBUGINFO).to_string_lossy().into_owned(),
            None => tcx.crate_name(LOCAL_CRATE).to_string(),
        };
        let file = debug.file_node(name, work);
        let optimized = !exact;
        let text = format!(
            "distinct !DICompileUnit(language: DW_LANG_Rust, file: {}, producer: {}, isOptimized: {optimized})",
            Name(Some(file)),
            quoted(PRODUCER)
        );
        debug.written.write(unit, &text);
        debug
    }

    fn file_node(&mut self, name: String, directory: String) -> NodeId {
        if let Some(&id) = self.files.get(&(name.clone(), directory.clone())) {
            return id;
        }
        let id = self.written.add(&format!("!DIFile(filename: {}, directory: {})", quoted(&name), quoted(&directory)));
        self.files.insert((name, directory), id);
        id
    }

    fn file_of(&mut self, source: &SourceFile) -> NodeId {
        if let Some(&id) = self.of_source.get(&source.stable_id) {
            return id;
        }
        let (name, directory) = match &source.name {
            FileName::Real(name) => {
                let (work, name) = name.embeddable_name(RemapPathScopeComponents::DEBUGINFO);
                match name.strip_prefix(work) {
                    Ok(inside) => (inside.to_string_lossy().into_owned(), work.to_string_lossy().into_owned()),
                    Err(_) => (name.to_string_lossy().into_owned(), String::new()),
                }
            }
            other => (other.display(RemapPathScopeComponents::DEBUGINFO).to_string(), String::new()),
        };
        let id = self.file_node(name, directory);
        self.of_source.insert(source.stable_id, id);
        id
    }

    /// The place of the start of a span; line 0 for one of no code.
    fn spot(&mut self, tcx: TyCtxt<'tcx>, span: Span) -> Spot {
        let position = span.lo();
        let (source, line, column) = match tcx.sess.source_map().lookup_line(position) {
            Ok(at) => {
                let start = at.sf.lines()[at.line];
                let column = (at.sf.relative_position(position) - start).0 + 1;
                (at.sf, at.line as u32 + 1, column)
            }
            Err(source) => (source, 0, 0),
        };
        let file = self.file_of(&source);
        if span.is_dummy() { Spot { file, line: 0, column: 0 } } else { Spot { file, line, column } }
    }

    /// The scope of code that is from another file than its function.
    fn in_file(&mut self, scope: NodeId, file: NodeId) -> NodeId {
        let (scope, file) = (Name(Some(scope)), Name(Some(file)));
        self.once(format!("!DILexicalBlockFile(scope: {scope}, file: {file}, discriminator: 0)"))
    }

    /// A node written once, however often it is asked for.
    fn once(&mut self, text: String) -> NodeId {
        if let Some(&id) = self.once.get(&text) {
            return id;
        }
        let id = self.written.add(&text);
        self.once.insert(text, id);
        id
    }
}

impl<'tcx> ModuleCx<'tcx> {
    /// The `DISubprogram` of a function, compiled or inlined.
    fn subprogram(&mut self, instance: Instance<'tcx>) -> NodeId {
        let debug = self.debug.as_mut().expect("asked for with debugging information");
        if let Some(&id) = debug.functions.get(&instance) {
            return id;
        }
        let id = debug.written.reserve();
        debug.functions.insert(instance, id);
        let (tcx, full, unit, optimized) = (self.tcx, debug.full, debug.unit, !debug.exact);
        let item = instance.def_id();
        let spot = debug.spot(tcx, tcx.def_span(item));
        let types = if full {
            let abi = self.fn_abi_of_instance(instance, ty::List::empty());
            Some(self.signature(abi.ret.layout.ty, abi.args.iter().map(|a| a.layout.ty)))
        } else {
            None
        };
        let debug = self.debug.as_mut().expect("asked for");
        let types = types.unwrap_or_else(|| debug.once("!{}".into()));
        let signature = debug.once(format!("!DISubroutineType(types: {})", Name(Some(types))));

        let mut name = String::new();
        push_item_name(tcx, item, false, &mut name);
        let around = tcx.typeck_root_def_id(item);
        let args = instance.args.truncate_to(tcx, tcx.generics_of(around));
        let settled = tcx.normalize_erasing_regions(self.typing_env(), Unnormalized::new_wip(args));
        push_generic_args(tcx, settled, &mut name);
        let parameters = if full { self.parameters(around, args) } else { None };
        let (scope, method) = self.scope_of_function(instance, full);

        let symbol = tcx.symbol_name(instance).name;
        let linkage = if symbol == name { String::new() } else { format!(", linkageName: {}", quoted(symbol)) };
        let mut flags = vec!["DISPFlagDefinition"];
        if !tcx.is_reachable_non_generic(item) {
            flags.push("DISPFlagLocalToUnit");
        }
        if optimized {
            flags.push("DISPFlagOptimized");
        }
        if tcx.entry_fn(()).is_some_and(|e| e.0 == item) {
            flags.push("DISPFlagMainSubprogram");
        }
        let common = format!(
            "name: {}{linkage}, scope: {}, file: {}, line: {}, type: {}",
            quoted(&name),
            Name(scope),
            Name(Some(spot.file)),
            spot.line,
            Name(Some(signature)),
        );
        let parameters = parameters.map(|p| format!(", templateParams: {}", Name(Some(p)))).unwrap_or_default();
        let debug = self.debug.as_mut().expect("asked for");
        // A function of a type is declared in its entry.
        let declaration = method.then(|| {
            let flags = if flags.contains(&"DISPFlagLocalToUnit") { "DISPFlagLocalToUnit" } else { "0" };
            debug.written.add(&format!("!DISubprogram({common}, spFlags: {flags}{parameters})"))
        });
        let declaration = declaration.map(|d| format!(", declaration: {}", Name(Some(d)))).unwrap_or_default();
        let text = format!(
            "distinct !DISubprogram({common}, scopeLine: {}, spFlags: {}, unit: {}{parameters}{declaration}",
            spot.line,
            flags.join(" | "),
            Name(Some(unit)),
        );
        debug.unwritten.push((id, text));
        id
    }

    /// The scope of a function: the type whose method it is, if it is one
    /// (`true`), else its namespace.
    fn scope_of_function(&mut self, instance: Instance<'tcx>, full: bool) -> (Option<NodeId>, bool) {
        let tcx = self.tcx;
        let item = instance.def_id();
        if let Some(block) = tcx.inherent_impl_of_assoc(item) {
            let of =
                tcx.instantiate_and_normalize_erasing_regions(instance.args, self.typing_env(), tcx.type_of(block));
            if let ty::Adt(def, _) = of.kind()
                && !def.is_box()
            {
                return if full {
                    (Some(self.type_node(of)), true)
                } else {
                    (self.namespace_around_adt(def.did()), false)
                };
            }
        }
        (self.namespace_around(item), false)
    }

    /// The names and the text of the scripts with which GDB shows the types
    /// of the standard library and those of the crates that have some
    /// (`#![debugger_visualizer]`), in what is linked: `rust-gdb` reads them
    /// there.
    pub fn debug_scripts(&mut self) {
        let tcx = self.tcx;
        let linked = |t: &CrateType| !matches!(t, CrateType::Rlib | CrateType::ProcMacro);
        if self.debug.is_none() || !tcx.sess.target.emit_debug_gdb_scripts || !tcx.crate_types().iter().any(linked) {
            return;
        }
        let mut bytes = b"\x01gdb_load_rust_pretty_printers.py\0".to_vec();
        let scripts = collect_debugger_visualizers_transitive(tcx, DebuggerVisualizerType::GdbPrettyPrinter);
        for (i, script) in scripts.iter().enumerate() {
            bytes.extend(format!("\x04pretty-printer-{}-{i}\n", tcx.crate_name(LOCAL_CRATE)).bytes());
            bytes.extend_from_slice(&script.src);
            bytes.push(0);
        }
        let symbol = "__rustc_debug_gdb_scripts_section__".to_string();
        self.module.used.push(Used { symbol: symbol.clone(), retain: true });
        self.module.data.push(Data {
            name: symbol,
            linkage: Linkage::Once,
            writable: false,
            align: 1,
            bytes,
            zeros: 0,
            section: Some(".debug_gdb_scripts".into()),
            relocs: vec![],
        });
    }

    fn namespace_around_adt(&mut self, of: DefId) -> Option<NodeId> {
        Some(self.namespace(of))
    }

    /// A static of the crate, under its symbol.
    pub fn debug_static(&mut self, item: DefId, symbol: &str) {
        if self.debug.as_ref().is_none_or(|d| !d.full) {
            return;
        }
        let tcx = self.tcx;
        if !matches!(tcx.def_kind(item), DefKind::Static { nested: false, .. }) {
            return;
        }
        let scope = self.namespace_around(item);
        let ty = Instance::mono(tcx, item).ty(tcx, self.typing_env());
        let ty = self.type_node(ty);
        let local = !tcx.is_reachable_non_generic(item);
        let debug = self.debug.as_mut().expect("asked for");
        let spot = debug.spot(tcx, hygiene::walk_chain_collapsed(tcx.def_span(item), DUMMY_SP));
        let name = tcx.item_name(item);
        let linkage =
            if name.as_str() == symbol { String::new() } else { format!(", linkageName: {}", quoted(symbol)) };
        let var = debug.written.add(&format!(
            "distinct !DIGlobalVariable(name: {}{linkage}, scope: {}, file: {}, line: {}, type: {}, isLocal: {local}, \
             isDefinition: true)",
            quoted(name.as_str()),
            Name(scope),
            Name(Some(spot.file)),
            spot.line,
            Name(Some(ty)),
        ));
        let expr = debug.once("!DIExpression()".into());
        let (var, expr) = (Name(Some(var)), Name(Some(expr)));
        let pair = debug.written.add(&format!("!DIGlobalVariableExpression(var: {var}, expr: {expr})"));
        debug.written.global(symbol, pair);
    }

    /// The nodes of the crate, once its functions are lowered: what the
    /// marks in them mean.
    pub fn finish_debug(&mut self) -> Option<DebugInfo> {
        self.debug.as_ref()?;
        self.write_types();
        let mut debug = self.debug.take()?;
        for (id, text) in std::mem::take(&mut debug.unwritten) {
            let variables: Vec<Option<NodeId>> =
                debug.variables.get(&id).into_iter().flatten().map(|&v| Some(v)).collect();
            let list = if variables.is_empty() {
                String::new()
            } else {
                format!(", retainedNodes: {}", Name(Some(debug.written.list(&variables))))
            };
            debug.written.write(id, &format!("{text}{list})"));
        }
        match debug.written.finish(debug.unit, debug.exact) {
            Ok(info) => Some(info),
            Err(e) => self.tcx.dcx().fatal(format!("RYVEX: the debugging information: {e}")),
        }
    }
}

/// What to do from the place of a local to one inside it: an offset, then
/// for each pointer followed, an offset from where it points; and the type
/// there. None for an index that is not a constant.
fn offsets<'tcx>(
    cx: &ModuleCx<'tcx>,
    base: TyAndLayout<'tcx>,
    projection: &[mir::PlaceElem<'tcx>],
) -> Option<(Size, Vec<Size>, TyAndLayout<'tcx>)> {
    let (mut first, mut others, mut at) = (Size::ZERO, vec![], base);
    for step in projection {
        let offset = match *step {
            ProjectionElem::Deref => {
                at = cx.layout(at.ty.builtin_deref(true)?);
                others.push(Size::ZERO);
                continue;
            }
            ProjectionElem::Downcast(_, variant) => {
                at = at.for_variant(cx, variant);
                continue;
            }
            ProjectionElem::Field(field, _) => {
                let offset = at.fields.offset(field.index());
                at = at.field(cx, field.index());
                offset
            }
            ProjectionElem::ConstantIndex { offset: index, from_end: false, .. } => {
                let FieldsShape::Array { stride, .. } = at.fields else { return None };
                at = at.field(cx, index as usize);
                stride * index
            }
            _ => return None,
        };
        *others.last_mut().unwrap_or(&mut first) += offset;
    }
    Some((first, others, at))
}

/// The same as operations of DWARF on an address.
fn operations(first: Size, others: &[Size]) -> Operations {
    let mut out = vec![];
    let add = |out: &mut Operations, n: Size| {
        if n.bytes() > 0 {
            out.push(("DW_OP_plus_uconst".to_string(), vec![n.bytes()]));
        }
    };
    add(&mut out, first);
    for &n in others {
        out.push(("DW_OP_deref".into(), vec![]));
        add(&mut out, n);
    }
    out
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// Reads the scopes of the function, before anything of it is lowered.
    pub fn start_debug(&mut self) {
        if self.cx.debug.is_none() {
            return;
        }
        let subprogram = self.cx.subprogram(self.instance);
        let symbol = self.func.name.clone();
        let tcx = self.tcx;
        let span = tcx.def_span(self.instance.def_id());
        let debug = self.cx.debug.as_mut().expect("asked for");
        let body = debug.written.body(&symbol, subprogram);
        let file = debug.spot(tcx, span).file;
        let root = Scope { parent: 0, depth: 0, call: 0, body, mark: None, node: subprogram, file, subprogram };
        let mut fd = FnDebug {
            scopes: vec![root],
            of_mir: vec![0; self.mir.source_scopes.len()],
            inlined: vec![],
            places: vec![],
            from: vec![],
            ends: HashMap::new(),
            variables: vec![],
            addresses: HashMap::new(),
        };
        // The scopes that declare variables.
        let full = debug.full;
        let mut declares = vec![false; self.mir.source_scopes.len()];
        for var in self.mir.var_debug_info.iter().filter(|_| full) {
            declares[var.source_info.scope.index()] = true;
        }
        // Each after the one around it.
        let mut known = vec![false; self.mir.source_scopes.len()];
        for scope in self.mir.source_scopes.indices() {
            let mut chain = vec![];
            let mut next = Some(scope);
            while let Some(s) = next.filter(|s| !known[s.index()]) {
                known[s.index()] = true;
                chain.push(s);
                next = self.mir.source_scopes[s].parent_scope;
            }
            for s in chain.into_iter().rev() {
                fd.of_mir[s.index()] = self.debug_scope(&mut fd, s, declares[s.index()]);
            }
        }
        self.debug = Some(fd);
    }

    /// The scope of one of the MIR, given that of the one around it.
    fn debug_scope(&mut self, fd: &mut FnDebug, scope: SourceScope, declares: bool) -> usize {
        let tcx = self.tcx;
        let data = &self.mir.source_scopes[scope];
        let Some(parent) = data.parent_scope else { return 0 };
        let parent = fd.of_mir[parent.index()];
        let of = fd.scopes[parent];
        if let Some((callee, call_site)) = data.inlined {
            let subprogram = self.cx.subprogram(callee);
            let symbol = tcx.symbol_name(callee).name.to_string();
            let debug = self.cx.debug.as_mut().expect("asked for");
            let spot = debug.spot(tcx, hygiene::walk_chain_collapsed(call_site, self.mir.span));
            let file = debug.spot(tcx, tcx.def_span(callee.def_id())).file;
            let body = debug.written.body(&symbol, subprogram);
            let call = fd.inlined.len() as u32 + 1;
            let Some(mark) = debug_var(call, DEBUG_SCOPE_MARK) else { return parent };
            // A line of the file of the function around it only.
            let (line, column) = if spot.file == of.file { (spot.line, spot.column) } else { (0, 0) };
            fd.inlined.push(InlinedCall { callee: symbol, parent: of.call, line, column });
            fd.scopes.push(Scope {
                parent,
                depth: of.depth + 1,
                call,
                body,
                mark: Some(mark),
                node: subprogram,
                file,
                subprogram,
            });
            return fd.scopes.len() - 1;
        }
        if !declares {
            return parent;
        }
        let debug = self.cx.debug.as_mut().expect("asked for");
        let spot = debug.spot(tcx, data.span);
        let node = debug.once(format!(
            "distinct !DILexicalBlock(scope: {}, file: {}, line: {}, column: {})",
            Name(Some(of.node)),
            Name(Some(spot.file)),
            spot.line,
            spot.column
        ));
        let number = debug.written.number(of.body, Numbered::Block(node));
        let Some(mark) = number.and_then(|n| debug_var(of.call, n)) else { return parent };
        fd.scopes.push(Scope { parent, depth: of.depth + 1, mark: Some(mark), node, file: spot.file, ..of });
        fd.scopes.len() - 1
    }

    /// What is added from here on is of this place of the source.
    pub fn set_place(&mut self, info: SourceInfo) {
        let Some(fd) = &mut self.debug else { return };
        let debug = self.cx.debug.as_mut().expect("asked for");
        let span = hygiene::walk_chain_collapsed(info.span, self.mir.span);
        let at = (fd.of_mir[info.scope.index()], debug.spot(self.tcx, span));
        if fd.from.last().and_then(|f| f.1).is_some_and(|last| fd.places[last] == at) {
            return;
        }
        fd.places.push(at);
        fd.from.push((self.func.insts.len(), Some(fd.places.len() - 1)));
    }

    /// The end of the current block is of the current place.
    pub fn place_end(&mut self) {
        if let Some(fd) = &mut self.debug {
            fd.ends.insert(self.cur, fd.from.last().and_then(|f| f.1));
        }
    }

    /// The variables of the function, once each local has its memory.
    pub fn declare_variables(&mut self) {
        if self.cx.debug.as_ref().is_none_or(|d| !d.full) {
            return;
        }
        let Some(mut fd) = self.debug.take() else { return };
        let mut unnamed = vec![true; self.mir.arg_count + 1];
        for var in &self.mir.var_debug_info {
            let named = match (&var.value, var.composite.is_none()) {
                (VarDebugInfoContents::Place(place), true) => Some(place),
                _ => None,
            };
            if let Some(place) = named
                && let Some(unnamed) = unnamed.get_mut(place.local.index())
                && (place.projection.is_empty() || place.local.index() == 1)
            {
                *unnamed = false;
            }
            self.declare_variable(&mut fd, var);
        }
        // The parameters that are patterns: a debugger counts them.
        for index in 1..=self.mir.arg_count {
            if unnamed[index] {
                let decl = &self.mir.local_decls[Local::from_usize(index)];
                let what = Declared { name: "", ty: decl.ty, argument: Some(index), info: decl.source_info };
                self.declare_in(&mut fd, what, Local::from_usize(index), vec![], None);
            }
        }
        self.debug = Some(fd);
    }

    fn declare_variable(&mut self, fd: &mut FnDebug, var: &mir::VarDebugInfo<'tcx>) {
        // A part of a variable whose parts are apart.
        let part = match &var.composite {
            Some(part) => {
                let whole = self.layout(part.ty);
                let Some((from, others, inner)) = offsets(self.cx, whole, &part.projection) else { return };
                if inner.size == Size::ZERO || !others.is_empty() {
                    return;
                }
                (inner.size != whole.size).then_some((from.bits(), inner.size.bits()))
            }
            None => None,
        };
        let info = var.source_info;
        let name = var.name.as_str();
        match &var.value {
            VarDebugInfoContents::Place(place) => {
                let base = self.locals[place.local].layout;
                let Some((first, others, inner)) = offsets(self.cx, base, place.projection) else { return };
                let ty = var.composite.as_ref().map_or(inner.ty, |p| p.ty);
                let whole = place.projection.is_empty() && var.composite.is_none();
                let argument = var.argument_index.filter(|_| whole).map(usize::from);
                let what = Declared { name, ty, argument, info };
                self.declare_in(fd, what, place.local, operations(first, &others), part);
            }
            VarDebugInfoContents::Const(constant) => {
                let ty = var.composite.as_ref().map_or(constant.ty(), |p| p.ty);
                let what = Declared { name, ty, argument: None, info };
                let exact = self.cx.debug.as_ref().is_some_and(|d| d.exact);
                let operand = mir::Operand::Constant(Box::new(*constant));
                if exact {
                    // In a slot of the frame.
                    let operand = self.codegen_operand(&operand);
                    let slot = self.alloca_layout(operand.layout);
                    let place = crate::place::PlaceRef::new(slot, operand.layout);
                    self.store_to(operand, place);
                    if let Some(n) = self.variable_number(fd, what, Holds::Slot, vec![], part) {
                        fd.variables.push((slot, vec![(n, DebugValue::Addr(slot))]));
                    }
                    return;
                }
                // Without code: a number, or nothing is known of it.
                let value = match constant.const_.eval(self.tcx, self.cx.typing_env(), constant.span) {
                    Ok(mir::ConstValue::Scalar(mir::interpret::Scalar::Int(i))) if i.size().bytes() <= 8 => {
                        let bits = i.to_bits_unchecked() as u64;
                        match constant.ty().kind() {
                            ty::Float(ty::FloatTy::F32) => DebugValue::Const(Type::F32, bits),
                            ty::Float(ty::FloatTy::F64) => DebugValue::Const(Type::F64, bits),
                            _ => DebugValue::Const(crate::function::int_of_bits(i.size().bits() as u32), bits),
                        }
                    }
                    _ => DebugValue::Unknown,
                };
                if let Some(n) = self.variable_number(fd, what, Holds::Value, vec![], part)
                    && let Some(&first) = self.func.blocks[0].insts.first()
                {
                    fd.variables.push((first, vec![(n, DebugValue::Declared), (n, value)]));
                }
            }
        }
    }

    /// The number of the marks of a variable read a way.
    fn variable_number(
        &mut self,
        fd: &mut FnDebug,
        what: Declared<'_, 'tcx>,
        holds: Holds,
        ops: Operations,
        part: Option<(u64, u64)>,
    ) -> Option<u32> {
        let ty = self.cx.type_node(what.ty);
        let debug = self.cx.debug.as_mut().expect("asked for");
        let span = hygiene::walk_chain_collapsed(what.info.span, self.mir.span);
        let spot = debug.spot(self.tcx, span);
        let scope = fd.scopes[fd.of_mir[what.info.scope.index()]];
        let name = if what.name.is_empty() { String::new() } else { format!("name: {}, ", quoted(what.name)) };
        let argument = what.argument.map(|n| format!("arg: {n}, ")).unwrap_or_default();
        let node = debug.once(format!(
            "!DILocalVariable({name}{argument}scope: {}, file: {}, line: {}, type: {})",
            Name(Some(scope.node)),
            Name(Some(spot.file)),
            spot.line,
            Name(Some(ty))
        ));
        let all = debug.variables.entry(scope.subprogram).or_default();
        if !all.contains(&node) {
            all.push(node);
        }
        let variable = Variable { node, holds, ops, part };
        debug_var(scope.call, debug.written.number(scope.body, Numbered::Variable(variable))?)
    }

    /// A variable that is in a local, or where a local points, all along
    /// the function.
    fn declare_in(
        &mut self,
        fd: &mut FnDebug,
        what: Declared<'_, 'tcx>,
        local: Local,
        mut ops: Operations,
        part: Option<(u64, u64)>,
    ) {
        let memory = self.locals[local].ptr;
        if matches!(self.func.inst(memory), Inst::Slot { .. }) {
            let number = self.variable_number(fd, what, Holds::Slot, ops, part);
            fd.variables.extend(number.map(|n| (memory, vec![(n, DebugValue::Addr(memory))])));
            return;
        }
        // The caller gave its address.
        if self.cx.debug.as_ref().is_some_and(|d| d.exact) {
            let slot = match fd.addresses.get(&local) {
                Some(&slot) => slot,
                None => {
                    let slot = self.alloca(8, 8);
                    self.store(memory, slot, 0);
                    fd.addresses.insert(local, slot);
                    slot
                }
            };
            ops.insert(0, ("DW_OP_deref".into(), vec![]));
            let number = self.variable_number(fd, what, Holds::Slot, ops, part);
            fd.variables.extend(number.map(|n| (slot, vec![(n, DebugValue::Addr(slot))])));
        } else {
            let number = self.variable_number(fd, what, Holds::Address, ops, part);
            let marks = |n| vec![(n, DebugValue::Declared), (n, DebugValue::Value(memory))];
            fd.variables.extend(number.map(|n| (memory, marks(n))));
        }
    }

    /// Puts the marks in the function, once it is lowered.
    pub fn settle_debug(&mut self) {
        let Some(fd) = self.debug.take() else { return };
        let debug = self.cx.debug.as_mut().expect("asked for");
        self.func.inlined = fd.inlined.clone();
        fd.settle(&mut self.func, debug);
    }
}

impl FnDebug {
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

    /// The scopes from one to another around it, which is not among them.
    fn path(&self, mut from: usize, to: usize) -> Vec<usize> {
        let mut path = vec![];
        while from != to {
            path.push(from);
            from = self.scopes[from].parent;
        }
        path
    }

    /// The marks of a scope left for another.
    fn moved(&self, from: usize, to: usize) -> Vec<(u32, DebugValue)> {
        let common = self.common(from, to);
        let mark = |s: usize| self.scopes[s].mark;
        let left = self.path(from, common).into_iter().filter_map(mark).map(|m| (m, DebugValue::Out));
        let entered = self.path(to, common).into_iter().rev().filter_map(mark).map(|m| (m, DebugValue::Declared));
        left.chain(entered).collect()
    }

    /// The place of an instruction.
    fn at(&self, v: Value) -> Option<At> {
        let after = self.from.partition_point(|f| f.0 <= v.index());
        Some(self.places[self.from[..after].last()?.1?])
    }

    /// The place of the end of a block.
    fn end(&self, b: Block) -> Option<At> {
        Some(self.places[self.ends.get(&b).copied().flatten()?])
    }

    /// The scope at the start of each block: what those at the ends of the
    /// blocks before it have in common; and the scopes that end there, left
    /// on some of the ways to it (the optimizer may leave it one way).
    fn starts(&self, func: &Function, exact: bool) -> (Vec<usize>, Vec<Vec<usize>>) {
        let cfg = Cfg::new(func);
        let blocks: Vec<Block> = func.block_ids().collect();
        let last = |b: Block| {
            let of_code = || {
                let insts = func.block(b).insts.iter().rev().filter(|&&v| has_place(func.inst(v)));
                insts.filter_map(|&v| self.at(v)).map(|a| a.0).next()
            };
            self.end(b).map(|a| a.0).or_else(of_code)
        };
        let last: Vec<Option<usize>> = blocks.iter().map(|&b| last(b)).collect();
        let mut starts: Vec<Option<usize>> = vec![None; blocks.len()];
        starts[0] = Some(0);
        let mut work = vec![Block(0)];
        while let Some(b) = work.pop() {
            let end = last[b.index()].or(starts[b.index()]).unwrap_or(0);
            for &s in &cfg.succs[b.index()] {
                let new = starts[s.index()].map_or(end, |old| self.common(old, end));
                if starts[s.index()] != Some(new) {
                    starts[s.index()] = Some(new);
                    work.push(s);
                }
            }
        }
        let starts: Vec<usize> = starts.into_iter().map(|s| s.unwrap_or(0)).collect();
        let mut ends = vec![vec![]; blocks.len()];
        for &b in blocks.iter().filter(|_| !exact) {
            let end = last[b.index()].unwrap_or(starts[b.index()]);
            for &s in &cfg.succs[b.index()] {
                let common = self.common(end, starts[s.index()]);
                for left in self.path(end, common) {
                    if !ends[s.index()].contains(&left) {
                        ends[s.index()].push(left);
                    }
                }
            }
        }
        (starts, ends)
    }

    /// Puts the marks of the scopes, the places and the variables in the
    /// function.
    fn settle(self, func: &mut Function, debug: &mut Debug<'_>) {
        let exact = debug.exact;
        let (starts, ends) = self.starts(func, exact);
        let mut variables: HashMap<Value, Vec<(u32, DebugValue)>> = HashMap::new();
        // Those of a parameter follow all of them.
        let entry = &func.blocks[0].insts;
        let params = entry.iter().rev().copied().find(|&v| matches!(func.inst(v), Inst::Param(_)));
        for (after, marks) in &self.variables {
            let is_param = matches!(func.inst(*after), Inst::Param(_));
            let after = if is_param { params.unwrap_or(*after) } else { *after };
            variables.entry(after).or_default().extend(marks);
        }
        for b in func.block_ids().collect::<Vec<_>>() {
            let insts = std::mem::take(&mut func.block_mut(b).insts);
            let mut new = Vec::with_capacity(insts.len() * 2);
            let mut scope = starts[b.index()];
            let mut place = None;
            let mark = |func: &mut Function, new: &mut Vec<Value>, (var, what): (u32, DebugValue)| {
                new.push(func.add_inst(Inst::Debug(var, what), None));
            };
            let left = ends[b.index()].iter().filter_map(|&s| self.scopes[s].mark);
            let mut left: Vec<(u32, DebugValue)> = left.map(|m| (m, DebugValue::Out)).collect();
            // The end of the block comes last.
            for v in insts.iter().copied().map(Some).chain([None]) {
                let first = v.is_some_and(|v| matches!(func.inst(v), Inst::LandingPad { .. }));
                if !first {
                    for m in std::mem::take(&mut left) {
                        mark(func, &mut new, m);
                    }
                }
                let at = match v {
                    Some(v) if has_place(func.inst(v)) => self.at(v),
                    Some(_) => None,
                    // A call that may unwind ends its block.
                    None if matches!(func.block(b).term, Term::Invoke(..)) => None,
                    None => self.end(b),
                };
                if let Some((to, spot)) = at {
                    let of = self.scopes[to];
                    if !first && to != scope {
                        for m in self.moved(scope, to) {
                            mark(func, &mut new, m);
                        }
                        scope = to;
                    }
                    if exact {
                        let node = if spot.file == of.file { of.node } else { debug.in_file(of.node, spot.file) };
                        let n = debug.written.place(Place { scope: node, line: spot.line, column: spot.column });
                        if !first && place != Some(n) {
                            place = Some(n);
                            mark(func, &mut new, (DEBUG_CALL_MARK, DebugValue::Line(n, 0)));
                        }
                    } else {
                        // A line of the file of its function, which the
                        // marks mean.
                        let same = spot.file == self.scopes[self.function_of(to)].file;
                        let (line, column) = if same { (spot.line, spot.column) } else { (0, 0) };
                        let site = Site { line, scope: of.call };
                        match v {
                            Some(v) => {
                                func.insts[v.index()].site = site;
                                if let (true, Some(n)) = (func.inst(v).is_call(), debug_var(of.call, DEBUG_CALL_MARK)) {
                                    mark(func, &mut new, (n, DebugValue::Line(line, column)));
                                }
                            }
                            None => func.block_mut(b).site = site,
                        }
                    }
                }
                if let Some(v) = v {
                    new.push(v);
                    for m in variables.remove(&v).unwrap_or_default() {
                        mark(func, &mut new, m);
                    }
                }
            }
            func.block_mut(b).insts = new;
        }
    }

    /// The scope of the function that a scope is of.
    fn function_of(&self, mut scope: usize) -> usize {
        while self.scopes[scope].node != self.scopes[scope].subprogram {
            scope = self.scopes[scope].parent;
        }
        scope
    }
}

/// Whether an instruction is code of the source: not the memory of the
/// frame, nor a parameter.
fn has_place(inst: &Inst) -> bool {
    !matches!(inst, Inst::Slot { .. } | Inst::Param(_) | Inst::Debug(..))
}

/// A variable of the source.
struct Declared<'n, 'tcx> {
    name: &'n str,
    ty: Ty<'tcx>,
    /// Its number, from 1, for a parameter.
    argument: Option<usize>,
    info: SourceInfo,
}
