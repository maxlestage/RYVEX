//! What a declaration says of the symbol it names, for the linker:
//!
//! - `weak`, on a definition (another module may replace it) or on a
//!   declaration (the symbol may be absent, its address is then null),
//!   and `#pragma weak name`, which says it of the declarations of the
//!   name wherever it is in the unit;
//! - `alias("target")`, another name of a function or of a variable the
//!   unit defines, before or after it, and `#pragma weak name = target`, a
//!   weak one;
//! - `weakref("target")`, a name of the unit alone for a symbol of another
//!   module: what uses the name uses the target, which may be absent if
//!   nothing else of the unit uses it by its own name;
//! - `ifunc("resolver")`, a function whose address is the one that a
//!   function of the unit returns to the loader, before the program runs;
//! - `section("name")`, where a definition goes;
//! - `used` (kept when nothing of the unit names it) and `retain` (kept by
//!   the linker too, asked to leave out what nothing reaches).
//!
//! What GCC and clang refuse is refused: a weak symbol of internal linkage,
//! a section for what has no symbol, an alias of what the unit does not
//! define. An alias on macOS too, whose compilers have none.
//!
//! Two things are kept that GCC or clang leave out: a `static` definition
//! with `retain` alone, and an `inline` one that is weak, which other
//! modules see.

use super::*;

/// The attributes of a declaration that are about its symbol, with their
/// places.
#[derive(Clone, Debug, Default)]
pub(super) struct SymbolAttrs {
    weak: Option<Loc>,
    /// `alias("target")`, or the argument of `weakref`.
    alias: Option<(Rc<str>, Loc)>,
    weakref: Option<Loc>,
    /// `alias` is the resolver of `ifunc`.
    ifunc: bool,
    section: Option<(Rc<str>, Loc)>,
    used: bool,
    retain: bool,
    pub naked: bool,
    /// `no_instrument_function`.
    pub uninstrumented: bool,
    /// `patchable_function_entry`: the instructions left before the first
    /// and after it.
    pub patchable: Option<(u16, u16)>,
    /// The tests it does without (`no_sanitize`).
    pub unsanitized: crate::sanitize::Checks,
    /// `noreturn`, and `_Noreturn`.
    pub noreturn: bool,
    /// `interrupt`, and the mode of its argument.
    pub interrupt: Option<Interrupt>,
}

/// The processor calls the function: in the mode the argument of
/// `interrupt` says, on RISC-V.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Interrupt {
    pub supervisor: bool,
}

impl SymbolAttrs {
    /// With those that follow the declarator.
    pub fn with(&self, more: SymbolAttrs) -> SymbolAttrs {
        SymbolAttrs {
            weak: more.weak.or(self.weak),
            alias: more.alias.or_else(|| self.alias.clone()),
            weakref: more.weakref.or(self.weakref),
            ifunc: self.ifunc || more.ifunc,
            section: more.section.or_else(|| self.section.clone()),
            used: self.used || more.used,
            retain: self.retain || more.retain,
            naked: self.naked || more.naked,
            uninstrumented: self.uninstrumented || more.uninstrumented,
            patchable: more.patchable.or(self.patchable),
            unsanitized: self.unsanitized.with(more.unsanitized),
            noreturn: self.noreturn || more.noreturn,
            interrupt: more.interrupt.or(self.interrupt),
        }
    }

    /// Whether the declaration gives its symbol another definition than the
    /// one that would follow it.
    pub fn names_another(&self) -> bool {
        self.alias.is_some() || self.weakref.is_some()
    }

    /// The name and the place of one that says how the symbol is defined, or
    /// where; `used` and `retain` say neither.
    pub fn of_symbol(&self) -> Option<(&'static str, Loc)> {
        let weak = self.weak.map(|loc| ("weak", loc));
        weak.or(self.weakref.map(|loc| ("weakref", loc)))
            .or(self.alias.as_ref().map(|a| (if self.ifunc { "ifunc" } else { "alias" }, a.1)))
            .or(self.section.as_ref().map(|s| ("section", s.1)))
    }
}

/// `#pragma weak name`, or `#pragma weak name = target`, and its place.
#[derive(Clone, Debug)]
pub struct WeakPragma {
    pub name: Rc<str>,
    pub target: Option<Rc<str>>,
    pub loc: Loc,
}

/// What the unit says of its symbols so far.
#[derive(Default)]
pub(super) struct Symbols {
    /// `#pragma weak`, those of the whole unit.
    pub pragmas: Vec<WeakPragma>,
    /// The symbols an attribute or a pragma makes weak, and where the first
    /// one is. [`Types::weak`] has the targets of the `weakref` too.
    weak: HashMap<Rc<str>, Loc>,
    /// The names declared with `weakref`.
    refs: HashSet<Rc<str>>,
    /// Their targets, and where the first `weakref` of each is.
    targets: HashMap<Rc<str>, Loc>,
    /// The symbols expressions use by another name than a `weakref`.
    direct: HashSet<Rc<str>>,
    /// The versions of `.symver`, and where each is.
    pub versions: Vec<(Rc<str>, Rc<str>, Loc)>,
    /// The `asm("...")` out of the functions, all of them, where the
    /// assembler can read them, and whether it has to.
    pub assembly: Vec<(Rc<str>, Loc)>,
    pub assembled: bool,
    /// The functions declared `naked`.
    pub naked: HashSet<Rc<str>>,
    /// Those declared `no_instrument_function`.
    pub uninstrumented: HashSet<Rc<str>>,
    /// Those declared `patchable_function_entry`.
    pub patchable: HashMap<Rc<str>, (u16, u16)>,
    /// Those declared `interrupt`.
    pub interrupts: HashMap<Rc<str>, Interrupt>,
    /// The aliases, in the order of their declarations: the place of the
    /// attribute, whether the declaration is `static`.
    aliases: Vec<(Rc<str>, Rc<str>, Loc, bool)>,
    /// Those of them that the loader chooses.
    ifuncs: HashSet<Rc<str>>,
}

impl Parser {
    /// Reads the attribute `name`, the token after it being the next one,
    /// if it is one of a symbol.
    pub(super) fn symbol_attribute(&mut self, name: &str, loc: Loc) -> Result<bool> {
        let args = self.is("(");
        match name {
            "weak" | "used" | "retain" => {
                if args {
                    return err(loc, format!("the attribute '{name}' takes no argument"));
                }
                match name {
                    "weak" => self.symbol_attrs.weak = Some(loc),
                    "used" => self.symbol_attrs.used = true,
                    _ => self.symbol_attrs.retain = true,
                }
            }
            "ifunc" if !crate::has::has_ifuncs(Target::new(self.arch, self.os)) => {
                return err(loc, format!("the attribute '{name}' is not supported on this target"));
            }
            "alias" | "weakref" | "section" | "ifunc" => {
                if name == "weakref" {
                    self.symbol_attrs.weakref = Some(loc);
                    if !args {
                        return Ok(true);
                    }
                }
                if !args {
                    return err(loc, format!("the attribute '{name}' takes a string"));
                }
                self.pos += 1;
                let at = self.loc();
                let (bytes, elem) = self.string_literal()?;
                self.expect(")")?;
                let text = std::str::from_utf8(&bytes[..bytes.len() - 1]).ok();
                let Some(text) = text.filter(|t| elem == 1 && !t.is_empty() && !t.contains('\0')) else {
                    return err(at, format!("the attribute '{name}' takes a string that is a name"));
                };
                if name == "section" {
                    self.check_section(text, at)?;
                    self.symbol_attrs.section = Some((text.into(), loc));
                } else if self.os == Os::Macos && name == "alias" && self.symbol_attrs.weakref.is_none() {
                    return err(loc, "the attribute 'alias' is not supported on macOS");
                } else {
                    let target = self.symbol_of_label(text, at)?;
                    if self.symbol_attrs.alias.is_some() && self.symbol_attrs.ifunc != (name == "ifunc") {
                        return err(loc, "the attributes 'alias' and 'ifunc' of one declaration");
                    }
                    self.symbol_attrs.ifunc = name == "ifunc";
                    self.symbol_attrs.alias = Some((target.into(), loc));
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The symbol a string of the source names as assembly does: that of a
    /// label of asm. On macOS the writer of the object puts the underscore
    /// of C before every name.
    pub(super) fn symbol_of_label(&self, label: &str, loc: Loc) -> Result<String> {
        if self.os != Os::Macos {
            return Ok(label.to_string());
        }
        match label.strip_prefix('_') {
            Some(rest) => Ok(rest.to_string()),
            None => err(loc, "a label of asm without a leading underscore on macOS"),
        }
    }

    /// Refuses the name of a section no object of the target has.
    fn check_section(&self, name: &str, loc: Loc) -> Result<()> {
        let fits = |part: &str| (1..=16).contains(&part.len());
        if self.os == Os::Macos && !name.split_once(',').is_some_and(|(s, n)| fits(s) && fits(n) && !n.contains(',')) {
            return err(loc, "a section of macOS is named \"segment,section\", of 16 characters each at most");
        }
        Ok(())
    }

    /// Refuses, of the attributes of what has no symbol for the linker (a
    /// type, a member, a parameter, a variable of a block), those that ask
    /// for one. GCC and clang only warn of `weak` and `used` there.
    pub(super) fn no_symbol(&self, attrs: &SymbolAttrs) -> Result<()> {
        match (SymbolAttrs { weak: None, ..attrs.clone() }).of_symbol() {
            Some((name, loc)) => {
                err(loc, format!("the attribute '{name}' only applies to functions and variables with static storage"))
            }
            None => Ok(()),
        }
    }

    /// Refuses the attributes of a symbol on a variable of a block that has
    /// none: a weak one too, as GCC and clang do.
    pub(super) fn no_symbol_of_block(&self, attrs: &SymbolAttrs) -> Result<()> {
        self.no_symbol(attrs)?;
        match attrs.weak {
            Some(loc) => err(loc, "the attribute 'weak' on a variable without linkage"),
            None => Ok(()),
        }
    }

    /// [`Parser::declare_symbol`] for a declaration in a block, where a
    /// symbol does not get the definition of another (GCC leaves the
    /// attribute there).
    pub(super) fn block_symbol(
        &mut self,
        name: &Rc<str>,
        sym: &Rc<str>,
        storage: Storage,
        attrs: &SymbolAttrs,
    ) -> Result<()> {
        if let Some((attribute, loc)) = (SymbolAttrs { weak: None, section: None, ..attrs.clone() }).of_symbol() {
            return err(loc, format!("the attribute '{attribute}' in a function is not supported"));
        }
        if storage != Storage::Static {
            return self.declare_symbol(name, sym, storage, attrs);
        }
        // The pragmas are about the names of the file.
        match attrs.weak {
            Some(loc) => err(loc, format!("'{name}' is weak, and cannot be static")),
            None => self.declare_symbol(sym, sym, storage, attrs),
        }
    }

    /// Reads with `read` what has no symbol of its own in a declaration
    /// that may have one: the attributes in it are not those of the
    /// declaration.
    pub(super) fn without_symbol<R>(&mut self, read: impl FnOnce(&mut Parser) -> Result<R>) -> Result<R> {
        let outer = std::mem::take(&mut self.symbol_attrs);
        let r = read(self)?;
        let inner = std::mem::replace(&mut self.symbol_attrs, outer);
        self.no_symbol(&inner)?;
        Ok(r)
    }

    /// Keeps what a declaration of `name` says of its symbol `sym`, but the
    /// name of another ([`Parser::other_name`]).
    pub(super) fn declare_symbol(
        &mut self,
        name: &Rc<str>,
        sym: &Rc<str>,
        storage: Storage,
        attrs: &SymbolAttrs,
    ) -> Result<()> {
        let pragma = self.symbols.pragmas.iter().find(|p| p.name == *name).map(|p| p.loc);
        if let Some(loc) = attrs.weak.or(pragma) {
            if storage == Storage::Static && attrs.weakref.is_none() {
                return err(loc, format!("'{name}' is weak, and cannot be static"));
            }
            self.symbols.weak.entry(sym.clone()).or_insert(loc);
            self.types.weak.insert(sym.clone());
        }
        if let Some((section, loc)) = &attrs.section {
            let old = self.unit.sections.entry(sym.clone()).or_insert_with(|| section.clone());
            if old != section {
                return err(*loc, format!("'{name}' was declared in the section \"{old}\""));
            }
        }
        if attrs.naked {
            self.symbols.naked.insert(sym.clone());
        }
        if !attrs.unsanitized.is_none() {
            let less = self.unit.unsanitized.entry(sym.clone()).or_default();
            *less = less.with(attrs.unsanitized);
        }
        if attrs.uninstrumented {
            self.symbols.uninstrumented.insert(sym.clone());
        }
        if let Some(said) = attrs.patchable {
            self.symbols.patchable.insert(sym.clone(), said);
        }
        if let Some(said) = attrs.interrupt {
            self.symbols.interrupts.insert(sym.clone(), said);
        }
        if attrs.used || attrs.retain {
            *self.unit.used.entry(sym.clone()).or_default() |= attrs.retain;
        }
        Ok(())
    }

    /// The visibility a declaration gives a symbol: that of its attribute,
    /// or that of the `#pragma GCC visibility` around it where no
    /// declaration before said one. The linker sees none of a `static`.
    pub(super) fn say_visibility(&mut self, sym: &Rc<str>, said: Option<bool>) {
        if let Some(hidden) = said {
            self.unit.visibility.insert(sym.clone(), hidden);
            return;
        }
        let after = self.visibilities.partition_point(|v| v.0 <= self.pos);
        if let Some((_, Some(hidden), _)) = self.visibilities[..after].last() {
            self.unit.visibility.entry(sym.clone()).or_insert(*hidden);
        }
    }

    /// A declaration of `name` at file scope with `alias` or `weakref`: the
    /// symbol the name stands for.
    pub(super) fn other_name(
        &mut self,
        name: &Rc<str>,
        sym: &Rc<str>,
        ty: &Type,
        storage: Storage,
        attrs: &SymbolAttrs,
    ) -> Result<Rc<str>> {
        let Some((target, loc)) = attrs.alias.clone() else {
            return err(attrs.weakref.unwrap_or_default(), "the attribute 'weakref' needs the name of its target");
        };
        let what = match attrs.weakref {
            Some(loc) if attrs.ifunc => return err(loc, "the attributes 'weakref' and 'ifunc' of one declaration"),
            Some(_) => "weakref",
            None if attrs.ifunc => "ifunc",
            None => "alias",
        };
        let variable = !ty.is_func();
        if variable && attrs.ifunc {
            return err(loc, format!("the attribute 'ifunc' is for a function, which '{name}' is not"));
        }
        if !self.is(";") && !self.is(",") || variable && storage == Storage::None && attrs.weakref.is_none() {
            return err(loc, format!("'{name}' has the attribute '{what}': its declaration cannot define it"));
        }
        if attrs.weakref.is_some() {
            if storage != Storage::Static {
                return err(loc, format!("'{name}' has the attribute 'weakref', and must be static"));
            }
            // What was compiled with the name uses another symbol.
            if let Some(Sym::Global(old, _)) = self.scopes[0].syms.get(name)
                && *old != target
            {
                return err(loc, format!("'{name}' was declared before its attribute 'weakref'"));
            }
            self.symbols.refs.insert(name.clone());
            self.symbols.targets.entry(target.clone()).or_insert(loc);
            self.types.weak.insert(target.clone());
            return Ok(target);
        }
        let known = self.symbols.aliases.iter().find(|a| a.0 == *sym);
        if known.is_some() && self.symbols.ifuncs.contains(sym) != attrs.ifunc {
            return err(loc, format!("'{name}' was declared with one of the attributes 'alias' and 'ifunc', not both"));
        }
        if attrs.ifunc {
            self.symbols.ifuncs.insert(sym.clone());
        }
        match known {
            Some(a) if a.1 != target && attrs.ifunc => {
                return err(loc, format!("'{name}' was declared with the resolver '{}'", a.1));
            }
            Some(a) if a.1 != target => {
                return err(loc, format!("'{name}' was declared an alias of '{}'", a.1));
            }
            Some(_) => {}
            None => self.symbols.aliases.push((sym.clone(), target, loc, storage == Storage::Static)),
        }
        Ok(sym.clone())
    }

    /// Whether `name` was declared with `weakref`: another declaration of it
    /// is of the same name of the unit, not of the symbol it stands for.
    pub(super) fn is_weakref(&self, name: &str) -> bool {
        self.symbols.refs.contains(name)
    }

    /// Whether a declaration said so far that `sym` is weak.
    pub(super) fn is_weak(&self, sym: &str) -> bool {
        self.symbols.weak.contains_key(sym)
    }

    /// Remembers that an expression uses the symbol `sym` by the name `name`.
    pub(super) fn uses_symbol(&mut self, name: &str, sym: &Rc<str>) {
        if !self.symbols.direct.contains(sym) && !self.is_weakref(name) {
            self.symbols.direct.insert(sym.clone());
        }
    }

    /// Whether an expression uses the symbol, which no alias defines.
    pub(super) fn is_used(&self, sym: &Rc<str>) -> bool {
        self.symbols.direct.contains(sym) && !self.symbols.aliases.iter().any(|a| a.0 == *sym)
    }

    /// Keeps the versions `.symver` gives to the symbols the unit uses
    /// ([`Unit::versions`]). It says nothing of one that is not used.
    ///
    /// Where the assembler can read the text of these `asm("...")`, it reads
    /// it all as soon as one says something else, or what is refused here.
    pub(super) fn finish_versions(&mut self) -> Result<()> {
        match self.read_versions() {
            Ok(()) if !self.symbols.assembled => {}
            Err(e) if !self.dialect.file_assembly => return Err(e),
            _ => {
                self.unit.versions.clear();
                self.unit.assembly = std::mem::take(&mut self.symbols.assembly);
            }
        }
        // What the text names is kept as it is: the compiler does not see
        // who uses it, nor how.
        fn texts<'a>(s: &'a Stmt, out: &mut Vec<&'a str>) {
            match s {
                Stmt::Asm(a) => out.push(&a.template),
                Stmt::Block(list) | Stmt::Seq(list) => list.iter().for_each(|s| texts(s, out)),
                _ => {}
            }
        }
        let mut all: Vec<&str> = self.unit.assembly.iter().map(|(t, _)| &**t).collect();
        self.unit.functions.iter().filter(|f| f.naked).for_each(|f| texts(&f.body, &mut all));
        let words: HashSet<&str> = all
            .iter()
            .flat_map(|t| t.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))))
            .collect();
        let functions = self.unit.functions.iter().map(|f| &f.name);
        for name in functions.chain(self.unit.globals.iter().map(|g| &g.name)) {
            if words.contains(&**name) {
                self.unit.used.entry(name.clone()).or_insert(false);
            }
        }
        Ok(())
    }

    fn read_versions(&mut self) -> Result<()> {
        for (sym, version, loc) in std::mem::take(&mut self.symbols.versions) {
            let defined = self.unit.functions.iter().any(|f| f.name == sym)
                || self.unit.globals.iter().any(|g| g.name == sym)
                || self.unit.aliases.iter().chain(&self.unit.ifuncs).any(|a| a.name == sym);
            if defined {
                return err(loc, format!("the version of '{sym}', which the unit defines, is not supported"));
            }
            // The compiler may call such a function where the program does
            // not, or do without it.
            if library_name(&sym) {
                return err(loc, format!("the version of '{sym}', a function RYVEX knows, is not supported"));
            }
            if self.unit.versions.get(&sym).is_some_and(|v| *v != version) {
                return err(loc, format!("another version of '{sym}'"));
            }
            self.unit.versions.insert(sym, version);
        }
        Ok(())
    }

    /// At the end of the unit, what its symbols are: the aliases with the
    /// definition each names, and the symbols that are weak, defined or not.
    pub(super) fn finish_symbols(&mut self) -> Result<()> {
        let symbol = |p: &Parser, name: &Rc<str>| match p.scopes[0].syms.get(name) {
            Some(Sym::Global(sym, _)) => sym.clone(),
            _ => name.clone(),
        };
        for WeakPragma { name, target, loc } in std::mem::take(&mut self.symbols.pragmas) {
            let Some(target) = target else { continue };
            if self.os == Os::Macos {
                return err(loc, "'#pragma weak' with another name is not supported on macOS");
            }
            let (sym, target) = (symbol(self, &name), symbol(self, &target));
            self.symbols.weak.entry(sym.clone()).or_insert(loc);
            self.types.weak.insert(sym.clone());
            if !self.symbols.aliases.iter().any(|a| a.0 == sym && a.1 == target) {
                self.symbols.aliases.push((sym, target, loc, false));
            }
        }
        let mut defined: HashSet<Rc<str>> = self.unit.functions.iter().map(|f| f.name.clone()).collect();
        defined.extend(self.unit.globals.iter().map(|g| g.name.clone()));
        // The definition each names, through other aliases perhaps.
        let aliases = std::mem::take(&mut self.symbols.aliases);
        let of: HashMap<&str, &Rc<str>> = aliases.iter().map(|a| (&*a.0, &a.1)).collect();
        for (sym, target, loc, local) in &aliases {
            if defined.contains(sym) {
                return err(*loc, format!("'{sym}' is defined, and an alias of '{target}'"));
            }
            if of[&**sym] != target {
                return err(*loc, format!("'{sym}' is an alias of '{}' too", of[&**sym]));
            }
            let (mut end, mut steps) = (target, 0);
            while let Some(next) = of.get(&**end) {
                if self.symbols.ifuncs.contains(end) {
                    return err(*loc, format!("'{sym}': another name of '{end}', an 'ifunc', is not supported"));
                }
                (end, steps) = (next, steps + 1);
                if steps > aliases.len() {
                    return err(*loc, format!("'{sym}' is an alias of itself"));
                }
            }
            let chosen = self.symbols.ifuncs.contains(sym);
            if !defined.contains(end) && chosen {
                return err(*loc, format!("'{end}', the resolver of '{sym}', is not a function the unit defines"));
            }
            if !defined.contains(end) {
                return err(*loc, format!("'{sym}' is an alias of '{end}', which the unit does not define"));
            }
            if let Some(s) = [sym, end].into_iter().find(|s| self.unit.thread_locals.contains(*s)) {
                return err(*loc, format!("an alias of a thread-local variable ('{s}') is not supported"));
            }
            let def = AliasDef { name: sym.clone(), target: end.clone(), local: *local, loc: *loc };
            if !chosen {
                self.unit.aliases.push(def);
                continue;
            }
            let resolver = self.unit.functions.iter().find(|f| f.name == *end);
            if !resolver.is_some_and(|f| matches!(f.ty.ret, Type::Ptr(..))) {
                return err(
                    *loc,
                    format!("'{end}', the resolver of '{sym}', is not a function that returns a pointer"),
                );
            }
            self.unit.ifuncs.push(def);
        }
        defined.extend(aliases.iter().map(|a| a.0.clone()));
        // A target a `weakref` names is weak if the unit neither defines it
        // nor uses it by its own name.
        for target in self.symbols.targets.keys().filter(|t| !self.symbols.weak.contains_key(*t)) {
            if defined.contains(target) || self.symbols.direct.contains(target) {
                self.types.weak.remove(target);
            }
        }
        let mut weak: Vec<(&Rc<str>, &Loc)> = self.symbols.weak.iter().chain(&self.symbols.targets).collect();
        weak.sort_by_key(|(sym, loc)| (loc.file, loc.line, loc.col, (*sym).clone()));
        for (sym, loc) in weak.into_iter().filter(|(sym, _)| self.types.weak.contains(*sym)) {
            let local = self.is_static_function(sym)
                || self.unit.globals.iter().any(|g| g.name == *sym && g.linkage == Linkage::Local);
            if local {
                return err(*loc, format!("'{sym}' is weak, and cannot be static"));
            }
            if !defined.contains(sym) && self.unit.thread_locals.contains(sym) {
                // Its place is an offset in the memory of the thread: with
                // every linker and every `ld.so` of the targets, `&sym` is
                // that of other data where no object defines it.
                let why = if self.unit.elf_tls { ": its address would not be null then" } else { "" };
                return err(
                    *loc,
                    format!("a thread-local variable that may be absent ('{sym}') is not supported{why}"),
                );
            }
        }
        // What a declaration alone says of a symbol of another module.
        self.unit.used.retain(|sym, _| defined.contains(sym));
        Ok(())
    }
}
