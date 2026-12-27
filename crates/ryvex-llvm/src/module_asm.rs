//! The module-level inline assembly (`module asm`) that says something of
//! symbols and holds no code: `<iostream>` of libstdc++ 13 has `.globl
//! _ZSt21ios_base_library_initv`, which asks the linker for the object of
//! the library that builds `std::cout`. [`apply`] reads such directives into
//! the module; what is left is given with the module, to be assembled
//! ([`crate::Imported::assembly`]).

use crate::llvm::{Linkage, Module};

/// What a directive says of its symbols.
#[derive(Clone, Copy, PartialEq)]
enum Directive {
    /// `.globl`, `.global`.
    Global,
    /// `.weak`.
    Weak,
    /// `.hidden`, `.internal` (which linkers take for hidden).
    Hidden,
    /// `.protected`.
    Protected,
}

/// Reads the directives of `module_asm` that only say something of symbols:
///
/// - `.globl` of a symbol the module does not define asks for it:
///   [`Module::asked`]; it says nothing more of one that others see
///   already;
/// - `.weak` of one it does not define says that it may be absent;
/// - `.hidden`, `.internal` and `.protected` give the visibility.
///
/// The lines of the module are left as they are when one of them says
/// anything else, or something the definition of the symbol contradicts.
pub fn apply(m: &mut Module) {
    // An assembler for macOS writes the names of LLVM with a `_` before
    // them, and has other directives for most of this.
    let apple = m.triple.as_deref().is_some_and(|t| t.contains("-apple-"));
    let mut said = vec![];
    for line in &m.module_asm {
        for statement in line.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let Some(d) = directive(statement, apple) else { return };
            said.push(d);
        }
    }
    let mut out = m.clone_symbols();
    for (directive, names) in said {
        for name in names {
            if !out.apply(directive, name) {
                return;
            }
        }
    }
    out.write(m);
    m.module_asm.clear();
}

/// A statement of assembly that gives a property to symbols.
fn directive(statement: &str, apple: bool) -> Option<(Directive, Vec<String>)> {
    let (word, names) = statement.split_once(char::is_whitespace)?;
    let directive = match word {
        ".globl" | ".global" => Directive::Global,
        ".weak" if !apple => Directive::Weak,
        ".hidden" | ".internal" if !apple => Directive::Hidden,
        ".protected" if !apple => Directive::Protected,
        _ => return None,
    };
    let names = names.split(',').map(|n| symbol(n.trim(), apple)).collect::<Option<Vec<_>>>()?;
    Some((directive, names))
}

/// The LLVM name of a symbol written in assembly, quoted or not: letters,
/// digits, `_`, `.` and `$`.
fn symbol(written: &str, apple: bool) -> Option<String> {
    let name = written.strip_prefix('"').and_then(|n| n.strip_suffix('"')).unwrap_or(written);
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) || !name.chars().all(plain) {
        return None;
    }
    if apple { name.strip_prefix('_').map(String::from) } else { Some(name.to_string()) }
}

/// A symbol of the module, as the directives change it.
#[derive(Clone)]
struct Symbol {
    name: String,
    defined: bool,
    linkage: Linkage,
    hidden: bool,
    protected: bool,
}

/// The functions, the globals and the aliases of the module, in this order,
/// then the symbols only the assembly names.
struct Symbols {
    all: Vec<Symbol>,
    asked: Vec<String>,
}

impl Module {
    fn clone_symbols(&self) -> Symbols {
        let of = |name: &str, defined, linkage, hidden, protected| Symbol {
            name: crate::consts::symbol(name),
            defined,
            linkage,
            hidden,
            protected,
        };
        let functions =
            self.functions.iter().map(|f| of(&f.name, !f.is_declaration(), f.linkage, f.hidden, f.protected));
        let globals = self.globals.iter().map(|g| of(&g.name, g.init.is_some(), g.linkage, g.hidden, g.protected));
        let aliases = self.aliases.iter().map(|a| of(&a.name, true, a.linkage, a.hidden, a.protected));
        Symbols { all: functions.chain(globals).chain(aliases).collect(), asked: vec![] }
    }
}

impl Symbols {
    /// Gives a property to a symbol; `false` when the module contradicts it.
    fn apply(&mut self, directive: Directive, name: String) -> bool {
        let Some(s) = self.all.iter_mut().find(|s| s.name == name) else {
            // Nothing of the module uses it: only `.globl` has an effect.
            if directive == Directive::Global && !self.asked.contains(&name) {
                self.asked.push(name);
            }
            return directive == Directive::Global;
        };
        match directive {
            Directive::Global if s.defined => return s.linkage == Linkage::External,
            Directive::Global if s.linkage != Linkage::External => return false,
            Directive::Global if self.asked.contains(&name) => {}
            Directive::Global => self.asked.push(name),
            Directive::Weak if s.defined => {
                return !matches!(s.linkage, Linkage::External | Linkage::Internal | Linkage::Private);
            }
            Directive::Weak => s.linkage = Linkage::ExternWeak,
            Directive::Hidden | Directive::Protected if matches!(s.linkage, Linkage::Internal | Linkage::Private) => {
                return false;
            }
            Directive::Hidden => (s.hidden, s.protected) = (true, false),
            Directive::Protected => (s.hidden, s.protected) = (false, true),
        }
        true
    }

    fn write(self, m: &mut Module) {
        m.asked = self.asked;
        let functions = m.functions.iter_mut().map(|f| (&mut f.linkage, &mut f.hidden, &mut f.protected));
        let globals = m.globals.iter_mut().map(|g| (&mut g.linkage, &mut g.hidden, &mut g.protected));
        let aliases = m.aliases.iter_mut().map(|a| (&mut a.linkage, &mut a.hidden, &mut a.protected));
        for ((linkage, hidden, protected), s) in functions.chain(globals).chain(aliases).zip(self.all) {
            (*linkage, *hidden, *protected) = (s.linkage, s.hidden, s.protected);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(lines: &[&str]) -> Module {
        let mut text: String = lines.iter().map(|l| format!("module asm \"{l}\"\n")).collect();
        text.push_str(
            "@d = global i32 1\n@local = internal global i32 1\n@w = weak global i32 1\n@u = external global i32\n\
             declare void @f()\ndefine void @g() {\n  ret void\n}\n",
        );
        crate::parse(&text).unwrap()
    }

    #[test]
    fn what_the_directives_say() {
        let m = module(&[".globl _ZSt21ios_base_library_initv", "", " .global d, f; .weak u ; .hidden g", ".weak w"]);
        assert!(m.module_asm.is_empty(), "{:?}", m.module_asm);
        assert_eq!(m.asked, ["_ZSt21ios_base_library_initv", "f"]);
        let g = |name: &str| m.globals.iter().find(|g| g.name == name).unwrap();
        assert_eq!(
            (g("u").linkage, g("d").linkage, g("w").linkage),
            (Linkage::ExternWeak, Linkage::External, Linkage::Weak)
        );
        assert!(m.functions.iter().all(|f| f.hidden == (f.name == "g")));
        let m = module(&[".protected g", ".protected \\22d\\22"]);
        assert!(m.functions[1].protected && m.globals[0].protected && m.module_asm.is_empty());
    }

    /// Code, data, versions, and what a definition contradicts are left,
    /// with all the lines beside them.
    #[test]
    fn what_is_left_to_the_assembler() {
        for line in [
            "nop",
            ".globl",
            ".globl a b",
            "x: .long 1",
            ".symver f, f@V1",
            ".set a, b",
            ".globl local",
            ".globl w",
            ".weak d",
            ".hidden local",
            ".hidden nowhere",
            ".globl 1f",
        ] {
            let m = module(&[".globl fine", line]);
            assert_eq!(m.module_asm, [".globl fine", line]);
            assert!(m.asked.is_empty() && !m.functions.iter().any(|f| f.hidden), "{line}");
            assert!(crate::translate(&m, crate::Arch::X86_64).unwrap_err().message.contains("module-level inline"));
            // For Linux with an assembler, it is given with the module.
            let of = |arch, os| crate::translate_for(&m, crate::Target::new(arch, os));
            let given = of(crate::Arch::X86_64, crate::Os::Linux).unwrap().assembly;
            assert_eq!(given, format!(".globl fine\n{line}\n"));
            for (arch, os) in [
                (crate::Arch::X86_64, crate::Os::Windows),
                (crate::Arch::Aarch64, crate::Os::Macos),
                (crate::Arch::S390x, crate::Os::Linux),
            ] {
                assert!(of(arch, os).unwrap_err().message.contains("is not supported for"), "{line}");
            }
        }
    }
}
