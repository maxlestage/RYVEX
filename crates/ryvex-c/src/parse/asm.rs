//! The statements of inline assembly of GNU C:
//! `asm volatile("text" : outputs : inputs : clobbers : labels);`.

use super::*;
use crate::ast::{AsmArg, AsmStmt};

impl Parser {
    /// Whether inline assembly, or the name an object has in it, starts here.
    pub(super) fn is_asm(&self) -> bool {
        self.is("asm") || self.is("__asm__") || self.is("__asm")
    }

    /// A string of assembly: its text.
    fn asm_string(&mut self) -> Result<Rc<str>> {
        let loc = self.loc();
        let (bytes, elem) = self.string_literal()?;
        if elem != 1 {
            return err(loc, "a wide string in inline assembly");
        }
        match String::from_utf8(bytes[..bytes.len() - 1].to_vec()) {
            Ok(s) => Ok(s.into()),
            Err(_) => err(loc, "a string of inline assembly that is not UTF-8"),
        }
    }

    /// Whether an operand of this constraint is only ever in memory: it is
    /// then an object, whose value is not read.
    fn only_memory(constraint: &str) -> bool {
        constraint.contains(['m', 'o', 'V', 'Q', '<', '>', 'U'])
            && constraint.chars().all(|c| "=+&%*?!, moVQ<>UtsympS".contains(c))
    }

    /// The operands up to the next colon or the end.
    fn asm_args(&mut self, outputs: bool) -> Result<Vec<AsmArg>> {
        let mut args = vec![];
        if self.is(":") || self.is(")") {
            return Ok(args);
        }
        loop {
            let mut name = None;
            if self.eat("[") {
                let t = self.next();
                if t.kind != Kind::Ident {
                    return err(t.loc, format!("expected the name of an operand before '{}'", t.text));
                }
                name = Some(t.text.clone());
                self.expect("]")?;
            }
            let loc = self.loc();
            let constraint = self.asm_string()?;
            self.expect("(")?;
            let mut value = self.expr()?;
            self.expect(")")?;
            if value.ty.is_void() {
                return err(value.loc, "an operand of inline assembly of type void");
            }
            let marked = constraint.trim_start().starts_with(['=', '+']);
            if outputs {
                if !marked {
                    return err(loc, "the constraint of an output of inline assembly starts with '=' or '+'");
                }
                // A cast between types of the same size, which GCC removes
                // there (`"=r" ((USItype)(x))`, of longlong.h).
                while let ExprKind::Cast(x) = &value.kind
                    && x.ty.is_scalar()
                    && x.ty.is_float() == value.ty.is_float()
                    && self.types.size(&x.ty) == self.types.size(&value.ty)
                {
                    value = (**x).clone();
                }
                // The stack pointer, which a statement that calls says it
                // needs so, and does not write.
                let stack = matches!(value.kind, ExprKind::Register(_)) && constraint.contains('+');
                if !stack && (!Self::is_lvalue(&value) || value.ty.is_func()) {
                    return err(value.loc, "an output of inline assembly is not an lvalue");
                }
                if value.constant {
                    return err(value.loc, "an output of inline assembly is a const object");
                }
            } else {
                if marked {
                    return err(loc, "the constraint of an input of inline assembly starts with '=' or '+'");
                }
                if !Self::only_memory(&constraint) || !Self::is_lvalue(&value) {
                    value = self.rvalue(value);
                }
            }
            if !value.ty.is_func() && !self.types.is_complete(&value.ty) {
                return err(value.loc, "an operand of inline assembly of an incomplete type");
            }
            args.push(AsmArg { name, constraint, value });
            if !self.eat(",") {
                return Ok(args);
            }
        }
    }

    /// The assembly of the file scope. The assembler reads it where the
    /// caller has one ([`crate::Options::file_assembly`]). Without it, only
    /// what says something of symbols, or nothing of the program, is read:
    ///
    /// - `.symver name, other@VERSION` of ELF, for a symbol of another module;
    /// - `.ident "text"`, a comment of the object, which RYVEX leaves out as
    ///   it does `#ident`;
    /// - an empty text.
    pub(super) fn top_asm(&mut self) -> Result<()> {
        let loc = self.loc();
        self.pos += 1;
        while self.eat("volatile") || self.eat("__volatile__") || self.eat("__volatile") {}
        self.expect("(")?;
        let text = self.asm_string()?;
        self.expect(")")?;
        self.expect(";")?;
        if self.dialect.file_assembly {
            self.symbols.assembly.push((text.clone(), loc));
        }
        // A `;` in the text of an `.ident` ends no statement; nor is it one
        // of the names of `.symver`.
        for line in text.split('\n').map(str::trim) {
            if let Some(text) = line.strip_prefix(".ident").map(str::trim)
                && let Some(inside) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"'))
                && !inside.contains(['"', '\\'])
            {
                continue;
            }
            for statement in line.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                let Some((name, version)) = self.symver(statement) else {
                    if self.dialect.file_assembly {
                        self.symbols.assembled = true;
                        return Ok(());
                    }
                    return err(loc, format!("top-level asm is not supported there: '{statement}'"));
                };
                self.symbols.versions.push((name.into(), version.into(), loc));
            }
        }
        Ok(())
    }

    /// The two names of `.symver name, other@VERSION`, on ELF.
    fn symver<'a>(&self, statement: &'a str) -> Option<(&'a str, &'a str)> {
        if matches!(self.os, Os::Windows | Os::Macos) {
            return None;
        }
        let (name, version) = statement.strip_prefix(".symver")?.strip_prefix([' ', '\t'])?.split_once(',')?;
        let plain = |s: &str| {
            !s.starts_with(|c: char| c.is_ascii_digit())
                && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'))
                && !s.is_empty()
        };
        let (name, version) = (name.trim(), version.trim());
        // `@@@` is `@` for a symbol the unit does not define; `@@` is of a
        // definition.
        let (other, of) = version.split_once('@')?;
        (plain(name) && plain(other) && plain(of)).then_some((name, version))
    }

    /// Declares `name`, a variable of file scope that is a register. Only
    /// one the compiler never gives to a value can be one, as with clang:
    /// the stack pointer, `x18` where the system keeps it for its own use,
    /// the pointers of the data and of the thread of RISC-V. It is only
    /// read.
    pub(super) fn global_register(&mut self, name: Rc<str>, ty: Type, register: &str, loc: Loc) -> Result<()> {
        let register = register.trim_start_matches('%');
        let kept = match self.arch {
            Arch::X86_64 => register == "rsp",
            Arch::I686 => register == "esp",
            Arch::Aarch64 => register == "sp" || register == "x18" && matches!(self.os, Os::Windows | Os::Macos),
            Arch::Riscv64 | Arch::Riscv32 => matches!(register, "sp" | "gp" | "tp"),
            _ => false,
        };
        if !kept {
            return err(loc, format!("'{name}': the register '{register}' for the whole program is not supported"));
        }
        let whole = (ty.is_pointer() || ty.is_integer()) && self.types.size(&ty) == self.types.pointer_size();
        if !whole || !(self.is(",") || self.is(";")) {
            return err(loc, format!("'{name}' is a register: it has the size of one, and no value of its own"));
        }
        self.declare(name, Sym::Register(register.into(), ty));
        Ok(())
    }

    /// A statement of inline assembly.
    pub(super) fn asm_stmt(&mut self) -> Result<Stmt> {
        let loc = self.loc();
        self.pos += 1;
        let (mut volatile, mut goto) = (false, false);
        loop {
            if self.eat("volatile") || self.eat("__volatile__") || self.eat("__volatile") {
                volatile = true;
            } else if self.eat("goto") {
                goto = true;
            } else if !(self.eat("inline") || self.eat("__inline__") || self.eat("__inline")) {
                break;
            }
        }
        self.expect("(")?;
        let template = self.asm_string()?;
        let mut stmt = AsmStmt {
            template,
            extended: false,
            volatile: volatile || goto,
            outputs: vec![],
            inputs: vec![],
            clobbers: vec![],
            labels: vec![],
            loc,
        };
        if self.eat(":") {
            stmt.extended = true;
            stmt.outputs = self.asm_args(true)?;
            if self.eat(":") {
                stmt.inputs = self.asm_args(false)?;
                if self.eat(":") {
                    if !self.is(":") && !self.is(")") {
                        loop {
                            stmt.clobbers.push(self.asm_string()?);
                            if !self.eat(",") {
                                break;
                            }
                        }
                    }
                    if self.eat(":") {
                        if !goto {
                            return err(loc, "labels in inline assembly that is not 'asm goto'");
                        }
                        loop {
                            let (name, nloc) = self.ident()?;
                            let label = self.label_name(name.clone());
                            let within = self.fctx().within.clone();
                            self.fctx().asm_gotos.push((label.clone(), within.clone(), nloc));
                            self.fctx().gotos.push((label.clone(), within, nloc));
                            stmt.labels.push((name, label));
                            if !self.eat(",") {
                                break;
                            }
                        }
                    }
                }
            }
        }
        self.expect(")")?;
        self.expect(";")?;
        if goto && stmt.labels.is_empty() {
            return err(loc, "'asm goto' without labels");
        }
        // Without outputs, it is there for what it does.
        stmt.volatile |= stmt.outputs.is_empty();
        Ok(Stmt::Asm(Box::new(stmt)))
    }
}
