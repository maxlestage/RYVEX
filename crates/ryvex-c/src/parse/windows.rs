//! The functions of the compiler of Windows that a program calls as those of
//! another module, with a declaration of its own or that of `<intrin.h>`:
//! those of [`simd`] are known where they are called, and the unit defines
//! the atomic ones it uses, for itself, when it has read everything and
//! nothing in it does.

use super::expr::*;
use super::*;
use crate::interlocked::{self, Kind};
use crate::simd;

impl Parser {
    /// The function of `<intrin.h>` `name`, not declared by the program:
    /// declared here for the rest of the unit.
    pub(super) fn windows_function(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        if self.os != Os::Windows || self.lookup(simd::WINDOWS_MARKER).is_none() {
            return Ok(None);
        }
        if let Some(e) = self.return_address(name, loc)? {
            return Ok(Some(e));
        }
        let Some(known) = interlocked::find(name, self.arch) else { return Ok(None) };
        let params = known.params.iter().map(|&k| self.interlocked_type(k)).collect();
        let f = Rc::new(FuncType {
            ret: self.interlocked_type(known.ret),
            params,
            variadic: false,
            prototyped: true,
            conv: ryvex_ir::Conv::C,
        });
        let name: Rc<str> = name.into();
        self.declare_function(&name, &name, f.clone(), loc)?;
        self.uses_symbol(&name, &name);
        Ok(Some(mk(ExprKind::Global(name), Type::Func(f), loc)))
    }

    fn interlocked_type(&self, kind: Kind) -> Type {
        let int = |bytes| {
            let kind = match bytes {
                1 => return Type::char_type(true),
                2 => IntKind::Short,
                4 => self.long_kind(),
                _ => IntKind::LongLong,
            };
            Type::int(kind, true)
        };
        match kind {
            Kind::Int(bytes) => int(bytes),
            Kind::Byte => Type::char_type(false),
            Kind::Address => Type::ptr(Type::Void),
            Kind::To(0) => Type::ptr(Type::ptr(Type::Void)),
            Kind::To(bytes) => Type::ptr(int(bytes)),
        }
    }

    /// A call of `name`, which the program declared and did not define: that
    /// of a function of [`simd`] or of the address of return, on Windows.
    pub(super) fn declared_function(&mut self, name: &str, sym: &Rc<str>, loc: Loc) -> Result<Option<Expr>> {
        let known = self.os == Os::Windows && name.starts_with('_') && self.is("(");
        if !known || **sym != *name || self.unit.functions.iter().any(|f| f.name == *sym) {
            return Ok(None);
        }
        let mut e = self.return_address(name, loc)?;
        if e.is_none() && self.arch == Arch::X86_64 {
            e = self.known_function(name, true, loc)?;
        }
        if e.is_some() {
            self.known_calls.insert(sym.clone());
        }
        Ok(e)
    }

    /// `_ReturnAddress()` and `_AddressOfReturnAddress()`, those of the
    /// function that calls them.
    pub(super) fn return_address(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        let place = match name {
            "_ReturnAddress" => false,
            "_AddressOfReturnAddress" => true,
            _ => return Ok(None),
        };
        if self.fctx.is_none() {
            return err(loc, format!("'{name}' outside a function"));
        }
        self.expect("(")?;
        self.expect(")")?;
        let op = if place { Builtin::FrameAddress } else { Builtin::ReturnAddress };
        let e = mk(ExprKind::Builtin(op, vec![]), Type::ptr(Type::Void), loc);
        if !place {
            return Ok(Some(e));
        }
        // Above the frame pointer of the caller: 8 bytes after.
        let word = Type::ptr(Type::char_type(true));
        let eight = Expr::int(8, self.ptrdiff_type(), loc);
        let e = mk(ExprKind::PtrAdd(bx(self.cast(e, &word)), bx(eight), 1), word, loc);
        Ok(Some(self.cast(e, &Type::ptr(Type::Void))))
    }

    /// The functions of [`interlocked`] that the unit declares, uses and does
    /// not define.
    pub(super) fn define_windows_functions(&mut self) -> Result<()> {
        if self.os != Os::Windows {
            return Ok(());
        }
        let defined: HashSet<Rc<str>> = self.unit.functions.iter().map(|f| f.name.clone()).collect();
        let mut missing: Vec<(Rc<str>, Rc<FuncType>, String)> = vec![];
        for (name, sym) in &self.scopes[0].syms {
            let Sym::Global(sym, Type::Func(f)) = sym else { continue };
            if !name.starts_with('_') || sym != name || defined.contains(sym) || !self.is_used(sym) {
                continue;
            }
            let Some(known) = interlocked::find(name, self.arch) else { continue };
            if f.prototyped && !f.variadic && f.params.len() == known.params.len() {
                missing.push((name.clone(), f.clone(), known.body));
            }
        }
        missing.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, f, body) in missing {
            let loc = self.loc();
            let params = f.params.iter().zip(PARAMS).map(|(ty, name)| Param {
                name: Some(name.into()),
                ty: ty.clone(),
                loc,
                volatile: false,
                quals: Qualifiers::default(),
                pos: None,
                start: 0,
                sized: None,
            });
            let params = params.collect();
            self.read_from(&body, loc);
            self.last_scope = Scope::default();
            self.hints.insert(name.clone(), Inline::Always);
            let mut ty = (*f).clone();
            ty.prototyped = true;
            self.function_def(
                name.clone(),
                name,
                (Rc::new(ty), Qualifiers::default()),
                params,
                Storage::Static,
                loc,
                true,
            )?;
        }
        Ok(())
    }
}

/// The names the bodies give the parameters.
const PARAMS: [&str; 6] = ["a", "b", "c", "d", "e", "f"];
