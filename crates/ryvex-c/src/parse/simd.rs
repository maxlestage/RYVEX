//! The calls of the functions of the vectors of x86, which the headers
//! `<immintrin.h>` and the others only announce ([`crate::simd`]).

use super::expr::*;
use super::*;
use crate::simd::{self, Kind, Row};

impl Parser {
    /// The call of a function of the headers of the vectors, its name read,
    /// when a header that has them was included.
    pub(super) fn intrinsic(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        // The names of GCC and clang for what waits, which programs and the
        // headers of MinGW-w64 call without a header.
        if let Some(wait @ ("pause" | "sfence" | "lfence" | "mfence")) = name.strip_prefix("__builtin_ia32_")
            && matches!(self.arch, Arch::X86_64 | Arch::I686)
        {
            return self.known_function(&format!("_mm_{wait}"), false, loc);
        }
        if !name.starts_with('_') || self.lookup(simd::MARKER).is_none() {
            return Ok(None);
        }
        // (The compilers of Windows ask no extension for these two.)
        let always = self.os == Os::Windows && matches!(name, "_xgetbv" | "_xsetbv");
        let windows = always || self.lookup(simd::WINDOWS_MARKER).is_some();
        self.known_function(name, windows, loc)
    }

    /// The function `name` of the table, whatever the program declared.
    pub(super) fn known_function(&mut self, name: &str, windows: bool, loc: Loc) -> Result<Option<Expr>> {
        let Some(row) = simd::find(name, windows) else { return Ok(None) };
        if !self.is("(") {
            return err(
                loc,
                format!("'{name}' is a function of the compiler: it can only be called, without an address"),
            );
        }
        self.may_use(row, loc)?;
        let args = self.builtin_args()?;
        if args.len() != row.params.len() {
            return err(loc, format!("'{name}' takes {} arguments, not {}", row.params.len(), args.len()));
        }
        let mut given = vec![];
        for (i, (e, &kind)) in args.into_iter().zip(&row.params).enumerate() {
            let at = e.loc;
            let to = self.kind_type(kind);
            let e = self.assign_conv(e, &to, "argument passing")?;
            if let Kind::Constant(most) = kind
                && let Some(n) = consteval::int(&e, &self.types)
                && !(0..=i64::from(most)).contains(&n)
                // A byte that the program has as a `char`.
                && !(most == 255 && (-128..0).contains(&n))
            {
                return err(at, format!("the argument {} of '{name}' is a constant from 0 to {most}, not {n}", i + 1));
            }
            given.push(e);
        }
        let ty = self.kind_type(row.ret);
        Ok(Some(mk(ExprKind::Intrinsic(row, given), ty, loc)))
    }

    /// Refuses a function whose instructions the function being compiled may
    /// not use: the processor that runs it may not have them.
    fn may_use(&self, row: &Row, loc: Loc) -> Result<()> {
        if row.wide_only && self.arch == Arch::I686 {
            return err(loc, format!("'{}' is a function of x86-64, not of i686", row.name));
        }
        if self.cpu.has(row.needs) {
            return Ok(());
        }
        let extension = row.extension;
        err(
            loc,
            format!(
                "'{}' needs {extension}, an extension of the processor that the function may not use: compile with \
                 -m{extension}, or give the function __attribute__((target(\"{extension}\")))",
                row.name
            ),
        )
    }

    /// The type of C of a parameter or of a result.
    fn kind_type(&self, kind: Kind) -> Type {
        let long = Type::int(IntKind::LongLong, true);
        match kind {
            Kind::Void => Type::Void,
            Kind::Vector { elem, wide } => {
                let (elem, n) = match elem {
                    'f' => (Type::Float, 4),
                    'd' => (Type::Double(false), 2),
                    _ => (long, 2),
                };
                self.types.vector_of(elem, n << u32::from(wide))
            }
            Kind::Mmx => self.types.vector_of(long, 1),
            Kind::Int { bytes, signed } => {
                let kind = match bytes {
                    0 => return self.size_type(),
                    1 => IntKind::Char,
                    2 => IntKind::Short,
                    4 => IntKind::Int,
                    _ => IntKind::LongLong,
                };
                Type::int(kind, signed)
            }
            Kind::Float => Type::Float,
            Kind::Double => Type::Double(false),
            Kind::Pointer { .. } => Type::Ptr(Rc::new(Type::Void)),
            Kind::Constant(_) => INT,
        }
    }
}
