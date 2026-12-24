//! The calls of the functions of `<arm_neon.h>` and of `<arm_acle.h>`,
//! which the headers only announce ([`crate::simd::neon`]).

use super::expr::*;
use super::*;
use crate::simd::neon::{self, Kind, Row};

impl Parser {
    /// The call of a function of the headers, its name read, when the header
    /// that has it was included.
    pub(super) fn neon(&mut self, name: &str, loc: Loc) -> Result<Option<Expr>> {
        let marker = match name.as_bytes() {
            [b'v', ..] => neon::MARKER,
            [b'_', b'_', ..] => neon::ACLE_MARKER,
            _ => return Ok(None),
        };
        if self.arch != Arch::Aarch64 || self.lookup(marker).is_none() {
            return Ok(None);
        }
        let Some(row) = neon::find(name) else { return Ok(None) };
        if !self.is("(") {
            return err(
                loc,
                format!("'{name}' is a function of the compiler: it can only be called, without an address"),
            );
        }
        if !self.cpu.has(row.needs) {
            let extension = row.extension;
            return err(
                loc,
                format!(
                    "'{name}' needs {extension}, an extension of the processor that the function may not use: compile \
                     with -march=armv8-a+{extension}, or give the function __attribute__((target(\"+{extension}\")))"
                ),
            );
        }
        let args = self.builtin_args()?;
        if args.len() != row.params.len() {
            return err(loc, format!("'{name}' takes {} arguments, not {}", row.params.len(), args.len()));
        }
        let mut given = vec![];
        for (i, (e, &kind)) in args.into_iter().zip(&row.params).enumerate() {
            let range = match kind {
                Kind::Lane(n) => Some((0, n - 1)),
                Kind::Constant(low, high) => Some((low, high)),
                _ => None,
            };
            let at = e.loc;
            let to = self.neon_type(row, kind, loc)?;
            let e = self.assign_conv(e, &to, "argument passing")?;
            if let Some((low, high)) = range {
                // Another expression may be the parameter of a function that
                // becomes a part of its callers: the generator of code asks
                // that it be a constant then.
                if let Some(n) = consteval::int(&e, &self.types)
                    && !(i64::from(low)..=i64::from(high)).contains(&n)
                {
                    let part = format!("the argument {} of '{name}' is a constant from {low} to {high}", i + 1);
                    return err(at, format!("{part}, not {n}"));
                }
            }
            given.push(e);
        }
        let ty = self.neon_type(row, row.ret, loc)?;
        Ok(Some(mk(ExprKind::Neon(row, given), ty, loc)))
    }

    /// The type of C of a parameter or of a result, that of the header.
    fn neon_type(&self, row: &Row, kind: Kind, loc: Loc) -> Result<Type> {
        Ok(match kind {
            Kind::Void => Type::Void,
            Kind::Lane(_) | Kind::Constant(..) => INT,
            // As the macros of clang, which take the address of anything.
            Kind::Pointer { written, .. } => {
                Type::Ptr(Rc::new(if written { Type::Void } else { Type::Const(Rc::new(Type::Void)) }))
            }
            kind => {
                let name = kind.type_name().expect("a type of the header");
                match self.lookup(&name) {
                    Some(Sym::Typedef(ty, ..)) => ty.clone(),
                    _ => return err(loc, format!("'{}' needs the type '{name}' of the header", row.name)),
                }
            }
        })
    }
}
