//! What the backends share of the conventions of macOS (Darwin), above the
//! machine: how a program asks the system for something, and how it starts.
//!
//! macOS has no stable system call interface: the kernel is reached through
//! libSystem, which every program is linked with. The `sys` operations of
//! the IR become calls to its functions, and a program starts at `main`,
//! which the C runtime calls and whose result it gives to `exit`.

use crate::{Error, Result};
use ryvex_ir::{Inst, Module, SysOp, Term, Type};

/// The function of libSystem a `sys` operation calls: `write(2)` has the
/// arguments and the result of `sys write`, `exit(3)` those of `sys exit`.
/// The object names them `_write` and `_exit`.
pub fn libc_function(op: SysOp) -> &'static str {
    match op {
        SysOp::Write => "write",
        SysOp::Exit => "exit",
    }
}

/// A module as macOS runs it: `sys` operations call libSystem, and a `main`
/// without a result returns 0 to the C runtime.
pub fn prepare(module: &Module) -> Result<Module> {
    let mut m = module.clone();
    for fi in 0..m.functions.len() {
        for vi in 0..m.functions[fi].insts.len() {
            let Inst::Sys(op, args) = &m.functions[fi].insts[vi].inst else { continue };
            let callee = libc_function(*op);
            // A function of the module with that name would be called in
            // place of libSystem's, by itself perhaps.
            if module.defines(callee) {
                let name = &module.functions[fi].name;
                return Err(Error(format!(
                    "@{name}: on macOS `sys {op}` calls {callee} of libSystem, which the module defines itself"
                )));
            }
            m.functions[fi].insts[vi].inst = Inst::Call(callee.into(), args.clone(), false);
        }
    }
    if let Some(main) = m.functions.iter_mut().find(|f| f.name == "main")
        && main.ret.is_none()
    {
        main.ret = Some(Type::I32);
        for b in 0..main.blocks.len() {
            if main.blocks[b].term == Term::Ret(None) {
                let zero = main.add_inst(Inst::Iconst(0), Some(Type::I32));
                main.blocks[b].insts.push(zero);
                main.blocks[b].term = Term::Ret(Some(zero));
            }
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{parse, verify};

    #[test]
    fn sys_operations_call_libsystem() {
        let m = parse::module(
            r#"
data @msg align 1 = "hi\n"
export fn @main() {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 3
  v3:i64 = sys write(v1, v0, v2)
  v4:i8 = icmp eq v3, v2
  br v4, b1, b2
b1:
  ret
b2:
  v5:i32 = iconst 7
  sys exit(v5)
  trap
}
"#,
        )
        .unwrap();
        let p = prepare(&m).unwrap();
        verify::module(&p).unwrap();
        let main = p.function("main").unwrap();
        let calls: Vec<(&str, usize, Option<Type>)> = main
            .insts
            .iter()
            .filter_map(|i| match &i.inst {
                Inst::Call(name, args, false) => Some((name.as_str(), args.len(), i.ty)),
                _ => None,
            })
            .collect();
        assert_eq!(calls, [("write", 3, Some(Type::I64)), ("exit", 1, None)]);
        assert!(main.insts.iter().all(|i| !matches!(i.inst, Inst::Sys(..))));
        // main gives the C runtime a status.
        assert_eq!(main.ret, Some(Type::I32));
        let Term::Ret(Some(v)) = main.blocks[1].term else { panic!("{:?}", main.blocks[1].term) };
        assert_eq!(main.inst(v), &Inst::Iconst(0));
        assert_eq!(main.blocks[2].term, Term::Trap);
        // The module is not changed.
        assert!(m.function("main").unwrap().ret.is_none());
    }

    #[test]
    fn a_module_with_its_own_write_is_refused() {
        let m = parse::module(
            r#"
export fn @write(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = sys write(v0, v1, v2)
  ret v3
}
"#,
        )
        .unwrap();
        let e = prepare(&m).unwrap_err();
        assert!(e.0.contains("sys write") && e.0.contains("libSystem"), "{e}");
    }

    #[test]
    fn a_main_with_a_result_is_kept() {
        let text = "export fn @main() -> i32 {\nb0:\n  v0:i32 = iconst 3\n  ret v0\n}\n";
        let m = parse::module(text).unwrap();
        assert_eq!(prepare(&m).unwrap(), m);
    }
}
