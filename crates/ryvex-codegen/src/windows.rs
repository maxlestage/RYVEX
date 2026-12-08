//! What a module needs before a backend compiles it for Windows.
//!
//! Windows has no stable system calls: a program asks the system through the
//! functions of its libraries. The requests of the IR (`sys write`,
//! `sys exit`) become calls to functions of `kernel32.dll`, which every
//! Windows process has loaded before its first instruction runs:
//!
//! - `sys exit(code)` is `ExitProcess(code)`;
//! - `sys write(fd, address, length)` is a call to a function added to the
//!   module, written in the IR: it takes the handle of the standard input,
//!   output or error (`GetStdHandle`) for the descriptors 0, 1 and 2, and
//!   writes with `WriteFile`. It gives the number of bytes written, or as the
//!   Linux call does a negative number: -9 (`EBADF`) for another descriptor,
//!   -5 (`EIO`) when the system refuses the write.
//!
//! The functions of the C library (`_write`, `exit`) would not do: a program
//! without a C library, which is what these requests are for, has none, and
//! a C library linked statically only works once its own entry point has
//! run. `kernel32.dll` works in both cases. As on Linux, where the requests
//! are system calls, nothing the C library keeps in its buffers is written by
//! them.
//!
//! The rewriting is done on the IR, so it serves every backend.

use ryvex_ir::{Inst, Linkage, Module, SysOp, parse};

/// The library the functions below are in.
pub const KERNEL32: &str = "kernel32.dll";
pub const EXIT_PROCESS: &str = "ExitProcess";
pub const GET_STD_HANDLE: &str = "GetStdHandle";
pub const WRITE_FILE: &str = "WriteFile";
/// The functions of `kernel32.dll` a module may call once its requests to
/// the system are rewritten.
pub const KERNEL32_FUNCTIONS: [&str; 3] = [EXIT_PROCESS, GET_STD_HANDLE, WRITE_FILE];

/// The function added to a module for `sys write`, local to it.
pub const WRITE: &str = "__ryvex_write";

/// `sys write` on Windows. A length above what `WriteFile` takes (32 bits)
/// is cut: fewer bytes are written than asked, which the result tells.
const WRITE_TEXT: &str = r#"
fn @__ryvex_write(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i32 = iconst 3
  v4:i8 = icmp ult v0, v3
  br v4, b1, b4
b1:
  v5:i32 = iconst -10
  v6:i32 = sub v5, v0
  v7:ptr = call @GetStdHandle(v6)
  v8:i64 = iconst 2147483647
  v9:i8 = icmp ult v2, v8
  v10:i64 = select v9, v2, v8
  v11:i32 = trunc v10
  v12:ptr = slot 4, 4
  v13:i32 = iconst 0
  store v13, v12
  v14:i64 = iconst 0
  v15:ptr = bitcast v14
  v16:i32 = call @WriteFile(v7, v1, v11, v12, v15)
  v17:i8 = icmp ne v16, v13
  br v17, b2, b3
b2:
  v18:i32 = load v12
  v19:i64 = zext v18
  ret v19
b3:
  v20:i64 = iconst -5
  ret v20
b4:
  v21:i64 = iconst -9
  ret v21
}
"#;

/// Whether a module makes requests to the system.
pub fn has_sys(m: &Module) -> bool {
    m.functions.iter().any(|f| f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Sys(..))))
}

/// Rewrites the requests to the system of a module into calls to the
/// functions of `kernel32.dll`, and adds the function `sys write` needs.
pub fn lower_sys(m: &mut Module) {
    let mut writes = false;
    for f in &mut m.functions {
        for data in &mut f.insts {
            let Inst::Sys(op, args) = &data.inst else { continue };
            let callee = match op {
                SysOp::Write => {
                    writes = true;
                    WRITE
                }
                SysOp::Exit => EXIT_PROCESS,
            };
            data.inst = Inst::Call(callee.into(), args.clone(), false);
        }
    }
    if writes && !m.defines(WRITE) {
        let mut f = parse::function(WRITE_TEXT).expect("the function parses");
        f.linkage = Linkage::Local;
        m.functions.push(f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::verify;

    #[test]
    fn requests_become_calls_to_kernel32() {
        let mut m = parse::module(
            r#"
data @msg align 1 = "hi\n"
export fn @main() -> i32 {
b0:
  v0:ptr = addr @msg
  v1:i32 = iconst 1
  v2:i64 = iconst 3
  v3:i64 = sys write(v1, v0, v2)
  v4:i32 = trunc v3
  sys exit(v4)
  ret v4
}
"#,
        )
        .unwrap();
        assert!(has_sys(&m));
        lower_sys(&mut m);
        assert!(!has_sys(&m));
        verify::module(&m).unwrap();
        let write = m.function(WRITE).expect("added");
        assert_eq!(write.linkage, Linkage::Local);
        let main = m.function("main").unwrap();
        let calls: Vec<&str> = main
            .insts
            .iter()
            .filter_map(|d| match &d.inst {
                Inst::Call(callee, ..) => Some(callee.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(calls, [WRITE, EXIT_PROCESS]);
        // A second time changes nothing.
        let once = m.clone();
        lower_sys(&mut m);
        assert_eq!(m, once);
    }
}
