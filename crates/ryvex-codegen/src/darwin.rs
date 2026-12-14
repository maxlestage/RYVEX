//! What the backends share of the conventions of macOS (Darwin), above the
//! machine: how a program asks the system for something, and how it starts.
//!
//! macOS has no stable system call interface: the kernel is reached through
//! libSystem, which every program is linked with. The `sys` operations of
//! the IR become calls to its functions, and a program starts at `main`,
//! which the C runtime calls and whose result it gives to `exit`.
//!
//! `sys write` and `sys exit` call `write(2)` and `exit(3)` themselves. The
//! others call a function added to the module, written in the IR, which
//! gives the answer the IR promises:
//!
//! - `sys read` calls `read(2)`;
//! - `sys clock` calls `clock_gettime(3)` with the number macOS gives the
//!   clock (0, 6, 12 and 16 for the clocks 0 to 3 of the IR), and answers -22
//!   (`EINVAL`) for another clock;
//! - `sys sleep` calls `nanosleep(2)`, without asking for the time left;
//! - `sys random` calls `arc4random_buf(3)`, which fills the whole buffer
//!   from the generator the kernel seeds and never fails.
//!
//! Where the function of libSystem reports a failure (-1, or not 0), the
//! answer is minus the number of the error, read where `__error()` says the
//! thread keeps it. `sys write` gives -1 itself for any failure.
//!
//! The C library of FreeBSD has the same functions, `__error()` among them,
//! with other numbers for the clocks: its programs reach the kernel the
//! same way ([`prepare_for`], [`crate::freebsd`]).

use crate::{Error, Result};
use ryvex_ir::{Inst, Linkage, Module, SysOp, Term, Type, parse};

/// The functions added to a module for its requests, local to it.
pub const READ: &str = "__ryvex_read";
pub const CLOCK: &str = "__ryvex_clock";
pub const SLEEP: &str = "__ryvex_sleep";
pub const RANDOM: &str = "__ryvex_random";
/// Minus the number of the last error of the thread.
pub const ERRNO: &str = "__ryvex_errno";

const ERRNO_TEXT: &str = r#"
fn @__ryvex_errno() -> i64 {
b0:
  v0:ptr = call @__error()
  v1:i32 = load v0
  v2:i64 = zext v1
  v3:i64 = neg v2
  ret v3
}
"#;

const READ_TEXT: &str = r#"
fn @__ryvex_read(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = call @read(v0, v1, v2)
  v4:i64 = iconst 0
  v5:i8 = icmp slt v3, v4
  br v5, b1, b2
b1:
  v6:i64 = call @__ryvex_errno()
  ret v6
b2:
  ret v3
}
"#;

/// A C library that a program reaches the kernel through, with the
/// functions of libSystem: its name, and the numbers it gives the clocks 0
/// to 3 of the IR (`CLOCK_REALTIME`, `CLOCK_MONOTONIC`,
/// `CLOCK_PROCESS_CPUTIME_ID` and `CLOCK_THREAD_CPUTIME_ID`).
#[derive(Clone, Copy, Debug)]
pub struct System {
    /// The system, as an error names it.
    pub name: &'static str,
    /// Its C library.
    pub library: &'static str,
    pub clocks: [u32; 4],
}

/// macOS: libSystem, whose clocks are 0, 6, 12 and 16.
pub const MACOS: System = System { name: "macOS", library: "libSystem", clocks: [0, 6, 12, 16] };

/// The clocks 0 to 3 of the IR are those of [`System::clocks`] (0, 6, 12
/// and 16 on macOS); a `struct timespec` is two 64-bit integers there, as
/// the IR wants.
const CLOCK_TEXT: &str = r#"
fn @__ryvex_clock(i32, ptr) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i32 = iconst 4
  v3:i8 = icmp ult v0, v2
  br v3, b1, b4
b1:
  v4:i32 = iconst 0
  v5:i8 = icmp eq v0, v4
  v6:i32 = iconst 1
  v7:i8 = icmp eq v0, v6
  v8:i32 = iconst 2
  v9:i8 = icmp eq v0, v8
  v10:i32 = iconst MONOTONIC
  v11:i32 = iconst PROCESS
  v12:i32 = iconst THREAD
  v13:i32 = select v9, v11, v12
  v14:i32 = select v7, v10, v13
  v21:i32 = iconst REALTIME
  v15:i32 = select v5, v21, v14
  v16:i32 = call @clock_gettime(v15, v1)
  v17:i8 = icmp ne v16, v4
  br v17, b2, b3
b2:
  v18:i64 = call @__ryvex_errno()
  ret v18
b3:
  v19:i64 = iconst 0
  ret v19
b4:
  v20:i64 = iconst -22
  ret v20
}
"#;

const SLEEP_TEXT: &str = r#"
fn @__ryvex_sleep(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 0
  v2:ptr = bitcast v1
  v3:i32 = call @nanosleep(v0, v2)
  v4:i32 = iconst 0
  v5:i8 = icmp ne v3, v4
  br v5, b1, b2
b1:
  v6:i64 = call @__ryvex_errno()
  ret v6
b2:
  ret v1
}
"#;

const RANDOM_TEXT: &str = r#"
fn @__ryvex_random(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  call @arc4random_buf(v0, v1)
  ret v1
}
"#;

/// The function a `sys` operation calls: `write(2)` has the arguments and
/// the result of `sys write`, `exit(3)` those of `sys exit`; the others are
/// functions [`prepare`] adds to the module. The object names them `_write`,
/// `_exit`, `___ryvex_read`.
pub fn sys_function(op: SysOp) -> &'static str {
    match op {
        SysOp::Write => "write",
        SysOp::Exit => "exit",
        SysOp::Read => READ,
        SysOp::Clock => CLOCK,
        SysOp::Sleep => SLEEP,
        SysOp::Random => RANDOM,
    }
}

/// The functions of libSystem (or of the C library of FreeBSD) a `sys`
/// operation needs.
pub fn libsystem_functions(op: SysOp) -> &'static [&'static str] {
    match op {
        SysOp::Write => &["write"],
        SysOp::Exit => &["exit"],
        SysOp::Read => &["read", "__error"],
        SysOp::Clock => &["clock_gettime", "__error"],
        SysOp::Sleep => &["nanosleep", "__error"],
        SysOp::Random => &["arc4random_buf"],
    }
}

/// A module as macOS runs it: `sys` operations call libSystem, and a `main`
/// without a result returns 0 to the C runtime.
pub fn prepare(module: &Module) -> Result<Module> {
    prepare_for(module, &MACOS)
}

/// A module as a system that is reached through its C library runs it:
/// `sys` operations call the functions of that library ([`MACOS`],
/// [`crate::freebsd::SYSTEM`]), and a `main` without a result returns 0 to
/// the C runtime.
pub fn prepare_for(module: &Module, system: &System) -> Result<Module> {
    let [realtime, monotonic, process, thread] = system.clocks;
    let clock = CLOCK_TEXT
        .replace("iconst REALTIME", &format!("iconst {realtime}"))
        .replace("iconst MONOTONIC", &format!("iconst {monotonic}"))
        .replace("iconst PROCESS", &format!("iconst {process}"))
        .replace("iconst THREAD", &format!("iconst {thread}"));
    let mut m = module.clone();
    let mut added: Vec<(&str, &str)> = vec![];
    for fi in 0..m.functions.len() {
        for vi in 0..m.functions[fi].insts.len() {
            let Inst::Sys(op, args) = &m.functions[fi].insts[vi].inst else { continue };
            // A function of the module with that name would be called in
            // place of libSystem's, by itself perhaps.
            for callee in libsystem_functions(*op) {
                if module.defines(callee) {
                    let name = &module.functions[fi].name;
                    return Err(Error(format!(
                        "@{name}: on {} `sys {op}` calls {callee} of {}, which the module defines itself",
                        system.name, system.library
                    )));
                }
            }
            let texts: &[(&str, &str)] = match op {
                SysOp::Write | SysOp::Exit => &[],
                SysOp::Read => &[(READ, READ_TEXT), (ERRNO, ERRNO_TEXT)],
                SysOp::Clock => &[(CLOCK, clock.as_str()), (ERRNO, ERRNO_TEXT)],
                SysOp::Sleep => &[(SLEEP, SLEEP_TEXT), (ERRNO, ERRNO_TEXT)],
                SysOp::Random => &[(RANDOM, RANDOM_TEXT)],
            };
            for t in texts {
                if !added.contains(t) && !module.defines(t.0) {
                    added.push(*t);
                }
            }
            m.functions[fi].insts[vi].inst = Inst::Call(sys_function(*op).into(), args.clone(), false);
        }
    }
    for (_, text) in added {
        let mut f = parse::function(text).expect("the function parses");
        f.linkage = Linkage::Local;
        m.functions.push(f);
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

    #[test]
    fn the_other_requests_call_functions_added_to_the_module() {
        let m = parse::module(
            r#"
data mut @buf align 8 = zeroes 16
export fn @main() -> i32 {
b0:
  v0:ptr = addr @buf
  v1:i32 = iconst 0
  v2:i64 = iconst 16
  v3:i64 = sys read(v1, v0, v2)
  v4:i64 = sys clock(v1, v0)
  v5:i64 = sys sleep(v0)
  v6:i64 = sys random(v0, v2)
  ret v1
}
"#,
        )
        .unwrap();
        let p = prepare(&m).unwrap();
        verify::module(&p).unwrap();
        let calls = |name: &str| -> Vec<String> {
            let f = p.function(name).unwrap();
            f.insts
                .iter()
                .filter_map(|i| match &i.inst {
                    Inst::Call(callee, ..) => Some(callee.clone()),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(calls("main"), [READ, CLOCK, SLEEP, RANDOM]);
        assert_eq!(calls(READ), ["read", ERRNO]);
        assert_eq!(calls(CLOCK), ["clock_gettime", ERRNO]);
        assert_eq!(calls(SLEEP), ["nanosleep", ERRNO]);
        assert_eq!(calls(RANDOM), ["arc4random_buf"]);
        assert_eq!(calls(ERRNO), ["__error"]);
        // Each function once, local to the module.
        assert_eq!(p.functions.len(), 6);
        assert!(p.functions[1..].iter().all(|f| f.linkage == Linkage::Local));
        assert!(p.functions.iter().flat_map(|f| &f.insts).all(|i| !matches!(i.inst, Inst::Sys(..))));
        // A module with its own clock_gettime would be called in its place.
        let own = format!("{}\nfn @clock_gettime(i32, ptr) -> i32 {{\nb0:\n  v0:i32 = iconst 0\n  ret v0\n}}\n", m);
        let e = prepare(&parse::module(&own).unwrap()).unwrap_err();
        assert!(e.0.contains("sys clock") && e.0.contains("clock_gettime"), "{e}");
    }
}
