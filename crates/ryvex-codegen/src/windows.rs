//! What a module needs before a backend compiles it for Windows.
//!
//! Windows has no stable system calls: a program asks the system through the
//! functions of its libraries. The requests of the IR become calls to
//! functions of `kernel32.dll`, which every Windows process has loaded before
//! its first instruction runs, and for random bytes of `bcrypt.dll`:
//!
//! - `sys exit(code)` is `ExitProcess(code)`;
//! - `sys write(fd, address, length)` is a call to a function added to the
//!   module, written in the IR: it takes the handle of the standard input,
//!   output or error (`GetStdHandle`) for the descriptors 0, 1 and 2, and
//!   writes with `WriteFile`. It gives the number of bytes written, or as the
//!   Linux call does a negative number: -9 (`EBADF`) for another descriptor,
//!   -5 (`EIO`) when the system refuses the write;
//! - `sys read(fd, address, length)` is the same with `ReadFile`: the number
//!   of bytes read, 0 at the end of the input (which a pipe whose other end
//!   is closed reports as the error `ERROR_BROKEN_PIPE`), -9 or -5;
//! - `sys clock(clock, address)` writes seconds and nanoseconds: for the
//!   clock 0, the time since 1970 from `GetSystemTimeAsFileTime` (which
//!   counts 100 ns from 1601); for 1, a time that only goes forward, from
//!   `QueryPerformanceCounter` and its frequency; for 2 and 3, the processor
//!   time of the process and of the thread, in the system and outside, from
//!   `GetProcessTimes` and `GetThreadTimes`. It gives 0, -22 (`EINVAL`) for
//!   another clock, -5 when the system refuses;
//! - `sys sleep(address)` calls `Sleep` with the seconds and nanoseconds at
//!   the address as milliseconds, rounded up, in as many calls as the count
//!   needs. It gives 0, or -22 for a negative number of seconds or a number
//!   of nanoseconds that is not below 1 000 000 000;
//! - `sys random(address, length)` calls `BCryptGenRandom` of `bcrypt.dll`
//!   with the generator the system prefers (`kernel32.dll` has no source of
//!   random bytes fit for keys). It gives the number of bytes written (at
//!   most 2^31 - 1 a call, so fewer than asked beyond that), or -5.
//!
//! The functions of the C library (`_write`, `exit`) would not do: a program
//! without a C library, which is what these requests are for, has none, and
//! a C library linked statically only works once its own entry point has
//! run. The libraries of the system work in both cases. As on Linux, where
//! the requests are system calls, nothing the C library keeps in its buffers
//! is written by them.
//!
//! The rewriting is done on the IR, so it serves every backend.

use ryvex_ir::{Inst, Linkage, Module, SysOp, parse};

/// `__fastfail(code)`, which ends the process at once with the code, past
/// every handler of exceptions: no library has it, the compilers write its
/// instruction (`brk #0xF003` on ARM64, the code in w0). A call to it in a
/// module for Windows on ARM64 is that instruction.
pub const FASTFAIL: &str = "__fastfail";

/// The library the functions below are in.
pub const KERNEL32: &str = "kernel32.dll";
pub const EXIT_PROCESS: &str = "ExitProcess";
pub const GET_STD_HANDLE: &str = "GetStdHandle";
pub const WRITE_FILE: &str = "WriteFile";
/// The functions of `kernel32.dll` a module may call once its requests to
/// the system are rewritten.
pub const KERNEL32_FUNCTIONS: [&str; 13] = [
    EXIT_PROCESS,
    GET_STD_HANDLE,
    WRITE_FILE,
    "ReadFile",
    "GetLastError",
    "GetSystemTimeAsFileTime",
    "QueryPerformanceCounter",
    "QueryPerformanceFrequency",
    "GetCurrentProcess",
    "GetProcessTimes",
    "GetCurrentThread",
    "GetThreadTimes",
    "Sleep",
];
/// The library of the random bytes of `sys random`, and its function.
pub const BCRYPT: &str = "bcrypt.dll";
pub const BCRYPT_FUNCTIONS: [&str; 1] = ["BCryptGenRandom"];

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

/// The functions added to a module for the other requests, local to it.
pub const READ: &str = "__ryvex_read";
pub const CLOCK: &str = "__ryvex_clock";
pub const SLEEP: &str = "__ryvex_sleep";
pub const RANDOM: &str = "__ryvex_random";
/// Writes a count of 100 ns as seconds and nanoseconds; for `sys clock`.
pub const TICKS: &str = "__ryvex_ticks";

/// `sys read` on Windows. 109 is `ERROR_BROKEN_PIPE`.
const READ_TEXT: &str = r#"
fn @__ryvex_read(i32, ptr, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i32 = iconst 3
  v4:i8 = icmp ult v0, v3
  br v4, b1, b6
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
  v16:i32 = call @ReadFile(v7, v1, v11, v12, v15)
  v17:i8 = icmp ne v16, v13
  br v17, b2, b3
b2:
  v18:i32 = load v12
  v19:i64 = zext v18
  ret v19
b3:
  v20:i32 = call @GetLastError()
  v21:i32 = iconst 109
  v22:i8 = icmp eq v20, v21
  br v22, b4, b5
b4:
  ret v14
b5:
  v23:i64 = iconst -5
  ret v23
b6:
  v24:i64 = iconst -9
  ret v24
}
"#;

const TICKS_TEXT: &str = r#"
fn @__ryvex_ticks(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 10000000
  v3:i64 = udiv v1, v2
  v4:i64 = urem v1, v2
  v5:i64 = iconst 100
  v6:i64 = mul v4, v5
  store v3, v0
  store v6, v0+8
  v7:i64 = iconst 0
  ret v7
}
"#;

/// `sys clock` on Windows. 116444736000000000 is the count of 100 ns from
/// 1601 to 1970.
const CLOCK_TEXT: &str = r#"
fn @__ryvex_clock(i32, ptr) -> i64 {
b0:
  v0:i32 = param 0
  v1:ptr = param 1
  v2:ptr = slot 8, 8
  v3:ptr = slot 8, 8
  v4:ptr = slot 8, 8
  v5:ptr = slot 8, 8
  v6:i32 = iconst 0
  v7:i8 = icmp eq v0, v6
  br v7, b1, b2
b1:
  call @GetSystemTimeAsFileTime(v2)
  v8:i64 = load v2
  v9:i64 = iconst 116444736000000000
  v10:i64 = sub v8, v9
  v11:i64 = call @__ryvex_ticks(v1, v10)
  ret v11
b2:
  v12:i32 = iconst 1
  v13:i8 = icmp eq v0, v12
  br v13, b3, b4
b3:
  v14:i32 = call @QueryPerformanceCounter(v2)
  v15:i32 = call @QueryPerformanceFrequency(v3)
  v16:i64 = load v2
  v17:i64 = load v3
  v18:i64 = udiv v16, v17
  v19:i64 = urem v16, v17
  v20:i64 = iconst 1000000000
  v21:i64 = mul v19, v20
  v22:i64 = udiv v21, v17
  store v18, v1
  store v22, v1+8
  v23:i64 = iconst 0
  ret v23
b4:
  v24:i32 = iconst 2
  v25:i8 = icmp eq v0, v24
  br v25, b5, b6
b5:
  v26:ptr = call @GetCurrentProcess()
  v27:i32 = call @GetProcessTimes(v26, v2, v3, v4, v5)
  jump b8
b6:
  v28:i32 = iconst 3
  v29:i8 = icmp eq v0, v28
  br v29, b7, b10
b7:
  v30:ptr = call @GetCurrentThread()
  v31:i32 = call @GetThreadTimes(v30, v2, v3, v4, v5)
  jump b8
b8:
  v32:i32 = phi [b5: v27], [b7: v31]
  v33:i8 = icmp ne v32, v6
  br v33, b9, b11
b9:
  v34:i64 = load v4
  v35:i64 = load v5
  v36:i64 = add v34, v35
  v37:i64 = call @__ryvex_ticks(v1, v36)
  ret v37
b10:
  v38:i64 = iconst -22
  ret v38
b11:
  v39:i64 = iconst -5
  ret v39
}
"#;

/// `sys sleep` on Windows. More than 2^50 seconds are cut to that.
const SLEEP_TEXT: &str = r#"
fn @__ryvex_sleep(ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = load v0
  v2:i64 = load v0+8
  v3:i64 = iconst 0
  v4:i8 = icmp slt v1, v3
  v5:i64 = iconst 1000000000
  v6:i8 = icmp uge v2, v5
  v7:i8 = or v4, v6
  br v7, b1, b2
b1:
  v8:i64 = iconst -22
  ret v8
b2:
  v9:i64 = iconst 1125899906842624
  v10:i8 = icmp ult v1, v9
  v11:i64 = select v10, v1, v9
  v12:i64 = iconst 1000
  v13:i64 = mul v11, v12
  v14:i64 = iconst 999999
  v15:i64 = add v2, v14
  v16:i64 = iconst 1000000
  v17:i64 = udiv v15, v16
  v18:i64 = add v13, v17
  v19:i64 = iconst 2147483647
  jump b3
b3:
  v20:i64 = phi [b2: v18], [b3: v24]
  v21:i8 = icmp ult v20, v19
  v22:i64 = select v21, v20, v19
  v23:i32 = trunc v22
  call @Sleep(v23)
  v24:i64 = sub v20, v22
  v25:i8 = icmp ne v24, v3
  br v25, b3, b4
b4:
  ret v3
}
"#;

/// `sys random` on Windows. The flag 2 is `BCRYPT_USE_SYSTEM_PREFERRED_RNG`,
/// with which the function takes no algorithm.
const RANDOM_TEXT: &str = r#"
fn @__ryvex_random(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = iconst 2147483647
  v3:i8 = icmp ult v1, v2
  v4:i64 = select v3, v1, v2
  v5:i32 = trunc v4
  v6:i64 = iconst 0
  v7:ptr = bitcast v6
  v8:i32 = iconst 2
  v9:i32 = call @BCryptGenRandom(v7, v0, v5, v8)
  v10:i32 = iconst 0
  v11:i8 = icmp eq v9, v10
  br v11, b1, b2
b1:
  ret v4
b2:
  v12:i64 = iconst -5
  ret v12
}
"#;

/// Whether a module makes requests to the system.
pub fn has_sys(m: &Module) -> bool {
    m.functions.iter().any(|f| f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::Sys(..))))
}

/// Rewrites the requests to the system of a module into calls to the
/// functions of the libraries of Windows, and adds the functions written in
/// the IR that the requests need.
pub fn lower_sys(m: &mut Module) {
    let mut needed: Vec<(&str, &str)> = vec![];
    for f in &mut m.functions {
        for data in &mut f.insts {
            let Inst::Sys(op, args) = &data.inst else { continue };
            let (callee, texts): (&str, &[(&str, &str)]) = match op {
                SysOp::Write => (WRITE, &[(WRITE, WRITE_TEXT)]),
                SysOp::Exit => (EXIT_PROCESS, &[]),
                SysOp::Read => (READ, &[(READ, READ_TEXT)]),
                SysOp::Clock => (CLOCK, &[(CLOCK, CLOCK_TEXT), (TICKS, TICKS_TEXT)]),
                SysOp::Sleep => (SLEEP, &[(SLEEP, SLEEP_TEXT)]),
                SysOp::Random => (RANDOM, &[(RANDOM, RANDOM_TEXT)]),
            };
            for t in texts {
                if !needed.contains(t) {
                    needed.push(*t);
                }
            }
            data.inst = Inst::Call(callee.into(), args.clone(), false);
        }
    }
    // In the order of the requests of the IR, whatever the module asks first.
    for (name, text) in [WRITE, READ, CLOCK, TICKS, SLEEP, RANDOM]
        .iter()
        .filter_map(|n| needed.iter().find(|(name, _)| name == n))
        .copied()
    {
        if !m.defines(name) {
            let mut f = parse::function(text).expect("the function parses");
            f.linkage = Linkage::Local;
            m.functions.push(f);
        }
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

    #[test]
    fn the_other_requests_become_calls_too() {
        let mut m = parse::module(
            r#"
data mut @buf align 8 = zeroes 16
export fn @main() -> i32 {
b0:
  v0:ptr = addr @buf
  v1:i32 = iconst 0
  v2:i64 = iconst 16
  v3:i64 = sys random(v0, v2)
  v4:i64 = sys sleep(v0)
  v5:i64 = sys clock(v1, v0)
  v6:i64 = sys read(v1, v0, v2)
  ret v1
}
"#,
        )
        .unwrap();
        lower_sys(&mut m);
        assert!(!has_sys(&m));
        verify::module(&m).unwrap();
        let names: Vec<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["main", READ, CLOCK, TICKS, SLEEP, RANDOM]);
        assert!(m.functions[1..].iter().all(|f| f.linkage == Linkage::Local));
        // What the added functions call is in the libraries the linker knows.
        let mut called: Vec<&str> = m.functions[1..]
            .iter()
            .flat_map(|f| &f.insts)
            .filter_map(|d| match &d.inst {
                Inst::Call(callee, ..) if !m.defines(callee) => Some(callee.as_str()),
                _ => None,
            })
            .collect();
        called.sort();
        called.dedup();
        assert!(called.iter().all(|c| KERNEL32_FUNCTIONS.contains(c) || BCRYPT_FUNCTIONS.contains(c)), "{called:?}");
        assert!(called.contains(&"ReadFile") && called.contains(&"BCryptGenRandom") && called.contains(&"Sleep"));
        let once = m.clone();
        lower_sys(&mut m);
        assert_eq!(m, once);
    }
}
