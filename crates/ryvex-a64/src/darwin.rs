//! macOS on Apple Silicon: what its convention changes to AAPCS64.
//!
//! - Arguments on the stack take their own size, aligned to it, instead of 8
//!   bytes each; the callee reads them so.
//! - The arguments a function takes after its named parameters (`printf`)
//!   all go on the stack, 8 bytes each, even when registers are left.
//! - x18 belongs to the system: the backend never uses it, on any system.
//! - x29 always points to the saved x29 and x30 of the innermost frame: every
//!   function of the backend has one, but those that call nothing and need no
//!   memory of the stack, which leave x29, x30 and sp as they are.
//! - The address of a symbol the module does not define is read from the
//!   global offset table: the symbol may be in another image (libSystem).
//! - `sys` operations call libSystem, and the program starts at `main` (see
//!   [`ryvex_codegen::darwin`]).
//! - The unwinding tables are those of Mach-O ([`ryvex_codegen::macho_unwind`]):
//!   an entry of compact unwinding information per function: `FRAMELESS`
//!   without a frame, otherwise its frame is one the `FRAME` mode describes: the registers it saves are right below
//!   the x29 and x30 of the frame, by pairs, in the order of the encoding
//!   ([`saved_registers`]).
//!
//! The address of a result returned in memory travels in x8, as the `sret`
//! flag of the IR says. Narrow integers are kept zero-extended in registers:
//! that is what the convention asks of the caller for unsigned types; a
//! front-end passes a signed `char` or `short` as a sign-extended `i32`.

use crate::inst::V0;
use crate::lower::Conv;
use crate::{A64, compile_function_unwind};
use ryvex_codegen::{Arch, Backend, Error, Object, Os, Result, ld64, macho};
use ryvex_ir::Module;
use std::collections::{HashMap, HashSet};

/// The functions with variable arguments that a module calls, with the
/// number of named parameters of each. The IR does not say which arguments
/// of a call are variable, and on Apple Silicon they are not passed as the
/// named ones: whoever knows the prototypes tells the backend here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Variadic {
    named: HashMap<String, usize>,
}

/// The functions with variable arguments of the C library and of POSIX that
/// libSystem has, with their number of named parameters.
const LIBC: &[(&str, usize)] = &[
    ("printf", 1),
    ("fprintf", 2),
    ("dprintf", 2),
    ("sprintf", 2),
    ("snprintf", 3),
    ("asprintf", 2),
    ("scanf", 1),
    ("fscanf", 2),
    ("sscanf", 2),
    ("wprintf", 1),
    ("fwprintf", 2),
    ("swprintf", 3),
    ("wscanf", 1),
    ("fwscanf", 2),
    ("swscanf", 2),
    // What the headers of macOS turn sprintf and snprintf into.
    ("__sprintf_chk", 4),
    ("__snprintf_chk", 5),
    ("syslog", 2),
    ("err", 2),
    ("errx", 2),
    ("warn", 1),
    ("warnx", 1),
    ("open", 2),
    ("openat", 3),
    ("fcntl", 2),
    ("ioctl", 2),
    ("execl", 2),
    ("execlp", 2),
    ("execle", 2),
    ("sem_open", 2),
    ("syscall", 1),
];

impl Variadic {
    /// No function with variable arguments.
    pub fn new() -> Variadic {
        Variadic::default()
    }

    /// Those of the C library.
    pub fn libc() -> Variadic {
        let mut v = Variadic::new();
        for &(name, named) in LIBC {
            v.add(name, named);
        }
        v
    }

    /// Declares that `name` takes variable arguments after `named`
    /// parameters (`int printf(const char *, ...)` has one).
    pub fn add(&mut self, name: &str, named: usize) -> &mut Variadic {
        self.named.insert(name.to_string(), named);
        self
    }

    /// The number of named parameters of a function with variable arguments.
    pub fn named(&self, name: &str) -> Option<usize> {
        self.named.get(name).copied()
    }

    /// The table in bytes, in the order of the names: what the keys of the
    /// code kept between builds include ([`ryvex_codegen::reuse`]).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut all: Vec<(&String, &usize)> = self.named.iter().collect();
        all.sort();
        let mut w = ryvex_ir::binary::Writer::new();
        w.uint(all.len() as u64);
        for (name, named) in all {
            w.str(name);
            w.uint(*named as u64);
        }
        w.bytes
    }
}

/// The pairs of registers a compact encoding of the `FRAME` mode saves, in
/// its order: x19 and x20 right below x29, then x21 and x22... x27 and x28,
/// then d8 and d9... d14 and d15.
const PAIRS: [(u8, u8); 9] = [
    (19, 20),
    (21, 22),
    (23, 24),
    (25, 26),
    (27, 28),
    (V0 + 8, V0 + 9),
    (V0 + 10, V0 + 11),
    (V0 + 12, V0 + 13),
    (V0 + 14, V0 + 15),
];

/// The registers a function saves, given those it writes of the ones its
/// caller keeps, from the lowest address up: by whole pairs, as a compact
/// encoding describes them, the first of the first pair at the top (right
/// below x29). A register written makes its partner saved too: it costs
/// the room of one register, and what is saved and read back unchanged.
pub fn saved_registers(written: &[u8]) -> Vec<u8> {
    let mut down = vec![];
    for (first, second) in PAIRS {
        if written.contains(&first) || written.contains(&second) {
            down.extend([first, second]);
        }
    }
    down.reverse();
    down
}

/// Compiles a module for macOS. `variadic` names the functions with variable
/// arguments it calls; those the module defines itself are called as the IR
/// declares them.
pub fn compile(module: &Module, variadic: &Variadic) -> Result<Object> {
    let lowered = ryvex_codegen::weak::addresses_in_memory(module);
    let module = ryvex_codegen::darwin::prepare(&lowered)?;
    let defined: HashSet<&str> = module.definitions().map(|(name, _)| name).collect();
    // The definitions the linker takes one of, whose address is read from
    // the global offset table: that of another image of the process may be
    // the one of the program.
    let shared = ryvex_codegen::weak::shared(&module);
    let conv = Conv::Darwin { defined: &|name| defined.contains(name), variadic: &|name| variadic.named(name) };
    // The code of each function is kept between builds, under a key that
    // includes the table of the functions with variable arguments.
    let reuse = ryvex_codegen::reuse::Reuse::with_context(&module, "aarch64-macos", variadic.to_bytes());
    let (functions, unwind): (Vec<_>, Vec<_>) = module
        .functions
        .iter()
        .map(|f| reuse.unwinding(f, || compile_function_unwind(f, conv, &|s| shared.contains(s))))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    let mut data = module.data.clone();
    data.extend(ryvex_codegen::macho_unwind::tables(Arch::Aarch64, &functions, &unwind)?);
    // The atomic operations it calls, whose registers are those of AAPCS64.
    let mut functions = functions;
    functions.extend(crate::helpers::atomics(&module));
    functions.extend(crate::helpers::tls_functions_of(&module, crate::helpers::tls_access_macos));
    Ok(Object::of(&module, Arch::Aarch64, Os::Macos, functions, data))
}

/// Compiles a module that defines `main` into an executable for macOS on
/// Apple Silicon: the object is written by RYVEX, and linked with libSystem
/// by `ld64.lld` (see [`ryvex_codegen::ld64`]).
pub fn compile_executable(module: &Module) -> Result<Vec<u8>> {
    if module.function("main").is_none() {
        return Err(Error("no main function".into()));
    }
    let obj = A64.compile_for(module, Os::Macos)?;
    ld64::link_executable(Arch::Aarch64, &[macho::write_object(&obj)?])
}
