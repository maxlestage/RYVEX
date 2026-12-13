//! Compiling, interpreting, and the JIT.

use crate::convert::{ARCHS, LEVELS, pick};
use crate::module::{Buffer, ModuleHandle};
use crate::status::*;
use ryvex_sdk::backend::ppc64::Ppc64Elfv1;
use ryvex_sdk::codegen::{Abi, Backend, elf};
use ryvex_sdk::jit::{Jit, JitBuilder};
use ryvex_sdk::{Compiler, Output};
use std::ffi::{c_char, c_void};

/// Instructions the interpreter runs at most.
const FUEL: u64 = 1_000_000_000;

/// `ryvex_jit_t`: a module compiled into the memory of this process.
pub struct JitHandle {
    jit: Jit,
}

/// `ryvex_fn_t`.
pub type FnPtr = Option<unsafe extern "C" fn()>;

/// The status of an error of the SDK.
fn sdk_status(e: &ryvex_sdk::Error) -> Status {
    match e {
        ryvex_sdk::Error::Ir(_) => RYVEX_ERR_VERIFY,
        ryvex_sdk::Error::Jit(_) => RYVEX_ERR_JIT,
        _ => RYVEX_ERR_CODEGEN,
    }
}

fn sdk_fail(e: ryvex_sdk::Error) -> Fail {
    Fail { status: sdk_status(&e), message: e.to_string() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_compile(
    m: *const ModuleHandle,
    arch: u32,
    output: u32,
    level: u32,
    out: *mut Buffer,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let target = pick(&ARCHS, arch, "ryvex_arch_t")?;
        let output = pick(&[Output::Executable, Output::Object], output, "ryvex_output_t")?;
        let level = pick(&LEVELS, level, "ryvex_opt_level_t")?;
        required(out, "out")?;
        ryvex_sdk::verify(&m.module).map_err(with(RYVEX_ERR_VERIFY))?;
        let compiler = Compiler::new().opt(level).target(target.arch).output(output);
        let bytes = if target.abi == Abi::Elfv1 {
            if output == Output::Executable {
                return fail(
                    RYVEX_ERR_UNSUPPORTED,
                    "RYVEX writes objects of PowerPC64 ELFv1 (RYVEX_OUTPUT_OBJECT) and does not link them: link them \
                     with GNU ld (powerpc64-linux-gnu-ld, or the cc of a big-endian PowerPC64 glibc); the \
                     executables RYVEX links itself are ELFv2 (RYVEX_ARCH_PPC64)",
                );
            }
            let mut module = m.module.clone();
            compiler.optimize(&mut module).map_err(sdk_fail)?;
            let object = Ppc64Elfv1.compile(&module).map_err(with(RYVEX_ERR_CODEGEN))?;
            elf::write_object(&object).map_err(with(RYVEX_ERR_CODEGEN))?
        } else {
            compiler.compile(&m.module).map_err(sdk_fail)?
        };
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, Buffer::from_vec(bytes), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_interpret(
    m: *const ModuleHandle,
    entry: *const c_char,
    args: *const u64,
    nargs: usize,
    ret: *mut u64,
    output: *mut Buffer,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module, string and array of `nargs` integers.
        let (m, entry, args) = unsafe { (object(m, "m")?, text(entry, "entry")?, array(args, nargs, "args")?) };
        let Some(f) = m.module.function(entry) else {
            return fail(RYVEX_ERR_NOT_FOUND, format!("the module has no function @{entry}"));
        };
        if f.params.len() != args.len() {
            return invalid(format!("@{entry} takes {} arguments, given {}", f.params.len(), args.len()));
        }
        ryvex_sdk::verify(&m.module).map_err(with(RYVEX_ERR_VERIFY))?;
        let outcome = ryvex_sdk::ir::interp::run(&m.module, entry, args, FUEL).map_err(with(RYVEX_ERR_INTERP))?;
        // SAFETY: the caller gives null or writable outputs.
        unsafe {
            put_opt(ret, outcome.code as u64);
            put_opt(output, Buffer::from_vec(outcome.stdout));
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_jit_create(
    m: *const ModuleHandle,
    level: u32,
    names: *const *const c_char,
    addresses: *const *mut c_void,
    nsymbols: usize,
    out: *mut *mut JitHandle,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and arrays of `nsymbols` elements.
        let (m, names, addresses) =
            unsafe { (object(m, "m")?, array(names, nsymbols, "names")?, array(addresses, nsymbols, "addresses")?) };
        let level = pick(&LEVELS, level, "ryvex_opt_level_t")?;
        required(out, "out")?;
        if !ryvex_sdk::jit::host_supported() {
            return fail(
                RYVEX_ERR_UNSUPPORTED,
                format!(
                    "the JIT runs on x86-64 hosts and on AArch64 Linux, not on {} {}",
                    std::env::consts::ARCH,
                    std::env::consts::OS
                ),
            );
        }
        let mut builder = JitBuilder::new();
        for (i, (&name, &address)) in names.iter().zip(addresses).enumerate() {
            // SAFETY: each name is null or a NUL-terminated string.
            let name = unsafe { text(name, &format!("names[{i}]")) }?;
            if address.is_null() {
                return fail(RYVEX_ERR_NULL, format!("addresses[{i}] ({name}) is NULL"));
            }
            builder = builder.define(name, address as usize);
        }
        ryvex_sdk::verify(&m.module).map_err(with(RYVEX_ERR_VERIFY))?;
        let mut module = m.module.clone();
        Compiler::new().opt(level).optimize(&mut module).map_err(sdk_fail)?;
        let jit = builder.compile(&module).map_err(with(RYVEX_ERR_JIT))?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, Box::into_raw(Box::new(JitHandle { jit })), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_jit_free(jit: *mut JitHandle) {
    guard_void(|| {
        if !jit.is_null() {
            // SAFETY: a JIT comes from Box::into_raw and is freed once.
            drop(unsafe { Box::from_raw(jit) });
        }
    })
}

/// The address of a symbol of a JIT.
///
/// # Safety
/// `jit` is null or a live JIT; `name` is null or a NUL-terminated string.
unsafe fn address(jit: *const JitHandle, name: *const c_char) -> Res<usize> {
    // SAFETY: the caller's guarantees.
    let (jit, name) = unsafe { (object(jit, "jit")?, text(name, "name")?) };
    match jit.jit.address(name) {
        Some(a) => Ok(a),
        None => fail(RYVEX_ERR_NOT_FOUND, format!("the JIT has no symbol @{name}")),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_jit_function(jit: *const JitHandle, name: *const c_char, out: *mut FnPtr) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid JIT and string.
        let a = unsafe { address(jit, name) }?;
        // SAFETY: `a` is the address of code mapped by the JIT, not null; calling it is the caller's business.
        let f = unsafe { std::mem::transmute::<usize, unsafe extern "C" fn()>(a) };
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, Some(f), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_jit_address(
    jit: *const JitHandle,
    name: *const c_char,
    out: *mut *mut c_void,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid JIT and string.
        let a = unsafe { address(jit, name) }?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, std::ptr::with_exposed_provenance_mut::<c_void>(a), "out") }
    })
}
