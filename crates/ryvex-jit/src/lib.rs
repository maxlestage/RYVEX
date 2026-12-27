//! The RYVEX just-in-time compiler: a module of the IR becomes machine code
//! in executable memory of this process, and its functions are called
//! directly. x86-64 hosts, and AArch64 Linux (the backend of `ryvex-a64`).
//!
//! Code and data share one mapping, so that every relative address is within
//! reach of the instructions that write it (32 bits on x86-64, `adrp` and
//! `bl` on AArch64): code pages first (made read and execute once written,
//! and on AArch64 cleaned from the caches of data for the fetching of
//! instructions), data pages after (read and write). The mapping is released
//! when the [`Jit`] is dropped.
//!
//! Calls to functions outside the module are resolved by [`Jit::define`]
//! (an address of this process) or by the RYVEX runtime (memcpy, memset...).
//!
//! [`HotJit`] runs a module whose functions can be replaced while it runs:
//! hot reload (see [`hot`]).

pub mod hot;
mod isa;

pub use hot::{HotBuilder, HotJit, ReloadOptions, Report};
use isa::{FAR_STUB, Isa};
use ryvex_codegen::{CodeReloc, elf};
use ryvex_ir::Module;
use std::collections::HashMap;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 2;
const MAP_ANONYMOUS: i32 = 0x20;
const PAGE: usize = 4096;

/// Refuses a function aligned beyond a page: the memory asked of the system
/// starts at any page.
fn check_align(f: &ryvex_codegen::CompiledFunction) -> Result<(), Error> {
    if f.align as usize > PAGE {
        return Err(Error(format!("@{}: an alignment of {} bytes is above that of a page", f.name, f.align)));
    }
    Ok(())
}

/// A module compiled into the memory of this process.
pub struct Jit {
    base: *mut u8,
    len: usize,
    symbols: HashMap<String, usize>,
}

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<ryvex_codegen::Error> for Error {
    fn from(e: ryvex_codegen::Error) -> Error {
        Error(e.0)
    }
}

/// Builds a [`Jit`]: symbols of the process the module may call, then the module.
#[derive(Default)]
pub struct JitBuilder {
    externals: HashMap<String, usize>,
}

impl JitBuilder {
    pub fn new() -> JitBuilder {
        JitBuilder::default()
    }

    /// Lets the module call `name`, a function of this process at `address`.
    pub fn define(mut self, name: &str, address: usize) -> JitBuilder {
        self.externals.insert(name.to_string(), address);
        self
    }

    pub fn compile(self, module: &Module) -> Result<Jit, Error> {
        let isa = Isa::host().ok_or_else(|| Error("the JIT runs on x86-64 hosts and on AArch64 Linux".into()))?;
        let mut module = module.clone();
        ryvex_codegen::runtime::link_into(&mut module)?;
        ryvex_ir::verify::module(&module).map_err(|e| Error(e.message))?;
        let module = ryvex_codegen::weak::alone(&module, &|name| self.externals.contains_key(name));
        let mut obj = isa.compile(&module)?;
        obj.no_ifuncs("the JIT")?;
        // No unwinder knows the code: its unwinding tables are not mapped.
        obj.data.retain(|d| !ryvex_codegen::unwind::is_table(d));
        // External functions are reached through 16-byte stubs in the code
        // that jump to their 8-byte address, written in the stub, so that
        // every call stays within reach of its target.
        let mut stubs: Vec<String> = vec![];
        for f in &obj.functions {
            for r in &f.relocs {
                if !module.defines(&r.symbol) && !stubs.contains(&r.symbol) {
                    if !self.externals.contains_key(&r.symbol) {
                        return Err(Error(format!("undefined symbol: {}", r.symbol)));
                    }
                    stubs.push(r.symbol.clone());
                }
            }
        }
        for d in &obj.data {
            for r in &d.relocs {
                if !module.defines(&r.symbol) && !self.externals.contains_key(&r.symbol) {
                    return Err(Error(format!("undefined symbol: {}", r.symbol)));
                }
            }
        }
        // Layout.
        let mut code_len = 0usize;
        let mut func_at = vec![];
        for f in &obj.functions {
            check_align(f)?;
            code_len = code_len.next_multiple_of(f.align.max(1) as usize);
            func_at.push(code_len);
            code_len += f.code.len();
        }
        let stub_at = code_len.next_multiple_of(16);
        code_len = stub_at + FAR_STUB * stubs.len();
        let data_start = code_len.next_multiple_of(PAGE);
        let mut data_len = 0usize;
        let mut data_at = vec![];
        for d in &obj.data {
            data_len = data_len.next_multiple_of(d.align.max(1) as usize);
            data_at.push(data_start + data_len);
            // The mapping is zeros, and its pages are not there until used.
            data_len += d.size() as usize;
        }
        let len = (data_start + data_len.max(1)).next_multiple_of(PAGE);
        // SAFETY: an anonymous private mapping, owned by the Jit and released in Drop.
        let base =
            unsafe { mmap(std::ptr::null_mut(), len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        if base.is_null() || base as isize == -1 {
            return Err(Error("cannot map memory for the code".into()));
        }
        let mut jit = Jit { base, len, symbols: HashMap::new() };
        let addr = |off: usize| base as usize + off;
        for (f, &at) in obj.functions.iter().zip(&func_at) {
            jit.symbols.insert(f.name.clone(), addr(at));
        }
        for (d, &at) in obj.data.iter().zip(&data_at) {
            jit.symbols.insert(d.name.clone(), addr(at));
        }
        for a in &module.aliases {
            if let Some(&at) = jit.symbols.get(&a.target) {
                jit.symbols.insert(a.name.clone(), at + a.offset as usize);
            }
        }
        for (i, name) in stubs.iter().enumerate() {
            jit.symbols.insert(name.clone(), addr(stub_at + FAR_STUB * i));
        }
        // SAFETY: `len` bytes from `base` are mapped and writable until mprotect.
        let mem = unsafe { std::slice::from_raw_parts_mut(base, len) };
        for (i, name) in stubs.iter().enumerate() {
            let at = stub_at + FAR_STUB * i;
            mem[at..at + FAR_STUB].copy_from_slice(&isa.far_stub(self.externals[name] as u64));
        }
        let resolve = |name: &str| -> Result<u64, Error> {
            jit.symbols
                .get(name)
                .or_else(|| self.externals.get(name))
                .map(|&a| a as u64)
                .ok_or_else(|| Error(format!("undefined symbol: {name}")))
        };
        for (f, &at) in obj.functions.iter().zip(&func_at) {
            mem[at..at + f.code.len()].copy_from_slice(&f.code);
            for CodeReloc { offset, kind, symbol, addend } in &f.relocs {
                let place = at + *offset as usize;
                let target = resolve(symbol)?.wrapping_add(*addend as u64);
                elf::apply(*kind, mem, place, addr(place) as u64, target)?;
            }
        }
        for (d, &at) in obj.data.iter().zip(&data_at) {
            mem[at..at + d.bytes.len()].copy_from_slice(&d.bytes);
            for r in &d.relocs {
                let target = resolve(&r.symbol)?.wrapping_add(r.addend as u64);
                let place = at + r.offset as usize;
                elf::apply(elf::data_reloc_kind(r.form), mem, place, addr(place) as u64, target)?;
            }
        }
        // SAFETY: the code pages are within the mapping.
        if unsafe { mprotect(base, data_start, PROT_READ | PROT_EXEC) } != 0 {
            return Err(Error("cannot make the code executable".into()));
        }
        isa.flush(base as usize, code_len);
        Ok(jit)
    }
}

/// Whether the JIT runs on this machine: x86-64, and AArch64 Linux.
pub fn host_supported() -> bool {
    Isa::host().is_some()
}

impl Jit {
    /// Compiles a module that calls nothing outside itself and the runtime.
    pub fn new(module: &Module) -> Result<Jit, Error> {
        JitBuilder::new().compile(module)
    }

    /// The address of a function or a data object of the module.
    pub fn address(&self, name: &str) -> Option<usize> {
        self.symbols.get(name).copied()
    }

    /// A function of the module as a Rust function pointer.
    ///
    /// # Safety
    /// `F` must be an `extern "C" fn` type matching the function's signature in
    /// the IR (`i64` for i64, `*const u8` for ptr...), and the function pointer
    /// must not be used after the `Jit` is dropped.
    pub unsafe fn get<F: Copy>(&self, name: &str) -> Option<F> {
        assert_eq!(size_of::<F>(), size_of::<usize>(), "F must be a function pointer");
        let a = self.address(name)?;
        // SAFETY: the caller promises F is a function pointer type for this code.
        Some(unsafe { std::mem::transmute_copy::<usize, F>(&a) })
    }

    /// Bytes of machine code and data mapped.
    pub fn mapped_size(&self) -> usize {
        self.len
    }
}

impl Drop for Jit {
    fn drop(&mut self) {
        // SAFETY: the mapping was made by `compile` with this length.
        unsafe {
            munmap(self.base, self.len);
        }
    }
}
