//! The library, modules, data objects and functions.

use crate::convert::{LEVELS, LINKAGES, arch_code, pick, type_code, value_type};
use crate::status::*;
use ryvex_sdk::codegen::Arch;
use ryvex_sdk::ir::{Alias, Block, Builder, Data, Function, Inst, Module, Reloc, Type, Value};
use std::ffi::{CStr, CString, c_char, c_int};

/// `ryvex_module_t`: a module of the IR.
pub struct ModuleHandle {
    pub(crate) module: Module,
}

/// `ryvex_buffer_t`: bytes owned by the caller.
#[repr(C)]
#[derive(Debug)]
pub struct Buffer {
    pub data: *mut u8,
    pub len: usize,
}

impl Buffer {
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Buffer {
        let boxed = bytes.into_boxed_slice();
        let len = boxed.len();
        Buffer { data: Box::into_raw(boxed).cast::<u8>(), len }
    }

    /// The bytes, as a slice (for Rust callers and tests).
    ///
    /// # Safety
    /// The buffer was filled by the library and not freed since.
    pub unsafe fn as_slice(&self) -> &[u8] {
        if self.data.is_null() {
            return &[];
        }
        // SAFETY: a buffer of the library holds `len` bytes at `data`.
        unsafe { std::slice::from_raw_parts(self.data, self.len) }
    }
}

const VERSION: &CStr = match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
    Ok(v) => v,
    Err(_) => panic!("the version holds a NUL"),
};

pub(crate) fn new_string(s: String) -> Res<*mut c_char> {
    match CString::new(s) {
        Ok(c) => Ok(c.into_raw()),
        Err(_) => invalid("the text holds a NUL byte"),
    }
}

/// The function `f` of a module.
pub(crate) fn function(m: &Module, f: u32) -> Res<&Function> {
    match m.functions.get(f as usize) {
        Some(func) => Ok(func),
        None => invalid(format!("the module has no function {f} (it has {})", m.functions.len())),
    }
}

pub(crate) fn function_mut(m: &mut Module, f: u32) -> Res<&mut Function> {
    let n = m.functions.len();
    match m.functions.get_mut(f as usize) {
        Some(func) => Ok(func),
        None => invalid(format!("the module has no function {f} (it has {n})")),
    }
}

/// A value of a function.
pub(crate) fn value(f: &Function, v: u32) -> Res<Value> {
    if (v as usize) < f.insts.len() { Ok(Value(v)) } else { invalid(format!("@{} has no value v{v}", f.name)) }
}

/// A value of a function that has a type (not a store, not a call of nothing).
pub(crate) fn typed(f: &Function, v: u32) -> Res<Value> {
    let x = value(f, v)?;
    if f.ty(x).is_none() {
        return invalid(format!("v{v} of @{} has no value", f.name));
    }
    Ok(x)
}

/// A block of a function.
pub(crate) fn block(f: &Function, b: u32) -> Res<Block> {
    if (b as usize) < f.blocks.len() { Ok(Block(b)) } else { invalid(format!("@{} has no block b{b}", f.name)) }
}

fn check_new_name(m: &Module, name: &str) -> Res {
    if name.is_empty() {
        return invalid("a symbol name is empty");
    }
    if m.defines(name) {
        return invalid(format!("@{name} is already defined in the module"));
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn ryvex_version() -> *const c_char {
    VERSION.as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn ryvex_last_error() -> *const c_char {
    last_error()
}

#[unsafe(no_mangle)]
pub extern "C" fn ryvex_status_name(status: Status) -> *const c_char {
    STATUS_NAMES.get(status as usize).copied().unwrap_or(c"RYVEX_ERR_UNKNOWN").as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_string_free(s: *mut c_char) {
    guard_void(|| {
        if !s.is_null() {
            // SAFETY: a string of the library comes from CString::into_raw and is freed once.
            drop(unsafe { CString::from_raw(s) });
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_buffer_free(buf: *mut Buffer) {
    guard_void(|| {
        // SAFETY: the caller gives null or a valid buffer.
        let Ok(buf) = (unsafe { object_mut(buf, "buf") }) else { return };
        if !buf.data.is_null() {
            let slice = std::ptr::slice_from_raw_parts_mut(buf.data, buf.len);
            // SAFETY: the bytes come from Buffer::from_vec (a boxed slice of `len` bytes), freed once.
            drop(unsafe { Box::from_raw(slice) });
        }
        buf.data = std::ptr::null_mut();
        buf.len = 0;
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_host_arch(out: *mut u32) -> Status {
    guard(|| match Arch::host() {
        // SAFETY: the caller gives null or a writable output.
        Some(a) => unsafe { put(out, arch_code(a), "out") },
        None => fail(RYVEX_ERR_UNSUPPORTED, format!("RYVEX does not generate code for {}", std::env::consts::ARCH)),
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_create(out: *mut *mut ModuleHandle) -> Status {
    guard(|| {
        let handle = Box::new(ModuleHandle { module: Module::default() });
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, Box::into_raw(handle), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_free(m: *mut ModuleHandle) {
    guard_void(|| {
        if !m.is_null() {
            // SAFETY: a module comes from Box::into_raw and is freed once.
            drop(unsafe { Box::from_raw(m) });
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_clone(m: *const ModuleHandle, out: *mut *mut ModuleHandle) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        required(out, "out")?;
        let copy = Box::new(ModuleHandle { module: m.module.clone() });
        // SAFETY: as above, for the output.
        unsafe { put(out, Box::into_raw(copy), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_parse(text: *const c_char, out: *mut *mut ModuleHandle) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a NUL-terminated string.
        let text = unsafe { crate::status::text(text, "text") }?;
        required(out, "out")?;
        let module = ryvex_sdk::ir::parse::module(text).map_err(with(RYVEX_ERR_PARSE))?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, Box::into_raw(Box::new(ModuleHandle { module })), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_print(m: *const ModuleHandle, out: *mut *mut c_char) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        required(out, "out")?;
        let s = new_string(m.module.to_string())?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, s, "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_verify(m: *const ModuleHandle) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        ryvex_sdk::verify(&m.module).map_err(with(RYVEX_ERR_VERIFY))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_optimize(m: *mut ModuleHandle, level: u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object_mut(m, "m") }?;
        let level = pick(&LEVELS, level, "ryvex_opt_level_t")?;
        ryvex_sdk::verify(&m.module).map_err(with(RYVEX_ERR_VERIFY))?;
        // On a copy: the module stays whole if the optimizer fails.
        let mut copy = m.module.clone();
        ryvex_sdk::opt::optimize(&mut copy, level);
        m.module = copy;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_function_count(m: *const ModuleHandle, out: *mut usize) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and output.
        let m = unsafe { object(m, "m") }?;
        // SAFETY: as above.
        unsafe { put(out, m.module.functions.len(), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_get_function(
    m: *const ModuleHandle,
    name: *const c_char,
    out: *mut u32,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and string.
        let (m, name) = unsafe { (object(m, "m")?, text(name, "name")?) };
        match m.module.functions.iter().position(|f| f.name == name) {
            // SAFETY: the caller gives null or a writable output.
            Some(i) => unsafe { put(out, i as u32, "out") },
            None => fail(RYVEX_ERR_NOT_FOUND, format!("the module has no function @{name}")),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_add_data(
    m: *mut ModuleHandle,
    name: *const c_char,
    linkage: u32,
    writable: c_int,
    align: u32,
    bytes: *const u8,
    len: usize,
    out: *mut u32,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module, string and array of `len` bytes.
        let (m, name, bytes) = unsafe { (object_mut(m, "m")?, text(name, "name")?, array(bytes, len, "bytes")?) };
        let linkage = pick(&LINKAGES, linkage, "ryvex_linkage_t")?;
        check_new_name(&m.module, name)?;
        if !align.is_power_of_two() {
            return invalid(format!("the alignment {align} is not a power of two"));
        }
        let index = m.module.data.len() as u32;
        m.module.data.push(Data {
            name: name.to_string(),
            linkage,
            writable: writable != 0,
            align,
            bytes: bytes.to_vec(),
            zeros: 0,
            section: None,
            relocs: vec![],
        });
        // SAFETY: the caller gives null or a writable output.
        unsafe { put_opt(out, index) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_data_add_reloc(
    m: *mut ModuleHandle,
    data: u32,
    offset: u32,
    symbol: *const c_char,
    addend: i64,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and string.
        let (m, symbol) = unsafe { (object_mut(m, "m")?, text(symbol, "symbol")?) };
        let n = m.module.data.len();
        let Some(d) = m.module.data.get_mut(data as usize) else {
            return invalid(format!("the module has no data object {data} (it has {n})"));
        };
        if offset as usize + 8 > d.bytes.len() {
            return invalid(format!("@{}: an address at {offset} runs past its {} bytes", d.name, d.bytes.len()));
        }
        d.relocs.push(Reloc { offset, symbol: symbol.to_string(), addend, form: ryvex_sdk::ir::RelocForm::Abs64 });
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_data_set_section(m: *mut ModuleHandle, data: u32, section: *const c_char) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and string.
        let (m, section) = unsafe { (object_mut(m, "m")?, maybe_section(section)?) };
        let n = m.module.data.len();
        let Some(d) = m.module.data.get_mut(data as usize) else {
            return invalid(format!("the module has no data object {data} (it has {n})"));
        };
        d.section = section;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_set_section(m: *mut ModuleHandle, f: u32, section: *const c_char) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and string.
        let (m, section) = unsafe { (object_mut(m, "m")?, maybe_section(section)?) };
        let n = m.module.functions.len();
        let Some(f) = m.module.functions.get_mut(f as usize) else {
            return invalid(format!("the module has no function {f} (it has {n})"));
        };
        f.section = section;
        Ok(())
    })
}

/// The name of a section, `None` for null.
///
/// # Safety
/// `section` is null or a valid string.
unsafe fn maybe_section(section: *const c_char) -> Res<Option<String>> {
    if section.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller promises a valid string.
    match unsafe { text(section, "section") }? {
        "" => invalid("the name of a section is empty"),
        s => Ok(Some(s.to_string())),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_add_weak_ref(m: *mut ModuleHandle, symbol: *const c_char) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and string.
        let (m, symbol) = unsafe { (object_mut(m, "m")?, text(symbol, "symbol")?) };
        if !m.module.weak_refs.iter().any(|w| w == symbol) {
            m.module.weak_refs.push(symbol.to_string());
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_add_alias(
    m: *mut ModuleHandle,
    name: *const c_char,
    linkage: u32,
    target: *const c_char,
    offset: u64,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module and strings.
        let (m, name, target) = unsafe { (object_mut(m, "m")?, text(name, "name")?, text(target, "target")?) };
        let linkage = pick(&LINKAGES, linkage, "ryvex_linkage_t")?;
        check_new_name(&m.module, name)?;
        let size = match (m.module.function(target), m.module.data_object(target)) {
            (Some(_), _) => 0,
            (_, Some(d)) => d.size(),
            _ => return fail(RYVEX_ERR_NOT_FOUND, format!("the module has no function or data @{target}")),
        };
        if offset > size {
            return invalid(format!("@{name}: {offset} bytes into @{target}, which has {size}"));
        }
        m.module.aliases.push(Alias { name: name.to_string(), linkage, target: target.to_string(), offset });
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_module_add_function(
    m: *mut ModuleHandle,
    name: *const c_char,
    linkage: u32,
    params: *const u32,
    nparams: usize,
    results: *const u32,
    nresults: usize,
    out: *mut u32,
) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module, string and arrays of the counts given.
        let (m, name, params, results) = unsafe {
            (
                object_mut(m, "m")?,
                text(name, "name")?,
                array(params, nparams, "params")?,
                array(results, nresults, "results")?,
            )
        };
        let linkage = pick(&LINKAGES, linkage, "ryvex_linkage_t")?;
        check_new_name(&m.module, name)?;
        let params: Vec<Type> = params.iter().map(|&t| value_type(t)).collect::<Res<_>>()?;
        let results: Vec<Type> = results.iter().map(|&t| value_type(t)).collect::<Res<_>>()?;
        let mut f = Function::new(name, params, results.first().copied());
        f.linkage = linkage;
        f.extra_rets = results.get(1..).unwrap_or(&[]).to_vec();
        Builder::new(&mut f);
        let index = m.module.functions.len() as u32;
        m.module.functions.push(f);
        // SAFETY: the caller gives null or a writable output.
        unsafe { put_opt(out, index) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_name(m: *const ModuleHandle, f: u32, out: *mut *mut c_char) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let func = function(&m.module, f)?;
        required(out, "out")?;
        let s = new_string(func.name.clone())?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, s, "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_param_count(m: *const ModuleHandle, f: u32, out: *mut usize) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let n = function(&m.module, f)?.params.len();
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, n, "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_param(m: *const ModuleHandle, f: u32, index: u32, out: *mut u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let func = function(&m.module, f)?;
        if index as usize >= func.params.len() {
            return invalid(format!("@{} has {} parameters, not {}", func.name, func.params.len(), index + 1));
        }
        let found = func.blocks.first().and_then(|entry| {
            entry.insts.iter().copied().find(|&v| matches!(func.inst(v), Inst::Param(i) if *i == index))
        });
        match found {
            // SAFETY: the caller gives null or a writable output.
            Some(v) => unsafe { put(out, v.0, "out") },
            None => fail(
                RYVEX_ERR_NOT_FOUND,
                format!(
                    "the parameter {index} of @{} is not read in its entry block (removed by the optimizer?)",
                    func.name
                ),
            ),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_entry_block(m: *const ModuleHandle, f: u32, out: *mut u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let func = function(&m.module, f)?;
        block(func, 0)?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, 0, "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_append_block(m: *mut ModuleHandle, f: u32, out: *mut u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object_mut(m, "m") }?;
        let b = function_mut(&mut m.module, f)?.add_block();
        // SAFETY: the caller gives null or a writable output.
        unsafe { put_opt(out, b.0) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_function_block_count(m: *const ModuleHandle, f: u32, out: *mut usize) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let n = function(&m.module, f)?.blocks.len();
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, n, "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_value_type(m: *const ModuleHandle, f: u32, v: u32, out: *mut u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object(m, "m") }?;
        let func = function(&m.module, f)?;
        let v = value(func, v)?;
        // SAFETY: the caller gives null or a writable output.
        unsafe { put(out, type_code(func.ty(v)), "out") }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ryvex_phi_add_incoming(m: *mut ModuleHandle, f: u32, phi: u32, from: u32, v: u32) -> Status {
    guard(|| {
        // SAFETY: the caller gives null or a valid module.
        let m = unsafe { object_mut(m, "m") }?;
        let func = function_mut(&mut m.module, f)?;
        let (phi, from, v) = (value(func, phi)?, block(func, from)?, typed(func, v)?);
        match func.inst_mut(phi) {
            Inst::Phi(incoming) => {
                incoming.push((from, v));
                Ok(())
            }
            _ => invalid(format!("{phi} is not a phi")),
        }
    })
}
