//! Helpers of the tests: checked calls, and a builder over the C functions.

#![allow(dead_code)]

use ryvex_capi::consts::*;
use ryvex_capi::*;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};

/// The last error of this thread, or "".
pub fn last_error() -> String {
    let p = ryvex_last_error();
    if p.is_null() {
        return String::new();
    }
    // SAFETY: the last error is a NUL-terminated string kept by the library.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Asserts that a call succeeded.
#[macro_export]
macro_rules! ok {
    ($call:expr) => {{
        let status = $call;
        assert_eq!(status, ryvex_capi::RYVEX_OK, "{} failed: {}", stringify!($call), $crate::common::last_error());
    }};
}

pub fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// A module, freed when dropped.
pub struct Module(pub *mut ModuleHandle);

impl Module {
    pub fn new() -> Module {
        let mut m = null_mut();
        // SAFETY: `m` is a valid output.
        ok!(unsafe { ryvex_module_create(&mut m) });
        Module(m)
    }

    pub fn parse(text: &str) -> Module {
        let mut m = null_mut();
        // SAFETY: a NUL-terminated string and a valid output.
        ok!(unsafe { ryvex_module_parse(c(text).as_ptr(), &mut m) });
        Module(m)
    }

    pub fn function(&self, name: &str, params: &[u32], results: &[u32]) -> u32 {
        let mut f = u32::MAX;
        // SAFETY: a live module, a string, arrays of the lengths given, a valid output.
        ok!(unsafe {
            ryvex_module_add_function(
                self.0,
                c(name).as_ptr(),
                RYVEX_LINKAGE_EXPORT,
                params.as_ptr(),
                params.len(),
                results.as_ptr(),
                results.len(),
                &mut f,
            )
        });
        f
    }

    pub fn find(&self, name: &str) -> u32 {
        let mut f = u32::MAX;
        // SAFETY: a live module, a string, a valid output.
        ok!(unsafe { ryvex_module_get_function(self.0, c(name).as_ptr(), &mut f) });
        f
    }

    pub fn param(&self, f: u32, i: u32) -> u32 {
        let mut v = u32::MAX;
        // SAFETY: a live module and a valid output.
        ok!(unsafe { ryvex_function_param(self.0, f, i, &mut v) });
        v
    }

    pub fn block(&self, f: u32) -> u32 {
        let mut b = u32::MAX;
        // SAFETY: a live module and a valid output.
        ok!(unsafe { ryvex_function_append_block(self.0, f, &mut b) });
        b
    }

    pub fn incoming(&self, f: u32, phi: u32, from: u32, v: u32) {
        // SAFETY: a live module.
        ok!(unsafe { ryvex_phi_add_incoming(self.0, f, phi, from, v) });
    }

    pub fn data(&self, name: &str, writable: bool, bytes: &[u8]) -> u32 {
        let mut d = u32::MAX;
        // SAFETY: a live module, a string, `bytes.len()` bytes, a valid output.
        ok!(unsafe {
            ryvex_module_add_data(
                self.0,
                c(name).as_ptr(),
                RYVEX_LINKAGE_LOCAL,
                writable as i32,
                8,
                bytes.as_ptr(),
                bytes.len(),
                &mut d,
            )
        });
        d
    }

    pub fn verify(&self) {
        // SAFETY: a live module.
        ok!(unsafe { ryvex_module_verify(self.0) });
    }

    pub fn text(&self) -> String {
        let mut s = null_mut();
        // SAFETY: a live module and a valid output; the string is freed once.
        unsafe {
            ok!(ryvex_module_print(self.0, &mut s));
            let text = CStr::from_ptr(s).to_str().unwrap().to_string();
            ryvex_string_free(s);
            text
        }
    }

    pub fn clone_module(&self) -> Module {
        let mut m = null_mut();
        // SAFETY: a live module and a valid output.
        ok!(unsafe { ryvex_module_clone(self.0, &mut m) });
        Module(m)
    }

    pub fn optimize(&self, level: u32) {
        // SAFETY: a live module.
        ok!(unsafe { ryvex_module_optimize(self.0, level) });
    }

    /// Runs a function in the interpreter: its result and what it wrote.
    pub fn run(&self, entry: &str, args: &[u64]) -> (u64, Vec<u8>) {
        let mut ret = 0;
        let mut out = Buffer { data: null_mut(), len: 0 };
        // SAFETY: a live module, a string, `args.len()` integers, valid outputs; the buffer is freed once.
        unsafe {
            ok!(ryvex_interpret(self.0, c(entry).as_ptr(), args.as_ptr(), args.len(), &mut ret, &mut out));
            let bytes = out.as_slice().to_vec();
            ryvex_buffer_free(&mut out);
            (ret, bytes)
        }
    }

    pub fn compile(&self, arch: u32, output: u32, level: u32) -> Vec<u8> {
        let mut out = Buffer { data: null_mut(), len: 0 };
        // SAFETY: a live module and a valid output; the buffer is freed once.
        unsafe {
            ok!(ryvex_compile(self.0, arch, output, level, &mut out));
            let bytes = out.as_slice().to_vec();
            ryvex_buffer_free(&mut out);
            assert!(out.data.is_null() && out.len == 0);
            bytes
        }
    }

    pub fn builder(&self) -> Builder {
        let mut b = null_mut();
        // SAFETY: a live module and a valid output.
        ok!(unsafe { ryvex_builder_create(self.0, &mut b) });
        Builder(b)
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: the module is freed once.
        unsafe { ryvex_module_free(self.0) }
    }
}

/// A builder, freed when dropped (before its module, as declared last).
pub struct Builder(pub *mut BuilderHandle);

impl Drop for Builder {
    fn drop(&mut self) {
        // SAFETY: the builder is freed once.
        unsafe { ryvex_builder_free(self.0) }
    }
}

/// The value written by a `ryvex_build_*` call.
macro_rules! value {
    ($call:ident($($arg:expr),*)) => {{
        let mut v = u32::MAX;
        // SAFETY: a live builder (its module live too), valid arguments and output.
        ok!(unsafe { $call($($arg,)* &mut v) });
        v
    }};
}

impl Builder {
    pub fn at(&self, f: u32, block: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_builder_position(self.0, f, block) });
    }
    pub fn iconst(&self, ty: u32, x: i64) -> u32 {
        value!(ryvex_build_iconst(self.0, ty, x))
    }
    pub fn fconst(&self, ty: u32, x: f64) -> u32 {
        value!(ryvex_build_fconst(self.0, ty, x))
    }
    pub fn bin(&self, op: u32, a: u32, b: u32) -> u32 {
        value!(ryvex_build_bin(self.0, op, a, b))
    }
    pub fn bin_wrap(&self, op: u32, a: u32, b: u32, flags: u32) -> u32 {
        value!(ryvex_build_bin_wrap(self.0, op, a, b, flags))
    }
    pub fn unary(&self, op: u32, a: u32) -> u32 {
        value!(ryvex_build_unary(self.0, op, a))
    }
    pub fn icmp(&self, cond: u32, a: u32, b: u32) -> u32 {
        value!(ryvex_build_icmp(self.0, cond, a, b))
    }
    pub fn fcmp(&self, cond: u32, a: u32, b: u32) -> u32 {
        value!(ryvex_build_fcmp(self.0, cond, a, b))
    }
    pub fn cast(&self, op: u32, a: u32, ty: u32) -> u32 {
        value!(ryvex_build_cast(self.0, op, a, ty))
    }
    pub fn fma(&self, op: u32, a: u32, b: u32, c: u32) -> u32 {
        value!(ryvex_build_fma(self.0, op, a, b, c))
    }
    pub fn select(&self, cond: u32, a: u32, b: u32) -> u32 {
        value!(ryvex_build_select(self.0, cond, a, b))
    }
    pub fn load(&self, ty: u32, addr: u32, offset: i32) -> u32 {
        value!(ryvex_build_load(self.0, ty, addr, offset))
    }
    pub fn store(&self, x: u32, addr: u32, offset: i32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_store(self.0, x, addr, offset) });
    }
    pub fn load_aligned(&self, ty: u32, addr: u32, offset: i32, align: u32) -> u32 {
        value!(ryvex_build_load_aligned(self.0, ty, addr, offset, align))
    }
    pub fn store_aligned(&self, x: u32, addr: u32, offset: i32, align: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_store_aligned(self.0, x, addr, offset, align) });
    }
    pub fn load_hinted(&self, ty: u32, addr: u32, offset: i32, hint: u32) -> u32 {
        value!(ryvex_build_load_hinted(self.0, ty, addr, offset, hint))
    }
    pub fn store_hinted(&self, x: u32, addr: u32, offset: i32, hint: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_store_hinted(self.0, x, addr, offset, hint) });
    }
    pub fn slot(&self, size: u32, align: u32) -> u32 {
        value!(ryvex_build_slot(self.0, size, align))
    }
    pub fn addr(&self, symbol: &str) -> u32 {
        let s = c(symbol);
        value!(ryvex_build_addr(self.0, s.as_ptr()))
    }
    pub fn call(&self, callee: &str, args: &[u32], ret: u32) -> u32 {
        let s = c(callee);
        value!(ryvex_build_call(self.0, s.as_ptr(), args.as_ptr(), args.len(), ret))
    }
    pub fn call_ind(&self, callee: u32, args: &[u32], ret: u32) -> u32 {
        value!(ryvex_build_call_ind(self.0, callee, args.as_ptr(), args.len(), ret))
    }
    pub fn result(&self, call: u32, n: u32, ty: u32) -> u32 {
        value!(ryvex_build_result(self.0, call, n, ty))
    }
    pub fn phi(&self, ty: u32) -> u32 {
        value!(ryvex_build_phi(self.0, ty))
    }
    pub fn sys(&self, op: u32, args: &[u32]) -> u32 {
        value!(ryvex_build_sys(self.0, op, args.as_ptr(), args.len()))
    }
    pub fn copy(&self, a: u32) -> u32 {
        value!(ryvex_build_copy(self.0, a))
    }
    pub fn retx(&self, n: u32, x: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_retx(self.0, n, x) });
    }
    pub fn ret(&self, x: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_ret(self.0, x) });
    }
    pub fn ret_void(&self) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_ret_void(self.0) });
    }
    pub fn jump(&self, to: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_jump(self.0, to) });
    }
    pub fn br(&self, cond: u32, then: u32, other: u32) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_br(self.0, cond, then, other) });
    }
    pub fn switch(&self, x: u32, cases: &[(u64, u32)], default: u32) {
        let (keys, targets): (Vec<u64>, Vec<u32>) = cases.iter().copied().unzip();
        // SAFETY: a live builder and arrays of `cases.len()` elements.
        ok!(unsafe { ryvex_build_switch(self.0, x, keys.as_ptr(), targets.as_ptr(), cases.len(), default) });
    }
    pub fn trap(&self) {
        // SAFETY: a live builder.
        ok!(unsafe { ryvex_build_trap(self.0) });
    }
}

/// `fn @fact(i64) -> i64`, a loop with two phis: the product of 1 to n.
pub fn factorial(m: &Module) -> u32 {
    let f = m.function("fact", &[RYVEX_TYPE_I64], &[RYVEX_TYPE_I64]);
    let n = m.param(f, 0);
    let (head, body, exit) = (m.block(f), m.block(f), m.block(f));
    let b = m.builder();
    b.at(f, 0);
    let one = b.iconst(RYVEX_TYPE_I64, 1);
    b.jump(head);
    b.at(f, head);
    let i = b.phi(RYVEX_TYPE_I64);
    let acc = b.phi(RYVEX_TYPE_I64);
    let more = b.icmp(RYVEX_ICMP_SLE, i, n);
    b.br(more, body, exit);
    b.at(f, body);
    let acc2 = b.bin(RYVEX_BINOP_MUL, acc, i);
    let i2 = b.bin(RYVEX_BINOP_ADD, i, one);
    b.jump(head);
    b.at(f, exit);
    b.ret(acc);
    m.incoming(f, i, 0, one);
    m.incoming(f, i, body, i2);
    m.incoming(f, acc, 0, one);
    m.incoming(f, acc, body, acc2);
    f
}

/// The `ryvex_arch_t` of this machine, None when RYVEX does not know it.
fn host_arch() -> Option<u32> {
    let mut arch = u32::MAX;
    // SAFETY: a valid output.
    (unsafe { ryvex_host_arch(&mut arch) } == RYVEX_OK).then_some(arch)
}

/// Whether this machine runs x86-64 code.
pub fn host_is_x86_64() -> bool {
    host_arch() == Some(RYVEX_ARCH_X86_64)
}

/// Whether the JIT runs on this machine: x86-64, and AArch64 Linux.
pub fn host_has_jit() -> bool {
    host_is_x86_64() || (host_arch() == Some(RYVEX_ARCH_AARCH64) && cfg!(target_os = "linux"))
}

pub const NO_ARGS: *const u32 = null();

/// Whether a tool runs here (`tool --version`).
pub fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// The directory that holds `libryvex_capi.a` and `libryvex_capi.so`, built from
/// the sources of this crate.
///
/// `$RYVEX_CAPI_LIB_DIR` when it is set. Otherwise Cargo has built the library
/// before the tests, next to them: in the directory of the test executable
/// (`target/debug/deps`), or in a sibling directory of it
/// (`target/debug/build/ryvex-capi/<hash>/out`); the newest copy found is
/// taken. If there is none (a layout of Cargo this does not know), the
/// library is built with `$CARGO` into a target directory of its own.
pub fn library_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("RYVEX_CAPI_LIB_DIR") {
        return dir.into();
    }
    let has_lib = |d: &PathBuf| d.join("libryvex_capi.a").is_file() && d.join("libryvex_capi.so").is_file();
    let modified = |d: &PathBuf| std::fs::metadata(d.join("libryvex_capi.a")).and_then(|m| m.modified()).ok();
    let exe = std::env::current_exe().unwrap();
    let mut candidates: Vec<PathBuf> = exe.ancestors().skip(1).map(Path::to_path_buf).collect();
    if let Some(package) = exe.parent().and_then(Path::parent).and_then(Path::parent)
        && let Ok(entries) = std::fs::read_dir(package)
    {
        candidates.extend(entries.flatten().map(|e| e.path().join("out")));
    }
    if let Some(dir) = candidates.into_iter().filter(has_lib).max_by_key(modified) {
        return dir;
    }
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("capi-build");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "-p", "ryvex-capi", "--manifest-path"])
        .arg(crate_dir().join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .status()
        .unwrap();
    assert!(status.success(), "cannot build ryvex-capi");
    let dir = target.join("debug");
    assert!(has_lib(&dir), "no libryvex_capi in {}", dir.display());
    dir
}

/// The libraries a static link of `libryvex_capi.a` also needs on Linux (see
/// `rustc --print native-static-libs`).
pub const NATIVE_LIBS: [&str; 7] = ["-lgcc_s", "-lutil", "-lrt", "-lpthread", "-lm", "-ldl", "-lc"];

/// The directory of this crate.
pub fn crate_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// A fresh directory for the files of one test.
pub fn work_dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs a command, showing its output, and asserts it succeeds.
pub fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("cannot run {cmd:?}: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{cmd:?} failed: {}", out.status);
    stdout
}
