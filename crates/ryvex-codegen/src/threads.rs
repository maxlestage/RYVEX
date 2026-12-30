//! The functions a module calls to run in several threads, which the IR
//! has no instruction for: atomic operations on memory, the thread
//! pointer, and the requests to Linux that start threads, map their
//! stacks and make them wait. A backend that supports threads writes them
//! in machine code and adds those a module calls, and does not define,
//! to its executable (the `helpers` of `ryvex_x64`, `ryvex_a64`,
//! `ryvex_rv64`, `ryvex_la64`, `ryvex_ppc64`, `ryvex_s390x`,
//! `ryvex_mips64` and `ryvex_sparc64`, for the Linux targets of
//! [`ARCHES`]); for the others, a module that calls them is refused when
//! it is linked.
//!
//! The atomic operations alone have more targets: every backend but that
//! of WebAssembly writes them ([`atomic_bytes`] says up to which size), on
//! each of its systems (those of i686, ARMv7 and RISC-V 32 are the
//! `atomics` of `ryvex_x86`, `ryvex_armv7` and `ryvex_rv32`), and adds
//! those a module calls to its objects too ([`atomics`]), as functions
//! local to each: objects that hold the same ones link together, with any
//! linker.
//!
//! Every operand and result is a 64-bit integer or an address, in the C
//! convention of the target; an operation on 1, 2 or 4 bytes reads the
//! low bytes of its operands and clears the bits above its result.
//!
//! - `__ryvex_atomic_load_N(addr) -> value`, `__ryvex_atomic_store_N(addr,
//!   value)`, `__ryvex_atomic_swap_N(addr, value) -> old`,
//!   `__ryvex_atomic_add_N(addr, value) -> old`,
//!   `__ryvex_atomic_cas_N(addr, expected, new) -> (old, written)` (N =
//!   1, 2, 4, 8; `written`, a second result, is 1 if it wrote `new`),
//!   and `__ryvex_atomic_fence()`: sequentially consistent, whatever
//!   order a program asks for. On the targets that make them in place
//!   ([`crate::atomics`]) alone, `__ryvex_atomic_put_N(addr, value)` is a
//!   store that orders what is before it only (`release` or less), and
//!   `__ryvex_atomic_order()` a fence that is not of the whole program's
//!   order (`acquire`, `release` or both).
//! - `__ryvex_barrier_NAME_K()`: one barrier instruction of the processor,
//!   with the number `K` ([`barrier_of_name`]): on AArch64 `isb`, `dmb` and
//!   `dsb`, on LoongArch64 `ibar` and `dbar`. The return that follows it in
//!   the function undoes nothing of what it orders.
//! - `__ryvex_thread_self() -> ptr`: the thread pointer, the address the
//!   thread was started with (`fs:0` on x86-64, whose first word must hold
//!   that address; `tpidr_el0` on AArch64, `tp` on RISC-V and LoongArch,
//!   `r13` on PowerPC64, the access registers `a0` and `a1` on s390x,
//!   `UserLocal` on MIPS64 (`rdhwr $29`, set by `set_thread_area`), `%g7`
//!   on SPARC64).
//! - `__ryvex_thread_set_self(ptr) -> i64`: sets it for the running thread,
//!   the first one (the others get it from `spawn`).
//! - `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid) -> i64`: a new
//!   thread of the process (`clone` with the flags of POSIX threads), on
//!   the stack whose end, aligned to 16, is `stack_top`, with `tls` as its
//!   thread pointer; it calls `entry(arg)`, then ends (`exit`, not
//!   `exit_group`). When it has ended the system writes 0 in the `i32` at
//!   `ctid` and wakes who waits there. Gives the number of the thread, or
//!   a negative number (the error of the system).
//! - `__ryvex_thread_futex(addr, op, value, timeout) -> i64`: `futex`.
//! - `__ryvex_thread_map(len) -> i64`: `len` bytes of zeros, readable and
//!   writable, that the system reserves no memory for until they are
//!   touched (`mmap` with `MAP_NORESERVE`); the address, or a negative
//!   number.
//! - `__ryvex_thread_protect(addr, len, prot) -> i64`: `mprotect`.
//! - `__ryvex_thread_yield() -> i64`: `sched_yield`.
//! - `__ryvex_thread_affinity(pid, len, mask) -> i64`: `sched_getaffinity`,
//!   the processors a thread may run on, as bits in the `len` bytes at
//!   `mask`; the bytes written, or a negative number.
//! - `__ryvex_thread_publish()`: the stores before it are seen by other
//!   threads before those after it (a barrier between stores; nothing on
//!   x86-64 and s390x, which keep stores in order).

use ryvex_ir::{Inst, Module};

/// The prefixes of the names of these functions.
pub const PREFIXES: [&str; 3] = ["__ryvex_atomic_", "__ryvex_thread_", "__ryvex_barrier_"];

/// The flags of `clone` for a thread of the process, as POSIX threads
/// have them: the memory, the files, the handlers of signals and the
/// semaphores shared, the thread pointer set, and the word at `ctid`
/// cleared when the thread ends.
pub const CLONE_FLAGS: u32 = 0x100 // CLONE_VM
    | 0x200 // CLONE_FS
    | 0x400 // CLONE_FILES
    | 0x800 // CLONE_SIGHAND
    | 0x1_0000 // CLONE_THREAD
    | 0x4_0000 // CLONE_SYSVSEM
    | 0x8_0000 // CLONE_SETTLS
    | 0x20_0000; // CLONE_CHILD_CLEARTID

/// The architectures whose backends have all these functions, on Linux
/// (big-endian PowerPC64 with ELFv2 only, the one RYVEX links).
pub const ARCHES: [crate::Arch; 10] = [
    crate::Arch::X86_64,
    crate::Arch::Aarch64,
    crate::Arch::Riscv64,
    crate::Arch::Loongarch64,
    crate::Arch::Ppc64le,
    crate::Arch::S390x,
    crate::Arch::Mips64el,
    crate::Arch::Mips64,
    crate::Arch::Ppc64,
    crate::Arch::Sparc64,
];

/// The targets of [`ARCHES`], as the message of a refusal names them.
pub const NAMES: &str = "x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 (LE, and BE with ELFv2), s390x, \
                         MIPS64 (both byte orders) and SPARC64";

/// Whether `name` is one of these functions.
pub fn is_helper(name: &str) -> bool {
    PREFIXES.iter().any(|p| name.starts_with(p))
}

/// The widest atomic operation of a target, in bytes, for the code
/// compiled on this thread: 8, or 4 on RISC-V 32, whose A extension has no
/// more; 0 where there is none, WebAssembly and the processors of ARM
/// before ARMv7 ([`crate::arm`]), which have neither `ldrexb` nor `dmb`.
pub fn atomic_bytes(target: crate::Target) -> u32 {
    match target.arch {
        crate::Arch::Wasm32 => 0,
        crate::Arch::Armv7 if !crate::arm::current().level.has_v7() => 0,
        crate::Arch::Riscv32 => 4,
        _ => 8,
    }
}

/// The compare-and-exchange of 16 bytes, `cas_16(addr, expected_low,
/// expected_high, new_low, new_high) -> (old_low, old_high)`, of x86-64
/// (`lock cmpxchg16b`, which the first processors do not have) and of
/// AArch64 (`ldaxp` and `stlxp`) alone. The address is a multiple of 16, and
/// the memory is written even when the old value is not the one expected.
/// Every other operation on 16 bytes is made of it.
pub const CAS_16: &str = "__ryvex_atomic_cas_16";

/// The atomic operations and the barriers among [`needed`]: those the
/// backend adds to every object of the module.
pub fn atomics(module: &Module) -> Vec<String> {
    needed(module).into_iter().filter(|name| is_atomic(name)).collect()
}

/// Whether `name` is one of the functions of [`atomics`].
pub fn is_atomic(name: &str) -> bool {
    atomic_of_name(name).is_some() || barrier_of_name(name).is_some() || name == CAS_16
}

/// The functions of this family that `module` calls or takes the address
/// of without defining them, sorted.
pub fn needed(module: &Module) -> Vec<String> {
    let mut names: Vec<String> = module
        .functions
        .iter()
        .flat_map(|f| f.insts.iter())
        .filter_map(|i| match &i.inst {
            Inst::Call(name, ..) | Inst::Addr(name) if is_helper(name) && !module.defines(name) => Some(name.clone()),
            _ => None,
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The error for a target that does not have these functions.
pub fn unsupported(name: &str, target: &str) -> crate::Error {
    crate::Error(format!(
        "{name} is not defined: the module runs in several threads (a Java program that starts threads), \
         which RYVEX supports on Linux only, for {NAMES}, not on {target}"
    ))
}

/// Refuses a module that starts threads (it calls the functions of
/// threads, not only the atomic operations) for anything but an
/// executable of Linux on one of [`ARCHES`], whose backends add them.
pub fn check(module: &Module, target: crate::Target, executable: bool) -> crate::Result<()> {
    let Some(name) = needed(module).into_iter().find(|n| n.starts_with(PREFIXES[1])) else { return Ok(()) };
    let linux = target.os == crate::Os::Linux && target.abi == crate::Abi::Standard && ARCHES.contains(&target.arch);
    if !linux {
        return Err(unsupported(&name, &target.name()));
    }
    if !executable {
        return Err(crate::Error(format!(
            "{name} is not defined: the module runs in several threads (a Java program that starts threads), \
             whose functions only the executables RYVEX links have, not an object file"
        )));
    }
    Ok(())
}

/// Reads the name of an atomic operation: the operation (`load`,
/// `store`, `put`, `swap`, `add`, `cas`, `fence`, `order`) and the size in
/// bytes (0 for the fences).
pub fn atomic_of_name(name: &str) -> Option<(&str, u32)> {
    let rest = name.strip_prefix("__ryvex_atomic_")?;
    if matches!(rest, "fence" | "order") {
        return Some((rest, 0));
    }
    let (op, size) = rest.rsplit_once('_')?;
    let size: u32 = size.parse().ok()?;
    (matches!(op, "load" | "store" | "put" | "swap" | "add" | "cas") && matches!(size, 1 | 2 | 4 | 8))
        .then_some((op, size))
}

/// Reads the name of a barrier: its instruction and the number there, below
/// 16 on AArch64 and 32768 on LoongArch64.
pub fn barrier_of_name(name: &str) -> Option<(&str, u32)> {
    let (op, number) = name.strip_prefix(PREFIXES[2])?.rsplit_once('_')?;
    let number: u32 = number.parse().ok()?;
    let end = match op {
        "isb" | "dmb" | "dsb" => 16,
        "ibar" | "dbar" => 1 << 15,
        _ => return None,
    };
    (number < end).then_some((op, number))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(atomic_of_name("__ryvex_atomic_cas_4"), Some(("cas", 4)));
        assert_eq!(atomic_of_name("__ryvex_atomic_fence"), Some(("fence", 0)));
        assert_eq!(atomic_of_name("__ryvex_atomic_cas_3"), None);
        assert_eq!(atomic_of_name("__ryvex_thread_self"), None);
        assert_eq!(barrier_of_name("__ryvex_barrier_dmb_11"), Some(("dmb", 11)));
        assert_eq!(barrier_of_name("__ryvex_barrier_dmb_16"), None);
        assert_eq!(barrier_of_name("__ryvex_barrier_dbar_1792"), Some(("dbar", 1792)));
        assert_eq!(CLONE_FLAGS, 0x2d_0f00);
    }

    #[test]
    fn what_a_module_needs() {
        let m = ryvex_ir::parse::module(
            "fn @f() -> ptr {\nb0:\n  v0:ptr = call @__ryvex_thread_self()\n  v1:i64 = call @__ryvex_atomic_load_4(v0)\n  v2:ptr = addr @__ryvex_thread_spawn\n  ret v0\n}\n",
        )
        .unwrap();
        assert_eq!(needed(&m), ["__ryvex_atomic_load_4", "__ryvex_thread_self", "__ryvex_thread_spawn"]);
        assert_eq!(atomics(&m), ["__ryvex_atomic_load_4"]);
    }

    #[test]
    fn the_widest_operation() {
        use crate::{Arch, Os, Target};
        assert_eq!(atomic_bytes(Target::new(Arch::X86_64, Os::Windows)), 8);
        assert_eq!(atomic_bytes(Target::new(Arch::I686, Os::Linux)), 8);
        assert_eq!(atomic_bytes(Target::new(Arch::Riscv32, Os::Linux)), 4);
        assert_eq!(atomic_bytes(Target::new(Arch::Wasm32, Os::Linux)), 0);
        let arm = Target::new(Arch::Armv7, Os::Linux);
        assert_eq!(atomic_bytes(arm), 8);
        let old = crate::arm::Profile::parse_name("armv6kz").unwrap();
        assert_eq!(crate::arm::with(old, || atomic_bytes(arm)), 0);
    }
}
