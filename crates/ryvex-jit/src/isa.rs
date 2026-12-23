//! What the JIT writes differently for each instruction set of the host:
//! the backend that compiles, the stubs that reach an address out of reach
//! of a direct call, and what makes code just written visible to the
//! fetching of instructions. The rest (the layout of the memory, the
//! relocations, the slots and the fingerprints of hot reload) is shared.
//!
//! On AArch64 a direct call (`bl`) reaches 128 MiB on either side and `adrp`
//! 4 GiB: calls to the C library, or to another mapping, go through a stub.

use ryvex_codegen::{Arch, Backend, CompiledFunction, Object, RelocKind, Result, elf};
use ryvex_ir::{Function, Module};

/// The instruction set the JIT writes code for: the host's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Isa {
    X86_64,
    Aarch64,
}

/// The bytes of a stub that jumps to the address written in it.
pub(crate) const FAR_STUB: usize = 16;

impl Isa {
    /// The host, if the JIT runs there: x86-64, and AArch64 on Linux (the
    /// only system of AArch64 whose memory is mapped and made executable
    /// this way).
    pub(crate) fn host() -> Option<Isa> {
        match Arch::host()? {
            Arch::X86_64 => Some(Isa::X86_64),
            Arch::Aarch64 if cfg!(target_os = "linux") => Some(Isa::Aarch64),
            _ => None,
        }
    }

    pub(crate) fn arch(self) -> Arch {
        match self {
            Isa::X86_64 => Arch::X86_64,
            Isa::Aarch64 => Arch::Aarch64,
        }
    }

    /// The name of the target, for the fingerprints of the Build Predictor.
    pub(crate) fn target(self) -> &'static str {
        match self {
            Isa::X86_64 => "x86_64-linux",
            Isa::Aarch64 => "aarch64-linux",
        }
    }

    /// Compiles a module, with the conventions of Linux.
    pub(crate) fn compile(self, module: &Module) -> Result<Object> {
        match self {
            Isa::X86_64 => ryvex_x64::X64.compile(module),
            Isa::Aarch64 => ryvex_a64::A64.compile(module),
        }
    }

    /// Compiles one function of a module that defines the symbols for
    /// which `defined` is true, and has the functions `callees` (see
    /// [`ryvex_x64::lower::Callees`]).
    pub(crate) fn compile_function(
        self,
        f: &Function,
        defined: &dyn Fn(&str) -> bool,
        callees: &ryvex_x64::lower::Callees,
    ) -> Result<CompiledFunction> {
        match self {
            Isa::X86_64 => ryvex_x64::compile_function_among(f, defined, callees),
            Isa::Aarch64 => ryvex_a64::compile_function(f),
        }
    }

    /// The functions of the backend that the code of a module calls and
    /// that the module does not define, as a static build adds them to the
    /// object: on x86-64 the routines of the `long double` of x87
    /// ([`ryvex_codegen::x87`]), special instructions ([`ryvex_codegen::x86_insts`]) and the call through an image of the
    /// registers ([`ryvex_codegen::sysv::CALL`]), on AArch64 that call
    /// ([`ryvex_codegen::aapcs64::CALL`]); on both the atomic operations
    /// ([`ryvex_codegen::threads::atomics`]).
    pub(crate) fn helpers(self, module: &Module) -> Vec<CompiledFunction> {
        match self {
            Isa::X86_64 => {
                let mut v = ryvex_codegen::x87::functions(module, true);
                v.extend(ryvex_codegen::x86_insts::functions(module, true));
                v.extend(ryvex_x64::helpers::sysv_calls(module));
                v.extend(ryvex_x64::helpers::atomics(module));
                v
            }
            Isa::Aarch64 => {
                let mut v = ryvex_a64::helpers::atomics(module);
                if ryvex_a64::helpers::needs_aapcs64_call(module) {
                    v.push(ryvex_a64::helpers::aapcs64_call());
                }
                v
            }
        }
    }

    /// A stub of [`FAR_STUB`] bytes, at an address multiple of 16, that
    /// jumps to `address`, written in it: `jmp [rip + 2]`, `ud2` on x86-64;
    /// `ldr x16, #8`, `br x16` on AArch64 (x16 is the register the
    /// convention gives to such stubs).
    pub(crate) fn far_stub(self, address: u64) -> [u8; FAR_STUB] {
        let mut out = [0u8; FAR_STUB];
        match self {
            Isa::X86_64 => out[..8].copy_from_slice(&[0xff, 0x25, 0x02, 0, 0, 0, 0x0f, 0x0b]),
            Isa::Aarch64 => {
                out[..4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
                out[4..8].copy_from_slice(&BR_X16.to_le_bytes());
            }
        }
        out[8..].copy_from_slice(&address.to_le_bytes());
        out
    }

    /// The bytes of a stub that jumps through an entry of a table (a slot
    /// of hot reload).
    pub(crate) fn slot_stub_size(self) -> usize {
        match self {
            Isa::X86_64 => 8,
            Isa::Aarch64 => 16,
        }
    }

    /// Writes at `at` of `buf`, which is at the address `place`, a stub
    /// that jumps to the address the entry at `entry` holds: `jmp [rip +
    /// disp32]`, `ud2` on x86-64; `adrp x16, entry`, `ldr x16, [x16,
    /// :lo12:entry]`, `br x16`, `udf #0` on AArch64. The entry is a word
    /// within 2 GiB (x86-64) or 4 GiB (AArch64) of the stub.
    pub(crate) fn slot_stub(self, buf: &mut [u8], at: usize, place: u64, entry: u64) -> Result<()> {
        match self {
            Isa::X86_64 => {
                buf[at..at + 2].copy_from_slice(&[0xff, 0x25]);
                buf[at + 6..at + 8].copy_from_slice(&[0x0f, 0x0b]);
                elf::apply(RelocKind::PcRel32, buf, at + 2, place + 2, entry.wrapping_sub(4))
            }
            Isa::Aarch64 => {
                debug_assert_eq!(entry % 8, 0, "an aligned entry");
                let ldr = 0xf940_0210 | (((entry & 0xfff) as u32 >> 3) << 10);
                for (k, w) in [0x9000_0010, ldr, BR_X16, 0].into_iter().enumerate() {
                    buf[at + 4 * k..at + 4 * k + 4].copy_from_slice(&u32::to_le_bytes(w));
                }
                elf::apply(RelocKind::A64AdrPage21, buf, at, place, entry)
            }
        }
    }

    /// Whether a relocation is a direct call of short reach, that a call to
    /// another chunk of hot reload makes through a stub of its own chunk:
    /// AArch64 `bl` (128 MiB). The calls of x86-64 reach 2 GiB, the whole
    /// reservation.
    pub(crate) fn short_call(self, kind: RelocKind) -> bool {
        matches!((self, kind), (Isa::Aarch64, RelocKind::A64Call26))
    }

    /// Makes the code written from `start`, `len` bytes, visible to the
    /// fetching of instructions of this thread. On AArch64 the caches of
    /// data and of instructions are not coherent: each line is cleaned
    /// from the cache of data (`dc cvau`) then invalidated from the caches
    /// of instructions (`ic ivau`), for every core; `dsb ish` waits for
    /// both, and `isb` drops what this core had already fetched. Nothing on
    /// x86-64, whose caches are coherent.
    pub(crate) fn flush(self, start: usize, len: usize) {
        match self {
            Isa::X86_64 => {}
            Isa::Aarch64 => aarch64::flush(start, len),
        }
    }

    /// Makes every thread of the process synchronize its fetching of
    /// instructions (as if each ran `isb`), before the code just written is
    /// published to them: Linux `membarrier`, its command for that. Nothing
    /// on x86-64. If the kernel has no such command (before Linux 4.16, or
    /// an emulator), what [`Isa::flush`] invalidated for every core is what
    /// is left.
    pub(crate) fn sync_threads(self) {
        match self {
            Isa::X86_64 => {}
            Isa::Aarch64 => aarch64::sync_threads(),
        }
    }
}

/// `br x16`.
const BR_X16: u32 = 0xd61f_0200;

#[cfg(target_arch = "aarch64")]
mod aarch64 {
    use std::arch::asm;

    pub(super) fn flush(start: usize, len: usize) {
        if len == 0 {
            return;
        }
        let ctr: u64;
        // SAFETY: reading CTR_EL0, which Linux lets programs read, has no effect.
        unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
        // The smallest lines of the caches, in words of 4 bytes: DminLine
        // and IminLine. IDC and DIC say a step is not needed.
        let d_line = 4usize << ((ctr >> 16) & 0xf);
        let i_line = 4usize << (ctr & 0xf);
        let end = start + len;
        if ctr & (1 << 28) == 0 {
            let mut a = start & !(d_line - 1);
            while a < end {
                // SAFETY: the line is mapped and readable (the caller wrote it).
                unsafe { asm!("dc cvau, {}", in(reg) a, options(nostack, preserves_flags)) };
                a += d_line;
            }
        }
        // SAFETY: barriers only.
        unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
        if ctr & (1 << 29) == 0 {
            let mut a = start & !(i_line - 1);
            while a < end {
                // SAFETY: as above.
                unsafe { asm!("ic ivau, {}", in(reg) a, options(nostack, preserves_flags)) };
                a += i_line;
            }
            // SAFETY: a barrier only.
            unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
        }
        // SAFETY: a barrier only.
        unsafe { asm!("isb", options(nostack, preserves_flags)) };
    }

    /// `membarrier(cmd, 0, 0)`; what it returns is not needed.
    fn membarrier(cmd: u64) {
        // SAFETY: the system call reads no memory of the process.
        unsafe {
            asm!("svc #0", in("x8") 283u64, inlateout("x0") cmd => _, in("x1") 0u64, in("x2") 0u64, options(nostack))
        };
    }

    pub(super) fn sync_threads() {
        // MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE (once is
        // enough, again does nothing), then
        // MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE.
        membarrier(1 << 6);
        membarrier(1 << 5);
    }
}

/// Never called: [`Isa::host`] is AArch64 only on an AArch64 host.
#[cfg(not(target_arch = "aarch64"))]
mod aarch64 {
    pub(super) fn flush(_start: usize, _len: usize) {
        unreachable!("AArch64 code is only mapped on AArch64")
    }

    pub(super) fn sync_threads() {
        unreachable!("AArch64 code is only mapped on AArch64")
    }
}
