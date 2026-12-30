//! The functions of [`ryvex_codegen::threads`] in the machine code of
//! x86-64 Linux: what a module that runs in several threads calls for its
//! atomic operations, its thread pointer and the system calls of its
//! threads. [`compile_executable`](crate::compile_executable) adds those
//! the module calls; every object has the atomic operations it calls, on
//! Windows with the registers of its convention ([`atomics_windows`]).
//!
//! An aligned load is atomic and, with stores that are `xchg`, the order
//! of loads and stores is sequentially consistent; the operations that
//! read and write are `xchg`, `lock xadd` and `lock cmpxchg`. The thread
//! pointer is the base of `fs`, whose first word holds it, as for the
//! threads of the C library.
//!
//! [`tls_access`] gives the address of a thread-local variable of ELF, in
//! each model of [`ryvex_codegen::tls`].

use ryvex_codegen::threads::{self, CLONE_FLAGS};
use ryvex_codegen::{CodeReloc, CompiledFunction, Error, RelocKind, Result, tls};
use ryvex_ir::Linkage;

fn function(name: &str, code: Vec<u8>) -> CompiledFunction {
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs: vec![], align: 16, thumb: false }
}

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang, which the linker relaxes as it does those of clang (it knows
/// them by their bytes): local-exec, `mov rax, fs:0` and `lea rax, [rax +
/// symbol@tpoff]`; initial-exec, `mov rax, fs:0` and `add rax, [rip +
/// symbol@gottpoff]`; general-dynamic, `lea rdi, [rip + symbol@tlsgd]` and
/// `call __tls_get_addr@plt`, with the prefixes that make them 16 bytes;
/// local-dynamic, `lea rdi, [rip + symbol@tlsld]`, the call, then `lea rax,
/// [rax + symbol@dtpoff]`. The calls are made with the stack aligned to 16
/// bytes.
pub fn tls_access(name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    const FS_0: [u8; 9] = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0]; // mov rax, fs:0
    const PUSH_RBP: [u8; 4] = [0x55, 0x48, 0x89, 0xe5]; // push rbp; mov rbp, rsp
    const POP_RBP: u8 = 0x5d;
    let reloc = |offset, kind, symbol: &str, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
    let get_addr = "__tls_get_addr";
    let (code, relocs) = match model {
        tls::Model::LocalExec => {
            let mut c = FS_0.to_vec();
            c.extend([0x48, 0x8d, 0x80, 0, 0, 0, 0, RET]); // lea rax, [rax + symbol@tpoff]
            (c, vec![reloc(12, RelocKind::X64TpOff32, symbol, 0)])
        }
        tls::Model::InitialExec => {
            let mut c = FS_0.to_vec();
            c.extend([0x48, 0x03, 0x05, 0, 0, 0, 0, RET]); // add rax, [rip + symbol@gottpoff]
            (c, vec![reloc(12, RelocKind::X64GotTpOff, symbol, -4)])
        }
        tls::Model::GeneralDynamic => {
            let mut c = PUSH_RBP.to_vec();
            c.extend([0x66, 0x48, 0x8d, 0x3d, 0, 0, 0, 0]); // data16 lea rdi, [rip + symbol@tlsgd]
            c.extend([0x66, 0x66, 0x48, 0xe8, 0, 0, 0, 0]); // data16 data16 rex.W call __tls_get_addr
            c.extend([POP_RBP, RET]);
            (c, vec![reloc(8, RelocKind::X64TlsGd, symbol, -4), reloc(16, RelocKind::Call32, get_addr, -4)])
        }
        tls::Model::LocalDynamic => {
            let mut c = PUSH_RBP.to_vec();
            c.extend([0x48, 0x8d, 0x3d, 0, 0, 0, 0]); // lea rdi, [rip + symbol@tlsld]
            c.extend([0xe8, 0, 0, 0, 0]); // call __tls_get_addr
            c.extend([0x48, 0x8d, 0x80, 0, 0, 0, 0]); // lea rax, [rax + symbol@dtpoff]
            c.extend([POP_RBP, RET]);
            let relocs = vec![
                reloc(7, RelocKind::X64TlsLd, symbol, -4),
                reloc(12, RelocKind::Call32, get_addr, -4),
                reloc(19, RelocKind::X64DtpOff32, symbol, 0),
            ];
            (c, relocs)
        }
    };
    CompiledFunction { relocs, ..function(name, code) }
}

/// The same for a variable of Windows: the block of the image among those
/// of the thread (the table at `gs:[0x58]`, the index `_tls_index`), plus the
/// offset of the variable in it.
pub fn tls_access_windows(name: &str, symbol: &str) -> CompiledFunction {
    let code = [
        &[0x8b, 0x05, 0, 0, 0, 0][..],                  // mov eax, [rip + _tls_index]
        &[0x65, 0x48, 0x8b, 0x0c, 0x25, 0x58, 0, 0, 0], // mov rcx, gs:[0x58]
        &[0x48, 0x8b, 0x04, 0xc1],                      // mov rax, [rcx + 8 * rax]
        &[0x48, 0x8d, 0x80, 0, 0, 0, 0, RET],           // lea rax, [rax + symbol@secrel]
    ]
    .concat();
    let relocs = vec![
        CodeReloc { offset: 2, kind: RelocKind::PcRel32, symbol: tls::INDEX.into(), addend: -4 },
        CodeReloc { offset: 22, kind: RelocKind::Tls(tls::Reloc::WinSecRel), symbol: symbol.into(), addend: 0 },
    ];
    CompiledFunction { relocs, ..function(name, code) }
}

/// The same for a variable of macOS: the first of the words that tell how
/// to reach it is called, with their address in rdi; it keeps the other
/// registers.
pub fn tls_access_macos(name: &str, symbol: &str) -> CompiledFunction {
    let code = [
        &[0x55, 0x48, 0x89, 0xe5][..],   // push rbp; mov rbp, rsp
        &[0x48, 0x8b, 0x3d, 0, 0, 0, 0], // mov rdi, [rip + symbol@tlvp]
        &[0xff, 0x17, 0x5d, RET],        // call [rdi]; pop rbp; ret
    ]
    .concat();
    let kind = RelocKind::Tls(tls::Reloc::MacTlv);
    let relocs = vec![CodeReloc { offset: 7, kind, symbol: symbol.into(), addend: -4 }];
    CompiledFunction { relocs, ..function(name, code) }
}

/// The canary of the stack protector, where the C library keeps it, in the
/// block of the thread (`mov rax, fs:0x28`, as clang reads it on Linux and
/// Android): [`ryvex_codegen::stack_protector::GUARD_FUNCTION`].
pub fn stack_guard() -> CompiledFunction {
    let code = vec![0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, RET];
    function(ryvex_codegen::stack_protector::GUARD_FUNCTION, code)
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
}

/// The same for Windows and macOS, with `access` one of
/// [`tls_access_windows`] and [`tls_access_macos`].
pub fn tls_functions_of(
    module: &ryvex_ir::Module,
    access: fn(&str, &str) -> CompiledFunction,
) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, _)| access(&name, &symbol)).collect()
}

const SYSCALL: [u8; 2] = [0x0f, 0x05];
const RET: u8 = 0xc3;

/// `mov eax, nr`.
fn mov_eax(nr: u32) -> Vec<u8> {
    let mut c = vec![0xb8];
    c.extend(nr.to_le_bytes());
    c
}

/// A function that makes the system call `nr` with its arguments (the
/// fourth moved from rcx to r10, where the system takes it).
fn syscall(name: &str, nr: u32, four: bool) -> CompiledFunction {
    let mut c = vec![];
    if four {
        c.extend([0x49, 0x89, 0xca]); // mov r10, rcx
        c.extend([0x45, 0x31, 0xc0]); // xor r8d, r8d
        c.extend([0x45, 0x31, 0xc9]); // xor r9d, r9d
    }
    c.extend(mov_eax(nr));
    c.extend(SYSCALL);
    c.push(RET);
    function(name, c)
}

/// The atomic operation `op` on `size` bytes in the convention of Windows:
/// the address in rcx, the operands in rdx and r8, the results in rax and
/// rdx.
fn atomic_windows(name: &str, op: &str, size: u32) -> CompiledFunction {
    let rex_w: &[u8] = if size == 8 { &[0x48] } else { &[] };
    let opsize: &[u8] = if size == 2 { &[0x66] } else { &[] };
    // The instruction on a byte, or the one after it on the other sizes.
    let sized = |byte: u8| if size == 1 { byte } else { byte + 1 };
    let widen: &[u8] = match size {
        1 => &[0x0f, 0xb6, 0xc0], // movzx eax, al
        2 => &[0x0f, 0xb7, 0xc0], // movzx eax, ax
        _ => &[],
    };
    let mov_rax_rdx = [0x48, 0x89, 0xd0];
    let code = match op {
        "fence" => vec![0x0f, 0xae, 0xf0], // mfence
        "load" => match size {
            1 => vec![0x0f, 0xb6, 0x01], // movzx eax, byte [rcx]
            2 => vec![0x0f, 0xb7, 0x01], // movzx eax, word [rcx]
            4 => vec![0x8b, 0x01],       // mov eax, [rcx]
            _ => vec![0x48, 0x8b, 0x01], // mov rax, [rcx]
        },
        // xchg [rcx], dl / dx / edx / rdx
        "store" => [opsize, rex_w, &[sized(0x86), 0x11]].concat(),
        // xchg [rcx], al / ax / eax / rax
        "swap" => [&mov_rax_rdx[..], opsize, rex_w, &[sized(0x86), 0x01], widen].concat(),
        // lock xadd [rcx], al / ax / eax / rax
        "add" => [&mov_rax_rdx[..], &[0xf0], opsize, rex_w, &[0x0f, sized(0xc0), 0x01], widen].concat(),
        // lock cmpxchg [rcx], r8b / r8w / r8d / r8; sete dl; movzx edx, dl
        _ => {
            let rex = [if size == 8 { 0x4c } else { 0x44 }];
            let set = [0x0f, 0x94, 0xc2, 0x0f, 0xb6, 0xd2];
            [&mov_rax_rdx[..], &[0xf0], opsize, &rex, &[0x0f, sized(0xb0), 0x01], &set, widen].concat()
        }
    };
    function(name, [code, vec![RET]].concat())
}

/// The atomic operations `module` calls, for its object for Windows.
pub fn atomics_windows(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    let of = |name: &String| {
        if name == threads::CAS_16 {
            return Some(cas_16(true));
        }
        threads::atomic_of_name(name).map(|(op, size)| atomic_windows(name, op, size))
    };
    ryvex_codegen::atomics::left(module, ryvex_codegen::Arch::X86_64).iter().filter_map(of).collect()
}

/// [`threads::CAS_16`]: the address, the two halves expected and the two
/// new ones in rdi, rsi, rdx, rcx and r8, or for Windows in rcx, rdx, r8, r9
/// and on the stack; the old ones in rax and rdx.
fn cas_16(windows: bool) -> CompiledFunction {
    let mut c = vec![0x49, 0x89, 0xdb]; // mov r11, rbx
    c.extend(if windows {
        &[
            0x49, 0x89, 0xca, // mov r10, rcx
            0x48, 0x89, 0xd0, // mov rax, rdx
            0x4c, 0x89, 0xc2, // mov rdx, r8
            0x4c, 0x89, 0xcb, // mov rbx, r9
            0x48, 0x8b, 0x4c, 0x24, 0x28, // mov rcx, [rsp + 40]
            0xf0, 0x49, 0x0f, 0xc7, 0x0a, // lock cmpxchg16b [r10]
        ][..]
    } else {
        &[
            0x48, 0x89, 0xf0, // mov rax, rsi
            0x48, 0x89, 0xcb, // mov rbx, rcx
            0x4c, 0x89, 0xc1, // mov rcx, r8
            0xf0, 0x48, 0x0f, 0xc7, 0x0f, // lock cmpxchg16b [rdi]
        ][..]
    });
    c.extend([0x4c, 0x89, 0xdb, RET]); // mov rbx, r11
    function(threads::CAS_16, c)
}

/// The atomic operation `op` on `size` bytes: the address in rdi, the
/// operands in rsi and rdx, the result in rax.
fn atomic(name: &str, op: &str, size: u32) -> CompiledFunction {
    let rex_w: &[u8] = if size == 8 { &[0x48] } else { &[] };
    let opsize: &[u8] = if size == 2 { &[0x66] } else { &[] };
    // The extension of the result to 64 bits.
    let widen: &[u8] = match size {
        1 => &[0x0f, 0xb6, 0xc0], // movzx eax, al
        2 => &[0x0f, 0xb7, 0xc0], // movzx eax, ax
        _ => &[],
    };
    let mut c = vec![];
    match op {
        "fence" => c.extend([0x0f, 0xae, 0xf0]), // mfence
        "load" => match size {
            1 => c.extend([0x0f, 0xb6, 0x07]), // movzx eax, byte [rdi]
            2 => c.extend([0x0f, 0xb7, 0x07]), // movzx eax, word [rdi]
            4 => c.extend([0x8b, 0x07]),       // mov eax, [rdi]
            _ => c.extend([0x48, 0x8b, 0x07]), // mov rax, [rdi]
        },
        "store" => {
            // xchg [rdi], sil / si / esi / rsi
            c.extend(opsize);
            c.extend(if size == 1 { &[0x40][..] } else { rex_w });
            c.extend([if size == 1 { 0x86 } else { 0x87 }, 0x37]);
        }
        _ => {
            c.extend([0x48, 0x89, 0xf0]); // mov rax, rsi
            match op {
                "swap" => {
                    // xchg [rdi], al / ax / eax / rax
                    c.extend(opsize);
                    c.extend(rex_w);
                    c.extend([if size == 1 { 0x86 } else { 0x87 }, 0x07]);
                }
                "add" => {
                    // lock xadd [rdi], al / ax / eax / rax
                    c.push(0xf0);
                    c.extend(opsize);
                    c.extend(rex_w);
                    c.extend([0x0f, if size == 1 { 0xc0 } else { 0xc1 }, 0x07]);
                }
                _ => {
                    // lock cmpxchg [rdi], dl / dx / edx / rdx
                    c.push(0xf0);
                    c.extend(opsize);
                    c.extend(rex_w);
                    c.extend([0x0f, if size == 1 { 0xb0 } else { 0xb1 }, 0x17]);
                    // The second result, whether it wrote: sete dl; movzx edx, dl
                    c.extend([0x0f, 0x94, 0xc2, 0x0f, 0xb6, 0xd2]);
                }
            }
            c.extend(widen);
        }
    }
    c.push(RET);
    function(name, c)
}

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`, the
/// entry and its argument written at the top of the new stack, from which
/// the new thread takes them.
fn spawn(name: &str) -> CompiledFunction {
    let mut c = vec![
        0x48, 0x89, 0x57, 0xf8, // mov [rdi - 8], rdx
        0x48, 0x89, 0x77, 0xf0, // mov [rdi - 16], rsi
        0x48, 0x8d, 0x77, 0xf0, // lea rsi, [rdi - 16]
        0x4d, 0x89, 0xc2, // mov r10, r8
        0x49, 0x89, 0xc8, // mov r8, rcx
        0xbf, // mov edi, CLONE_FLAGS
    ];
    c.extend(CLONE_FLAGS.to_le_bytes());
    c.extend([0x31, 0xd2]); // xor edx, edx
    c.extend(mov_eax(56)); // clone
    c.extend(SYSCALL);
    c.extend([0x48, 0x85, 0xc0]); // test rax, rax
    c.extend([0x74, 0x01]); // jz the new thread
    c.push(RET);
    // The new thread, on its stack.
    c.extend([0x58]); // pop rax
    c.extend([0x5f]); // pop rdi
    c.extend([0x31, 0xed]); // xor ebp, ebp
    c.extend([0xff, 0xd0]); // call rax
    c.extend([0x31, 0xff]); // xor edi, edi
    c.extend(mov_eax(60)); // exit, of this thread
    c.extend(SYSCALL);
    c.extend([0x0f, 0x0b]); // ud2
    function(name, c)
}

/// The function `name` of [`ryvex_codegen::threads`], if it is one.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    if name == threads::CAS_16 {
        return Some(cas_16(false));
    }
    if let Some((op, size)) = threads::atomic_of_name(name) {
        return Some(atomic(name, op, size));
    }
    Some(match name.strip_prefix("__ryvex_thread_")? {
        // mov rax, fs:[0]
        "self" => function(name, vec![0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, RET]),
        "set_self" => {
            // arch_prctl(ARCH_SET_FS, rdi)
            let mut c = vec![0x48, 0x89, 0xfe, 0xbf, 0x02, 0x10, 0, 0]; // mov rsi, rdi; mov edi, 0x1002
            c.extend(mov_eax(158));
            c.extend(SYSCALL);
            c.push(RET);
            function(name, c)
        }
        "spawn" => spawn(name),
        "futex" => syscall(name, 202, true),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
            let mut c = vec![
                0x48, 0x89, 0xfe, // mov rsi, rdi
                0x31, 0xff, // xor edi, edi
                0xba, 3, 0, 0, 0, // mov edx, 3
                0x41, 0xba, 0x22, 0x40, 0, 0, // mov r10d, 0x4022
                0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
                0x45, 0x31, 0xc9, // xor r9d, r9d
            ];
            c.extend(mov_eax(9));
            c.extend(SYSCALL);
            c.push(RET);
            function(name, c)
        }
        "protect" => syscall(name, 10, false),
        "yield" => syscall(name, 24, false),
        "affinity" => syscall(name, 204, false),
        // Stores are not reordered with stores.
        "publish" => function(name, vec![RET]),
        _ => return None,
    })
}

/// The function that calls the function in rdi with the registers and
/// the stack an image in memory, at rsi, has ([`ryvex_codegen::sysv`]):
/// rdi to r9, the whole 128 bits of xmm0 to xmm7, then the words of the
/// stack, and `al` set to 8. What the function returns is written back
/// into the image: rax and rdx at its start, xmm0 and xmm1 in their own
/// places. That is how a frontend passes a vector of 16 bytes whole in a
/// register of SSE, which the IR does not say of a call. For a processor
/// with AVX, the moves are those of VEX (`vmovups`), as the code that
/// calls it.
pub fn sysv_call() -> CompiledFunction {
    image_call(false, ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::AVX))
}

/// The same, for a build with AVX: the whole 256 bits of ymm0 to ymm7 in
/// the image, `vmovups` (see [`ryvex_codegen::sysv::CALL_YMM`]), for a
/// vector of 32 bytes in a ymm register.
pub fn sysv_call_ymm() -> CompiledFunction {
    image_call(true, true)
}

/// The functions of calls through an image that the functions of
/// `module` call and that it does not define: the object then gets them.
pub fn sysv_calls(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    use ryvex_codegen::sysv::{CALL, CALL_YMM};
    let calls = |name: &str| {
        !module.defines(name)
            && module.functions.iter().any(|f| {
                f.blocks
                    .iter()
                    .flat_map(|b| &b.insts)
                    .any(|&v| matches!(f.inst(v), ryvex_ir::Inst::Call(n, ..) if n == name))
            })
    };
    let mut out = vec![];
    if calls(CALL) {
        out.push(sysv_call());
    }
    if calls(CALL_YMM) {
        out.push(sysv_call_ymm());
    }
    out
}

fn image_call(ymm: bool, vex: bool) -> CompiledFunction {
    use ryvex_codegen::sysv;
    let (regs, stack, size) = if ymm { (sysv::YMM, sysv::STACK_YMM, 32) } else { (sysv::XMM, sysv::STACK, 16) };
    // movups (or vmovups of 16 bytes, or of 32) between xmm `k` and
    // [rbx + off]: `op` 10 loads, 11 stores.
    let mov = |c: &mut Vec<u8>, op: u8, k: u8, off: u32| {
        if ymm {
            c.extend([0xc5, 0xfc, op]);
        } else if vex {
            c.extend([0xc5, 0xf8, op]);
        } else {
            c.extend([0x0f, op]);
        }
        if off < 128 {
            c.extend([0x43 | (k << 3), off as u8]);
        } else {
            c.push(0x83 | (k << 3));
            c.extend(off.to_le_bytes());
        }
    };
    let mut c = vec![
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x53, // push rbx
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0x48, 0x89, 0xf3, // mov rbx, rsi: the image
        0x49, 0x89, 0xfb, // mov r11, rdi: the function
        0x48, 0x8b, 0x4b, 0x30, // mov rcx, [rbx + 48]: the bytes of the stack
        0x48, 0x29, 0xcc, // sub rsp, rcx
        0x31, 0xc0, // xor eax, eax
        // The words of the stack, 8 bytes at a time.
        0x48, 0x39, 0xc8, // cmp rax, rcx
        0x73, 0x12, // jae 18 bytes further
        0x48, 0x8b, 0x94, 0x03, // mov rdx, [rbx + rax + stack]
    ];
    c.extend(stack.to_le_bytes());
    c.extend([
        0x48, 0x89, 0x14, 0x04, // mov [rsp + rax], rdx
        0x48, 0x83, 0xc0, 0x08, // add rax, 8
        0xeb, 0xe9, // jmp 23 bytes back
    ]);
    // movups xmm0 to xmm7, [rbx + regs + size * k]
    for k in 0..8u8 {
        mov(&mut c, 0x10, k, regs + size * u32::from(k));
    }
    c.extend([
        0x48, 0x8b, 0x3b, // mov rdi, [rbx]
        0x48, 0x8b, 0x73, 0x08, // mov rsi, [rbx + 8]
        0x48, 0x8b, 0x53, 0x10, // mov rdx, [rbx + 16]
        0x48, 0x8b, 0x4b, 0x18, // mov rcx, [rbx + 24]
        0x4c, 0x8b, 0x43, 0x20, // mov r8, [rbx + 32]
        0x4c, 0x8b, 0x4b, 0x28, // mov r9, [rbx + 40]
        0xb8, 0x08, 0x00, 0x00, 0x00, // mov eax, 8
        0x41, 0xff, 0xd3, // call r11
        0x48, 0x89, 0x03, // mov [rbx], rax
        0x48, 0x89, 0x53, 0x08, // mov [rbx + 8], rdx
    ]);
    // movups [rbx + regs], xmm0; movups [rbx + regs + size], xmm1
    mov(&mut c, 0x11, 0, regs);
    mov(&mut c, 0x11, 1, regs + size);
    c.extend([
        0x48, 0x8b, 0x5d, 0xf8, // mov rbx, [rbp - 8]
        0xc9, // leave
        RET,
    ]);
    function(if ymm { sysv::CALL_YMM } else { sysv::CALL }, c)
}

/// The atomic operations `module` calls ([`ryvex_codegen::threads::atomics`]),
/// which its object gets.
pub fn atomics(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    ryvex_codegen::atomics::left(module, ryvex_codegen::Arch::X86_64).iter().filter_map(|name| helper(name)).collect()
}

/// Adds to `obj` the functions of [`ryvex_codegen::threads`] that
/// `module` calls and that it does not hold yet.
pub fn add_needed(module: &ryvex_ir::Module, obj: &mut ryvex_codegen::Object) -> Result<()> {
    for name in ryvex_codegen::atomics::needed(module, ryvex_codegen::Arch::X86_64) {
        if obj.functions.iter().any(|f| f.name == name) {
            continue;
        }
        let f = helper(&name).ok_or_else(|| Error(format!("{name} is not a function RYVEX knows")))?;
        obj.functions.push(f);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(name: &str) -> Vec<u8> {
        helper(name).unwrap().code
    }

    /// The bytes of clang for the address of a thread-local variable in
    /// each model, with its relocations.
    #[test]
    fn thread_local_address_in_each_model() {
        use RelocKind::*;
        let f = |model| {
            let f = tls_access("a", "x", model);
            let relocs: Vec<(u32, RelocKind, String, i64)> =
                f.relocs.iter().map(|r| (r.offset, r.kind, r.symbol.clone(), r.addend)).collect();
            (f.code, relocs)
        };
        let r = |offset, kind, symbol: &str, addend| (offset, kind, symbol.to_string(), addend);
        let fs0 = [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0];
        let (code, relocs) = f(tls::Model::LocalExec);
        assert_eq!(code, [fs0.as_slice(), &[0x48, 0x8d, 0x80, 0, 0, 0, 0, RET]].concat());
        assert_eq!(relocs, [r(12, X64TpOff32, "x", 0)]);
        let (code, relocs) = f(tls::Model::InitialExec);
        assert_eq!(code, [fs0.as_slice(), &[0x48, 0x03, 0x05, 0, 0, 0, 0, RET]].concat());
        assert_eq!(relocs, [r(12, X64GotTpOff, "x", -4)]);
        let (code, relocs) = f(tls::Model::GeneralDynamic);
        let call = [0x66, 0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0x66, 0x66, 0x48, 0xe8, 0, 0, 0, 0];
        assert_eq!(code, [&[0x55, 0x48, 0x89, 0xe5], call.as_slice(), &[0x5d, RET]].concat());
        assert_eq!(relocs, [r(8, X64TlsGd, "x", -4), r(16, Call32, "__tls_get_addr", -4)]);
        let (code, relocs) = f(tls::Model::LocalDynamic);
        let body = [0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x48, 0x8d, 0x80, 0, 0, 0, 0];
        assert_eq!(code, [&[0x55, 0x48, 0x89, 0xe5], body.as_slice(), &[0x5d, RET]].concat());
        assert_eq!(relocs, [r(7, X64TlsLd, "x", -4), r(12, Call32, "__tls_get_addr", -4), r(19, X64DtpOff32, "x", 0)]);
    }

    /// The bytes an assembler gives for the same instructions.
    #[test]
    fn encodings() {
        assert_eq!(code("__ryvex_atomic_load_1"), [0x0f, 0xb6, 0x07, RET]);
        assert_eq!(code("__ryvex_atomic_load_8"), [0x48, 0x8b, 0x07, RET]);
        // xchg [rdi], sil; xchg [rdi], si; xchg [rdi], rsi
        assert_eq!(code("__ryvex_atomic_store_1"), [0x40, 0x86, 0x37, RET]);
        assert_eq!(code("__ryvex_atomic_store_2"), [0x66, 0x87, 0x37, RET]);
        assert_eq!(code("__ryvex_atomic_store_8"), [0x48, 0x87, 0x37, RET]);
        // mov rax, rsi; lock xadd [rdi], eax
        assert_eq!(code("__ryvex_atomic_add_4"), [0x48, 0x89, 0xf0, 0xf0, 0x0f, 0xc1, 0x07, RET]);
        // mov rax, rsi; lock cmpxchg [rdi], rdx; sete dl; movzx edx, dl
        assert_eq!(
            code("__ryvex_atomic_cas_8"),
            [0x48, 0x89, 0xf0, 0xf0, 0x48, 0x0f, 0xb1, 0x17, 0x0f, 0x94, 0xc2, 0x0f, 0xb6, 0xd2, RET]
        );
        // mov rax, rsi; xchg [rdi], al; movzx eax, al
        assert_eq!(code("__ryvex_atomic_swap_1"), [0x48, 0x89, 0xf0, 0x86, 0x07, 0x0f, 0xb6, 0xc0, RET]);
        assert_eq!(code("__ryvex_atomic_fence"), [0x0f, 0xae, 0xf0, RET]);
        assert_eq!(code("__ryvex_thread_self"), [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, RET]);
        assert!(helper("__ryvex_thread_other").is_none());
        assert!(helper("__ryvex_atomic_load_3").is_none());
        // The convention of Windows: the instructions clang's assembler
        // gives for the same operations on rcx, rdx and r8.
        let win = |op, size| atomic_windows("f", op, size).code;
        assert_eq!(win("load", 2), [0x0f, 0xb7, 0x01, RET]);
        assert_eq!(win("store", 1), [0x86, 0x11, RET]);
        assert_eq!(win("store", 8), [0x48, 0x87, 0x11, RET]);
        assert_eq!(win("swap", 2), [0x48, 0x89, 0xd0, 0x66, 0x87, 0x01, 0x0f, 0xb7, 0xc0, RET]);
        assert_eq!(win("add", 8), [0x48, 0x89, 0xd0, 0xf0, 0x48, 0x0f, 0xc1, 0x01, RET]);
        let set = [0x0f, 0x94, 0xc2, 0x0f, 0xb6, 0xd2];
        let cas = |bytes: &[u8], widen: &[u8]| [&[0x48, 0x89, 0xd0, 0xf0][..], bytes, &set, widen, &[RET]].concat();
        assert_eq!(win("cas", 1), cas(&[0x44, 0x0f, 0xb0, 0x01], &[0x0f, 0xb6, 0xc0]));
        assert_eq!(win("cas", 2), cas(&[0x66, 0x44, 0x0f, 0xb1, 0x01], &[0x0f, 0xb7, 0xc0]));
        assert_eq!(win("cas", 4), cas(&[0x44, 0x0f, 0xb1, 0x01], &[]));
        assert_eq!(win("cas", 8), cas(&[0x4c, 0x0f, 0xb1, 0x01], &[]));
    }

    /// The bytes llvm-mc gives for the instructions of [`sysv_call`].
    #[test]
    fn the_call_through_an_image() {
        let hex = "554889e5534883ec084889f34989fb488b4b304829cc31c04839c87312488b9403c0000000488914044883c008ebe9\
                   0f1043400f104b500f1053600f105b700f10a3800000000f10ab900000000f10b3a00000000f10bbb0000000\
                   488b3b488b7308488b5310488b4b184c8b43204c8b4b28b80800000041ffd3488903488953080f1143400f114b50\
                   488b5df8c9c3";
        let want: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(sysv_call().code, want);
        // For AVX: vmovups xmm0, [rbx + 64]... vmovups [rbx + 80], xmm1.
        let vex = ryvex_codegen::cpu::with(ryvex_codegen::cpu::Features::X86_64_V3, sysv_call).code;
        let hex = "554889e5534883ec084889f34989fb488b4b304829cc31c04839c87312488b9403c0000000488914044883c008ebe9\
                   c5f8104340c5f8104b50c5f8105360c5f8105b70c5f810a380000000c5f810ab90000000c5f810b3a0000000\
                   c5f810bbb0000000488b3b488b7308488b5310488b4b184c8b43204c8b4b28b80800000041ffd348890348895308\
                   c5f8114340c5f8114b50488b5df8c9c3";
        let want: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(vex, want);
    }

    /// The same with the ymm registers whole, as llvm-mc assembles it.
    #[test]
    fn the_call_through_an_image_of_ymm_registers() {
        let hex = "554889e5534883ec084889f34989fb488b4b304829cc31c04839c87312488b940340010000488914044883c008ebe9\
                   c5fc104340c5fc104b60c5fc109380000000c5fc109ba0000000c5fc10a3c0000000c5fc10abe0000000\
                   c5fc10b300010000c5fc10bb20010000488b3b488b7308488b5310488b4b184c8b43204c8b4b28b808000000\
                   41ffd348890348895308c5fc114340c5fc114b60488b5df8c9c3";
        let want: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(sysv_call_ymm().code, want);
        assert_eq!(sysv_call_ymm().name, ryvex_codegen::sysv::CALL_YMM);
    }

    #[test]
    fn the_new_thread_starts_after_the_return_of_the_parent() {
        let c = code("__ryvex_thread_spawn");
        let jz = c.windows(2).position(|w| w == [0x74, 0x01]).unwrap();
        assert_eq!(c[jz + 2], RET);
        assert_eq!(&c[jz + 3..jz + 5], [0x58, 0x5f]);
        assert!(c.ends_with(&[0xb8, 60, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]));
    }
    /// The accesses clang writes for Windows and for macOS.
    #[test]
    fn thread_local_address_of_windows_and_macos() {
        let places = |f: &CompiledFunction| -> Vec<(u32, String)> {
            f.relocs.iter().map(|r| (r.offset, r.symbol.clone())).collect()
        };
        let f = tls_access_windows("a", "x");
        assert_eq!(f.code[6..19], [0x65, 0x48, 0x8b, 0x0c, 0x25, 0x58, 0, 0, 0, 0x48, 0x8b, 0x04, 0xc1]);
        assert_eq!((f.code.len(), places(&f)), (27, vec![(2, "_tls_index".into()), (22, "x".into())]));
        let f = tls_access_macos("a", "x");
        assert_eq!(f.code[11..], [0xff, 0x17, 0x5d, RET]);
        assert_eq!(places(&f), [(7, "x".into())]);
    }
}
