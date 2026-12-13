//! The functions of [`ryvex_codegen::threads`] in the machine code of
//! x86-64 Linux: what a module that runs in several threads calls for its
//! atomic operations, its thread pointer and the system calls of its
//! threads. [`compile_executable`](crate::compile_executable) adds those
//! the module calls.
//!
//! An aligned load is atomic and, with stores that are `xchg`, the order
//! of loads and stores is sequentially consistent; the operations that
//! read and write are `xchg`, `lock xadd` and `lock cmpxchg`. The thread
//! pointer is the base of `fs`, whose first word holds it, as for the
//! threads of the C library.

use ryvex_codegen::threads::{self, CLONE_FLAGS};
use ryvex_codegen::{CompiledFunction, Error, Result};
use ryvex_ir::Linkage;

fn function(name: &str, code: Vec<u8>) -> CompiledFunction {
    CompiledFunction { name: name.into(), linkage: Linkage::Local, code, relocs: vec![], align: 16 }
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

/// Adds to `obj` the functions of [`ryvex_codegen::threads`] that
/// `module` calls.
pub fn add_needed(module: &ryvex_ir::Module, obj: &mut ryvex_codegen::Object) -> Result<()> {
    for name in threads::needed(module) {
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
    }

    #[test]
    fn the_new_thread_starts_after_the_return_of_the_parent() {
        let c = code("__ryvex_thread_spawn");
        let jz = c.windows(2).position(|w| w == [0x74, 0x01]).unwrap();
        assert_eq!(c[jz + 2], RET);
        assert_eq!(&c[jz + 3..jz + 5], [0x58, 0x5f]);
        assert!(c.ends_with(&[0xb8, 60, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]));
    }
}
