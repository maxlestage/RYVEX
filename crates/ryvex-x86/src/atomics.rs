//! The atomic operations of [`ryvex_codegen::threads`] in the machine code of
//! i686: the address on the stack above the return address, then the
//! operands, of 8 bytes each, in the convention of i386; the result in
//! edx:eax and, of `cas`, whether it wrote in ecx.
//!
//! On 1, 2 and 4 bytes, `xchg`, `lock xadd` and `lock cmpxchg`, as on
//! x86-64; on 8, `lock cmpxchg8b` (from the Pentium on), alone or in a loop,
//! which is atomic whatever the alignment (the ABI aligns a `long long`
//! to 4 bytes). A load of 8 bytes at a multiple of 8 is one read of x87,
//! `fild` and `fistp`, which gives the 64 bits as they are and may read
//! constant data; at another address, a `cmpxchg8b` that writes a zero
//! over a zero or nothing. The code reads no address of its own: it is the
//! same in position-independent objects.

use ryvex_codegen::{CompiledFunction, threads};
use ryvex_ir::{Linkage, Module};

/// The code of the operation `op` on `size` bytes (0 for the fence), if
/// there is one.
#[rustfmt::skip]
fn code(op: &str, size: u32) -> Option<&'static [u8]> {
    Some(match (op, size) {
        ("load", 1) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x0f, 0xb6, 0x01, // movzx eax, byte [ecx]
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("store", 1) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x86, 0x01, // xchg byte [ecx], al
            0xc3, // ret
        ],
        ("swap", 1) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x86, 0x01, // xchg byte [ecx], al
            0x0f, 0xb6, 0xc0, // movzx eax, al
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("add", 1) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0xf0, 0x0f, 0xc0, 0x01, // lock xadd byte [ecx], al
            0x0f, 0xb6, 0xc0, // movzx eax, al
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("cas", 1) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x8b, 0x54, 0x24, 0x10, // mov edx, [esp + 16]
            0xf0, 0x0f, 0xb0, 0x11, // lock cmpxchg byte [ecx], dl
            0x0f, 0x94, 0xc1, // sete cl
            0x0f, 0xb6, 0xc9, // movzx ecx, cl
            0x0f, 0xb6, 0xc0, // movzx eax, al
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("load", 2) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x0f, 0xb7, 0x01, // movzx eax, word [ecx]
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("store", 2) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x66, 0x87, 0x01, // xchg word [ecx], ax
            0xc3, // ret
        ],
        ("swap", 2) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x66, 0x87, 0x01, // xchg word [ecx], ax
            0x0f, 0xb7, 0xc0, // movzx eax, ax
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("add", 2) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x66, 0xf0, 0x0f, 0xc1, 0x01, // lock xadd word [ecx], ax
            0x0f, 0xb7, 0xc0, // movzx eax, ax
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("cas", 2) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x8b, 0x54, 0x24, 0x10, // mov edx, [esp + 16]
            0x66, 0xf0, 0x0f, 0xb1, 0x11, // lock cmpxchg word [ecx], dx
            0x0f, 0x94, 0xc1, // sete cl
            0x0f, 0xb6, 0xc9, // movzx ecx, cl
            0x0f, 0xb7, 0xc0, // movzx eax, ax
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("load", 4) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x01, // mov eax, [ecx]
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("store", 4) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x87, 0x01, // xchg [ecx], eax
            0xc3, // ret
        ],
        ("swap", 4) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x87, 0x01, // xchg [ecx], eax
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("add", 4) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0xf0, 0x0f, 0xc1, 0x01, // lock xadd [ecx], eax
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("cas", 4) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x8b, 0x54, 0x24, 0x10, // mov edx, [esp + 16]
            0xf0, 0x0f, 0xb1, 0x11, // lock cmpxchg [ecx], edx
            0x0f, 0x94, 0xc1, // sete cl
            0x0f, 0xb6, 0xc9, // movzx ecx, cl
            0x31, 0xd2, // xor edx, edx
            0xc3, // ret
        ],
        ("load", 8) => &[
            0x8b, 0x4c, 0x24, 0x04, // mov ecx, [esp + 4]
            0xf6, 0xc1, 0x07, // test cl, 7
            0x75, 0x13, // jne 19 bytes further
            0x83, 0xec, 0x0c, // sub esp, 12
            0xdf, 0x29, // fild qword [ecx]
            0xdf, 0x3c, 0x24, // fistp qword [esp]
            0x8b, 0x04, 0x24, // mov eax, [esp]
            0x8b, 0x54, 0x24, 0x04, // mov edx, [esp + 4]
            0x83, 0xc4, 0x0c, // add esp, 12
            0xc3, // ret
            0x53, // push ebx
            0x56, // push esi
            0x89, 0xce, // mov esi, ecx
            0x31, 0xc0, // xor eax, eax
            0x31, 0xd2, // xor edx, edx
            0x31, 0xdb, // xor ebx, ebx
            0x31, 0xc9, // xor ecx, ecx
            0xf0, 0x0f, 0xc7, 0x0e, // lock cmpxchg8b qword [esi]
            0x5e, // pop esi
            0x5b, // pop ebx
            0xc3, // ret
        ],
        ("store", 8) | ("swap", 8) => &[
            0x53, // push ebx
            0x56, // push esi
            0x8b, 0x74, 0x24, 0x0c, // mov esi, [esp + 12]
            0x8b, 0x5c, 0x24, 0x10, // mov ebx, [esp + 16]
            0x8b, 0x4c, 0x24, 0x14, // mov ecx, [esp + 20]
            0x8b, 0x06, // mov eax, [esi]
            0x8b, 0x56, 0x04, // mov edx, [esi + 4]
            0xf0, 0x0f, 0xc7, 0x0e, // lock cmpxchg8b qword [esi]
            0x75, 0xfa, // jne 6 bytes back
            0x5e, // pop esi
            0x5b, // pop ebx
            0xc3, // ret
        ],
        ("add", 8) => &[
            0x53, // push ebx
            0x56, // push esi
            0x8b, 0x74, 0x24, 0x0c, // mov esi, [esp + 12]
            0x8b, 0x06, // mov eax, [esi]
            0x8b, 0x56, 0x04, // mov edx, [esi + 4]
            0x89, 0xc3, // mov ebx, eax
            0x89, 0xd1, // mov ecx, edx
            0x03, 0x5c, 0x24, 0x10, // add ebx, [esp + 16]
            0x13, 0x4c, 0x24, 0x14, // adc ecx, [esp + 20]
            0xf0, 0x0f, 0xc7, 0x0e, // lock cmpxchg8b qword [esi]
            0x75, 0xee, // jne 18 bytes back
            0x5e, // pop esi
            0x5b, // pop ebx
            0xc3, // ret
        ],
        ("cas", 8) => &[
            0x53, // push ebx
            0x56, // push esi
            0x8b, 0x74, 0x24, 0x0c, // mov esi, [esp + 12]
            0x8b, 0x44, 0x24, 0x10, // mov eax, [esp + 16]
            0x8b, 0x54, 0x24, 0x14, // mov edx, [esp + 20]
            0x8b, 0x5c, 0x24, 0x18, // mov ebx, [esp + 24]
            0x8b, 0x4c, 0x24, 0x1c, // mov ecx, [esp + 28]
            0xf0, 0x0f, 0xc7, 0x0e, // lock cmpxchg8b qword [esi]
            0x0f, 0x94, 0xc1, // sete cl
            0x0f, 0xb6, 0xc9, // movzx ecx, cl
            0x5e, // pop esi
            0x5b, // pop ebx
            0xc3, // ret
        ],
        ("fence", 0) => &[
            0xf0, 0x83, 0x0c, 0x24, 0x00, // lock or [esp], 0
            0xc3, // ret
        ],
        _ => return None,
    })
}

/// The function `name` of [`ryvex_codegen::threads`], if it is an atomic
/// operation the target has.
pub fn atomic(name: &str) -> Option<CompiledFunction> {
    let (op, size) = threads::atomic_of_name(name)?;
    let code = code(op, size)?;
    Some(CompiledFunction {
        name: name.into(),
        linkage: Linkage::Local,
        code: code.to_vec(),
        relocs: vec![],
        align: 16,
        thumb: false,
    })
}

/// The atomic operations `module` calls ([`threads::atomics`]), which its
/// object gets.
pub fn atomics(module: &Module) -> Vec<CompiledFunction> {
    threads::atomics(module).iter().filter_map(|name| atomic(name)).collect()
}
