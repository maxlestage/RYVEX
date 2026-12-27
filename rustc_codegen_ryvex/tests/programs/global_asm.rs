// The assembly out of the functions: `global_asm!` with numbers, functions
// and statics as operands, private ones that nothing else names, and naked
// functions, generic ones too. Each side calls the other. RYVEX has no
// assembler for the last processors, where the same is written in Rust.

use std::hint::black_box;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
mod asm {
    use std::arch::{global_asm, naked_asm};

    /// Only the assembly names them.
    extern "C" fn twice(x: u64) -> u64 {
        std::hint::black_box(x) * 2
    }
    static BASE: [u64; 3] = [5, 20, 7];

    #[cfg(target_arch = "x86_64")]
    global_asm!(
        ".globl through", ".type through, @function", "through:",
        "mov rax, [rip + {base} + {second}]", "add rdi, rax", "jmp {f}", ".size through, . - through",
        base = sym BASE, second = const 8, f = sym twice,
    );
    #[cfg(target_arch = "aarch64")]
    global_asm!(
        ".globl through", ".type through, %function", "through:",
        "adrp x1, {base}", "add x1, x1, :lo12:{base}", "ldr x1, [x1, #{second}]", "add x0, x0, x1", "b {f}",
        ".size through, . - through",
        base = sym BASE, second = const 8, f = sym twice,
    );
    #[cfg(target_arch = "riscv64")]
    global_asm!(
        ".globl through", ".type through, @function", "through:",
        "la a1, {base}", "ld a1, {second}(a1)", "add a0, a0, a1", "tail {f}", ".size through, . - through",
        base = sym BASE, second = const 8, f = sym twice,
    );

    // Data, in a section of its own; a name for Rust alone.
    global_asm!(
        ".pushsection .data.of_assembly, \"aw\"", ".balign 8", ".globl asm_table", "asm_table: .quad {}, {}", ".popsection",
        const -3i64, const u32::MAX,
    );

    unsafe extern "C" {
        pub safe fn through(x: u64) -> u64;
        pub static mut asm_table: [i64; 2];
    }

    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    pub extern "C" fn sum(a: u64, b: u64, c: u64) -> u64 {
        naked_asm!("lea rax, [rdi + rsi]", "add rax, rdx", "ret")
    }
    #[cfg(target_arch = "aarch64")]
    #[unsafe(naked)]
    pub extern "C" fn sum(a: u64, b: u64, c: u64) -> u64 {
        naked_asm!("add x0, x0, x1", "add x0, x0, x2", "ret")
    }
    #[cfg(target_arch = "riscv64")]
    #[unsafe(naked)]
    pub extern "C" fn sum(a: u64, b: u64, c: u64) -> u64 {
        naked_asm!("add a0, a0, a1", "add a0, a0, a2", "ret")
    }

    pub trait Number {
        const N: u32;
        extern "C" fn more(x: u64) -> u64;
    }
    pub struct One;
    pub struct Nine;
    impl Number for One {
        const N: u32 = 1;
        extern "C" fn more(x: u64) -> u64 {
            x + 100
        }
    }
    impl Number for Nine {
        const N: u32 = 9;
        extern "C" fn more(x: u64) -> u64 {
            x * 3
        }
    }

    /// One for each type: a number of the type, then a function of it.
    #[unsafe(naked)]
    pub extern "C" fn plus<T: Number>(x: u64) -> u64 {
        #[cfg(target_arch = "x86_64")]
        naked_asm!("addq ${}, %rdi", "jmp {}", const T::N, sym T::more, options(att_syntax));
        #[cfg(target_arch = "aarch64")]
        naked_asm!("add x0, x0, #{}", "b {}", const T::N, sym T::more);
        #[cfg(target_arch = "riscv64")]
        naked_asm!("addi a0, a0, {}", "tail {}", const T::N, sym T::more);
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
#[allow(non_upper_case_globals)]
mod asm {
    pub extern "C" fn through(x: u64) -> u64 {
        (x + 20) * 2
    }
    pub static mut asm_table: [i64; 2] = [-3, u32::MAX as i64];
    pub extern "C" fn sum(a: u64, b: u64, c: u64) -> u64 {
        a + b + c
    }
    pub struct One;
    pub struct Nine;
    pub trait Number {
        extern "C" fn plus(x: u64) -> u64;
    }
    impl Number for One {
        extern "C" fn plus(x: u64) -> u64 {
            x + 101
        }
    }
    impl Number for Nine {
        extern "C" fn plus(x: u64) -> u64 {
            (x + 9) * 3
        }
    }
    pub extern "C" fn plus<T: Number>(x: u64) -> u64 {
        T::plus(x)
    }
}

fn main() {
    println!("{} {}", asm::through(1), asm::through(black_box(22)));
    unsafe {
        let table = &raw mut asm::asm_table;
        (*table)[0] += 10;
        println!("{} {}", (*table)[0], (*table)[1]);
    }
    println!("{}", asm::sum(1, 2, black_box(3)));
    let all: [extern "C" fn(u64) -> u64; 3] = [asm::plus::<asm::One>, asm::plus::<asm::Nine>, asm::through];
    for f in black_box(all) {
        println!("{}", f(1000));
    }
}
