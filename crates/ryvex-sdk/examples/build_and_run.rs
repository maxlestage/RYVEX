//! Builds a function with the builder of the SDK, optimizes it, and runs it in
//! the reference interpreter and in the JIT.
//!
//! ```text
//! cargo run -p ryvex-sdk --example build_and_run [N]
//! ```

use ryvex_sdk::prelude::*;

/// `fn @sum_squares(n: i64) -> i64`: the sum of `i * i` for `i` in `0..n`.
fn sum_squares() -> Function {
    let mut f = Function::new("sum_squares", vec![Type::I64], Some(Type::I64));
    let mut b = Builder::new(&mut f);
    let n = b.params()[0];
    let entry = b.block;
    let zero = b.iconst(Type::I64, 0);
    let one = b.iconst(Type::I64, 1);
    // `n + 0`: left for the optimizer to remove.
    let limit = b.bin(BinOp::Add, n, zero);
    let head = b.new_block();
    let body = b.new_block();
    let exit = b.new_block();
    b.jump(head);

    // head: i and acc come from the entry, then from the body.
    b.switch_to(head);
    let i = b.phi(Type::I64, vec![(entry, zero)]);
    let acc = b.phi(Type::I64, vec![(entry, zero)]);
    let more = b.icmp(ICond::Slt, i, limit);
    b.br(more, body, exit);

    b.switch_to(body);
    let sq = b.bin(BinOp::Mul, i, i);
    let acc2 = b.bin(BinOp::Add, acc, sq);
    let i2 = b.bin(BinOp::Add, i, one);
    b.jump(head);

    b.switch_to(exit);
    b.ret(Some(acc));

    // The values coming back from the body.
    for (phi, from_body) in [(i, i2), (acc, acc2)] {
        if let Inst::Phi(incoming) = f.inst_mut(phi) {
            incoming.push((body, from_body));
        }
    }
    f
}

fn main() -> Result<(), Error> {
    let n: u64 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(10);
    let module = Module { functions: vec![sum_squares()], data: vec![], ..Default::default() };
    ryvex_sdk::verify(&module)?;
    println!("as built:\n{module}");

    let compiler = Compiler::new().opt(Level::O2);
    let mut optimized = module.clone();
    compiler.optimize(&mut optimized)?;
    println!("optimized (-O2):\n{optimized}");

    let before = ryvex_sdk::interpret(&module, "sum_squares", &[n])?;
    let after = ryvex_sdk::interpret(&optimized, "sum_squares", &[n])?;
    println!("interpreter: sum_squares({n}) = {} ({} instructions executed)", before.code, before.steps);
    println!("interpreter: sum_squares({n}) = {} after -O2 ({} instructions executed)", after.code, after.steps);
    assert_eq!(before.code, after.code);

    if ryvex_sdk::jit::host_supported() {
        let jit = compiler.jit(&module)?;
        // SAFETY: @sum_squares takes an i64 and returns an i64; `jit` outlives the call.
        let f: extern "C" fn(i64) -> i64 = unsafe { jit.get("sum_squares") }.expect("@sum_squares");
        let got = f(n as i64);
        println!("JIT:         sum_squares({n}) = {got} ({} bytes mapped)", jit.mapped_size());
        assert_eq!(got, before.code);
    } else {
        println!("JIT:         skipped (the JIT runs on x86-64 hosts and on AArch64 Linux)");
    }

    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        let object = compiler.clone().target(arch).object(&module)?;
        println!("{:<8} {} bytes of machine code", arch.name(), object.code_size());
    }
    Ok(())
}
