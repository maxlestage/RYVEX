//! The runtime of executables RYVEX links alone, without a C library: the
//! memory functions compilers call, written in the IR so every backend has them.

use ryvex_ir::{Linkage, Module, parse};

const RUNTIME: &str = r#"
fn @memcpy(ptr, ptr, i64) -> ptr {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = iconst 0
  v4:i64 = iconst 1
  jump b1
b1:
  v5:i64 = phi [b0: v3], [b2: v9]
  v6:i8 = icmp ult v5, v2
  br v6, b2, b3
b2:
  v7:ptr = bitcast v5
  v10:i64 = bitcast v0
  v11:i64 = add v10, v5
  v12:ptr = bitcast v11
  v13:i64 = bitcast v1
  v14:i64 = add v13, v5
  v15:ptr = bitcast v14
  v8:i8 = load v15
  store v8, v12
  v9:i64 = add v5, v4
  jump b1
b3:
  ret v0
}

fn @memmove(ptr, ptr, i64) -> ptr {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = bitcast v0
  v4:i64 = bitcast v1
  v5:i8 = icmp ule v3, v4
  br v5, b1, b2
b1:
  v6:ptr = call @memcpy(v0, v1, v2)
  ret v0
b2:
  v7:i64 = iconst 1
  jump b3
b3:
  v8:i64 = phi [b2: v2], [b4: v9]
  v10:i64 = iconst 0
  v11:i8 = icmp ne v8, v10
  br v11, b4, b5
b4:
  v9:i64 = sub v8, v7
  v12:i64 = add v3, v9
  v13:ptr = bitcast v12
  v14:i64 = add v4, v9
  v15:ptr = bitcast v14
  v16:i8 = load v15
  store v16, v13
  jump b3
b5:
  ret v0
}

fn @memset(ptr, i32, i64) -> ptr {
b0:
  v0:ptr = param 0
  v1:i32 = param 1
  v2:i64 = param 2
  v3:i8 = trunc v1
  v4:i64 = bitcast v0
  v5:i64 = iconst 0
  v6:i64 = iconst 1
  jump b1
b1:
  v7:i64 = phi [b0: v5], [b2: v8]
  v9:i8 = icmp ult v7, v2
  br v9, b2, b3
b2:
  v10:i64 = add v4, v7
  v11:ptr = bitcast v10
  store v3, v11
  v8:i64 = add v7, v6
  jump b1
b3:
  ret v0
}

fn @memcmp(ptr, ptr, i64) -> i32 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i64 = bitcast v0
  v4:i64 = bitcast v1
  v5:i64 = iconst 0
  v6:i64 = iconst 1
  jump b1
b1:
  v7:i64 = phi [b0: v5], [b4: v8]
  v9:i8 = icmp ult v7, v2
  br v9, b2, b3
b2:
  v10:i64 = add v3, v7
  v11:ptr = bitcast v10
  v12:i8 = load v11
  v13:i64 = add v4, v7
  v14:ptr = bitcast v13
  v15:i8 = load v14
  v16:i8 = icmp ne v12, v15
  br v16, b5, b4
b4:
  v8:i64 = add v7, v6
  jump b1
b5:
  v17:i32 = zext v12
  v18:i32 = zext v15
  v19:i32 = sub v17, v18
  ret v19
b3:
  v20:i32 = iconst 0
  ret v20
}

fn @bcmp(ptr, ptr, i64) -> i32 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = param 2
  v3:i32 = call @memcmp(v0, v1, v2)
  ret v3
}
"#;

/// The runtime as a module of the IR.
pub fn module() -> Module {
    let mut m = parse::module(RUNTIME).expect("the runtime parses");
    for f in &mut m.functions {
        f.linkage = Linkage::Local;
    }
    m
}

/// The functions whose last argument is a size: an `i64` in the IR, a
/// `size_t` in C.
const SIZED: [&str; 5] = ["memcpy", "memmove", "memset", "memcmp", "bcmp"];

/// The runtime of a target of 32-bit addresses, as its C library has it:
/// the size a `size_t` of 32 bits, as code of C compilers passes it.
pub fn module_32() -> Module {
    let mut text = RUNTIME.replace(", i64) ->", ", i32) ->");
    text = text.replace("v2:i64 = param 2", "v99:i32 = param 2\n  v2:i64 = zext v99");
    text = text.replace("(v0, v1, v2)", "(v0, v1, v99)");
    let mut m = parse::module(&text).expect("the runtime of 32 bits parses");
    for f in &mut m.functions {
        f.linkage = Linkage::Local;
    }
    m
}

/// For a target of 32-bit addresses: the calls of a module to the memory
/// functions it does not define, the size an `i64` as the IR has it, given
/// the low 32 bits of it instead, the `size_t` of the C library of the
/// target and of [`module_32`]. `None` when there is no such call.
pub fn narrow_sizes(m: &Module) -> Option<Module> {
    let narrow = |f: &ryvex_ir::Function, v: ryvex_ir::Value| match f.inst(v) {
        ryvex_ir::Inst::Call(name, args, _) => {
            SIZED.contains(&name.as_str())
                && args.len() == 3
                && f.ty(args[2]) == Some(ryvex_ir::Type::I64)
                && m.function(name).is_none_or(|callee| callee.params.get(2) == Some(&ryvex_ir::Type::I32))
        }
        _ => false,
    };
    if !m.functions.iter().any(|f| f.blocks.iter().any(|b| b.insts.iter().any(|&v| narrow(f, v)))) {
        return None;
    }
    let mut out = m.clone();
    for (n, f) in out.functions.iter_mut().enumerate() {
        let original = &m.functions[n];
        for b in 0..f.blocks.len() {
            let mut insts = Vec::with_capacity(f.blocks[b].insts.len());
            for v in std::mem::take(&mut f.blocks[b].insts) {
                if narrow(original, v)
                    && let ryvex_ir::Inst::Call(name, args, tail) = f.inst(v).clone()
                {
                    let low =
                        f.add_inst(ryvex_ir::Inst::Cast(ryvex_ir::CastOp::Trunc, args[2]), Some(ryvex_ir::Type::I32));
                    insts.push(low);
                    *f.inst_mut(v) = ryvex_ir::Inst::Call(name, vec![args[0], args[1], low], tail);
                }
                insts.push(v);
            }
            f.blocks[b].insts = insts;
        }
    }
    Some(out)
}

/// Adds to a module the functions of the runtime it calls without defining
/// them (and those they call in turn).
pub fn link_into(m: &mut Module) -> crate::Result<()> {
    link_from(m, &module())
}

/// [`link_into`] for a target of 32-bit addresses: the functions of
/// [`module_32`], after [`narrow_sizes`] gives the calls a size of 32 bits.
pub fn link_into_32(m: &mut Module) -> crate::Result<()> {
    if let Some(narrowed) = narrow_sizes(m) {
        *m = narrowed;
    }
    link_from(m, &module_32())
}

fn link_from(m: &mut Module, rt: &Module) -> crate::Result<()> {
    loop {
        let mut wanted = vec![];
        for f in &m.functions {
            for b in &f.blocks {
                for &v in &b.insts {
                    if let ryvex_ir::Inst::Call(name, ..)
                    | ryvex_ir::Inst::SwiftCall(ryvex_ir::Callee::Symbol(name), ..)
                    | ryvex_ir::Inst::Addr(name) = f.inst(v)
                        && !m.defines(name)
                        && rt.function(name).is_some()
                        && !wanted.contains(name)
                    {
                        wanted.push(name.clone());
                    }
                }
            }
        }
        if wanted.is_empty() {
            return Ok(());
        }
        for name in wanted {
            m.functions.push(rt.function(&name).expect("checked").clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_runtime_of_32_bits_takes_a_size_of_32_bits() {
        let m = module_32();
        ryvex_ir::verify::module(&m).unwrap();
        for name in SIZED {
            assert_eq!(m.function(name).unwrap().params[2], ryvex_ir::Type::I32, "{name}");
        }
        let caller = parse::module(
            "fn @f(ptr, ptr) -> i32 {\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  v2:i64 = iconst 5\n  \
             v3:ptr = call @memcpy(v0, v1, v2)\n  v4:i32 = call @memcmp(v0, v1, v2)\n  ret v4\n}\n",
        )
        .unwrap();
        let mut linked = caller.clone();
        link_into_32(&mut linked).unwrap();
        ryvex_ir::verify::module(&linked).unwrap();
        let text = linked.to_string();
        assert!(text.contains("trunc v2"), "{text}");
        assert!(text.contains("fn @memcpy(ptr, ptr, i32)"), "{text}");
        // A module that defines them with a size of 64 bits keeps its calls.
        let mut own = caller;
        own.functions.extend(module().functions);
        assert!(narrow_sizes(&own).is_none());
    }
}
