//! The uses of another name of a function or of a data object become uses
//! of the object itself.
//!
//! An alias ([`ryvex_ir::Alias`]) is a symbol at the address of its target,
//! and the passes look for a definition by its name: `call @other`, where
//! `@other` is an alias of `@f`, would not be inlined. When no other module
//! may replace the alias, nor the target, both are the same address
//! wherever the program reads it, and the target takes the place of the
//! alias. A call goes further: of a target that every module has the same
//! copy of ([`Linkage::Once`]), which copy runs changes nothing.
//!
//! The address of an alias that other modules see is left under its own
//! name: the program that uses a shared library may have the entry of its
//! PLT for the address of a function, and a copy of a variable, one for
//! each name it reads, and the library must have the same address for each.
//!
//! The names stay as they are otherwise: a weak alias is what another
//! module may define, an alias of a weak function is the one of this module
//! whatever the linker chooses for its target, and one some bytes into an
//! object is left to the linker.

use ryvex_ir::{Callee, Inst, Linkage, Module};
use std::collections::HashMap;

/// Runs the pass on a module. Returns whether it changed.
pub fn run(m: &mut Module) -> bool {
    if m.aliases.is_empty() {
        return false;
    }
    let linkages: HashMap<&str, Linkage> = m.definitions().collect();
    // The target of each alias whose calls may go to it, and whether its
    // address is that of the alias too.
    let mut targets: HashMap<String, (String, bool)> = HashMap::new();
    for a in m.aliases.iter().filter(|a| a.linkage.is_final() && a.offset == 0) {
        let Some(&target) = linkages.get(a.target.as_str()).filter(|l| l.is_final()) else { continue };
        targets.insert(a.name.clone(), (a.target.clone(), a.linkage.is_local() && !target.is_weak()));
    }
    let mut changed = false;
    for f in &mut m.functions {
        for d in &mut f.insts {
            let (name, call) = match &mut d.inst {
                Inst::Call(name, ..) | Inst::SwiftCall(Callee::Symbol(name), ..) => (name, true),
                Inst::Addr(name) => (name, false),
                _ => continue,
            };
            if let Some((target, address)) = targets.get(name.as_str())
                && (call || *address)
            {
                *name = target.clone();
                changed = true;
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_no_module_replaces() {
        let text = "
            export data mut @d align 4 = \"\\x01\\x00\\x00\\x00\"
            export alias @d2 = @d
            export alias @inside = @d+1
            alias @one = @f
            weak alias @two = @f
            export alias @three = @w
            once alias @four = @o
            fn @f() -> i32 { b0: v0:i32 = iconst 1 ret v0 }
            weak fn @w() -> i32 { b0: v0:i32 = iconst 2 ret v0 }
            once fn @o() -> i32 { b0: v0:i32 = iconst 3 ret v0 }
            export fn @main() -> i32 {
            b0:
              v0:i32 = call @one()
              v1:i32 = call @two()
              v2:i32 = call @three()
              v3:i32 = call @four()
              v4:ptr = addr @one
              v5:ptr = addr @four
              v6:ptr = addr @d2
              v7:ptr = addr @inside
              ret v0
            }";
        let mut m = ryvex_ir::parse::module(text).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        assert!(run(&mut m));
        let main = m.function("main").unwrap().to_string();
        for want in ["call @f()", "call @two()", "call @three()", "call @o()", "addr @f", "addr @four", "addr @d2\n"] {
            assert!(main.contains(want), "{want}: {main}");
        }
        assert!(main.contains("addr @inside"));
        assert!(!run(&mut m));
    }
}
