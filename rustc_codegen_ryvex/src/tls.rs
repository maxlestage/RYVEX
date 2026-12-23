//! Thread-local statics.
//!
//! On x86-64, RYVEX objects have no thread-local sections or relocations, so
//! two schemes are used:
//!
//! * A thread-local static of the crate being compiled is emulated: its
//!   initial value is ordinary data, and its address in the running thread
//!   comes from `__emutls_get_address` (from `libgcc_s`, which the standard
//!   library links), given a control block for the static.
//! * A thread-local static of another crate (in practice the standard
//!   library, whose inlined code uses its own thread-locals) is real ELF TLS.
//!   Its address comes from a small machine-code helper using the
//!   initial-exec model, `mov rax, [rip + sym@gottpoff]; add rax, fs:0`.
//!   The object writer only knows PC-relative relocations, so the object is
//!   patched after writing: the helper's relocation becomes
//!   `R_X86_64_GOTTPOFF` and the symbol becomes `STT_TLS`.
//!
//! On AArch64, RISC-V, LoongArch and PowerPC every thread-local static is
//! real ELF TLS: one of the crate goes to `.tdata`, and the address of any
//! comes from a helper of the RYVEX backend of the target (`tls_address`),
//! which adds to the thread pointer an offset the linker knows: the
//! local-exec model, for statics that end up in the executable itself, as
//! all do in a statically linked program.

use std::collections::HashSet;

use rustc_hir::def_id::DefId;
use rustc_middle::ty::Instance;
use ryvex_codegen::{Arch, CodeReloc, CompiledFunction, RelocKind};
use ryvex_ir::{Data, Linkage, Reloc, Type, Value};

use crate::context::ModuleCx;
use crate::function::FnCx;

/// The control block of an emulated thread-local, as `libgcc` lays it out:
/// size, alignment, an index the runtime fills in, the initial value.
fn control_name(symbol: &str) -> String {
    format!("__ryvex_emutls_v.{symbol}")
}

impl ModuleCx<'_> {
    /// Defines a thread-local static of this crate: emulated on x86-64, in
    /// `.tdata` on the other targets.
    pub fn define_thread_local(&mut self, def_id: DefId, symbol: String, linkage: Linkage) {
        let alloc = match self.tcx.eval_static_initializer(def_id) {
            Ok(a) => a,
            Err(_) => {
                self.unsupported("a static whose value does not evaluate", &symbol);
                return;
            }
        };
        if self.arch != Arch::X86_64 {
            let data = self.alloc_to_data(symbol.clone(), alloc, linkage, true);
            self.module.data.push(data);
            self.tls_symbols.insert(symbol);
            return;
        }
        let template = format!("__ryvex_emutls_t.{symbol}");
        let size = alloc.inner().len() as u64;
        let align = alloc.inner().align.bytes();
        let data = self.alloc_to_data(template.clone(), alloc, Linkage::Local, false);
        self.module.data.push(data);
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(&size.max(1).to_le_bytes());
        bytes.extend_from_slice(&align.to_le_bytes());
        bytes.extend_from_slice(&[0; 16]);
        self.module.data.push(Data {
            name: control_name(&symbol),
            linkage: Linkage::Local,
            writable: true,
            align: 8,
            bytes,
            zeros: 0,
            section: None,
            relocs: vec![Reloc { offset: 24, symbol: template, addend: 0, form: ryvex_ir::RelocForm::Abs64 }],
        });
    }

    /// The helper returning the address of the thread-local `symbol` of
    /// another crate, defined on first use.
    fn tls_helper(&mut self, symbol: &str) -> String {
        let name = format!("__ryvex_tls_addr.{symbol}");
        if self.defined.insert(name.clone()) {
            self.tls_symbols.insert(symbol.to_string());
            match self.arch {
                Arch::Aarch64 => {
                    self.raw_functions.push(ryvex_a64::helpers::tls_address(&name, symbol));
                    return name;
                }
                Arch::Riscv64 => {
                    self.raw_functions.push(ryvex_rv64::helpers::tls_address(&name, symbol));
                    return name;
                }
                Arch::Loongarch64 => {
                    self.raw_functions.push(ryvex_la64::helpers::tls_address(&name, symbol));
                    return name;
                }
                Arch::Ppc64le => {
                    self.raw_functions.push(ryvex_ppc64::helpers::tls_address(&name, symbol));
                    return name;
                }
                _ => {}
            }
            let code = vec![
                0x48, 0x8b, 0x05, 0, 0, 0, 0, // mov rax, [rip + sym@gottpoff]
                0x64, 0x48, 0x03, 0x04, 0x25, 0, 0, 0, 0,    // add rax, fs:[0]
                0xc3, // ret
            ];
            self.raw_functions.push(CompiledFunction {
                name: name.clone(),
                linkage: Linkage::Local,
                code,
                relocs: vec![CodeReloc { offset: 3, kind: RelocKind::PcRel32, symbol: symbol.to_string(), addend: -4 }],
                align: 16,
                thumb: false,
            });
        }
        name
    }
}

impl FnCx<'_, '_> {
    /// The address of a thread-local static in the running thread.
    pub fn thread_local_address(&mut self, def_id: DefId) -> Value {
        let symbol = self.cx.symbol(Instance::mono(self.tcx, def_id));
        if def_id.is_local() && self.cx.arch == Arch::X86_64 {
            let control = self.bx().addr(control_name(&symbol));
            self.call("__emutls_get_address", vec![control], Some(Type::Ptr))
        } else {
            let helper = self.cx.tls_helper(&symbol);
            self.call(&helper, vec![], Some(Type::Ptr))
        }
    }
}

/// Rewrites the relocations against `symbols` in a relocatable x86-64 ELF
/// object into `R_X86_64_GOTTPOFF`, and marks the symbols `STT_TLS`.
pub fn patch_object(bytes: &mut [u8], symbols: &HashSet<String>) -> Result<(), String> {
    const SHT_SYMTAB: u32 = 2;
    const SHT_RELA: u32 = 4;
    const STT_TLS: u8 = 6;
    const R_X86_64_GOTTPOFF: u64 = 22;
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return Err("not an ELF object".into());
    }
    let shoff = u64_at(bytes, 0x28) as usize;
    let shentsize = u16_at(bytes, 0x3a);
    let shnum = u16_at(bytes, 0x3c);
    let section = |b: &[u8], i: usize| {
        let h = shoff + i * shentsize;
        (u32_at(b, h + 4), u64_at(b, h + 24) as usize, u64_at(b, h + 32) as usize, u32_at(b, h + 40) as usize)
    };
    let Some(symtab) = (0..shnum).find(|&i| section(bytes, i).0 == SHT_SYMTAB) else {
        return Err("no symbol table".into());
    };
    let (_, sym_off, sym_size, strtab) = section(bytes, symtab);
    let (_, str_off, _, _) = section(bytes, strtab);
    // The indices of the thread-local symbols.
    let mut tls = HashSet::new();
    for i in 0..sym_size / 24 {
        let s = sym_off + i * 24;
        let name_at = str_off + u32_at(bytes, s) as usize;
        let end = bytes[name_at..].iter().position(|&b| b == 0).map_or(name_at, |n| name_at + n);
        let name = std::str::from_utf8(&bytes[name_at..end]).unwrap_or("");
        if symbols.contains(name) {
            bytes[s + 4] = (bytes[s + 4] & 0xf0) | STT_TLS;
            tls.insert(i as u64);
        }
    }
    for i in 0..shnum {
        let (ty, off, size, link) = section(bytes, i);
        if ty != SHT_RELA || link != symtab {
            continue;
        }
        for r in 0..size / 24 {
            let at = off + r * 24 + 8;
            let info = u64_at(bytes, at);
            if tls.contains(&(info >> 32)) {
                let patched = (info & !0xffff_ffff) | R_X86_64_GOTTPOFF;
                bytes[at..at + 8].copy_from_slice(&patched.to_le_bytes());
            }
        }
    }
    Ok(())
}
