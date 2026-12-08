//! Thread-local data in relocatable ELF objects: the `.tdata` section, the
//! type of the symbols and the numbers of the local-exec relocations of
//! AArch64 and RISC-V.

use ryvex_codegen::elf::{write_object, write_object_with};
use ryvex_codegen::{Arch, CodeReloc, CompiledFunction, Object, Os, RelocKind};
use ryvex_ir::{Data, Linkage};
use std::collections::HashSet;

const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_TLS: u64 = 0x400;
const STT_OBJECT: u8 = 1;
const STT_TLS: u8 = 6;

/// A section header: name, flags, offset, size, link.
struct Section {
    name: String,
    flags: u64,
    offset: usize,
    size: usize,
    link: usize,
}

struct Elf<'a> {
    bytes: &'a [u8],
    sections: Vec<Section>,
}

impl<'a> Elf<'a> {
    fn new(bytes: &'a [u8]) -> Elf<'a> {
        let mut elf = Elf { bytes, sections: vec![] };
        let shoff = elf.u64_at(0x28) as usize;
        let (count, names) = (elf.u16_at(0x3c) as usize, elf.u16_at(0x3e) as usize);
        let header = |i: usize| shoff + 64 * i;
        let names_offset = elf.u64_at(header(names) + 24) as usize;
        for i in 0..count {
            let at = header(i);
            elf.sections.push(Section {
                name: elf.string(names_offset + elf.u32_at(at) as usize),
                flags: elf.u64_at(at + 8),
                offset: elf.u64_at(at + 24) as usize,
                size: elf.u64_at(at + 32) as usize,
                link: elf.u32_at(at + 40) as usize,
            });
        }
        elf
    }

    fn u16_at(&self, at: usize) -> u16 {
        u16::from_le_bytes(self.bytes[at..at + 2].try_into().unwrap())
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }

    fn u64_at(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.bytes[at..at + 8].try_into().unwrap())
    }

    fn string(&self, at: usize) -> String {
        let end = at + self.bytes[at..].iter().position(|&b| b == 0).unwrap();
        String::from_utf8(self.bytes[at..end].to_vec()).unwrap()
    }

    fn section(&self, name: &str) -> Option<(usize, &Section)> {
        self.sections.iter().enumerate().find(|(_, s)| s.name == name)
    }

    /// The symbols: name, type, section index.
    fn symbols(&self) -> Vec<(String, u8, u16)> {
        let (_, symtab) = self.section(".symtab").unwrap();
        let strings = self.sections[symtab.link].offset;
        (0..symtab.size / 24)
            .map(|i| {
                let at = symtab.offset + 24 * i;
                (self.string(strings + self.u32_at(at) as usize), self.bytes[at + 4] & 0xf, self.u16_at(at + 6))
            })
            .collect()
    }

    /// The relocations of the code: offset, type, symbol name.
    fn text_relocs(&self) -> Vec<(u64, u32, String)> {
        let (_, rela) = self.section(".rela.text").unwrap();
        let symbols = self.symbols();
        (0..rela.size / 24)
            .map(|i| {
                let at = rela.offset + 24 * i;
                let info = self.u64_at(at + 8);
                (self.u64_at(at), info as u32, symbols[(info >> 32) as usize].0.clone())
            })
            .collect()
    }
}

fn object(arch: Arch, high: RelocKind, low: RelocKind) -> Object {
    let reloc = |offset, kind, symbol: &str| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    let data = |name: &str, bytes: Vec<u8>| Data {
        name: name.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes,
        relocs: vec![],
    };
    Object {
        arch,
        os: Os::Linux,
        functions: vec![CompiledFunction {
            name: "counter_address".into(),
            linkage: Linkage::Export,
            code: vec![0; 24],
            relocs: vec![
                reloc(4, high, "counter"),
                reloc(8, low, "counter"),
                reloc(12, high, "elsewhere"),
                reloc(16, low, "elsewhere"),
            ],
            align: 4,
        }],
        data: vec![data("plain", vec![1; 8]), data("counter", vec![2; 16])],
    }
}

fn check(arch: Arch, high: RelocKind, low: RelocKind, numbers: (u32, u32)) {
    let obj = object(arch, high, low);
    let thread_locals: HashSet<String> = ["counter", "elsewhere"].map(String::from).into();
    let bytes = write_object_with(&obj, &thread_locals).unwrap();
    let elf = Elf::new(&bytes);

    let (tdata_index, tdata) = elf.section(".tdata").expect("a .tdata section");
    assert_eq!(tdata.flags, SHF_WRITE | SHF_ALLOC | SHF_TLS);
    assert_eq!(&bytes[tdata.offset..tdata.offset + tdata.size], [2; 16]);
    let (data_index, _) = elf.section(".data").unwrap();

    let symbols = elf.symbols();
    let symbol = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| (s.1, s.2 as usize)).unwrap();
    assert_eq!(symbol("counter"), (STT_TLS, tdata_index));
    assert_eq!(symbol("elsewhere"), (STT_TLS, 0), "a thread-local of another object");
    assert_eq!(symbol("plain"), (STT_OBJECT, data_index));

    let (high, low) = numbers;
    let want = [(4, high, "counter"), (8, low, "counter"), (12, high, "elsewhere"), (16, low, "elsewhere")];
    let got = elf.text_relocs();
    let got: Vec<(u64, u32, &str)> = got.iter().map(|(o, t, s)| (*o, *t, s.as_str())).collect();
    assert_eq!(got, want);
}

/// R_AARCH64_TLSLE_ADD_TPREL_HI12 and R_AARCH64_TLSLE_ADD_TPREL_LO12_NC.
#[test]
fn aarch64_local_exec() {
    check(Arch::Aarch64, RelocKind::A64TlsLeHi12, RelocKind::A64TlsLeLo12, (549, 551));
}

/// R_RISCV_TPREL_HI20 and R_RISCV_TPREL_LO12_I.
#[test]
fn riscv64_local_exec() {
    check(Arch::Riscv64, RelocKind::RvTprelHi20, RelocKind::RvTprelLo12I, (29, 30));
}

/// Without thread-locals the object has the sections it always had.
#[test]
fn no_tdata_without_thread_locals() {
    let mut obj = object(Arch::Aarch64, RelocKind::A64TlsLeHi12, RelocKind::A64TlsLeLo12);
    obj.functions[0].relocs.clear();
    let bytes = write_object(&obj).unwrap();
    let elf = Elf::new(&bytes);
    assert!(elf.section(".tdata").is_none());
    assert_eq!(bytes, write_object_with(&obj, &HashSet::new()).unwrap());
    let symbols = elf.symbols();
    assert!(symbols.iter().all(|s| s.1 != STT_TLS));
}
