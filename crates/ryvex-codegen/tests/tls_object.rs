//! Thread-local data in relocatable ELF objects: the `.tdata` and `.tbss`
//! sections, the type of the symbols and the numbers of the local-exec
//! relocations of AArch64, RISC-V, LoongArch and PowerPC, and of the other
//! models on x86-64, AArch64, RISC-V 64, LoongArch64 and PowerPC64
//! ([`ryvex_codegen::tls`]).

use ryvex_codegen::elf::{write_object, write_object_with};
use ryvex_codegen::{Arch, CodeReloc, CompiledFunction, Object, Os, RelocKind};
use ryvex_ir::{Data, Linkage};
use std::collections::HashSet;

const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_TLS: u64 = 0x400;
const STT_OBJECT: u8 = 1;
const STT_TLS: u8 = 6;

/// A section header: name, type, flags, offset, size, link.
struct Section {
    name: String,
    kind: u32,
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
                kind: elf.u32_at(at + 4),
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
        zeros: 0,
        section: None,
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
            thumb: false,
        }],
        data: vec![data("plain", vec![1; 8]), data("counter", vec![2; 16])],
        symbols: Default::default(),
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

/// R_LARCH_TLS_LE_HI20 and R_LARCH_TLS_LE_LO12.
#[test]
fn loongarch64_local_exec() {
    check(Arch::Loongarch64, RelocKind::LaTlsLeHi20, RelocKind::LaTlsLeLo12, (83, 84));
}

/// R_PPC64_TPREL16_HA and R_PPC64_TPREL16_LO.
#[test]
fn ppc64le_local_exec() {
    check(Arch::Ppc64le, RelocKind::PpcTprel16Ha, RelocKind::PpcTprel16Lo, (72, 70));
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

/// Thread-locals with what else comes after the sections every object has:
/// `.tdata` and its relocations keep their numbers, `.bss` and the sections
/// objects name follow. A thread-local with zeros after its bytes has them
/// in `.tdata`, relative addresses are written there as elsewhere, and one
/// that names a section is refused.
#[test]
fn thread_locals_with_reserved_zeros_and_named_sections() {
    use ryvex_ir::{Reloc, RelocForm};
    let mut obj = object(Arch::Aarch64, RelocKind::A64TlsLeHi12, RelocKind::A64TlsLeLo12);
    let extra = |name: &str, writable: bool, bytes: Vec<u8>, zeros: u64, section: Option<&str>| Data {
        name: name.into(),
        linkage: Linkage::Local,
        writable,
        align: 8,
        bytes,
        zeros,
        section: section.map(String::from),
        relocs: vec![],
    };
    obj.data.push(extra("zeros", true, vec![], 4096, None));
    obj.data.push(extra("named", false, vec![0; 8], 0, Some("relative_pointers")));
    obj.data.last_mut().unwrap().relocs =
        vec![Reloc { offset: 4, symbol: "plain".into(), addend: 2, form: RelocForm::Rel32 }];
    obj.data.push(extra("local_tail", true, vec![7; 8], 24, None));
    obj.data.last_mut().unwrap().relocs =
        vec![Reloc { offset: 0, symbol: "plain".into(), addend: 0, form: RelocForm::Rel32 }];
    let thread_locals: HashSet<String> = ["counter", "elsewhere", "local_tail"].map(String::from).into();
    let bytes = write_object_with(&obj, &thread_locals).unwrap();
    let elf = Elf::new(&bytes);
    let index = |name: &str| elf.section(name).unwrap_or_else(|| panic!("no {name}")).0;
    assert_eq!((index(".tdata"), index(".rela.tdata")), (10, 11));
    assert_eq!((index(".bss"), index("relative_pointers"), index(".relarelative_pointers")), (12, 13, 14));
    // `counter` (16 bytes), then `local_tail` with its zeros written out.
    let tdata = elf.section(".tdata").unwrap().1;
    assert_eq!(tdata.size, 16 + 8 + 24);
    assert_eq!(bytes[tdata.offset + 16..tdata.offset + tdata.size], [[7u8; 8].as_slice(), &[0; 24]].concat());
    let bss = elf.section(".bss").unwrap().1;
    assert_eq!((bss.size, bss.flags), (4096, SHF_WRITE | SHF_ALLOC));
    let symbols = elf.symbols();
    let symbol = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| (s.1, s.2 as usize)).unwrap();
    assert_eq!(symbol("local_tail"), (STT_TLS, 10));
    assert_eq!(symbol("zeros"), (STT_OBJECT, 12));
    assert_eq!(symbol("named"), (STT_OBJECT, 13));
    // R_AARCH64_PREL32 in `.rela.tdata` and in the relocations of the section.
    for (name, offset, addend) in [(".rela.tdata", 16, 0), (".relarelative_pointers", 4, 2)] {
        let rela = elf.section(name).unwrap().1;
        assert_eq!(rela.size, 24, "{name}");
        let info = elf.u64_at(rela.offset + 8);
        assert_eq!((elf.u64_at(rela.offset), info as u32), (offset, 261), "{name}");
        assert_eq!(symbols[(info >> 32) as usize].0, "plain", "{name}");
        assert_eq!(elf.u64_at(rela.offset + 16), addend, "{name}");
    }
    // Without the thread-locals, `.bss` takes the first number after the
    // sections every object has.
    let plain = Elf::new(&write_object(&obj).unwrap()).section(".bss").unwrap().0;
    assert_eq!(plain, 10);

    obj.data.push(extra("placed", true, vec![1; 8], 0, Some("somewhere")));
    let thread_locals: HashSet<String> = ["placed".to_string()].into();
    let e = write_object_with(&obj, &thread_locals).unwrap_err();
    assert!(e.0.contains("@placed: a thread-local object cannot be placed in the section \"somewhere\""), "{e}");
}

/// Thread-local variables named by their sections, as the frontends define
/// them ([`ryvex_codegen::tls::define`]), with no set given: `.tdata` and
/// its relocations keep their numbers, `.tbss` (of no bytes in the file)
/// follows `.bss`, the symbols are `STT_TLS`, those the object only reaches
/// through relocations of thread-local variables too.
#[test]
fn thread_locals_by_their_sections() {
    const SHT_NOBITS: u32 = 8;
    let reloc = |offset, kind, symbol: &str, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
    let data = |name: &str, bytes: Vec<u8>, zeros: u64| Data {
        name: name.into(),
        linkage: Linkage::Export,
        writable: false,
        align: 4,
        bytes,
        zeros,
        section: None,
        relocs: vec![],
    };
    let seven = ryvex_codegen::tls::define(data("seven", vec![7, 0, 0, 0], 0)).unwrap();
    let zero = ryvex_codegen::tls::define(data("zero", vec![0; 4], 4092)).unwrap();
    let obj = Object {
        arch: Arch::X86_64,
        os: Os::Linux,
        functions: vec![CompiledFunction {
            name: "f".into(),
            linkage: Linkage::Export,
            code: vec![0; 32],
            relocs: vec![
                reloc(4, RelocKind::X64TpOff32, "seven", 0),
                reloc(12, RelocKind::X64TpOff32, "zero", 0),
                reloc(20, RelocKind::X64GotTpOff, "elsewhere", -4),
                reloc(26, RelocKind::Call32, "plain_function", -4),
            ],
            align: 16,
            thumb: false,
        }],
        data: vec![data("plain", vec![0; 4], 0), seven, zero, data("zeros", vec![], 64)],
        symbols: Default::default(),
    };
    let bytes = write_object(&obj).unwrap();
    let elf = Elf::new(&bytes);
    let index = |name: &str| elf.section(name).unwrap_or_else(|| panic!("no {name}")).0;
    assert_eq!((index(".tdata"), index(".rela.tdata"), index(".tbss")), (10, 11, 12));
    let tdata = elf.section(".tdata").unwrap().1;
    assert_eq!(
        (tdata.flags, &bytes[tdata.offset..tdata.offset + tdata.size]),
        (SHF_WRITE | SHF_ALLOC | SHF_TLS, &[7, 0, 0, 0][..])
    );
    let tbss = elf.section(".tbss").unwrap().1;
    assert_eq!((tbss.kind, tbss.flags, tbss.size), (SHT_NOBITS, SHF_WRITE | SHF_ALLOC | SHF_TLS, 4096));
    let symbols = elf.symbols();
    let symbol = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| (s.1, s.2 as usize)).unwrap();
    assert_eq!(symbol("seven"), (STT_TLS, 10));
    assert_eq!(symbol("zero"), (STT_TLS, 12));
    assert_eq!(symbol("elsewhere"), (STT_TLS, 0));
    assert_eq!(symbol("plain_function").0, 0);
    assert_eq!(symbol("plain").0, STT_OBJECT);
    // R_X86_64_TPOFF32, R_X86_64_GOTTPOFF, R_X86_64_PLT32.
    let got: Vec<(u64, u32)> = elf.text_relocs().iter().map(|r| (r.0, r.1)).collect();
    assert_eq!(got, [(4, 23), (12, 23), (20, 22), (26, 4)]);
    // A thread-local variable placed in another section is refused.
    let placed = Data { section: Some(".data.mine".into()), ..data("placed", vec![1], 0) };
    assert!(ryvex_codegen::tls::define(placed).unwrap_err().contains(".data.mine"));
}

/// The relocations of the other models of thread-local variables, as the
/// functions of the backends have them ([`ryvex_codegen::tls`]): their
/// numbers, as clang's objects have them. The instructions of a descriptor
/// on RISC-V name the label of its `auipc`, one for the three.
#[test]
fn the_relocations_of_each_model() {
    use RelocKind::*;
    use ryvex_codegen::tls::Reloc::*;
    let cases: [(Arch, &[(RelocKind, u32)]); 5] = [
        (Arch::X86_64, &[(X64TpOff32, 23), (X64GotTpOff, 22), (X64TlsGd, 19), (X64TlsLd, 20), (X64DtpOff32, 21)]),
        (
            Arch::Aarch64,
            &[
                (A64TlsIePage21, 541),
                (A64TlsIeLo12, 542),
                (A64TlsDescPage21, 562),
                (A64TlsDescLo12, 563),
                (A64TlsDescAddLo12, 564),
                (A64TlsDescCall, 569),
            ],
        ),
        (
            Arch::Riscv64,
            &[
                (RvTlsGotHi20, 21),
                (RvTlsGdHi20, 22),
                (RvTlsDescHi20, 62),
                (RvTlsDescLoadLo12, 63),
                (RvTlsDescAddLo12, 64),
                (RvTlsDescCall, 65),
            ],
        ),
        (Arch::Loongarch64, &[(Tls(LaIeHi20), 87), (Tls(LaIeLo12), 88), (Tls(LaLdHi20), 95), (Tls(LaGdHi20), 97)]),
        (
            Arch::Ppc64le,
            &[
                (Tls(PpcTls), 67),
                (Tls(PpcGdLo), 80),
                (Tls(PpcGdHa), 82),
                (Tls(PpcLdLo), 84),
                (Tls(PpcLdHa), 86),
                (Tls(PpcDtprelLo), 75),
                (Tls(PpcDtprelHa), 77),
                (Tls(PpcIeLo), 88),
                (Tls(PpcIeHa), 90),
                (Tls(PpcGdCall), 107),
                (Tls(PpcLdCall), 108),
            ],
        ),
    ];
    for (arch, kinds) in cases {
        let relocs = kinds
            .iter()
            .enumerate()
            .map(|(i, &(kind, _))| {
                // On RISC-V, the `auipc` of the descriptor is at 4.
                let addend = if kind.names_auipc() { 4 } else { 0 };
                CodeReloc { offset: 4 * i as u32, kind, symbol: "v".into(), addend }
            })
            .collect();
        let f = CompiledFunction {
            name: "f".into(),
            linkage: Linkage::Local,
            code: vec![0; 64],
            relocs,
            align: 4,
            thumb: false,
        };
        let bytes = write_object(&Object {
            arch,
            os: Os::Linux,
            functions: vec![f],
            data: vec![],
            symbols: Default::default(),
        })
        .unwrap();
        let elf = Elf::new(&bytes);
        let got: Vec<(u32, String)> = elf.text_relocs().into_iter().map(|r| (r.1, r.2)).collect();
        let want: Vec<(u32, String)> = kinds
            .iter()
            .map(|&(kind, n)| (n, if kind.names_auipc() { ".Lpcrel_0_4".to_string() } else { "v".to_string() }))
            .collect();
        assert_eq!(got, want, "{arch:?}");
        assert!(kinds.iter().all(|k| k.0.is_thread_local() != k.0.names_auipc()));
        let symbols = elf.symbols();
        assert_eq!(symbols.iter().filter(|s| s.0.starts_with(".Lpcrel")).count(), (arch == Arch::Riscv64) as usize);
        assert!(symbols.iter().any(|s| s.0 == "v" && s.1 == STT_TLS && s.2 == 0), "{arch:?}");
    }
}
