//! Whole files of assembly (`tests/files/NAME.s`): the object of each one,
//! written as text, is the one of `NAME.MACHINE.txt`, which was compared
//! with that of GNU as. `RYVEX_ASM_WRITE=1` writes these texts again.

use ryvex_asm::Machine;
use ryvex_asm::file::{Options, assemble, text};
use ryvex_asm::object::{Object, Place};
use std::fmt::Write;
use std::path::{Path, PathBuf};

fn files() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/files")
}

fn object(machine: Machine, source: &str, options: &Options) -> Result<Object, String> {
    assemble(machine, source, "x.s", options)
        .map_err(|faults| faults.iter().map(|f| f.to_string()).collect::<Vec<_>>().join("\n"))
}

/// An object as a text: its sections with their bytes and relocations, and
/// its symbols.
fn dump(o: &Object) -> String {
    let mut out = String::new();
    let place = |p: Place| match p {
        Place::Section(i) => format!("{}#{i}", o.sections[i].name),
        other => format!("{other:?}").to_lowercase(),
    };
    for (i, s) in o.sections.iter().enumerate() {
        if s.size == 0 && s.name.starts_with(['.']) && i < 3 {
            continue;
        }
        write!(out, "{}#{i}: kind {} flags {:#x} entry {} align {}", s.name, s.kind, s.flags, s.entry, s.align)
            .unwrap();
        writeln!(out, " size {} group {:?}", s.size, s.group.map(|g| &o.symbols[o.groups[g].symbol].name)).unwrap();
        for (i, line) in s.bytes.chunks(32).enumerate() {
            let hex: String = line.iter().map(|b| format!("{b:02x}")).collect();
            writeln!(out, "  {:4x} {hex}", 32 * i).unwrap();
        }
        for r in &s.relocs {
            let to = r.symbol.map_or("none".to_string(), |n| match &o.symbols[n] {
                x if x.name.is_empty() => place(x.place),
                x => x.name.clone(),
            });
            writeln!(out, "  {:4x} reloc {} {to} {:+}", r.offset, r.kind, r.addend).unwrap();
        }
    }
    for s in o.symbols.iter().filter(|s| !s.name.is_empty()) {
        write!(out, "{}: {} {:#x} size {}", s.name, place(s.place), s.value, s.size).unwrap();
        writeln!(out, " binding {} kind {} other {}", s.binding, s.kind, s.other).unwrap();
    }
    out
}

fn check(machine: Machine, names: &[&str]) {
    for name in names {
        let source = std::fs::read(files().join(format!("{name}.s"))).unwrap();
        let object = object(machine, &text(&source), &Options::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
        // What is written is what is read.
        let bytes = object.write().unwrap();
        let mut again = Object::read(&bytes, machine).unwrap();
        again.write().unwrap();
        again.symbols.retain(|s| s.kind != 3);
        assert_eq!(again.sections.len(), object.sections.len(), "{name}");
        let ours = dump(&object);
        let path = files().join(format!("{name}.{machine:?}.txt").to_lowercase());
        if std::env::var_os("RYVEX_ASM_WRITE").is_some() {
            std::fs::write(&path, &ours).unwrap();
        }
        let wanted = std::fs::read_to_string(&path).unwrap();
        for (i, (a, b)) in ours.lines().zip(wanted.lines()).enumerate() {
            assert_eq!(a, b, "{name}, line {} of the object", i + 1);
        }
        assert_eq!(ours.len(), wanted.len(), "{name}");
    }
}

#[test]
fn files_of_x86_64() {
    check(
        Machine::X86_64,
        &["avx512", "relocs", "code", "data", "macros", "frames", "nops", "quoted", "half", "system", "names"],
    );
}

#[test]
fn files_of_aarch64() {
    check(Machine::Aarch64, &["aarch64", "extensions"]);
}

#[test]
fn files_of_i686() {
    check(Machine::I686, &["i686"]);
}

/// What is told of a mistake: its line and what it is about.
#[test]
fn mistakes() {
    let mut wrong = vec![];
    for (source, wanted) in [
        ("\n frobnicate %rax", "x.s:2: \"frobnicate %rax\": the instruction frobnicate is not known"),
        (" nop\n .frobnicate 1", "x.s:2: \".frobnicate 1\": the directive .frobnicate is not known"),
        ("# 7 \"other.S\"\n .long 1 +", "other.S:7: \".long 1 +\""),
        (".reloc 0, R_386_32, a", "the relocation R_386_32 is not known"),
        (".reloc 9, R_X86_64_32, a", "a relocation out of its section"),
        (".reloc a, R_X86_64_32, a\n.data\na:", "the place of a relocation is not in this section"),
        ("rex64 movq %rax, %rbx", "rex64 is known alone or before a call"),
        ("vpaddq %zmm1, %zmm2, %zmm3{z}", "{z} without a mask"),
        ("vpaddq (%rax){1to4}, %zmm2, %zmm3", "{1to4} is not what this instruction reads"),
        ("vpaddq (%rax), %zmm2, %zmm3{%k0}", "{%k0} is no mask"),
        ("vaesenc %zmm1, %zmm2, %zmm3{%k1}", "operands that this instruction does not take"),
        ("vpermq $1, %xmm1, %xmm2{%k1}", "operands that this instruction does not take"),
        ("vaddpd {rn-sae}, %zmm1, %zmm2, %zmm3", "vaddpd"),
        ("{evex} addl %eax, %eax", "{evex} before addl"),
        (" jmp .Lnone", "x.s:1: the label .Lnone is not defined"),
        (" jmp 1f", "the label 1 is not defined"),
        ("a:\na:", "x.s:2: \"a:\": the symbol a is defined twice"),
        ("a:\n.set a, 1", "the symbol a is defined twice"),
        (".long i\n.set i, 1\n.set i, 2", "the symbol i is given several values after it is used"),
        (".long a - b", "the symbol b is taken away and is not defined"),
        (".text\na:\n.data\nb:\n.quad 1\n.long a * 2", "addresses that are not in one section"),
        (".text\na: nop\n.data\n.byte a@GOTPCREL", "GOTPCREL of a cannot be written there"),
        (".data\n.byte 256", "does not fit 1 byte"),
        (".data\n.balign 3", "an alignment that is not a power of two"),
        (".bss\n.long 1", "bytes in the section .bss, which has none"),
        (".bss\nnop", "an instruction in a section without bytes"),
        (".section .x, \"aq\"", "the flag 'q' of a section is not known"),
        (".section .x, \"a\", @mine", "the kind \"mine\" of a section is not known"),
        (".section .x, \"a\"\n.long 1\n.section .x, \"aw\", @progbits", "the section .x had other flags before"),
        (".popsection", "no .pushsection before it"),
        (".if 1\nnop", "an .if without its .endif"),
        (".macro m\nnop", ".endm is missing"),
        (".endif", ".endif"),
        (".endm", ".endm"),
        (".macro m a\n.endm\nm 1, 2", "m 1, 2"),
        (".macro m a:req\n.endm\nm", "a"),
        (".macro m\nm\n.endm\nm", "deep"),
        (".skip x\n.data\nx:", "a number is wanted"),
        (".org 4\nnop\n.org 2", "the place 0x2 is before this one, 0x5"),
        (".cfi_startproc", ".cfi_endproc"),
        (".cfi_offset 6, -16", ".cfi_startproc"),
        (".cfi_startproc\n.cfi_restore_state\n.cfi_endproc", ".cfi_remember_state"),
        (".error \"stop here\"", "stop here"),
        (".include \"not-there.inc\"", "not-there.inc"),
        (".incbin \"not-there.bin\"", "not-there.bin"),
        (".code8", "the directive .code8 is not known"),
        (".altmacro", "the directive .altmacro is not known"),
        (".local a\n.long a", "the symbol a is local and is not defined"),
        ("/* no end", "comment"),
        (".ascii \"no end", "string"),
        ("jecxz a\n.skip 200\na:", "a label too far away"),
        (".hidden a b", "is no name of a symbol"),
        ("\"a#1\": nop", "the name \"a#1\" is not supported for a symbol"),
        ("\"\": nop", "the name \"\" is not supported for a symbol"),
        ("\"a b\": nop\n\"a b\": nop", "x.s:2: \"\\\"a b\\\": nop\": the symbol a b is defined twice"),
        ("jmp \"a b\"@HERE", "the relocation of a b@HERE is not known"),
        (".intel_syntax noprefix\nmov eax, [\"a--b\"]", "is not supported in the syntax of Intel"),
    ] {
        let said = object(Machine::X86_64, source, &Options::default()).err();
        let said = said.unwrap_or_else(|| "taken".into());
        if !said.contains(wanted) {
            wrong.push(format!("{source}\n  {said}\n  wanted: {wanted}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for (source, wanted) in [
        ("ldr x0, [x1, #:got_lo12:a", "no address"),
        ("ldr w0, [x1, #:got_lo12:a]", "got_lo12 of a cannot be written there"),
        ("ldp x0, x1, [x2, #:lo12:a]", "operands that this instruction does not take"),
        ("ldr x0, [x1, #:lo12:a]!", "operands that this instruction does not take"),
        ("add x0, x0, #:dtprel_hi12:a", "operands that this instruction does not take"),
        ("add x0, x0, #:tprel_lo12:a, lsl #12", "operands that this instruction does not take"),
        ("movk x0, #:abs_g1_s:a", "operands that this instruction does not take"),
        ("movz w0, #:abs_g2:a", "operands that this instruction does not take"),
        ("adrp x0, :here:a", "the relocation :here:a is not known"),
        ("mov x0, #1f - 0f\n0: .skip 65536\n1:", "a number that does not fit the instruction"),
        (".unreq a", "no .req gave this name"),
        // A comment starts with `#` at the start of a line alone.
        ("nop; #5", "\"#5\" is no statement"),
        ("nop; #a", "\"#a\" is no statement"),
        (".reloc 0, R_X86_64_PC32, a", "the relocation R_X86_64_PC32 is not known"),
        ("ld1b {z0.b}, p0/z, [x0]", "ld1b"),
        ("cbz x0, 1f\n.skip 1 << 20\n1:", "a label too far away"),
    ] {
        let said = object(Machine::Aarch64, source, &Options::default()).err().unwrap_or_else(|| "taken".into());
        assert!(said.contains(wanted), "{source}\n  {said}\n  wanted: {wanted}");
    }
    // Several mistakes are told together.
    let said = object(Machine::X86_64, "one\nnop\ntwo", &Options::default()).unwrap_err();
    assert_eq!(said.lines().count(), 2, "{said}");
}

/// The options of the command line, and the files that a file names.
#[test]
fn options_and_included_files() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("files");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("some.inc"), ".byte SIZE\n.ifdef SIZE\n.byte 2\n.endif\n").unwrap();
    std::fs::write(dir.join("some.bin"), [0u8, 1, 0xfe, 0xff]).unwrap();
    let options =
        Options { include: vec![dir], symbols: vec![("SIZE".into(), 7)], noexecstack: true, ..Options::default() };
    let source =
        ".data\n.include \"some.inc\"\n.incbin \"some.bin\"\n.incbin \"some.bin\", 2\n.incbin \"some.bin\", 1, 2";
    let object = object(Machine::X86_64, source, &options).unwrap();
    let data = object.sections.iter().find(|s| s.name == ".data").unwrap();
    assert_eq!(data.bytes, [7, 2, 0, 1, 0xfe, 0xff, 0xfe, 0xff, 1, 0xfe]);
    let stack = object.sections.iter().find(|s| s.name == ".note.GNU-stack").expect("asked by the options");
    assert_eq!(stack.flags, 0);
}

/// Two parts of a unit: each uses what the other defines, and a section of
/// both is one.
#[test]
fn parts_of_a_unit() {
    let part = |machine, text: &str, part| {
        let options = Options { part, ..Options::default() };
        let read = assemble(machine, text, "x.s", &options);
        read.unwrap_or_else(|f| panic!("{}", f.iter().map(|f| f.to_string()).collect::<Vec<_>>().join("\n")))
    };
    let first = ".globl f\nf: jmp mine\n.weak g, none\n.hidden h\n.globl other\n.set other, h + 1\n.symver g, g@@V2\n\
                 .data\n.byte 1\n.section .own, \"a\"\n.long 1";
    let second = "nop\nmine: jmp f\n.globl g, h\ng: h: ret\n.data\n.balign 4\n.long 0\n.Lhere: .long .Lhere, other\n\
                  .symver nobody, nobody@V1\n.section .own, \"aw\"\n.long 2";
    for machine in [Machine::X86_64, Machine::I686] {
        let mut whole = part(machine, first, true);
        whole.join(part(machine, second, true)).unwrap();
        whole.finish().unwrap();
        let symbol = |name: &str| {
            let found: Vec<_> = whole.symbols.iter().filter(|s| s.name == name).collect();
            assert_eq!(found.len(), 1, "{name}");
            (found[0].place, found[0].value, found[0].binding, found[0].other)
        };
        let text = Place::Section(0);
        assert_eq!(symbol("f"), (text, 0, 1, 0));
        assert_eq!(symbol("mine"), (text, 6, 0, 0));
        assert_eq!(symbol("g"), (text, 11, 2, 0));
        assert_eq!(symbol("g@@V2"), (text, 11, 2, 0));
        assert_eq!(symbol("h"), (text, 11, 1, 2));
        assert_eq!(symbol("other"), (text, 12, 1, 0));
        assert!(!whole.symbols.iter().any(|s| s.name.starts_with("nobody")));
        assert_eq!(whole.sections.iter().filter(|s| s.name == ".own").count(), 2, "of other flags");
        let data = whole.sections.iter().find(|s| s.name == ".data").unwrap();
        assert_eq!((data.size, data.align, data.relocs.len()), (16, 4, 2));
        let near = &data.relocs[0];
        assert_eq!(near.offset, 8);
        let held = i64::from(data.bytes[8]);
        assert_eq!((near.addend, held), if machine == Machine::I686 { (0, 8) } else { (8, 0) });
        whole.write().unwrap();
    }
    let said = |a: &str, b: &str| {
        let mut whole = part(Machine::X86_64, a, true);
        whole.join(part(Machine::X86_64, b, true)).and_then(|()| whole.finish()).unwrap_err()
    };
    assert_eq!(said("f: ret", "f: ret"), "the symbol f is defined twice");
    assert!(said(".globl a\n.set a, b\n", "call a").contains("a is another name of b"));
}
