//! The fallback of the unwinding tables of Mach-O to DWARF: a frame no
//! compact encoding describes gets an FDE in `__TEXT,__eh_frame`, which
//! `llvm-dwarfdump` reads, and `ld64.lld` puts its offset in the encoding of
//! the function in `__unwind_info`. No test runs on macOS (this machine has
//! none): the tools of LLVM read the files.

#[path = "common/macos.rs"]
mod support;

use ryvex_codegen::macho_unwind::{self, HAS_LSDA, MODE_MASK};
use ryvex_codegen::unwind::{CallSite, Cfi, Pad, Unwind};
use ryvex_codegen::{Arch, CompiledFunction, Object, Os, ld64, macho};
use ryvex_ir::{Clause, Linkage};
use std::process::Command;
use support::{TempDir, have};

fn words(ws: &[u32]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Two functions: `@main`, whose frame has no compact encoding (x86-64:
/// `push rbx; sub rsp, 16`, without rbp; arm64: `stp x19, x30, [sp, #-16]!`,
/// without x29), with a personality and a landing pad; `@framed`, with the
/// frame pointer, which has one. Their code, their rules, the length of
/// `@main`.
fn object(arch: Arch) -> (Object, usize) {
    let (main, main_rules, framed, framed_rules) = match arch {
        Arch::X86_64 => (
            // push rbx; sub rsp, 16; xor eax, eax; add rsp, 16; pop rbx; ret
            vec![0x53, 0x48, 0x83, 0xec, 0x10, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3],
            vec![(1, Cfi::DefCfaOffset(16)), (1, Cfi::Saved(3, 16)), (5, Cfi::DefCfaOffset(32))],
            // push rbp; mov rbp, rsp; pop rbp; ret
            vec![0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3],
            vec![(1, Cfi::DefCfaOffset(16)), (1, Cfi::Saved(6, 16)), (4, Cfi::DefCfaRegister(6))],
        ),
        _ => (
            // stp x19, x30, [sp, #-16]!; mov w0, #0; ldp x19, x30, [sp], #16; ret
            words(&[0xa9bf_7bf3, 0x5280_0000, 0xa8c1_7bf3, 0xd65f_03c0]),
            vec![(4, Cfi::DefCfaOffset(16)), (4, Cfi::Saved(19, 16)), (4, Cfi::Saved(30, 8))],
            // stp x29, x30, [sp, #-16]!; mov x29, sp; ldp x29, x30, [sp], #16; ret
            words(&[0xa9bf_7bfd, 0x9100_03fd, 0xa8c1_7bfd, 0xd65f_03c0]),
            vec![
                (4, Cfi::DefCfaOffset(16)),
                (4, Cfi::Saved(29, 16)),
                (4, Cfi::Saved(30, 8)),
                (8, Cfi::DefCfaRegister(29)),
            ],
        ),
    };
    let length = main.len();
    let u = [
        Unwind {
            cfi: main_rules,
            // A call site over the body, to the landing pad at its end.
            calls: vec![CallSite { start: 5, end: 7, pad: Some(0) }],
            pads: vec![Pad {
                at: length as u32 - 1,
                cleanup: true,
                clauses: vec![Clause::Catch(Some("_ZTIi".into()))],
            }],
            personality: Some("__gxx_personality_v0".into()),
            types: vec![Some("_ZTIi".into())],
        },
        Unwind { cfi: framed_rules, ..Unwind::default() },
    ];
    let function = |name: &str, code: Vec<u8>| CompiledFunction {
        name: name.into(),
        linkage: Linkage::Export,
        code,
        relocs: vec![],
        align: 16,
        thumb: false,
    };
    let functions = vec![function("main", main), function("framed", framed)];
    let data = macho_unwind::tables(arch, &functions, &u).unwrap();
    (Object { arch, os: Os::Macos, functions, data, symbols: Default::default() }, length)
}

/// What `llvm-dwarfdump --eh-frame` reads in a file.
fn dwarfdump(dir: &TempDir, name: &str, file: &[u8]) -> String {
    let path = dir.0.join(name);
    std::fs::write(&path, file).unwrap();
    let out = Command::new("llvm-dwarfdump").arg("--eh-frame").arg(&path).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The rows of the table of the FDE: what the unwinder knows from each
/// place (its offset from the function).
fn rows(dump: &str) -> Vec<String> {
    let rows: Vec<(u64, &str)> = dump
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("0x")?.split_once(": CFA="))
        .map(|(at, rule)| (u64::from_str_radix(at, 16).unwrap(), rule))
        .collect();
    rows.iter().map(|(at, rule)| format!("{:#x}: CFA={rule}", at - rows[0].0)).collect()
}

#[test]
fn frames_without_compact_encoding_fall_back_to_dwarf() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let (obj, length) = object(arch);
        let file = macho::write_object(&obj).unwrap();
        let entries = support::compact_entries(&file);
        let dwarf = macho_unwind::dwarf_mode(arch).unwrap();
        let encodings: Vec<(&str, u32)> = entries.iter().map(|e| (e.function.as_str(), e.encoding)).collect();
        let framed = if arch == Arch::X86_64 { 0x0100_0000 } else { 0x0400_0000 };
        assert_eq!(encodings, [("_main", dwarf), ("_framed", framed)], "{}", arch.name());
        // The FDE, not the entry, names the personality and the data.
        assert!(entries.iter().all(|e| e.personality.is_none() && e.lsda.is_none()));
        // `@framed` unwinds by its encoding.
        support::check_unwinding(arch, "framed", &obj.functions[1].code, framed);
        if !have("llvm-dwarfdump") {
            continue;
        }
        let dir = TempDir::new(&format!("dwarf-{}", arch.name()));
        let dump = dwarfdump(&dir, "object.o", &file);
        assert!(dump.contains("Augmentation:          \"zPLR\""), "{dump}");
        // The personality `indirect | pcrel | sdata4` (0x9b, what
        // `.cfi_personality 155` writes), the data and the functions
        // `pcrel | sdata4` (0x1b). The field of the personality holds what
        // clang leaves in it: 4 on x86-64, 0 on arm64.
        let field = if arch == Arch::X86_64 { "04" } else { "00" };
        assert!(dump.contains(&format!("Augmentation data:     9B {field} 00 00 00 1B 1B")), "{dump}");
        assert_eq!(dump.matches(" FDE cie=").count(), 1, "{dump}");
        let want: &[&str] = match arch {
            Arch::X86_64 => &[
                "0x0: CFA=RSP+8: RIP=[CFA-8]",
                "0x1: CFA=RSP+16: RBX=[CFA-16], RIP=[CFA-8]",
                "0x5: CFA=RSP+32: RBX=[CFA-16], RIP=[CFA-8]",
            ],
            _ => &["0x0: CFA=WSP", "0x4: CFA=WSP+16: W19=[CFA-16], W30=[CFA-8]"],
        };
        assert_eq!(rows(&dump), want, "{dump}");
        if !support::have_linker() {
            continue;
        }
        let exe = support::Linked::new(ld64::link_executable(arch, &[file]).unwrap());
        let info = exe.unwind_info();
        let base = exe.image_base();
        let main = exe.address("main").unwrap();
        let encoding = info.encoding((main - base) as u32);
        assert_eq!(encoding & MODE_MASK, dwarf, "{encoding:#x}");
        assert_eq!(encoding & HAS_LSDA, 0, "{encoding:#x}");
        assert_eq!(info.encoding((exe.address("framed").unwrap() - base) as u32), framed);
        // The low 24 bits: the offset of the FDE of `@main` in `__eh_frame`,
        // whose function is `@main`, pointed at relative to its field.
        let eh_frame = exe.info.sections.iter().find(|s| s.name == "__eh_frame").expect("__eh_frame").addr;
        let fde = eh_frame + (encoding & 0x00ff_ffff) as u64;
        let pc = fde + 8;
        assert_eq!(pc.wrapping_add(exe.u32(pc) as i32 as i64 as u64), main);
        assert_eq!(exe.u32(pc + 4), length as u32);
        // The augmentation: 4 bytes, the data relative to their field, in
        // `__gcc_except_tab`.
        assert_eq!(exe.bytes(pc + 8, 1), [4]);
        let lsda = pc + 9;
        assert_eq!(exe.section_of(lsda.wrapping_add(exe.u32(lsda) as i32 as i64 as u64)), Some("__gcc_except_tab"));
        // Once linked, the tools find the function where it is.
        let dump = dwarfdump(&dir, "a.out", &exe.file);
        assert!(dump.contains(&format!("pc={main:08x}...{:08x}", main + length as u64)), "{dump}");
        assert_eq!(rows(&dump), want, "{dump}");
        // The personality through the global offset table, which the
        // loader fills with `___gxx_personality_v0`.
        let dir = TempDir::new(&format!("bind-{}", arch.name()));
        std::fs::write(dir.0.join("a.out"), &exe.file).unwrap();
        if have("llvm-objdump") {
            let out =
                Command::new("llvm-objdump").args(["--macho", "--bind"]).arg(dir.0.join("a.out")).output().unwrap();
            let binds = String::from_utf8_lossy(&out.stdout);
            let line =
                binds.lines().find(|l| l.ends_with("___gxx_personality_v0")).unwrap_or_else(|| panic!("{binds}"));
            assert!(line.contains("__got"), "{binds}");
            assert!(binds.lines().any(|l| l.contains("__got") && l.ends_with("__ZTIi")), "{binds}");
        }
    }
}
