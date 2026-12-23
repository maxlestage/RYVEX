//! The symbols the linker chooses, in the files of each system: two modules
//! that define the same names, linked in both orders by RYVEX and by the
//! linkers of LLVM. The table of the first module holds the address the
//! program has of each name; what is at that address tells whose definition
//! it is. The program for Linux runs too; those for Windows and macOS, which
//! this machine does not run, are read.

#[path = "../../ryvex-codegen/tests/common/macos.rs"]
mod support;

use ryvex_codegen::{Arch, Backend, Object, Os, elf, ld64, pe};
use ryvex_ir::{Module, parse, verify};
use ryvex_x64::{X64, win64};
use std::process::Command;
use support::{Linked, TempDir, have};

/// What the table of [`side_a`] starts with, which nothing else has.
const MARK: u64 = 0x7e57_ab1e_0f5e_4b01;

/// The names of the table, in its order.
const NAMES: [&str; 10] =
    ["pick", "first", "same", "strong_data", "first_data", "shared", "absent", "given", "inside", "other"];

/// The definitions of both sides: `k` is in each constant.
fn both(k: u32) -> String {
    format!(
        "weak fn @first() -> i32 {{\nb0:\n  v0:i32 = iconst {}\n  ret v0\n}}
once fn @same() -> i32 {{\nb0:\n  v0:i32 = iconst {}\n  ret v0\n}}
weak data @first_data align 8 = \"\\x{k:02x}first__\"
once data mut @shared align 8 = \"\\x{k:02x}shared_\"
",
        0x5a10_0000 + k,
        0x5a20_0000 + k
    )
}

fn module(text: &str) -> Module {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{m}"));
    m
}

/// The first module: weak definitions of what the second has strong ones
/// of, the table, and a program that runs what it names.
fn side_a() -> Module {
    let words: Vec<String> = NAMES.iter().enumerate().map(|(i, n)| format!("{}: @{n}", 8 * i + 8)).collect();
    let bytes: String =
        MARK.to_le_bytes().iter().map(|b| format!("\\x{b:02x}")).collect::<String>() + &"\\x00".repeat(8 * NAMES.len());
    module(&format!(
        "extern weak @absent
extern weak @given
weak alias @other = @mine
{}weak fn @pick() -> i32 {{
b0:
  v0:i32 = iconst {}
  ret v0
}}
fn @mine() -> i32 {{
b0:
  v0:i32 = iconst {}
  ret v0
}}
weak data @strong_data align 8 = \"\\x0astrong_\"
export data mut @table align 8 = \"{bytes}\" {{ {} }}
export fn @main() -> i32 {{
b0:
  v0:ptr = addr @absent
  v1:ptr = iconst 0
  v2:i8 = icmp ne v0, v1
  br v2, b1, b2
b1:
  call @absent()
  jump b2
b2:
  v3:ptr = addr @given
  v4:i8 = icmp ne v3, v1
  v17:i32 = zext v2
  br v4, b3, b4
b3:
  v5:i32 = call @given()
  jump b4
b4:
  v6:i32 = phi [b2: v17], [b3: v5]
  v7:i32 = call @pick()
  v8:i32 = call @first()
  v9:i32 = call @same()
  v10:i32 = call @other()
  v11:i32 = add v6, v7
  v12:i32 = add v8, v9
  v13:i32 = add v11, v12
  v14:i32 = add v13, v10
  v15:i32 = iconst 255
  v16:i32 = and v14, v15
  ret v16
}}
",
        both(0x0a),
        0x5a30_000a,
        0x5a40_000a,
        words.join(", ")
    ))
}

/// The second module: strong definitions, and other names of them.
fn side_b() -> Module {
    module(&format!(
        "export alias @inside = @strong_data+3
export alias @given = @gives
{}export fn @pick() -> i32 {{
b0:
  v0:i32 = iconst {}
  ret v0
}}
fn @gives() -> i32 {{
b0:
  v0:i32 = iconst {}
  ret v0
}}
export data @strong_data align 8 = \"\\x0bstrong_\"
",
        both(0x0b),
        0x5a30_000b,
        0x5a50_000b
    ))
}

/// Checks what is at the addresses of the table. `at` reads bytes at an
/// address of the program; `first` is the side given first to the linker.
fn check(what: &str, table: &[u64], at: &dyn Fn(u64) -> Vec<u8>, first: u8) {
    let address = |name: &str| table[NAMES.iter().position(|n| *n == name).unwrap()];
    // The constant of a function: `mov eax, k`, wherever it is in its code.
    let constant = |name: &str, base: u32| -> u8 {
        let code = at(address(name));
        let found = code.windows(4).find_map(|w| {
            let k = u32::from_le_bytes(w.try_into().unwrap());
            (k & !0xff == base).then_some(k as u8)
        });
        found.unwrap_or_else(|| panic!("{what}: @{name}: {code:x?}"))
    };
    assert_eq!(constant("pick", 0x5a30_0000), 0x0b, "{what}: the strong definition");
    assert_eq!(constant("first", 0x5a10_0000), first, "{what}: the first weak definition");
    assert_eq!(constant("same", 0x5a20_0000), first, "{what}");
    assert_eq!(constant("given", 0x5a50_0000), 0x0b, "{what}: a weak reference the other side defines");
    assert_eq!(constant("other", 0x5a40_0000), 0x0a, "{what}: another name");
    let bytes = |name: &str| at(address(name))[..8].to_vec();
    assert_eq!(bytes("strong_data"), b"\x0bstrong_", "{what}");
    assert_eq!(bytes("first_data")[0], first, "{what}");
    assert_eq!(bytes("shared")[0], first, "{what}");
    assert_eq!(address("inside"), address("strong_data") + 3, "{what}");
    assert_eq!(address("absent"), 0, "{what}: a weak reference nothing defines");
}

/// The addresses of the table in the bytes of a program.
fn table(file: &[u8]) -> Vec<u64> {
    let at = file.windows(8).position(|w| w == MARK.to_le_bytes()).expect("the table");
    let word = |i: usize| u64::from_le_bytes(file[at + 8 * i..][..8].try_into().unwrap());
    (1..=NAMES.len()).map(word).collect()
}

/// The two objects in one order: the side given first, and both.
fn orders(a: &Object, b: &Object) -> [(u8, [Object; 2]); 2] {
    [(0x0a, [a.clone(), b.clone()]), (0x0b, [b.clone(), a.clone()])]
}

/// The bytes at an address of an ELF executable.
fn elf_at(file: &[u8], addr: u64) -> Vec<u8> {
    let word = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap());
    let count = u16::from_le_bytes([file[56], file[57]]) as usize;
    let headers = word(32) as usize;
    let segment =
        (0..count).map(|i| headers + 56 * i).find(|&h| (word(h + 16)..word(h + 16) + word(h + 32)).contains(&addr));
    let h = segment.unwrap_or_else(|| panic!("{addr:#x} is in no segment"));
    let from = (word(h + 8) + addr - word(h + 16)) as usize;
    file[from..(from + 32).min(file.len())].to_vec()
}

#[test]
fn programs_for_linux() {
    let [a, b] = [side_a(), side_b()].map(|m| X64.compile(&m).unwrap());
    let dir = TempDir::new("weak-elf");
    let mut start = X64.compile(&Module::default()).unwrap();
    start.functions.push(ryvex_x64::start(true));
    for (first, objects) in orders(&a, &b) {
        let mut linked = vec![];
        let all = [start.clone(), objects[0].clone(), objects[1].clone()];
        linked.push(("RYVEX", elf::link_executable(&all, "_start").unwrap()));
        let everything = ryvex_codegen::linkopt::Options::all();
        linked.push(("RYVEX, all options", elf::link_executable_with(&all, "_start", Some(&everything)).unwrap().0));
        // The objects the executable keeps have their weak symbols and
        // their other names.
        let keep = ryvex_codegen::linkopt::Options { emit_relocs: true, ..Default::default() };
        let kept = elf::link_executable_with(&all, "_start", Some(&keep)).unwrap().0;
        linked
            .push(("RYVEX, all options, linked again", ryvex_codegen::linkopt::relink(&kept, &everything).unwrap().0));
        for linker in ["ld.bfd", "ld.gold", "ld.lld"].into_iter().filter(|l| have(l)) {
            let exe = dir.0.join(format!("{linker}-{first}"));
            let mut cmd = Command::new(linker);
            cmd.args(["-static", "-o"]).arg(&exe);
            for (i, o) in all.iter().enumerate() {
                let path = dir.0.join(format!("{linker}-{first}-{i}.o"));
                std::fs::write(&path, elf::write_object(o).unwrap()).unwrap();
                cmd.arg(path);
            }
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "{linker}: {}", String::from_utf8_lossy(&out.stderr));
            linked.push((linker, std::fs::read(&exe).unwrap()));
        }
        for (linker, file) in &linked {
            // The program does not read the table, which goes with what it
            // does not reach.
            if !linker.contains("all options") {
                check(linker, &table(file), &|addr| elf_at(file, addr), first);
            }
            if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
                use std::os::unix::fs::PermissionsExt;
                let exe = dir.0.join(format!("run-{first}-{}", linker.replace([' ', ','], "")));
                std::fs::write(&exe, file).unwrap();
                std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
                let status = loop {
                    match Command::new(&exe).status() {
                        // Another test forks while the file is written.
                        Err(e) if e.raw_os_error() == Some(26) => std::thread::yield_now(),
                        s => break s.unwrap(),
                    }
                };
                // given, pick, first, same, other.
                let want = (0x0b + 0x0b + 2 * u32::from(first) + 0x0a) as i32;
                assert_eq!(status.code(), Some(want), "{linker}, {first:#x} first");
            }
        }
    }
}

/// Two strong definitions of a name are refused, a strong one and those of
/// inline functions are not.
#[test]
fn a_name_has_one_strong_definition() {
    let one = |linkage: &str| {
        X64.compile(&module(&format!("{linkage} fn @twice() -> i32 {{ b0: v0:i32 = iconst 1 ret v0 }}"))).unwrap()
    };
    let main = X64.compile(&module("export fn @main() { b0: ret }")).unwrap();
    let e = elf::link_executable(&[main.clone(), one("export"), one("export")], "main").unwrap_err();
    assert!(e.0.contains("twice is defined twice"), "{}", e.0);
    for (a, b) in [("export", "weak"), ("weak", "export"), ("once", "export"), ("weak", "once"), ("once", "once")] {
        elf::link_executable(&[main.clone(), one(a), one(b)], "main").unwrap();
    }
}

#[test]
fn programs_for_windows() {
    let [a, b] = [side_a(), side_b()].map(|m| win64::compile(&m).unwrap());
    let dir = TempDir::new("weak-pe");
    for (first, objects) in orders(&a, &b) {
        let mut linked = vec![("RYVEX", pe::link_executable(&objects, "main").unwrap())];
        if have("lld-link") {
            let exe = dir.0.join(format!("{first}.exe"));
            let mut cmd = Command::new("lld-link");
            // Two weak definitions of a name are for the linkers of MinGW:
            // `link.exe` refuses them, those of clang too.
            cmd.arg("/lldmingw");
            cmd.args(["/nodefaultlib", "/subsystem:console", "/WX", "/entry:main", "/opt:noref", "/opt:noicf"]);
            cmd.arg(format!("/out:{}", exe.display()));
            for (i, o) in objects.iter().enumerate() {
                let path = dir.0.join(format!("{first}-{i}.obj"));
                std::fs::write(&path, ryvex_codegen::write_object(o).unwrap()).unwrap();
                cmd.arg(path);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            linked.push(("lld-link", std::fs::read(&exe).unwrap()));
        } else {
            eprintln!("no lld-link: only the linker of RYVEX");
        }
        for (linker, file) in &linked {
            let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
            let u16_at = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap()) as usize;
            let header = u32_at(0x3c) + 4;
            let base = u64::from_le_bytes(file[header + 20 + 24..][..8].try_into().unwrap());
            let sections = header + 20 + u16_at(header + 16);
            let at = |addr: u64| {
                let rva = (addr - base) as usize;
                let holds = |s: &usize| (u32_at(s + 12)..u32_at(s + 12) + u32_at(s + 16)).contains(&rva);
                let s = (0..u16_at(header + 2)).map(|i| sections + 40 * i).find(holds).expect("a section");
                let from = u32_at(s + 20) + rva - u32_at(s + 12);
                file[from..(from + 32).min(file.len())].to_vec()
            };
            check(linker, &table(file), &at, first);
        }
    }
}

#[test]
fn programs_for_macos() {
    if !support::have_linker() {
        eprintln!("no ld64.lld: skipped");
        return;
    }
    let [a, b] = [side_a(), side_b()].map(|m| X64.compile_for(&m, Os::Macos).unwrap());
    for (first, objects) in orders(&a, &b) {
        let files = objects.map(|o| ryvex_codegen::write_object(&o).unwrap());
        let exe = Linked::new(ld64::link_executable(Arch::X86_64, &files).unwrap());
        // The addresses of the symbols: those of data are written by the
        // loader, and a name nothing defines has none.
        let addresses: Vec<u64> = NAMES.iter().map(|n| exe.address(n).unwrap_or(0)).collect();
        let at = |addr: u64| {
            let s = exe.info.sections.iter().find(|s| (s.addr..s.addr + s.size).contains(&addr)).unwrap();
            exe.bytes(addr, (s.addr + s.size - addr).min(32) as usize).to_vec()
        };
        check("ld64.lld", &addresses, &at, first);
    }
}

/// Code of no fixed place: a shared library whose weak definitions the
/// program replaces or not, with symbols that may be absent, and the same
/// module in an executable of position. Linked by the C compiler of the
/// system.
#[test]
fn a_shared_library_and_a_program_of_position() {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !have("cc") {
        eprintln!("not x86-64 Linux, or no cc: skipped");
        return;
    }
    use ryvex_codegen::pic::{self, Model, Position};
    let library = module(
        "extern weak @hook
extern weak @datum
export alias @other = @fixed
weak data mut @number align 4 = \"\\x05\\x00\\x00\\x00\"
once data mut @shared align 4 = \"\\x06\\x00\\x00\\x00\"
weak fn @choice() -> i32 {
b0:
  v0:i32 = iconst 1
  ret v0
}
export fn @fixed() -> i32 {
b0:
  v0:i32 = iconst 2
  ret v0
}
export fn @sum() -> i32 {
b0:
  v0:i32 = call @choice()
  v1:ptr = addr @number
  v2:i32 = load v1
  v3:ptr = addr @shared
  v4:i32 = load v3
  v5:i32 = iconst 0
  v6:ptr = iconst 0
  v7:ptr = addr @hook
  v8:i8 = icmp ne v7, v6
  br v8, b1, b2
b1:
  v9:i32 = call @hook()
  jump b2
b2:
  v10:i32 = phi [b0: v5], [b1: v9]
  v11:ptr = addr @datum
  v12:i8 = icmp ne v11, v6
  br v12, b3, b4
b3:
  v13:i32 = load v11
  jump b4
b4:
  v14:i32 = phi [b2: v5], [b3: v13]
  v15:i32 = add v0, v2
  v16:i32 = add v15, v4
  v17:i32 = add v16, v10
  v18:i32 = add v17, v14
  ret v18
}
",
    );
    let program = "#include <stdio.h>
int sum(void), other(void), fixed(void), choice(void);
extern int shared, number;
#ifdef REPLACE
int choice(void) { return 10; }
int hook(void) { return 300; }
int number = 50, datum = 4000;
#endif
int main(void) {
    printf(\"%d %d %d\\n\", sum(), other() + (other == fixed), choice());
    shared++;
    number++;
    printf(\"%d\\n\", sum());
}
";
    let dir = TempDir::new("weak-pic");
    let path = |name: &str| dir.0.join(name).to_str().unwrap().to_string();
    std::fs::write(path("main.c"), program).unwrap();
    let cc = |args: &[&str]| {
        let out = Command::new("cc").args(args).output().unwrap();
        assert!(out.status.success(), "cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    for (model, name) in [(Model::Pic, "pic"), (Model::Pie, "pie")] {
        let object = || elf::write_object(&X64.compile(&library)?);
        let object = pic::with(Position::new(model, []), object).unwrap();
        let object_path = path(&format!("{name}.o"));
        std::fs::write(&object_path, object).unwrap();
        for (replace, want) in [(false, "12 3 1\n14\n"), (true, "4366 3 10\n4368\n")] {
            let exe = path(&format!("{name}-{replace}"));
            let define: &[&str] = if replace { &["-DREPLACE"] } else { &[] };
            if model == Model::Pic {
                let so = path("libweak.so");
                cc(&["-shared", "-Wl,-z,text", "-o", &so, &object_path]);
                let rpath = format!("-Wl,-rpath,{}", dir.0.display());
                cc(&[define, &["-o", &exe, &path("main.c"), &so, &rpath]].concat());
            } else {
                cc(&[define, &["-pie", "-fPIE", "-o", &exe, &path("main.c"), &object_path]].concat());
            }
            let out = Command::new(&exe).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{name}, replaced: {replace}");
        }
    }
}

/// What the module says is kept is in the program though nothing reaches
/// it, by the linker of RYVEX and by those of the system, asked to leave out
/// what nothing reaches; the rest is left out by those that do.
#[test]
fn what_is_kept_is_in_the_program() {
    // A linker that does not know the flag of a section it keeps
    // (`SHF_GNU_RETAIN`), as gold, is not asked.
    let text = |k: u8| {
        let bytes = |what: &str| format!("\"{what}-{k}-of-the-program\"");
        format!(
            "retain @kept
retain @constant
retain @named
retain @zeros
retain @code
data mut @kept = {}
data @constant = {}
data mut @named section \"records\" = {}
data @beside section \"records\" = {}
data mut @zeros align 8 = \"\" zeroes 64
fn @code() -> ptr {{ b0: v0:ptr = addr @reached ret v0 }}
data @reached = {}
",
            bytes("kept"),
            bytes("constant"),
            bytes("named"),
            bytes("beside"),
            bytes("reached"),
        )
    };
    // The program reads the section of its code between its two symbols.
    let codes = "retain @in_codes
fn @in_codes() section \"codes\" { b0: ret }
export fn @_start() -> i8 {
b0:
  v0:ptr = addr @__start_codes
  v1:ptr = addr @__stop_codes
  v2:i8 = icmp eq v0, v1
  ret v2
}";
    let start = module(&format!("{}\n{codes}", text(1)));
    let objects = [start, module(&text(2))].map(|m| X64.compile(&m).unwrap());
    let everything = ryvex_codegen::linkopt::Options::all();
    let keep = ryvex_codegen::linkopt::Options { emit_relocs: true, ..Default::default() };
    let kept = elf::link_executable_with(&objects, "_start", Some(&keep)).unwrap().0;
    let mut linked = vec![
        ("RYVEX", elf::link_executable_with(&objects, "_start", Some(&everything)).unwrap().0),
        ("RYVEX, linked again", ryvex_codegen::linkopt::relink(&kept, &everything).unwrap().0),
    ];
    let dir = TempDir::new("kept-elf");
    let paths: Vec<_> = (0..2).map(|i| dir.0.join(format!("{i}.o"))).collect();
    for (path, o) in paths.iter().zip(&objects) {
        let bytes = elf::write_object(o).unwrap();
        // The header tells the flag is that of GNU.
        assert_eq!(bytes[7], 3);
        std::fs::write(path, bytes).unwrap();
    }
    for linker in ["ld.bfd", "ld.lld"].into_iter().filter(|l| have(l)) {
        let exe = dir.0.join(linker);
        let out = Command::new(linker).args(["-static", "--gc-sections", "-o"]).arg(&exe).args(&paths).output();
        let out = out.unwrap();
        assert!(out.status.success(), "{linker}: {}", String::from_utf8_lossy(&out.stderr));
        linked.push((linker, std::fs::read(&exe).unwrap()));
    }
    for (linker, file) in &linked {
        let has = |what: &str| file.windows(what.len()).any(|w| w == what.as_bytes());
        for k in [1, 2] {
            for name in ["kept", "constant", "named", "reached"] {
                assert!(has(&format!("{name}-{k}-of-the-program")), "{linker}: {name} of {k}");
            }
        }
        assert!(has("in_codes"), "{linker}");
    }
}
