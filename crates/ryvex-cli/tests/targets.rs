//! `ryvex ir` for the targets whose bytes are not in the order of this
//! host: `run`, `opt` and `build` follow `--target` at every level of the
//! optimizer. The executables run under qemu, when it is installed.
//!
//! And `ryvex ir build` for LLVM IR: the triple of a module names the
//! architecture and the system it is built for.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The low byte of the 16 bits at offset 2 of eight bytes: 3 where the
/// least significant byte comes first, 4 where it comes last.
const PROGRAM: &str = r#"
data @k align 8 = "\x01\x02\x03\x04\x05\x06\x07\x08"

export fn @main() -> i32 {
b0:
  v0:ptr = addr @k
  v1:i16 = load v0+2
  v2:i32 = zext v1
  v3:i32 = iconst 255
  v4:i32 = and v2, v3
  ret v4
}
"#;

/// The targets, with what the program returns on each.
const TARGETS: [(&str, i32); 7] =
    [("x86_64", 3), ("aarch64", 3), ("mips64el", 3), ("mips64", 4), ("s390x", 4), ("ppc64", 4), ("sparc64", 4)];

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `ryvex ir ARGS` in `dir`: its standard output and its exit code.
fn ryvex(dir: &Path, args: &[&str]) -> (String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).arg("ir").args(args).current_dir(dir).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

/// The exit code of an executable of `target`, or `None` when nothing runs
/// it here.
fn execute(dir: &Path, exe: &str, target: &str) -> Option<i32> {
    let host = std::env::consts::ARCH == target;
    let qemu = format!("qemu-{target}");
    if !host && !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
        return None;
    }
    let mut cmd = if host { Command::new(dir.join(exe)) } else { Command::new(&qemu) };
    if !host {
        cmd.arg(dir.join(exe));
    }
    Some(cmd.output().unwrap().status.code().expect("the program ends"))
}

/// Checks `file` with every command, on every target: `want` gives what it
/// returns there.
fn check(dir: &Path, file: &str, want: impl Fn(i32) -> i32) -> usize {
    let mut ran = 0;
    for (target, code) in TARGETS {
        let code = want(code);
        for level in ["-O0", "-O1", "-O2"] {
            let (_, got) = ryvex(dir, &["run", file, "--target", target, level]);
            assert_eq!(got, Some(code), "ir run {file} --target {target} {level}");
            let exe = format!("{file}-{target}{level}");
            let (_, built) = ryvex(dir, &["build", file, "--target", target, level, "-o", &exe]);
            assert_eq!(built, Some(0), "ir build {file} --target {target} {level}");
            if let Some(got) = execute(dir, &exe, target) {
                assert_eq!(got, code, "{file} built for {target} at {level}");
                ran += 1;
            }
        }
    }
    ran
}

#[test]
fn run_opt_and_build_follow_the_byte_order_of_the_target() {
    let dir = TempDir::new("byte-order");
    std::fs::write(dir.0.join("k.ry-ir"), PROGRAM).unwrap();
    let ran = check(&dir.0, "k.ry-ir", |code| code);
    assert!(ran > 0, "no executable ran");
    // The optimizer reads the constant bytes as the target does.
    for (target, code) in TARGETS {
        let (text, status) = ryvex(&dir.0, &["opt", "k.ry-ir", "--target", target]);
        assert_eq!(status, Some(0));
        assert!(text.contains(&format!("v0:i32 = iconst {code}\n  ret v0")), "{target}: {text}");
    }
    // Without a target, the order is this host's.
    let host = if cfg!(target_endian = "big") { 4 } else { 3 };
    for level in ["-O0", "-O2"] {
        assert_eq!(ryvex(&dir.0, &["run", "k.ry-ir", level]).1, Some(host));
    }
}

/// The memory of a WebAssembly module is little-endian on every target:
/// the program, compiled to a module, returns 3 everywhere.
#[test]
fn webassembly_keeps_its_byte_order() {
    let dir = TempDir::new("wasm-byte-order");
    std::fs::write(dir.0.join("k.ry-ir"), PROGRAM).unwrap();
    // As written: the optimizer would leave a constant and no load.
    let (_, built) = ryvex(&dir.0, &["build", "k.ry-ir", "--target", "wasm32", "-O0", "-o", "k.wasm"]);
    assert_eq!(built, Some(0));
    let ran = check(&dir.0, "k.wasm", |_| 3);
    assert!(ran > 0, "no executable ran");
}

/// A Java program is compiled for every target, its data in the byte
/// order of each: what it writes and its status are those of `java`.
#[test]
fn java_follows_the_byte_order_of_the_target() {
    let tool = |name: &str| {
        let mut c = Command::new(name);
        c.env_remove("JAVA_TOOL_OPTIONS").env_remove("_JAVA_OPTIONS").env_remove("JDK_JAVA_OPTIONS");
        c
    };
    if !["javac", "java"].iter().all(|t| tool(t).arg("-version").output().is_ok_and(|o| o.status.success())) {
        eprintln!("java on the targets: skipped, javac and java are needed");
        return;
    }
    let dir = TempDir::new("java-byte-order");
    let text = "public class Hello {
        static final long[] TABLE = {0x0102030405060708L, -2};
        static char[] letters = {'h', '\\u00e9', 'l'};
        public static void main(String[] args) {
            StringBuilder b = new StringBuilder();
            for (char c : letters) b.append(c);
            System.out.println(b + \" \" + TABLE[0] + \" \" + (short) TABLE[0] + \" \" + \"n\\u00e9\".hashCode() + \" \" + 1.5f + \" \"
                + Double.doubleToLongBits(0.1) + \" \" + new int[] {7}[0] + \" \" + Integer.valueOf(300));
            System.exit(41);
        }
    }";
    std::fs::write(dir.0.join("Hello.java"), text).unwrap();
    assert!(tool("javac").args(["-encoding", "UTF-8", "Hello.java"]).current_dir(&dir.0).status().unwrap().success());
    let java =
        tool("java").args(["-Dstdout.encoding=UTF-8", "-cp", ".", "Hello"]).current_dir(&dir.0).output().unwrap();
    let want = (String::from_utf8_lossy(&java.stdout).into_owned(), Some(41));
    assert_eq!(java.status.code(), want.1);
    let mut ran = 0;
    for (target, _) in TARGETS {
        assert_eq!(ryvex(&dir.0, &["run", "Hello.class", "--target", target]), want, "ir run for {target}");
        let exe = format!("hello-{target}");
        let (_, built) = ryvex(&dir.0, &["build", "Hello.class", "--target", target, "--heap", "4m", "-o", &exe]);
        assert_eq!(built, Some(0), "ir build for {target}");
        let host = std::env::consts::ARCH == target;
        let qemu = format!("qemu-{target}");
        if !host && !Command::new(&qemu).arg("--version").output().is_ok_and(|o| o.status.success()) {
            continue;
        }
        let out = if host {
            Command::new(dir.0.join(&exe)).output()
        } else {
            Command::new(&qemu).arg(dir.0.join(&exe)).output()
        };
        let out = out.unwrap();
        assert_eq!((String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code()), want, "built for {target}");
        ran += 1;
    }
    assert!(ran > 0, "no executable ran");
}

/// Windows on ARM64 from the IR, from WebAssembly and from Java: PE32+
/// executables and COFF objects for the machine 0xAA64, which nothing here
/// runs.
#[test]
fn windows_on_arm64_from_every_input() {
    let dir = TempDir::new("windows-arm64");
    std::fs::write(dir.0.join("k.ry-ir"), PROGRAM).unwrap();
    let read = |name: &str| std::fs::read(dir.0.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let machine = |exe: &[u8]| {
        let pe = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
        (exe[..2].to_vec(), exe[pe..pe + 6].to_vec())
    };
    let pe = (b"MZ".to_vec(), b"PE\0\0\x64\xaa".to_vec());
    assert_eq!(ryvex(&dir.0, &["build", "k.ry-ir", "--target", "aarch64-windows"]).1, Some(0));
    assert_eq!(machine(&read("k.exe")), pe);
    assert_eq!(ryvex(&dir.0, &["build", "k.ry-ir", "--target", "aarch64-pc-windows-msvc", "--object"]).1, Some(0));
    assert_eq!(read("k.obj")[..2], [0x64, 0xaa]);
    assert_eq!(ryvex(&dir.0, &["build", "k.ry-ir", "--target", "wasm32", "-o", "k.wasm"]).1, Some(0));
    assert_eq!(ryvex(&dir.0, &["build", "k.wasm", "--target", "aarch64-windows", "-o", "w.exe"]).1, Some(0));
    let wasm = read("w.exe");
    assert_eq!(machine(&wasm), pe);
    assert!(wasm.windows(12).any(|w| w == b"kernel32.dll"), "the system of WebAssembly is that of Windows");
    let javac = || {
        let mut c = Command::new("javac");
        c.env_remove("JAVA_TOOL_OPTIONS").env_remove("_JAVA_OPTIONS").env_remove("JDK_JAVA_OPTIONS");
        c
    };
    let javac = javac().arg("-version").output().is_ok_and(|o| o.status.success()).then_some(javac);
    let Some(javac) = javac else {
        eprintln!("Java for Windows on ARM64: skipped, javac is needed");
        return;
    };
    std::fs::write(
        dir.0.join("Hi.java"),
        "public class Hi { public static void main(String[] a) { System.exit(3); } }",
    )
    .unwrap();
    assert!(javac().arg("Hi.java").current_dir(&dir.0).status().unwrap().success());
    let built = ryvex(&dir.0, &["build", "Hi.class", "--target", "aarch64-windows", "--heap", "4m", "-o", "hi.exe"]);
    assert_eq!(built.1, Some(0));
    assert_eq!(machine(&read("hi.exe")), pe);
}

/// A module of LLVM IR that prints with the C library.
fn llvm_module(triple: Option<&str>) -> String {
    let triple = triple.map(|t| format!("target triple = \"{t}\"\n")).unwrap_or_default();
    format!(
        "{triple}@text = private constant [6 x i8] c\"hello\\00\"
declare i32 @puts(ptr)
define i32 @main() {{
  %r = call i32 @puts(ptr @text)
  ret i32 7
}}
"
    )
}

/// `ryvex ir build ARGS` in `dir`: what it says, when it succeeds.
fn build(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_ryvex")).args(["ir", "build"]).args(args).current_dir(dir).output();
    let out = out.unwrap();
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() { Ok(said) } else { Err(said) }
}

/// The exceptions of Microsoft in LLVM IR: a program with `__try` is linked
/// with msvcrt.dll, and runs where wine is; one of the C++ library is an
/// object for the linker of its compiler, or refused with these words.
#[test]
fn llvm_ir_with_the_exceptions_of_microsoft() {
    let dir = TempDir::new("microsoft");
    let write = |name: &str, personality: &str, handler: &str| {
        let text = format!(
            "target triple = \"x86_64-pc-windows-msvc\"
@text = private constant [7 x i8] c\"caught\\00\"
declare i32 @puts(ptr)
declare i32 @{personality}(...)
define internal void @fault(ptr %p) noinline {{
  store volatile i32 1, ptr %p
  ret void
}}
define i32 @main() personality ptr @{personality} {{
  invoke void @fault(ptr null) to label %done unwind label %s
s:
  %c = catchswitch within none [label %h] unwind to caller
h:
  %p = catchpad within %c [{handler}]
  catchret from %p to label %caught
caught:
  %n = call i32 @puts(ptr @text)
  br label %done
done:
  %r = phi i32 [ 1, %0 ], [ 0, %caught ]
  ret i32 %r
}}
"
        );
        std::fs::write(dir.0.join(name), text).unwrap();
    };
    write("try.ll", "__C_specific_handler", "ptr null");
    let said = build(&dir.0, &["try.ll"]).unwrap();
    assert!(said.contains("try.exe (x86_64-windows, linked by RYVEX with msvcrt.dll)"), "{said}");
    match Command::new("wine").arg("try.exe").current_dir(&dir.0).env("WINEDEBUG", "-all").env_remove("TMPDIR").output()
    {
        Ok(out) => {
            assert_eq!((String::from_utf8_lossy(&out.stdout).trim(), out.status.code()), ("caught", Some(0)), "{out:?}")
        }
        Err(e) => eprintln!("no wine ({e}): the program is not run"),
    }
    write("cpp.ll", "__CxxFrameHandler3", "ptr null, i32 64, ptr null");
    build(&dir.0, &["cpp.ll", "--object"]).unwrap();
    std::fs::write(
        dir.0.join("throw.ll"),
        std::fs::read_to_string(dir.0.join("cpp.ll")).unwrap().replace("@puts", "@__std_terminate"),
    )
    .unwrap();
    let refused = build(&dir.0, &["throw.ll"]).unwrap_err();
    assert!(refused.contains("__std_terminate") && refused.contains("is built with --object"), "{refused}");
}

/// LLVM IR is built for the system its triple names, or the one `--target`
/// names: a Windows program is linked by RYVEX with msvcrt.dll, objects are
/// written for macOS (and programs where `ld64.lld` is installed), and
/// objects for every Linux architecture.
#[test]
fn llvm_ir_is_built_for_the_system_of_its_triple() {
    let dir = TempDir::new("llvm");
    let write = |name: &str, triple: Option<&str>| std::fs::write(dir.0.join(name), llvm_module(triple)).unwrap();
    let read = |name: &str| std::fs::read(dir.0.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let contains = |bytes: &[u8], text: &str| bytes.windows(text.len()).any(|w| w == text.as_bytes());

    // Windows: by the triple, and by --target for a module that has none.
    write("hello.ll", Some("x86_64-pc-windows-msvc"));
    write("plain.ll", None);
    for (file, args) in [("hello", &["hello.ll"][..]), ("plain", &["plain.ll", "--target", "x86_64-windows"])] {
        let said = build(&dir.0, args).unwrap();
        assert!(said.contains(&format!("{file}.exe (x86_64-windows, linked by RYVEX with msvcrt.dll)")), "{said}");
        let exe = read(&format!("{file}.exe"));
        assert!(exe.starts_with(b"MZ") && contains(&exe, "msvcrt.dll") && contains(&exe, "puts"), "{file}.exe");
    }
    build(&dir.0, &["hello.ll", "--object"]).unwrap();
    assert_eq!(read("hello.obj")[..2], [0x64, 0x86], "a COFF object for x86-64");
    // The conventions of a module are those of its triple.
    let refused = build(&dir.0, &["hello.ll", "--target", "x86_64-linux", "--object"]).unwrap_err();
    assert!(refused.contains("its calling conventions are not those of x86_64-linux"), "{refused}");
    // Windows on ARM64: a PE32+ for ARM64 linked by RYVEX, a COFF object of
    // ARM64.
    write("arm.ll", Some("aarch64-pc-windows-msvc"));
    let said = build(&dir.0, &["arm.ll"]).unwrap();
    assert!(said.contains("arm.exe (aarch64-windows, linked by RYVEX with msvcrt.dll)"), "{said}");
    let exe = read("arm.exe");
    let pe = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
    assert_eq!(exe[pe..pe + 6], *b"PE\0\0\x64\xaa", "a PE for ARM64");
    assert!(contains(&exe, "msvcrt.dll") && contains(&exe, "puts"), "arm.exe");
    build(&dir.0, &["arm.ll", "--object"]).unwrap();
    assert_eq!(read("arm.obj")[..2], [0x64, 0xaa], "a COFF object for ARM64");

    // macOS: objects, and programs where the linker is installed. Nothing
    // here runs them.
    let linker = Command::new("ld64.lld").arg("--version").output().is_ok();
    for (triple, target, cpu) in
        [("arm64-apple-macosx14.0.0", "aarch64-macos", 12), ("x86_64-apple-macosx14.0.0", "x86_64-macos", 7)]
    {
        write("mac.ll", Some(triple));
        let said = build(&dir.0, &["mac.ll", "--object", "-o", "mac.o"]).unwrap();
        assert!(said.contains(&format!("({target})")), "{said}");
        let object = read("mac.o");
        assert_eq!(object[..5], [0xcf, 0xfa, 0xed, 0xfe, cpu], "a Mach-O object for {target}");
        assert!(contains(&object, "_puts"), "{target}");
        if linker {
            let said = build(&dir.0, &["mac.ll"]).unwrap();
            assert!(said.contains(&format!("mac ({target}, linked by ld64.lld)")), "{said}");
            let program = read("mac");
            assert_eq!((&program[..4], program[12]), (&[0xcf, 0xfa, 0xed, 0xfe][..], 2), "MH_EXECUTE for {target}");
        } else {
            eprintln!("no ld64.lld: no program is linked for {target}");
        }
    }

    // Linux: the machine and the byte order of the object.
    for (triple, machine, big) in [
        ("x86_64-unknown-linux-gnu", 62, false),
        ("aarch64-unknown-linux-gnu", 183, false),
        ("riscv64-unknown-linux-gnu", 243, false),
        ("loongarch64-unknown-linux-gnu", 258, false),
        ("powerpc64le-unknown-linux-gnu", 21, false),
        ("mips64el-unknown-linux-gnuabi64", 8, false),
        ("mips64-unknown-linux-gnuabi64", 8, true),
        ("s390x-unknown-linux-gnu", 22, true),
        ("i686-unknown-linux-gnu", 3, false),
        ("riscv32-unknown-linux-gnu", 243, false),
        ("armv7-unknown-linux-gnueabihf", 40, false),
    ] {
        write("linux.ll", Some(triple));
        build(&dir.0, &["linux.ll", "--object", "-o", "linux.o"]).unwrap_or_else(|e| panic!("{triple}: {e}"));
        let object = read("linux.o");
        let field = [object[18], object[19]];
        let found = if big { u16::from_be_bytes(field) } else { u16::from_le_bytes(field) };
        // ELFCLASS32 for the three machines of 32-bit pointers.
        let class = if matches!(machine, 3 | 40) || triple.starts_with("riscv32") { 1 } else { 2 };
        assert_eq!(
            (&object[..4], object[4], object[5], found),
            (&b"\x7fELF"[..], class, 1 + big as u8, machine),
            "{triple}"
        );
    }
}

/// i686: `run`, `opt` and `build` with 32-bit pointers, ELF32 executables
/// that run under qemu-i386; LLVM IR is
/// imported for it, WebAssembly is refused.
#[test]
fn i686_has_pointers_of_32_bits() {
    let dir = TempDir::new("i686");
    // A `ptr` stored over 8 bytes of ones takes 4 of them; 2^32 - 1 + 1
    // wraps to 0.
    let text = "export fn @main() -> i32 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst -1
  store v1, v0
  v2:ptr = iconst 4294967295
  v3:ptr = iconst 1
  v4:ptr = add v2, v3
  store v4, v0
  v5:i64 = load v0
  v6:i64 = iconst 32
  v7:i64 = lshr v5, v6
  v8:i32 = trunc v7
  v9:i64 = bitcast v4
  v10:i32 = trunc v9
  v11:i32 = iconst 7
  v12:i32 = and v8, v11
  v13:i32 = add v12, v10
  ret v13
}
";
    std::fs::write(dir.0.join("p.ry-ir"), text).unwrap();
    let qemu = Command::new("qemu-i386").arg("-version").output().is_ok_and(|o| o.status.success());
    for level in ["-O0", "-O1", "-O2"] {
        assert_eq!(ryvex(&dir.0, &["run", "p.ry-ir", "--target", "i686", level]).1, Some(7), "run {level}");
        assert_eq!(ryvex(&dir.0, &["run", "p.ry-ir", "--target", "x86_64", level]).1, Some(1), "run {level}");
        let exe = format!("p{level}");
        assert_eq!(ryvex(&dir.0, &["build", "p.ry-ir", "--target", "i686", level, "-o", &exe]).1, Some(0));
        let bytes = std::fs::read(dir.0.join(&exe)).unwrap();
        // ELFCLASS32, EM_386.
        assert_eq!((bytes[4], u16::from_le_bytes([bytes[18], bytes[19]])), (1, 3));
        if qemu {
            let out = Command::new("qemu-i386").arg(dir.0.join(&exe)).output().unwrap();
            assert_eq!(out.status.code(), Some(7), "built at {level}");
        }
    }
    let (text, status) = ryvex(&dir.0, &["opt", "p.ry-ir", "--target", "i686"]);
    assert_eq!(status, Some(0));
    // The sum of the two addresses is folded modulo 2^32.
    assert!(!text.contains("4294967296"), "{text}");
    llvm_ir_and_other_languages(&dir.0, "i686-unknown-linux-gnu", "i686");
}

/// LLVM IR is imported for a target of 32-bit pointers: a `ptr` turned into
/// an `i64` has nothing in its high half. WebAssembly is refused for it, with
/// the reason.
fn llvm_ir_and_other_languages(dir: &Path, triple: &str, arch: &str) {
    let text = format!(
        "target triple = \"{triple}\"
define i32 @main() {{
  %p = alloca i64
  store i64 7, ptr %p
  %a = ptrtoint ptr %p to i64
  %b = lshr i64 %a, 32
  %c = trunc i64 %b to i32
  %v = load i32, ptr %p
  %r = add i32 %v, %c
  ret i32 %r
}}
"
    );
    std::fs::write(dir.join("m.ll"), text).unwrap();
    for level in ["-O0", "-O2"] {
        assert_eq!(ryvex(dir, &["run", "m.ll", level]).1, Some(7), "{arch} {level}");
    }
    build(dir, &["m.ll", "--object", "-o", "m.o"]).unwrap();
    // A program is linked by a cross linker, not by the C compiler of the
    // host, with the C library of the target where there is one.
    match build(dir, &["m.ll", "-o", "m"]) {
        Ok(said) => {
            assert!(said.contains("linked by a cross linker"), "{said}");
            let root = std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into());
            let (library, qemu) = match arch {
                "i686" => ("i686-linux-gnu", "qemu-i386"),
                "armv7" => ("arm-linux-gnueabihf", "qemu-arm"),
                _ => ("riscv32-linux-gnu", "qemu-riscv32"),
            };
            let system = Path::new(&root).join("usr").join(library);
            match Command::new(qemu).arg("-L").arg(system).arg(dir.join("m")).status() {
                Ok(status) => assert_eq!(status.code(), Some(7), "{arch}"),
                Err(e) => eprintln!("{arch}: {qemu}: {e}: not run"),
            }
        }
        Err(said) => assert!(said.contains(&format!("linking for {arch}-linux")), "{said}"),
    }
    std::fs::write(dir.join("w.wasm"), b"\0asm\x01\0\0\0").unwrap();
    let said = build(dir, &["w.wasm", "--target", arch]).unwrap_err();
    assert!(said.contains(&format!("a WebAssembly module is not imported for {arch}")), "{said}");
}

/// riscv32: `run`, `opt` and `build` with 32-bit pointers, ELF32 executables
/// that run under qemu-riscv32; LLVM IR is
/// imported for it, WebAssembly is refused.
#[test]
fn riscv32_has_pointers_of_32_bits() {
    let dir = TempDir::new("riscv32");
    // A `ptr` stored over 8 bytes of ones takes 4 of them; 2^32 - 1 + 1
    // wraps to 0.
    let text = "export fn @main() -> i32 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst -1
  store v1, v0
  v2:ptr = iconst 4294967295
  v3:ptr = iconst 1
  v4:ptr = add v2, v3
  store v4, v0
  v5:i64 = load v0
  v6:i64 = iconst 32
  v7:i64 = lshr v5, v6
  v8:i32 = trunc v7
  v9:i64 = bitcast v4
  v10:i32 = trunc v9
  v11:i32 = iconst 7
  v12:i32 = and v8, v11
  v13:i32 = add v12, v10
  ret v13
}
";
    std::fs::write(dir.0.join("p.ry-ir"), text).unwrap();
    let qemu = Command::new("qemu-riscv32").arg("-version").output().is_ok_and(|o| o.status.success());
    for level in ["-O0", "-O1", "-O2"] {
        assert_eq!(ryvex(&dir.0, &["run", "p.ry-ir", "--target", "riscv32", level]).1, Some(7), "run {level}");
        assert_eq!(ryvex(&dir.0, &["run", "p.ry-ir", "--target", "x86_64", level]).1, Some(1), "run {level}");
        let exe = format!("p{level}");
        assert_eq!(ryvex(&dir.0, &["build", "p.ry-ir", "--target", "riscv32", level, "-o", &exe]).1, Some(0));
        let bytes = std::fs::read(dir.0.join(&exe)).unwrap();
        // ELFCLASS32, EM_RISCV, the double-float ABI and the instructions of
        // 16 bits.
        assert_eq!((bytes[4], u16::from_le_bytes([bytes[18], bytes[19]])), (1, 243));
        assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), 5);
        if qemu {
            let out = Command::new("qemu-riscv32").arg(dir.0.join(&exe)).output().unwrap();
            assert_eq!(out.status.code(), Some(7), "built at {level}");
        }
    }
    let (text, status) = ryvex(&dir.0, &["opt", "p.ry-ir", "--target", "riscv32"]);
    assert_eq!(status, Some(0));
    // The sum of the two addresses is folded modulo 2^32.
    assert!(!text.contains("4294967296"), "{text}");
    llvm_ir_and_other_languages(&dir.0, "riscv32-unknown-linux-gnu", "riscv32");
}

/// armv7: `run`, `opt` and `build` with 32-bit pointers, ELF32 executables
/// that run under qemu-arm; LLVM IR is
/// imported for it, WebAssembly is refused.
#[test]
fn armv7_has_pointers_of_32_bits() {
    let dir = TempDir::new("armv7");
    // A `ptr` stored over 8 bytes of ones takes 4 of them; 2^32 - 1 + 1
    // wraps to 0.
    let text = "export fn @main() -> i32 {
b0:
  v0:ptr = slot 8, 8
  v1:i64 = iconst -1
  store v1, v0
  v2:ptr = iconst 4294967295
  v3:ptr = iconst 1
  v4:ptr = add v2, v3
  store v4, v0
  v5:i64 = load v0
  v6:i64 = iconst 32
  v7:i64 = lshr v5, v6
  v8:i32 = trunc v7
  v9:i64 = bitcast v4
  v10:i32 = trunc v9
  v11:i32 = iconst 7
  v12:i32 = and v8, v11
  v13:i32 = add v12, v10
  ret v13
}
";
    std::fs::write(dir.0.join("p.ry-ir"), text).unwrap();
    let qemu = Command::new("qemu-arm").arg("-version").output().is_ok_and(|o| o.status.success());
    for level in ["-O0", "-O1", "-O2"] {
        assert_eq!(ryvex(&dir.0, &["run", "p.ry-ir", "--target", "armv7", level]).1, Some(7), "run {level}");
        assert_eq!(ryvex(&dir.0, &["run", "p.ry-ir", "--target", "x86_64", level]).1, Some(1), "run {level}");
        let exe = format!("p{level}");
        assert_eq!(ryvex(&dir.0, &["build", "p.ry-ir", "--target", "armv7", level, "-o", &exe]).1, Some(0));
        let bytes = std::fs::read(dir.0.join(&exe)).unwrap();
        // ELFCLASS32, EM_ARM, version 5 of the EABI with hard floats.
        assert_eq!((bytes[4], u16::from_le_bytes([bytes[18], bytes[19]])), (1, 40));
        assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), 0x0500_0400);
        if qemu {
            let out = Command::new("qemu-arm").arg(dir.0.join(&exe)).output().unwrap();
            assert_eq!(out.status.code(), Some(7), "built at {level}");
        }
    }
    let (text, status) = ryvex(&dir.0, &["opt", "p.ry-ir", "--target", "armv7"]);
    assert_eq!(status, Some(0));
    // The sum of the two addresses is folded modulo 2^32.
    assert!(!text.contains("4294967296"), "{text}");
    llvm_ir_and_other_languages(&dir.0, "armv7-unknown-linux-gnueabihf", "armv7");
}

/// The static constructors and destructors of LLVM IR for Linux: `ryvex ir
/// build` keeps their addresses in the sections of their priorities, where
/// the C library finds them, as clang writes them (`.init_array.101`,
/// `.fini_array.300`); what runs the module without a C library (`run`,
/// the JIT) gets a `main` that calls them.
#[test]
fn llvm_ir_constructors_for_linux() {
    let dir = TempDir::new("llvm-structors");
    let text = r#"target triple = "x86_64-unknown-linux-gnu"
@x = internal global i32 0
@llvm.global_ctors = appending global [2 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @two, ptr null }, { i32, ptr, ptr } { i32 101, ptr @one, ptr null }]
@llvm.global_dtors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 300, ptr @end, ptr null }]
define internal void @digit(i32 %d) {
  %v = load i32, ptr @x
  %t = mul i32 %v, 10
  %n = add i32 %t, %d
  store i32 %n, ptr @x
  ret void
}
define internal void @one() {
  call void @digit(i32 1)
  ret void
}
define internal void @two() {
  call void @digit(i32 2)
  ret void
}
define internal void @end() {
  store i32 0, ptr @x
  ret void
}
define i32 @main() {
  %v = load i32, ptr @x
  ret i32 %v
}
"#;
    std::fs::write(dir.0.join("s.ll"), text).unwrap();
    for level in ["-O0", "-O2"] {
        assert_eq!(ryvex(&dir.0, &["run", "s.ll", level]).1, Some(12), "run {level}");
    }
    let (printed, status) = ryvex(&dir.0, &["print", "s.ll"]);
    assert_eq!(status, Some(0));
    assert!(printed.contains("call @end()") && !printed.contains("init_array"), "{printed}");
    build(&dir.0, &["s.ll", "--object", "-o", "s.o"]).unwrap();
    let object = std::fs::read(dir.0.join("s.o")).unwrap();
    for section in [".init_array.101\0", ".init_array\0", ".fini_array.300\0"] {
        assert!(object.windows(section.len()).any(|w| w == section.as_bytes()), "{section}");
    }
    if std::env::consts::ARCH == "x86_64" && Command::new("cc").arg("--version").output().is_ok() {
        let said = build(&dir.0, &["s.ll", "-o", "s"]).unwrap();
        assert!(said.contains("linked by cc"), "{said}");
        assert_eq!(execute(&dir.0, "s", "x86_64"), Some(12));
    }
}

/// A constant copied from phi to phi all along a function: what follows its
/// copies takes no more of the stack for it.
#[test]
fn a_constant_through_thousands_of_phis() {
    const N: usize = 20_000;
    let dir = TempDir::new("phis");
    let mut text = String::from("export fn @main() -> i32 {\nb0:\n  v0:i32 = iconst 3\n  jump b1\n");
    for i in 1..=N {
        text += &format!("b{i}:\n  v{i}:i32 = phi [b{0}: v{0}]\n  jump b{1}\n", i - 1, i + 1);
    }
    text += &format!("b{}:\n  ret v{N}\n}}\n", N + 1);
    std::fs::write(dir.0.join("p.ry-ir"), text).unwrap();
    for (target, _) in TARGETS {
        assert_eq!(ryvex(&dir.0, &["build", "p.ry-ir", "-O0", "--target", target, "-o", "p"]).1, Some(0), "{target}");
        if let Some(code) = execute(&dir.0, "p", target) {
            assert_eq!(code, 3, "{target}");
        }
    }
}
