//! `-g` on LLVM IR (`ryvex ir build`) and on C++ (`ryvex c++`): the debugging
//! information the front-end wrote in the IR, in the DWARF of RYVEX.
//!
//! The programs of `ir_debug/` are read by clang++ (each one installed among
//! `clang++` and `clang++-18`, whose LLVM IR says the variables with records
//! and with calls of intrinsics) and built by RYVEX:
//!
//! - `shapes.cpp`, of two files: GDB stops on lines and on functions, gives
//!   the backtrace, the parameters, the variables of the blocks, the
//!   globals and the types, the same as for the program clang++ builds at
//!   `-O0 -g`. On x86-64, AArch64, RISC-V 64 and i686, at `-O0` and `-O2`,
//!   `llvm-dwarfdump --verify` reads the objects without a complaint, and
//!   the lines of both files are in the table;
//! - `probes.cpp`, which says what its variables hold at each of its calls
//!   of `probe`: whoever optimizes it, clang++, RYVEX or both, GDB prints
//!   that or `<optimized out>`, never another value;
//! - `names.cpp`: the names that `using namespace`, `using` and the other
//!   names of namespaces bring in the unit and in a function;
//! - the code (`.text`) is the same with `-g` and without, but for the
//!   values that `narrow` keeps for a debugger, as in C.
//!
//! `weigh.rs` and `scaled.swift` are read by rustc and swiftc: the frames,
//! the parameters and the variables.
//!
//! Modules written by hand need no clang: damaged information, none, a kept
//! object without information, functions inlined.
//!
//! A tool that is not installed skips its part, with a message.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const RYVEX: &str = env!("CARGO_BIN_EXE_ryvex");

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ir-debug-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        for file in ["shapes.h", "shapes.cpp", "probes.cpp", "names.cpp", "scaled.swift", "weigh.rs"] {
            std::fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ir_debug").join(file), p.join(file))
                .unwrap();
        }
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn installed(tool: &str) -> bool {
    let known = Command::new(tool).arg("--version").stdin(Stdio::null()).output().is_ok_and(|o| o.status.success());
    if !known {
        eprintln!("{tool} is missing: skipped");
    }
    known
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// Runs a command that must succeed, and gives what it printed.
fn run(dir: &Path, words: &str) -> String {
    let mut words = words.split_whitespace();
    let out = Command::new(words.next().unwrap()).args(words).current_dir(dir).stdin(Stdio::null()).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    text(&out)
}

fn ryvex(dir: &Path, words: &str) -> String {
    run(dir, &format!("{RYVEX} {words}"))
}

fn section(file: &Path, name: &str) -> Option<Vec<u8>> {
    ryvex_codegen::elf::section(&std::fs::read(file).unwrap(), name).unwrap().map(<[u8]>::to_vec)
}

fn verify(file: &Path) {
    if installed("llvm-dwarfdump") {
        let out = Command::new("llvm-dwarfdump").arg("--verify").arg(file).output().unwrap();
        assert!(out.status.success() && text(&out).contains("No errors."), "{}: {}", file.display(), text(&out));
    }
}

/// What GDB prints of the commands; none (said) where it cannot run a
/// program.
fn gdb(program: &Path, commands: &str) -> Option<String> {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !installed("gdb") {
        return None;
    }
    let script = program.with_extension("gdb");
    std::fs::write(&script, format!("set pagination off\nset width 0\nset debuginfod enabled off\n{commands}"))
        .unwrap();
    let mut child = Command::new("gdb")
        .args(["-batch", "-nx", "-x"])
        .args([&script, program])
        .current_dir(program.parent().unwrap())
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(program.with_extension("out")).unwrap())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..1200 {
        if child.try_wait().unwrap().is_some() {
            let out = std::fs::read_to_string(program.with_extension("out")).unwrap();
            if !out.contains("\nBreakpoint 1, ") && !out.contains("exited") {
                eprintln!("gdb cannot trace a process here: skipped\n{out}");
                return None;
            }
            return Some(out);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("gdb did not finish on {}", program.display());
}

/// The versions of clang++ installed here.
fn clangs() -> Vec<&'static str> {
    ["clang++", "clang++-18"].into_iter().filter(|c| installed(c)).collect()
}

/// Two of the lines GDB printed after a command `echo NAME`.
fn after<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let from = out.split(&format!("[{name}]\n")).nth(1).unwrap_or_else(|| panic!("no [{name}] in\n{out}"));
    from.split("\n[").next().unwrap().lines().collect()
}

const SHAPES: &str = "\
break add
break shapes.h:28
break shapes.cpp:16
break shapes.cpp:62
run
echo [add]\\n
bt
info args
echo [up]\\n
up
p nums
p ok
echo [end]\\n
continue
echo [block]\\n
p m
echo [end]\\n
continue
echo [square]\\n
bt
p *this
next
next
echo [area]\\n
info locals
echo [end]\\n
continue
echo [box]\\n
bt
info locals
echo [end]\\n
delete 2
break shapes.cpp:66
continue
echo [main]\\n
info locals
p shape
p geo::Shape::count
p label
p table
p sizeof(table)
p box.sum()
p p.norm()
p fact::calls
whatis p
whatis total
whatis nums
whatis shape
ptype box
ptype shape
ptype square
ptype geo::Color
echo [end]\\n
next
next
";

/// The addresses, which are those of each program, taken out; and what
/// the directory of a header, which RYVEX writes whole.
fn plain(line: &str, dir: &Path) -> String {
    let line = line.replace(&format!("{}/", dir.display()), "");
    let mut out = String::new();
    let mut rest = &line[..];
    while let Some(at) = rest.find("0x") {
        out.push_str(&rest[..at]);
        out.push('X');
        rest = rest[at + 2..].trim_start_matches(|c: char| c.is_ascii_hexdigit());
    }
    out + rest
}

#[test]
fn a_debugger_shows_the_same_as_for_clang() {
    let dir = TempDir::new("shapes");
    let dir = &dir.0;
    for clang in clangs() {
        let flags = "-g -O0 -fno-pie -fno-rtti";
        run(dir, &format!("{clang} {flags} -S -emit-llvm shapes.cpp -o shapes.ll"));
        ryvex(dir, "ir build shapes.ll -g -O0 -o ours");
        run(dir, &format!("{clang} {flags} -no-pie shapes.cpp -o theirs"));
        verify(&dir.join("ours"));
        let Some(ours) = gdb(&dir.join("ours"), SHAPES) else { return };
        assert!(
            after(&ours, "add")[0].starts_with("#0  add (a=3, b=@0x") && ours.contains("4, 5, 6"),
            "{clang}: {ours}"
        );
        let theirs = gdb(&dir.join("theirs"), SHAPES).unwrap();
        for part in ["add", "up", "block", "square", "area", "box", "main"] {
            let lines = |out: &str| -> Vec<String> { after(out, part).into_iter().map(|l| plain(l, dir)).collect() };
            assert_eq!(lines(&ours), lines(&theirs), "{clang}: {part}\n{ours}\n{theirs}");
        }
    }
}

const NAMES: &str = "\
break names.cpp:21
run
echo [inner]\\n
print far
print close
print twice(4)
print other::far
print sizeof(Box)
ptype Box
whatis b
echo [end]\\n
up
echo [main]\\n
print far
print close
print other::twice(3)
print Box
echo [end]\\n
continue
";

/// The names of namespaces, as with clang; not those of a function in
/// another.
#[test]
fn the_names_of_namespaces() {
    let dir = &TempDir::new("names").0;
    for clang in clangs() {
        for level in ["-O0", "-O2"] {
            run(dir, &format!("{clang} -g -O0 -fno-pie -S -emit-llvm names.cpp -o names.ll"));
            ryvex(dir, &format!("ir build names.ll -g {level} -o ours"));
            verify(&dir.join("ours"));
        }
        ryvex(dir, "ir build names.ll -g -O0 -o ours");
        let Some(ours) = gdb(&dir.join("ours"), NAMES) else { return };
        run(dir, &format!("{clang} -g -O0 -fno-pie -no-pie names.cpp -o theirs"));
        let theirs = gdb(&dir.join("theirs"), NAMES).unwrap();
        assert_eq!(after(&ours, "inner")[..4], ["$1 = 11", "$2 = 5", "$3 = 8", "$4 = 11"], "{clang}: {ours}");
        for part in ["inner", "main"] {
            assert_eq!(after(&ours, part), after(&theirs, part), "{clang}: {part}\n{ours}\n{theirs}");
        }
    }
}

/// At each stop of `probe`: the caller, then `a`, `b` and `c` as GDB finds
/// them there, then what the program says they are.
const PROBES: &str = "\
break probe
commands
silent
up
echo [stop]\\n
output/d a
echo \\n
output/d seen[0]
echo \\n
output/d b
echo \\n
output/d seen[1]
echo \\n
output/d c
echo \\n
output/d seen[2]
echo \\n
echo [end]\\n
continue
end
run
";

#[test]
fn a_variable_has_its_value_or_none() {
    let dir = TempDir::new("probes");
    let dir = &dir.0;
    for clang in clangs() {
        // How clang++ writes the module, the level of RYVEX, and the least
        // number of the variables shown.
        for (front, level, least) in [
            ("-O0", "-O0", 1.0),
            ("-O1 -Xclang -disable-llvm-passes", "-O1", 0.2),
            ("-O1 -Xclang -disable-llvm-passes", "-O2", 0.1),
            ("-O1", "-O0", 0.3),
            ("-O2", "-O1", 0.3),
            ("-O2", "-O2", 0.3),
        ] {
            let what = format!("{clang} {front}, then {level}");
            run(dir, &format!("{clang} -g {front} -fno-pie -S -emit-llvm probes.cpp -o probes.ll"));
            ryvex(dir, &format!("ir build probes.ll -g {level} -o probes"));
            verify(&dir.join("probes"));
            let Some(out) = gdb(&dir.join("probes"), PROBES) else { return };
            let stops: Vec<Vec<&str>> =
                out.split("[stop]\n").skip(1).map(|s| s.split("[end]").next().unwrap().lines().collect()).collect();
            assert!(stops.len() > 20, "{what}: {out}");
            let (mut shown, mut all) = (0, 0);
            for stop in &stops {
                for (name, pair) in ["a", "b", "c"].iter().zip(stop.chunks(2)) {
                    all += 1;
                    // Of a reference, what it is of.
                    let value = pair[0].rsplit(": ").next().unwrap();
                    if value != "<optimized out>" {
                        assert_eq!(value, pair[1], "{what}: {name}\n{out}");
                        shown += 1;
                    }
                }
            }
            eprintln!("{what}: {shown} of {all}");
            assert!(shown as f64 >= least * all as f64, "{what}: {shown} of {all}\n{out}");
        }
    }
}

#[test]
fn objects_of_every_architecture() {
    let dir = TempDir::new("targets");
    let dir = &dir.0;
    for clang in clangs() {
        for triple in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu", "i686-linux-gnu"] {
            for (front, level) in [("-O0", "-O0"), ("-O0", "-O2"), ("-O2", "-O2")] {
                for source in ["shapes", "probes"] {
                    let what = format!("{clang} {front} {triple} {level} {source}");
                    let ir = format!(
                        "{clang} --target={triple} -g {front} -fno-rtti -S -emit-llvm {source}.cpp -o {source}.ll"
                    );
                    run(dir, &ir);
                    ryvex(dir, &format!("ir build {source}.ll -g {level} --object -o with.o"));
                    ryvex(dir, &format!("ir build {source}.ll {level} --object -o without.o"));
                    let (with, without) = (dir.join("with.o"), dir.join("without.o"));
                    verify(&with);
                    // The optimizer keeps whole some values that a debugger
                    // shows (its pass `narrow`), for the C of RYVEX too.
                    if level == "-O0" || source == "shapes" {
                        assert_eq!(section(&with, ".text"), section(&without, ".text"), "{what}: the code changes");
                    }
                    assert!(section(&with, ".debug_info").is_some_and(|s| !s.is_empty()), "{what}");
                    assert_eq!(section(&without, ".debug_info"), None, "{what}");
                    let table = section(&with, ".debug_line").expect(&what);
                    let mut lines: Vec<u32> =
                        ryvex_debug::dwarf::decode_lines(&table).unwrap().iter().map(|r| r.1).collect();
                    lines.sort_unstable();
                    // Of shapes.h, of shapes.cpp.
                    if source == "shapes" && front == "-O0" {
                        for line in if level == "-O0" {
                            &[9, 15, 28, 16, 61, 66][..]
                        } else {
                            &[28, 29, 30, 36, 37, 39, 40, 45, 55, 57, 60, 62, 65, 66]
                        } {
                            assert!(lines.binary_search(line).is_ok(), "{what}: {line} in {lines:?}");
                        }
                    }
                }
            }
        }
    }
}

/// The driver of C++: `-g` goes to clang++ and to RYVEX, `-g0` takes it
/// back, two objects have the same inline functions.
#[test]
fn the_driver_of_cxx() {
    if !installed("clang++") {
        return;
    }
    let dir = TempDir::new("driver");
    let dir = &dir.0;
    ryvex(dir, "c++ -g -c shapes.cpp -o a.o");
    assert!(section(&dir.join("a.o"), ".debug_info").is_some());
    ryvex(dir, "c++ -g -g0 -c shapes.cpp -o a0.o");
    assert_eq!(section(&dir.join("a0.o"), ".debug_info"), None);
    let other = "#include \"shapes.h\"\nlong other(int n) { geo::Point q{n, 2}; return q.norm(); }\n";
    std::fs::write(dir.join("other.cpp"), other).unwrap();
    std::fs::write(
        dir.join("main.cpp"),
        "#include \"shapes.h\"\nlong other(int);\nint main() {\n    geo::Point p{1, 1};\n    return (int)(p.norm() + other(3)) - 15;\n}\n",
    )
    .unwrap();
    ryvex(dir, "c++ -g main.cpp other.cpp -o both");
    verify(&dir.join("both"));
    run(dir, "./both");
    if let Some(out) = gdb(&dir.join("both"), "break geo::Point::norm\nrun\nbt\ncontinue\nbt\np *this\n") {
        assert!(out.contains("#1  0x") && out.contains("in main () at main.cpp:5"), "{out}");
        assert!(out.contains("in other (n=3) at other.cpp:2") && out.contains("{x = 3, y = 2}"), "{out}");
    }
}

/// A module by hand: `twice` inlined in `work`, called by `main`.
const INLINED: &str = r#"
source_filename = "hand.c"
target triple = "x86_64-unknown-linux-gnu"
@total = global i32 40, !dbg !30
define i32 @seen(i32 %x) #0 !dbg !4 {
  store volatile i32 %x, ptr @total, !dbg !5
  ret i32 %x, !dbg !5
}
define i32 @work(i32 %n) #0 !dbg !10 {
    #dbg_value(i32 %n, !13, !DIExpression(), !14)
    #dbg_value(i32 %n, !21, !DIExpression(), !22)
  %d = shl i32 %n, 1, !dbg !23
    #dbg_value(i32 %d, !24, !DIExpression(), !22)
  %s = call i32 @seen(i32 %d), !dbg !25
  %q = add i32 %s, %n, !dbg !15
  %r = add i32 %q, %d, !dbg !15
  ret i32 %r, !dbg !15
}
define i32 @main() !dbg !40 {
  %r = call i32 @work(i32 7), !dbg !41
  %s = sub i32 %r, 35, !dbg !42
  ret i32 %s, !dbg !42
}
attributes #0 = { noinline }
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "hand", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, globals: !31)
!1 = !DIFile(filename: "hand.c", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !{!6, !6})
!4 = distinct !DISubprogram(name: "seen", scope: !1, file: !1, line: 1, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 1, column: 20, scope: !4)
!6 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!10 = distinct !DISubprogram(name: "work", scope: !1, file: !1, line: 10, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!13 = !DILocalVariable(name: "n", arg: 1, scope: !10, file: !1, line: 10, type: !6)
!14 = !DILocation(line: 0, scope: !10)
!15 = !DILocation(line: 13, column: 3, scope: !10)
!20 = distinct !DISubprogram(name: "twice", scope: !1, file: !1, line: 4, type: !3, unit: !0, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition)
!21 = !DILocalVariable(name: "v", arg: 1, scope: !20, file: !1, line: 4, type: !6)
!22 = !DILocation(line: 0, scope: !20, inlinedAt: !26)
!23 = !DILocation(line: 5, column: 3, scope: !20, inlinedAt: !26)
!24 = !DILocalVariable(name: "w", scope: !20, file: !1, line: 5, type: !6)
!25 = !DILocation(line: 6, column: 3, scope: !20, inlinedAt: !26)
!26 = distinct !DILocation(line: 12, column: 8, scope: !10)
!30 = !DIGlobalVariableExpression(var: !32, expr: !DIExpression())
!31 = !{!30}
!32 = distinct !DIGlobalVariable(name: "total", scope: !0, file: !1, line: 2, type: !6, isLocal: false, isDefinition: true)
!40 = distinct !DISubprogram(name: "main", scope: !1, file: !1, line: 20, type: !43, unit: !0, spFlags: DISPFlagDefinition)
!41 = !DILocation(line: 21, column: 3, scope: !40)
!42 = !DILocation(line: 22, column: 3, scope: !40)
!43 = !DISubroutineType(types: !{!6})
"#;

/// Rust: a reference to a structure, an enumeration with values.
#[test]
fn rust() {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !installed("rustc") || !installed("cc") {
        return;
    }
    let dir = &TempDir::new("rust").0;
    let lib = run(dir, "rustc --print sysroot").trim().to_string() + "/lib/rustlib/x86_64-unknown-linux-gnu/lib";
    let Some(std) = std::fs::read_dir(&lib).ok().and_then(|files| {
        let names = files.filter_map(|f| f.ok()?.file_name().into_string().ok());
        names.filter(|n| n.starts_with("libstd-") && n.ends_with(".so")).max()
    }) else {
        eprintln!("the library of rustc is missing: skipped");
        return;
    };
    run(dir, "rustc -g --emit=llvm-ir weigh.rs -o weigh.ll");
    ryvex(dir, "ir build weigh.ll -g -O0 --object -o weigh.o");
    verify(&dir.join("weigh.o"));
    // `main` reads a section named `.debug_gdb_scripts`: it is loaded,
    // wherever the program is.
    for pie in ["-no-pie", "-pie"] {
        run(dir, &format!("cc {pie} weigh.o -o weigh {lib}/{std} -Wl,-rpath,{lib}"));
        run(dir, "./weigh");
    }
    let commands = "break weigh.rs:6\nrun\nbt\ninfo locals\np *p\np n\nptype p\n";
    let Some(out) = gdb(&dir.join("weigh"), commands) else { return };
    for part in [
        "#0  weigh::weigh (p=0x",
        ", n=5) at ",
        "in weigh::main () at ",
        "weigh.rs:10\n",
        "shape = core::option::Option<i32>::Some(7)\n",
        "twice = 10\n",
        "weigh::Pair {low: 7, high: 200}\n",
        " = 5\n",
        "type = *mut weigh::Pair\n",
    ] {
        assert!(out.contains(part), "{part}\n{out}");
    }
}

/// Swift, by `ryvex swiftc -g`: the values of its numbers.
#[test]
fn swift() {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !installed("swiftc") {
        return;
    }
    let dir = &TempDir::new("swift").0;
    ryvex(dir, "swiftc -g -Onone scaled.swift -o scaled");
    verify(&dir.join("scaled"));
    let commands = "break scaled.swift:7\nrun\nbt\ninfo locals\n";
    let Some(out) = gdb(&dir.join("scaled"), commands) else { return };
    for part in [
        "(n=9, k=2.5) at scaled.swift:7\n",
        "in main () at scaled.swift:10\n",
        "total = 11\n",
        "ok = true\n",
        "half = 4\n",
    ] {
        assert!(out.contains(part), "{part}\n{out}");
    }
    ryvex(dir, "swiftc -Onone scaled.swift -o plain");
    assert_eq!(section(&dir.join("plain"), ".debug_info"), None);
}

#[test]
fn a_call_inlined_is_a_frame() {
    let dir = TempDir::new("inlined");
    let dir = &dir.0;
    std::fs::write(dir.join("hand.ll"), INLINED).unwrap();
    // -O0 too: LLVM inlined it, whatever RYVEX does.
    for level in ["-O0", "-O2"] {
        ryvex(dir, &format!("ir build hand.ll -g {level} -o hand"));
        verify(&dir.join("hand"));
        run(dir, "./hand");
        let commands = "break seen\nrun\nbt\nup\ninfo locals\ninfo args\nup\ninfo args\np total\n";
        let Some(out) = gdb(&dir.join("hand"), commands) else { return };
        let frames: Vec<&str> = out.lines().filter(|l| l.starts_with('#')).collect();
        assert!(frames[1].contains("in twice (v=7) at hand.c:6"), "{level}: {out}");
        assert!(frames[2].contains("work (n=7) at hand.c:12"), "{level}: {out}");
        assert!(frames[3].contains("in main () at hand.c:21"), "{level}: {out}");
        assert!(out.contains("\nw = 14\n") && out.contains("\nv = 7\n") && out.contains("= 40\n"), "{level}: {out}");
    }
}

#[test]
fn nothing_is_shown_that_the_module_does_not_say() {
    let dir = TempDir::new("without");
    let dir = &dir.0;
    // Without information: built, said, and the same object.
    let bare = "target triple = \"x86_64-unknown-linux-gnu\"\ndefine i32 @f(i32 %x) {\n  %y = add i32 %x, 1\n  ret i32 %y\n}\n";
    std::fs::write(dir.join("bare.ll"), bare).unwrap();
    let said = ryvex(dir, "ir build bare.ll -g -O0 --object -o with.o");
    assert!(said.contains("bare.ll has no debugging information"), "{said}");
    ryvex(dir, "ir build bare.ll -O0 --object -o without.o");
    assert_eq!(std::fs::read(dir.join("with.o")).unwrap(), std::fs::read(dir.join("without.o")).unwrap());
    // Where there is no DWARF: built without, and said.
    let windows = INLINED.replace("x86_64-unknown-linux-gnu", "x86_64-w64-windows-gnu");
    std::fs::write(dir.join("hand.ll"), windows).unwrap();
    let said = ryvex(dir, "ir build hand.ll -g --object -o hand.obj");
    assert!(said.contains("built without"), "{said}");
    // A graph that leads nowhere: the program is built.
    let cut = INLINED.replace("!6 = ", "!66 = ").replace("scope: !20, inlinedAt: !26", "scope: !20, inlinedAt: !22");
    std::fs::write(dir.join("cut.ll"), cut).unwrap();
    for level in ["-O0", "-O2"] {
        ryvex(dir, &format!("ir build cut.ll -g {level} -o cut"));
        verify(&dir.join("cut"));
        run(dir, "./cut");
    }
}

/// Code kept by a build without `-g` does not answer one with it, whose
/// second build takes the code of the first and what a debugger is told.
#[test]
fn a_kept_object_is_not_taken_for_one_with_information() {
    let dir = TempDir::new("kept");
    let dir = &dir.0;
    std::fs::write(dir.join("hand.ll"), INLINED).unwrap();
    let build = |flags: &str, out: &str| {
        let words = format!("ir build hand.ll -O2 --object --cache ttl=1h {flags} -o {out}");
        let mut c = Command::new(RYVEX);
        let done = c.args(words.split_whitespace()).current_dir(dir).env("RYVEX_HOME", dir.join("cache")).output();
        assert!(done.as_ref().unwrap().status.success(), "{}", text(&done.unwrap()));
        dir.join(out)
    };
    let plain = std::fs::read(build("", "a.o")).unwrap();
    assert!(section(&build("-g", "b.o"), ".debug_info").is_some());
    assert_eq!(std::fs::read(build("", "c.o")).unwrap(), plain);
    let words = "ir build hand.ll -O2 --object --cache ttl=1h --explain -g -o d.o";
    let mut c = Command::new(RYVEX);
    let done = c.args(words.split_whitespace()).current_dir(dir).env("RYVEX_HOME", dir.join("cache")).output().unwrap();
    assert!(text(&done).contains(" reused, 0 compiled"), "{}", text(&done));
    assert!(std::fs::read(dir.join("d.o")).unwrap() == std::fs::read(dir.join("b.o")).unwrap());
}

/// Types that are made of themselves, that lead nowhere, that are a hundred
/// thousand deep: the program is built, and its information is read.
#[test]
fn types_without_end() {
    let dir = TempDir::new("types");
    let dir = &dir.0;
    let mut deep = String::new();
    for i in 1000..101_000 {
        deep += &format!("!{i} = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !{}, size: 64)\n", i + 1);
    }
    let class = "!DICompositeType(tag: DW_TAG_class_type, name: \"C\", file: !1, line: 1, size: 32";
    for (what, first, rest) in [
        ("a pointer to itself", "!DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)", ""),
        ("a name for itself", "!DIDerivedType(tag: DW_TAG_typedef, name: \"t\", baseType: !6)", ""),
        ("an array of itself", "!DICompositeType(tag: DW_TAG_array_type, baseType: !6, size: 64, elements: !7)", ""),
        (
            "in itself",
            &format!("distinct {class}, scope: !6, elements: !70)"),
            "!70 = !{!6, !71, null, !1}\n!71 = !DIDerivedType(tag: DW_TAG_member, name: \"m\", scope: !6, baseType: !6, size: 32)\n",
        ),
        (
            "its own base",
            &format!("distinct {class}, elements: !70)"),
            "!70 = !{!71}\n!71 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !6, baseType: !6)\n",
        ),
        (
            "in a name space in itself",
            &format!("distinct {class}, scope: !70)"),
            "!70 = !DINamespace(name: \"n\", scope: !70)\n",
        ),
        ("deep", "!DIDerivedType(tag: DW_TAG_typedef, name: \"t\", baseType: !1000)", &deep),
        ("of no kind", "!DICompositeType(tag: DW_TAG_other)", ""),
        ("not a type", "!DILocation(line: 1, scope: !10)", ""),
        ("large", "!DIBasicType(name: \"int\", size: 18446744073709551615, encoding: DW_ATE_signed)", ""),
    ] {
        let node = "!6 = !DIBasicType(name: \"int\", size: 32, encoding: DW_ATE_signed)";
        assert!(INLINED.contains(node));
        std::fs::write(dir.join("t.ll"), INLINED.replace(node, &format!("!6 = {first}")) + rest).unwrap();
        for level in ["-O0", "-O2"] {
            eprintln!("{what} {level}");
            ryvex(dir, &format!("ir build t.ll -g {level} -o t"));
            verify(&dir.join("t"));
            run(dir, "./t");
        }
    }
}
