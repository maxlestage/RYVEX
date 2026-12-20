//! `ryvex cc` for the ARMv7 of Android (`armv7a-linux-androideabiNN`), with
//! the NDK that `ANDROID_NDK_ROOT` names (else `ANDROID_NDK_HOME` or
//! `ANDROID_NDK`):
//!
//! - the instruction set is the one the clang of the NDK chooses for the
//!   same command: A32 without -marm or -mthumb, the last of the two
//!   otherwise; the same under the name of the NDK's compilers
//!   (`armv7a-linux-androideabi21-clang`, a link to `ryvex`);
//! - objects of `ryvex cc` in one set and of clang in the other (A32 by
//!   default with clang's -mthumb, as the NDK's build systems give it, and
//!   -mthumb with clang's -marm), each side of
//!   `ryvex-c/tests/android/interworking.c` by either, linked statically
//!   with bionic by `ryvex cc` (the ld.lld of the NDK) and run under
//!   qemu-arm, print what clang's program prints;
//! - a CMake project configured with the toolchain file of the NDK
//!   (`build/cmake/android.toolchain.cmake`), RYVEX as its C compiler: the
//!   compilations get what the file asks (its triple, through the name of
//!   the compiler, and -mthumb for ANDROID_ARM_MODE thumb, its default;
//!   nothing for arm), the functions are in the set clang's build of the
//!   same project has them in (a library given -marm of its own in A32,
//!   the program in the set of the mode), and the programs print what
//!   clang's print.
//!
//! - the older versions of ARM as clang reads them
//!   (`arm-linux-androideabi21`, ARMv4T without VFP, `armv5te-` and
//!   `armv6-linux-androideabi21`): `ryvex cc`, under that name too, writes
//!   the build attributes of clang's objects, and a program of floats and
//!   divisions linked statically with bionic prints what clang's prints;
//!   `-mthumb`, Thumb-1 there, is refused.
//!
//! Skipped with a message when no NDK is named, or when what a test needs
//! is missing (qemu-arm, CMake, the `build/cmake` of the NDK); with an NDK
//! named and `CI` set, such a test fails: a test that passes there has run.

use std::path::{Path, PathBuf};
use std::process::Command;

const RYVEX: &str = env!("CARGO_BIN_EXE_ryvex");

/// The triple of the tests, as the NDK's guide names it.
const TRIPLE: &str = "armv7a-linux-androideabi21";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cli-android-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether the tests run in continuous integration (`CI` set to something
/// but nothing, `0` or `false`).
fn in_ci() -> bool {
    std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
}

/// A test that cannot run, for `why`: skipped with a message, but a
/// failure in CI when an NDK is named.
fn cannot_run(why: impl std::fmt::Display) {
    let named = ["ANDROID_NDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|d| !d.is_empty()));
    assert!(!(in_ci() && named), "an NDK is named but the test cannot run, and CI is set: {why}");
    eprintln!("{why}: skipped");
}

fn answers(prog: &str) -> bool {
    Command::new(prog).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// The NDK of the environment: its root and its toolchain
/// (`toolchains/llvm/prebuilt/HOST`), with qemu-arm to run the programs.
struct Ndk {
    root: PathBuf,
    toolchain: PathBuf,
}

impl Ndk {
    fn find() -> Option<Ndk> {
        let Some(root) = ryvex_codegen::android::ndk() else {
            cannot_run("no Android NDK (ANDROID_NDK_ROOT)");
            return None;
        };
        let Some(toolchain) = ryvex_codegen::android::toolchain(&root) else {
            cannot_run(format!("no toolchain with a sysroot in {}", root.display()));
            return None;
        };
        if !toolchain.join("bin/clang").is_file() {
            cannot_run(format!("no clang in {}", toolchain.display()));
            return None;
        }
        if !answers("qemu-arm") {
            cannot_run("no qemu-arm");
            return None;
        }
        Some(Ndk { root, toolchain })
    }

    fn clang(&self) -> Command {
        let mut c = Command::new(self.toolchain.join("bin/clang"));
        c.arg(format!("--target={TRIPLE}"));
        c
    }

    /// Whether the function `name` of a file is of Thumb code: bit 0 of
    /// its symbol (`llvm-readelf -sW`).
    fn is_thumb(&self, file: &Path, name: &str) -> bool {
        let out = Command::new(self.toolchain.join("bin/llvm-readelf")).arg("-sW").arg(file).output().unwrap();
        assert!(out.status.success(), "llvm-readelf {}", file.display());
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let value = text.lines().find_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() == 8 && w[3] == "FUNC" && w[7] == name).then(|| u64::from_str_radix(w[1], 16).unwrap())
        });
        value.unwrap_or_else(|| panic!("{}: no function {name}", file.display())) & 1 == 1
    }

    /// What a program prints under qemu-arm, and its status.
    fn run(&self, exe: &Path) -> (String, i32) {
        let out = Command::new("qemu-arm").arg(exe).output().unwrap();
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1))
    }
}

/// Runs a command; its output, or a failure with what it printed.
fn run(mut c: Command, what: &str) -> String {
    let out = c.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{what}: {c:?}\n{text}");
    text
}

/// `ryvex cc`, for Android's ARMv7 unless the arguments say otherwise.
fn ryvex_cc(args: &[&str]) -> Command {
    let mut c = Command::new(RYVEX);
    c.arg("cc").arg(format!("--target={TRIPLE}")).args(args);
    c
}

/// A link named `name` to the `ryvex` executable in `dir`.
fn link_to_ryvex(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    std::os::unix::fs::symlink(RYVEX, &link).unwrap();
    link
}

fn interworking() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ryvex-c/tests/android/interworking.c")
}

/// The options of the instruction set: none, and each order of -marm and
/// -mthumb. `ryvex cc`, and `ryvex cc` under the name of the NDK's
/// compiler for the triple, make each function in the set clang makes it
/// in.
#[test]
fn ryvex_cc_chooses_the_instruction_set_of_armv7_android_as_clang() {
    let Some(ndk) = Ndk::find() else { return };
    let dir = TempDir::new("isa");
    let source = dir.path("f.c");
    std::fs::write(&source, "int f(int x) { return x * 3 + 1; }\n").unwrap();
    let source = source.to_str().unwrap();
    let named = link_to_ryvex(&dir.0, &format!("{TRIPLE}-clang"));
    let mut set = vec![];
    for flags in [&[][..], &["-marm"], &["-mthumb"], &["-mthumb", "-marm"], &["-marm", "-mthumb"]] {
        let objects = ["clang.o", "ryvex.o", "named.o"].map(|o| dir.path(o));
        let mut clang = ndk.clang();
        clang.args(flags).args(["-O2", "-c", source, "-o"]).arg(&objects[0]);
        run(clang, "clang");
        let mut ryvex = ryvex_cc(flags);
        ryvex.args(["-O2", "-c", source, "-o"]).arg(&objects[1]);
        run(ryvex, "ryvex cc");
        let mut by_name = Command::new(&named);
        by_name.args(flags).args(["-O2", "-c", source, "-o"]).arg(&objects[2]);
        run(by_name, "ryvex as the NDK's clang");
        let thumb = objects.map(|o| ndk.is_thumb(&o, "f"));
        assert!(thumb[1] == thumb[0] && thumb[2] == thumb[0], "{flags:?}: Thumb for clang, ryvex, by name: {thumb:?}");
        set.push(format!("{flags:?}: {}", if thumb[0] { "Thumb-2" } else { "A32" }));
    }
    assert!(set[0].ends_with("A32") && set[2].ends_with("Thumb-2"), "{set:?}");
    eprintln!("{TRIPLE}: as the clang of the NDK, {}", set.join(", "));
}

/// The older versions of ARM, as the clang of the NDK reads their triples:
/// the objects of `ryvex cc`, and of `ryvex` named `TRIPLE-clang`, have the
/// build attributes of clang's (`Tag_CPU_name`, `Tag_CPU_arch`, Thumb-1,
/// VFPv2 on ARMv6), and a program linked statically with bionic (the NDK
/// has it for ARMv7) prints what clang's prints; `-mthumb` is refused.
#[test]
fn ryvex_cc_reads_the_older_arm_of_android_as_clang() {
    let Some(ndk) = Ndk::find() else { return };
    let dir = TempDir::new("older");
    let source = dir.path("p.c");
    std::fs::write(
        &source,
        "#include <stdio.h>\n\
         int f(int a, int b) { return a / b + a % b; }\n\
         double g(double x, float y) { return x * y + (double)(long long)(x * 1e10) / 3; }\n\
         int main(int argc, char **argv) {\n\
           (void)argv;\n\
           printf(\"%d %.17g %u\\n\", f(-1000, argc + 6), g(argc * 1.25, 3.5f), (unsigned)(argc * 3e9));\n\
           return 0;\n\
         }\n",
    )
    .unwrap();
    let source = source.to_str().unwrap();
    // The attributes as llvm-readelf reads them, each with its value.
    let attributes = |object: &Path| {
        let mut c = Command::new(ndk.toolchain.join("bin/llvm-readelf"));
        c.arg("--arch-specific").arg(object);
        let text = run(c, "llvm-readelf");
        let at = text.find("BuildAttributes").unwrap_or_else(|| panic!("{}: no attributes", object.display()));
        text[at..].to_string()
    };
    for triple in ["arm-linux-androideabi21", "armv5te-linux-androideabi21", "armv6-linux-androideabi21"] {
        let target = format!("--target={triple}");
        let objects = ["clang.o", "ryvex.o", "named.o"].map(|o| dir.path(o));
        let mut clang = Command::new(ndk.toolchain.join("bin/clang"));
        clang.args([&target, "-O2", "-c", source, "-o"]).arg(&objects[0]);
        run(clang, "clang");
        let mut ryvex = Command::new(RYVEX);
        ryvex.args(["cc", &target, "-O2", "-c", source, "-o"]).arg(&objects[1]);
        run(ryvex, "ryvex cc");
        let mut by_name = Command::new(link_to_ryvex(&dir.0, &format!("{triple}-clang")));
        by_name.args(["-O2", "-c", source, "-o"]).arg(&objects[2]);
        run(by_name, "ryvex as the NDK's clang");
        let wanted = attributes(&objects[0]);
        assert_eq!(attributes(&objects[1]), wanted, "{triple}: the build attributes of ryvex cc");
        assert_eq!(attributes(&objects[2]), wanted, "{triple}: the build attributes of ryvex by name");
        let exes = ["clang", "ryvex"].map(|e| dir.path(e));
        let mut clang = Command::new(ndk.toolchain.join("bin/clang"));
        clang.args([&target, "-static", "-O2", source, "-o"]).arg(&exes[0]);
        run(clang, "clang");
        let mut ryvex = Command::new(RYVEX);
        ryvex.args(["cc", &target, "-static", "-O2", source, "-o"]).arg(&exes[1]);
        run(ryvex, "ryvex cc");
        let want = ndk.run(&exes[0]);
        assert_eq!(ndk.run(&exes[1]), want, "{triple}");
        let thumb = Command::new(RYVEX).args(["cc", &target, "-mthumb", "-c", source, "-o"]).arg(&objects[1]).output();
        let thumb = thumb.unwrap();
        assert!(!thumb.status.success(), "{triple}: -mthumb");
        assert!(String::from_utf8_lossy(&thumb.stderr).contains("Thumb-1"), "{triple}: -mthumb");
        eprintln!("{triple}: the attributes of clang, {}", want.0.trim());
    }
}

/// The two sides of `interworking.c`, one by `ryvex cc` and the other by
/// clang in the other set, both ways; linked statically by `ryvex cc`,
/// they print what the program of clang alone prints.
#[test]
fn ryvex_cc_and_clang_in_the_other_set_link_and_run_on_armv7_android() {
    let Some(ndk) = Ndk::find() else { return };
    let dir = TempDir::new("interworking");
    let source = interworking();
    let source = source.to_str().unwrap();
    let side = |by_ryvex: bool, flags: &[&str], a: bool, name: &str| {
        let o = dir.path(name);
        let mut c = if by_ryvex { ryvex_cc(flags) } else { ndk.clang() };
        if !by_ryvex {
            c.args(flags);
        }
        c.args(["-O2", "-c", source, "-o"]).arg(&o);
        if a {
            c.arg("-DSIDE_A");
        }
        run(c, name);
        o
    };
    let reference = dir.path("reference");
    let mut link = ndk.clang();
    link.args(["-static", "-o"]).arg(&reference);
    link.arg(side(false, &["-mthumb"], true, "ref-a.o")).arg(side(false, &["-mthumb"], false, "ref-b.o"));
    run(link, "clang links");
    let wanted = ndk.run(&reference);
    assert!(wanted.1 == 0 && wanted.0.lines().count() == 20, "{wanted:?}");
    // RYVEX in A32 (its default) with clang -mthumb, as an NDK build in
    // its default mode has bionic and clang's objects; RYVEX in Thumb-2
    // with clang -marm.
    for (ryvex_flags, clang_flags) in [(&[][..], &["-mthumb"][..]), (&["-mthumb"], &["-marm"])] {
        let ryvex_thumb = !ryvex_flags.is_empty();
        for ryvex_side_a in [true, false] {
            let name =
                format!("{}-{}", if ryvex_thumb { "thumb" } else { "arm" }, if ryvex_side_a { "a" } else { "b" });
            let a = side(ryvex_side_a, if ryvex_side_a { ryvex_flags } else { clang_flags }, true, "a.o");
            let b = side(!ryvex_side_a, if ryvex_side_a { clang_flags } else { ryvex_flags }, false, "b.o");
            let exe = dir.path(&name);
            let mut link = ryvex_cc(&["-static", "-o"]);
            link.arg(&exe).arg(&a).arg(&b);
            run(link, "ryvex cc links");
            let (ryvex_fn, clang_fn) = if ryvex_side_a { ("a_twice", "b_leaf") } else { ("b_leaf", "a_twice") };
            assert_eq!(ndk.is_thumb(&exe, ryvex_fn), ryvex_thumb, "{name}: {ryvex_fn}");
            assert_eq!(ndk.is_thumb(&exe, clang_fn), !ryvex_thumb, "{name}: {clang_fn}");
            assert_eq!(ndk.run(&exe), wanted, "{name}");
        }
    }
    eprintln!("{TRIPLE}: ryvex cc in A32 with clang -mthumb, in Thumb-2 with clang -marm, each side: as clang's");
}

/// The project: side A of `interworking.c` in a library of objects given
/// `-marm` of its own (as a file `.arm` of ndk-build), side B, with
/// `main`, in the set of the build.
const PROJECT: &str = "\
cmake_minimum_required(VERSION 3.10)
project(arm_mode C)
add_library(side OBJECT ${IW})
target_compile_definitions(side PRIVATE SIDE_A)
target_compile_options(side PRIVATE -marm)
add_executable(mode ${IW} $<TARGET_OBJECTS:side>)
";

/// The project configured with the toolchain file of the NDK for
/// armeabi-v7a at API level 21, with ANDROID_ARM_MODE unset (thumb, the
/// default), thumb and arm, once with the NDK's clang and once with RYVEX
/// as the C compiler: a toolchain file that includes the NDK's and names
/// as the compiler a link to `ryvex` called after the triple the NDK's file
/// sets (`armv7-none-linux-androideabi21-clang`; CMake knows RYVEX as a
/// compiler it does not identify, and passes `--target` to clang only).
/// The compilations of RYVEX have -mthumb when the mode is thumb, none
/// when it is arm; the program's function is Thumb in thumb mode and A32
/// in arm mode, the library's A32 (`-marm`), in RYVEX's build as in
/// clang's; both programs (linked statically, `-static`) print what they
/// should. The headers of bionic are read with the `-D_FORTIFY_SOURCE=2`
/// the NDK's file passes, their checks in clang's extensions
/// (`pass_object_size`, `__builtin___vsnprintf_chk`...).
#[test]
fn a_cmake_project_with_the_toolchain_file_of_the_ndk_for_armv7() {
    let Some(ndk) = Ndk::find() else { return };
    let toolchain_file = ndk.root.join("build/cmake/android.toolchain.cmake");
    if !toolchain_file.is_file() {
        cannot_run(format!("no {}", toolchain_file.display()));
        return;
    }
    if !answers("cmake") {
        cannot_run("no cmake");
        return;
    }
    let generator = if answers("ninja") { "Ninja" } else { "Unix Makefiles" };
    let dir = TempDir::new("cmake");
    let src = dir.path("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("CMakeLists.txt"), PROJECT).unwrap();
    let bin = dir.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let compiler = link_to_ryvex(&bin, "armv7-none-linux-androideabi21-clang");
    let ryvex_file = dir.path("ryvex.toolchain.cmake");
    std::fs::write(
        &ryvex_file,
        format!(
            "include(\"{}\")\nset(CMAKE_C_COMPILER \"{}/${{CMAKE_C_COMPILER_TARGET}}-clang\")\n",
            toolchain_file.display(),
            bin.display()
        ),
    )
    .unwrap();
    let wanted = {
        let reference = dir.path("reference");
        let mut link = ndk.clang();
        link.args(["-static", "-o"]).arg(&reference).arg(interworking());
        let o = dir.path("reference-a.o");
        let mut a = ndk.clang();
        a.args(["-DSIDE_A", "-c", "-o"]).arg(&o).arg(interworking());
        run(a, "clang side A");
        link.arg(&o);
        run(link, "clang");
        ndk.run(&reference)
    };
    assert!(wanted.1 == 0 && wanted.0.lines().count() == 20, "{wanted:?}");
    for mode in [None, Some("thumb"), Some("arm")] {
        let thumb = mode != Some("arm");
        let mut sets = vec![];
        for by_ryvex in [false, true] {
            let name = format!("{}-{}", if by_ryvex { "ryvex" } else { "clang" }, mode.unwrap_or("default"));
            let build = dir.path(&name);
            let file = if by_ryvex { &ryvex_file } else { &toolchain_file };
            let mut configure = Command::new("cmake");
            configure
                .arg("-S")
                .arg(&src)
                .arg("-B")
                .arg(&build)
                .args(["-G", generator])
                .arg(format!("-DCMAKE_TOOLCHAIN_FILE={}", file.display()))
                .arg(format!("-DIW={}", interworking().display()))
                .args(["-DANDROID_ABI=armeabi-v7a", "-DANDROID_PLATFORM=21", "-DCMAKE_BUILD_TYPE=Release"])
                .arg("-DCMAKE_EXE_LINKER_FLAGS=-static")
                .arg("-DCMAKE_EXPORT_COMPILE_COMMANDS=ON")
                .env_remove("CFLAGS")
                .env_remove("LDFLAGS");
            if let Some(mode) = mode {
                configure.arg(format!("-DANDROID_ARM_MODE={mode}"));
            }
            let log = run(configure, &name);
            assert_eq!(log.contains("The C compiler identification is unknown"), by_ryvex, "{name}: {log}");
            let mut make = Command::new("cmake");
            make.arg("--build").arg(&build).arg("--verbose");
            run(make, &name);
            let commands = std::fs::read_to_string(build.join("compile_commands.json")).unwrap();
            let lines: Vec<&str> = commands.lines().filter(|l| l.contains("\"command\"")).collect();
            assert_eq!(lines.len(), 2, "{name}: {commands}");
            for line in lines {
                assert!(line.contains("-march=armv7-a"), "{name}: {line}");
                assert_eq!(line.contains(" -mthumb"), thumb, "{name}: {line}");
                assert_eq!(line.contains(&compiler.display().to_string()), by_ryvex, "{name}: {line}");
            }
            let exe = build.join("mode");
            let functions = (ndk.is_thumb(&exe, "b_leaf"), ndk.is_thumb(&exe, "a_twice"));
            assert_eq!(functions, (thumb, false), "{name}: Thumb for the program's function and the library's");
            assert_eq!(ndk.run(&exe), wanted, "{name}");
            sets.push(functions);
        }
        assert_eq!(sets[0], sets[1], "{mode:?}");
        eprintln!(
            "ANDROID_ARM_MODE {}: the program in {} by RYVEX as by clang, the library (-marm) in A32, printing the same",
            mode.unwrap_or("unset"),
            if thumb { "Thumb-2" } else { "A32" }
        );
    }
}
