//! Position-independent code on the Linux of every architecture but x86-64
//! and AArch64 (which `cc_driver.rs` checks), from the command line:
//! `ryvex cc -fPIC -c` and `-fPIE -c` write objects with the relocations of
//! the global offset table that the linkers expect, which ld.lld, or the
//! `ld` of binutils for SPARC64 and the ELFv1 of PowerPC64, links (driven
//! by clang) into shared libraries and executables of position without
//! relocations of the text. The programs run under QEMU in user mode, with
//! the dynamic loader and the C library of the target: a library of RYVEX
//! used by a program of clang and the other way round, and libraries of
//! both opened by `dlopen` from programs of both. Then `ryvex cc` links for
//! the target itself (`-shared`, `-pie`, and an executable of fixed
//! address), with the linker and the C library of the target. The symbols
//! of a library and of its program that the loader chooses between, those
//! that may be absent and the other names are in `symbols_shared.c`.
//!
//! The C library, its headers and its dynamic loader are those of Debian's
//! cross packages, under `/usr` or `$RYVEX_CROSS_ROOT/usr`; the tests are
//! skipped, with a message, where something is missing. RISC-V 32 and the
//! ELFv2 of big-endian PowerPC64 have no such C library: their objects are
//! linked by ld.lld into a shared library, and into a static executable
//! with a start of clang that runs under QEMU.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn works(tool: &str, args: &[&str]) -> bool {
    Command::new(tool).args(args).output().is_ok_and(|o| o.status.success())
}

/// A target: its triple, its QEMU, the clang to try first, what its
/// linker needs, the relocations (kind, symbol) the library must have, and
/// the `ld` of binutils that links it, where ld.lld does not.
struct Machine {
    triple: &'static str,
    qemu: &'static str,
    clangs: &'static [&'static str],
    link: &'static [&'static str],
    relocs: &'static [(&'static str, &'static str)],
    gnu_ld: Option<&'static str>,
}

const CLANGS: &[&str] = &["clang-21", "clang", "clang-20", "clang-19", "clang-18"];

const RISCV64: Machine = Machine {
    triple: "riscv64-linux-gnu",
    qemu: "qemu-riscv64",
    clangs: CLANGS,
    link: &[],
    relocs: &[
        ("R_RISCV_GOT_HI20", "counter"),
        ("R_RISCV_PCREL_LO12_I", ".Lpcrel_"),
        ("R_RISCV_GOT_HI20", "stdout"),
        ("R_RISCV_CALL_PLT", "fflush"),
    ],
    gnu_ld: None,
};

const LOONGARCH64: Machine = Machine {
    triple: "loongarch64-linux-gnu",
    qemu: "qemu-loongarch64",
    clangs: &["clang-18", "clang-21", "clang", "clang-20", "clang-19"],
    link: &[],
    relocs: &[
        ("R_LARCH_GOT_PC_HI20", "counter"),
        ("R_LARCH_GOT_PC_LO12", "counter"),
        ("R_LARCH_GOT_PC_HI20", "stdout"),
        ("R_LARCH_B26", "fflush"),
    ],
    gnu_ld: None,
};

/// ld.lld writes the stubs of calls without a TOC with instructions of
/// POWER10 unless told not to; QEMU runs a POWER9.
const PPC64LE: Machine = Machine {
    triple: "powerpc64le-linux-gnu",
    qemu: "qemu-ppc64le",
    clangs: CLANGS,
    link: &["-Wl,--no-power10-stubs"],
    relocs: &[
        ("R_PPC64_REL16_HA", ".TOC."),
        ("R_PPC64_GOT16_HA", "counter"),
        ("R_PPC64_GOT16_LO_DS", "counter"),
        ("R_PPC64_GOT16_HA", "stdout"),
        ("R_PPC64_REL24_NOTOC", "fflush"),
    ],
    gnu_ld: None,
};

const S390X: Machine = Machine {
    triple: "s390x-linux-gnu",
    qemu: "qemu-s390x",
    clangs: CLANGS,
    link: &[],
    relocs: &[("R_390_GOTENT", "counter"), ("R_390_GOTENT", "stdout"), ("R_390_PLT32DBL", "fflush")],
    gnu_ld: None,
};

/// The address of the global offset table in ebx, from a `call` to the
/// next instruction.
const I686: Machine = Machine {
    triple: "i686-linux-gnu",
    qemu: "qemu-i386",
    clangs: CLANGS,
    link: &[],
    relocs: &[
        ("R_386_GOTPC", "_GLOBAL_OFFSET_TABLE_"),
        ("R_386_GOT32X", "counter"),
        ("R_386_GOTOFF", "hidden_static"),
        ("R_386_GOT32X", "stdout"),
        ("R_386_PLT32", "fflush"),
    ],
    gnu_ld: None,
};

const ARMV7: Machine = Machine {
    triple: "arm-linux-gnueabihf",
    qemu: "qemu-arm",
    clangs: CLANGS,
    link: &[],
    relocs: &[
        ("R_ARM_GOT_PREL", "counter"),
        ("R_ARM_MOVW_PREL_NC", "hidden_static"),
        ("R_ARM_MOVT_PREL", "hidden_static"),
        ("R_ARM_GOT_PREL", "stdout"),
        ("R_ARM_CALL", "fflush"),
    ],
    gnu_ld: None,
};

/// ARMv6KZ, as clang reads `arm-linux-gnueabihf` (ARMv7 is asked with
/// `-march=armv7-a`): no `movw` and `movt`, the address of a symbol of the
/// module from a word after the code that holds its distance from the
/// place (`R_ARM_REL32`), as clang's literal pools have it.
const ARMV6KZ: Machine = Machine {
    relocs: &[
        ("R_ARM_GOT_PREL", "counter"),
        ("R_ARM_REL32", "hidden_static"),
        ("R_ARM_GOT_PREL", "stdout"),
        ("R_ARM_CALL", "fflush"),
    ],
    ..ARMV7
};

/// ARMv7 in Thumb-2 (`-mthumb`): the same relocations, those of Thumb for
/// the instructions.
const ARMV7_THUMB: Machine = Machine {
    triple: "arm-linux-gnueabihf",
    qemu: "qemu-arm",
    clangs: CLANGS,
    link: &[],
    relocs: &[
        ("R_ARM_GOT_PREL", "counter"),
        ("R_ARM_THM_MOVW_PREL_NC", "hidden_static"),
        ("R_ARM_THM_MOVT_PREL", "hidden_static"),
        ("R_ARM_GOT_PREL", "stdout"),
        ("R_ARM_THM_CALL", "fflush"),
    ],
    gnu_ld: None,
};

/// The C library of MIPS asks for an executable stack.
const MIPS64_RELOCS: &[(&str, &str)] = &[
    ("R_MIPS_GPREL16", "lib_add"),
    ("R_MIPS_GOT_DISP", "counter"),
    ("R_MIPS_GOT_PAGE", "hidden_static"),
    ("R_MIPS_GOT_OFST", "hidden_static"),
    ("R_MIPS_GOT_DISP", "stdout"),
    ("R_MIPS_CALL16", "fflush"),
];

const MIPS64EL: Machine = Machine {
    triple: "mips64el-linux-gnuabi64",
    qemu: "qemu-mips64el",
    clangs: CLANGS,
    link: &["-Wl,-z,execstack"],
    relocs: MIPS64_RELOCS,
    gnu_ld: None,
};

const MIPS64: Machine = Machine {
    triple: "mips64-linux-gnuabi64",
    qemu: "qemu-mips64",
    clangs: CLANGS,
    link: &["-Wl,-z,execstack"],
    relocs: MIPS64_RELOCS,
    gnu_ld: None,
};

/// The ELFv1 of glibc on big-endian PowerPC64 (clang's for the triple):
/// the TOC pointer in r2, from the descriptor of the function.
const PPC64_ELFV1: Machine = Machine {
    triple: "powerpc64-linux-gnu",
    qemu: "qemu-ppc64",
    clangs: CLANGS,
    link: &[],
    relocs: &[
        ("R_PPC64_GOT16_HA", "counter"),
        ("R_PPC64_GOT16_LO_DS", "counter"),
        ("R_PPC64_GOT16_HA", "stdout"),
        ("R_PPC64_REL24 ", "fflush"),
    ],
    gnu_ld: Some("powerpc64-linux-gnu-ld"),
};

/// clang 21 has no SPARC; ld.lld does not link it.
const SPARC64: Machine = Machine {
    triple: "sparc64-linux-gnu",
    qemu: "qemu-sparc64",
    clangs: &["clang-18", "clang-19", "clang-20", "clang"],
    link: &[],
    relocs: &[
        ("R_SPARC_PC22", "_GLOBAL_OFFSET_TABLE_"),
        ("R_SPARC_PC10", "_GLOBAL_OFFSET_TABLE_"),
        ("R_SPARC_GOT22", "counter"),
        ("R_SPARC_GOT10", "counter"),
        ("R_SPARC_GOT22", "stdout"),
        ("R_SPARC_WPLT30", "fflush"),
    ],
    gnu_ld: Some("sparc64-linux-gnu-ld"),
};

/// What links and runs the programs of a target.
struct Cross {
    m: &'static Machine,
    clang: &'static str,
    /// The root of the system of the target, for clang (`--sysroot`): the
    /// scripts of its C library name files under `/usr/TRIPLE/lib`.
    root: PathBuf,
    usr: PathBuf,
    /// How clang runs the linker: `-fuse-ld=lld`, or `--ld-path=` the `ld`
    /// of binutils, with the directory of the libraries it was built with.
    linker: String,
    ld_libs: Option<PathBuf>,
    /// The options of each compiler for the code (`-mthumb`...).
    ryvex_mode: &'static [&'static str],
    clang_mode: &'static [&'static str],
}

impl Cross {
    /// The tools, or `None` after saying what is missing.
    fn find(m: &'static Machine, dir: &TempDir) -> Option<Cross> {
        let root = PathBuf::from(std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into()));
        let usr = root.join("usr");
        let lib = usr.join(m.triple).join("lib");
        let gnu_ld = m.gnu_ld.map(|ld| usr.join("bin").join(ld));
        let missing = if !works(m.qemu, &["--version"]) {
            Some(m.qemu.to_string())
        } else if !works("ld.lld", &["--version"]) || !works("readelf", &["--version"]) {
            Some("ld.lld or readelf".to_string())
        } else if let Some(ld) = gnu_ld.as_ref().filter(|ld| !ld.is_file()) {
            Some(format!("{} (binutils of the target)", ld.display()))
        } else if !lib.join("libc.so.6").exists()
            || !lib.join("libc.so").exists()
            || !usr.join(m.triple).join("include/stdio.h").exists()
            || !usr.join("lib/gcc-cross").join(m.triple).is_dir()
        {
            Some(format!(
                "dynamic C library of {} under {} (libc6-dev-*-cross, or RYVEX_CROSS_ROOT)",
                m.triple,
                usr.display()
            ))
        } else {
            None
        };
        if let Some(what) = missing {
            eprintln!("skipped: no {what}");
            return None;
        }
        dir.write("probe.c", "int f(void) { return 1; }\n");
        let target = format!("--target={}", m.triple);
        let probe = dir.path("probe.c");
        let object = dir.path("probe.o");
        let clang = m
            .clangs
            .iter()
            .copied()
            .find(|c| works(c, &[&target, "-c", probe.to_str().unwrap(), "-o", object.to_str().unwrap()]));
        let Some(clang) = clang else {
            eprintln!("skipped: no clang generates code for {}", m.triple);
            return None;
        };
        // The headers of the C library of the target, for ryvex cc: those of
        // a sysroot of its own.
        std::fs::create_dir_all(dir.path("sysroot/usr")).unwrap();
        std::os::unix::fs::symlink(usr.join(m.triple).join("include"), dir.path("sysroot/usr/include")).unwrap();
        let ld_libs = Some(usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH))).filter(|d| d.is_dir());
        let linker = match &gnu_ld {
            Some(ld) => format!("--ld-path={}", ld.display()),
            None => "-fuse-ld=lld".to_string(),
        };
        Some(Cross { m, clang, root, usr, linker, ld_libs, ryvex_mode: &[], clang_mode: &[] })
    }

    /// `ryvex cc --target=TRIPLE ARGS` in `dir`, which must succeed: it
    /// links, where it does, with the C library of the root.
    fn ryvex(&self, dir: &TempDir, args: &[&str]) {
        let target = format!("--target={}", self.m.triple);
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["cc", &target, "--sysroot", "sysroot"])
            .args(self.ryvex_mode)
            .args(args)
            .env("RYVEX_CROSS_ROOT", &self.root)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(out.status.success(), "ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// clang for the target, linking with ld.lld against its C library.
    fn clang(&self, dir: &TempDir, args: &[&str]) {
        let mut command = Command::new(self.clang);
        command
            .arg(format!("--target={}", self.m.triple))
            .arg(format!("--gcc-toolchain={}", self.usr.display()))
            .arg(format!("--sysroot={}", self.root.display()))
            .args([self.linker.as_str(), "-std=gnu17", "-w"])
            .args(self.m.link)
            .args(self.clang_mode)
            .args(args)
            .current_dir(&dir.0);
        if let Some(libs) = &self.ld_libs {
            command.env("LD_LIBRARY_PATH", libs);
        }
        let out = command.output().unwrap();
        assert!(out.status.success(), "{} {args:?}: {}", self.clang, String::from_utf8_lossy(&out.stderr));
    }

    /// What a program of `dir` prints under QEMU, which finds the
    /// libraries of `dir` and those of the target, and its status.
    fn run(&self, dir: &TempDir, exe: &str, args: &[&str]) -> (Option<i32>, String) {
        let out = Command::new(self.m.qemu)
            .arg("-L")
            .arg(self.usr.join(self.m.triple))
            .arg("-E")
            .arg(format!("LD_LIBRARY_PATH={}", dir.0.display()))
            .arg(dir.path(exe))
            .args(args)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn readelf(dir: &TempDir, args: &[&str]) -> String {
    let out = Command::new("readelf").args(args).current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "readelf {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A library: a constructor, a hidden function and a pointer to it, data
/// of the library and of the C library, read-only data with addresses, a
/// pointer to an exported function.
const LIB: &str = r#"#include <stdio.h>
#include <string.h>
int counter = 1;
__attribute__((constructor)) static void setup(void) { counter = 5; }
static int hidden_static = 7;
__attribute__((visibility("hidden"))) int helper(int x) { return x * 2; }
static int (*fp)(int) = helper;
const char *const names[] = {"zero", "one", "two"};
int lib_add(int a, int b) { counter++; return a + b + hidden_static + fp(1); }
const char *lib_name(int i) { return names[i]; }
int lib_strlen(const char *s) { return (int)strlen(s); }
int *lib_counter(void) { return &counter; }
int (*lib_fn(void))(int, int) { return lib_add; }
void lib_print(const char *s) { printf("lib: %s %d\n", s, counter); fflush(stdout); }
"#;

const MAIN: &str = r#"#include <stdio.h>
int lib_add(int, int);
const char *lib_name(int);
int lib_strlen(const char *);
int *lib_counter(void);
int (*lib_fn(void))(int, int);
void lib_print(const char *);
extern int counter;
int main(void) {
    int sum = lib_add(1, 2);
    printf("%d %s %d %d\n", sum, lib_name(2), lib_strlen("hello"), *lib_counter());
    int same = lib_fn() == lib_add;
    int more = lib_fn()(3, 4);
    printf("%d %d %d\n", counter, same, more);
    fflush(stdout);
    lib_print("x");
    return 0;
}
"#;

const DLOPEN: &str = r#"#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { printf("dlopen: %s\n", dlerror()); return 1; }
    int (*add)(int, int) = (int (*)(int, int))dlsym(h, "lib_add");
    const char *(*name)(int) = (const char *(*)(int))dlsym(h, "lib_name");
    int *counter = (int *)dlsym(h, "counter");
    void *helper = dlsym(h, "helper");
    int sum = add(2, 3);
    printf("%d %s %d %s\n", sum, name(1), *counter, helper ? "visible" : "hidden");
    return dlclose(h);
}
"#;

const WANT: &str = "12 two 5 6\n7 1 16\nlib: x 7\n";

/// A program of fixed address that calls the functions of a library.
const PLAIN: &str = r#"#include <stdio.h>
int lib_add(int, int);
const char *lib_name(int);
int main(void) {
    printf("%d %s\n", lib_add(1, 2), lib_name(0));
    return 0;
}
"#;

fn shared_libraries(m: &'static Machine) {
    shared_libraries_in(m, &format!("pic-{}", m.triple), &[], &[]);
}

/// The same, each compiler given the options of its mode.
fn shared_libraries_in(
    m: &'static Machine,
    name: &str,
    ryvex_mode: &'static [&'static str],
    clang_mode: &'static [&'static str],
) {
    let dir = TempDir::new(name);
    let Some(mut cross) = Cross::find(m, &dir) else { return };
    (cross.ryvex_mode, cross.clang_mode) = (ryvex_mode, clang_mode);
    dir.write("lib.c", LIB);
    dir.write("main.c", MAIN);
    dir.write("dl.c", DLOPEN);
    // The relocations of the global offset table and of the PLT.
    cross.ryvex(&dir, &["-fPIC", "-O2", "-c", "lib.c", "-o", "lib.o"]);
    let relocs = readelf(&dir, &["-rW", "lib.o"]);
    for (kind, symbol) in m.relocs {
        assert!(relocs.lines().any(|l| l.contains(kind) && l.contains(symbol)), "{kind} {symbol}:\n{relocs}");
    }
    let symbols = readelf(&dir, &["-sW", "lib.o"]);
    assert!(symbols.lines().any(|l| l.contains("HIDDEN") && l.ends_with(" helper")), "{symbols}");
    // A library of RYVEX, a program of clang.
    cross.clang(&dir, &["-shared", "lib.o", "-o", "libryvex.so"]);
    assert!(!readelf(&dir, &["-dW", "libryvex.so"]).contains("TEXTREL"));
    let exported = readelf(&dir, &["--dyn-syms", "-W", "libryvex.so"]);
    assert!(exported.contains(" lib_add") && !exported.contains(" helper"), "{exported}");
    cross.clang(&dir, &["main.c", "-L.", "-lryvex", "-o", "main_clang"]);
    assert_eq!(cross.run(&dir, "main_clang", &[]), (Some(0), WANT.to_string()), "{}", m.triple);
    // A library of clang, a program of position of RYVEX, at -O0 and -O2.
    cross.clang(&dir, &["-fPIC", "-shared", "lib.c", "-o", "libclang.so"]);
    for level in ["-O0", "-O2"] {
        cross.ryvex(&dir, &["-fPIE", level, "-c", "main.c", "-o", "main.o"]);
        cross.clang(&dir, &["-pie", "main.o", "-L.", "-lclang", "-o", "main_pie"]);
        assert!(readelf(&dir, &["-hW", "main_pie"]).contains("DYN"));
        assert!(!readelf(&dir, &["-dW", "main_pie"]).contains("TEXTREL"));
        assert_eq!(cross.run(&dir, "main_pie", &[]), (Some(0), WANT.to_string()), "{} {level}", m.triple);
    }
    // -O0, and -fvisibility=hidden, which hides what the attributes do not
    // show.
    cross.ryvex(&dir, &["-fPIC", "-O0", "-c", "lib.c", "-o", "lib0.o"]);
    cross.clang(&dir, &["-shared", "lib0.o", "-o", "libryvex0.so"]);
    cross.ryvex(&dir, &["-fPIC", "-fvisibility=hidden", "-c", "lib.c", "-o", "hidden.o"]);
    let symbols = readelf(&dir, &["-sW", "hidden.o"]);
    assert!(symbols.lines().any(|l| l.contains("HIDDEN") && l.ends_with(" lib_add")), "{symbols}");
    // dlopen and dlsym, from programs of both.
    cross.ryvex(&dir, &["-fPIE", "-O2", "-c", "dl.c", "-o", "dl.o"]);
    cross.clang(&dir, &["-pie", "dl.o", "-ldl", "-o", "dl_ryvex"]);
    cross.clang(&dir, &["dl.c", "-ldl", "-o", "dl_clang"]);
    for exe in ["dl_ryvex", "dl_clang"] {
        for lib in ["libryvex.so", "libryvex0.so", "libclang.so"] {
            let path = dir.path(lib);
            let got = cross.run(&dir, exe, &[path.to_str().unwrap()]);
            assert_eq!(got, (Some(0), "14 one 6 hidden\n".to_string()), "{} {exe} {lib}", m.triple);
        }
    }
    // RYVEX links for the target itself: a library, a program of position
    // that uses it, and a program of fixed address.
    dir.write("plain.c", PLAIN);
    cross.ryvex(&dir, &["-shared", "-O2", "lib.c", "-o", "libdriver.so"]);
    assert!(!readelf(&dir, &["-dW", "libdriver.so"]).contains("TEXTREL"));
    cross.ryvex(&dir, &["-pie", "-O2", "main.c", "-L.", "-ldriver", "-o", "main_driver"]);
    assert!(readelf(&dir, &["-hW", "main_driver"]).contains("DYN"));
    assert_eq!(cross.run(&dir, "main_driver", &[]), (Some(0), WANT.to_string()), "{} driver", m.triple);
    cross.ryvex(&dir, &["-O0", "plain.c", "-L.", "-lclang", "-o", "plain"]);
    assert!(readelf(&dir, &["-hW", "plain"]).contains("EXEC"));
    assert_eq!(cross.run(&dir, "plain", &[]), (Some(0), "12 zero\n".to_string()), "{} plain", m.triple);
    // The same from an object made before the link, whose code is of a fixed
    // address on every target but MIPS64: it calls the functions of the libraries
    // through the PLT, each bound when it is first called.
    for level in ["-O0", "-O2"] {
        cross.ryvex(&dir, &[level, "-c", "plain.c", "-o", "plain.o"]);
        cross.ryvex(&dir, &["plain.o", "-L.", "-lclang", "-o", "plain"]);
        assert!(readelf(&dir, &["-hW", "plain"]).contains("EXEC"));
        let got = cross.run(&dir, "plain", &[]);
        assert_eq!(got, (Some(0), "12 zero\n".to_string()), "{} plain object {level}", m.triple);
    }
    objects_of_both(&cross, &dir);
    symbols_of_a_library(&cross, &dir);
    eprintln!("{}: shared libraries and programs of position run with {} {name}", m.triple, cross.clang);
}

/// Objects of RYVEX and of clang in one program of a fixed address, each
/// compiled without a word of position: each calls the other, both read the
/// data of the other and call the C library, by name and by address. The
/// code of n64 is of position whatever is said, and the program may be too.
fn objects_of_both(cross: &Cross, dir: &TempDir) {
    dir.write("theirs.c", THEIRS);
    dir.write("ours.c", OURS);
    let n64 = cross.m.triple.starts_with("mips64");
    let mut links = vec!["-no-pie"];
    links.extend(n64.then_some("-pie"));
    for level in ["-O0", "-O2"] {
        // The other way round too: `main` by clang.
        for (ryvex, clang) in [("ours", "theirs"), ("theirs", "ours")] {
            let options: &[&str] = if n64 { &["-fexceptions"] } else { &["-fno-pic", "-fexceptions"] };
            cross.clang(dir, &[options, &["-O2", "-c", &format!("{clang}.c"), "-o", "clang.o"]].concat());
            for option in ["-fno-pic", "-fexceptions"] {
                cross.ryvex(dir, &[level, option, "-c", &format!("{ryvex}.c"), "-o", "ryvex.o"]);
                for link in &links {
                    cross.clang(dir, &[link, "ryvex.o", "clang.o", "-o", "both"]);
                    let got = cross.run(dir, "both", &[]);
                    let what = format!("{} {ryvex}.c by ryvex {level} {option}, {link}", cross.m.triple);
                    assert_eq!(got, (Some(0), "theirs 5\nours 15\n20 7\n".to_string()), "{what}");
                }
            }
        }
    }
}

const OURS: &str = r#"#include <stdio.h>
extern int shared;
int theirs(int);
int own = 7;
int (*const print)(const char *, ...) = printf;
int ours(int x) { print("ours %d\n", x * 3); return x * 3 + shared; }
int main(void) { int n = theirs(5); printf("%d %d\n", n, own); return fflush(stdout); }
"#;

const THEIRS: &str = r#"#include <stdio.h>
extern int own;
int ours(int);
int shared = 4;
int theirs(int x) { printf("theirs %d\n", x); return ours(x) + own / 7; }
"#;

/// The symbols of a library and of its program, `symbols_shared.c`: the
/// library by RYVEX at -O0 and -O2 with a program of clang, one of clang
/// with a program of position of RYVEX, and both by RYVEX, which links them;
/// the program has what the library asks for, or not. What clang's two sides
/// print is what each prints.
fn symbols_of_a_library(cross: &Cross, dir: &TempDir) {
    dir.write("sides.c", include_str!("symbols_shared.c"));
    let library = ["-DLIBRARY", "-fPIC", "-shared", "-O2", "sides.c", "-o", "libbyclang.so"];
    cross.clang(dir, &library);
    for level in ["-O0", "-O2"] {
        let object = format!("sym{level}.o");
        cross.ryvex(dir, &["-DLIBRARY", "-fPIC", level, "-c", "sides.c", "-o", &object]);
        cross.clang(dir, &["-shared", &object, "-o", &format!("libbyryvex{level}.so")]);
    }
    assert!(!readelf(dir, &["-dW", "libbyryvex-O2.so"]).contains("TEXTREL"));
    for side in ["-DWEAK", "-DSTRONG"] {
        cross.clang(dir, &[side, "sides.c", "-L.", "-lbyclang", "-o", "sides"]);
        let want = cross.run(dir, "sides", &[]);
        assert!(want.0 == Some(0) && want.1.contains("records 3: 636\nplaced 6\n"), "{}: {want:?}", cross.m.triple);
        for library in ["byryvex-O0", "byryvex-O2"] {
            cross.clang(dir, &[side, "sides.c", "-L.", &format!("-l{library}"), "-o", "sides"]);
            assert_eq!(cross.run(dir, "sides", &[]), want, "{} {side} {library}", cross.m.triple);
        }
        for level in ["-O0", "-O2"] {
            cross.ryvex(dir, &[side, "-fPIE", level, "-c", "sides.c", "-o", "side.o"]);
            for library in ["byclang", "byryvex-O2"] {
                cross.clang(dir, &["-pie", "side.o", "-L.", &format!("-l{library}"), "-o", "sides"]);
                let what = format!("{} {side}, the program by ryvex {level}, {library}", cross.m.triple);
                assert_eq!(cross.run(dir, "sides", &[]), want, "{what}");
            }
        }
        // Of fixed address, linked by RYVEX.
        cross.ryvex(dir, &["-O2", "-no-pie", side, "sides.c", "-L.", "-lbyryvex-O2", "-o", "sides"]);
        assert_eq!(cross.run(dir, "sides", &[]), want, "{} {side}, linked by ryvex", cross.m.triple);
    }
}

#[test]
fn riscv64_shared_libraries_and_programs_of_position() {
    shared_libraries(&RISCV64);
}

#[test]
fn loongarch64_shared_libraries_and_programs_of_position() {
    shared_libraries(&LOONGARCH64);
}

#[test]
fn ppc64le_shared_libraries_and_programs_of_position() {
    shared_libraries(&PPC64LE);
}

#[test]
fn s390x_shared_libraries_and_programs_of_position() {
    shared_libraries(&S390X);
}

#[test]
fn i686_shared_libraries_and_programs_of_position() {
    shared_libraries(&I686);
}

/// ARMv7, asked with `-march=armv7-a`: clang 21 reads
/// `arm-linux-gnueabihf` as ARMv6KZ, and so does RYVEX.
#[test]
fn armv7_shared_libraries_and_programs_of_position() {
    shared_libraries_in(&ARMV7, "pic-armv7", &["-march=armv7-a"], &["-march=armv7-a"]);
}

/// `arm-linux-gnueabihf` as clang reads it, ARMv6KZ: the libraries and the
/// programs of position of both compilers, run on the libraries of Debian's
/// armhf. Both are told the processor: the clang of Debian and Ubuntu
/// reads the triple as ARMv7-A.
#[test]
fn armv6kz_shared_libraries_and_programs_of_position() {
    let armv6kz = &["-march=armv6kz", "-mfpu=vfpv2"];
    shared_libraries_in(&ARMV6KZ, "pic-armv6kz", armv6kz, armv6kz);
}

/// The same with `-mthumb`: the code of RYVEX in Thumb-2 with clang's in
/// Thumb-2, then with clang's in A32 (calls through the PLT of each set,
/// pointers to functions with the bit of Thumb, returned by `dlsym` too).
#[test]
fn armv7_thumb_shared_libraries_and_programs_of_position() {
    let thumb = &["-march=armv7-a", "-mthumb"];
    shared_libraries_in(&ARMV7_THUMB, "pic-armv7-thumb", thumb, thumb);
    shared_libraries_in(&ARMV7_THUMB, "pic-armv7-thumb-arm", thumb, &["-march=armv7-a", "-marm"]);
}

#[test]
fn ppc64_elfv1_shared_libraries_and_programs_of_position() {
    shared_libraries(&PPC64_ELFV1);
}

#[test]
fn mips64el_shared_libraries_and_programs_of_position() {
    shared_libraries(&MIPS64EL);
}

#[test]
fn mips64_shared_libraries_and_programs_of_position() {
    shared_libraries(&MIPS64);
}

#[test]
fn sparc64_shared_libraries_and_programs_of_position() {
    shared_libraries(&SPARC64);
}

/// A target without a C library here: RYVEX's target, clang's, what clang
/// needs to make code for it, the start of a program in clang's assembly
/// (which calls `main`, then exits with what it returned), and the
/// relocations the library must have.
struct Bare {
    ryvex: &'static str,
    clang: &'static str,
    flags: &'static [&'static str],
    qemu: &'static str,
    start: &'static str,
    relocs: &'static [(&'static str, &'static str)],
}

const RISCV32: Bare = Bare {
    ryvex: "riscv32",
    clang: "riscv32-unknown-linux-gnu",
    flags: &["-march=rv32imafd", "-mabi=ilp32d", "-mno-relax"],
    qemu: "qemu-riscv32",
    start: ".globl _start\n_start:\n call main\n li a7, 93\n ecall\n",
    relocs: &[("R_RISCV_GOT_HI20", "counter"), ("R_RISCV_GOT_HI20", "names"), ("R_RISCV_PCREL_HI20", "hidden_static")],
};

const PPC64_ELFV2: Bare = Bare {
    ryvex: "ppc64",
    clang: "powerpc64-linux-gnu",
    flags: &["-mabi=elfv2"],
    qemu: "qemu-ppc64",
    start: ".globl _start\n_start:\n stdu 1, -128(1)\n bl main\n nop\n li 0, 1\n sc\n",
    relocs: &[("R_PPC64_REL16_HA", ".TOC."), ("R_PPC64_GOT16_HA", "counter"), ("R_PPC64_GOT16_LO_DS", "names")],
};

/// A library and a program that use no C library.
const BARE_LIB: &str = r#"int counter = 1;
static int hidden_static = 7;
__attribute__((visibility("hidden"))) int helper(int x) { return x * 2; }
static int (*fp)(int) = helper;
const char *const names[] = {"zero", "one", "two"};
int lib_add(int a, int b) { counter++; return a + b + hidden_static + fp(1); }
const char *lib_name(int i) { return names[i]; }
int *lib_counter(void) { return &counter; }
int (*lib_fn(void))(int, int) { return lib_add; }
"#;

const BARE_MAIN: &str = r#"int lib_add(int, int);
const char *lib_name(int);
int *lib_counter(void);
int (*lib_fn(void))(int, int);
extern int counter;
int main(void) {
    int r = 0;
    if (lib_add(1, 2) != 12) r |= 1;
    if (lib_name(2)[0] != 't' || lib_name(1)[2] != 'e') r |= 2;
    if (*lib_counter() != 2 || counter != 2) r |= 4;
    if (lib_fn() != lib_add) r |= 8;
    if (lib_fn()(3, 4) != 16 || counter != 3) r |= 16;
    return 42 + r;
}
"#;

/// Objects of position-independent code for a target without a C library
/// here: the relocations of the global offset table, a shared library
/// without relocations of the text, and a static executable that ld.lld
/// links from them (filling the global offset table itself), which runs.
fn bare(b: &Bare) {
    let dir = TempDir::new(&format!("pic-{}", b.ryvex));
    let target = format!("--target={}", b.clang);
    let have = works(b.qemu, &["--version"]) && works("ld.lld", &["--version"]) && works("readelf", &["--version"]);
    dir.write("start.c", &format!("__asm__(\"{}\");\n", b.start.escape_default()));
    let start = dir.path("start.c");
    let object = dir.path("start.o");
    let clang = CLANGS.iter().copied().find(|c| {
        let args = [target.as_str(), "-ffreestanding", "-fno-pic", "-c", start.to_str().unwrap(), "-o"];
        Command::new(c).args(args).arg(&object).args(b.flags).output().is_ok_and(|o| o.status.success())
    });
    let (true, Some(_)) = (have, clang) else {
        eprintln!("skipped: no {}, ld.lld, readelf or clang for {}", b.qemu, b.clang);
        return;
    };
    dir.write("lib.c", BARE_LIB);
    dir.write("main.c", BARE_MAIN);
    let ryvex = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["cc", &format!("--target={}", b.ryvex)])
            .args(args)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(out.status.success(), "ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    let lld = |args: &[&str]| {
        let out = Command::new("ld.lld").args(args).current_dir(&dir.0).output().unwrap();
        assert!(out.status.success(), "ld.lld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    for level in ["-O0", "-O2"] {
        ryvex(&["-fPIC", level, "-c", "lib.c", "-o", "lib.o"]);
        ryvex(&["-fPIE", level, "-c", "main.c", "-o", "main.o"]);
        if level == "-O0" {
            let relocs = readelf(&dir, &["-rW", "lib.o"]);
            for (kind, symbol) in b.relocs {
                assert!(relocs.lines().any(|l| l.contains(kind) && l.contains(symbol)), "{kind} {symbol}:\n{relocs}");
            }
        }
        lld(&["-shared", "lib.o", "-o", "lib.so"]);
        assert!(!readelf(&dir, &["-dW", "lib.so"]).contains("TEXTREL"));
        lld(&["-pie", "main.o", "lib.so", "-o", "main_pie"]);
        assert!(!readelf(&dir, &["-dW", "main_pie"]).contains("TEXTREL"));
        lld(&["-static", "start.o", "main.o", "lib.o", "-o", "main_static"]);
        let status = Command::new(b.qemu).arg(dir.path("main_static")).status().unwrap();
        assert_eq!(status.code(), Some(42), "{} {level}", b.ryvex);
    }
    eprintln!("{}: position-independent objects link and run", b.ryvex);
}

#[test]
fn riscv32_position_independent_objects() {
    bare(&RISCV32);
}

#[test]
fn ppc64_elfv2_position_independent_objects() {
    bare(&PPC64_ELFV2);
}
