//! Position-independent code on the Linux of RISC-V 64, LoongArch64,
//! PowerPC64 LE and s390x, from the command line: `ryvex cc -fPIC -c` and
//! `-fPIE -c` write objects with the relocations of the global offset table
//! that the linkers expect, which ld.lld links (driven by clang) into shared
//! libraries and executables of position without relocations of the text.
//! The programs run under QEMU in user mode, with the dynamic loader and
//! the C library of the target: a library of RYVEX used by a program of
//! clang and the other way round, and libraries of both opened by
//! `dlopen` from programs of both. RYVEX does not link for these targets
//! itself: the system C compiler it links with makes code for this host.
//!
//! The C library, its headers and its dynamic loader are those of Debian's
//! cross packages, under `/usr` or `$RYVEX_CROSS_ROOT/usr`; the tests are
//! skipped, with a message, where something is missing.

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
/// linker needs, and the relocations (kind, symbol) the library must have.
struct Machine {
    triple: &'static str,
    qemu: &'static str,
    clangs: &'static [&'static str],
    link: &'static [&'static str],
    relocs: &'static [(&'static str, &'static str)],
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
};

const S390X: Machine = Machine {
    triple: "s390x-linux-gnu",
    qemu: "qemu-s390x",
    clangs: CLANGS,
    link: &[],
    relocs: &[("R_390_GOTENT", "counter"), ("R_390_GOTENT", "stdout"), ("R_390_PLT32DBL", "fflush")],
};

/// What links and runs the programs of a target.
struct Cross {
    m: &'static Machine,
    clang: &'static str,
    /// The root of the system of the target, for clang (`--sysroot`): the
    /// scripts of its C library name files under `/usr/TRIPLE/lib`.
    root: PathBuf,
    usr: PathBuf,
}

impl Cross {
    /// The tools, or `None` after saying what is missing.
    fn find(m: &'static Machine, dir: &TempDir) -> Option<Cross> {
        let root = PathBuf::from(std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into()));
        let usr = root.join("usr");
        let lib = usr.join(m.triple).join("lib");
        let missing = if !works(m.qemu, &["--version"]) {
            Some(m.qemu.to_string())
        } else if !works("ld.lld", &["--version"]) || !works("readelf", &["--version"]) {
            Some("ld.lld or readelf".to_string())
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
        Some(Cross { m, clang, root, usr })
    }

    /// `ryvex cc --target=TRIPLE ARGS` in `dir`, which must succeed.
    fn ryvex(&self, dir: &TempDir, args: &[&str]) {
        let target = format!("--target={}", self.m.triple);
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["cc", &target, "--sysroot", "sysroot"])
            .args(args)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(out.status.success(), "ryvex cc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// clang for the target, linking with ld.lld against its C library.
    fn clang(&self, dir: &TempDir, args: &[&str]) {
        let out = Command::new(self.clang)
            .arg(format!("--target={}", self.m.triple))
            .arg(format!("--gcc-toolchain={}", self.usr.display()))
            .arg(format!("--sysroot={}", self.root.display()))
            .args(["-fuse-ld=lld", "-std=gnu17", "-w"])
            .args(self.m.link)
            .args(args)
            .current_dir(&dir.0)
            .output()
            .unwrap();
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

fn shared_libraries(m: &'static Machine) {
    let dir = TempDir::new(&format!("pic-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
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
    eprintln!("{}: shared libraries and programs of position run with {}", m.triple, cross.clang);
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
