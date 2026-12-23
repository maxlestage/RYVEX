//! The atomic operations of LLVM IR, `ryvex ir build`: those that are loops
//! of compare-and-exchange (`fmax`, `uinc_wrap`, `usub_cond`...), those on an
//! `i128`, by the instruction of the target or by `libatomic`, and those at
//! an address that is not aligned, by `libatomic`.
//!
//! Each target gives the values that Rust computes here, alone and from
//! several threads at once; `libatomic` is that of GCC for the target.
//! What makes and runs the programs is in `cross`.

mod cross;

use cross::*;
use std::path::Path;
use std::process::Command;

/// Every operation of `atomicrmw`, with what it writes of the value found
/// and of its operand, two integers of `bits` bits.
type Update = fn(u128, u128, u32) -> u128;

fn signed(x: u128, bits: u32) -> i128 {
    (x << (128 - bits)) as i128 >> (128 - bits)
}

const OPERATIONS: &[(&str, Update)] = &[
    ("xchg", |_, x, _| x),
    ("add", |a, x, _| a.wrapping_add(x)),
    ("sub", |a, x, _| a.wrapping_sub(x)),
    ("and", |a, x, _| a & x),
    ("nand", |a, x, _| !(a & x)),
    ("or", |a, x, _| a | x),
    ("xor", |a, x, _| a ^ x),
    ("max", |a, x, b| if signed(a, b) > signed(x, b) { a } else { x }),
    ("min", |a, x, b| if signed(a, b) < signed(x, b) { a } else { x }),
    ("umax", |a, x, _| a.max(x)),
    ("umin", |a, x, _| a.min(x)),
    ("uinc_wrap", |a, x, _| if a >= x { 0 } else { a + 1 }),
    ("udec_wrap", |a, x, _| if a == 0 || a > x { x } else { a - 1 }),
    ("usub_cond", |a, x, _| if a >= x { a - x } else { a }),
    ("usub_sat", |a, x, _| a.saturating_sub(x)),
];

/// The operands of each operation, cut to its width.
const VALUES: [u128; 9] = [
    0,
    1,
    5,
    0x7f,
    0x80,
    0xffff_ffff_ffff_ffff,
    0x8000_0000_0000_0000_0000_0000_0000_0000,
    0x0123_4567_89ab_cdef_8edc_ba98_7654_3210,
    u128::MAX,
];

/// The IR of a function for each operation on `iBITS` at an address aligned
/// to `align`, and of a read, a write and a compare-and-exchange.
fn operations(bits: u32, align: u32, attributes: &str) -> String {
    let t = format!("i{bits}");
    let mut ir = String::new();
    // An `i128` goes through its address, whose convention every target
    // has.
    let take = |n: &str| format!("  %{n} = load {t}, ptr %{n}p, align {}\n", (bits / 8).min(8));
    let name = |op: &str| format!("{op}_{bits}_{align}");
    for (op, _) in OPERATIONS {
        ir += &format!(
            "define void @{}(ptr %out, ptr %p, ptr %xp) {attributes} {{\n{}  %r = atomicrmw {op} ptr %p, {t} %x \
             seq_cst, align {align}\n  store {t} %r, ptr %out, align 8\n  ret void\n}}\n",
            name(op),
            take("x")
        );
    }
    ir += &format!(
        "define void @{}(ptr %out, ptr %p) {attributes} {{\n  %r = load atomic {t}, ptr %p acquire, align {align}\n  \
         store {t} %r, ptr %out, align 8\n  ret void\n}}\n",
        name("load")
    );
    ir += &format!(
        "define void @{}(ptr %p, ptr %xp) {attributes} {{\n{}  store atomic {t} %x, ptr %p release, align {align}\n  \
         ret void\n}}\n",
        name("store"),
        take("x")
    );
    ir += &format!(
        "define i32 @{}(ptr %out, ptr %p, ptr %xp, ptr %yp) {attributes} {{\n{}{}  %r = cmpxchg weak ptr %p, {t} %x, \
         {t} %y acq_rel monotonic, align {align}\n  %v = extractvalue {{ {t}, i1 }} %r, 0\n  %w = extractvalue {{ {t}, \
         i1 }} %r, 1\n  store {t} %v, ptr %out, align 8\n  %z = zext i1 %w to i32\n  ret i32 %z\n}}\n",
        name("cas"),
        take("x"),
        take("y")
    );
    ir
}

/// The program: every operation on every pair of values, what it returns
/// and what it leaves, then threads that count together.
fn program(widths: &[(u32, u32)]) -> (String, String) {
    let mut c = String::from(
        "#include <pthread.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n\
         static _Alignas(16) unsigned char room[64];\n",
    );
    let mut main = String::new();
    let mut want = String::new();
    for &(bits, align) in widths {
        let bytes = bits as usize / 8;
        let mask = u128::MAX >> (128 - bits);
        let id = format!("{bits}_{align}");
        // The values as bytes, the low one first or last as the target has
        // them.
        c += &format!("static const _Alignas(16) unsigned char v_{id}[][{bytes}] = {{\n");
        for v in VALUES {
            let v = v & mask;
            let list = |le: bool| {
                let mut b = v.to_le_bytes()[..bytes].to_vec();
                if !le {
                    b.reverse();
                }
                format!("{{{}}}", b.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","))
            };
            c += &format!(
                "#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__\n{},\n#else\n{},\n#endif\n",
                list(true),
                list(false)
            );
        }
        c += "};\n";
        c += &format!("extern void load_{id}(void *, void *), store_{id}(void *, const void *);\n");
        c += &format!("extern int cas_{id}(void *, void *, const void *, const void *);\n");
        c += &format!(
            "static uint64_t sum_{id}(const unsigned char *b) {{\n  uint64_t h = 14695981039346656037u;\n  for (int i = \
             0; i < {bytes}; i++)\n#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__\n    h = (h ^ b[i]) * \
             1099511628211u;\n#else\n    h = (h ^ b[{bytes} - 1 - i]) * 1099511628211u;\n#endif\n  return h;\n}}\n"
        );
        // An address that is a multiple of `align` and of no more, but for
        // the operations that are aligned.
        let at = if align as usize >= bytes { 16 } else { 16 + align as usize };
        let hash = |v: u128| {
            (v & mask).to_le_bytes()[..bytes]
                .iter()
                .fold(14695981039346656037u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(1099511628211))
        };
        let mut calls = String::new();
        for (op, update) in OPERATIONS {
            c += &format!("extern void {op}_{id}(void *, void *, const void *);\n");
            calls += &format!(
                "    {op}_{id}(old, p, v_{id}[j]); h = h * 31 + sum_{id}(old); h = h * 31 + sum_{id}(p); memcpy(p, \
                 v_{id}[i], {bytes});\n    if (i == 2 && j == 1) printf(\"{op}_{id} %llx\\n\", (unsigned long long)h);\n"
            );
            let _ = update;
        }
        main += &format!(
            "  {{ uint64_t h = 1; unsigned char *p = room + {at}; _Alignas(16) unsigned char old[16];\n  for (int i = 0; \
             i < {n}; i++) for (int j = 0; j < {n}; j++) {{\n    memcpy(p, v_{id}[i], {bytes});\n{calls}\
             \x20   store_{id}(p, v_{id}[j]); load_{id}(old, p); h = h * 31 + sum_{id}(old);\n\
             \x20   for (int k = 0; k < {n}; k++) {{ memcpy(p, v_{id}[i], {bytes}); int w = cas_{id}(old, p, v_{id}[j], \
             v_{id}[k]); h = h * 31 + sum_{id}(old); h = h * 31 + sum_{id}(p) + w; }}\n  }}\n\
             \x20 for (int i = 0; i < 64; i++) if (room[i] && (i < {at} || i >= {at} + {bytes})) printf(\"byte %d\\n\", \
             i);\n  memset(room, 0, 64); printf(\"{id} %llx\\n\", (unsigned long long)h); }}\n",
            n = VALUES.len()
        );
        let mut h = 1u64;
        let add = |h: &mut u64, x: u64| *h = h.wrapping_mul(31).wrapping_add(x);
        for (i, &a) in VALUES.iter().enumerate() {
            for (j, &x) in VALUES.iter().enumerate() {
                let (a, x) = (a & mask, x & mask);
                for (op, update) in OPERATIONS {
                    add(&mut h, hash(a));
                    add(&mut h, hash(update(a, x, bits)));
                    if (i, j) == (2, 1) {
                        want += &format!("{op}_{id} {h:x}\n");
                    }
                }
                add(&mut h, hash(x));
                for y in VALUES {
                    add(&mut h, hash(a));
                    let w = u64::from(a == x);
                    add(&mut h, hash(if a == x { y } else { a }).wrapping_add(w));
                }
            }
        }
        want += &format!("{id} {h:x}\n");
        // Four threads that add, and count modulo 1000 together.
        c += &format!(
            "static void *add_{id}(void *p) {{\n  _Alignas(16) unsigned char old[16];\n  for (int i = 0; i < 5000; i++) \
             add_{bits}_{align}_by(old, p);\n  return 0;\n}}\n"
        )
        .replace(&format!("add_{bits}_{align}_by(old, p)"), &format!("add_{id}(old, p, v_{id}[1])"))
        .replacen(&format!("*add_{id}"), &format!("*adds_{id}"), 1);
        main += &format!(
            "  {{ pthread_t t[4]; unsigned char *p = room + {at}; _Alignas(16) unsigned char v[16];\n    for (int i = 0; i \
             < 4; i++) pthread_create(&t[i], 0, adds_{id}, p);\n    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);\n    \
             load_{id}(v, p); printf(\"threads %llx\\n\", (unsigned long long)sum_{id}(v)); memset(room, 0, 64); }}\n"
        );
        want += &format!("threads {:x}\n", hash(20000));
    }
    (format!("{c}int main(void) {{\n{main}  return 0;\n}}\n"), want)
}

/// The operations on each width and alignment on a target, whose code for
/// 16 bytes calls `libatomic` if `library`.
fn on(m: &'static Machine, attributes: &str, library: bool) {
    let dir = TempDir::new(&format!("ir-atomics-{}-{library}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    // The static libatomic of these two is of no use to a program at any
    // address: lld refuses the one of LoongArch, and a program of clang
    // alone crashes in the one of SPARC64.
    if matches!(m.triple, "loongarch64-linux-gnu" | "sparc64-linux-gnu")
        && !cross.usr.join("lib/gcc-cross").join(m.triple).join("13/libatomic.so").exists()
    {
        eprintln!("{}: skipped: no shared libatomic under {}", m.triple, cross.usr.display());
        return;
    }
    let i128 = !matches!(m.triple, "i686-linux-gnu" | "arm-linux-gnueabihf");
    let mut widths = vec![(8, 1), (16, 2), (32, 4), (64, 8), (16, 1), (32, 2), (64, 1), (64, 4)];
    if i128 {
        widths.extend([(128, 16), (128, 8)]);
    }
    // The ABI of i686 aligns 8 bytes to 4, where its instruction works.
    let (c, want) = program(&widths);
    std::fs::write(dir.0.join("main.c"), c).unwrap();
    cross.clang(&dir, &["-S", "-emit-llvm", "-x", "c++", "-c", "probe.cpp", "-o", "probe.ll"]);
    let probe = std::fs::read_to_string(dir.0.join("probe.ll")).unwrap();
    let mut ir: String = probe.lines().filter(|l| l.starts_with("target ")).map(|l| format!("{l}\n")).collect();
    widths.iter().for_each(|&(bits, align)| ir += &operations(bits, align, attributes));
    std::fs::write(dir.0.join("ops.ll"), ir).unwrap();
    for level in ["-O0", "-O2"] {
        build(&dir, &["ops.ll", level, "-fPIE", "--object", "-o", "ops.o"]);
        let symbols = readelf(&dir, &["-sW", "ops.o"]);
        let undefined = |name: &str| symbols.lines().any(|l| l.contains(" UND ") && l.ends_with(name));
        assert!(undefined(" __atomic_load") && undefined(" __atomic_compare_exchange"), "{symbols}");
        if i128 {
            assert_eq!(symbols.contains(" __ryvex_atomic_cas_16"), !library, "{symbols}");
        }
        cross.clang(
            &dir,
            &["-O1", "-x", "c", "-std=c11", "main.c", "-x", "none", "ops.o", "-latomic", "-lpthread", "-o", "p"],
        );
        let (code, got) = cross.run(&dir, "p");
        for (got, want) in got.lines().zip(want.lines()) {
            assert_eq!(got, want, "{} {level}", m.triple);
        }
        assert_eq!((code, got), (Some(0), want.clone()), "{} {level}", m.triple);
    }
}

#[test]
fn operations_here_with_cmpxchg16b() {
    on(&HOST, "\"target-features\"=\"+cx8,+cx16,+sse2\"", false);
}

#[test]
fn operations_here_with_libatomic() {
    on(&HOST, "", true);
}

#[test]
fn operations_on_aarch64() {
    on(&AARCH64, "", false);
}

#[test]
fn operations_on_riscv64() {
    on(&RISCV64, "", true);
}

#[test]
fn operations_on_s390x() {
    on(&S390X, "", true);
}

#[test]
fn operations_on_ppc64le() {
    on(&PPC64LE, "", true);
}

#[test]
fn operations_on_loongarch64() {
    on(&LOONGARCH64, "", true);
}

#[test]
fn operations_on_mips64() {
    on(&MIPS64, "", true);
}

#[test]
fn operations_on_sparc64() {
    on(&SPARC64, "", true);
}

#[test]
fn operations_on_i686() {
    on(&I686, "", true);
}

#[test]
fn operations_on_armv7() {
    on(&ARMV7, "", true);
}

/// The operations on floats, `fmax` and `fmin` with a NaN as
/// `llvm.maxnum`, `fmaximum` and `fminimum` as `llvm.maximum`.
#[test]
fn operations_on_floats() {
    let dir = TempDir::new("ir-atomics-floats");
    let Some(cross) = Cross::find(&HOST, &dir) else { return };
    let mut ir = String::from("target triple = \"x86_64-unknown-linux-gnu\"\n");
    let mut c = String::from("#include <math.h>\n#include <stdio.h>\n");
    let mut main = String::new();
    for (t, name, align) in [("float", "f", 4), ("double", "d", 8), ("float", "uf", 1), ("double", "ud", 4)] {
        for op in ["fadd", "fsub", "fmax", "fmin", "fmaximum", "fminimum"] {
            ir += &format!(
                "define {t} @{op}_{name}(ptr %p, {t} %x) {{\n  %r = atomicrmw {op} ptr %p, {t} %x monotonic, align \
                 {align}\n  ret {t} %r\n}}\n"
            );
            c += &format!("{t} {op}_{name}({t} *, {t});\n");
            main += &format!(
                "  for (int i = 0; i < 6; i++) for (int j = 0; j < 6; j++) {{ {t} o = v[i], r = {op}_{name}(&o, v[j]); \
                 {t} w = {}; if (!same(r, v[i]) || !same(o, w)) printf(\"{op}_{name} %d %d: %g %g not %g\\n\", i, j, \
                 (double)r, (double)o, (double)w); else n++; }}\n",
                match op {
                    "fadd" => format!("({t})(v[i] + v[j])"),
                    "fsub" => format!("({t})(v[i] - v[j])"),
                    "fmax" => "isnan(v[i]) ? v[j] : isnan(v[j]) ? v[i] : v[i] > v[j] ? v[i] : v[j]".into(),
                    "fmin" => "isnan(v[i]) ? v[j] : isnan(v[j]) ? v[i] : v[i] < v[j] ? v[i] : v[j]".into(),
                    "fmaximum" =>
                        "isnan(v[i] + v[j]) && (isnan(v[i]) || isnan(v[j])) ? NAN : v[i] == v[j] && signbit(v[i]) \
                                   ? v[j] : v[i] == v[j] ? v[i] : v[i] > v[j] ? v[i] : v[j]"
                            .into(),
                    _ => "isnan(v[i] + v[j]) && (isnan(v[i]) || isnan(v[j])) ? NAN : v[i] == v[j] && signbit(v[i]) ? \
                          v[i] : v[i] == v[j] ? v[j] : v[i] < v[j] ? v[i] : v[j]"
                        .into(),
                }
            );
        }
    }
    // Of two zeros, `fmax` gives either.
    c += "static int same(double a, double b) { return isnan(a) ? isnan(b) : a == b; }\nint main(void) {\n  int n = 0;\n  \
          float v[] = {1.5f, -2.25f, 0, NAN, INFINITY, -INFINITY};\n";
    c += &main;
    c += "  double z = 0, m = -0.0, r = z; fminimum_d(&r, m); n += !!signbit(r); r = m; fmaximum_d(&r, z); n += \
          !signbit(r);\n  printf(\"%d\\n\", n);\n}\n";
    std::fs::write(dir.0.join("ops.ll"), ir).unwrap();
    std::fs::write(dir.0.join("main.c"), c).unwrap();
    for level in ["-O0", "-O2"] {
        build(&dir, &["ops.ll", level, "-fPIE", "--object", "-o", "ops.o"]);
        cross.clang(
            &dir,
            &["-O1", "-x", "c", "-std=c11", "main.c", "-x", "none", "ops.o", "-latomic", "-lm", "-o", "p"],
        );
        assert_eq!(cross.run(&dir, "p").1, format!("{}\n", 4 * 6 * 36 + 2), "{level}");
    }
}

/// Without a library that has them, they are refused.
#[test]
fn what_is_refused() {
    let dir = TempDir::new("ir-atomics-refused");
    for (triple, features, ty, align) in [
        ("x86_64-pc-windows-msvc", "-cx16", "i128", 16),
        ("x86_64-w64-windows-gnu", "+cx16", "i128", 8),
        ("arm64-apple-macosx11.0.0", "", "i64", 4),
        ("x86_64-unknown-linux-gnu", "", "i24", 4),
    ] {
        let ll = format!(
            "target triple = \"{triple}\"\ndefine void @f(ptr %p) \"target-features\"=\"{features}\" {{\n  %x = \
             atomicrmw add ptr %p, {ty} 1 seq_cst, align {align}\n  ret void\n}}\n"
        );
        std::fs::write(dir.0.join("p.ll"), ll).unwrap();
        let (done, said) = ir_build(&dir, &["p.ll", "--object", "-o", "p.o"]);
        assert!(!done && said.contains("atomic operation"), "{triple} {ty}: {said}");
    }
}

/// A whole program that adds to an `i128` and to an `i32` that is not
/// aligned.
fn whole(triple: &str) -> String {
    format!(
        "target triple = \"{triple}\"\n@wide = global i128 18446744073709551615, align 16\n\
         @bytes = global [8 x i8] c\"\\00\\07\\07\\07\\07\\00\\00\\00\"\n\
         @text = constant [15 x i8] c\"%llu %llu %d\\0A\\00\\00\"\ndeclare i32 @printf(ptr, ...)\n\
         define i32 @main() {{\n  %a = atomicrmw add ptr @wide, i128 3 seq_cst, align 16\n  \
         %b = load atomic i128, ptr @wide seq_cst, align 16\n  %low = trunc i128 %b to i64\n  \
         %s = lshr i128 %b, 64\n  %high = trunc i128 %s to i64\n  \
         %p = getelementptr i8, ptr @bytes, i64 1\n  %c = atomicrmw add ptr %p, i32 1 seq_cst, align 1\n  \
         %r = call i32 (ptr, ...) @printf(ptr @text, i64 %low, i64 %high, i32 %c)\n  ret i32 0\n}}\n"
    )
}

/// `ryvex ir build` links a program that needs libatomic with it, without
/// `-latomic` on its command line, for each kind of output.
fn links_by_itself(m: &'static Machine, triple: &str) {
    let dir = TempDir::new(&format!("ir-latomic-{}", m.triple));
    let Some(cross) = Cross::find(m, &dir) else { return };
    let gcc = cross.usr.join("lib/gcc-cross").join(m.triple);
    if m.qemu.is_some() && !gcc.join("13/libatomic.so").exists() {
        eprintln!("{}: skipped: no shared libatomic under {}", m.triple, cross.usr.display());
        return;
    }
    std::fs::write(dir.0.join("p.ll"), whole(triple)).unwrap();
    for output in [&["-O0"][..], &["-O2"], &["-O2", "-pie"]] {
        let args: Vec<&str> = ["p.ll", "-o", "p"].iter().chain(output).copied().collect();
        build(&dir, &args);
        assert_eq!(cross.run(&dir, "p"), (Some(0), "2 1 117901063\n".into()), "{} {output:?}", m.triple);
    }
}

#[test]
fn a_program_is_linked_with_libatomic_by_itself() {
    links_by_itself(&HOST, "x86_64-unknown-linux-gnu");
    links_by_itself(&AARCH64, "aarch64-unknown-linux-gnu");
    links_by_itself(&RISCV64, "riscv64-unknown-linux-gnu");
    links_by_itself(&LOONGARCH64, "loongarch64-unknown-linux-gnu");
    links_by_itself(&PPC64LE, "powerpc64le-unknown-linux-gnu");
    links_by_itself(&MIPS64, "mips64-unknown-linux-gnuabi64");
    links_by_itself(&S390X, "s390x-unknown-linux-gnu");
    links_by_itself(&SPARC64, "sparc64-unknown-linux-gnu");
}

/// Where the library is not installed, the command says so and what to
/// install, and writes no program.
#[test]
fn a_missing_libatomic_is_said() {
    // `CC` below names a compiler in a directory that has the name of RYVEX,
    // which must not make it RYVEX.
    let dir = TempDir::new("ryvex-latomic-missing");
    // Another architecture: a root with a C library and nothing else.
    let lib = dir.0.join("root/usr/riscv64-linux-gnu/lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(lib.join("crti.o"), "").unwrap();
    std::fs::write(dir.0.join("p.ll"), whole("riscv64-unknown-linux-gnu")).unwrap();
    let said = |ll: &str, name: &str, value: &Path| {
        let out = Command::new(env!("CARGO_BIN_EXE_ryvex"))
            .args(["ir", "build", ll, "-o", "p"])
            .env(name, value)
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(!out.status.success() && !dir.0.join("p").exists());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    if cfg!(not(all(target_arch = "riscv64", target_os = "linux"))) {
        let text = said("p.ll", "RYVEX_CROSS_ROOT", &dir.0.join("root"));
        assert!(text.contains("libatomic for riscv64") && text.contains("install it"), "{text}");
    }
    // This system: a compiler that links nothing and finds nothing.
    if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        use std::os::unix::fs::PermissionsExt;
        let cc = dir.0.join("cc");
        std::fs::write(&cc, "#!/bin/sh\ncase $1 in -print-file-name=*) echo libatomic.so;; *) exit 1;; esac\n")
            .unwrap();
        std::fs::set_permissions(&cc, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.0.join("h.ll"), whole("x86_64-unknown-linux-gnu")).unwrap();
        let text = said("h.ll", "CC", &cc);
        assert!(text.contains("does not find libatomic") && text.contains("install it"), "{text}");
    }
}
