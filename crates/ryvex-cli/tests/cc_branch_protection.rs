//! `-fcf-protection=` of x86 and `-mbranch-protection=` of AArch64, by `ryvex
//! cc`: programs with every kind of jump by a register. That of AArch64 runs
//! on a processor of QEMU that checks where they go, and the addresses the
//! functions return to; the same program without protection is stopped there.
//! No processor here checks those of x86-64: the instructions are looked for.
//!
//! A test whose tools are missing says so and is skipped, unless `CI` is
//! set: there it fails.

use std::path::PathBuf;
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cc-protection-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) -> Output {
        Command::new(program).args(args).current_dir(&self.0).output().unwrap()
    }

    /// Runs what must succeed.
    fn made(&self, program: &str, args: &[&str]) {
        let out = self.run(program, args);
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ryvex(&self, args: &[&str]) {
        self.made(env!("CARGO_BIN_EXE_ryvex"), &[&["cc"], args].concat());
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn have(tools: &[&str]) -> bool {
    let missing = tools.iter().find(|t| !Command::new(t).arg("--version").output().is_ok_and(|o| o.status.success()));
    if let Some(tool) = missing {
        if std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false")) {
            panic!("{tool} is not here (CI is set: every tool must be there)");
        }
        eprintln!("{tool}: skipped: not here");
    }
    missing.is_none()
}

/// Functions called by their address, tables of a switch and of labels, a
/// frame of a size known when the program runs, large ones, and the return
/// of `__builtin_setjmp`; without a C library.
const JUMPS: &str = r#"
#define ALONE __attribute__((noinline))
typedef unsigned long word;
static void *buffer[5];
ALONE static int classify(int n) {
  switch (n) {
  case 0: return 7; case 1: return 11; case 2: return 5; case 3: return 90; case 4: return 13;
  case 5: return 2; case 6: return n * 9; case 7: return 1; default: return -1;
  }
}
ALONE static int interpret(const unsigned char *p, int x) {
  static void *ops[] = {&&add, &&mul, &&neg, &&dbl, &&inc, &&end};
  goto *ops[*p++];
add: x += 3; goto *ops[*p++];
mul: x *= 5; goto *ops[*p++];
neg: x = -x; goto *ops[*p++];
dbl: x += x; goto *ops[*p++];
inc: x++; goto *ops[*p++];
end: return x;
}
ALONE static void hop(int n) { if (n) hop(n - 1); __builtin_longjmp(buffer, 1); }
ALONE static int hops(int n) { volatile int k = n; if (__builtin_setjmp(buffer)) return k + 1; hop(n); return 0; }
ALONE static word back(void) { return (word)__builtin_return_address(0); }
ALONE static int sized(int n, int by) {
  int v[n]; for (int i = 0; i < n; i++) v[i] = i * by;
  int s = 0; for (int i = 0; i < n; i++) s += v[i];
  return s + classify(n);
}
ALONE static int large(int n) { volatile char a[9000]; a[n] = n; return a[n] + classify(n); }
ALONE static int apply(int (*f)(int), int n) { return f(n) + 1; }
int run(void) {
  int (*volatile of)(int) = classify;
  int s = 0;
  for (int i = -1; i < 9; i++) s = s * 3 + apply(of, i);
  s += interpret((const unsigned char *)"\0\1\2\3\4\0\5", 2) * 1000;
  s += hops(3) * 100 + sized(10, 3) + large(6);
  word at = back(), here = (word)run;
  return s + (at > here && at < here + 4000 ? 1000000 : 0);
}
"#;

const WANTED: &str = "1061529";

/// The note of the object, by the bits of its property: BTI 1, PAC 2, GCS 4
/// on AArch64; IBT 1 and SHSTK 2 on x86.
fn property(object: &[u8], kind: u32) -> Option<u32> {
    let head = [&b"\x05\0\0\0GNU\0"[..], &kind.to_le_bytes(), &4u32.to_le_bytes()].concat();
    let at = object.windows(head.len()).position(|w| w == head)? + head.len();
    Some(u32::from_le_bytes(object[at..at + 4].try_into().unwrap()))
}

#[test]
fn the_processor_checks_the_jumps_and_the_returns_of_aarch64() {
    if !have(&["qemu-aarch64", "ld.lld"]) {
        return;
    }
    let dir = TempDir::new("aarch64");
    // The number `run` gives, written in decimal; its `_start` is a place
    // the system jumps to.
    let start = r#"
int run(void);
static long call(long n, long a, long b, long c) {
  register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b; register long x2 __asm__("x2") = c;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
  return x0;
}
void _start(void) {
  char text[12]; int n = run(), k = 12;
  do text[--k] = '0' + n % 10; while (n /= 10);
  call(64, 1, (long)(text + k), 12 - k);
  call(94, 0, 0, 0);
  for (;;) ;
}
"#;
    dir.write("jumps.c", &format!("{JUMPS}{start}"));
    let (kind, target) = (0xc000_0000, "--target=aarch64-linux-gnu");
    for level in ["-O0", "-O1", "-O2"] {
        for (choice, bits) in [
            ("none", None),
            ("bti", Some(1)),
            // The jump of `__builtin_longjmp` leaves the second stack where it is.
            ("standard", Some(3)),
            ("bti+pac-ret+leaf", Some(3)),
        ] {
            let option = format!("-mbranch-protection={choice}");
            dir.ryvex(&["-c", level, target, "-ffreestanding", &option, "jumps.c", "-o", "jumps.o"]);
            let object = std::fs::read(dir.0.join("jumps.o")).unwrap();
            assert_eq!(property(&object, kind), bits, "{level} {choice}");
            dir.made("ld.lld", &["-z", "force-bti", "jumps.o", "-o", "jumps"]);
            for processor in ["max", "cortex-a57"] {
                let out = dir.run("qemu-aarch64", &["-cpu", processor, "./jumps"]);
                let checked = processor == "max" && choice == "none";
                assert_eq!(!out.status.success(), checked, "{level} {choice} on {processor}: {out:?}");
                if !checked {
                    assert_eq!(String::from_utf8_lossy(&out.stdout), WANTED, "{level} {choice} on {processor}");
                }
            }
        }
    }
    dir.write("plain.c", "int f(int a) { return a; }\n#ifdef __ARM_FEATURE_PAC_DEFAULT\nint signed_;\n#endif\n");
    dir.ryvex(&["-c", target, "-mbranch-protection=standard", "plain.c", "-o", "plain.o"]);
    let object = std::fs::read(dir.0.join("plain.o")).unwrap();
    assert_eq!(property(&object, kind), Some(7));
    assert!(object.windows(8).any(|w| w == b"\0signed_"));
    let out =
        dir.run(env!("CARGO_BIN_EXE_ryvex"), &["cc", "-c", target, "-mbranch-protection=pac-ret+b-key", "plain.c"]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("key A"), "{out:?}");
}

#[test]
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn the_places_of_the_jumps_of_x86_are_marked() {
    if !have(&["gcc"]) {
        return;
    }
    let dir = TempDir::new("x86");
    dir.write("jumps.c", JUMPS);
    dir.write(
        "main.c",
        "#include <setjmp.h>\n#include <stdio.h>\nint run(void);\nstatic jmp_buf there;\n\
         __attribute__((noinline)) static void leap(int n) { longjmp(there, n); }\n\
         int main(void) {\n  volatile int k = 0;\n  if (setjmp(there) < 3) leap(++k);\n  \
         printf(\"%d\", run() + k - 3);\n}\n",
    );
    let marks = |object: &[u8], mark: [u8; 4]| object.windows(4).filter(|w| *w == mark).count();
    let kind = 0xc000_0002;
    for level in ["-O0", "-O2"] {
        // Of `jumps.c`, its nine functions and the second return of
        // `__builtin_setjmp`; of `main.c`, its two and that of `setjmp`; and
        // the functions of RYVEX that access what is volatile.
        for (choice, jumps, main) in [
            ("none", (None, 0), (None, 0)),
            ("full", (Some(1), 10), (Some(3), 3)),
            ("branch", (Some(1), 10), (Some(1), 3)),
            ("return", (None, 0), (Some(2), 0)),
        ] {
            let option = format!("-fcf-protection={choice}");
            for (name, wanted) in [("jumps", jumps), ("main", main)] {
                let (c, o) = (format!("{name}.c"), format!("{name}.o"));
                dir.ryvex(&["-c", level, &option, &c, "-o", &o]);
                let object = std::fs::read(dir.0.join(&o)).unwrap();
                let marks = marks(&object, [0xf3, 0x0f, 0x1e, 0xfa]);
                assert_eq!(property(&object, kind), wanted.0, "{level} {choice} {name}");
                assert!(marks >= wanted.1 && (marks == 0) == (wanted.1 == 0), "{level} {choice} {name}: {marks}");
                if name == "jumps" {
                    // The jumps by a table are not checked: `notrack jmp`,
                    // by one of the first eight registers or of the others.
                    let short = object.windows(3).any(|w| w[..2] == [0x3e, 0xff] && w[2] & 0xf8 == 0xe0);
                    let long = object.windows(4).any(|w| w[..3] == [0x3e, 0x41, 0xff] && w[3] & 0xf8 == 0xe0);
                    assert_eq!(short || long, wanted.1 > 0, "{level} {choice}");
                }
            }
            dir.made("gcc", &["main.o", "jumps.o", "-o", "all"]);
            let out = dir.run("./all", &[]);
            assert_eq!(String::from_utf8_lossy(&out.stdout), WANTED, "{level} {choice}");
        }
        // Without tables, no jump by a register is left.
        dir.write(
            "switch.c",
            "int f(int n) { switch (n) { case 0: return 7; case 1: return 11; case 2: return 5; case 3: return 90;\n\
             case 4: return 13; case 5: return 2; case 6: return 8; default: return -1; } }\n",
        );
        let jumps = |options: &[&str]| {
            dir.ryvex(&[&["-c", level, "-fcf-protection", "switch.c", "-o", "switch.o"], options].concat());
            std::fs::read(dir.0.join("switch.o")).unwrap().windows(2).any(|w| w == [0x3e, 0xff])
        };
        assert!(jumps(&["-fjump-tables"]) && !jumps(&["-fno-jump-tables"]), "{level}");
    }
    dir.ryvex(&["-c", "-O2", "--target=i686-linux-gnu", "-fcf-protection=branch", "switch.c", "-o", "switch.o"]);
    let object = std::fs::read(dir.0.join("switch.o")).unwrap();
    assert_eq!((property(&object, kind), marks(&object, [0xf3, 0x0f, 0x1e, 0xfb])), (Some(1), 1));
    dir.write("macros.c", "#if __CET__ != 3\n#error\n#endif\n");
    dir.ryvex(&["-c", "-fcf-protection", "macros.c", "-o", "macros.o"]);
}
