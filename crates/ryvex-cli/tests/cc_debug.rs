//! `ryvex cc -g` on every ELF target of Linux: x86-64, AArch64, RISC-V 64,
//! LoongArch64, PowerPC64 (ELFv2, both byte orders), MIPS64 (both), s390x,
//! SPARC64, i686, ARMv7 and RISC-V 32.
//!
//! For each target, a C program that needs no C library is compiled with
//! `-g -c`, at `-O0` and at `-O2`, and:
//!
//! - the object has the sections of the debugging information, in the
//!   class and the byte order of the target, `.debug_frame` where its
//!   unwinding tables are not `.eh_frame` (RISC-V 32, ARMv7), and
//!   `.debug_loclists` with the optimizer (the parameters in registers);
//!   RYVEX reads its lines back: every statement at `-O0`, the start and
//!   the calls of each function at `-O2`;
//! - `llvm-dwarfdump --verify` reads the object without a complaint;
//! - linked by `ld.lld` with an entry written for the target (assembled by
//!   clang, or clang-18 where clang lacks the target), the executable is
//!   read the same and runs (under QEMU, natively on x86), with the status
//!   the program computes;
//! - a debugger, through the stub of QEMU (`qemu-ARCH -g PORT` and
//!   `gdb-multiarch`, when it is on the path), or `gdb` natively on x86,
//!   stops on a function and on a line, gives the backtrace, prints the
//!   parameters and the variables of each frame, arrays, structures,
//!   bit-fields, floats, and the type of a structure; with the optimizer,
//!   it stops on a recursive function and prints its parameter, in that
//!   frame and in those of its callers. The stub of QEMU does not write the
//!   register windows of SPARC64 to the stack, where GDB reads those of the
//!   callers: a command of GDB written here does it first.
//!
//! A second program has variables in nested blocks, one hiding another of
//! the same name, and qualified types. A debugger lists the variables in
//! scope, innermost first, as with clang, finds the inner one of two of the
//! same name, gives the types with their qualifiers; with the optimizer, a
//! variable is shown with its value or optimized out, never with another
//! value, and not shown out of its block.
//!
//! A third program has functions inlined with the optimizer, one in
//! another, one with a loop, one from a header. A debugger stopped in a
//! function they call shows the inlined calls as frames of their own, with
//! the line of the code of each and of the call, their parameters and
//! their variables, as with clang; without the optimizer, nothing is
//! inlined. A fourth names its types (`typedef`): the variables, members,
//! parameters and results have the names of the types they were declared
//! with, qualified as written, and a debugger gives the same types as for
//! clang.
//!
//! A fifth has variables aligned beyond what the frame guarantees
//! (`_Alignas(64)`, a structure aligned to 64 by its member, an array of
//! such structures of variable length), in a plain function, one that takes
//! memory from the stack (`alloca`) and a variadic one: their addresses are
//! rounded when the program runs, and their DWARF expressions round them
//! the same way. A debugger prints their values, finds them at the
//! addresses the program took, aligned; without the optimizer, it prints
//! the same as for the program compiled by clang, where a clang knows the
//! target.
//!
//! Another is stepped through: `step`, `next`, `finish` and a breakpoint in
//! functions written on one line, with several calls, with variable
//! arguments, stop on the same lines and give the same backtraces as for
//! the program compiled by clang; and at every instruction of its
//! functions, those of the prologues and of the epilogues too, with the
//! optimizer and without, the backtrace has every caller down to `main`.
//!
//! A tool that is not installed skips its part, with a message.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const RYVEX: &str = env!("CARGO_BIN_EXE_ryvex");

/// The program: it returns 10.
const PROGRAM: &str = "struct point { int x; int y; };
struct node { struct node *next; double value; unsigned flags : 3; char name[8]; };
long total = 5;

static int square(int v)
{
    int r = v * v;
    return r;
}

int sum(const int *a, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += square(a[i]);
    }
    return s;
}

int fact(int n)
{
    if (n <= 1)
        return 1;
    return n * fact(n - 1);
}

int main(void)
{
    int nums[4] = {1, 2, 3, 4};
    struct point p = {3, 4};
    struct node nd = {0, 2.5, 5, \"abc\"};
    double d = 1.5;
    float f = 0.25f;
    short sh = -7;
    unsigned char uc = 200;
    long long big = 1234567890123LL;
    int s = sum(nums, 4);
    total += s + p.x + nd.flags + fact(4) + sh + uc + (int)(big >> 30);
    return (int)(total % 100) + (int)d + (int)f;
}
";

/// The program of the blocks: it returns 113.
const SCOPES: &str = "static int sink;
__attribute__((noinline)) int g(int v) { sink += v; return v & 3; }

__attribute__((noinline)) int work(int n, const char *const name)
{
    int x = n * 2;
    const int k = 7;
    volatile int vol = 3;
    for (int i = 0; i < n; i++) {
        int x = i + 100;
        x += g(x);
        {
            int y = x * 3;
            g(y);
        }
    }
    int total = x + k + vol;
    total += g(total);
    return total + name[0];
}

int main(void) { return work(3, \"abc\") & 0x7f; }
";

/// The program of the inlined calls (with [`HEADER`]): it returns 9.
const INLINED: &str = "static int sink;
__attribute__((noinline)) int twice(int v) { sink += v; return v * 2; }
#include \"inl.h\"

static inline int scale(int v)
{
    int r = v * 3;
    return twice(r) + 1;
}

static inline int both(int a, int b)
{
    int s = scale(a) + scale(b);
    return s;
}

static inline int accumulate(int n)
{
    int total = 0;
    for (int i = 0; i < n; i++)
        total += twice(i + n);
    return total;
}

int main(void)
{
    int t = both(1, 2);
    t += accumulate(t / 10);
    t += from_header(t);
    return (t + sink) & 0x7f;
}
";

/// The header of [`INLINED`].
const HEADER: &str = "static inline int from_header(int x)
{
    int y = x + 1;
    return twice(y);
}
";

/// The program of the names of types: it returns 10.
const TYPEDEFS: &str = "typedef char *cstr;
typedef const int cint;
typedef struct pt { int x, y; } pt_t;
typedef pt_t *pt_ptr;
typedef unsigned long size;
typedef int (*binop)(int, int);
typedef size count;
struct holder { cstr name; pt_t where; count n; binop op; const cstr label; };

static int add(int a, int b) { return a + b; }

__attribute__((noinline)) size measure(const cstr *names, pt_ptr p, cint k, struct holder *h)
{
    count n = 0;
    cstr first = names[0];
    for (cint *q = &k; *q > n; n++)
        ;
    return n + p->x + (size)first[0] + h->op(1, 2);
}

int main(void)
{
    char a[] = \"ab\";
    cstr names[1] = {a};
    pt_t where = {1, 2};
    struct holder h = {a, {3, 4}, 5, add, a};
    return (int)(measure((const cstr *)names, &where, 3, &h) - 97) + h.where.x;
}
";

/// The program of the slots aligned beyond the frame: it returns 43. Each
/// function keeps the addresses it takes in `seen`, which a debugger
/// compares with those of the variables.
const ALIGNED: &str = "struct line { _Alignas(64) unsigned char bytes[40]; long tag; };
void *seen[8];
static int sink;

__attribute__((noinline)) int use(void *p, int v) { sink += v; return p != 0; }

__attribute__((noinline)) long plain(int seed)
{
    _Alignas(64) int x = seed;
    struct line l = {{1, 2, 3}, 77};
    seen[0] = &x;
    seen[1] = &l;
    use(&l, x);
    return x + l.tag + l.bytes[2];
}

__attribute__((noinline)) long dynamic(int n)
{
    _Alignas(64) int x = n * 5;
    struct line l = {{4, 5}, 12};
    char *p = __builtin_alloca(n * 3 + 1);
    p[0] = 3;
    struct line v[n];
    for (int i = 0; i < n; i++) {
        v[i] = l;
        v[i].tag = i * 10;
        v[i].bytes[0] = (unsigned char)i;
    }
    seen[2] = &x;
    seen[3] = &l;
    seen[4] = &v[1];
    use(p, n);
    return x + l.tag + v[1].tag + p[0];
}

__attribute__((noinline)) long variadic(int n, ...)
{
    _Alignas(64) long x = n;
    _Alignas(128) double d[2] = {0.5, 0.25};
    struct line l = {{9}, 33};
    __builtin_va_list ap;
    __builtin_va_start(ap, n);
    long s = 0;
    for (int i = 0; i < n; i++)
        s += __builtin_va_arg(ap, long);
    __builtin_va_end(ap);
    seen[5] = &x;
    seen[6] = d;
    seen[7] = &l;
    use(&l, (int)s);
    return s + x + l.tag + (long)(d[0] * 4);
}

int main(void)
{
    long t = plain(7) + dynamic(3) + variadic(3, 1L, 2L, 3L);
    return (int)(t & 0x7f);
}
";

/// The program of the steps: it returns 120. Each function has one caller, so
/// that its name says what the backtrace must be ([`CALLERS`]).
const STEPS: &str = "static volatile int seed = 5;
__attribute__((noinline)) int leaf(int a, int b) { return a * b + 3; }

__attribute__((noinline)) int gather(int n, int k, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, k);
    int s = k;
    for (int i = 0; i < n; i++)
        s += leaf(__builtin_va_arg(ap, int), s);
    s += n;
    __builtin_va_end(ap);
    return s;
}

__attribute__((noinline)) int middle(int n)
{
    int x = n + 1, y = n * 2;
    int r = gather(2, x, y, n);
    r += x * y;
    return r + n;
}

int main(void)
{
    int a = seed;
    int b = a * 3;
    int r = middle(a);
    r += a;
    return (r + b) & 0x7f;
}
";

/// The functions of [`STEPS`], from the last called to the first.
const CALLERS: [&str; 4] = ["leaf", "gather", "middle", "main"];

/// The entry of the executables: calls `main`, then exits with what it
/// returned; and the memory functions a compiler may call.
const START: &str = r#"#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n call main\n mov %eax, %edi\n mov $60, %eax\n syscall\n");
#elif defined(__aarch64__)
__asm__(".globl _start\n_start:\n bl main\n mov x8, #93\n svc #0\n");
#elif defined(__riscv)
__asm__(".globl _start\n_start:\n call main\n li a7, 93\n ecall\n");
#elif defined(__loongarch__)
__asm__(".globl _start\n_start:\n bl main\n li.w $a7, 93\n syscall 0\n");
#elif defined(__powerpc64__)
__asm__(".globl _start\n_start:\n lis 2, .TOC.@highest\n ori 2, 2, .TOC.@higher\n rldicr 2, 2, 32, 31\n"
        " oris 2, 2, .TOC.@h\n ori 2, 2, .TOC.@l\n stdu 1, -64(1)\n bl main\n nop\n li 0, 1\n sc\n");
#elif defined(__s390x__)
__asm__(".globl _start\n_start:\n aghi %r15, -160\n brasl %r14, main\n svc 1\n");
#elif defined(__mips__)
__asm__(".globl _start\n.set noreorder\n_start:\n daddiu $sp, $sp, -32\n dla $gp, _gp\n dla $t9, main\n"
        " jalr $t9\n nop\n move $a0, $v0\n li $v0, 5058\n syscall\n nop\n.set reorder\n");
#elif defined(__sparc__)
__asm__(".globl _start\n_start:\n save %sp, -192, %sp\n call main\n nop\n mov 1, %g1\n ta 0x6d\n"
        "write_windows:\n flushw\n nop\n");
#elif defined(__i386__)
__asm__(".globl _start\n_start:\n call main\n mov %eax, %ebx\n mov $1, %eax\n int $0x80\n");
#elif defined(__arm__)
__asm__(".globl _start\n_start:\n bl main\n mov r7, #1\n svc #0\n");
#endif
typedef __SIZE_TYPE__ size_t;
void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = (char)c; return d; }
"#;

/// The commands of GDB that the tests add, on SPARC64.
///
/// The registers of the callers are in the register windows of the
/// processor. The kernel writes them to the stack when a debugger stops
/// a program; the stub of QEMU does not, and GDB would read there what
/// was in memory before. `windows` runs the `flushw` of [`START`], which
/// writes them, then goes back. GDB takes the program for one that has
/// moved since: `away` runs an instruction before the next command, without
/// which it would stop on the same breakpoint again.
const WINDOWS: &str = "define windows
  set $at = (unsigned long)$pc
  set $after = (unsigned long)$npc
  set $pc = (unsigned long)&write_windows
  select-frame 0
  set $npc = (unsigned long)&write_windows + 4
  stepi
  set $pc = $at
  select-frame 0
  set $npc = $after
end
define away
  disable
  stepi
  enable
end
";

/// The backtrace at each of the next instructions, as many as the argument
/// says; with [`WINDOWS`] in the place of `WINDOWS`.
const WALK: &str = "define walk
  set $steps = 0
  while $steps < $arg0
    WINDOWS
    bt
    stepi
    set $steps = $steps + 1
  end
end
";

struct Target {
    /// What `--target` names for RYVEX.
    triple: &'static str,
    /// What clang assembles the entry for.
    clang: &'static [&'static str],
    /// The emulator that runs its programs.
    qemu: &'static str,
    class64: bool,
    big_endian: bool,
    /// Whether its objects get `.debug_frame` (no `.eh_frame`).
    debug_frame: bool,
    /// Whether QEMU keeps the registers of the callers in windows that GDB
    /// does not see ([`WINDOWS`]).
    windows: bool,
}

const fn target(triple: &'static str, clang: &'static [&'static str], qemu: &'static str) -> Target {
    Target { triple, clang, qemu, class64: true, big_endian: false, debug_frame: false, windows: false }
}

const TARGETS: [Target; 13] = [
    target("x86_64-linux-gnu", &["--target=x86_64-linux-gnu"], "qemu-x86_64"),
    target("aarch64-linux-gnu", &["--target=aarch64-linux-gnu"], "qemu-aarch64"),
    target("riscv64-linux-gnu", &["--target=riscv64-linux-gnu"], "qemu-riscv64"),
    target("loongarch64-linux-gnu", &["--target=loongarch64-linux-gnu"], "qemu-loongarch64"),
    target("powerpc64le-linux-gnu", &["--target=powerpc64le-linux-gnu"], "qemu-ppc64le"),
    Target {
        big_endian: true,
        ..target("powerpc64-linux-gnuabielfv2", &["--target=powerpc64-linux-gnu", "-mabi=elfv2"], "qemu-ppc64")
    },
    Target {
        big_endian: true,
        ..target("s390x-linux-gnu", &["--target=s390x-linux-gnu", "-march=z196"], "qemu-s390x")
    },
    target(
        "mips64el-linux-gnuabi64",
        &["--target=mips64el-linux-gnuabi64", "-fno-pic", "-mno-abicalls"],
        "qemu-mips64el",
    ),
    Target {
        big_endian: true,
        ..target(
            "mips64-linux-gnuabi64",
            &["--target=mips64-linux-gnuabi64", "-fno-pic", "-mno-abicalls"],
            "qemu-mips64",
        )
    },
    Target {
        big_endian: true,
        windows: true,
        ..target("sparc64-linux-gnu", &["--target=sparc64-linux-gnu"], "qemu-sparc64")
    },
    Target { class64: false, ..target("i686-linux-gnu", &["--target=i686-linux-gnu"], "qemu-i386") },
    Target {
        class64: false,
        debug_frame: true,
        ..target("armv7-linux-gnueabihf", &["--target=armv7-linux-gnueabihf"], "qemu-arm")
    },
    Target {
        class64: false,
        debug_frame: true,
        ..target("riscv32-linux-gnu", &["--target=riscv32-linux-gnu"], "qemu-riscv32")
    },
];

/// A directory of its own for a test, removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cc-debug-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn installed(tool: &str, version: &str) -> bool {
    Command::new(tool).arg(version).stdin(Stdio::null()).output().is_ok_and(|o| o.status.success())
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// Runs a command; another test may fork while the program is still open
/// for writing, which fails with ETXTBSY for a moment.
fn output(cmd: &mut Command) -> std::io::Result<Output> {
    let mut tries = 0;
    loop {
        match cmd.stdin(Stdio::null()).output() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

/// Waits for a child at most `limit`; kills it after. Its output is read
/// while it runs: a pipe that nobody reads stops it once full.
fn wait_for(mut child: std::process::Child, limit: Duration) -> Option<Output> {
    fn read(from: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut bytes = vec![];
            let _ = from.map(|mut f| f.read_to_end(&mut bytes));
            bytes
        })
    }
    let (stdout, stderr) = (read(child.stdout.take()), read(child.stderr.take()));
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Some(Output { status, stdout: stdout.join().ok()?, stderr: stderr.join().ok()? });
            }
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Whether the programs of a target run on this machine without QEMU.
fn native(t: &Target) -> bool {
    cfg!(all(target_arch = "x86_64", target_os = "linux")) && matches!(t.triple, "x86_64-linux-gnu" | "i686-linux-gnu")
}

/// The sorted lines of the line table of an object, as RYVEX reads it.
fn lines(object: &[u8]) -> Vec<u32> {
    let line = ryvex_codegen::elf::section(object, ".debug_line").unwrap().expect(".debug_line");
    let mut lines: Vec<u32> = ryvex_debug::dwarf::decode_lines(line).unwrap().iter().map(|r| r.1).collect();
    lines.sort();
    lines.dedup();
    lines
}

/// `llvm-dwarfdump --verify` on a file, when it is installed.
fn verify(path: &Path, what: &str) {
    if !installed("llvm-dwarfdump", "--version") {
        return;
    }
    let out = Command::new("llvm-dwarfdump").arg("--verify").arg(path).output().unwrap();
    assert!(out.status.success() && text(&out).contains("No errors."), "{what}: {}", text(&out));
}

/// The object of the entry, assembled by the first clang that knows the
/// target; None (said) when none does.
fn entry(dir: &Path, t: &Target) -> Option<PathBuf> {
    let source = dir.join("start.c");
    std::fs::write(&source, START).unwrap();
    let object = dir.join("start.o");
    for clang in ["clang", "clang-18", "clang-21", "clang-20", "clang-19"] {
        let mut cmd = Command::new(clang);
        cmd.args(t.clang).args(["-O1", "-ffreestanding", "-fno-builtin", "-c"]).arg(&source).arg("-o").arg(&object);
        if cmd.stdin(Stdio::null()).output().is_ok_and(|o| o.status.success()) {
            return Some(object);
        }
    }
    eprintln!("{}: no clang assembles its entry here: not linked", t.triple);
    None
}

/// What a debugger prints of `commands` on the program at `path`: GDB
/// natively, or `gdb-multiarch` through the stub of QEMU on a free port.
/// None (said) when it cannot be had here.
fn debug(t: &Target, path: &Path, commands: &[&str]) -> Option<String> {
    let native = native(t);
    let gdb = if native { "gdb" } else { "gdb-multiarch" };
    if !installed(gdb, "--version") || (!native && !installed(t.qemu, "-version")) {
        eprintln!("{}: no {gdb} or no {}: not debugged", t.triple, t.qemu);
        return None;
    }
    // The breakpoints, then the run, then the other commands.
    let (breaks, rest): (Vec<&str>, Vec<&str>) = commands.iter().partition(|c| c.starts_with("break "));
    let script = path.with_extension("gdb");
    let windows = if t.windows { WINDOWS } else { "" };
    let walk = WALK.replace("WINDOWS", if t.windows { "windows" } else { "" });
    std::fs::write(&script, windows.to_string() + &walk).ok()?;
    for _ in 0..3 {
        let mut cmd = Command::new(gdb);
        cmd.args(["-batch", "-nx"]);
        let mut qemu = None;
        if !native {
            let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
            let mut q = Command::new(t.qemu);
            q.args(["-g", &port.to_string()])
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            qemu = Some(q.spawn().ok()?);
            // GDB tries again until the stub of QEMU listens.
            cmd.args(["-ex", "set tcp connect-timeout 30", "-ex", &format!("target remote 127.0.0.1:{port}")]);
        }
        for c in &breaks {
            cmd.args(["-ex", c]);
        }
        cmd.arg("-x").arg(&script);
        cmd.args(["-ex", if native { "run" } else { "continue" }]);
        if t.windows {
            cmd.args(["-ex", "windows"]);
        }
        let mut breakpoints = true;
        for c in &rest {
            breakpoints &= *c != "delete";
            let resumes = matches!(*c, "continue" | "step" | "next" | "finish");
            if t.windows && resumes && breakpoints {
                cmd.args(["-ex", "away"]);
            }
            cmd.args(["-ex", c]);
            if t.windows && resumes {
                cmd.args(["-ex", "windows"]);
            }
        }
        cmd.args(["-ex", "kill"]).arg(path);
        let child = cmd.current_dir(path.parent()?).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = wait_for(child.spawn().ok()?, Duration::from_secs(120));
        if let Some(mut q) = qemu {
            let _ = q.kill();
            let _ = q.wait();
        }
        let Some(out) = out else {
            eprintln!("{}: {gdb} did not finish: not debugged", t.triple);
            return None;
        };
        let text = text(&out);
        if text.contains("Connection refused") || text.contains("Connection timed out") {
            continue;
        }
        if !text.contains("Breakpoint 1,") && (text.contains("ptrace") || text.contains("not permitted")) {
            eprintln!("{}: {gdb} cannot trace a process here: not debugged\n{text}", t.triple);
            return None;
        }
        return Some(text);
    }
    eprintln!("{}: {gdb} cannot reach the stub of {}: not debugged", t.triple, t.qemu);
    None
}

fn check(t: &Target) {
    let name = t.triple;
    let dir = TempDir::new(name);
    std::fs::write(dir.0.join("prog.c"), PROGRAM).unwrap();
    let mut objects = vec![];
    for level in ["-O0", "-O2"] {
        let object = format!("prog{level}.o");
        let target = format!("--target={name}");
        let out = Command::new(RYVEX)
            .args(["cc", "-g", "-c", &target, level, "prog.c", "-o", &object])
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name} {level}: {}", text(&out));
        let bytes = std::fs::read(dir.0.join(&object)).unwrap();
        let id = ryvex_debug::elf::ident(&bytes).unwrap();
        assert_eq!((id.class64, id.big_endian), (t.class64, t.big_endian), "{name}");
        for section in [".debug_info", ".debug_abbrev", ".debug_line", ".debug_str", ".debug_line_str"] {
            let found = ryvex_codegen::elf::section(&bytes, section).unwrap();
            assert!(found.is_some_and(|s| !s.is_empty()), "{name} {level}: {section}");
        }
        let frame = ryvex_codegen::elf::section(&bytes, ".debug_frame").unwrap();
        assert_eq!(frame.is_some(), t.debug_frame, "{name} {level}: .debug_frame");
        let lists = ryvex_codegen::elf::section(&bytes, ".debug_loclists").unwrap();
        assert_eq!(lists.is_some(), level == "-O2", "{name} {level}: .debug_loclists");
        let lines = lines(&bytes);
        if level == "-O0" {
            for line in [5, 7, 8, 11, 13, 14, 15, 17, 20, 22, 23, 24, 27, 29, 30, 31, 32, 37, 38, 39] {
                assert!(lines.contains(&line), "{name} {level}: line {line} in {lines:?}");
            }
        } else {
            // In fact, its start, its test, its two results; in main what is
            // not computed at compile time.
            for line in [20, 22, 23, 24, 27, 38, 39] {
                assert!(lines.contains(&line), "{name} {level}: line {line} in {lines:?}");
            }
        }
        verify(&dir.0.join(&object), &format!("{name} {level}"));
        objects.push(object);
    }

    if !installed("ld.lld", "--version") {
        eprintln!("{name}: no ld.lld: not linked");
        return;
    }
    let Some(start) = entry(&dir.0, t) else { return };
    let mut programs = vec![];
    for object in &objects {
        let program = dir.0.join(object.trim_end_matches(".o"));
        let out = Command::new("ld.lld")
            .args(["-static", "-e", "_start"])
            .arg(&start)
            .arg(dir.0.join(object))
            .arg("-o")
            .arg(&program)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: ld.lld {object}: {}", text(&out));
        verify(&program, &format!("{name}: the program of {object}"));
        if native(t) || installed(t.qemu, "-version") {
            let out = if native(t) {
                output(&mut Command::new(&program)).unwrap()
            } else {
                output(Command::new(t.qemu).arg(&program)).unwrap()
            };
            assert_eq!(out.status.code(), Some(10), "{name}: {object}");
        } else {
            eprintln!("{name}: no {}: not run", t.qemu);
        }
        programs.push(program);
    }

    // Without the optimizer: a function and a line, the backtrace, the
    // parameters and the variables of each frame.
    let commands = [
        "break square",
        "break prog.c:24",
        "bt",
        "info args",
        "info locals",
        "up",
        "info locals",
        "print a[2]",
        "up",
        "info locals",
        "print nd",
        "print total",
        "ptype nd",
    ];
    if let Some(out) = debug(t, &programs[0], &commands) {
        assert!(out.contains("Breakpoint 1, square (v=1) at prog.c:7"), "{name}:\n{out}");
        assert!(out.contains("file prog.c, line 24."), "{name}:\n{out}");
        assert!(out.contains("v = 1\nr = "), "{name}:\n{out}");
        assert!(out.contains("in sum (a=0x") && out.contains("n=4) at prog.c:15"), "{name}:\n{out}");
        assert!(out.contains("in main () at prog.c:37"), "{name}:\n{out}");
        assert!(out.contains("s = 0\n") && out.contains("i = 0\n"), "{name}:\n{out}");
        assert!(out.contains("$1 = 3\n"), "{name}: a[2]:\n{out}");
        for printed in [
            "nums = {1, 2, 3, 4}",
            "p = {x = 3, y = 4}",
            "value = 2.5, flags = 5, name = \"abc",
            "d = 1.5",
            "f = 0.25",
            "sh = -7",
            "uc = 200",
            "big = 1234567890123",
            "$3 = 5\n",
            "unsigned int flags : 3;",
            "char name[8];",
        ] {
            assert!(out.contains(printed), "{name}: {printed}:\n{out}");
        }
    }

    // With the optimizer: the parameter of a recursive function, in each
    // frame. (The optimizer may cut the function in two parts, both of its
    // name: the breakpoint is in both, 1.1 and 1.2.)
    if let Some(out) = debug(t, &programs[1], &["break fact"]) {
        assert!(out.contains(", fact (n=4) at prog.c:22"), "{name} -O2:\n{out}");
    }
    let commands = ["break fact if n == 2", "bt", "up", "info args"];
    if let Some(out) = debug(t, &programs[1], &commands) {
        assert!(out.contains(", fact (n=2) at prog.c:22"), "{name} -O2:\n{out}");
        assert!(out.contains("in fact (n=3) at prog.c:24") && out.contains("in fact (n=4) at prog.c:24"), "{out}");
        assert!(out.contains("in main () at prog.c:38") && out.contains("\nn = 3\n"), "{name} -O2:\n{out}");
    }
    scopes(t, &dir.0, &start);
    parts(t, &dir.0, &start);
    inlined(t, &dir.0, &start);
    typedefs(t, &dir.0, &start);
    aligned(t, &dir.0, &start);
    sections(t, &dir.0, &start);
    steps(t, &dir.0, &start);
}

/// The backtraces a debugger printed, in order: the function of each frame,
/// from the innermost, and its line.
fn backtraces(out: &str) -> Vec<Vec<(String, u32)>> {
    let mut all: Vec<Vec<(String, u32)>> = vec![];
    for line in out.lines() {
        // `#1  0x0000000000020900 in middle (n=5) at steps.c:21`.
        let Some((number, frame)) = line.strip_prefix('#').and_then(|l| l.split_once(' ')) else { continue };
        let frame = frame.trim_start();
        let named = if frame.starts_with("0x") { frame.split_once(" in ").map_or("", |x| x.1) } else { frame };
        let function = named.split(' ').next().unwrap_or("").to_string();
        let at = line.rsplit_once(':').and_then(|x| x.1.parse().ok()).unwrap_or(0);
        if number == "0" {
            all.push(vec![]);
        }
        if let Some(last) = all.last_mut() {
            last.push((function, at));
        }
    }
    all
}

/// The program of the steps on a target: `step`, `next`, `finish` and
/// breakpoints stop where they do in the program of clang, with the same
/// callers; and at every instruction of its functions, the backtrace has
/// all the callers, the prologues and the epilogues too (where clang's has
/// not, on the targets whose epilogues it does not describe).
fn steps(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("steps.c"), STEPS).unwrap();
    let programs = build(t, dir, start, "steps.c", 120);

    // Into `middle`, `gather` and `leaf`, which is on one line, then back
    // by `finish`, over a call by `next`, and out of a function by it.
    let stops: [(&str, &[(&str, u32)]); 16] = [
        ("break main", &[("main", 26)]),
        ("next", &[("main", 27)]),
        ("next", &[("main", 28)]),
        ("step", &[("middle", 18), ("main", 28)]),
        ("next", &[("middle", 19), ("main", 28)]),
        ("step", &[("gather", 7), ("middle", 19), ("main", 28)]),
        ("next", &[("gather", 8), ("middle", 19), ("main", 28)]),
        ("next", &[("gather", 9), ("middle", 19), ("main", 28)]),
        ("next", &[("gather", 10), ("middle", 19), ("main", 28)]),
        ("step", &[("leaf", 2), ("gather", 10), ("middle", 19), ("main", 28)]),
        ("finish", &[("gather", 10), ("middle", 19), ("main", 28)]),
        ("next", &[("gather", 9), ("middle", 19), ("main", 28)]),
        ("finish", &[("middle", 19), ("main", 28)]),
        ("next", &[("middle", 20), ("main", 28)]),
        ("next", &[("middle", 21), ("main", 28)]),
        ("next", &[("main", 29)]),
    ];
    let mut commands: Vec<&str> = stops.iter().flat_map(|s| [s.0, "bt"]).collect();
    commands.insert(2, "delete");
    // On i686 and ARMv7, `step` first stops on the line of the function, at
    // its prologue, which GDB analyses itself there.
    let steps_over_prologues = !t.triple.starts_with("i686") && !t.triple.starts_with("armv7");
    if steps_over_prologues && let Some(out) = debug(t, &programs[0], &commands) {
        let expected: Vec<Vec<(String, u32)>> =
            stops.iter().map(|s| s.1.iter().map(|&(f, l)| (f.to_string(), l)).collect()).collect();
        assert_eq!(backtraces(&out), expected, "{name}:\n{out}");
        for returned in ["Value returned is $1 = 63\n", "Value returned is $2 = 419\n"] {
            assert!(out.contains(returned), "{name}: {returned}:\n{out}");
        }
        // In a variadic function of clang on x86-64, `step` stops once more,
        // on the brace.
        if !t.triple.starts_with("x86_64")
            && let Some(theirs) = clang_program(t, dir, start, "steps.c")
            && let Some(clang) = debug(t, &theirs, &commands)
        {
            assert_eq!(backtraces(&clang), expected, "{name}: clang:\n{clang}");
        }
    }

    for (program, level) in programs.iter().zip(["-O0", "-O2"]) {
        let what = format!("{name} {level}");
        // From the first instruction of `middle` to its return.
        let Some(out) = debug(t, program, &["break *middle", "delete", "walk 420"]) else { continue };
        let mut met = [0; CALLERS.len()];
        for frames in backtraces(&out) {
            // Until the end of the program, outside these functions.
            let Some(at) = CALLERS.iter().position(|c| *c == frames[0].0) else { continue };
            let names: Vec<&str> = frames.iter().map(|f| f.0.as_str()).collect();
            let main = CALLERS.len() - at;
            assert_eq!(names.get(..main), Some(&CALLERS[at..]), "{what}: {names:?} at line {}:\n{out}", frames[0].1);
            met[at] += 1;
        }
        assert!(met.iter().all(|&n| n >= 3), "{what}: {met:?}:\n{out}");

        // The variables of `main` kept across the calls, through `gather`,
        // which has variable arguments and saves registers of its own.
        let Some(out) = debug(t, program, &["break leaf", "continue", "up 3", "info locals"]) else { continue };
        let optimized = level == "-O2";
        // Each statement has its code, but the start of the variable
        // arguments and a copy of `k`, of which the optimizer leaves none.
        let lines = [2, 7, 8, 9, 10, 11, 18, 19, 20, 21, 26, 27, 28, 29];
        let kept = lines.iter().filter(|n| !optimized || !matches!(n, 7 | 8));
        let lines: Vec<(&u32, String)> = kept.map(|n| (n, format!("break steps.c:{n}"))).collect();
        let breaks: Vec<&str> = lines.iter().map(|l| l.1.as_str()).collect();
        let at = debug(t, program, &breaks).expect("the debugger ran above");
        for (n, _) in &lines {
            assert!(at.contains(&format!("file steps.c, line {n}.")), "{what}: {n}:\n{at}");
        }
        assert!(printed(&out, "a", "5", optimized) && printed(&out, "b", "15", optimized), "{what}:\n{out}");
    }
}

/// Functions in sections of their own, a weak one and one that is kept: the
/// unit says the range of each, so that a debugger finds the file, the line
/// and the parameters of all of them, and of `main` in the common section.
const SECTIONS: &str = "\
__attribute__((section(\"placed_here\"), noinline)) int inc(int x) {
    int y = x + 5;
    return y;
}
__attribute__((weak, noinline)) int twice(int a) {
    int b = a * 2;
    return b;
}
__attribute__((used, retain)) static int kept(int c) {
    return c - 1;
}
static int counted __attribute__((section(\"counters\"), used)) = 40;
int main(void) {
    int r = inc(1);
    r += twice(3);
    r += kept(2);
    return r + counted;
}
";

fn sections(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("sections.c"), SECTIONS).unwrap();
    let programs = build(t, dir, start, "sections.c", 53);
    let commands = ["break inc", "break twice", "break kept", "info args", "bt", "print counted", "continue", "bt"];
    let more = ["continue", "bt"];
    let commands = [&commands[..], &more].concat();
    let Some(out) = debug(t, &programs[0], &commands) else { return };
    for stop in ["1, inc (x=1) at sections.c:2", "2, twice (a=3) at sections.c:6", "3, kept (c=2) at sections.c:10"] {
        assert!(out.contains(&format!("Breakpoint {stop}\n")), "{name}: {stop}:\n{out}");
    }
    assert!(out.contains("\nx = 1\n") && out.contains("$1 = 40\n"), "{name}:\n{out}");
    for line in [14, 15, 16] {
        assert!(out.contains(&format!("in main () at sections.c:{line}\n")), "{name}: line {line}:\n{out}");
    }
}

/// A program of `dir` built at `-O0` and `-O2` for a target, its objects
/// and executables read by `llvm-dwarfdump`, and run (with the status it
/// must exit with): the executables.
fn build(t: &Target, dir: &Path, start: &Path, source: &str, status: i32) -> Vec<PathBuf> {
    let name = t.triple;
    let stem = source.trim_end_matches(".c");
    let mut programs = vec![];
    for level in ["-O0", "-O2"] {
        let object = format!("{stem}{level}.o");
        let target = format!("--target={name}");
        let out = Command::new(RYVEX)
            .args(["cc", "-g", "-c", &target, level, source, "-o", &object])
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name} {level}: {}", text(&out));
        verify(&dir.join(&object), &format!("{name} {level}: {source}"));
        let program = dir.join(format!("{stem}{level}"));
        let out = Command::new("ld.lld")
            .args(["-static", "-e", "_start"])
            .arg(start)
            .arg(dir.join(&object))
            .arg("-o")
            .arg(&program)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: ld.lld {object}: {}", text(&out));
        verify(&program, &format!("{name}: the program of {object}"));
        if native(t) || installed(t.qemu, "-version") {
            let out = if native(t) {
                output(&mut Command::new(&program)).unwrap()
            } else {
                output(Command::new(t.qemu).arg(&program)).unwrap()
            };
            assert_eq!(out.status.code(), Some(status), "{name}: {object}");
        }
        programs.push(program);
    }
    programs
}

/// Whether a debugger printed a variable with its value, or optimized out
/// when `optimized`.
fn printed(out: &str, name: &str, value: &str, optimized: bool) -> bool {
    out.contains(&format!("{name} = {value}\n")) || optimized && out.contains(&format!("{name} = <optimized out>\n"))
}

/// The program of the inlined calls on a target.
fn inlined(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("inl.c"), INLINED).unwrap();
    std::fs::write(dir.join("inl.h"), HEADER).unwrap();
    let programs = build(t, dir, start, "inl.c", 9);

    // Without the optimizer, nothing is inlined.
    if let Some(out) = debug(t, &programs[0], &["break scale", "bt"]) {
        assert!(out.contains("Breakpoint 1, scale (v=1) at inl.c:7"), "{name} -O0:\n{out}");
        assert!(!out.contains("inlined"), "{name} -O0:\n{out}");
    }

    // With it: the frames of the inlined calls, as clang gives them.
    let commands = [
        "break twice",
        "bt",
        "up",
        "info args",
        "info locals",
        "up",
        "info args",
        "info locals",
        "continue",
        "bt",
        "continue",
        "bt",
        "up",
        "info locals",
        "continue",
        "up",
        "info locals",
        "continue",
        "bt",
        "up",
        "info args",
    ];
    if let Some(out) = debug(t, &programs[1], &commands) {
        let what = format!("{name} -O2");
        let stops: Vec<&str> = out.split("Breakpoint 1, ").skip(1).collect();
        assert_eq!(stops.len(), 5, "{what}:\n{out}");
        // In `scale`, inlined in `both`, inlined in `main`.
        let first = stops[0];
        assert!(first.starts_with("twice (v=3) at inl.c:2"), "{what}:\n{out}");
        assert!(first.contains(" in scale (v=1) at inl.c:8\n"), "{what}:\n{out}");
        assert!(first.contains("#2  both (a=1, b=2) at inl.c:13\n"), "{what}:\n{out}");
        assert!(first.contains("#3  main () at inl.c:27\n"), "{what}:\n{out}");
        assert!(printed(first, "v", "1", false) && printed(first, "r", "3", true), "{what}:\n{out}");
        assert!(printed(first, "a", "1", false) && printed(first, "b", "2", false), "{what}:\n{out}");
        assert!(printed(first, "s", "<optimized out>", false), "{what}:\n{out}");
        // The second call of `scale`.
        assert!(stops[1].starts_with("twice (v=6)") && stops[1].contains(" in scale (v=2) at inl.c:8\n"), "{out}");
        // In the loop of `accumulate`, at each turn.
        let third = stops[2];
        assert!(third.starts_with("twice (v=2)"), "{what}:\n{out}");
        // `n` may be there extended to 64 bits only.
        let n = ["n=2", "n=<optimized out>"].map(|n| format!(" in accumulate ({n}) at inl.c:21\n"));
        assert!(n.iter().any(|n| third.contains(n)), "{what}:\n{out}");
        assert!(third.contains("#2  main () at inl.c:28\n"), "{what}:\n{out}");
        assert!(printed(third, "i", "0", true) && printed(third, "total", "0", true), "{what}:\n{out}");
        assert!(printed(stops[3], "i", "1", true) && printed(stops[3], "total", "4", true), "{what}:\n{out}");
        // From the header.
        let last = stops[4];
        assert!(last.starts_with("twice (v=31)"), "{what}:\n{out}");
        assert!(last.contains(" in from_header (x=30) at ") && last.contains("inl.h:4\n"), "{what}:\n{out}");
        assert!(last.contains("#2  main () at inl.c:29\n"), "{what}:\n{out}");
        assert!(printed(last, "x", "30", false), "{what}:\n{out}");
    }
}

/// The program of the names of types on a target: the types a debugger
/// gives, as clang has them, with the optimizer and without.
fn typedefs(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("tdef.c"), TYPEDEFS).unwrap();
    let programs = build(t, dir, start, "tdef.c", 10);
    let commands = [
        "break measure",
        "whatis names",
        "whatis p",
        "ptype p",
        "whatis k",
        "ptype k",
        "ptype h",
        "whatis h->op",
        "ptype h->op",
        "ptype h->label",
        "whatis n",
        "ptype n",
        "whatis first",
        "whatis measure",
    ];
    for (program, level) in programs.iter().zip(["-O0", "-O2"]) {
        let Some(out) = debug(t, program, &commands) else { continue };
        let what = format!("{name} {level}");
        assert!(out.contains("Breakpoint 1, measure ("), "{what}:\n{out}");
        for printed in [
            "type = const cstr *\n",
            "type = pt_ptr\n",
            "type = struct pt {\n    int x;\n    int y;\n} *\n",
            "type = cint\n",
            "type = const int\n",
            "    cstr name;\n    pt_t where;\n    count n;\n    binop op;\n    const cstr label;\n",
            "type = binop\n",
            "type = int (*)(int, int)\n",
            "type = char * const\n",
            "type = count\n",
            "type = unsigned long\n",
            "type = cstr\n",
            "type = size (const cstr *, pt_ptr, cint, struct holder *)\n",
        ] {
            assert!(out.contains(printed), "{what}: {printed}:\n{out}");
        }
    }
}

/// The program of the slots aligned beyond the frame on a target: a
/// debugger prints the variables, at the addresses the program took,
/// aligned; without the optimizer, as for the program of clang.
fn aligned(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("aligned.c"), ALIGNED).unwrap();
    let programs = build(t, dir, start, "aligned.c", 43);

    // Without the optimizer: what each expression gives.
    let commands = [
        "break aligned.c:13",
        "break aligned.c:32",
        "break aligned.c:50",
        "print x",
        "print l",
        "print (unsigned long)&x % 64",
        "print (unsigned long)&l % 64",
        "print (void *)&x == seen[0]",
        "print (void *)&l == seen[1]",
        "continue",
        "print x",
        "print l.tag",
        "print v[1]",
        "print v[2].tag",
        "print (unsigned long)&x % 64",
        "print (unsigned long)&v[1] % 64",
        "print (void *)&x == seen[2]",
        "print (void *)&l == seen[3]",
        "print (void *)&v[1] == seen[4]",
        "continue",
        "print x",
        "print d",
        "print l.tag",
        "print (unsigned long)&x % 64",
        "print (unsigned long)d % 128",
        "print (void *)&x == seen[5]",
        "print (void *)d == seen[6]",
        "print (void *)&l == seen[7]",
    ];
    let expected = [
        "$1 = 7",
        "$2 = {bytes = \"\\001\\002\\003\", '\\000' <repeats 36 times>, tag = 77}",
        "$3 = 0",
        "$4 = 0",
        "$5 = 1",
        "$6 = 1",
        "$7 = 15",
        "$8 = 12",
        "$9 = {bytes = \"\\001\\005\", '\\000' <repeats 37 times>, tag = 10}",
        "$10 = 20",
        "$11 = 0",
        "$12 = 0",
        "$13 = 1",
        "$14 = 1",
        "$15 = 1",
        "$16 = 3",
        "$17 = {0.5, 0.25}",
        "$18 = 33",
        "$19 = 0",
        "$20 = 0",
        "$21 = 1",
        "$22 = 1",
        "$23 = 1",
    ];
    let values =
        |out: &str| -> Vec<String> { out.lines().filter(|l| l.starts_with('$')).map(str::to_string).collect() };
    let Some(out) = debug(t, &programs[0], &commands) else { return };
    let what = format!("{name} -O0");
    for stop in ["plain (seed=7) at aligned.c:13", "dynamic (n=3) at aligned.c:32", "variadic (n=3) at aligned.c:50"] {
        assert!(out.contains(stop), "{what}: {stop}:\n{out}");
    }
    assert_eq!(values(&out), expected, "{what}:\n{out}");
    // The program of clang, where one knows the target: the same.
    if let Some(theirs) = clang_program(t, dir, start, "aligned.c")
        && let Some(out) = debug(t, &theirs, &commands)
    {
        assert_eq!(values(&out), expected, "{name}: clang:\n{out}");
    }

    // With the optimizer: each variable with its value, or optimized out;
    // those the program took the address of, at that address.
    let commands = [
        "break aligned.c:13",
        "break aligned.c:32",
        "break aligned.c:50",
        "info locals",
        "print (void *)&x == seen[0]",
        "continue",
        "info locals",
        "print (void *)&x == seen[2]",
        "continue",
        "info locals",
        "print (void *)&x == seen[5]",
        "print (void *)d == seen[6]",
    ];
    if let Some(out) = debug(t, &programs[1], &commands) {
        let what = format!("{name} -O2");
        let stops: Vec<&str> = out.split("Breakpoint ").skip(4).collect();
        assert_eq!(stops.len(), 3, "{what}:\n{out}");
        let line = |tag: &str, bytes: &str| format!("{{bytes = {bytes}, tag = {tag}}}");
        assert!(printed(stops[0], "x", "7", true), "{what}:\n{out}");
        assert!(printed(stops[0], "l", &line("77", "\"\\001\\002\\003\", '\\000' <repeats 36 times>"), true), "{out}");
        assert!(printed(stops[1], "x", "15", true), "{what}:\n{out}");
        assert!(printed(stops[1], "l", &line("12", "\"\\004\\005\", '\\000' <repeats 37 times>"), true), "{out}");
        assert!(printed(stops[2], "x", "3", true) && printed(stops[2], "d", "{0.5, 0.25}", true), "{what}:\n{out}");
        assert!(printed(stops[2], "l", &line("33", "\"\\t\", '\\000' <repeats 38 times>"), true), "{what}:\n{out}");
        // Where a variable is found, it is where the program had it.
        for found in out.lines().filter(|l| l.starts_with('$')) {
            assert!(found.ends_with(" = 1"), "{what}: {found}:\n{out}");
        }
    }
}

/// `source` of `dir` compiled by the first clang that knows the target,
/// with `-g` and without the optimizer, and linked: the executable, or
/// None (said) when no clang compiles it.
fn clang_program(t: &Target, dir: &Path, start: &Path, source: &str) -> Option<PathBuf> {
    let stem = source.trim_end_matches(".c");
    let object = dir.join(format!("{stem}-clang.o"));
    let program = dir.join(format!("{stem}-clang"));
    for clang in ["clang", "clang-18", "clang-21", "clang-20", "clang-19"] {
        let mut cmd = Command::new(clang);
        cmd.args(t.clang).args(["-std=gnu17", "-g", "-O0", "-ffreestanding", "-fno-builtin", "-c"]);
        cmd.arg(dir.join(source)).arg("-o").arg(&object);
        if !cmd.stdin(Stdio::null()).output().is_ok_and(|o| o.status.success()) {
            continue;
        }
        let out = Command::new("ld.lld")
            .args(["-static", "-e", "_start"])
            .arg(start)
            .arg(&object)
            .arg("-o")
            .arg(&program)
            .output()
            .ok()?;
        if out.status.success() {
            return Some(program);
        }
    }
    eprintln!("{}: no clang compiles {source} here: not compared", t.triple);
    None
}

/// The variables a debugger lists after `info locals` in the `n`-th stop
/// (from 1) of its output: names and values, in order.
fn locals(out: &str, n: usize) -> Vec<(String, String)> {
    let stop = out.split("Breakpoint 1, ").nth(n).unwrap_or("");
    stop.lines()
        .skip_while(|l| !l.contains(" in work (") && !l.starts_with("work ("))
        .skip(1)
        .filter_map(|l| l.split_once(" = "))
        .take_while(|(name, _)| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// Checks the variables of a stop against those expected, in order: each
/// with its value (`None`: any), or optimized out when `optimized`.
fn expect_locals(got: &[(String, String)], expected: &[(&str, Option<&str>)], optimized: bool, what: &str) {
    let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
    let wanted: Vec<&str> = expected.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, wanted, "{what}: {got:?}");
    for ((name, value), (_, want)) in got.iter().zip(expected) {
        if let Some(want) = want {
            let out = optimized && value == "<optimized out>";
            assert!(value == want || out, "{what}: {name} = {value}, not {want}");
        }
    }
}

/// A function that returns early, whose rest is a function of its own at
/// `-O2` where the convention leaves registers to its values.
const PARTS: &str = "\
__attribute__((noinline)) int note(int v) {
  static volatile int seen;
  seen = v;
  return v + 1;
}
__attribute__((noinline)) int part(int kind, int n) {
  int twice = n * 2;
  if (kind > 50)
    return n;
  int first = note(n);
  int second = note(first + kind);
  return first * second + twice;
}
int main(void) {
  return part(60, 1) + part(5, 7);
}
";

/// A debugger shows such a function under its name, with its parameters
/// and variables, not the part.
fn parts(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("parts.c"), PARTS).unwrap();
    // 1 + 8 * 14 + 14.
    let programs = build(t, dir, start, "parts.c", 127);
    for (k, program) in programs.iter().enumerate() {
        let commands = ["break note", "bt", "up", "info args", "info locals", "continue", "bt"];
        let Some(out) = debug(t, program, &commands) else { return };
        let what = format!("{name} -O{}", 2 * k);
        assert!(!out.contains("part.rest"), "{what}:\n{out}");
        for line in ["parts.c:10", "parts.c:11"] {
            let frame = out.lines().find(|l| l.starts_with("#1") && l.contains(line));
            assert!(frame.is_some_and(|l| l.contains(" in part (kind=")), "{what}: {line}:\n{out}");
        }
        assert!(out.lines().any(|l| l.starts_with("#2") && l.contains(" main () at parts.c:15")), "{what}:\n{out}");
        assert!(printed(&out, "kind", "5", k > 0), "{what}:\n{out}");
        assert!(printed(&out, "n", "7", k > 0), "{what}:\n{out}");
        assert!(printed(&out, "twice", "14", k > 0), "{what}:\n{out}");
    }
}

/// The program of the blocks on a target: built at `-O0` and `-O2`, read
/// by `llvm-dwarfdump`, run, and debugged.
fn scopes(t: &Target, dir: &Path, start: &Path) {
    let name = t.triple;
    std::fs::write(dir.join("scopes.c"), SCOPES).unwrap();
    let mut programs = vec![];
    for level in ["-O0", "-O2"] {
        let object = format!("scopes{level}.o");
        let target = format!("--target={name}");
        let out = Command::new(RYVEX)
            .args(["cc", "-g", "-c", &target, level, "scopes.c", "-o", &object])
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name} {level}: {}", text(&out));
        verify(&dir.join(&object), &format!("{name} {level}: scopes.c"));
        let program = dir.join(format!("scopes{level}"));
        let out = Command::new("ld.lld")
            .args(["-static", "-e", "_start"])
            .arg(start)
            .arg(dir.join(&object))
            .arg("-o")
            .arg(&program)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: ld.lld {object}: {}", text(&out));
        verify(&program, &format!("{name}: the program of {object}"));
        if native(t) || installed(t.qemu, "-version") {
            let out = if native(t) {
                output(&mut Command::new(&program)).unwrap()
            } else {
                output(Command::new(t.qemu).arg(&program)).unwrap()
            };
            assert_eq!(out.status.code(), Some(113), "{name}: {object}");
        }
        programs.push(program);
    }

    // Without the optimizer: as clang.
    let commands = [
        "break scopes.c:14",
        "info locals",
        "print x",
        "ptype name",
        "ptype k",
        "ptype vol",
        "continue",
        "info locals",
    ];
    if let Some(out) = debug(t, &programs[0], &commands) {
        let what = format!("{name} -O0");
        assert!(out.contains("Breakpoint 1, work (n=3, name=0x"), "{what}:\n{out}");
        let first = [
            ("y", Some("300")),
            ("x", Some("100")),
            ("i", Some("0")),
            ("x", Some("6")),
            ("k", Some("7")),
            ("vol", Some("3")),
            ("total", None),
        ];
        expect_locals(&locals(&out, 1), &first, false, &what);
        let second = [
            ("y", Some("306")),
            ("x", Some("102")),
            ("i", Some("1")),
            ("x", Some("6")),
            ("k", Some("7")),
            ("vol", Some("3")),
            ("total", None),
        ];
        expect_locals(&locals(&out, 2), &second, false, &what);
        for printed in ["$1 = 100\n", "type = const char * const\n", "type = const int\n", "type = volatile int\n"] {
            assert!(out.contains(printed), "{what}: {printed}:\n{out}");
        }
    }

    // With the optimizer: in the frame of `work`, at each call of `g`.
    let commands = ["break g", "up", "info locals", "continue", "up", "info locals"];
    if let Some(out) = debug(t, &programs[1], &commands) {
        let what = format!("{name} -O2");
        assert!(out.contains("Breakpoint 1, g (v=100)"), "{what}:\n{out}");
        // The call of `g` on line 11: `y` is not in scope.
        let first = [
            ("x", Some("100")),
            ("i", Some("0")),
            ("x", Some("6")),
            ("k", Some("7")),
            ("vol", Some("3")),
            ("total", None),
        ];
        expect_locals(&locals(&out, 1), &first, true, &what);
        // On line 14: the inner `x` was written again (100 + 0).
        let second = [
            ("y", Some("300")),
            ("x", Some("100")),
            ("i", Some("0")),
            ("x", Some("6")),
            ("k", Some("7")),
            ("vol", Some("3")),
            ("total", None),
        ];
        expect_locals(&locals(&out, 2), &second, true, &what);
        // Those the marks find on every target: a value in a register kept
        // over calls, a constant, a variable in memory. (`y`, in the
        // register of the argument, is optimized out in the call: `g` may
        // have changed that register.)
        for shown in ["i = 0\n", "k = 7\n", "vol = 3\n"] {
            assert!(out.contains(shown), "{what}: {shown}:\n{out}");
        }
    }
}

/// A `break` and a `goto` leave the blocks they are in: with the optimizer,
/// the code of their variables does not go on into the blocks after them.
#[test]
fn blocks_left_by_jumps() {
    let dir = TempDir::new("jumps");
    let dir = &dir.0;
    let source = "\
int g(int);
int h(const char *s, int n)
{
    int t = 0;
    for (;;) {
        int c = s[t];
        if (c == 0)
            break;
        if (c > 9)
            goto bad;
        t += g(c);
    }
    {
        int left = n - t;
        t = g(left) + left;
    }
    return t;
bad:
    {
        int why = g(t + n);
        t = why * 3 + g(why);
    }
    return -t;
}
";
    std::fs::write(dir.join("jumps.c"), source).unwrap();
    for level in ["-O0", "-O1", "-O2"] {
        let args = ["cc", "-g", level, "--target=x86_64-linux-gnu", "-c", "jumps.c"];
        let out = Command::new(RYVEX).args(args).current_dir(dir).output().unwrap();
        assert!(out.status.success(), "{level}: {}", text(&out));
        verify(&dir.join("jumps.o"), level);
    }
}

/// The strings of two objects, after those of the objects of the C library,
/// whatever the linker does with them: GNU gold puts some at wrong places
/// where a section of strings does not say that it is one.
#[test]
fn strings_of_several_objects() {
    if !cfg!(all(target_arch = "x86_64", target_os = "linux")) || !installed("llvm-dwarfdump", "--version") {
        eprintln!("not x86-64 Linux, or no llvm-dwarfdump: skipped");
        return;
    }
    let dir = TempDir::new("strings");
    let dir = &dir.0;
    std::fs::write(
        dir.join("one.c"),
        "int second(int);\nint first(int a) { return a; }\nint main(void) { return second(first(0)); }\n",
    )
    .unwrap();
    std::fs::write(dir.join("two.c"), "int second(int argument) { return argument; }\n").unwrap();
    for source in ["one", "two"] {
        let out =
            Command::new(RYVEX).args(["cc", "-g", "-c", &format!("{source}.c")]).current_dir(dir).output().unwrap();
        assert!(out.status.success(), "{}", text(&out));
    }
    for linker in ["gold", "bfd", "lld"] {
        if !installed(&format!("ld.{linker}"), "--version") {
            eprintln!("no ld.{linker}: skipped");
            continue;
        }
        let mut link = Command::new("cc");
        link.args(["one.o", "two.o", "-no-pie", &format!("-fuse-ld={linker}"), "-o", "both"]).current_dir(dir);
        let out = link.output().unwrap();
        assert!(out.status.success(), "{linker}: {}", text(&out));
        verify(&dir.join("both"), linker);
        let out = Command::new("llvm-dwarfdump").arg(dir.join("both")).output().unwrap();
        for name in ["one.c", "two.c", "first", "a", "main", "second", "argument"] {
            assert!(text(&out).contains(&format!("DW_AT_name\t(\"{name}\")")), "{linker}: {name}: {}", text(&out));
        }
    }
}

macro_rules! targets {
    ($($test:ident: $i:expr;)*) => {
        $(
            #[test]
            fn $test() {
                check(&TARGETS[$i]);
            }
        )*
    };
}

targets! {
    x86_64: 0;
    aarch64: 1;
    riscv64: 2;
    loongarch64: 3;
    ppc64le: 4;
    ppc64_elfv2: 5;
    s390x: 6;
    mips64el: 7;
    mips64: 8;
    sparc64: 9;
    i686: 10;
    armv7: 11;
    riscv32: 12;
}
