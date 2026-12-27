//! The two C conventions of x86-64 in one program: functions `ms_abi`
//! (that of Windows) and `sysv_abi` (that of the other systems) with
//! signatures drawn at random, their callers and their callees in two files
//! that RYVEX compiles, or RYVEX and another compiler: GCC and clang, each
//! way, without optimization and with it.
//!
//! Every value is checked by who receives it: the arguments, named and
//! variable, by the callee, the result by its caller, which also keeps
//! integers and floats in registers across the call. Each callee calls a
//! function of the other convention before it reads its last arguments,
//! which leaves other values in all the registers its own convention lets
//! it change, then one with ten `double` while others are live.
//!
//! `RYVEX_ABI_SIGNATURES=n` draws n signatures (300 without it) and
//! `RYVEX_ABI_SEED=s` others. A test whose tools are missing says so and is
//! skipped, unless `CI` is set: there it fails.

use std::fmt::Write;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("ryvex-cc-conventions-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    /// The programs of a failure stay, to be looked at.
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the files are in {}", self.0.display());
            return;
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn works(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Whether `compiler` is there; if not, says that it is skipped.
fn have(compiler: &str) -> bool {
    let found = cfg!(all(target_arch = "x86_64", target_os = "linux")) && works(compiler);
    if !found && std::env::var("CI").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false")) {
        panic!("{compiler} is not here (CI is set: every tool must be there)");
    }
    if !found {
        eprintln!("{compiler}: skipped: not here");
    }
    found
}

/// A generator of numbers (xorshift), the same at each run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// A scalar: its C type and how it is written.
#[derive(Clone, Copy, PartialEq)]
enum Scalar {
    /// An integer of this type, its values below this bound.
    Int(&'static str, i64),
    Float(&'static str),
    Pointer,
    Int128,
}

impl Scalar {
    fn name(self) -> &'static str {
        match self {
            Scalar::Int(n, _) | Scalar::Float(n) => n,
            Scalar::Pointer => "char *",
            Scalar::Int128 => "__int128",
        }
    }

    /// The constant number `seed`.
    fn value(self, seed: u64) -> String {
        let n = (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 20) as i64;
        match self {
            Scalar::Int("_Bool", _) => (n & 1).to_string(),
            Scalar::Int(name, most) => {
                let sign = if name.starts_with("unsigned") || n & 64 == 0 { "" } else { "-" };
                format!("{sign}{}L", (n >> 7) % most)
            }
            Scalar::Float(_) => {
                format!("{}{}.{}", if n & 1 == 0 { "" } else { "-" }, n % 4096, [0, 25, 5, 75][n as usize >> 13 & 3])
            }
            Scalar::Pointer => format!("((char *)0x{:x}L)", n % (1 << 46)),
            Scalar::Int128 => format!("(((__int128){}L << 64) + {}L)", (n % 1_000_003) - 500_000, n),
        }
    }
}

const INTEGERS: [Scalar; 10] = [
    Scalar::Int("signed char", 127),
    Scalar::Int("unsigned char", 255),
    Scalar::Int("short", 32767),
    Scalar::Int("unsigned short", 65535),
    Scalar::Int("int", 0x7fff_ffff),
    Scalar::Int("unsigned", 0xffff_ffff),
    Scalar::Int("long long", 1 << 36),
    Scalar::Int("unsigned long long", 1 << 36),
    Scalar::Int("_Bool", 2),
    Scalar::Pointer,
];

/// A type: its name, and the scalars it holds, by the path of each from a
/// value of the type (`.a[1]`; nothing for a scalar).
#[derive(Clone)]
struct Type {
    name: String,
    leaves: Vec<(String, Scalar)>,
    /// `va_arg` of the type, and an argument of it after `...`.
    variable: bool,
}

impl Type {
    fn scalar(s: Scalar) -> Type {
        let variable = !matches!(s, Scalar::Float("float") | Scalar::Int("_Bool" | "short" | "unsigned short", _))
            && !s.name().contains("char")
            || s == Scalar::Pointer;
        Type { name: s.name().into(), leaves: vec![(String::new(), s)], variable }
    }

    /// The declaration of a variable of the type with the values `seed`.
    fn variable(&self, name: &str, seed: u64) -> String {
        if self.leaves[0].0.is_empty() {
            return format!("  {} {name} = {};\n", self.name, self.leaves[0].1.value(seed));
        }
        let mut out = format!("  {} {name};\n ", self.name);
        for (k, (path, s)) in self.leaves.iter().enumerate() {
            write!(out, " {name}{path} = {};", s.value(seed + k as u64)).unwrap();
        }
        out + "\n"
    }

    /// `bad(f, what)` when `name` has not the values `seed`.
    fn check(&self, name: &str, seed: u64, f: usize, what: usize) -> String {
        let tests: Vec<String> = self
            .leaves
            .iter()
            .enumerate()
            .map(|(k, (path, s))| format!("{name}{path} != ({}){}", s.name(), s.value(seed + k as u64)))
            .collect();
        format!("  if ({}) bad({f}, {what});\n", tests.join(" || "))
    }
}

/// The types of the signatures: scalars, structures and unions of many
/// sizes, vectors, with what defines them.
fn types(rng: &mut Rng, windows: bool, long_double: bool) -> (Vec<Type>, String) {
    let mut out: Vec<Type> = INTEGERS.iter().map(|&s| Type::scalar(s)).collect();
    out.extend([Scalar::Float("float"), Scalar::Float("double"), Scalar::Float("double")].map(Type::scalar));
    if !windows {
        out.push(Type::scalar(Scalar::Int("long", 1 << 36)));
        out.push(Type::scalar(Scalar::Int128));
    }
    if long_double {
        out.push(Type::scalar(Scalar::Float("long double")));
    }
    let scalars: Vec<Scalar> = out.iter().map(|t| t.leaves[0].1).collect();
    let mut text = String::new();
    for n in 0..40 {
        // From one member to the sizes that go to memory everywhere.
        let count = 1 + rng.below(if n % 3 == 0 { 8 } else { 3 });
        let union = n % 9 == 8;
        let floats = rng.one_in(3);
        let small = !floats && rng.one_in(3);
        let mut leaves = vec![];
        write!(text, "{} t{n} {{", if union { "union" } else { "struct" }).unwrap();
        for m in 0..count {
            let s = loop {
                let s = scalars[rng.below(scalars.len() as u64) as usize];
                let float = matches!(s, Scalar::Float("float" | "double"));
                let large = matches!(s, Scalar::Int128 | Scalar::Float("long double"));
                if (!floats || float) && (!small || matches!(s, Scalar::Int(_, 0..=65535))) && (!large || rng.one_in(3))
                {
                    break s;
                }
            };
            if rng.one_in(5) {
                let len = 2 + rng.below(3);
                write!(text, " {} m{m}[{len}];", s.name()).unwrap();
                leaves.extend((0..len).map(|i| (format!(".m{m}[{i}]"), s)));
            } else {
                write!(text, " {} m{m};", s.name()).unwrap();
                leaves.push((format!(".m{m}"), s));
            }
        }
        text += " };\n";
        if union {
            // One member holds the value.
            let member = leaves[rng.below(leaves.len() as u64) as usize].0.clone();
            let member = member.split('[').next().unwrap().to_string();
            leaves.retain(|l| l.0.split('[').next() == Some(&member));
        }
        let name = format!("{} t{n}", if union { "union" } else { "struct" });
        out.push(Type { name, leaves, variable: true });
    }
    // Vectors of GCC, by address in the convention of Windows, and
    // `_Complex` numbers, as structures.
    if !windows {
        text += "typedef float v4f __attribute__((vector_size(16)));\n\
                 typedef long long v2l __attribute__((vector_size(16)));\n";
        let lanes = |n: usize, s| (0..n).map(|i| (format!("[{i}]"), s)).collect();
        out.push(Type { name: "v4f".into(), leaves: lanes(4, Scalar::Float("float")), variable: true });
        out.push(Type { name: "v2l".into(), leaves: lanes(2, INTEGERS[6]), variable: true });
    }
    (out, text)
}

struct Signature {
    ms: bool,
    ret: Option<usize>,
    named: Vec<usize>,
    /// The arguments after `...`, for a function with variable arguments.
    more: Option<Vec<usize>>,
}

fn draw(rng: &mut Rng, types: &[Type], windows: bool) -> Signature {
    // The convention of the target now and then.
    let ms = rng.one_in(4) == windows;
    fn any(rng: &mut Rng, types: &[Type]) -> usize {
        rng.below(types.len() as u64) as usize
    }
    let most = if rng.one_in(4) { 14 } else { 7 };
    let count = rng.below(most);
    let mut named: Vec<usize> = (0..count).map(|_| any(rng, types)).collect();
    let ret = (!rng.one_in(8)).then(|| any(rng, types));
    let more = (rng.one_in(4) && (ms || !windows)).then(|| {
        let n = rng.below(8);
        (0..n).map(|_| any(rng, types)).filter(|&t| types[t].variable).collect()
    });
    if more.is_some() {
        // The last parameter before `...`.
        named.push(4);
    }
    Signature { ms, ret, named, more }
}

fn seed(f: usize, what: usize) -> u64 {
    (f as u64 * 131 + what as u64) * 64
}

/// What both files begin with, the callers, the callees, and the file of
/// who counts what is wrong.
fn sources(signatures: &[Signature], types: &[Type], defined: &str, windows: bool) -> [String; 3] {
    let mut head = format!(
        "#define MS __attribute__((ms_abi))\n#define SYSV __attribute__((sysv_abi))\n{defined}\
         void bad(int f, int what);\nMS int other_ms(int, double);\nSYSV int other_sysv(int, double);\n\
         #define TEN double, double, double, double, double, double, double, double, double, double\n\
         MS double ten_ms(TEN);\nSYSV double ten_sysv(TEN);\n\
         extern volatile long long whole[8]; extern volatile double real[8];\n"
    );
    // A function with variable arguments of the file itself: RYVEX gives
    // every register of arguments to a call of it, floats included.
    if !windows {
        head += "static double sum_sysv(int n, ...) {\n  __builtin_va_list l; __builtin_va_start(l, n); double r = 0;\n  \
                 for (int i = 1; i <= n; i++) r += i * __builtin_va_arg(l, double);\n  __builtin_va_end(l); return r;\n}\n";
    }
    let (mut callers, mut callees) = (String::new(), String::new());
    let list = if windows { "__builtin_va" } else { "__builtin_ms_va" };
    for (f, s) in signatures.iter().enumerate() {
        let conv = if s.ms { "MS" } else { "SYSV" };
        let ret = s.ret.map_or("void", |r| &types[r].name);
        let mut params: Vec<String> =
            s.named.iter().enumerate().map(|(i, &t)| format!("{} a{i}", types[t].name)).collect();
        if s.more.is_some() {
            params.push("...".into());
        }
        let params = if params.is_empty() { "void".into() } else { params.join(", ") };
        writeln!(head, "{conv} {ret} f{f}({params});").unwrap();

        // The callee.
        writeln!(callees, "{conv} {ret} f{f}({params}) {{").unwrap();
        let half = s.named.len() / 2;
        for (i, &t) in s.named.iter().enumerate() {
            if i == half {
                let (name, n) = if s.ms { ("other_sysv", 3) } else { ("other_ms", 5) };
                writeln!(callees, "  if ({name}({f}, {n}.5) != {f} + {n}) bad({f}, 900);").unwrap();
                let ten = if s.ms { "ten_sysv" } else { "ten_ms" };
                for k in 0..16 {
                    writeln!(callees, "  double e{k} = real[{}] + {k};", k % 4).unwrap();
                }
                writeln!(
                    callees,
                    "  if ({ten}(e0, e1, e2, e3, e4, e5, e6, e7, e8, e9) != 248.5) bad({f}, 901);\n  \
                     if (e0 + e1 + e2 + e3 + e4 + e5 + e6 + e7 + e8 + e9 + e10 + e11 + e12 + e13 + e14 + e15 != 112) bad({f}, 902);"
                )
                .unwrap();
                if s.ms && !windows {
                    writeln!(callees, "  if (sum_sysv(8, e0, e1, e2, e3, e4, e5, e6, e7) != 138) bad({f}, 903);")
                        .unwrap();
                }
            }
            callees += &types[t].check(&format!("a{i}"), seed(f, i), f, i);
        }
        if let Some(more) = &s.more {
            let list = if s.ms { list } else { "__builtin_va" };
            writeln!(
                callees,
                "  {list}_list ap, again; {list}_start(ap, a{}); {list}_copy(again, ap);",
                s.named.len() - 1
            )
            .unwrap();
            for ap in ["ap", "again"] {
                for (i, &t) in more.iter().enumerate() {
                    let what = s.named.len() + i;
                    let t = &types[t];
                    writeln!(callees, "  {{ {} v = __builtin_va_arg({ap}, {});", t.name, t.name).unwrap();
                    callees += &t.check("v", seed(f, what), f, what);
                    callees += "  }\n";
                }
            }
            writeln!(callees, "  {list}_end(ap); {list}_end(again);").unwrap();
        }
        if let Some(r) = s.ret {
            callees += &types[r].variable("r", seed(f, 100));
            callees += "  return r;\n";
        }
        callees += "}\n";

        // The caller: by name, or through a pointer.
        writeln!(callers, "static void call{f}(void) {{").unwrap();
        let all: Vec<usize> = s.named.iter().chain(s.more.iter().flatten()).copied().collect();
        for (i, &t) in all.iter().enumerate() {
            callers += &types[t].variable(&format!("a{i}"), seed(f, i));
        }
        callers += "  long long w0 = whole[0], w1 = whole[1], w2 = whole[2], w3 = whole[3], w4 = whole[4];\n  \
                    double d0 = real[0], d1 = real[1], d2 = real[2], d3 = real[3];\n";
        let args: Vec<String> = (0..all.len()).map(|i| format!("a{i}")).collect();
        let mut callee = format!("f{f}");
        if f % 3 == 0 {
            let written = s.named.iter().map(|&t| types[t].name.clone());
            let mut written: Vec<String> = written.chain(s.more.as_ref().map(|_| "...".into())).collect();
            if written.is_empty() {
                written.push("void".into());
            }
            writeln!(callers, "  {ret} ({conv} *volatile p)({}) = f{f};", written.join(", ")).unwrap();
            callee = "p".into();
        }
        let keep = if s.ret.is_some() { format!("{ret} r = ") } else { String::new() };
        writeln!(callers, "  {keep}{callee}({});", args.join(", ")).unwrap();
        if let Some(r) = s.ret {
            callers += &types[r].check("r", seed(f, 100), f, 100);
        }
        writeln!(
            callers,
            "  if (w0 != whole[0] || w1 != whole[1] || w2 != whole[2] || w3 != whole[3] || w4 != whole[4]) bad({f}, 200);\n  \
             if (d0 != real[0] || d1 != real[1] || d2 != real[2] || d3 != real[3]) bad({f}, 201);\n}}"
        )
        .unwrap();
    }
    callers += "void every_call(void) {\n";
    (0..signatures.len()).for_each(|f| writeln!(callers, "  call{f}();").unwrap());
    callers += "}\n";
    // Two functions that leave other values in the registers they may
    // change, the second in no other.
    let support = format!(
        "int printf(const char *, ...);\nvoid every_call(void);\nstatic int wrong;\n\
         void bad(int f, int what) {{ wrong++; printf(\"%d %d\\n\", f, what); }}\n\
         volatile long long whole[8] = {{ 11, -22, 33, -44, 55 }};\n\
         volatile double real[8] = {{ 1.5, -2.5, 3.5, -4.5 }};\n\
         #define ALL(X) X(\"xmm0\") X(\"xmm1\") X(\"xmm2\") X(\"xmm3\") X(\"xmm4\") X(\"xmm5\")\n\
         #define REST(X) X(\"xmm6\") X(\"xmm7\") X(\"xmm8\") X(\"xmm9\") X(\"xmm10\") X(\"xmm11\") X(\"xmm12\") \
         X(\"xmm13\") X(\"xmm14\") X(\"xmm15\")\n\
         #define X(r) __asm__ volatile(\"pcmpeqd %%\" r \", %%\" r ::: r);\n\
         #define G(r) __asm__ volatile(\"movq $-77, %%\" r ::: r);\n\
         __attribute__((sysv_abi)) int other_sysv(int n, double d) {{ int k = n + (int)d; \
         G(\"rcx\") G(\"rdx\") G(\"rsi\") G(\"rdi\") G(\"r8\") G(\"r9\") G(\"r10\") G(\"r11\") ALL(X) REST(X) return k; }}\n\
         __attribute__((ms_abi)) int other_ms(int n, double d) {{ int k = n + (int)d; \
         G(\"rcx\") G(\"rdx\") G(\"r8\") G(\"r9\") G(\"r10\") G(\"r11\") ALL(X) return k; }}\n\
         #define SUM a * 0 + b + c * 2 + d * 3 + e * 4 + f * 5 + g * 6 + h * 7 + i * 8 + j * 9\n\
         #define TEN double a, double b, double c, double d, double e, double f, double g, double h, double i, double j\n\
         __attribute__((ms_abi)) double ten_ms(TEN) {{ return SUM; }}\n\
         __attribute__((sysv_abi)) double ten_sysv(TEN) {{ return SUM; }}\n\
         int main(void) {{ every_call(); printf(\"%d wrong of {}\\n\", wrong); return wrong != 0; }}\n",
        signatures.len()
    );
    [head.clone() + &callers, head + &callees, support]
}

/// Compiles `file` by `compiler` (`ryvex` for that of the tests).
fn compile(dir: &TempDir, compiler: &str, options: &[&str], file: &str, object: &str) {
    let mut command = if compiler == "ryvex" {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ryvex"));
        c.arg("cc");
        c
    } else {
        Command::new(compiler)
    };
    let out = command.args(options).args(["-w", "-c", file, "-o", object]).current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "{compiler} {options:?} {file}: {}", String::from_utf8_lossy(&out.stderr));
}

fn number(name: &str, otherwise: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(otherwise)
}

/// The callers and the callees by RYVEX and by `other`, each way and at two
/// levels, linked and run: by `other` for Linux, by RYVEX and with `wine` for
/// Windows (`target`, the options that say so).
fn both_ways(other: &str, target: &[&str], wine: Option<&str>) {
    if !have(other) {
        return;
    }
    let gcc = other == "gcc";
    let mut rng = Rng(number("RYVEX_ABI_SEED", 1).wrapping_mul(0x2545_f491_4f6c_dd1d) | 1);
    let mut left = number("RYVEX_ABI_SIGNATURES", 300) as usize;
    while left > 0 {
        let n = left.min(300);
        left -= n;
        let (mut types, defined) = types(&mut rng, wine.is_some(), gcc);
        if gcc {
            types.iter_mut().for_each(|t| t.variable &= t.leaves[0].0.is_empty() && !t.name.contains("int128"));
            types.iter_mut().for_each(|t| t.variable &= t.name != "long double");
        }
        let signatures: Vec<Signature> = (0..n).map(|_| draw(&mut rng, &types, wine.is_some())).collect();
        let dir = TempDir::new(&format!("{other}{}", target.len()));
        let [callers_text, callees, support] = sources(&signatures, &types, &defined, wine.is_some());
        for (name, text) in [("callers.c", &callers_text), ("callees.c", &callees), ("support.c", &support)] {
            std::fs::write(dir.0.join(name), text).unwrap();
        }
        let compile = |by: &str, options: &[&str], file: &str, object: &str| {
            compile(&dir, by, &[target, options].concat(), file, object);
        };
        compile(other, &["-O1"], "support.c", "support.o");
        for level in ["-O0", "-O2"] {
            for (who, by) in [("r", "ryvex"), ("o", other)] {
                for file in ["callers", "callees"] {
                    compile(by, &[level], &format!("{file}.c"), &format!("{file}{level}{who}.o"));
                }
            }
        }
        for (a, b) in
            [("-O0r", "-O0o"), ("-O0o", "-O0r"), ("-O2r", "-O2o"), ("-O2o", "-O2r"), ("-O2r", "-O0r"), ("-O0r", "-O2r")]
        {
            let program = dir.0.join(if wine.is_some() { "program.exe" } else { "program" });
            let mut link = Command::new(if wine.is_some() { env!("CARGO_BIN_EXE_ryvex") } else { other });
            if wine.is_some() {
                link.arg("cc").args(target);
            }
            link.args([&format!("callers{a}.o"), &format!("callees{b}.o"), "support.o", "-o"]).arg(&program);
            let out = link.current_dir(&dir.0).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let out = match wine {
                // Wine 9 stops at once when TMPDIR is set.
                Some(wine) => Command::new(wine).arg(&program).env("WINEDEBUG", "-all").env_remove("TMPDIR").output(),
                None => Command::new(&program).output(),
            };
            let out = out.unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            let whole = said.contains(&format!("0 wrong of {n}"));
            if !out.status.success() || !whole {
                let first = said.split(' ').next().and_then(|f| f.parse::<usize>().ok()).unwrap_or(0);
                let written = callers_text.lines().find(|l| l.contains(&format!(" f{first}("))).unwrap_or_default();
                panic!(
                    "{other}: callers{a} and callees{b}: {:?}\n{}\nthe first is {}\n{defined}",
                    out.status,
                    said.lines().rev().take(20).collect::<Vec<_>>().join("\n"),
                    written
                );
            }
        }
    }
}

/// With GCC, the `long double` too: clang has another convention for it. But
/// no `va_arg` of what the convention of Windows passes by address: in a
/// function `ms_abi` GCC 14 reads it as if it were there by value, even from
/// its own calls.
#[test]
fn ryvex_and_gcc_call_each_other() {
    both_ways("gcc", &[], None);
}

#[test]
fn ryvex_and_clang_call_each_other() {
    both_ways("clang", &[], None);
}

/// On Windows, where the convention of the attribute is that of System V
/// (its functions with variable arguments are refused there).
#[test]
fn ryvex_and_clang_call_each_other_on_windows() {
    let wine = ["wine64", "wine", "/usr/lib/wine/wine64"].into_iter().find(|w| works(w));
    let cross = std::env::var("RYVEX_CROSS_ROOT").map(|r| r + "/usr").unwrap_or("/usr".into());
    let found = [cross.as_str(), "/usr"].iter().any(|r| std::path::Path::new(r).join("x86_64-w64-mingw32").is_dir());
    match wine {
        Some(wine) if found => both_ways("clang", &["--target=x86_64-w64-mingw32"], Some(wine)),
        _ => assert!(!have("wine or MinGW-w64")),
    }
}

/// Compiles and runs a program that returns 0 when all is as it should.
fn runs(dir: &TempDir, what: &str, command: &mut Command) {
    let out = command.current_dir(&dir.0).output().unwrap();
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(dir.0.join("program")).output().unwrap();
    assert!(out.status.success(), "{what}: {:?} {}", out.status, String::from_utf8_lossy(&out.stdout));
}

/// An exception that comes from a function of System V through one of
/// Windows to a function of System V: the unwinder gives back to that one
/// the registers its own convention keeps, not rsi, rdi and xmm6 to xmm15,
/// which the function of Windows would have kept had it returned.
#[test]
fn exceptions_through_functions_of_windows() {
    if !have("clang++") {
        return;
    }
    let dir = TempDir::new("exceptions");
    let source = r#"
#define KEEP(r) __asm__ volatile("pcmpeqd %%" r ", %%" r ::: r);
#define LOSE(r) __asm__ volatile("movq $-77, %%" r ::: r);
extern "C" int puts(const char *);
double real[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
long whole[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
__attribute__((noinline)) void thrower(int n) {
  KEEP("xmm6") KEEP("xmm7") KEEP("xmm8") KEEP("xmm9") KEEP("xmm10") KEEP("xmm11") KEEP("xmm12") KEEP("xmm13")
  KEEP("xmm14") KEEP("xmm15") LOSE("rsi") LOSE("rdi")
  if (n) throw n;
}
__attribute__((ms_abi, noinline)) double through(int n, double d) {
  double kept = d * real[3];
  long other = n + whole[2];
  try { thrower(n); } catch (long) { return -1; }
  return kept + other;
}
__attribute__((ms_abi, noinline)) double catcher(int n) {
  double a = real[0], b = real[1], c = real[2];
  try { thrower(n); } catch (int e) { return a + b * 10 + c * 100 + e; }
  return a - b - c;
}
__attribute__((noinline)) double lands(int n) {
  double a = real[0], b = real[1], c = real[2], d = real[3], e = real[4], f = real[5];
  long g = whole[0], h = whole[1], i = whole[2], j = whole[3], k = whole[4], l = whole[5], m = whole[6];
  double r;
  try { r = through(n, a); } catch (int x) { r = x; }
  return r + a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g + h * 2 + i * 3 + j * 4 + k * 5 + l * 6 + m * 7;
}
struct Writes {
  double *to, a, b; long *at, g, h;
  ~Writes() { to[0] = a; to[1] = b; at[0] = g; at[1] = h; }
};
// The landing block writes what was in registers before it calls anything.
__attribute__((noinline)) double cleans(int n, double *to, long *at) {
  Writes w = { to, real[4], real[6], at, whole[3], whole[5] };
  return through(n, 1);
}
int main() {
  double all = 91 + 140, to[2];
  long at[2];
  try { cleans(5, to, at); return puts("not thrown"), 4; } catch (int) { }
  if (to[0] != 5 || to[1] != 7 || at[0] != 4 || at[1] != 6) return puts("cleaned"), 5;
  if (lands(5) != all + 5) return puts("landed"), 1;
  if (lands(0) != all + 4 + 3) return puts("returned"), 2;
  double kept = real[7];
  if (catcher(6) != 327 || catcher(0) != -4 || kept != 8) return puts("caught"), 3;
  return 0;
}
"#;
    std::fs::write(dir.0.join("x.cpp"), source).unwrap();
    // (clang 21 itself keeps doubles in xmm6 and above in the landing block
    // from -O1 on, which nobody gives back.)
    runs(&dir, "clang++", Command::new("clang++").args(["-O0", "x.cpp", "-o", "program"]));
    for level in ["-O0", "-O1", "-O2"] {
        let out =
            Command::new("clang++").args([level, "-S", "-emit-llvm", "x.cpp"]).current_dir(&dir.0).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let ryvex = &mut Command::new(env!("CARGO_BIN_EXE_ryvex"));
        runs(&dir, level, ryvex.args(["ir", "build", "x.ll", "-O2", "-o", "program"]));
    }
}

/// A function of Windows keeps the low halves of ymm6 to ymm15 only: the
/// vectors of 32 bytes of its caller are not left in them.
#[test]
fn vectors_of_32_bytes_across_calls() {
    if !have("gcc") || !std::fs::read_to_string("/proc/cpuinfo").is_ok_and(|c| c.contains(" avx2")) {
        return;
    }
    let dir = TempDir::new("avx");
    let source = r#"
typedef double v4d __attribute__((vector_size(32)));
extern __attribute__((ms_abi)) double callee(int n, v4d *b);
v4d from[4] = { { 1, 2, 3, 4 }, { 5, 6, 7, 8 }, { 9, 10, 11, 12 }, { 13, 14, 15, 16 } };
int main(void) {
  v4d a = from[0], b = from[1], c = from[2], d = from[3];
  double r = callee(3, &from[2]);
  v4d s = a + 2 * b + 3 * c + 4 * d;
  for (int i = 0; i < 4; i++) {
    if (s[i] != (i + 1) + 2 * (i + 5) + 3 * (i + 9) + 4 * (i + 13)) return 1 + i;
  }
  return r == 3 * 42 ? 0 : 9;
}
"#;
    let callee = r#"
typedef double v4d __attribute__((vector_size(32)));
__attribute__((ms_abi)) double callee(int n, v4d *b) {
  __asm__ volatile("vxorpd %%ymm6, %%ymm6, %%ymm6; vxorpd %%ymm7, %%ymm7, %%ymm7; vxorpd %%ymm8, %%ymm8, %%ymm8;"
                   "vxorpd %%ymm9, %%ymm9, %%ymm9; vxorpd %%ymm10, %%ymm10, %%ymm10" ::: "xmm6", "xmm7", "xmm8", "xmm9",
                   "xmm10");
  v4d a = *b * n;
  return a[0] + a[1] + a[2] + a[3];
}
"#;
    std::fs::write(dir.0.join("caller.c"), source).unwrap();
    std::fs::write(dir.0.join("callee.c"), callee).unwrap();
    for level in ["-O0", "-O2"] {
        for (caller, callee) in [("gcc", "gcc"), ("ryvex", "gcc"), ("gcc", "ryvex"), ("ryvex", "ryvex")] {
            compile(&dir, caller, &[level, "-mavx2"], "caller.c", "caller.o");
            compile(&dir, callee, &[level, "-mavx2"], "callee.c", "callee.o");
            let what = format!("{level}: caller by {caller}, callee by {callee}");
            runs(&dir, &what, Command::new("gcc").args(["caller.o", "callee.o", "-o", "program"]));
        }
    }
}
