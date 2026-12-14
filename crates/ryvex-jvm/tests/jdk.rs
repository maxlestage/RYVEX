//! The classes of the JDK behind the class library: programs that use the
//! collections of `java.util`, against `java`, with the JDK the tests
//! find; and what is refused of it, with which words.
//!
//! The JDK is the one of the `javac` of the `PATH`, which compiles the
//! programs, or else the one of `JAVA_HOME` ([`Jdk::find`]): no
//! test runs without one whose `java.base` can be read, and each says so
//! (in CI it fails instead: see `common::usable_jdk`).

mod common;

use common::{TempDir, differential_jdk, have_jdk, javac, parse, tiny_class, usable_jdk};
use ryvex_jvm::{Jdk, Options, import_with, parse_class};

/// The big-endian targets the programs also run for: in an interpreter of
/// that byte order, and under qemu where it is installed.
const BIG: &[ryvex_codegen::Arch] = common::BIG_ENDIAN;

/// The program `tests/java/<name>.java` in a heap of `heap` bytes, small
/// enough for many collections while the code of the JDK runs.
fn library(name: &str, heap: u64) {
    if let Some(jdk) = usable_jdk(name) {
        differential_jdk(name, name, &Options { heap_bytes: heap, ..Options::default() }, &jdk, BIG);
    }
}

#[test]
fn lists() {
    library("JdkLists", 1 << 20);
}

#[test]
fn maps() {
    library("JdkMaps", 4 << 20);
}

#[test]
fn sorts() {
    library("JdkSorts", 4 << 20);
}

#[test]
fn math() {
    library("JdkMath", 4 << 20);
}

#[test]
fn formats() {
    library("JdkFormat", 4 << 20);
}

#[test]
fn regular_expressions() {
    library("JdkRegex", 4 << 20);
}

#[test]
fn streams() {
    library("JdkStreams", 4 << 20);
}

/// The atomic operations of `jdk.internal.misc.Unsafe` and of the
/// `VarHandle`s of the JDK: `java.util.Random` and the classes of
/// `java.util.concurrent` in the one thread, its locals and its name.
#[test]
fn atomics() {
    library("JdkAtomics", 4 << 20);
}

/// Numbers read from text, text as bytes in each charset every JDK has,
/// and the locales of `Locale` in formats.
#[test]
fn text() {
    library("JdkText", 4 << 20);
}

/// Weak, soft and phantom references, their queues and `WeakHashMap`:
/// in the interpreter, and as executables of this machine and of every
/// target that runs threads, under qemu (`tests/threads.rs`).
#[test]
fn references() {
    if let Some(jdk) = usable_jdk("JdkWeak") {
        let host = ryvex_codegen::Arch::host();
        let others: Vec<_> = ryvex_codegen::threads::ARCHES.into_iter().filter(|a| Some(*a) != host).collect();
        differential_jdk("JdkWeak", "JdkWeak", &Options { heap_bytes: 4 << 20, ..Options::default() }, &jdk, &others);
    }
}

/// With a collection at every allocation: the references and the
/// objects they refer to are where the collector finds them.
#[test]
fn stressed_references() {
    if let Some(jdk) = usable_jdk("JdkWeak") {
        let options = Options { heap_bytes: 4 << 20, gc_stress: true, ..Options::default() };
        differential_jdk("JdkWeak-stress", "JdkWeak", &options, &jdk, BIG);
    }
}

/// With a collection at every allocation.
#[test]
fn stressed() {
    if let Some(jdk) = usable_jdk("JdkStress") {
        let options = Options { heap_bytes: 1 << 20, gc_stress: true, ..Options::default() };
        differential_jdk("JdkStress-stress", "JdkStress", &options, &jdk, BIG);
    }
}

/// With a collection at every allocation: the objects the atomic
/// operations store are where the collector finds them.
#[test]
fn stressed_atomics() {
    if let Some(jdk) = usable_jdk("JdkAtomicsStress") {
        let options = Options { heap_bytes: 1 << 20, gc_stress: true, ..Options::default() };
        differential_jdk("JdkAtomicsStress-stress", "JdkAtomicsStress", &options, &jdk, BIG);
    }
}

/// With a collection at every allocation: bytes and text of each charset.
#[test]
fn stressed_text() {
    if let Some(jdk) = usable_jdk("JdkTextStress") {
        let options = Options { heap_bytes: 1 << 20, gc_stress: true, ..Options::default() };
        differential_jdk("JdkTextStress-stress", "JdkTextStress", &options, &jdk, BIG);
    }
}

/// A program the class library runs gives the same module with a JDK,
/// which is not read for it: it need not even be there.
#[test]
fn a_program_of_the_class_library_reads_no_jdk() {
    let class = parse_class(&tiny_class()).unwrap();
    let options = Options { heap_bytes: 1 << 16, ..Options::default() };
    let nowhere = Jdk::new("/nonexistent/jdk");
    let with = import_with(std::slice::from_ref(&class), "Tiny", &options, Some(&nowhere)).unwrap();
    let without = import_with(std::slice::from_ref(&class), "Tiny", &options, None).unwrap();
    assert_eq!(with.to_string(), without.to_string());
}

/// `Class.forName` of a class of the JDK finds it, and one it has not is
/// not found, as `java` has it.
#[test]
fn classes_by_name() {
    let Some(jdk) = usable_jdk("JdkNames") else { return };
    let dir = TempDir::new("JdkNames");
    let text = "public class JdkNames { public static void main(String[] a) throws Exception {
        System.out.println(Class.forName(\"java.util.ArrayList\").getName());
        try { Class.forName(\"java.util.NoSuchList\"); } catch (ClassNotFoundException e) { System.out.println(e.getMessage()); } } }";
    let classes = parse(&javac(&dir, &[("JdkNames.java", text)]));
    let want = common::java(&dir, "JdkNames", &[]);
    let options = Options { heap_bytes: 1 << 20, ..Options::default() };
    let import =
        |byte_order| import_with(&classes, "JdkNames", &Options { byte_order, ..options.clone() }, Some(&jdk)).unwrap();
    common::every_way("JdkNames", &dir, &import, &want, BIG);
}

/// The error of importing `body` as the body of `main`, with `jdk`.
fn refused(name: &str, body: &str, jdk: &Jdk) -> String {
    let dir = TempDir::new(name);
    let text = format!(
        "import java.util.*;\nimport java.util.stream.*;\n\
         public class Main {{ public static void main(String[] args) {{ {body} }} }}"
    );
    let classes = parse(&javac(&dir, &[("Main.java", &text)]));
    match import_with(&classes, "Main", &Options { heap_bytes: 1 << 20, ..Options::default() }, Some(jdk)) {
        Ok(_) => panic!("{name}: the program was imported"),
        Err(e) => e.to_string(),
    }
}

/// What is cut says what it is, and how the program came to it.
#[test]
fn what_is_cut_is_refused_with_its_reason() {
    let Some(jdk) = usable_jdk("cuts") else { return };
    let cuts = [
        (
            "powers",
            "System.out.println(Math.pow(2, 0.5));",
            "java.lang.Math.pow(DD)D is not supported: java computes it",
        ),
        ("sines", "System.out.println(Math.sin(1));", "StrictMath has the same function"),
        ("sines by reference", "System.out.println(List.of(1.0).stream().map(Math::sin).toList());", "Math.sin(D)D"),
        ("locales", "System.out.println(String.format(new Locale(\"tr\"), \"%.2f\", 1.5));", "java.util.Locale.<init>"),
        (
            "cleaners",
            "java.lang.ref.Cleaner.create().register(args, () -> {});",
            "cleaners and finalizers (java.lang.ref.Cleaner)",
        ),
        ("reflection", "System.out.println(String.class.getMethods().length);", "java.lang.Class.getMethods"),
    ];
    for (name, body, want) in cuts {
        let e = refused(name, body, &jdk);
        assert!(e.contains(want), "{name}: {e}");
        assert!(e.contains("reached from") || e.contains("Main.main"), "{name}: {e}");
        eprintln!("{name}: {}", e.lines().next().unwrap_or(""));
    }
}

/// What only the program can tell, from the values it computes: it ends
/// there, with status 70 and the reason.
#[test]
fn what_only_the_running_program_tells_ends_it() {
    let Some(jdk) = usable_jdk("ends") else { return };
    let ends = [
        (
            "canonical",
            "System.out.println(java.util.regex.Pattern.compile(\"\\u00e9\", 128).matcher(\"e\\u0301\").matches());",
            "Unicode",
        ),
        ("groups of a locale", "System.out.println(String.format(Locale.ROOT, \"%,d\", 1234567));", "the locale data"),
        ("groups of France", "System.out.println(String.format(Locale.FRANCE, \"%,.2f\", 1234.5));", "the locale data"),
        (
            "another charset",
            "try { System.out.println(\"abc\".getBytes(\"windows-1252\").length); } \
             catch (java.io.UnsupportedEncodingException e) {}",
            "a charset other than",
        ),
        ("a property of the machine", "System.out.println(System.getProperty(\"java.version\"));", "java.version"),
    ];
    for (name, body, want) in ends {
        let dir = TempDir::new(name);
        let text = format!(
            "import java.util.*;\npublic class Main {{ public static void main(String[] args) {{ \
             System.out.println(\"before\"); {body} }} }}"
        );
        let classes = parse(&javac(&dir, &[("Main.java", &text)]));
        let options = Options { heap_bytes: 4 << 20, ..Options::default() };
        let module = import_with(&classes, "Main", &options, Some(&jdk)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let ran = common::interpret(&module, common::FUEL);
        let stderr = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.code, Some(70), "{name}: {stderr}");
        assert_eq!(ran.stdout, b"before\n", "{name}");
        assert!(stderr.starts_with("ryvex-jvm: not supported: ") && stderr.contains(want), "{name}: {stderr}");
        eprintln!("{name}: {}", stderr.trim_end());
    }
}

/// What runs in the pools of `java.util.concurrent` makes the program
/// one of several threads (see `tests/threads.rs`), although it starts
/// none itself; the same program in sequence stays one of one thread.
#[test]
fn what_runs_in_parallel_is_made_for_threads() {
    let Some(jdk) = usable_jdk("parallel") else { return };
    let programs = [
        ("a parallel stream", "System.out.println(List.of(1, 2, 3).parallelStream().map(x -> x * 2).toList());", true),
        ("parallel()", "System.out.println(IntStream.range(0, 9).parallel().sum());", true),
        ("a parallel sort", "int[] a = {3, 1, 2}; Arrays.parallelSort(a); System.out.println(a[0]);", true),
        (
            "a parallel product",
            "var x = java.math.BigInteger.TEN.pow(50); System.out.println(x.parallelMultiply(x).bitLength());",
            true,
        ),
        (
            "a task of the common pool",
            "System.out.println(java.util.concurrent.CompletableFuture.supplyAsync(() -> 1).join());",
            true,
        ),
        ("a sequential stream", "System.out.println(IntStream.range(0, 9).map(x -> x * 2).sum());", false),
        ("a sort", "int[] a = {3, 1, 2}; Arrays.sort(a); System.out.println(a[0]);", false),
        (
            "a product",
            "var x = java.math.BigInteger.TEN.pow(50); System.out.println(x.multiply(x).bitLength());",
            false,
        ),
    ];
    for (name, body, threads) in programs {
        let dir = TempDir::new(name);
        let text = format!(
            "import java.util.*;\nimport java.util.stream.*;\n\
             public class Main {{ public static void main(String[] args) {{ {body} }} }}"
        );
        let classes = parse(&javac(&dir, &[("Main.java", &text)]));
        let options = Options { heap_bytes: 4 << 20, ..Options::default() };
        let module = import_with(&classes, "Main", &options, Some(&jdk)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let made = !ryvex_codegen::threads::needed(&module).is_empty();
        assert_eq!(made, threads, "{name}: whether the module is made for threads");
    }
}

/// A directory that is no JDK, and one whose `lib/modules` is not a
/// runtime image, are errors that say so, at the first class needed.
#[test]
fn a_jdk_that_cannot_be_read() {
    if !have_jdk("no jdk") {
        return;
    }
    let dir = TempDir::new("no-jdk");
    let text = "public class Main { public static void main(String[] a) { System.out.println(new java.util.ArrayList<String>()); } }";
    let classes = parse(&javac(&dir, &[("Main.java", text)]));
    let options = Options { heap_bytes: 1 << 20, ..Options::default() };
    let home = dir.path("home");
    std::fs::create_dir_all(home.join("lib")).unwrap();
    let e = import_with(&classes, "Main", &options, Some(&Jdk::new(&home))).unwrap_err().to_string();
    assert!(e.contains("java.util.ArrayList") && e.contains("cannot read") && e.contains("java.base.jmod"), "{e}");
    std::fs::write(home.join("lib/modules"), b"").unwrap();
    let e = import_with(&classes, "Main", &options, Some(&Jdk::new(&home))).unwrap_err().to_string();
    assert!(e.contains("java.util.ArrayList") && e.contains("lib/modules") && e.contains("not a runtime image"), "{e}");
    let e = import_with(&classes, "Main", &options, None).unwrap_err().to_string();
    assert!(e.contains("java.util.ArrayList") && e.contains("nor in the class library"), "{e}");
}

/// The classes of a runtime image (`lib/modules`) are those of the
/// `jmods`: a program gives the same module with the JDK of the tests,
/// with that JDK seen through its `lib/modules` alone, and with the images
/// `jlink` makes of its `java.base` with the compression plugins `zip`
/// and `compact-cp` (`--compress=1`), where its `jlink` can make them (it
/// needs the `jmods`, or a JDK built to link from its own image).
#[test]
fn runtime_images() {
    let Some(jdk) = usable_jdk("images") else { return };
    let dir = TempDir::new("images");
    let text = "import java.util.*; import java.util.stream.*;
        public class Main { public static void main(String[] a) {
            List<String> l = new ArrayList<>(List.of(\"pear\", \"fig\", \"apple\")); Collections.sort(l);
            Map<String, Integer> m = new TreeMap<>(); for (String s : l) m.merge(s.substring(0, 1), s.length(), Integer::sum);
            System.out.println(String.format(\"%s %s %08.3f\", l, m, Math.PI));
            System.out.println(l.stream().map(String::toUpperCase).collect(Collectors.joining(\",\")));
            System.out.println(\"a1b22c333\".replaceAll(\"[0-9]+\", \"#\")); } }";
    let classes = parse(&javac(&dir, &[("Main.java", text)]));
    let options = Options { heap_bytes: 1 << 20, ..Options::default() };
    let import = |jdk: &Jdk| import_with(&classes, "Main", &options, Some(jdk)).map(|m| m.to_string());
    let want = import(&jdk).unwrap();
    let mut homes = vec![];
    #[cfg(unix)]
    {
        let home = dir.path("modules-only");
        std::fs::create_dir_all(home.join("lib")).unwrap();
        std::os::unix::fs::symlink(jdk.home().join("lib/modules"), home.join("lib/modules")).unwrap();
        homes.push(home);
    }
    for (plugin, compress) in [("zip", "zip-6"), ("compact-cp", "1")] {
        let home = dir.path(plugin);
        let jlink = jdk.home().join("bin/jlink");
        let out = common::jdk(jlink.to_str().unwrap())
            .args(["--add-modules", "java.base", &format!("--compress={compress}"), "--output"])
            .arg(&home)
            .output();
        match out {
            Ok(out) if out.status.success() => homes.push(home),
            Ok(out) => eprintln!("images: no image with {plugin}: {}", String::from_utf8_lossy(&out.stderr).trim_end()),
            Err(e) => eprintln!("images: no image with {plugin}: {}: {e}", jlink.display()),
        }
    }
    for home in &homes {
        let got = import(&Jdk::new(home)).unwrap_or_else(|e| panic!("{}: {e}", home.display()));
        assert!(got == want, "{}: another module than with {}", home.display(), jdk.home().display());
    }
    eprintln!("images: {} runtime images give the module of {}", homes.len(), jdk.home().display());
}
