//! The classes of the JDK behind the class library: programs that use the
//! collections of `java.util`, against `java`, with the JDK the tests
//! find; and what is refused of it, with which words.
//!
//! The JDK is the one of the `javac` of the `PATH`, which compiles the
//! programs, or else the one of `JAVA_HOME` ([`Jdk::find`]): no
//! test runs without one whose `java.base` can be read, and each says so.

mod common;

use common::{TempDir, differential_jdk, have_jdk, javac, parse, tiny_class};
use ryvex_jvm::{Jdk, Options, import_with, parse_class};

/// The big-endian target the programs also run for: in an interpreter of
/// that byte order, and under qemu where it is installed.
const BIG: &[ryvex_codegen::Arch] = &[ryvex_codegen::Arch::S390x];

/// The JDK of this machine, if its classes can be used.
fn jdk(test: &str) -> Option<Jdk> {
    if !have_jdk(test) {
        return None;
    }
    let Some(jdk) = Jdk::find() else {
        eprintln!("{test}: skipped, no JDK is found from javac or from JAVA_HOME");
        return None;
    };
    match jdk.usable() {
        Ok(()) => Some(jdk),
        Err(e) => {
            eprintln!("{test}: skipped, {e}");
            None
        }
    }
}

/// The program `tests/java/<name>.java` in a heap of `heap` bytes, small
/// enough for many collections while the code of the JDK runs.
fn library(name: &str, heap: u64) {
    if let Some(jdk) = jdk(name) {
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

/// With a collection at every allocation.
#[test]
fn stressed() {
    if let Some(jdk) = jdk("JdkStress") {
        let options = Options { heap_bytes: 1 << 20, gc_stress: true, ..Options::default() };
        differential_jdk("JdkStress-stress", "JdkStress", &options, &jdk, BIG);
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
    let Some(jdk) = jdk("JdkNames") else { return };
    let dir = TempDir::new("JdkNames");
    let text = "public class JdkNames { public static void main(String[] a) throws Exception {
        System.out.println(Class.forName(\"java.util.ArrayList\").getName());
        try { Class.forName(\"java.util.NoSuchList\"); } catch (ClassNotFoundException e) { System.out.println(e.getMessage()); } } }";
    let classes = parse(&javac(&dir, &[("JdkNames.java", text)]));
    let want = common::java(&dir, "JdkNames", &[]);
    let options = Options { heap_bytes: 1 << 20, ..Options::default() };
    let import =
        |byte_order| import_with(&classes, "JdkNames", &Options { byte_order, ..options.clone() }, Some(&jdk)).unwrap();
    common::every_way("JdkNames", &dir, &import, &want, &[]);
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
    let Some(jdk) = jdk("cuts") else { return };
    let cuts = [
        ("format", "System.out.println(String.format(\"%5d\", 42));", "java.util.Formatter"),
        ("split", "System.out.println(\"a,b\".split(\",\").length);", "java.lang.String.split"),
        ("streams", "System.out.println(List.of(1, 2).stream().count());", "streams (java.util.stream)"),
        ("ranges", "System.out.println(IntStream.range(0, 3).sum());", "streams (java.util.stream)"),
        ("random", "System.out.println(new Random(1).nextInt());", "jdk.internal.misc.Unsafe"),
        ("enum sets", "System.out.println(EnumSet.noneOf(Thread.State.class));", "jdk.internal.access.SharedSecrets"),
        ("powers", "System.out.println(Math.pow(2, 0.5));", "java.lang.FdLibm"),
        ("regex", "System.out.println(java.util.regex.Pattern.matches(\"a*\", \"aa\"));", "regular expressions"),
        ("threads", "new Thread(() -> {}).start();", "threads (java.lang.Thread)"),
        ("weak references", "System.out.println(new java.lang.ref.WeakReference<>(\"a\").get());", "java.lang.ref"),
        ("reflection", "System.out.println(String.class.getMethods().length);", "java.lang.Class.getMethods"),
    ];
    for (name, body, want) in cuts {
        let e = refused(name, body, &jdk);
        assert!(e.contains(want), "{name}: {e}");
        assert!(e.contains("reached from") || e.contains("Main.main"), "{name}: {e}");
        eprintln!("{name}: {}", e.lines().next().unwrap_or(""));
    }
}

/// A directory that is no JDK, and one whose classes are in the format
/// that is not read, are errors that say so, at the first class needed.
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
    assert!(e.contains("java.util.ArrayList") && e.contains("lib/modules") && e.contains("not read"), "{e}");
    let e = import_with(&classes, "Main", &options, None).unwrap_err().to_string();
    assert!(e.contains("java.util.ArrayList") && e.contains("nor in the class library"), "{e}");
}
