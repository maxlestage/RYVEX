//! What the importer refuses, and with which words; programs that run
//! out of memory; and input that is not a class file.

mod common;

use common::*;
use ryvex_jvm::{Options, import, parse_class};

/// The error of importing a program whose main class is `Main`.
fn refused(name: &str, source: &str) -> Option<String> {
    if !have_jdk(name) {
        return None;
    }
    let dir = TempDir::new(name);
    let classes = parse(&javac(&dir, &[("Main.java", source)]));
    match import(&classes, "Main", &Options { heap_bytes: 1 << 16, ..Options::default() }) {
        Ok(_) => panic!("{name}: the program was imported"),
        Err(e) => Some(e.to_string()),
    }
}

fn check(name: &str, source: &str, want: &str) {
    if let Some(got) = refused(name, source) {
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn a_class_outside_the_library() {
    check(
        "missing-class",
        "import java.util.ArrayList;
         public class Main { public static void main(String[] a) { System.out.println(new ArrayList<String>().size()); } }",
        "Main.main([Ljava/lang/String;)V at 3: the class java.util.ArrayList is neither in the program nor in the \
         class library",
    );
}

#[test]
fn a_method_outside_the_library() {
    check(
        "missing-method",
        "public class Main {
             static String show(int x) { return String.format(\"%d\", x); }
             public static void main(String[] a) { System.out.println(show(1)); } }",
        "Main.show(I)Ljava/lang/String; at 13: java.lang.String.format(Ljava/lang/String;[Ljava/lang/Object;)\
         Ljava/lang/String; is not in the class library",
    );
    check(
        "missing-pow",
        "public class Main { public static void main(String[] a) { System.out.println(Math.pow(2, a.length)); } }",
        "Main.main([Ljava/lang/String;)V at 9: java.lang.Math.pow(DD)D is not in the class library",
    );
}

#[test]
fn a_field_outside_the_library() {
    check(
        "missing-field",
        "public class Main { public static void main(String[] a) throws Exception { System.in.read(); } }",
        "Main.main([Ljava/lang/String;)V at 0: the class java.lang.System has no field in of type \
         Ljava/io/InputStream;",
    );
}

#[test]
fn only_what_is_reached_must_exist() {
    // The method that needs a thread is never called: nothing is said.
    if !have_jdk("unreached") {
        return;
    }
    let dir = TempDir::new("unreached");
    let source = "public class Main {
        static void never() { new Thread(() -> {}).start(); }
        native int nowhere();
        public static void main(String[] a) { System.out.println(\"fine\"); } }";
    let classes = parse(&javac(&dir, &[("Main.java", source)]));
    let m = import(&classes, "Main", &Options { heap_bytes: 1 << 16, ..Options::default() }).unwrap();
    assert_eq!(interpret(&m, FUEL).stdout, b"fine\n");
}

/// A class by its name: only a name that is a constant, and without a
/// JDK not one that a JDK may have.
#[test]
fn a_class_by_a_name_not_known() {
    let Some(e) = refused(
        "for-name",
        "public class Main { public static void main(String[] a) throws Exception {
             System.out.println(Class.forName(a.length > 0 ? a[0] : \"Main\")); } }",
    ) else {
        return;
    };
    assert!(e.contains("Class.forName of a name that is not a constant"), "{e}");
    check(
        "for-name-of-the-jdk",
        "public class Main { public static void main(String[] a) throws Exception {
             System.out.println(Class.forName(\"java.util.ArrayList\")); } }",
        "Main.main([Ljava/lang/String;)V at 5: Class.forName of java.util.ArrayList, which is not in the class library",
    );
}

#[test]
fn a_native_method() {
    check(
        "native",
        "public class Main { static native int outside(int x);
             public static void main(String[] a) { System.out.println(outside(1)); } }",
        "Main.outside(I)I is a native method, which is not supported",
    );
}

#[test]
fn a_bootstrap_method_outside_the_importer() {
    check(
        "bootstrap",
        "public class Main { enum Color { RED, GREEN }
             static String name(Color c) {
                 return switch (c) { case RED -> \"r\"; case Color x when x.ordinal() > 0 -> \"g\"; default -> \"?\"; };
             }
             public static void main(String[] a) { System.out.println(name(Color.RED)); } }",
        "Main.name(LMain$Color;)Ljava/lang/String; at 11: invokedynamic with the bootstrap method \
         java.lang.runtime.SwitchBootstraps.enumSwitch is not supported",
    );
}

#[test]
fn the_main_class() {
    let classes = vec![parse_class(&tiny_class()).unwrap()];
    let options = Options::default();
    let e = import(&classes, "Other", &options).unwrap_err();
    assert_eq!(e.to_string(), "the class Other is neither in the program nor in the class library");
    let e = import(&classes, "java.lang.Object", &options).unwrap_err();
    assert_eq!(e.to_string(), "the class java.lang.Object has no method public static void main(String[])");
    let twice = vec![classes[0].clone(), classes[0].clone()];
    let e = import(&twice, "Tiny", &options).unwrap_err();
    assert_eq!(e.to_string(), "the class Tiny is given twice");
}

#[test]
fn no_jdk_is_needed_for_a_class_file() {
    let classes = vec![parse_class(&tiny_class()).unwrap()];
    let mut m = import(&classes, "Tiny", &Options { heap_bytes: 1 << 16, ..Options::default() }).unwrap();
    let ran = interpret(&m, FUEL);
    assert_eq!((ran.stdout.as_slice(), ran.code), (&b"hi\n"[..], Some(0)));
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    assert_eq!(interpret(&m, FUEL).stdout, b"hi\n");
    if ryvex_codegen::Arch::host() == Some(ryvex_codegen::Arch::X86_64) {
        let dir = TempDir::new("tiny");
        let ran = run_executable(&dir.path("tiny"), &executable(&m, ryvex_codegen::Arch::X86_64), None);
        assert_eq!((ran.stdout.as_slice(), ran.code), (&b"hi\n"[..], Some(0)));
    }
}

#[test]
fn a_heap_too_large() {
    let classes = vec![parse_class(&tiny_class()).unwrap()];
    let e = import(&classes, "Tiny", &Options { heap_bytes: (1 << 30) + 1, ..Options::default() }).unwrap_err();
    assert_eq!(e.to_string(), "a heap of 1073741825 bytes is not supported (at most 1073741824)");
}

/// A program that keeps what it allocates until nothing is left.
const HOARD: &str = "public class Main {
    public static void main(String[] args) {
        System.out.println(\"start\");
        Object[] chain = null;
        while (true) {
            Object[] link = new Object[1000];
            link[0] = chain;
            chain = link;
        }
    }
}";

#[test]
fn out_of_memory() {
    if !have_jdk("out-of-memory") {
        return;
    }
    let dir = TempDir::new("out-of-memory");
    let classes = parse(&javac(&dir, &[("Main.java", HOARD)]));
    let want = java(&dir, "Main", &["-Xmx8m"]);
    assert_eq!(
        String::from_utf8_lossy(&want.stderr),
        "Exception in thread \"main\" java.lang.OutOfMemoryError: Java heap space\n"
    );
    let mut m = import(&classes, "Main", &Options { heap_bytes: 1 << 20, ..Options::default() }).unwrap();
    assert_eq!(interpret(&m, FUEL), want);
    ryvex_opt::optimize(&mut m, ryvex_opt::Level::O2);
    assert_eq!(interpret(&m, FUEL), want);
    if ryvex_codegen::Arch::host() == Some(ryvex_codegen::Arch::X86_64) {
        let exe = executable(&m, ryvex_codegen::Arch::X86_64);
        // The heap is zeros the file does not hold.
        assert!(exe.len() < 1 << 20, "{} bytes", exe.len());
        assert_eq!(run_executable(&dir.path("hoard"), &exe, None), want);
    }
}

/// A generator of numbers for the tests below.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Parses damaged bytes and, when they still are a class file, imports
/// it: an error or a module, never a panic.
fn survive(bytes: &[u8]) {
    if let Ok(class) = parse_class(bytes) {
        let name = class.name.clone();
        let _ = import(&[class], &name, &Options { heap_bytes: 1 << 12, ..Options::default() });
    }
}

#[test]
fn damaged_class_files_are_errors() {
    let good = tiny_class();
    assert!(parse_class(&good).is_ok());
    for len in 0..good.len() {
        let e = parse_class(&good[..len]).unwrap_err();
        assert!(e.to_string().starts_with("class file: "), "{e}");
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(parse_class(&longer).unwrap_err().to_string(), "class file: 1 bytes after the end of the class");
    let mut bad_magic = good.clone();
    bad_magic[0] = 0xcb;
    assert_eq!(parse_class(&bad_magic).unwrap_err().to_string(), "class file: the magic number is not CAFEBABE");
    let mut newer = good.clone();
    newer[7] = 70;
    assert_eq!(
        parse_class(&newer).unwrap_err().to_string(),
        "class file: version 70.0 is not supported (45 to 69, Java 25, are)"
    );
    // Every byte, changed three ways.
    for at in 8..good.len() {
        for change in [1u8, 0x80, 0xff] {
            let mut bytes = good.clone();
            bytes[at] ^= change;
            survive(&bytes);
        }
    }
}

#[test]
fn damaged_programs_are_errors() {
    if !have_jdk("damaged") {
        return;
    }
    // A program with most kinds of instructions and constants.
    let dir = TempDir::new("damaged");
    let text = source("Bytecodes");
    let files = javac(&dir, &[("Bytecodes.java", &text)]);
    let (_, good) = files.iter().find(|(name, _)| name.ends_with("Bytecodes.class")).unwrap();
    let others: Vec<_> = files.iter().filter(|(name, _)| !name.ends_with("Bytecodes.class")).collect();
    let mut random = Random(0x9E3779B97F4A7C15);
    let (mut parsed, mut imported, mut refused) = (0, 0, 0);
    for _ in 0..300 {
        let mut bytes = good.clone();
        for _ in 0..1 + random.next() % 3 {
            let at = 8 + (random.next() as usize) % (bytes.len() - 8);
            bytes[at] = random.next() as u8;
        }
        if let Ok(class) = parse_class(&bytes) {
            parsed += 1;
            let mut classes = vec![class];
            classes.extend(others.iter().map(|(_, b)| parse_class(b).unwrap()));
            match import(&classes, "Bytecodes", &Options { heap_bytes: 1 << 12, ..Options::default() }) {
                Ok(_) => imported += 1,
                Err(e) => {
                    refused += 1;
                    assert!(!e.to_string().contains("not valid"), "{e}");
                }
            }
        }
    }
    println!("damaged: of 300, {parsed} are class files, {imported} are imported and {refused} refused");
    // The damage reaches the importer, and both of its answers.
    assert!(parsed >= 100 && imported >= 10 && refused >= 10);
}
