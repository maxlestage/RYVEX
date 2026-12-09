//! Class files and archives as the JDK writes them: what the parser
//! reads from the output of `javac`, and programs packed with `jar`.

mod common;

use common::*;
use ryvex_jvm::classfile::{ACC_ABSTRACT, ACC_FINAL, ACC_INTERFACE, ACC_PUBLIC, ACC_STATIC, Constant};
use ryvex_jvm::{Options, import, parse_class, read_jar};

#[test]
fn a_class_file_by_hand() {
    let class = parse_class(&tiny_class()).unwrap();
    assert_eq!((class.major, class.minor), (52, 0));
    assert_eq!(class.name, "Tiny");
    assert_eq!(class.super_name.as_deref(), Some("java/lang/Object"));
    assert!(class.interfaces.is_empty() && class.fields.is_empty() && class.bootstrap_methods.is_empty());
    assert_eq!(class.pool.len(), 22);
    assert_eq!(class.pool[0], Constant::Unusable);
    assert_eq!(class.pool[14], Constant::Utf8(b"hi".to_vec()));
    assert_eq!(class.pool[21], Constant::Methodref(17, 20));
    let [main] = &class.methods[..] else { panic!("one method") };
    assert_eq!((main.name.as_str(), main.descriptor.as_str()), ("main", "([Ljava/lang/String;)V"));
    assert_eq!(main.access, ACC_PUBLIC | ACC_STATIC);
    let code = main.code.as_ref().unwrap();
    assert_eq!((code.max_stack, code.max_locals), (2, 1));
    assert_eq!(code.bytes, [0xb2, 0, 13, 0x12, 15, 0xb6, 0, 21, 0xb1]);
    assert!(code.handlers.is_empty());
}

const SHAPES: &str = "
package shapes;

public abstract class Shape implements Comparable<Shape>, java.io.Serializable {
    public static final int SIDES = 4;
    public static final long BIG = 1L << 40;
    public static final double HALF = 0.5;
    public static final float THIRD = 1f / 3;
    public static final String NAME = \"sh\\u00e4pe \\ud83d\\ude00\";
    protected final double size;
    private static int made;

    protected Shape(double size) {
        this.size = size;
        made++;
    }

    public abstract double area();

    public int compareTo(Shape other) {
        try {
            return Double.compare(area(), other.area());
        } catch (NullPointerException e) {
            return 1;
        } finally {
            made += 0;
        }
    }

    public static Runnable counter() {
        return () -> System.out.println(made + NAME);
    }

    public interface Visitor {
        void visit(Shape s);
    }
}
";

#[test]
fn class_files_of_javac() {
    if !have_jdk("class-files") {
        return;
    }
    let dir = TempDir::new("class-files");
    let files = javac(&dir, &[("Shape.java", SHAPES)]);
    assert_eq!(files.len(), 2);
    let classes = parse(&files);
    let shape = classes.iter().find(|c| c.name == "shapes/Shape").unwrap();
    // The version of the javac at hand: 65 is Java 21.
    assert!((65..=ryvex_jvm::classfile::MAX_MAJOR).contains(&shape.major), "{}", shape.major);
    assert_eq!(shape.super_name.as_deref(), Some("java/lang/Object"));
    assert_eq!(shape.interfaces, ["java/lang/Comparable", "java/io/Serializable"]);
    assert_eq!(shape.access & (ACC_PUBLIC | ACC_ABSTRACT | ACC_INTERFACE), ACC_PUBLIC | ACC_ABSTRACT);
    // The fields, and the constants of those that have one.
    let field = |name: &str| shape.fields.iter().find(|f| f.name == name).unwrap();
    let constant = |name: &str| &shape.pool[field(name).constant.unwrap() as usize];
    assert_eq!(constant("SIDES"), &Constant::Integer(4));
    assert_eq!(constant("BIG"), &Constant::Long(1 << 40));
    assert_eq!(constant("HALF"), &Constant::Double(0.5));
    assert_eq!(constant("THIRD"), &Constant::Float(1.0 / 3.0));
    let Constant::String(text) = constant("NAME") else { panic!("a string") };
    assert_eq!(String::from_utf16(&shape.utf16(*text).unwrap()).unwrap(), "sh\u{e4}pe \u{1f600}");
    assert_eq!((field("size").descriptor.as_str(), field("size").constant), ("D", None));
    assert_eq!(field("SIDES").access, ACC_PUBLIC | ACC_STATIC | ACC_FINAL);
    // The methods: an abstract one has no code; the one with `try` has
    // handlers inside its code.
    let method = |name: &str, desc: &str| shape.method(name, desc).unwrap_or_else(|| panic!("{name}{desc}"));
    assert!(method("area", "()D").code.is_none());
    let compare = method("compareTo", "(Lshapes/Shape;)I").code.as_ref().unwrap();
    assert!(compare.handlers.len() >= 2);
    for h in &compare.handlers {
        assert!(
            h.start < h.end && (h.end as usize) <= compare.bytes.len() && (h.target as usize) < compare.bytes.len()
        );
    }
    let caught = compare.handlers.iter().find(|h| h.catch_type != 0).unwrap();
    assert_eq!(shape.class_name(caught.catch_type).unwrap(), "java/lang/NullPointerException");
    assert!(compare.handlers.iter().any(|h| h.catch_type == 0));
    // The bridge method javac adds for `Comparable<Shape>`.
    assert!(shape.method("compareTo", "(Ljava/lang/Object;)I").is_some());
    assert!(shape.method("<clinit>", "()V").is_none() && shape.method("<init>", "(D)V").is_some());
    // The lambda and the string concatenation: two bootstrap methods.
    assert_eq!(shape.bootstrap_methods.len(), 2);
    for b in &shape.bootstrap_methods {
        assert!(matches!(shape.pool[b.method as usize], Constant::MethodHandle(6, _)));
    }
    let visitor = classes.iter().find(|c| c.name == "shapes/Shape$Visitor").unwrap();
    assert!(visitor.access & ACC_INTERFACE != 0 && visitor.methods.len() == 1);
}

const APP: &str = "
package app;

import app.util.Greeter;

public class Main {
    public static void main(String[] args) {
        Greeter g = new Greeter(\"jar\");
        for (int i = 0; i < 3; i++) {
            System.out.println(g.greet(i));
        }
        throw new IllegalStateException(\"the end\");
    }
}
";

const GREETER: &str = "
package app.util;

public class Greeter {
    private final String name;

    public Greeter(String name) {
        this.name = name;
    }

    public String greet(int n) {
        return \"hello \" + name + \" #\" + n;
    }
}
";

#[test]
fn an_archive_of_the_jar_tool() {
    if !have_jdk("archive") {
        return;
    }
    if !jdk("jar").arg("--version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("archive: skipped, the jar tool is needed");
        return;
    }
    let dir = TempDir::new("archive");
    javac(&dir, &[("Main.java", APP), ("Greeter.java", GREETER)]);
    // Two archives: deflated, and stored.
    for (name, mode) in [("app.jar", "cfe"), ("stored.jar", "cfe0")] {
        let path = dir.path(name);
        let made = jdk("jar").arg(mode).arg(&path).arg("app.Main").arg("-C").arg(dir.path("classes")).arg(".").output();
        let made = made.unwrap();
        assert!(made.status.success(), "jar: {}", String::from_utf8_lossy(&made.stderr));
        let jar = read_jar(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(jar.main_class.as_deref(), Some("app/Main"));
        let mut names: Vec<&str> = jar.classes.iter().map(|c| c.0.as_str()).collect();
        names.sort();
        assert_eq!(names, ["app/Main.class", "app/util/Greeter.class"]);
        // What the archive holds is what javac wrote.
        for (entry, bytes) in &jar.classes {
            assert_eq!(bytes, &std::fs::read(dir.path("classes").join(entry)).unwrap(), "{entry}");
        }
        let want = {
            let out = jdk("java").arg("-jar").arg(&path).output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stderr: String = stderr.lines().filter(|l| !l.starts_with('\t')).map(|l| format!("{l}\n")).collect();
            Ran { stdout: out.stdout, stderr: stderr.into_bytes(), code: out.status.code() }
        };
        assert_eq!(want.code, Some(1));
        let classes = parse(&jar.classes);
        let m = import(
            &classes,
            jar.main_class.as_deref().unwrap(),
            &Options { heap_bytes: 1 << 16, ..Options::default() },
        )
        .unwrap();
        assert_eq!(interpret(&m, FUEL), want, "{name}");
    }
}
