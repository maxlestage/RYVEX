//! Functions that are the same: which go, and that the program does the
//! same without them.

use ryvex_ir::*;
use ryvex_opt::merge;

fn parsed(text: &str) -> Module {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("the test is broken: {e}\n{m}"));
    m
}

/// The names of the functions left, once `main` gave the same.
fn left(text: &str) -> (Vec<String>, Module) {
    let mut m = parsed(text);
    let want = interp::run(&m, "main", &[], 100_000).unwrap().code;
    merge::run(&mut m);
    verify::module(&m).unwrap_or_else(|e| panic!("broken: {e}\n{m}"));
    assert_eq!(interp::run(&m, "main", &[], 100_000).unwrap().code, want, "{m}");
    assert!(!merge::run(&mut m), "once is enough");
    (m.functions.iter().map(|f| f.name.clone()).collect(), m)
}

/// `name(x) = x * k + callee(x)`, its values numbered from `from`.
fn times(head: &str, k: u64, callee: &str, from: usize) -> String {
    let v = |n: usize| format!("v{}", from + n);
    format!(
        "{head}(i64) -> i64 {{\nb0:\n  {}:i64 = param 0\n  {}:i64 = iconst {k}\n  {}:i64 = mul {}, {}\n  \
         {}:i64 = call @{callee}({})\n  {}:i64 = add {}, {}\n  ret {}\n}}\n",
        v(0),
        v(1),
        v(2),
        v(0),
        v(1),
        v(3),
        v(0),
        v(4),
        v(2),
        v(3),
        v(4)
    )
}

fn leaf(head: &str, k: u64) -> String {
    format!(
        "{head}(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst {k}\n  v2:i64 = xor v0, v1\n  ret v2\n}}\n"
    )
}

/// `main`: the sum of what each of `names` gives of its place.
fn main_of(names: &[&str]) -> String {
    let mut text = String::from("export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 0\n");
    let mut v = 0;
    for (n, name) in names.iter().enumerate() {
        text += &format!(
            "  v{}:i64 = iconst {}\n  v{}:i64 = call @{name}(v{})\n  v{}:i64 = add v{v}, v{}\n",
            v + 1,
            10 * n + 7,
            v + 2,
            v + 1,
            v + 3,
            v + 2
        );
        v += 3;
    }
    text + &format!("  ret v{v}\n}}\n")
}

#[test]
fn functions_that_are_the_same_are_one() {
    // @a1 and @a2, then @b1 and @b2, which call them; @b3 has another
    // constant and @b4 another callee.
    let text = main_of(&["b1", "b2", "b3", "b4", "a2"])
        + &leaf("fn @a1", 5)
        + &leaf("fn @a2", 5)
        + &leaf("fn @a3", 6)
        + &times("fn @b1", 3, "a1", 0)
        + &times("fn @b2", 3, "a2", 4)
        + &times("fn @b3", 4, "a1", 0)
        + &times("fn @b4", 3, "a3", 0);
    assert_eq!(left(&text).0, ["main", "a1", "a3", "b1", "b3", "b4"]);
    // One that others see stays, wherever it is, and the others go to it.
    let text = main_of(&["a1", "a2", "a3"]) + &leaf("fn @a1", 5) + &leaf("export fn @a2", 5) + &leaf("fn @a3", 5);
    assert_eq!(left(&text).0, ["main", "a2"]);
    // Two of them are two; what another module may replace is not known.
    let text =
        main_of(&["a1", "a2", "a3"]) + &leaf("export fn @a1", 5) + &leaf("export fn @a2", 5) + &leaf("weak fn @a3", 5);
    assert_eq!(left(&text).0, ["main", "a1", "a2", "a3"]);
    // Every module that needs one has it.
    let text = main_of(&["a1", "a2"]) + &leaf("once fn @a1", 5) + &leaf("once fn @a2", 5);
    assert_eq!(left(&text).0, ["main", "a1"]);
}

/// Functions that call themselves are the same as others that do.
#[test]
fn recursive_functions_are_one() {
    let down = |name: &str| {
        format!(
            "fn @{name}(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 1\n  v2:i8 = icmp ule v0, v1\n  \
             br v2, b1, b2\nb1:\n  ret v1\nb2:\n  v3:i64 = sub v0, v1\n  v4:i64 = call @{name}(v3)\n  \
             v5:i64 = mul v4, v0\n  ret v5\n}}\n"
        )
    };
    assert_eq!(left(&(main_of(&["f", "g"]) + &down("f") + &down("g"))).0, ["main", "f"]);
}

/// Two functions have two addresses, but for those whose address says
/// nothing: in a table, compared, or seen by others.
#[test]
fn addresses_keep_functions_apart() {
    let both = "export fn @main() -> i64 {\nb0:\n  v0:ptr = addr @a1\n  v1:ptr = addr @a2\n  v2:i8 = icmp eq v0, v1\n  \
                v3:i64 = iconst 7\n  v4:i64 = call_ptr v1(v3)\n  ret v4\n}\n";
    let text = both.replace("call_ptr v1(v3)", "call @a2(v3)") + &leaf("fn @a1", 5) + &leaf("fn @a2", 5);
    assert_eq!(left(&text).0, ["main", "a1", "a2"]);
    let (names, m) = left(&format!("extern unnamed @a1\nextern unnamed @a2\n{text}"));
    assert_eq!(names, ["main", "a1"]);
    assert!(!m.functions[0].to_string().contains("@a2"), "{m}");
    // One of the two alone has an address that counts: it stays.
    let (names, _) = left(&format!("extern unnamed @a1\n{text}"));
    assert_eq!(names, ["main", "a2"]);
    // Exported: another name of the first.
    let text = main_of(&["a1", "a2"]) + &leaf("export fn @a1", 5) + &leaf("export fn @a2", 5);
    let (names, m) = left(&format!("extern unnamed @a1\nextern unnamed @a2\n{text}"));
    assert_eq!(names, ["main", "a1"]);
    let a = Alias { name: "a2".into(), linkage: Linkage::Export, target: "a1".into(), offset: 0 };
    assert_eq!(m.aliases, [a]);
}
