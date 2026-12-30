//! Weak symbols, those that may be absent and other names in the text and
//! the binary formats, the verifier and the interpreter.

use ryvex_ir::*;

const MODULE: &str = "extern weak @absent
extern weak @given
extern fixed @fputs
extern nounwind @fputs
extern unnamed @spare
used @spare
retain @w
once alias @half = @table+4
weak alias @other = @f

weak data mut @w align 4 = \"\\x05\\x00\\x00\\x00\"
once data @table align 4 = \"\\x01\\x00\\x00\\x00\\x02\\x00\\x00\\x00\"

once fn @f() -> i32 align 64 section \".text.special\" {
b0:
  v0:i32 = iconst 7
  ret v0
}

fn @spare() {
b0:
  ret
}

weak fn @given() -> i32 {
b0:
  v0:ptr = addr @half
  v1:i32 = load v0
  ret v1
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @absent
  v1:ptr = iconst 0
  v2:i8 = icmp ne v0, v1
  br v2, b1, b2
b1:
  v3:i32 = call @absent()
  ret v3
b2:
  v4:i32 = call @other()
  v5:i32 = call @given()
  v6:i32 = iconst 10
  v7:i32 = mul v4, v6
  v8:i32 = add v7, v5
  ret v8
}
";

fn module() -> Module {
    let m = parse::module(MODULE).unwrap_or_else(|e| panic!("{e}"));
    verify::module(&m).unwrap_or_else(|e| panic!("{e}\n{m}"));
    m
}

#[test]
fn the_text_and_the_binary_formats_keep_them() {
    let m = module();
    assert_eq!(
        (m.weak_refs.as_slice(), m.fixed.as_slice(), m.nounwind.as_slice()),
        (&["absent", "given"].map(String::from)[..], &["fputs".into()][..], &["fputs".into()][..])
    );
    assert_eq!(m.unnamed, ["spare"]);
    let alias =
        |name: &str, linkage, target: &str, offset| Alias { name: name.into(), linkage, target: target.into(), offset };
    assert_eq!(m.aliases, [alias("half", Linkage::Once, "table", 4), alias("other", Linkage::Weak, "f", 0)]);
    let used = |symbol: &str, retain| Used { symbol: symbol.into(), retain };
    assert_eq!(m.used, [used("spare", false), used("w", true)]);
    let linkage = |name: &str| m.definitions().find(|d| d.0 == name).unwrap().1;
    assert_eq!(["w", "table", "f", "given", "main"].map(linkage), {
        use Linkage::*;
        [Weak, Once, Once, Weak, Export]
    });
    let f = m.function("f").unwrap();
    assert_eq!((f.section.as_deref(), f.code_align), (Some(".text.special"), 64));
    assert_eq!(m.function("given").unwrap().code_align, 0);
    let text = m.to_string();
    assert_eq!(parse::module(&text).unwrap(), m, "{text}");
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
}

/// What the functions start with for a tracer is kept by the two formats.
#[test]
fn both_formats_keep_what_a_function_starts_with() {
    let entry = |before, after, fentry| Entry { before, after, fentry };
    let body = " {\nb0:\n  ret\n}\n";
    for (words, says) in [
        ("", entry(0, 0, false)),
        (" patchable 2, 2", entry(2, 2, false)),
        (" patchable 0, 65535", entry(0, 65535, false)),
        (" patchable 3, 0 fentry", entry(3, 0, true)),
        (" fentry", entry(0, 0, true)),
    ] {
        let text = format!("export fn @f(){words}{body}");
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.functions[0].entry, says, "{text}");
        assert_eq!(parse::module(&m.to_string()).unwrap(), m, "{text}");
        assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m, "{text}");
    }
    let bad = parse::module(&format!("export fn @f() patchable 65536, 0{body}")).unwrap_err();
    assert!(bad.message.contains("65536 and 0 instructions"), "{bad}");
}

/// The alignment of a function is a power of two, in the text and in the
/// module.
#[test]
fn a_function_is_aligned_to_a_power_of_two() {
    let bad = parse::module(&MODULE.replace("align 64", "align 48")).unwrap_err();
    assert!(bad.message.contains("a power of two, not 48"), "{bad}");
    let mut m = module();
    // The interpreter gives such addresses too.
    let print = "\n\nexport fn @low() -> i32 {\nb0:\n  v0:ptr = addr @f\n  v1:i32 = trunc v0\n  v2:i32 = iconst 63\n  v3:i32 = and v1, v2\n  ret v3\n}\n";
    let text = format!("fn @first() {{\nb0:\n  ret\n}}\n\n{MODULE}{print}");
    for pointer_bytes in [8, 4] {
        let layout = DataLayout { pointer_bytes, ..DataLayout::from(ByteOrder::Little) };
        assert_eq!(interp::run_in(layout, &parse::module(&text).unwrap(), "low", &[], 100).unwrap().code, 0);
    }
    m.functions[0].code_align = 3;
    assert!(verify::module(&m).unwrap_err().message.contains("a power of two, not 3"));
}

#[test]
fn a_name_is_what_it_stands_for_when_no_module_replaces_it() {
    let m = module();
    assert_eq!(m.resolve("half"), ("table", 4));
    assert_eq!(m.resolve("other"), ("other", 0), "another module may define it");
    assert_eq!(m.resolve("f"), ("f", 0));
    assert!(m.may_be_absent("absent") && !m.may_be_absent("given"));
    assert!(m.defines("other") && !m.defines("absent"));
}

#[test]
fn the_interpreter_gives_an_absent_symbol_the_address_0() {
    assert_eq!(interp::run(&module(), "main", &[], 1000).unwrap().code, 72);
}

#[test]
fn an_alias_of_nothing_is_refused() {
    let error = |change: &dyn Fn(&mut Module)| {
        let mut m = module();
        change(&mut m);
        verify::module(&m).unwrap_err().to_string()
    };
    let e = error(&|m| m.aliases[1].target = "nothing".into());
    assert!(e.contains("which is no function and no data"), "{e}");
    let e = error(&|m| m.aliases[0].offset = 9);
    assert!(e.contains("past the end"), "{e}");
    let e = error(&|m| m.aliases[0].offset = 4 + (1 << 40));
    assert!(e.contains("past the end"), "{e}");
    // An alias of an alias, which names no definition.
    let e = error(&|m| m.aliases[0].target = "other".into());
    assert!(e.contains("which is no function and no data"), "{e}");
    // A name of two things.
    error(&|m| m.aliases[0].name = "main".into());
}

/// What the linkage changes of a function's fingerprint: a function that
/// inlines another reads its body only if no other module replaces it.
#[test]
fn the_fingerprints_follow_what_may_be_replaced() {
    use fingerprint::Settings;
    let text = |linkage: &str, k: i32| {
        format!(
            "{linkage}fn @f() -> i32 {{\nb0:\n  v0:i32 = iconst {k}\n  ret v0\n}}\n\
             export fn @main() -> i32 {{\nb0:\n  v0:i32 = call @f()\n  ret v0\n}}\n"
        )
    };
    let print = |text: &str| {
        let m = parse::module(text).unwrap();
        let prints = fingerprint::module(&m, &Settings::new("x86_64-linux", 2));
        prints.functions.iter().find(|p| p.name == "main").unwrap().digest.clone()
    };
    assert_ne!(print(&text("once ", 1)), print(&text("once ", 2)));
    assert_eq!(print(&text("weak ", 1)), print(&text("weak ", 2)));
    assert_ne!(print(&text("once ", 1)), print(&text("weak ", 1)));
    // A local function called once is inlined whatever its size, but if
    // something outside may use it.
    assert_ne!(print(&text("", 1)), print(&format!("used @f\n{}", text("", 1))));
}

/// The functions the loader chooses: in the two formats, defined for who
/// asks, but reached as those of another module, and what the verifier and
/// the interpreter say.
#[test]
fn functions_the_loader_chooses() {
    let text = "used @resolver\nexport ifunc @f = @resolver\nifunc @g = @resolver\n\n\
                fn @resolver() -> ptr {\nb0:\n  v0:ptr = addr @resolver\n  ret v0\n}\n\n\
                export fn @main() -> i32 {\nb0:\n  v0:i32 = call @f()\n  ret v0\n}\n";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
    let of = |name: &str, linkage| Ifunc { name: name.into(), linkage, resolver: "resolver".into() };
    assert_eq!(m.ifuncs, [of("f", Linkage::Export), of("g", Linkage::Local)]);
    assert!(m.defines("f") && m.resolve("f") == ("f", 0) && m.definitions().all(|(name, _)| name != "f"));
    let e = interp::run(&m, "main", &[], 100).unwrap_err();
    assert!(e.message.contains("is not interpreted"), "{e}");
    let error = |from: &str, to: &str| {
        let m = parse::module(&text.replacen(from, to, 1)).unwrap();
        verify::module(&m).unwrap_err().to_string()
    };
    for (from, to, wanted) in [
        ("used @resolver\n", "", "is not `used`"),
        ("@f = @resolver", "@f = @none", "is no function of the module"),
        ("@f = @resolver", "@f = @main", "does not return an address"),
        ("ifunc @g", "ifunc @f", "defined twice"),
    ] {
        let e = error(from, to);
        assert!(e.contains(wanted), "{e}");
    }
}
