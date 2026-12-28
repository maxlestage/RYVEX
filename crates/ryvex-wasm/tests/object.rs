//! The objects of WebAssembly ([`ryvex_wasm::compile_object`]), read here:
//! their symbols, their relocations and the features they ask for, and what
//! has no object. That a linker makes programs of them is tested with the
//! commands of RYVEX (`crates/ryvex-cli/tests/wasm.rs`).

use ryvex_codegen::wasm::{Import, Interface, scoped};
use ryvex_ir::{parse, verify};

/// A reader of the bytes of an object.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn byte(&mut self) -> u8 {
        let b = self.0[0];
        self.0 = &self.0[1..];
        b
    }

    fn uleb(&mut self) -> u64 {
        let (mut v, mut shift) = (0, 0);
        loop {
            let b = self.byte();
            v |= u64::from(b & 0x7f) << shift;
            shift += 7;
            if b < 0x80 {
                return v;
            }
        }
    }

    fn take(&mut self) -> Bytes<'a> {
        let n = self.uleb() as usize;
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Bytes(a)
    }

    fn name(&mut self) -> String {
        String::from_utf8(self.take().0.to_vec()).unwrap()
    }
}

/// The sections of a module by number, the custom ones by name.
fn sections(object: &[u8]) -> Vec<(u8, String, Bytes<'_>)> {
    assert_eq!(&object[..8], b"\0asm\x01\0\0\0");
    let mut b = Bytes(&object[8..]);
    let mut out = vec![];
    while !b.0.is_empty() {
        let id = b.byte();
        let mut body = b.take();
        let name = if id == 0 { body.name() } else { String::new() };
        out.push((id, name, body));
    }
    out
}

/// The symbols: their kind, flags and name (empty for one named by its
/// import).
fn symbols(object: &[u8]) -> Vec<(u8, u64, String)> {
    let mut all = sections(object);
    let linking = &mut all.iter_mut().find(|s| s.1 == "linking").unwrap().2;
    assert_eq!(linking.uleb(), 2, "the version");
    assert_eq!(linking.byte(), 8);
    let mut table = linking.take();
    let n = table.uleb();
    let symbols = (0..n).map(|_| {
        let (kind, flags) = (table.byte(), table.uleb());
        let undefined = flags & 0x10 != 0;
        let name = if kind == 1 {
            let name = table.name();
            if !undefined {
                for _ in 0..3 {
                    table.uleb();
                }
            }
            name
        } else {
            table.uleb();
            if !undefined || flags & 0x40 != 0 { table.name() } else { String::new() }
        };
        (kind, flags, name)
    });
    let symbols = symbols.collect();
    assert!(table.0.is_empty());
    symbols
}

fn object(text: &str, interface: Interface) -> Result<Vec<u8>, String> {
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let _c = scoped(Interface { c: true, ..interface });
    ryvex_wasm::compile_object(&m).map_err(|e| e.to_string())
}

#[test]
fn symbols_and_relocations() {
    let text = "data mut @counter align 4 = \"\\x07\\x00\\x00\\x00\"\n\
                once fn @inline() {\nb0:\n  ret\n}\n\
                fn @own(i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  ret v0\n}\n\
                export fn @main() -> i32 {\nb0:\n  v0:ptr = addr @counter\n  v1:i32 = load v0\n  v2:i32 = call @host(v1)\n  \
                call @inline()\n  v3:i32 = call @own(v2)\n  ret v3\n}\n";
    let mut interface = Interface::default();
    let import = Import { module: Some("m".into()), field: Some("f".into()) };
    interface.imports.insert("host".into(), import);
    let object = object(text, interface).unwrap();
    let found = symbols(&object);
    let flags = |name: &str| found.iter().find(|s| s.2 == name).map(|s| (s.0, s.1));
    // Undefined, with a name that is not that of its import; weak; local.
    assert_eq!(flags("host"), Some((0, 0x10 | 0x40)));
    assert_eq!(flags("inline"), Some((0, 0x01)));
    assert_eq!(flags("own"), Some((0, 0x02)));
    assert_eq!(flags("main"), Some((0, 0)));
    assert_eq!(flags("counter"), Some((1, 0x02)));
    let mut all = sections(&object);
    let code = all.iter().position(|s| s.0 == 10).unwrap();
    let relocs = &mut all.iter_mut().find(|s| s.1 == "reloc.CODE").unwrap().2;
    assert_eq!(relocs.uleb() as usize, code);
    // Three calls and an address; each index in the table of the symbols.
    let kinds: Vec<u8> = (0..relocs.uleb())
        .map(|_| {
            let (kind, _, symbol) = (relocs.byte(), relocs.uleb(), relocs.uleb());
            assert!((symbol as usize) < found.len());
            if kind == 4 {
                relocs.uleb();
            }
            kind
        })
        .collect();
    assert_eq!((kinds.iter().filter(|&&k| k == 0).count(), kinds.iter().filter(|&&k| k == 4).count()), (3, 1));
    let features = &mut all.iter_mut().find(|s| s.1 == "target_features").unwrap().2;
    let asked: Vec<String> = (0..features.uleb()).map(|_| (features.byte(), features.name()).1).collect();
    assert_eq!(asked, ["mutable-globals", "nontrapping-fptoint", "sign-ext"]);
}

/// An integer that the linker writes takes 5 bytes in the code: without
/// that it would write over what follows.
#[test]
fn what_the_linker_writes_has_five_bytes() {
    let text = "export data @g align 1 = \"a\"\nexport fn @f() -> ptr {\nb0:\n  v0:ptr = addr @g\n  ret v0\n}\n";
    let object = object(text, Interface::default()).unwrap();
    let mut all = sections(&object);
    let code = all.iter().find(|s| s.0 == 10).unwrap().2.0.to_vec();
    let relocs = &mut all.iter_mut().find(|s| s.1 == "reloc.CODE").unwrap().2;
    let _section_and_count = [relocs.uleb(), relocs.uleb()];
    let (kind, at) = (relocs.byte(), relocs.uleb() as usize);
    assert_eq!(kind, 4);
    assert_eq!(code[at - 1], 0x41, "i32.const");
    assert!(code[at..at + 4].iter().all(|b| b & 0x80 != 0) && code[at + 4] & 0x80 == 0);
}

#[test]
fn what_has_no_object_is_refused() {
    let refused = |text: &str, why: &str| {
        let said = object(text, Interface::default()).unwrap_err();
        assert!(said.contains(why), "{why}: {said}");
    };
    refused("export fn @f() -> (i64, i64) {\nb0:\n  v0:i64 = iconst 1\n  retx 1, v0\n  ret v0\n}\n", "several results");
    refused(
        "export fn @f() -> i32 {\nb0:\n  v0:i32 = iconst 1\n  v1:i32 = call @g(v0)\n  v2:i32 = call @g()\n  ret v2\n}\n",
        "@g",
    );
}

/// The values of a body of the C convention are on the operand stack, and
/// those that are not share their locals: an engine that keeps every local
/// in the frame would be slow, and slow to compile a large function.
#[test]
fn a_body_has_few_locals() {
    let mut text = "export fn @main() -> i32 {\nb0:\n  v0:i32 = call @host()\n".to_string();
    for i in 1..200 {
        // Each value is read twice, by the next one.
        text += &format!("  v{i}:i32 = mul v{0}, v{0}\n", i - 1);
    }
    text += "  ret v199\n}\n";
    let object = object(&text, Interface::default()).unwrap();
    let mut code = sections(&object).into_iter().find(|s| s.0 == 10).unwrap().2;
    assert_eq!(code.uleb(), 1);
    let mut body = code.take();
    let locals: u64 = (0..body.uleb()).map(|_| (body.uleb(), body.byte()).0).sum();
    assert_eq!(locals, 1);
    // Four bytes for each: `local.tee`, `local.get`, `i32.mul`.
    assert!(body.0.len() < 200 * 5 + 20, "{} bytes", body.0.len());
}

/// A cycle with two entries, one of them where a call that may unwind
/// returns, is refused as any function that unwinds.
#[test]
fn unwinding_into_a_cycle_is_refused() {
    let text = "export fn @f(i32) personality @personality {
b0:
  v0:i32 = param 0
  br v0, b1, b2
b1:
  call @g()
  invoke b2, b3
b2:
  br v0, b1, b4
b3:
  v1:ptr = landingpad cleanup
  resume v1
b4:
  ret
}
";
    let said = object(text, Interface::default()).unwrap_err();
    assert!(said.contains("not for WebAssembly"), "{said}");
}
