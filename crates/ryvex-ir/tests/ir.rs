use ryvex_ir::*;

const PROGRAM: &str = include_str!("sample.ry-ir");

#[test]
fn text_round_trip() {
    let m = parse::module(PROGRAM).unwrap();
    let text = m.to_string();
    let again = parse::module(&text).unwrap();
    assert_eq!(m, again);
    assert_eq!(text, again.to_string());
}

#[test]
fn program_verifies_and_runs() {
    let m = parse::module(PROGRAM).unwrap();
    verify::module(&m).unwrap();
    let out = interp::run(&m, "main", &[], 1_000_000).unwrap();
    assert_eq!(out.stdout, b"Hello, RYVEX\n");
    // (120 + 9 + 55) / 2 + 70 + 'R'
    assert_eq!(out.code, 92 + 70 + 82);
}

/// A page `mprotect` takes away is not read, those beside it are, and it
/// holds what it held once given back.
#[test]
fn a_page_taken_away_is_not_read() {
    let run = |body: &str| {
        let text = format!(
            "data mut @d align 4096 = \"\" zeroes 12288

fn @main() -> i64 {{
b0:
  v0:ptr = addr @d
  v1:i64 = iconst 7
  store v1, v0+8184
  v2:i64 = bitcast v0
  v3:i64 = iconst 4096
  v4:i64 = add v2, v3
  v5:ptr = bitcast v4
  v6:i32 = iconst 0
  v7:i32 = iconst 3
{body}}}
"
        );
        let m = parse::module(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        verify::module(&m).unwrap();
        interp::run(&m, "main", &[], 1000).map(|o| o.code).map_err(|e| e.message)
    };
    let close = "  v8:i32 = call @mprotect(v5, v3, v6)\n";
    assert_eq!(run(&format!("{close}  v9:i64 = load v0+8192\n  ret v9\n")), Ok(0));
    let e = run(&format!("{close}  v9:i64 = load v0+8184\n  ret v9\n")).unwrap_err();
    assert!(e.contains("taken away"), "{e}");
    // An access that starts in the page before.
    let e = run(&format!("{close}  v9:i64 = load v0+4092\n  ret v9\n")).unwrap_err();
    assert!(e.contains("taken away"), "{e}");
    let back = "  v9:i32 = call @mprotect(v5, v3, v7)\n  v10:i64 = load v0+8184\n  ret v10\n";
    assert_eq!(run(&format!("{close}{back}")), Ok(7));
    // Not the start of a page.
    let odd = "  v8:ptr = bitcast v1\n  v9:i32 = call @mprotect(v8, v3, v6)\n  v10:i64 = sext v9\n  ret v10\n";
    assert_eq!(run(odd), Ok(-1));
}

const SYSTEM: &str = include_str!("system.ry-ir");

/// Zeros that no file holds, 32-bit relative addresses, square roots and
/// the requests to the system: the text keeps them, and the interpreter
/// answers the same way at every run.
#[test]
fn reserved_zeros_relative_addresses_and_the_system() {
    let m = parse::module(SYSTEM).unwrap();
    verify::module(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("data mut @big align 16 = \"abc\" zeroes 67108864\n"), "{text}");
    assert!(text.contains("{ 0: rel32 @digits+7, 4: rel32 @near }"), "{text}");
    let again = parse::module(&text).unwrap();
    assert_eq!(m, again);
    assert_eq!(text, again.to_string());
    let big = m.data.iter().find(|d| d.name == "big").unwrap();
    assert_eq!((big.bytes.len(), big.zeros, big.size()), (3, 67108864, 67108867));
    let near = m.data.iter().find(|d| d.name == "near").unwrap();
    assert_eq!(near.relocs[0].form, RelocForm::Rel32);
    assert_eq!(RelocForm::Rel32.bytes(), 4);

    let out = interp::run(&m, "main", &[], 1_000_000).unwrap();
    let want = "99\n0\n77\n0\n-5\n55\n-4\n1414213562373095\n1732050776481628\n0\n0\n0\n0\n16\n0\n-9\n";
    assert_eq!(String::from_utf8_lossy(&out.stdout), want);
    assert_eq!(out.code, 7);
}

/// The Swift convention and the section of a data object: the text keeps
/// them, the interpreter calls a `swift fn` as any other, and the verifier
/// wants the shape of the convention.
#[test]
fn swift_convention_and_sections() {
    let text = format!(
        "data @table section \"swift5_types\" align 4 = \"\\x00\\x00\\x00\\x00\" {{ 0: rel32 @sum }}\n\n{}",
        include_str!("swift.ry-ir")
    );
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    let printed = m.to_string();
    assert!(printed.starts_with("data @table section \"swift5_types\" align 4 = "), "{printed}");
    assert!(printed.contains("\nswift fn @sum(i64, f64, "), "{printed}");
    assert!(
        printed.contains(" = swiftcall @sum(v0, ") && printed.contains(" = swiftcall_ind v26(sret v25, "),
        "{printed}"
    );
    let again = parse::module(&printed).unwrap();
    assert_eq!(m, again);
    assert_eq!(m.data[0].section.as_deref(), Some("swift5_types"));
    let sum = m.function("sum").unwrap();
    assert_eq!(sum.conv, Conv::Swift);
    assert!(
        sum.uses_swift() && m.function("main").unwrap().uses_swift() && m.function("main").unwrap().conv == Conv::C
    );
    assert_eq!(interp::run(&m, "main", &[], 1_000_000).unwrap().code, 85);

    let bad = [
        // Called with the other kind of call.
        (text.replace("swiftcall @sum(", "call @sum("), "a swift fn, with call"),
        (text.replace("swift fn @sum(", "fn @sum("), "which is not a swift fn, with swiftcall"),
        // The last two parameters and the first result are ptrs.
        (
            text.replace("swift fn @fill(sret ptr, i64, ptr, ptr) -> ptr", "swift fn @fill(sret ptr, i64, ptr) -> ptr"),
            "Swift convention",
        ),
        (
            text.replace(
                "v12:ptr = swiftcall @sum(v0, v1, v2, v3, v4, v5, v6, v7, v9, v11)",
                "v12:ptr = swiftcall @sum(v9)",
            ),
            "Swift convention",
        ),
    ];
    for (text, why) in bad {
        let err = match parse::module(&text) {
            Ok(m) => verify::module(&m).unwrap_err().message,
            Err(e) => e.to_string(),
        };
        assert!(err.contains(why), "{err:?} should say {why:?}");
    }
}

/// The convention of i686 whose first words are in registers, of 1 to 3.
#[test]
fn conventions_of_i686() {
    for n in 1..=3 {
        let text = format!(
            "regparm{n} fn @f(i32) -> i32 {{\nb0:\n  v0:i32 = param 0\n  ret v0\n}}\n\nexport fn @main() -> i32 \
             {{\nb0:\n  v0:i32 = iconst 4\n  v1:i32 = regparm{n}call @f(v0)\n  v2:ptr = addr @f\n  \
             v3:i32 = regparm{n}call_ind v2(v1)\n  ret v3\n}}\n"
        );
        let m = parse::module(&text).unwrap();
        verify::module(&m).unwrap();
        assert_eq!((m.functions[0].conv, m.to_string().trim_end()), (Conv::Regparm(n), text.trim_end()));
        assert_eq!(interp::run(&m, "main", &[], 100).unwrap().code, 4);
    }
}

/// The two C conventions of x86-64: the text keeps the one of each function
/// and of each call, the interpreter gives the same answer whatever they
/// are, and the verifier wants a call to say that of the function.
#[test]
fn conventions_of_x86_64() {
    let text = include_str!("convs.ry-ir");
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let printed = m.to_string();
    assert!(printed.contains("\nwin64 fn @leaf_win64(i64, ") && printed.contains("\nsysv fn @leaf_sysv("), "{printed}");
    assert!(printed.contains(" = win64call @leaf_win64(") && printed.contains(" = sysvcall_ind v"), "{printed}");
    assert_eq!(parse::module(&printed).unwrap(), m);
    let mid = m.function("mid_win64").unwrap();
    assert_eq!(mid.conv, Conv::Win64);
    assert!(mid.other_convs().any(|c| c == Conv::SysV) && !mid.uses_swift());
    let plain = text.replace("win64 fn", "fn").replace("sysv fn", "fn");
    let plain = parse::module(&plain.replace("win64call", "call").replace("sysvcall", "call")).unwrap();
    let run = |m| interp::run(m, "main", &[], 1_000_000).unwrap().code;
    assert_eq!(run(&m), run(&plain));

    let bad = [
        (text.replace("win64call @two_win64(", "call @two_win64("), "@two_win64, a win64 fn, with call"),
        (text.replace("win64call @two_win64(", "sysvcall @two_win64("), "@two_win64, a win64 fn, with sysvcall"),
        (text.replace("call @two_c(", "win64call @two_c("), "which is not a win64 fn, with win64call"),
        (text.replace("win64 fn @two_win64(", "windows fn @two_win64("), "windows"),
    ];
    for (text, why) in bad {
        let err = match parse::module(&text) {
            Ok(m) => verify::module(&m).unwrap_err().message,
            Err(e) => e.to_string(),
        };
        assert!(err.contains(why), "{err:?} should say {why:?}");
    }
}

#[test]
fn verifier_rejects_bad_requests_and_relocations() {
    let bad = [
        ("fn @f(ptr) -> i64 {\nb0:\n  v0:ptr = param 0\n  v1:i64 = sys clock(v0)\n  ret v1\n}", "sys clock takes"),
        ("fn @f(ptr) -> i32 {\nb0:\n  v0:ptr = param 0\n  v1:i32 = sys sleep(v0)\n  ret v1\n}", "sys sleep takes"),
        (
            "fn @f(ptr, i32) -> i64 {\nb0:\n  v0:ptr = param 0\n  v1:i32 = param 1\n  v2:i64 = sys random(v0, v1)\n  ret v2\n}",
            "sys random takes",
        ),
        (
            "fn @f(ptr, i64) -> i64 {\nb0:\n  v0:ptr = param 0\n  v1:i64 = param 1\n  v2:i64 = sys read(v1, v0, v1)\n  ret v2\n}",
            "sys read takes",
        ),
        ("fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = fsqrt v0\n  ret v1\n}", "bad unary operation"),
    ];
    for (text, why) in bad {
        let f = parse::function(text).unwrap();
        let err = verify::function(&f).unwrap_err().message;
        assert!(err.contains(why), "{err:?} should say {why:?}");
    }
    // A relative address takes four bytes, an absolute one eight; neither
    // may lie in the zeros after the bytes.
    let fits = "data @t align 1 = \"x\"\ndata @r align 4 = \"\\x00\\x00\\x00\\x00\" { 0: rel32 @t }\n";
    verify::module(&parse::module(fits).unwrap()).unwrap();
    for text in [fits.replace("rel32 ", ""), fits.replace("{ 0:", "zeroes 8 { 2:")] {
        let m = parse::module(&text).unwrap();
        assert!(verify::module(&m).is_err(), "{text}");
    }
}

#[test]
fn verifier_rejects() {
    let bad = [
        ("fn @f() -> i64 {\nb0:\n  ret v0\n}", "not defined"),
        ("fn @f(i64) -> i32 {\nb0:\n  v0:i64 = param 0\n  ret v0\n}", "returns"),
        (
            "fn @f(i64, i32) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i32 = param 1\n  v2:i64 = add v0, v1\n  ret v2\n}",
            "different types",
        ),
        (
            "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  br v0, b1, b2\nb1:\n  v1:i64 = add v0, v0\n  jump b2\nb2:\n  ret v1\n}",
            "not defined on every path",
        ),
        (
            "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  br v0, b1, b2\nb1:\n  jump b2\nb2:\n  v1:i64 = phi [b1: v0]\n  ret v1\n}",
            "predecessors",
        ),
        ("fn @f() {\nb0:\n  v0:i32 = iconst 1\n  v1:ptr = addr @x\n  store v1, v0\n  ret\n}", "not a ptr"),
        (
            "fn @f() -> i64 {\nb0:\n  v0:i64 = call @g()\n  v1:i64 = result v0, 2\n  ret v1\n}",
            "without those before it",
        ),
        (
            "fn @f() -> i64 {\nb0:\n  v0:i64 = call @g()\n  v1:i64 = result v0, 1\n  v2:i64 = result v0, 1\n  ret v2\n}",
            "read twice",
        ),
    ];
    for (text, why) in bad {
        let f = parse::function(text).unwrap();
        let err = verify::function(&f).unwrap_err().message;
        assert!(err.contains(why), "{err:?} should say {why:?}");
    }
}

#[test]
fn integer_semantics() {
    use BinOp::*;
    let t = Type::I8;
    assert_eq!(Add.eval_int(t, 200, 100), Some(44));
    assert_eq!(SDiv.eval_int(t, 0x80, 0xff), None);
    assert_eq!(SDiv.eval_int(t, 0xf6, 3), Some(0xfd)); // -10 / 3 = -3
    assert_eq!(SRem.eval_int(t, 0xf6, 3), Some(0xff)); // -1
    assert_eq!(UDiv.eval_int(t, 0xf6, 3), Some(82));
    assert_eq!(AShr.eval_int(t, 0x80, 9), Some(0xc0)); // shift by 9 % 8
    assert_eq!(URem.eval_int(t, 1, 0), None);
    assert!(ICond::Slt.eval(t, 0xff, 0));
    assert!(!ICond::Ult.eval(t, 0xff, 0));
    assert_eq!(interp::cast(CastOp::FToSI, Type::F64, Type::I8, 1000.0f64.to_bits()), 127);
    assert_eq!(interp::cast(CastOp::FToUI, Type::F64, Type::I32, (-5.0f64).to_bits()), 0);
}

#[test]
fn dominators_and_loops() {
    let m = parse::module(PROGRAM).unwrap();
    let f = m.function("fact").unwrap();
    let cfg = analysis::Cfg::new(f);
    let dom = analysis::DomTree::new(&cfg);
    assert!(dom.dominates(Block(1), Block(2)));
    assert!(dom.dominates(Block(1), Block(3)));
    assert!(!dom.dominates(Block(2), Block(3)));
    let loops = analysis::loops(&cfg, &dom);
    assert_eq!(loops.len(), 1);
    assert_eq!(loops[0].header, Block(1));
    assert_eq!(loops[0].blocks, vec![Block(1), Block(2)]);
    let live = analysis::live_in(f, &cfg);
    assert_eq!(live[2], vec![Value(1), Value(2), Value(3)]);
}

/// The dominator tree agrees, on random graphs, with dominance as its
/// definition has it: `a` dominates `b` when `b` cannot be reached from
/// the entry without going through `a`.
#[test]
fn dominators_of_random_graphs() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for round in 0..300 {
        let n = 1 + next(if round < 200 { 12 } else { 60 }) as usize;
        let mut f = Function::new("g", vec![Type::I32], None);
        let mut b = Builder::new(&mut f);
        let c = b.params()[0];
        let blocks: Vec<Block> = std::iter::once(b.block).chain((1..n).map(|_| b.new_block())).collect();
        for &x in &blocks {
            b.switch_to(x);
            let pick = |k: u64| blocks[k as usize];
            match next(4) {
                0 => b.ret(None),
                1 => b.jump(pick(next(n as u64))),
                _ => b.br(c, pick(next(n as u64)), pick(next(n as u64))),
            }
        }
        let cfg = analysis::Cfg::new(&f);
        let dom = analysis::DomTree::new(&cfg);
        // The blocks reached from the entry without going through `without`.
        let reach = |without: Option<Block>| {
            let mut seen = vec![false; n];
            let mut work = vec![];
            if without != Some(Block(0)) {
                seen[0] = true;
                work.push(Block(0));
            }
            while let Some(x) = work.pop() {
                for s in f.block(x).term.successors() {
                    if Some(s) != without && !seen[s.index()] {
                        seen[s.index()] = true;
                        work.push(s);
                    }
                }
            }
            seen
        };
        let reachable = reach(None);
        for a in 0..n {
            let cut = reach(Some(Block(a as u32)));
            for x in 0..n {
                let want = reachable[a] && reachable[x] && (a == x || !cut[x]);
                assert_eq!(dom.dominates(Block(a as u32), Block(x as u32)), want, "round {round}: b{a} over b{x}");
            }
        }
        for x in 1..n {
            let idom = dom.idom[x];
            assert_eq!(idom.is_some(), reachable[x]);
            if let Some(d) = idom {
                assert!(d.index() != x && dom.dominates(d, Block(x as u32)));
                // No other strict dominator of x is below d.
                for y in 0..n {
                    let y = Block(y as u32);
                    if y.index() != x && y != d && dom.dominates(y, Block(x as u32)) {
                        assert!(dom.dominates(y, d), "round {round}: idom of b{x}");
                    }
                }
            }
        }
    }
}

#[test]
fn builder_makes_valid_code() {
    let mut f = Function::new("sum", vec![Type::I32], Some(Type::I32));
    let mut b = Builder::new(&mut f);
    let n = b.params()[0];
    let head = b.new_block();
    let body = b.new_block();
    let exit = b.new_block();
    let zero = b.iconst(Type::I32, 0);
    let one = b.iconst(Type::I32, 1);
    let entry = b.block;
    b.jump(head);
    b.switch_to(head);
    let i = b.phi(Type::I32, vec![(entry, zero)]);
    let acc = b.phi(Type::I32, vec![(entry, zero)]);
    let more = b.icmp(ICond::Sle, i, n);
    b.br(more, body, exit);
    b.switch_to(body);
    let acc2 = b.bin(BinOp::Add, acc, i);
    let i2 = b.bin(BinOp::Add, i, one);
    b.jump(head);
    b.switch_to(exit);
    b.ret(Some(acc));
    if let Inst::Phi(inc) = f.inst_mut(i) {
        inc.push((body, i2));
    }
    if let Inst::Phi(inc) = f.inst_mut(acc) {
        inc.push((body, acc2));
    }
    verify::function(&f).unwrap();
    let m = Module { functions: vec![f], data: vec![], ..Default::default() };
    assert_eq!(interp::run(&m, "sum", &[100], 10_000).unwrap().code, 5050);
}

#[test]
fn odd_symbol_names() {
    let text = "data @\"a b\" align 1 = \"x\"\n\nfn @\"<T as Tr>::f\"() -> ptr {\nb0:\n  v0:ptr = addr @\"a b\"\n  ret v0\n}\n";
    let m = parse::module(text).unwrap();
    assert_eq!(m.functions[0].name, "<T as Tr>::f");
    assert_eq!(m.to_string(), text);
}

#[test]
fn several_results() {
    let text = "fn @divmod(i64, i64) -> (i64, i64) {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = sdiv v0, v1
  v3:i64 = srem v0, v1
  retx 1, v3
  ret v2
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 47
  v1:i64 = iconst 10
  v2:i64 = call @divmod(v0, v1)
  v3:i64 = result v2, 1
  v4:i64 = iconst 100
  v5:i64 = mul v2, v4
  v6:i64 = add v5, v3
  ret v6
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, 407);
    let bad = text.replace("  retx 1, v3\n", "");
    let m = parse::module(&bad).unwrap();
    assert!(verify::module(&m).unwrap_err().message.contains("extra result"));
}

/// `sret`: the first parameter of a function, and the first argument of its
/// calls, is the address of the result (x8 on AArch64).
#[test]
fn results_through_memory() {
    let text = "fn @make(sret ptr, i64) {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  store v1, v0
  store v1, v0+8
  ret
}

export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst 21
  call @make(sret v0, v1)
  v2:ptr = addr @make
  call_ind v2(sret v0, v1)
  v3:i64 = load v0
  v4:i64 = load v0+8
  v5:i64 = add v3, v4
  ret v5
}
";
    let m = parse::module(text).unwrap();
    assert!(m.functions[0].sret && !m.functions[1].sret);
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, 42);
    // A call must say what the definition says.
    let bad = parse::module(&text.replace("call @make(sret v0, v1)", "call @make(v0, v1)")).unwrap();
    assert!(verify::module(&bad).unwrap_err().message.contains("sret flag"));
    // The address is a ptr.
    let bad = parse::module(&text.replace("call_ind v2(sret v0, v1)", "call_ind v2(sret v1, v0)")).unwrap();
    assert!(verify::module(&bad).unwrap_err().message.contains("sret"));
    let bad = parse::module(&text.replace("fn @make(sret ptr, i64)", "fn @make(sret i64, ptr)")).unwrap();
    assert!(verify::module(&bad).unwrap_err().message.contains("sret"));
}

/// `noalias`: a `ptr` whose memory the function reaches by no other way.
#[test]
fn noalias_parameters() {
    let text = "export fn @f(sret noalias ptr, i64, ptr, noalias ptr) {
b0:
  ret
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.functions[0].noalias, [0, 3]);
    assert_eq!(m.to_string(), text);
    assert_eq!(&binary::read(&binary::function(&m.functions[0])).unwrap(), &m.functions[0]);
    let bad = parse::module(&text.replace("i64", "noalias i64")).unwrap();
    assert!(verify::module(&bad).unwrap_err().message.contains("noalias on parameter 1"));
}

/// `nonnull ptr`, and `add nuw` of addresses.
#[test]
fn nonnull_parameters() {
    let text = "export fn @f(i64, noalias nonnull ptr, nonnull ptr) -> ptr {
b0:
  v0:i64 = param 0
  v1:ptr = param 1
  v2:ptr = bitcast v0
  v3:ptr = add nuw v1, v2
  ret v3
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!((&m.functions[0].noalias[..], &m.functions[0].nonnull[..]), (&[1][..], &[1, 2][..]));
    assert_eq!(m.to_string(), text);
    assert_eq!(&binary::read(&binary::function(&m.functions[0])).unwrap(), &m.functions[0]);
    let refused = |a: &str, b: &str| {
        let m = parse::module(&text.replace(a, b)).unwrap();
        verify::module(&m).unwrap_err().message
    };
    assert!(refused("(i64", "(nonnull i64").contains("nonnull on parameter 0"));
    assert!(refused("add nuw", "add nsw").contains("add nuw of pointers"));
    assert!(refused("add nuw", "sub nuw").contains("add nuw of pointers"));
}

/// `quad`: the two `f64` that follow are the halves of one value of 128 bits
/// (a `long double` of AArch64 Linux), which the backend receives and
/// returns whole in a vector register.
#[test]
fn halves_of_values_of_128_bits() {
    let text = "export fn @pick(i64, quad f64, f64, f64, quad f64, f64) -> quad (f64, f64) {
b0:
  v0:f64 = param 3
  v1:f64 = param 4
  retx 1, v1
  ret v0
}
";
    let m = parse::module(text).unwrap();
    assert_eq!((&m.functions[0].quads[..], m.functions[0].quad_ret), (&[1, 4][..], true));
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
    let plain = parse::module(&text.replace("quad ", "")).unwrap();
    assert!(plain.functions[0].quads.is_empty() && !plain.functions[0].quad_ret);
    assert_ne!(
        ryvex_ir::fingerprint::canonical(&plain.functions[0]),
        ryvex_ir::fingerprint::canonical(&m.functions[0])
    );
    // Two f64 that follow each other, apart; results in pairs of f64.
    for bad in [
        text.replace("i64, quad f64", "quad i64, f64"),
        text.replace("quad f64, f64) ->", "f64, quad f64) ->"),
        text.replace("f64, f64, quad f64, f64)", "f64, quad f64, quad f64, f64)"),
        text.replace("-> quad (f64, f64)", "-> quad f64").replace("  retx 1, v1\n", ""),
    ] {
        let m = parse::module(&bad).unwrap();
        assert!(verify::module(&m).unwrap_err().message.contains("quad"), "{bad}");
    }
}

/// Memory in either byte order: the parts of a value, and the address a
/// relocation writes in data.
#[test]
fn interpreter_in_both_byte_orders() {
    let text = "data @seven align 8 = \"\\x07\\x00\\x00\\x00\\x00\\x00\\x00\\x09\"
data @table align 8 = zeroes 8 { 0: @seven }
export fn @main() -> i64 {
b0:
  v0:ptr = slot 8, 8
  v1:i32 = iconst 305419896
  store v1, v0
  v2:i8 = load v0
  v3:i16 = load v0+2
  v4:ptr = addr @table
  v5:ptr = load v4
  v6:i64 = load v5
  v7:i64 = zext v2
  v8:i64 = zext v3
  v9:i64 = iconst 65536
  v10:i64 = mul v7, v9
  v11:i64 = add v10, v8
  v12:i64 = iconst 255
  v13:i64 = and v6, v12
  v14:i64 = iconst 16777216
  v15:i64 = mul v13, v14
  v16:i64 = add v11, v15
  ret v16
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    // 0x12345678: its first byte, then its last two; the low byte of the
    // 8 bytes of @seven, reached through the address in @table.
    let little = interp::run(&m, "main", &[], 1000).unwrap();
    assert_eq!(little.code, 0x0778_1234);
    assert_eq!(interp::run_in(ByteOrder::Little, &m, "main", &[], 1000).unwrap(), little);
    let big = interp::run_in(ByteOrder::Big, &m, "main", &[], 1000).unwrap();
    assert_eq!(big.code, 0x0912_5678);
    let it = interp::Interpreter::with_byte_order(&m, ByteOrder::Big).unwrap();
    assert_eq!(it.run("main", &[]).unwrap().code, 0x0912_5678);
}

#[test]
fn byte_orders_read_and_write() {
    let bytes = [0x12, 0x34, 0x56, 0x78, 0x9a];
    assert_eq!(ByteOrder::Little.read(&bytes), 0x9a_7856_3412);
    assert_eq!(ByteOrder::Big.read(&bytes), 0x12_3456_789a);
    assert_eq!(ByteOrder::default(), ByteOrder::Little);
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for n in 0..=8 {
            let x = 0x0123_4567_89ab_cdefu64;
            let mut out = vec![0; n];
            order.write(x, &mut out);
            let mask = if n == 8 { u64::MAX } else { (1 << (8 * n)) - 1 };
            assert_eq!(order.read(&out), x & mask, "{order:?} {n}");
            // Where each byte of the value went.
            for i in 0..n as u32 {
                assert_eq!(out[order.byte_offset(i, n as u32) as usize], (x >> (8 * i)) as u8, "{order:?} {n} {i}");
            }
        }
    }
}

/// With the layout of 32-bit pointers, a `ptr` takes 4 bytes of memory and
/// its arithmetic is modulo 2^32; the program of 64-bit pointers is the same.
#[test]
fn the_interpreter_of_32_bit_pointers() {
    let text = "export fn @main() -> i64 {
b0:
  v0:ptr = slot 16, 8
  v1:i64 = iconst -1
  store v1, v0
  v2:ptr = iconst 4294967295
  store v2, v0
  v3:i64 = load v0
  v4:ptr = iconst 1
  v5:ptr = add v2, v4
  v6:i64 = bitcast v5
  v7:i64 = add v3, v6
  v8:i64 = bitcast v0
  v9:i64 = iconst 32
  v10:i64 = lshr v8, v9
  v11:i64 = add v7, v10
  ret v11
}";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    // 64 bits: the address is stored whole, and 2^32 is a value (plus the
    // upper half of the address of the slot).
    let wide = interp::run(&m, "main", &[], 1000).unwrap();
    assert!(wide.code >= 4294967295 + 4294967296, "{}", wide.code);
    // 32 bits: 4 bytes over the -1, 1 + 0xffffffff wraps, and every
    // address is below 2^32.
    let narrow = interp::run_in(DataLayout::ILP32, &m, "main", &[], 1000).unwrap();
    assert_eq!(narrow.code, -1);
    let big = interp::run_in(DataLayout::new(ByteOrder::Big, 4), &m, "main", &[], 1000).unwrap();
    assert_eq!(big.code, -1);
}

/// A function read from bytes may name blocks that do not exist, which the
/// text cannot: the verifier refuses it, without a panic.
#[test]
fn blocks_that_do_not_exist_are_refused() {
    let text = "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  jump b1\nb1:\n  v1:i64 = phi [b0: v0]\n  ret v1\n}\n";
    let m = ryvex_ir::parse::module(text).unwrap();
    ryvex_ir::verify::module(&m).unwrap();
    let mut jumps = m.clone();
    jumps.functions[0].blocks[0].term = ryvex_ir::Term::Jump(ryvex_ir::Block(7));
    assert!(ryvex_ir::verify::module(&jumps).unwrap_err().to_string().contains("does not exist"));
    let mut phi = m.clone();
    let v1 = phi.functions[0].blocks[1].insts[0];
    phi.functions[0].insts[v1.index()].inst = ryvex_ir::Inst::Phi(vec![(ryvex_ir::Block(9), ryvex_ir::Value(0))]);
    assert!(ryvex_ir::verify::module(&phi).unwrap_err().to_string().contains("does not exist"));
}

/// The relocations of the unwinding index of ARM, which only its backend
/// writes: the text and the binary form keep them; `needs` takes no bytes.
#[test]
fn the_relocations_of_the_index_of_arm() {
    let text = "data @t align 4 = \"abcd\"\n\
                data @index align 4 = \"\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 0: prel31 @t+4, 4: needs @t }\n";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let index = &m.data[1];
    assert_eq!((index.relocs[0].form, index.relocs[1].form), (RelocForm::Prel31, RelocForm::Needs));
    assert_eq!((RelocForm::Prel31.bytes(), RelocForm::Needs.bytes()), (4, 0));
    let printed = m.to_string();
    assert!(printed.contains("{ 0: prel31 @t+4, 4: needs @t }"), "{printed}");
    assert_eq!(parse::module(&printed).unwrap(), m);
    assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
}

/// The address relative to the image of the unwinding information of
/// Windows (the handler of a function): kept by the text and the binary
/// form, 4 bytes.
#[test]
fn the_relocations_relative_to_the_image() {
    let text = "fn @handler() {\nb0:\n  ret\n}\n\
                data @info align 4 = \"\\x19\\x00\\x00\\x00\\x00\\x00\\x00\\x00\" { 4: imagerel @handler }\n";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.data[0].relocs[0].form, RelocForm::ImageRel32);
    assert_eq!(RelocForm::ImageRel32.bytes(), 4);
    let printed = m.to_string();
    assert!(printed.contains("{ 4: imagerel @handler }"), "{printed}");
    assert_eq!(parse::module(&printed).unwrap(), m);
    assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
}

/// The address of the entry of the global offset table of a symbol,
/// relative, as the unwinding tables of Mach-O point at a personality or a
/// type: kept by the text and the binary form, 4 bytes.
#[test]
fn the_relocations_to_the_global_offset_table() {
    let text = "data @type align 8 = zeroes 8\n\
                data @table align 4 = zeroes 8 { 4: gotrel @type }\n";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.data[1].relocs[0].form, RelocForm::GotRel32);
    assert_eq!(RelocForm::GotRel32.bytes(), 4);
    let printed = m.to_string();
    assert!(printed.contains("{ 4: gotrel @type }"), "{printed}");
    assert_eq!(parse::module(&printed).unwrap(), m);
    assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
}

/// Memory of the stack of a size known when the program runs: `alloca`,
/// and the level of the stack kept and set back around a loop. The text
/// and the binary form keep them, the verifier checks their types, and the
/// interpreter gives the memory back at `stackrestore`.
const DYNAMIC_STACK: &str = "fn @sum(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 0
  v2:i64 = iconst 8
  v12:i64 = iconst 1
  v3:ptr = stacksave
  jump b1
b1:
  v4:i64 = phi [b0: v1], [b2: v9]
  v5:i64 = phi [b0: v1], [b2: v10]
  stackrestore v3
  v6:i8 = icmp slt v4, v0
  br v6, b2, b3
b2:
  v7:i64 = mul v4, v2
  v8:ptr = alloca v7, 32
  store v4, v8
  v11:i64 = load v8
  v9:i64 = add v4, v12
  v10:i64 = add v5, v11
  jump b1
b3:
  ret v5
}
";

#[test]
fn memory_of_the_stack_taken_when_the_program_runs() {
    let m = parse::module(DYNAMIC_STACK).unwrap();
    verify::module(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("v8:ptr = alloca v7, 32\n") && text.contains("stackrestore v3\n"), "{text}");
    assert_eq!(parse::module(&text).unwrap(), m);
    let f = &m.functions[0];
    assert!(f.uses_dynamic_stack());
    assert_eq!(&binary::read(&binary::function(f)).unwrap(), f);
    // 0 + 1 + 2 + ... : each turn takes 8 * i bytes and gives them back.
    let out = interp::run(&m, "sum", &[1000], 10_000_000).unwrap();
    assert_eq!(out.code, (0..1000).sum::<i64>());
    for (bad, why) in [
        ("v8:ptr = alloca v7, 32", "v8:ptr = alloca v7, 24"),
        ("v8:ptr = alloca v7, 32", "v8:i64 = alloca v7, 32"),
        ("v3:ptr = stacksave", "v3:i64 = stacksave"),
    ] {
        let wrong = parse::module(&DYNAMIC_STACK.replace(bad, why)).unwrap();
        assert!(verify::module(&wrong).is_err(), "{why}");
    }
}

/// The address of the arguments on the stack, with 16 bytes below it that
/// the function may write: the text and the binary form keep it, the
/// verifier checks its type and its number of bytes, and the interpreter
/// gives memory of that size, whose end it returns, with the arguments a
/// call through an address gave past the parameters there.
const STACK_ARGS: &str = "fn @words(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:ptr = stackargs 16
  store v0, v2-16
  store v1, v2-8
  v3:i64 = load v2-16
  v4:i64 = load v2-8
  v5:i64 = sub v3, v4
  v6:i64 = load v2
  v7:i32 = load v2+8
  v8:i64 = sext v7
  v9:i64 = load v2+16
  v10:i64 = add v5, v6
  v11:i64 = add v10, v8
  v12:i64 = add v11, v9
  ret v12
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 50
  v1:i64 = iconst 8
  v2:i64 = iconst 100
  v3:i32 = iconst -20
  v4:i64 = iconst 3000
  v5:ptr = addr @words
  v6:i64 = call_ind v5(v0, v1, v2, v3, v4)
  ret v6
}
";

#[test]
fn the_arguments_on_the_stack_have_an_address() {
    let m = parse::module(STACK_ARGS).unwrap();
    verify::module(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("v2:ptr = stackargs 16\n"), "{text}");
    assert_eq!(parse::module(&text).unwrap(), m);
    let f = &m.functions[0];
    assert_eq!(f.stack_args(), Some(16));
    assert_eq!(m.functions[1].stack_args(), None);
    assert_eq!(&binary::read(&binary::function(f)).unwrap(), f);
    assert_eq!(ryvex_ir::binary::read_module(&ryvex_ir::binary::module(&m)).unwrap(), m);
    let out = interp::run(&m, "words", &[50, 8], 1_000).unwrap();
    assert_eq!(out.code, 42);
    // 42 + 100 - 20 + 3000.
    let out = interp::run(&m, "main", &[], 1_000).unwrap();
    assert_eq!(out.code, 3122);
    // A call by name gives the parameters alone.
    let named =
        parse::module(&STACK_ARGS.replace("call_ind v5(v0, v1, v2, v3, v4)", "call @words(v0, v1, v2)")).unwrap();
    assert!(interp::run(&named, "main", &[], 1_000).is_err());
    let none = parse::module(&STACK_ARGS.replace("stackargs 16", "stackargs 0")).unwrap();
    verify::module(&none).unwrap();
    assert_eq!(none.functions[0].stack_args(), Some(0));
    assert_eq!(parse::module(DYNAMIC_STACK).unwrap().functions[0].stack_args(), None);
    for why in ["v2:ptr = stackargs 6", "v2:ptr = stackargs 260", "v2:i64 = stackargs 16"] {
        let wrong = parse::module(&STACK_ARGS.replace("v2:ptr = stackargs 16", why)).unwrap();
        assert!(verify::module(&wrong).is_err(), "{why}");
    }
}

const VECTORS: &str = include_str!("vectors.ry-ir");

/// The vectors of 16 bytes: the text and the binary form keep them, and a
/// program computes the same lane by lane ([`vector::scalarize`]), with
/// the operations a backend lacks expanded ([`vector::expand`]), and on a
/// big-endian target, where only the bitcasts and memory differ.
#[test]
fn vectors_compute_the_same_lane_by_lane() {
    let m = parse::module(VECTORS).unwrap();
    verify::module(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("vconst [0.5, -1.25, 3.0, 10000000000.0]"), "{text}");
    assert!(text.contains("vshuffle v27, v27, [7, 6, 5, 4, 8, 9, 15, 0]"), "{text}");
    let again = parse::module(&text).unwrap();
    assert_eq!(m, again);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let want = interp::run_in(order, &m, "main", &[], 1_000_000).unwrap().code;
        // Without vectors at all: @sum32 takes one, so it is inlined by
        // hand into a function of four i32.
        let mut scalar = m.clone();
        let sum = scalar.functions.iter().position(|f| f.name == "sum32").unwrap();
        scalar.functions.remove(sum);
        let main = scalar.functions.iter_mut().find(|f| f.name == "main").unwrap();
        let err = vector::scalarize(main).unwrap_err();
        assert!(err.message.contains("passed to a call"), "{err}");
        let mut expanded = m.clone();
        for f in &mut expanded.functions {
            vector::expand(f, &|_, _, _| false);
            verify::function(f).unwrap();
        }
        assert_eq!(interp::run_in(order, &expanded, "main", &[], 1_000_000).unwrap().code, want);
        assert!(vector::scalarize(&m.functions[1]).unwrap_err().message.contains("parameter"));
    }
}

const WIDE: &str = include_str!("wide.ry-ir");

/// The vectors of 32 bytes: the text and the binary form keep them, and a
/// program computes the same lane by lane ([`vector::scalarize`]), by
/// halves of 16 bytes ([`vector::split`], as for a backend whose registers
/// have 16 bytes), with every operation expanded ([`vector::expand`]: by
/// halves, then lane by lane), in both byte orders.
#[test]
fn vectors_of_32_bytes_compute_the_same_by_halves() {
    let m = parse::module(WIDE).unwrap();
    verify::module(&m).unwrap();
    let text = m.to_string();
    assert!(text.contains("vconst [2.5, -0.0, 1.5, 4.0]"), "{text}");
    assert!(text.contains("vshuffle v26, v26, [15, 14, 13, 12, 8, 9, 31, 0, 1, 2, 3, 20, 21, 22, 23, 7]"), "{text}");
    assert!(text.contains("v34:i16x8 = vhalf v31, 1") && text.contains("vconcat v34, v35"), "{text}");
    let again = parse::module(&text).unwrap();
    assert_eq!(m, again);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
    let kernel = m.functions.iter().position(|f| f.name == "kernel").unwrap();
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let want = interp::run_in(order, &m, "main", &[], 1_000_000).unwrap().code;
        let mut expanded = m.clone();
        for f in &mut expanded.functions {
            vector::expand(f, &|_, _, _| false);
            verify::function(f).unwrap();
        }
        assert_eq!(interp::run_in(order, &expanded, "main", &[], 1_000_000).unwrap().code, want);
        // By halves: the function that passes none to a call, then its
        // halves computed whole or lane by lane.
        let mut halves = m.clone();
        halves.functions[kernel] = vector::split(&m.functions[kernel], "a test").unwrap();
        verify::function(&halves.functions[kernel]).unwrap();
        assert!(!vector::has_wide(&halves.functions[kernel]), "{}", halves.functions[kernel]);
        assert_eq!(interp::run_in(order, &halves, "main", &[], 1_000_000).unwrap().code, want);
        vector::expand(&mut halves.functions[kernel], &|_, _, _| false);
        verify::function(&halves.functions[kernel]).unwrap();
        assert_eq!(interp::run_in(order, &halves, "main", &[], 1_000_000).unwrap().code, want);
        let mut scalar = m.clone();
        scalar.functions[kernel] = vector::scalarize(&m.functions[kernel]).unwrap();
        verify::function(&scalar.functions[kernel]).unwrap();
        assert!(!vector::has_vectors(&scalar.functions[kernel]));
        assert_eq!(interp::run_in(order, &scalar, "main", &[], 1_000_000).unwrap().code, want);
    }
    let main = m.functions.iter().find(|f| f.name == "main").unwrap();
    let err = vector::split(main, "a test").unwrap_err();
    assert!(err.message.contains("a vector of 32 bytes as a parameter, a result or an argument"), "{err}");
    let sum = m.functions.iter().find(|f| f.name == "sum64").unwrap();
    assert!(vector::split(sum, "a test").is_err());
}

/// A loop of vectors without calls: every vector value is gone once
/// scalarized, and the result is the same in both byte orders.
#[test]
fn vector_loops_are_scalarized() {
    let text = "
data @ints align 16 = \"\\x01\\x00\\x00\\x00\\xfe\\xff\\xff\\xff\\x03\\x00\\x00\\x00\\x80\\x00\\x00\\x80\"

export fn @main() -> i64 {
b0:
  v0:ptr = addr @ints
  v1:i32x4 = load v0
  v2:i64 = iconst 0
  v3:i32 = iconst 2
  v4:f32x4 = vconst [1.5, 2.0, -3.0, NaN]
  v29:i64 = iconst 1
  v30:i64 = iconst 12
  jump b1
b1:
  v5:i32x4 = phi [b0: v1], [b1: v9]
  v6:i64 = phi [b0: v2], [b1: v20]
  v21:i64 = phi [b0: v2], [b1: v22]
  v7:i32x4 = vshl v5, v3
  v8:i32x4 = vicmp sgt v7, v5
  v9:i32x4 = vsub v7, v8
  v10:i64x2 = bitcast v9
  v11:i64 = vextract v10, 0
  v12:i16x8 = bitcast v9
  v13:i16 = vextract v12, 3
  v14:i64 = zext v13
  v15:i64 = add v11, v14
  v16:i64 = add v6, v15
  v17:i32x4 = fptosi v4
  v18:i32 = vextract v17, 1
  v19:i64 = sext v18
  v20:i64 = add v16, v19
  v22:i64 = add v21, v29
  v23:i8 = icmp ult v22, v30
  br v23, b1, b2
b2:
  v25:f32 = vextract v4, 3
  v26:i32 = bitcast v25
  v27:i64 = zext v26
  v28:i64 = add v20, v27
  ret v28
}
";
    let text = text.replace("NaN", "2143289345");
    let m = parse::module(&text).unwrap();
    verify::module(&m).unwrap();
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let want = interp::run_in(order, &m, "main", &[], 1_000_000).unwrap();
        let mut s = m.clone();
        s.functions[0] = vector::scalarize(&m.functions[0]).unwrap();
        verify::module(&s).unwrap();
        assert!(!vector::has_vectors(&s.functions[0]), "{}", s.functions[0]);
        let got = interp::run_in(order, &s, "main", &[], 1_000_000).unwrap();
        assert_eq!(got.code, want.code, "{order:?}");
    }
}

/// Edge values of the roundings: zeros, halves, the last fractions below
/// `2^52` (`2^23` for `f32`), large integers, infinities, NaN.
fn rounding_values(lane: Lane) -> Vec<u64> {
    if lane == Lane::F32 {
        [
            0.0f32,
            -0.0,
            0.5,
            -0.5,
            1.5,
            -1.5,
            2.5,
            -2.5,
            0.49999997,
            -0.7,
            8388607.5,
            -4194304.5,
            1e30,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
        ]
        .iter()
        .map(|x| x.to_bits() as u64)
        .collect()
    } else {
        [
            0.0f64,
            -0.0,
            0.5,
            -0.5,
            1.5,
            -2.5,
            0.49999999999999994,
            -4503599627370495.5,
            2251799813685248.5,
            -1e300,
            f64::NEG_INFINITY,
            f64::NAN,
        ]
        .iter()
        .map(|x| x.to_bits())
        .collect()
    }
}

/// The roundings of floats, of vectors of 16 and 32 bytes: the text and
/// the binary form keep them, the interpreter computes each lane as the
/// scalar operation does, and so do the vectors computed lane by lane
/// ([`vector::scalarize`], [`vector::expand`]) and by halves
/// ([`vector::split`]). The verifier wants floats.
#[test]
fn roundings_of_floats_and_vectors() {
    let mut f = Function::new("main", vec![], Some(Type::I64));
    let b = f.add_block();
    let mut insts = vec![];
    let mut add = |f: &mut Function, inst: Inst, ty: Option<Type>| {
        let v = f.add_inst(inst, ty);
        insts.push(v);
        v
    };
    let mut want_bytes: Vec<u8> = vec![];
    let slot = add(&mut f, Inst::Slot { size: 4096, align: 32 }, Some(Type::Ptr));
    let mut off = 0;
    for ty in [Type::Vector(Lane::F64), Type::Vector(Lane::F32), Type::Wide(Lane::F64), Type::Wide(Lane::F32)] {
        let lane = ty.lane().unwrap();
        let values = rounding_values(lane);
        for chunk in values.chunks(ty.lanes() as usize) {
            let mut lanes = chunk.to_vec();
            lanes.resize(ty.lanes() as usize, 0);
            let x = add(&mut f, vector::constant(lane, lanes.iter().copied()), Some(ty));
            for op in UnOp::ROUNDINGS {
                let r = add(&mut f, Inst::Unary(op, x), Some(ty));
                add(&mut f, Inst::Store(r, slot, off), None);
                off += ty.bytes() as i32;
                for &bits in &lanes {
                    let lt = lane.ty();
                    let (v, w) = if lane == Lane::F32 {
                        ((op.round(lt, f32::from_bits(bits as u32) as f64) as f32).to_bits() as u64, 4)
                    } else {
                        (op.round(lt, f64::from_bits(bits)).to_bits(), 8)
                    };
                    want_bytes.extend_from_slice(&v.to_le_bytes()[..w]);
                }
            }
        }
    }
    // A sum of the words written, each times a power of 3.
    let mut h = add(&mut f, Inst::Iconst(0), Some(Type::I64));
    let three = add(&mut f, Inst::Iconst(3), Some(Type::I64));
    for k in 0..off / 8 {
        let x = add(&mut f, Inst::Load(slot, k * 8), Some(Type::I64));
        let m = add(&mut f, Inst::Bin(BinOp::Mul, h, three, Wrap::NONE), Some(Type::I64));
        h = add(&mut f, Inst::Bin(BinOp::Add, m, x, Wrap::NONE), Some(Type::I64));
    }
    f.block_mut(b).insts = insts;
    f.block_mut(b).term = Term::Ret(Some(h));
    let want = want_bytes
        .chunks(8)
        .fold(0u64, |h, w| h.wrapping_mul(3).wrapping_add(u64::from_le_bytes(w.try_into().unwrap())));
    let m = Module { functions: vec![f], data: vec![], ..Default::default() };
    verify::module(&m).unwrap();
    let text = m.to_string();
    for op in ["ffloor", "fceil", "ftrunc", "fnearest", "fround"] {
        assert!(text.contains(&format!(":f64x4 = {op} v")), "{text}");
    }
    let again = parse::module(&text).unwrap();
    assert_eq!(again.to_string(), text);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap().to_string(), text);
    let run = |m: &Module| interp::run(m, "main", &[], 1_000_000).unwrap().code as u64;
    assert_eq!(run(&m), want);
    let mut expanded = m.clone();
    vector::expand(&mut expanded.functions[0], &|_, _, _| false);
    verify::module(&expanded).unwrap();
    assert!(!expanded.to_string().contains("x4 = ffloor"), "{expanded}");
    assert_eq!(run(&expanded), want);
    let mut halves = m.clone();
    halves.functions[0] = vector::split(&m.functions[0], "a test").unwrap();
    verify::module(&halves).unwrap();
    assert_eq!(run(&halves), want);
    let mut scalar = m.clone();
    scalar.functions[0] = vector::scalarize(&m.functions[0]).unwrap();
    verify::module(&scalar).unwrap();
    assert!(!vector::has_vectors(&scalar.functions[0]));
    assert_eq!(run(&scalar), want);
    // Floats only: of integers, of vectors of integers, of other types.
    let bad = [
        "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = ffloor v0\n  ret v1\n}",
        "fn @f(i32x4) -> i32x4 {\nb0:\n  v0:i32x4 = param 0\n  v1:i32x4 = fround v0\n  ret v1\n}",
        "fn @f(f64) -> f32 {\nb0:\n  v0:f64 = param 0\n  v1:f32 = fceil v0\n  ret v1\n}",
        "fn @f(f64x2) -> f64x2 {\nb0:\n  v0:f64x2 = param 0\n  v1:f64x2 = fsqrt v0\n  ret v1\n}",
    ];
    for text in bad {
        let f = parse::function(text).unwrap();
        let err = verify::function(&f).unwrap_err().message;
        assert!(err.contains("bad unary operation"), "{err:?}");
    }
}

/// The multiplication-additions: `tests/fma.ry-ir` prints, by the
/// interpreter, what Rust's `mul_add` gives (rounded once) for `fma`, and
/// for `fmuladd` the product then the sum, the same there (its products are
/// exact). The text and the binary form keep both; the verifier wants three
/// floats of the type of the result.
#[test]
fn multiplication_additions_of_floats() {
    let text = include_str!("fma.ry-ir");
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let printed = m.to_string();
    assert_eq!(parse::module(&printed).unwrap().to_string(), printed);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap().to_string(), printed);
    assert!(printed.contains(":f64 = fma v") && printed.contains(":f32 = fmuladd v"), "{printed}");
    let out = interp::run(&m, "main", &[], 10_000_000).unwrap();
    let lines: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(str::to_string).collect();
    let show = |bits: u64, nan: bool| if nan { "nan".to_string() } else { format!("{bits:016x}") };
    // The operands as the data of the file has them, and what each gives.
    let data = |name: &str| m.data.iter().find(|d| d.name == name).unwrap().bytes.clone();
    let mut want = vec![];
    for (i, w) in data("f64s").chunks(24).enumerate() {
        let x: Vec<f64> = w.chunks(8).map(|b| f64::from_le_bytes(b.try_into().unwrap())).collect();
        for fused in [true, false] {
            // `fmuladd` from the seventh on, whose products are exact.
            if !fused && i < 6 {
                continue;
            }
            for (na, nc) in [(false, false), (true, false), (false, true), (true, true)] {
                let (a, c) = (if na { -x[0] } else { x[0] }, if nc { -x[2] } else { x[2] });
                let r = if fused { a.mul_add(x[1], c) } else { a * x[1] + c };
                want.push(show(r.to_bits(), r.is_nan()));
            }
        }
    }
    for (i, w) in data("f32s").chunks(12).enumerate() {
        let x: Vec<f32> = w.chunks(4).map(|b| f32::from_le_bytes(b.try_into().unwrap())).collect();
        for fused in [true, false] {
            // From the sixth on for `f32`.
            if !fused && i < 5 {
                continue;
            }
            for (na, nc) in [(false, false), (true, false), (false, true), (true, true)] {
                let (a, c) = (if na { -x[0] } else { x[0] }, if nc { -x[2] } else { x[2] });
                let r = if fused { a.mul_add(x[1], c) } else { a * x[1] + c };
                want.push(show(r.to_bits() as u64, r.is_nan()));
            }
        }
    }
    assert_eq!(lines, want);
    // (1 + 2^-52)(1 - 2^-52) - 1 rounded once is -2^-104, not 0.
    assert_eq!(lines[0], format!("{:016x}", (-(2f64.powi(-104))).to_bits()));
    // -(2 * 3) - (-6): +0, the negation of an operand, not of the result.
    let zero = lines.iter().filter(|l| *l == "0000000000000000").count();
    assert!(zero >= 4, "{lines:?}");
    let bad = [
        "fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = fma v0, v0, v0\n  ret v1\n}",
        "fn @f(f64, f32) -> f64 {\nb0:\n  v0:f64 = param 0\n  v1:f32 = param 1\n  v2:f64 = fmuladd v0, v0, v1\n  ret v2\n}",
        "fn @f(i32x4) -> i32x4 {\nb0:\n  v0:i32x4 = param 0\n  v1:i32x4 = fma v0, v0, v0\n  ret v1\n}",
        "fn @f(f64x2, f64) -> f64x2 {\nb0:\n  v0:f64x2 = param 0\n  v1:f64 = param 1\n  v2:f64x2 = fma v0, v0, v1\n  ret v2\n}",
        "fn @f(f32x8) -> f32x4 {\nb0:\n  v0:f32x8 = param 0\n  v1:f32x4 = fmuladd v0, v0, v0\n  ret v1\n}",
    ];
    for text in bad {
        let f = parse::function(text).unwrap();
        let err = verify::function(&f).unwrap_err().message;
        assert!(err.contains("three floats of its type"), "{err:?}");
    }
}

/// The multiplication-additions of vectors of floats: `tests/fma_vectors.ry-ir`
/// prints, by the interpreter, each lane as Rust's `mul_add` gives it
/// (rounded once) for `fma`, of negated operands too, and for `fmuladd`
/// the product then the sum (its products are exact). The text and the binary form keep them, and
/// the program computes the same lane by lane ([`vector::scalarize`],
/// [`vector::expand`]) and by halves ([`vector::split`]).
#[test]
fn multiplication_additions_of_vectors() {
    let text = include_str!("fma_vectors.ry-ir");
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    let printed = m.to_string();
    assert_eq!(parse::module(&printed).unwrap().to_string(), printed);
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap().to_string(), printed);
    for t in ["f64x2", "f32x4", "f64x4", "f32x8"] {
        assert!(printed.contains(&format!(":{t} = fma v")) && printed.contains(&format!(":{t} = fmuladd v")), "{t}");
    }
    let run = |m: &Module| interp::run(m, "main", &[], 10_000_000).unwrap().stdout;
    let out = run(&m);
    let lines: Vec<String> = String::from_utf8(out.clone()).unwrap().lines().map(str::to_string).collect();
    // What each lane gives, in the order of the program (see the file).
    let data = |name: &str| m.data.iter().find(|d| d.name == name).unwrap().bytes.clone();
    let show = |bits: u64, nan: bool| if nan { "nan".to_string() } else { format!("{bits:016x}") };
    let f64s =
        |name: &str| -> Vec<f64> { data(name).chunks(8).map(|b| f64::from_le_bytes(b.try_into().unwrap())).collect() };
    let f32s =
        |name: &str| -> Vec<f32> { data(name).chunks(4).map(|b| f32::from_le_bytes(b.try_into().unwrap())).collect() };
    let (da, db, dc, ea, eb, ec) = (f64s("da"), f64s("db"), f64s("dc"), f64s("dea"), f64s("deb"), f64s("dec"));
    let (sa, sb, sc, ta, tb, tc) = (f32s("sa"), f32s("sb"), f32s("sc"), f32s("sea"), f32s("seb"), f32s("sec"));
    let mut want = vec![];
    for (double, n) in [(true, 2), (false, 4), (true, 4), (false, 8)] {
        // The lanes `k` of `a * b + c`, fused or not.
        let mut lanes = |a: &dyn Fn(usize) -> f64, b: &dyn Fn(usize) -> f64, c: &dyn Fn(usize) -> f64, fused| {
            let r: Vec<f64> = (0..n)
                .map(|k| match (double, fused) {
                    (true, true) => a(k).mul_add(b(k), c(k)),
                    (true, false) => a(k) * b(k) + c(k),
                    (false, true) => (a(k) as f32).mul_add(b(k) as f32, c(k) as f32) as f64,
                    (false, false) => (a(k) as f32 * b(k) as f32 + c(k) as f32) as f64,
                })
                .collect();
            for &x in &r {
                let bits = if double { x.to_bits() } else { (x as f32).to_bits() as u64 };
                want.push(show(bits, x.is_nan()));
            }
            r
        };
        let lane = |v: &[f64], w: &[f32], i: usize| if double { v[i] } else { w[i] as f64 };
        for at in (0..16 / (n * if double { 2 } else { 1 })).map(|i| i * n) {
            lanes(&|k| lane(&da, &sa, at + k), &|k| lane(&db, &sb, at + k), &|k| lane(&dc, &sc, at + k), true);
            lanes(&|k| lane(&ea, &ta, at + k), &|k| lane(&eb, &tb, at + k), &|k| lane(&ec, &tc, at + k), false);
        }
        let a = |k| lane(&da, &sa, k);
        let (b, c) = (|k| lane(&db, &sb, k), |k| lane(&dc, &sc, k));
        let r = lanes(&a, &a, &c, true);
        lanes(&|k| r[k], &b, &a, true);
        lanes(&|_| 3.0, &b, &c, true);
        lanes(&|k| -a(k), &b, &c, true);
        lanes(&a, &b, &|k| -c(k), true);
        lanes(&|k| -a(k), &b, &|k| -c(k), true);
        lanes(&|k| -a(k), &|k| -a(k), &c, true);
    }
    // The loop: three products added to the phi.
    let mut acc: Vec<f64> = ec[..4].to_vec();
    let mut acs: Vec<f32> = tc[..8].to_vec();
    for _ in 0..3 {
        acc = (0..4).map(|k| ea[k].mul_add(eb[k], acc[k])).collect();
        acs = (0..8).map(|k| ta[k].mul_add(ta[k], acs[k])).collect();
    }
    want.extend(acc.iter().map(|x| show(x.to_bits(), x.is_nan())));
    want.extend(acs.iter().map(|x| show(x.to_bits() as u64, x.is_nan())));
    assert_eq!(lines, want);
    // (1 + 2^-52)(1 - 2^-52) - 1 rounded once is -2^-104, not 0.
    assert_eq!(lines[0], format!("{:016x}", (-(2f64.powi(-104))).to_bits()));
    let mut expanded = m.clone();
    for f in &mut expanded.functions {
        vector::expand(f, &|_, _, _| false);
    }
    verify::module(&expanded).unwrap();
    assert!(!expanded.to_string().contains("x2 = fma"), "{expanded}");
    assert_eq!(run(&expanded), out);
    let vectors = m.functions.iter().position(|f| f.name == "vectors").unwrap();
    let mut halves = m.clone();
    halves.functions[vectors] = vector::split(&m.functions[vectors], "a test").unwrap();
    verify::module(&halves).unwrap();
    assert!(!vector::has_wide(&halves.functions[vectors]));
    assert_eq!(run(&halves), out);
    let mut scalar = m.clone();
    scalar.functions[vectors] = vector::scalarize(&m.functions[vectors]).unwrap();
    verify::module(&scalar).unwrap();
    assert!(!vector::has_vectors(&scalar.functions[vectors]));
    assert_eq!(run(&scalar), out);
}

/// The type tags of loads and stores: the text and the binary form keep
/// them, a tag counts only on an access of its type, and two tags keep
/// apart two scalars, or two members of one structure at other bytes.
#[test]
fn type_tags_of_loads_and_stores() {
    let text = "export fn @main(ptr, ptr) -> i64 {
b0:
  v0:ptr = param 0
  v1:ptr = param 1
  v2:i64 = load v0 typed i64
  v3:f64 = load v1+8 typed f64 in 3 at 8 to 16
  v4:i32 = load v1+16 typed i32 in 3 at 16 to end
  v5:ptr = load v1+24 typed ptr
  v6:i64 = load v1+32
  store v3, v0 typed f64 in 3 at 0 to 8
  store v2, v1+40 typed f64
  ret v2
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    let f = &m.functions[0];
    assert_eq!(&binary::read(&binary::function(f)).unwrap(), f);
    let tag = |n: u32| f.tag(Value(n));
    assert_eq!(tag(2), TypeTag::scalar(Scalar::I64));
    assert_eq!(tag(3).aggregate(), Some((3, 8, Some(16))));
    assert_eq!(tag(4).aggregate(), Some((3, 16, None)));
    assert!(tag(6).is_none());
    let stores: Vec<Value> =
        f.blocks[0].insts.iter().copied().filter(|&v| matches!(f.inst(v), Inst::Store(..))).collect();
    assert_eq!(f.tag(stores[0]).aggregate(), Some((3, 0, Some(8))));
    // An `i64` stored with the tag of an `f64`: the tag does not count.
    assert!(f.tag(stores[1]).is_none());
    // Two scalars, two members of one structure, a member and its scalar.
    let (i64s, f64s) = (TypeTag::scalar(Scalar::I64), TypeTag::scalar(Scalar::F64));
    assert!(!i64s.may_alias(f64s) && i64s.may_alias(i64s) && TypeTag::NONE.may_alias(f64s));
    let member = |from, to| TypeTag::member(Scalar::F64, 3, from, to);
    assert!(!member(0, Some(8)).may_alias(member(8, Some(16))));
    assert!(member(0, Some(16)).may_alias(member(8, Some(16))));
    assert!(member(16, None).may_alias(member(1000, Some(1008))));
    assert!(member(0, Some(8)).may_alias(f64s));
    assert!(member(0, Some(8)).may_alias(TypeTag::member(Scalar::F64, 4, 8, Some(16))));
    assert!(!member(0, Some(8)).may_alias(TypeTag::member(Scalar::I64, 3, 0, Some(8))));
    // What does not fit falls back to the scalar; bad bits are refused.
    assert_eq!(TypeTag::member(Scalar::F64, 3, TypeTag::MAX_OFFSET + 1, None), f64s);
    assert_eq!(TypeTag::member(Scalar::F64, 0, 8, Some(16)), f64s);
    for t in [i64s, member(8, Some(16)), member(16, None), TypeTag::NONE] {
        assert_eq!(TypeTag::from_bits(t.bits()), Some(t));
    }
    assert_eq!(TypeTag::from_bits(15), None);
    assert_eq!(TypeTag::from_bits(1 << 4), None);
    for bad in ["typed u8", "typed f64 in 0 at 0 to 8", "typed f64 in 3 at 8", "typed f64 in 3 at 16 to 8"] {
        let wrong = text.replace("typed f64 in 3 at 8 to 16", bad);
        assert!(parse::module(&wrong).is_err(), "{bad}");
    }
}

/// The alignment a load or a store says of its address: the text and the
/// binary form keep it, before the tag; the verifier wants a power of two;
/// the interpreter stops at an address that is not a multiple of it.
#[test]
fn alignments_of_loads_and_stores() {
    let text = "export data mut @bytes align 8 = \"\\x00\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\t\\n\\x0b\"

export fn @main() -> i32 {
b0:
  v0:ptr = addr @bytes
  v1:i32 = load v0+1 align 1 typed i32
  v2:i16 = load v0+2 align 2
  v3:i64 = load v0+4 align 4
  v4:i32 = load v0+8
  store v1, v0+5 align 1 typed i32 in 2 at 1 to 5
  v5:i32 = load v0+5 align 1
  v6:i32 = sub v5, v1
  ret v6
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    let f = &m.functions[0];
    assert_eq!(&binary::read(&binary::function(f)).unwrap(), f);
    let align = |n: u32| f.align(Value(n));
    assert_eq!((align(1), align(2), align(3), align(4), align(0)), (Some(1), Some(2), Some(4), None, None));
    assert_eq!(f.tag(Value(1)), TypeTag::scalar(Scalar::I32));
    let store = f.blocks[0].insts.iter().copied().find(|&v| matches!(f.inst(v), Inst::Store(..))).unwrap();
    assert_eq!(f.align(store), Some(1));
    // Each address is a multiple of what its access says.
    let out = interp::run(&m, "main", &[], 1000).unwrap();
    assert_eq!(out.code, 0);
    // One that is not stops the interpreter; an alignment that is not a
    // power of two is refused.
    let wrong = parse::module(&text.replace("load v0+2 align 2", "load v0+1 align 2")).unwrap();
    let e = interp::run(&wrong, "main", &[], 1000).unwrap_err();
    assert!(e.to_string().contains("said to be aligned to 2"), "{e}");
    let bad = parse::module(&text.replace("align 4", "align 3")).unwrap();
    assert!(verify::module(&bad).is_err());
}

/// The alignment a load or a store hints without promising it (the
/// `memarg` of WebAssembly): the text and the binary form keep it, after
/// the alignment and before the tag, the fingerprint reads it; the
/// verifier wants a power of two and no alignment beside it; the
/// interpreter goes on at an address that is not a multiple of it.
#[test]
fn hints_of_alignment_of_loads_and_stores() {
    let text = "export data mut @bytes align 8 = \"\\x00\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\t\\n\\x0b\"

export fn @main() -> i32 {
b0:
  v0:ptr = addr @bytes
  v1:i32 = load v0+1 hint 4 typed i32
  v2:i64 = load v0+3 hint 8
  store v1, v0+5 hint 4
  v3:i32 = load v0+5 hint 4
  v4:i32 = sub v3, v1
  ret v4
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    let f = &m.functions[0];
    assert_eq!(&binary::read(&binary::function(f)).unwrap(), f);
    let hint = |n: u32| f.hint(Value(n));
    assert_eq!((hint(1), hint(2), hint(0)), (Some(4), Some(8), None));
    assert_eq!(
        (f.align(Value(1)), f.trusted_aligned(Value(1), 4), f.trusted_aligned(Value(0), 8)),
        (None, false, true)
    );
    let plain = parse::module(&text.replace(" hint 8", "")).unwrap();
    assert_ne!(fingerprint::canonical(f), fingerprint::canonical(&plain.functions[0]));
    // Misaligned addresses all, which run.
    assert_eq!(interp::run(&m, "main", &[], 1000).unwrap().code, 0);
    for bad in ["hint 3", "align 1 hint 4"] {
        let wrong = parse::module(&text.replace("hint 8", bad)).unwrap();
        assert!(verify::module(&wrong).is_err(), "{bad}");
    }
}

/// `nsw` and `nuw`: the text, the binary form and the fingerprints keep
/// them, the verifier wants them on integer `add`, `sub`, `mul` and `shl`
/// only, the interpreter wraps as without them.
#[test]
fn flags_of_wrapping() {
    let text = "fn @f(i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = add nsw v0, v1
  v3:i32 = sub nuw v2, v1
  v4:i32 = mul nuw nsw v3, v0
  v5:i32 = shl nsw v4, v1
  v6:i32 = add v5, v0
  ret v6
}
";
    let m = parse::module(text).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(m.to_string(), text);
    // Either order reads the same; the text writes nuw first.
    let swapped = parse::module(&text.replace("mul nuw nsw", "mul nsw nuw")).unwrap();
    assert_eq!(swapped, m);
    let f = &m.functions[0];
    assert!(matches!(f.inst(Value(4)), Inst::Bin(BinOp::Mul, _, _, w) if *w == Wrap::BOTH));
    assert!(matches!(f.inst(Value(6)), Inst::Bin(BinOp::Add, _, _, Wrap::NONE)));
    assert_eq!(binary::read_module(&binary::module(&m)).unwrap(), m);
    // The flags are in the fingerprint.
    let plain = parse::module(&text.replace(" nsw", "").replace(" nuw", "")).unwrap();
    assert_ne!(fingerprint::canonical(&plain.functions[0]), fingerprint::canonical(&m.functions[0]));
    // A promise broken: the interpreter wraps all the same.
    let run = "export fn @main() -> i32 {
b0:
  v0:i32 = iconst 2147483647
  v1:i32 = iconst 1
  v2:i32 = add nsw v0, v1
  v3:i32 = iconst 2147483648
  v4:i8 = icmp eq v2, v3
  v5:i32 = zext v4
  ret v5
}
";
    assert_eq!(interp::run(&parse::module(run).unwrap(), "main", &[], 100).unwrap().code, 1);
    for (bad, why) in [("v2:i32 = udiv nsw v0, v1", "nuw and nsw"), ("v2:i32 = and nuw v0, v1", "nuw and nsw")] {
        let t =
            format!("fn @g(i32, i32) -> i32 {{\nb0:\n  v0:i32 = param 0\n  v1:i32 = param 1\n  {bad}\n  ret v2\n}}");
        let f = parse::function(&t).unwrap();
        assert!(verify::function(&f).unwrap_err().message.contains(why), "{t}");
    }
    for bad in [
        "fn @g(f64) -> f64 {\nb0:\n  v0:f64 = param 0\n  v1:f64 = fadd nsw v0, v0\n  ret v1\n}",
        "fn @g(ptr) -> ptr {\nb0:\n  v0:ptr = param 0\n  v1:ptr = add nsw v0, v0\n  ret v1\n}",
    ] {
        let f = parse::function(bad).unwrap();
        assert!(verify::function(&f).is_err(), "{bad}");
    }
    // The flags a constant operation may carry.
    assert_eq!(Wrap::of_consts(BinOp::Add, Type::I8, 100, 27), Wrap::BOTH);
    assert_eq!(Wrap::of_consts(BinOp::Add, Type::I8, 100, 28), Wrap::NUW);
    assert_eq!(Wrap::of_consts(BinOp::Add, Type::I8, 0xff, 1), Wrap::NSW);
    assert_eq!(Wrap::of_consts(BinOp::Shl, Type::I8, 0x40, 1), Wrap::NUW);
    assert_eq!(Wrap::of_consts(BinOp::Sub, Type::I8, 3, 5), Wrap::NSW);
    assert_eq!(Wrap::of_consts(BinOp::And, Type::I8, 3, 5), Wrap::NONE);
}

/// Lines mean nothing to the parser: a whole function may be on one. Only a
/// comment ends with its line, and takes the end of such a function with it.
#[test]
fn a_function_on_one_line() {
    let line = "fn @main() -> i64 { b0: v0:i64 = iconst 5 v1:i64 = add v0, v0 jump b1 b1: v2:i64 = iconst 3 \
                v3:i64 = mul v1, v2 ret v3 }";
    let m = parse::module(line).unwrap();
    verify::module(&m).unwrap();
    assert_eq!(interp::run(&m, "main", &[], 100).unwrap().code, 30);
    assert_eq!(parse::module(&m.to_string()).unwrap().to_string(), m.to_string());
    let e = parse::module("fn @main() -> i64 { b0: v0:i64 = iconst 5 ; five  ret v0 }").unwrap_err().to_string();
    assert!(e.contains("the text ends inside @main") && e.contains("comment"), "{e}");
    for (text, why) in [
        ("fn @f() { b0: ret b0: ret }", "b0 is defined twice"),
        ("fn @f() { b0: jump b1 b2: ret }", "b1 is used in @f but not defined"),
    ] {
        let e = parse::module(text).unwrap_err().to_string();
        assert!(e.contains(why), "{text}: {e}");
    }
}
