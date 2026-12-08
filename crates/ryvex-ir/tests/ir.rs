use ryvex_ir::*;

const PROGRAM: &str = r#"
data @hello align 1 = "Hello, RYVEX\n"
data mut @table align 8 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" { 0: @square, 8: @hello+7 }

fn @square(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = mul v0, v0
  ret v1
}

fn @fact(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  jump b1
b1:
  v2:i64 = phi [b0: v0], [b2: v5]
  v3:i64 = phi [b0: v1], [b2: v4]
  v6:i8 = icmp sgt v2, v1
  br v6, b2, b3
b2:
  v4:i64 = mul v3, v2
  v5:i64 = sub v2, v1
  jump b1
b3:
  ret v3
}

fn @fib(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 2
  v2:i8 = icmp slt v0, v1
  br v2, b1, b2
b1:
  ret v0
b2:
  v3:i64 = iconst 1
  v4:i64 = sub v0, v3
  v5:i64 = call @fib(v4)
  v6:i64 = sub v0, v1
  v7:i64 = call @fib(v6)
  v8:i64 = add v5, v7
  ret v8
}

fn @classify(i32) -> i32 {
b0:
  v0:i32 = param 0
  switch v0, [0: b1, 7: b2], b3
b1:
  v1:i32 = iconst -1
  ret v1
b2:
  v2:i32 = iconst 70
  ret v2
b3:
  ret v0
}

export fn @main() -> i32 {
b0:
  v0:ptr = addr @hello
  v1:i32 = iconst 1
  v2:i64 = iconst 13
  v3:i64 = sys write(v1, v0, v2)
  v4:i64 = iconst 5
  v5:i64 = call @fact(v4)
  v6:ptr = slot 16, 8
  store v5, v6+8
  v7:i64 = load v6+8
  v8:ptr = addr @table
  v9:ptr = load v8
  v10:i64 = iconst 3
  v11:i64 = call_ind v9(v10)
  v12:i64 = add v7, v11
  v13:i64 = iconst 10
  v14:i64 = call @fib(v13)
  v15:i64 = add v12, v14
  v16:f64 = sitofp v15
  v17:f64 = fconst 0.5
  v18:f64 = fmul v16, v17
  v19:i32 = fptosi v18
  v20:i32 = iconst 7
  v21:i32 = call @classify(v20)
  v22:i32 = add v19, v21
  v23:ptr = load v8+8
  v24:i8 = load v23
  v25:i32 = zext v24
  v26:i32 = add v22, v25
  ret v26
}
"#;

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
    let m = Module { functions: vec![f], data: vec![] };
    assert_eq!(interp::run(&m, "sum", &[100], 10_000).unwrap().code, 5050);
}

#[test]
fn odd_symbol_names() {
    let text = "data @\"a b\" align 1 = \"x\"\n\nfn @\"<T as Tr>::f\"() -> ptr {\nb0:\n  v0:ptr = addr @\"a b\"\n  ret v0\n}\n";
    let m = parse::module(text).unwrap();
    assert_eq!(m.functions[0].name, "<T as Tr>::f");
    assert_eq!(m.to_string(), text);
}
